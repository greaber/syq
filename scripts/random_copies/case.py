"""One case: build a source and a destination, run a command, and judge what is left."""
import base64
import json
import os
import random
import re
import shutil
import subprocess
import sys

from . import faults
from .commands import nested, random_op, respell, utf8
from .judge import Judge, refused
from .model import expect, folded
from .processes import clear_processes
from .trees import (Node, join, look, mutate_into_destination, parent_of, random_tree, write_file,
                    write_tree)

UMASK = 0o022
# What FAT can hold, with names that no two of its implementations take for another.
PLAIN = re.compile(rb"([A-Za-z0-9_][A-Za-z0-9_. -]*[A-Za-z0-9_]|[A-Za-z0-9_])"
                   rb"(/([A-Za-z0-9_][A-Za-z0-9_. -]*[A-Za-z0-9_]|[A-Za-z0-9_]))*")
# A remote shell that stays on this machine, with a home of its own.
REMOTE = """HOME=%s; export HOME
unset SSH_CONNECTION
exec /bin/sh -c "$1"
"""
RSH = "#!/bin/sh\nshift\n" + REMOTE
SSH = """#!/bin/sh
if [ "$1" = -V ]; then echo 'OpenSSH_9.9p1, fake' >&2; exit 0; fi
while [ "$#" -gt 0 ]; do
    case "$1" in
        -O) if [ "$2" = check ]; then exit 0; fi; shift 2 ;;
        -o|-l|-p|-S) shift 2 ;;
        -a|-A|-x|-k|-T) shift ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
""" + REMOTE


class Case(Judge):
    def __init__(self, seed, options):
        self.seed, self.options = seed, options
        self.rng = random.Random(seed)
        self.fault_kind = self.rng.choice(options.faults)
        self.op, self.log, self.wipes = None, [], []

    def say(self, text):
        self.log.append(text)
        if self.options.verbose:
            print(text, file=sys.stderr, flush=True)

    # The two trees

    def build(self):
        rng = self.rng
        self.src_tree = random_tree(rng, rng.choice([1 << 20, 20 << 20, 60 << 20]),
                                    rng.choice([1, 3, 10, 30, 80]), partials=rng.random() < .3,
                                    fifos=rng.random() < .3)
        self.op = random_op(rng, self.src_tree, self.options.routes)
        # Over a real SSH server, both ends run as the user it serves.
        self.real = "real" in self.op.route or self.op.route.startswith("signed")
        self.op.user |= self.real
        here, there = self.choose_places()
        self.adapt_to(here, there)
        self.src_base, self.dst_base = f"{here}/s".encode(), f"{there}/d".encode()
        self.src, self.dst = self.src_base + b"/S", self.dst_base + b"/dst/D"
        self.outside = self.dst_base + b"/outside"  # which no command may touch
        self.wipes = [self.src_base, self.dst_base]
        for path in self.wipes:
            wipe(path)
            os.makedirs(path)
        if self.folds and not self.fat:
            subprocess.run(["chattr", "+F", self.dst_base], check=True)
        self.make_home()
        write_tree(self.src, self.src_tree)
        os.makedirs(self.outside + b"/dir")
        write_file(self.outside + b"/canary", Node("file", b"canary" * 1000))
        write_file(self.outside + b"/dir/inner", Node("file", b"inner"))
        os.makedirs(self.dst_base + b"/dst")
        self.had = rng.random() < .75 and not self.op.new
        if self.had:
            self.make_destination()
        if self.op.linked:
            self.make_snapshots()
        self.make_command()

    def choose_places(self):
        """Where the source and the destination are. /mnt/f is a disk made for this case."""
        rng, places = self.rng, self.options.places
        here, there = rng.choice(places), rng.choice(places)
        if rng.random() < .3:
            there = here
        self.scarce = self.fault_kind == "full" or (self.fault_kind == "any" and rng.random() < .25)
        self.mounted = self.options.mounts and rng.random() < .8
        self.folds, self.shrunk = self.mounted and rng.random() < .4, False
        for path in ("/mnt/m", "/mnt/f"):
            subprocess.run(["umount", "-q", "-l", path], stderr=subprocess.DEVNULL)
        if self.mounted or self.scarce:
            there = "/mnt/f"
            os.makedirs(there, exist_ok=True)
            subprocess.run(["mount", "-t", "tmpfs", "-o", self.disk("400m"), "f", there], check=True)
        return here, there

    def disk(self, size):
        return f"size={size}" + (",casefold" if self.folds else "")

    def adapt_to(self, here, there):
        """Leave out what the chosen filesystems cannot hold or tell apart."""
        op, fat = self.op, self.options.fat
        self.fat = here in fat or there in fat
        op.coarse = self.mounted or there in fat
        if there in fat:
            self.folds = True
        if self.fat:
            self.src_tree = plain(self.src_tree)
        if self.folds:
            op.canon = folded
        if self.folds or here in fat:
            seen, clashes = set(), []
            for path in self.src_tree:
                if folded(path) in seen or any(nested(path, clash) for clash in clashes):
                    clashes.append(path)
                seen.add(folded(path))
            for path in clashes:
                del self.src_tree[path]
        if self.mounted or self.fault_kind in ("any", "cut"):
            # Thousands of tiny requests take longer than a case may on a slow way.
            op.args = [re.sub(r"\brequest-size=(512|4K)\b", "request-size=64K", arg) if isinstance(arg, str) else arg
                       for arg in op.args]
        named = [path for _, path in op.sources] + [path for path, _ in op.mapping or ()]
        if any(path and path not in self.src_tree for path in named) or (self.folds and op.ignore):
            op.sources, op.exact, op.ignore, op.mapping = [("in", b"")], False, [], None
            op.args = [a for n, a in enumerate(op.args) if "--ignore" not in (a, op.args[n - 1] if n else "")]

        if self.folds and not self.fat and op.verb != "mv" and op.mapping is None and self.rng.random() < .5:
            self.name_one_place_twice()

    def name_one_place_twice(self):
        """Name both parts of a directory, whose names are one at the destination."""
        tree, twins = self.src_tree, {}
        for path, node in tree.items():
            name = path.rpartition(b"/")[2]
            if node.kind == "dir" and utf8(path) and name.swapcase() != name:
                twins[path] = join(parent_of(path), name.swapcase())
        if twins:
            path = self.rng.choice(list(twins))
            moved = [sub for sub in tree if parent_of(sub) == path and self.rng.random() < .5]
            tree = {twins[path] + sub[len(path):] if any(nested(sub, top) for top in moved) else sub: node
                    for sub, node in tree.items()}
            self.src_tree = dict(sorted({**tree, twins[path]: tree[path].copy()}.items()))
            self.op.sources, self.op.exact = [("name", path), ("name", twins[path])], False

    def make_home(self):
        self.home = b"/mnt/t/home"
        wipe(self.home)
        for sub in (b"local", b"remote", b"tmp", b"bin"):
            os.makedirs(self.home + b"/" + sub)
        for name, script in ((b"/rsh", RSH), (b"/bin/ssh", SSH)):
            write_script(self.home + name, script % (self.home + b"/remote").decode())

    def selected(self):
        """[(source path, path below the place)] of everything the command names."""
        op = self.op
        if op.mapping is not None:
            return op.mapping
        out = []
        for form, path in op.sources:
            base = b"" if form == "in" or op.exact else path.rpartition(b"/")[2]
            for sub in self.src_tree:
                if nested(sub, path):
                    rel = sub[len(path) + 1:] if path and sub != path else b"" if sub == path else sub
                    out.append((sub, b"/".join(part for part in (base, rel) if part)))
        return out

    def make_destination(self):
        op, wanted = self.op, {}
        for path, to in self.selected():
            if to := b"/".join(part for part in (op.place, to) if part):
                wanted[to] = self.src_tree[path]
        tree = mutate_into_destination(self.rng, dict(sorted(wanted.items())), 30 << 20)
        if self.fat:
            tree = plain(tree)
        if self.folds:
            tree = respell(self.rng, tree)
        write_tree(self.dst, tree)
        if not self.fat:
            self.give_other_names(tree)
        if op.verb == "rsync" and op.place:
            # rsync looks at what is there to decide what a name means.
            place = self.dst + b"/" + op.place
            if os.path.islink(place):
                os.unlink(place)
            op.exact = op.exact and not os.path.isdir(place)

    def give_other_names(self, tree):
        """Link some destination files to names outside, or make them links of a source."""
        rng = self.rng
        files = [path for path, node in tree.items() if node.kind == "file"]
        for n, path in enumerate(files):
            if rng.random() < .15:
                os.link(self.dst + b"/" + path, self.outside + b"/h%d" % n)
        sources = [path for path, node in self.src_tree.items() if node.kind == "file"]
        if sources and rng.random() < .1:
            for path in rng.sample(files, min(3, len(files))):
                full = self.dst + b"/" + path
                os.unlink(full)
                try:
                    os.link(self.src + b"/" + rng.choice(sources), full)
                except OSError:
                    write_file(full, tree[path])

    def make_snapshots(self):
        """Earlier copies beside the destination, on the source's disk, or the source itself."""
        op, rng = self.op, self.rng
        wanted = {}
        for path, to in self.selected():
            if to:
                wanted.setdefault(to, self.src_tree[path])
        for n in range(rng.choice([1, 1, 2, 3])):
            where = (self.outside if rng.random() < .9 else self.src_base) + b"/snapshot%d" % n
            if rng.random() < .05:
                where = self.src
            else:
                tree = mutate_into_destination(rng, dict(sorted(wanted.items())), 20 << 20)
                if self.fat:
                    tree = plain(tree)
                write_tree(where, respell(rng, tree) if self.folds else tree)
            op.args += [b"--link-dest=" + where]
            op.snapshots.append(where)

    # The command

    def make_command(self):
        op, binary, remote = self.op, "/mnt/syq", self.op.route != "local"
        pull, between = op.route.startswith("pull"), op.route.startswith(("relay", "signed"))
        near, far = ("hosta", "hostb") if self.real else ("127.0.0.1", "localhost")
        cmd = [binary, op.verb]
        if remote:
            # `syq mv` takes its own way to remove the sources, which --rsh does not have.
            if not (self.real or self.rng.random() < .5 or (op.verb == "mv" and (pull or between))):
                cmd += ["-e" if op.verb == "rsync" else "--rsh", self.home + b"/rsh"]
            cmd += ["--rsync-path" if op.verb == "rsync" else "--syq-path", binary]
            if op.route.endswith("ssh"):
                cmd += ["--syq-no-tcp" if op.verb == "rsync" else "--no-tcp"]
        shown = self.dst
        if self.mounted:
            write_script(self.home + b"/sftp", "#!/bin/sh\nexec /usr/lib/openssh/sftp-server\n")
            subprocess.run([b"mkdir", b"-p", b"/mnt/m"], check=True)
            subprocess.run([b"sshfs", b"-o", b"ssh_command=" + self.home + b"/sftp",
                            b"x:" + self.dst_base, b"/mnt/m"], check=True)
            shown = b"/mnt/m/dst/D"
        place = shown + b"/" + op.place if op.place else shown
        if op.verb == "rsync":
            cmd += op.args
            host = near.encode() + b":"
            for form, path in op.sources:
                full = (self.src + b"/" + path if path else self.src) + (b"/" if form == "in" else b"")
                cmd.append(host + full if pull else full)
            target = place if op.exact else place + b"/"
            cmd.append(host + target if remote and not pull else target)
        else:
            if pull or between:
                cmd += ["--from", near]
            cmd += self.native_sources()
            if between or (remote and not pull):
                cmd += ["--to", far if between else near]
            if op.route.startswith("relay"):
                cmd += ["--coordinate-at", "local"]
            cmd += [("--as" if op.exact else "--into") + op.new, place, *op.args]
        if op.place and (op.route.startswith("signed") or (op.verb == "rsync" and not self.had) or
                         (op.verb == "rsync" and b"/" in op.place)):
            # These do not make the directories above the place.
            os.makedirs(self.dst + b"/" + parent_of(op.place), exist_ok=True)
        self.cmd = cmd

    def native_sources(self):
        op = self.op
        if op.mapping is not None:
            with open(self.home + b"/mapping", "w") as out:
                for source, to in op.mapping:
                    out.write(json.dumps({"src": worded(source), "dst": worded(to)}) + "\n")
            return ["-C", self.src, "--mapping", self.home + b"/mapping"]
        out = []
        for form, path in op.sources:
            kind = "dir" if form == "in" else self.src_tree[path].kind
            option = "--srcs-in" if form == "in" else {"link": "--src-non-dir", "dir": "--src-dir"}.get(
                kind, "--src")
            out += [option, self.src + b"/" + path if path else self.src]
        return out

    def environment(self):
        if self.real:
            return {**self.options.account, "PATH": "/usr/bin:/bin:/usr/sbin", "SYQ_NO_UPDATE_CHECK": "1"}
        home = self.home.decode()
        env = {"HOME": f"{home}/local", "XDG_CACHE_HOME": f"{home}/local/cache",
               "XDG_CONFIG_HOME": f"{home}/local/config", "TMPDIR": f"{home}/tmp",
               "PATH": f"{home}/bin:/usr/bin:/bin:/usr/sbin", "SYQ_NO_UPDATE_CHECK": "1"}
        if self.op.route.endswith("udp"):
            env.update(SYQ_TEST_UDP="1", SYQ_TEST_REQUIRE_TCP="1", SYQ_TEST_TCP_LOOPBACK_ONLY="1",
                       SYQ_TEST_NO_INTERFACE_ADDRESSES="1")
        return env

    def execute(self, prefix=(), disturb=None, limit=60):
        """Run the command to its end, perhaps with something going wrong meanwhile."""
        command = [*prefix, *self.cmd]
        if self.op.user:
            command = [*self.options.as_user, *command]
        with open("/mnt/t/output", "wb") as out:
            process = subprocess.Popen(command, env=self.environment(), stdin=subprocess.DEVNULL, stdout=out,
                                       stderr=subprocess.STDOUT, start_new_session=True, cwd="/", umask=UMASK)
            if disturb:
                disturb(process)
            try:
                code = process.wait(limit)
            except subprocess.TimeoutExpired:
                code = "hangs"
        if not self.real:
            clear_processes(grace=0 if code == "hangs" else 3)
        elif self.fault_kind != "none" or code == "hangs" or self.rng.random() < .3:
            clear_processes(grace=.4)  # the next command may otherwise use logins that this one kept
        with open("/mnt/t/output", "rb") as text:
            return code, text.read().decode(errors="replace")

    # What came of it

    def look(self):
        return look(self.src), look(self.dst, self.op.canon) or {}, look(self.outside)

    def check(self):
        """What kind of result this is, everything that is wrong, and the command's messages."""
        op = self.op
        op.snapshots = [look(where, op.canon) for where in op.snapshots]
        self.before = src, dst, _ = self.look()
        model = expect(op, src, dst)
        self.say("command: " + " ".join(show(a) for a in self.cmd) + (" (as user)" if op.user else ""))
        fault = faults.KINDS[self.fault_kind](self)
        try:
            code, text = self.execute(**fault.arguments())
        finally:
            fault.stop()
        self.say(f"exit {code}; {fault}\n{text[:3000]}")
        if self.fault_kind == "change":
            return *self.judge_changes(model, fault, code), text
        self.make_room()
        after = self.look()
        wrong = self.judge_surroundings(code, after[2])
        if code == 0:
            wrong += self.judge_success(model, *after[:2])
            return "ok", wrong, text
        wrong += self.judge_failure(model, src, dst, *after[:2])
        if model.fails:
            kind = "expected failure"
        elif fault.active or refused(text):
            kind = "failure"
        else:
            kind = "unexpected failure"
        repeats = fault.active and not op.new and op.exists not in ("error", "error-if-different")
        if wrong or not repeats:
            return kind, wrong, text
        if op.verb == "mv" and any(path and path not in after[0] for _, path in op.sources):
            return kind + ", partly moved", wrong, text
        return self.check_again(model, kind, after)

    def check_again(self, model, kind, after):
        """The same command, now undisturbed, has to finish the job."""
        op, (src, dst, _) = self.op, self.before
        if op.in_place == "update" and op.compare == "metadata" and not op.hash_or_copy:
            # An interrupted update in place can leave a file with the right size and time.
            op.compare = "hash"
            rest = [a for n, a in enumerate(self.cmd[2:], 2) if "--compare" not in (a, self.cmd[n - 1])]
            self.cmd = self.cmd[:2] + (["-c"] if op.verb == "rsync" else ["--compare", "hash"]) + rest
            earlier, model = model, expect(op, src, dst)
            for path in model.final:
                model.final[path] |= earlier.final.get(path, set())
        middle = expect(op, *after[:2])
        code, text = self.execute()
        self.say(f"again: exit {code}\n{text[:3000]}")
        src2, dst2, outside2 = self.look()
        wrong = self.judge_surroundings(code, outside2)
        if code == 0:
            wrong += self.judge_success(model, src2, dst2, second=True)
        else:
            wrong += self.judge_failure(middle, src, after[1], src2, dst2)
            if not model.fails and not refused(text) and not wrong:
                kind += ", and again"
        return kind, ["again: " + w for w in wrong], text

    # A disk that gets full

    def make_scarce(self, share):
        info = os.statvfs("/mnt/f")
        used = (info.f_blocks - info.f_bfree) * info.f_frsize
        need = sum(seen.size for seen in self.before[0].values() if seen.kind == "file") + (1 << 16)
        self.shrunk, self.room = True, int(need * share * 1.2)
        # The kernel counts what is used only roughly, and refuses less than that.
        while self.remount(used + self.room):
            self.room += 1 << 20
            if self.room > 1 << 30:
                raise OSError("could not shrink the disk")

    def make_room(self):
        if self.shrunk and self.remount("400m"):
            raise OSError("could not grow the disk")
        subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], stderr=subprocess.DEVNULL)

    def remount(self, size):
        return subprocess.run(["mount", "-i", "-t", "tmpfs", "-o", "remount," + self.disk(size), "f", "/mnt/f"],
                              stderr=subprocess.DEVNULL).returncode


def plain(tree):
    """What FAT can hold of a tree."""
    lost = {path for path, node in tree.items()
            if node.kind not in ("file", "dir") or not PLAIN.fullmatch(path)}
    return {path: node.copy(group=None) for path, node in tree.items()
            if not any(b"/".join(path.split(b"/")[:n]) in lost for n in range(1, path.count(b"/") + 2))}


def write_script(path, text):
    with open(path, "w") as out:
        out.write(text)
    os.chmod(path, 0o755)


def worded(path):
    if utf8(path):
        return {"encoding": "utf-8", "value": path.decode()}
    return {"encoding": "base64", "value": base64.b64encode(path).decode()}


def show(argument):
    if isinstance(argument, bytes):
        argument = argument.decode(errors="backslashreplace")
    return repr(argument) if re.search(r"""[ \n\t*$'"\\;#~{}\[\]]""", argument) else argument


def wipe(path):
    if os.path.lexists(path):
        subprocess.run(["chmod", "-R", "u+rwX", path], stderr=subprocess.DEVNULL)
        shutil.rmtree(path)
