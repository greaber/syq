"""What goes wrong while a command runs. Everything follows from the case's own random numbers."""
import os
import random
import signal
import subprocess
import threading
import time

from .processes import processes
from .trees import digest

# System calls that can be made to fail, and how.
CALLS = {
    "write": "EIO ENOSPC EDQUOT EINTR",
    "pwrite64": "EIO ENOSPC EDQUOT EINTR",
    "writev": "EIO ENOSPC EPIPE EINTR",
    "pwritev": "EIO ENOSPC EINTR",
    "pwritev2": "EIO ENOSPC EINTR EOPNOTSUPP",
    "copy_file_range": "EIO ENOSPC EXDEV EINVAL EOPNOTSUPP ENOSYS EINTR EPERM",
    "sendfile": "EIO ENOSPC EINVAL EINTR",
    "ftruncate": "EIO ENOSPC EINTR EPERM",
    "fallocate": "EIO ENOSPC EOPNOTSUPP EINTR",
    "ioctl": "EIO EOPNOTSUPP EXDEV ENOSPC EINVAL",
    "renameat2": "EIO EINVAL ENOSPC EACCES EXDEV",
    "renameat": "EIO ENOSPC EACCES",
    "rename": "EIO ENOSPC EACCES",
    "linkat": "EIO EMLINK EPERM ENOSPC EXDEV",
    "unlinkat": "EIO EACCES EBUSY",
    "mkdirat": "EIO ENOSPC EACCES",
    "fchmod": "EIO EPERM",
    "fchmodat": "EIO EPERM",
    "utimensat": "EIO EPERM EACCES",
    "fsync": "EIO ENOSPC",
    "fdatasync": "EIO ENOSPC",
    "syncfs": "EIO ENOSPC",
    "sync_file_range": "EIO",
    "read": "EIO EINTR ESTALE",
    "pread64": "EIO EINTR ESTALE",
    "preadv": "EIO EINTR",
    "preadv2": "EIO EINTR EAGAIN EOPNOTSUPP",
    "readv": "EIO EINTR",
    "statx": "EIO EACCES ENOENT ESTALE ENOMEM",
    "newfstatat": "EIO EACCES ENOENT ESTALE",
    "fstat": "EIO ESTALE",
    "openat": "EIO EACCES EMFILE ENFILE ESTALE EINTR ENOMEM",
    "openat2": "EIO EACCES EMFILE ENOSYS ESTALE EAGAIN",
    "getdents64": "EIO ESTALE EACCES",
    "lseek": "EIO EINVAL",
    "readlinkat": "EIO EACCES",
    "symlinkat": "EIO ENOSPC",
    "fstatfs": "EIO",
    "statfs": "EIO",
    "flock": "EAGAIN ENOLCK",
    "fcntl": "EAGAIN ENOLCK EINVAL",
    "mknodat": "EIO EPERM ENOSPC",
    "fchown": "EPERM EIO",
    "fchownat": "EPERM EIO",
    "sendto": "ECONNRESET EPIPE",
    "recvfrom": "ECONNRESET",
    "sendmsg": "ECONNRESET ENOBUFS",
    "recvmsg": "ECONNRESET",
    "connect": "ECONNREFUSED ETIMEDOUT",
    "fadvise64": "EIO",
    "getxattr": "EIO",
    "flistxattr": "EIO",
    "fgetxattr": "EIO EOPNOTSUPP",
}


STRACE = ["strace", "-f", "--seccomp-bpf", "-qqq", "-o", "/mnt/t/strace"]


class Fault:
    """Nothing goes wrong; the base of what does. `arguments` are those of `Case.execute`."""
    active = False
    text = "undisturbed"

    def __init__(self, case):
        self.case, self.rng = case, case.rng
        self.timers = []
        self.choose()

    def choose(self):
        pass

    def after(self, delay, action):
        self.timers.append(threading.Timer(delay, action))
        self.timers[-1].start()

    def stop(self):
        """The command has ended: what has not struck yet must not hit the next one."""
        for timer in self.timers:
            timer.cancel()
            timer.join()

    def arguments(self):
        return {}

    def __str__(self):
        return self.text


def delay_of(rng):
    return rng.random() * rng.choice([.01, .03, .06, .1, .2, .5])


class Kill(Fault):
    """A signal to the command, to the other end, or to everything."""
    active = True

    def choose(self):
        self.delay, self.whom = delay_of(self.rng), self.rng.choice(["command", "command", "all", "others"])
        self.signal = self.rng.choice([signal.SIGKILL] * 2 + [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
        self.text = f"{self.signal.name} to {self.whom} after {self.delay * 1000:.1f} ms"

    def arguments(self):
        def disturb(process):
            def strike():
                everyone = processes()
                if self.whom == "command":
                    everyone = [process.pid]
                elif self.whom == "others":
                    everyone = [p for p in everyone if p != process.pid]
                for pid in everyone:
                    try:
                        os.kill(pid, self.signal)
                    except OSError:
                        pass
            self.after(self.delay, strike)
        return {"disturb": disturb}


class Refuse(Fault):
    """System calls that fail, once, from some point on, or now and then."""
    active = True

    def choose(self):
        rng, parts = self.rng, []
        for _ in range(rng.choice([1, 1, 2, 3])):
            call = rng.choice(sorted(CALLS))
            error = rng.choice(CALLS[call].split())
            at = max(1, int(rng.choice([3, 10, 40, 200]) * rng.random()) + 1)
            when = rng.choice([f"{at}", f"{at}", f"{at}+", f"{at}+{rng.choice([1, 2, 3, 7, 30])}",
                               f"{at}..{at + rng.choice([1, 3, 9])}"])
            if error in ("EINTR", "EAGAIN", "EWOULDBLOCK") and "+" in when:
                when = str(at)
            parts.append((call, error, when))
        self.parts = {call: (error, when) for call, error, when in parts}
        self.slow = rng.choice([None, None, "renameat2", "pwrite64", "copy_file_range", "statx", "unlinkat"])
        if self.slow in self.parts:
            self.slow = None
        failures = (f"{call} {error} {when}" for call, (error, when) in self.parts.items())
        self.text = "fails: " + ", ".join(failures)
        if self.slow:
            self.text += f"; {self.slow} slow"

    def arguments(self):
        prefix = [*STRACE, "-e", "trace=" + ",".join([*self.parts, *([self.slow] if self.slow else [])])]
        for call, (error, when) in self.parts.items():
            prefix += ["-e", f"inject={call}:error={error}:when={when}"]
        if self.slow:
            prefix += ["-e", f"inject={self.slow}:delay_enter=2000"]
        return {"prefix": prefix}


class Zero(Fault):
    """The kernel's copy says that nothing is left, as some filesystems do."""
    active = True

    def choose(self):
        self.call = self.rng.choice(["copy_file_range", "sendfile", "copy_file_range"])
        self.when = self.rng.choice(["1", "2", "1+", "2+", "3+2", "1+3"])
        self.text = f"{self.call} returns 0 at {self.when}"

    def arguments(self):
        return {"prefix": [*STRACE, "-e", f"trace={self.call}",
                           "-e", f"inject={self.call}:retval=0:when={self.when}"]}


class Full(Fault):
    """The destination's filesystem has too little room."""
    active = True

    def choose(self):
        self.case.make_scarce(self.rng.random() ** 2)
        self.text = f"room for {self.case.room} bytes"


class Cut(Fault):
    """Connections between the two ends are reset, once or several times."""
    active = True

    def choose(self):
        self.times = [delay_of(self.rng) for _ in range(self.rng.choice([1, 1, 2, 5]))]
        self.latency = self.rng.choice([0, 0, 1, 5, 20])
        times = ", ".join(f"{time * 1000:.1f}" for time in self.times)
        self.text = f"connections cut after {times} ms, {self.latency} ms away"

    def arguments(self):
        subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], stderr=subprocess.DEVNULL)
        if self.latency:
            subprocess.run(["tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", f"{self.latency}ms"],
                           check=True)

        def cut():
            subprocess.run(["ss", "-K", "-t", "state", "established"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)

        def disturb(process):
            for delay in self.times:
                self.after(delay, cut)
        return {"disturb": disturb}


class Change(Fault):
    """Somebody works in the source meanwhile: replaces, rewrites, extends, cuts, removes and adds files."""
    active = True

    def choose(self):
        rng = self.rng
        self.seed, self.edits = rng.randrange(1 << 40), rng.choice([1, 3, 10, 40])
        self.gap = rng.choice([0, 0, .0005, .002, .01])
        self.first = delay_of(rng) / 3
        self.versions, self.landed = {}, {}  # path -> all contents it had, and the last ones
        self.touched, self.removed = set(), set()  # files written to where they are, and files that went
        self.text = (f"{self.edits} changes of the source from {self.first * 1000:.1f} ms on, "
                     f"{self.gap * 1000} ms apart")

    def arguments(self):
        rng, root = random.Random(self.seed), self.case.src
        src = self.case.before[0]
        files = [root + b"/" + path for path, seen in src.items() if seen.kind == "file" and seen.nlink == 1]
        directories = [root] + [root + b"/" + path for path, seen in src.items() if seen.kind == "dir"]

        def note(path, data):
            self.versions.setdefault(path[len(root) + 1:], []).append(digest(data))

        def edit(n):
            what = rng.choice(["replace", "replace", "rewrite", "extend", "cut", "remove", "add", "same size"])
            path = rng.choice(files) if files else None
            data = rng.randbytes(rng.choice([0, 5, 5000, 70000, 1 << 20, 3 << 20]))
            if what == "add" or path is None:
                path = rng.choice(directories) + b"/added%d" % n
                files.append(path)
                what = "replace"
            if what == "replace":
                note(path, data)
                new = root + b"/../new"
                with open(new, "wb") as out:
                    out.write(data)
                os.replace(new, path)
                self.landed[path[len(root) + 1:]] = digest(data)
                self.removed.discard(path[len(root) + 1:])
            elif what == "remove":
                os.unlink(path)
                self.removed.add(path[len(root) + 1:])
            else:
                self.touched.add(path[len(root) + 1:])
                with open(path, "r+b") as out:
                    size = os.fstat(out.fileno()).st_size
                    if what == "rewrite":
                        out.write(data)
                        out.truncate(len(data))
                    elif what == "same size":
                        out.write(rng.randbytes(size))
                    elif what == "extend":
                        out.seek(size)
                        out.write(data[:70000])
                    else:
                        out.truncate(rng.randrange(size + 1))

        def work():
            time.sleep(self.first)
            for n in range(self.edits):
                try:
                    edit(n)
                except OSError:
                    pass
                time.sleep(self.gap)

        def disturb(process):
            self.worker = threading.Thread(target=work)
            self.worker.start()
        return {"disturb": disturb}

    def stop(self):
        self.worker.join()  # all changes are made, some perhaps after the command


def any_fault(case):
    kinds = [Kill, Refuse, Refuse, Zero]
    if case.scarce:
        kinds.append(Full)
    if "tcp" in case.op.route:
        kinds.append(Cut)
    return case.rng.choice(kinds)(case)


KINDS = {"none": Fault, "kill": Kill, "refuse": Refuse, "zero": Zero, "full": Full, "cut": Cut,
         "change": Change, "any": any_fault}
