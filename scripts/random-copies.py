#!/usr/bin/env python3
"""Run random copies, moves and prunings, and compare what they leave with a model.

    cargo build --locked && scripts/random-copies.py              # new cases for a minute
    scripts/random-copies.py --seconds 600 --routes local --faults kill,refuse
    scripts/random-copies.py --seed 12345 -v                      # one case again

A case is a random source and destination (hard links, symlinks, sparse files, odd names,
older and newer versions, leftovers of earlier copies), a random command with random options,
and perhaps something that goes wrong. The tester reads both sides itself and works out what
should be left without asking syq. After a failure it also runs the command again, which has to
finish the job. A command that fails and leaves nothing wrong only counts as unexplained. Everything about a case follows from its seed and the options that choose from
routes, faults and places. Only the moment at which something goes wrong can differ.

Every case runs in a sandbox: user, mount, process and network namespaces of its own, where
nothing is writable but an empty /mnt that holds the data, /tmp and /run. So it needs Linux with
unprivileged user namespaces. A sandbox can use up to about 1 GiB of memory. Some kinds of cases need more:
strace for `refuse` and `zero`, tc and ss (iproute2) for `cut`, sshd for the `real` and `signed`
routes, sshfs for --mounts, and a debug build for the UDP routes.

Routes:
  local                     on one machine
  push-tcp, pull-ssh, ...   to or from a "server" that a script in place of ssh starts here
  push-real-tcp, ...        the same through a real SSH server
  relay-tcp, relay-ssh      between two servers, through this machine
  signed-tcp, signed-ssh    between two servers directly, through a real SSH server

Faults:
  none, kill (signals to either end), refuse (system calls that fail), zero (the kernel's copy
  says that nothing is left), full (too little room), cut (connections are reset), change
  (somebody changes the source meanwhile), and any (one of the others but `change`)
"""
import argparse
import collections
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from random_copies.case import Case, wipe
from random_copies.faults import KINDS
from random_copies.processes import KEEP, processes
from tooling import ToolError, output, report_errors

ROOT = Path(__file__).resolve().parent.parent
FAKE = [f"{way}-{transport}" for way in ("push", "pull", "relay") for transport in ("tcp", "ssh")]
REAL = [f"{way}-{transport}" for way in ("push-real", "pull-real", "signed") for transport in ("tcp", "ssh")]
ROUTES = ["local", *FAKE, *REAL, "push-udp", "pull-udp"]
SSHD = """set -e
mkdir -p ~/.ssh ~/sshd; chmod 700 ~ ~/.ssh
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519; ssh-keygen -q -t ed25519 -N '' -f ~/sshd/key
cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys
cat > ~/sshd/config <<END
Port 2222
ListenAddress 127.0.0.1
HostKey $HOME/sshd/key
PidFile none
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
MaxStartups 200:30:400
MaxSessions 100
END
cat > ~/.ssh/config <<END
Host hosta hostb
  HostName 127.0.0.1
  Port 2222
  User $USER
  StrictHostKeyChecking yes
END
for name in hosta hostb '[127.0.0.1]:2222'; do
    echo "$name $(cut -d' ' -f1,2 ~/sshd/key.pub)"
done > ~/.ssh/known_hosts
/usr/sbin/sshd -f ~/sshd/config -E ~/sshd/log
"""


def start_sshd(options):
    """An SSH server that only this sandbox reaches, with a home of its own."""
    subprocess.run(["mount", "-t", "tmpfs", "home", options.account["HOME"]], check=True)
    subprocess.run([*options.as_user, "sh", "-c", SSHD], check=True, stdout=subprocess.DEVNULL,
                   env={**options.account, "PATH": "/usr/bin:/bin:/usr/sbin"})
    KEEP.update(processes())


def work(options):
    """Inside a sandbox: run cases, and print a line of JSON about each."""
    if os.getpid() != 1 or not os.path.ismount("/mnt") or not os.path.exists("/mnt/syq"):
        raise ToolError("a worker runs only in the sandbox that this script makes")
    account = pwd.getpwuid(int(Path("/proc/self/uid_map").read_text().split()[1]))
    options.account = {"HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name}
    options.as_user = ["unshare", "-U", f"--map-user={account.pw_uid}", f"--map-group={account.pw_gid}"]
    options.places = ["/mnt/t", *(f"/mnt/{n}" for n in range(len(options.places)))]
    options.fat = {place for place in options.places if filesystem(place) in ("msdos", "exfat")}
    if set(REAL) & set(options.routes):
        start_sshd(options)
    until, count = time.monotonic() + options.seconds, 0
    while count == 0 if options.seed is not None else time.monotonic() < until:
        seed = options.base + options.worker + count * options.jobs if options.seed is None else options.seed
        count += 1
        case = Case(seed, options)
        try:
            case.build()
            kind, wrong, text = case.check()
        except (Exception, subprocess.SubprocessError):
            kind, wrong, text = "tester", [], traceback.format_exc()
        record = {"seed": seed, "kind": kind, "wrong": wrong[:8], "fault": case.fault_kind,
                  "verb": case.op.verb if case.op else "?", "route": case.op.route if case.op else "?"}
        if wrong or kind in ("tester", "unexpected failure") or kind.endswith("again"):
            record.update(log=case.log, text=text[-1500:])
        print(json.dumps(record), flush=True)
        if options.shell:
            subprocess.run(["bash", "--norc"], stdin=open("/dev/tty"), stdout=sys.stderr, cwd="/mnt")
        for path in case.wipes:
            wipe(path)


def sandbox(options, number):
    """Start this script once more, as a worker in namespaces of its own."""
    disks = []
    for n, place in enumerate(options.places):
        disk = Path(tempfile.mkdtemp(prefix="syq-random-copies-", dir=place))
        options.scratch.append(disk)
        disks.append((f"/mnt/{n}", disk))
    # Nothing but the data is writable.
    setup = ["set -e", "ip link set lo up", "mount --make-rprivate /",
             "mount -o remount,bind,ro=recursive /",
             "mount -t tmpfs -o size=1200m data /mnt", "mkdir /mnt/t", "touch /mnt/syq",
             'mount --bind "$1" /mnt/syq', "shift"]
    for name, disk in disks:
        setup += [f"mkdir {name}", f"mount --bind {shlex.quote(str(disk))} {name}",
                  f"mount -o remount,bind,rw {name}"]
    setup += ["mount -t tmpfs other /run", "mount -t tmpfs other /tmp"]
    # ssh refuses the files of systemd that this one includes: root is nobody here.
    config = "/etc/ssh/ssh_config"
    setup += [f"[ ! -f {config} ] || {{ touch /run/empty; mount --bind /run/empty {config};"
              f" mount -o remount,bind,ro {config}; }}", 'exec "$@"']
    command = ["nice", "-n", "10", "unshare", "-rnmpf", "--mount-proc", "--kill-child", "bash", "-c",
               "\n".join(setup), "sandbox", str(options.binary), sys.executable, __file__,
               *sys.argv[1:], "--worker", str(number), "--base", str(options.base)]
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True)


def report(record):
    print("\n=== seed {seed}: {verb} {route}, {fault}: {kind}".format(**record))
    for wrong in record["wrong"]:
        print("  !!", wrong[:400])
    entries = [*record["log"], *([record["text"]] if record["kind"] == "tester" else [])]
    for entry in entries:
        print("   ", entry[:1500].replace("\n", "\n    "))


def choice(known):
    def parse(text):
        chosen = text.split(",")
        if unknown := set(chosen) - set(known):
            raise argparse.ArgumentTypeError(
                f"unknown: {', '.join(sorted(unknown))} (choose from {', '.join(known)})")
        return chosen
    return parse


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/syq",
                        help="default: target/debug/syq")
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--jobs", type=int, default=4, help="sandboxes at once (default: 4)")
    parser.add_argument("--routes", type=choice(ROUTES), default=["local", *FAKE], metavar="LIST",
                        help="default: local and all routes that need no more than syq")
    parser.add_argument("--faults", type=choice(KINDS), default=["none", "any", "change"], metavar="LIST",
                        help="default: none,any,change")
    parser.add_argument("--place", action="append", type=Path, dest="places", default=[], metavar="DIR",
                        help="use this directory's filesystem as well as tmpfs (repeatable)")
    parser.add_argument("--mounts", action="store_true",
                        help="most destinations are SSHFS mounts, some of which ignore case")
    parser.add_argument("--seed", type=int, help="run this one case")
    parser.add_argument("--base", type=int, help="first seed (default: from the clock)")
    parser.add_argument("--shell", action="store_true",
                        help="with --seed: open a shell in the sandbox afterwards")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    return parser.parse_args()


def main():
    options = parse_arguments()
    if options.worker is not None:
        return work(options)
    options.binary = options.binary.resolve()
    if not os.access(options.binary, os.X_OK):
        raise ToolError(f"no syq at {options.binary}; run `cargo build --locked` or pass --binary")
    if options.base is None:
        options.base = int(time.time()) % 10**7 * 10**6
    if options.seed is not None:
        options.jobs = 1
    options.places, options.scratch = [place.resolve(strict=True) for place in options.places], []
    totals, records, lock = collections.Counter(), [], threading.Lock()
    found = ROOT / f"target/random-copies/{options.base}.ndjson"
    found.parent.mkdir(parents=True, exist_ok=True)

    def follow(process):
        try:
            for line in process.stdout:
                record = json.loads(line)
                with lock:
                    totals[record["verb"], record["route"], record["kind"]] += 1
                    if "text" in record:
                        records.append(record)
                        with found.open("a") as out:
                            out.write(line)
        except (OSError, ValueError) as error:
            problems.append(error)
            process.kill()

    workers, threads, problems, broken = [], [], [], 0
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda *_: sys.exit(1))
    try:
        for number in range(options.jobs):
            workers.append(sandbox(options, number))
            threads.append(threading.Thread(target=follow, args=(workers[-1],), daemon=True))
            threads[-1].start()
        for thread in threads:
            thread.join()
        broken = sum(worker.wait() != 0 for worker in workers)
    finally:
        # A second signal must not keep this from cleaning up.
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(number, signal.SIG_IGN)
        for worker in workers:
            worker.kill()  # and with it all processes of its sandbox
            worker.wait()
        for path in options.scratch:
            subprocess.run(["chmod", "-R", "u+rwX", path], stderr=subprocess.DEVNULL)
            shutil.rmtree(path)
    for key, count in sorted(totals.items()):
        print(f"{count:6} {' '.join(key)}")
    wrong = [record for record in records if record["wrong"]]
    errors = [record for record in records if record["kind"] == "tester"]
    for record in [*wrong[:5], *errors[:2]]:
        report(record)
    if records:
        print(f"\nDetails: {found}")
    print(f"{sum(totals.values())} cases, {len(wrong)} wrong, {len(errors)} errors of the tester")
    if unexplained := len(records) - len(wrong) - len(errors):
        print(f"{unexplained} commands failed for reasons the model does not know, but left nothing wrong")
    if broken or problems:
        raise ToolError(f"{broken} sandboxes failed" + "".join(f"\n{problem}" for problem in problems))
    return bool(wrong or errors)


def filesystem(path):
    return output("stat", "-f", "-c", "%T", path).strip()


if __name__ == "__main__":
    sys.exit(report_errors(main))
