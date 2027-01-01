#!/usr/bin/env python3
"""Check the Linux SSH lab against fixed observations from real copies.

Run on a quiet machine with /dev/shm space for two copies of a GiB.
Pass a directory containing the Linux x86-64 Nix release builds, named
by the first 12 characters of each commit. To prepare it from a full clone:

  mkdir -p target/reference
  for rev in $(scripts/check-network-replay.py --revisions); do
    out=$(nix build --no-link --print-out-paths "git+file://$PWD?rev=$rev#release") || exit
    ln -s "$out/bin/syq" "target/reference/$(echo "$rev" | cut -c1-12)"
  done
  scripts/check-network-replay.py target/reference

Give case names after the directory to select a subset, for example
names tcp-auto tcp-four. Give the same names directly after --revisions
to list just their builds. Use nft and a kernel with pidfd support. The
runner creates a fresh network for each sequence and tests the final
command. It compares medians over four rounds in alternating order.

Each route and login must match in every round. A route counts when it
carries over 5% of IP bytes in the data direction, including headers.
Allow 15% or 20 ms, whichever is larger, for distant copies, 20% or
10 ms for the short nearby command and 5% for gigabit times and bulk
UDP bytes. Check differences too, within 0.4 round trips for startup
and five percentage points for bulk copies.

This is a manual accuracy check against historical builds. A MISS
returns failure and marks a comparison the lab cannot support on this
machine. In particular, blocked probes, small differences in login time,
nearby startup, and UDP traffic under load can miss. Even gigabit rates
can be CPU-limited. See scripts/ssh_network.py for limits. Do not use
these observations as current syq benchmarks.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import random
import select
import signal
from statistics import median
import subprocess
import sys
import tempfile
import time

NETWORK = Path(__file__).with_name("test_network.py")
MIB = 1 << 20
DEFAULT = "c1a3f67a8c57094d31f3922abf93b95f4fa17ad1"
B1644 = "c82c871620410f70394f80009866d24336bf6b72"
A1326 = "d6d92641032644bb1a7f81eeb0721efcb0745fb8"
B1326 = "c64ccf460872c8ba9970fbce9545bac9811c67ae"
A1659 = "6971437a35cd6f3660715f8fddc4f3b78caa1aa3"
B1662 = "d36501f7125582be3f09e64461a01c32b551805c"
GIGABIT = "a17387ec0a298fb47355f053498a189a479e4461"
B1654 = "f7af31993880f5b5cea18e2f64a5410057278928"
B1641 = "7dc2cb4d7501fa14af1b558fc44facd7e59c5127"
B1680 = "f7f13078f8b92e84157eb0ecacf776be84423463"


@dataclass(frozen=True)
class Case:
    revision: str
    ms: float
    transport: str
    size: int
    count: int = 1
    form: str = "named"
    download: bool = False
    prior: int = 0
    primer: bool = False
    gap: float = 0.3
    block: str = ""
    options: tuple = ()
    udp_mib: float = 0


FOUR = ("--performance-tuning", "workers=4")
# Real medians from four matched rounds on a 106 ms route, or six
# rounds from a cloud VM to a physical gigabit port (0.58 ms).
CASES = {
    "login-before": Case(A1326, 2498, "tcp", 4096, 64, "tree"),
    "login-after": Case(B1326, 2202, "tcp", 4096, 64, "tree"),
    "names": Case(B1644, 242, "ssh+udp", 900, 12, download=True, primer=True, gap=1.05),
    "blocked-before": Case(A1659, 346, "ssh", 900000, prior=1, block="udp"),
    "blocked-after": Case(B1662, 247, "ssh", 900000, prior=1, block="udp"),
    "udp-auto": Case(DEFAULT, 3596, "udp", 256 * MIB, udp_mib=323),
    "udp-four": Case(DEFAULT, 3108, "udp", 256 * MIB, options=FOUR, udp_mib=267),
    "tcp-auto": Case(GIGABIT, 9216, "tcp", 1024 * MIB, form="rsync", primer=True),
    "tcp-four": Case(GIGABIT, 9196, "tcp", 1024 * MIB, form="rsync", primer=True, options=FOUR),
    # Kept out of calibration. The nearby 20 kB row used 12 rounds.
    "blocked-download": Case(B1662, 239, "ssh", 900000, download=True, prior=2, block="udp"),
    "fallback": Case(DEFAULT, 1484, "tcp", 9000000, prior=1, block="udp"),
    "ssh-only": Case(B1654, 452, "ssh", 20000, 64, "rsync", download=True, prior=1, gap=.6,
                     block="direct"),
    "unchanged": Case(B1641, 128, "ssh", 4096, 256, "rsync", prior=1, gap=.8, options=("--delete",)),
    "download": Case(DEFAULT, 248, "udp", 900000, download=True, prior=2),
    "near": Case(B1680, 33, "ssh", 20000, prior=3, gap=.08),
    "bulk-download": Case(DEFAULT, 2354, "udp", 100 * MIB, download=True, udp_mib=102.72),
    "tcp-cap": Case(GIGABIT, 9188, "tcp", 1024 * MIB, form="rsync", primer=True,
                    options=("--resource-limits", "workers=4")),
    # Further checks set aside for the final endpoint configuration.
    "tiny-upload": Case(DEFAULT, 1287, "ssh+udp", 4096),
    "four-files": Case(DEFAULT, 315, "udp", 900000, 4, download=True, prior=1),
    "bulk-upload": Case(DEFAULT, 2683, "udp", 100 * MIB, udp_mib=102.68),
    "ssh-folder": Case(DEFAULT, 2177, "ssh", 20000, 64, "rsync", block="direct"),
    "repeat-bulk": Case(DEFAULT, 900, "udp", 100 * MIB, download=True, prior=2, udp_mib=102.71),
}

RESERVED = {"blocked-download", "fallback", "ssh-only", "unchanged", "download",
            "near", "bulk-download", "tcp-cap", "tiny-upload", "four-files", "bulk-upload",
            "ssh-folder", "repeat-bulk"}


def counters():
    records = json.loads(subprocess.check_output(["nft", "-j", "list", "table", "inet", "copies"]))
    result = {}
    for item in records["nftables"]:
        if "rule" in item:
            rule = item["rule"]
            counter = next(expr["counter"] for expr in rule["expr"] if "counter" in expr)
            result[rule["comment"]] = counter["bytes"]
    return result


def monitor(download):
    # Count at the client, including IP headers, just like the real runs.
    hook, port = ("input", "sport") if download else ("output", "dport")
    rules = f"""create table inet copies
add chain inet copies login {{ type filter hook output priority -10; }}
add rule inet copies login tcp dport 2222 tcp flags & (syn | ack) == syn counter comment "login"
add chain inet copies data {{ type filter hook {hook} priority 0; }}
add rule inet copies data tcp {port} 2222 counter comment "ssh"
add rule inet copies data tcp {port} 47600-47699 counter comment "tcp"
add rule inet copies data udp {port} 47600-47699 counter comment "udp"
"""
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def fixture(root, size, count):
    root.mkdir()
    random_bytes = random.Random(74183 + count * 47 + size).randbytes
    for i in range(count):
        path = root / f"f{i:05}"
        with path.open("wb") as stream:
            for start in range(0, size, MIB):
                stream.write(random_bytes(min(MIB, size - start)))
        os.utime(path, (1700000000, 1700000000))


def manifest(root):
    result = {}
    for path in root.iterdir():
        with path.open("rb") as stream:
            result[path.name] = (path.stat().st_mtime_ns, hashlib.file_digest(stream, "sha256").digest())
    return result


def copy(binary, case, src, dst):
    if case.form == "rsync":
        paths = [f"far:{src}/", f"{dst}/"] if case.download else [f"{src}/", f"far:{dst}/"]
        args = ["rsync", "-a", "--no-progress", "--rsync-path", binary, *case.options, *paths]
    else:
        files = ["--srcs-in", src] if case.form == "tree" else sorted(src.iterdir())
        args = ["cp", "--no-progress", "--syq-path", binary, *case.options, *files,
                "--from" if case.download else "--to", "far", "--into", dst]
    start = time.monotonic()
    # wait(timeout=...) can sleep for 50 ms between polls, longer than
    # a whole nearby copy. Block on the process descriptor instead.
    with subprocess.Popen([binary, *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as child:
        try:
            with os.fdopen(os.pidfd_open(child.pid), "rb", buffering=0) as done:
                if not select.select([done], [], [], 90)[0]:
                    sys.exit("copy timed out")
            if child.wait():
                sys.exit("copy failed")
            return time.monotonic() - start
        finally:
            child.kill()


def sample(binary, case, root):
    if Path.home() != Path("/run/home") or os.getuid() == 0:
        sys.exit("run through test_network.py --ssh")
    # Only ever target our own fresh directory, including for --delete.
    root = root / "sequence"
    root.mkdir(mode=0o700)
    # The reference commands used no site-specific options or credentials.
    for variable in list(os.environ):
        if variable.startswith("SYQ_"):
            del os.environ[variable]
    os.environ["SYQ_NO_UPDATE_CHECK"] = "1"
    monitor(case.download)
    source = root / "source"
    fixture(source, case.size, case.count)
    expected = manifest(source)
    next_copy = 0.0
    if case.primer:
        fixture(root / "primer", 77, 1)
        (root / "primed").mkdir()
        copy(binary, Case(case.revision, 0, "", 77, form=case.form, download=case.download,
                          options=case.options), root / "primer", root / "primed")
        next_copy = time.monotonic() + case.gap
        if manifest(root / "primer") != manifest(root / "primed"):
            sys.exit("bad primer")
    for index in range(case.prior + 1):
        dest = root / ("existing" if "--delete" in case.options else f"copy{index}")
        dest.mkdir(exist_ok=True)
        if next_copy:
            time.sleep(max(0, next_copy - time.monotonic()))
        before = counters()
        elapsed = copy(binary, case, source, dest)
        next_copy = time.monotonic() + case.gap
        traffic = {k: v - before[k] for k, v in counters().items()}
        if manifest(dest) != expected:
            sys.exit("bad copy")

    total = sum(traffic[k] for k in ("ssh", "tcp", "udp"))
    path = "+".join(k for k in ("ssh", "tcp", "udp") if traffic[k] > .05 * total)
    print(json.dumps(dict(ms=1000 * elapsed, udp=traffic["udp"] / MIB, transport=path,
                          login=bool(traffic["login"]))))


def trial(directory, name):
    case = CASES[name]
    # Ping RTT. For each direction use the median of the four highest
    # 2 s transmit rates, one peak per real 1 GiB transfer. These are
    # achieved rates, not measurements of the underlying link capacity.
    profile = ["--rtt", "106", "--up-mbit", "4352", "--down-mbit", "4796"]
    if case.revision == GIGABIT:
        profile = ["--rtt", ".58", "--up-mbit", "1000", "--down-mbit", "1000"]
    if name == "near":
        profile = ["--rtt", ".445"]
    if case.block:
        profile.extend(["--block", case.block])
    binary = directory / case.revision[:12]
    with tempfile.TemporaryDirectory(dir="/dev/shm") as root:
        cmd = [sys.executable, NETWORK, "--ssh", "--net-admin", *profile, sys.executable,
               __file__, "--sample", binary, name, root]
        return json.loads(subprocess.check_output(cmd, timeout=180))


def compare(results):
    times = {}
    misses = []
    for name, rows in results.items():
        case = CASES[name]
        ms = times[name] = median(r["ms"] for r in rows)
        margin = max(20, .15 * case.ms)
        if case.revision == GIGABIT:
            margin = .05 * case.ms
        if name == "near":
            margin = max(10, .20 * case.ms)
        udp = median(r["udp"] for r in rows)
        login = not (case.primer or case.prior)
        routes = sorted({r["transport"] for r in rows})
        ok = (abs(ms - case.ms) <= margin and routes == [case.transport]
              and all(r["login"] == login for r in rows)
              and (not case.udp_mib or abs(udp / case.udp_mib - 1) <= .05))
        group = "reserved" if name in RESERVED else "setup"
        print(f"{'ok' if ok else 'MISS':4} {name:18} {group:8} real {case.ms:4} ms  replay {ms:6.1f} ms  "
              f"UDP {udp:6.2f} MiB  {','.join(routes)}  logins {sum(r['login'] for r in rows)}/{len(rows)}")
        if not ok:
            misses.append(name)
    for group in ("login", "blocked", "udp", "tcp"):
        small = group in ("login", "blocked")
        a, b = [f"{group}-{suffix}" for suffix in (("before", "after") if small else ("auto", "four"))]
        if a not in times or b not in times:
            continue
        if small:
            observed = times[a] - times[b]
            reference = CASES[a].ms - CASES[b].ms
        else:
            observed = 100 * (times[a] / times[b] - 1)
            reference = 100 * (CASES[a].ms / CASES[b].ms - 1)
        ok = abs(observed - reference) <= (.4 * 106 if small else 5)
        print(f"{'ok' if ok else 'MISS':4} {group:18} real {reference:.1f}  replay {observed:.1f}"
              f" {'ms saved' if small else '% extra'}")
        if not ok:
            misses.append(group)
    return misses


def main():
    if sys.argv[1:2] == ["--sample"]:
        sample(Path(sys.argv[2]), CASES[sys.argv[3]], Path(sys.argv[4]))
        return
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--revisions", action="store_true")
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    if args.revisions and args.directory is not None:
        args.cases.insert(0, str(args.directory))
    names = list(dict.fromkeys(args.cases or CASES))
    if set(names) - CASES.keys():
        parser.error("choose from " + ", ".join(CASES))
    commits = sorted({CASES[n].revision for n in names})
    if args.revisions:
        print(*commits, sep="\n")
        return
    if not args.directory:
        parser.error("give the reference directory")
    directory = args.directory.absolute()
    for commit in commits:
        binary = directory / commit[:12]
        if commit[:12] not in subprocess.check_output([binary, "--version"], text=True):
            parser.error(f"{binary} must be built from {commit}")

    # Unwind check_output and TemporaryDirectory when a job runner
    # terminates this process alone. A large trial uses 2 GiB of RAM disk.
    def interrupted(signum, _frame):
        sys.exit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    results = {name: [] for name in names}
    for i in range(4):
        for name in names if i % 2 == 0 else reversed(names):
            row = trial(directory, name)
            print(name, i + 1, row, flush=True)
            results[name].append(row)
    if compare(results):
        sys.exit("Some observations did not reproduce. See MISS rows above.")


if __name__ == "__main__":
    main()
