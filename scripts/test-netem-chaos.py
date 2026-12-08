#!/usr/bin/env python3
"""Exercise syq's TCP data path in a private Linux network namespace.

Run manually with --bin /path/to/syq --scenario all. Requires unprivileged user
namespaces, util-linux unshare, ip and tc netem. Older tc versions use unseeded impairments.
The SSH-shaped local launcher starts the receiver without keys or an sshd.
Loopback byte counters show that the random file actually crossed TCP.
"""
import argparse
import contextlib
import json
import math
import os
from pathlib import Path
import random
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from tooling import ToolError, report_errors, sha256_file

PROFILES = {
    "clean": "",
    "wan-loss": "delay 20ms 5ms distribution normal loss 0.5%",
    "reorder": "delay 15ms 5ms reorder 10% 50%",
    # TCP checksum validation drops corrupted loopback packets before payload delivery.
    "corrupt-dup": "delay 10ms duplicate 2% corrupt 0.1%",
    "rate-cap": "delay 25ms rate 40mbit",
    "blackout": "delay 25ms rate 40mbit",
    "kill-retry": "delay 25ms rate 40mbit",
}
MEDIUM = 8 << 20


def fixture(root, seed):
    nested = root / "nested"
    nested.mkdir(parents=True)
    (nested / "empty").touch()
    (nested / "medium").write_bytes(random.Random(seed).randbytes(MEDIUM))
    with (root / "sparse").open("wb") as stream:
        stream.seek(2 << 20)
        stream.write(b"end")


def manifest(root):
    entries = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ToolError(f"unexpected file type: {path}")
        entries[str(path.relative_to(root))] = None if path.is_dir() else sha256_file(path)
    return entries


def verify(expected, destination):
    actual = manifest(destination)
    for name in sorted(expected.keys() | actual.keys()):
        if name not in actual or name not in expected or expected[name] != actual[name]:
            raise ToolError(f"destination differs at {name}")


def loopback_bytes():
    for line in Path("/proc/net/dev").read_text().splitlines():
        device, _, counters = line.partition(":")
        if device.strip() == "lo":
            return int(counters.split()[8])  # transmit bytes
    raise ToolError("no loopback counters")


def kill_group(process):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def attempt(command, env, log, interrupt, deadline, blackout=None):
    initial = loopback_bytes()
    start = time.monotonic()
    blackout_drops = None
    interrupted = False
    timed_out = False
    peak = None
    with log.open("wb") as output:
        process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            while True:
                pid, status, usage = os.wait4(process.pid, os.WNOHANG)
                if pid:
                    process.returncode = os.waitstatus_to_exitcode(status)
                    break
                with contextlib.suppress(FileNotFoundError, ProcessLookupError):
                    for line in Path(f"/proc/{process.pid}/status").read_text().splitlines():
                        if line.startswith("VmHWM:"):
                            peak = max(peak or 0, int(line.split()[1]))
                if time.monotonic() >= deadline:
                    timed_out = True
                    kill_group(process)
                elif interrupt and not interrupted and loopback_bytes() - initial >= 1 << 20:
                    kill_group(process)
                    interrupted = True
                elif blackout and blackout_drops is None and loopback_bytes() - initial >= 1 << 20:
                    blackout_drops = blackout()
                time.sleep(0.01)
        finally:
            kill_group(process)
            process.wait()
    # As namespace init, we also inherit helpers the coordinator did not reap.
    user, system = usage.ru_utime, usage.ru_stime
    max_rss = usage.ru_maxrss
    while True:
        try:
            _, _, helper = os.wait4(-process.pid, 0)
        except ChildProcessError:
            break
        max_rss = max(max_rss, helper.ru_maxrss)
        user += helper.ru_utime
        system += helper.ru_stime
    return dict(exit_status=process.returncode, elapsed_s=time.monotonic() - start,
                user_us=round(user * 1e6), sys_us=round(system * 1e6),
                coordinator_vm_hwm_kib=peak, loopback_tx_bytes=loopback_bytes() - initial,
                max_rss_kib=max_rss, blackout_drops=blackout_drops, interrupted=interrupted, timed_out=timed_out)


def configure(command):
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise ToolError(f"{shlex.join(command)}: {result.stderr.strip()}", 2)
    return result.stdout


def qdisc_stats():
    return json.loads(configure(["tc", "-j", "-s", "qdisc", "show", "dev", "lo"]))[0]


def worker(args, root):
    # The outer unshare installs this process as PID 1 and mounts a private procfs.
    if os.getpid() != 1 or os.stat("/proc/self/ns/net").st_ino == args.parent_net:
        raise ToolError("worker requires a private network and PID namespace", 2)
    configure(["ip", "link", "set", "lo", "up"])
    configure(["ip", "link", "set", "lo", "mtu", "1500"])
    configure(["ip", "link", "set", "lo", "gso_max_size", "1500", "gso_max_segs", "1"])
    qdisc = ["tc", "qdisc", "add", "dev", "lo", "root", "netem",
             *PROFILES[args.scenario].split()]
    seeded = True
    try:
        configure([*qdisc, "seed", str(args.seed)])
    except ToolError as error:
        if 'What is "seed"?' not in str(error):
            raise
        seeded = False
        configure(qdisc)
    if seeded:
        qdisc.extend(["seed", str(args.seed)])

    def blackout():
        change = ["tc", "qdisc", "change", "dev", "lo", "root", "netem"]
        before = qdisc_stats()["drops"]
        configure([*change, "loss", "100%"])
        try:
            time.sleep(1.6)
            return qdisc_stats()["drops"] - before
        finally:
            configure([*change, *qdisc[7:]])

    src, dst = root / "source", root / "dest"
    fixture(src, args.seed)
    expected = manifest(src)
    launcher = root / "rsh"
    launcher.write_text('#!/bin/sh\nexport SSH_CONNECTION="127.0.0.1 40000 127.0.0.1 22"\n'
                        'exec /bin/sh -c "$2"\n')
    launcher.chmod(0o700)
    env = dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root / "config"),
               XDG_CACHE_HOME=str(root / "cache"), XDG_STATE_HOME=str(root / "state"),
               XDG_DATA_HOME=str(root / "data"), XDG_RUNTIME_DIR=str(root), TMPDIR=str(root))
    command = [str(args.bin), "cp", "--no-progress", "--no-compress", "--rsh",
               shlex.quote(str(launcher)), "--syq-path", str(args.bin),
               "--performance-tuning", "workers=2", "--srcs-in", str(src), "--to",
               "127.0.0.1", "--into", str(dst)]
    report = dict(scenario=args.scenario, seed=args.seed, seeded=seeded, qdisc=qdisc, attempts=[])
    start = time.monotonic()
    log = root / "copy.log"
    try:
        for interrupt in ([True, False] if args.scenario == "kill-retry" else [False]):
            result = attempt(command, env, log, interrupt, start + args.timeout,
                             blackout if args.scenario == "blackout" else None)
            report["attempts"].append(result)
            if result["timed_out"]:
                raise ToolError("copy exceeded scenario timeout")
            if args.scenario == "blackout" and not result["blackout_drops"]:
                raise ToolError("no packets dropped during blackout")
            if result["exit_status"] == 0:
                verify(expected, dst)
            if interrupt:
                if not result["interrupted"] or result["exit_status"] != -signal.SIGKILL:
                    raise ToolError("did not interrupt a running transfer")
            elif result["exit_status"]:
                raise ToolError(f"copy exited {result['exit_status']}: {log.read_text(errors='replace')[-2000:]}")
        if sum(r["loopback_tx_bytes"] for r in report["attempts"]) < MEDIUM:
            raise ToolError("loopback carried less than the random file size")
        report["sha256"] = {name: digest for name, digest in expected.items() if digest}
    except ToolError as error:
        report["error"] = str(error)
    report["qdisc_stats"] = qdisc_stats()
    report["elapsed_s"] = time.monotonic() - start
    report["user_us"] = sum(a["user_us"] for a in report["attempts"])
    report["sys_us"] = sum(a["sys_us"] for a in report["attempts"])
    report["cpu_us"] = report["user_us"] + report["sys_us"]
    (root / "result.json").write_text(json.dumps(report))
    return int("error" in report)


def run_scenario(args, name):
    with tempfile.TemporaryDirectory(prefix="syq-netem-", dir=args.scratch) as directory:
        root = Path(directory).resolve()
        command = ["unshare", "-Urn", "--pid", "--fork", "--kill-child", "--mount-proc",
                   sys.executable, __file__, "--parent-net", str(os.stat("/proc/self/ns/net").st_ino),
                   "--scenario", name, "--scratch", str(root), "--bin", str(args.bin),
                   "--seed", str(args.seed), "--timeout", str(args.timeout)]
        proc = subprocess.Popen(command, start_new_session=True)
        try:
            status = proc.wait(timeout=args.timeout + 15)
        except subprocess.TimeoutExpired:
            raise ToolError(f"{name}: namespace worker timed out") from None
        finally:
            kill_group(proc)
            proc.wait()
        path = root / "result.json"
        if not path.exists():
            raise ToolError(f"{name}: namespace worker exited {status}; check unshare, ip and tc netem", 2)
        return json.loads(path.read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--scenario", choices=[*PROFILES, "all"], default="all")
    parser.add_argument("--seed", type=int, default=27, help="fixture seed and netem seed when tc supports it")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--scratch", type=Path, help="existing parent for disposable scenario directories")
    parser.add_argument("--timeout", type=float, default=120, help="seconds per scenario")
    parser.add_argument("--parent-net", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.bin = args.bin.resolve()
    if sys.platform != "linux" or any(not shutil.which(tool) for tool in ("unshare", "ip", "tc")):
        parser.error("requires Linux with unprivileged namespaces, unshare, ip and tc netem")
    if not args.bin.is_file() or not os.access(args.bin, os.X_OK):
        parser.error("--bin must be an executable file")
    if not 0 < args.seed < 2**32 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("use a nonzero unsigned 32-bit seed and a positive finite timeout")
    if args.parent_net is not None:
        return worker(args, args.scratch)
    def stop(signum, frame):
        raise SystemExit(128 + signum)

    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, stop)
    reports = []
    for name in PROFILES if args.scenario == "all" else [args.scenario]:
        report = run_scenario(args, name)
        reports.append(report)
        print(f"{name}: {report.get('error', 'verified')} ({report['elapsed_s']:.2f}s)", flush=True)
    if args.json_out:
        args.json_out.write_text(json.dumps(reports, indent=2) + "\n")
    return int(any("error" in report for report in reports))


if __name__ == "__main__":
    sys.exit(report_errors(main))
