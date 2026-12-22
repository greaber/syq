"""Linux calibration for evaluate-tuner.py, using disposable local replacements.

strace holds each process at exit_group long enough to read its CPU counters
and kernel high water mark. Time to exit_group excludes this pause. Wall time includes it.
Tracing and --stats have a cost even without injected delay. All variants
of a case use the same instrumentation.
"""
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from tooling import ToolError, sha256_file


def require(condition, message):
    if not condition:
        raise ToolError(message)


def manifest(directory):
    """Include the exact set of names, contents, type and modification times."""
    digest = hashlib.sha256()
    for path in sorted(directory.iterdir()):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode), f"unexpected entry {path.name}")
        digest.update(json.dumps([path.name, info.st_size, info.st_mtime_ns,
                                  sha256_file(path)]).encode())
    return digest.hexdigest()


def fixture(root, spec, seed):
    sizes = spec["sizes"]
    total = sum(sizes[i % len(sizes)] for i in range(spec["files"]))
    require(shutil.disk_usage(root).free > 3 * total + (128 << 20),
            "insufficient space for disposable copy")
    src, dst = root / "src", root / "dst"
    src.mkdir()
    dst.mkdir()
    rng = random.Random(seed)
    for i in range(spec["files"]):
        data = rng.randbytes(sizes[i % len(sizes)])
        name = f"f{i:06}"
        for directory, contents, modified in (
                (src, data, 1700000100),
                (dst, bytes([data[0] ^ 1]) + data[1:], 1700000000)):
            path = directory / name
            path.write_bytes(contents)
            os.utime(path, (modified, modified))
    expected, initial = manifest(src), manifest(dst)
    require(expected != initial, "fixture did not change")
    return expected, initial, total


def evict_source(directory):
    """Drop only our source data pages. Metadata and device caches stay warm."""
    import ctypes

    mincore = ctypes.CDLL(None, use_errno=True).mincore
    mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    for path in directory.iterdir():
        with path.open("rb") as stream:
            fd = stream.fileno()
            os.fdatasync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    # fadvise is only a hint. Check the entire fixture again immediately
    # before the run. Mapping a file does not itself fault its pages in.
    for path in directory.iterdir():
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_COPY) as data:
            pages = (len(data) + mmap.PAGESIZE - 1) // mmap.PAGESIZE
            residency = (ctypes.c_ubyte * pages)()
            address = ctypes.addressof(ctypes.c_char.from_buffer(data))
            if mincore(address, len(data), residency):
                raise OSError(ctypes.get_errno(), "mincore failed")
            require(not any(v & 1 for v in residency),
                    f"{path.name} still cached, use a disk-backed scratch directory")


def cpu_times(line, hz):
    # The comm field can itself contain spaces and closing parentheses.
    fields = line.rsplit(b")", 1)[1].split()
    return dict(user_ns=int(fields[11]) * 10**9 // hz,
                system_ns=int(fields[12]) * 10**9 // hz)


def exit_snapshot(pid, pgid, binary):
    proc = Path("/proc") / str(pid)
    require(os.getpgid(pid) == pgid and (proc / "exe").samefile(binary),
            "unexpected exiting process")
    args = (proc / "cmdline").read_bytes().split(b"\0")
    role = "coordinator" if b"--results-fd" in args else "receiver"
    fields = dict(re.findall(r"^(VmHWM|VmRSS):\s+(\d+) kB$", (proc / "status").read_text(), re.M))
    require(len(fields) == 2, f"missing live RSS for {role}")
    cpu = cpu_times((proc / "stat").read_bytes(), os.sysconf("SC_CLK_TCK"))
    return role, dict(peak_bytes=1024 * max(map(int, fields.values())), **cpu)


def monitor(command, env, root, binary, timeout):
    """Read each VmHWM before teardown. Never substitute sampled or wait4 RSS."""
    trace = root / "trace"
    trace.touch()
    snapshots = {}
    with (root / "records").open("xb") as records, (root / "log").open("xb") as log, \
            trace.open("rb") as stream:
        start = time.monotonic_ns()
        epoch_us = time.time_ns() // 1000
        deadline = start + timeout * 10**9
        proc = subprocess.Popen(command, env=env, cwd=root, stdout=records, stderr=log,
                                stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            tail = b""
            seen = set()
            while proc.poll() is None:
                if time.monotonic_ns() > deadline:
                    raise ToolError(f"copy exceeded {timeout} seconds")
                chunk = tail + stream.read()
                # The last exit_group line may not have a newline until
                # after the pause. Inspect that partial line immediately.
                tail = chunk.rpartition(b"\n")[2]
                for pid, sec, usec in re.findall(
                        rb"^(\d+)\s+(\d+)\.(\d{6}) exit_group\(0\b", chunk, re.M):
                    if pid in seen:
                        continue
                    seen.add(pid)
                    role, snapshot = exit_snapshot(int(pid), proc.pid, binary)
                    require(role not in snapshots, f"unexpected second {role}")
                    snapshot["exit_us"] = int(sec) * 10**6 + int(usec) - epoch_us
                    snapshots[role] = snapshot
                time.sleep(0.002)
            wall_us = (time.monotonic_ns() - start) // 1000
            require(proc.returncode == 0,
                    f"copy/tracer exited {proc.returncode}: {(root / 'log').read_text()[-500:]}")
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
    require(set(snapshots) == {"coordinator", "receiver"}, "missed exit measurement")
    return snapshots, epoch_us, wall_us


def trace_calls(lines):
    """Reassemble interleaved syscall records, keeping the entry timestamp."""
    pending = {}
    for line in lines:
        match = re.match(r"^(\d+)\s+(\d+)\.(\d{6}) (.*)$", line)
        if not match:
            continue
        tid, sec, usec, call = match.groups()
        at = int(sec) * 10**6 + int(usec)
        # A thread can disappear during exit_group. strace may then emit
        # an unfinished "???(" with no return. Only the explicitly traced
        # file calls are timed, and we check each one's exact count below.
        if call.startswith(("exit_group(", "<... exit_group ", "???(", "<... ??? ")):
            continue
        if call.endswith("<unfinished ...>"):
            require(tid not in pending, "overlapping syscall for the same thread")
            pending[tid] = (at, call.removesuffix("<unfinished ...>").rstrip())
            continue
        if call.startswith("<... "):
            require(tid in pending and " resumed>" in call, "unmatched syscall continuation")
            at, first = pending.pop(tid)
            require(call.startswith(f"<... {first.split('(')[0]} resumed>"),
                    "mismatched syscall continuation")
            call = first + call.split(" resumed>", 1)[1]
        yield at, call
    require(not pending, "incomplete syscall trace")


def publications(lines, spec, epoch_us):
    times = {}
    reads = stamps = 0
    for at, call in trace_calls(lines):
        if call.startswith("pread64("):
            # Dynamic loaders and SQLite can also call pread64. Even one
            # unintended delay can dominate startup on these short copies.
            require(re.search(r",\s*4096, 0\)\s+= 4096 \(DELAYED\)", call),
                    "unmatched delayed read (use the static build without history)")
            reads += 1
        if call.startswith("utimensat("):
            require(re.search(r"^utimensat\(\d+, NULL, .*?, 0\)\s+= 0 \(DELAYED\)", call),
                    "unmatched timestamp delay")
            stamps += 1
        if call.startswith("renameat("):
            match = re.search(r'"f(\d{6})"\)\s+= 0 (\(DELAYED\) )?<([\d.]+)>$', call)
            require(match and bool(match[2]) == bool(spec.get("write_us")),
                    "unexpected publication or delay")
            index = int(match[1])
            require(index not in times and index < spec["files"], "wrong publication")
            times[index] = at - epoch_us + round(float(match[3]) * 10**6)
    require(reads == (spec["files"] if spec.get("read_us") else 0), "wrong read count")
    require(stamps == (spec["files"] if spec.get("stamp_us") else 0), "wrong timestamp count")
    require(len(times) == spec["files"], "missing final renames")
    return sorted(times.values())


def measurements(root, files, total):
    progress = None
    with (root / "records").open() as records:
        run = json.loads(records.readline())
        require(run["type"] == "run" and [ep["kind"] for ep in run["endpoints"]] == ["local", "local"],
                "expected a local copy")
        result = None
        for line in records:
            result = json.loads(line)
            if result["type"] == "progress":
                progress = result
    require(result and result["type"] == "result" and result["status"] == "success"
            and result["files_transferred"] == files and result["bytes_transferred"] == total
            and result["errors"] == 0, "missing or incomplete copy result")
    require(progress and progress["files_done"] == files, "incomplete progress")
    activity = progress["activity"]
    require(sorted(p["local"] for p in activity["processes"]) == [False, True],
            "expected two syq processes")
    return run["syq_version"], result["timings"], activity["workers"]["observed"]


def history_summary(binary, root, env, index):
    exported = subprocess.run([binary, "tuning-cache", "export"], env=env, cwd=root,
                              text=True, capture_output=True, check=True, timeout=10)
    records = [json.loads(line) for line in exported.stdout.splitlines()]
    runs = [r["run"] for r in records if r["type"] == "transfer"]
    require(len(runs) == index and runs[-1]["status"] == "success"
            and not runs[-1]["lost_events"], "incomplete tuning history")
    events = [r["event"] for r in records if r["type"] == "event" and r["run"] == runs[-1]["id"]]
    start = next((e["data"] for e in events if e["kind"] == "starting_count"), None)
    path = [(e["elapsed_us"], e["data"]["active"]) for e in events
            if e["kind"] in ("workers_start", "transition")]
    require(start and path, "missing worker history")
    return dict(learned=start["workers"] if start["hint"] else None, path=path,
                eligible=runs[-1]["recommendation_eligible"])


def copy(binary, spec, seed, fixed, limit, scratch, timeout, history=None, index=1, cold=False):
    """One local copy. Always reconstruct the same changed destination."""
    # The local broker needs room for a Unix socket suffix even when the
    # fixture lives under a deeply nested results or worktree directory.
    with tempfile.TemporaryDirectory(prefix="tuner-", dir=scratch) as directory, \
            tempfile.TemporaryDirectory(prefix="tuner-", dir="/tmp") as runtime:
        root = Path(directory).resolve()
        expected, initial, total = fixture(root, spec, seed)
        env = dict(PATH=os.defpath, HOME=str(root), TMPDIR=runtime, LC_ALL="C",
                   SYQ_NO_UPDATE_CHECK="1", SYQ_TUNING_HISTORY=str(history or ""))
        trace = "renameat,exit_group"
        inject = []
        if delay := spec.get("read_us"):
            require(history is None and spec["sizes"] == [4096], "invalid delayed read case")
            trace += ",pread64"
            inject.extend(["-e", f"inject=pread64:delay_exit={delay}us"])
        if delay := spec.get("write_us"):
            inject.extend(["-e", f"inject=renameat:delay_enter={delay}us"])
        if delay := spec.get("stamp_us"):
            trace += ",utimensat"
            inject.extend(["-e", f"inject=utimensat:delay_exit={delay}us"])
        setting = (["--performance-tuning", f"workers={fixed}"] if fixed
                   else ["--resource-limits", f"workers={limit}"])
        command = [shutil.which("strace"), "-qq", "-f", "--kill-on-exit", "--seccomp-bpf", "-ttt", "-T",
                   "-s", "0", "-o", "trace", "-e", "trace=" + trace,
                   "-e", "inject=exit_group:delay_enter=80ms", *inject,
                   str(binary), "cp", "--srcs-in", "src", "--into", "dst", "--no-progress",
                   "--no-bootstrap", "--stats", "--results-fd", "1", *setting]
        if cold:
            evict_source(root / "src")
        processes, epoch_us, wall_us = monitor(command, env, root, binary, timeout)
        with (root / "trace").open() as stream:
            times = publications(stream, spec, epoch_us)
        n = spec["files"]
        version, timings, observed = measurements(root, n, total)
        learned = history_summary(binary, root, env, index) if history and not fixed else {}
        require(manifest(root / "src") == manifest(root / "dst") == expected,
                "source or destination verification failed")
        elapsed = processes["coordinator"]["exit_us"]
        require(0 < times[0] <= times[-1] <= elapsed <= wall_us, "inconsistent clocks")
        return dict(elapsed_us=elapsed, wall_us=wall_us, first_us=times[0],
                    p25_us=times[n // 4 - 1], p75_us=times[3 * n // 4 - 1],
                    last_us=times[-1], timings_ms=timings, observed_workers=observed,
                    processes=processes, initial=initial, verified=expected, bytes=total,
                    version=version, **learned)
