#!/usr/bin/env python3
"""Measure startup latency, local transfer wall/CPU/peak-RSS, binary size,
and optional Linux syscall counts for a syq binary, with optional baseline
comparison and JSON budget enforcement.

Examples:
  python3 scripts/check-perf-budgets.py --bin target/debug/syq --rounds 3
  python3 scripts/check-perf-budgets.py --bin target/release/syq \\
      --baseline /path/to/old/syq --rounds 5 --json-out target/perf.json
  python3 scripts/check-perf-budgets.py --example-budget > target/budget.json
  python3 scripts/check-perf-budgets.py --bin target/release/syq \\
      --baseline /path/to/old/syq --budget target/budget.json

Peak RSS reporting follows .claude/skills/syq-benchmark/SKILL.md:
- On Linux, transfer runs poll /proc/<pid>/status for exact per-process VmHWM
  (and concurrent group VmRSS sum) across the process group (coordinator plus
  any local receiver helper). If a very short run exits before any /proc poll
  observes it, the trial falls back to ru_maxrss and labels the fallback.
- On macOS, transfer runs use /usr/bin/time -l, which reports wait4 ru_maxrss
  in bytes for the largest single waited process (subject to kernel counter
  lag; unwaited helpers are excluded).

Syscall counting uses `strace -f -c` on Linux in a separate un-timed pass so
ptrace overhead never contaminates latency or CPU numbers. On macOS or when
strace is absent, `--strace=auto` (the default) skips syscall counting with an
explicit note; `--strace=on` fails instead.
"""

import argparse
import contextlib
import ctypes
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from tooling import ToolError, report_errors, sha256_file

SCHEMA_VERSION = 1

STARTUP_CASES = ("startup_version", "startup_help", "startup_empty_cp")
TRANSFER_CASES = ("small_tree_cp", "medium_file_cp", "small_tree_noop_rerun")

BINARY_SIZE_RULE_KEYS = frozenset({"max", "max_ratio"})
STARTUP_RULE_KEYS = frozenset({
    "max_median_ms",
    "max_p90_ms",
    "max_ratio",
    "max_p90_ratio",
    "max_syscalls",
    "max_syscalls_ratio",
})
TRANSFER_RULE_KEYS = frozenset({
    "max_median_ms",
    "max_p90_ms",
    "max_ratio",
    "max_p90_ratio",
    "max_cpu_ms",
    "max_cpu_ratio",
    "max_peak_rss_bytes",
    "max_peak_rss_ratio",
    "max_syscalls",
    "max_syscalls_ratio",
})

GNU_TIME_FORMAT = json.dumps({
    "user_seconds": "%U",
    "system_seconds": "%S",
    "peak_rss_kib": "%M",
})

# PF_EXITING in /proc/<pid>/stat flags field.
PF_EXITING = 0x4

INTERRUPTED = None


def example_budget():
    return {
        "binary_size_bytes": {
            "max": 35_000_000,
            "max_ratio": 1.05,
        },
        "startup": {
            "startup_version": {
                "max_median_ms": 50.0,
                "max_p90_ms": 100.0,
                "max_ratio": 1.25,
            },
            "startup_help": {
                "max_median_ms": 50.0,
                "max_p90_ms": 100.0,
                "max_ratio": 1.25,
            },
            "startup_empty_cp": {
                "max_median_ms": 150.0,
                "max_p90_ms": 250.0,
                "max_ratio": 1.25,
            },
        },
        "transfers": {
            "small_tree_cp": {
                "max_median_ms": 2000.0,
                "max_ratio": 1.25,
                "max_cpu_ratio": 1.25,
                "max_peak_rss_bytes": 134_217_728,
                "max_peak_rss_ratio": 1.20,
                "max_syscalls_ratio": 1.15,
            },
            "medium_file_cp": {
                "max_median_ms": 2000.0,
                "max_ratio": 1.25,
                "max_cpu_ratio": 1.25,
                "max_peak_rss_bytes": 134_217_728,
                "max_peak_rss_ratio": 1.20,
            },
            "small_tree_noop_rerun": {
                "max_median_ms": 1000.0,
                "max_ratio": 1.25,
                "max_cpu_ratio": 1.25,
                "max_peak_rss_ratio": 1.20,
            },
        },
    }


def _is_positive_number(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def _is_positive_int(value):
    return type(value) is int and value > 0


def validate_budget(budget):
    """Validate a parsed budget JSON object, raising ToolError(status=2) on error."""
    if not isinstance(budget, dict):
        raise ToolError("budget file must contain a JSON object", 2)
    allowed_top = {"binary_size_bytes", "startup", "transfers"}
    unknown_top = sorted(set(budget) - allowed_top)
    if unknown_top:
        raise ToolError(f"unknown budget section(s): {', '.join(unknown_top)}", 2)

    if "binary_size_bytes" in budget:
        rules = budget["binary_size_bytes"]
        if not isinstance(rules, dict):
            raise ToolError("budget.binary_size_bytes must be an object", 2)
        unknown = sorted(set(rules) - BINARY_SIZE_RULE_KEYS)
        if unknown:
            raise ToolError(f"unknown binary_size_bytes rule(s): {', '.join(unknown)}", 2)
        if "max" in rules and not _is_positive_int(rules["max"]):
            raise ToolError("budget.binary_size_bytes.max must be a positive integer", 2)
        if "max_ratio" in rules and not _is_positive_number(rules["max_ratio"]):
            raise ToolError("budget.binary_size_bytes.max_ratio must be a positive finite number", 2)

    for section, valid_cases, valid_keys in (
        ("startup", set(STARTUP_CASES), STARTUP_RULE_KEYS),
        ("transfers", set(TRANSFER_CASES), TRANSFER_RULE_KEYS),
    ):
        if section not in budget:
            continue
        cases = budget[section]
        if not isinstance(cases, dict):
            raise ToolError(f"budget.{section} must be an object", 2)
        unknown_cases = sorted(set(cases) - valid_cases)
        if unknown_cases:
            raise ToolError(
                f"unknown budget.{section} case(s): {', '.join(unknown_cases)} "
                f"(valid: {', '.join(sorted(valid_cases))})",
                2,
            )
        for case_name, rules in cases.items():
            if not isinstance(rules, dict):
                raise ToolError(f"budget.{section}.{case_name} must be an object", 2)
            unknown = sorted(set(rules) - valid_keys)
            if unknown:
                raise ToolError(
                    f"unknown rule(s) in budget.{section}.{case_name}: {', '.join(unknown)}",
                    2,
                )
            for key, value in rules.items():
                if key in ("max_peak_rss_bytes", "max_syscalls"):
                    if not _is_positive_int(value):
                        raise ToolError(
                            f"budget.{section}.{case_name}.{key} must be a positive integer",
                            2,
                        )
                elif not _is_positive_number(value):
                    raise ToolError(
                        f"budget.{section}.{case_name}.{key} must be a positive finite number",
                        2,
                    )
    return budget


def percentile(values, fraction):
    """Linear-interpolated percentile (0.0 <= fraction <= 1.0) on a nonempty list."""
    if not values:
        raise ValueError("percentile requires at least one value")
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    index = (len(ordered) - 1) * fraction
    low = math.floor(index)
    high = math.ceil(index)
    if low == high:
        return float(ordered[low])
    return float(ordered[low] + (ordered[high] - ordered[low]) * (index - low))


def summarize_series(values):
    if not values:
        return None
    return {
        "count": len(values),
        "min": float(min(values)),
        "median": float(statistics.median(values)),
        "p90": percentile(values, 0.90),
        "max": float(max(values)),
        "samples": [float(v) for v in values],
    }


def safe_ratio(candidate, baseline):
    if candidate is None or baseline is None:
        return None
    if baseline <= 0:
        return None
    return float(candidate) / float(baseline)


def save_json_atomic(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def build_clean_env(scratch_root):
    """Isolate the measured binary from caller SYQ_* toggles and host caches."""
    home = scratch_root / "env-home"
    xdg_config = scratch_root / "env-config"
    xdg_cache = scratch_root / "env-cache"
    for directory in (home, xdg_config, xdg_cache):
        directory.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("SYQ_"):
            del env[key]
    env.update({
        "LC_ALL": "C",
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_CACHE_HOME": str(xdg_cache),
        "SYQ_TUNING_CACHE": "",
        "SYQ_TUNING_HISTORY": "",
    })
    return env


def _check_interrupted():
    if INTERRUPTED is not None:
        raise ToolError(f"interrupted by signal {INTERRUPTED}", 128 + INTERRUPTED)


def _linux_group_pids(pgid):
    """Discover processes currently in process group `pgid` via /proc task children."""
    def child_pids(pid):
        found = []
        try:
            with os.scandir(f"/proc/{pid}/task") as tasks:
                for task in tasks:
                    try:
                        with open(task.path + "/children", encoding="utf-8") as stream:
                            found.extend(map(int, stream.read().split()))
                    except (FileNotFoundError, ProcessLookupError, PermissionError):
                        pass
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass
        return found

    members = {}
    pending = [pgid] + child_pids(os.getpid())
    seen = set()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8") as stream:
                fields = stream.read().rsplit(")", 1)[1].split()
            if int(fields[2]) == pgid:
                members[pid] = fields
                pending.extend(child_pids(pid))
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError):
            pass
    return members


def _sample_linux_group(launcher_pid, exclude_launcher):
    """Read VmHWM and VmRSS from /proc/<pid>/status for each live member."""
    snapshot = []
    for pid, fields in _linux_group_pids(launcher_pid).items():
        if exclude_launcher and pid == launcher_pid:
            continue
        if fields[0] in ("Z", "X") or (int(fields[6]) & PF_EXITING):
            continue
        proc = Path("/proc") / str(pid)
        try:
            status_text = (proc / "status").read_text(encoding="utf-8", errors="replace")
            cmdline = (proc / "cmdline").read_bytes().decode("utf-8", errors="replace").split("\0")[:-1]
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        vmhwm_bytes = 0
        vmrss_bytes = 0
        for line in status_text.splitlines():
            if line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    vmhwm_bytes = int(parts[1]) * 1024
            elif line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    vmrss_bytes = int(parts[1]) * 1024
        parent_pid = int(fields[1])
        if (not exclude_launcher and pid == launcher_pid) or (exclude_launcher and parent_pid == launcher_pid):
            role = "coordinator"
        elif "--local-receiver" in cmdline:
            role = "local_receiver"
        else:
            role = "descendant"
        snapshot.append({
            "pid": pid,
            "role": role,
            "vmhwm_bytes": vmhwm_bytes,
            "vmrss_bytes": vmrss_bytes,
        })
    return snapshot


def _group_alive(pgid, system):
    if system == "Linux":
        return any(fields[0] != "Z" for fields in _linux_group_pids(pgid).values())
    completed = subprocess.run(
        ["/bin/ps", "-axo", "pgid=,stat="],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if completed.returncode != 0:
        return False
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and int(parts[0]) == pgid and not parts[1].startswith("Z"):
            return True
    return False


def _kill_and_drain_group(pgid, waiter, system, grace_seconds=10.0):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    waiter.join(grace_seconds)
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        if system == "Linux":
            _reap_adopted_linux(pgid, [])
        if not waiter.is_alive() and not _group_alive(pgid, system):
            return
        time.sleep(0.01)


@contextlib.contextmanager
def _linux_subreaper(system):
    """Adopt unwaited local helpers on Linux so exit CPU accounting is complete."""
    if system != "Linux":
        yield
        return
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        # PR_GET_CHILD_SUBREAPER = 37, PR_SET_CHILD_SUBREAPER = 36
        if libc.prctl(37, ctypes.byref(previous), 0, 0, 0) != 0 or libc.prctl(36, 1, 0, 0, 0) != 0:
            yield
            return
    except OSError:
        yield
        return
    try:
        yield
    finally:
        libc.prctl(36, previous.value, 0, 0, 0)


def _reap_adopted_linux(pgid, adopted):
    while True:
        try:
            pid, status, usage = os.wait4(-pgid, os.WNOHANG)
        except ChildProcessError:
            return True
        if pid == 0:
            return False
        adopted.append({
            "pid": pid,
            "exit_code": os.waitstatus_to_exitcode(status),
            "user_seconds": float(usage.ru_utime),
            "system_seconds": float(usage.ru_stime),
            "ru_maxrss_bytes": int(usage.ru_maxrss) * 1024,
        })


def parse_gnu_time_usage(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise ToolError("GNU /usr/bin/time produced empty usage output")
    try:
        data = json.loads(lines[-1])
        return {
            "user_seconds": float(data["user_seconds"]),
            "system_seconds": float(data["system_seconds"]),
            "ru_maxrss_bytes": int(data["peak_rss_kib"]) * 1024,
        }
    except (ValueError, KeyError, TypeError) as error:
        raise ToolError(f"cannot parse GNU /usr/bin/time output: {error}") from None


def parse_darwin_time_usage(stderr_text):
    timings = re.search(
        r"^\s*[\d.]+\s+real\s+([\d.]+)\s+user\s+([\d.]+)\s+sys\s*$",
        stderr_text,
        re.M,
    )
    if not timings:
        raise ToolError("missing macOS /usr/bin/time -l real/user/sys line")
    rss = re.search(r"^\s*(\d+)\s+maximum resident set size\s*$", stderr_text, re.M)
    if not rss:
        raise ToolError("missing macOS /usr/bin/time -l maximum resident set size line")
    return {
        "user_seconds": float(timings.group(1)),
        "system_seconds": float(timings.group(2)),
        "ru_maxrss_bytes": int(rss.group(1)),
    }


def _has_gnu_time():
    time_bin = Path("/usr/bin/time")
    if not time_bin.is_file():
        return False
    probe = subprocess.run(
        [str(time_bin), "-f", "%U", "/bin/true"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return probe.returncode == 0


def parse_strace_summary(text):
    """Parse `strace -f -c` summary table output into total calls, errors, and per-syscall counts."""
    lines = text.splitlines()
    dash_indices = [
        idx for idx, line in enumerate(lines)
        if re.match(r"^\s*-{3,}(?:\s+-{3,})+\s*$", line)
    ]
    if len(dash_indices) < 2:
        raise ToolError("unexpected strace -c output: missing table separator lines")
    header_dash = dash_indices[-2]
    footer_dash = dash_indices[-1]
    if header_dash == 0:
        raise ToolError("unexpected strace -c output: missing header line")

    header_line = lines[header_dash - 1]
    col_spans = [(m.start(), m.end()) for m in re.finditer(r"-+", lines[header_dash])]
    if len(col_spans) < 5:
        raise ToolError(f"unexpected strace -c column count ({len(col_spans)})")

    headers = []
    for pos, (start, end) in enumerate(col_spans):
        slice_end = len(header_line) if pos == len(col_spans) - 1 else end
        headers.append(header_line[start:slice_end].strip().lower())

    def _find_col(name):
        for idx, heading in enumerate(headers):
            if heading == name or heading.endswith(name):
                return idx
        return None

    calls_col = _find_col("calls")
    errors_col = _find_col("errors")
    syscall_col = _find_col("syscall")
    if calls_col is None or syscall_col is None:
        raise ToolError(f"unexpected strace -c header columns: {headers!r}")

    def _cell(line, idx):
        start, end = col_spans[idx]
        if idx == len(col_spans) - 1:
            return line[start:].strip()
        left = 0 if idx == 0 else col_spans[idx - 1][1]
        return line[left:end].strip()

    syscalls = {}
    for line in lines[header_dash + 1:footer_dash]:
        if not line.strip():
            continue
        name = _cell(line, syscall_col)
        calls_raw = _cell(line, calls_col)
        if not name or not calls_raw:
            continue
        if not calls_raw.isdigit():
            raise ToolError(f"unexpected strace -c calls value {calls_raw!r} in line: {line!r}")
        errors_val = 0
        if errors_col is not None:
            err_raw = _cell(line, errors_col)
            if err_raw:
                if not err_raw.isdigit():
                    raise ToolError(f"unexpected strace -c errors value {err_raw!r} in line: {line!r}")
                errors_val = int(err_raw)
        syscalls[name] = {"calls": int(calls_raw), "errors": errors_val}

    total_calls = None
    total_errors = 0
    for line in lines[footer_dash + 1:]:
        if not line.strip():
            continue
        label = _cell(line, syscall_col)
        if label == "total":
            calls_raw = _cell(line, calls_col)
            if not calls_raw.isdigit():
                raise ToolError(f"unexpected strace -c total calls {calls_raw!r}")
            total_calls = int(calls_raw)
            if errors_col is not None:
                err_raw = _cell(line, errors_col)
                if err_raw:
                    if not err_raw.isdigit():
                        raise ToolError(f"unexpected strace -c total errors {err_raw!r}")
                    total_errors = int(err_raw)
            break

    if total_calls is None:
        total_calls = sum(entry["calls"] for entry in syscalls.values())
        total_errors = sum(entry["errors"] for entry in syscalls.values())

    ordered = dict(sorted(syscalls.items(), key=lambda item: (-item[1]["calls"], item[0])))
    return {
        "total_calls": total_calls,
        "total_errors": total_errors,
        "by_syscall": ordered,
    }


def measure_startup_once(command, env, timeout, system):
    """Run one startup command directly (no /usr/bin/time wrapper) and return wall ms."""
    _check_interrupted()
    ended = []
    started = time.perf_counter()
    child = subprocess.Popen(
        command,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    stderr_chunks = []

    def _wait():
        _, err = child.communicate()
        ended.append(time.perf_counter())
        stderr_chunks.append(err)

    waiter = threading.Thread(target=_wait, daemon=True)
    waiter.start()
    deadline = time.monotonic() + timeout
    finished = False
    try:
        while waiter.is_alive():
            _check_interrupted()
            if time.monotonic() >= deadline:
                raise ToolError(f"startup command timed out after {timeout:.1f}s: {' '.join(command)}")
            waiter.join(0.005)
        finished = True
    finally:
        if not finished:
            _kill_and_drain_group(child.pid, waiter, system)

    if child.returncode != 0:
        err_text = (stderr_chunks[0] if stderr_chunks else b"").decode("utf-8", errors="replace").strip()
        raise ToolError(
            f"command exited {child.returncode}: {' '.join(command)}"
            + (f"\nstderr: {err_text}" if err_text else "")
        )
    return (ended[0] - started) * 1000.0


def measure_transfer_once(command, env, timeout, work_dir, system, gnu_time, sample_interval_s):
    """Measure one local transfer command for wall time, user/sys CPU, and peak RSS."""
    _check_interrupted()
    usage_path = work_dir / "time.usage"
    stderr_path = work_dir / "time.stderr"
    if usage_path.exists():
        usage_path.unlink()
    if stderr_path.exists():
        stderr_path.unlink()

    use_gnu_time = system == "Linux" and gnu_time
    use_darwin_time = system == "Darwin" and Path("/usr/bin/time").is_file()
    if use_gnu_time:
        wrapped = ["/usr/bin/time", "-f", GNU_TIME_FORMAT, "-o", str(usage_path)] + command
    elif use_darwin_time:
        wrapped = ["/usr/bin/time", "-l"] + command
    else:
        wrapped = list(command)

    processes = {}
    sampled_group_vmrss_peak = 0
    sample_count = 0
    adopted = []
    ended = []
    direct_usage = {}

    with _linux_subreaper(system), stderr_path.open("wb") as stderr_file:
        started = time.perf_counter()
        child = subprocess.Popen(
            wrapped,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
            start_new_session=True,
        )

        def _wait():
            if not use_gnu_time and not use_darwin_time:
                _, status, rusage = os.wait4(child.pid, 0)
                ended.append(time.perf_counter())
                child.returncode = os.waitstatus_to_exitcode(status)
                rss_scale = 1 if system == "Darwin" else 1024
                direct_usage.update({
                    "user_seconds": float(rusage.ru_utime),
                    "system_seconds": float(rusage.ru_stime),
                    "ru_maxrss_bytes": int(rusage.ru_maxrss) * rss_scale,
                })
            else:
                child.wait()
                ended.append(time.perf_counter())

        def _sample():
            nonlocal sampled_group_vmrss_peak, sample_count
            if system != "Linux":
                return
            snapshot = _sample_linux_group(child.pid, exclude_launcher=use_gnu_time)
            if not snapshot:
                return
            sample_count += 1
            group_rss = sum(item["vmrss_bytes"] for item in snapshot)
            if group_rss > sampled_group_vmrss_peak:
                sampled_group_vmrss_peak = group_rss
            for item in snapshot:
                pid = item["pid"]
                rec = processes.setdefault(pid, {
                    "pid": pid,
                    "role": item["role"],
                    "vmhwm_bytes": 0,
                    "vmrss_peak_bytes": 0,
                })
                if item["role"] != "descendant":
                    rec["role"] = item["role"]
                if item["vmhwm_bytes"] > rec["vmhwm_bytes"]:
                    rec["vmhwm_bytes"] = item["vmhwm_bytes"]
                if item["vmrss_bytes"] > rec["vmrss_peak_bytes"]:
                    rec["vmrss_peak_bytes"] = item["vmrss_bytes"]

        waiter = threading.Thread(target=_wait, daemon=True)
        waiter.start()
        deadline = time.monotonic() + timeout
        finished = False
        try:
            while waiter.is_alive():
                _check_interrupted()
                if time.monotonic() >= deadline:
                    raise ToolError(f"transfer command timed out after {timeout:.1f}s: {' '.join(command)}")
                _sample()
                waiter.join(sample_interval_s)
            # Allow any unwaited local helper in the process group to exit cleanly.
            while True:
                _sample()
                reaped = _reap_adopted_linux(child.pid, adopted) if system == "Linux" else True
                if reaped and not _group_alive(child.pid, system):
                    break
                _check_interrupted()
                if time.monotonic() >= deadline:
                    raise ToolError(
                        f"process group did not drain after exit ({timeout:.1f}s): {' '.join(command)}"
                    )
                time.sleep(sample_interval_s)
            finished = True
        finally:
            if not finished:
                _kill_and_drain_group(child.pid, waiter, system)

    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    if child.returncode != 0:
        raise ToolError(
            f"command exited {child.returncode}: {' '.join(command)}"
            + (f"\nstderr:\n{stderr_text.strip()}" if stderr_text.strip() else "")
        )

    if use_gnu_time:
        base_usage = parse_gnu_time_usage(usage_path.read_text(encoding="utf-8", errors="replace"))
    elif use_darwin_time:
        base_usage = parse_darwin_time_usage(stderr_text)
    else:
        base_usage = direct_usage

    user_s = base_usage["user_seconds"] + sum(item["user_seconds"] for item in adopted)
    sys_s = base_usage["system_seconds"] + sum(item["system_seconds"] for item in adopted)
    ru_maxrss_bytes = max(
        [base_usage["ru_maxrss_bytes"]] + [item["ru_maxrss_bytes"] for item in adopted]
    )

    if system == "Linux":
        vmhwm_values = [rec["vmhwm_bytes"] for rec in processes.values() if rec["vmhwm_bytes"] > 0]
        if vmhwm_values:
            peak_rss_bytes = max(vmhwm_values)
            peak_rss_source = "linux_proc_vmhwm"
        else:
            peak_rss_bytes = ru_maxrss_bytes
            peak_rss_source = "linux_ru_maxrss_fallback"
    elif system == "Darwin":
        peak_rss_bytes = ru_maxrss_bytes
        peak_rss_source = "darwin_ru_maxrss"
    else:
        peak_rss_bytes = ru_maxrss_bytes
        peak_rss_source = "posix_ru_maxrss"

    trial = {
        "wall_ms": (ended[0] - started) * 1000.0,
        "user_cpu_ms": user_s * 1000.0,
        "system_cpu_ms": sys_s * 1000.0,
        "total_cpu_ms": (user_s + sys_s) * 1000.0,
        "peak_rss_bytes": int(peak_rss_bytes),
        "peak_rss_source": peak_rss_source,
        "ru_maxrss_bytes": int(ru_maxrss_bytes),
    }
    if system == "Linux":
        trial["linux_proc_samples"] = sample_count
        trial["sampled_group_vmrss_peak_bytes"] = int(sampled_group_vmrss_peak) if sample_count else None
        trial["observed_processes"] = sorted(processes.values(), key=lambda rec: rec["pid"])
    return trial


def check_strace_availability(mode, system):
    if mode == "off":
        return None, "disabled by --strace=off"
    if system != "Linux":
        reason = f"strace is Linux-only (host: {system})"
        if mode == "on":
            raise ToolError(f"--strace=on requested, but {reason}", 2)
        return None, reason
    strace_path = shutil.which("strace")
    if strace_path is None:
        reason = "strace not found on PATH"
        if mode == "on":
            raise ToolError(f"--strace=on requested, but {reason}", 2)
        return None, reason
    return strace_path, None


def run_strace_once(strace_path, command, env, timeout, out_path, system):
    _check_interrupted()
    if out_path.exists():
        out_path.unlink()
    full_cmd = [strace_path, "-f", "-c", "-S", "calls", "-o", str(out_path), "--"] + command
    child = subprocess.Popen(
        full_cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    stderr_chunks = []

    def _wait():
        _, err = child.communicate()
        stderr_chunks.append(err)

    waiter = threading.Thread(target=_wait, daemon=True)
    waiter.start()
    deadline = time.monotonic() + timeout
    finished = False
    try:
        while waiter.is_alive():
            _check_interrupted()
            if time.monotonic() >= deadline:
                raise ToolError(f"strace command timed out after {timeout:.1f}s: {' '.join(command)}")
            waiter.join(0.02)
        finished = True
    finally:
        if not finished:
            _kill_and_drain_group(child.pid, waiter, system)

    if child.returncode != 0:
        err_text = (stderr_chunks[0] if stderr_chunks else b"").decode("utf-8", errors="replace").strip()
        raise ToolError(
            f"strace run exited {child.returncode}: {' '.join(command)}"
            + (f"\nstderr: {err_text}" if err_text else "")
        )
    if not out_path.is_file():
        raise ToolError(f"strace did not write summary file: {out_path}")
    return parse_strace_summary(out_path.read_text(encoding="utf-8", errors="replace"))


def create_fixtures(scratch_root, small_files, small_file_bytes, small_dirs, medium_bytes):
    """Create deterministic local transfer fixtures outside timed measurements."""
    empty_src = scratch_root / "empty-src"
    empty_src.mkdir()

    small_src = scratch_root / "small-src"
    small_src.mkdir()
    rng = random.Random(0x51A0_BE4C_0001)
    for d in range(small_dirs):
        (small_src / f"d{d:03d}").mkdir()
    for i in range(small_files):
        target = small_src / f"d{i % small_dirs:03d}" / f"f{i:06d}.bin"
        target.write_bytes(rng.randbytes(small_file_bytes))

    medium_src = scratch_root / "medium-src"
    medium_src.mkdir()
    medium_file = medium_src / "payload.bin"
    remaining = medium_bytes
    chunk_size = 1 << 20
    with medium_file.open("wb") as stream:
        while remaining > 0:
            block = rng.randbytes(min(remaining, chunk_size))
            stream.write(block)
            remaining -= len(block)

    return {
        "empty_src": empty_src,
        "small_src": small_src,
        "medium_src": medium_src,
        "medium_file": medium_file,
    }


def verify_tree_counts(directory, expected_files, expected_bytes, label):
    """Verify exact regular-file count, total byte length, and absence of stray temp files."""
    files = 0
    total_bytes = 0
    for root, dirs, names in os.walk(directory):
        for name in dirs + names:
            if ".syq-tmp." in name:
                raise ToolError(f"{label}: stray temporary file left behind: {Path(root) / name}")
        for name in names:
            path = Path(root) / name
            st = path.lstat()
            files += 1
            total_bytes += st.st_size
    if files != expected_files or total_bytes != expected_bytes:
        raise ToolError(
            f"{label}: destination verification failed: got {files} files / {total_bytes} bytes, "
            f"expected {expected_files} files / {expected_bytes} bytes"
        )


def resolve_binary(path_str, flag_name):
    path = Path(path_str)
    if not path.exists():
        raise ToolError(f"{flag_name} does not exist: {path}", 2)
    resolved = path.resolve()
    if not resolved.is_file():
        raise ToolError(f"{flag_name} is not a file: {resolved}", 2)
    if not os.access(resolved, os.X_OK):
        raise ToolError(f"{flag_name} is not executable: {resolved}", 2)
    return resolved


def startup_command(binary, case_name, fixtures, empty_dst):
    if case_name == "startup_version":
        return [str(binary), "--version"]
    if case_name == "startup_help":
        return [str(binary), "--help"]
    if case_name == "startup_empty_cp":
        return [
            str(binary),
            "cp",
            "--no-progress",
            "-q",
            "--srcs-in",
            str(fixtures["empty_src"]),
            "--into",
            str(empty_dst),
        ]
    raise AssertionError(f"unknown startup case: {case_name}")


def transfer_command(binary, case_name, fixtures, dst):
    if case_name in ("small_tree_cp", "small_tree_noop_rerun"):
        return [
            str(binary),
            "cp",
            "--no-progress",
            "-q",
            "--srcs-in",
            str(fixtures["small_src"]),
            "--into",
            str(dst),
        ]
    if case_name == "medium_file_cp":
        return [
            str(binary),
            "cp",
            "--no-progress",
            "-q",
            "--src",
            str(fixtures["medium_file"]),
            "--as",
            str(dst / "payload.bin"),
        ]
    raise AssertionError(f"unknown transfer case: {case_name}")


def peak_rss_platform_note(system):
    if system == "Linux":
        return (
            "Linux /proc/<pid>/status VmHWM (exact per-process high-water mark, max observed "
            "process across coordinator and local helpers; falls back to wait4 ru_maxrss if a "
            "short run exits before any /proc poll). JSON also records concurrent sampled VmRSS."
        )
    if system == "Darwin":
        return (
            "macOS ru_maxrss via /usr/bin/time -l (bytes, max single waited process; subject to "
            "kernel counter lag and excludes unwaited helpers; Linux uses /proc/<pid>/status VmHWM)."
        )
    return "POSIX wait4 ru_maxrss (fallback; max single waited process)."


def summarize_transfer_trials(trials):
    sources = sorted({t["peak_rss_source"] for t in trials})
    summary = {
        "wall_ms": summarize_series([t["wall_ms"] for t in trials]),
        "user_cpu_ms": summarize_series([t["user_cpu_ms"] for t in trials]),
        "system_cpu_ms": summarize_series([t["system_cpu_ms"] for t in trials]),
        "total_cpu_ms": summarize_series([t["total_cpu_ms"] for t in trials]),
        "peak_rss_bytes": summarize_series([t["peak_rss_bytes"] for t in trials]),
        "ru_maxrss_bytes": summarize_series([t["ru_maxrss_bytes"] for t in trials]),
        "peak_rss_sources": sources,
        "trials": trials,
    }
    group_peaks = [
        t["sampled_group_vmrss_peak_bytes"]
        for t in trials
        if t.get("sampled_group_vmrss_peak_bytes") is not None
    ]
    if group_peaks:
        summary["sampled_group_vmrss_peak_bytes"] = summarize_series(group_peaks)
    return summary


def build_comparison(candidate, baseline):
    comparison = {
        "binary_size_bytes": {
            "candidate": candidate["binary_size_bytes"],
            "baseline": baseline["binary_size_bytes"],
            "delta": candidate["binary_size_bytes"] - baseline["binary_size_bytes"],
            "ratio": safe_ratio(candidate["binary_size_bytes"], baseline["binary_size_bytes"]),
        },
        "startup": {},
        "transfers": {},
    }
    cand_sc = candidate["syscalls"].get("cases", {}) if candidate["syscalls"]["status"] == "ok" else {}
    base_sc = baseline["syscalls"].get("cases", {}) if baseline["syscalls"]["status"] == "ok" else {}

    for case in STARTUP_CASES:
        c = candidate["startup"][case]
        b = baseline["startup"][case]
        entry = {
            "median_ms_ratio": safe_ratio(c["median"], b["median"]),
            "median_ms_delta": c["median"] - b["median"],
            "p90_ms_ratio": safe_ratio(c["p90"], b["p90"]),
            "p90_ms_delta": c["p90"] - b["p90"],
        }
        if case in cand_sc and case in base_sc:
            entry["syscalls_ratio"] = safe_ratio(
                cand_sc[case]["total_calls"], base_sc[case]["total_calls"]
            )
            entry["syscalls_delta"] = cand_sc[case]["total_calls"] - base_sc[case]["total_calls"]
        comparison["startup"][case] = entry

    for case in TRANSFER_CASES:
        c = candidate["transfers"][case]
        b = baseline["transfers"][case]
        entry = {
            "wall_median_ms_ratio": safe_ratio(c["wall_ms"]["median"], b["wall_ms"]["median"]),
            "wall_median_ms_delta": c["wall_ms"]["median"] - b["wall_ms"]["median"],
            "wall_p90_ms_ratio": safe_ratio(c["wall_ms"]["p90"], b["wall_ms"]["p90"]),
            "wall_p90_ms_delta": c["wall_ms"]["p90"] - b["wall_ms"]["p90"],
            "user_cpu_median_ms_ratio": safe_ratio(
                c["user_cpu_ms"]["median"], b["user_cpu_ms"]["median"]
            ),
            "system_cpu_median_ms_ratio": safe_ratio(
                c["system_cpu_ms"]["median"], b["system_cpu_ms"]["median"]
            ),
            "total_cpu_median_ms_ratio": safe_ratio(
                c["total_cpu_ms"]["median"], b["total_cpu_ms"]["median"]
            ),
            "peak_rss_median_bytes_ratio": safe_ratio(
                c["peak_rss_bytes"]["median"], b["peak_rss_bytes"]["median"]
            ),
            "peak_rss_median_bytes_delta": (
                c["peak_rss_bytes"]["median"] - b["peak_rss_bytes"]["median"]
            ),
        }
        if case in cand_sc and case in base_sc:
            entry["syscalls_ratio"] = safe_ratio(
                cand_sc[case]["total_calls"], base_sc[case]["total_calls"]
            )
            entry["syscalls_delta"] = cand_sc[case]["total_calls"] - base_sc[case]["total_calls"]
        comparison["transfers"][case] = entry
    return comparison


def evaluate_budget(budget, candidate, baseline=None, comparison=None):
    """Evaluate budget ceilings and regression ratios against measured results."""
    checks = []
    violations = []
    skipped = []

    def _record_ceiling(name, actual, limit, unit):
        passed = actual <= limit
        entry = {
            "rule": name,
            "kind": "ceiling",
            "actual": actual,
            "limit": limit,
            "unit": unit,
            "status": "pass" if passed else "fail",
        }
        checks.append(entry)
        if not passed:
            violations.append(entry)

    def _record_ratio(name, cand_val, base_val, limit, missing_reason=None):
        if missing_reason is not None:
            entry = {"rule": name, "kind": "ratio", "limit": limit, "status": "skipped", "reason": missing_reason}
            skipped.append(entry)
            checks.append(entry)
            return
        if baseline is None or comparison is None:
            entry = {"rule": name, "kind": "ratio", "limit": limit, "status": "skipped", "reason": "no --baseline supplied"}
            skipped.append(entry)
            checks.append(entry)
            return
        ratio = safe_ratio(cand_val, base_val)
        if ratio is None:
            entry = {
                "rule": name,
                "kind": "ratio",
                "candidate": cand_val,
                "baseline": base_val,
                "limit": limit,
                "status": "skipped",
                "reason": "baseline value is zero or unavailable",
            }
            skipped.append(entry)
            checks.append(entry)
            return
        passed = ratio <= limit
        entry = {
            "rule": name,
            "kind": "ratio",
            "actual_ratio": ratio,
            "candidate": cand_val,
            "baseline": base_val,
            "limit": limit,
            "status": "pass" if passed else "fail",
        }
        checks.append(entry)
        if not passed:
            violations.append(entry)

    if "binary_size_bytes" in budget:
        rules = budget["binary_size_bytes"]
        if "max" in rules:
            _record_ceiling("binary_size_bytes.max", candidate["binary_size_bytes"], rules["max"], "bytes")
        if "max_ratio" in rules:
            _record_ratio(
                "binary_size_bytes.max_ratio",
                candidate["binary_size_bytes"],
                baseline["binary_size_bytes"] if baseline else None,
                rules["max_ratio"],
            )

    cand_sc = candidate["syscalls"]
    base_sc = baseline["syscalls"] if baseline else None

    for case, rules in budget.get("startup", {}).items():
        c = candidate["startup"][case]
        b = baseline["startup"][case] if baseline else None
        if "max_median_ms" in rules:
            _record_ceiling(f"startup.{case}.max_median_ms", c["median"], rules["max_median_ms"], "ms")
        if "max_p90_ms" in rules:
            _record_ceiling(f"startup.{case}.max_p90_ms", c["p90"], rules["max_p90_ms"], "ms")
        if "max_ratio" in rules:
            _record_ratio(f"startup.{case}.max_ratio", c["median"], b["median"] if b else None, rules["max_ratio"])
        if "max_p90_ratio" in rules:
            _record_ratio(f"startup.{case}.max_p90_ratio", c["p90"], b["p90"] if b else None, rules["max_p90_ratio"])
        if "max_syscalls" in rules:
            if cand_sc["status"] == "ok":
                _record_ceiling(
                    f"startup.{case}.max_syscalls",
                    cand_sc["cases"][case]["total_calls"],
                    rules["max_syscalls"],
                    "calls",
                )
            else:
                entry = {
                    "rule": f"startup.{case}.max_syscalls",
                    "kind": "ceiling",
                    "limit": rules["max_syscalls"],
                    "status": "skipped",
                    "reason": cand_sc.get("reason", "syscalls unavailable"),
                }
                skipped.append(entry)
                checks.append(entry)
        if "max_syscalls_ratio" in rules:
            if cand_sc["status"] != "ok":
                _record_ratio(
                    f"startup.{case}.max_syscalls_ratio",
                    None,
                    None,
                    rules["max_syscalls_ratio"],
                    missing_reason=cand_sc.get("reason", "syscalls unavailable"),
                )
            elif base_sc is not None and base_sc["status"] != "ok":
                _record_ratio(
                    f"startup.{case}.max_syscalls_ratio",
                    None,
                    None,
                    rules["max_syscalls_ratio"],
                    missing_reason=base_sc.get("reason", "baseline syscalls unavailable"),
                )
            else:
                _record_ratio(
                    f"startup.{case}.max_syscalls_ratio",
                    cand_sc["cases"][case]["total_calls"],
                    base_sc["cases"][case]["total_calls"] if base_sc else None,
                    rules["max_syscalls_ratio"],
                )

    for case, rules in budget.get("transfers", {}).items():
        c = candidate["transfers"][case]
        b = baseline["transfers"][case] if baseline else None
        if "max_median_ms" in rules:
            _record_ceiling(f"transfers.{case}.max_median_ms", c["wall_ms"]["median"], rules["max_median_ms"], "ms")
        if "max_p90_ms" in rules:
            _record_ceiling(f"transfers.{case}.max_p90_ms", c["wall_ms"]["p90"], rules["max_p90_ms"], "ms")
        if "max_ratio" in rules:
            _record_ratio(
                f"transfers.{case}.max_ratio",
                c["wall_ms"]["median"],
                b["wall_ms"]["median"] if b else None,
                rules["max_ratio"],
            )
        if "max_p90_ratio" in rules:
            _record_ratio(
                f"transfers.{case}.max_p90_ratio",
                c["wall_ms"]["p90"],
                b["wall_ms"]["p90"] if b else None,
                rules["max_p90_ratio"],
            )
        if "max_cpu_ms" in rules:
            _record_ceiling(
                f"transfers.{case}.max_cpu_ms",
                c["total_cpu_ms"]["median"],
                rules["max_cpu_ms"],
                "ms",
            )
        if "max_cpu_ratio" in rules:
            _record_ratio(
                f"transfers.{case}.max_cpu_ratio",
                c["total_cpu_ms"]["median"],
                b["total_cpu_ms"]["median"] if b else None,
                rules["max_cpu_ratio"],
            )
        if "max_peak_rss_bytes" in rules:
            _record_ceiling(
                f"transfers.{case}.max_peak_rss_bytes",
                c["peak_rss_bytes"]["median"],
                rules["max_peak_rss_bytes"],
                "bytes",
            )
        if "max_peak_rss_ratio" in rules:
            _record_ratio(
                f"transfers.{case}.max_peak_rss_ratio",
                c["peak_rss_bytes"]["median"],
                b["peak_rss_bytes"]["median"] if b else None,
                rules["max_peak_rss_ratio"],
            )
        if "max_syscalls" in rules:
            if cand_sc["status"] == "ok":
                _record_ceiling(
                    f"transfers.{case}.max_syscalls",
                    cand_sc["cases"][case]["total_calls"],
                    rules["max_syscalls"],
                    "calls",
                )
            else:
                entry = {
                    "rule": f"transfers.{case}.max_syscalls",
                    "kind": "ceiling",
                    "limit": rules["max_syscalls"],
                    "status": "skipped",
                    "reason": cand_sc.get("reason", "syscalls unavailable"),
                }
                skipped.append(entry)
                checks.append(entry)
        if "max_syscalls_ratio" in rules:
            if cand_sc["status"] != "ok":
                _record_ratio(
                    f"transfers.{case}.max_syscalls_ratio",
                    None,
                    None,
                    rules["max_syscalls_ratio"],
                    missing_reason=cand_sc.get("reason", "syscalls unavailable"),
                )
            elif base_sc is not None and base_sc["status"] != "ok":
                _record_ratio(
                    f"transfers.{case}.max_syscalls_ratio",
                    None,
                    None,
                    rules["max_syscalls_ratio"],
                    missing_reason=base_sc.get("reason", "baseline syscalls unavailable"),
                )
            else:
                _record_ratio(
                    f"transfers.{case}.max_syscalls_ratio",
                    cand_sc["cases"][case]["total_calls"],
                    base_sc["cases"][case]["total_calls"] if base_sc else None,
                    rules["max_syscalls_ratio"],
                )

    return {
        "passed": len(violations) == 0,
        "evaluated": len(checks) - len(skipped),
        "failed": len(violations),
        "skipped_count": len(skipped),
        "checks": checks,
        "violations": violations,
        "skipped": skipped,
    }


def _fmt_bytes(num_bytes):
    mib = num_bytes / (1024 * 1024)
    return f"{int(round(num_bytes)):,} B ({mib:.2f} MiB)"


def _fmt_mib(num_bytes):
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def _fmt_ratio(ratio):
    return "n/a" if ratio is None else f"{ratio:.3f}x"


def format_markdown(report):
    cand = report["candidate"]
    base = report.get("baseline")
    comp = report.get("comparison")
    cfg = report["fixture_config"]

    lines = [
        "### syq Performance Budget Report",
        "",
        f"- **Platform:** `{report['platform']}` ({report['cpu_count']} CPUs)",
        f"- **Rounds:** {report['rounds']} measured, {report['warmup']} warmup",
        f"- **Fixtures:** small tree = {cfg['small_files']} × {cfg['small_file_bytes']} B "
        f"({cfg['small_dirs']} dirs), medium file = {_fmt_bytes(cfg['medium_bytes'])}",
        f"- **Candidate:** `{cand['path']}` (`sha256:{cand['sha256'][:12]}`)",
    ]
    if base is not None:
        lines.append(f"- **Baseline:** `{base['path']}` (`sha256:{base['sha256'][:12]}`)")
    lines.append(f"- **Peak RSS metric:** {report['peak_rss_note']}")
    lines.append("")

    # Binary size
    lines.append("#### Binary Size")
    lines.append("")
    if base is None:
        lines.append("| Binary | Size |")
        lines.append("| --- | ---: |")
        lines.append(f"| candidate | {_fmt_bytes(cand['binary_size_bytes'])} |")
    else:
        bs = comp["binary_size_bytes"]
        sign = "+" if bs["delta"] >= 0 else ""
        lines.append("| Metric | Candidate | Baseline | Delta | Ratio |")
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        lines.append(
            f"| binary_size_bytes | {_fmt_bytes(bs['candidate'])} | {_fmt_bytes(bs['baseline'])} "
            f"| {sign}{bs['delta']:,} B | {_fmt_ratio(bs['ratio'])} |"
        )
    lines.append("")

    # Startup latency
    lines.append("#### Startup Latency (direct spawn, no `/usr/bin/time`)")
    lines.append("")
    if base is None:
        lines.append("| Case | Median (ms) | p90 (ms) | Min (ms) | Max (ms) |")
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        for case in STARTUP_CASES:
            s = cand["startup"][case]
            lines.append(
                f"| `{case}` | {s['median']:.2f} | {s['p90']:.2f} | {s['min']:.2f} | {s['max']:.2f} |"
            )
    else:
        lines.append("| Case | Cand Median (ms) | Base Median (ms) | Ratio | Cand p90 (ms) | Base p90 (ms) | p90 Ratio |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for case in STARTUP_CASES:
            c = cand["startup"][case]
            b = base["startup"][case]
            r = comp["startup"][case]
            lines.append(
                f"| `{case}` | {c['median']:.2f} | {b['median']:.2f} | {_fmt_ratio(r['median_ms_ratio'])} "
                f"| {c['p90']:.2f} | {b['p90']:.2f} | {_fmt_ratio(r['p90_ms_ratio'])} |"
            )
    lines.append("")

    # Transfers
    rss_col = "Peak RSS (`VmHWM`)" if report["system"] == "Linux" else "Peak RSS (`ru_maxrss`)"
    lines.append("#### Local Transfers")
    lines.append("")
    if base is None:
        lines.append(
            f"| Case | Wall Median (ms) | Wall p90 (ms) | User CPU (ms) | Sys CPU (ms) | {rss_col} | RSS Source |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for case in TRANSFER_CASES:
            t = cand["transfers"][case]
            sources = ", ".join(t["peak_rss_sources"])
            lines.append(
                f"| `{case}` | {t['wall_ms']['median']:.2f} | {t['wall_ms']['p90']:.2f} "
                f"| {t['user_cpu_ms']['median']:.2f} | {t['system_cpu_ms']['median']:.2f} "
                f"| {_fmt_mib(t['peak_rss_bytes']['median'])} | `{sources}` |"
            )
    else:
        lines.append(
            f"| Case | Wall Med (ms) | Base Wall (ms) | Wall Ratio | CPU Med (ms) | CPU Ratio "
            f"| {rss_col} | Base RSS | RSS Ratio |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for case in TRANSFER_CASES:
            c = cand["transfers"][case]
            b = base["transfers"][case]
            r = comp["transfers"][case]
            lines.append(
                f"| `{case}` | {c['wall_ms']['median']:.2f} | {b['wall_ms']['median']:.2f} "
                f"| {_fmt_ratio(r['wall_median_ms_ratio'])} | {c['total_cpu_ms']['median']:.2f} "
                f"| {_fmt_ratio(r['total_cpu_median_ms_ratio'])} "
                f"| {_fmt_mib(c['peak_rss_bytes']['median'])} "
                f"| {_fmt_mib(b['peak_rss_bytes']['median'])} "
                f"| {_fmt_ratio(r['peak_rss_median_bytes_ratio'])} |"
            )
    lines.append("")

    # Syscalls
    lines.append("#### Syscall Counts (`strace -f -c`)")
    lines.append("")
    sc = cand["syscalls"]
    if sc["status"] != "ok":
        lines.append(f"_Skipped: {sc['reason']}_")
    elif base is None or base["syscalls"]["status"] != "ok":
        lines.append("| Case | Total Calls | Errors | Top Syscalls |")
        lines.append("| --- | ---: | ---: | --- |")
        for case in STARTUP_CASES + TRANSFER_CASES:
            entry = sc["cases"][case]
            top = ", ".join(
                f"{name}:{vals['calls']}"
                for name, vals in list(entry["by_syscall"].items())[:5]
            )
            lines.append(f"| `{case}` | {entry['total_calls']:,} | {entry['total_errors']:,} | {top} |")
    else:
        lines.append("| Case | Candidate Calls | Baseline Calls | Delta | Ratio |")
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        for case in STARTUP_CASES + TRANSFER_CASES:
            c_calls = sc["cases"][case]["total_calls"]
            b_calls = base["syscalls"]["cases"][case]["total_calls"]
            delta = c_calls - b_calls
            sign = "+" if delta >= 0 else ""
            lines.append(
                f"| `{case}` | {c_calls:,} | {b_calls:,} | {sign}{delta:,} | {_fmt_ratio(safe_ratio(c_calls, b_calls))} |"
            )
    lines.append("")

    # Budget evaluation
    budget_res = report.get("budget")
    if budget_res is not None:
        status_label = "PASSED" if budget_res["passed"] else "FAILED"
        lines.append(
            f"#### Budget Check: **{status_label}** "
            f"({budget_res['evaluated']} evaluated, {budget_res['failed']} failed, "
            f"{budget_res['skipped_count']} skipped)"
        )
        lines.append("")
        lines.append("| Rule | Status | Actual | Limit | Note |")
        lines.append("| --- | --- | ---: | ---: | --- |")
        for check in budget_res["checks"]:
            if check["status"] == "skipped":
                actual_str = "-"
                limit_str = str(check["limit"])
                note = check.get("reason", "")
            elif check["kind"] == "ratio":
                actual_str = f"{check['actual_ratio']:.3f}x"
                limit_str = f"{check['limit']:.3f}x"
                note = ""
            else:
                unit = check.get("unit", "")
                val = check["actual"]
                actual_str = f"{val:.2f} {unit}" if isinstance(val, float) and unit == "ms" else f"{int(round(val)):,} {unit}"
                lim = check["limit"]
                limit_str = f"{lim:.2f} {unit}" if isinstance(lim, float) and unit == "ms" else f"{int(round(lim)):,} {unit}"
                note = ""
            lines.append(f"| `{check['rule']}` | {check['status']} | {actual_str} | {limit_str} | {note} |")
        lines.append("")

    return "\n".join(lines)


def run_suite(
    candidate_bin,
    baseline_bin=None,
    rounds=5,
    warmup=1,
    scratch=None,
    small_files=500,
    small_file_bytes=4096,
    small_dirs=16,
    medium_bytes=32 * 1024 * 1024,
    strace_mode="auto",
    timeout=120.0,
    sample_interval_ms=5.0,
    budget=None,
):
    system = platform.system()
    strace_path, strace_skip_reason = check_strace_availability(strace_mode, system)
    gnu_time = _has_gnu_time() if system == "Linux" else False
    sample_interval_s = sample_interval_ms / 1000.0

    binaries = [("candidate", candidate_bin)]
    if baseline_bin is not None:
        binaries.append(("baseline", baseline_bin))

    initial_meta = {
        label: {
            "path": str(path),
            "binary_size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        for label, path in binaries
    }

    startup_samples = {label: {case: [] for case in STARTUP_CASES} for label, _ in binaries}
    transfer_trials = {label: {case: [] for case in TRANSFER_CASES} for label, _ in binaries}
    syscall_results = {}

    if scratch is not None:
        scratch_parent = Path(scratch).resolve()
        if not scratch_parent.is_dir():
            raise ToolError(f"--scratch is not an existing directory: {scratch_parent}", 2)
        scratch_dir_arg = str(scratch_parent)
    else:
        scratch_dir_arg = None

    with tempfile.TemporaryDirectory(prefix="syq-perf-budgets-", dir=scratch_dir_arg) as temporary:
        root = Path(temporary).resolve()
        env = build_clean_env(root)
        fixtures = create_fixtures(root, small_files, small_file_bytes, small_dirs, medium_bytes)
        expected_small_bytes = small_files * small_file_bytes
        work_dir = root / "work"
        work_dir.mkdir()

        # Startup latency (interleaved across candidate/baseline when paired).
        for case in STARTUP_CASES:
            for iteration in range(warmup + rounds):
                is_warmup = iteration < warmup
                order = binaries if iteration % 2 == 0 else list(reversed(binaries))
                for label, path in order:
                    empty_dst = root / f"empty-dst-{label}"
                    if empty_dst.exists():
                        shutil.rmtree(empty_dst)
                    empty_dst.mkdir()
                    cmd = startup_command(path, case, fixtures, empty_dst)
                    elapsed_ms = measure_startup_once(cmd, env, timeout, system)
                    if not is_warmup:
                        startup_samples[label][case].append(elapsed_ms)

        # Seed persistent destinations for small_tree_noop_rerun outside the timer.
        noop_dsts = {}
        for label, path in binaries:
            dst = root / f"noop-dst-{label}"
            dst.mkdir()
            seed_cmd = transfer_command(path, "small_tree_cp", fixtures, dst)
            measure_startup_once(seed_cmd, env, timeout, system)
            verify_tree_counts(dst, small_files, expected_small_bytes, f"{label}:noop-seed")
            noop_dsts[label] = dst

        # Local transfer cases (interleaved across candidate/baseline when paired).
        for case in TRANSFER_CASES:
            for iteration in range(warmup + rounds):
                is_warmup = iteration < warmup
                order = binaries if iteration % 2 == 0 else list(reversed(binaries))
                for label, path in order:
                    if case == "small_tree_noop_rerun":
                        dst = noop_dsts[label]
                    else:
                        dst = root / f"dst-{case}-{label}"
                        if dst.exists():
                            shutil.rmtree(dst)
                        dst.mkdir()
                    cmd = transfer_command(path, case, fixtures, dst)
                    trial = measure_transfer_once(
                        cmd, env, timeout, work_dir, system, gnu_time, sample_interval_s
                    )
                    if case in ("small_tree_cp", "small_tree_noop_rerun"):
                        verify_tree_counts(dst, small_files, expected_small_bytes, f"{label}:{case}")
                    elif case == "medium_file_cp":
                        verify_tree_counts(dst, 1, medium_bytes, f"{label}:{case}")
                    if case != "small_tree_noop_rerun":
                        shutil.rmtree(dst)
                    if not is_warmup:
                        transfer_trials[label][case].append(trial)

        # Optional Linux strace -f -c pass (separate from timed rounds).
        for label, path in binaries:
            if strace_path is None:
                syscall_results[label] = {"status": "skipped", "reason": strace_skip_reason}
                continue
            cases_map = {}
            for case in STARTUP_CASES:
                empty_dst = root / f"strace-empty-{label}"
                if empty_dst.exists():
                    shutil.rmtree(empty_dst)
                empty_dst.mkdir()
                cmd = startup_command(path, case, fixtures, empty_dst)
                cases_map[case] = run_strace_once(
                    strace_path, cmd, env, timeout, work_dir / f"strace-{label}-{case}.txt", system
                )
            for case in TRANSFER_CASES:
                if case == "small_tree_noop_rerun":
                    dst = noop_dsts[label]
                else:
                    dst = root / f"strace-dst-{case}-{label}"
                    if dst.exists():
                        shutil.rmtree(dst)
                    dst.mkdir()
                cmd = transfer_command(path, case, fixtures, dst)
                cases_map[case] = run_strace_once(
                    strace_path, cmd, env, timeout, work_dir / f"strace-{label}-{case}.txt", system
                )
                if case != "small_tree_noop_rerun":
                    shutil.rmtree(dst)
            syscall_results[label] = {"status": "ok", "cases": cases_map}

    # Verify binaries did not change during measurement.
    for label, path in binaries:
        after_hash = sha256_file(path)
        if after_hash != initial_meta[label]["sha256"]:
            raise ToolError(f"{label} binary changed during measurement: {path}")

    def _pack(label):
        meta = initial_meta[label]
        return {
            "path": meta["path"],
            "sha256": meta["sha256"],
            "binary_size_bytes": meta["binary_size_bytes"],
            "startup": {
                case: summarize_series(startup_samples[label][case])
                for case in STARTUP_CASES
            },
            "transfers": {
                case: summarize_transfer_trials(transfer_trials[label][case])
                for case in TRANSFER_CASES
            },
            "syscalls": syscall_results[label],
        }

    candidate_report = _pack("candidate")
    baseline_report = _pack("baseline") if baseline_bin is not None else None
    comparison = (
        build_comparison(candidate_report, baseline_report)
        if baseline_report is not None
        else None
    )
    budget_report = (
        evaluate_budget(budget, candidate_report, baseline_report, comparison)
        if budget is not None
        else None
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "platform": platform.platform(),
        "system": system,
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "rounds": rounds,
        "warmup": warmup,
        "peak_rss_note": peak_rss_platform_note(system),
        "wall_clock_note": (
            "Startup uses direct subprocess spawn + time.perf_counter(). "
            "Transfers include the /usr/bin/time launcher overhead when used."
        ),
        "fixture_config": {
            "small_files": small_files,
            "small_file_bytes": small_file_bytes,
            "small_dirs": small_dirs,
            "medium_bytes": medium_bytes,
        },
        "candidate": candidate_report,
        "baseline": baseline_report,
        "comparison": comparison,
        "budget": budget_report,
    }


def _install_signal_handlers():
    def _handle(signum, _frame):
        global INTERRUPTED
        INTERRUPTED = signum

    previous = {}
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        previous[signum] = signal.getsignal(signum)
        signal.signal(signum, _handle)
    return previous


def _restore_signal_handlers(previous):
    for signum, handler in previous.items():
        signal.signal(signum, handler)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--bin", dest="binary", help="path to candidate syq binary")
    parser.add_argument("--baseline", help="optional path to baseline syq binary for comparison")
    parser.add_argument("--rounds", type=int, default=5, help="measured rounds per case (default: 5)")
    parser.add_argument("--warmup", type=int, default=1, help="unmeasured warmup rounds per case (default: 1)")
    parser.add_argument("--budget", type=Path, help="optional JSON budget file; exit 1 on violation")
    parser.add_argument("--example-budget", action="store_true", help="print example budget JSON and exit")
    parser.add_argument("--json-out", type=Path, help="write full JSON report atomically to this path")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="stdout format (default: markdown)",
    )
    parser.add_argument("--scratch", type=Path, help="parent directory for temporary fixtures")
    parser.add_argument("--small-files", type=int, default=500, help="files in small-file tree (default: 500)")
    parser.add_argument(
        "--small-file-bytes",
        type=int,
        default=4096,
        help="size of each small file in bytes (default: 4096)",
    )
    parser.add_argument(
        "--small-dirs",
        type=int,
        default=None,
        help="subdirectories in small-file tree (default: min(16, --small-files))",
    )
    parser.add_argument(
        "--medium-bytes",
        type=int,
        default=32 * 1024 * 1024,
        help="size of single medium file in bytes (default: 33554432)",
    )
    parser.add_argument(
        "--strace",
        choices=("auto", "on", "off"),
        default="auto",
        help="Linux strace -f -c syscall profiling mode (default: auto)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="per-command timeout in seconds (default: 120)",
    )
    parser.add_argument(
        "--sample-interval-ms",
        type=float,
        default=5.0,
        help="Linux /proc/<pid>/status polling interval in ms (default: 5)",
    )
    return parser, parser.parse_args(argv)


def main(argv=None):
    global INTERRUPTED
    INTERRUPTED = None
    parser, args = parse_args(argv)
    if args.example_budget:
        print(json.dumps(example_budget(), indent=2))
        return 0
    if not args.binary:
        parser.error("--bin is required unless --example-budget is set")
    if args.rounds < 1:
        raise ToolError("--rounds must be at least 1", 2)
    if args.warmup < 0:
        raise ToolError("--warmup must be nonnegative", 2)
    if args.small_files < 1:
        raise ToolError("--small-files must be at least 1", 2)
    if args.small_file_bytes < 0:
        raise ToolError("--small-file-bytes must be nonnegative", 2)
    small_dirs = min(16, args.small_files) if args.small_dirs is None else args.small_dirs
    if small_dirs < 1 or small_dirs > args.small_files:
        raise ToolError("--small-dirs must be between 1 and --small-files", 2)
    if args.medium_bytes < 0:
        raise ToolError("--medium-bytes must be nonnegative", 2)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ToolError("--timeout must be a positive finite number", 2)
    if not math.isfinite(args.sample_interval_ms) or args.sample_interval_ms <= 0:
        raise ToolError("--sample-interval-ms must be a positive finite number", 2)

    candidate_bin = resolve_binary(args.binary, "--bin")
    baseline_bin = resolve_binary(args.baseline, "--baseline") if args.baseline else None

    budget = None
    if args.budget is not None:
        try:
            raw = json.loads(args.budget.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ToolError(f"cannot read budget file {args.budget}: {error}", 2) from None
        budget = validate_budget(raw)

    previous_handlers = _install_signal_handlers()
    try:
        report = run_suite(
            candidate_bin=candidate_bin,
            baseline_bin=baseline_bin,
            rounds=args.rounds,
            warmup=args.warmup,
            scratch=args.scratch,
            small_files=args.small_files,
            small_file_bytes=args.small_file_bytes,
            small_dirs=small_dirs,
            medium_bytes=args.medium_bytes,
            strace_mode=args.strace,
            timeout=args.timeout,
            sample_interval_ms=args.sample_interval_ms,
            budget=budget,
        )
    finally:
        _restore_signal_handlers(previous_handlers)

    if args.json_out is not None:
        save_json_atomic(args.json_out, report)

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report))

    if report["budget"] is not None and not report["budget"]["passed"]:
        rules = ", ".join(v["rule"] for v in report["budget"]["violations"])
        print(f"error: performance budget failed: {rules}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(report_errors(main))
