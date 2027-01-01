#!/usr/bin/env python3
"""Run tooling tests and the rsync harness; --quick selects the cheap default checks
and --group the tests of the named groups that scripts/ci-scope.py selects."""
import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib

from test_network import isolated
from tooling import ForwardSignals, ToolError, report_errors

ROOT = Path(__file__).resolve().parent.parent
INTERPRETERS = {".py": [sys.executable], ".sh": ["sh"], ".cjs": ["node", "--test"]}
PROGRESS_INTERVAL = 20
SHUTDOWN_GRACE_SECONDS = 5.0
POST_KILL_WAIT_SECONDS = 2.0

# Tests that must wait for another selected test to finish first.
# ci.yml sets SYQ_RELEASE_TOOLS_SYQ to target/package-identity/debug/syq,
# which test-cargo-package.py builds.
DEPENDENCIES = {
    "test-release-tools.py": ("test-cargo-package.py",),
}

# Start the longest and dependency-blocking tests first in parallel runs so
# they overlap instead of creating a long tail after short scripts finish.
PRIORITY_TESTS = (
    "test-cargo-package.py",
    "test-release-orchestration.py",
    "test-try-benchmark.py",
    "test-s3-order-probe.py",
    "test-dispatched-checks-status.py",
    "test-installer.py",
    "test-real-ssh-scenarios.py",
    "test-release-test-inputs.py",
    "test-release-readiness.py",
    "test-release-tools.py",
    "test-wind-tunnel-guest.py",
)
PRIORITY_RANK = {name: index for index, name in enumerate(PRIORITY_TESTS)}


def available_cpus():
    if hasattr(os, "process_cpu_count"):
        return os.process_cpu_count() or os.cpu_count() or 2
    if hasattr(os, "sched_getaffinity"):
        try:
            return len(os.sched_getaffinity(0)) or os.cpu_count() or 2
        except OSError:
            pass
    return os.cpu_count() or 2


def default_jobs():
    return min(8, max(2, available_cpus()))


def positive_int(value):
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"must be a positive integer, not {value!r}") from error
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, not {value!r}")
    return parsed

# Explicit membership keeps new build/network/slow tests out of the cheap default.
# Aim for 30 seconds total with pinned tools already installed. Re-measure before
# adding tests; the budget guides selection, never skips tests during a run.
QUICK_TESTS = (
    "tests/tooling/test-crash-stack.py",
    "tests/tooling/test-dispatched-checks-status.py",
    "tests/tooling/test-doc-selector.cjs",
    "tests/tooling/test-doc-site.py",
    "tests/tooling/test-doc-tools.py",
    "tests/tooling/test-find-release-build.py",
    "tests/tooling/test-generated-sdk-post-merge-ci.py",
    "tests/tooling/test-installer.py",
    "tests/tooling/test-nightly-ci.py",
    "tests/tooling/test-python-sdk-release-tools.py",
    "tests/tooling/test-random-copies.py",
    "tests/tooling/test-real-ssh-scenarios.py",
    "tests/tooling/test-release-readiness.py",
    "tests/tooling/test-release-test-inputs.py",
    "tests/tooling/test-release-timings.py",
    "tests/tooling/test-report-form.cjs",
    "tests/tooling/test-run-focused-check.py",
    "tests/tooling/test-setup.sh",
    "tests/tooling/test-storage-fixture.py",
    "tests/tooling/test-rust-test-timeouts.py",
    "tests/tooling/test-test-network.py",
    "tests/tooling/test-tool-examples.py",
    "tests/tooling/test-tooling-discovery.py",
    "tests/tooling/test-tooling.py",
    "tests/tooling/test-wind-tunnel.py",
    "tests/rsync-compat/harness_test.py",
)
HARNESS = Path("tests/rsync-compat/harness_test.py")
# The groups scripts/ci-scope.py selects by changed path. Every test in
# tests/tooling belongs to one, so selecting all groups runs all of them.
GROUPS = {
    "package": ("test-cargo-package.py",),
    "installer": ("test-installer.py",),
    "benchmark": ("test-benchmark-concurrency.py", "test-evaluate-tuner.py", "test-netem-chaos.py",
                  "test-perf-budgets.py", "test-random-copies.py", "test-s3-order-probe.py",
                  "test-s3-test-service.py", "test-try-benchmark.py", "test-wind-tunnel-guest.py",
                  "test-wind-tunnel.py"),
    "release": ("test-python-sdk-release-tools.py", "test-release-profile.py", "test-release-tools.py"),
    "orchestration": ("test-find-release-build.py", "test-generated-sdk-post-merge-ci.py",
                      "test-nightly-ci.py", "test-release-orchestration.py",
                      "test-release-readiness.py", "test-release-test-inputs.py",
                      "test-release-timings.py", "test-tooling-discovery.py", "test-tooling.py"),
    "focused": ("test-run-focused-check.py",),
    "branch": ("test-dispatched-checks-status.py",),
    # ci.yml also checks workflow syntax and script references for this group.
    "workflows": ("test-crash-stack.py", "test-doc-selector.cjs", "test-doc-site.py", "test-doc-tools.py",
                  "test-real-ssh-scenarios.py", "test-report-form.cjs", "test-storage-fixture.py",
                  "test-tool-examples.py"),
    "setup": ("test-rust-test-timeouts.py", "test-setup.sh", "test-test-network.py"),
}


def discover(directory):
    tests = sorted(path for path in directory.glob("test-*") if path.is_file())
    if not tests:
        raise ToolError(f"no tooling tests found in {directory}")
    for path in tests:
        if path.suffix not in INTERPRETERS:
            raise ToolError(f"unknown tooling test type: {path}")
    return tests


def select_tests(root, quick=False, groups=()):
    tooling = discover(root / "tests/tooling")
    tests = tooling + [root / HARNESS]
    if groups:
        unknown = [name for name in groups if name not in GROUPS]
        if unknown:
            raise ToolError(f"unknown group: {' '.join(unknown)} (choose from {' '.join(GROUPS)})")
        selected = {root / "tests/tooling" / name for group in groups for name in GROUPS[group]}
        # Discovery order: test-cargo-package.py builds the syq that ci.yml passes
        # to test-release-tools.py.
        tests = [test for test in tooling if test in selected]
    elif quick:
        selected = [root / path for path in QUICK_TESTS]
        unknown = set(selected) - set(tests)
        if unknown:
            raise ToolError("quick tests are not in the full suite: " +
                            ", ".join(str(path) for path in sorted(unknown)))
        tests = selected
    for test in tests:
        if not test.is_file():
            raise ToolError(f"test not found: {test}")
    return tests


def test_command(test):
    command = [*INTERPRETERS[test.suffix], str(test)]
    # Cargo assembles and builds the packages against the registry. That
    # script isolates the check that executes the resulting binary itself.
    if test.name == "test-cargo-package.py":
        return command
    return isolated(command)


def build_prerequisites(tests):
    selected = {test.name for test in tests}
    return {
        test.name: tuple(dep for dep in DEPENDENCIES.get(test.name, ()) if dep in selected)
        for test in tests
    }


def pop_ready(waiting, completed, prerequisites):
    for index, test in enumerate(waiting):
        if all(dep in completed for dep in prerequisites[test.name]):
            return waiting.pop(index)
    return None


def missing_package_identity_syq(test, failed_names, env, root):
    """Return a skip reason if test-release-tools.py cannot run because
    test-cargo-package.py failed and SYQ_RELEASE_TOOLS_SYQ points into
    package-identity where no executable exists."""
    if test.name != "test-release-tools.py" or "test-cargo-package.py" not in failed_names:
        return None
    syq_path = env.get("SYQ_RELEASE_TOOLS_SYQ")
    if not syq_path:
        return None
    candidate = Path(syq_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    package_identity_dir = (root / "target/package-identity").resolve()
    try:
        in_package_identity = candidate.resolve().is_relative_to(package_identity_dir)
    except OSError:
        in_package_identity = False
    if not in_package_identity:
        in_package_identity = candidate.parts[-3:] == ("package-identity", "debug", "syq")
    if in_package_identity and not (candidate.is_file() and os.access(candidate, os.X_OK)):
        return (f"prerequisite test-cargo-package.py failed and "
                f"SYQ_RELEASE_TOOLS_SYQ does not exist: {syq_path}")
    return None


def signal_group(pgid, signum):
    try:
        os.killpg(pgid, signum)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        try:
            os.kill(pgid, signum)
            return True
        except (ProcessLookupError, PermissionError):
            return False


class _ProcessGroupSignals:
    """Forward SIGINT/SIGTERM/SIGHUP to active child process groups with a
    bounded grace period before escalating to SIGKILL, keeping each interrupted
    group tracked until every process in that group has exited."""

    _KILL = float("inf")

    def __init__(self, grace_seconds=None):
        self.grace_seconds = SHUTDOWN_GRACE_SECONDS if grace_seconds is None else grace_seconds
        self.received = []
        self.shutdown_deadline = None
        self.escalated = False
        self.post_kill_deadline = None
        self.active_pgids = set()
        self._signaled = {}
        self._previous = {}

    def __enter__(self):
        self._previous = {sig: signal.getsignal(sig) for sig in ForwardSignals.SIGNALS}
        for sig in ForwardSignals.SIGNALS:
            signal.signal(sig, self._receive)
        return self

    def __exit__(self, exc_type, exc, tb):
        for sig, handler in self._previous.items():
            signal.signal(sig, handler)
        return False

    def _receive(self, signum, frame):
        self.received.append(signum)
        now = time.monotonic()
        if self.shutdown_deadline is None:
            self.shutdown_deadline = now + self.grace_seconds
        if len(self.received) >= 2 and not self.escalated:
            self.escalated = True
            self.post_kill_deadline = now + POST_KILL_WAIT_SECONDS
        self.notify_groups()

    def register(self, pgid):
        self.active_pgids.add(pgid)
        if self.received:
            self.notify_groups()

    def mark_child_exited(self, pgid):
        if not self.received:
            self.active_pgids.discard(pgid)
            self._signaled.pop(pgid, None)

    def notify_groups(self):
        count = len(self.received)
        if not count:
            return
        if self.escalated:
            for pgid in list(self.active_pgids):
                if self._signaled.get(pgid, 0) < self._KILL:
                    self._signaled[pgid] = self._KILL
                    if not signal_group(pgid, signal.SIGKILL):
                        self.active_pgids.discard(pgid)
                        self._signaled.pop(pgid, None)
            return
        signum = self.received[0]
        for pgid in list(self.active_pgids):
            prev = self._signaled.get(pgid, 0)
            if prev < count:
                self._signaled[pgid] = max(prev, count)
                if not signal_group(pgid, signum):
                    self.active_pgids.discard(pgid)
                    self._signaled.pop(pgid, None)

    def poll_shutdown(self, running_pids):
        if not self.received:
            return
        now = time.monotonic()
        if not self.escalated and self.shutdown_deadline is not None and now >= self.shutdown_deadline:
            self.escalated = True
            self.post_kill_deadline = now + POST_KILL_WAIT_SECONDS
            self.notify_groups()
        for pgid in list(self.active_pgids):
            if pgid not in running_pids and not signal_group(pgid, 0):
                self.active_pgids.discard(pgid)
                self._signaled.pop(pgid, None)

    def kill_wait_expired(self, running_pids):
        return (self.escalated and not running_pids
                and self.post_kill_deadline is not None
                and time.monotonic() >= self.post_kill_deadline)

    def force_cleanup(self, running_children):
        if not running_children and not self.active_pgids:
            return
        pgids = set(self.active_pgids) | {child.pid for child in running_children}
        if self.escalated:
            for pgid in list(pgids):
                signal_group(pgid, signal.SIGKILL)
            for child in running_children:
                child.wait()
            self.active_pgids.clear()
            return
        for pgid in list(pgids):
            if not signal_group(pgid, signal.SIGTERM):
                pgids.discard(pgid)
        deadline = time.monotonic() + self.grace_seconds
        remaining = list(running_children)
        while remaining or pgids:
            for child in remaining[:]:
                if child.poll() is not None:
                    remaining.remove(child)
            pgids = {pgid for pgid in pgids if signal_group(pgid, 0)}
            if not remaining and not pgids:
                break
            if time.monotonic() >= deadline:
                for pgid in list(pgids):
                    signal_group(pgid, signal.SIGKILL)
                for child in remaining:
                    child.wait()
                kill_end = time.monotonic() + POST_KILL_WAIT_SECONDS
                while pgids and time.monotonic() < kill_end:
                    pgids = {pgid for pgid in pgids if signal_group(pgid, 0)}
                    if pgids:
                        time.sleep(0.05)
                break
            time.sleep(0.05)
        self.active_pgids.clear()


def print_summary(total, failures, skipped, started):
    passed = total - len(failures) - len(skipped)
    summary = f"Tooling tests: {passed} passed, {len(failures)} failed"
    if skipped:
        summary += f", {len(skipped)} skipped"
    print(f"{summary} in {time.monotonic() - started:.2f}s", flush=True)
    if failures:
        print("Failed: " + ", ".join(failures), file=sys.stderr, flush=True)
    if skipped:
        print("Skipped: " + ", ".join(skipped), file=sys.stderr, flush=True)


def _run_serial(tests, root, env):
    prerequisites = build_prerequisites(tests)
    waiting = list(tests)
    completed = set()
    failed_names = set()
    failures = []
    skipped = []
    running = []
    started = time.monotonic()
    with _ProcessGroupSignals() as signals:
        try:
            while waiting and not signals.received:
                test = pop_ready(waiting, completed, prerequisites)
                if test is None:
                    raise ToolError("cyclic test dependencies: " +
                                    ", ".join(item.name for item in waiting))
                reason = missing_package_identity_syq(test, failed_names, env, root)
                if reason is not None:
                    print(f"{test.name}: skipped ({reason})", flush=True)
                    skipped.append(test.name)
                    completed.add(test.name)
                    continue
                print(f"Running {test.name}", flush=True)
                test_started = time.monotonic()
                sys.stdout.flush()
                try:
                    child = subprocess.Popen(
                        test_command(test),
                        cwd=root,
                        env=env,
                        start_new_session=True,
                    )
                except OSError as error:
                    print(f"{test.name}: {error}", file=sys.stderr, flush=True)
                    status = 1
                else:
                    running.append(child)
                    signals.register(child.pid)
                    status = 0
                    while running or (signals.received and signals.active_pgids):
                        if running and running[0].poll() is not None:
                            finished = running.pop(0)
                            status = finished.returncode
                            signals.mark_child_exited(finished.pid)
                        running_pids = {proc.pid for proc in running}
                        signals.poll_shutdown(running_pids)
                        if signals.kill_wait_expired(running_pids):
                            break
                        if running or (signals.received and signals.active_pgids):
                            time.sleep(0.05)
                if signals.received:
                    break
                completed.add(test.name)
                if status:
                    failures.append(test.name)
                    failed_names.add(test.name)
                print(f"{test.name}: {'FAILED' if status else 'passed'} "
                      f"({time.monotonic() - test_started:.2f}s)", flush=True)
        finally:
            signals.force_cleanup(running)
    if signals.received:
        raise SystemExit(128 + signals.received[0])
    print_summary(len(tests), failures, skipped, started)
    return int(bool(failures))


def _run_parallel(tests, root, env, jobs):
    prerequisites = build_prerequisites(tests)
    waiting = [
        test for _, test in sorted(
            enumerate(tests),
            key=lambda item: (PRIORITY_RANK.get(item[1].name, len(PRIORITY_RANK)), item[0]),
        )
    ]
    running = []
    completed = set()
    failed_names = set()
    failures = []
    skipped = []

    started = time.monotonic()
    next_report = started + PROGRESS_INTERVAL
    max_jobs = min(jobs, len(tests))
    print(f"Running {len(tests)} tooling tests with up to {max_jobs} parallel jobs", flush=True)
    launch_index = 0
    with tempfile.TemporaryDirectory(prefix="syq-tooling-logs-") as log_root:
        log_dir = Path(log_root)
        with _ProcessGroupSignals() as signals:
            try:
                while running or (waiting and not signals.received) or (signals.received and signals.active_pgids):
                    progressed = False
                    while waiting and len(running) < max_jobs and not signals.received:
                        test = pop_ready(waiting, completed, prerequisites)
                        if test is None:
                            if not running:
                                raise ToolError("cyclic test dependencies: " +
                                                ", ".join(item.name for item in waiting))
                            break
                        reason = missing_package_identity_syq(test, failed_names, env, root)
                        if reason is not None:
                            print(f"{test.name}: skipped ({reason})", flush=True)
                            skipped.append(test.name)
                            completed.add(test.name)
                            progressed = True
                            continue
                        launch_index += 1
                        log_path = log_dir / f"{launch_index:03d}-{test.name}.log"
                        began = time.monotonic()
                        try:
                            with open(log_path, "wb") as log_file:
                                # Each test runs in its own session so Ctrl-C reaches
                                # it once via this runner and signal forwarding stops
                                # the entire child process group.
                                child = subprocess.Popen(
                                    test_command(test),
                                    cwd=root,
                                    env=env,
                                    stdout=log_file,
                                    stderr=subprocess.STDOUT,
                                    start_new_session=True,
                                )
                        except OSError as error:
                            log_path.unlink(missing_ok=True)
                            print(f"Running {test.name}", flush=True)
                            print(f"{test.name}: {error}", file=sys.stderr, flush=True)
                            print(f"{test.name}: FAILED ({time.monotonic() - began:.2f}s)", flush=True)
                            failures.append(test.name)
                            failed_names.add(test.name)
                            completed.add(test.name)
                            progressed = True
                            continue
                        running.append((child, test, log_path, began))
                        signals.register(child.pid)
                        progressed = True

                    for entry in running[:]:
                        child, test, log_path, began = entry
                        status = child.poll()
                        if status is None:
                            continue
                        running.remove(entry)
                        signals.mark_child_exited(child.pid)
                        completed.add(test.name)
                        progressed = True
                        if status:
                            failures.append(test.name)
                            failed_names.add(test.name)
                        print(f"Running {test.name}", flush=True)
                        try:
                            with open(log_path, encoding="utf-8", errors="replace") as log:
                                shutil.copyfileobj(log, sys.stdout)
                            if log_path.stat().st_size:
                                with open(log_path, "rb") as raw:
                                    raw.seek(-1, os.SEEK_END)
                                    if raw.read(1) != b"\n":
                                        print()
                        finally:
                            log_path.unlink(missing_ok=True)
                        print(f"{test.name}: {'FAILED' if status else 'passed'} "
                              f"({time.monotonic() - began:.2f}s)", flush=True)
                        next_report = time.monotonic() + PROGRESS_INTERVAL

                    running_pids = {child.pid for child, *_ in running}
                    signals.poll_shutdown(running_pids)
                    if signals.kill_wait_expired(running_pids):
                        break

                    now = time.monotonic()
                    if running and not signals.received and now >= next_report:
                        next_report = now + PROGRESS_INTERVAL
                        active = ", ".join(
                            f"{test.name} ({now - began:.0f}s)" for _, test, _, began in running
                        )
                        print(f"[{now - started:.0f}s] {len(completed)}/{len(tests)} done, "
                              f"{len(running)} running: {active}; {len(waiting)} waiting",
                              flush=True)

                    if not progressed and (
                            running or (waiting and not signals.received)
                            or (signals.received and signals.active_pgids)):
                        time.sleep(0.05)
            finally:
                signals.force_cleanup([child for child, *_ in running])

    if signals.received:
        raise SystemExit(128 + signals.received[0])
    print_summary(len(tests), failures, skipped, started)
    return int(bool(failures))


def inner_jobs_for(jobs, test_count):
    """Bound nested parallelism inside child test scripts so running multiple
    tooling scripts concurrently does not oversubscribe small CI runners."""
    if jobs == 1:
        return 1
    if test_count <= 1:
        return None
    return max(1, min(4, jobs // 2))


def run_tests(tests, root, jobs=None):
    # Tests launch many short-lived Python processes. Keep their import cache
    # enabled and inside ignored target/, independent of the caller's shell.
    # Also inform nested parallel test runners that this runner already owns
    # their process group via start_new_session=True.
    env = dict(
        os.environ,
        PYTHONPYCACHEPREFIX=str((root / "target/python-cache").resolve()),
        SYQ_TOOLING_RUNNER_OWNS_PGROUP="1",
    )
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    if jobs is None:
        jobs = default_jobs()
    if jobs < 1:
        raise ToolError(f"--jobs must be at least 1, not {jobs}")
    inner = inner_jobs_for(jobs, len(tests))
    if inner is not None:
        existing = env.get("SYQ_TOOLING_INNER_JOBS")
        try:
            existing_int = int(existing) if existing is not None else None
        except ValueError:
            existing_int = None
        if existing_int is not None and existing_int >= 1:
            inner = min(inner, existing_int)
        env["SYQ_TOOLING_INNER_JOBS"] = str(inner)
    if jobs == 1 or len(tests) <= 1:
        return _run_serial(tests, root, env)
    return _run_parallel(tests, root, env, jobs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list discovered tests without running them")
    parser.add_argument(
        "--jobs", "-j", type=positive_int, default=None, metavar="N",
        help=f"maximum number of test scripts to run in parallel (default: {default_jobs()}; 1 for serial)",
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--quick", action="store_true",
                           help="run the measured cheap group (no builds or external services)")
    selection.add_argument("--group", nargs="+", default=[], metavar="NAME",
                           help=f"run the tests of these groups: {' '.join(GROUPS)}")
    args = parser.parse_args()
    tests = select_tests(ROOT, quick=args.quick, groups=args.group)
    if args.list:
        for test in tests:
            print(test.relative_to(ROOT))
        return 0
    if sys.platform == "linux":
        selected = {test.name for test in tests}
        # Starting rustup inside the namespace cannot install a missing
        # toolchain. Resolve the checkout's pin before the temporary crates.
        if selected & {"test-rust-test-timeouts.py", "test-release-readiness.py"}:
            channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
            status = subprocess.call(["cargo", "--version"], cwd=ROOT,
                                     env=dict(os.environ, RUSTUP_TOOLCHAIN=channel))
            if status:
                return status
        manifests = []
        if "test-release-tools.py" in selected and not os.getenv("SYQ_RELEASE_TOOLS_SYQ"):
            manifests.append("Cargo.toml")
        if "test-wind-tunnel-guest.py" in selected and os.uname().machine == "x86_64":
            manifests.append("tests/wind-tunnel/Cargo.toml")
        for manifest in manifests:
            status = subprocess.call(["cargo", "fetch", "--locked", "--manifest-path", manifest],
                                     cwd=ROOT)
            if status:
                return status
    return run_tests(tests, ROOT, jobs=args.jobs)


if __name__ == "__main__":
    sys.exit(report_errors(main))
