#!/usr/bin/env python3
"""New tooling tests are discovered; failures do not hide later results."""
from support import SCRIPTS

import contextlib
import importlib.util
import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tooling import ToolError

spec = importlib.util.spec_from_file_location("runner", SCRIPTS / "run-tooling-tests.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
spec = importlib.util.spec_from_file_location("ci_scope", SCRIPTS / "ci-scope.py")
ci_scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_scope)


class DiscoveryTests(unittest.TestCase):
    def test_new_tests_run_and_failures_do_not_stop_discovery(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-discovery-") as temporary:
            root = Path(temporary)
            (root / "support.py").write_text("raise AssertionError('not a test')\n")
            (root / "test-a.py").write_text("raise SystemExit(7)\n")
            (root / "test-b.sh").write_text("printf 'ran' > shell-result\n")
            handlers = {sig: signal.getsignal(sig) for sig in runner.ForwardSignals.SIGNALS}
            try:
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    self.assertEqual(runner.run_tests(runner.discover(root), root), 1)
                self.assertIn("1 passed, 1 failed", output.getvalue())
                self.assertEqual((root / "shell-result").read_text(), "ran")
                (root / "test-a.py").write_text("pass\n")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(runner.run_tests(runner.discover(root), root), 0)
            finally:
                for sig, handler in handlers.items():
                    signal.signal(sig, handler)

    def test_quick_selection_runs_harness_and_leaves_new_tests_in_full_suite(self):
        with tempfile.TemporaryDirectory(prefix="syq-quick-tests-") as temporary:
            root = Path(temporary)
            tooling = root / "tests/tooling"
            tooling.mkdir(parents=True)
            quick = tooling / "test-quick.py"
            quick.write_text("from pathlib import Path; Path('quick-ran').touch()\n")
            extra = tooling / "test-new.py"
            extra.write_text("raise AssertionError('expensive test ran')\n")
            harness = root / runner.HARNESS
            harness.parent.mkdir(parents=True)
            harness.write_text("from pathlib import Path; Path('harness-ran').touch()\n")
            with mock.patch.object(runner, "QUICK_TESTS", (
                    "tests/tooling/test-quick.py", str(runner.HARNESS))):
                selected = runner.select_tests(root, quick=True)
                self.assertEqual(selected, [quick, harness])
                self.assertEqual(set(runner.select_tests(root)), {quick, extra, harness})
                handlers = {sig: signal.getsignal(sig) for sig in runner.ForwardSignals.SIGNALS}
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(runner.run_tests(selected, root), 0)
                    self.assertTrue((root / "quick-ran").is_file())
                    self.assertTrue((root / "harness-ran").is_file())
                finally:
                    for sig, handler in handlers.items():
                        signal.signal(sig, handler)
                quick.unlink()
                with self.assertRaisesRegex(ToolError, "not in the full suite"):
                    runner.select_tests(root, quick=True)
            harness.unlink()
            with self.assertRaisesRegex(ToolError, "test not found"):
                runner.select_tests(root)

    def test_every_tooling_test_belongs_to_one_group(self):
        # CI runs tests by group after a merge; an ungrouped test would run only
        # in full and quick runs.
        root = SCRIPTS.parent
        grouped = [name for names in runner.GROUPS.values() for name in names]
        self.assertEqual(len(grouped), len(set(grouped)), "a test is in two groups")
        self.assertEqual(sorted(grouped),
                         [path.name for path in runner.discover(root / "tests/tooling")])
        self.assertEqual(set(runner.GROUPS), set(ci_scope.ALL_TOOLING.split()))
        self.assertLessEqual(ci_scope.MACOS_TOOLING, set(runner.GROUPS))
        # Selecting every group runs the whole tooling directory, in discovery order.
        self.assertEqual(runner.select_tests(root, groups=list(runner.GROUPS)),
                         runner.discover(root / "tests/tooling"))
        selected = runner.select_tests(root, groups=["release", "package"])
        self.assertEqual([path.name for path in selected],
                         ["test-cargo-package.py", "test-python-sdk-release-tools.py",
                          "test-release-profile.py", "test-release-tools.py"])
        with self.assertRaisesRegex(ToolError, "unknown group: bogus"):
            runner.select_tests(root, groups=["bogus"])

    def test_python_children_cache_imports_despite_the_callers_environment(self):
        with tempfile.TemporaryDirectory(prefix="syq-bytecode-test-") as temporary:
            root = Path(temporary)
            (root / "probe.py").write_text("VALUE = 42\n")
            (root / "nested.py").write_text("VALUE = 43\n")
            test = root / "test-cache.py"
            test.write_text(
                "import probe, subprocess, sys\n"
                "assert not sys.dont_write_bytecode\n"
                "assert probe.VALUE == 42\n"
                "subprocess.run([sys.executable, '-c', 'import nested; assert nested.VALUE == 43'], "
                "check=True)\n"
            )
            ambient = {"PYTHONDONTWRITEBYTECODE": "1",
                       "PYTHONPYCACHEPREFIX": str(root / "shell-cache")}
            handlers = {sig: signal.getsignal(sig) for sig in runner.ForwardSignals.SIGNALS}
            try:
                with mock.patch.dict(os.environ, ambient), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(runner.run_tests([test], root), 0)
                    cache = root / "target/python-cache"
                    compiled = [path for name in ("probe", "nested")
                                for path in cache.rglob(f"{name}.*.pyc")]
                    self.assertEqual(len(compiled), 2)
                    for path in compiled:
                        os.utime(path, ns=(1_000_000_000, 1_000_000_000))
                    self.assertEqual(runner.run_tests([test], root), 0)
                    self.assertTrue(all(path.stat().st_mtime_ns == 1_000_000_000
                                        for path in compiled), "cached imports were rewritten")
                    self.assertFalse((root / "shell-cache").exists())
                    self.assertFalse((root / "__pycache__").exists())
                    self.assertEqual(os.environ["PYTHONDONTWRITEBYTECODE"], "1")
                    self.assertEqual(os.environ["PYTHONPYCACHEPREFIX"], ambient["PYTHONPYCACHEPREFIX"])
            finally:
                for sig, handler in handlers.items():
                    signal.signal(sig, handler)

    def test_empty_directory_and_unknown_test_type_are_errors(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-discovery-") as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ToolError, "no tooling tests"):
                runner.discover(root)
            (root / "test-new.rb").write_text("")
            with self.assertRaisesRegex(ToolError, "unknown tooling test type"):
                runner.discover(root)


class ParallelRunnerTests(unittest.TestCase):
    def test_parallel_runs_concurrently_without_interleaving_output(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-parallel-") as temporary:
            root = Path(temporary)
            script = (
                "from pathlib import Path\n"
                "import sys, time\n"
                "me, other = {me!r}, {other!r}\n"
                "Path(f'started-{{me}}').write_text('1')\n"
                "deadline = time.monotonic() + 5\n"
                "while not Path(f'started-{{other}}').exists():\n"
                "    if time.monotonic() > deadline:\n"
                "        raise SystemExit('did not run in parallel')\n"
                "    time.sleep(0.02)\n"
                "for i in range(5):\n"
                "    print(f'{{me}}-line-{{i}}', flush=True)\n"
                "    time.sleep(0.02)\n"
            )
            one = root / "test-one.py"
            two = root / "test-two.py"
            one.write_text(script.format(me="one", other="two"))
            two.write_text(script.format(me="two", other="one"))
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                status = runner.run_tests([one, two], root, jobs=2)
            text = output.getvalue()
            self.assertEqual(status, 0, text)
            self.assertIn("2 passed, 0 failed", text)
            lines = text.splitlines()
            for name, tag in (("test-one.py", "one"), ("test-two.py", "two")):
                start = lines.index(f"Running {name}")
                end = next(i for i in range(start + 1, len(lines))
                           if lines[i].startswith(f"{name}: passed "))
                self.assertEqual(lines[start + 1:end], [f"{tag}-line-{i}" for i in range(5)])

    def test_jobs_1_runs_serially_without_overlap(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-serial-") as temporary:
            root = Path(temporary)
            script = (
                "from pathlib import Path\n"
                "import time\n"
                "lock = Path('active')\n"
                "assert not lock.exists(), 'overlapping execution'\n"
                "lock.write_text({name!r})\n"
                "time.sleep(0.05)\n"
                "lock.unlink()\n"
                "with open('order', 'a') as log:\n"
                "    log.write({name!r} + '\\n')\n"
            )
            first = root / "test-first.py"
            second = root / "test-second.py"
            first.write_text(script.format(name="first"))
            second.write_text(script.format(name="second"))
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                status = runner.run_tests([first, second], root, jobs=1)
            self.assertEqual(status, 0, output.getvalue())
            self.assertEqual((root / "order").read_text().splitlines(), ["first", "second"])

    def test_release_tools_waits_for_cargo_package_in_parallel_and_serial(self):
        for jobs in (4, 1):
            with self.subTest(jobs=jobs), tempfile.TemporaryDirectory(prefix="syq-tooling-dep-") as temporary:
                root = Path(temporary)
                pkg = root / "test-cargo-package.py"
                rel = root / "test-release-tools.py"
                pkg.write_text(
                    "from pathlib import Path\n"
                    "import time\n"
                    "time.sleep(0.15)\n"
                    "Path('built-syq').write_text('ready')\n"
                )
                rel.write_text(
                    "from pathlib import Path\n"
                    "assert Path('built-syq').read_text() == 'ready'\n"
                    "Path('release-ran').write_text('ok')\n"
                )
                output = io.StringIO()
                # Pass release-tools before cargo-package to prove dependency scheduling,
                # not input order, enforces the wait.
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    status = runner.run_tests([rel, pkg], root, jobs=jobs)
                self.assertEqual(status, 0, output.getvalue())
                self.assertEqual((root / "release-ran").read_text(), "ok")

    def test_failed_cargo_package_handles_release_tools_syq_cleanly(self):
        for jobs in (2, 1):
            with self.subTest(case="missing-package-identity", jobs=jobs), \
                    tempfile.TemporaryDirectory(prefix="syq-tooling-skip-") as temporary:
                root = Path(temporary)
                pkg = root / "test-cargo-package.py"
                rel = root / "test-release-tools.py"
                pkg.write_text("raise SystemExit(1)\n")
                rel.write_text("from pathlib import Path; Path('ran').write_text('yes')\n")
                missing_syq = str(root / "target/package-identity/debug/syq")
                output = io.StringIO()
                with mock.patch.dict(os.environ, {"SYQ_RELEASE_TOOLS_SYQ": missing_syq}), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    status = runner.run_tests([pkg, rel], root, jobs=jobs)
                text = output.getvalue()
                self.assertEqual(status, 1)
                self.assertFalse((root / "ran").exists())
                self.assertIn("test-release-tools.py: skipped", text)
                self.assertIn("0 passed, 1 failed, 1 skipped", text)

        # When SYQ_RELEASE_TOOLS_SYQ is unset, points outside package-identity,
        # or already exists as an executable, test-release-tools.py still runs.
        for case, setup_env in (
            ("unset", lambda root: None),
            ("other-path", lambda root: str(root / "target/debug/syq")),
            ("unrelated-package-identity-dir", lambda root: str(root / "package-identity/unrelated/syq")),
            ("existing-package-identity", lambda root: self._write_executable(
                root / "target/package-identity/debug/syq")),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="syq-tooling-noskip-") as temporary:
                root = Path(temporary)
                pkg = root / "test-cargo-package.py"
                rel = root / "test-release-tools.py"
                pkg.write_text("raise SystemExit(1)\n")
                rel.write_text("from pathlib import Path; Path('ran').write_text('yes')\n")
                env_val = setup_env(root)
                patch = {"SYQ_RELEASE_TOOLS_SYQ": env_val} if env_val is not None else {}
                output = io.StringIO()
                with mock.patch.dict(os.environ, patch):
                    if env_val is None:
                        os.environ.pop("SYQ_RELEASE_TOOLS_SYQ", None)
                    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                        status = runner.run_tests([pkg, rel], root, jobs=2)
                self.assertEqual(status, 1)
                self.assertTrue((root / "ran").exists(), output.getvalue())
                self.assertIn("1 passed, 1 failed", output.getvalue())

    @staticmethod
    def _write_executable(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o755)
        return str(path)

    @staticmethod
    def _pid_alive(pid):
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)],
                               capture_output=True, text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")

    def _wait_pids_dead(self, alive_pids, timeout=2.0):
        deadline = time.monotonic() + timeout
        while alive_pids and time.monotonic() < deadline:
            for pid in list(alive_pids):
                if not self._pid_alive(pid):
                    alive_pids.discard(pid)
            if alive_pids:
                time.sleep(0.05)
        self.assertEqual(alive_pids, set(), f"processes survived: {alive_pids}")

    @staticmethod
    def _runner_driver(root, jobs, grace=None):
        grace_line = f"runner.SHUTDOWN_GRACE_SECONDS = {grace!r}\n" if grace is not None else ""
        return (
            "import importlib.util, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(SCRIPTS)!r})\n"
            f"spec = importlib.util.spec_from_file_location('runner', {str(SCRIPTS / 'run-tooling-tests.py')!r})\n"
            "runner = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(runner)\n"
            + grace_line
            + f"root = Path({str(root)!r})\n"
            f"sys.exit(runner.run_tests(runner.discover(root), root, jobs={jobs!r}))\n"
        )

    def _wait_for_pidfiles(self, proc, paths, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            values = []
            for path in paths:
                if path.exists():
                    text = path.read_text().strip()
                    if text:
                        values.append(int(text))
            if len(values) == len(paths):
                return values
            if proc.poll() is not None:
                stdout, stderr = proc.communicate()
                self.fail(f"runner exited early ({proc.returncode}): {stdout}{stderr}")
            time.sleep(0.05)
        self.fail(f"pidfiles did not appear within {timeout}s: {paths}")

    def test_parallel_forwards_signal_to_child_process_groups(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-sig-") as temporary:
            root = Path(temporary)
            sleeper = (
                "from pathlib import Path\n"
                "import subprocess\n"
                "child = subprocess.Popen(['sleep', '30'])\n"
                "Path({pidfile!r}).write_text(str(child.pid))\n"
                "child.wait()\n"
            )
            (root / "test-a.py").write_text(sleeper.format(pidfile="a.pid"))
            (root / "test-b.py").write_text(sleeper.format(pidfile="b.pid"))
            (root / "test-c.py").write_text("from pathlib import Path; Path('third-ran').write_text('yes')\n")
            proc = subprocess.Popen([sys.executable, "-c", self._runner_driver(root, jobs=2)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            alive_pids = set()
            try:
                alive_pids.update(self._wait_for_pidfiles(proc, [root / "a.pid", root / "b.pid"]))
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stdout + stderr)
                self.assertFalse((root / "third-ran").exists())
                self._wait_pids_dead(alive_pids)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for pid in list(alive_pids):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_parallel_escalates_sigkill_when_child_ignores_sigterm(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-sigkill-") as temporary:
            root = Path(temporary)
            stubborn = (
                "from pathlib import Path\n"
                "import os, signal, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "Path({pidfile!r}).write_text(str(os.getpid()))\n"
                "time.sleep(30)\n"
            )
            (root / "test-a.py").write_text(stubborn.format(pidfile="a.pid"))
            (root / "test-b.py").write_text(stubborn.format(pidfile="b.pid"))
            (root / "test-c.py").write_text("from pathlib import Path; Path('third-ran').write_text('yes')\n")
            proc = subprocess.Popen(
                [sys.executable, "-c", self._runner_driver(root, jobs=2, grace=0.2)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            alive_pids = set()
            try:
                alive_pids.update(self._wait_for_pidfiles(proc, [root / "a.pid", root / "b.pid"]))
                started = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertLess(time.monotonic() - started, 5.0)
                self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stdout + stderr)
                self.assertFalse((root / "third-ran").exists())
                self._wait_pids_dead(alive_pids)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for pid in list(alive_pids):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_grandchild_surviving_leader_exit_is_killed_in_group(self):
        for jobs in (2, 1):
            with self.subTest(jobs=jobs), tempfile.TemporaryDirectory(prefix="syq-tooling-orphan-") as temporary:
                root = Path(temporary)
                grandchild_code = (
                    "import os, pathlib, signal, time; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "pathlib.Path('grandchild.pid').write_text(str(os.getpid())); "
                    "time.sleep(30)"
                )
                leader = (
                    "import signal, subprocess, sys, time\n"
                    "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                    f"subprocess.Popen([sys.executable, '-c', {grandchild_code!r}])\n"
                    "time.sleep(30)\n"
                )
                (root / "test-a.py").write_text(leader)
                (root / "test-b.py").write_text("import time; time.sleep(30)\n")
                proc = subprocess.Popen(
                    [sys.executable, "-c", self._runner_driver(root, jobs=jobs, grace=0.2)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                alive_pids = set()
                try:
                    alive_pids.update(self._wait_for_pidfiles(proc, [root / "grandchild.pid"]))
                    started = time.monotonic()
                    proc.send_signal(signal.SIGTERM)
                    stdout, stderr = proc.communicate(timeout=5)
                    self.assertLess(time.monotonic() - started, 5.0)
                    self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stdout + stderr)
                    self._wait_pids_dead(alive_pids)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    for pid in list(alive_pids):
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass

    def test_serial_jobs_1_forwards_signal_and_bounds_inner_jobs(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-serial-sig-") as temporary:
            root = Path(temporary)
            (root / "test-a.py").write_text(
                "from pathlib import Path\n"
                "import subprocess\n"
                "child = subprocess.Popen(['sleep', '30'])\n"
                "Path('child.pid').write_text(str(child.pid))\n"
                "child.wait()\n"
            )
            (root / "test-b.py").write_text("from pathlib import Path; Path('second-ran').write_text('yes')\n")
            proc = subprocess.Popen(
                [sys.executable, "-c", self._runner_driver(root, jobs=1, grace=0.2)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            alive_pids = set()
            try:
                alive_pids.update(self._wait_for_pidfiles(proc, [root / "child.pid"]))
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stdout + stderr)
                self.assertFalse((root / "second-ran").exists())
                self._wait_pids_dead(alive_pids)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for pid in list(alive_pids):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

        # SYQ_TOOLING_INNER_JOBS: 1 for --jobs 1, bounded for parallel multi-test,
        # unset for single-test parallel invocation.
        with tempfile.TemporaryDirectory(prefix="syq-tooling-inner-") as temporary:
            root = Path(temporary)
            probe = (
                "from pathlib import Path\n"
                "import os\n"
                "Path({out!r}).write_text(os.environ.get('SYQ_TOOLING_INNER_JOBS', 'UNSET'))\n"
            )
            t1 = root / "test-one.py"
            t2 = root / "test-two.py"
            t1.write_text(probe.format(out="one.txt"))
            t2.write_text(probe.format(out="two.txt"))
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SYQ_TOOLING_INNER_JOBS", None)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(runner.run_tests([t1, t2], root, jobs=1), 0)
                self.assertEqual((root / "one.txt").read_text(), "1")
                self.assertEqual((root / "two.txt").read_text(), "1")

                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(runner.run_tests([t1, t2], root, jobs=4), 0)
                self.assertEqual((root / "one.txt").read_text(), "2")
                self.assertEqual((root / "two.txt").read_text(), "2")

                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(runner.run_tests([t1], root, jobs=4), 0)
                self.assertEqual((root / "one.txt").read_text(), "UNSET")

    def test_try_benchmark_parallel_discovery_skips_and_signal_cancellation(self):
        bench_path = SCRIPTS.parent / "tests/tooling/test-try-benchmark.py"
        with tempfile.TemporaryDirectory(prefix="syq-bench-parallel-") as temporary:
            root = Path(temporary)
            # 1) Dynamic discovery across multiple TestCase classes + skip reporting.
            fixture = root / "fixture_discover.py"
            fixture.write_text(
                "import importlib.util, os, sys, unittest\n"
                f"sys.path.insert(0, {str(SCRIPTS.parent / 'tests/tooling')!r})\n"
                f"spec = importlib.util.spec_from_file_location('tb', {str(bench_path)!r})\n"
                "tb = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(tb)\n"
                "class FirstSuite(unittest.TestCase):\n"
                "    def test_ok_one(self): pass\n"
                "    @unittest.skip('expected skip')\n"
                "    def test_skipped(self): self.fail('should skip')\n"
                "class SecondSuite(unittest.TestCase):\n"
                "    def test_ok_two(self): pass\n"
                "if __name__ == '__main__':\n"
                "    if os.environ.get('_SYQ_TRY_BENCHMARK_WORKER') == '1':\n"
                "        sys.exit(tb.run_worker(sys.argv[1:], module=sys.modules[__name__]))\n"
                "    sys.exit(tb.run_parallel(max_workers=2, module=sys.modules[__name__],\n"
                "                             script_path=__file__, batch_size=1))\n"
            )
            result = subprocess.run([sys.executable, str(fixture)],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Ran 3 tests", result.stderr)
            self.assertIn("OK (skipped=1)", result.stderr)

            # 2) SIGINT and SIGTERM cancel queued batches and reap active workers.
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(signal=sig.name):
                    markers = root / f"markers-{sig.name}"
                    markers.mkdir()
                    cancel_fixture = root / f"fixture_cancel_{sig.name}.py"
                    cancel_fixture.write_text(
                        "import importlib.util, os, pathlib, subprocess, sys, unittest\n"
                        f"sys.path.insert(0, {str(SCRIPTS.parent / 'tests/tooling')!r})\n"
                        f"spec = importlib.util.spec_from_file_location('tb', {str(bench_path)!r})\n"
                        "tb = importlib.util.module_from_spec(spec)\n"
                        "spec.loader.exec_module(tb)\n"
                        f"MARKERS = pathlib.Path({str(markers)!r})\n"
                        "class SlowSuite(unittest.TestCase):\n"
                        "    def _hang(self, name):\n"
                        "        child = subprocess.Popen(['sleep', '30'])\n"
                        "        (MARKERS / f'{name}.pid').write_text(str(child.pid))\n"
                        "        child.wait()\n"
                        "    def test_1(self): self._hang('t1')\n"
                        "    def test_2(self): self._hang('t2')\n"
                        "    def test_3(self): self._hang('t3')\n"
                        "    def test_4(self): self._hang('t4')\n"
                        "    def test_5(self): self._hang('t5')\n"
                        "    def test_6(self): self._hang('t6')\n"
                        "if __name__ == '__main__':\n"
                        "    if os.environ.get('_SYQ_TRY_BENCHMARK_WORKER') == '1':\n"
                        "        sys.exit(tb.run_worker(sys.argv[1:], module=sys.modules[__name__]))\n"
                        "    sys.exit(tb.run_parallel(max_workers=2, module=sys.modules[__name__],\n"
                        "                             script_path=__file__, batch_size=1,\n"
                        "                             grace_seconds=0.3))\n"
                    )
                    cancel_env = dict(os.environ)
                    cancel_env.pop("SYQ_TOOLING_RUNNER_OWNS_PGROUP", None)
                    proc = subprocess.Popen([sys.executable, str(cancel_fixture)],
                                            env=cancel_env,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    alive_pids = set()
                    try:
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            pidfiles = sorted(markers.glob("*.pid"))
                            pids = [int(p.read_text().strip()) for p in pidfiles if p.read_text().strip()]
                            if len(pids) >= 2:
                                alive_pids.update(pids)
                                break
                            if proc.poll() is not None:
                                out, err = proc.communicate()
                                self.fail(f"exited early ({proc.returncode}): {out}{err}")
                            time.sleep(0.05)
                        self.assertEqual(len(alive_pids), 2)
                        proc.send_signal(sig)
                        out, err = proc.communicate(timeout=5)
                        self.assertEqual(proc.returncode, 128 + sig, out + err)
                        # Queued batches (3..6) must never have launched.
                        started_files = list(markers.glob("*.pid"))
                        self.assertLessEqual(len(started_files), 2, started_files)
                        self._wait_pids_dead(alive_pids)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait()
                        for pid in list(alive_pids):
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass

            # 3) Empty discovery returns exit code 5 (matching Python unittest).
            empty_fixture = root / "fixture_empty.py"
            empty_fixture.write_text(
                "import importlib.util, sys\n"
                f"sys.path.insert(0, {str(SCRIPTS.parent / 'tests/tooling')!r})\n"
                f"spec = importlib.util.spec_from_file_location('tb', {str(bench_path)!r})\n"
                "tb = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(tb)\n"
                "sys.exit(tb.run_parallel(module=sys.modules[__name__], script_path=__file__))\n"
            )
            empty_result = subprocess.run([sys.executable, str(empty_fixture)],
                                          capture_output=True, text=True, timeout=15)
            self.assertEqual(empty_result.returncode, 5, empty_result.stdout + empty_result.stderr)
            self.assertIn("NO TESTS RAN", empty_result.stderr)

    def test_nested_double_interrupt_kills_sigterm_ignoring_benchmark_worker(self):
        bench_path = SCRIPTS.parent / "tests/tooling/test-try-benchmark.py"
        with tempfile.TemporaryDirectory(prefix="syq-nested-cancel-") as temporary:
            root = Path(temporary)
            markers = root / "markers"
            markers.mkdir()
            grandchild_pid = str(markers / "grandchild.pid")
            grandchild_code = (
                "import os, pathlib, signal, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"pathlib.Path({grandchild_pid!r}).write_text(str(os.getpid())); "
                "time.sleep(30)"
            )
            (root / "test-try-benchmark.py").write_text(
                "import importlib.util, os, pathlib, signal, subprocess, sys, unittest\n"
                f"sys.path.insert(0, {str(SCRIPTS.parent / 'tests/tooling')!r})\n"
                f"spec = importlib.util.spec_from_file_location('tb', {str(bench_path)!r})\n"
                "tb = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(tb)\n"
                f"MARKERS = pathlib.Path({str(markers)!r})\n"
                "class StubbornSuite(unittest.TestCase):\n"
                "    def test_stubborn(self):\n"
                "        signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"        child = subprocess.Popen([sys.executable, '-c', {grandchild_code!r}])\n"
                "        (MARKERS / 'worker.pid').write_text(str(os.getpid()))\n"
                "        child.wait()\n"
                "if __name__ == '__main__':\n"
                "    if os.environ.get('_SYQ_TRY_BENCHMARK_WORKER') == '1':\n"
                "        sys.exit(tb.run_worker(sys.argv[1:], module=sys.modules[__name__]))\n"
                "    sys.exit(tb.run_parallel(max_workers=2, module=sys.modules[__name__],\n"
                "                             script_path=__file__, batch_size=1))\n"
            )
            (root / "test-other.py").write_text("import time; time.sleep(30)\n")
            proc_env = dict(os.environ, TMPDIR=str(root), TEMP=str(root), TMP=str(root))
            proc = subprocess.Popen(
                [sys.executable, "-c", self._runner_driver(root, jobs=2)],
                env=proc_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            alive_pids = set()
            try:
                alive_pids.update(self._wait_for_pidfiles(
                    proc, [markers / "worker.pid", markers / "grandchild.pid"],
                ))
                started = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                time.sleep(0.1)
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=5)
                self.assertLess(time.monotonic() - started, 5.0)
                self.assertEqual(proc.returncode, 128 + signal.SIGTERM, out + err)
                self._wait_pids_dead(alive_pids)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for pid in list(alive_pids):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_try_benchmark_sigint_cleans_all_scratch_dirs_in_tmpdir(self):
        bench_path = SCRIPTS.parent / "tests/tooling/test-try-benchmark.py"
        with tempfile.TemporaryDirectory(prefix="syq-bench-tmpdir-") as temporary:
            tmpdir = Path(temporary)
            env = dict(os.environ, TMPDIR=str(tmpdir), SYQ_TOOLING_INNER_JOBS="2")
            env.pop("SYQ_TOOLING_RUNNER_OWNS_PGROUP", None)
            proc = subprocess.Popen(
                [sys.executable, str(bench_path)],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 15
                saw_scratch = False
                while time.monotonic() < deadline:
                    if list(tmpdir.rglob("syq-benchmark-test-*")):
                        saw_scratch = True
                        break
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(f"test-try-benchmark exited early ({proc.returncode}): {out}{err}")
                    time.sleep(0.05)
                self.assertTrue(saw_scratch, "no syq-benchmark-test-* directory appeared")
                proc.send_signal(signal.SIGINT)
                # Longer than it lets the scripts clean up.
                out, err = proc.communicate(timeout=60)
                self.assertEqual(proc.returncode, 128 + signal.SIGINT, out + err)
                self.assertEqual(list(tmpdir.iterdir()), [],
                                 f"scratch directories leaked in TMPDIR: {list(tmpdir.rglob('*'))}")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    def test_parallel_progress_and_launch_error_handling(self):
        with tempfile.TemporaryDirectory(prefix="syq-tooling-progress-") as temporary:
            root = Path(temporary)
            (root / "test-a.py").write_text("import time; time.sleep(0.3)\n")
            (root / "test-b.py").write_text("import time; time.sleep(0.3)\n")
            output = io.StringIO()
            with mock.patch.object(runner, "PROGRESS_INTERVAL", 0.1), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                status = runner.run_tests(runner.discover(root), root, jobs=2)
            text = output.getvalue()
            self.assertEqual(status, 0, text)
            self.assertIn("running:", text)

        with tempfile.TemporaryDirectory(prefix="syq-tooling-oserror-") as temporary:
            root = Path(temporary)
            (root / "test-ok.py").write_text("print('ok')\n")
            (root / "test-bad.sh").write_text("echo nope\n")
            output = io.StringIO()
            with mock.patch.dict(runner.INTERPRETERS, {".sh": ["/nonexistent-syq-test-shell"]}), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                status = runner.run_tests(runner.discover(root), root, jobs=2)
            text = output.getvalue()
            self.assertEqual(status, 1, text)
            self.assertIn("1 passed, 1 failed", text)
            self.assertIn("test-bad.sh: FAILED", text)

    def test_cli_rejects_invalid_jobs(self):
        for bad in ("0", "-1", "abc"):
            with self.subTest(jobs=bad):
                result = subprocess.run(
                    [sys.executable, str(SCRIPTS / "run-tooling-tests.py"), "--list", "--jobs", bad],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("positive integer", result.stderr)


if __name__ == "__main__":
    unittest.main()
