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
                          "test-release-tools.py"])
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
            first = root / "test-a.py"
            second = root / "test-b.py"
            third = root / "test-c.py"
            first.write_text(sleeper.format(pidfile="a.pid"))
            second.write_text(sleeper.format(pidfile="b.pid"))
            third.write_text("from pathlib import Path; Path('third-ran').write_text('yes')\n")
            driver = (
                "import importlib.util, sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(SCRIPTS)!r})\n"
                f"spec = importlib.util.spec_from_file_location('runner', {str(SCRIPTS / 'run-tooling-tests.py')!r})\n"
                "runner = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(runner)\n"
                f"root = Path({str(root)!r})\n"
                "sys.exit(runner.run_tests(runner.discover(root), root, jobs=2))\n"
            )
            proc = subprocess.Popen([sys.executable, "-c", driver],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            pids = []
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if (root / "a.pid").exists() and (root / "b.pid").exists():
                        a_text = (root / "a.pid").read_text().strip()
                        b_text = (root / "b.pid").read_text().strip()
                        if a_text and b_text:
                            pids = [int(a_text), int(b_text)]
                            break
                    if proc.poll() is not None:
                        stdout, stderr = proc.communicate()
                        self.fail(f"runner exited early ({proc.returncode}): {stdout}{stderr}")
                    time.sleep(0.05)
                self.assertEqual(len(pids), 2, "child processes did not start in time")
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stdout + stderr)
                self.assertFalse((root / "third-ran").exists())
                for pid in pids:
                    reap_deadline = time.monotonic() + 2
                    state = ""
                    while time.monotonic() < reap_deadline:
                        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)],
                                               capture_output=True, text=True).stdout.strip()
                        if not state or state.startswith("Z"):
                            break
                        time.sleep(0.05)
                    self.assertTrue(not state or state.startswith("Z"),
                                    f"grandchild {pid} survived with state {state!r}")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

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
