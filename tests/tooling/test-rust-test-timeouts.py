#!/usr/bin/env python3
"""The pinned Rust runner times out one test and still executes later tests."""
from support import ROOT, nextest_config_without_selection

import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import tempfile
import time
import tomllib
import unittest

IGNORED_TEST_RE = re.compile(r"#\[\s*(?:ignore\b|cfg_attr\([^\]]*\bignore\b)", re.DOTALL)
# Integration-test files whose ignored tests are macOS-only (covered by macos.yml).
MACOS_ONLY_IGNORED_FILES = frozenset({"tests/local/macos_metadata.rs"})


def _find_ignored_lines(root, rel_path):
    """Return line numbers of #[ignore] / #[cfg_attr(..., ignore)] attributes in rel_path."""
    text = (root / rel_path).read_text(encoding="utf-8")
    found = []
    for match in IGNORED_TEST_RE.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if "//" in text[line_start:match.start()]:
            continue
        found.append(text.count("\n", 0, match.start()) + 1)
    return found


def _parse_cargo_targets(command):
    tokens = shlex.split(command)
    packages = set()
    bins = set()
    tests = set()
    workspace = False
    all_targets = False
    lib = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            break
        if token == "--all-targets":
            all_targets = True
        elif token == "--workspace":
            workspace = True
        elif token == "--lib":
            lib = True
        elif token in ("-p", "--package") and index + 1 < len(tokens):
            packages.add(tokens[index + 1])
            index += 1
        elif token == "--bin" and index + 1 < len(tokens):
            bins.add(tokens[index + 1])
            index += 1
        elif token == "--test" and index + 1 < len(tokens):
            tests.add(tokens[index + 1])
            index += 1
        index += 1
    return {
        "all_targets": all_targets,
        "workspace": workspace,
        "packages": packages,
        "lib": lib,
        "bins": bins,
        "tests": tests,
    }


def _target_is_covered(selection, rel_path):
    parts = Path(rel_path).parts
    if parts[0] == "crates" and len(parts) >= 4:
        package = parts[1]
        if not (selection["workspace"] or package in selection["packages"]):
            return False
        if selection["all_targets"]:
            return True
        if parts[2] == "src":
            if len(parts) >= 5 and parts[3] == "bin":
                return Path(parts[4]).stem in selection["bins"]
            if parts[3] == "main.rs":
                return package in selection["bins"]
            return selection["lib"]
        if parts[2] == "tests":
            return Path(parts[3]).stem in selection["tests"]
        return False
    if parts[0] == "src":
        if not (selection["workspace"] or "syq" in selection["packages"]):
            return False
        if selection["all_targets"]:
            return True
        if len(parts) >= 3 and parts[1] == "bin":
            return Path(parts[2]).stem in selection["bins"]
        if rel_path == "src/lib.rs":
            return selection["lib"]
        if rel_path == "src/main.rs":
            return "syq" in selection["bins"]
        return selection["lib"] and "syq" in selection["bins"]
    if parts[0] == "tests" and len(parts) >= 2:
        if not (selection["workspace"] or "syq" in selection["packages"]):
            return False
        if selection["all_targets"]:
            return True
        return Path(parts[1]).stem in selection["tests"]
    return False


def assert_repository_checks_covers_linux_ignored_tests(testcase, root=ROOT):
    workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    job = workflow.split("\n  repository-checks:\n", 1)[1].split("\n  release-build:\n", 1)[0]
    build_step = job.split("- name: Build test binaries and the candidate syq\n", 1)[1].split("\n      - ", 1)[0]
    run_step = job.split("- name: Run ignored Linux tests\n", 1)[1].split("\n      - ", 1)[0]
    build_cmd = re.search(r"^\s*run:\s*(.+)$", build_step, re.M).group(1)
    run_cmd = re.search(r"^\s*run:\s*(.+)$", run_step, re.M).group(1)
    build = _parse_cargo_targets(build_cmd)
    run = _parse_cargo_targets(run_cmd)
    testcase.assertIn("--no-run", shlex.split(build_cmd))
    testcase.assertIn("--run-ignored", shlex.split(run_cmd))
    # Build step must compile `target/debug/syq` (via an integration test target
    # or --all-targets) and be a superset of what the ignored test step runs.
    testcase.assertTrue(build["all_targets"] or bool(build["tests"]),
                        f"repository-checks build does not build target/debug/syq: {build_cmd}")
    if not build["all_targets"]:
        testcase.assertTrue(build["workspace"] or run["packages"] <= build["packages"],
                            f"repository-checks build misses packages from run: {build_cmd}")
        if run["workspace"]:
            testcase.assertTrue(build["workspace"], build_cmd)
        if run["lib"]:
            testcase.assertTrue(build["lib"], build_cmd)
        testcase.assertTrue(run["bins"] <= build["bins"], build_cmd)
        testcase.assertTrue(run["tests"] <= build["tests"], build_cmd)

    tracked = subprocess.check_output(
        ["git", "ls-files", "--", "src", "crates", "tests"], cwd=root, text=True,
    ).splitlines()
    uncovered = []
    for rel_path in tracked:
        if (not rel_path.endswith(".rs")
                or rel_path.startswith("tests/wind-tunnel/")
                or rel_path in MACOS_ONLY_IGNORED_FILES
                or _target_is_covered(run, rel_path)):
            continue
        lines = _find_ignored_lines(root, rel_path)
        if lines:
            uncovered.append(f"{rel_path}:{','.join(str(n) for n in lines)}")
    testcase.assertEqual(
        uncovered, [],
        f"Linux #[ignore] tests outside ci.yml repository-checks ({run_cmd}): {uncovered}",
    )


class TimeoutTests(unittest.TestCase):
    def test_timeout_includes_cleanup_and_does_not_stop_later_tests(self):
        with tempfile.TemporaryDirectory(prefix="syq-test-timeout-") as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / ".config").mkdir()
            (root / "Cargo.toml").write_text(
                '[package]\nname = "timeout-fixture"\nversion = "0.0.0"\nedition = "2021"\n')
            # Exercise the real policy without taking two minutes per check.
            config = nextest_config_without_selection()
            self.assertIn('period = "30s", terminate-after = 4, grace-period = "5s"', config)
            (root / ".config/nextest.toml").write_text(
                config.replace('"30s"', '"100ms"').replace('"5s"', '"100ms"'))
            (root / "src/lib.rs").write_text(r'''
#[test]
fn a_stuck_destructor() {
    struct Stuck;
    impl Drop for Stuck {
        fn drop(&mut self) { loop { std::thread::park(); } }
    }
    std::fs::write("test-pid", std::process::id().to_string()).unwrap();
    // Exercise forced termination after the grace period too.
    unsafe extern "C" { fn signal(sig: i32, handler: usize) -> usize; }
    unsafe { signal(15, 1); } // SIGTERM, SIG_IGN on Linux and macOS.
    let _stuck = Stuck;
    panic!("failure before cleanup hangs");
}
#[test]
fn b_runs_after_timeout() {
    std::fs::write("later-test-ran", "yes").unwrap();
}
''')
            env = dict(os.environ)
            # The fixture is outside the checkout, where rustup cannot discover
            # our toolchain file. Do not depend on a global default being set.
            env["RUSTUP_TOOLCHAIN"] = tomllib.loads(
                (ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
            env.pop("CARGO_TARGET_DIR", None)
            env.pop("NEXTEST_PROFILE", None)
            subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root,
                           env=env, check=True)
            # Build first: the bound below is on running the tests, which a
            # loaded machine's compile would otherwise use up.
            build = subprocess.Popen(
                ["cargo", "nextest", "run", "--locked", "--offline", "--no-run"],
                cwd=root, env=env, stdout=subprocess.DEVNULL, start_new_session=True)
            try:
                self.assertEqual(build.wait(timeout=600), 0)
            finally:
                # A compiler left running would write into the directory
                # while it is removed.
                if build.poll() is None:
                    os.killpg(build.pid, signal.SIGKILL)
                    build.wait()
            process = subprocess.Popen(
                ["cargo", "nextest", "run", "--locked", "--offline", "--test-threads", "1"],
                cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True)
            started = time.monotonic()
            cleanup_needed = True
            try:
                output, _ = process.communicate(timeout=30)
                self.assertEqual(process.returncode, 100, output)
                self.assertIn("TIMEOUT", output)
                self.assertEqual((root / "later-test-ran").read_text(), "yes", output)
                pid = int((root / "test-pid").read_text())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
                cleanup_needed = False
                self.assertLess(time.monotonic() - started, 30, output)
            finally:
                # Also clean up if a broken runner fails this regression check.
                if cleanup_needed:
                    groups = [process.pid] if process.poll() is None else []
                    if (root / "test-pid").exists():
                        groups.append(int((root / "test-pid").read_text()))
                    for pid in groups:
                        try:
                            os.killpg(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                process.wait()

    def test_repository_checks_covers_every_linux_ignored_test(self):
        assert_repository_checks_covers_linux_ignored_tests(self)

    def test_ignored_test_guard_catches_uncovered_linux_tests(self):
        with tempfile.TemporaryDirectory(prefix="syq-ignored-guard-") as temporary:
            root = Path(temporary)
            (root / "tests/local").mkdir(parents=True)
            (root / "tests/local/sample.rs").write_text(
                '#[test]\n#[ignore]\nfn single_line() {}\n'
                '#[cfg(any(target_os = "linux", target_os = "macos"))]\n'
                '#[test] #[ignore]\nfn both_os() {}\n'
                '#[test]\n'
                '#[cfg_attr(\n'
                '    target_os = "linux",\n'
                '    ignore = "multiline rustfmt wrap"\n'
                ')]\n'
                'fn multiline_cfg_attr() {}\n'
                '// #[ignore]\n'
                '#[test]\nfn commented_out() {}\n',
                encoding="utf-8",
            )
            self.assertEqual(_find_ignored_lines(root, "tests/local/sample.rs"), [2, 5, 8])
            self.assertIn("tests/local/macos_metadata.rs", MACOS_ONLY_IGNORED_FILES)
            narrow = _parse_cargo_targets(
                "cargo nextest run --locked --workspace --lib --bin syq --run-ignored only"
            )
            self.assertFalse(_target_is_covered(narrow, "tests/local/sample.rs"))
            self.assertFalse(_target_is_covered(narrow, "src/bin/extra.rs"))
            self.assertFalse(_target_is_covered(narrow, "crates/syq-tune/src/bin/tool.rs"))
            self.assertTrue(_target_is_covered(narrow, "src/lib.rs"))
            self.assertTrue(_target_is_covered(narrow, "src/transfer/tests.rs"))
            self.assertTrue(_target_is_covered(narrow, "crates/syq-proto/src/udp/sim/paths.rs"))
            self.assertTrue(_target_is_covered(narrow, "crates/syq-tune/src/sim.rs"))
            with_extra = _parse_cargo_targets(
                "cargo nextest run --locked --workspace --lib --bin syq --bin extra --bin tool --run-ignored only"
            )
            self.assertTrue(_target_is_covered(with_extra, "src/bin/extra.rs"))
            self.assertTrue(_target_is_covered(with_extra, "crates/syq-tune/src/bin/tool.rs"))


if __name__ == "__main__":
    unittest.main()
