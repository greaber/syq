#!/usr/bin/env python3
"""The pinned Rust runner times out one test and still executes later tests."""
from support import ROOT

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

IGNORE_ATTR_BODY = re.compile(r"^ignore(?:\s*=|$)")


def _balanced_parens(text):
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_string


def _split_cfg_clauses(expr):
    clauses = []
    depth = 0
    in_string = False
    escape = False
    start = 0
    for idx, ch in enumerate(expr):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            part = expr[start:idx].strip()
            if part:
                clauses.append(part)
            start = idx + 1
    tail = expr[start:].strip()
    if tail:
        clauses.append(tail)
    return clauses


def _is_macos_predicate(expr):
    """Return True only when target_os = \"macos\" is the sole predicate or a direct clause of all(...)."""
    expr = expr.strip()
    if re.fullmatch(r'target_os\s*=\s*"macos"', expr):
        return True
    if expr.startswith("all(") and expr.endswith(")"):
        inner = expr[4:-1]
        if _balanced_parens(inner):
            return any(_is_macos_predicate(clause) for clause in _split_cfg_clauses(inner))
    return False


def _extract_line_attributes(line):
    """Return list of (is_inner, body) for every Rust attribute on a line outside strings/comments."""
    attrs = []
    index = 0
    length = len(line)
    in_string = False
    escape = False
    while index < length:
        ch = line[index]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            index += 1
            continue
        if ch == "/" and index + 1 < length and line[index + 1] == "/":
            break
        if ch == '"':
            in_string = True
            index += 1
            continue
        if ch == "#":
            inner = index + 1 < length and line[index + 1] == "!"
            bracket = index + (2 if inner else 1)
            if bracket < length and line[bracket] == "[":
                depth = 0
                cursor = bracket
                attr_in_string = False
                attr_escape = False
                while cursor < length:
                    c = line[cursor]
                    if attr_in_string:
                        if attr_escape:
                            attr_escape = False
                        elif c == "\\":
                            attr_escape = True
                        elif c == '"':
                            attr_in_string = False
                    elif c == '"':
                        attr_in_string = True
                    elif c == "[":
                        depth += 1
                    elif c == "]":
                        depth -= 1
                        if depth == 0:
                            attrs.append((inner, line[bracket + 1:cursor].strip()))
                            index = cursor + 1
                            break
                    cursor += 1
                else:
                    break
                continue
        index += 1
    return attrs


def _attr_is_macos_cfg(body):
    if body.startswith("cfg(") and body.endswith(")"):
        inner = body[4:-1]
        if _balanced_parens(inner):
            return _is_macos_predicate(inner)
    return False


def _attr_ignores_on_linux(body):
    if IGNORE_ATTR_BODY.match(body):
        return True
    if body.startswith("cfg_attr(") and body.endswith(")"):
        inner = body[9:-1]
        if _balanced_parens(inner):
            clauses = _split_cfg_clauses(inner)
            if len(clauses) >= 2 and any(IGNORE_ATTR_BODY.match(clause) for clause in clauses[1:]):
                return not _is_macos_predicate(clauses[0])
    return False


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


def _module_is_macos_only(root, rel_path):
    """Return True when the module file is gated to macOS via inner #![cfg] or parent mod cfg."""
    text = (root / rel_path).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith("#!["):
            if any(inner and _attr_is_macos_cfg(body) for inner, body in _extract_line_attributes(line)):
                return True
            continue
        break
    parts = Path(rel_path).parts
    if len(parts) < 3 or parts[0] != "tests":
        return False
    parent = root / parts[0] / f"{parts[1]}.rs"
    if not parent.is_file():
        return False
    subpath = "/".join(parts[1:])
    stem = Path(rel_path).stem
    lines = parent.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        if f'#[path = "{subpath}"]' in line or re.match(rf"^\s*(?:pub\s+)?mod\s+{re.escape(stem)}\s*;", line):
            # Include attributes on the same line as well as preceding attribute lines.
            if any(not inner and _attr_is_macos_cfg(body) for inner, body in _extract_line_attributes(line)):
                return True
            back = index - 1
            while back >= 0:
                prev = lines[back].strip()
                if not prev or prev.startswith("//"):
                    back -= 1
                    continue
                if prev.startswith("#["):
                    if any(not inner and _attr_is_macos_cfg(body)
                           for inner, body in _extract_line_attributes(lines[back])):
                        return True
                    back -= 1
                    continue
                break
    return False


def _linux_ignored_lines(root, rel_path):
    """Return line numbers of #[ignore] / #[cfg_attr(..., ignore)] tests in rel_path that compile on Linux."""
    if _module_is_macos_only(root, rel_path):
        return []
    lines = (root / rel_path).read_text(encoding="utf-8").splitlines()
    found = []
    for index, line in enumerate(lines):
        attrs = _extract_line_attributes(line)
        if not any(not inner and _attr_ignores_on_linux(body) for inner, body in attrs):
            continue
        # Check attributes on the same line and adjacent attribute lines on the same item.
        macos_only = any(not inner and _attr_is_macos_cfg(body) for inner, body in attrs)
        if not macos_only:
            for step in (-1, 1):
                cursor = index + step
                while 0 <= cursor < len(lines):
                    stripped = lines[cursor].strip()
                    if not stripped or stripped.startswith("//"):
                        cursor += step
                        continue
                    if stripped.startswith("#["):
                        if any(not inner and _attr_is_macos_cfg(body)
                               for inner, body in _extract_line_attributes(lines[cursor])):
                            macos_only = True
                            break
                        cursor += step
                        continue
                    break
                if macos_only:
                    break
        if not macos_only:
            found.append(index + 1)
    return found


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
        if not rel_path.endswith(".rs") or rel_path.startswith("tests/wind-tunnel/"):
            continue
        lines = _linux_ignored_lines(root, rel_path)
        if lines and not _target_is_covered(run, rel_path):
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
            config = (ROOT / ".config/nextest.toml").read_text()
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
            (root / "tests/local.rs").write_text(
                '#[cfg(target_os = "macos")]\n'
                '#[path = "local/mac.rs"]\n'
                'mod mac;\n'
                '#[path = "local/lin.rs"]\n'
                'mod lin;\n',
                encoding="utf-8",
            )
            (root / "tests/local/mac.rs").write_text(
                '#[test]\n#[ignore = "mac only"]\nfn mac_only() {}\n',
                encoding="utf-8",
            )
            (root / "tests/local/lin.rs").write_text(
                '#[cfg(target_os = "macos")]\n#[test]\n#[ignore]\nfn item_mac_only() {}\n'
                '#[cfg(all(debug_assertions, target_os = "macos"))]\n#[test] #[ignore]\nfn all_mac_only() {}\n'
                '#[cfg(not(target_os = "macos"))]\n#[test]\n#[ignore]\nfn linux_only() {}\n'
                '#[cfg(any(target_os = "linux", target_os = "macos"))]\n#[test] #[ignore]\nfn both_os() {}\n'
                '#[test]\n#[cfg_attr(target_os = "linux", ignore)]\nfn linux_cfg_attr() {}\n'
                '#[test]\n#[cfg_attr(target_os = "macos", ignore)]\nfn mac_cfg_attr() {}\n',
                encoding="utf-8",
            )
            self.assertEqual(_linux_ignored_lines(root, "tests/local/mac.rs"), [])
            self.assertEqual(_linux_ignored_lines(root, "tests/local/lin.rs"), [10, 13, 16])
            narrow = _parse_cargo_targets(
                "cargo nextest run --locked --workspace --lib --bin syq --run-ignored only"
            )
            self.assertFalse(_target_is_covered(narrow, "tests/local/lin.rs"))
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
