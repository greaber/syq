#!/usr/bin/env python3
"""The Linux test runners isolate both discovery and execution."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from support import SCRIPTS
from test_network import container, isolated
from tooling import ToolError

spec = importlib.util.spec_from_file_location("rust_tests", SCRIPTS / "test.py")
rust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rust)


@unittest.skipUnless(sys.platform == "linux", "Linux network namespaces")
class TestNetwork(unittest.TestCase):
    def test_only_loopback_even_in_a_child(self):
        # No packet needs to leave the machine to test the boundary.
        probe = """
import json, os, socket, subprocess, sys
assert os.stat('/proc/self/ns/net').st_ino != int(sys.argv[1])
# The inherited sysfs mount can still describe the host's network.
links = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "up"]))
assert [link["ifname"] for link in links] == ["lo"]
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    with socket.create_connection(listener.getsockname(), timeout=2):
        listener.accept()[0].close()
"""
        parent = str(os.stat("/proc/self/ns/net").st_ino)
        subprocess.run(isolated([sys.executable, "-c", probe, parent]), check=True, timeout=15)

    def test_setup_failure_does_not_run_the_command(self):
        with tempfile.TemporaryDirectory() as work:
            sentinel = Path(work, "ran")
            broken = Path(work, "ip")
            broken.write_text("#!/bin/sh\nexit 31\n")
            broken.chmod(0o755)
            result = subprocess.run(isolated(["touch", str(sentinel)]),
                                    env=dict(os.environ, PATH=work + ":" + os.environ["PATH"]))
            self.assertEqual(result.returncode, 31)
            self.assertFalse(sentinel.exists())

    def test_container_has_no_host_network_or_control_socket(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "fixtures"
            directory.mkdir()
            command = container(directory, mounts=[(directory, "/tmp/build/target")])
            self.assertTrue((Path(work) / "scratch/build/target").is_dir())
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertNotIn("--privileged", command)
        self.assertFalse(any("docker.sock" in arg for arg in command))
        self.assertNotIn("-p", command)
        for option in ("HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy="):
            self.assertIn(option, command)

    def run_rust(self, matches, *args, fail=0):
        bins = json.dumps({"rust-build-meta": {"target-directory": str(rust.ROOT / "target"),
                                               "build-directory": "/separate/build"}})
        cases = {name: {"filter-match": {"status": status}} for name, status in matches.items()}
        listing = json.dumps({"rust-suites": {"syq::local": {"testcases": cases}}})
        calls = []

        def run(*cmd, **kwargs):
            calls.append(cmd)
            if cmd[0] == "cargo":
                self.assertIn("--locked", cmd)
                if "nextest" in cmd:
                    self.assertIn("binaries-only", cmd)
                    return 0, bins
                self.assertIn("metadata", cmd)
                self.assertNotIn("--no-deps", cmd)
                return 0, "{}"
            self.assertIn(cmd[0], ("docker", "unshare"))
            if cmd[0] == "docker":
                self.assertIn("type=bind,src=/separate/build,dst=/separate/build,readonly", cmd)
                self.assertEqual(cmd[cmd.index("--network") + 1], "none")
                for name in ("SYQ_DST_SEED", "SYQ_DST_ITERS", "SYQ_DIFF_SEED", "SYQ_DIFF_SEEDS"):
                    self.assertEqual(cmd[cmd.index(name) - 1], "-e")
            if "list" in cmd:
                return 0, listing
            return fail if cmd[0] == "docker" else 0, None

        with patch.object(sys, "argv", ["test.py", *args]), patch.object(rust.shutil, "which", return_value="/nextest"), \
                patch.object(rust, "ForwardSignals") as children:
            children.return_value.run.side_effect = run
            return rust.main(), calls

    def test_target_symlink_outside_checkout(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "checkout"
            root.mkdir()
            build = Path(work).resolve() / "shared"
            build.mkdir()
            (root / "target").symlink_to(build, target_is_directory=True)
            with patch.object(rust, "ROOT", root), patch.object(os, "chdir"):
                _, calls = self.run_rust({"test": "matches"})
            self.assertIn(f"type=bind,src={build},dst={build},readonly", calls[2])

    def test_mixed_selection_and_failure(self):
        result, calls = self.run_rust({"remote::example": "matches", "mv::another": "matches"},
                                      "--test", "local", "-E", "test(example) | test(another)",
                                      "--profile", "full", "-j", "3", fail=100)
        self.assertEqual(result, 100)
        self.assertEqual([cmd[0] for cmd in calls], ["cargo", "cargo", "docker", "docker", "unshare"])
        self.assertIn("--test", calls[0])
        for cmd in calls[3:]:
            self.assertIn("full", cmd)
            self.assertIn("--test-threads", cmd)
            self.assertIn("(test(example) | test(another))", cmd[cmd.index("-E") + 1])

    def test_dependency_filter_and_clone_capable_filesystem(self):
        expression = "deps(=syq) & package(=syq-expr)"
        result, calls = self.run_rust({"name": "matches"}, "-E", expression)
        self.assertEqual(result, 0)
        for command in calls[2:]:
            self.assertIn(expression, command[command.index("-E") + 1])
        _, calls = self.run_rust({"sparse::a_sparse_source_is_cloned_in_place_too": "matches"})
        self.assertEqual(calls[-1][0], "unshare")

    def test_exact_name_and_unmatched_filters(self):
        result, calls = self.run_rust({"mv::example": "matches", "remote::another": "mismatch"},
                                      "--", "--exact", "mv::example")
        self.assertEqual(result, 0)
        self.assertEqual([cmd[0] for cmd in calls[2:]], ["docker", "unshare"])
        self.assertEqual(calls[-1][-3:], ("--", "--exact", "mv::example"))
        with self.assertRaisesRegex(ToolError, "no tests matched"):
            self.run_rust({"mv::example": "mismatch"}, "missing")


if __name__ == "__main__":
    unittest.main()
