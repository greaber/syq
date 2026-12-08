#!/usr/bin/env python3
"""Exercise the manual lab's checks without requiring network namespaces."""
import importlib.util
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from support import SCRIPTS
from tooling import ToolError

spec = importlib.util.spec_from_file_location("netem", SCRIPTS / "test-netem-chaos.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class NetemTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_seeded_tree_and_integrity(self):
        src, dst = self.root / "source", self.root / "destination"
        with patch.object(lab, "MEDIUM", 4096):
            lab.fixture(src, 7)
            lab.fixture(dst, 7)
        expected = lab.manifest(src)
        lab.verify(expected, dst)
        for damage in ("truncate", "same-size", "missing", "extra", "symlink"):
            with self.subTest(damage=damage):
                shutil.rmtree(dst)
                shutil.copytree(src, dst)
                file = dst / "nested/medium"
                if damage == "truncate":
                    file.write_bytes(b"")
                elif damage == "same-size":
                    file.write_bytes(bytes(4096))
                elif damage == "missing":
                    (dst / "nested/empty").unlink()
                elif damage == "extra":
                    (dst / "extra").touch()
                else:
                    file.unlink()
                    file.symlink_to(src / "nested/medium")
                with self.assertRaises(ToolError):
                    lab.verify(expected, dst)

    def test_worker_refuses_host_namespace_before_configuring_loopback(self):
        with patch.object(lab, "configure") as configure:
            with self.assertRaisesRegex(ToolError, "private network"):
                lab.worker(None, self.root)
            configure.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux resource accounting")
    def test_timeout_and_interruption_have_distinct_results(self):
        for interrupt in (False, True):
            with self.subTest(interrupt=interrupt), patch.object(
                    lab, "loopback_bytes", side_effect=[0, 2 << 20, 2 << 20]):
                result = lab.attempt([sys.executable, "-c", "import time; time.sleep(30)"],
                                     os.environ, self.root / "log", interrupt,
                                     time.monotonic() + (5.0 if interrupt else 0.1))
                self.assertEqual(result["exit_status"], -signal.SIGKILL)
                self.assertEqual(result["interrupted"], interrupt)
                self.assertEqual(result["timed_out"], not interrupt)

    def test_configuration_failure_is_a_prerequisite_error(self):
        with self.assertRaises(ToolError) as raised:
            lab.configure([sys.executable, "-c", "raise SystemExit(1)"])
        self.assertEqual(raised.exception.status, 2)


if __name__ == "__main__":
    unittest.main()
