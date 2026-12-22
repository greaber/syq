#!/usr/bin/env python3
"""Startup of the disposable object store used by S3 and real SSH tests."""
import importlib.util
import os
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from support import ROOT


def storage_checks():
    spec = importlib.util.spec_from_file_location("checks", ROOT / "tests/object-storage/check.py")
    checks = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {"AWS_ENDPOINT_URL_S3": "http://localhost", "SYQ_TEST_BUCKET": "fixture"}), \
            patch.object(sys, "argv", ["check.py", "syq"]):
        spec.loader.exec_module(checks)
    return checks


def failure(status):
    return HTTPError("http://localhost/fixture", status, "fixture", {}, None)


class StorageStartup(unittest.TestCase):
    def setUp(self):
        self.checks = storage_checks()
        self.clock = self.checks.time = Mock()
        self.clock.monotonic.return_value = 0
        self.clock.sleep.side_effect = self.advance
        self.health = self.enterContext(patch("urllib.request.urlopen"))
        self.health.return_value.__enter__.return_value.status = 200
        self.create = self.checks.request = Mock()

    def advance(self, seconds):
        self.clock.monotonic.return_value += seconds

    def test_ready_before_bucket_api(self):
        self.create.side_effect = [failure(503), None]
        self.checks.create_fixture_bucket(30)
        self.assertEqual([call.args for call in self.create.call_args_list], [("PUT",), ("PUT",)])

    def test_permanent_error_is_not_retried(self):
        for status in (403, 409, 500):
            with self.subTest(status=status):
                self.create.reset_mock()
                self.create.side_effect = failure(status)
                with self.assertRaises(HTTPError) as caught:
                    self.checks.create_fixture_bucket(30)
                self.assertEqual(caught.exception.code, status)
                self.create.assert_called_once()

    def test_lost_response_is_not_retried(self):
        self.create.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.checks.create_fixture_bucket(30)
        self.create.assert_called_once()

    def test_cancellation_stops_retries(self):
        self.create.side_effect = failure(503)
        with self.assertRaises(SystemExit):
            self.checks.create_fixture_bucket(60, Mock(side_effect=[None, SystemExit()]))
        self.create.assert_called_once()

    def test_cancel_during_final_wait_wins_over_timeout(self):
        self.health.side_effect = ConnectionRefusedError()
        with self.assertRaises(SystemExit):
            self.checks.create_fixture_bucket(0.25, Mock(side_effect=[None, SystemExit()]))
        self.assertEqual(self.clock.monotonic(), 0.25)
        self.create.assert_not_called()

    def test_bucket_creation_shares_readiness_deadline(self):
        self.health.side_effect = [ConnectionRefusedError(), self.health.return_value]
        self.create.side_effect = failure(503)
        with self.assertRaisesRegex(AssertionError, "503"):
            self.checks.create_fixture_bucket(1)
        self.create.assert_called_once_with("PUT", timeout=0.5)


if __name__ == "__main__":
    unittest.main()
