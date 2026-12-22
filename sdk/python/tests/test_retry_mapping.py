"""Exercise the documented retry example, including failures late in the input."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest import mock

from support import resolved_temporary_directory


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "sdk/python/examples/retry_mapping.py"
FIXTURE = ROOT / "tests/fixtures/automation/partial.ndjson"
EXECUTABLE = os.environ.get("SYQ_CANDIDATE_EXECUTABLE")
prepare = runpy.run_path(str(SCRIPT))["prepare"]


def ndjson(*records):
    return "".join(json.dumps(record) + "\n" for record in records)


class RetryMappingTests(unittest.TestCase):
    def setUp(self):
        temporary = resolved_temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manifest = self.root / "big.ndjson"
        self.results = self.root / "r.ndjson"
        self.output = self.root / "retry.ndjson"
        self.header, self.error, self.failure, self.success, self.result = (
            json.loads(line) for line in FIXTURE.read_bytes().splitlines()
        )
        self.entry = {key: self.failure[key] for key in ("src", "dst", "kind")}
        self.manifest.write_text(ndjson(self.entry))
        self.results.write_bytes(FIXTURE.read_bytes())

    def reject(self, code=23):
        try:
            with self.assertRaises(ValueError):
                prepare(self.manifest, self.results, code, self.output)
            self.assertFalse(self.output.exists())
        finally:
            self.output.unlink(missing_ok=True)

    def test_requires_matching_live_partial_mapping_and_complete_stream(self):
        self.reject(code=0)
        for status, code in (("aborted", 1), ("failed", 1), ("refused", 25), ("success", 0)):
            with self.subTest(status=status):
                result = dict(self.result, status=status, exit_code=code)
                self.results.write_text(ndjson(self.header, self.error, self.failure, self.success, result))
                self.reject(code)
        for change in ({"schema_version": 5}, {"mapping": False}, {"mode": "rm"}, {"endpoints": []},
                       {"prune": True}, {"dry_run": True}):
            with self.subTest(change=change):
                self.results.write_text(ndjson(self.header | change, self.error, self.failure,
                                               self.success, self.result))
                self.reject()
        for records in (
            (self.header, self.error, self.failure, self.success),
            (self.header, self.failure, self.success, self.result),
            (self.header, self.error, self.failure, self.success, self.result, self.header),
            (self.header, self.error, self.failure, self.success, dict(self.result, errors=2)),
            (self.header, self.error, self.failure, dict(self.success, type="stream_result"), self.result),
            (self.header, self.error, self.failure, dict(self.success, retryable="no"), self.result),
        ):
            with self.subTest(records=records):
                self.results.write_text(ndjson(*records))
                self.reject()

    def test_every_failure_must_be_accounted_for(self):
        for change in ({"retryable": "no"}, {"disposition": "blocked"}, {"action": "delete"},
                       {"action": "create_directory"}, {"class": "safety_limit"},
                       {"src": {"encoding": "utf-8", "value": "../escape"}},
                       {"kind": None}, {"src": None}, {"retryable": None}):
            with self.subTest(change=change):
                # The first failure is retryable. Never silently omit the second.
                other = dict(self.failure, dst=self.success["dst"], seq=4) | change
                other = {key: value for key, value in other.items() if value is not None}
                self.results.write_text(ndjson(
                    self.header, self.error, self.failure, dict(self.error, seq=3), other,
                    dict(self.result, seq=5, errors=2, files_transferred=0),
                ))
                self.manifest.write_text(ndjson(self.entry, dict(self.entry, dst=self.success["dst"])))
                self.reject()

    def test_conflicting_outcomes_in_either_order_including_equivalent_path_encodings(self):
        success = dict(self.success, dst={"encoding": "base64", "value": "bWlzc2luZy50eHQ="})
        for first, last in ((self.failure, success), (success, self.failure)):
            self.results.write_text(ndjson(self.header, self.error, dict(first, seq=2),
                                           dict(last, seq=3), self.result))
            self.reject()

    def test_s3_lookup_failure_does_not_invent_a_file_kind(self):
        endpoints = [dict(kind="s3", role=role, host=f"s3://{role}") for role in ("source", "destination")]
        header = dict(self.header, endpoints=endpoints)
        error = self.error | {"class": "transport"}
        failed = self.failure | {"class": "transport", "retryable": "yes"}
        del error["os_kind"], failed["os_kind"]
        self.results.write_text(ndjson(header, error, failed, self.success, self.result))
        entry = dict(src=self.entry["src"], dst=self.entry["dst"], size=5)
        self.manifest.write_text(ndjson(entry))
        prepare(self.manifest, self.results, 23, self.output)
        self.assertEqual(json.loads(self.output.read_text()), entry)

    def test_s3_prefixes_cannot_select_another_mapping_entry(self):
        def path(name):
            return {"encoding": "utf-8", "value": name}

        source = {"role": "source", "kind": "s3", "host": "s3://bucket"}
        header = dict(self.header, endpoints=[source, self.header["endpoints"][1]])
        # Under --from s3://bucket/tree --into out, the failed entry's
        # reported paths happen to be another entry's original paths.
        second = dict(self.entry, src=path("tree/missing.txt"), dst=path("out/missing.txt"))
        failed = self.failure | second
        success = dict(self.success, src=path("tree/tree/missing.txt"), dst=path("out/out/missing.txt"))
        self.results.write_text(ndjson(header, self.error, failed, success, self.result))
        for order in [(self.entry, second), (second, self.entry)]:
            self.manifest.write_text(ndjson(*order))
            self.reject()

        # The same basename alone is not ambiguous. Both paths must agree.
        other = dict(self.entry, src=path("other.txt"))
        self.results.write_text(ndjson(header, self.error, failed, self.success | other, self.result))
        self.manifest.write_text(ndjson(other, second))
        prepare(self.manifest, self.results, 23, self.output)
        self.assertEqual(json.loads(self.output.read_text()), second)

    def test_missing_source_reported_as_file_cannot_be_a_parent(self):
        child = {"encoding": "utf-8", "value": "missing.txt/child"}
        self.results.write_text(ndjson(
            self.header, self.error, self.failure, dict(self.error, seq=3),
            dict(self.failure, seq=4, dst=child),
            dict(self.result, seq=5, errors=2, files_transferred=0),
        ))
        self.manifest.write_text(ndjson(
            {"src": self.entry["src"], "dst": self.entry["dst"]}, dict(self.entry, dst=child),
        ))
        self.reject()

    def test_mismatched_or_ambiguous_manifest_never_publishes_a_prefix(self):
        for change in ({"src": self.success["src"]}, {"dst": self.success["dst"]},
                       {"src": self.entry["src"] | {"stream": 0}},
                       {"kind": "dir"}, {"metadata": {"mode": 0o600}},
                       {"expected_hash": {"algorithm": "sha256", "value": "a" * 64}}):
            with self.subTest(change=change):
                self.manifest.write_text(ndjson(self.entry | change))
                self.reject()
        for suffix in (ndjson(self.entry), '{"src":'):
            self.manifest.write_text(ndjson(self.entry) + suffix)
            self.reject()
        self.manifest.write_text(ndjson(self.entry))
        self.results.write_text(FIXTURE.read_text().replace('"seq":2', '"seq":9,"seq":2'))
        self.reject()

    def test_preserves_manifest_order_raw_names_and_optional_fields(self):
        second = dict(self.entry, src={"encoding": "base64", "value": "/w=="},
                      dst={"encoding": "utf-8", "value": "renamed\nfile"},
                      metadata={"uid": 12, "gid": 13, "mtime": -1, "mtime_nsec": 54321},
                      expected_hash={"algorithm": "sha256", "value": "a" * 64})
        self.results.write_text(ndjson(
            self.header, self.error, self.failure, dict(self.error, seq=3),
            dict(self.failure, seq=4, retryable="yes") | second,
            dict(self.result, seq=5, errors=2, files_transferred=0),
        ))
        second.update(size=2**63 + 1, mtime=456, s3_last_modified=123)
        self.manifest.write_text(ndjson(second, self.entry))
        prepare(self.manifest, self.results, 23, self.output)
        self.assertEqual([json.loads(line) for line in self.output.read_bytes().splitlines()],
                         [second, self.entry])

    def test_does_not_replace_an_existing_file_or_follow_a_symlink(self):
        self.output.write_bytes(b"keep")
        for path in (self.output, self.root / "link"):
            if path != self.output:
                path.symlink_to(self.output)
            with self.assertRaises(FileExistsError):
                prepare(self.manifest, self.results, 23, path)
            self.assertEqual(self.output.read_bytes(), b"keep")

    def test_interruption_after_staging_does_not_leave_a_retry_file(self):
        with mock.patch("os.link", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            prepare(self.manifest, self.results, 23, self.output)
        self.assertEqual(set(self.root.iterdir()), {self.manifest, self.results})

    @unittest.skipUnless(EXECUTABLE, "candidate binary required")
    def test_retry_manifest_can_be_named_dash(self):
        subprocess.run(
            [sys.executable, SCRIPT, "--exit-code", "23", "big.ndjson", "r.ndjson", "-"],
            cwd=self.root, capture_output=True, check=True, timeout=30,
        )
        self.assertEqual(json.loads((self.root / "-").read_bytes()), self.entry)
        src = self.root / "src"
        src.mkdir()
        (src / "missing.txt").write_bytes(b"recovered")
        copied = subprocess.run(
            [EXECUTABLE, "cp", "--mapping", "-", "-C", "src", "--into", "backup"],
            cwd=self.root, input=b"invalid stdin", capture_output=True, timeout=30,
        )
        self.assertEqual(copied.returncode, 0, copied.stderr)
        self.assertEqual((self.root / "backup" / self.entry["dst"]["value"]).read_bytes(), b"recovered")

    @unittest.skipUnless(EXECUTABLE, "candidate binary required")
    def test_missing_source_can_return_as_a_symlink_when_kind_was_omitted(self):
        src = self.root / "src"
        src.mkdir()
        (src / "ok").write_bytes(b"ok")
        ok = {"encoding": "utf-8", "value": "ok"}
        missing = {key: self.entry[key] for key in ("src", "dst")}
        self.manifest.write_text(ndjson({"src": ok, "dst": ok}, missing))
        self.results.unlink()
        copy = [EXECUTABLE, "cp", "-C", "src", "--mapping"]
        initial = subprocess.run(copy + [self.manifest, "--into", "backup", "--results", self.results],
                                 cwd=self.root, capture_output=True, timeout=30)
        self.assertEqual(initial.returncode, 23, initial.stderr)
        prepare(self.manifest, self.results, initial.returncode, self.output)
        (src / "missing.txt").symlink_to("ok")
        preview = subprocess.run(copy + [self.output, "--into", "backup", "--dry-run", "--results-fd", "1"],
                                 cwd=self.root, capture_output=True, timeout=30)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(self.output.read_bytes()), missing)
        self.assertEqual(json.loads(preview.stdout.splitlines()[-1])["symlinks_created"], 1)
        self.assertFalse((self.root / "backup/missing.txt").is_symlink())

    @unittest.skipUnless(EXECUTABLE, "candidate binary required")
    def test_documented_retry_and_preview_after_a_real_partial_copy(self):
        src = self.root / "src"
        src.mkdir()
        (src / "ok").write_bytes(b"ok")
        ok = {"encoding": "utf-8", "value": "ok"}
        missing = dict(self.entry, dst={"encoding": "utf-8", "value": "renamed"},
                       expected_hash={"algorithm": "md5", "value": "f2c67381db28fa11c59fe7a6df0f2587"},
                       metadata={"mode": 0o640, "mtime": 123})
        self.manifest.write_text(ndjson({"src": ok, "dst": ok}, missing))
        self.results.unlink()

        def copy(mapping):
            return [EXECUTABLE, "cp", "--mapping", mapping, "-C", "src", "--into", "backup"]

        initial = subprocess.run(copy("big.ndjson") + ["--results", "r.ndjson"], cwd=self.root,
                                 capture_output=True, timeout=30)
        self.assertEqual(initial.returncode, 23, initial.stderr)
        (src / "missing.txt").write_bytes(b"late")
        retry = [sys.executable, SCRIPT, "--exit-code", str(initial.returncode),
                 "big.ndjson", "r.ndjson", "retry.ndjson"]
        subprocess.run(retry, cwd=self.root, check=True, timeout=30)
        self.assertEqual(json.loads(self.output.read_bytes()), missing)
        preview = subprocess.run(copy("retry.ndjson") + ["--dry-run", "-v", "--results", "preview.ndjson"],
                                 cwd=self.root, check=True, capture_output=True, timeout=30)
        target = self.root / "backup/renamed"
        self.assertFalse(target.exists(), preview.stdout)
        subprocess.run(copy("retry.ndjson"), cwd=self.root, check=True, capture_output=True, timeout=30)
        self.assertEqual(target.read_bytes(), b"late")
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        self.assertEqual(target.stat().st_mtime, 123)
