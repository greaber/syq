from __future__ import annotations

import asyncio
import fcntl
import io
import json
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

import syq
from support import resolved_temporary_directory
from syq.protocol import AutomationDecoder


EXECUTABLE = os.environ.get("SYQ_CANDIDATE_EXECUTABLE")
FIXTURE = Path(__file__).resolve().parents[3] / "tests/fixtures/automation/mv.ndjson"


class MoveArgumentsTests(unittest.TestCase):
    def test_two_remote_endpoints_do_not_need_the_local_results_descriptor(self):
        options = dict(from_="s3://source", src_dir="tree", to="s3://dest", into="archive")
        with resolved_temporary_directory() as directory:
            path = Path(directory) / "log"
            with path.open("xb") as log:
                os.link(path, path.with_name("other"))
                for client in (syq.Client(), syq.AsyncClient()):
                    with self.subTest(client=type(client)), mock.patch.object(
                        client, "_typed", return_value=mock.Mock(spec=syq.MvResult),
                    ) as invoke:
                        result = client.mv(**options, results=log)
                        if isinstance(client, syq.AsyncClient):
                            asyncio.run(result)
                        self.assertEqual(invoke.call_args.kwargs["stdin"], subprocess.DEVNULL)
                        self.assertIs(invoke.call_args.kwargs["results"], log)
                        self.assertNotIn("--sdk-results-on-stdin", invoke.call_args.args[0])

    def test_move_requires_a_source_and_one_placement(self):
        client = syq.Client(executable="must-not-run")
        for options in (
            dict(into="dest"), dict(src="one"), dict(src="one", as_="two", into="dest"),
            dict(srcs_in="one", as_="two"), dict(src="one", into="dest", if_exists="keep"),
            dict(src="one", into="dest", s3_directory_markers="none"),
            dict(src="one", into="dest", compare="size"),
            dict(src="one", into="dest", compare="metadata"),
        ):
            with self.subTest(options=options), self.assertRaises(syq.SyqInvocationError):
                client.mv(**options)
        with self.assertRaises(TypeError):
            client.mv("one", into="dest", results=io.StringIO())


@unittest.skipUnless(FIXTURE.is_file(), "repository automation fixtures unavailable")
class MoveDecoderTests(unittest.TestCase):
    def setUp(self):
        self.records = [json.loads(line) for line in FIXTURE.read_bytes().splitlines()]

    def decode(self, records, code=0):
        decoder = AutomationDecoder(mode="mv", dry_run=False)
        events = [
            decoder.feed(json.dumps(record | {"seq": seq}).encode())
            for seq, record in enumerate(records)
        ]
        self.assertIs(decoder.finish(code), events[-1])
        return events

    def test_successful_removal_can_keep_a_changed_source(self):
        kept = {key: self.records[0][key] for key in ("schema", "schema_version")}
        kept.update(type="source_kept", path={"encoding": "base64", "value": "/w=="})
        events = self.decode([
            *self.records[:-1], kept, self.records[-1] | {"entries_kept": 1},
        ])
        self.assertIsInstance(events[-2], syq.SourceKept)
        self.assertEqual(bytes(events[-2].path), b"\xff")
        self.assertEqual(events[-1].entries_kept, 1)
        self.assertEqual(events[-1].entries_failed, 0)
        self.assertIs(events[-1].removal_status, syq.MovePhaseStatus.SUCCESS)

    def test_incomplete_removal_has_no_invented_counts(self):
        summary = self.records[-1].copy()
        for key in ("entries_removed", "entries_already_absent", "entries_planned", "entries_failed"):
            del summary[key]
        summary.update(status="failed", exit_code=1, removal_status="failed", errors=1)
        error = dict(schema="syq.automation", schema_version=6, type="error",
                     phase="removal", message="source removal did not finish")
        events = self.decode([*self.records[:-2], error, summary], 1)
        self.assertIs(events[-2].phase, syq.MovePhase.REMOVAL)
        self.assertIs(events[-1].copy_status, syq.MovePhaseStatus.SUCCESS)
        self.assertIs(events[-1].removal_status, syq.MovePhaseStatus.FAILED)
        self.assertIsNone(events[-1].entries_removed)

    def test_move_can_report_an_argument_error_after_opening_the_stream(self):
        error = dict(schema="syq.automation", schema_version=6, type="error",
                     phase="copy", message="the copy did not finish")
        result = dict(schema="syq.automation", schema_version=6, type="result",
                      mode="mv", status="failed", exit_code=2, dry_run=False, errors=1,
                      copy_status="failed", removal_status="not_started", timings={"total_ms": 0},
                      renames_planned=0, entries_renamed=0, renames_failed=0, entries_kept=0)
        events = self.decode([self.records[0], error, result], 2)
        self.assertIs(events[1].phase, syq.MovePhase.COPY)
        self.assertIs(events[-1].copy_status, syq.MovePhaseStatus.FAILED)
        self.assertIs(events[-1].removal_status, syq.MovePhaseStatus.NOT_STARTED)
        self.assertEqual(events[-1].exit_code, 2)
        self.assertIsNone(events[-1].files_transferred)

    def test_move_requires_valid_storage_hosts(self):
        source, dest = self.records[0]["endpoints"]
        source = source | {"kind": "s3", "host": "backup://bucket"}
        self.records[0]["endpoints"] = [source, dest]
        self.assertEqual(self.decode(self.records)[0].endpoints[0].host, "backup://bucket")
        for invalid in (
            {"host": "https://bucket"}, {"host": "ssh://bucket"}, {"host": "file://bucket"},
            {"host": "A://bucket"}, {"host": "a.b://bucket"}, {"host": "a://"},
            {"host": "a://bucket/key"}, {"host": "s3://user@bucket"}, {"user": "name"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(syq.SyqProtocolError):
                self.records[0]["endpoints"] = [source | invalid, dest]
                self.decode(self.records)

    def test_preview_cannot_report_a_completed_transfer(self):
        decoder = AutomationDecoder(mode="mv", dry_run=True)
        decoder.feed(json.dumps(self.records[0] | {"dry_run": True}).encode())
        with self.assertRaises(syq.SyqProtocolError):
            decoder.feed(json.dumps(self.records[1]).encode())

    def test_counted_phase_error_cannot_report_phase_success(self):
        summary = self.records[-1] | {"status": "failed", "exit_code": 1, "errors": 1}
        for phase in ("copy", "removal"):
            error = dict(schema="syq.automation", schema_version=6, type="error",
                         phase=phase, message="phase failed")
            with self.subTest(phase=phase), self.assertRaises(syq.SyqProtocolError):
                self.decode([*self.records[:-1], error, summary], 1)

    def test_inconsistent_move_streams_are_rejected(self):
        for index, fields in (
            (0, {"schema_version": 4}), (0, {"mode": "cp"}), (0, {"endpoints": []}),
            (1, {"action": "delete"}), (1, {"disposition": "failed"}),
            (2, {"disposition": "would_rename"}), (2, {"replaces": 1}),
            (2, {"src": "untagged"}), (2, {"disposition": "not_attempted"}),
            (-1, {"entries_kept": 1}), (-1, {"entries_renamed": 0}),
            (-1, {"entries_removed": 1}), (-1, {"copy_status": "failed"}),
            (-1, {"removal_status": "not_started"}), (-1, {"removal_status": "partial"}),
            (-1, {"errors": 1}), (-1, {"mode": "rm"}), (-1, {"files_excluded": 1}),
        ):
            records = self.records.copy()
            records[index] = records[index] | fields
            with self.subTest(fields=fields), self.assertRaises(syq.SyqProtocolError):
                self.decode(records)
        with self.assertRaises(syq.SyqProtocolError):
            self.decode(self.records, 23)
        with self.assertRaises(syq.SyqProtocolError):
            self.decode(self.records[:-1])
        del self.records[-1]["files_excluded"]
        with self.assertRaises(syq.SyqProtocolError):
            self.decode(self.records)


@unittest.skipUnless(EXECUTABLE, "requires SYQ_CANDIDATE_EXECUTABLE")
class MoveCandidateTests(unittest.TestCase):
    def setUp(self):
        directory = resolved_temporary_directory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.client = syq.Client(executable=EXECUTABLE, process_cwd=self.base)
        self.async_client = syq.AsyncClient(executable=EXECUTABLE, process_cwd=self.base)

    def write(self, name, data):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_rename_only_and_existing_destination_policy(self):
        source = self.write("-source", b"data")
        target = self.write("target", b"previous")
        inode = source.stat().st_ino
        with self.assertRaises(syq.SyqOperationError) as caught:
            self.client.mv(b"-source", as_="target", if_exists="error")
        self.assertIs(caught.exception.result.removal_status, syq.MovePhaseStatus.NOT_STARTED)
        self.assertEqual(target.read_bytes(), b"previous")
        result = self.client.mv(b"-source", as_existing="target", if_exists="update")
        self.assertIsInstance(result, syq.MvResult)
        self.assertEqual(result.entries_renamed, 1)
        self.assertIs(result.copy_status, syq.MovePhaseStatus.NOT_STARTED)
        self.assertIs(result.removal_status, syq.MovePhaseStatus.NOT_STARTED)
        self.assertIsNone(result.files_transferred)
        self.assertIsNone(result.entries_removed)
        self.assertEqual(target.stat().st_ino, inode)
        self.assertFalse(source.exists())

    def test_named_s3_preview_reports_failed_destination_inspection(self):
        source = self.write("source", b"unchanged")
        # A missing profile fails the preview's destination check before any request.
        env = dict(HOME=str(self.base), AWS_CONFIG_FILE=os.devnull,
                   AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_EC2_METADATA_DISABLED="true")
        for client_type in (syq.Client, syq.AsyncClient):
            with self.subTest(client=client_type):
                client = client_type(executable=EXECUTABLE, process_cwd=self.base, env=env, timeout=10)
                events = []
                result = client.mv(
                    "source", as_="key", to="archive-2+store://bucket", dry_run=True,
                    s3_profile="archive-2+store=missing", s3_region="archive-2+store=test",
                    s3_endpoint="archive-2+store=http://127.0.0.1:1", s3_retries=0,
                    on_event=events.append, check=False,
                )
                if client_type is syq.AsyncClient:
                    result = asyncio.run(result)
                self.assertEqual(events[0].endpoints[1].host, "archive-2+store://bucket")
                failed, = (event for event in events if isinstance(event, syq.OperationResult))
                self.assertIs(failed.disposition, syq.Disposition.FAILED)
                self.assertIs(events[-1], result)
                self.assertTrue(result.dry_run)
                self.assertEqual(result.exit_code, 23)
                self.assertIs(result.copy_status, syq.MovePhaseStatus.PARTIAL)
                self.assertIs(result.removal_status, syq.MovePhaseStatus.NOT_STARTED)
                self.assertEqual(source.read_bytes(), b"unchanged")

    def test_mixed_preview_then_async_move(self):
        self.write("s/tree/a", b"data")
        self.write("s/file", b"note")
        self.write("dest/tree/other", b"untouched")
        target = self.write("dest/file", b"old")
        events = []
        preview = self.client.mv(srcs_in="s", into="dest", dry_run=True, on_event=events.append)
        self.assertEqual((preview.renames_planned, preview.entries_planned), (1, 2))
        self.assertTrue(any(isinstance(e, syq.RemovalTrace) for e in events))
        self.assertTrue(any(isinstance(e, syq.TraceEvent) for e in events))
        rename, = (e for e in events if isinstance(e, syq.RenameResult))
        self.assertIs(rename.disposition, syq.RenameDisposition.WOULD_RENAME)
        self.assertTrue(rename.replaces)
        self.assertEqual((rename.src.text, rename.dst.text), ("s/file", "dest/file"))
        self.assertEqual(target.read_bytes(), b"old")
        self.assertFalse((self.base / "dest/tree/a").exists())
        events.clear()
        records = io.BytesIO()

        async def collect(event):
            await asyncio.sleep(0)
            events.append(event)

        result = asyncio.run(self.async_client.mv(
            srcs_in="s", into="dest", results=records, on_event=collect,
        ))
        self.assertIs(events[-1], result)
        self.assertEqual((result.entries_renamed, result.files_transferred, result.entries_removed), (1, 1, 2))
        self.assertEqual(result.bytes_transferred, 4)
        self.assertTrue(any(isinstance(e, syq.RemovalResult) for e in events))
        self.assertTrue(any(isinstance(e, syq.OperationResult) for e in events))
        for event in events:
            if isinstance(event, syq.ProgressEvent):
                self.assertIsInstance(event.phase, syq.MovePhase)
        saved = [json.loads(line) for line in records.getvalue().splitlines()]
        self.assertEqual([r["type"] for r in saved], [e.protocol.type for e in events])
        self.assertEqual(saved[-1]["mode"], "mv")
        self.assertEqual(saved[-1]["schema_version"], 6)
        self.assertEqual(target.read_bytes(), b"note")
        self.assertEqual((self.base / "dest/tree/a").read_bytes(), b"data")
        self.assertEqual(list((self.base / "s").iterdir()), [])

    def test_move_results_file_cannot_overwrite_source_or_only_copy(self):
        source = self.write("tree/sub/file", b"irreplaceable")
        dest = self.write("dest/tree/sub/file", b"prior")
        for path, client in ((source, self.client), (dest, self.async_client)):
            with self.subTest(path=path), path.open("ab") as log:
                options = dict(into="dest", in_place="update", results=log)
                with self.assertRaises(syq.SyqProtocolError) as caught:
                    if client is self.client:
                        client.mv("tree", **options)
                    else:
                        asyncio.run(client.mv("tree", **options))
                self.assertEqual(caught.exception.returncode, 1)
                self.assertIn(b"outside the sources and destination", caught.exception.stderr)
                self.assertFalse(log.closed)
                self.assertEqual(source.read_bytes(), b"irreplaceable")
                self.assertEqual(dest.read_bytes(), b"prior")
        with (self.base / "move.ndjson").open("x+b") as log:
            result = self.client.mv("tree", into="dest", in_place="update", results=log)
            log.seek(0)
            records = [json.loads(line) for line in log]
            self.assertEqual([r["seq"] for r in records], list(range(len(records))))
            self.assertEqual(records[-1]["entries_removed"], result.entries_removed)
        self.assertEqual(dest.read_bytes(), b"irreplaceable")
        self.assertFalse(source.exists())

    def test_async_results_inspection_runs_off_the_event_loop(self):
        self.write("source", b"unchanged")
        loop_thread = threading.get_ident()

        class Sink(io.BytesIO):
            def fileno(self):
                if threading.get_ident() == loop_thread:
                    raise AssertionError("fileno called on the event loop")
                return super().fileno()

        output = Sink()
        preview = asyncio.run(self.async_client.mv(
            "source", as_="target", dry_run=True, results=output,
        ))
        self.assertEqual(preview.renames_planned, 1)
        self.assertEqual(json.loads(output.getvalue().splitlines()[-1])["renames_planned"], 1)
        self.assertEqual((self.base / "source").read_bytes(), b"unchanged")

    def test_move_rejects_an_external_results_link_to_a_nested_file(self):
        source = self.write("tree/nested/file", b"irreplaceable")
        log_path = self.base / "log"
        os.link(source, log_path)
        with log_path.open("ab") as log:
            with self.assertRaisesRegex(syq.SyqInvocationError, "hard links"):
                self.client.mv("tree", as_="saved", results=log)
        self.assertEqual(source.read_bytes(), b"irreplaceable")
        self.assertFalse((self.base / "saved").exists())

    def test_results_keep_the_callers_record_lock(self):
        self.write("source", b"data")
        probe = """
import errno, fcntl, sys
with open(sys.argv[1], "ab") as other:
    try:
        fcntl.lockf(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EAGAIN):
            sys.exit(0)
        raise
    sys.exit("another process acquired the caller's lock")
"""
        with (self.base / "results").open("xb") as log:
            fcntl.lockf(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
            asyncio.run(self.async_client.mv("source", as_="target", results=log))
            subprocess.run([sys.executable, "-c", probe, log.name], check=True, timeout=10)

    @unittest.skipIf(os.geteuid() == 0, "root can remove from read-only directories")
    def test_copy_succeeded_but_removal_failed(self):
        retained = self.write("tree/locked/keep", b"data")
        removed = self.write("tree/go", b"copied")
        (self.base / "dest/tree").mkdir(parents=True)
        retained.parent.chmod(0o555)
        events = []
        try:
            with self.assertRaises(syq.SyqOperationError) as caught:
                self.client.mv("tree", into="dest", on_event=events.append)
            first = caught.exception.result
            self.assertIs(first, events[-1])
            self.assertEqual(first.exit_code, 23)
            self.assertIs(first.copy_status, syq.MovePhaseStatus.SUCCESS)
            self.assertIs(first.removal_status, syq.MovePhaseStatus.PARTIAL)
            self.assertEqual((first.entries_removed, first.entries_kept), (1, 0))
            self.assertGreaterEqual(first.entries_failed, 1)
            self.assertTrue(any(isinstance(e, syq.ErrorEvent) and e.phase is syq.MovePhase.REMOVAL for e in events))
            second = asyncio.run(self.async_client.mv("tree", into="dest", check=False))
            self.assertIs(second.status, syq.OperationStatus.PARTIAL)
            self.assertEqual(second.files_transferred, 0)
            self.assertEqual(retained.read_bytes(), b"data")
            self.assertFalse(removed.exists())
            self.assertEqual((self.base / "dest/tree/locked/keep").read_bytes(), b"data")
        finally:
            retained.parent.chmod(0o755)
        retry = self.client.mv("tree", into="dest")
        self.assertEqual((retry.files_transferred, retry.files_unchanged), (0, 1))
        self.assertFalse((self.base / "tree").exists())
