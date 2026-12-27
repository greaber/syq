from __future__ import annotations

import json
import unittest
from pathlib import Path

import syq
from syq.protocol import AutomationDecoder


FIXTURES = Path(__file__).resolve().parents[3] / "tests/fixtures/automation"


@unittest.skipUnless(FIXTURES.is_dir(), "repository automation fixtures unavailable")
class AutomationFixtureTests(unittest.TestCase):
    def test_copy_preview_accepts_only_failed_operations_and_cannot_hide_them(self) -> None:
        run, *_, result = [
            json.loads(line) for line in (FIXTURES / "dry-run.ndjson").read_bytes().splitlines()
        ]
        operation = json.loads((FIXTURES / "success.ndjson").read_bytes().splitlines()[1])
        for disposition in ("succeeded", "blocked"):
            with self.subTest(disposition=disposition):
                decoder = AutomationDecoder(dry_run=True, mapping=True)
                decoder.feed(json.dumps(run).encode())
                with self.assertRaises(syq.SyqProtocolError):
                    decoder.feed(json.dumps(operation | {"disposition": disposition}).encode())

        decoder = AutomationDecoder(dry_run=True, mapping=True)
        decoder.feed(json.dumps(run).encode())
        event = decoder.feed(json.dumps(operation | {"disposition": "failed"}).encode())
        self.assertIs(event.disposition, syq.Disposition.FAILED)
        with self.assertRaises(syq.SyqProtocolError):
            decoder.feed(json.dumps(result | {"seq": 2}).encode())

    def test_conditional_ownership_is_visible_on_preview_traces(self) -> None:
        run = json.loads((FIXTURES / "refused.ndjson").read_bytes().splitlines()[0])
        run.update(dry_run=True, prune=False)
        run.pop("prune_before", None)
        run.pop("max_delete", None)
        trace = {
            "schema": "syq.automation", "schema_version": 4, "seq": 1,
            "type": "trace", "action": "create_symlink", "kind": "symlink",
            "dst": {"encoding": "utf-8", "value": ""}, "reason": "metadata_differs",
        }
        decoder = AutomationDecoder(dry_run=True, prune=False)
        decoder.feed(json.dumps(run).encode())
        event = decoder.feed(json.dumps(trace | {"ownership_conditional": True}).encode())
        self.assertIsInstance(event, syq.TraceEvent)
        self.assertIs(event.ownership_conditional, True)
        self.assertIsNone(decoder.feed(json.dumps(trace | {"seq": 2}).encode()).ownership_conditional)
        with self.assertRaises(syq.SyqProtocolError):
            decoder.feed(json.dumps(trace | {"seq": 3, "ownership_conditional": 1}).encode())

    def test_prune_preview_distinguishes_blocked_paths_from_changes(self) -> None:
        run, *_, result = [
            json.loads(line) for line in (FIXTURES / "refused.ndjson").read_bytes().splitlines()
        ]
        run.update(dry_run=True, prune_before=False, max_delete=0)
        blocked = {
            "schema": "syq.automation", "schema_version": 4, "seq": 1,
            "type": "blocked_deletion", "class": "safety_limit", "kind": "file",
            "dst": {"encoding": "base64", "value": "/w=="},
        }
        result.update(
            seq=2, dry_run=True, deletions_planned=1, deletions_blocked=1,
            metadata_updates=0, container_created=False,
        )
        decoder = AutomationDecoder(dry_run=True, prune=True)
        start, event, end = [
            decoder.feed(json.dumps(record).encode()) for record in (run, blocked, result)
        ]
        self.assertIs(start.prune_before, False)
        self.assertEqual(start.max_delete, 0)
        self.assertIsInstance(event, syq.BlockedDeletion)
        self.assertIsInstance(event, syq.AutomationEvent)
        self.assertNotIsInstance(event, (syq.TraceEvent, syq.OperationResult))
        self.assertEqual(
            event.protocol, syq.ProtocolMetadata("syq.automation", 4, 1, "blocked_deletion")
        )
        self.assertEqual(event.dst.raw, b"\xff")
        self.assertIs(event.kind, syq.EntryKind.FILE)
        self.assertIs(event.class_, syq.ErrorClass.SAFETY_LIMIT)
        self.assertIs(decoder.finish(25), end)
        self.assertEqual(end.metadata_updates, 0)
        self.assertIs(end.container_created, False)

        for field in ({"class": "io"}, {"kind": "unknown"}, {"dst": "file"}):
            with self.subTest(field=field):
                decoder = AutomationDecoder(dry_run=True, prune=True)
                decoder.feed(json.dumps(run).encode())
                with self.assertRaises(syq.SyqProtocolError):
                    decoder.feed(json.dumps(blocked | field).encode())

        for fixture in ("refused.ndjson", "dry-run.ndjson", "rm-dry-run.ndjson"):
            with self.subTest(fixture=fixture):
                line = (FIXTURES / fixture).read_bytes().splitlines()[0]
                first = json.loads(line)
                decoder = AutomationDecoder(
                    mode=first["mode"], dry_run=first["dry_run"],
                    prune=first.get("prune", False), mapping=first.get("mapping", False),
                )
                decoder.feed(line)
                with self.assertRaisesRegex(syq.SyqProtocolError, "blocked_deletion"):
                    decoder.feed(json.dumps(blocked).encode())

    def test_optional_copy_details_are_typed_and_validated(self) -> None:
        records = [json.loads(line) for line in (FIXTURES / "success.ndjson").read_bytes().splitlines()]
        records[-1].update(metadata_updates=2, container_created=True)
        decoder = AutomationDecoder(dry_run=False, mapping=True)
        for record in records:
            decoder.feed(json.dumps(record).encode())
        result = decoder.finish(0)
        self.assertEqual(result.metadata_updates, 2)
        self.assertIs(result.container_created, True)

        for field in ({"metadata_updates": True}, {"metadata_updates": 2**64}, {"container_created": 1}):
            with self.subTest(field=field):
                decoder = AutomationDecoder(dry_run=False, mapping=True)
                for record in records[:-1]:
                    decoder.feed(json.dumps(record).encode())
                with self.assertRaises(syq.SyqProtocolError):
                    decoder.feed(json.dumps(records[-1] | field).encode())

        for prune, field in (
            (False, {"prune_before": False}), (False, {"max_delete": 0}),
            (True, {"prune_before": 1}), (True, {"max_delete": -1}),
        ):
            with self.subTest(prune=prune, field=field):
                decoder = AutomationDecoder(dry_run=False, prune=prune)
                run = dict(records[0], mapping=False, prune=prune, **field)
                with self.assertRaises(syq.SyqProtocolError):
                    decoder.feed(json.dumps(run).encode())

    def test_absent_copy_details_stay_unknown_in_v4_and_v5(self) -> None:
        for fixture, version in (("refused.ndjson", 4), ("success.ndjson", 5)):
            with self.subTest(version=version):
                records = [json.loads(line) for line in (FIXTURES / fixture).read_bytes().splitlines()]
                for field in ("prune_before", "max_delete"):
                    records[0].pop(field, None)
                for field in ("metadata_updates", "container_created"):
                    records[-1].pop(field, None)
                if version == 5:
                    for record in records:
                        record["schema_version"] = 5
                    transfer = next(r for r in records if r.get("action") == "transfer_file")
                    records[transfer["seq"]] = {
                        "schema": "syq.automation", "schema_version": 5, "seq": transfer["seq"],
                        "type": "stream_result", "entry": 0, "disposition": "succeeded",
                        "dry_run": False, "bytes": transfer["bytes"],
                        "source": {"callback": True, "entry": 0},
                        "destination": {"path": transfer["dst"]},
                    }
                decoder = AutomationDecoder(
                    dry_run=False, prune=records[0]["prune"], mapping=records[0]["mapping"],
                    stream_entries={0} if version == 5 else None,
                )
                events = [decoder.feed(json.dumps(record).encode()) for record in records]
                result = decoder.finish(records[-1]["exit_code"])
                self.assertIsNone(events[0].prune_before)
                self.assertIsNone(events[0].max_delete)
                self.assertIsNone(result.metadata_updates)
                self.assertIsNone(result.container_created)

    def test_every_product_fixture_has_a_known_decoder_outcome(self) -> None:
        cases = {
            "dry-run.ndjson": ("cp", False, True, True, 0, None),
            "failed.ndjson": ("cp", False, False, False, 1, None),
            "partial.ndjson": ("cp", False, True, False, 23, None),
            "refused.ndjson": ("cp", True, False, False, 25, None),
            "success.ndjson": ("cp", False, True, False, 0, None),
            "mv.ndjson": ("mv", False, False, False, 0, None),
            "rm-dry-partial.ndjson": ("rm", False, False, True, 23, 1),
            "rm-dry-run.ndjson": ("rm", False, False, True, 0, 1),
            "rm-failed.ndjson": ("rm", False, False, False, 1, 1),
            "rm-partial.ndjson": ("rm", False, False, False, 23, 1),
            "rm-success.ndjson": ("rm", False, False, False, 0, 2),
        }
        self.assertEqual(
            {path.name for path in FIXTURES.glob("*.ndjson")},
            set(cases),
            "classify every committed automation fixture",
        )

        # A move has its own schema. Neither typed consumer can treat its
        # final result as the outcome of just one of the two steps.
        move = (FIXTURES / "mv.ndjson").read_bytes().splitlines()[0]
        for mode in ("cp", "rm"):
            with self.subTest(fixture="mv.ndjson", mode=mode):
                decoder = AutomationDecoder(mode=mode, dry_run=False)
                with self.assertRaisesRegex(syq.SyqProtocolError, "unsupported automation schema version"):
                    decoder.feed(move)

        for name, (
            mode,
            prune,
            mapping,
            dry_run,
            returncode,
            selectors_total,
        ) in cases.items():
            with self.subTest(fixture=name):
                decoder = AutomationDecoder(
                    mode=mode,
                    prune=prune,
                    mapping=mapping,
                    dry_run=dry_run,
                    selectors_total=selectors_total,
                )
                events = [
                    event
                    for line in (FIXTURES / name).read_bytes().splitlines()
                    if (event := decoder.feed(line)) is not None
                ]
                result = decoder.finish(returncode)
                self.assertIsInstance(events[0], syq.RunEvent)
                self.assertIs(events[-1], result)
                self.assertIsInstance(
                    result, {"cp": syq.CpResult, "mv": syq.MvResult, "rm": syq.RmResult}[mode]
                )
                if mode == "cp" and dry_run:
                    self.assertEqual(result.bytes_transferred, 8)

    def test_optional_activity_is_preserved_without_requiring_it_from_old_producers(self) -> None:
        records = [json.loads(line) for line in (FIXTURES / "success.ndjson").read_bytes().splitlines()]
        for activity in [None, {"sample_duration_ms": 1, "workers": {"fractions": {"source_response": 1.0}}}]:
            decoder = AutomationDecoder(dry_run=False, mapping=True)
            decoder.feed(json.dumps(records[0]).encode())
            progress = {
                "schema": "syq.automation", "schema_version": 4, "seq": 1, "type": "progress",
                **dict.fromkeys(["bytes_done", "bytes_total", "bytes_unchanged", "files_done", "files_total",
                    "files_unchanged", "files_excluded", "scanned"], 0), "scan_done": False, "timings": {"total_ms": 0},
            }
            if activity is not None:
                progress["activity"] = activity
            event = decoder.feed(json.dumps(progress).encode())
            self.assertEqual(event.activity, activity)

    def test_s3_endpoint_is_explicit_and_validated(self) -> None:
        records = [json.loads(line) for line in (FIXTURES / "success.ndjson").read_bytes().splitlines()]
        records[0]["endpoints"][1] = {"role": "destination", "kind": "s3", "host": "s3://bucket"}
        decoder = AutomationDecoder(prune=False, mapping=True, dry_run=False)
        events = [decoder.feed(json.dumps(record).encode()) for record in records]
        self.assertIs(events[0].endpoints[1].kind, syq.EndpointKind.S3)
        decoder.finish(0)
        records[0]["endpoints"][1]["host"] = "ssh-host"
        with self.assertRaises(syq.SyqProtocolError):
            AutomationDecoder(prune=False, mapping=True, dry_run=False).feed(json.dumps(records[0]).encode())

    def test_s3_removal_version_fields_are_optional_and_preserved(self) -> None:
        for name, dry_run, total in [("rm-success.ndjson", False, 2), ("rm-dry-run.ndjson", True, 1)]:
            records = [json.loads(line) for line in (FIXTURES / name).read_bytes().splitlines()]
            records[0]["endpoints"] = [{"role": "source", "kind": "s3", "host": "s3://bucket"}]
            for record in records:
                if record["type"] in {"removal_result", "removal_trace"}:
                    record["s3_version_id"] = "version/with+symbols"
                    record["s3_delete_marker"] = True
            decoder = AutomationDecoder(mode="rm", dry_run=dry_run, selectors_total=total)
            events = [decoder.feed(json.dumps(record).encode()) for record in records]
            removals = [event for event in events if isinstance(event, (syq.RemovalResult, syq.RemovalTrace))]
            self.assertTrue(removals)
            self.assertTrue(all(event.s3_version_id == "version/with+symbols" and event.s3_delete_marker for event in removals))
            decoder.finish(0)

    def test_rm_progress_and_dry_run_failures_are_valid_events(self) -> None:
        decoder = AutomationDecoder(mode="rm", dry_run=True, selectors_total=1)
        events = [
            decoder.feed(line)
            for line in (FIXTURES / "rm-dry-partial.ndjson")
            .read_bytes()
            .splitlines()
        ]
        self.assertIsInstance(events[2], syq.RemovalResult)
        self.assertIs(decoder.finish(23), events[-1])

        records = [
            json.loads(line)
            for line in (FIXTURES / "rm-success.ndjson").read_bytes().splitlines()
        ]
        for record in records[1:]:
            record["seq"] += 1
        records.insert(
            1,
            {
                "schema": "syq.automation",
                "schema_version": 4,
                "seq": 1,
                "type": "progress",
                "bytes_done": 0,
                "bytes_total": 0,
                "bytes_unchanged": 0,
                "files_done": 0,
                "files_total": 0,
                "files_unchanged": 0,
                "files_excluded": 0,
                "scanned": 0,
                "scan_done": True,
                "timings": {"total_ms": 1},
            },
        )
        decoder = AutomationDecoder(
            mode="rm", dry_run=False, selectors_total=2
        )
        events = [decoder.feed(json.dumps(record).encode()) for record in records]
        self.assertIsInstance(events[1], syq.ProgressEvent)
        decoder.finish(0)

    def test_rm_terminal_counters_are_checked_against_events(self) -> None:
        records = [
            json.loads(line)
            for line in (FIXTURES / "rm-success.ndjson").read_bytes().splitlines()
        ]
        records[-1]["entries_removed"] += 1
        decoder = AutomationDecoder(
            mode="rm", dry_run=False, selectors_total=2
        )
        for record in records[:-1]:
            decoder.feed(json.dumps(record).encode())
        with self.assertRaisesRegex(syq.SyqProtocolError, "entries_removed"):
            decoder.feed(json.dumps(records[-1]).encode())

        partial = AutomationDecoder(prune=False, mapping=True, dry_run=False)
        partial_events = [
            event
            for line in (FIXTURES / "partial.ndjson").read_bytes().splitlines()
            if (event := partial.feed(line)) is not None
        ]
        operation = next(
            event
            for event in partial_events
            if isinstance(event, syq.OperationResult)
            and event.disposition is syq.Disposition.FAILED
        )
        self.assertIs(operation.class_, syq.ErrorClass.IO)
        self.assertIs(operation.os_kind, syq.OsKind.NOT_FOUND)
        self.assertEqual(
            operation.retry_entry(),
            syq.MappingEntry("missing.txt", "missing.txt", "file"),
        )


if __name__ == "__main__":
    unittest.main()
