from __future__ import annotations

import asyncio
import errno
import io
import json
import os
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest import mock

import syq
from support import resolved_temporary_directory
from test_find import S3ListingServer


EXECUTABLE = os.environ.get("SYQ_CANDIDATE_EXECUTABLE")
EXPECTED_VERSION = os.environ.get("SYQ_CANDIDATE_VERSION")


def reported_version(executable: str | os.PathLike[str]) -> str:
    """The version the candidate should report: `SYQ_CANDIDATE_VERSION` for
    a release build. A development build of that release reports its build
    identity without the leading `v`, so it is not taken for the release."""

    assert EXPECTED_VERSION is not None
    identity = syq.run(["--build-identity"], executable=executable).stdout.decode().strip()
    release = f"v{EXPECTED_VERSION}"
    assert identity == release or identity.startswith(f"{release}+dev."), identity
    return identity.removeprefix("v")



@unittest.skipUnless(
    EXECUTABLE and EXPECTED_VERSION,
    "candidate compatibility requires SYQ_CANDIDATE_EXECUTABLE and version",
)
class CandidateCompatibilityTests(unittest.TestCase):
    def test_s3_copy_preview_includes_source_without_mapping(self) -> None:
        with S3ListingServer({"photos/a.jpg": b"data"}) as server, resolved_temporary_directory() as tmp:
            env = dict(HOME=tmp, AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture",
                       AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                       AWS_EC2_METADATA_DISABLED="true")
            for client_type in (syq.Client, syq.AsyncClient):
                with self.subTest(client=client_type):
                    events = []
                    client = client_type(executable=EXECUTABLE, process_cwd=tmp, env=env, timeout=10)
                    result = client.cp(
                        "photos/a.jpg", from_="s3://bucket", as_="copy.jpg", dry_run=True,
                        s3_endpoint=server.endpoint, s3_region="test", s3_retries=0,
                        on_event=events.append,
                    )
                    if client_type is syq.AsyncClient:
                        result = asyncio.run(result)
                    self.assertIs(result.status, syq.OperationStatus.SUCCESS)
                    self.assertFalse(events[0].mapping)
                    trace, = (event for event in events if isinstance(event, syq.TraceEvent))
                    self.assertEqual(trace.src, syq.PathValue(b"photos/a.jpg"))
                    self.assertEqual(trace.dst.text, "copy.jpg")
                    self.assertFalse(Path(tmp, "copy.jpg").exists())

    def test_s3_copy_preview_reports_destination_inspection_failure(self) -> None:
        with resolved_temporary_directory() as tmp:
            source = Path(tmp, "source")
            source.write_bytes(b"untouched")
            # The missing profile prevents a signed request from leaving the process.
            env = dict(HOME=tmp, AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                       AWS_EC2_METADATA_DISABLED="true")
            for client_type in (syq.Client, syq.AsyncClient):
                client = client_type(executable=EXECUTABLE, process_cwd=tmp, env=env, timeout=10)
                for check in (False, True):
                    with self.subTest(client=client_type, check=check):
                        events = []
                        saved = io.BytesIO()

                        def preview():
                            result = client.cp(
                                "source", as_="key", to="s3://bucket", dry_run=True,
                                s3_endpoint="http://127.0.0.1:1", s3_profile="missing",
                                s3_region="test", s3_retries=0, check=check,
                                results=saved, on_event=events.append,
                            )
                            return asyncio.run(result) if client_type is syq.AsyncClient else result

                        if check:
                            with self.assertRaises(syq.SyqOperationError) as caught:
                                preview()
                            result = caught.exception.result
                        else:
                            result = preview()
                        self.assertIsInstance(result, syq.CpResult)
                        self.assertIs(events[-1], result)
                        self.assertTrue(result.dry_run)
                        self.assertIs(result.status, syq.OperationStatus.PARTIAL)
                        self.assertEqual((result.exit_code, result.errors), (23, 1))
                        failed, = (event for event in events if isinstance(event, syq.OperationResult))
                        self.assertIs(failed.disposition, syq.Disposition.FAILED)
                        self.assertEqual(failed.dst.text, "key")
                        self.assertEqual(json.loads(saved.getvalue().splitlines()[-1])["exit_code"], 23)
                        self.assertEqual(source.read_bytes(), b"untouched")

    def test_url_downloads_with_both_clients(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_HEAD(self):
                self.send_response(404 if self.path.startswith("/missing") else 200)
                self.send_header("Content-Length", "4")
                self.end_headers()

            def do_GET(self):
                self.do_HEAD()
                self.wfile.write(b"data")

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                root = f"http://127.0.0.1:{server.server_port}"
                url = root + "/source?sig=private"
                for asynchronous in (False, True):
                    with self.subTest(asynchronous=asynchronous), resolved_temporary_directory() as tmp:
                        client = (syq.AsyncClient if asynchronous else syq.Client)(
                            executable=EXECUTABLE, process_cwd=tmp, timeout=10,
                            env={**os.environ, "NO_PROXY": "*", "no_proxy": "*", "SYQ_NO_UPDATE_CHECK": "1"},
                        )
                        events = []
                        saved = io.BytesIO()

                        def cp(*args, **kwargs):
                            events.clear()
                            result = client.cp(*args, **kwargs, results=saved, on_event=events.append)
                            return asyncio.run(result) if asynchronous else result

                        preview = cp(from_=url, into="out", dry_run=True)
                        self.assertEqual(preview.bytes_transferred, 4)
                        self.assertTrue(any(isinstance(e, syq.TraceEvent) for e in events))
                        self.assertFalse((Path(tmp) / "out").exists())
                        copied = cp(url, into="out", resource_limits="bandwidth=1M")
                        self.assertEqual((copied.files_transferred, copied.bytes_transferred), (1, 4))
                        self.assertEqual((Path(tmp) / "out/source").read_bytes(), b"data")
                        [event] = [e for e in events if isinstance(e, syq.OperationResult)]
                        self.assertEqual((event.src, event.dst.text, event.bytes), (None, "source", 4))
                        self.assertEqual(cp(url, into="out", if_exists="keep").files_excluded, 1)
                        with self.assertRaises(syq.SyqOperationError) as failed:
                            cp(root + "/missing?sig=private", as_="missing")
                        self.assertEqual(failed.exception.result.exit_code, 1)
                        self.assertTrue(any(isinstance(e, syq.ErrorEvent) for e in events))
                        self.assertNotIn(b"private", failed.exception.stderr)
                        self.assertNotIn(b"private", saved.getvalue())
            finally:
                server.shutdown()
                thread.join()

    def test_expression_selection_and_update(self) -> None:
        for asynchronous in (False, True):
            with self.subTest(asynchronous=asynchronous), resolved_temporary_directory() as temporary:
                root = Path(temporary)
                source = root / "source"
                source.mkdir()
                (source / "keep").write_bytes(b"selected contents")
                (source / "tiny").write_bytes(b"x")
                destination = root / "destination"
                client = (syq.AsyncClient if asynchronous else syq.Client)(executable=EXECUTABLE)
                result = client.cp(
                    srcs_in=source, into=destination,
                    where='src.kind = "file" and src.size > 1B',
                    copy_if='not dst.exists',
                )
                if asynchronous:
                    asyncio.run(result)
                self.assertEqual((destination / "keep").read_bytes(), b"selected contents")
                self.assertFalse((destination / "tiny").exists())

    def test_positional_option_names_are_copied_and_removed_as_files(self) -> None:
        with resolved_temporary_directory() as temporary_directory:
            root = Path(temporary_directory)
            client = syq.Client(executable=EXECUTABLE, process_cwd=root)
            for index, name in enumerate(("--rsh=evil", "--prune", "--srcs-in=.")):
                (root / name).write_bytes(b"literal filename")
                destination = f"out-{index}"
                client.cp(name, as_new=destination)
                self.assertEqual((root / destination).read_bytes(), b"literal filename")
                client.rm(name)
                self.assertFalse((root / name).exists())

    def test_candidate_version_and_typed_native_surface(self) -> None:
        assert EXECUTABLE is not None
        assert EXPECTED_VERSION is not None
        executable = Path(EXECUTABLE)
        self.assertEqual(syq.version(executable=executable), reported_version(executable))

        with resolved_temporary_directory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source; $(not-a-command)"
            destination = root / "destination"
            source.write_bytes(b"candidate compatibility\n")

            client = syq.Client(executable=executable, process_cwd=root)
            events: list[syq.AutomationEvent] = []
            saved_results = io.BytesIO()
            preview = client.cp(
                source.name,
                as_new=destination.name,
                dry_run=True,
                on_event=events.append,
                results=saved_results,
            )
            self.assertTrue(preview.dry_run)
            self.assertEqual(preview.files_transferred, 1)
            self.assertEqual(
                preview.bytes_transferred, len(b"candidate compatibility\n")
            )
            self.assertFalse(destination.exists())
            self.assertTrue(
                any(
                    isinstance(event, syq.TraceEvent)
                    and event.reason is syq.TraceReason.DESTINATION_MISSING
                    for event in events
                )
            )
            saved_records = [
                json.loads(line) for line in saved_results.getvalue().splitlines()
            ]
            self.assertEqual(saved_records[-1]["type"], "result")
            self.assertTrue(saved_records[-1]["dry_run"])

            result = client.cp(source.name, as_new=destination.name)
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.files_transferred, 1)
            self.assertEqual(destination.read_bytes(), source.read_bytes())

            mapping_source = root / "mapping-source"
            mapping_source.mkdir()
            (mapping_source / "mapped.txt").write_bytes(b"mapped")
            mapping_alias = root / "mapping-source-link"
            mapping_alias.symlink_to(mapping_source, target_is_directory=True)
            with client.map(srcs_in=mapping_alias.name, follow_src=True) as mapping:
                entries = list(mapping)
            self.assertEqual(entries[0].src, syq.RelativePath("mapped.txt"))
            physical_temp = root / "physical-temp"
            physical_temp.mkdir()
            temporary_alias = root / "temporary-alias"
            temporary_alias.symlink_to(physical_temp, target_is_directory=True)
            named_temporary_file = tempfile.NamedTemporaryFile

            def create_through_alias(**kwargs):
                return named_temporary_file(dir=temporary_alias, **kwargs)

            with mock.patch(
                "syq.client.tempfile.NamedTemporaryFile",
                side_effect=create_through_alias,
            ):
                mapped = client.cp(
                    mapping=entries,
                    cwd=mapping.cwd,
                    follow=True,
                    into="mapped",
                )
            self.assertEqual(mapped.files_transferred, 1)
            self.assertEqual((root / "mapped" / "mapped.txt").read_bytes(), b"mapped")

            component_base = root / "component-base"
            component_base.mkdir()
            component_outside = root / "component-outside"
            component_outside.mkdir()
            (component_base / "link").symlink_to(
                component_outside, target_is_directory=True
            )
            component_selected = root / "component-selected"
            component_selected.mkdir()
            (component_selected / "chosen.txt").write_bytes(b"chosen")
            wrong_selected = component_base / "component-selected"
            wrong_selected.mkdir()
            (wrong_selected / "chosen.txt").write_bytes(b"wrong")
            with client.map(
                srcs_in="link/../component-selected",
                cwd=component_base.name,
                follow_src=True,
            ) as component_mapping:
                component_copy = client.cp(
                    mapping=component_mapping,
                    follow_src=True,
                    into="component-mapped",
                )
            self.assertEqual(component_copy.files_transferred, 1)
            self.assertEqual(
                (root / "component-mapped" / "chosen.txt").read_bytes(),
                b"chosen",
            )

            generated_source = root / "generated-source"
            generated_source.mkdir()
            (generated_source / "generated.txt").write_bytes(b"generated")
            with mock.patch(
                "syq.client.tempfile.NamedTemporaryFile",
                side_effect=create_through_alias,
            ):
                generated = client.cp(
                    mapping=[syq.MappingEntry("generated.txt", "generated.txt")],
                    cwd=generated_source.name,
                    into="generated-target",
                )
            self.assertEqual(generated.files_transferred, 1)
            self.assertEqual(
                (root / "generated-target" / "generated.txt").read_bytes(),
                b"generated",
            )

            ignore_source = root / "ignore-source"
            ignore_source.mkdir()
            (ignore_source / "keep.tmp").write_bytes(b"keep")
            ignore_rules = root / "ignore.rules"
            ignore_rules.write_text("*.tmp\n", encoding="utf-8")
            ordered = client.cp(
                srcs_in=ignore_source.name,
                into="ignore-target",
                ignore=[syq.IgnoreFrom(ignore_rules.name), "!keep.tmp"],
            )
            self.assertEqual(ordered.files_transferred, 1)
            self.assertEqual(
                (root / "ignore-target" / "keep.tmp").read_bytes(), b"keep"
            )

            prune_source = root / "prune-source"
            prune_target = root / "prune-target"
            prune_source.mkdir()
            prune_target.mkdir()
            (prune_source / "keep").write_bytes(b"keep")
            (prune_target / "extra").write_bytes(b"extra")
            pruned = client.cp(
                srcs_in=prune_source.name,
                into_existing=prune_target.name,
                prune=True,
                max_delete=1,
            )
            self.assertEqual(pruned.deletions_completed, 1)
            self.assertFalse((prune_target / "extra").exists())

            removal_tree = root / "remove-tree"
            removal_tree.mkdir()
            (removal_tree / "child").write_bytes(b"remove")
            refused = client.rm(removal_tree.name, check=False)
            self.assertNotEqual(refused.exit_code, 0)
            self.assertTrue((removal_tree / "child").exists())
            removal_events: list[syq.AutomationEvent] = []
            removal_stream = io.BytesIO()
            removal_preview = client.rm(
                src_dir=removal_tree.name,
                dry_run=True,
                results=removal_stream,
                on_event=removal_events.append,
            )
            self.assertEqual(removal_preview.entries_planned, 2)
            self.assertTrue(removal_tree.exists())
            self.assertTrue(
                any(
                    isinstance(event, syq.RemovalTrace)
                    for event in removal_events
                )
            )
            removed = client.rm(src_dir=removal_tree.name)
            self.assertEqual(removed.entries_removed, 2)
            self.assertFalse(removal_tree.exists())

    def test_candidate_preserves_raw_filename_bytes(self) -> None:
        assert EXECUTABLE is not None
        executable = Path(EXECUTABLE)
        with resolved_temporary_directory() as temporary_directory:
            root = Path(temporary_directory)
            raw_name = b"raw-\xff"
            raw_source = os.fsencode(root) + b"/" + raw_name
            try:
                descriptor = os.open(
                    raw_source,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except OSError as error:
                if error.errno == errno.EILSEQ:
                    self.skipTest(
                        "the temporary filesystem rejects non-UTF-8 filenames"
                    )
                raise
            try:
                os.write(descriptor, b"raw")
            finally:
                os.close(descriptor)

            client = syq.Client(executable=executable, process_cwd=root)
            raw_events: list[syq.AutomationEvent] = []
            raw_result = client.cp(
                src=raw_name,
                into=b"raw-target",
                on_event=raw_events.append,
            )
            self.assertEqual(raw_result.files_transferred, 1)
            raw_operation = next(
                event
                for event in raw_events
                if isinstance(event, syq.OperationResult) and event.kind == "file"
            )
            self.assertEqual(raw_operation.dst.raw, raw_name)

    def test_candidate_failure_is_retained(self) -> None:
        assert EXECUTABLE is not None
        result = syq.run(
            ["not-a-syq-command"],
            executable=EXECUTABLE,
            check=False,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stderr)

    def test_scoped_custom_shell_is_rejected_by_native_parser_before_launch(self) -> None:
        for asynchronous in (False, True):
            with self.subTest(asynchronous=asynchronous), resolved_temporary_directory() as temporary:
                root = Path(temporary)
                shell = root / "custom-shell"
                shell.write_text("#!/bin/sh\ntouch shell-ran\nexit 0\n", encoding="utf-8")
                shell.chmod(0o755)
                client = (syq.AsyncClient if asynchronous else syq.Client)(
                    executable=EXECUTABLE, process_cwd=root)
                with self.assertRaises(syq.SyqProtocolError) as failed:
                    result = client.cp("source", from_="server", as_="destination",
                                       pscope=root / "scope", rsh=os.fspath(shell))
                    if asynchronous:
                        asyncio.run(result)
                self.assertEqual(failed.exception.returncode, 2)
                self.assertIn(b"--pscope requires the default ssh", failed.exception.stderr)
                self.assertFalse((root / "shell-ran").exists())
                self.assertFalse((root / "destination").exists())

    def test_candidate_remote_to_remote_copy_can_keep_results_local(self) -> None:
        assert EXECUTABLE is not None
        with resolved_temporary_directory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source"
            destination = root / "destination"
            source.write_bytes(b"remote coordinator")
            remote_home = root / "remote-home"
            remote_home.mkdir()
            rsh_log = root / "rsh.log"
            rsh = root / "fake-rsh"
            rsh.write_text(
                """#!/bin/sh
shift
HOME="$FAKE_REMOTE_HOME"
PATH="$FAKE_REMOTE_BIN:/usr/bin:/bin"
export HOME PATH
printf '%s\\n' "$1" >> "$FAKE_RSH_LOG"
exec /bin/sh -c "$1"
""",
                encoding="utf-8",
            )
            rsh.chmod(0o755)
            client = syq.Client(
                executable=EXECUTABLE,
                process_cwd=root,
                env={
                    **os.environ,
                    "FAKE_REMOTE_HOME": os.fspath(remote_home),
                    "FAKE_REMOTE_BIN": os.fspath(root / "remote-bin"),
                    "FAKE_RSH_LOG": os.fspath(rsh_log),
                },
            )

            result = client.cp(
                src=source,
                from_="hostA",
                to="hostB",
                coordinate_at="local",
                as_=destination,
                rsh=os.fspath(rsh),
                syq_path=EXECUTABLE,
                no_tcp=True,
                performance_tuning="workers=1",
            )

            self.assertEqual(result.status, syq.OperationStatus.SUCCESS)
            self.assertEqual(destination.read_bytes(), b"remote coordinator")

            # A preview coordinated by the source server relays its results.
            preview_destination = root / "preview"
            preview = client.cp(
                src=source,
                from_="hostA",
                to="hostB",
                as_=preview_destination,
                dry_run=True,
                rsh=os.fspath(rsh),
                syq_path=EXECUTABLE,
                no_tcp=True,
            )

            self.assertTrue(preview.dry_run)
            self.assertEqual(preview.files_transferred, 1)
            self.assertEqual(preview.bytes_transferred, len(b"remote coordinator"))
            self.assertFalse(preview_destination.exists())


@unittest.skipUnless(
    EXECUTABLE and EXPECTED_VERSION,
    "candidate compatibility requires SYQ_CANDIDATE_EXECUTABLE and version",
)
class AsyncCandidateCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_client_uses_the_candidate_native_surface(self) -> None:
        assert EXECUTABLE is not None
        assert EXPECTED_VERSION is not None
        with resolved_temporary_directory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "source").mkdir()
            (root / "source" / "a").write_bytes(b"async")
            client = syq.AsyncClient(executable=EXECUTABLE, process_cwd=root)

            self.assertEqual(await client.version(), reported_version(EXECUTABLE))
            saved_results = io.BytesIO()
            preview = await client.cp(
                srcs_in="source",
                into="destination",
                dry_run=True,
                results=saved_results,
            )
            self.assertEqual(preview.files_transferred, 1)
            self.assertEqual(preview.bytes_transferred, len(b"async"))
            self.assertEqual(
                json.loads(saved_results.getvalue().splitlines()[-1])["type"],
                "result",
            )

            physical_temp = root / "async-physical-temp"
            physical_temp.mkdir()
            temporary_alias = root / "async-temporary-alias"
            temporary_alias.symlink_to(physical_temp, target_is_directory=True)
            named_temporary_file = tempfile.NamedTemporaryFile

            def create_through_alias(**kwargs):
                return named_temporary_file(dir=temporary_alias, **kwargs)

            async with client.map(srcs_in="source") as mapping:
                with mock.patch(
                    "syq.async_client.tempfile.NamedTemporaryFile",
                    side_effect=create_through_alias,
                ):
                    copied = await client.cp(
                        mapping=mapping, into="destination"
                    )
            self.assertEqual(copied.files_transferred, 1)
            self.assertEqual((root / "destination" / "a").read_bytes(), b"async")

            (root / "destination" / "extra").write_bytes(b"remove")
            pruned = await client.cp(
                srcs_in="source",
                into_existing="destination",
                prune=True,
                max_delete=1,
            )
            self.assertEqual(pruned.deletions_completed, 1)
            self.assertFalse((root / "destination" / "extra").exists())

            (root / "async-remove").mkdir()
            (root / "async-remove" / "file").write_bytes(b"remove")
            removed = await client.rm(src_dir="async-remove")
            self.assertEqual(removed.entries_removed, 2)
            self.assertFalse((root / "async-remove").exists())


@unittest.skipUnless(EXECUTABLE and EXPECTED_VERSION, "candidate binary required")
class CopyPolicyCandidateTests(unittest.TestCase):
    def test_copy_links_the_first_matching_snapshot(self) -> None:
        for client_type in (syq.Client, syq.AsyncClient):
            with self.subTest(client=client_type), resolved_temporary_directory() as temporary:
                root = Path(temporary)
                for name in ("source", "-recent", "older"):
                    folder = root / name
                    folder.mkdir()
                    (folder / "file").write_bytes(b"same contents")
                    os.utime(folder / "file", (1600000000, 1600000000))
                client = client_type(executable=EXECUTABLE, process_cwd=root)
                result = client.cp(
                    srcs_in="source", into="today", link_dest=[b"-recent", Path("older")],
                    dedupe=sys.platform == "linux",
                )
                if isinstance(client, syq.AsyncClient):
                    asyncio.run(result)
                self.assertTrue((root / "today/file").samefile(root / "-recent/file"))

    def test_dedupe_uses_snapshot_directories_from_the_environment(self) -> None:
        with resolved_temporary_directory() as temporary:
            root = Path(temporary)
            (root / "source").write_bytes(b"snapshot")
            client = syq.Client(
                executable=EXECUTABLE, process_cwd=root, env={**os.environ, "SYQ_CP_OPTIONS": ""},
            )
            with self.assertRaises(syq.SyqProtocolError) as failed:
                client.cp("source", into="today", dedupe=True)
            self.assertEqual(failed.exception.returncode, 2)
            self.assertFalse((root / "today").exists())
            if sys.platform == "linux":
                client.cp("source", into="old", copy_metadata="mtime")
                client.env = {**os.environ, "SYQ_CP_OPTIONS": "--link-dest=old"}
                client.cp("source", into="today", dedupe=True)
                self.assertTrue((root / "today/source").samefile(root / "old/source"))

    def test_sync_and_async_copy_policies_and_comparison_results(self) -> None:
        for asynchronous in (False, True):
            with self.subTest(asynchronous=asynchronous), resolved_temporary_directory() as temporary:
                root = Path(temporary)
                (root / "src").mkdir()
                (root / "dst").mkdir()
                (root / "src/file").write_bytes(b"source")
                (root / "dst/file").write_bytes(b"target")
                (root / "src/new").write_bytes(b"new")
                os.utime(root / "src/file", (1600000000, 1600000000))
                os.utime(root / "dst/file", (1700000000, 1700000000))
                events: list[syq.AutomationEvent] = []
                client = (syq.AsyncClient if asynchronous else syq.Client)(
                    executable=Path(EXECUTABLE), process_cwd=root
                )

                def copy(**options: object) -> syq.CpResult:
                    result = client.cp(srcs_in="src", into="dst", **options)
                    return asyncio.run(result) if asynchronous else result

                different = copy(dry_run=True, compare="hash", on_event=events.append)
                self.assertEqual(different.exit_code, 0)
                self.assertEqual(different.files_transferred, 2)
                self.assertEqual(different.bytes_transferred, 9)
                self.assertTrue(events[0].dry_run)
                self.assertFalse((root / "dst/new").exists())
                self.assertEqual((root / "dst/file").read_bytes(), b"target")
                kept = copy(if_exists="keep")
                self.assertEqual(kept.files_excluded, 1)
                self.assertEqual((root / "dst/file").read_bytes(), b"target")
                (root / "dst/new").unlink()
                copy(only_existing=True, if_exists="update-if-older")
                self.assertEqual((root / "dst/file").read_bytes(), b"target")
                self.assertFalse((root / "dst/new").exists())
                copy(only_existing=True)
                self.assertEqual((root / "dst/file").read_bytes(), b"source")
                self.assertFalse((root / "dst/new").exists())
                matched = copy(dry_run=True, compare="hash", ignore="new")
                self.assertEqual(matched.files_unchanged, 1)
                self.assertEqual(matched.bytes_unchanged, 6)
                self.assertEqual(matched.files_transferred, 0)

    def test_sync_and_async_removal_keeps_final_link_identity(self) -> None:
        for asynchronous in (False, True):
            with self.subTest(asynchronous=asynchronous), resolved_temporary_directory() as temporary:
                root = Path(temporary)
                (root / "real").mkdir()
                (root / "real/file").write_bytes(b"keep")
                (root / "link").symlink_to("real")
                client = (syq.AsyncClient if asynchronous else syq.Client)(
                    executable=Path(EXECUTABLE), process_cwd=root
                )
                def remove(**options: object) -> syq.RmResult:
                    result = client.rm(root=root, follow_src=True, **options)
                    return asyncio.run(result) if asynchronous else result
                for selector in ("src_dir", "srcs_in"):
                    with self.assertRaises(syq.SyqOperationError):
                        remove(**{selector: "link"})
                    self.assertEqual((root / "real/file").read_bytes(), b"keep")
                remove(src_non_dir="link")
                self.assertFalse((root / "link").is_symlink())
                self.assertEqual((root / "real/file").read_bytes(), b"keep")
                (root / "link").symlink_to("real")
                remove(src_non_dir="link/file")
                self.assertTrue((root / "link").is_symlink())
                self.assertFalse((root / "real/file").exists())


if __name__ == "__main__":
    unittest.main()
