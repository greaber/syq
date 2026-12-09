from __future__ import annotations

import asyncio
import io
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import syq
from support import (
    async_assert_descendant_exited,
    resolved_temporary_directory,
    warm_executable,
)

try:
    from test_native import FAKE_NATIVE, full_nonblocking_pipe
except ModuleNotFoundError:
    from sdk.python.tests.test_native import FAKE_NATIVE, full_nonblocking_pipe


RAW_PROCESS = r"""#!/usr/bin/env python3
import sys
import time

time.sleep(0.15)
data = sys.stdin.buffer.read()
sys.stdout.buffer.write(data.upper())
"""


class AsyncClientTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._executable_dir = resolved_temporary_directory()
        cls.addClassCleanup(cls._executable_dir.cleanup)
        cls._shared_executable = Path(cls._executable_dir.name) / "syq"
        cls._shared_executable.write_text(FAKE_NATIVE, encoding="utf-8")
        cls._shared_executable.chmod(0o755)
        warm_executable(cls._shared_executable, "--version")

    def setUp(self) -> None:
        self.temporary_directory = resolved_temporary_directory()
        self.root = Path(self.temporary_directory.name)
        self.executable = self._shared_executable
        self.argv_log = self.root / "argv.json"
        self.env = {**os.environ, "SYQ_FAKE_ARGV": os.fspath(self.argv_log)}
        self.client = syq.AsyncClient(executable=self.executable, env=self.env)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def argv(self) -> list[str]:
        return json.loads(self.argv_log.read_text(encoding="utf-8"))

    async def test_typed_methods_accept_async_callbacks(self) -> None:
        events: list[syq.AutomationEvent] = []

        async def observe(event: syq.AutomationEvent) -> None:
            await asyncio.sleep(0)
            events.append(event)

        result = await self.client.cp(
            src=["a", "b"],
            src_dir="assets",
            from_="source",
            root="source-root",
            follow_src=True,
            follow_dst=True,
            to="target",
            coordinate_at="local",
            into_existing="out",
            dry_run=True,
            widen_dirs="all",
            compare="hash",
            receiver_max_entries=100,
            receiver_max_bytes="2G",
            pscope="scope",
            on_event=observe,
        )

        self.assertIsInstance(result, syq.CpResult)
        self.assertTrue(result.dry_run)
        self.assertIs(events[-1], result)
        self.assertTrue(any(isinstance(event, syq.TraceEvent) for event in events))
        self.assertTrue(
            any(arg.startswith("--results-fd=") for arg in self.argv()),
            self.argv(),
        )
        self.assertNotIn("--results", self.argv())
        self.assertNotIn("--quiet", self.argv())
        self.assertIn("--widen-dirs=all", self.argv())
        self.assertIn("--root", self.argv())
        self.assertIn("--follow-src", self.argv())
        self.assertIn("--follow-dst", self.argv())
        self.assertIn("--receiver-max-entries", self.argv())
        self.assertIn("--receiver-max-bytes", self.argv())
        self.assertIn("--pscope", self.argv())
        self.assertEqual(self.argv().count("--src"), 2)

        prune = await self.client.cp(
            srcs_in="source", into="target", prune=True, max_delete=10
        )
        self.assertIsInstance(prune, syq.CpResult)
        self.assertEqual(prune.deletions_completed, 1)

    async def test_s3_rm_options_match_the_sync_api(self) -> None:
        result = await self.client.rm("key", on="s3://bucket", auth_from="@laptop", s3_version_id="version", s3_endpoint="http://localhost:9000")
        self.assertIsInstance(result, syq.RmResult)
        self.assertEqual(self.argv()[self.argv().index("--auth-from") + 1], "@laptop")
        self.assertIn("--s3-version-id=version", self.argv())
        self.assertIn("--s3-endpoint=http://localhost:9000", self.argv())
        with self.assertRaises(syq.SyqInvocationError):
            await self.client.rm("key", s3_all_versions=True)

    async def test_rm_matches_the_sync_typed_surface(self) -> None:
        events: list[syq.AutomationEvent] = []

        async def observe(event: syq.AutomationEvent) -> None:
            await asyncio.sleep(0)
            events.append(event)

        result = await self.client.rm(
            "victim", dry_run=True, pscope="scope", on_event=observe
        )

        self.assertIsInstance(result, syq.RmResult)
        self.assertEqual(result.entries_planned, 1)
        self.assertIs(events[-1], result)
        self.assertTrue(
            any(isinstance(event, syq.RemovalTrace) for event in events)
        )
        self.assertTrue(
            any(arg.startswith("--results-fd=") for arg in self.argv())
        )
        self.assertIn("--pscope", self.argv())

    async def test_results_accepts_a_caller_owned_binary_file(self) -> None:
        output = io.BytesIO()
        client = syq.AsyncClient(
            executable=self.executable,
            env={**self.env, "SYQ_FAKE_STDOUT": "1"},
        )

        result = await client.cp("source", into="target", results=output)

        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(records[0]["type"], "run")
        self.assertEqual(records[-1]["type"], "result")
        self.assertEqual(records[-1]["exit_code"], result.exit_code)
        self.assertFalse(output.closed)

    async def test_results_rejects_a_text_file_before_launch(self) -> None:
        self.argv_log.unlink(missing_ok=True)

        with self.assertRaisesRegex(TypeError, "accept bytes"):
            await self.client.cp(
                "source", into="target", results=io.StringIO()
            )

        self.assertFalse(self.argv_log.exists())

    async def test_results_rejects_a_nonblocking_sink_without_progress(
        self,
    ) -> None:
        read_fd, sink = full_nonblocking_pipe()
        try:
            self.assertIsNone(sink.write(b"x"))
            with self.assertRaisesRegex(
                syq.SyqOutputError,
                "nonblocking results sinks are unsupported",
            ):
                await self.client.cp("source", into="target", results=sink)
        finally:
            sink.close()
            os.close(read_fd)

    async def test_version_matches_synchronous_client(self) -> None:
        self.assertEqual(await self.client.version(), "9.8.7")
        self.assertEqual(
            await self.client.version(),
            syq.Client(executable=self.executable).version(),
        )

    async def test_map_is_a_lazy_async_context_managed_stream(self) -> None:
        stream = self.client.map(
            srcs_in="source", root="source-root", follow_src=True, where="src.kind = 'file'"
        )
        self.assertFalse(self.argv_log.exists(), "map started before it was consumed")
        async with stream:
            deadline = time.monotonic() + 2
            while not self.argv_log.exists():
                if time.monotonic() >= deadline:
                    self.fail("fake syq map did not record its arguments")
                await asyncio.sleep(0.01)
            self.assertEqual(self.argv()[self.argv().index("--where") + 1], "src.kind = 'file'")
            self.assertIn("--follow-src", self.argv())
            self.assertIn("--root", self.argv())
            copied = await self.client.cp(
                mapping=stream, into="target"
            )
        self.assertEqual(copied.files_transferred, 1)
        self.assertEqual(stream.cwd, Path.cwd() / "source-root" / "source")
        self.assertEqual(self.argv()[0], "cp")

    async def test_ssh_account_authorization_for_removal_and_mapping(self) -> None:
        await self.client.rm("file", on="server", auth_from="@laptop")
        self.assertEqual(self.argv()[self.argv().index("--auth-from") + 1], "@laptop")
        async with self.client.map("file", from_="server", auth_from="@laptop", pscope="scope") as stream:
            [entry async for entry in stream]
        self.assertEqual(self.argv()[0], "map")
        self.assertEqual(self.argv()[self.argv().index("--auth-from") + 1], "@laptop")
        stream = self.client.map("file", from_="server", auth_from="@laptop", pscope="scope")
        async with stream:
            transformed = stream.transform(lambda entry: entry)
            with self.assertRaisesRegex(syq.SyqInvocationError, "auth_from"):
                await self.client.cp(mapping=transformed, into="output", auth_from="@other")
            with self.assertRaisesRegex(syq.SyqInvocationError, "pscope"):
                await self.client.cp(mapping=transformed, into="output", pscope="other")
            await self.client.cp(mapping=transformed, into="output")
        self.assertEqual(self.argv()[self.argv().index("--auth-from") + 1], "@laptop")
        self.assertEqual(self.argv()[self.argv().index("--pscope") + 1], "scope")
        for endpoint in (None, "s3://bucket"):
            with self.assertRaisesRegex(syq.SyqInvocationError, "SSH source"):
                self.client.map("file", from_=endpoint, auth_from="@laptop")

    async def test_scoped_ssh_mapping_preserves_its_connection_options(self) -> None:
        async with self.client.map("file", from_="server", rsh="ssh -F source-config",
                                   pscope="scope") as stream:
            await self.client.cp(mapping=stream.transform(lambda entry: entry), into="output")
        argv = self.argv()
        self.assertEqual(argv[argv.index("--rsh") + 1], "ssh -F source-config")
        self.assertEqual(argv[argv.index("--pscope") + 1], "scope")

    async def test_remote_map_context_and_fields(self) -> None:
        stream = self.client.map(from_="s3://bucket", srcs_in="photos/", cwd="prefix",
                                 include=["s3_last_modified"], s3_region="region-a",
                                 s3_endpoint="http://source.invalid", s3_profile="profile-a",
                                 s3_header=iter(["X-Test: one"]))
        async with stream:
            transformed = stream.transform(lambda entry: entry).transform(lambda entry: entry)
            self.assertEqual(transformed.from_, "s3://bucket")
            self.assertEqual(transformed.cwd, "prefix/photos")
            with self.assertRaisesRegex(syq.SyqInvocationError, "s3_endpoint"):
                await self.client.cp(mapping=transformed, into="output", s3_endpoint="http://other.invalid")
            await self.client.cp(mapping=transformed, into="output")
        self.assertEqual(self.argv()[0], "cp")
        for option in ["--s3-endpoint=http://source.invalid", "--s3-region=region-a",
                       "--s3-profile=profile-a", "--s3-header=X-Test: one"]:
            self.assertIn(option, self.argv())

    async def test_map_cwd_preserves_the_unresolved_source_spelling(self) -> None:
        base = self.root / "base"
        outside = self.root / "outside"
        base.mkdir()
        outside.mkdir()
        (base / "link").symlink_to(outside, target_is_directory=True)
        client = syq.AsyncClient(
            executable=self.executable,
            env=self.env,
            process_cwd=self.root,
        )
        stream = client.map(
            srcs_in="link/../selected", cwd="base", follow_src=True
        )
        async with stream:
            entries = [entry async for entry in stream]
        self.assertEqual(len(entries), 1)
        self.assertEqual(
            os.fspath(stream.cwd),
            os.path.join(os.fspath(self.root), "base", "link/../selected"),
        )

    async def test_map_cwd_expands_tilde_with_the_subprocess_home(self) -> None:
        home = self.root / "native-home"
        client = syq.AsyncClient(
            executable=self.executable,
            env={**self.env, "HOME": os.fspath(home)},
            process_cwd=self.root,
        )
        stream = client.map(srcs_in="~/selected", cwd="ignored")
        async with stream:
            entries = [entry async for entry in stream]
        self.assertEqual(len(entries), 1)
        self.assertEqual(stream.cwd, home / "selected")

    async def test_cp_forwards_hash_or_copy(self) -> None:
        await self.client.cp("source", into="destination", hash_or_copy=True)
        argv = self.argv()
        self.assertIn("--hash-or-copy", argv)
        self.assertNotIn("--compare", argv)

    async def test_cp_forwards_transfer_strategy(self) -> None:
        await self.client.cp("source", into="destination", transfer_strategy="aligned-block")
        argv = self.argv()
        self.assertEqual(argv[argv.index("--transfer-strategy") + 1], "aligned-block")
        self.assertNotIn("--performance-tuning", argv)

    async def test_two_endpoint_dry_run_needs_no_coordinator_override(self) -> None:
        for from_, to in (("s3://source", "s3://destination"), ("alpha", "beta")):
            with self.subTest(from_=from_, to=to):
                result = await self.client.cp("source", from_=from_, to=to,
                                              into="prefix", dry_run=True)
                self.assertTrue(result.dry_run)
                argv = self.argv()
                self.assertIn("--dry-run", argv)
                self.assertNotIn("--coordinate-at", argv)

    async def test_s3_options_and_literal_headers(self) -> None:
        await self.client.cp("source", to="s3://bucket", into="prefix",
                       s3_endpoint="https://storage.example", s3_region="auto",
                       s3_profile="archive", auth_from="@laptop", s3_header=["X-Policy: a:b", "X-Other: yes"],
                       s3_retries=2, s3_write_header=["x-amz-storage-class: STANDARD_IA"],
                       s3_directory_markers="none",
                       performance_tuning="s3-parts-per-object=7,s3-part-size=64M",
                       resource_limits="s3-requests=16,s3-objects=4")
        argv = self.argv()
        self.assertEqual(argv[argv.index("--auth-from") + 1], "@laptop")
        for expected in ["--s3-endpoint=https://storage.example", "--s3-region=auto",
                         "--s3-profile=archive", "--s3-header=X-Policy: a:b",
                         "--s3-header=X-Other: yes", "--s3-retries=2",
                         "--s3-write-header=x-amz-storage-class: STANDARD_IA",
                         "--s3-directory-markers=none", "--resource-limits",
                         "s3-requests=16,s3-objects=4", "--performance-tuning",
                         "s3-parts-per-object=7,s3-part-size=64M"]:
            self.assertIn(expected, argv)
        for mode in ("all", "empty", "none"):
            await self.client.cp("source", to="s3://bucket", into="prefix", s3_directory_markers=mode)
            self.assertIn(f"--s3-directory-markers={mode}", self.argv())
        await self.client.cp("source", to="s3://bucket", into="prefix")
        self.assertFalse(any(arg.startswith("--s3-directory-markers") for arg in self.argv()))
        with self.assertRaises(syq.SyqInvocationError):
            await self.client.cp("source", to="s3://bucket", into="prefix", s3_header="X: value")
        with self.assertRaises(syq.SyqInvocationError):
            await self.client.cp("source", to="s3://bucket", into="prefix", s3_write_header="X: value")
        for bad in ("invalid", 123, True):
            with self.subTest(bad=bad), self.assertRaisesRegex(syq.SyqInvocationError, "s3_directory_markers"):
                await self.client.cp("source", to="s3://bucket", into="prefix", s3_directory_markers=bad)
        with self.assertRaises(syq.SyqInvocationError):
            await self.client.cp("source", to="s3://bucket", into="prefix", performance_tuning=True)

    async def test_shard_and_inventory_are_validated_and_forwarded(self) -> None:
        await self.client.cp(srcs_in="tree", from_="s3://data", to="s3://backup", into="tree", shard="3/8",
                       s3_inventory="s3://inventories/data/manifest.json")
        argv = self.argv()
        self.assertIn("--shard=3/8", argv)
        self.assertIn("--s3-inventory=s3://inventories/data/manifest.json", argv)
        await self.client.cp(srcs_in="tree", from_="s3://data", to="s3://backup", into="tree",
                       s3_inventory=Path("inventory/manifest.json"))
        self.assertIn("--s3-inventory=inventory/manifest.json", self.argv())
        self.assertFalse(any(arg.startswith("--shard") for arg in self.argv()))
        await self.client.cp(srcs_in="tree", from_="s3://data", to="s3://backup", into="tree", shard="1/1")
        self.assertIn("--shard=1/1", self.argv())
        self.assertFalse(any(arg.startswith("--s3-inventory") for arg in self.argv()))
        for bad in ("0/8", "9/8", "1/0", "1", "1/8/2", "+1/8", "01/8", " 1/8", "a/b", "", 3, (1, 8), True):
            with self.subTest(bad=bad), self.assertRaisesRegex(syq.SyqInvocationError, "shard must be"):
                await self.client.cp(srcs_in="tree", from_="s3://data", to="s3://backup", into="tree", shard=bad)

    async def test_s3_retries_are_validated_and_forwarded(self) -> None:
        await self.client.cp("source", to="s3://bucket", into="prefix", s3_retries=0)
        self.assertIn("--s3-retries=0", self.argv())
        await self.client.rm("key", on="s3://bucket", s3_retries=100)
        self.assertIn("--s3-retries=100", self.argv())
        async with self.client.map("key", from_="s3://bucket", s3_retries=3) as stream:
            [entry async for entry in stream]
        self.assertEqual(self.argv()[0], "map")
        self.assertIn("--s3-retries=3", self.argv())
        for value in (101, -1, True, 2.0, "2"):
            with self.subTest(value=value), self.assertRaisesRegex(syq.SyqInvocationError, "s3_retries"):
                await self.client.cp("source", to="s3://bucket", into="prefix", s3_retries=value)
            with self.subTest(value=value), self.assertRaisesRegex(syq.SyqInvocationError, "s3_retries"):
                await self.client.rm("key", on="s3://bucket", s3_retries=value)
            with self.subTest(value=value), self.assertRaisesRegex(syq.SyqInvocationError, "s3_retries"):
                self.client.map("key", from_="s3://bucket", s3_retries=value)
        for on in (None, "server"):
            with self.subTest(on=on), self.assertRaisesRegex(syq.SyqInvocationError, "on='s3://BUCKET'"):
                await self.client.rm("key", on=on, s3_retries=2)

    async def test_cp_selects_an_authorizer_and_rejects_conflicting_selectors(self) -> None:
        await self.client.cp("source", to="backup", auth_from="@laptop", into="out")
        argv = self.argv()
        self.assertEqual(argv[argv.index("--auth-from") + 1], "@laptop")
        with self.assertRaises(TypeError):
            await self.client.cp("source", to="backup", via="laptop", into="out")

    async def test_cp_can_request_permission_via_a_return_connection(self) -> None:
        await self.client.cp("source", to="backup", auth_from="@laptop", into="out")
        argv = self.argv()
        self.assertEqual(argv[argv.index("--auth-from") + 1], "@laptop")

    async def test_cp_forwards_native_remote_controls(self) -> None:
        await self.client.cp(
            "source",
            from_="source:2222",
            to="target:2200",
            into="out",
            coordinate_at="local",
            rsh="ssh -F config",
            syq_path="/opt/syq",
            no_bootstrap=True,
            no_tcp_encryption=True,
            tcp_ports="49000-49010",
            tcp_congestion="bbr",
        )
        argv = self.argv()
        for expected in (
            "--coordinate-at",
            "--rsh",
            "--syq-path",
            "--no-bootstrap",
            "--no-tcp-encryption",
            "--tcp-ports",
            "--tcp-congestion",
        ):
            self.assertIn(expected, argv)

        for parameter, option in (
            ({"no_tcp": True}, "--no-tcp"),
            ({"peer_auth": "own-credentials"}, "--peer-auth"),
        ):
            with self.subTest(option=option):
                await self.client.cp(
                    "source",
                    from_="source",
                    to="target",
                    coordinate_at="local",
                    into="out",
                    **parameter,
                )
                self.assertIn(option, self.argv())

    async def test_mapping_rejects_ignores_before_consuming_entries(self) -> None:
        async def unread_mapping():
            self.fail("mapping must not be consumed for an invalid combination")
            yield

        for options in ({"ignore": "*.txt"}, {"ignore_from": "missing-rules"},
                        {"ignore": [syq.IgnoreFrom("missing-rules")]}):
            with self.subTest(options=options):
                with self.assertRaisesRegex(syq.SyqInvocationError, "--mapping.*--ignore"):
                    await self.client.cp(mapping=unread_mapping(), into="target", **options)

    async def test_mapping_failure_happens_before_process_start(self) -> None:
        self.argv_log.unlink(missing_ok=True)

        def broken():
            yield syq.MappingEntry("a", "a")
            raise RuntimeError("transform failed")

        with self.assertRaisesRegex(RuntimeError, "transform failed"):
            await self.client.cp(mapping=broken(), cwd="source", into="target")
        self.assertFalse(self.argv_log.exists())

    async def test_generated_mapping_path_resolves_temp_directory_symlinks(
        self,
    ) -> None:
        physical = self.root / "physical-tmp"
        physical.mkdir()
        alias = self.root / "tmp-alias"
        alias.symlink_to(physical, target_is_directory=True)
        named_temporary_file = tempfile.NamedTemporaryFile

        def create_through_alias(**kwargs):
            return named_temporary_file(dir=alias, **kwargs)

        with mock.patch(
            "syq.async_client.tempfile.NamedTemporaryFile",
            side_effect=create_through_alias,
        ):
            await self.client.cp(
                mapping=[syq.MappingEntry("a", "a")],
                cwd="source",
                into="target",
            )
        argv = self.argv()
        manifest = Path(argv[argv.index("--mapping") + 1])
        self.assertLess(argv.index("--mapping"), argv.index("--into"))
        self.assertEqual(manifest.parent, physical.resolve())

    async def test_ignore_stream_preserves_native_cross_option_order(self) -> None:
        await self.client.cp(
            "source",
            into="target",
            ignore=[syq.IgnoreFrom("rules"), "!keep.tmp"],
        )
        argv = self.argv()
        start = argv.index("--ignore-from")
        self.assertEqual(
            argv[start : start + 4],
            ["--ignore-from", "rules", "--ignore", "!keep.tmp"],
        )

    async def test_cancelling_sync_mapping_stops_after_current_entry(self) -> None:
        started = threading.Event()
        yielded = 0

        def slow_mapping():
            nonlocal yielded
            for index in range(5):
                started.set()
                time.sleep(0.2)
                yielded += 1
                yield syq.MappingEntry(f"{index}", f"{index}")

        task = asyncio.create_task(
            self.client.cp(
                mapping=slow_mapping(), cwd="source", into="target"
            )
        )
        deadline = time.monotonic() + 2
        while not started.is_set():
            if time.monotonic() >= deadline:
                self.fail("mapping materialization did not start")
            await asyncio.sleep(0.01)

        started_at = time.monotonic()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertLess(time.monotonic() - started_at, 0.7)
        self.assertLess(yielded, 5)
        self.assertFalse(self.argv_log.exists())

    async def test_additive_events_are_not_delivered_as_none(self) -> None:
        events: list[syq.AutomationEvent] = []
        client = syq.AsyncClient(
            executable=self.executable,
            env={**self.env, "SYQ_FAKE_SHAPE": "unknown-event"},
        )
        await client.cp("source", into="target", on_event=events.append)
        self.assertTrue(events)
        self.assertNotIn(None, events)

    async def test_oversized_machine_record_is_rejected(self) -> None:
        client = syq.AsyncClient(
            executable=self.executable,
            env={**self.env, "SYQ_FAKE_SHAPE": "oversized-line"},
        )
        with self.assertRaisesRegex(syq.SyqProtocolError, "exceeds"):
            await client.cp("source", into="target")

    async def test_streaming_stderr_is_bounded_without_a_temporary_spool(
        self,
    ) -> None:
        client = syq.AsyncClient(
            executable=self.executable,
            env={
                **self.env,
                "SYQ_FAKE_SHAPE": "truncated",
                "SYQ_FAKE_STDERR_BYTES": str(2 * 1024 * 1024),
            },
        )
        with mock.patch(
            "syq.async_client.tempfile.TemporaryFile",
            side_effect=AssertionError("stderr must not be spooled"),
        ):
            with self.assertRaises(syq.SyqProtocolError) as caught:
                await client.cp("source", into="target")
        self.assertEqual(caught.exception.stderr, b"x" * 8192)

    async def test_protocol_failure_kills_post_exit_descendants(self) -> None:
        marker = self.root / "protocol-descendant"
        client = syq.AsyncClient(
            executable=self.executable,
            env={
                **self.env,
                "SYQ_FAKE_DESCENDANT": os.fspath(marker),
                "SYQ_FAKE_SHAPE": "truncated",
            },
        )
        with self.assertRaisesRegex(syq.SyqProtocolError, "terminal result"):
            await client.cp("source", into="target")
        await async_assert_descendant_exited(self, marker)

    async def test_early_map_context_exit_kills_the_process_group(self) -> None:
        marker = self.root / "map-descendant"
        client = syq.AsyncClient(
            executable=self.executable,
            env={
                **self.env,
                "SYQ_FAKE_DESCENDANT": os.fspath(marker),
                "SYQ_FAKE_PAUSE": "10",
            },
        )
        async with client.map(srcs_in="source"):
            deadline = time.monotonic() + 2
            while not marker.with_suffix(".ready").exists():
                if time.monotonic() >= deadline:
                    self.fail("fake syq map did not become ready")
                await asyncio.sleep(0.01)

        await async_assert_descendant_exited(self, marker)

    async def test_raw_run_does_not_block_the_event_loop(self) -> None:
        executable = self.root / "raw-process"
        executable.write_text(RAW_PROCESS, encoding="utf-8")
        executable.chmod(0o755)
        client = syq.AsyncClient(executable=executable)

        task = asyncio.create_task(client.run(["ignored"], input=b"payload"))
        await asyncio.sleep(0.02)
        self.assertFalse(task.done())
        result = await task
        self.assertEqual(result.stdout, b"PAYLOAD")

    async def test_cancellation_kills_and_reaps_the_process_group(self) -> None:
        marker = self.root / "descendant"
        client = syq.AsyncClient(
            executable=self.executable,
            env={
                **self.env,
                "SYQ_FAKE_DESCENDANT": os.fspath(marker),
                "SYQ_FAKE_PAUSE": "10",
            },
        )
        task = asyncio.create_task(client.cp("source", into="target"))
        deadline = time.monotonic() + 2
        while not marker.with_suffix(".ready").exists():
            if time.monotonic() >= deadline:
                self.fail("fake syq did not become ready before cancellation")
            await asyncio.sleep(0.01)

        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        await async_assert_descendant_exited(self, marker)

    async def test_timeout_kills_and_reaps_the_process_group(self) -> None:
        marker = self.root / "timed-out-descendant"
        client = syq.AsyncClient(
            executable=self.executable,
            env={
                **self.env,
                "SYQ_FAKE_DESCENDANT": os.fspath(marker),
                "SYQ_FAKE_PAUSE": "10",
            },
            timeout=1.0,
        )

        with self.assertRaises(asyncio.TimeoutError):
            await client.cp("source", into="target")
        await async_assert_descendant_exited(self, marker)


if __name__ == "__main__":
    unittest.main()
