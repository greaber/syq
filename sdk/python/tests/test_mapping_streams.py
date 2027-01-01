from __future__ import annotations

import os
import shutil
import socket
import sys
import unittest

import syq
from support import resolved_temporary_directory
from syq._stream_channel import receive, send
from syq.models import _mapping_json


class MappingStreamTypes(unittest.TestCase):
    def test_callbacks_are_live_endpoints_with_explicit_metadata(self):
        source = syq.StreamSource(lambda out: out.write(b"archive"), size=7)
        entry = syq.MappingEntry(source, "part.tar", metadata=syq.DestinationMetadata(mode=0o640))
        self.assertIs(entry.src, source)
        self.assertEqual(entry.dst, syq.RelativePath("part.tar"))
        with self.assertRaisesRegex(ValueError, "live SDK copy"):
            _mapping_json(entry)
        consumer = syq.StreamDestination(lambda reader: reader.read())
        with self.assertRaisesRegex(ValueError, "named destination"):
            syq.MappingEntry("part.tar", consumer, metadata=syq.DestinationMetadata(mode=0o640))
        for kind in ("dir", "symlink", "special"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "regular-file bytes"):
                syq.MappingEntry(source, "entry", kind=kind)
        for size in (-1, True, 2**64, 0.1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                syq.StreamSource(lambda out: None, size=size)

    def test_control_frame_keeps_its_descriptor_separate_from_following_frame(self):
        from array import array
        import os
        import struct
        import tempfile
        with tempfile.TemporaryFile() as payload:
            payload.write(b"payload")
            payload.seek(0)
            left, right = socket.socketpair()
            with left, right:
                left.sendmsg([b"S"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [payload.fileno()]))])
                left.sendall(struct.pack("!I", 2) + b"{}")
                send(left, {"next": True})
                record, descriptors = receive(right)
                self.assertEqual(record, {})
                self.assertEqual(len(descriptors), 1)
                with os.fdopen(descriptors[0], "rb") as copied:
                    self.assertFalse(os.get_inheritable(copied.fileno()))
                    self.assertEqual(copied.read(), b"payload")
                self.assertEqual(receive(right), ({"next": True}, []))


class MappingStreamCopies(unittest.TestCase):
    def setUp(self):
        import os
        from pathlib import Path
        self.temp = resolved_temporary_directory()
        self.addCleanup(self.temp.cleanup)
        fixture = Path(self.temp.name).resolve()
        self.root = fixture / "data"
        self.root.mkdir()
        self.binary = Path(os.environ.get("SYQ_CANDIDATE_EXECUTABLE", Path(__file__).resolve().parents[3] / "target/debug/syq"))
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("SYQ_")}
        # Tuning history is legitimate cache state, separate from copy outputs.
        self.env["HOME"] = str(fixture / "home")
        self.env["XDG_CACHE_HOME"] = str(fixture / "cache")
        self.client = syq.Client(executable=self.binary, env=self.env, timeout=10)

    def test_only_automatic_concurrency_allows_overlapping_publication(self):
        from unittest.mock import patch
        replies = []
        def handshake(channel, reply):
            replies.append(reply)
            send(channel, reply)
        with patch("syq._callback_runtime.send", handshake):
            for options in ({}, {"stream_concurrency": 4}, {"stream_concurrency": 1}):
                entries = [syq.MappingEntry(syq.StreamSource(lambda fd: fd.write(b"payload")), str(i))
                           for i in range(6)]
                self.client.cp(mapping=entries, into=self.root, **options)
        self.assertEqual([reply["pipeline"] for reply in replies], [True, False, False])
        self.assertIn(replies[0]["max_callbacks"], range(1, 7))
        self.assertTrue(all("max_callbacks" not in reply for reply in replies[1:]))

    def test_automatic_pool_accounts_for_paired_streams_and_open_descriptors(self):
        import resource
        from unittest.mock import patch
        from syq._callback_runtime import _capacity
        source = syq.StreamSource(lambda fd: fd.write(b"payload"))
        destination = syq.StreamDestination(lambda fd: fd.read())
        producers = {i: syq.MappingEntry(source, str(i)) for i in range(1024)}
        pairs = {i: syq.MappingEntry(source, destination) for i in range(1024)}
        with patch("resource.getrlimit", return_value=(resource.RLIM_INFINITY, resource.RLIM_INFINITY)):
            self.assertEqual(_capacity(producers), 256)
            self.assertEqual(_capacity(pairs), 128)
        with patch("resource.getrlimit", return_value=(64, 64)), patch("os.listdir", return_value=list(range(24))):
            self.assertEqual(_capacity(producers), 3)
            self.assertEqual(_capacity(pairs), 1)

    def test_automatic_pairs_fit_a_pool_smaller_than_the_old_default(self):
        from unittest.mock import patch
        payload = os.urandom(500000)
        got = []
        with patch("syq._callback_runtime._capacity", return_value=1):
            self.client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(payload)),
                                 syq.StreamDestination(lambda reader: got.append(reader.read())))
                for _ in range(8)
            ])
        self.assertEqual(got, [payload] * 8)

    def test_producers_can_synchronize_after_writes_larger_than_a_pipe(self):
        import threading
        block = bytes(range(256)) * 8192

        def produce(output):
            for _ in range(3):
                output.write(block)
                barrier.wait(timeout=6)

        for count in (None, 4):
            with self.subTest(count=count):
                barrier = threading.Barrier(4)
                names = [f"shard-{count}-{i}" for i in range(4)]
                entries = [syq.MappingEntry(syq.StreamSource(produce), name) for name in names]
                result = self.client.cp(mapping=entries, into=self.root, stream_concurrency=count)
                self.assertEqual(result.files_transferred, 4)
                for name in names:
                    self.assertEqual((self.root / name).read_bytes(), block * 3)

    def test_automatic_file_callbacks_respect_the_available_workers_before_promotion(self):
        import threading
        import time
        small = self.root / "tiny"
        small.write_bytes(b"a")
        lock = threading.Lock()
        active = 0

        def consume(reader):
            nonlocal active
            with lock:
                self.assertLess(active, limit)
                active += 1
            try:
                time.sleep(.01)
                self.assertEqual(reader.read(), b"a")
            finally:
                with lock:
                    active -= 1

        entries = [syq.MappingEntry("tiny", syq.StreamDestination(consume)) for _ in range(40)]
        for limit, count, settings in [
            (4, 40, {"resource_limits": "workers=4"}),
            (1, 40, {"performance_tuning": "workers=1"}),
            (1, 2, {"resource_limits": "workers=1"}),
            (1, 3, {"resource_limits": "workers=1,bandwidth=100M"}),
        ]:
            with self.subTest(limit=limit, count=count):
                result = self.client.cp(mapping=entries[:count], cwd=self.root, **settings)
                self.assertEqual(result.files_transferred, count)

    def test_a_shared_output_lock_does_not_starve_a_consumer_of_workers(self):
        import threading
        barrier = threading.Barrier(2)
        output = threading.Lock()
        block = bytes(range(256)) * 4096
        data = self.root / "source"
        with data.open("wb") as stream:
            for _ in range(20):
                stream.write(block)

        def consume(reader):
            barrier.wait(timeout=6)
            with output:
                # The stream that got a worker first might get the lock last.
                for _ in range(20):
                    offset = 0
                    while offset < len(block):
                        chunk = reader.read(len(block) - offset)
                        self.assertTrue(chunk, "unexpected end of stream")
                        self.assertEqual(chunk, block[offset : offset + len(chunk)])
                        offset += len(chunk)
                self.assertEqual(reader.read(1), b"")

        entries = [syq.MappingEntry("source", syq.StreamDestination(consume)) for _ in range(2)]
        result = self.client.cp(mapping=entries, cwd=self.root, resource_limits="workers=2")
        self.assertEqual(result.files_transferred, 2)

    def test_automatic_workers_share_descriptors_across_small_and_large_callbacks(self):
        import subprocess
        # Set the hard limit only in the disposable child. A run of slow
        # tiny entries encourages overlap before many range workers start.
        script = """
import os, resource, sys, time
from pathlib import Path
import syq

hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
limit = 128 if hard == resource.RLIM_INFINITY else min(128, hard)
resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
root = Path(sys.argv[2])
client = syq.Client(executable=sys.argv[1], timeout=20)
tiny = b'a' * 2048
large = b'b' * (16 << 20)
(root / 'tiny').write_bytes(tiny)
(root / 'large').write_bytes(large)

def consume(stream, data):
    with (root / 'tiny').open('rb') as extra:
        time.sleep(.025 if data is tiny else .15)
        assert stream.read() == data and extra.read() == tiny

copies = [('tiny', tiny)] * 48 + [('large', large)] * 12
entries = [syq.MappingEntry(name, syq.StreamDestination(lambda f, d=data: consume(f, d)))
           for name, data in copies]
summary = client.cp(mapping=entries, cwd=root, performance_tuning='request-size=512K')
assert summary.files_transferred == len(entries), summary

def produce(stream):
    with (root / 'large').open('rb') as source:
        stream.write(source.read(2 << 20))

summary = client.cp(mapping=[syq.MappingEntry(syq.StreamSource(produce), str(i)) for i in range(12)],
                    into=root, resource_limits='workers=2', performance_tuning='request-size=64K')
assert summary.files_transferred == 12, summary
for i in range(12):
    assert (root / str(i)).read_bytes() == large[:2 << 20]
"""
        subprocess.run([sys.executable, "-c", script, self.binary, self.root],
                       env=self.env, check=True, timeout=50)

    def test_batch_and_range_callbacks_share_a_bounded_pool_and_run_once(self):
        import hashlib
        import threading
        sizes = [0, 16383, 16384, 16385, 1000003] + [4096] * 100
        contents = [bytes([index]) * size for index, size in enumerate(sizes)]
        calls, workers, received = [], set(), {}
        def produce(index, stream):
            calls.append(index)
            workers.add(threading.current_thread())
            stream.write(contents[index][:317])
            stream.write(contents[index][317:])
        uploads, downloads = [], []
        for i, data in enumerate(contents):
            name = f"subdir/{i}"
            expected = syq.Hash("sha256", hashlib.sha256(data).hexdigest())
            uploads.append(syq.MappingEntry(
                syq.StreamSource(lambda out, i=i: produce(i, out), size=None if i < 5 or i % 2 else len(data)),
                name, expected_hash=expected, metadata=syq.DestinationMetadata(mode=0o600)))
            downloads.append(syq.MappingEntry(
                name, syq.StreamDestination(lambda reader, i=i: received.update({i: reader.read()})),
                expected_hash=expected))
        uploaded = self.client.cp(mapping=uploads, into=self.root, stream_concurrency=4)
        self.assertEqual(sorted(calls), list(range(len(contents))))
        self.assertLessEqual(len(workers), 8)
        self.assertEqual(uploaded.bytes_transferred, sum(sizes))
        for i, data in enumerate(contents):
            target = self.root / f"subdir/{i}"
            self.assertEqual(target.read_bytes(), data)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        downloaded = self.client.cp(mapping=downloads, cwd=self.root)
        self.assertEqual(downloaded.bytes_transferred, sum(sizes))
        self.assertEqual(received, dict(enumerate(contents)))

    def test_batch_inspection_leaves_missing_parents_for_the_write(self):
        for size in (4096, 65536):
            folder = self.root / str(size)
            moved = self.root / f"moved-{size}"
            folder.mkdir()
            def produce(out):
                self.assertFalse((folder / "missing").exists())
                folder.rename(moved)
                folder.mkdir()
                out.write(b"x" * size)
            result = self.client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(produce), f"{size}/missing/nested/payload"),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"bad")),
                                 f"failed-{size}/nested/payload",
                                 expected_hash=syq.Hash("sha256", "0" * 64)),
            ], into=self.root, check=False)
            self.assertEqual((result.files_transferred, result.errors), (1, 1))
            self.assertEqual((moved / "missing/nested/payload").read_bytes(), b"x" * size)
            self.assertEqual(list(folder.iterdir()), [])
            self.assertFalse((self.root / f"failed-{size}").exists())

    def test_batch_rejects_dot_components_below_a_missing_directory(self):
        started = []
        def produce(out):
            started.append(True)
            out.write(b"payload")
        entries = [syq.MappingEntry(syq.StreamSource(produce), name) for name in ("first", "second")]
        for suffix in ("missing/..", "missing/./child"):
            result = self.client.cp(mapping=entries, into_new=f"{self.root}/{suffix}", check=False)
            self.assertNotEqual(result.exit_code, 0)
            self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(started, [])

        # A parent that can already be walked is an ordinary operator path.
        (self.root / "present").mkdir()
        self.client.cp(mapping=entries, into_new=self.root / "present/../new")
        self.assertEqual((self.root / "new/first").read_bytes(), b"payload")
        self.assertEqual((self.root / "new/second").read_bytes(), b"payload")

    def test_mixed_into_new_cannot_use_an_existing_parent(self):
        source = self.root / "input"
        source.mkdir()
        (source / "source").write_bytes(b"ordinary")
        destination = self.root / "destination"
        destination.mkdir()
        original = destination / "ordinary"
        original.write_bytes(b"keep")
        started = []
        def produce(out):
            started.append(True)
            out.write(b"payload")
        entries = [
            syq.MappingEntry("source", "ordinary"),
            syq.MappingEntry(syq.StreamSource(produce), "first"),
            syq.MappingEntry(syq.StreamSource(produce), "second"),
        ]
        for count, options in ((1, {}), (2, {}), (2, {"stream_concurrency": 1}),
                               (2, {"resource_limits": "bandwidth=1M"}), (2, {"follow_dst": True}),
                               (2, {"dry_run": True})):
            with self.subTest(count=count, options=options):
                result = self.client.cp(mapping=entries[:count + 1], cwd=source,
                                        into_new=destination / "missing/..", check=False, **options)
                self.assertNotEqual(result.exit_code, 0)
                self.assertEqual(started, [])
                self.assertEqual(list(destination.iterdir()), [original])
                self.assertEqual(original.read_bytes(), b"keep")

    def test_batch_does_not_take_an_intervening_into_new_directory(self):
        destination = self.root / "new"
        def produce(out):
            destination.mkdir(exist_ok=True)
            out.write(b"payload")
        entries = [syq.MappingEntry(syq.StreamSource(produce), name) for name in ("first", "second")]
        result = self.client.cp(mapping=entries, into_new=destination, check=False)
        self.assertEqual((result.files_transferred, result.errors), (0, 2))
        self.assertEqual(list(destination.iterdir()), [])

    def test_batched_writes_use_the_directory_created_by_the_pathname_phase(self):
        source = self.root / "input"
        source.mkdir()
        (source / "source").write_bytes(b"ordinary")
        destination = self.root / "new"
        entries = [syq.MappingEntry("source", "ordinary")]
        for size in (4096, 65536):
            entries.append(syq.MappingEntry(
                syq.StreamSource(lambda out, n=size: out.write(b"x" * n), size=size),
                f"nested/{size}",
            ))
        result = self.client.cp(mapping=entries, cwd=source, into_new=destination)
        self.assertEqual(result.files_transferred, 3)
        self.assertEqual((destination / "ordinary").read_bytes(), b"ordinary")
        for size in (4096, 65536):
            self.assertEqual((destination / f"nested/{size}").read_bytes(), b"x" * size)

    def test_mixed_copy_selects_the_pathname_directory_before_any_callback(self):
        import threading
        source = self.root / "input"
        source.mkdir()
        (source / "source").write_bytes(b"ordinary")
        lock = threading.Lock()
        def consume(reader):
            with lock:
                if not moved.exists():
                    destination.rename(moved)
                    destination.mkdir()
            self.assertEqual(reader.read(), b"ordinary")
        for name, concurrency, options in (
            ("batch", 2, {}),
            ("serial", 1, {}),
            ("paced", 2, {"resource_limits": "bandwidth=1M"}),
            ("follow", 2, {"follow_dst": True}),
        ):
            with self.subTest(mode=name):
                destination = self.root / name
                moved = self.root / f"{name}-moved"
                self.client.cp(mapping=[
                    syq.MappingEntry("source", "ordinary"),
                    syq.MappingEntry("source", syq.StreamDestination(consume)),
                    syq.MappingEntry("source", syq.StreamDestination(consume)),
                    syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"payload")), "nested/item"),
                ], cwd=source, into_new=destination, stream_concurrency=concurrency, **options)
                self.assertEqual(list(destination.iterdir()), [])
                self.assertEqual((moved / "ordinary").read_bytes(), b"ordinary")
                self.assertEqual((moved / "nested/item").read_bytes(), b"payload")

    def test_mixed_preview_and_upload_treat_tilde_as_a_directory_name(self):
        source = self.root / "source"
        source.mkdir()
        (source / "data").write_bytes(b"ordinary")
        home = self.root / "home"
        home.mkdir()
        (home / "first").write_bytes(b"home")
        literal = self.root / "~"
        literal.mkdir()
        (literal / "second").write_bytes(b"keep")
        client = syq.Client(executable=self.binary, process_cwd=self.root,
                            env=dict(self.env, HOME=str(home)), timeout=10)
        for name, skipped in (("first", 0), ("second", 1)):
            entries = [
                syq.MappingEntry("data", f"ordinary-{name}"),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"new")), f"~/{name}"),
            ]
            for preview in (True, False):
                with self.subTest(name=name, preview=preview):
                    result = client.cp(mapping=entries, cwd=source, into=".", if_exists="keep",
                                       stream_concurrency=1, dry_run=preview)
                    self.assertEqual(result.files_excluded, skipped)
        self.assertEqual((literal / "first").read_bytes(), b"new")
        self.assertEqual((literal / "second").read_bytes(), b"keep")
        self.assertEqual((home / "first").read_bytes(), b"home")
        self.assertFalse((home / "second").exists())

    def test_mixed_copy_can_inspect_a_missing_directory_with_a_trailing_dot(self):
        source = self.root / "input"
        source.mkdir()
        (source / "source").write_bytes(b"ordinary")
        destination = self.root / "new"
        entries = [
            syq.MappingEntry("source", "ordinary"),
            syq.MappingEntry(syq.StreamSource(lambda out: self.fail("producer ran")), "item"),
        ]
        result = self.client.cp(mapping=entries, cwd=source, into_new=f"{destination}/.", dry_run=True)
        self.assertEqual(result.files_transferred, 2)
        self.assertFalse(destination.exists())
        with self.assertWarnsRegex(FutureWarning, "only_existing.*unsupported"):
            result = self.client.cp(mapping=entries, cwd=source, into=f"{destination}/.", only_existing=True)
        self.assertEqual(result.files_excluded, 2)
        self.assertFalse(destination.exists())

    def test_mixed_upload_follows_only_requested_parent_links(self):
        source = self.root / "input"
        source.mkdir()
        (source / "source").write_bytes(b"ordinary")
        destination = self.root / "destination"
        destination.mkdir()
        other = self.root / "other"
        other.mkdir()
        (destination / "relative").symlink_to("../other", target_is_directory=True)
        (destination / "absolute").symlink_to(other, target_is_directory=True)
        target = other / "old"
        target.write_bytes(b"keep")
        (other / "leaf").symlink_to(target)
        entries = [
            syq.MappingEntry("source", "ordinary"),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"first")), "relative/file"),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"second")), "absolute/leaf"),
        ]
        result = self.client.cp(mapping=entries, cwd=source, into=destination,
                                stream_concurrency=1, check=False)
        self.assertEqual(result.errors, 2)
        self.assertFalse((other / "file").exists())
        self.assertTrue((other / "leaf").is_symlink())
        self.client.cp(mapping=entries, cwd=source, into=destination, follow_dst=True)
        self.assertEqual((other / "file").read_bytes(), b"first")
        self.assertFalse((other / "leaf").is_symlink())
        self.assertEqual((other / "leaf").read_bytes(), b"second")
        self.assertEqual(target.read_bytes(), b"keep")

    def test_batch_refuses_a_missing_parent_that_becomes_a_link(self):
        elsewhere = self.root / "other"
        elsewhere.mkdir()
        def produce(out):
            (self.root / "missing").symlink_to(elsewhere, target_is_directory=True)
            out.write(b"content")
        result = self.client.cp(mapping=[
            syq.MappingEntry(syq.StreamSource(produce), "missing/file"),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ok")), "sibling"),
        ], into=self.root, check=False)
        self.assertEqual((result.files_transferred, result.errors), (1, 1))
        self.assertEqual((self.root / "sibling").read_bytes(), b"ok")
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_batch_pins_directory_before_callback_even_when_upload_grows(self):
        for size in (4096, 65536):
            folder = self.root / str(size)
            moved = self.root / f"moved-{size}"
            folder.mkdir()
            def replace_directory(out):
                folder.rename(moved)
                folder.mkdir()
                out.write(b"x" * size)
            self.client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(replace_directory), f"{size}/payload"),
                syq.MappingEntry(syq.StreamSource(lambda fd: fd.write(b"y")), f"sibling-{size}"),
            ], into=self.root)
            self.assertEqual((moved / "payload").read_bytes(), b"x" * size)
            self.assertEqual(list(folder.iterdir()), [])

    def test_batch_rechecks_policy_after_commit_and_keeps_independent_outcomes(self):
        target = self.root / "racing"
        def arrive(out):
            out.write(b"never replace")
            target.write_bytes(b"other writer")
        fail = syq.Hash("sha256", "0" * 64)
        old = self.root / "old"
        old.write_bytes(b"old")
        events = []
        result = self.client.cp(mapping=[
            syq.MappingEntry(syq.StreamSource(arrive), "racing"),
            syq.MappingEntry(syq.StreamSource(lambda out: self.fail("skipped")), "old"),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"bad")), "bad", expected_hash=fail),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"good")), "good"),
        ], into=self.root, if_exists="keep", check=False, on_event=events.append)
        self.assertEqual((result.exit_code, result.errors), (23, 2))
        self.assertEqual(target.read_bytes(), b"other writer")
        self.assertEqual(old.read_bytes(), b"old")
        self.assertFalse((self.root / "bad").exists())
        self.assertEqual((self.root / "good").read_bytes(), b"good")
        self.assertEqual(sorted(e.entry for e in events if isinstance(e, syq.MappingStreamResult)), list(range(4)))

    def test_upload_download_mixed_paths_metadata_and_outcomes(self):
        import hashlib
        import io
        source = self.root / "source"
        source.mkdir()
        ordinary = source / "ordinary"
        ordinary.write_bytes(b"ordinary file")
        destination = self.root / "destination"
        events = []
        entries = [
            syq.MappingEntry("ordinary", "ordinary"),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"archive"), size=7), "nested/part.tar",
                metadata=syq.DestinationMetadata(mode=0o640, mtime=123, mtime_nsec=456),
                expected_hash=syq.Hash("sha256", hashlib.sha256(b"archive").hexdigest())),
        ]
        result = self.client.cp(mapping=entries, cwd=source, into_new=destination, on_event=events.append)
        self.assertEqual(result.bytes_transferred, 20)
        target = destination / "nested/part.tar"
        self.assertEqual(target.read_bytes(), b"archive")
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        self.assertEqual(target.stat().st_mtime_ns, 123_000_000_456)
        streams = [e for e in events if isinstance(e, syq.MappingStreamResult)]
        self.assertEqual([(e.entry, e.disposition) for e in streams], [(1, "succeeded")])
        self.assertIsNone(streams[0].source)
        self.assertEqual(streams[0].destination.raw, b"nested/part.tar")
        result = self.client.cp(mapping=entries, cwd=source, into=destination)
        self.assertEqual(result.files_unchanged, 1)
        self.assertEqual(result.files_transferred, 1)  # No implicit callback replay avoidance.
        data = []
        def consume(source):
            with io.TextIOWrapper(source, encoding="utf-8") as text:
                data.append(text.read())
        self.client.cp(mapping=[syq.MappingEntry("nested/part.tar", syq.StreamDestination(consume))], cwd=destination)
        self.assertEqual(data, ["archive"])

    def test_skip_preview_and_invalid_later_entry_do_not_start_callbacks(self):
        calls = []
        produce = syq.StreamSource(lambda out: calls.append(True))
        target = self.root / "existing"
        target.write_bytes(b"old")
        entries = [syq.MappingEntry(produce, "existing")]
        result = self.client.cp(mapping=entries, into=self.root, if_exists="keep")
        self.assertEqual(result.files_excluded, 1)
        self.client.cp(mapping=entries, into=self.root, dry_run=True)
        with self.assertRaises(syq.SyqOperationError):
            self.client.cp(mapping=[syq.MappingEntry(produce, "new"), syq.MappingEntry(produce, "new/child")], into=self.root)
        self.assertEqual(calls, [])
        self.assertFalse((self.root / "new").exists())
        self.assertEqual(target.read_bytes(), b"old")

    def test_wrapper_close_during_exception_never_publishes(self):
        import io
        for wrapper in (io.BufferedWriter, lambda out: io.TextIOWrapper(out, encoding="utf-8")):
            target = self.root / "existing"
            target.write_bytes(b"old")
            def produce(out):
                with wrapper(out) as buffered:
                    buffered.write("partial" if isinstance(buffered, io.TextIOWrapper) else b"partial")
                    raise ValueError("producer failed")
            with self.subTest(wrapper=wrapper), self.assertRaisesRegex(ValueError, "producer failed"):
                self.client.cp(mapping=[syq.MappingEntry(syq.StreamSource(produce), "existing")], into=self.root)
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["existing"])

    def test_promised_size_and_hash_failures_preserve_destination_and_have_identity(self):
        target = self.root / "existing"
        target.write_bytes(b"old")
        for size, expected_hash in ((3, None), (5, None), (4, syq.Hash("sha256", "0" * 64))):
            events = []
            result = self.client.cp(mapping=[syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"data"), size=size), "existing", expected_hash=expected_hash)], into=self.root, on_event=events.append, check=False)
            self.assertEqual(result.exit_code, 23)
            failure, = [e for e in events if isinstance(e, syq.MappingStreamResult)]
            self.assertEqual((failure.entry, failure.disposition), (0, "failed"))
            self.assertTrue(failure.message)
            self.assertEqual(target.read_bytes(), b"old")

    def test_rejected_source_does_not_abort_another_entry(self):
        import threading
        from unittest.mock import patch
        from syq._callback_runtime import Callbacks

        rejected, retired = threading.Event(), threading.Event()
        target = self.root / "existing"
        target.write_bytes(b"old")
        def produce(out):
            out.write(b"data")
            out.close()
            self.assertTrue(rejected.wait(5))
        failed_source = syq.StreamSource(produce, size=3)
        invoke = Callbacks._invoke
        def observed_invoke(callbacks, endpoint, *args):
            try:
                invoke(callbacks, endpoint, *args)
            finally:
                if endpoint is failed_source:
                    retired.set()
        def next_source(out):
            self.assertTrue(retired.wait(5))
            out.write(b"next")
        def event(record):
            if isinstance(record, syq.MappingStreamResult) and record.entry == 0:
                rejected.set()
        with patch.object(Callbacks, "_invoke", observed_invoke):
            result = self.client.cp(mapping=[
                syq.MappingEntry(failed_source, "existing"),
                syq.MappingEntry(syq.StreamSource(next_source), "next"),
            ], into=self.root, stream_concurrency=1, on_event=event, check=False)
        self.assertEqual((result.exit_code, result.files_transferred, result.errors), (23, 1, 1))
        self.assertEqual(target.read_bytes(), b"old")
        self.assertEqual((self.root / "next").read_bytes(), b"next")

    @unittest.skipIf(os.geteuid() == 0, "root searches a directory without search permission")
    def test_fatal_pathname_phase_failure_is_recorded_once(self):
        import io
        import json
        blocked = self.root / "blocked"
        cwd = blocked / "inside"
        cwd.mkdir(parents=True)
        (cwd / "file").write_bytes(b"data")
        blocked.chmod(0)
        self.addCleanup(blocked.chmod, 0o700)
        saved = io.BytesIO()
        result = self.client.cp(mapping=[
            syq.MappingEntry("file", "copied"),
            syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"x")), "streamed"),
        ], cwd=cwd, into=self.root / "destination", results=saved, check=False)
        records = [json.loads(line) for line in saved.getvalue().splitlines()]
        errors = [record for record in records if record["type"] == "error"]
        self.assertEqual(len(errors), 1, records)
        self.assertEqual((result.exit_code, result.errors), (1, 1))

    def test_unavailable_helper_settles_file_and_storage_copies(self):
        import io
        import json
        path = self.root / "source"
        path.write_bytes(b"source")
        for destination in ("store", "s3://bucket"):
            with self.subTest(destination=destination):
                saved = io.BytesIO()
                result = self.client.cp(path, to=destination, data_via="offline", rsh="/bin/false",
                                        into="copies", results=saved, check=False)
                records = [json.loads(line) for line in saved.getvalue().splitlines()]
                errors = [record for record in records if record["type"] == "error"]
                self.assertEqual(len(errors), 1, records)
                self.assertIn("offline", str(errors[0]))
                self.assertEqual((result.exit_code, result.errors), (1, 1))

    def test_unavailable_helper_reports_a_copy_error_before_starting_callbacks(self):
        import io
        import json
        invoked = []
        saved = io.BytesIO()
        result = self.client.cp(mapping=[
            syq.MappingEntry(syq.StreamSource(lambda out: invoked.append(True)), "entry"),
        ], to="store", data_via="offline", rsh="/bin/false", into=self.root,
            results=saved, check=False)
        records = [json.loads(line) for line in saved.getvalue().splitlines()]
        errors = [record for record in records if record["type"] == "error"]
        self.assertEqual(len(errors), 1, records)
        self.assertIn("offline", str(errors[0]))
        self.assertEqual((result.exit_code, result.errors), (1, 1))
        self.assertEqual(invoked, [])

    def test_consumer_eof_validates_transfer_and_normal_early_return_drains(self):
        target = self.root / "source"
        target.write_bytes(b"x" * 1024 * 1024)
        returned = []
        def consume(source):
            returned.append(source.read())
        result = self.client.cp(mapping=[syq.MappingEntry("source", syq.StreamDestination(consume), expected_hash=syq.Hash("sha256", "0" * 64))], cwd=self.root, check=False)
        self.assertEqual(result.exit_code, 23)
        self.assertEqual(returned, [])
        def prefix(source):
            self.assertEqual(source.read(1), b"x")
            source.close()
        result = self.client.cp(mapping=[syq.MappingEntry("source", syq.StreamDestination(prefix))], cwd=self.root)
        self.assertEqual(result.bytes_transferred, 1024 * 1024)

    @unittest.skipUnless(sys.platform.startswith("linux"), "counts native threads through /proc")
    def test_shared_worker_limit_bounds_native_threads(self):
        import threading
        import time
        from functools import partial
        from pathlib import Path
        from unittest.mock import patch
        from syq._callback_runtime import Callbacks

        barrier = threading.Barrier(16)
        release = threading.Event()
        process_ids = []
        attach = Callbacks.attach
        def attached(callbacks, process):
            process_ids.append(process.pid)
            attach(callbacks, process)
        def produce(index, output):
            barrier.wait(timeout=5)
            if index == 0:
                try:
                    # Keep all entries open long enough for workers waiting on
                    # the shared ceiling to appear if they own native threads.
                    deadline = time.monotonic() + 0.15
                    peak = 0
                    while time.monotonic() < deadline:
                        names = []
                        for task in Path(f"/proc/{process_ids[0]}/task").iterdir():
                            try:
                                names.append((task / "comm").read_text().strip())
                            except (FileNotFoundError, ProcessLookupError):
                                pass
                        active = sum(name.startswith("stream-") for name in names)
                        peak = max(peak, active)
                        self.assertLessEqual(active, 16, "waiting entries created extra worker threads")
                        time.sleep(0.005)
                    self.assertGreater(peak, 0)
                finally:
                    release.set()
            else:
                self.assertTrue(release.wait(timeout=5))
            output.write(bytes([index]) * 65536)
        # A known range-sized entry starts workers before the producer
        # barrier. An unknown length would wait there for its first byte.
        entries = [syq.MappingEntry(syq.StreamSource(partial(produce, i), size=65536), str(i)) for i in range(16)]
        with patch.object(Callbacks, "attach", attached):
            result = self.client.cp(mapping=entries, into=self.root, stream_concurrency=16,
                                    performance_tuning="workers=16")
        self.assertEqual(result.files_transferred, 16)
        for i in range(16):
            self.assertEqual((self.root / str(i)).read_bytes(), bytes([i]) * 65536)

    def test_concurrency_is_bounded_and_cancelled_full_producer_does_not_hang(self):
        import threading
        barrier = threading.Barrier(2)
        lock = threading.Lock()
        active = maximum = 0
        calls = []
        def produce(out):
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(active, maximum)
            try:
                barrier.wait(timeout=5)
                out.write(b"x" * 1024 * 1024)
                calls.append(True)
            finally:
                with lock:
                    active -= 1
        entries = [syq.MappingEntry(syq.StreamSource(produce), str(i)) for i in range(8)]
        self.client.cp(mapping=entries, into=self.root, stream_concurrency=2, performance_tuning="workers=1")
        self.assertEqual((maximum, len(calls)), (2, 8))
        def infinite(out):
            while True:
                out.write(b"x" * 65536)
        def fail(source):
            source.read(1)
            raise RuntimeError("consumer failed")
        with self.assertRaisesRegex(RuntimeError, "consumer failed"):
            self.client.cp(mapping=[syq.MappingEntry(syq.StreamSource(infinite), syq.StreamDestination(fail))])

    def test_s3_callbacks_publish_complete_objects_and_validate_downloads(self):
        import subprocess
        import sys
        from pathlib import Path
        fixture = Path(__file__).resolve().parents[3] / "tests/object-storage/stream-faults.py"
        result = subprocess.run([sys.executable, fixture, self.binary, "mapping-callbacks"], capture_output=True, timeout=45)
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())

    def test_s3_downloads_finish_where_few_files_can_be_open(self):
        import subprocess
        import sys
        from pathlib import Path
        fixture = Path(__file__).resolve().parents[3] / "tests/object-storage/stream-faults.py"
        result = subprocess.run([sys.executable, fixture, self.binary, "mapping-few-files"], capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl for a certificate")
    def test_s3_connections_of_callbacks_and_files_end_with_a_goodbye(self):
        import http.server
        import resource
        import ssl
        import subprocess
        import threading
        import time
        # Syq only waits for services if it has opened more than 300 connections.
        entries, requests = 1000, 400
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        needed = 4096
        if hard != resource.RLIM_INFINITY and hard < needed:
            self.skipTest("needs more open files")
        if soft < needed:
            resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        fixture = self.root.parent
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-config", "/dev/stdin", "-extensions", "v3", "-keyout", "key.pem", "-out", "cert.pem"],
                       cwd=fixture, check=True, capture_output=True,
                       input=b"[req]\ndistinguished_name=dn\n[dn]\ncommonName=name\n[v3]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(fixture / "cert.pem", fixture / "key.pem")
        stored, endings = set(), []

        class Storage(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def setup(self):
                self.request = context.wrap_socket(self.request, server_side=True, suppress_ragged_eofs=False)
                super().setup()

            def do_PUT(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                # The others need connections of their own meanwhile.
                time.sleep(0.2)
                stored.add(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.send_header("ETag", '"stored"')
                self.end_headers()

            def do_GET(self):
                listing = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(listing)))
                self.end_headers()
                self.wfile.write(listing)

            def handle(self):
                try:
                    super().handle()
                    endings.append("goodbye")
                except OSError as error:
                    endings.append(type(error).__name__)
                # Leave it to syq to close the connection.
                raw = socket.socket(fileno=self.request.detach())
                with raw:
                    raw.settimeout(20)
                    try:
                        while raw.recv(4096):
                            pass
                    except OSError:
                        pass

            def finish(self):
                pass

        class Server(http.server.ThreadingHTTPServer):
            request_queue_size = 1024

            def handle_error(self, *args):
                # A connection that was not needed after all.
                pass

            def shutdown_request(self, request):
                request.close()

        env = {k: v for k, v in self.env.items() if not k.startswith("AWS_")}
        env.update(AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture", AWS_EC2_METADATA_DISABLED="true",
                   AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull, SSL_CERT_FILE=str(fixture / "cert.pem"))
        client = syq.Client(executable=self.binary, env=env, timeout=60)
        for n in range(entries):
            (self.root / f"file{n}").write_bytes(b"file")
        callbacks = [syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"data")), f"callback{n}") for n in range(entries)]
        files = [syq.MappingEntry(f"file{n}", f"file{n}") for n in range(entries)]
        for plan in (callbacks, files + callbacks[:1]):
            stored.clear()
            endings.clear()
            with Server(("127.0.0.1", 0), Storage) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    client.cp(mapping=plan, cwd=self.root if plan is not callbacks else None, to="s3://bucket", into=".",
                              s3_endpoint=f"https://127.0.0.1:{server.server_port}", s3_region="fixture",
                              performance_tuning=f"s3-requests={requests}")
                finally:
                    server.shutdown()
            self.assertEqual(len(stored), len(plan))
            self.assertGreater(len(endings), 300)
            self.assertEqual(set(endings), {"goodbye"}, {kind: endings.count(kind) for kind in set(endings)})

    def test_s3_small_requests_outnumber_live_callbacks_in_both_directions(self):
        import hashlib
        import http.server
        import threading
        import urllib.parse
        from unittest.mock import patch
        # Neither the first PUT nor the first GET can finish until more
        # requests are in flight than there are callback slots.
        together = threading.Barrier(6, timeout=8)
        objects = {}
        heads = []
        requests = []
        class Storage(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def key(self):
                return urllib.parse.urlsplit(self.path).path

            def do_PUT(self):
                objects[self.key()] = self.rfile.read(int(self.headers["Content-Length"]))
                together.wait()
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.send_header("ETag", '"stored"')
                self.end_headers()

            def do_HEAD(self):
                heads.append(self.key())
                self.send_response(200)
                self.send_header("Content-Length", str(len(objects[self.key()])))
                self.send_header("ETag", '"stored"')
                self.end_headers()

            def do_GET(self):
                data = objects[self.key()]
                first, last = map(int, self.headers["Range"][6:].split("-"))
                requests.append((self.key(), first, last))
                if self.key().split("/")[-1].isdigit():
                    together.wait()
                if not data:
                    self.send_response(200 if self.key().endswith("plain") else 416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                last = min(last, len(data) - 1)
                tag = "other" if self.key().endswith("changed") and first else "stored"
                if first and urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("versionId") != ["v1"]:
                    self.send_error(400)
                    return
                self.send_response(206)
                self.send_header("ETag", f'"{tag}"')
                self.send_header("x-amz-version-id", "v1")
                self.send_header("Content-Length", str(last - first + 1))
                self.send_header("Content-Range", f"bytes {first}-{last}/{len(data)}")
                self.end_headers()
                self.wfile.write(data[first:last+1])

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Storage) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                env = {k: v for k, v in self.env.items() if not k.startswith("AWS_")}
                env.update(AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture",
                           AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
                           AWS_SHARED_CREDENTIALS_FILE=os.devnull)
                client = syq.Client(executable=self.binary, env=env, timeout=15)
                options = dict(s3_endpoint=f"http://127.0.0.1:{server.server_port}",
                               s3_region="fixture", s3_retries=0)
                contents = {str(i): bytes([i]) * 4096 for i in range(together.parties)}
                received = {}
                # The two copies need one shared socket each. Keep counting
                # real transfers so a per-entry fallback can't pass unnoticed.
                admissions = []
                def observe(channel):
                    message, fds = receive(channel)
                    if fds:
                        admissions.append((message["type"], len(fds)))
                    return message, fds
                with patch("syq._callback_runtime.receive", observe):
                    client.cp(mapping=[syq.MappingEntry(syq.StreamSource(lambda out, data=data: out.write(data)), key)
                                       for key, data in contents.items()], to="s3://bucket", into=".", **options)
                    self.assertEqual(objects, {f"/bucket/{k}": data for k, data in contents.items()})
                    client.cp(mapping=[syq.MappingEntry(key, syq.StreamDestination(
                        lambda reader, k=key: received.update({k: reader.read()})),
                        expected_hash=syq.Hash("sha256", hashlib.sha256(data).hexdigest()) if int(key) % 2 else None)
                        for key, data in contents.items()],
                        from_="s3://bucket", **options)
                batch = ("batch", 2 if sys.platform == "darwin" else 1)
                self.assertEqual(admissions, [batch, batch])
                self.assertEqual(received, contents)
                self.assertEqual(heads, [])
                self.assertCountEqual(requests, [(f"/bucket/{k}", 0, 16383) for k in contents])

                # The probe can find an empty object, or turn into the
                # first bytes of a stream. Never mix object revisions.
                data = os.urandom(65536)
                objects.update({"/bucket/empty": b"", "/bucket/plain": b"", "/bucket/large": data, "/bucket/changed": data})
                requests.clear()
                received.clear()
                result = client.cp(mapping=[syq.MappingEntry(key, syq.StreamDestination(
                    lambda reader, k=key: received.update({k: reader.read()})))
                    for key in ("empty", "plain", "large", "changed")], check=False, from_="s3://bucket", **options)
                self.assertEqual((result.files_transferred, result.errors), (3, 1))
                self.assertEqual(received, {"empty": b"", "plain": b"", "large": data})
                self.assertCountEqual(heads, ["/bucket/empty", "/bucket/plain"])
                self.assertIn(("/bucket/large", 16384, len(data)-1), requests)

                # A digest mismatch must still reach a consumer at EOF.
                objects["/bucket/wrong"] = b"wrong"
                received.clear()
                rejected = threading.Event()
                def verify(reader):
                    try:
                        reader.read()
                    except syq.SyqError:
                        rejected.set()
                        raise
                result = client.cp(mapping=[
                    syq.MappingEntry("wrong", syq.StreamDestination(verify),
                                     expected_hash=syq.Hash("sha256", "0" * 64)),
                    syq.MappingEntry("plain", syq.StreamDestination(lambda reader: received.update(plain=reader.read()))),
                ], check=False, from_="s3://bucket", **options)
                self.assertEqual((result.files_transferred, result.errors), (1, 1))
                self.assertTrue(rejected.wait(3))
                self.assertEqual(received, {"plain": b""})
            finally:
                server.shutdown()
                worker.join(timeout=5)

    def test_backblaze_is_refused_before_a_callback_when_it_cannot_protect(self):
        # It has no way to create an object only if there is none. Nothing is sent, so
        # this needs no network.
        env = {k: v for k, v in self.env.items() if not k.startswith("AWS_")}
        env.update(AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture",
                   AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
                   AWS_SHARED_CREDENTIALS_FILE=os.devnull)
        client = syq.Client(executable=self.binary, env=env, timeout=15)
        asked = []
        entries = [syq.MappingEntry(syq.StreamSource(asked.append), name) for name in ("first", "second")]
        for options in ({"into_new": "new"}, {"into": "new", "if_exists": "keep"}):
            with self.subTest(options=options):
                with self.assertRaises(syq.SyqOperationError) as refused:
                    client.cp(mapping=entries, to="s3://bucket", s3_region="us-west-004",
                              s3_endpoint="https://s3.us-west-004.backblazeb2.com", s3_retries=0, **options)
                self.assertIn(b"with Backblaze B2", refused.exception.stderr)
                self.assertEqual(asked, [])

    def test_a_mixed_mapping_tells_once_for_how_long_storage_stalled(self):
        import http.server
        import shlex
        import threading
        import time
        class Storage(http.server.BaseHTTPRequestHandler):
            first = None

            def log_message(self, *args):
                pass

            def answer(self, status, body=b""):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", '"stored"')
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self):
                self.answer(404)

            def do_GET(self):
                self.answer(200, b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")

            def do_PUT(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                # It fails for longer than syq waits before it calls this a stall.
                Storage.first = Storage.first or time.monotonic()
                self.answer(500 if time.monotonic() < Storage.first + 11 else 200)

        # The phases of the copy don't print to the same stream.
        output = self.root / "output"
        binary = self.root / "syq-with-statistics"
        binary.write_text(f'#!/bin/sh\nexec {shlex.quote(str(self.binary))} "$@" --stats >{shlex.quote(str(output))} 2>&1\n')
        binary.chmod(0o755)
        (self.root / "file").write_bytes(b"path")
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Storage) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                env = {k: v for k, v in self.env.items() if not k.startswith("AWS_")}
                env.update(AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture",
                           AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
                           AWS_SHARED_CREDENTIALS_FILE=os.devnull)
                client = syq.Client(executable=binary, env=env, timeout=60)
                result = client.cp(mapping=[
                    syq.MappingEntry("file", "path"),
                    syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"stream")), "stream"),
                ], cwd=self.root, to="s3://bucket", into=".", s3_region="fixture",
                    s3_endpoint=f"http://127.0.0.1:{server.server_port}")
            finally:
                server.shutdown()
        self.assertEqual(result.files_transferred, 2)
        self.assertGreaterEqual(result.timings.stalled_ms, 10_000)
        lines = [line for line in output.read_text().splitlines() if line.startswith("stalled: ")]
        self.assertEqual(lines, [f"stalled: {int(result.timings.stalled_ms / 1000 + 0.5)} s"])

    def test_s3_into_new_replaces_nothing_that_appears(self):
        import http.server
        import threading
        import urllib.parse
        objects = {}
        late = set()
        early = threading.Event()
        class Storage(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body=b""):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", '"stored"')
                self.end_headers()
                self.wfile.write(body)

            def key(self):
                return urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)

            def do_HEAD(self):
                self.answer(200 if self.key() in objects else 404)

            def do_GET(self):
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                prefix = self.key().rstrip("/") + "/" + query["prefix"][0]
                found = sum(key.startswith(prefix) for key in objects)
                # Right after syq has found the directory empty.
                if early.is_set():
                    objects.update({key: b"theirs" for key in late})
                self.answer(200, f"<ListBucketResult><KeyCount>{found}</KeyCount><IsTruncated>false"
                                 f"</IsTruncated></ListBucketResult>".encode())

            def do_PUT(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                if self.key() in late:
                    objects[self.key()] = b"theirs"
                if self.headers["If-None-Match"] == "*" and self.key() in objects:
                    return self.answer(412, b"<Error><Code>PreconditionFailed</Code></Error>")
                objects[self.key()] = data
                self.answer(200)

        source = self.root / "input"
        source.mkdir()
        (source / "file").write_bytes(b"ours")
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Storage) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                env = {k: v for k, v in self.env.items() if not k.startswith("AWS_")}
                env.update(AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture",
                           AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
                           AWS_SHARED_CREDENTIALS_FILE=os.devnull)
                client = syq.Client(executable=self.binary, env=env, timeout=15)
                callbacks = [syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ours")), name)
                             for name in ("first", "second")]
                mixed = [syq.MappingEntry("file", "ordinary"), *callbacks]
                # The paths of a mixed mapping look at the directory again, and refuse
                # all of it then.
                cases = [(entries, moment, policy)
                         for entries, moment in ((callbacks, "early"), (callbacks, "late"), (mixed, "late"))
                         for policy in (None, "keep", "error", "error-if-different")]
                for entries, moment, policy in cases:
                    names = {f"/bucket/new/{entry.dst}" for entry in entries}
                    (early.set if moment == "early" else early.clear)()
                    for appears in (set(), names, {"/bucket/new/first"}):
                        with self.subTest(entries=len(entries), moment=moment, policy=policy, appears=appears):
                            objects.clear()
                            late.clear()
                            late.update(appears)
                            result = client.cp(mapping=entries, cwd=source, to="s3://bucket", into_new="new",
                                               s3_endpoint=f"http://127.0.0.1:{server.server_port}",
                                               s3_region="fixture", s3_retries=0, check=False, if_exists=policy)
                            self.assertEqual((result.errors, result.files_transferred),
                                             (len(appears), len(names) - len(appears)))
                            self.assertEqual(objects, {name: b"theirs" if name in appears else b"ours"
                                                       for name in names})
            finally:
                server.shutdown()
                worker.join(timeout=5)

    def test_async_mapping_preserves_callback_timeout(self):
        import asyncio
        from concurrent.futures import TimeoutError as FuturesTimeoutError

        async def test():
            client = syq.AsyncClient(executable=self.binary, env=self.env)
            for timeout, failure in (
                (None, TimeoutError("application deadline")),
                (10, TimeoutError("application deadline")),
                (10, FuturesTimeoutError("worker deadline")),
            ):
                with self.subTest(timeout=timeout, failure=failure):
                    async def produce(out):
                        await out.write(b"unfinished")
                        raise failure

                    entry = syq.MappingEntry(syq.StreamSource(produce), "output")
                    with self.assertRaises(type(failure)) as caught:
                        await client.cp(mapping=[entry], into=self.root, timeout=timeout)
                    self.assertIs(caught.exception, failure)
                    self.assertFalse((self.root / "output").exists())

        asyncio.run(test())

    def test_async_mapping_deadline_drains_the_copy_worker(self):
        import asyncio
        import subprocess

        async def test():
            loop = asyncio.get_running_loop()
            loop.set_exception_handler(lambda loop, context: errors.append(context))
            client = syq.AsyncClient(executable=self.binary, env=self.env, timeout=0)

            async def produce(out):
                await asyncio.Event().wait()

            entry = syq.MappingEntry(syq.StreamSource(produce), "output")
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                await client.cp(mapping=[entry], into=self.root)
            self.assertEqual(caught.exception.timeout, 0)

        errors = []
        asyncio.run(test())
        self.assertEqual(errors, [])
        self.assertFalse((self.root / "output").exists())

    def test_caller_cancellation_during_mapping_deadline_cleanup(self):
        import asyncio
        import concurrent.futures
        import subprocess
        from unittest.mock import patch

        async def test():
            loop = asyncio.get_running_loop()
            client = syq.AsyncClient(executable=self.binary, env=self.env, timeout=0)
            entry = syq.MappingEntry(syq.StreamSource(lambda out: None), "output")

            def worker(client, argv, *, callbacks, **options):
                # Queue cancellation after the deadline fires but before
                # the worker reports its own cancelled callback.
                if callbacks._cancelled.wait(3) and cancel_copy:
                    loop.call_soon_threadsafe(copy.cancel)
                raise concurrent.futures.CancelledError()

            with patch.object(syq.Client, "_typed", worker):
                for cancel_copy in (False, True):
                    with self.subTest(cancel_copy=cancel_copy):
                        copy = asyncio.create_task(client.cp(mapping=[entry], into=self.root))
                        expected = asyncio.CancelledError if cancel_copy else subprocess.TimeoutExpired
                        with self.assertRaises(expected):
                            await copy

        asyncio.run(test())

    def test_interrupted_mapping_wait_aborts_the_worker_before_close(self):
        import asyncio
        from unittest.mock import patch

        aborted = []

        def worker(client, argv, *, callbacks, **options):
            aborted.append(callbacks._cancelled.wait(3))

        async def test():
            client = syq.AsyncClient(executable=self.binary, env=self.env)
            entry = syq.MappingEntry(syq.StreamSource(lambda out: None), "output")
            with patch.object(syq.Client, "_typed", worker), patch("asyncio.wait", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    await client.cp(mapping=[entry], into=self.root)

        asyncio.run(test())
        self.assertEqual(aborted, [True])

    def test_async_pairs_leave_the_application_executor_free(self):
        import asyncio
        from concurrent.futures import ThreadPoolExecutor

        async def test():
            asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=1))
            client = syq.AsyncClient(executable=self.binary, env=self.env, timeout=10)
            received = []
            started = asyncio.Event()
            data = os.urandom(65536)

            async def producer(out):
                await started.wait()
                await out.write(await asyncio.to_thread(bytes, data))

            async def consumer(source):
                started.set()
                received.append(await source.read())

            await client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(producer), syq.StreamDestination(consumer))
                for _ in range(8)
            ])
            self.assertEqual(received, [data] * 8)

        asyncio.run(test())

    def test_cancelling_async_context_managers_preserves_both_cancellations(self):
        import asyncio

        async def test():
            client = syq.AsyncClient(executable=self.binary, env=self.env, timeout=10)
            ready = [asyncio.Event(), asyncio.Event()]
            finished = [asyncio.Event(), asyncio.Event()]
            cancelled = []

            async def block(stream, index):
                try:
                    async with stream:
                        ready[index].set()
                        await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cancelled.append(index)
                    raise
                finally:
                    finished[index].set()
            async def producer(out):
                await block(out, 0)
            async def consumer(source):
                await block(source, 1)

            task = asyncio.create_task(client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(producer), syq.StreamDestination(consumer))
            ]))
            for event in ready:
                await asyncio.wait_for(event.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 8)
            for event in finished:
                await asyncio.wait_for(event.wait(), 5)
            self.assertCountEqual(cancelled, [0, 1])

        asyncio.run(test())

    def test_async_callbacks_and_cancellation(self):
        import asyncio
        async def test():
            client = syq.AsyncClient(executable=self.binary, env=self.env, timeout=10)
            got = []
            async def producer(out):
                await out.write(b"async")
            async def consumer(source):
                got.append(await source.read())
            async def entries():
                yield syq.MappingEntry(syq.StreamSource(producer), syq.StreamDestination(consumer))
            result = await client.cp(mapping=entries())
            self.assertEqual((got, result.bytes_transferred), ([b"async"], 5))
            started = asyncio.Event()
            async def blocked(out):
                started.set()
                while True:
                    await out.write(b"x" * 65536)
            async def stalled(source):
                await asyncio.Event().wait()
            task = asyncio.create_task(client.cp(mapping=[syq.MappingEntry(syq.StreamSource(blocked), syq.StreamDestination(stalled))]))
            await asyncio.wait_for(started.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 8)
        import asyncio
        asyncio.run(test())
