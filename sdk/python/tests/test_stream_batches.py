"""Exercise the negotiated batch path with a real syq process."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import threading
import unittest
from unittest.mock import patch

import syq
from support import resolved_temporary_directory
from syq._callback_io import TransferState
from syq._callback_runtime import Callbacks
from syq._stream_batches import Batch, _Transfer
from syq._stream_channel import receive, send

_BATCH_FDS = 2 if sys.platform == "darwin" else 1


class BatchFraming(unittest.TestCase):
    def test_receipt_pipe_closes_before_the_first_request(self):
        entry = syq.MappingEntry("file", syq.StreamDestination(lambda reader: reader.read()))
        callbacks = Callbacks({0: entry, 1: entry}, None)
        self.addCleanup(callbacks.close, abort=False)
        callbacks.child.settimeout(3)
        client, peer = socket.socketpair()

        def messages():
            yield {"type": "hello", "version": 1}, []
            reply, fds = receive(callbacks.child)
            self.assertTrue(reply["batch_receipt"])
            self.assertEqual(fds, [])
            read, write = os.pipe()
            with os.fdopen(read, "rb", buffering=0) as receipt:
                os.set_blocking(read, False)
                yield {"type": "batch"}, [client.detach(), write]
                self.assertEqual(receipt.read(1), b"R")
                self.assertEqual(receipt.read(1), b"")
            peer.shutdown(socket.SHUT_WR)
            yield {"type": "end"}, []

        with (
            client, peer,
            patch("syq._callback_runtime.sys", platform="darwin"),
            patch("syq._callback_runtime.receive", side_effect=messages()),
        ):
            callbacks._serve()
        callbacks.raise_error()

    def test_offering_a_receipt_still_accepts_one_socket_from_an_older_syq(self):
        entry = syq.MappingEntry("file", syq.StreamDestination(lambda reader: reader.read()))
        callbacks = Callbacks({0: entry, 1: entry}, None)
        self.addCleanup(callbacks.close, abort=False)
        client, peer = socket.socketpair()
        messages = [
            ({"type": "hello", "version": 1}, []),
            ({"type": "batch"}, [client.detach()]),
            ({"type": "end"}, []),
        ]
        with (
            peer,
            patch("syq._callback_runtime.sys", platform="darwin"),
            patch("syq._callback_runtime.receive", side_effect=messages),
        ):
            peer.shutdown(socket.SHUT_WR)
            callbacks._serve()
        callbacks.raise_error()

    def test_reversed_or_unrequested_batch_descriptors_are_rejected_and_closed(self):
        for platform in ("darwin", "linux"):
            with self.subTest(platform=platform):
                entry = syq.MappingEntry("file", syq.StreamDestination(lambda reader: reader.read()))
                callbacks = Callbacks({0: entry, 1: entry}, None)
                self.addCleanup(callbacks.close, abort=False)
                client, peer = socket.socketpair()
                read, write = os.pipe()
                fds = [client.detach(), write]
                if platform == "darwin":
                    fds.reverse()
                messages = [
                    ({"type": "hello", "version": 1}, []),
                    ({"type": "batch"}, fds),
                ]
                with (
                    peer, os.fdopen(read, "rb", buffering=0) as pipe,
                    patch("syq._callback_runtime.sys", platform=platform),
                    patch("syq._callback_runtime.receive", side_effect=messages),
                ):
                    callbacks._serve()
                    with self.assertRaises(syq.SyqProtocolError):
                        callbacks.raise_error()
                    os.set_blocking(read, False)
                    self.assertEqual(pipe.read(1), b"")
                    peer.settimeout(3)
                    self.assertEqual(peer.recv(1), b"")

    def test_broken_receipt_requires_confirmed_interruption(self):
        called, queued = [], []
        callbacks = Callbacks({
            0: syq.MappingEntry("file", syq.StreamDestination(called.append)),
            1: syq.MappingEntry(syq.StreamSource(called.append), "other"),
            2: syq.MappingEntry(syq.StreamSource(called.append), "last"),
        }, None)
        self.addCleanup(callbacks.close, abort=False)
        callbacks._submit = lambda function, *args: queued.append((function, args))
        client, peer = socket.socketpair()
        read, write = os.pipe()
        os.close(read)
        data, payload = os.pipe()
        done, commit = os.pipe()

        def messages():
            yield {"type": "hello", "version": 1}, []
            yield {"type": "start", "entry": 1, "direction": "produce"}, [payload, commit]
            yield {"type": "batch"}, [client.detach(), write]
            # A second start is already buffered when the receipt fails.
            yield {"type": "start", "entry": 2, "direction": "produce"}, [os.dup(payload), os.dup(commit)]
            # Release the queued worker before the interrupted end arrives.
            for function, args in queued:
                function(*args)
            yield {"type": "end", "interrupted": True}, []

        with (
            peer, os.fdopen(data, "rb"), os.fdopen(done, "rb", buffering=0) as commits,
            patch("syq._callback_runtime.sys", platform="darwin"),
            patch("syq._callback_runtime.receive", side_effect=messages()),
        ):
            peer.sendall(struct.pack("!QI", 0, 0))
            peer.shutdown(socket.SHUT_WR)
            callbacks._serve()
            self.assertEqual(called, [])
            self.assertEqual(len(queued), 1)
            os.set_blocking(done, False)
            self.assertEqual(commits.read(1), b"")
        with patch.object(callbacks, "_process") as process:
            process.returncode = 0
            with self.assertRaises(syq.SyqProtocolError):
                callbacks.raise_error()
            process.returncode = 23
            callbacks.raise_error()
            callbacks._interrupted = False
            with self.assertRaises(syq.SyqProtocolError):
                callbacks.raise_error()

    def test_disconnect_releases_a_worker_waiting_for_a_pipe(self):
        stopped = threading.Event()
        def produce(out):
            try:
                out.fileno()
            finally:
                stopped.set()
        callbacks = Callbacks({0: syq.MappingEntry(syq.StreamSource(produce), "file")}, None)
        self.addCleanup(callbacks.close, abort=False)
        client, peer = socket.socketpair()
        with peer, ThreadPoolExecutor(max_workers=1) as workers:
            peer.settimeout(3)
            callbacks._submit = workers.submit
            batch = Batch(callbacks, client.detach())
            batch.start()
            try:
                request = struct.pack("!QI", 0, 0xffffffff)
                peer.sendall(request)
                self.assertEqual(peer.recv(12, socket.MSG_WAITALL), request)
                peer.shutdown(socket.SHUT_WR)
                # The control connection is still open.
                self.assertTrue(stopped.wait(3))
                batch._thread.join(timeout=3)
                self.assertFalse(batch._thread.is_alive())
                batch.reply(1, b"late")
            finally:
                batch.close()
        callbacks.raise_error()

    def test_abort_reaches_async_callbacks_before_the_peer_closes(self):
        async def run():
            started, stopped = asyncio.Event(), asyncio.Event()
            async def consume(reader):
                try:
                    self.assertEqual(await reader.read(), b"test")
                    started.set()
                    await asyncio.Event().wait()
                finally:
                    stopped.set()
            entry = syq.MappingEntry("file", syq.StreamDestination(consume))
            callbacks = Callbacks({0: entry}, None, loop=asyncio.get_running_loop())
            self.addCleanup(callbacks.close, abort=False)
            client, peer = socket.socketpair()
            with peer:
                batch = callbacks._batch = Batch(callbacks, client.detach())
                batch.start()
                try:
                    peer.sendall(struct.pack("!QI", 0, 4) + b"test")
                    await asyncio.wait_for(started.wait(), 3)
                    callbacks.request_abort()
                    await asyncio.wait_for(stopped.wait(), 3)
                finally:
                    await asyncio.to_thread(batch.close)
        asyncio.run(run())

    def test_interruption_after_admission_stops_queued_workers_and_tasks(self):
        async def run():
            called = []
            async def consumer(reader):
                called.append(reader)
            callbacks = Callbacks({
                0: syq.MappingEntry("one", syq.StreamDestination(called.append)),
                1: syq.MappingEntry("two", syq.StreamDestination(consumer)),
            }, None, loop=asyncio.get_running_loop())
            self.addCleanup(callbacks.close, abort=False)
            queued = []
            callbacks._submit = queued.append
            client, peer = socket.socketpair()
            with peer:
                batch = Batch(callbacks, client.detach())
                batch.loop = callbacks.loop
                try:
                    reader = asyncio.StreamReader()
                    reader.feed_data(struct.pack("!QIQI", 0, 0, 1, 0))
                    reader.feed_eof()
                    await batch._receive(reader)
                    self.assertEqual((len(queued), len(batch._tasks)), (1, 1))
                    callbacks._interrupted = True
                    queued[0]()
                    await asyncio.gather(*batch._tasks)
                    self.assertEqual(called, [])
                finally:
                    batch.close()
        asyncio.run(run())

    def test_interrupt_between_scheduling_and_running_a_pipe_callback(self):
        called = []
        async def produce(out):
            called.append(out)
        endpoint = syq.StreamSource(produce)
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        callbacks = Callbacks({0: syq.MappingEntry(endpoint, "file")}, None, loop=loop)
        self.addCleanup(callbacks.close, abort=False)
        state = TransferState()
        def delayed(coroutine, view):
            # The control thread receives end while the event loop is busy.
            callbacks._interrupted = True
            state.settle("interrupted")
            return loop.run_until_complete(coroutine)
        callbacks.wait_async = delayed
        data, payload = os.pipe()
        done, commit = os.pipe()
        os.set_blocking(done, False)
        with os.fdopen(data, "rb"), os.fdopen(done, "rb") as acknowledgements:
            callbacks._invoke(endpoint, state, payload, commit)
            callbacks.raise_error()
            self.assertTrue(callbacks._interrupted)
            self.assertEqual(called, [])
            self.assertEqual(acknowledgements.read(1), b"")

    def test_bad_requests_never_invoke_the_callback(self):
        for index, length in [(0, 16385), (1, 0), (0, 0xffffffff)]:
            with self.subTest(index=index, length=length):
                called = []
                entry = syq.MappingEntry("file", syq.StreamDestination(called.append))
                callbacks = Callbacks({0: entry}, None)
                self.addCleanup(callbacks.close, abort=False)
                client, peer = socket.socketpair()
                with peer:
                    batch = Batch(callbacks, client.detach())
                    batch.start()
                    try:
                        peer.sendall(struct.pack("!QI", index, length))
                        peer.shutdown(socket.SHUT_WR)
                        self.assertTrue(callbacks._cancelled.wait(3))
                        with self.assertRaises(syq.SyqProtocolError):
                            callbacks.raise_error()
                        self.assertEqual(called, [])
                    finally:
                        batch.close()

    def test_control_end_cannot_hide_a_malformed_final_frame(self):
        for data in (struct.pack("!QI", 0, 16385), b"short", None):
            called = []
            entry = syq.MappingEntry("file", syq.StreamDestination(called.append))
            callbacks = Callbacks({0: entry, 1: entry}, None)
            self.addCleanup(callbacks.close, abort=False)
            client, peer = socket.socketpair()
            with peer:
                if data is not None:
                    peer.sendall(data)
                peer.shutdown(socket.SHUT_WR)
                messages = [
                    ({"type": "hello", "version": 1}, []),
                    ({"type": "batch"}, [client.detach()]),
                    ({"type": "end"}, []),
                ]
                with patch("syq._callback_runtime.receive", side_effect=messages):
                    if data is None:
                        with patch.object(Batch, "_receive", side_effect=ConnectionResetError):
                            callbacks._serve()
                    else:
                        callbacks._serve()
            with self.assertRaises(syq.SyqProtocolError):
                callbacks.raise_error()
            self.assertEqual(called, [])

    def test_truncation_requires_both_interruption_and_a_partial_result(self):
        header = struct.pack("!QI", 0, 4)
        for message in (header[:4], header, header + b"ab"):
            called = []
            entry = syq.MappingEntry("file", syq.StreamDestination(called.append))
            callbacks = Callbacks({0: entry}, None)
            self.addCleanup(callbacks.close, abort=False)
            client, peer = socket.socketpair()
            with peer:
                batch = Batch(callbacks, client.detach())
                batch.start()
                try:
                    peer.sendall(message)
                    peer.shutdown(socket.SHUT_WR)
                    batch._thread.join(3)
                    self.assertFalse(batch._thread.is_alive())
                finally:
                    batch.close()
            self.assertEqual(called, [])
            with patch.object(callbacks, "_process") as process:
                process.returncode = 23
                with self.assertRaises(syq.SyqProtocolError):
                    callbacks.raise_error()
                callbacks._interrupted = True
                callbacks.raise_error()
                process.returncode = 0
                with self.assertRaises(syq.SyqProtocolError):
                    callbacks.raise_error()


class CallbackBatches(unittest.TestCase):
    def setUp(self):
        temp = resolved_temporary_directory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / "data"
        self.root.mkdir()
        self.config = dict(
            executable=os.environ.get("SYQ_CANDIDATE_EXECUTABLE", Path(__file__).resolve().parents[3] / "target/debug/syq"),
            env=dict({k: v for k, v in os.environ.items() if not k.startswith("SYQ_")},
                     HOME=str(base / "home"), XDG_CACHE_HOME=str(base / "cache")),
            timeout=12,
        )
        self.client = syq.Client(**self.config)
        self.starts = []
        self.batches = []

        def observe(channel):
            message, fds = receive(channel)
            if message["type"] == "start":
                self.starts.append(message["entry"])
            if message["type"] == "batch":
                self.batches.append(len(fds))
            return message, fds

        watch = patch("syq._callback_runtime.receive", observe)
        watch.start()
        self.addCleanup(watch.stop)

    def test_short_callbacks_share_one_socket_and_keep_their_own_results(self):
        data = [bytes([i]) * size for i, size in enumerate([0, 1, 4096, 16384] * 16)]
        received = {}
        events = []

        def producer(i):
            def write(stream):
                stream.write(data[i][:5])
                stream.write(memoryview(data[i])[5:])
                stream.close()
            return syq.StreamSource(write, size=len(data[i]) if i % 2 else None)

        self.client.cp(mapping=[syq.MappingEntry(producer(i), str(i)) for i in range(len(data))],
                       into=self.root, on_event=events.append)
        self.assertCountEqual([(e.entry, e.bytes) for e in events if isinstance(e, syq.MappingStreamResult)],
                              list(enumerate(map(len, data))))

        def consumer(i):
            def read(stream):
                first = bytearray(3)
                used = stream.readinto(first)
                received[i] = first[:used] + stream.read()
            return syq.StreamDestination(read)

        self.client.cp(mapping=[syq.MappingEntry(str(i), consumer(i)) for i in range(len(data))], cwd=self.root)
        self.assertEqual(received, dict(enumerate(data)))
        self.assertEqual(self.batches, [_BATCH_FDS, _BATCH_FDS])
        self.assertEqual(self.starts, [])

    def test_growth_and_descriptor_access_continue_once_at_the_right_offset(self):
        calls = []
        big = os.urandom(129 * 1024)
        def large(out):
            calls.append("large")
            out.write(b"prefix")
            out.write(big)
        def descriptor(out):
            calls.append("descriptor")
            out.write(b"first")
            os.write(out.fileno(), b"second")
            out.write(b"last")
        self.client.cp(mapping=[syq.MappingEntry(syq.StreamSource(large), "large"),
                                syq.MappingEntry(syq.StreamSource(descriptor), "parts")],
                       into=self.root)
        self.assertCountEqual(calls, ["large", "descriptor"])
        self.assertEqual((self.root / "large").read_bytes(), b"prefix" + big)
        self.assertEqual((self.root / "parts").read_bytes(), b"firstsecondlast")
        self.assertCountEqual(self.starts, [0, 1])
        self.starts.clear()
        def consume(source):
            self.assertEqual(source.read(5), b"first")
            self.assertEqual(os.read(source.fileno(), 6), b"second")
            self.assertEqual(source.read(), b"last")
        self.client.cp(mapping=[syq.MappingEntry("parts", syq.StreamDestination(consume)),
                                syq.MappingEntry("parts", syq.StreamDestination(lambda reader: reader.read(1)))],
                       cwd=self.root)
        self.assertEqual(self.starts, [0])
        self.assertEqual(self.batches, [_BATCH_FDS, _BATCH_FDS])

    def test_close_then_raise_never_commits(self):
        refused_before_failure = []
        reply = Batch.reply
        def observe(batch, index, data):
            if data is None and batch.owner._error is None:
                refused_before_failure.append(index)
            reply(batch, index, data)
        for size in (1, 16385):
            with self.subTest(size=size):
                (self.root / "file").write_bytes(b"old")
                def broken(out):
                    out.write(b"x" * size)
                    out.close()
                    raise ValueError("failed after close")
                with patch.object(Batch, "reply", observe), self.assertRaisesRegex(ValueError, "failed after close"):
                    self.client.cp(mapping=[
                        syq.MappingEntry(syq.StreamSource(broken), "file"),
                        syq.MappingEntry(syq.StreamSource(lambda out: None), "other"),
                    ], into=self.root, check=False)
                self.assertEqual((self.root / "file").read_bytes(), b"old")
        self.assertEqual(refused_before_failure, [])

    def test_return_during_an_in_flight_pipe_switch_waits_for_the_write(self):
        writing, returning = threading.Event(), threading.Event()
        promote, finish = Batch.promote, _Transfer._finish
        data = b"x" * 20000
        def delayed(batch, index, produce):
            writing.set()
            self.assertTrue(returning.wait(3))
            return promote(batch, index, produce)
        def completing(transfer, success):
            if transfer.index == 0:
                returning.set()
            return finish(transfer, success)
        def producer(out):
            nonlocal write
            write = helper.submit(out.write, data)
            self.assertTrue(writing.wait(3))
        write = None
        with ThreadPoolExecutor(max_workers=1) as helper, patch.object(
            Batch, "promote", delayed
        ), patch.object(_Transfer, "_finish", completing):
            self.client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(producer), "file"),
                syq.MappingEntry(syq.StreamSource(lambda out: None), "other"),
            ], into=self.root)
            self.assertEqual(write.result(timeout=3), len(data))
        self.assertEqual((self.root / "file").read_bytes(), data)

    def test_unknown_uploads_stop_switching_repeatedly_then_return_to_batching(self):
        calls = {}
        switches = []
        large = b"x" * 16385
        promote = Batch.promote
        def observe(batch, index, produce):
            switches.append(index)
            return promote(batch, index, produce)
        def source(i):
            def write(out):
                self.assertNotIn(i, calls)
                calls[i] = large if len(calls) < 80 else b"small"
                out.write(calls[i])
            return syq.StreamSource(write)
        with patch.object(Batch, "promote", observe):
            self.client.cp(mapping=[syq.MappingEntry(source(i), str(i)) for i in range(144)],
                           into=self.root, resource_limits="workers=1")
        self.assertEqual(len(calls), 144)
        self.assertGreater(len(switches), 0)
        self.assertLess(len(switches), 40)
        self.assertIn(len(self.starts), range(80, 97))
        for i, data in calls.items():
            self.assertEqual((self.root / str(i)).read_bytes(), data)

    def test_validation_failure_does_not_discard_successful_siblings(self):
        send_data = syq.StreamSource(lambda out: out.write(b"payload"))
        result = self.client.cp(mapping=[
            syq.MappingEntry(send_data, "bad", expected_hash=syq.Hash("sha256", "0" * 64)),
            syq.MappingEntry(syq.StreamSource(send_data.produce, size=6), "wrong-size"),
            syq.MappingEntry(send_data, "good"),
        ], into=self.root, check=False)
        self.assertEqual((result.exit_code, result.errors), (23, 2))
        self.assertEqual([p.name for p in self.root.iterdir()], ["good"])
        self.assertEqual((self.root / "good").read_bytes(), b"payload")
        self.assertEqual(self.starts, [])

    def test_single_fixed_and_older_clients_keep_descriptor_protocol(self):
        entries = [syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"test")), str(i))
                   for i in range(2)]
        self.client.cp(mapping=entries[:1], into=self.root)
        self.client.cp(mapping=entries, into=self.root, stream_concurrency=2)
        def old_reply(channel, reply):
            reply.pop("short_batches")
            send(channel, reply)
        with patch("syq._callback_runtime.send", old_reply):
            self.client.cp(mapping=entries, into=self.root)
        self.assertCountEqual(self.starts, [0, 0, 1, 0, 1])
        self.assertEqual(self.batches, [])

    def test_batch_client_without_receipt_support_can_still_copy(self):
        def old_reply(channel, reply):
            self.assertTrue(reply["short_batches"])
            reply.pop("batch_receipt", None)
            send(channel, reply)

        entries = [syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ok")), str(i))
                   for i in range(2)]
        with patch("syq._callback_runtime.send", old_reply):
            self.client.cp(mapping=entries, into=self.root)
        if sys.platform == "darwin":
            self.assertEqual(self.batches, [])
            self.assertCountEqual(self.starts, [0, 1])
        else:
            self.assertEqual(self.batches, [1])
            self.assertEqual(self.starts, [])
        for i in range(2):
            self.assertEqual((self.root / str(i)).read_bytes(), b"ok")

    def test_interruption_stops_queued_pipe_callbacks_without_receipt_support(self):
        called, queued = [], []

        def old_reply(channel, reply):
            self.assertTrue(reply["short_batches"])
            reply.pop("batch_receipt", None)
            send(channel, reply)

        def delay(owner, function, *args):
            queued.append((function, args))
            if len(queued) == 1:
                owner._process.send_signal(signal.SIGTERM)

        # Use pipes even on platforms that don't need a receipt.
        (self.root / "file").write_bytes(b"x" * 131072)
        entries = [syq.MappingEntry("file", syq.StreamDestination(called.append)) for _ in range(2)]
        with patch("syq._callback_runtime.send", old_reply), patch.object(Callbacks, "_submit", delay):
            result = self.client.cp(mapping=entries, cwd=self.root, check=False)
        for function, args in queued:
            function(*args)
        self.assertTrue(queued)
        self.assertEqual(self.batches, [])
        self.assertEqual((result.exit_code, result.errors), (23, 2))
        self.assertEqual(called, [])

    def test_async_short_callbacks_do_not_need_a_pipe_worker(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            loop_thread = threading.current_thread()
            data = [bytes([i]) * (i * 2048) for i in range(9)]
            def source(i):
                async def produce(out):
                    self.assertIs(threading.current_thread(), loop_thread)
                    async with out:
                        await out.write(data[i])
                        await out.flush()
                return syq.StreamSource(produce)
            def destination(i):
                async def consume(stream):
                    async with stream:
                        part = bytearray(8)
                        used = await stream.readinto(part)
                        self.assertEqual(part[:used] + await stream.read(), data[i])
                return syq.StreamDestination(consume)
            with patch("syq._callback_runtime.Callbacks._submit", side_effect=AssertionError("unexpected worker")):
                await client.cp(mapping=[syq.MappingEntry(source(i), str(i)) for i in range(9)], into=self.root)
                await client.cp(mapping=[syq.MappingEntry(str(i), destination(i)) for i in range(9)], cwd=self.root)
        asyncio.run(run())
        self.assertEqual(self.batches, [_BATCH_FDS, _BATCH_FDS])
        self.assertEqual(self.starts, [])

    def test_mixed_async_growth_and_blocking_callbacks(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            loop_thread = threading.current_thread()
            data = os.urandom(1 << 20)
            async def large(out):
                await out.write(b"first")
                await out.write(data)
                await out.close()
            def blocking(out):
                self.assertIsNot(threading.current_thread(), loop_thread)
                out.write(b"short")
            await client.cp(mapping=[syq.MappingEntry(syq.StreamSource(large), "big"),
                                     syq.MappingEntry(syq.StreamSource(blocking), "small")], into=self.root)
            self.assertEqual((self.root / "big").read_bytes(), b"first" + data)
            self.assertEqual((self.root / "small").read_bytes(), b"short")
        asyncio.run(run())
        self.assertEqual(self.starts, [0])

    def test_blocking_only_async_client_can_progress_off_the_application_loop(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            loop = asyncio.get_running_loop()
            open_socket = asyncio.open_unix_connection
            async def check_loop(**kwargs):
                self.assertIsNot(asyncio.get_running_loop(), loop)
                return await open_socket(**kwargs)
            with patch("asyncio.open_unix_connection", check_loop):
                await client.cp(mapping=[
                    syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ok")), str(i))
                    for i in range(8)
                ], into=self.root)
        asyncio.run(run())
        self.assertEqual(self.batches, [_BATCH_FDS])
        for i in range(8):
            self.assertEqual((self.root / str(i)).read_bytes(), b"ok")

    def test_async_failure_after_close_does_not_publish(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            for size in (1, 16385):
                with self.subTest(size=size):
                    async def fail(out):
                        async with out:
                            await out.write(b"a" * size)
                        raise RuntimeError("application error")
                    with self.assertRaisesRegex(RuntimeError, "application error"):
                        await client.cp(mapping=[
                            syq.MappingEntry(syq.StreamSource(fail), str(i)) for i in range(2)
                        ], into=self.root)
                    self.assertEqual(list(self.root.iterdir()), [])
        asyncio.run(run())

    def test_native_failure_while_callback_is_suspended_is_not_caller_cancellation(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            cleanup = asyncio.Event()
            async def fail(out):
                try:
                    await out.write(b"a" * 16385)
                    await out.close()
                    # The native executor can reject this stream before
                    # the application has returned from its callback.
                    await asyncio.Event().wait()
                finally:
                    cleanup.set()
            result = await client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(fail, size=1), "bad"),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ok")), "good"),
            ], into=self.root, check=False)
            self.assertEqual((result.exit_code, result.errors), (23, 1))
            await asyncio.wait_for(cleanup.wait(), 3)
            self.assertFalse((self.root / "bad").exists())
            self.assertEqual((self.root / "good").read_bytes(), b"ok")
        asyncio.run(run())

    def test_cleanup_io_during_a_native_failure_preserves_the_error(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            async def fail(out):
                try:
                    await out.write(b"a" * 16385)
                    await asyncio.Event().wait()
                finally:
                    await out.flush()
            result = await client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(fail, size=1), "bad"),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ok")), "good"),
            ], into=self.root, check=False)
            self.assertEqual((result.exit_code, result.errors), (23, 1))
            self.assertFalse((self.root / "bad").exists())
            self.assertEqual((self.root / "good").read_bytes(), b"ok")
        asyncio.run(run())

    def test_broken_receipt_keeps_async_result_events(self):
        serve = Callbacks._serve
        called, events = [], []

        def interrupt(owner):
            def messages():
                yield receive(owner.channel)  # hello
                message, fds = receive(owner.channel)
                self.assertEqual(message["type"], "batch")
                # Keep the real writer open if present. Present a broken
                # receipt before native result events can arrive.
                if len(fds) == 2:
                    self.addCleanup(os.close, fds.pop())
                read, write = os.pipe()
                os.close(read)
                yield message, [fds[0], write]
                owner._process.send_signal(signal.SIGTERM)
                yield receive(owner.channel)  # interrupted end

            with (
                patch("syq._callback_runtime.sys", platform="darwin"),
                patch("syq._callback_runtime.receive", side_effect=messages()),
            ):
                serve(owner)

        async def run():
            async def on_event(event):
                if isinstance(event, syq.MappingStreamResult):
                    events.append(event.entry)
            client = syq.AsyncClient(**self.config)
            with patch.object(Callbacks, "_serve", interrupt):
                return await client.cp(mapping=[
                    syq.MappingEntry(syq.StreamSource(called.append), str(i)) for i in range(2)
                ], into=self.root, check=False, on_event=on_event)

        result = asyncio.run(run())
        self.assertEqual((result.exit_code, result.errors), (23, 2))
        self.assertCountEqual(events, [0, 1])
        self.assertEqual(called, [])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_interrupt_in_a_download_frame_keeps_the_native_result(self):
        # Deliver a truncated or complete frame after the control thread
        # has seen the interrupt. Neither may start a consumer.
        original, close = Batch._receive, Batch.close
        def ended(batch, **kwargs):
            ending.set()
            return close(batch, **kwargs)
        async def interrupt(batch, reader):
            delayed = asyncio.StreamReader()
            delayed.feed_data(await reader.readexactly(12 + size))
            batch.owner._process.send_signal(signal.SIGTERM)
            await reader.read()
            self.assertTrue(await asyncio.to_thread(ending.wait, 3))
            self.assertTrue(batch.owner._interrupted)
            delayed.feed_eof()
            await original(batch, delayed)
            self.assertFalse(batch.owner._started)
        (self.root / "file").write_bytes(b"x" * 16384)
        called = []
        with patch.object(Batch, "_receive", interrupt), patch.object(Batch, "close", ended):
            for size in (1, 16384):
                ending = threading.Event()
                result = self.client.cp(mapping=[
                    syq.MappingEntry("file", syq.StreamDestination(called.append)) for _ in range(2)
                ], cwd=self.root, check=False)
                self.assertEqual((result.exit_code, result.errors), (23, 2))
        self.assertEqual(called, [])

    def test_late_async_cleanup_cannot_enqueue_work_after_cancel(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            started, release = asyncio.Event(), asyncio.Event()
            result = asyncio.get_running_loop().create_future()
            async def produce(out):
                try:
                    started.set()
                    await asyncio.Event().wait()
                finally:
                    await release.wait()
                    try:
                        await out.write(b"x" * 17000)
                    except BaseException as error:
                        result.set_result(error)
                    else:
                        result.set_result(None)
            operation = asyncio.create_task(client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(produce), "late"),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b"ok")), "good"),
            ], into=self.root))
            await asyncio.wait_for(started.wait(), 3)
            operation.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(operation, 5)
            release.set()
            error = await asyncio.wait_for(asyncio.shield(result), 3)
            self.assertIsInstance(error, ValueError)
            self.assertFalse((self.root / "late").exists())
        asyncio.run(run())

    def test_cancel_async_batch_during_a_callback(self):
        async def run():
            client = syq.AsyncClient(**self.config)
            started, stopped = asyncio.Event(), asyncio.Event()
            async def producer(out):
                try:
                    async with out:
                        await out.write(b"incomplete")
                        started.set()
                        await asyncio.Event().wait()
                finally:
                    stopped.set()
            task = asyncio.create_task(client.cp(mapping=[
                syq.MappingEntry(syq.StreamSource(producer), str(i)) for i in range(4)
            ], into=self.root))
            await asyncio.wait_for(started.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 8)
            await asyncio.wait_for(stopped.wait(), 3)
        asyncio.run(run())
        self.assertEqual(list(self.root.iterdir()), [])
