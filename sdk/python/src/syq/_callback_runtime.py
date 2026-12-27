"""Bounded callbacks admitted by a single native mapping session."""
from __future__ import annotations

import asyncio
from concurrent.futures import TimeoutError as FuturesTimeoutError
import inspect
import io
import os
import queue
import resource
import signal
import socket
import stat
import subprocess
import sys
import threading

from ._payload_io import OwnedPayload
from ._callback_io import AsyncPayload, Reader, TransferState, Writer, _TransferError
from ._stream_batches import Batch
from ._stream_channel import VERSION, receive, send
from ._stream_endpoints import StreamSource, StreamDestination
from .errors import SyqInvocationError, SyqProtocolError
from .models import MappingEntry

_MAX_CONCURRENCY = 256
# These are three distinct exceptions on Python 3.10.
_TIMEOUT_ERRORS = (TimeoutError, asyncio.TimeoutError, FuturesTimeoutError)


def _async(function) -> bool:
    return inspect.iscoroutinefunction(function) or inspect.iscoroutinefunction(getattr(function, "__call__", None))


async def _run_callback(function, *args):
    try:
        await function(*args)
    except _TIMEOUT_ERRORS as error:
        # asyncio can translate or copy timeouts across futures. Callback
        # return values are unused, so carry the original as the result.
        return error


def _check_callback(task):
    error = task.result()
    if error is not None:
        raise error


def _capacity(entries: dict[int, MappingEntry]) -> int:
    # Each endpoint holds a payload and a completion descriptor. Leave
    # space for the subprocess, stream channel and transient opens. Limit
    # the pool itself even if the process has millions of descriptors.
    endpoints = 2 if any(isinstance(e.src, StreamSource) and isinstance(e.dst, StreamDestination)
                         for e in entries.values()) else 1
    workers = _MAX_CONCURRENCY
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if limit != resource.RLIM_INFINITY:
        try:
            used = len(os.listdir("/dev/fd"))
        except OSError:
            used = 3
        # Reserve three quarters for files, sockets and other descriptors
        # opened by the application while its callbacks run.
        workers = min(workers, (limit - used - 16) // 8)
    return max(1, min(len(entries), workers // endpoints))


class Callbacks:
    def __init__(self, entries: dict[int, MappingEntry], concurrency: int | None, *, loop=None) -> None:
        if concurrency is not None and (
            isinstance(concurrency, bool) or not isinstance(concurrency, int)
            or not 1 <= concurrency <= _MAX_CONCURRENCY
        ):
            raise SyqInvocationError("stream_concurrency must be an integer from 1 to 256")
        self.entries = entries
        self._maximum = _capacity(entries) if concurrency is None else concurrency
        # Older binaries ignore max_callbacks and start four entries. Even
        # those must respect a smaller pool (especially for paired streams).
        self.argument = concurrency if concurrency is not None or self._maximum >= 4 else self._maximum
        self._automatic = concurrency is None
        self._workers = min(_MAX_CONCURRENCY, 2 * self._maximum) if self._automatic else 2 * self._maximum
        self.loop = loop
        if loop is None:
            for entry in entries.values():
                for endpoint in (entry.src, entry.dst):
                    function = endpoint.produce if isinstance(endpoint, StreamSource) else endpoint.consume if isinstance(endpoint, StreamDestination) else None
                    if function is not None and _async(function):
                        raise SyqInvocationError("async stream callbacks require AsyncClient")
        self.channel, self.child = socket.socketpair()
        self._lock = threading.Lock()
        self._states: dict[int, TransferState] = {}
        self._started: set[tuple[int, str]] = set()
        self._threads: list[threading.Thread] = []
        self._work = queue.SimpleQueue()
        self._workers_closed = False
        self._active = 0
        self._async_tasks: set = set()
        self._batch: Batch | None = None
        self._process: subprocess.Popen | None = None
        self._error: BaseException | None = None
        self._incomplete_batch: SyqProtocolError | None = None
        self._interrupted = False
        self._cancelled = threading.Event()
        self._reader: threading.Thread | None = None

    def attach(self, process: subprocess.Popen) -> None:
        self.child.close()
        with self._lock:
            self._process = process
        self._reader = threading.Thread(target=self._serve, name="syq-mapping-control", daemon=True)
        self._reader.start()
        if self._cancelled.is_set():
            self.request_abort()

    def request_abort(self) -> None:
        self._cancelled.set()
        with self._lock:
            process = self._process
            tasks = tuple(self._async_tasks)
            batch = self._batch
        if batch is not None and batch.app_loop is not None:
            batch.app_loop.call_soon_threadsafe(batch.cancel)
        for task in tasks:
            task.cancel()
        if process is not None and process.poll() is None:
            try:
                process.send_signal(signal.SIGTERM)
            except ProcessLookupError:
                pass

    def _fail(self, error: BaseException) -> None:
        with self._lock:
            if self._error is None:
                self._error = error
        self.request_abort()

    @staticmethod
    def _is_async(endpoint):
        return _async(endpoint.produce if isinstance(endpoint, StreamSource) else endpoint.consume)

    def _claim(self, index, direction):
        if index not in self.entries:
            raise SyqProtocolError("unknown stream mapping entry")
        entry = self.entries[index]
        endpoint = entry.src if direction == "produce" else entry.dst if direction == "consume" else None
        if not isinstance(endpoint, StreamSource if direction == "produce" else StreamDestination):
            raise SyqProtocolError("callback direction does not match its mapping")
        identity = (index, direction)
        with self._lock:
            if identity in self._started:
                raise SyqProtocolError("stream callback was invoked twice")
            self._started.add(identity)
        return endpoint

    def _serve(self) -> None:
        batch = None
        ended = False
        try:
            hello, fds = receive(self.channel)
            try:
                if hello.get("type") != "hello" or type(hello.get("version")) is not int or hello["version"] != VERSION or fds:
                    raise SyqProtocolError("unsupported stream mapping handshake")
            finally:
                for fd in fds:
                    os.close(fd)
            # Explicit limits cover whole entries, including publication.
            reply = {"version": VERSION, "pipeline": self._automatic}
            if self._automatic:
                reply["max_callbacks"] = self._maximum
                if len(self.entries) > 1:
                    reply["short_batches"] = True
                    if sys.platform == "darwin":
                        reply["batch_receipt"] = True
            send(self.channel, reply)
            while True:
                record, fds = receive(self.channel)
                try:
                    kind = record.get("type")
                    if kind == "end" and not fds:
                        ended = True
                        self._interrupted = record.get("interrupted") is True
                        return
                    if kind == "batch":
                        if not reply.get("short_batches") or batch is not None or len(fds) not in (1, 2):
                            raise SyqProtocolError("unexpected stream mapping batch")
                        if len(fds) == 2 and not (
                            reply.get("batch_receipt")
                            and stat.S_ISSOCK(os.fstat(fds[0]).st_mode)
                            and stat.S_ISFIFO(os.fstat(fds[1]).st_mode)
                        ):
                            raise SyqProtocolError("invalid stream mapping batch descriptors")
                        batch = Batch(self, fds.pop(0))
                        if fds:
                            # The socket is ours now. Let syq drop its copy.
                            try:
                                os.write(fds[0], b"R")
                            except BrokenPipeError:
                                # Stop queued callbacks now. Drain control to
                                # confirm the interruption with end and exit status.
                                self._incomplete_batch = SyqProtocolError("callback batch receipt failed")
                                continue
                        with self._lock:
                            self._batch = batch
                        batch.start()
                        continue
                    index = record.get("entry")
                    if isinstance(index, bool) or not isinstance(index, int) or index not in self.entries:
                        raise SyqProtocolError("unknown stream mapping entry")
                    if kind == "transferred" and not fds:
                        error = record.get("error")
                        if error is not None and not isinstance(error, str):
                            raise SyqProtocolError("invalid stream transfer error")
                        if batch is not None and error is not None and batch.reject(index, error):
                            continue
                        if index not in self._states or self._states[index].done.is_set():
                            raise SyqProtocolError("unexpected stream completion")
                        self._states.pop(index).settle(error)
                        continue
                    if kind != "start" or len(fds) != 2:
                        raise SyqProtocolError("invalid stream mapping admission")
                    direction = record.get("direction")
                    state = self._states.setdefault(index, TransferState())
                    if not self.accepting():
                        continue
                    if batch is not None and batch.resume(index, direction, state, fds):
                        fds = []
                        continue
                    endpoint = self._claim(index, direction)
                    self._submit(self._invoke, endpoint, state, *fds)
                    fds = []  # Ownership belongs to the callback workers now.
                finally:
                    for fd in fds:
                        os.close(fd)
        except BaseException as error:
            if not self._cancelled.is_set():
                self._fail(error)
        finally:
            for state in self._states.values():
                state.settle("stream mapping session ended before transfer completion")
            try:
                if batch is not None:
                    batch.close(drain=ended)
            finally:
                with self._lock:
                    self._batch = None
                    self._workers_closed = True
                    for _ in self._threads:
                        self._work.put(None)

    def _submit(self, function, *args):
        # A paired producer and consumer must be able to run together.
        with self._lock:
            if self._workers_closed:
                raise ValueError("I/O after the stream callback returned")
            self._active += 1
            if len(self._threads) < min(self._active, self._workers):
                thread = threading.Thread(target=self._worker, name="syq-stream", daemon=True)
                thread.start()
                self._threads.append(thread)
            self._work.put((function, args))

    def accepting(self):
        # Stop payload callbacks while an interruption is being confirmed.
        # Result events still have to reach the application.
        return self._incomplete_batch is None and not self._interrupted and not self._cancelled.is_set()

    def _worker(self) -> None:
        # A daemon pool scoped to this copy. An uncooperative application
        # callback must not hold up interpreter shutdown after cancellation.
        while (item := self._work.get()) is not None:
            try:
                item[0](*item[1])
            except _TransferError:
                pass  # The native per-entry result reports this failure.
            except BaseException as error:
                if not self._cancelled.is_set():
                    self._fail(error)
            finally:
                del item
                with self._lock:
                    self._active -= 1

    def wait_async(self, coroutine, payload: AsyncPayload | None = None):
        task = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        with self._lock:
            self._async_tasks.add(task)
        try:
            if self._cancelled.is_set():
                task.cancel()
            if payload is not None:
                def done(task):
                    payload.finish()
                    # The callback may have failed while its worker was
                    # blocked on a pipe. Interrupt that I/O immediately.
                    try:
                        _check_callback(task)
                    except _TransferError:
                        pass
                    except BaseException as error:
                        if not self._cancelled.is_set():
                            self._fail(error)
                task.add_done_callback(done)
                payload.serve()
            _check_callback(task)
        finally:
            with self._lock:
                self._async_tasks.discard(task)

    @staticmethod
    def _invoke_sync(function, stream):
        result = function(stream)
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise SyqInvocationError("declare an async callback with async def and use AsyncClient")

    def _invoke(self, endpoint, state: TransferState, payload_fd: int, commit_fd: int) -> None:
        writer = isinstance(endpoint, StreamSource)
        payload = None
        try:
            payload = OwnedPayload(io.FileIO(payload_fd, "wb" if writer else "rb", closefd=True))
            stream = Writer(payload, state) if writer else Reader(payload, state)
            function = endpoint.produce if writer else endpoint.consume
            if not self.accepting():
                return
            if _async(function):
                view = AsyncPayload(stream)
                async def invoke():
                    # The worker may have queued this before an interrupt.
                    if not self.accepting():
                        raise _TransferError("stream mapping session ended")
                    return await function(view)
                self.wait_async(_run_callback(invoke), view)
            else:
                self._invoke_sync(function, stream)
            if writer:
                stream.close()
            else:
                stream.finish()
            if self.accepting():
                try:
                    os.write(commit_fd, b"C")
                except BrokenPipeError:
                    # Native validation can reject the entry before accepting
                    # the callback's commit. Its result travels independently
                    # on the control channel and may still be in flight.
                    state.wait()
                    raise  # A successful transfer cannot explain a broken commit.
        except _TransferError:
            pass  # The native per-entry result reports this transfer failure.
        except BaseException as error:
            if not self._cancelled.is_set():
                self._fail(error)
        finally:
            if payload is None:
                os.close(payload_fd)
            else:
                payload.close()
            os.close(commit_fd)

    def raise_error(self) -> None:
        if self._error is not None:
            raise self._error
        # A signal can cut a batch write short. Only accept that when
        # both the control message and the process confirm interruption.
        if self._incomplete_batch is not None and not (
            self._interrupted and self._process is not None and self._process.returncode == 23
        ):
            raise self._incomplete_batch

    def close(self, *, abort: bool) -> None:
        if abort:
            self.request_abort()
            process = self._process
            if process is not None:
                try:
                    process.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    from .client import _kill_process_group
                    _kill_process_group(process)
                    process.wait()
        self.child.close()
        if not abort and self._reader is not None:
            self._reader.join()
        try:
            self.channel.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        if self._reader is not None:
            self._reader.join()
        self.channel.close()
        # Arbitrary Python computation cannot be forcibly cancelled. Payload
        # I/O has ended; callbacks that continue computing must cooperate.
