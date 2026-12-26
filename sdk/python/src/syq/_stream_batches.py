"""One connection for a mapping's short producers and consumers."""
from __future__ import annotations

import asyncio
from concurrent.futures import Future
import io
import os
import socket
import struct
import threading

from ._callback_io import AsyncPayload, Reader, Writer, _RetiredPayload, _TransferError
from ._payload_io import OwnedPayload
from ._stream_endpoints import StreamDestination, StreamSource
from .errors import SyqProtocolError

_LIMIT = 16384
_STREAM = 0xffffffff
_REFUSE = 0xfffffffe
_HEADER = struct.Struct("!QI")


class Batch:
    """Use the application loop for async callbacks and a private loop
    for mappings containing only blocking callbacks.

    The control reader stays independent: a callback can request a pipe
    while ordinary starts, completions and other callbacks keep flowing.
    """

    def __init__(self, owner, fd):
        self.owner = owner
        # A mapping of blocking functions can progress even when the
        # AsyncClient application is doing other work on its loop.
        self.app_loop = owner.loop
        if self.app_loop is not None and not any(
            owner._is_async(endpoint)
            for entry in owner.entries.values()
            for endpoint in (entry.src, entry.dst)
            if isinstance(endpoint, (StreamSource, StreamDestination))
        ):
            self.app_loop = None
        self.socket = socket.socket(fileno=fd)
        self.socket.setblocking(False)
        self._lock = threading.Lock()
        self._waiting: dict[int, tuple[str, Future]] = {}
        self._closed = False
        self._tasks: dict[asyncio.Task, _AsyncView] = {}
        self._stopping = False
        self._out = bytearray()
        self._thread = None
        self._pump = None
        self._reader = None
        self.writer = None

    def start(self):
        if self.app_loop is None:
            thread = threading.Thread(target=self._serve, name="syq-mapping-batch", daemon=True)
            thread.start()
            self._thread = thread
        else:
            self._pump = asyncio.run_coroutine_threadsafe(self._run(), self.app_loop)

    def _serve(self):
        try:
            asyncio.run(self._run())
        except BaseException as error:
            self.owner._fail(error)

    def cancel(self):
        # Called on the loop both for explicit abort and when syq has
        # finished, possibly with an entry error before callback return.
        with self._lock:
            if self._stopping:
                return
            self._stopping = True
            # A request to switch can already be in flight. Wake the
            # worker now and recognize any late descriptors on control.
            for _, pending in self._waiting.values():
                pending.set_exception(_TransferError("stream mapping session ended"))
        for task, view in self._tasks.items():
            # Retire pipe I/O immediately. A callback can have arbitrary
            # async cleanup that outlives the session and its worker pool.
            view.finish()
            task.cancel()

    async def _run(self):
        self.loop = asyncio.get_running_loop()
        self._loop_thread = threading.current_thread()
        with self._lock:
            if self._closed:
                return
            self._reader = asyncio.current_task()
        try:
            reader, self.writer = await asyncio.open_unix_connection(sock=self.socket)
            await self._receive(reader)
        except (asyncio.IncompleteReadError, ConnectionError) as error:
            # Defer this error until the control message and exit status
            # can distinguish interruption from truncation. A peer that
            # closes with unread replies can produce a reset instead of EOF.
            if self.writer is not None:
                self.owner._incomplete_batch = SyqProtocolError("callback batch connection ended unexpectedly")
            elif not self._closed:
                self.owner._fail(error)
        except BaseException as error:
            # Record protocol errors before cleanup yields to the loop.
            if not self.owner._cancelled.is_set() and not (
                self._closed and isinstance(error, asyncio.CancelledError)
            ):
                self.owner._fail(error)
        finally:
            self.cancel()
            with self._lock:
                self._reader = None
            if self.writer is not None:
                # All successful replies have already been read by syq.
                # Never wait for buffered data if the peer stopped reading.
                self.writer.transport.abort()
                try:
                    await self.writer.wait_closed()
                except (ConnectionError, asyncio.CancelledError):
                    pass

    def accepting(self):
        # Check again when a queued worker or task actually starts. The
        # control thread can receive an interrupted end in the meantime.
        return not (self._stopping or self._closed or self.owner._interrupted
                    or self.owner._cancelled.is_set())

    async def _receive(self, reader):
        while True:
            try:
                header = await reader.readexactly(_HEADER.size)
            except asyncio.IncompleteReadError as error:
                if error.partial:
                    raise
                break
            index, size = _HEADER.unpack(header)
            if size == _STREAM:
                data = None
            elif size <= _LIMIT:
                data = await reader.readexactly(size)
            else:
                raise SyqProtocolError("invalid callback batch length")
            if not self.accepting():
                continue  # Validate remaining frames without invoking user code.
            direction = "produce" if data is None else "consume"
            endpoint = self.owner._claim(index, direction)
            transfer = _Transfer(self, index, endpoint, data)
            if self.app_loop is not None and self.owner._is_async(endpoint):
                view = _AsyncView(transfer)
                task = self.loop.create_task(view.invoke())
                self._tasks[task] = view
                task.add_done_callback(self._tasks.pop)
            else:
                self.owner._submit(transfer.invoke)

    def _queue(self, index, size, data=b""):
        # Coalesce worker replies too. Only the first wakes the loop.
        with self._lock:
            if self._stopping or self._closed:
                return
            if not self._out:
                if threading.current_thread() is self._loop_thread:
                    self.loop.call_soon(self._flush)
                else:
                    self.loop.call_soon_threadsafe(self._flush)
            self._out.extend(_HEADER.pack(index, size))
            self._out.extend(data)

    def _flush(self):
        # The native callback slots also bound the unacknowledged bytes.
        with self._lock:
            data, self._out = self._out, bytearray()
        try:
            if not self._stopping and not self._closed:
                self.writer.write(data)
        except ConnectionError:
            self.writer.close()
        except Exception as error:
            if not self._closed and not self.owner._cancelled.is_set():
                self.owner._fail(error)

    def reply(self, index, data):
        self._queue(index, _REFUSE if data is None else len(data), data or b"")

    def promote(self, index, produce):
        # Called from a worker only. Register before sending the request.
        with self._lock:
            if self._stopping or self._closed:
                raise _TransferError("stream mapping session ended")
            result = Future()
            self._waiting[index] = ("produce" if produce else "consume", result)
        self._queue(index, _STREAM)
        return result.result()

    def resume(self, index, direction, state, fds):
        with self._lock:
            if index not in self._waiting:
                return False
            if self._waiting[index][0] != direction:
                raise SyqProtocolError("wrong stream direction for batch continuation")
            _, pending = self._waiting.pop(index)
        if pending.done():
            for fd in fds:
                os.close(fd)
        else:
            pending.set_result((state, *fds))
        return True

    def reject(self, index, error):
        with self._lock:
            pending = self._waiting.pop(index, None)
        if pending is None:
            return False
        if not pending[1].done():
            pending[1].set_exception(_TransferError(error))
        return True

    def close(self, *, drain=False):
        # syq closes its batch socket before sending end. The control
        # thread can see end before the loop sees the final frame or EOF.
        if not drain:
            with self._lock:
                self._closed = True
                if self._reader is not None:
                    self.loop.call_soon_threadsafe(self._reader.cancel)
        if self._thread is not None:
            self._thread.join()
        if self._pump is not None:
            self._pump.result()
        self._waiting.clear()
        self.socket.close()


class _Transfer:
    """Supply the regular Reader/Writer with an in-memory file until the
    application needs a descriptor or outgrows the buffer. A producer's
    close ends writes but only normal callback return permits publication.
    """

    def __init__(self, batch, index, endpoint, data):
        self.batch = batch
        self.index = index
        self.produce = data is None
        self.function = endpoint.produce if self.produce else endpoint.consume
        self.buffer = io.BytesIO(data or b"")
        self.state = None
        self.commit = None
        self.pipe = None
        self._lock = threading.RLock()
        self._promoting = False
        self.stream = Writer(self, self) if self.produce else Reader(self, self)

    def wait(self):
        # Inline deliveries were already validated before dispatch.
        if self.state is not None:
            self.state.wait()

    def _promote(self):
        if self.stream is None:
            raise ValueError("I/O after the stream callback returned")
        if threading.current_thread() is self.batch._loop_thread:
            raise RuntimeError("use the async stream methods on the event loop")
        if self._promoting:
            raise _TransferError("callback could not switch to a descriptor")
        if self.pipe is not None:
            return
        self._promoting = True
        self.state, fd, self.commit = self.batch.promote(self.index, self.produce)
        self.pipe = OwnedPayload(io.FileIO(fd, "wb" if self.produce else "rb"))
        self.stream.file = self.pipe
        if self.produce:
            self.stream.write(self.buffer.getvalue())
        else:
            # The pipe carries the original bytes, including any prefix
            # that the consumer read before asking for fileno().
            left = self.buffer.tell()
            while left:
                chunk = self.stream.read(left)
                if not chunk:
                    raise SyqProtocolError("missing callback prefix")
                left -= len(chunk)
        self.buffer.close()
        self._promoting = False

    def fileno(self):
        with self._lock:
            self._promote()
            return self.pipe.fileno()

    def write(self, data):
        with self._lock:
            if self.pipe is None and self.buffer.tell() + len(data) <= _LIMIT:
                return self.buffer.write(data)
            self._promote()
            return self.pipe.write(data)

    def read(self, size):
        with self._lock:
            return (self.pipe or self.buffer).read(size)

    def readinto(self, data):
        with self._lock:
            return (self.pipe or self.buffer).readinto(data)

    def close(self):
        # Writer.close() may precede an exception in the callback.
        pass

    def _finish(self, success):
        # A blocking callback may have handed its stream to another
        # thread. Let any active write or descriptor switch finish before
        # closing the payload and deciding whether to commit it.
        with self._lock:
            self._finish_locked(success)

    def _finish_locked(self, success):
        try:
            if self._promoting or not self.batch.accepting():
                return
            if not success:
                # Closing an uncommitted pipe means failure. An inline
                # callback needs to signal the same outcome explicitly.
                if self.commit is None:
                    self.batch.reply(self.index, None)
                return
            if self.produce:
                self.stream.close()
            else:
                self.stream.finish()
            if self.batch.owner._cancelled.is_set():
                return
            if self.commit is None:
                self.batch.reply(self.index, self.buffer.getvalue() if self.produce else b"")
            else:
                try:
                    os.write(self.commit, b"C")
                except BrokenPipeError:
                    self.wait()
                    raise
        finally:
            self.stream = None
            self.buffer.close()
            if self.pipe is not None:
                self.pipe.close()
            if self.commit is not None:
                os.close(self.commit)

    def failed(self, error):
        # Record the application's error before letting the native peer
        # see refusal or EOF. Otherwise its result can win the race.
        if isinstance(error, _TransferError):
            return
        if self.batch._stopping and isinstance(error, (asyncio.CancelledError, _RetiredPayload)):
            return
        if not self.batch.owner._cancelled.is_set():
            self.batch.owner._fail(error)

    def invoke(self):
        complete = False
        try:
            if self.batch.accepting():
                self.batch.owner._invoke_sync(self.function, self.stream)
                complete = True
        except BaseException as error:
            self.failed(error)
        finally:
            self._finish(complete)


class _AsyncView(AsyncPayload):
    """Short reads and writes never leave the loop. A long producer gets
    the same dedicated pipe worker as an ordinary streaming callback.
    """

    def __init__(self, transfer):
        super().__init__(transfer.stream)
        self.transfer = transfer
        self.worker = False
        self.success = False

    async def invoke(self):
        try:
            if self.transfer.batch.accepting():
                await self.transfer.function(self)
                self.success = True
        except BaseException as error:
            self.transfer.failed(error)
        finally:
            if not self._finished:
                self.finish()
            if not self.worker:
                try:
                    self.transfer._finish(self.success)
                except BaseException as error:
                    self.transfer.failed(error)

    async def _call(self, operation, *args, closing=False):
        if not self.worker and not self._finished:
            return operation(*args)
        return await super()._call(operation, *args, closing=closing)

    async def write(self, data):
        if (self.transfer.produce and not self.worker and not self._finished and not self.stream.closed
                and self.transfer.buffer.tell() + memoryview(data).nbytes > _LIMIT):
            self.transfer.batch.owner._submit(self._serve)
            self.worker = True
        return await super().write(data)

    def _serve(self):
        try:
            self.serve()
        finally:
            self.transfer._finish(self.success)
