"""One connection for a mapping's short producers and consumers."""
from __future__ import annotations

import asyncio
from concurrent.futures import Future
import io
import os
import socket
import struct
import threading

from ._callback_io import AsyncPayload, Reader, Writer, _TransferError
from ._payload_io import OwnedPayload
from .errors import SyqProtocolError

_LIMIT = 16384
_STREAM = 0xffffffff
_REFUSE = 0xfffffffe
_HEADER = struct.Struct("!QI")


class Batch:
    """The socket runs on the application loop, or a private loop for Client.

    The control reader stays independent: a callback can request a pipe
    while ordinary starts, completions and other callbacks keep flowing.
    """

    def __init__(self, owner, fd):
        self.owner = owner
        self.socket = socket.socket(fileno=fd)
        self.socket.setblocking(False)
        self._lock = threading.Lock()
        self._waiting: dict[int, tuple[str, Future]] = {}
        self._closed = False
        self._tasks = set()
        self._out = bytearray()
        self._thread = None
        self._pump = None
        self._reader = None

    def start(self):
        if self.owner.loop is None:
            self._thread = threading.Thread(target=self._serve, name="syq-mapping-batch", daemon=True)
            self._thread.start()
        else:
            self._pump = asyncio.run_coroutine_threadsafe(self._run(), self.owner.loop)

    def _serve(self):
        try:
            asyncio.run(self._run())
        except BaseException as error:
            self.owner._fail(error)

    async def _run(self):
        self.loop = asyncio.get_running_loop()
        self._loop_thread = threading.current_thread()
        with self._lock:
            if self._closed:
                return
            self._reader = asyncio.current_task()
        try:
            reader, self.writer = await asyncio.open_unix_connection(sock=self.socket)
            try:
                while True:
                    try:
                        header = await reader.readexactly(_HEADER.size)
                    except asyncio.IncompleteReadError as error:
                        if error.partial:
                            raise SyqProtocolError("truncated callback batch header") from error
                        break
                    index, size = _HEADER.unpack(header)
                    if size == _STREAM:
                        data = None
                    elif size <= _LIMIT:
                        try:
                            data = await reader.readexactly(size)
                        except asyncio.IncompleteReadError as error:
                            raise SyqProtocolError("truncated callback batch payload") from error
                    else:
                        raise SyqProtocolError("invalid callback batch length")
                    if self.owner._cancelled.is_set():
                        return
                    direction = "produce" if data is None else "consume"
                    endpoint = self.owner._claim(index, direction)
                    transfer = _Transfer(self, index, endpoint, data)
                    if self.owner._is_async(endpoint):
                        task = self.loop.create_task(transfer.invoke_async())
                        self._tasks.add(task)
                        task.add_done_callback(self._tasks.discard)
                    else:
                        self.owner._submit(transfer.invoke)
            finally:
                for task in self._tasks:
                    task.cancel()
                self.writer.close()
                await self.writer.wait_closed()
        except BaseException as error:
            if not self._closed and not self.owner._cancelled.is_set():
                self.owner._fail(error)
        finally:
            with self._lock:
                self._reader = None

    def _queue(self, frame):
        if not self._out:
            self.loop.call_soon(self._flush)
        self._out.extend(frame)

    def _flush(self):
        # The native callback slots also bound the unacknowledged bytes.
        try:
            self.writer.write(bytes(self._out))
        except Exception as error:
            if not self._closed and not self.owner._cancelled.is_set():
                self.owner._fail(error)
        finally:
            self._out.clear()

    def reply(self, index, data):
        frame = _HEADER.pack(index, _REFUSE) if data is None else _HEADER.pack(index, len(data)) + data
        if threading.current_thread() is self._loop_thread:
            self._queue(frame)
        else:
            self.loop.call_soon_threadsafe(self._queue, frame)

    def promote(self, index, produce):
        # Called from a worker only. Register before sending the request.
        with self._lock:
            if self._closed:
                raise _TransferError("stream mapping session ended")
            result = Future()
            self._waiting[index] = ("produce" if produce else "consume", result)
        self.loop.call_soon_threadsafe(self._queue, _HEADER.pack(index, _STREAM))
        return result.result()

    def resume(self, index, direction, state, fds):
        with self._lock:
            if index not in self._waiting:
                return False
            if self._waiting[index][0] != direction:
                raise SyqProtocolError("wrong stream direction for batch continuation")
            _, pending = self._waiting.pop(index)
        pending.set_result((state, *fds))
        return True

    def reject(self, index, error):
        with self._lock:
            pending = self._waiting.pop(index, None)
        if pending is None:
            return False
        pending[1].set_exception(_TransferError(error))
        return True

    def close(self):
        with self._lock:
            self._closed = True
            waiting = self._waiting
            self._waiting = {}
            if self._reader is not None:
                self.loop.call_soon_threadsafe(self._reader.cancel)
        for _, pending in waiting.values():
            pending.set_exception(_TransferError("stream mapping session ended"))
        if self._thread is not None:
            self._thread.join()
        if self._pump is not None:
            self._pump.result()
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
        try:
            if self._promoting or self.batch.owner._cancelled.is_set():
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

    def invoke(self):
        complete = False
        try:
            if not self.batch.owner._cancelled.is_set():
                self.batch.owner._invoke_sync(self.function, self.stream)
                complete = True
        finally:
            self._finish(complete)

    async def invoke_async(self):
        view = _AsyncView(self)
        try:
            try:
                if not self.batch.owner._cancelled.is_set():
                    await self.function(view)
                    view.success = True
            finally:
                view.finish()
                if not view.worker:
                    self._finish(view.success)
        except _TransferError:
            pass
        except BaseException as error:
            if not self.batch.owner._cancelled.is_set():
                self.batch.owner._fail(error)


class _AsyncView(AsyncPayload):
    """Short reads and writes never leave the loop. A long producer gets
    the same dedicated pipe worker as an ordinary streaming callback.
    """

    def __init__(self, transfer):
        super().__init__(transfer.stream)
        self.transfer = transfer
        self.worker = False
        self.success = False

    async def _call(self, operation, *args, closing=False):
        if not self.worker and not self._finished:
            return operation(*args)
        return await super()._call(operation, *args, closing=closing)

    async def write(self, data):
        if (not self.worker and not self._finished and not self.stream.closed
                and self.transfer.buffer.tell() + memoryview(data).nbytes > _LIMIT):
            self.transfer.batch.owner._submit(self._serve)
            self.worker = True
        return await super().write(data)

    def _serve(self):
        try:
            self.serve()
        finally:
            self.transfer._finish(self.success)
