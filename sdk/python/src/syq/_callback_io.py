"""File objects whose lifetime is separate from a callback's successful return."""
from __future__ import annotations

import asyncio
from concurrent.futures import Future
import io
import queue
import threading

from .errors import SyqError


class _TransferError(SyqError):
    """An entry failed in the native executor, rather than in application code."""


class _RetiredPayload(ValueError):
    """An I/O operation arrived after the SDK stopped serving this callback."""


class TransferState:
    def __init__(self) -> None:
        self.done = threading.Event()
        self.error: str | None = None

    def settle(self, error: str | None) -> None:
        if not self.done.is_set():
            self.error = error
            self.done.set()

    def wait(self) -> None:
        self.done.wait()
        if self.error is not None:
            raise _TransferError(self.error)


class Writer(io.RawIOBase):
    def __init__(self, file: io.FileIO, state: TransferState) -> None:
        self.file, self.state = file, state

    def writable(self) -> bool:
        return not self.closed

    def fileno(self) -> int:
        self._checkClosed()
        return self.file.fileno()

    def write(self, data) -> int:
        self._checkClosed()
        view = memoryview(data).cast("B")
        size = len(view)
        try:
            while view:
                count = self.file.write(view)
                if not count:
                    raise OSError("stream writer made no progress")
                view = view[count:]
        except BrokenPipeError:
            self.state.wait()
            raise
        return size

    def close(self) -> None:
        if not self.closed:
            try:
                super().close()
            finally:
                self.file.close()


class Reader(io.RawIOBase):
    def __init__(self, file: io.FileIO, state: TransferState) -> None:
        self.file, self.state = file, state

    def readable(self) -> bool:
        return not self.closed

    def fileno(self) -> int:
        self._checkClosed()
        return self.file.fileno()

    def read(self, size: int | None = -1) -> bytes:
        self._checkClosed()
        data = self.file.read(-1 if size is None else size)
        if size is None or size < 0 or (size != 0 and not data):
            self.state.wait()
        return data

    def readinto(self, buffer) -> int:
        self._checkClosed()
        count = self.file.readinto(buffer)
        if count == 0 and len(memoryview(buffer)):
            self.state.wait()
        return count

    def finish(self) -> None:
        # A wrapper may already have logically closed this reader. The owner
        # drains only after normal callback return, never while unwinding it.
        while self.file.read(1024 * 1024):
            pass
        self.state.wait()

    def dispose(self) -> None:
        super().close()
        self.file.close()


class AsyncPayload:
    """Run pipe operations on the worker already assigned to this endpoint.

    The event loop's shared executor may have just one worker. A producer
    and consumer must always be able to make progress independently.
    """

    def __init__(self, stream: Reader | Writer) -> None:
        self.stream = stream
        self._pending = queue.SimpleQueue()
        self._lock = threading.Lock()
        self._finished = False

    async def _call(self, operation, *args, closing=False):
        future = Future()
        with self._lock:
            if self._finished:
                # Cancellation can retire the worker while an async
                # context manager is unwinding. The owner already closes
                # the descriptor once any outstanding I/O has stopped.
                if closing:
                    return None
                raise _RetiredPayload("I/O after the stream callback returned")
            self._pending.put((future, operation, args))
        return await asyncio.wrap_future(future)

    def finish(self) -> None:
        with self._lock:
            self._finished = True
            self._pending.put(None)

    def serve(self) -> None:
        while (item := self._pending.get()) is not None:
            future, operation, args = item
            if not future.set_running_or_notify_cancel():
                continue
            try:
                future.set_result(operation(*args))
            except BaseException as error:
                future.set_exception(error)

    @property
    def closed(self) -> bool:
        return self.stream.closed

    async def read(self, size: int | None = -1) -> bytes:
        return await self._call(self.stream.read, size)

    async def readinto(self, buffer) -> int:
        return await self._call(self.stream.readinto, buffer)

    async def write(self, data) -> int:
        return await self._call(self.stream.write, data)

    async def flush(self) -> None:
        await self._call(self.stream.flush)

    async def close(self) -> None:
        await self._call(self.stream.close, closing=True)

    async def __aenter__(self):
        return self

    async def __aexit__(self, typ, value, traceback):
        await self.close()
