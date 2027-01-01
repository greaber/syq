"""The link that syq prints when something happens that never should."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING, Protocol, SupportsBytes, TypeVar

from .errors import SyqError, SyqOutputError, SyqProtocolError

if TYPE_CHECKING:
    from .models import OperationSummary

_Summary = TypeVar("_Summary", bound="OperationSummary")

# syq prints it on a line of its own. Anywhere else, it is part of something that syq
# quotes, such as the name of a file. Only `syq job` puts something before what it was
# told by a server.
_START = b"https://report.syq.christmas/#event="
_LINK = re.compile(
    rb"^(?:syq job: (?:\S+: )?)?[ \t]*(" + re.escape(_START) + rb"[!-~]+)[ \t]*\r?$", re.MULTILINE
)
# They are about 600 bytes long at most.
_LONGEST = 4096


class Run(Protocol):
    """A run of syq that has ended."""

    @property
    def returncode(self) -> int | None: ...
    @property
    def stderr(self) -> SupportsBytes: ...
    @property
    def report_url(self) -> str | None: ...


def find_report_url(text: bytes) -> str | None:
    """The first link in what syq printed."""

    if _START not in text:
        return None
    found = _LINK.search(text)
    return None if found is None else found.group(1).decode("ascii")


def with_report_url(result: _Summary, link: str | None) -> _Summary:
    """The same result with the link, which comes after the record that it is from."""

    return result if link is None else replace(result, report_url=link)  # type: ignore[type-var]


def tell_of_run(error: BaseException, run: Run) -> None:
    """Say in an error of this run how it ended.

    One that already says so is from another run, which a callback has made.
    """

    if not isinstance(error, (SyqProtocolError, SyqOutputError)) or error._tells_of_run:
        return
    error._tells_of_run = True
    error.report_url = run.report_url
    if isinstance(error, SyqProtocolError):
        error.returncode = run.returncode
        error.stderr = bytes(run.stderr)


def leave_alone(error: BaseException) -> None:
    """Keep an error as it is that the program's own function has raised."""

    if isinstance(error, SyqError):
        error._tells_of_run = True


class StderrTail:
    """The last of what syq prints, and the first link in all of it."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._tail = bytearray()
        # The line that has not ended yet.
        self._line = b""
        self._link: str | None = None

    def extend(self, chunk: bytes) -> None:
        if self._link is None:
            text = self._line + chunk
            end = text.rfind(b"\n") + 1
            self._link = find_report_url(text[:end])
            self._line = text[end:]
            if len(self._line) > _LONGEST:
                # It is no link, and neither is what follows in it.
                self._line = b"?"
        self._tail.extend(chunk[-self._limit:])
        del self._tail[:-self._limit]

    def __bytes__(self) -> bytes:
        return bytes(self._tail)

    @property
    def report_url(self) -> str | None:
        return self._link or find_report_url(self._line)
