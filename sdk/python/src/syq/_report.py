"""The link that syq prints when something happens that never should."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from .models import OperationSummary

_Summary = TypeVar("_Summary", bound="OperationSummary")

# syq prints one on a line of its own. They are about 600 bytes long at most.
_LINK = re.compile(rb"https://report\.syq\.christmas/#[!-~]+")
_LONGEST = 4096


def find_report_url(text: bytes) -> str | None:
    """The first link in what syq printed."""

    found = _LINK.search(text)
    return None if found is None else found.group().decode("ascii")


def with_report_url(result: _Summary, link: str | None) -> _Summary:
    """The same result with the link, which comes after the record that it is from."""

    return result if link is None else replace(result, report_url=link)  # type: ignore[type-var]


class StderrTail:
    """The last of what syq prints, and the first link in all of it."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._tail = bytearray()
        # What could be the start of a link that goes on in the next chunk.
        self._open = b""
        self._link: str | None = None

    def extend(self, chunk: bytes) -> None:
        if self._link is None:
            text = self._open + chunk
            found = _LINK.search(text)
            if found is not None and found.end() < len(text):
                self._link = found.group().decode("ascii")
            self._open = text[-_LONGEST:]
        self._tail.extend(chunk[-self._limit:])
        del self._tail[:-self._limit]

    def __bytes__(self) -> bytes:
        return bytes(self._tail)

    @property
    def report_url(self) -> str | None:
        return self._link or find_report_url(self._open)
