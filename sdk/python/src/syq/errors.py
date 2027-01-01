"""Public exception types for the syq Python API."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .client import Result
    from .models import OperationSummary


class SyqError(Exception):
    """Base class for errors reported by the syq SDK.

    If something happened in syq that never should, such as a crash,
    ``report_url`` is a link to a form for telling its maintainer. Show it to a
    person: nothing is sent until someone opens it and presses Send report. The
    text of the error holds the link as well.
    """

    report_url: str | None = None
    # Whether it says how the run ended that it is from.
    _tells_of_run = False

    def __str__(self) -> str:
        text = super().__str__()
        if self.report_url is None:
            return text
        return f"{text}. Something happened that never should. Please report it: {self.report_url}"


class SyqInvocationError(SyqError, ValueError):
    """Python inputs cannot form a valid native syq invocation."""


class SyqProcessError(SyqError, RuntimeError):
    """A raw syq process completed with a nonzero status."""

    def __init__(self, result: Result) -> None:
        self.result = result
        self.report_url = result.report_url
        super().__init__(f"syq exited with status {result.returncode}")


class SyqOutputError(SyqError, ValueError):
    """A raw syq helper returned output it cannot interpret."""


class SyqProtocolError(SyqError, ValueError):
    """A typed operation returned an invalid or incomplete automation stream."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr: bytes = b"",
    ) -> None:
        self.returncode = returncode
        self.stderr = stderr[-8192:]
        super().__init__(message)


class SyqOperationError(SyqError, RuntimeError):
    """A valid automation result reports a non-successful operation."""

    def __init__(self, result: OperationSummary, *, stderr: bytes = b"") -> None:
        self.result = result
        self.report_url = result.report_url
        self.stderr = stderr[-8192:]
        super().__init__(
            f"syq {result.status.value} with status {result.exit_code}"
        )
