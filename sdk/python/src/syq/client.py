"""Synchronous process and native-command clients for syq."""

from __future__ import annotations

import fcntl
import io
import json
import os
import selectors
import signal
import stat
import subprocess
import tempfile
import threading
import time
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import BinaryIO, TypeVar

from ._streams import StreamReader, StreamWriter
from ._defaults import CLIENT_DEFAULT, Timeout, resolve_timeout
from ._mapping import (
    _Connection, _connection_options, Mapping as FileMapping, _source_options,
)
from ._paths import PathArgument, _map_stream_cwd
from ._report import StderrTail, find_report_url, with_report_url
from .managed import managed_executable
from .bundled import bundled_executable
from .errors import (
    SyqInvocationError,
    SyqOperationError,
    SyqOutputError,
    SyqProcessError,
    SyqProtocolError,
)
from .models import (
    AutomationEvent,
    CpResult,
    MvResult,
    FindEntry,
    IgnoreFrom,
    MappingEntry,
    OperationStatus,
    OperationSummary,
    RmResult,
    _mapping_json,
)
from .protocol import AutomationDecoder, parse_find_line, parse_mapping_line
from ._stream_endpoints import StreamSource, StreamDestination
from ._callback_runtime import Callbacks


Argument = str | bytes
Selector = PathArgument | Iterable[PathArgument]
IgnoreSelector = str | IgnoreFrom | Iterable[str | IgnoreFrom]
_T = TypeVar("_T")
_FIND_INCLUDE_FIELDS = frozenset({
    "kind",
    "size",
    "mtime",
    "s3_last_modified",
    "etag",
    "mode",
    "uid",
    "gid",
    "ctime",
    "link_target",
})
_MAX_STREAM_LINE_BYTES = 16 * 1024 * 1024
_MAX_STDERR_BYTES = 8 * 1024
_REAP_WAIT_TIMEOUT = 0.5
_REAP_RETRY_TIMEOUT = 0.5
_REAP_RETRY_INTERVAL = 0.005


@dataclass(frozen=True, slots=True)
class Result:
    """The complete result of one raw syq process."""

    argv: tuple[Argument, ...]
    returncode: int
    stdout: bytes
    stderr: bytes

    @property
    def report_url(self) -> str | None:
        """See ``SyqError.report_url``."""
        return find_report_url(self.stderr)


def _text_arg(value: str | os.PathLike[str], *, label: str) -> str:
    result = os.fspath(value)
    if not isinstance(result, str):
        raise TypeError(f"{label} must resolve to text, not bytes")
    return result


def _text_value(value: str | os.PathLike[str], *, label: str) -> str:
    text = _text_arg(value, label=label)
    if "\0" in text:
        raise ValueError(f"{label} may not contain NUL")
    return text


def _argument(value: PathArgument, *, label: str) -> Argument:
    result = os.fspath(value)
    if not isinstance(result, (str, bytes)):
        raise TypeError(f"{label} must resolve to str or bytes")
    if isinstance(result, bytes) and os.name != "posix":
        raise TypeError(f"{label} may resolve to bytes only on POSIX")
    contains_nul = b"\0" in result if isinstance(result, bytes) else "\0" in result
    if contains_nul:
        raise ValueError(f"{label} may not contain NUL")
    return result


def run(
    args: Sequence[PathArgument],
    *,
    executable: str | os.PathLike[str] | None = None,
    check: bool = True,
    cwd: PathArgument | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    input: bytes | None = None,
) -> Result:
    """Run syq without a shell and capture its complete byte output."""

    if isinstance(args, (str, bytes, os.PathLike)):
        raise TypeError("args must be a sequence of individual arguments")
    executable_text = (
        os.fspath(bundled_executable())
        if executable is None
        else _text_arg(executable, label="executable")
    )
    argument_values = tuple(
        _argument(argument, label=f"args[{index}]")
        for index, argument in enumerate(args)
    )
    argv: tuple[Argument, ...] = (executable_text, *argument_values)
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(input=input, timeout=timeout)
    except BaseException:
        _kill_process_group(process)
        process.communicate()
        raise
    result = Result(
        argv=argv,
        returncode=process.returncode,
        stdout=stdout,
        stderr=stderr,
    )
    if check and result.returncode != 0:
        raise SyqProcessError(result)
    return result


def version(*, executable: str | os.PathLike[str] | None = None) -> str:
    """Return the version of the pinned or explicitly overridden executable."""

    return _version_from_result(run(["--version"], executable=executable))


def _version_from_result(result: Result) -> str:
    try:
        output = result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError as error:
        raise SyqOutputError("syq --version did not return UTF-8") from error
    prefix = "syq "
    if not output.startswith(prefix) or len(output) == len(prefix):
        raise SyqOutputError(f"unexpected syq --version output: {output!r}")
    return output[len(prefix) :]


def _prepare_results_file(results: BinaryIO | None) -> BinaryIO | None:
    if results is None:
        return None
    write = getattr(results, "write", None)
    if not callable(write):
        raise TypeError("results must be a writable binary file-like object")
    try:
        written = write(b"")
    except TypeError as error:
        raise TypeError(
            "results must accept bytes; open text files in binary mode"
        ) from error
    if written not in (None, 0):
        raise TypeError("results.write(b'') returned an invalid byte count")
    return results


def _write_all(stream: BinaryIO, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = stream.write(data[offset:])
        if written is None:
            raise SyqOutputError(
                "results.write() made no progress; nonblocking results sinks "
                "are unsupported"
            )
        if (
            not isinstance(written, int)
            or isinstance(written, bool)
            or written <= 0
            or written > len(data) - offset
        ):
            raise SyqOutputError("results.write() returned an invalid byte count")
        offset += written


def _results_pipe() -> tuple[int, int]:
    """Create a close-on-exec pipe whose descriptors cannot be stdio."""

    read_fd, write_fd = os.pipe()
    try:
        if read_fd <= 2:
            replacement = fcntl.fcntl(read_fd, fcntl.F_DUPFD_CLOEXEC, 3)
            os.close(read_fd)
            read_fd = replacement
        if write_fd <= 2:
            replacement = fcntl.fcntl(write_fd, fcntl.F_DUPFD_CLOEXEC, 3)
            os.close(write_fd)
            write_fd = replacement
    except BaseException:
        os.close(read_fd)
        os.close(write_fd)
        raise
    return read_fd, write_fd


class _ResultsFileWriter:
    """Bounded buffering for a caller-owned validated NDJSON destination."""

    _CHUNK_SIZE = 256 * 1024

    def __init__(self, stream: BinaryIO | None) -> None:
        self.stream = stream
        self.buffer = bytearray()

    def append(self, line: bytes) -> bool:
        if self.stream is None:
            return False
        self.buffer.extend(line)
        self.buffer.append(ord("\n"))
        return len(self.buffer) >= self._CHUNK_SIZE

    def add(self, line: bytes) -> None:
        self.append(line)
        self.drain()

    def drain(self) -> None:
        if self.stream is None or not self.buffer:
            return
        chunk = bytes(self.buffer)
        self.buffer.clear()
        _write_all(self.stream, chunk)

    def finish(self, terminal: bytes) -> None:
        if self.stream is None:
            return
        self.append(terminal)
        self.drain()
        self.flush()

    def flush(self) -> None:
        if self.stream is None:
            return
        flush = getattr(self.stream, "flush", None)
        if callable(flush):
            flush()


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except PermissionError as error:
            # Darwin can report EPERM for a group containing only zombies,
            # including an unreaped leader or an exited descendant waiting
            # for PID 1 to reap it. Wait briefly to reap our leader, then
            # retry until the group vanishes or a live descendant is
            # signalled. A live leader or persistent EPERM stays visible.
            cause = None
            try:
                process.wait(timeout=_REAP_WAIT_TIMEOUT)
            except subprocess.TimeoutExpired as timeout:
                cause = _timeout_error(timeout.cmd, timeout.timeout)
            # Raise outside the handler so the unredacted command cannot
            # survive in the permission error's exception context.
            if cause is not None:
                raise error from cause
            deadline = time.monotonic() + _REAP_RETRY_TIMEOUT
            while True:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    return
                except PermissionError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise
                    time.sleep(min(_REAP_RETRY_INTERVAL, remaining))
    except ProcessLookupError:
        pass


def _remaining(deadline: float | None) -> float | None:
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


def _http_source(value: str) -> bool:
    return value[:8].lower().startswith(("http://", "https://"))


def _timeout_error(argv: Sequence[Argument], timeout: float | None) -> subprocess.TimeoutExpired:
    # TimeoutExpired includes the command in both its message and .cmd.
    # Positional URLs use --src=URL. Named selectors and --from use URL.
    if len(argv) > 1 and argv[1] == "cp":
        argv = tuple(
            "<URL>" if _http_source(os.fsdecode(arg).removeprefix("--src=")) else arg
            for arg in argv
        )
    return subprocess.TimeoutExpired(argv, timeout)


class _LineProcess:
    """An owned process with a bounded line-oriented machine stream."""

    def __init__(
        self,
        argv: tuple[Argument, ...],
        *,
        cwd: PathArgument | None,
        env: Mapping[str, str] | None,
        timeout: float | None,
        machine_output: BinaryIO | None = None,
        stdin: int = subprocess.DEVNULL,
        pass_fds: tuple[int, ...] = (),
    ) -> None:
        self.argv = argv
        self.timeout = timeout
        self._deadline = None if timeout is None else time.monotonic() + timeout
        self._process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdout=(
                subprocess.PIPE
                if machine_output is None
                else subprocess.DEVNULL
            ),
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
            pass_fds=pass_fds,
        )
        assert self._process.stderr is not None
        if machine_output is None:
            assert self._process.stdout is not None
            self._output = self._process.stdout
        else:
            self._output = machine_output
        self._stderr = self._process.stderr
        self._stderr_tail = StderrTail(_MAX_STDERR_BYTES)
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="syq-stderr-drain",
            daemon=True,
        )
        self._stderr_thread.start()
        self._selector = selectors.DefaultSelector()
        self._selector.register(self._output, selectors.EVENT_READ)
        self._buffer = bytearray()
        self._eof = False
        self.returncode: int | None = None
        self.stderr = b""
        self.report_url: str | None = None
        self._closed = False
        self._aborted = False

    @classmethod
    def start_results(
        cls,
        argv: tuple[Argument, ...],
        *,
        cwd: PathArgument | None,
        env: Mapping[str, str] | None,
        timeout: float | None,
        stdin: int = subprocess.DEVNULL,
        pass_fds: tuple[int, ...] = (),
    ) -> _LineProcess:
        read_fd, write_fd = _results_pipe()
        output = os.fdopen(read_fd, "rb", buffering=0)
        command = (*argv, f"--results-fd={write_fd}")
        try:
            try:
                return cls(
                    command,
                    cwd=cwd,
                    env=env,
                    timeout=timeout,
                    machine_output=output,
                    stdin=stdin,
                    pass_fds=(write_fd, *pass_fds),
                )
            except BaseException:
                output.close()
                raise
        finally:
            os.close(write_fd)

    def next_line(self) -> bytes | None:
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                if newline > _MAX_STREAM_LINE_BYTES:
                    raise SyqProtocolError(
                        "syq emitted a machine-output line larger than 16 MiB"
                    )
                line = bytes(self._buffer[:newline])
                del self._buffer[: newline + 1]
                return line
            if self._eof:
                if self._buffer:
                    if len(self._buffer) > _MAX_STREAM_LINE_BYTES:
                        raise SyqProtocolError(
                            "syq emitted a machine-output line larger than 16 MiB"
                        )
                    line = bytes(self._buffer)
                    self._buffer.clear()
                    return line
                return None
            wait = _remaining(self._deadline)
            if wait == 0 or not self._selector.select(wait):
                raise _timeout_error(self.argv, self.timeout)
            chunk = os.read(self._output.fileno(), 64 * 1024)
            if chunk:
                self._buffer.extend(chunk)
                if (
                    len(self._buffer) > _MAX_STREAM_LINE_BYTES
                    and b"\n" not in self._buffer
                ):
                    raise SyqProtocolError(
                        "syq emitted a machine-output line larger than 16 MiB"
                    )
            else:
                self._eof = True

    def finish(self) -> int:
        if self.returncode is not None:
            return self.returncode
        try:
            self.returncode = self._process.wait(timeout=_remaining(self._deadline))
        except subprocess.TimeoutExpired:
            # Raise outside the handler so the original command cannot
            # survive in the redacted timeout's exception context.
            pass
        if self.returncode is None:
            raise _timeout_error(self.argv, self.timeout)
        self._capture_stderr(timeout=_remaining(self._deadline))
        self._close_files()
        return self.returncode

    def abort(self) -> None:
        if self._aborted:
            return
        # Kill the owned group even if the leader just exited: a malformed
        # producer or callback failure must not leave an SSH/helper descendant.
        _kill_process_group(self._process)
        self._aborted = True
        self.returncode = self._process.wait()
        self._capture_stderr()
        self._close_files()

    def _capture_stderr(self, *, timeout: float | None = None) -> None:
        self._stderr_thread.join(timeout)
        if self._stderr_thread.is_alive():
            raise _timeout_error(self.argv, self.timeout)
        self.stderr = bytes(self._stderr_tail)
        self.report_url = self._stderr_tail.report_url

    def _drain_stderr(self) -> None:
        while True:
            chunk = self._stderr.read(64 * 1024)
            if not chunk:
                return
            self._stderr_tail.extend(chunk)

    def _close_files(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._selector.close()
        self._output.close()
        self._stderr.close()


def _values(
    value: Selector | None, *, label: str, max_count: int | None = None,
) -> tuple[Argument, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, os.PathLike)):
        return (_argument(value, label=label),)
    try:
        if max_count is not None:
            value = islice(value, max_count + 1)
        paths = tuple(
            _argument(item, label=f"{label}[{index}]")
            for index, item in enumerate(value)
        )
    except TypeError as error:
        raise TypeError(f"{label} must be a path or iterable of paths") from error
    if max_count is not None and len(paths) > max_count:
        raise SyqInvocationError(f"{label} accepts at most {max_count} paths")
    return paths


def _append_paths(
    argv: list[Argument], option: str, value: Selector | None
) -> int:
    values = _values(value, label=option)
    for item in values:
        _append_path_option(argv, option, item)
    return len(values)


def _append_path_option(
    argv: list[Argument], option: str, value: Argument
) -> None:
    if isinstance(value, bytes) and value.startswith(b"-"):
        argv.append(os.fsencode(option) + b"=" + value)
    elif isinstance(value, str) and value.startswith("-"):
        argv.append(f"{option}={value}")
    else:
        argv.extend((option, value))


def _insert_mapping_option(
    argv: list[Argument], index: int, value: Argument
) -> None:
    # The bundled CLI can predate --mapping-fd. Both spellings of a bare
    # dash read stdin on those builds, even when the SDK supplied a path.
    if value == "-" or value == b"-":
        value = "./-"
    arguments: list[Argument] = []
    _append_path_option(arguments, "--mapping", value)
    argv[index:index] = arguments


def _append_text(argv: list[Argument], option: str, value: object | None) -> None:
    if value is not None:
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise SyqInvocationError(f"{option} must be text or an integer")
        argv.extend((option, str(value)))


def _append_no_udp(argv: list[Argument], no_udp: object) -> None:
    if not isinstance(no_udp, bool):
        raise SyqInvocationError("no_udp must be a boolean")
    if no_udp:
        argv.append("--no-udp")


def _append_remote_arguments(
    argv: list[Argument],
    *,
    data_via: str | Sequence[str],
    link: str | Sequence[str],
    coordinate_at: str | None,
    rsh: str | None,
    pscope: PathArgument | None,
    syq_path: str | os.PathLike[str] | None,
    no_bootstrap: bool,
    no_tcp_encryption: bool,
    no_tcp: bool,
    no_udp: bool,
    tcp_ports: str | None,
    tcp_congestion: str | None,
    peer_auth: str | None,
) -> None:
    for values, name in ((data_via, "data-via"), (link, "link")):
        if isinstance(values, str):
            values = (values,)
        if not isinstance(values, Sequence) or isinstance(values, (bytes, bytearray)):
            raise SyqInvocationError(f"--{name} requires text or a sequence of strings")
        for value in values:
            if not isinstance(value, str) or not value:
                raise SyqInvocationError(f"--{name} requires nonempty text")
            argv.extend((f"--{name}", _text_value(value, label=name)))
    if coordinate_at is not None:
        if coordinate_at not in {"auto", "local", "src", "dst"}:
            raise SyqInvocationError(
                "--coordinate-at must be auto, local, src, or dst"
            )
        argv.extend(("--coordinate-at", coordinate_at))
    # The native parser decides whether this SSH command supports persistence.
    # Keeping its option grammar here too would reject valid scoped SSH routes.
    if rsh is not None:
        argv.extend(("--rsh", _text_arg(rsh, label="rsh")))
    if pscope is not None:
        _append_path_option(
            argv, "--pscope", _argument(pscope, label="pscope")
        )
    if syq_path is not None:
        _append_path_option(
            argv, "--syq-path", _text_arg(syq_path, label="syq_path")
        )
    for enabled, option in (
        (no_bootstrap, "--no-bootstrap"),
        (no_tcp_encryption, "--no-tcp-encryption"),
        (no_tcp, "--no-tcp"),
    ):
        if enabled:
            argv.append(option)
    _append_no_udp(argv, no_udp)
    if tcp_ports is not None:
        argv.extend(("--tcp-ports", _text_arg(tcp_ports, label="tcp_ports")))
    if tcp_congestion is not None:
        argv.extend(
            (
                "--tcp-congestion",
                _text_arg(tcp_congestion, label="tcp_congestion"),
            )
        )
    if peer_auth is not None:
        if peer_auth not in {"restricted", "broker", "own-credentials", "full-agent"}:
            raise SyqInvocationError(
                "--peer-auth must be restricted, broker, own-credentials, or full-agent"
            )
        argv.extend(("--peer-auth", peer_auth))


def _nonnegative_integer(value: int | None, *, option: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise SyqInvocationError(f"{option} must be a non-negative integer")
    return value


def _positive_integer(value: int | None, *, option: str) -> int | None:
    value = _nonnegative_integer(value, option=option)
    if value == 0:
        raise SyqInvocationError(f"{option} must be positive")
    return value


def _map_options(argv: list[Argument], *, include: Iterable[str] | None,
                 rsh: str | None, syq_path: str | os.PathLike[str] | None,
                 no_bootstrap: bool, pscope: PathArgument | None) -> None:
    if include is not None:
        if isinstance(include, (str, bytes)):
            raise SyqInvocationError("include must be an iterable of field names")
        for field in include:
            if field not in {"kind", "size", "mtime", "s3_last_modified"}:
                raise SyqInvocationError(f"unknown mapping field: {field!r}")
            argv.append("--include=" + field)
    if rsh is not None:
        argv.append("--rsh=" + _text_arg(rsh, label="rsh"))
    if syq_path is not None:
        argv.append("--syq-path=" + _text_arg(syq_path, label="syq_path"))
    if pscope is not None:
        _append_path_option(argv, "--pscope", _argument(pscope, label="pscope"))
    if no_bootstrap:
        argv.append("--no-bootstrap")


def _s3_retries(value: int | None) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100:
        raise SyqInvocationError("s3_retries must be an integer from 0 to 100")
    return value


def _s3_arguments(
    argv: list[Argument], endpoint: str | None, region: str | None,
    profile: str | None, headers: Iterable[str] | None, retries: int | None,
) -> None:
    for option, value in (("s3_endpoint", endpoint), ("s3_region", region), ("s3_profile", profile)):
        if value is not None:
            argv.append("--" + option.replace("_", "-") + "=" + _text_arg(value, label=option))
    if headers is not None:
        if isinstance(headers, (str, bytes)):
            raise SyqInvocationError("s3_header must be an iterable of header strings")
        for header in headers:
            argv.append("--s3-header=" + _text_arg(header, label="s3_header"))
    retries = _s3_retries(retries)
    if retries is not None:
        argv.append(f"--s3-retries={retries}")


def _append_copy_version(argv: list[Argument], version: object) -> None:
    if not isinstance(version, str) or not version:
        raise SyqInvocationError("s3_version_id must be nonempty text")
    argv.append("--s3-version-id=" + _text_value(version, label="s3_version_id"))


def _s3_write_arguments(
    argv: list[Argument],
    headers: Iterable[str] | None,
    directory_markers: str | None = None,
) -> None:
    if headers is not None:
        if isinstance(headers, (str, bytes)):
            raise SyqInvocationError("s3_write_header must be an iterable of header strings")
        for header in headers:
            argv.append("--s3-write-header=" + _text_arg(header, label="s3_write_header"))
    if directory_markers is not None:
        if not isinstance(directory_markers, str) or directory_markers not in {
            "all",
            "empty",
            "none",
        }:
            raise SyqInvocationError(
                "s3_directory_markers must be 'all', 'empty', or 'none'"
            )
        argv.append(f"--s3-directory-markers={directory_markers}")


def _warn_only_existing(only_existing: bool) -> None:
    if only_existing:
        warnings.warn(
            "only_existing: unsupported and may be removed without notice",
            FutureWarning,
            stacklevel=3,
        )


def _append_ignore_arguments(
    argv: list[Argument],
    *,
    ignore: IgnoreSelector | None,
    ignore_from: Selector | None,
) -> None:
    if ignore is not None:
        rules = (ignore,) if isinstance(ignore, (str, IgnoreFrom)) else tuple(ignore)
        for rule in rules:
            if isinstance(rule, IgnoreFrom):
                _append_path_option(
                    argv,
                    "--ignore-from",
                    _argument(rule.path, label="--ignore-from"),
                )
            elif isinstance(rule, str):
                _append_path_option(argv, "--ignore", _argument(rule, label="--ignore"))
            else:
                raise SyqInvocationError(
                    "--ignore entries must be text or syq.IgnoreFrom"
                )
    _append_paths(argv, "--ignore-from", ignore_from)


def _append_snapshot_arguments(
    argv: list[Argument], link_dest: Selector | None, dedupe: bool, in_place: str | None,
) -> None:
    directories = _values(link_dest, label="link_dest", max_count=20)
    if directories and in_place is not None:
        raise SyqInvocationError("link_dest conflicts with in_place")
    if not isinstance(dedupe, bool):
        raise SyqInvocationError("dedupe must be a boolean")
    for directory in directories:
        if not directory:
            raise SyqInvocationError("link_dest requires nonempty directory paths")
        _append_path_option(argv, "--link-dest", directory)
    if dedupe:
        # The CLI checks for --link-dest after applying SYQ_CP_OPTIONS.
        argv.append("--dedupe")


def _prepare_move_results(
    argv: list[Argument], results: BinaryIO | None, *, local_paths: bool,
) -> int:
    """Let mv apply its native overlap checks to a file behind the SDK pipe."""
    _prepare_results_file(results)
    if results is None or not local_paths:
        return subprocess.DEVNULL
    try:
        fd = results.fileno()
    except (AttributeError, io.UnsupportedOperation):
        return subprocess.DEVNULL
    metadata = os.fstat(fd)
    if not stat.S_ISREG(metadata.st_mode):
        return subprocess.DEVNULL
    # Another name inside a moved tree would escape the path ancestry check.
    if metadata.st_nlink > 1:
        raise SyqInvocationError(
            "mv results must not have multiple hard links because another name "
            "could be inside the move"
        )
    # Use the otherwise idle stdin slot so only the child duplicates the
    # descriptor. Closing a duplicate here would discard the caller's POSIX
    # record locks on the file, even though its original fd stays open.
    argv.insert(1, "--sdk-results-on-stdin")
    return fd


def _move_arguments(
    sources: tuple[PathArgument, ...],
    *,
    compare: str | None,
    if_exists: str | None,
    s3_endpoint: str | None,
    s3_region: str | None,
    s3_profile: str | None,
    s3_header: Iterable[str] | None,
    s3_retries: int | None,
    s3_write_header: Iterable[str] | None,
    s3_directory_markers: str | None,
    auth_from: str | None,
    coordinate_at: str | None,
    rsh: str | None,
    pscope: PathArgument | None,
    syq_path: str | os.PathLike[str] | None,
    no_bootstrap: bool,
    no_tcp_encryption: bool,
    no_tcp: bool,
    no_udp: bool,
    tcp_ports: str | None,
    tcp_congestion: str | None,
    peer_auth: str | None,
    **copy_options,
) -> list[Argument]:
    if compare in ("size", "metadata"):
        raise SyqInvocationError("mv requires a content digest for compare")
    if if_exists is not None and if_exists not in {"error-if-different", "error", "update"}:
        raise SyqInvocationError("mv if_exists must be error-if-different, error, or update")
    if s3_directory_markers == "none":
        raise SyqInvocationError("mv must preserve empty directories")
    argv, source_count, _ = _copy_arguments(
        "mv", sources, compare=compare, if_exists=if_exists, prune=False, only_existing=False,
        ignore=None, ignore_from=None, max_delete=None, **copy_options,
    )
    if not source_count:
        raise SyqInvocationError("syq mv needs a source selector")
    _s3_arguments(argv, s3_endpoint, s3_region, s3_profile, s3_header, s3_retries)
    _s3_write_arguments(argv, s3_write_header, s3_directory_markers)
    if auth_from is not None:
        argv.extend(("--auth-from", _text_arg(auth_from, label="auth_from")))
    _append_remote_arguments(
        argv, data_via=(), link=(),
        coordinate_at=coordinate_at, rsh=rsh, pscope=pscope, syq_path=syq_path,
        no_bootstrap=no_bootstrap, no_tcp_encryption=no_tcp_encryption, no_tcp=no_tcp,
        no_udp=no_udp, tcp_ports=tcp_ports, tcp_congestion=tcp_congestion,
        peer_auth=peer_auth,
    )
    return argv


def _copy_arguments(
    command: str,
    sources: tuple[PathArgument, ...],
    *,
    src: Selector | None,
    srcs_in: Selector | None,
    src_non_dir: Selector | None,
    src_dir: Selector | None,
    from_: str | None,
    cwd: PathArgument | None,
    root: PathArgument | None,
    follow: bool,
    follow_src: bool,
    follow_dst: bool,
    to: str | None,
    into: PathArgument | None,
    into_new: PathArgument | None,
    into_existing: PathArgument | None,
    as_: PathArgument | None,
    as_new: PathArgument | None,
    as_existing: PathArgument | None,
    prune: bool,
    dry_run: bool,
    compare: str | None,
    if_exists: str | None,
    only_existing: bool,
    no_compress: bool,
    resource_limits: str | None,
    performance_tuning: str | None,
    receiver_max_entries: int | None,
    receiver_max_bytes: str | int | None,
    ignore: IgnoreSelector | None,
    ignore_from: Selector | None,
    copy_metadata: str | Iterable[str] | None,
    open_noatime: bool,
    sparse: bool,
    in_place: str | None,
    max_delete: int | None,
    link_dest: Selector | None = None,
    dedupe: bool = False,
    s3_version_id: str | None = None,
    inplace: None = None,
    prune_before: bool = False,
    widen_dirs: str | None = None,
    transfer_strategy: str | None = None,
    hash_or_copy: bool = False,
    integrity_checking: str | None = None,
    allow_missing_placement: bool = False,
    mapping: bool = False,
    where: str | None = None,
    copy_if: str | None = None,
) -> tuple[list[Argument], int, int]:
    argv: list[Argument] = [command]
    _append_text(argv, "--where", where)
    _append_text(argv, "--copy-if", copy_if)
    source_count = 0
    contents_count = 0
    directory_count = 0
    for index, source in enumerate(sources):
        value = _argument(source, label=f"sources[{index}]")
        argv.append(b"--src=" + value if isinstance(value, bytes) else f"--src={value}")
        source_count += 1
    for option, value in (
        ("--src", src),
        ("--srcs-in", srcs_in),
        ("--src-non-dir", src_non_dir),
        ("--src-dir", src_dir),
    ):
        appended = _append_paths(argv, option, value)
        source_count += appended
        if option == "--srcs-in":
            contents_count += appended
        elif option == "--src-dir":
            directory_count += appended
    if s3_version_id is not None:
        if mapping or source_count != 1 or contents_count or directory_count:
            raise SyqInvocationError("s3_version_id requires one exact source key")
        _append_copy_version(argv, s3_version_id)
    if from_ is not None:
        endpoint = _text_arg(from_, label="from_")
        argv.extend(("--from", endpoint))
        # A download URL selects the file itself, with no separate path.
        if command == "cp" and _http_source(endpoint):
            source_count += 1
    if cwd is not None and root is not None:
        raise SyqInvocationError("cwd and root are mutually exclusive")
    if cwd is not None:
        _append_path_option(argv, "--cwd", _argument(cwd, label="cwd"))
    if root is not None:
        _append_path_option(argv, "--root", _argument(root, label="root"))
    if follow:
        argv.append("--follow")
    if follow_src:
        argv.append("--follow-src")
    source_end = len(argv)
    if follow_dst:
        argv.append("--follow-dst")
    if to is not None:
        argv.extend(("--to", _text_arg(to, label="to")))
    placements = [
        ("--into", into),
        ("--into-new", into_new),
        ("--into-existing", into_existing),
        ("--as", as_),
        ("--as-new", as_new),
        ("--as-existing", as_existing),
    ]
    selected_placements = [
        (name, value) for name, value in placements if value is not None
    ]
    if command != "map" and len(selected_placements) != 1 and not (allow_missing_placement and not selected_placements):
        raise SyqInvocationError(
            "exactly one of --into, --into-new, --into-existing, --as, "
            "--as-new, or --as-existing is required"
        )
    if command == "map" and len(selected_placements) > 1:
        raise SyqInvocationError("mapping placement options conflict")
    for option, value in selected_placements:
        assert value is not None
        _append_path_option(argv, option, _argument(value, label=option))
        if option.startswith("--as") and source_count and (
            source_count != 1 or contents_count
        ):
            raise SyqInvocationError(
                "--as, --as-new, and --as-existing require exactly one "
                "ordinary source object"
            )
    if widen_dirs is not None:
        if widen_dirs not in {"none", "rsync", "all"}:
            raise SyqInvocationError("widen_dirs must be none, rsync, or all")
        argv.append(f"--widen-dirs={widen_dirs}")
    if prune or prune_before:
        argv.append("--prune-before" if prune_before else "--prune")
    if dry_run:
        argv.append("--dry-run")
    if compare is not None and hash_or_copy:
        raise SyqInvocationError("compare conflicts with hash_or_copy")
    _append_text(argv, "--compare", compare)
    if hash_or_copy:
        argv.append("--hash-or-copy")
    _append_text(argv, "--integrity-checking", integrity_checking)
    _warn_only_existing(only_existing)
    if if_exists is not None and if_exists not in {"error-if-different", "error", "keep", "update", "update-if-older"}:
        raise SyqInvocationError("if_exists must be error-if-different, error, keep, update, or update-if-older")
    if only_existing and (into_new is not None or as_new is not None):
        raise SyqInvocationError("only_existing conflicts with into_new and as_new")
    if command in {"cp", "mv"} and if_exists is not None:
        argv.append(f"--if-exists={if_exists}")
    if only_existing:
        argv.append("--only-existing")
    if no_compress:
        argv.append("--no-compress")
    _append_text(argv, "--resource-limits", resource_limits)
    _append_text(argv, "--performance-tuning", performance_tuning)
    _append_text(argv, "--transfer-strategy", transfer_strategy)
    receiver_max_entries = _nonnegative_integer(
        receiver_max_entries, option="--receiver-max-entries"
    )
    if receiver_max_entries is not None:
        argv.extend(("--receiver-max-entries", str(receiver_max_entries)))
    _append_text(argv, "--receiver-max-bytes", receiver_max_bytes)
    ignore_start = len(argv)
    _append_ignore_arguments(argv, ignore=ignore, ignore_from=ignore_from)
    if mapping and len(argv) != ignore_start:
        raise SyqInvocationError(
            "--mapping cannot be combined with --ignore or --ignore-from; "
            "filter the mapping entries instead"
        )
    if copy_metadata is not None:
        attributes = (copy_metadata,) if isinstance(copy_metadata, str) else tuple(copy_metadata)
        for attribute in attributes:
            if attribute not in {"mtime", "times", "permissions", "ownership", "specials", "hardlinks", "acls", "xattrs", "atimes", "crtimes", "content-type", "content-encoding", "content-language", "content-disposition", "cache-control", "expires", "website-redirect", "user-metadata", "tags", "storage-class"}:
                raise SyqInvocationError(
                    "--copy-metadata must contain mtime, times, permissions, ownership, specials, hardlinks, acls, xattrs, atimes, crtimes, content-type, content-encoding, content-language, content-disposition, cache-control, expires, website-redirect, user-metadata, tags, or storage-class"
                )
            _append_path_option(argv, "--copy-metadata", attribute)
    if open_noatime:
        argv.append("--open-noatime")
    if sparse:
        argv.append("--sparse")
    _append_snapshot_arguments(argv, link_dest, dedupe, in_place)
    if inplace is not None:
        raise SyqInvocationError(
            'inplace= is no longer supported: use in_place="new", which writes only new '
            "files in place and replaces existing files through a staging file, or "
            'in_place="update", which also updates existing files in place, as '
            "inplace= did, where syq can vouch for them"
        )
    if in_place is not None:
        if in_place not in ("new", "update"):
            raise SyqInvocationError("in_place must be new or update")
        argv.append(f"--in-place={in_place}")
    max_delete = _nonnegative_integer(max_delete, option="--max-delete")
    if max_delete is not None:
        if not (prune or prune_before):
            raise SyqInvocationError("--max-delete requires --prune or --prune-before")
        argv.extend(("--max-delete", str(max_delete)))
    return argv, source_count, source_end


def _rm_arguments(
    sources: tuple[PathArgument, ...],
    *,
    src: Selector | None,
    srcs_in: Selector | None,
    src_non_dir: Selector | None,
    src_dir: Selector | None,
    on: str | None,
    s3_endpoint: str | None = None,
    s3_region: str | None = None,
    s3_profile: str | None = None,
    auth_from: str | None = None,
    s3_header: Iterable[str] | None = None,
    s3_retries: int | None = None,
    s3_all_versions: bool = False,
    s3_version_id: str | None = None,
    cwd: PathArgument | None,
    root: PathArgument | None,
    follow: bool,
    follow_src: bool,
    dry_run: bool,
    performance_tuning: str | None,
    syq_path: str | os.PathLike[str] | None,
    no_bootstrap: bool,
    pscope: PathArgument | None,
) -> tuple[list[Argument], int]:
    argv: list[Argument] = ["rm"]
    source_count = 0
    for index, source in enumerate(sources):
        value = _argument(source, label=f"sources[{index}]")
        argv.append(b"--src=" + value if isinstance(value, bytes) else f"--src={value}")
        source_count += 1
    for option, value in (
        ("--src", src),
        ("--srcs-in", srcs_in),
        ("--src-non-dir", src_non_dir),
        ("--src-dir", src_dir),
    ):
        source_count += _append_paths(argv, option, value)
    if source_count == 0:
        raise SyqInvocationError("syq rm needs at least one source selector")
    if on is not None:
        argv.extend(("--on", _text_arg(on, label="on")))
    if cwd is not None and root is not None:
        raise SyqInvocationError("cwd and root are mutually exclusive")
    if cwd is not None:
        _append_path_option(argv, "--cwd", _argument(cwd, label="cwd"))
    if root is not None:
        _append_path_option(argv, "--root", _argument(root, label="root"))
    if follow:
        argv.append("--follow")
    if follow_src:
        argv.append("--follow-src")
    if dry_run:
        argv.append("--dry-run")
    _append_text(argv, "--performance-tuning", performance_tuning)
    if on is None and (syq_path is not None or no_bootstrap):
        raise SyqInvocationError(
            "syq_path and no_bootstrap apply only to a remote removal endpoint"
        )
    if syq_path is not None and no_bootstrap:
        raise SyqInvocationError("syq_path and no_bootstrap conflict")
    if syq_path is not None:
        _append_path_option(
            argv, "--syq-path", _text_arg(syq_path, label="syq_path")
        )
    if no_bootstrap:
        argv.append("--no-bootstrap")
    if pscope is not None:
        _append_path_option(
            argv, "--pscope", _argument(pscope, label="pscope")
        )
    is_s3 = on is not None and on.startswith("s3://")
    if auth_from is not None and on is None:
        raise SyqInvocationError("auth_from requires an SSH or S3 removal endpoint")
    if not is_s3 and (
        s3_all_versions or s3_version_id is not None
        or any(v is not None for v in (s3_endpoint, s3_region, s3_profile, s3_header, s3_retries))
    ):
        raise SyqInvocationError("S3 removal options require on='s3://BUCKET'")
    if s3_all_versions and s3_version_id is not None:
        raise SyqInvocationError("s3_all_versions and s3_version_id are mutually exclusive")
    if s3_version_id is not None and (
        not s3_version_id or source_count != 1
        or src_dir is not None or srcs_in is not None
    ):
        raise SyqInvocationError("s3_version_id requires one exact key and a nonempty version ID")
    _s3_arguments(argv, s3_endpoint, s3_region, s3_profile, s3_header, s3_retries)
    if auth_from is not None:
        argv.extend(("--auth-from", _text_arg(auth_from, label="auth_from")))
    if s3_all_versions:
        argv.append("--s3-all-versions")
    if s3_version_id is not None:
        argv.append("--s3-version-id=" + _text_arg(s3_version_id, label="s3_version_id"))
    return argv, source_count


def _find_arguments(
    command: str,
    paths: tuple[PathArgument, ...],
    *,
    on: str | None,
    cwd: PathArgument | None,
    root: PathArgument | None,
    follow: bool,
    follow_src: bool,
    depth: int | None,
    sort: str | None,
    limit: int | None,
    ignore: IgnoreSelector | None,
    ignore_from: Selector | None,
    where: str | None,
    include: Iterable[str] | None,
    performance_tuning: str | None,
    rsh: str | None,
    syq_path: str | os.PathLike[str] | None,
    no_bootstrap: bool,
    auth_from: str | None,
    pscope: PathArgument | None,
    s3_endpoint: str | None,
    s3_region: str | None,
    s3_profile: str | None,
    s3_header: Iterable[str] | None,
    s3_retries: int | None,
) -> list[Argument]:
    argv: list[Argument] = [command, "--json"]
    on_text: str | None = None
    if on is not None:
        on_text = _text_value(on, label="on")
        if not on_text:
            raise SyqInvocationError("on may not be empty")
        _append_path_option(argv, "--on", on_text)
    is_s3 = on_text is not None and on_text.startswith("s3://")
    is_ssh = on_text is not None and not is_s3
    if cwd is not None and root is not None:
        raise SyqInvocationError("cwd and root are mutually exclusive")
    if cwd is not None:
        _append_path_option(argv, "--cwd", _argument(cwd, label="cwd"))
    if root is not None:
        _append_path_option(argv, "--root", _argument(root, label="root"))
    for name, flag in (
        ("follow", follow),
        ("follow_src", follow_src),
        ("no_bootstrap", no_bootstrap),
    ):
        if not isinstance(flag, bool):
            raise SyqInvocationError(f"{name} must be a boolean")
    if is_s3 and (follow or follow_src):
        raise SyqInvocationError("follow and follow_src require a filesystem endpoint")
    if follow:
        argv.append("--follow")
    if follow_src:
        argv.append("--follow-src")
    if sort is not None:
        _append_path_option(argv, "--sort", _text_arg(sort, label="sort"))
    limit = _nonnegative_integer(limit, option="--limit")
    if limit is not None:
        argv.extend(("--limit", str(limit)))
    depth = _positive_integer(depth, option="--depth")
    if depth is not None:
        argv.extend(("--depth", str(depth)))
    _append_ignore_arguments(argv, ignore=ignore, ignore_from=ignore_from)
    if where is not None:
        if not isinstance(where, str):
            raise SyqInvocationError("--where must be a string")
        if "\0" in where:
            raise ValueError("where may not contain NUL")
        _append_path_option(argv, "--where", where)
    if include is not None:
        if isinstance(include, (str, bytes)):
            raise SyqInvocationError("include must be an iterable of field names")
        fields = tuple(include)
        if not fields:
            raise SyqInvocationError("include must contain at least one field name")
        for field in fields:
            if not isinstance(field, str) or field not in _FIND_INCLUDE_FIELDS:
                raise SyqInvocationError(f"unknown find field: {field!r}")
            if not is_s3 and field in {"s3_last_modified", "etag"}:
                raise SyqInvocationError(
                    f"include field {field!r} requires an S3 endpoint (on='s3://BUCKET')"
                )
            if is_s3 and field in {"ctime", "link_target"}:
                raise SyqInvocationError(
                    f"include field {field!r} requires a filesystem endpoint"
                )
            argv.append("--include=" + field)
    if performance_tuning is not None:
        if not is_s3:
            raise SyqInvocationError(
                "performance_tuning applies only to S3 listings (on='s3://BUCKET')"
            )
        if not isinstance(performance_tuning, str):
            raise SyqInvocationError("--performance-tuning must be a string")
        if "\0" in performance_tuning:
            raise ValueError("performance_tuning may not contain NUL")
        _append_path_option(argv, "--performance-tuning", performance_tuning)
    if not is_ssh and (
        auth_from is not None
        or rsh is not None
        or syq_path is not None
        or no_bootstrap
        or pscope is not None
    ):
        raise SyqInvocationError(
            "auth_from, rsh, syq_path, no_bootstrap, and pscope require an SSH endpoint"
        )
    if syq_path is not None and no_bootstrap:
        raise SyqInvocationError("syq_path and no_bootstrap conflict")
    if rsh is not None:
        _append_path_option(argv, "--rsh", _text_value(rsh, label="rsh"))
    if syq_path is not None:
        _append_path_option(
            argv, "--syq-path", _text_value(syq_path, label="syq_path")
        )
    if no_bootstrap:
        argv.append("--no-bootstrap")
    if auth_from is not None:
        _append_path_option(
            argv, "--auth-from", _text_value(auth_from, label="auth_from")
        )
    if pscope is not None:
        _append_path_option(
            argv, "--pscope", _argument(pscope, label="pscope")
        )
    if not is_s3 and any(
        value is not None
        for value in (s3_endpoint, s3_region, s3_profile, s3_header, s3_retries)
    ):
        raise SyqInvocationError("S3 listing options require on='s3://BUCKET'")
    _s3_arguments(argv, s3_endpoint, s3_region, s3_profile, s3_header, s3_retries)
    path_values = tuple(
        _argument(path, label=f"paths[{index}]")
        for index, path in enumerate(paths)
    )
    if path_values:
        argv.append("--")
        argv.extend(path_values)
    return argv


def _next_stream_entry(
    process: _LineProcess,
    command: str,
    parse: Callable[[bytes], _T],
) -> _T:
    try:
        line = process.next_line()
        if line is None:
            returncode = process.finish()
            if returncode != 0:
                raise SyqProtocolError(
                    f"syq {command} exited with status {returncode}",
                    returncode=returncode,
                    stderr=process.stderr,
                )
            raise StopIteration
        return parse(line)
    except StopIteration:
        raise
    except BaseException as error:
        process.abort()
        if isinstance(error, SyqProtocolError):
            error.returncode = process.returncode
            error.stderr = process.stderr
            error.report_url = process.report_url
        raise


def _mapping_line(entry: MappingEntry, *, index: int) -> bytes:
    if not isinstance(entry, MappingEntry):
        raise TypeError(f"mapping[{index}] must be a MappingEntry")
    return (
        json.dumps(
            _mapping_json(entry, stream_id=index),
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        + b"\n"
    )


def _write_mapping_manifest(
    manifest: BinaryIO, mapping: Iterable[MappingEntry]
) -> tuple[dict[int, MappingEntry], bool]:
    callbacks = {}
    named_destination = False
    for index, entry in enumerate(mapping):
        manifest.write(_mapping_line(entry, index=index))
        named_destination |= not isinstance(entry.dst, StreamDestination)
        if isinstance(entry.src, StreamSource) or isinstance(entry.dst, StreamDestination):
            callbacks[index] = entry
    manifest.flush()
    return callbacks, named_destination


class MapStream(FileMapping):
    """A context-managed, streaming ``syq map`` result."""

    def __init__(
        self, process: _LineProcess, cwd: PathArgument, *,
        confined: bool = False, follow_src: bool = False, from_: str | None = None,
        connection: _Connection = _Connection(),
    ) -> None:
        super().__init__(
            (), cwd=None if confined else cwd,
            root=cwd if confined else None, follow_src=follow_src, from_=from_,
            **connection.arguments(),
        )
        self._process = process
        self._complete = False

    def __iter__(self) -> MapStream:
        if self._complete:
            raise SyqInvocationError("mapping stream is closed or exhausted")
        return self

    def __next__(self) -> MappingEntry:
        if self._complete:
            raise StopIteration
        try:
            return _next_stream_entry(self._process, "map", parse_mapping_line)
        except BaseException:
            self._complete = True
            raise

    def close(self) -> None:
        if not self._complete:
            self._process.abort()
            self._complete = True

    def __enter__(self) -> MapStream:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class FindStream(Iterator[FindEntry]):
    """A context-managed, streaming ``syq find`` or ``syq ls`` result."""

    def __init__(self, process: _LineProcess, *, command: str = "find") -> None:
        self._process = process
        self._command = command
        self._complete = False

    def __iter__(self) -> FindStream:
        if self._complete:
            raise SyqInvocationError(f"{self._command} stream is closed or exhausted")
        return self

    def __next__(self) -> FindEntry:
        if self._complete:
            raise StopIteration
        try:
            return _next_stream_entry(
                self._process, self._command, parse_find_line
            )
        except BaseException:
            self._complete = True
            raise

    def close(self) -> None:
        if not self._complete:
            self._process.abort()
            self._complete = True

    def __enter__(self) -> FindStream:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class Client:
    """A configured synchronous client for syq's native command surface."""

    def __init__(
        self,
        *,
        executable: str | os.PathLike[str] | None = None,
        cache_dir: str | os.PathLike[str] | None = None,
        process_cwd: PathArgument | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> None:
        self._executable = (
            None if executable is None else _text_arg(executable, label="executable")
        )
        self._cache_dir = cache_dir
        self.process_cwd = process_cwd
        self.env = env
        self.timeout = timeout

    def _executable_value(self) -> str:
        if self._executable is not None:
            return self._executable
        if self._cache_dir is None:
            return os.fspath(bundled_executable())
        return os.fspath(managed_executable(cache_dir=self._cache_dir))

    def run(
        self,
        args: Sequence[PathArgument],
        *,
        check: bool = True,
        cwd: PathArgument | None = None,
        env: Mapping[str, str] | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
        input: bytes | None = None,
    ) -> Result:
        return run(
            args,
            executable=self._executable_value(),
            check=check,
            cwd=self.process_cwd if cwd is None else cwd,
            env=self.env if env is None else env,
            timeout=resolve_timeout(timeout, self.timeout),
            input=input,
        )

    def open_writer(
        self,
        *,
        as_: PathArgument | None = None,
        as_new: PathArgument | None = None,
        as_existing: PathArgument | None = None,
        to: str | None = None,
        follow_dst: bool = False,
        rsh: str | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        pscope: PathArgument | None = None,
        no_bootstrap: bool = False,
        no_compress: bool = False,
        no_tcp: bool = False,
        no_udp: bool = False,
        no_tcp_encryption: bool = False,
        tcp_ports: str | None = None,
        tcp_congestion: str | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        auth_from: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        s3_write_header: Iterable[str] | None = None,
        performance_tuning: str | None = None,
        resource_limits: str | None = None,
        integrity_checking: str | None = None,
        if_exists: str | None = None,
        only_existing: bool = False,
        dry_run: bool = False,
        stats: bool = False,
        verbose: int = 0,
        quiet: bool = False,
        progress: bool = False,
        no_progress: bool = False,
        timeout: Timeout = CLIENT_DEFAULT,
    ) -> StreamWriter:
        """Write one object, committing on successful context exit."""
        from ._streams import _Process, arguments, StreamWriter
        argv = arguments(
            executable=self._executable_value(), writing=True, path=as_, endpoint=to,
            options=dict(if_exists=if_exists, only_existing=only_existing, dry_run=dry_run, as_new=as_new, as_existing=as_existing,
                         rsh=rsh, syq_path=syq_path, pscope=pscope,
                         no_bootstrap=no_bootstrap, no_compress=no_compress,
                         no_tcp=no_tcp, no_udp=no_udp, no_tcp_encryption=no_tcp_encryption,
                         tcp_ports=tcp_ports, tcp_congestion=tcp_congestion,
                         s3_endpoint=s3_endpoint, s3_region=s3_region,
                         s3_profile=s3_profile, s3_header=s3_header, s3_retries=s3_retries,
                         s3_write_header=s3_write_header,
                         auth_from=auth_from,
                         resource_limits=resource_limits, integrity_checking=integrity_checking,
                         stats=stats, verbose=verbose,
                         quiet=quiet, progress=progress, no_progress=no_progress,
                         performance_tuning=performance_tuning, follow_dst=follow_dst),
        )
        stream = StreamWriter(_Process(argv, writing=True, cwd=self.process_cwd, env=self.env,
                                    timeout=resolve_timeout(timeout, self.timeout), dry_run=dry_run))
        stream._wait_prepared()
        return stream

    def open_reader(
        self,
        src: PathArgument,
        *,
        from_: str | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow_src: bool = False,
        rsh: str | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        pscope: PathArgument | None = None,
        no_bootstrap: bool = False,
        no_compress: bool = False,
        no_tcp: bool = False,
        no_udp: bool = False,
        no_tcp_encryption: bool = False,
        tcp_ports: str | None = None,
        tcp_congestion: str | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        auth_from: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        s3_version_id: str | None = None,
        performance_tuning: str | None = None,
        resource_limits: str | None = None,
        integrity_checking: str | None = None,
        if_exists: str | None = None,
        only_existing: bool = False,
        dry_run: bool = False,
        stats: bool = False,
        verbose: int = 0,
        quiet: bool = False,
        progress: bool = False,
        no_progress: bool = False,
        timeout: Timeout = CLIENT_DEFAULT,
    ) -> StreamReader:
        """Read one object; context exit drains and verifies the transfer."""
        from ._streams import _Process, arguments, StreamReader
        argv = arguments(
            executable=self._executable_value(), writing=False, path=src, endpoint=from_,
            options=dict(if_exists=if_exists, only_existing=only_existing, dry_run=dry_run, cwd=cwd, root=root,
                         rsh=rsh, syq_path=syq_path, pscope=pscope,
                         no_bootstrap=no_bootstrap, no_compress=no_compress,
                         no_tcp=no_tcp, no_udp=no_udp, no_tcp_encryption=no_tcp_encryption,
                         tcp_ports=tcp_ports, tcp_congestion=tcp_congestion,
                         s3_endpoint=s3_endpoint, s3_region=s3_region,
                         s3_profile=s3_profile, s3_header=s3_header, s3_retries=s3_retries,
                         s3_version_id=s3_version_id, auth_from=auth_from,
                         resource_limits=resource_limits, integrity_checking=integrity_checking,
                         stats=stats, verbose=verbose,
                         quiet=quiet, progress=progress, no_progress=no_progress,
                         performance_tuning=performance_tuning, follow_src=follow_src),
        )
        stream = StreamReader(_Process(argv, writing=False, cwd=self.process_cwd, env=self.env,
                                    timeout=resolve_timeout(timeout, self.timeout), dry_run=dry_run))
        return stream

    def version(self) -> str:
        """Return the selected syq executable's version."""

        return _version_from_result(self.run(["--version"]))

    def _typed(
        self,
        argv: list[Argument],
        *,
        mode: str,
        prune: bool,
        mapping: bool,
        dry_run: bool,
        selectors_total: int | None,
        on_event: Callable[[AutomationEvent], object] | None,
        results: BinaryIO | None,
        timeout: Timeout,
        check: bool,
        callbacks: Callbacks | None = None,
        stdin: int = subprocess.DEVNULL,
    ) -> OperationSummary:
        if callbacks is not None:
            argv = [*argv, f"--stream-mapping-fd={callbacks.child.fileno()}"]
            if callbacks.argument is not None:
                argv.append(f"--stream-concurrency={callbacks.argument}")
        command = (self._executable_value(), *argv)
        process = _LineProcess.start_results(
            command,
            cwd=self.process_cwd,
            env=self.env,
            timeout=resolve_timeout(timeout, self.timeout),
            stdin=stdin,
            pass_fds=() if callbacks is None else (callbacks.child.fileno(),),
        )
        if callbacks is not None:
            callbacks.attach(process._process)
        writer = _ResultsFileWriter(results)
        decoder = AutomationDecoder(
            mode=mode,
            prune=prune,
            mapping=mapping,
            dry_run=dry_run,
            selectors_total=selectors_total,
            stream_entries=None if callbacks is None else set(callbacks.entries),
        )
        terminal_line: bytes | None = None
        try:
            while True:
                line = process.next_line()
                if line is None:
                    break
                event = decoder.feed(line)
                if isinstance(event, OperationSummary):
                    terminal_line = line
                else:
                    writer.add(line)
                if event is not None and on_event is not None:
                    on_event(event)
            returncode = process.finish()
            if callbacks is not None:
                callbacks.close(abort=False)
                callbacks.raise_error()
            result = decoder.finish(returncode)
            assert terminal_line is not None
            writer.finish(terminal_line)
            result = with_report_url(result, process.report_url)
        except BaseException as error:
            if callbacks is not None:
                callbacks.close(abort=True)
            process.abort()
            if callbacks is not None and callbacks._error is not None:
                error = callbacks._error
            if isinstance(error, SyqProtocolError):
                error.returncode = process.returncode
                error.stderr = process.stderr
                error.report_url = process.report_url
            raise error
        if check and result.status is not OperationStatus.SUCCESS:
            raise SyqOperationError(result, stderr=process.stderr)
        return result

    def cp(
        self,
        *sources: PathArgument,
        src: Selector | None = None,
        srcs_in: Selector | None = None,
        src_non_dir: Selector | None = None,
        src_dir: Selector | None = None,
        from_: str | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow: bool = False,
        follow_src: bool = False,
        follow_dst: bool = False,
        to: str | None = None,
        into: PathArgument | None = None,
        into_new: PathArgument | None = None,
        into_existing: PathArgument | None = None,
        as_: PathArgument | None = None,
        as_new: PathArgument | None = None,
        as_existing: PathArgument | None = None,
        mapping: PathArgument | Iterable[MappingEntry] | None = None,
        stream_concurrency: int | None = None,
        results: BinaryIO | None = None,
        prune: bool = False,
        prune_before: bool = False,
        widen_dirs: str | None = None,
        dry_run: bool = False,
        compare: str | None = None,
        hash_or_copy: bool = False,
        integrity_checking: str | None = None,
        if_exists: str | None = None,
        only_existing: bool = False,
        where: str | None = None,
        copy_if: str | None = None,
        no_compress: bool = False,
        resource_limits: str | None = None,
        performance_tuning: str | None = None,
        transfer_strategy: str | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        s3_version_id: str | None = None,
        s3_write_header: Iterable[str] | None = None,
        s3_directory_markers: str | None = None,
        auth_from: str | None = None,
        data_via: str | Sequence[str] = (),
        link: str | Sequence[str] = (),
        coordinate_at: str | None = None,
        rsh: str | None = None,
        pscope: PathArgument | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        no_bootstrap: bool = False,
        no_tcp_encryption: bool = False,
        no_tcp: bool = False,
        no_udp: bool = False,
        tcp_ports: str | None = None,
        tcp_congestion: str | None = None,
        peer_auth: str | None = None,
        receiver_max_entries: int | None = None,
        receiver_max_bytes: str | int | None = None,
        ignore: IgnoreSelector | None = None,
        ignore_from: Selector | None = None,
        copy_metadata: str | Iterable[str] | None = None,
        open_noatime: bool = False,
        sparse: bool = False,
        link_dest: Selector | None = None,
        dedupe: bool = False,
        in_place: str | None = None,
        inplace: None = None,
        max_delete: int | None = None,
        on_event: Callable[[AutomationEvent], object] | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
        check: bool = True,
    ) -> CpResult:
        connection = _connection_options(mapping, _Connection(
            rsh, syq_path, no_bootstrap, s3_endpoint, s3_region, s3_profile, s3_header, auth_from, pscope,
        ))
        from_, cwd, root, follow_src = _source_options(
            mapping, from_=from_, cwd=cwd, root=root, follow_src=follow_src,
        )
        results = _prepare_results_file(results)
        argv, source_count, source_end = _copy_arguments(
            "cp",
            sources,
            src=src,
            srcs_in=srcs_in,
            src_non_dir=src_non_dir,
            src_dir=src_dir,
            from_=from_,
            cwd=cwd,
            root=root,
            follow=follow,
            follow_src=follow_src,
            follow_dst=follow_dst,
            to=to,
            into=into,
            into_new=into_new,
            into_existing=into_existing,
            as_=as_,
            as_new=as_new,
            as_existing=as_existing,
            prune=prune,
            prune_before=prune_before,
            widen_dirs=widen_dirs,
            dry_run=dry_run,
            compare=compare,
            hash_or_copy=hash_or_copy,
            integrity_checking=integrity_checking,
            if_exists=if_exists,
            only_existing=only_existing,
            where=where,
            copy_if=copy_if,
            no_compress=no_compress,
            resource_limits=resource_limits,
            performance_tuning=performance_tuning,
            transfer_strategy=transfer_strategy,
            receiver_max_entries=receiver_max_entries,
            receiver_max_bytes=receiver_max_bytes,
            ignore=ignore,
            ignore_from=ignore_from,
            copy_metadata=copy_metadata,
            open_noatime=open_noatime,
            sparse=sparse,
            link_dest=link_dest,
            dedupe=dedupe,
            s3_version_id=s3_version_id,
            in_place=in_place,
            inplace=inplace,
            max_delete=max_delete,
            allow_missing_placement=mapping is not None and not isinstance(mapping, (str, bytes, os.PathLike)),
            mapping=mapping is not None,
        )
        _s3_arguments(argv, connection.s3_endpoint, connection.s3_region,
                      connection.s3_profile, connection.s3_header, s3_retries)
        _s3_write_arguments(argv, s3_write_header, s3_directory_markers)
        if connection.auth_from is not None:
            argv.extend(("--auth-from", _text_arg(connection.auth_from, label="auth_from")))
        _append_remote_arguments(
            argv,
            data_via=data_via,
            link=link,
            coordinate_at=coordinate_at,
            rsh=connection.rsh,
            pscope=connection.pscope,
            syq_path=connection.syq_path,
            no_bootstrap=connection.no_bootstrap,
            no_tcp_encryption=no_tcp_encryption,
            no_tcp=no_tcp,
            no_udp=no_udp,
            tcp_ports=tcp_ports,
            tcp_congestion=tcp_congestion,
            peer_auth=peer_auth,
        )
        if mapping is not None and (prune or prune_before):
            raise SyqInvocationError("--mapping conflicts with --prune and --prune-before")
        if mapping is None:
            if source_count == 0:
                raise SyqInvocationError("syq cp needs a source selector or mapping")
            return self._typed(
                argv,
                mode="cp",
                prune=prune or prune_before,
                mapping=False,
                dry_run=dry_run,
                selectors_total=None,
                on_event=on_event,
                results=results,
                timeout=timeout,
                check=check,
            )
        if source_count:
            raise SyqInvocationError("--mapping replaces source selectors")
        if any(value is not None for value in (as_, as_new, as_existing)):
            raise SyqInvocationError("--mapping conflicts with --as")
        if isinstance(mapping, (str, bytes, os.PathLike)):
            _insert_mapping_option(
                argv, source_end, _argument(mapping, label="mapping")
            )
            return self._typed(
                argv,
                mode="cp",
                prune=False,
                mapping=True,
                dry_run=dry_run,
                selectors_total=None,
                on_event=on_event,
                results=results,
                timeout=timeout,
                check=check,
            )
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix="syq-python-mapping-", suffix=".ndjson"
        ) as manifest:
            entries, named_destination = _write_mapping_manifest(manifest, mapping)
            if not any(value is not None for value in (into, into_new, into_existing)):
                if named_destination or not entries:
                    raise SyqInvocationError("pathname mapping destinations require --into, --into-new, or --into-existing")
                argv.extend(["--into", "."])
            callbacks = Callbacks(entries, stream_concurrency) if entries else None
            _insert_mapping_option(
                argv, source_end, os.path.realpath(manifest.name)
            )
            try:
                return self._typed(
                    argv,
                    mode="cp",
                    prune=False,
                    mapping=True,
                    dry_run=dry_run,
                    selectors_total=None,
                    on_event=on_event,
                    results=results,
                    timeout=timeout,
                    check=check,
                    callbacks=callbacks,
                )
            finally:
                if callbacks is not None:
                    callbacks.close(abort=False)

    def mv(
        self,
        *sources: PathArgument,
        src: Selector | None = None,
        srcs_in: Selector | None = None,
        src_non_dir: Selector | None = None,
        src_dir: Selector | None = None,
        from_: str | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow: bool = False,
        follow_src: bool = False,
        follow_dst: bool = False,
        to: str | None = None,
        into: PathArgument | None = None,
        into_new: PathArgument | None = None,
        into_existing: PathArgument | None = None,
        as_: PathArgument | None = None,
        as_new: PathArgument | None = None,
        as_existing: PathArgument | None = None,
        results: BinaryIO | None = None,
        widen_dirs: str | None = None,
        dry_run: bool = False,
        compare: str | None = None,
        hash_or_copy: bool = False,
        integrity_checking: str | None = None,
        if_exists: str | None = None,
        no_compress: bool = False,
        resource_limits: str | None = None,
        performance_tuning: str | None = None,
        transfer_strategy: str | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        s3_write_header: Iterable[str] | None = None,
        s3_directory_markers: str | None = None,
        auth_from: str | None = None,
        coordinate_at: str | None = None,
        rsh: str | None = None,
        pscope: PathArgument | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        no_bootstrap: bool = False,
        no_tcp_encryption: bool = False,
        no_tcp: bool = False,
        no_udp: bool = False,
        tcp_ports: str | None = None,
        tcp_congestion: str | None = None,
        peer_auth: str | None = None,
        receiver_max_entries: int | None = None,
        receiver_max_bytes: str | int | None = None,
        copy_metadata: str | Iterable[str] | None = None,
        open_noatime: bool = False,
        sparse: bool = False,
        in_place: str | None = None,
        on_event: Callable[[AutomationEvent], object] | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
        check: bool = True,
    ) -> MvResult:
        """Move selected sources and report rename, copy and removal outcomes."""
        argv = _move_arguments(
            sources,
            src=src, srcs_in=srcs_in, src_non_dir=src_non_dir, src_dir=src_dir, from_=from_,
            cwd=cwd, root=root, follow=follow, follow_src=follow_src, follow_dst=follow_dst,
            to=to, into=into, into_new=into_new, into_existing=into_existing, as_=as_,
            as_new=as_new, as_existing=as_existing, widen_dirs=widen_dirs, dry_run=dry_run,
            compare=compare, hash_or_copy=hash_or_copy, integrity_checking=integrity_checking,
            if_exists=if_exists, no_compress=no_compress, resource_limits=resource_limits,
            performance_tuning=performance_tuning, transfer_strategy=transfer_strategy,
            s3_endpoint=s3_endpoint, s3_region=s3_region, s3_profile=s3_profile,
            s3_header=s3_header, s3_retries=s3_retries, s3_write_header=s3_write_header,
            s3_directory_markers=s3_directory_markers, auth_from=auth_from,
            coordinate_at=coordinate_at, rsh=rsh, pscope=pscope, syq_path=syq_path,
            no_bootstrap=no_bootstrap, no_tcp_encryption=no_tcp_encryption, no_tcp=no_tcp,
            no_udp=no_udp, tcp_ports=tcp_ports, tcp_congestion=tcp_congestion,
            peer_auth=peer_auth, receiver_max_entries=receiver_max_entries,
            receiver_max_bytes=receiver_max_bytes, copy_metadata=copy_metadata,
            open_noatime=open_noatime, sparse=sparse, in_place=in_place,
        )
        stdin = _prepare_move_results(argv, results, local_paths=from_ is None or to is None)
        result = self._typed(
            argv, mode="mv", prune=False, mapping=False, dry_run=dry_run,
            selectors_total=None, on_event=on_event, results=results, timeout=timeout,
            check=check, stdin=stdin,
        )
        assert isinstance(result, MvResult)
        return result

    def rm(
        self,
        *sources: PathArgument,
        src: Selector | None = None,
        srcs_in: Selector | None = None,
        src_non_dir: Selector | None = None,
        src_dir: Selector | None = None,
        on: str | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        auth_from: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        s3_all_versions: bool = False,
        s3_version_id: str | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow: bool = False,
        follow_src: bool = False,
        results: BinaryIO | None = None,
        dry_run: bool = False,
        performance_tuning: str | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        no_bootstrap: bool = False,
        pscope: PathArgument | None = None,
        on_event: Callable[[AutomationEvent], object] | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
        check: bool = True,
    ) -> RmResult:
        results = _prepare_results_file(results)
        argv, selectors_total = _rm_arguments(
            sources,
            src=src,
            srcs_in=srcs_in,
            src_non_dir=src_non_dir,
            src_dir=src_dir,
            on=on,
            s3_endpoint=s3_endpoint,
            s3_region=s3_region,
            s3_profile=s3_profile,
            auth_from=auth_from,
            s3_header=s3_header,
            s3_retries=s3_retries,
            s3_all_versions=s3_all_versions,
            s3_version_id=s3_version_id,
            cwd=cwd,
            root=root,
            follow=follow,
            follow_src=follow_src,
            dry_run=dry_run,
            performance_tuning=performance_tuning,
            syq_path=syq_path,
            no_bootstrap=no_bootstrap,
            pscope=pscope,
        )
        result = self._typed(
            argv,
            mode="rm",
            prune=False,
            mapping=False,
            dry_run=dry_run,
            selectors_total=selectors_total,
            on_event=on_event,
            results=results,
            timeout=timeout,
            check=check,
        )
        assert isinstance(result, RmResult)
        return result

    def map(
        self,
        *sources: PathArgument,
        src: Selector | None = None,
        srcs_in: Selector | None = None,
        src_non_dir: Selector | None = None,
        src_dir: Selector | None = None,
        from_: str | None = None,
        include: Iterable[str] | None = None,
        where: str | None = None,
        auth_from: str | None = None,
        rsh: str | None = None,
        pscope: PathArgument | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        no_bootstrap: bool = False,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow: bool = False,
        follow_src: bool = False,
        as_: PathArgument | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
    ) -> MapStream:
        # Materialize selectors once so generators are not consumed separately
        # while deriving the source base carried by MapStream.cwd.
        src_values = _values(src, label="--src")
        srcs_in_values = _values(srcs_in, label="--srcs-in")
        src_non_dir_values = _values(src_non_dir, label="--src-non-dir")
        src_dir_values = _values(src_dir, label="--src-dir")
        argv, source_count, _source_end = _copy_arguments(
            "map",
            sources,
            src=src_values,
            srcs_in=srcs_in_values,
            src_non_dir=src_non_dir_values,
            src_dir=src_dir_values,
            from_=from_,
            cwd=cwd,
            root=root,
            follow=follow,
            follow_src=follow_src,
            follow_dst=False,
            to=None,
            into=None,
            into_new=None,
            into_existing=None,
            as_=as_,
            as_new=None,
            as_existing=None,
            prune=False,
            dry_run=False,
            compare=None,
            if_exists=None,
            only_existing=False,
            no_compress=False,
            resource_limits=None,
            performance_tuning=None,
            receiver_max_entries=None,
            receiver_max_bytes=None,
            ignore=None,
            ignore_from=None,
            copy_metadata=None,
            open_noatime=False,
            sparse=False,
            in_place=None,
            max_delete=None,
            where=where,
        )
        connection = _Connection(rsh, syq_path, no_bootstrap,
                                 s3_endpoint, s3_region, s3_profile, s3_header, auth_from, pscope)
        _map_options(argv, include=include, rsh=connection.rsh, syq_path=connection.syq_path,
                     no_bootstrap=connection.no_bootstrap, pscope=connection.pscope)
        if connection.auth_from is not None:
            if from_ is None or from_.startswith("s3://"):
                raise SyqInvocationError("auth_from requires an SSH source for map")
            argv.extend(("--auth-from", _text_arg(connection.auth_from, label="auth_from")))
        _s3_arguments(argv, connection.s3_endpoint, connection.s3_region,
                      connection.s3_profile, connection.s3_header, s3_retries)
        if source_count == 0:
            raise SyqInvocationError("syq map needs a source selector")
        command = (self._executable_value(), *argv)
        selected_base = root if root is not None else cwd
        contents_selector = None
        if srcs_in_values:
            if len(srcs_in_values) != 1 or source_count != 1:
                raise SyqInvocationError(
                    "syq map takes --srcs-in as its only selector"
                )
            contents_selector = srcs_in_values[0]
        effective_cwd = _map_stream_cwd(
            self.process_cwd,
            self.env,
            selected_base,
            contents_selector, from_,
        )
        return MapStream(
            _LineProcess(
                command,
                cwd=self.process_cwd,
                env=self.env,
                timeout=resolve_timeout(timeout, self.timeout),
            ),
            effective_cwd,
            confined=root is not None,
            follow_src=follow or follow_src, from_=from_, connection=connection,
        )

    def _find(
        self,
        command: str,
        paths: tuple[PathArgument, ...],
        *,
        on: str | None,
        cwd: PathArgument | None,
        root: PathArgument | None,
        follow: bool,
        follow_src: bool,
        depth: int | None,
        sort: str | None,
        limit: int | None,
        ignore: IgnoreSelector | None,
        ignore_from: Selector | None,
        where: str | None,
        include: Iterable[str] | None,
        performance_tuning: str | None,
        rsh: str | None,
        syq_path: str | os.PathLike[str] | None,
        no_bootstrap: bool,
        auth_from: str | None,
        pscope: PathArgument | None,
        s3_endpoint: str | None,
        s3_region: str | None,
        s3_profile: str | None,
        s3_header: Iterable[str] | None,
        s3_retries: int | None,
        timeout: Timeout,
    ) -> FindStream:
        argv = _find_arguments(
            command,
            paths,
            on=on,
            cwd=cwd,
            root=root,
            follow=follow,
            follow_src=follow_src,
            depth=depth,
            sort=sort,
            limit=limit,
            ignore=ignore,
            ignore_from=ignore_from,
            where=where,
            include=include,
            performance_tuning=performance_tuning,
            rsh=rsh,
            syq_path=syq_path,
            no_bootstrap=no_bootstrap,
            auth_from=auth_from,
            pscope=pscope,
            s3_endpoint=s3_endpoint,
            s3_region=s3_region,
            s3_profile=s3_profile,
            s3_header=s3_header,
            s3_retries=s3_retries,
        )
        line_command = (self._executable_value(), *argv)
        return FindStream(
            _LineProcess(
                line_command,
                cwd=self.process_cwd,
                env=self.env,
                timeout=resolve_timeout(timeout, self.timeout),
            ),
            command=command,
        )

    def find(
        self,
        *paths: PathArgument,
        on: str | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow: bool = False,
        follow_src: bool = False,
        depth: int | None = None,
        sort: str | None = None,
        limit: int | None = None,
        ignore: IgnoreSelector | None = None,
        ignore_from: Selector | None = None,
        where: str | None = None,
        include: Iterable[str] | None = None,
        performance_tuning: str | None = None,
        rsh: str | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        no_bootstrap: bool = False,
        auth_from: str | None = None,
        pscope: PathArgument | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
    ) -> FindStream:
        return self._find(
            "find",
            paths,
            on=on,
            cwd=cwd,
            root=root,
            follow=follow,
            follow_src=follow_src,
            depth=depth,
            sort=sort,
            limit=limit,
            ignore=ignore,
            ignore_from=ignore_from,
            where=where,
            include=include,
            performance_tuning=performance_tuning,
            rsh=rsh,
            syq_path=syq_path,
            no_bootstrap=no_bootstrap,
            auth_from=auth_from,
            pscope=pscope,
            s3_endpoint=s3_endpoint,
            s3_region=s3_region,
            s3_profile=s3_profile,
            s3_header=s3_header,
            s3_retries=s3_retries,
            timeout=timeout,
        )

    def ls(
        self,
        *paths: PathArgument,
        on: str | None = None,
        cwd: PathArgument | None = None,
        root: PathArgument | None = None,
        follow: bool = False,
        follow_src: bool = False,
        depth: int | None = None,
        sort: str | None = None,
        limit: int | None = None,
        ignore: IgnoreSelector | None = None,
        ignore_from: Selector | None = None,
        where: str | None = None,
        include: Iterable[str] | None = None,
        performance_tuning: str | None = None,
        rsh: str | None = None,
        syq_path: str | os.PathLike[str] | None = None,
        no_bootstrap: bool = False,
        auth_from: str | None = None,
        pscope: PathArgument | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_profile: str | None = None,
        s3_header: Iterable[str] | None = None,
        s3_retries: int | None = None,
        timeout: Timeout = CLIENT_DEFAULT,
    ) -> FindStream:
        return self._find(
            "ls",
            paths,
            on=on,
            cwd=cwd,
            root=root,
            follow=follow,
            follow_src=follow_src,
            depth=depth,
            sort=sort,
            limit=limit,
            ignore=ignore,
            ignore_from=ignore_from,
            where=where,
            include=include,
            performance_tuning=performance_tuning,
            rsh=rsh,
            syq_path=syq_path,
            no_bootstrap=no_bootstrap,
            auth_from=auth_from,
            pscope=pscope,
            s3_endpoint=s3_endpoint,
            s3_region=s3_region,
            s3_profile=s3_profile,
            s3_header=s3_header,
            s3_retries=s3_retries,
            timeout=timeout,
        )
