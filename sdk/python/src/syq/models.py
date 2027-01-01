"""Value objects for syq's mapping and automation protocols."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ._stream_endpoints import StreamSource, StreamDestination


class _StringEnum(str, Enum):
    def __str__(self) -> str:
        return self.value


class EntryKind(_StringEnum):
    FILE = "file"
    DIR = "dir"
    SYMLINK = "symlink"
    SPECIAL = "special"


class EndpointKind(_StringEnum):
    LOCAL = "local"
    SSH = "ssh"
    S3 = "s3"


class EndpointRole(_StringEnum):
    SOURCE = "source"
    DESTINATION = "destination"


class OperationAction(_StringEnum):
    TRANSFER_FILE = "transfer_file"
    CREATE_DIRECTORY = "create_directory"
    CREATE_SYMLINK = "create_symlink"
    CREATE_SPECIAL = "create_special"
    DELETE = "delete"


class Disposition(_StringEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"


class Retryability(_StringEnum):
    YES = "yes"
    NO = "no"
    UNKNOWN = "unknown"


class ErrorClass(_StringEnum):
    IO = "io"
    TRANSPORT = "transport"
    CONFLICT = "conflict"
    INTEGRITY = "integrity"
    SAFETY_LIMIT = "safety_limit"
    USAGE = "usage"
    INTERNAL = "internal"


class OsKind(_StringEnum):
    NOT_FOUND = "not_found"
    PERMISSION_DENIED = "permission_denied"
    ALREADY_EXISTS = "already_exists"
    INVALID_INPUT = "invalid_input"
    NO_SPACE = "no_space"
    QUOTA_EXCEEDED = "quota_exceeded"
    READ_ONLY = "read_only"
    OTHER = "other"


class TraceReason(_StringEnum):
    DESTINATION_MISSING = "destination_missing"
    TYPE_DIFFERS = "type_differs"
    CONTENT_DIFFERS = "content_differs"
    METADATA_DIFFERS = "metadata_differs"
    DESTINATION_ONLY = "destination_only"


class OperationStatus(_StringEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    REFUSED = "refused"
    ABORTED = "aborted"
    FAILED = "failed"


class MovePhase(_StringEnum):
    COPY = "copy"
    REMOVAL = "removal"


class MovePhaseStatus(_StringEnum):
    NOT_STARTED = "not_started"
    SUCCESS = "success"
    PARTIAL = "partial"
    REFUSED = "refused"
    FAILED = "failed"


class RenameDisposition(_StringEnum):
    WOULD_RENAME = "would_rename"
    RENAMED = "renamed"
    FAILED = "failed"
    NOT_ATTEMPTED = "not_attempted"


class SelectionStatus(_StringEnum):
    RESOLVED = "resolved"
    MISSING = "missing"


class RemovalDisposition(_StringEnum):
    WOULD_REMOVE = "would_remove"
    REMOVED = "removed"
    ALREADY_ABSENT = "already_absent"
    FAILED = "failed"


def _path_bytes(value: str | bytes | os.PathLike[str] | os.PathLike[bytes]) -> bytes:
    path = os.fspath(value)
    if isinstance(path, str):
        return os.fsencode(path)
    if isinstance(path, bytes):
        return path
    raise TypeError("path must resolve to str or bytes")


@dataclass(frozen=True, slots=True)
class PathValue:
    """A lossless path from an automation event."""

    raw: bytes

    @property
    def text(self) -> str:
        """Decode the path as UTF-8, raising when it is a byte-only path."""

        return self.raw.decode("utf-8")

    @property
    def display(self) -> str:
        """Return a lossy display spelling without making it protocol data."""

        return os.fsdecode(self.raw)

    def __bytes__(self) -> bytes:
        return self.raw

    def __str__(self) -> str:
        return self.display


@dataclass(frozen=True, slots=True, init=False)
class RelativePath:
    """A validated, byte-preserving path in a syq mapping."""

    raw: bytes

    def __init__(
        self, value: str | bytes | os.PathLike[str] | os.PathLike[bytes]
    ) -> None:
        raw = _path_bytes(value)
        if not raw:
            raise ValueError("mapping paths may not be empty")
        if b"\0" in raw:
            raise ValueError("mapping paths may not contain NUL")
        if raw.startswith(b"/"):
            raise ValueError("mapping paths must be relative")
        if any(component in {b"", b".", b".."} for component in raw.split(b"/")):
            raise ValueError("mapping paths may not contain empty, '.' or '..' components")
        object.__setattr__(self, "raw", raw)

    @property
    def text(self) -> str:
        return self.raw.decode("utf-8")

    def __bytes__(self) -> bytes:
        return self.raw

    def __fspath__(self) -> bytes:
        return self.raw

    def __str__(self) -> str:
        return os.fsdecode(self.raw)

    def __truediv__(
        self, other: str | bytes | os.PathLike[str] | os.PathLike[bytes]
    ) -> RelativePath:
        return RelativePath(self.raw + b"/" + _path_bytes(other))


class HashAlgorithm(_StringEnum):
    BLAKE3 = "blake3"
    SHA256 = "sha256"
    MD5 = "md5"
    XXH3_128 = "xxh3-128"


@dataclass(frozen=True, slots=True)
class Hash:
    """An expected hash of all file bytes, independent of transfer blocks."""

    algorithm: HashAlgorithm
    value: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "algorithm", HashAlgorithm(self.algorithm))
        length = 32 if self.algorithm in {HashAlgorithm.MD5, HashAlgorithm.XXH3_128} else 64
        if not isinstance(self.value, str):
            raise TypeError("hash value must be a hexadecimal string")
        if len(self.value) != length or any(c not in "0123456789abcdefABCDEF" for c in self.value):
            raise ValueError(f"{self.algorithm} hash must contain {length} hexadecimal digits")
        object.__setattr__(self, "value", self.value.lower())


@dataclass(frozen=True, slots=True, kw_only=True)
class DestinationMetadata:
    """Attributes to set on a mapped destination; omitted fields follow cp defaults."""

    mode: int | None = None
    uid: int | None = None
    gid: int | None = None
    mtime: int | None = None
    mtime_nsec: int | None = None

    def __post_init__(self) -> None:
        for name, low, high in (
            ("mode", 0, 0o7777), ("uid", 0, 2**32 - 2), ("gid", 0, 2**32 - 2),
            ("mtime", -(2**63), 2**63 - 1), ("mtime_nsec", 0, 999_999_999),
        ):
            value = getattr(self, name)
            if value is None:
                continue
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"metadata.{name} must be an integer or None")
            if not low <= value <= high:
                raise ValueError(f"metadata.{name} must be in {low}..{high}")
        if self.mtime_nsec is not None and self.mtime is None:
            raise ValueError("metadata.mtime_nsec requires metadata.mtime")


def _metadata_json(metadata: DestinationMetadata) -> dict[str, int]:
    return {name: value for name in ("mode", "uid", "gid", "mtime", "mtime_nsec")
            if (value := getattr(metadata, name)) is not None}


@dataclass(frozen=True, slots=True)
class MappingEntry:
    src: RelativePath | StreamSource
    dst: RelativePath | StreamDestination
    kind: EntryKind | None = None
    size: int | None = None
    mtime: int | None = None
    expected_hash: Hash | None = None
    metadata: DestinationMetadata | None = None
    s3_last_modified: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.src, (RelativePath, StreamSource)):
            object.__setattr__(self, "src", RelativePath(self.src))
        if not isinstance(self.dst, (RelativePath, StreamDestination)):
            object.__setattr__(self, "dst", RelativePath(self.dst))
        if self.kind is not None and not isinstance(self.kind, EntryKind):
            try:
                object.__setattr__(self, "kind", EntryKind(self.kind))
            except ValueError as error:
                raise ValueError(f"unknown mapping kind: {self.kind!r}") from error
        if isinstance(self.src, StreamSource) or isinstance(self.dst, StreamDestination):
            if self.kind not in {None, EntryKind.FILE}:
                raise ValueError("stream mapping endpoints carry regular-file bytes")
            if isinstance(self.dst, StreamDestination) and self.metadata is not None:
                raise ValueError("destination metadata requires a named destination")
        for label, value in (("size", self.size), ("mtime", self.mtime), ("s3_last_modified", self.s3_last_modified)):
            if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
                raise TypeError(f"{label} must be an integer or None")
        if self.expected_hash is not None:
            if not isinstance(self.expected_hash, Hash):
                raise TypeError("expected_hash must be a Hash or None")
            if self.kind not in {None, EntryKind.FILE}:
                raise ValueError("expected_hash requires a regular file")
        if self.metadata is not None:
            if not isinstance(self.metadata, DestinationMetadata):
                raise TypeError("metadata must be DestinationMetadata or None")
            if self.kind is EntryKind.SYMLINK and self.metadata.mode is not None:
                raise ValueError("metadata.mode cannot be applied to a symlink")
        if self.size is not None and self.size < 0:
            raise ValueError("size must not be negative")


@dataclass(frozen=True, slots=True)
class FindEntry:
    """One entry reported by ``syq find`` or ``syq ls``."""

    path: str
    kind: str | None = None
    size: int | None = None
    mtime: int | None = None
    s3_last_modified: int | None = None
    etag: str | None = None
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None
    ctime: int | None = None
    link_target: str | None = None


@dataclass(frozen=True, slots=True)
class IgnoreFrom:
    """An ordered ``--ignore-from`` occurrence in an ``ignore`` stream."""

    path: str | bytes | os.PathLike[str] | os.PathLike[bytes]


@dataclass(frozen=True, slots=True)
class Endpoint:
    role: EndpointRole
    kind: EndpointKind
    host: str | None = None
    user: str | None = None


@dataclass(frozen=True, slots=True)
class ProtocolMetadata:
    """Wire envelope shared by automation events and terminal results."""

    schema: str
    schema_version: int
    seq: int
    type: str


@dataclass(frozen=True, slots=True)
class RunEvent:
    protocol: ProtocolMetadata
    run_id: str
    started_at: int
    syq_version: str
    mode: str
    prune: bool | None
    mapping: bool | None
    dry_run: bool
    endpoints: tuple[Endpoint, ...]
    prune_before: bool | None = None
    max_delete: int | None = None


@dataclass(frozen=True, slots=True)
class Timings:
    """Wall-clock milliseconds; work measurements may overlap.

    Total includes helper installation. None means a measurement is unavailable,
    while zero means no work or less than a millisecond. Only the final result
    of a copy to or from object storage has ``stalled_ms``, the time in which it
    stood still because requests kept failing, waited for a local port, or had
    no answer although all data was sent and confirmed.
    """

    total_ms: int
    setup_ms: int | None = None
    planning_ms: int | None = None
    transfer_ms: int | None = None
    finalization_ms: int | None = None
    helper_install_ms: int | None = None
    stalled_ms: int | None = None


@dataclass(frozen=True, slots=True)
class ProgressEvent:
    protocol: ProtocolMetadata
    bytes_done: int
    bytes_total: int
    bytes_unchanged: int
    files_done: int
    files_total: int
    files_unchanged: int
    files_excluded: int
    scanned: int
    scan_done: bool
    timings: Timings
    activity: dict[str, Any] | None = None
    rate_bytes_per_second: int | None = None
    eta_ms: int | None = None
    phase: MovePhase | None = None


@dataclass(frozen=True, slots=True)
class TraceEvent:
    protocol: ProtocolMetadata
    action: OperationAction
    dst: PathValue
    src: PathValue | None
    kind: EntryKind
    bytes: int | None
    reason: TraceReason
    ownership_conditional: bool | None = None


@dataclass(frozen=True, slots=True)
class BlockedDeletion:
    """A destination entry a safety limit would prevent pruning in a dry run."""

    protocol: ProtocolMetadata
    dst: PathValue
    kind: EntryKind
    class_: ErrorClass


@dataclass(frozen=True, slots=True)
class OperationResult:
    protocol: ProtocolMetadata
    action: OperationAction
    dst: PathValue
    src: PathValue | None
    kind: EntryKind | None
    disposition: Disposition
    bytes: int | None
    attempts: int | None
    retryable: Retryability | None
    class_: ErrorClass | None
    os_kind: OsKind | None
    message: str | None
    expected_hash: Hash | None = None
    metadata: DestinationMetadata | None = None

    @property
    def is_retryable(self) -> bool:
        return (
            self.disposition is Disposition.FAILED
            and self.retryable is not Retryability.NO
        )

    def retry_entry(self) -> MappingEntry | None:
        if not self.is_retryable or self.src is None or self.kind is None:
            return None
        try:
            return MappingEntry(
                RelativePath(self.src.raw),
                RelativePath(self.dst.raw),
                self.kind,
                expected_hash=self.expected_hash,
                metadata=self.metadata,
            )
        except ValueError:
            return None


@dataclass(frozen=True, slots=True)
class SelectionResult:
    protocol: ProtocolMetadata
    selector: int
    path: PathValue
    status: SelectionStatus
    kind: EntryKind | None


@dataclass(frozen=True, slots=True)
class RemovalTrace:
    protocol: ProtocolMetadata
    selector: int
    path: PathValue
    kind: EntryKind
    disposition: RemovalDisposition
    s3_version_id: str | None = None
    s3_delete_marker: bool | None = None


@dataclass(frozen=True, slots=True)
class RemovalResult:
    protocol: ProtocolMetadata
    selector: int
    path: PathValue
    kind: EntryKind | None
    disposition: RemovalDisposition
    attempts: int
    retryable: Retryability | None
    class_: ErrorClass | None
    os_kind: OsKind | None
    message: str | None
    s3_version_id: str | None = None
    s3_delete_marker: bool | None = None


@dataclass(frozen=True, slots=True)
class RenameResult:
    protocol: ProtocolMetadata
    src: PathValue
    dst: PathValue
    kind: EntryKind
    disposition: RenameDisposition
    replaces: bool | None


@dataclass(frozen=True, slots=True)
class SourceKept:
    protocol: ProtocolMetadata
    path: PathValue


@dataclass(frozen=True, slots=True)
class ErrorEvent:
    protocol: ProtocolMetadata
    message: str
    class_: ErrorClass | None
    os_kind: OsKind | None
    diagnostic_for: PathValue | None = None
    phase: MovePhase | None = None


class OperationSummary:
    """Common runtime type for typed terminal results."""

    __slots__ = ()

    protocol: ProtocolMetadata
    status: OperationStatus
    exit_code: int
    dry_run: bool
    errors: int
    timings: Timings
    # Where to report what happened that never should, if anything did. Only the
    # result that an operation returns has it, not the event.
    report_url: str | None


@dataclass(frozen=True, slots=True)
class CpResult(OperationSummary):
    protocol: ProtocolMetadata
    status: OperationStatus
    exit_code: int
    dry_run: bool
    files_transferred: int
    files_unchanged: int
    files_excluded: int
    directories_created: int
    symlinks_created: int
    specials_created: int
    errors: int
    bytes_transferred: int
    bytes_unchanged: int
    timings: Timings
    deletions_planned: int | None
    deletions_completed: int | None
    deletions_blocked: int | None
    bytes_total_known: bool | None = None
    # With in_place="update": existing files replaced instead of updated in
    # place, by reason, such as "other_names" or "wider_permissions".
    replaced_not_in_place: dict[str, int] | None = None
    metadata_updates: int | None = None
    container_created: bool | None = None
    report_url: str | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class RmResult(OperationSummary):
    protocol: ProtocolMetadata
    status: OperationStatus
    exit_code: int
    dry_run: bool
    selectors_total: int
    selectors_resolved: int
    selectors_missing: int
    entries_planned: int
    entries_removed: int
    entries_already_absent: int
    entries_failed: int
    errors: int
    timings: Timings
    mode: str = "rm"
    report_url: str | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class MvResult(OperationSummary):
    """Outcome of the entire move. Unreported phase totals are None."""

    protocol: ProtocolMetadata
    status: OperationStatus
    exit_code: int
    dry_run: bool
    errors: int
    timings: Timings
    copy_status: MovePhaseStatus
    removal_status: MovePhaseStatus
    renames_planned: int
    entries_renamed: int
    renames_failed: int
    entries_kept: int
    files_transferred: int | None = None
    files_unchanged: int | None = None
    files_excluded: int | None = None
    directories_created: int | None = None
    symlinks_created: int | None = None
    specials_created: int | None = None
    bytes_transferred: int | None = None
    bytes_unchanged: int | None = None
    metadata_updates: int | None = None
    entries_planned: int | None = None
    entries_removed: int | None = None
    entries_already_absent: int | None = None
    entries_failed: int | None = None
    mode: str = "mv"
    report_url: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class MappingStreamResult:
    """One callback mapping outcome. Entry indices refer to this invocation only.

    A ``None`` source or destination denotes the corresponding callback. The
    application owns retrying that callback; it cannot be saved as a path.
    """

    protocol: ProtocolMetadata
    entry: int
    source: PathValue | None
    destination: PathValue | None
    disposition: str
    dry_run: bool
    bytes: int | None
    message: str | None


AutomationEvent = (
    RunEvent
    | ProgressEvent
    | TraceEvent
    | BlockedDeletion
    | OperationResult
    | MappingStreamResult
    | SelectionResult
    | RemovalTrace
    | RemovalResult
    | RenameResult
    | SourceKept
    | ErrorEvent
    | CpResult
    | RmResult
    | MvResult
)


def _tagged_path(path: RelativePath) -> dict[str, str]:
    try:
        value = path.raw.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "encoding": "base64",
            "value": base64.b64encode(path.raw).decode("ascii"),
        }
    return {"encoding": "utf-8", "value": value}


def _mapping_json(entry: MappingEntry, *, stream_id: int | None = None) -> dict[str, Any]:
    callback = isinstance(entry.src, StreamSource) or isinstance(entry.dst, StreamDestination)
    if callback and stream_id is None:
        raise ValueError("callback mappings require a live SDK copy; they cannot be saved as pathname mappings")
    record: dict[str, Any] = {
        "src": ({"stream": stream_id, "size": entry.src.size}
                if isinstance(entry.src, StreamSource) else _tagged_path(entry.src)),
        "dst": ({"stream": stream_id}
                if isinstance(entry.dst, StreamDestination) else _tagged_path(entry.dst)),
    }
    if entry.kind is not None:
        record["kind"] = entry.kind.value
    if entry.size is not None:
        record["size"] = entry.size
    if entry.mtime is not None:
        record["mtime"] = entry.mtime
    if entry.s3_last_modified is not None:
        record["s3_last_modified"] = entry.s3_last_modified
    if entry.expected_hash is not None:
        record["expected_hash"] = {
            "algorithm": entry.expected_hash.algorithm.value,
            "value": entry.expected_hash.value,
        }
    if entry.metadata is not None:
        record["metadata"] = _metadata_json(entry.metadata)
    return record
