"""Strict decoders for syq's versioned machine formats."""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, TypeVar

from .errors import SyqProtocolError
from .models import (
    AutomationEvent,
    BlockedDeletion,
    CpResult,
    ProtocolMetadata,
    Disposition,
    Endpoint,
    EndpointKind,
    EndpointRole,
    EntryKind,
    ErrorClass,
    ErrorEvent,
    FindEntry,
    Hash,
    MappingEntry,
    MappingStreamResult,
    MovePhase,
    MovePhaseStatus,
    MvResult,
    DestinationMetadata,
    OperationAction,
    OperationResult,
    OperationStatus,
    OperationSummary,
    OsKind,
    PathValue,
    ProgressEvent,
    Retryability,
    RmResult,
    RunEvent,
    SelectionResult,
    SelectionStatus,
    RemovalDisposition,
    RemovalResult,
    RemovalTrace,
    RenameDisposition,
    RenameResult,
    SourceKept,
    TraceEvent,
    TraceReason,
    Timings,
)


SCHEMA = "syq.automation"
SCHEMA_VERSION = 4
_MAX_U64 = (1 << 64) - 1
_MAX_I64 = (1 << 63) - 1
_MAX_U32 = (1 << 32) - 1
_FIND_FIELDS = frozenset({
    "path",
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
_FIND_KINDS = frozenset({
    "file",
    "dir",
    "symlink",
    "fifo",
    "socket",
    "char",
    "block",
    "other",
})
_EnumT = TypeVar("_EnumT")


def _object(line: bytes, *, label: str) -> dict[str, Any]:
    try:
        value = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SyqProtocolError(f"{label} is not valid UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise SyqProtocolError(f"{label} must be a JSON object")
    return value


def _string(record: dict[str, Any], key: str, *, prefix: str = "automation field") -> str:
    value = record.get(key)
    if not isinstance(value, str):
        raise SyqProtocolError(f"{prefix} {key!r} must be a string")
    return value


def _integer(
    record: dict[str, Any],
    key: str,
    *,
    nonnegative: bool = True,
    prefix: str = "automation field",
) -> int:
    value = record.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise SyqProtocolError(f"{prefix} {key!r} must be an integer")
    if nonnegative:
        if value < 0:
            raise SyqProtocolError(f"{prefix} {key!r} must not be negative")
        if value > _MAX_U64:
            raise SyqProtocolError(
                f"{prefix} {key!r} exceeds the unsigned 64-bit range"
            )
    elif not -_MAX_I64 - 1 <= value <= _MAX_I64:
        raise SyqProtocolError(
            f"{prefix} {key!r} exceeds the signed 64-bit range"
        )
    return value


def _optional_integer(
    record: dict[str, Any], key: str, *, prefix: str = "automation field"
) -> int | None:
    if key not in record:
        return None
    return _integer(record, key, prefix=prefix)


def _timings(record: dict[str, Any]) -> Timings:
    value = record.get("timings")
    if not isinstance(value, dict):
        raise SyqProtocolError("automation field 'timings' must be an object")
    return Timings(
        total_ms=_integer(value, "total_ms"),
        **{key: _optional_integer(value, key) for key in (
            "setup_ms", "planning_ms", "transfer_ms", "finalization_ms", "helper_install_ms",
            "stalled_ms",
        )},
    )


def _optional_counts(record: dict[str, Any], key: str) -> dict[str, int] | None:
    if key not in record:
        return None
    value = record[key]
    if not isinstance(value, dict):
        raise SyqProtocolError(f"automation field {key!r} must be an object")
    return {name: _integer(value, name) for name in value}


def _boolean(record: dict[str, Any], key: str) -> bool:
    value = record.get(key)
    if not isinstance(value, bool):
        raise SyqProtocolError(f"automation field {key!r} must be a boolean")
    return value


def _optional_boolean(record: dict[str, Any], key: str) -> bool | None:
    return _boolean(record, key) if key in record else None


def _optional_string(
    record: dict[str, Any], key: str, *, prefix: str = "automation field"
) -> str | None:
    if key not in record:
        return None
    return _string(record, key, prefix=prefix)


def _enum(record: dict[str, Any], key: str, enum_type: type[_EnumT]) -> _EnumT:
    try:
        return enum_type(_string(record, key))
    except ValueError as error:
        raise SyqProtocolError(f"automation field {key!r} is unsupported") from error


def _optional_enum(
    record: dict[str, Any], key: str, enum_type: type[_EnumT]
) -> _EnumT | None:
    if key not in record:
        return None
    return _enum(record, key, enum_type)


def _tagged(value: Any, *, label: str) -> PathValue:
    if not isinstance(value, dict):
        raise SyqProtocolError(f"{label} must be a tagged path object")
    encoding = value.get("encoding")
    encoded = value.get("value")
    if not isinstance(encoded, str):
        raise SyqProtocolError(f"{label}.value must be a string")
    if encoding == "utf-8":
        try:
            raw = encoded.encode("utf-8")
        except UnicodeEncodeError as error:
            raise SyqProtocolError(f"{label}.value is not valid Unicode") from error
    elif encoding == "base64":
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as error:
            raise SyqProtocolError(f"{label}.value is not valid base64") from error
        if base64.b64encode(raw).decode("ascii") != encoded:
            raise SyqProtocolError(f"{label}.value is not canonical base64")
    else:
        raise SyqProtocolError(f"{label}.encoding is unsupported")
    return PathValue(raw=raw)


def _expected_hash(record: dict[str, Any]) -> Hash | None:
    if "expected_hash" not in record:
        return None
    hash = record["expected_hash"]
    if not isinstance(hash, dict) or set(hash) != {"algorithm", "value"}:
        raise SyqProtocolError("expected_hash must contain algorithm and value")
    try:
        return Hash(hash["algorithm"], hash["value"])
    except (TypeError, ValueError) as error:
        raise SyqProtocolError(f"invalid expected_hash: {error}") from error


def _destination_metadata(record: dict[str, Any]) -> DestinationMetadata | None:
    if "metadata" not in record:
        return None
    metadata = record["metadata"]
    if not isinstance(metadata, dict):
        raise SyqProtocolError("metadata must be an object")
    try:
        return DestinationMetadata(**metadata)
    except (TypeError, ValueError) as error:
        raise SyqProtocolError(f"invalid destination metadata: {error}") from error


def parse_mapping_line(line: bytes) -> MappingEntry:
    record = _object(line, label="mapping record")
    unknown = set(record) - {"src", "dst", "kind", "size", "mtime", "s3_last_modified", "expected_hash", "metadata"}
    if unknown:
        raise SyqProtocolError(
            f"mapping record has unknown field {sorted(unknown)[0]!r}"
        )
    src = _tagged(record.get("src"), label="src")
    dst = _tagged(record.get("dst"), label="dst")
    try:
        kind = EntryKind(record["kind"]) if "kind" in record else None
    except (TypeError, ValueError) as error:
        raise SyqProtocolError("mapping field 'kind' is unsupported") from error
    size = _optional_integer(record, "size")
    mtime = (
        _integer(record, "mtime", nonnegative=False) if "mtime" in record else None
    )
    try:
        return MappingEntry(src.raw, dst.raw, kind, size, mtime, _expected_hash(record), _destination_metadata(record),
            _integer(record, "s3_last_modified", nonnegative=False) if "s3_last_modified" in record else None)
    except (TypeError, ValueError) as error:
        raise SyqProtocolError(f"mapping path is invalid: {error}") from error


def parse_find_line(line: bytes) -> FindEntry:
    """Decode one JSON object emitted by ``syq find --json`` or ``syq ls --json``."""

    try:
        record = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise SyqProtocolError("find record is not valid UTF-8 JSON") from error
    if not isinstance(record, dict):
        raise SyqProtocolError("find record must be a JSON object")
    if not (record.keys() <= _FIND_FIELDS):
        unknown = sorted(set(record) - _FIND_FIELDS)[0]
        raise SyqProtocolError(
            f"find record has unknown field {unknown!r}"
        )
    path = _string(record, "path", prefix="find field")
    if not path:
        raise SyqProtocolError("find field 'path' may not be empty")
    kind = _optional_string(record, "kind", prefix="find field")
    if kind is not None and kind not in _FIND_KINDS:
        raise SyqProtocolError("find field 'kind' is unsupported")
    size = _optional_integer(record, "size", prefix="find field")
    mtime = (
        _integer(record, "mtime", nonnegative=False, prefix="find field")
        if "mtime" in record
        else None
    )
    s3_last_modified = (
        _integer(
            record, "s3_last_modified", nonnegative=False, prefix="find field"
        )
        if "s3_last_modified" in record
        else None
    )
    etag = _optional_string(record, "etag", prefix="find field")
    mode = _optional_integer(record, "mode", prefix="find field")
    if mode is not None and mode > 0o7777:
        raise SyqProtocolError("find field 'mode' exceeds 0o7777")
    uid = _optional_integer(record, "uid", prefix="find field")
    if uid is not None and uid > _MAX_U32:
        raise SyqProtocolError(
            "find field 'uid' exceeds the unsigned 32-bit range"
        )
    gid = _optional_integer(record, "gid", prefix="find field")
    if gid is not None and gid > _MAX_U32:
        raise SyqProtocolError(
            "find field 'gid' exceeds the unsigned 32-bit range"
        )
    ctime = (
        _integer(record, "ctime", nonnegative=False, prefix="find field")
        if "ctime" in record
        else None
    )
    link_target = _optional_string(record, "link_target", prefix="find field")
    if b"\\u" in line:
        for value in (path, etag, link_target):
            if value is not None:
                try:
                    value.encode("utf-8")
                except UnicodeEncodeError as error:
                    raise SyqProtocolError(
                        "find record contains unpaired Unicode surrogates"
                    ) from error
    return FindEntry(
        path=path,
        kind=kind,
        size=size,
        mtime=mtime,
        s3_last_modified=s3_last_modified,
        etag=etag,
        mode=mode,
        uid=uid,
        gid=gid,
        ctime=ctime,
        link_target=link_target,
    )


def _endpoints(record: dict[str, Any]) -> tuple[Endpoint, ...]:
    values = record.get("endpoints")
    if not isinstance(values, list):
        raise SyqProtocolError("automation field 'endpoints' must be an array")
    endpoints: list[Endpoint] = []
    for index, value in enumerate(values):
        if not isinstance(value, dict):
            raise SyqProtocolError(f"endpoints[{index}] must be an object")
        kind = _enum(value, "kind", EndpointKind)
        host = _optional_string(value, "host")
        user = _optional_string(value, "user")
        if kind is EndpointKind.LOCAL and (host is not None or user is not None):
            raise SyqProtocolError("a local endpoint may not contain host or user")
        if kind is EndpointKind.SSH and not host:
            raise SyqProtocolError("an SSH endpoint must contain a host")
        if kind is EndpointKind.S3:
            # The native storage endpoint is PREFIX://BUCKET, without its key path.
            prefix, _, bucket = (host or "").partition("://")
            if (
                user is not None or prefix in {"http", "https", "file", "ssh"}
                or not re.fullmatch(r"[a-z][a-z0-9+-]*", prefix)
                or not re.fullmatch(r"[A-Za-z0-9._-]+", bucket)
            ):
                raise SyqProtocolError("an S3 endpoint requires PREFIX://BUCKET and no user")
        endpoints.append(
            Endpoint(
                role=_enum(value, "role", EndpointRole),
                kind=kind,
                host=host,
                user=user,
            )
        )
    return tuple(endpoints)


class AutomationDecoder:
    """Validate one complete automation typed-operation stream incrementally."""

    def __init__(
        self,
        *,
        dry_run: bool,
        mode: str = "cp",
        prune: bool = False,
        mapping: bool = False,
        selectors_total: int | None = None,
        stream_entries: set[int] | None = None,
    ) -> None:
        if mode not in {"cp", "rm", "mv"}:
            raise ValueError("automation decoder mode must be 'cp', 'rm' or 'mv'")
        if mode == "mv" and (stream_entries is not None or mapping or prune):
            raise ValueError("moves do not support mappings or pruning")
        self.stream_entries = stream_entries
        self.stream_outcomes: set[int] = set()
        self.schema_version = 5 if stream_entries is not None else SCHEMA_VERSION
        self._copy_failed = False
        if mode == "mv":
            self.schema_version = 6
            self._renames = dict.fromkeys(RenameDisposition, 0)
            self._kept = 0
            self._copy_records = False
            self._phase_errors: set[MovePhase] = set()
        self.expected_mode = mode
        self.expected_prune = prune
        self.expected_mapping = mapping
        self.expected_dry_run = dry_run
        self.expected_selectors_total = selectors_total
        self.run: RunEvent | None = None
        self.result: OperationSummary | None = None
        self._next_seq = 0
        self._rm_selections: dict[int, SelectionStatus] = {}
        self._rm_removal_started = False
        self._rm_entries = {
            RemovalDisposition.WOULD_REMOVE: 0,
            RemovalDisposition.REMOVED: 0,
            RemovalDisposition.ALREADY_ABSENT: 0,
            RemovalDisposition.FAILED: 0,
        }
        self._error_records = 0

    def _removal_counts(self) -> dict[str, int]:
        return {
            "entries_planned": self._rm_entries[RemovalDisposition.WOULD_REMOVE],
            "entries_removed": self._rm_entries[RemovalDisposition.REMOVED],
            "entries_already_absent": self._rm_entries[RemovalDisposition.ALREADY_ABSENT],
            "entries_failed": self._rm_entries[RemovalDisposition.FAILED],
        }

    def _move_result(
        self, record: dict[str, Any], protocol: ProtocolMetadata,
        status: OperationStatus, exit_code: int, dry_run: bool,
    ) -> MvResult:
        if _string(record, "mode") != "mv" or status is OperationStatus.ABORTED:
            raise SyqProtocolError("invalid mv terminal mode or status")
        copy = _enum(record, "copy_status", MovePhaseStatus)
        removal = _enum(record, "removal_status", MovePhaseStatus)
        for phase, outcome in ((MovePhase.COPY, copy), (MovePhase.REMOVAL, removal)):
            if outcome is MovePhaseStatus.SUCCESS and phase in self._phase_errors:
                raise SyqProtocolError(f"mv reported successful {phase.value} with errors")
        counts = {
            "renames_planned": self._renames[RenameDisposition.WOULD_RENAME],
            "entries_renamed": self._renames[RenameDisposition.RENAMED],
            "renames_failed": self._renames[RenameDisposition.FAILED],
            "entries_kept": self._kept,
            "errors": self._error_records,
        }
        for field, observed in counts.items():
            if _integer(record, field) != observed:
                raise SyqProtocolError(f"mv {field} disagrees with events")
        # A failed child may not have supplied its totals. Preserve missing
        # counts as None, even when some per-path records reached the caller.
        copied = {
            field: _optional_integer(record, field)
            for field in (
                "files_transferred", "files_unchanged", "files_excluded", "directories_created",
                "symlinks_created", "specials_created", "bytes_transferred", "bytes_unchanged",
                "metadata_updates",
            )
        }
        removed = {}
        for field, observed in self._removal_counts().items():
            value = _optional_integer(record, field)
            if value is not None and value != observed:
                raise SyqProtocolError(f"mv {field} disagrees with removal records")
            removed[field] = value
        if copy is MovePhaseStatus.NOT_STARTED and (
            self._copy_records or any(value is not None for value in copied.values())
        ):
            raise SyqProtocolError("mv reported work for an unstarted copy")
        # Native mv only accepts a copy that explicitly reported zero exclusions.
        if copy is MovePhaseStatus.SUCCESS and (self._copy_failed or copied["files_excluded"] != 0):
            raise SyqProtocolError("mv did not account for a complete copy")
        if removal is MovePhaseStatus.NOT_STARTED:
            if (
                self._rm_removal_started or self._kept
                or any(value is not None for value in removed.values())
            ):
                raise SyqProtocolError("mv reported work for an unstarted removal")
        elif copy is not MovePhaseStatus.SUCCESS:
            raise SyqProtocolError("mv started removal without a successful copy")
        if removal is MovePhaseStatus.SUCCESS and self._rm_entries[RemovalDisposition.FAILED]:
            raise SyqProtocolError("mv reported a successful removal with failed entries")
        if status is OperationStatus.SUCCESS:
            if (
                copy is not removal
                or copy not in (MovePhaseStatus.SUCCESS, MovePhaseStatus.NOT_STARTED)
                or self._error_records or counts["renames_failed"]
                or self._renames[RenameDisposition.NOT_ATTEMPTED]
            ):
                raise SyqProtocolError("successful mv result contains unfinished work")
        elif not self._error_records:
            raise SyqProtocolError("unsuccessful mv result contains no error")
        return MvResult(
            protocol=protocol, status=status, exit_code=exit_code, dry_run=dry_run,
            copy_status=copy, removal_status=removal, timings=_timings(record),
            **counts, **copied, **removed,
        )

    def _validate_removal_selector(self, selector: int) -> None:
        status = self._rm_selections.get(selector)
        if status is None:
            raise SyqProtocolError(
                f"rm removal outcome references selector {selector} before resolution"
            )
        if status is not SelectionStatus.RESOLVED:
            raise SyqProtocolError(
                f"rm removal outcome references missing selector {selector}"
            )

    def feed(self, line: bytes) -> AutomationEvent | None:
        if self.result is not None:
            raise SyqProtocolError("automation stream has a record after its result")
        record = _object(line, label="automation record")
        if record.get("schema") != SCHEMA:
            raise SyqProtocolError("unsupported automation schema")
        if _integer(record, "schema_version") != self.schema_version:
            raise SyqProtocolError("unsupported automation schema version")
        seq = _integer(record, "seq")
        if seq != self._next_seq:
            raise SyqProtocolError(
                f"automation sequence is {seq}, expected {self._next_seq}"
            )
        self._next_seq += 1
        record_type = _string(record, "type")
        common = {
            "protocol": ProtocolMetadata(SCHEMA, self.schema_version, seq, record_type)
        }

        if self.run is None:
            if record_type != "run":
                raise SyqProtocolError("automation stream must begin with a run record")
            run_id = _string(record, "run_id")
            if not run_id:
                raise SyqProtocolError("automation run_id may not be empty")
            mode = _string(record, "mode")
            dry_run = _boolean(record, "dry_run")
            if mode != self.expected_mode:
                raise SyqProtocolError(
                    f"automation mode is {mode!r}, expected {self.expected_mode!r}"
                )
            if mode == "cp":
                prune = _boolean(record, "prune")
                mapping = _boolean(record, "mapping")
                expected_values = (
                    (prune, self.expected_prune, "prune"),
                    (mapping, self.expected_mapping, "mapping"),
                    (dry_run, self.expected_dry_run, "dry_run"),
                )
            else:
                if "prune" in record or "mapping" in record:
                    raise SyqProtocolError(
                        f"an {mode} run record may not contain copy-mode fields"
                    )
                prune = None
                mapping = None
                expected_values = (
                    (dry_run, self.expected_dry_run, "dry_run"),
                )
            for actual, expected, label in expected_values:
                if actual != expected:
                    raise SyqProtocolError(
                        f"automation run {label} disagrees with the invocation"
                    )
            if record.get("verify_only", False):
                raise SyqProtocolError("verify-only result streams are no longer supported")
            if not prune and ("prune_before" in record or "max_delete" in record):
                raise SyqProtocolError("prune_before and max_delete require a pruning run")
            event = RunEvent(
                **common,
                run_id=run_id,
                started_at=_integer(record, "started_at"),
                syq_version=_string(record, "syq_version"),
                mode=mode,
                prune=prune,
                mapping=mapping,
                dry_run=dry_run,
                endpoints=_endpoints(record),
                prune_before=_optional_boolean(record, "prune_before"),
                max_delete=_optional_integer(record, "max_delete"),
            )
            if mode == "rm" and (
                len(event.endpoints) != 1
                or event.endpoints[0].role is not EndpointRole.SOURCE
            ):
                raise SyqProtocolError(
                    "an rm run must contain exactly one source endpoint"
                )
            if mode == "mv" and [e.role for e in event.endpoints] != [EndpointRole.SOURCE, EndpointRole.DESTINATION]:
                raise SyqProtocolError("an mv run must contain source and destination endpoints")
            self.run = event
            return event

        if record_type == "run":
            raise SyqProtocolError("automation stream contains more than one run record")
        if self.run.mode == "mv":
            if record_type in {"move_sources", "stream_result"}:
                raise SyqProtocolError(f"unexpected {record_type} in move results")
            if record_type in {"trace", "operation_result"}:
                if record.get("action") == OperationAction.DELETE:
                    raise SyqProtocolError("mv cannot prune the destination")
                self._copy_records = True
            if record_type == "rename_result":
                disposition = _enum(record, "disposition", RenameDisposition)
                replaces = _optional_boolean(record, "replaces")
                if disposition in (RenameDisposition.RENAMED, RenameDisposition.WOULD_RENAME):
                    if self.run.dry_run != (disposition is RenameDisposition.WOULD_RENAME):
                        raise SyqProtocolError("rename disposition disagrees with dry_run")
                    if replaces is None:
                        raise SyqProtocolError("a planned or completed rename needs replaces")
                self._renames[disposition] += 1
                return RenameResult(
                    **common, src=_tagged(record.get("src"), label="src"),
                    dst=_tagged(record.get("dst"), label="dst"), kind=_enum(record, "kind", EntryKind),
                    disposition=disposition, replaces=replaces,
                )
            if record_type == "source_kept":
                self._kept += 1
                return SourceKept(**common, path=_tagged(record.get("path"), label="path"))
        if record_type == "progress":
            if "activity" in record and not isinstance(record["activity"], dict):
                raise SyqProtocolError("progress activity must be an object")
            return ProgressEvent(
                **common,
                bytes_done=_integer(record, "bytes_done"),
                bytes_total=_integer(record, "bytes_total"),
                bytes_unchanged=_integer(record, "bytes_unchanged"),
                files_done=_integer(record, "files_done"),
                files_total=_integer(record, "files_total"),
                files_unchanged=_integer(record, "files_unchanged"),
                files_excluded=_integer(record, "files_excluded"),
                scanned=_integer(record, "scanned"),
                scan_done=_boolean(record, "scan_done"),
                timings=_timings(record),
                activity=record.get("activity"),
                rate_bytes_per_second=_optional_integer(record, "rate_bytes_per_second"),
                eta_ms=_optional_integer(record, "eta_ms"),
                phase=_enum(record, "phase", MovePhase) if self.run.mode == "mv" else None,
            )
        if record_type == "trace":
            if self.run.mode == "rm":
                raise SyqProtocolError("an rm automation stream contains a cp trace")
            if not self.run.dry_run:
                raise SyqProtocolError("a live automation stream contains a trace")
            return TraceEvent(
                **common,
                action=_enum(record, "action", OperationAction),
                dst=_tagged(record.get("dst"), label="dst"),
                src=_tagged(record["src"], label="src") if "src" in record else None,
                kind=_enum(record, "kind", EntryKind),
                bytes=_optional_integer(record, "bytes"),
                reason=_enum(record, "reason", TraceReason),
                ownership_conditional=_optional_boolean(record, "ownership_conditional"),
            )
        if record_type == "blocked_deletion":
            if not (self.run.prune and self.run.dry_run):
                raise SyqProtocolError("blocked_deletion requires a pruning dry run")
            class_ = _enum(record, "class", ErrorClass)
            if class_ is not ErrorClass.SAFETY_LIMIT:
                raise SyqProtocolError("blocked_deletion class must be safety_limit")
            return BlockedDeletion(
                **common,
                dst=_tagged(record.get("dst"), label="dst"),
                kind=_enum(record, "kind", EntryKind),
                class_=class_,
            )
        if record_type == "stream_result" and self.stream_entries is not None:
            index = _integer(record, "entry")
            if index not in self.stream_entries or index in self.stream_outcomes:
                raise SyqProtocolError("unexpected or duplicate callback mapping outcome")
            disposition = _string(record, "disposition")
            if disposition not in {"succeeded", "failed", "skipped", "planned"}:
                raise SyqProtocolError("unknown callback mapping disposition")
            dry_run = _boolean(record, "dry_run")
            if dry_run != self.expected_dry_run or (disposition == "planned" and not dry_run) or (disposition == "succeeded" and dry_run):
                raise SyqProtocolError("callback mapping outcome disagrees with dry_run")
            message = _optional_string(record, "message")
            if disposition == "failed" and not message:
                raise SyqProtocolError("failed callback mapping has no error message")
            def endpoint(name):
                value = record.get(name)
                if not isinstance(value, dict):
                    raise SyqProtocolError("invalid callback mapping endpoint")
                if value.get("callback") is True and value.get("entry") == index:
                    return None
                return _tagged(value.get("path"), label=name)
            source, destination = endpoint("source"), endpoint("destination")
            if source is not None and destination is not None:
                raise SyqProtocolError("callback result contains no callback endpoint")
            self.stream_outcomes.add(index)
            return MappingStreamResult(**common, entry=index, source=source, destination=destination,
                disposition=disposition, dry_run=dry_run, bytes=_optional_integer(record, "bytes"), message=message)
        if record_type == "operation_result":
            if self.run.mode == "rm":
                raise SyqProtocolError(
                    "an rm automation stream contains a cp operation result"
                )
            disposition = _enum(record, "disposition", Disposition)
            # A destination inspection can fail during the copy preview.
            if self.run.dry_run and disposition is not Disposition.FAILED:
                raise SyqProtocolError(
                    "a dry-run operation result must report a failure"
                )
            if disposition is not Disposition.SUCCEEDED:
                self._copy_failed = True
            return OperationResult(
                **common,
                action=_enum(record, "action", OperationAction),
                dst=_tagged(record.get("dst"), label="dst"),
                src=_tagged(record["src"], label="src") if "src" in record else None,
                kind=_optional_enum(record, "kind", EntryKind),
                disposition=disposition,
                bytes=_optional_integer(record, "bytes"),
                attempts=_optional_integer(record, "attempts"),
                retryable=_optional_enum(record, "retryable", Retryability),
                class_=_optional_enum(record, "class", ErrorClass),
                os_kind=_optional_enum(record, "os_kind", OsKind),
                message=_optional_string(record, "message"),
                expected_hash=_expected_hash(record),
                metadata=_destination_metadata(record),
            )
        if record_type == "selection_result":
            if self.run.mode == "cp":
                raise SyqProtocolError(
                    "a cp automation stream contains an rm selection result"
                )
            status = _enum(record, "status", SelectionStatus)
            kind = _optional_enum(record, "kind", EntryKind)
            selector = _integer(record, "selector")
            if self._rm_removal_started:
                raise SyqProtocolError(
                    "an rm selection result appears after removal outcomes"
                )
            if selector in self._rm_selections:
                raise SyqProtocolError(
                    f"rm selector {selector} has more than one selection result"
                )
            if (
                self.expected_selectors_total is not None
                and selector >= self.expected_selectors_total
            ):
                raise SyqProtocolError(
                    f"rm selector {selector} exceeds the invocation's selector count"
                )
            if status is SelectionStatus.RESOLVED and kind is None:
                raise SyqProtocolError("a resolved selector must contain its kind")
            if status is SelectionStatus.MISSING and kind is not None:
                raise SyqProtocolError("a missing selector may not contain a kind")
            self._rm_selections[selector] = status
            return SelectionResult(
                **common,
                selector=selector,
                path=_tagged(record.get("path"), label="path"),
                status=status,
                kind=kind,
            )
        if record_type == "removal_trace":
            if self.run.mode == "cp":
                raise SyqProtocolError(
                    "a cp automation stream contains an rm removal trace"
                )
            if not self.run.dry_run:
                raise SyqProtocolError("a live rm stream contains a removal trace")
            disposition = _enum(record, "disposition", RemovalDisposition)
            if disposition is not RemovalDisposition.WOULD_REMOVE:
                raise SyqProtocolError(
                    "a removal trace disposition must be would_remove"
                )
            selector = _integer(record, "selector")
            self._validate_removal_selector(selector)
            self._rm_removal_started = True
            self._rm_entries[disposition] += 1
            return RemovalTrace(
                **common,
                selector=selector,
                path=_tagged(record.get("path"), label="path"),
                kind=_enum(record, "kind", EntryKind),
                disposition=disposition,
                s3_version_id=_optional_string(record, "s3_version_id"),
                s3_delete_marker=_boolean(record, "s3_delete_marker") if "s3_delete_marker" in record else None,
            )
        if record_type == "removal_result":
            if self.run.mode == "cp":
                raise SyqProtocolError(
                    "a cp automation stream contains an rm removal result"
                )
            disposition = _enum(record, "disposition", RemovalDisposition)
            if disposition is RemovalDisposition.WOULD_REMOVE:
                raise SyqProtocolError(
                    "a removal result disposition may not be would_remove"
                )
            if self.run.dry_run and disposition is not RemovalDisposition.FAILED:
                raise SyqProtocolError(
                    "a dry-run rm stream contains a successful live removal result"
                )
            selector = _integer(record, "selector")
            self._validate_removal_selector(selector)
            kind = _optional_enum(record, "kind", EntryKind)
            retryable = _optional_enum(record, "retryable", Retryability)
            class_ = _optional_enum(record, "class", ErrorClass)
            os_kind = _optional_enum(record, "os_kind", OsKind)
            message = _optional_string(record, "message")
            failure_fields = (retryable, class_, os_kind, message)
            if disposition is RemovalDisposition.FAILED:
                if retryable is None or class_ is None or message is None:
                    raise SyqProtocolError(
                        "a failed removal result needs retryability, class, and message"
                    )
            elif kind is None:
                raise SyqProtocolError("a successful removal result needs its kind")
            elif any(value is not None for value in failure_fields):
                raise SyqProtocolError(
                    "a successful removal result may not contain failure fields"
                )
            self._rm_removal_started = True
            self._rm_entries[disposition] += 1
            return RemovalResult(
                **common,
                selector=selector,
                path=_tagged(record.get("path"), label="path"),
                kind=kind,
                disposition=disposition,
                attempts=_integer(record, "attempts"),
                retryable=retryable,
                class_=class_,
                os_kind=os_kind,
                message=message,
                s3_version_id=_optional_string(record, "s3_version_id"),
                s3_delete_marker=_boolean(record, "s3_delete_marker") if "s3_delete_marker" in record else None,
            )
        if record_type == "error":
            event = ErrorEvent(
                **common,
                phase=_optional_enum(record, "phase", MovePhase) if self.run.mode == "mv" else None,
                message=_string(record, "message"),
                class_=_optional_enum(record, "class", ErrorClass),
                os_kind=_optional_enum(record, "os_kind", OsKind),
                diagnostic_for=(
                    _tagged(record["diagnostic_for"], label="diagnostic_for")
                    if "diagnostic_for" in record
                    else None
                ),
            )
            if self.run.mode == "rm" or (self.run.mode == "mv" and event.diagnostic_for is None):
                self._error_records += 1
                if event.phase is not None:
                    self._phase_errors.add(event.phase)
            return event
        if record_type == "result":
            if self.stream_entries is not None and record.get("status") in {"success", "partial"} and self.stream_outcomes != self.stream_entries:
                raise SyqProtocolError("stream mapping result omitted callback outcomes")
            status = _enum(record, "status", OperationStatus)
            exit_code = _integer(record, "exit_code")
            allowed_exit_codes = {
                OperationStatus.SUCCESS: {0},
                OperationStatus.PARTIAL: {23},
                OperationStatus.REFUSED: {25},
                OperationStatus.ABORTED: {1},
                # A child can reject its arguments after mv opened the stream.
                OperationStatus.FAILED: {1, 2} if self.run.mode == "mv" else {1},
            }
            if exit_code not in allowed_exit_codes[status]:
                raise SyqProtocolError(
                    "automation status disagrees with the terminal exit_code"
                )
            dry_run = _boolean(record, "dry_run")
            if dry_run != self.run.dry_run:
                raise SyqProtocolError(
                    "automation result dry_run disagrees with the run record"
                )
            if self.run.mode == "mv":
                self.result = self._move_result(record, common["protocol"], status, exit_code, dry_run)
                return self.result
            if self.run.mode == "rm":
                if _string(record, "mode") != "rm":
                    raise SyqProtocolError("an rm terminal result must carry mode 'rm'")
                if status not in {
                    OperationStatus.SUCCESS,
                    OperationStatus.PARTIAL,
                    OperationStatus.FAILED,
                }:
                    raise SyqProtocolError(
                        "an rm terminal result has an unsupported status"
                    )
                selectors_total = _integer(record, "selectors_total")
                selectors_resolved = _integer(record, "selectors_resolved")
                selectors_missing = _integer(record, "selectors_missing")
                entries_planned = _integer(record, "entries_planned")
                entries_removed = _integer(record, "entries_removed")
                entries_already_absent = _integer(
                    record, "entries_already_absent"
                )
                entries_failed = _integer(record, "entries_failed")
                errors = _integer(record, "errors")
                if (
                    self.expected_selectors_total is not None
                    and selectors_total != self.expected_selectors_total
                ):
                    raise SyqProtocolError(
                        "rm selectors_total disagrees with the invocation"
                    )
                if selectors_resolved + selectors_missing > selectors_total:
                    raise SyqProtocolError(
                        "rm selector totals exceed selectors_total"
                    )
                if any(selector >= selectors_total for selector in self._rm_selections):
                    raise SyqProtocolError(
                        "an rm selection result exceeds terminal selectors_total"
                    )
                if status is not OperationStatus.FAILED and (
                    selectors_resolved + selectors_missing != selectors_total
                ):
                    raise SyqProtocolError(
                        "a settled rm result does not account for every selector"
                    )
                observed_resolved = sum(
                    status is SelectionStatus.RESOLVED
                    for status in self._rm_selections.values()
                )
                observed_missing = sum(
                    status is SelectionStatus.MISSING
                    for status in self._rm_selections.values()
                )
                if (
                    selectors_resolved != observed_resolved
                    or selectors_missing != observed_missing
                ):
                    raise SyqProtocolError(
                        "rm terminal selector totals disagree with selection results"
                    )
                expected_entries = self._removal_counts()
                actual_entries = {
                    "entries_planned": entries_planned,
                    "entries_removed": entries_removed,
                    "entries_already_absent": entries_already_absent,
                    "entries_failed": entries_failed,
                }
                for field, expected in expected_entries.items():
                    if actual_entries[field] != expected:
                        raise SyqProtocolError(
                            f"rm terminal {field} disagrees with per-path records"
                        )
                if errors != self._error_records:
                    raise SyqProtocolError(
                        "rm terminal errors disagree with error records"
                    )
                if dry_run and (
                    entries_removed != 0
                    or entries_already_absent != 0
                ):
                    raise SyqProtocolError(
                        "a dry-run rm result contains live removal totals"
                    )
                if not dry_run and entries_planned != 0:
                    raise SyqProtocolError(
                        "a live rm result contains planned removal totals"
                    )
                if entries_failed > errors:
                    raise SyqProtocolError(
                        "rm entries_failed exceeds its error count"
                    )
                if status is OperationStatus.SUCCESS and errors != 0:
                    raise SyqProtocolError(
                        "a successful rm result contains errors"
                    )
                if status is OperationStatus.PARTIAL and entries_failed == 0:
                    raise SyqProtocolError(
                        "a partial rm result contains no failed entries"
                    )
                if (
                    status is OperationStatus.PARTIAL
                    and errors != entries_failed
                ):
                    raise SyqProtocolError(
                        "a partial rm result has errors not attributable to failed entries"
                    )
                if status is OperationStatus.FAILED and errors == 0:
                    raise SyqProtocolError(
                        "a failed rm result contains no error"
                    )
                result = RmResult(
                    **common,
                    status=status,
                    exit_code=exit_code,
                    dry_run=dry_run,
                    selectors_total=selectors_total,
                    selectors_resolved=selectors_resolved,
                    selectors_missing=selectors_missing,
                    entries_planned=entries_planned,
                    entries_removed=entries_removed,
                    entries_already_absent=entries_already_absent,
                    entries_failed=entries_failed,
                    errors=errors,
                    timings=_timings(record),
                )
                self.result = result
                return result
            if "mode" in record:
                raise SyqProtocolError(
                    "a cp terminal result may not contain an rm mode field"
                )
            if dry_run and self._copy_failed and status is OperationStatus.SUCCESS:
                raise SyqProtocolError("a successful cp preview contains failed operations")
            deletion_values = tuple(
                _optional_integer(record, field)
                for field in (
                    "deletions_planned",
                    "deletions_completed",
                    "deletions_blocked",
                )
            )
            if self.run.prune and any(value is None for value in deletion_values):
                raise SyqProtocolError(
                    "a prune result must contain every deletion total"
                )
            elif not self.run.prune and any(
                value is not None for value in deletion_values
            ):
                raise SyqProtocolError(
                    "a non-prune result may not contain deletion totals"
                )
            result = CpResult(
                **common,
                bytes_total_known=_boolean(record, "bytes_total_known") if "bytes_total_known" in record else None,
                status=status,
                exit_code=exit_code,
                dry_run=dry_run,
                files_transferred=_integer(record, "files_transferred"),
                files_unchanged=_integer(record, "files_unchanged"),
                files_excluded=_integer(record, "files_excluded"),
                directories_created=_integer(record, "directories_created"),
                symlinks_created=_integer(record, "symlinks_created"),
                specials_created=_integer(record, "specials_created"),
                errors=_integer(record, "errors"),
                bytes_transferred=_integer(record, "bytes_transferred"),
                bytes_unchanged=_integer(record, "bytes_unchanged"),
                timings=_timings(record),
                deletions_planned=deletion_values[0],
                deletions_completed=deletion_values[1],
                deletions_blocked=deletion_values[2],
                replaced_not_in_place=_optional_counts(record, "replaced_not_in_place"),
                metadata_updates=_optional_integer(record, "metadata_updates"),
                container_created=_optional_boolean(record, "container_created"),
            )
            self.result = result
            return result

        # New record types are additive within schema v1. Their envelope and
        # sequence position are validated above, then older SDKs ignore them.
        return None

    def finish(self, returncode: int) -> OperationSummary:
        if self.run is None:
            raise SyqProtocolError("automation stream is empty")
        if self.result is None:
            raise SyqProtocolError("automation stream has no terminal result")
        if self.result.exit_code != returncode:
            raise SyqProtocolError(
                "automation result exit_code does not match the process status"
            )
        return self.result
