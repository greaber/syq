#!/usr/bin/env python3
"""Prepare a pathname retry manifest for review. Never run a copy."""

import argparse
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile

import syq
from syq.protocol import AutomationDecoder, parse_mapping_line


COPY_ACTIONS = {
    syq.EntryKind.FILE: syq.OperationAction.TRANSFER_FILE,
    syq.EntryKind.DIR: syq.OperationAction.CREATE_DIRECTORY,
    syq.EntryKind.SYMLINK: syq.OperationAction.CREATE_SYMLINK,
    syq.EntryKind.SPECIAL: syq.OperationAction.CREATE_SPECIAL,
}


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate JSON field")
    return record


def invalid_number(value):
    raise ValueError(f"{value} is not a JSON number")


def records(path, decode, *, skip_empty=False):
    # json.loads normally keeps the last spelling of a repeated field.
    with path.open("rb") as source:
        for number, line in enumerate(source, 1):
            if skip_empty and not line.rstrip(b"\r\n"):
                continue
            try:
                record = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields,
                                    parse_constant=invalid_number)
                if not isinstance(record, dict):
                    raise ValueError("expected a JSON object")
                yield number, record, decode(line)
            except ValueError as error:
                raise ValueError(f"{path} line {number}: {error}") from error


def failed_entries(results, exit_code, seen):
    decoder = AutomationDecoder(dry_run=False, mapping=True)
    failures = {}
    s3 = False
    errors = Counter()
    classified = Counter()
    # A success can precede a failure for the same destination. Keep the
    # destination index on disk so only failed entries need to stay in memory.
    seen.execute("CREATE TABLE outcomes (dst BLOB PRIMARY KEY) WITHOUT ROWID")
    for number, record, event in records(results, decoder.feed):
        if record["type"] in ("stream_ready", "stream_result"):
            raise ValueError("stream copies require application-specific recovery")
        if isinstance(event, syq.RunEvent):
            s3 = any(endpoint.kind is syq.EndpointKind.S3 for endpoint in event.endpoints)
            if [endpoint.role for endpoint in event.endpoints] != ["source", "destination"]:
                raise ValueError("expected one source and one destination")
        if isinstance(event, syq.ErrorEvent):
            if event.diagnostic_for is not None or event.class_ is syq.ErrorClass.SAFETY_LIMIT:
                raise ValueError(f"inspect the receiver or safety limit at results line {number}")
            errors[event.class_, event.os_kind] += 1
        if not isinstance(event, syq.OperationResult):
            continue
        if event.action != COPY_ACTIONS.get(event.kind):
            raise ValueError(f"unexpected action or kind at results line {number}")
        try:
            seen.execute("INSERT INTO outcomes VALUES (?)", (event.dst.raw,))
        except sqlite3.IntegrityError:
            raise ValueError(f"multiple outcomes for {event.dst.raw!r}") from None
        if event.disposition is syq.Disposition.SUCCEEDED:
            if event.retryable is not None or event.class_ is not None or event.os_kind is not None:
                raise ValueError(f"success with failure details at results line {number}")
            continue
        entry = event.retry_entry()
        if entry is None or event.retryable is None or event.class_ is syq.ErrorClass.SAFETY_LIMIT:
            raise ValueError(f"cannot retry {event.dst.raw!r} from results line {number}")
        failures[event.dst.raw] = (entry, event.os_kind)
        classified[event.class_, event.os_kind] += 1

    result = decoder.finish(exit_code)
    if result.status is not syq.OperationStatus.PARTIAL:
        raise ValueError(f"expected a partial copy, got {result.status}")
    if not failures or result.errors != len(failures) or errors != classified:
        raise ValueError("cannot account for every error with a failed mapping entry")
    return failures, s3


def check_s3_prefixes(paths, failures):
    # A reported path can include an endpoint prefix. Even an exact match
    # is ambiguous if a shorter entry could have produced the same pair.
    for dst, (entry, _) in failures.items():
        suffix = dst
        while b"/" in suffix:
            suffix = suffix.partition(b"/")[2]
            row = paths.execute("SELECT src FROM paths WHERE dst = ?", (suffix,)).fetchone()
            if row and (entry.src.raw == row[0] or entry.src.raw.endswith(b"/" + row[0])):
                raise ValueError(f"S3 result for {dst!r} could also describe {suffix!r}")


def select_entries(manifest, failures, output, s3_paths):
    if s3_paths is not None:
        s3_paths.execute("CREATE TABLE paths (dst BLOB PRIMARY KEY, src BLOB) WITHOUT ROWID")
    matched = set()
    for number, record, original in records(manifest, parse_mapping_line, skip_empty=True):
        # A missing source with no declared kind can be reported as a file
        # even when another entry needs this destination to be a directory.
        dst = original.dst.raw
        if s3_paths is not None:
            try:
                s3_paths.execute("INSERT INTO paths VALUES (?, ?)", (dst, original.src.raw))
            except sqlite3.IntegrityError:
                raise ValueError(f"duplicate mapping destination at manifest line {number}") from None
        parent = dst.rpartition(b"/")[0]
        while parent:
            if parent in failures and failures[parent][0].kind is not syq.EntryKind.DIR:
                raise ValueError(f"failed non-directory {parent!r} has mapped children")
            parent = parent.rpartition(b"/")[0]
        if dst not in failures:
            continue
        failed, os_kind = failures[dst]
        if dst in matched:
            raise ValueError(f"duplicate mapping destination at manifest line {number}")
        if (original.src != failed.src or original.kind not in (None, failed.kind)
                or original.expected_hash != failed.expected_hash
                or original.metadata != failed.metadata):
            raise ValueError(f"manifest line {number} disagrees with the failed operation")
        matched.add(dst)
        for key in ("src", "dst"):
            path = record[key]
            if set(path) - {"encoding", "value", "display"} or not isinstance(path.get("display", ""), str):
                raise ValueError(f"unexpected {key} path fields at manifest line {number}")
        # A missing source can be reported as a file before syq has seen
        # its kind. Keep any explicit constraint, but don't invent one.
        if os_kind is not syq.OsKind.NOT_FOUND:
            record["kind"] = failed.kind.value
        output.write(json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n")
    if len(matched) != len(failures):
        raise ValueError("missing failed destinations in the original manifest")
    if s3_paths is not None:
        check_s3_prefixes(s3_paths, failures)


def prepare(manifest, results, exit_code, output):
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        staging = Path(directory) / "retry"
        with closing(sqlite3.connect(Path(directory) / "index")) as seen:
            failures, s3 = failed_entries(results, exit_code, seen)
            check_prefixes = s3 and any(b"/" in dst for dst in failures)
            with staging.open("x", encoding="utf-8") as target:
                staging.chmod(0o600)
                select_entries(manifest, failures, target, seen if check_prefixes else None)
        # Publish only the complete, closed file. A pre-existing name (even
        # a dangling symlink) makes link fail instead of replacing anything.
        os.link(staging, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exit-code", type=int, required=True, help="actual status of syq cp")
    parser.add_argument("manifest", type=Path, help="original --mapping file")
    parser.add_argument("results", type=Path, help="completed --results file from that run")
    parser.add_argument("output", type=Path, help="fresh filename for the retry manifest")
    args = parser.parse_args()
    try:
        prepare(args.manifest, args.results, args.exit_code, args.output)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Cannot prepare retry: {error}\n")


if __name__ == "__main__":
    main()
