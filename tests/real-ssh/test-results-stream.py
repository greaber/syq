#!/usr/bin/env python3
"""Results of copies between two servers, written on the runner.

Every route writes ordinary results on the machine that ran syq. Through a
command-restricted receiver, the destination's own records of what it
changed arrive through the source, which cannot alter them; through other
routes, the coordinating server's records arrive. A refusal by the receiver
decides the outcome, and results the coordinator cuts short fail the copy.
"""
import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = "/tmp/syq-real-ssh/results-stream"
FILES = ["a", "b", "sub/c"]


def run(argv, *, expected=0, env=None):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
                            env=None if env is None else {**os.environ, **env})
    if result.returncode != expected:
        raise AssertionError(f"{shlex.join(argv)}: exit {result.returncode}, expected {expected}\n"
                             f"{result.stdout.decode(errors='replace')}\n{result.stderr.decode(errors='replace')}")
    return result


def ssh(host, script):
    return run(["ssh", host, "python3 -c " + shlex.quote(script)])


def copy(name, *flags, expected=0, env=None, results=True, source="source"):
    argv = ["syq", "cp", "--no-progress", "--performance-tuning", "workers=2",
            "--from", "source", "--srcs-in", ROOT + "/" + source,
            "--to", "destination", "--into", ROOT + "/" + name, *flags]
    with tempfile.TemporaryDirectory(prefix="syq-results-stream-") as temporary:
        path = Path(temporary) / "results.ndjson"
        result = run(argv + (["--results", str(path)] if results else []), expected=expected, env=env)
        records = [json.loads(line) for line in path.read_text().splitlines()] if results else []
    if records:
        # One ordinary stream, sequenced on this machine.
        assert records[0]["type"] == "run", records
        assert [record["seq"] for record in records] == list(range(len(records))), records
        assert records[-1]["type"] == "result", records
    return result, records


def changed(records):
    return sorted(record["dst"]["value"] for record in records
                  if record["type"] == "operation_result" and record["action"] == "transfer_file"
                  and record["disposition"] == "succeeded")


def refused_paths(records):
    return [record["dst"]["value"] for record in records
            if record["type"] == "operation_result" and record["disposition"] == "failed"]


def failed_source_removal():
    print("results: the receiver got both files but the source could remove only one", flush=True)
    source = ROOT + "/remove-source"
    destination = ROOT + "/remove-target"
    ssh("source", f"from pathlib import Path; p=Path({source!r}); (p/'locked').mkdir(parents=True); "
                  "(p/'go').write_bytes(b'other'); (p/'locked/keep').write_bytes(b'protected'); "
                  "(p/'locked').chmod(0o555)")
    move = ["syq", "mv", "--from", "source", "--src-non-dirs", source + "/go", source + "/locked/keep",
            "--to", "destination", "--into", destination, "--results-fd=1"]
    try:
        result = run(move, expected=23)
    finally:
        ssh("source", f"from pathlib import Path; Path({source + '/locked'!r}).chmod(0o755)")
    records = [json.loads(line) for line in result.stdout.splitlines()]
    summary = records[-1]
    assert summary["type"] == "result" and summary["mode"] == "mv", records
    assert summary["exit_code"] == 23 and summary["status"] == "partial", records
    assert summary["copy_status"] == "success" and summary["removal_status"] == "partial", records
    assert changed(records) == ["go", "keep"] and summary["files_transferred"] == 2, records
    assert summary["entries_removed"] == summary["entries_failed"] == 1 and summary["entries_kept"] == 0, records
    assert sorted((r["path"]["value"], r["disposition"]) for r in records if r["type"] == "removal_result") == [
        (source + "/go", "removed"), (source + "/locked/keep", "failed")], records
    assert [r["phase"] for r in records if r["type"] == "error"] == ["removal"], records
    ssh("source", f"from pathlib import Path; p=Path({source!r}); "
                  "assert not (p/'go').exists() and (p/'locked/keep').read_bytes() == b'protected'")
    check_destination = (f"from pathlib import Path; p=Path({destination!r}); "
                         "assert (p/'go').read_bytes() == b'other' and (p/'keep').read_bytes() == b'protected'")
    ssh("destination", check_destination)
    move.remove(source + "/go")
    retry = json.loads(run(move).stdout.splitlines()[-1])
    assert retry["removal_status"] == "success" and retry["entries_removed"] == 1, retry
    assert retry["files_transferred"] == 0 and retry["files_unchanged"] == 1, retry
    ssh("source", f"from pathlib import Path; assert not Path({source + '/locked/keep'!r}).exists()")
    ssh("destination", check_destination)


def main():
    ssh("source", f"from pathlib import Path; p=Path({ROOT + '/source'!r}); (p/'sub').mkdir(parents=True); "
                  "[(p/name).write_bytes(name.encode()) for name in " + repr(FILES) + "]")
    ssh("destination", f"from pathlib import Path; Path({ROOT!r}).mkdir(parents=True)")

    print("results: restricted receiver, TCP and SSH data", flush=True)
    for name, flags in [("restricted", []), ("restricted-ssh", ["--no-tcp"])]:
        _, records = copy(name, *flags)
        assert changed(records) == FILES, (name, records)
        terminal = records[-1]
        assert terminal["status"] == "success" and terminal["exit_code"] == 0, terminal
        assert terminal["files_transferred"] == 3 and terminal["errors"] == 0, terminal

    print("results: unchanged totals come from the coordinator", flush=True)
    _, records = copy("restricted")
    assert changed(records) == [], records
    assert records[-1]["files_unchanged"] == 3 and records[-1]["files_transferred"] == 0, records[-1]

    print("results: a dry run through the restricted receiver", flush=True)
    _, records = copy("restricted-preview", "--dry-run")
    traced = sorted(record["dst"]["value"] for record in records
                    if record["type"] == "trace" and record["action"] == "transfer_file")
    assert traced == FILES, records
    assert records[-1]["dry_run"] and records[-1]["files_transferred"] == 3, records[-1]
    ssh("destination", f"from pathlib import Path; assert not Path({ROOT + '/restricted-preview/a'!r}).exists()")

    print("results: ordinary peer authentication at either end", flush=True)
    for name, flags in [("broker", ["--peer-auth", "broker"]),
                        ("destination-coordinator", ["--peer-auth", "broker", "--coordinate-at", "dst"])]:
        _, records = copy(name, *flags)
        assert changed(records) == FILES, (name, records)
        assert records[-1]["status"] == "success", records[-1]

    print("results: the receiver lists its refusals, which decide the outcome", flush=True)
    # A coordinator that leaves out or rewrites its own records of the
    # refused changes does not change what this machine reports.
    for name, env in [("refused", None),
                      ("refused-omit", {"SYQ_TEST_ALTER_RELAYED_FAILURES": "omit"}),
                      ("refused-alter", {"SYQ_TEST_ALTER_RELAYED_FAILURES": "alter"})]:
        _, records = copy(name, "--receiver-max-entries=2", expected=25, env=env)
        terminal = records[-1]
        assert terminal["status"] == "refused" and terminal["exit_code"] == 25, (name, terminal)
        refused = refused_paths(records)
        assert refused, (name, records)
        for path in refused:
            # A directory created before the limit was reached is listed as
            # created too; the change to it that was refused is listed once.
            # Messages name the directory the copy goes into ".".
            about = [record for record in records
                     if (record.get("dst", {}).get("value") == path
                         and record.get("disposition") != "succeeded")
                     or record.get("message", "").startswith(f"syq: {path or '.'}: ")]
            # Once, from the receiver: its error record and its operation
            # record, which has none of the coordinator's retry fields.
            assert [(record["type"], record.get("class")) for record in about] == [
                ("error", "safety_limit"), ("operation_result", "safety_limit")], (name, path, records)
            assert about[1]["disposition"] == "failed" and "retryable" not in about[1], (name, records)
        assert not any("nothing happened" in record.get("message", "") for record in records), (name, records)
        errors = sum(record["type"] == "error" for record in records)
        assert terminal["errors"] == errors, (name, terminal, records)

    print("results: the coordinator reports what it could not read", flush=True)
    ssh("source", f"from pathlib import Path; p=Path({ROOT + '/unreadable'!r}); p.mkdir(); "
                  "(p/'ok').write_bytes(b'ok'); s=p/'secret'; s.write_bytes(b'secret'); s.chmod(0)")
    _, records = copy("unreadable", expected=23, source="unreadable")
    terminal = records[-1]
    assert terminal["status"] == "partial" and terminal["errors"] == 1, terminal
    assert changed(records) == ["ok"], records
    secret = [record for record in records if record.get("dst", {}).get("value") == "secret"
              or "secret" in record.get("message", "")]
    # Counted once, by the coordinator, which alone saw the source.
    assert [(record["type"], record.get("class")) for record in secret] == [
        ("error", "io"), ("operation_result", "io")], records
    assert "Permission denied" in secret[0]["message"], records
    assert secret[1]["disposition"] == "failed" and secret[1]["retryable"] == "unknown", records
    assert not any("diagnostic_for" in record for record in records), records

    print("results: a deletion the receiver fails is listed once", flush=True)
    ssh("source", f"from pathlib import Path; p=Path({ROOT + '/prune-source/sub'!r}); p.mkdir(parents=True); "
                  "(p/'kept').write_bytes(b'kept')")
    copy("prune-failed", source="prune-source")
    ssh("destination", f"from pathlib import Path; p=Path({ROOT + '/prune-failed/sub'!r}); "
                       "(p/'extra').write_bytes(b'extra'); p.chmod(0o555)")
    try:
        _, records = copy("prune-failed", "--prune", expected=23, source="prune-source")
    finally:
        ssh("destination", f"from pathlib import Path; Path({ROOT + '/prune-failed/sub'!r}).chmod(0o755)")
    extra = [record for record in records if record.get("dst", {}).get("value") == "sub/extra"
             or "sub/extra" in record.get("message", "")]
    # Once, from the receiver: its error record and operation record.
    assert [record["type"] for record in extra] == ["error", "operation_result"], records
    assert extra[1]["action"] == "delete" and extra[1]["disposition"] == "failed", records
    assert "retryable" not in extra[1], records
    assert records[-1]["errors"] == 1 and records[-1]["status"] == "partial", records[-1]

    print("results: hard-link checks a restricted receiver refused together, then one by one", flush=True)
    # Two files, each with its other name outside the copy, so that an
    # unchanged rerun only checks them (no links). With one change left on
    # the grant, the request holding both checks is refused whole, and the
    # receiver lists both; each is then asked about by itself, so one is
    # kept and the other refused again.
    ssh("source", f"import os; from pathlib import Path; p=Path({ROOT + '/hl-source'!r}); p.mkdir(); "
                  f"o=Path({ROOT + '/hl-outside'!r}); o.mkdir(); "
                  "[((p/n).write_bytes(n.encode()), os.link(p/n, o/n)) for n in ('x', 'y')]")
    copy("hl-limit", "--copy-metadata=mtime,hardlinks", source="hl-source")
    identities = ("import os, json; print(json.dumps([os.stat(" + repr(ROOT + "/hl-limit/") + " + n).st_ino "
                  "for n in ('x', 'y')]))")
    before = ssh("destination", identities).stdout
    _, records = copy("hl-limit", "--copy-metadata=mtime,hardlinks", "--receiver-max-entries=1",
                      expected=25, source="hl-source")
    terminal = records[-1]
    assert terminal["status"] == "refused" and terminal["exit_code"] == 25, terminal
    # The files are as they were: nothing about them needed changing.
    assert ssh("destination", identities).stdout == before, records
    ssh("destination", f"from pathlib import Path; d=Path({ROOT + '/hl-limit'!r}); "
                       "assert (d/'x').read_bytes() == b'x' and (d/'y').read_bytes() == b'y'")
    checks = [record["dst"]["value"] for record in records
              if record["type"] == "operation_result" and record["action"] == "transfer_file"
              and record["disposition"] == "failed"]
    # The receiver lists both files for the refused request, and the one
    # it refused again by itself once more. The other was kept: a refused
    # request's records can list a file a later request completed.
    assert sorted(checks) in (["x", "x", "y"], ["x", "y", "y"]), records
    kept = "x" if checks.count("y") == 2 else "y"
    assert terminal["files_unchanged"] == 1, (kept, terminal)
    assert all(record.get("class") == "safety_limit" for record in records
               if record["type"] == "operation_result" and record["disposition"] == "failed"), records
    assert terminal["errors"] == sum(record["type"] == "error" for record in records), records

    print("results: a stream the coordinator cuts short fails the copy", flush=True)
    cut = {"SYQ_TEST_DROP_DESTINATION_RESULTS_END": "1"}
    result, records = copy("cut", expected=1, env=cut)
    terminal = records[-1]
    assert terminal["status"] == "failed" and terminal["exit_code"] == 1, terminal
    assert any(record["type"] == "error" and record.get("class") == "integrity" for record in records), records
    assert b"could not be verified" in result.stderr, result.stderr
    # The check does not depend on --results.
    result, _ = copy("cut-quiet", expected=1, env=cut, results=False)
    assert b"could not be verified" in result.stderr, result.stderr
    # The move must still wait for complete destination evidence even
    # though its caller also receives records on stdout.
    move = ["syq", "mv", "--from", "source", "--srcs-in", ROOT + "/source",
            "--to", "destination", "--into", ROOT + "/move", "--results-fd=1", "-v"]
    for expected, env in [(1, cut), (0, None)]:
        result = run(move, expected=expected, env=env)
        records = [json.loads(line) for line in result.stdout.splitlines()]
        assert all(r["schema_version"] == 6 and r["type"] != "move_sources" for r in records)
        terminal = records[-1]
        assert terminal["mode"] == "mv" and terminal["exit_code"] == expected, records
        if expected:
            assert terminal["copy_status"] == "failed" and terminal["removal_status"] == "not_started"
            ssh("source", f"from pathlib import Path; assert Path({ROOT + '/source/a'!r}).read_bytes() == b'a'")
            move[move.index(ROOT + "/move")] = ROOT + "/moved"
        else:
            assert changed(records) == FILES, records
            assert terminal["copy_status"] == terminal["removal_status"] == "success", terminal
            assert terminal["entries_removed"] == 4, terminal
            ssh("source", f"from pathlib import Path; assert not list(Path({ROOT + '/source'!r}).iterdir())")
    failed_source_removal()
    print("Results stream checks passed", flush=True)


if __name__ == "__main__":
    main()
