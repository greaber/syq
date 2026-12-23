#!/usr/bin/env python3
"""Revoke two active restricted copies in the disposable OpenSSH lab."""
import functools
import hashlib
import json
import operator
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import uuid

import syq_real_ssh_lab as lab


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=45, **kwargs)


def remote(command):
    return run("ssh", "destination", command, stdout=subprocess.PIPE, text=True).stdout.strip()


def enrollment():
    records = [json.loads(path.read_bytes()) for path in
               (Path.home() / ".local/state/syq/enrollments").glob("*/enrollment.json")]
    matches = [record for record in records
               if (record["target_login"], record["host"]) == ("syq", "destination")]
    assert len(matches) == 1, matches
    return matches[0]


# Each probe returns (done, last observed state).
wait_for = functools.partial(lab.wait_for, timeout=25, done=operator.itemgetter(0))


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=10)


def main():
    assert sys.argv[1:] in ([], ["--no-tcp"])
    transport = sys.argv[1:]
    root = "/tmp/syq-real-ssh/revoke-active-" + uuid.uuid4().hex
    source = "/tmp/syq-real-ssh/revoke-source"
    remote("mkdir -p " + shlex.quote(root))
    run("ssh", "source", "python3 -c " + shlex.quote(
        f"from pathlib import Path; p = Path({source!r}); p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b'x' * (32 << 20))"))
    run("syq", "receiver", "enroll", "destination")
    before = enrollment()
    # EnrollmentId is serialized as bytes in the private JSON state.
    identifier = bytes(before["id"]).hex()
    state = before["remote_home"] + "/.local/share/syq/enrollments/" + identifier
    processes = []
    outputs = []
    try:
        for name in ("one", "two"):
            output = tempfile.TemporaryFile()
            outputs.append(output)
            process = subprocess.Popen([
                "syq", "cp", "--from", "source", source, "--to", "destination",
                "--as", f"{root}/{name}", "--performance-tuning", "workers=1", "--resource-limits", "bandwidth=1M", "--no-progress", *transport,
                # The cap counts transport bytes; compression would let this
                # repetitive payload finish before revocation.
                "--no-compress",
            ], stdout=output, stderr=output, start_new_session=True)
            processes.append(process)
        probe = "python3 -c " + shlex.quote(f"""
import json
from pathlib import Path
root = Path({root!r})
print(json.dumps([any(p.open('rb').read(4 << 20) == b'x' * (4 << 20) for p in root.glob('.' + name + '.syq-tmp.*')) for name in ('one', 'two')]))
""")
        def started():
            assert all(process.poll() is None for process in processes), "copy exited before revocation"
            observed = json.loads(remote(probe))
            return all(observed), observed
        wait_for("two admitted, writing receivers", started)
        run("syq", "receiver", "revoke", identifier)
        remote("test ! -e " + shlex.quote(state))
        for process in processes:
            status = process.wait(timeout=25)
            assert status != 0, "revoked transfer reported success"
        for output in outputs:
            output.seek(0)
            print(output.read().decode(errors="replace"), end="", flush=True)
        remote("test ! -e " + shlex.quote(root + "/one") + " && test ! -e " + shlex.quote(root + "/two"))
        # Copies under a fresh enrollment can resume their partials normally.
        run("syq", "receiver", "enroll", "destination")
        after = enrollment()
        assert after["id"] != before["id"], "revocation reused the old enrollment identity"
        assert after["results_public_key"] != before["results_public_key"]
        for name in ("one", "two"):
            with tempfile.TemporaryDirectory(prefix="revoke-resume-results-") as temporary:
                results = Path(temporary) / "results.ndjson"
                run("syq", "cp", "--from", "source", source, "--to", "destination",
                    "--as", f"{root}/{name}", "--performance-tuning", "workers=2", "--no-progress", "--results", str(results), *transport)
                terminal = [json.loads(line) for line in results.read_text().splitlines()][-1]
                assert terminal["type"] == "result" and terminal["status"] == "success", terminal
                assert 0 < terminal["bytes_transferred"] <= 28 << 20, terminal
            actual = remote("sha256sum " + shlex.quote(root + "/" + name)).split()[0]
            assert actual == hashlib.sha256(b'x' * (32 << 20)).hexdigest()
        # Without the build in the server's store, revoking uploads it for
        # its one session and leaves nothing staged.
        store = "\"$HOME/.local/lib/syq\""
        remote(f"mv {store} \"$HOME/.local/lib/syq-aside\"")
        try:
            run("syq", "receiver", "revoke", bytes(after["id"]).hex())
            remote("test ! -e " + shlex.quote(after["remote_home"] + "/.local/share/syq/enrollments/" + bytes(after["id"]).hex()))
            assert remote(f"ls -A {store}") == "", "revocation left its upload staged"
        finally:
            remote(f"rm -rf {store} && mv \"$HOME/.local/lib/syq-aside\" {store}")
        print("Active receiver revocation and fresh-enrollment resume passed", flush=True)
    except BaseException:
        for process in processes:
            stop(process)
        for output in outputs:
            output.seek(0)
            print(output.read().decode(errors="replace"), end="", flush=True)
        raise
    finally:
        for process in processes:
            stop(process)
        for output in outputs:
            output.close()


if __name__ == "__main__":
    main()
