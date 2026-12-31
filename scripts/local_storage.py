"""The pinned local S3 server, for scripts/test-s3.py and scripts/test_network.py --s3.

Run as a program inside the private network that test_network.py makes, it
starts the server and then a command: local_storage.py SERVER COMMAND [ARG ...]
"""
import contextlib
import ctypes
import importlib.util
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

from tooling import ForwardSignals, ToolError, output, report_errors, tools_directory

ROOT = Path(__file__).resolve().parents[1]
# PGSTY Silo, a maintained community fork of the MinIO server, release
# RELEASE.2026-09-03T13-18-01Z (multi-architecture index digest).
IMAGE = ("docker.io/pgsty/silo@sha256:"
         "b616a0cf8cb281e7e6bb3c9b1fb53875b4016a2878223925541c18f82d6c5ca3")
# Files are kept in memory here, and are gone with the private network.
DATA = "/run/storage"
PR_SET_CHILD_SUBREAPER = 36
CHILDREN = Path("/proc/thread-self/children")
# What would send a command to another service, or through a proxy.
ELSEWHERE = re.compile(r"AWS_|SYQ_S3_(ENDPOINT|REGION|PROFILE|ACCESS_KEY|SECRET|SESSION|HEADER|WRITE_HEADER)"
                       r"|SYQ_TEST_HEADERS$|.*_proxy$", re.IGNORECASE)


def cached_server():
    return tools_directory() / f"storage-server-{IMAGE.rpartition(':')[2][:12]}-{os.uname().machine}"


def server():
    """The server's executable, which needs no container to run."""
    program = cached_server()
    if not program.exists():
        program.parent.mkdir(parents=True, exist_ok=True)
        # Always this machine's own architecture, for which the file is named.
        created = output("docker", "create", "--network", "none", IMAGE,
                         env=dict(os.environ, DOCKER_DEFAULT_PLATFORM="")).strip()
        try:
            with tempfile.TemporaryDirectory(dir=program.parent) as scratch:
                output("docker", "cp", "--quiet", f"{created}:/usr/bin/silo", f"{scratch}/server")
                os.rename(f"{scratch}/server", program)
        finally:
            output("docker", "rm", "--volumes", created)
    return str(program)


def create_bucket(binary, check):
    """Wait for the server that AWS_ENDPOINT_URL_S3 names, then create SYQ_TEST_BUCKET.
    `check` is called while waiting and can raise to give up."""
    # The shared checks read the syq binary from their command line.
    sys.argv[1:] = [binary]
    spec = importlib.util.spec_from_file_location("checks", ROOT / "tests/object-storage/check.py")
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    checks.create_fixture_bucket(60, check)


def adopt_orphans():
    """Make what a child leaves behind a child of this process, for end_children."""
    if ctypes.CDLL(None).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0):
        raise ToolError("cannot adopt the processes that the command leaves behind")
    # The numbers in another PID namespace's /proc are those of other processes.
    if os.readlink("/proc/self") != str(os.getpid()) or not CHILDREN.exists():
        raise ToolError("cannot list child processes: /proc is of another PID namespace or lacks them")


def end_children():
    """Kill all children, and theirs, which become children of this process."""
    while running := CHILDREN.read_text().split():
        for pid in running:
            os.kill(int(pid), signal.SIGKILL)
            os.waitpid(int(pid), 0)


def main():
    program, *command = sys.argv[1:]
    for name in [name for name in os.environ if ELSEWHERE.match(name)]:
        del os.environ[name]
    os.environ.update(
        AWS_ENDPOINT_URL_S3="http://127.0.0.1:9000", AWS_REGION="us-east-1",
        AWS_ACCESS_KEY_ID="syq-test-user", AWS_SECRET_ACCESS_KEY="syq-test-password",
        AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
        AWS_EC2_METADATA_DISABLED="true", SYQ_TEST_BUCKET="syq-test")
    children = ForwardSignals()
    # Adopt what the command leaves behind, such as a benchmark's workers. If
    # this process is killed itself, at least the server and the command end.
    adopt_orphans()
    tied = ["setpriv", "--pdeathsig", "KILL"]
    process = subprocess.Popen(
        [*tied, program, "server", "--quiet", "--address", "127.0.0.1:9000", DATA],
        env=dict(os.environ, HOME="/run", MINIO_BROWSER="off", MINIO_ROOT_USER=os.environ["AWS_ACCESS_KEY_ID"],
                 MINIO_ROOT_PASSWORD=os.environ["AWS_SECRET_ACCESS_KEY"]),
        # Ctrl-C goes to the command alone, which may still clean up on the server.
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, start_new_session=True)

    def check():
        children.check()
        if process.poll() is not None:
            raise ToolError(f"the storage server ended with status {process.returncode}")

    try:
        with contextlib.redirect_stdout(sys.stderr):
            create_bucket(program, check)
        status, _ = children.run(*tied, *command)
        check()
        return status if status >= 0 else 128 - status
    finally:
        end_children()


if __name__ == "__main__":
    sys.exit(report_errors(main))
