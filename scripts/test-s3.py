#!/usr/bin/env python3
"""Disposable, loopback-only S3 integration tests. No cloud credentials needed.

Without SYQ_BINARY, builds target/debug/syq first. SYQ_BINARY must also be a
debug build: the checks use test hooks that release builds leave out, such as
SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS. SYQ_S3_TEST_TIMEOUT raises the 1800-second
overall check deadline for slow hosts.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

from test_network import container
from tooling import ForwardSignals

ROOT = Path(os.path.abspath(__file__)).parent.parent
# PGSTY Silo, a maintained community fork of the MinIO server, release
# RELEASE.2026-09-03T13-18-01Z (multi-architecture index digest).
IMAGE = ("docker.io/pgsty/silo@sha256:"
         "b616a0cf8cb281e7e6bb3c9b1fb53875b4016a2878223925541c18f82d6c5ca3")


def pid_scope():
    """Only clients in the same PID namespace can check each other's PIDs."""
    try:
        if sys.platform == "darwin":
            return subprocess.check_output(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], text=True).strip()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if boot:
            return f"{boot}/{Path('/proc/self/ns/pid').stat().st_ino}"
    except (OSError, subprocess.CalledProcessError):
        pass
    return None


def cleanup_stale(labels):
    filters = [arg for label in labels for arg in ("--filter", f"label={label}")]
    # JSON quoting keeps even a malformed multiline PID label in its own row.
    rows = subprocess.check_output(
        ["docker", "ps", "-a", "--no-trunc", *filters,
         "--format", '{{.ID}} {{json (.Label "syq.pid")}}'], text=True)
    for row in rows.split("\n"):
        match = re.fullmatch(r'([0-9a-f]{64}) "([1-9][0-9]{0,9})"', row)
        if not match:
            continue
        container, pid = match.groups()
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            subprocess.run(["docker", "rm", "-f", container], check=True)
        except (PermissionError, OverflowError):
            pass


def create_bucket(binary, children):
    # The shared checks read the syq binary from their command line.
    sys.argv[1:] = [binary]
    spec = importlib.util.spec_from_file_location("checks", "tests/object-storage/check.py")
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    checks.create_fixture_bucket(60, children.check)


def linux_checks(binary, server, children):
    # Join the server's loopback-only network. Neither process has a route to
    # the host or the Internet. No Docker socket or host ports are needed.
    with tempfile.TemporaryDirectory(prefix="syq-s3-") as work:
        directory = Path(work)
        directory.chmod(0o755)
        source = Path(binary).resolve(strict=True)
        python = Path(sys.executable).resolve()
        mounts = [(source, "/candidate")]
        if not python.is_relative_to("/usr/bin"):
            mounts.append((python.parent.parent, python.parent.parent))
        options = ["-e", "AWS_ENDPOINT_URL_S3=http://127.0.0.1:9000"]
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION",
                     "AWS_EC2_METADATA_DISABLED", "SYQ_TEST_BUCKET", "SYQ_S3_TEST_TIMEOUT"):
            options.extend(["-e", name])
        command = container(directory, mounts=mounts, network=f"container:{server}", options=options)
        status, _ = children.run(*command, str(python), "-B", __file__, "--inside", "/candidate")
        return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("binary", nargs="?", metavar="SYQ_BINARY")
    mode.add_argument("--cleanup-stale", action="store_true",
                      help="remove test containers whose PID has exited in this host boot "
                           "and PID namespace, then exit")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside:
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            raise SystemExit("S3 checks require an isolated loopback interface")
        children = ForwardSignals()
        create_bucket(args.binary, children)
        os.execv(sys.executable, [sys.executable, "tests/object-storage/run.py", args.binary])
    scope = pid_scope()
    labels = ["syq.ephemeral=true", "syq.script=test-s3.py"]
    if scope:
        labels.append(f"syq.pid_scope={scope}")
    if args.cleanup_stale:
        if not scope:
            raise SystemExit("Cannot identify the local PID namespace for stale-container cleanup")
        return cleanup_stale(labels)

    os.chdir(ROOT)
    binary = args.binary or "target/debug/syq"
    if args.binary is None:
        subprocess.run(["cargo", "build", "--locked"], check=True)
    os.environ.update(AWS_ACCESS_KEY_ID="syq-test-user", AWS_SECRET_ACCESS_KEY="syq-test-password",
                      AWS_REGION="us-east-1", AWS_EC2_METADATA_DISABLED="true",
                      SYQ_TEST_BUCKET="syq-test")
    for name in ("AWS_SESSION_TOKEN", "AWS_PROFILE", "SYQ_TEST_HEADERS"):
        os.environ.pop(name, None)
    children = ForwardSignals()
    container = None
    linux = sys.platform == "linux"
    network = ["--network", "none"] if linux else ["-p", "127.0.0.1::9000"]
    try:
        labels.extend([f"syq.pid={os.getpid()}", f"syq.created_at={int(time.time())}"])
        label_args = [arg for label in labels for arg in ("--label", label)]
        status, output = children.run(
            "docker", "run", "--detach", "--rm", *label_args, "--tmpfs", "/data:rw,size=2g",
            *network, "-e", f"MINIO_ROOT_USER={os.environ['AWS_ACCESS_KEY_ID']}",
            "-e", f"MINIO_ROOT_PASSWORD={os.environ['AWS_SECRET_ACCESS_KEY']}", IMAGE,
            "server", "/data", capture=True, stop=False)
        if status == 0:
            container = output.strip()
        children.check()
        if status:
            return status
        if linux:
            return linux_checks(binary, container, children)
        status, port = children.run(
            "docker", "inspect", "--format",
            '{{(index (index .NetworkSettings.Ports "9000/tcp") 0).HostPort}}', container,
            capture=True)
        if status:
            return status
        os.environ["AWS_ENDPOINT_URL_S3"] = f"http://127.0.0.1:{port.strip()}"
        create_bucket(binary, children)
        # The fault server owns its endpoint and cache; overlap it with the server checks.
        status, _ = children.run(sys.executable, "tests/object-storage/run.py", binary)
        return status
    finally:
        children.shield()
        if container:
            subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
