#!/usr/bin/env python3
r"""Refresh Linux x86-64 library counts after compiler or dependency changes.

With the project's pinned tools, Nix and the local S3 test fixture available:

    tools=$(nix --extra-experimental-features 'nix-command flakes' build \
      --no-update-lock-file --no-link --print-out-paths .#release-deps.trainer)
    python3 scripts/test_network.py --s3 python3 scripts/train-release-profile.py \
      "$tools" target/profile

Use a new output directory. Review the match count in the Linux dependency
build after changing libraries, compiler or flags. The names of even unchanged
functions can change. Inspect libraries.txt, then compare release packages with
and without the candidate linux-x86_64.txt.zst before updating nix/. The counts
depend on scheduling. Normal builds always use the checked-in input.
"""
import argparse
import contextlib
import os
from pathlib import Path
import random
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def verify(source, dest):
    if ({p.name for p in source.iterdir()} != {p.name for p in dest.iterdir()}
            or any(p.read_bytes() != (dest / p.name).read_bytes() for p in source.iterdir())):
        raise ValueError(f"copy of {source.name} to {dest.name} differs")


def check_transport(hot):
    # A peer copy also exercises h2. Its small number of headers leaves the
    # header codec cold if the storage workload silently falls back to HTTP/1.
    for name in ("rustls", "hpack"):
        if name not in hot:
            raise ValueError(f"missing {name} among the hottest functions, check the HTTPS workload")


def exercise(tools, root):
    binary = tools / "syq-instrumented"
    # local_storage supplies only the disposable server's settings.
    env = {k: v for k, v in os.environ.items() if k.startswith("AWS_")}
    env.update(HOME=str(root), PATH=os.environ["PATH"], SSL_CERT_FILE=str(root / "cert.pem"),
               AWS_ENDPOINT_URL_S3="https://127.0.0.1:9443")
    profiles = []

    def copy(*args):
        # A helper can exit while LLVM is updating a shared profile. Keep
        # just the clients we waited for, which include both directions.
        index = len(profiles)
        env["LLVM_PROFILE_FILE"] = str(root / f"{index}-%p.profraw")
        with subprocess.Popen([binary, "cp", "--no-progress", *args], env=env, cwd=root) as process:
            try:
                status = process.wait(120)
            except BaseException:
                process.kill()
                raise
            if status:
                raise subprocess.CalledProcessError(status, process.args)
            profiles.append(root / f"{index}-{process.pid}.profraw")

    rsh = root / "rsh"
    rsh.write_text('#!/bin/sh\nshift\nexec /bin/sh -c "$1"\n')
    rsh.chmod(0o700)
    rng = random.Random(1)
    for count, size in ((1024, 4096), (2048, 4096), (4096, 4096), (24, 2 << 20)):
        print(f"Training with {count} files of {size} bytes", flush=True)
        source = root / str(count)
        source.mkdir()
        for i in range(count):
            (source / f"file-{i}").write_bytes(rng.randbytes(size))
        if count in (1024, 4096):
            single = root / f"single-{count}"
            copy("--no-tcp", source / "file-0", "--as", single)
            if single.read_bytes() != (source / "file-0").read_bytes():
                raise ValueError("single file differs")
            dest = root / f"local-{count}"
            for _ in range(2):
                copy("--no-tcp", "--srcs-in", source, "--into", dest)
                verify(source, dest)
        if count in (1024, 2048):
            bucket = "s3://syq-test"
            dest = root / f"download-{count}"
            copy("--srcs-in", source, "--to", bucket, "--into", str(count))
            copy("--from", bucket, "--srcs-in", str(count), "--into", dest)
            verify(source, dest)
        if count in (2048, 24):
            peer = ["--rsh", shlex.quote(str(rsh)), "--syq-path", binary]
            for mode in ("tcp", "pipe"):
                link = ["--link", "src->dst,transport=tcp"] if mode == "tcp" else ["--no-tcp"]
                out = root / f"{mode}-to-{count}"
                back = root / f"{mode}-from-{count}"
                copy(*peer, *link, "--srcs-in", source, "--to", "127.0.0.1", "--into", out)
                verify(source, out)
                copy(*peer, *link, "--from", "127.0.0.1", "--srcs-in", out, "--into", back)
                verify(source, back)
    return profiles


@contextlib.contextmanager
def proxy(tools, root):
    # Silo serves HTTP/1.1. Exercise TLS and HTTP/2 as in the measurements.
    subprocess.run([
        tools / "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "key.pem", "-out", "cert.pem",
    ], check=True, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (root / "Caddyfile").write_text("""{
    admin off
    auto_https off
    log default {
        level WARN
    }
    servers {
        protocols h1 h2
    }
}
https://127.0.0.1:9443 {
    bind 127.0.0.1
    tls cert.pem key.pem
    reverse_proxy 127.0.0.1:9000
}
""")
    client = ssl.create_default_context(cafile=root / "cert.pem")
    client.set_alpn_protocols(["h2"])
    with subprocess.Popen([tools / "caddy", "run", "--config", "Caddyfile"], cwd=root,
                          env={"HOME": str(root), "PATH": os.environ["PATH"]}) as process:
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    stream = socket.create_connection(("127.0.0.1", 9443), timeout=5)
                    break
                except ConnectionRefusedError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            with stream, client.wrap_socket(stream, server_hostname="127.0.0.1") as connection:
                if connection.selected_alpn_protocol() != "h2":
                    raise ValueError("the training proxy did not negotiate HTTP/2")
            yield
        finally:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tools", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if (os.environ.get("AWS_ENDPOINT_URL_S3") != "http://127.0.0.1:9000"
            or os.environ.get("SYQ_TEST_BUCKET") != "syq-test"
            or {name for _, name in socket.if_nameindex()} != {"lo"}):
        parser.error("run under scripts/test_network.py --s3")
    tools = args.tools.resolve() / "bin"
    output = args.output.resolve()
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        with proxy(tools, root):
            profiles = exercise(tools, root)
        merged = root / "copies.profdata"
        merge = [tools / "llvm-profdata", "merge", "--num-threads=1"]
        subprocess.run([*merge, "-o", merged, *profiles], check=True)
        counts = subprocess.check_output([*merge, "--text", merged])
        libraries = output / "libraries.txt"
        with libraries.open("xb") as file:
            subprocess.run([sys.executable, Path(__file__).with_name("prepare-release-profile.py")],
                           input=counts, stdout=file, check=True)
        verified = root / "verified.profdata"
        subprocess.run([*merge, libraries, "-o", verified], check=True)
        check_transport(subprocess.check_output([tools / "llvm-profdata", "show", "--topn=200",
                                                 verified], text=True))
        with libraries.open("rb") as src, (output / "linux-x86_64.txt.zst").open("xb") as dest:
            subprocess.run([tools / "zstd", "-q", "-19", "-T1", "-c"],
                           stdin=src, stdout=dest, check=True)


if __name__ == "__main__":
    main()
