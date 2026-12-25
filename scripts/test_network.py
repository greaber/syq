#!/usr/bin/env python3
"""Run a test command with only loopback on Linux. No online retry."""
import os
from pathlib import Path
import sys


def isolated(command):
    if sys.platform != "linux":
        return command
    # Keep the host filesystem (in particular, sparse files and deep trees).
    # A network namespace alone would still let libc ask the host's resolver
    # over a Unix socket. Hide those sockets and supply local name service.
    return [
        "unshare", "--map-current-user", "--keep-caps", "--net", "--mount",
        "--propagation", "private", "sh", "-ec", r"""
            ip link set lo up
            test "$(ip -o link show up | wc -l)" = 1
            mount -t tmpfs -o nosuid,nodev,size=1M tmpfs /run
            printf '127.0.0.1 localhost\n::1 localhost\n' >/run/hosts
            printf 'hosts: files dns\npasswd: files\ngroup: files\n' >/run/nsswitch
            mount --bind /run/hosts /etc/hosts
            mount --bind /run/nsswitch /etc/nsswitch.conf
            if [ -e /etc/resolv.conf ]; then mount --bind /dev/null /etc/resolv.conf; fi
            exec setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all "$@"
        """, "test-network", *command,
    ]


# Start with a pinned, multi-architecture root filesystem. Run the host's
# programs with the same system libraries they were linked against.
BASE = "docker.io/library/alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
ROOT = Path(__file__).resolve().parents[1]


def container(directory, *, mounts=(), options=(), network="none"):
    """Build the docker command for a single disposable Linux test process."""
    # A non-root identity with a second group exercises chgrp and ACL tests.
    uid = os.getuid() or 1000
    gid = os.getgid() or 1000
    extra = 100 if gid != 100 else 101
    (directory / "passwd").write_text(
        f"root:x:0:0:root:/root:/bin/sh\nuser:x:{uid}:{gid}:user:/tmp/user:/bin/sh\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
    (directory / "group").write_text(
        f"root:x:0:\nusers:x:{extra}:user\nuser:x:{gid}:user\nnogroup:x:65534:\n")
    # Match the host's temporary filesystem for clone, sparse file and
    # allocation tests. The enclosing TemporaryDirectory is private.
    scratch = directory.parent / "scratch"
    scratch.mkdir()
    scratch.chmod(0o1777)
    command = [
        "docker", "run", "--rm", "--init", "--network", network,
        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user", f"{uid}:{gid}", "--group-add", str(extra), "--ulimit", "nofile=65536:65536",
        "--mount", f"type=bind,src={scratch},dst=/tmp",
        "--tmpfs", "/var/tmp:rw,exec,nosuid,nodev,size=128m",
        "-w", str(ROOT), "-e", "HOME=/tmp/user", "-e", "USER=user", "-e", "LANG=C.UTF-8",
        "-e", "SHELL=/bin/sh", "-e", "PATH=/tools:/python/bin:/usr/bin:/usr/sbin:/bin", "-e", "GITHUB_ACTIONS",
    ]
    # Docker can otherwise inject client proxy settings into loopback tests.
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY"):
        command.extend(["-e", name + "=", "-e", name.lower() + "="])
    volumes = [(ROOT, ROOT), (directory, "/fixtures"),
               (directory / "passwd", "/etc/passwd"), (directory / "group", "/etc/group")]
    # Preserve setup.sh's interpreter, including its standard library.
    python = Path(sys.executable).resolve()
    if not python.is_relative_to("/usr/bin") and python.parent.parent != Path("/"):
        volumes.append((python.parent.parent, "/python"))
    for path in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/share", "/etc/alternatives",
                 "/bin", "/lib", "/lib64"):
        if Path(path).exists():
            volumes.append((Path(path).resolve(), path))
    for source, target in [*volumes, *mounts]:
        # A checkout or build directory under /tmp needs a mount point in
        # scratch. If Docker creates its parents, they can be owned by root.
        if Path(target).is_relative_to("/tmp"):
            (scratch / Path(target).relative_to("/tmp")).mkdir(parents=True, exist_ok=True)
        command.extend(["--mount", f"type=bind,src={source},dst={target},readonly"])
    return [*command, *options, BASE, "/bin/sh", "-ec",
            # With remapped UIDs, even an empty cache created here can
            # become impossible for the developer to remove afterwards.
            r'''
                if [ "$(stat -c %u /tmp)" != "$1" ]; then
                    echo "Test scratch files require Docker without UID remapping" >&2
                    exit 1
                fi
                shift
                mkdir -p "$HOME"
                exec "$@"
            ''', "test-network", str(os.getuid())]


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: scripts/test_network.py COMMAND [ARG ...]")
    args = isolated(sys.argv[1:])
    os.execvp(args[0], args)
