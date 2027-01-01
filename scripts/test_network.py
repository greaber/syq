#!/usr/bin/env python3
"""Run a test or benchmark in a private network. No online retry.

On Linux the network has only loopback by default. COMMAND and its
children cannot reach the Internet or take the host's network ports.
Start both syq and its server in COMMAND or use a built-in server.

  scripts/test_network.py python3 my-server-and-syq.py
  scripts/test_network.py --s3 --rtt 50 python3 scripts/benchmark-s3.py \\
    --syq target/release/syq --output target/s3-benchmark
  scripts/test_network.py --s3 --rtt 50 --net-admin sh -c '
    sysctl -qw net.ipv4.ip_local_port_range="30000 30999"
    syq cp --srcs-in data --to s3://$SYQ_TEST_BUCKET --into copy'

For real OpenSSH between private endpoints, use --ssh. The host filesystem
is shared. Use trusted commands and put disposable fixtures in /run/data,
a private memory filesystem that disappears with the lab.

  scripts/test_network.py --ssh --rtt 106 --up-mbit 1000 --down-mbit 2000 ssh far true

For HTTPS, separate rates in each direction and delays by S3 operation on
Linux, see scripts/s3_test_service.py.

Every invocation gets a fresh network. Run several copies within one
COMMAND to test reuse.
The --s3 server keeps its files in memory and ends with COMMAND.

--rtt also keeps the ports of closed connections held for a minute, as they
are towards a distant server. Loopback otherwise reuses them early.
For a shared loopback limit (also with --s3), use --rtt 50 --net-admin
and change the queue inside COMMAND. Give tc half the round trip.

  tc qdisc change dev lo root netem delay 25ms rate 1gbit limit 1000000

That queue combines both directions and can drop packets at the sender.
For SSH comparisons use --ssh to limit bandwidth away from the sender,
separately in each direction. See scripts/ssh_network.py for examples
and limits, and scripts/check-network-replay.py for reference measurements.

On macOS COMMAND runs on the host's network.
"""
import argparse
import os
from pathlib import Path
import sys


def isolated(command, *, rtt=None, net_admin=False, memory="", ssh=()):
    if sys.platform != "linux":
        return command
    # Every packet crosses loopback once, so each direction takes half the time.
    delay = "" if rtt is None else f"{rtt / 2:f}ms"
    capabilities = "-all,+net_admin" if net_admin else "-all"
    # Keep the host filesystem (in particular, sparse files and deep trees).
    # A network namespace alone would still let libc ask the host's resolver
    # over a Unix socket. Hide those sockets and supply local name service.
    return [
        "unshare", "--map-current-user", "--keep-caps", "--net", "--mount",
        "--propagation", "private",
        # End the daemon and all multiplexed sessions even on abrupt exit.
        *(["--pid", "--fork", "--kill-child", "--mount-proc"] if ssh else []),
        "sh", "-ec", r"""
            # $1 is the delay and $2 where to put files in memory; both can be empty.
            # Assigning them to names could change variables that COMMAND inherits.
            ip link set lo up
            test "$(ip -o link show up | wc -l)" = 1
            mount -t tmpfs -o nosuid,nodev,size=1M tmpfs /run
            printf '127.0.0.1 localhost\n::1 localhost\n' >/run/hosts
            printf 'hosts: files dns\npasswd: files\ngroup: files\n' >/run/nsswitch
            mount --bind /run/hosts /etc/hosts
            mount --bind /run/nsswitch /etc/nsswitch.conf
            if [ -e /etc/resolv.conf ]; then mount --bind /dev/null /etc/resolv.conf; fi
            if [ -n "$2" ]; then
                mkdir "$2"
                mount -t tmpfs -o nosuid,nodev,mode=700 tmpfs "$2"
            fi
            if [ -n "$1" ]; then
                # The usual queue of 1000 packets drops some of a fast copy's.
                tc qdisc add dev lo root netem delay "$1" limit 1000000
                # By default Linux reuses held ports early, but only on loopback.
                echo 0 >/proc/sys/net/ipv4/tcp_tw_reuse
            fi
            shift 2
            exec "$@"
        """, "test-network", delay, memory, *ssh,
        "setpriv", "--no-new-privs", f"--bounding-set={capabilities}",
        f"--inh-caps={capabilities}", f"--ambient-caps={capabilities}", *command,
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     usage="%(prog)s [OPTIONS] COMMAND [ARG ...]",
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rtt", type=float, metavar="MS",
                        help="give the link a round trip of MS milliseconds, like a distant server's")
    servers = parser.add_mutually_exclusive_group()
    servers.add_argument("--ssh", action="store_true",
                         help="start OpenSSH as far on a private routed link (Linux, non-root)")
    parser.add_argument("--up-mbit", type=float, help="--ssh upload Mbit/s (default unlimited)")
    parser.add_argument("--down-mbit", type=float, help="--ssh download Mbit/s (default unlimited)")
    parser.add_argument("--queue-packets", type=int, help="--ssh buffer per rate limit (default 1024)")
    parser.add_argument("--block", choices=("udp", "direct"),
                        help="silently drop UDP or all direct data connections to far")
    servers.add_argument("--s3", action="store_true",
                         help="start an empty local S3 server first and set AWS_* and SYQ_TEST_BUCKET to use it")
    parser.add_argument("--net-admin", action="store_true",
                        help="let COMMAND change its own network with tc, ip and sysctl")
    parser.add_argument("command", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.command[:1] == ["--"]:
        del args.command[0]
    if not args.command:
        parser.error("name a COMMAND to run")
    if args.rtt is not None and not 0 < args.rtt < 1000:
        parser.error("--rtt takes a number of milliseconds below 1000")
    if sys.platform != "linux" and (args.rtt is not None or args.s3 or args.net_admin):
        parser.error("--rtt, --s3 and --net-admin need Linux")
    rates = (args.up_mbit, args.down_mbit)
    if not args.ssh and (args.block or any(v is not None for v in (*rates, args.queue_packets))):
        parser.error("link settings need --ssh")
    if any(v is not None and not 0.001 <= v <= 100000 for v in rates):
        parser.error("each rate must be between 0.001 and 100000 Mbit/s")
    if args.queue_packets is not None and (not any(rates) or not 1 <= args.queue_packets <= 1000000):
        parser.error("--queue-packets needs a rate and a packet count from 1 to 1000000")
    command, memory, ssh = args.command, "", ()
    if args.ssh:
        if sys.platform != "linux" or os.getuid() == 0:
            parser.error("--ssh needs Linux and a non-root user")
        import ssh_network
        memory = ssh_network.DATA
        ssh = [sys.executable, ssh_network.__file__, str(args.rtt or 0),
               str(args.up_mbit or 0), str(args.down_mbit or 0), str(args.queue_packets or 1024),
               args.block or ""]
        args.rtt = None
    if args.s3:
        # Needs a newer Python than the oldest one that runs a plain COMMAND.
        import local_storage
        try:
            server = local_storage.server()
        except local_storage.ToolError as error:
            parser.exit(1, f"error: {error}\n")
        command = [sys.executable, local_storage.__file__, server, *command]
        memory = local_storage.DATA
    command = isolated(command, rtt=args.rtt, net_admin=args.net_admin, memory=memory, ssh=ssh)
    if ssh:
        # unshare --fork can ignore signals sent to its PID alone. Keep a
        # signalable parent and tie unshare to it, including on SIGKILL.
        # Check the parent after setting pdeathsig to close the startup race.
        import signal
        import subprocess
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        status = subprocess.call(["setpriv", "--pdeathsig", "KILL", "sh", "-c",
                                  '[ "$PPID" = "$0" ] && exec "$@"', str(os.getpid()), *command])
        sys.exit(status if status >= 0 else 128 - status)
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
