r"""Routed links for scripts/test_network.py --ssh on Linux.

Use the pinned Python environment from scripts/setup.sh. The host needs
unprivileged user, mount, PID and network namespaces, veth, netem, iproute2,
util-linux, ethtool, sysctl, OpenSSH client and server, plus nft for --block.
Run as an ordinary user. Use only trusted commands and disposable data.
The machines share your files, CPU and kernel. The fixture isolates the
network and supplies a temporary home. It does not sandbox file access.

Examples from a checkout with a release build:

    scripts/test_network.py --ssh --rtt 106 --up-mbit 4352 --down-mbit 4796 \
      sh -ec 'd=$(mktemp -d "$HOME/bench.XXXXXX")
              target/release/syq cp README.md --to far --into "$d/first"
              target/release/syq cp README.md --to far --into "$d/second"'
    scripts/test_network.py --ssh --rtt .58 --up-mbit 1000 --down-mbit 1000 ssh far true
    scripts/test_network.py --ssh --rtt 106 --block udp ssh far true

Use absolute paths for remote files. The temporary home holds 256 MiB,
including TMPDIR on both peers and any installed helper. Use /run/data
for larger fixtures. It is a separate private tmpfs shared by the two
peers, removed when the lab ends even on interruption. It uses memory
as you write. For files on disk, clean up from outside the lab. Stopping
the launcher can kill the entire process tree before the command runs
its cleanup handlers.

End the command to reset the network, SSH sessions, helper installation
and default history. Use one invocation to exercise reuse.

For a cold login to an installed helper, prepare the helper first.
Give the next command fresh TMPDIR and XDG_RUNTIME_DIR directories
under /run/home. Keep their names short for OpenSSH control sockets.
To reset tuning history as well, give it a fresh XDG_CACHE_HOME.

The command inherits syq options and tuning overrides. For a fixed
comparison scripts/check-network-replay.py clears those settings.

Use plain ssh. A script passed to -e can disable the faster login.
Explicit --syq-path or --rsync-path can change the initial handshake too.
The fixed comparisons use them because the reference measurements did.

Each direction has an independent rate queue in a router and a delay
queue in another router. This avoids drops in the sending socket's own
queue and separates storage for packets in flight from the burst buffer.
Use --queue-packets to vary that buffer. 1,024 is a starting point, not
an estimate of a provider's queue. The rates include Ethernet overhead
for full-sized frames. Leave out a rate for no artificial limit that way.
MTU is 1,500 bytes. Both peers start with Cubic and 4/32 MiB TCP send/receive
limits. Kernel UDP buffer limits and timer resolution depend on the host.

Use this for large effects and approximate trip counts on steady links.
Check the actual route, login reuse, traffic and counters. The stderr summary
covers the entire command. Drops at the delay stage fail the run.
Interface and queue drop counts can overlap. Do not add them together.
Rate drops, endpoint buffer errors and TCP retransmissions are different
events. Packet processing on several CPUs can reorder datagrams.
Compare both orders and several queues on a quiet machine. Results
that change with buffering, CPU load or the interval between commands
are conditional. A bandwidth and an RTT cannot predict the UDP repairs
on a particular path or which side of a readiness race wins after a
blocked probe. No radio contention, changing delay, competing traffic,
satellite scheduling or random loss is inferred.

Use scripts/check-network-replay.py to compare with fixed physical links.
"""
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import time


# The network launcher mounts this inside its private /run. The lifetime
# of the mount covers every worker, including during cancellation.
DATA = "/run/data"


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def inside(name):
    return ["nsenter", "--net=/run/netns/" + name] if name else []


def link(rtt, up, down, queue, block):
    # client ---- a ---- b ---- far. Each direction encounters a rate queue
    # then a delay queue. Keeping them separate means bytes already flying
    # along the wire don't compete with the next burst for the buffer.
    for node in ("a", "b", "far"):
        run("ip", "netns", "add", node)
        run(*inside(node), "ip", "link", "set", "lo", "up")
    for subnet, (left, right) in enumerate((("", "a"), ("a", "b"), ("b", "far"))):
        run(*inside(left), "ip", "link", "add", "east", "type", "veth", "peer", "name", "west",
            "netns", right)
        for node, dev, host in ((left, "east", 1), (right, "west", 2)):
            # Permanent neighbors keep ARP out of the measured path. Otherwise
            # resolving the next hop can add a full RTT to just the first login.
            mac = f"02:00:00:00:{subnet:02x}:{host:02x}"
            run(*inside(node), "ip", "link", "set", dev, "address", mac)
            run(*inside(node), "ip", "addr", "add", f"10.99.{subnet}.{host}/30", "dev", dev)
            run(*inside(node), "ip", "link", "set", dev, "mtu", "1500", "up")
            run(*inside(node), "ip", "neigh", "replace", f"10.99.{subnet}.{3 - host}",
                "lladdr", f"02:00:00:00:{subnet:02x}:{3 - host:02x}", "nud", "permanent", "dev", dev)
            run(*inside(node), "ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off",
                "tx-udp-segmentation", "off", stdout=subprocess.DEVNULL)
    for node, subnet, gateway in (("", 2, "0.2"), ("a", 2, "1.2"), ("b", 0, "1.1"), ("far", 0, "2.1")):
        run(*inside(node), "ip", "route", "add", f"10.99.{subnet}.0/30", "via", "10.99." + gateway)
    for node in ("a", "b"):
        run(*inside(node), "sysctl", "-qw", "net.ipv4.ip_forward=1")
    # New namespaces otherwise inherit the host's congestion control and
    # TCP buffer limits. Use the same Cubic profile as the reference peers.
    for node in ("", "far"):
        run(*inside(node), "sysctl", "-qw", "net.ipv4.tcp_congestion_control=cubic",
            "net.ipv4.tcp_wmem=4096 16384 4194304", "net.ipv4.tcp_rmem=4096 131072 33554432")
    for rate, first, second, dev in ((up, "a", "b", "east"), (down, "b", "a", "west")):
        tc = ["tc", "qdisc", "add", "dev", dev, "root", "netem"]
        if rate:
            # The veth frame already has an Ethernet header. Add the FCS,
            # preamble and inter-frame gap for a full-sized Ethernet packet.
            run(*inside(first), *tc, "rate", f"{round(rate * 1e6)}bit", "24", "limit", str(queue))
        if rtt:
            run(*inside(second), *tc, "delay", f"{rtt / 2:.6f}ms", "limit", "1000000")
    if block:
        rules = ["create table inet test",
                 "add chain inet test input { type filter hook input priority 0; }",
                 "add rule inet test input iifname west meta l4proto udp counter drop"]
        if block == "direct":
            rules.append("add rule inet test input iifname west tcp dport != 2222 counter drop")
        run(*inside("far"), "nft", "-f", "-", text=True, input="\n".join(rules) + "\n")


def configure():
    # ssh reads the user's home from passwd, even when HOME is set. Use
    # its normal config discovery so syq can recognize OpenSSH itself.
    home = Path("/run/home")
    home.mkdir(mode=0o700)
    run("mount", "-t", "tmpfs", "-o", "mode=700,nosuid,nodev,size=256M", "tmpfs", home)
    user = pwd.getpwuid(os.getuid()).pw_name
    passwd = Path("/run/passwd")
    passwd.write_text(f"{user}:x:{os.getuid()}:{os.getgid()}::{home}:/bin/sh\n")
    run("mount", "--bind", passwd, "/etc/passwd")
    if Path("/etc/ssh/ssh_config").exists():
        run("mount", "--bind", "/dev/null", "/etc/ssh/ssh_config")
    for key in list(os.environ):
        if key.startswith(("XDG_", "SSH_")):
            del os.environ[key]
    for role in ("client", "server"):
        (home / role).mkdir(mode=0o700)
    # Linux syq keeps reusable login sockets in TMPDIR, even when
    # XDG_RUNTIME_DIR is set. Keep both ends inside this invocation.
    os.environ.update(HOME=str(home), USER=user, LOGNAME=user,
                      XDG_RUNTIME_DIR=str(home / "client"), TMPDIR=str(home / "client"))
    directory = home / ".ssh"
    directory.mkdir(mode=0o700)
    for name in ("id_ed25519", "host"):
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", directory / name)
    key = (directory / "host.pub").read_text()
    (directory / "known_hosts").write_text("[10.99.2.2]:2222 " + key)
    (directory / "config").write_text("""Host far
  HostName 10.99.2.2
  Port 2222
  IdentitiesOnly yes
  IdentityAgent none
  BatchMode yes
  StrictHostKeyChecking yes
  UpdateHostKeys no
""")
    config = directory / "server"
    config.write_text(f"""ListenAddress 10.99.2.2:2222
HostKey {directory}/host
PidFile none
AuthorizedKeysFile {directory}/id_ed25519.pub
AuthenticationMethods publickey
SetEnv XDG_RUNTIME_DIR={home}/server TMPDIR={home}/server
UsePAM no
DisableForwarding yes
PermitTTY no
LogLevel ERROR
""")
    return config


def statistics():
    queues = {}
    for node in ("a", "b"):
        data = subprocess.check_output([*inside(node), "tc", "-j", "-s", "qdisc", "show"])
        for row in json.loads(data):
            if row["kind"] == "netem":
                direction = "up" if row["dev"] == "east" else "down"
                stage = "rate" if (node == "a") == (direction == "up") else "delay"
                queues[direction + "_" + stage] = {k: row[k] for k in ("bytes", "packets", "drops")}
    for label, node in (("client", ""), ("server", "far")):
        data = subprocess.check_output([*inside(node), "cat", "/proc/net/snmp"], text=True).splitlines()
        counters = {}
        for header, line in zip(data[::2], data[1::2]):
            if header.startswith(("Tcp:", "Udp:")):
                for name, value in zip(header.split(), line.split()):
                    if name in ("RetransSegs", "RcvbufErrors", "SndbufErrors"):
                        counters[name] = int(value)
        queues[label] = counters
    # A busy veth may drop a packet before it reaches any qdisc.
    links = {}
    for node in ("", "a", "b", "far"):
        data = subprocess.check_output([*inside(node), "ip", "-j", "-s", "link", "show"])
        for row in json.loads(data):
            if row["ifname"] in ("east", "west"):
                stats = row["stats64"]
                links[(node or "client") + "." + row["ifname"]] = {
                    end: stats[end]["dropped"] for end in ("rx", "tx")
                }
    print("SSH network", json.dumps(dict(queues, link_drops=links)), file=sys.stderr)
    if any(v["drops"] for k, v in queues.items() if k.endswith("_delay")):
        sys.exit("SSH network exceeded the delay queue. Discard these timings.")


def execute(command, server):
    # As PID 1 in this namespace we also inherit orphaned workers. Reap
    # them as they exit, including during long runs of short commands.
    with subprocess.Popen(command) as child:
        try:
            while True:
                pid, status = os.wait()
                code = os.waitstatus_to_exitcode(status)
                if pid == server.pid:
                    server.returncode = code
                    sys.exit(f"sshd stopped during the command (status {code})")
                if pid == child.pid:
                    child.returncode = code
                    return code if code >= 0 else 128 - code
        finally:
            child.kill()


def main():
    if os.getpid() != 1 or os.getuid() == 0 or not Path("/run/hosts").exists():
        sys.exit("use scripts/test_network.py --ssh")
    # Match the client check in src/ssh_connect.rs. A wrapper can silently
    # disable syq's connection handoff and add round trips to the benchmark.
    ssh = shutil.which("ssh")
    client = Path(ssh).read_bytes() if ssh else b""
    if client.startswith(b"#!") or b"OpenSSH_" not in client:
        sys.exit("test_network.py --ssh needs OpenSSH itself as ssh on PATH")
    daemon = shutil.which("sshd")
    if not daemon:
        sys.exit("test_network.py --ssh needs sshd on PATH")
    link(*map(float, sys.argv[1:4]), int(sys.argv[4]), sys.argv[5])
    # OpenSSH rejects group-writable configuration and authorized keys.
    previous = os.umask(0o077)
    try:
        config = configure()
    finally:
        os.umask(previous)
    command = sys.argv[6:]
    # Drop setup capabilities for both the daemon and the client.
    server = [*inside("far"), "setpriv", "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all",
              "--ambient-caps=-all", os.path.abspath(daemon), "-D", "-e", "-f", config]
    with subprocess.Popen(server, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as process:
        try:
            until = time.monotonic() + 5
            while process.poll() is None and time.monotonic() < until:
                if subprocess.check_output([*inside("far"), "ss", "-Hlnt", "sport", "=", "2222"]):
                    status = execute(command, process)
                    statistics()
                    return status
                time.sleep(0.03)
            sys.exit("sshd did not start")
        finally:
            process.kill()


if __name__ == "__main__":
    sys.exit(main())
