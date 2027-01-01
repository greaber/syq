#!/usr/bin/env python3
r"""Replay measured S3 behavior with the private Linux storage fixture.

After setup.sh env, put the tools from the pinned nixpkgs on PATH and run

    nix --extra-experimental-features 'nix-command flakes' shell --inputs-from . \
      nixpkgs#caddy nixpkgs#openssl.bin nixpkgs#ethtool --command \
      python3 scripts/test_network.py --s3 --net-admin \
      python3 scripts/s3_test_service.py PROFILE.json COMMAND [ARG ...]

For example, to give a connection a 6 ms round trip and make the service wait
another 24 ms to return a GET, try this synthetic profile. All times are in ms.

    {"protocol": "h1", "rtt_ms": 6, "up_mbit": 1000, "down_mbit": 1000,
     "queue_packets": 1000, "get_ms": 24, "put_ms": 40, "head_ms": 10,
     "list_ms": 35, "page_ms": 4, "token": "last"}

Run as a non-root user. Use the endpoint, test bucket, credentials and CA
from the environment, as in test_network.py --s3. Use a fresh private network
without --rtt, one profile per network. Run several copies within COMMAND
to share an in-memory bucket. The host needs Linux ifb support. The fixture
uses the hard open-file limit and leaves COMMAND's limits unchanged.
Only HTTPS to the fixture sees the link delays. Each direction has its own
queue after the sender.
Give each room for the delayed packets plus space for a burst. Without a
rate the only limit is what the host can move.
Packets have a 1,500 byte MTU. Offloads are off unless "offloads" is true.

Use "h2" to offer HTTP/2 as well. A list can put the next token "first" or
"last", use "chunked" framing and add "padding" spaces to each object entry.
"list_ms" includes the time to fetch the page locally. "names_ms" adds a
wait before the first byte per thousand entries. "page_ms" paces the body
in blocks of at most 16 KiB per thousand entries. "first_list_ms" and
"first_page_ms" add time on the first listing per client port.

The default endpoint is a loopback address. In a release build syq won't
assume its listing order. Use "ordered": true for documented byte order,
or set "alias" to "google", "tigris" or "backblaze" for byte order that
syq checks as it lists in ranges. With "alias": "cloudflare", a copy
compares keys after composing accents and waits for whole pages. Standalone
listings then skip ranges. Offering HTTP/2 doesn't mean every request uses it.

Compare builds with the same alias. The host name selects all of syq's
rules for that service, including part sizes, starting concurrency and
conditional writes. The store is still Silo. It rejects Google's signed
conditional creates, as with --if-exists=keep. It doesn't reproduce key
normalization or service limits. For a first copy, use a fresh XDG_CACHE_HOME.

For GET, PUT and HEAD, give the wait in milliseconds as a number or a
nonempty array. With "head_ms": [30, 30, 30, 400], every fourth HEAD waits
400 ms. This illustrates the syntax. For measurements, keep a long series
in recorded order. Even spacing changes how often slow requests overlap.
Subtract the link delays that the fixture already adds.

Each method repeats its sequence in the order requests reach the timer.
Requests can finish out of order. The sequence continues across copies
in one run, including setup and any cancelled requests that got a turn.
Compare builds in fresh fixture runs with the same setup.

The wait comes before forwarding to the store. For PUT, the proxy first
reads up to 1 MiB. Use objects smaller than that. A PUT can complete
after the client sends the body and disconnects.
Check the stored data after an interrupted transfer. Local proxy and store
work costs extra. The supplied times do not change under load.

Calibrate these separately against cold and reused connections. A replay
doesn't measure how many connections a provider takes, or reproduce its
congestion control. Check a whole copy against independent observations.
A slow proxy or a full queue can limit the copy. Look at delays, drops and
resends before drawing conclusions about the client. For delayed listings,
the summary shows how late the headers were ready to send. For other waits,
check the median, 99th percentile and maximum extra time in ms, including time
queued at the timer. The timer has millisecond resolution. It flags overload
when a listing or more than 1% of the requests for a method exceed their own
requested delays by both 5 ms and 10%. Unexpected disconnects also make
timings suspect. The command can still check the files. Lower concurrency
or use a quieter machine before comparing speeds. TCP retransmissions
include local traffic and can occur without drops on the simulated path.
Drops on loopback or at a local TCP listener invalidate a run.
"""
import argparse
import asyncio
import collections
import concurrent.futures
import contextlib
import dataclasses
import gzip
import http.client
import itertools
import json
import os
from pathlib import Path
import re
import resource
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from tooling import ForwardSignals, ToolError, report_errors

LOOPBACK = "127.0.0.1"
HTTPS = 9443
LIST = 9444
UPLOAD = 9445
# These suffixes select the listing rules in src/s3/listing.rs. The private
# network supplies the address and certificate for the chosen name.
ORDERED = "s3.zz-test-1.amazonaws.com"
ALIASES = {
    "google": "zz-test-1.googleapis.com",
    "tigris": "zz-test-1.tigris.dev",
    "backblaze": "zz-test-1.backblazeb2.com",
    "cloudflare": "zz-test-1.r2.cloudflarestorage.com",
}
DATA = ("GET", "PUT", "HEAD")
Wait = float | list[float]
CHILD = ["setpriv", "--pdeathsig", "KILL", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"]


@dataclasses.dataclass(frozen=True)
class Profile:
    protocol: str
    rtt_ms: float
    queue_packets: int
    up_mbit: float = 0
    down_mbit: float = 0
    get_ms: Wait = 0
    put_ms: Wait = 0
    head_ms: Wait = 0
    list_ms: float = 0
    names_ms: float = 0
    page_ms: float = 0
    first_list_ms: float = 0
    first_page_ms: float = 0
    token: str = "first"
    padding: int = 0
    chunked: bool = False
    ordered: bool = False
    offloads: bool = False
    alias: str = ""

    def __post_init__(self):
        if self.protocol not in ("h1", "h2") or self.token not in ("first", "last"):
            raise ValueError("use protocol h1 or h2 and token first or last")
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if field.type is float or field.type is Wait:
                values = value if field.type is Wait and isinstance(value, list) else [value]
                if not values or any(type(v) not in (int, float) or not 0 <= v <= 1_000_000 for v in values):
                    expected = "a number" if field.type is float else "a number or a nonempty array of numbers"
                    raise ValueError(f"{field.name} needs {expected} between 0 and 1000000")
            elif type(value) is not field.type:
                raise ValueError(f"wrong type for {field.name}")
        if not 1 <= self.queue_packets <= 10_000_000 or not 0 <= self.padding <= 4096:
            raise ValueError("use 1 to 10000000 packets and 0 to 4096 spaces of padding")
        if any(0 < rate < 0.000001 for rate in (self.up_mbit, self.down_mbit)):
            raise ValueError("a nonzero rate must be at least one bit per second")
        if self.alias and self.alias not in ALIASES:
            raise ValueError("choose a test alias from " + ", ".join(ALIASES))
        if self.alias and self.ordered:
            raise ValueError("use either alias or ordered, not both")

    def host(self):
        return ORDERED if self.ordered else ALIASES.get(self.alias, LOOPBACK)

    def waits(self):
        waits = {}
        for name in DATA:
            ms = getattr(self, name.lower() + "_ms")
            if ms and (not isinstance(ms, list) or any(ms)):
                waits[name] = ms
        return waits

    def timers(self):
        return {key: Timer(ms) for key, ms in self.waits().items()}


def net_admin():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("CapEff:"):
            return bool(int(line.split()[1], 16) & (1 << 12))  # CAP_NET_ADMIN
    return False


def check_network():
    # Clearing inheritable and ambient capabilities on exec is sufficient
    # for an ordinary user. UID 0 could retain CAP_NET_ADMIN in the workload.
    if not (sys.platform == "linux"
            and os.geteuid() != 0
            and os.environ.get("AWS_ENDPOINT_URL_S3") == "http://127.0.0.1:9000"
            and os.environ.get("SYQ_TEST_BUCKET") == "syq-test"
            and socket.if_nameindex() == [(1, "lo")]
            and Path("/run/hosts").is_file() and Path("/run/hosts").samefile("/etc/hosts")
            and Path("/run/nsswitch").is_file() and Path("/run/nsswitch").samefile("/etc/nsswitch.conf")
            and Path("/proc/self/uid_map").read_text().split()[2:] == ["1"]
            and net_admin()):
        raise ToolError("run inside scripts/test_network.py --s3 --net-admin as a non-root user, "
                        "one profile per fresh network")
    for tool in ("ip", "tc", "ethtool", "caddy", "openssl", "setpriv"):
        if not shutil.which(tool):
            raise ToolError(f"S3 test service needs {tool} on PATH")
    existing = json.loads(subprocess.check_output(["tc", "-j", "qdisc", "show", "dev", "lo"]))
    if any(q["kind"] != "noqueue" for q in existing):
        raise ToolError("use a fresh test network without --rtt")


def configure_link(p):
    def run(*args):
        subprocess.run(args, check=True)

    run("ip", "link", "set", "dev", "lo", "mtu", "1500")
    if not p.offloads:
        run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    # Keep a closed connection's local port occupied as it would be off loopback.
    Path("/proc/sys/net/ipv4/tcp_tw_reuse").write_text("0\n")
    # Local store connections share the client's destination IP. Avoid
    # remembering their TCP metrics for a later connection on the slow path.
    Path("/proc/sys/net/ipv4/tcp_no_metrics_save").write_text("1\n")
    # An outgoing queue can tell TCP that it is full before the packet
    # leaves. Put the queues on ingress so a dropped packet really is lost.
    run("tc", "qdisc", "add", "dev", "lo", "clsact")

    def delay(name, band, port, rate):
        device = "syq-" + name
        run("ip", "link", "add", device, "type", "ifb")
        run("ip", "link", "set", "dev", device, "up", "mtu", "1500")
        extra = ["rate", f"{round(rate * 1_000_000)}bit"] if rate else []
        run("tc", "qdisc", "add", "dev", device, "root", "handle", f"{band}0:",
            "netem", "limit", str(p.queue_packets), "delay", f"{p.rtt_ms / 2:.6f}ms", *extra)
        run("tc", "filter", "add", "dev", "lo", "ingress", "protocol", "ip", "prio", str(band * 10),
            "u32", "match", "ip", "protocol", "6", "0xff", "match", "ip", port, str(HTTPS), "0xffff",
            "action", "mirred", "egress", "redirect", "dev", device)

    delay("up", 1, "dport", p.up_mbit)
    delay("down", 2, "sport", p.down_mbit)


def network_counts():
    link, = json.loads(subprocess.check_output(["ip", "-s", "-j", "link", "show", "dev", "lo"]))

    def counter(file, section, field):
        names, values = (line.split() for line in Path(file).read_text().splitlines()
                         if line.startswith(section + ":"))
        return int(values[names.index(field)])

    return {"loopback_drops": link["stats64"]["rx"]["dropped"],
            "listen_drops": counter("/proc/net/netstat", "TcpExt", "ListenDrops"),
            "retransmits": counter("/proc/net/snmp", "Tcp", "RetransSegs")}


def fixture_limits(command):
    # The proxy may hold client, delay and storage connections for each
    # request. Give the fixture the room it has available, without changing
    # what the client's automatic settings see.
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == hard:
        return command
    if not shutil.which("prlimit"):
        raise ToolError("need prlimit to preserve the command's open file limit")
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    return ["prlimit", f"--nofile={soft}:", "--", *command]


def caddyfile(p):
    # Each delay gets a fresh Unix connection, before touching the store.
    # Reusing connections in the first of two proxy handlers let pending
    # dials reach the second handler's upstream under concurrent load.
    def proxy(port, buffers=""):
        return f"""reverse_proxy {LOOPBACK}:{port} {{{buffers}
            transport http {{
                compression off
                keepalive_idle_conns_per_host 4096
            }}
        }}"""

    upstream = proxy(9000)
    routes = ""
    uploads = ""
    for method in p.waits():
        wait = f"""
        forward_auth unix/./delay.sock {{
            uri /{method}
            header_up -Authorization
            header_up X-Test-Start {{time.now.unix_ms}}
            transport http {{
                keepalive off
            }}
        }}
        {upstream}"""
        if method == "PUT":
            # The extra local hop lets the proxy read the body before
            # starting the wait, including on a rate-limited path.
            uploads = f"""
http://:{UPLOAD} {{
    bind {LOOPBACK}
    {wait}
}}
"""
            wait = "\n        " + proxy(UPLOAD, "\n            request_buffers 1MiB")
        routes += f"""
    @{method} method {method}
    handle @{method} {{{wait}
    }}"""
    return f"""{{
    admin off
    auto_https off
    servers {{
        protocols {"h1 h2" if p.protocol == "h2" else "h1"}
    }}
}}
https://:{HTTPS} {{
    bind {LOOPBACK}
    tls cert.pem key.pem
    @page {{
        method GET
        query list-type=2
    }}
    handle @page {{
        reverse_proxy {LOOPBACK}:{LIST} {{
            header_up X-Test-Port {{http.request.remote.port}}
            flush_interval -1
            transport http {{
                compression off
            }}
        }}
    }}{routes}
    handle {{
        {upstream}
    }}
}}{uploads}
"""


def page_body(body, profile):
    """Only Silo's generated ListObjectsV2 XML passes here. Preserve keys and token bytes."""
    count = body.count(b"<Contents>")
    if not body.endswith(b"</ListBucketResult>"):
        raise ValueError("expected an uncompressed Silo listing")
    if profile.token == "last":
        for tag in (b"IsTruncated", b"NextContinuationToken"):
            field = re.search(b"<" + tag + b">.*?</" + tag + b">", body)
            if field:
                body = body.replace(field[0], b"").replace(
                    b"</ListBucketResult>", field[0] + b"</ListBucketResult>")
    if profile.padding and count:
        body = body.replace(b"</Contents>", b" " * profile.padding + b"</Contents>")
    return body, count + body.count(b"<CommonPrefixes>")


connections = threading.local()


def fetch(uri, headers):
    # One upstream connection per worker. Opening a fresh connection per
    # page could exhaust the fixture's port range during a long scan.
    if not hasattr(connections, "store"):
        connections.store = http.client.HTTPConnection(LOOPBACK, 9000, timeout=30)
    store = connections.store
    retry = store.sock is not None
    while True:
        try:
            store.request("GET", uri, headers=headers)
            reply = store.getresponse()
            retry = False
            body = reply.read()
            if reply.getheader("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            return reply.status, body
        except ConnectionError as e:
            # Silo can close an idle connection. Retry that LIST here so
            # Caddy doesn't have to repeat it as a warm request.
            store.close()
            if not retry:
                raise ToolError("local store failed to answer a listing") from e
            retry = False
        except Exception:
            store.close()
            raise


class Timer:
    """Waits for one method and a histogram of the overruns."""

    def __init__(self, ms):
        self.waits = itertools.cycle(ms) if isinstance(ms, list) else itertools.repeat(ms)
        self.overruns = collections.Counter()
        self.late = 0

    def record(self, requested, extra):
        self.overruns[extra] += 1
        if extra > max(5, requested / 10):
            self.late += 1

    def summary(self):
        total = self.overruns.total()
        cumulative = 0
        result = {}
        for ms, n in sorted(self.overruns.items()):
            cumulative += n
            if cumulative * 2 >= total:
                result.setdefault("p50", ms)
            if cumulative * 100 >= 99 * total:
                result.setdefault("p99", ms)
        result["max"] = max(self.overruns)
        result["overloaded"] = self.late * 100 > total
        return result


async def pause(reader, writer, timers, stats):
    # Caddy sends a bodyless request to this private Unix socket for each
    # wait. The query string may still include the S3 operation.
    try:
        request = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return
    method, target, _ = request.split(b" ", 2)
    key = target.partition(b"?")[0].removeprefix(b"/").decode("ascii")
    if method != b"GET" or key not in timers:
        raise ValueError("unexpected delay request")
    # Include the time in the proxy's queue for this socket. The proxy
    # supplies a millisecond timestamp. Use a monotonic timer from here on.
    stamp = re.search(rb"\r\nX-Test-Start: (\d+)\r\n", request)
    if not stamp:
        raise ValueError("missing delay timestamp")
    elapsed = time.time() - int(stamp[1]) / 1000
    requested = next(timers[key].waits)
    seconds = requested / 1000 - elapsed
    deadline = time.monotonic() + seconds
    try:
        async with asyncio.timeout(max(0, seconds)):
            if await reader.read(1):
                raise ValueError("unexpected data on delay connection")
            stats["disconnects"] += 1
            return
    except TimeoutError:
        pass
    writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
    await writer.drain()
    stats[key] += 1
    late = max(0, round((time.monotonic() - deadline) * 1000, 1))
    timers[key].record(requested, late)


async def pages(reader, writer, p, seen, stats):
    # The proxy speaks HTTP/1.1 here, even when the client speaks HTTP/2.
    while True:
        try:
            request = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            return
        started = time.monotonic()
        first, *rest = request.rstrip(b"\r\n").split(b"\r\n")
        method, uri, _ = first.decode("ascii").split()
        if method != "GET":
            raise ValueError("expected a listing")
        headers = dict(h.decode("latin-1").split(": ", 1) for h in rest)
        port = int(headers.pop("X-Test-Port"))
        cold = port not in seen
        seen.add(port)
        status, body = await asyncio.to_thread(fetch, uri, headers)
        count = 0
        if status == 200:
            body, count = page_body(body, p)
        wait = (p.list_ms + p.names_ms * count / 1000 + cold * p.first_list_ms) / 1000
        left = started + wait - time.monotonic()
        await asyncio.sleep(max(0, left))
        now = time.monotonic()
        if wait:
            extra = max(0, round((now - started - wait) * 1000, 3))
            stats["max_list_overrun_ms"] = max(stats["max_list_overrun_ms"], extra)
            if extra > max(5, wait * 1000 / 10):
                stats["late_pages"] += 1
        headers = "Transfer-Encoding: chunked" if p.chunked else f"Content-Length: {len(body)}"
        writer.write(f"HTTP/1.1 {status} Response\r\nContent-Type: application/xml\r\n{headers}\r\n\r\n".encode())
        gap = (p.page_ms + cold * p.first_page_ms) / 1000 * count / 1000
        # A short nonempty page also needs a first and a last block.
        size = min(16384, (len(body) + 1) // 2) if gap else 16384
        last = (len(body) - 1) // size
        for i, offset in enumerate(range(0, len(body), size)):
            if i and gap:
                await asyncio.sleep(max(0, now + gap * i / last - time.monotonic()))
            block = body[offset:offset + size]
            writer.write(f"{len(block):x}\r\n".encode() + block + b"\r\n" if p.chunked else block)
            await writer.drain()
        if p.chunked:
            writer.write(b"0\r\n\r\n")
        await writer.drain()
        stats["pages"] += 1
        stats["names"] += count


def handshake(host, cert, p, proxy, children):
    ctx = ssl.create_default_context(cafile=str(cert))
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    until = time.monotonic() + 10
    while True:
        children.check()
        if proxy.poll() is not None:
            raise ToolError("test TLS proxy exited before the handshake")
        try:
            conn = socket.create_connection((host, HTTPS), timeout=10)
        except ConnectionRefusedError:
            if time.monotonic() >= until:
                raise ToolError("timed out waiting for the test TLS proxy") from None
            time.sleep(.05)
            continue
        with conn, ctx.wrap_socket(conn, server_hostname=host) as stream:
            expected = "h2" if p.protocol == "h2" else "http/1.1"
            if stream.selected_alpn_protocol() != expected:
                raise ToolError(f"the test TLS proxy did not select {expected}")
        return


@contextlib.asynccontextmanager
async def listener(server):
    async with server:
        try:
            yield
        finally:
            # A disconnected client may have left a page waiting for its
            # simulated delay. Don't make shutdown wait for active clients.
            server.close()
            server.abort_clients()


async def serve(p, command, root, host, children):
    # Leave room for all 32 simultaneous LISTs and the child process wait.
    loop = asyncio.get_running_loop()
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(max_workers=33))
    stats = collections.Counter()
    timers = p.timers()
    seen = set()

    def failed_accept(loop, context):
        # A listener can run out of file descriptors before the request
        # reaches handle(). Avoid one traceback per failed accept.
        if not stats["errors"]:
            error = context.get("exception")
            print(f"test service event loop failed ({type(error).__name__}, "
                  f"errno {getattr(error, 'errno', None)})", file=sys.stderr)
        stats["errors"] += 1

    loop.set_exception_handler(failed_accept)

    async def handle(callback, reader, writer, *args):
        try:
            await callback(reader, writer, *args, stats)
        except ConnectionError:
            stats["disconnects"] += 1
        except Exception as error:
            if not stats["errors"]:
                print(f"test service failed in {callback.__name__} ({type(error).__name__})", file=sys.stderr)
            stats["errors"] += 1
        finally:
            writer.close()

    async with contextlib.AsyncExitStack() as stack:
        await stack.enter_async_context(listener(await asyncio.start_server(
            lambda r, w: handle(pages, r, w, p, seen), LOOPBACK, LIST, backlog=256)))
        if timers:
            await stack.enter_async_context(listener(await asyncio.start_unix_server(
                lambda r, w: handle(pause, r, w, timers), root / "delay.sock", backlog=4096)))
        with subprocess.Popen([*CHILD, "caddy", "run", "--config", "Caddyfile"], cwd=root,
                              env={"HOME": str(root), "PATH": os.environ["PATH"]},
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              start_new_session=True) as proxy:
            cert = root / "cert.pem"
            env = dict(os.environ, SSL_CERT_FILE=str(cert), AWS_CA_BUNDLE=str(cert),
                       AWS_ENDPOINT_URL_S3=f"https://{host}:{HTTPS}")
            try:
                handshake(host, cert, p, proxy, children)
                configure_link(p)
                before = network_counts()
                status, _ = await asyncio.to_thread(children.run, *CHILD, *command, env=env)
                stats.update({name: end - before[name] for name, end in network_counts().items()})
                if proxy.poll() is not None:
                    raise ToolError("test TLS proxy stopped during the copy")
            finally:
                proxy.terminate()
                try:
                    proxy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proxy.kill()
        queues = json.loads(subprocess.check_output(["tc", "-s", "-j", "qdisc", "show"]))
        for label in ["up", "down"]:
            q, = [q for q in queues if q["kind"] == "netem" and q["dev"] == "syq-" + label]
            stats[label + "_drops"] = q["drops"]
            stats[label + "_bytes"] = q["bytes"]
        delays = {key: timer.summary() for key, timer in timers.items() if timer.overruns}
        if stats["late_pages"] or any(d["overloaded"] for d in delays.values()):
            print("S3 test service overloaded. Discard these timings.", file=sys.stderr)
        print("S3 test service", json.dumps(dict(stats, delay_overrun_ms=delays)), file=sys.stderr)
        if status:
            return 128 - status if status < 0 else status
        return int(bool(stats["errors"] or stats["loopback_drops"] or stats["listen_drops"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("profile", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command:
        parser.error("supply a command to run")
    check_network()
    children = ForwardSignals()
    try:
        profile = Profile(**json.loads(args.profile.read_text()))
        command = fixture_limits(args.command)
        host = profile.host()
        if host != LOOPBACK:
            with Path("/run/hosts").open("a") as hosts:
                print(LOOPBACK, host, file=hosts)
        with tempfile.TemporaryDirectory(dir="/run") as scratch:
            root = Path(scratch)
            san = ("DNS:" if host != LOOPBACK else "IP:") + host
            subprocess.run([*CHILD, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=" + host, "-addext", "subjectAltName=" + san,
                            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "key.pem",
                            "-out", "cert.pem"], cwd=root, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            (root / "Caddyfile").write_text(caddyfile(profile))
            return asyncio.run(serve(profile, command, root, host, children))
    except (OSError, ValueError, TypeError, subprocess.CalledProcessError) as error:
        raise ToolError(str(error)) from error


if __name__ == "__main__":
    sys.exit(report_errors(main))
