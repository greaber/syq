#!/usr/bin/env python3
r"""Replay measured S3 behavior with the private Linux storage fixture.

After setup.sh env, put the tools from the pinned nixpkgs on PATH and run

    nix shell --inputs-from . nixpkgs#caddy nixpkgs#openssl.bin --command \
      python3 scripts/test_network.py --s3 --net-admin \
      python3 scripts/s3_test_service.py PROFILE.json COMMAND [ARG ...]

For example, to give a connection a 6 ms round trip and make the service wait
another 24 ms to return a GET, try this synthetic profile. All times are in ms.

    {"protocol": "h1", "rtt_ms": 6, "up_mbit": 1000, "down_mbit": 1000,
     "queue_packets": 1000, "get_ms": 24, "put_ms": 40, "head_ms": 10,
     "list_ms": 35, "page_ms": 4, "token": "last"}

Use the endpoint, test bucket, credentials and CA from the environment, as in
test_network.py --s3. Only HTTPS to the fixture sees the link delays. The two
directions have separate queues. Give each room for the delayed packets plus
space for a burst. Without a rate the only limit is what the host can move.
Packets have a 1,500 byte MTU. Offloads are off unless "offloads" is true.

Use "h2" to offer HTTP/2 as well. A list can put the next token "first" or
"last", use "chunked" framing and add "padding" spaces to each object entry.
"list_ms" includes the time to fetch the page locally. "names_ms" adds a
wait before the first byte per thousand entries. "page_ms" paces the body
in 16 KiB blocks per thousand entries. "first_list_ms" and "first_page_ms"
add time on the first listing per client port. "ordered" uses a private alias
that makes release builds divide listings as on an ordered service.

Calibrate these separately against cold and reused connections. A replay
doesn't measure how many connections a provider takes, or reproduce its
congestion control. Check a whole copy against independent observations.
A slow proxy or a full queue can limit the copy. Look at delays, drops and
resends before drawing conclusions about the client. The method delays use
separate queues for the store's return traffic, including acknowledgments.
They can slow large transfers too. Use these profiles for small objects.
"""
import argparse
import asyncio
import collections
import contextlib
import dataclasses
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from tooling import ForwardSignals, ToolError, report_errors

LOOPBACK = "127.0.0.1"
HTTPS = 9443
LIST = 9444
# Only a general purpose bucket at an AWS endpoint triggers divided listings
# in release builds. The private network supplies the address and certificate.
ORDERED = "s3.zz-test-1.amazonaws.com"
DATA = ("GET", "PUT", "HEAD")
CHILD = ["setpriv", "--pdeathsig", "KILL", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"]


@dataclasses.dataclass(frozen=True)
class Profile:
    protocol: str
    rtt_ms: float
    queue_packets: int
    up_mbit: float = 0
    down_mbit: float = 0
    get_ms: float = 0
    put_ms: float = 0
    head_ms: float = 0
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

    def __post_init__(self):
        if self.protocol not in ("h1", "h2") or self.token not in ("first", "last"):
            raise ValueError("use protocol h1 or h2 and token first or last")
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if field.type is float:
                if type(value) not in (int, float) or not 0 <= value <= 1_000_000:
                    raise ValueError(f"{field.name} needs a number between 0 and 1000000")
            elif type(value) is not field.type:
                raise ValueError(f"wrong type for {field.name}")
        if not 1 <= self.queue_packets <= 10_000_000 or not 0 <= self.padding <= 4096:
            raise ValueError("use 1 to 10000000 packets and 0 to 4096 spaces of padding")
        if any(0 < rate < 0.000001 for rate in (self.up_mbit, self.down_mbit)):
            raise ValueError("a nonzero rate must be at least one bit per second")

    def upstreams(self):
        for i, method in enumerate(DATA, 2):
            if wait := getattr(self, f"{method.lower()}_ms"):
                yield method, f"127.0.0.{i}", wait


def net_admin():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("CapEff:"):
            return bool(int(line.split()[1], 16) & (1 << 12))  # CAP_NET_ADMIN
    return False


def check_network():
    if not (sys.platform == "linux"
            and os.environ.get("AWS_ENDPOINT_URL_S3") == "http://127.0.0.1:9000"
            and os.environ.get("SYQ_TEST_BUCKET") == "syq-test"
            and socket.if_nameindex() == [(1, "lo")]
            and Path("/run/hosts").is_file() and Path("/run/hosts").samefile("/etc/hosts")
            and Path("/run/nsswitch").is_file() and Path("/run/nsswitch").samefile("/etc/nsswitch.conf")
            and Path("/proc/self/uid_map").read_text().split()[2:] == ["1"]
            and net_admin()):
        raise ToolError("run inside scripts/test_network.py --s3 --net-admin")


def configure_link(p):
    def run(*args):
        subprocess.run(args, check=True)

    run("ip", "link", "set", "dev", "lo", "mtu", "1500")
    if not p.offloads:
        run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    # Keep a closed connection's local port occupied as it would be off loopback.
    Path("/proc/sys/net/ipv4/tcp_tw_reuse").write_text("0\n")
    # Each method gets its own upstream source address. Delay the store's
    # responses, skipping the initial handshake. Only listings go through Python.
    waits = list(p.upstreams())
    bypass = 3 + len(waits)
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:",
        "prio", "bands", str(bypass), "priomap", *([str(bypass - 1)] * 16))

    def classify(band, *match):
        run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", str(band),
            "u32", "match", "ip", "protocol", "6", "0xff", *match, "flowid", f"1:{band}")

    def delay(band, ms, packets, rate=0):
        extra = ["rate", f"{round(rate * 1_000_000)}bit"] if rate else []
        run("tc", "qdisc", "add", "dev", "lo", "parent", f"1:{band}", "handle", f"{band}0:",
            "netem", "limit", str(packets), "delay", f"{ms:.6f}ms", *extra)

    for band, (port, rate) in enumerate((("dport", p.up_mbit), ("sport", p.down_mbit)), 1):
        delay(band, p.rtt_ms / 2, p.queue_packets, rate)
        classify(band, "match", "ip", port, str(HTTPS), "0xffff")
    for band, (_, address, wait) in enumerate(waits, 3):
        # A long service delay may hold many more packets than the path.
        # Byte 33 holds the TCP flags on this IPv4 loopback, without IP options.
        delay(band, wait, 1_000_000)
        classify(band, "match", "ip", "sport", "9000", "0xffff", "match", "ip", "dst", address + "/32",
                 "match", "u8", "0", "0x02", "at", "33")


def caddyfile(p):
    # Proxy to Silo directly unless a response needs delaying. Keep the
    # original request method, path, host and signed headers for every route.
    def upstream(source=""):
        return f"""reverse_proxy {LOOPBACK}:9000 {{
            transport http {{
                compression off
                {source}
                keepalive_idle_conns_per_host 4096
            }}
        }}"""

    routes = ""
    for method, address, _ in p.upstreams():
        routes += f"""
    @{method} method {method}
    handle @{method} {{
        {upstream(f"local_address {address}")}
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
        {upstream()}
    }}
}}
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


def fetch(uri, headers):
    with contextlib.closing(http.client.HTTPConnection(LOOPBACK, 9000, timeout=30)) as conn:
        conn.request("GET", uri, headers=headers)
        reply = conn.getresponse()
        return reply.status, reply.read()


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
        await asyncio.sleep(max(0, started + wait - time.monotonic()))
        now = time.monotonic()
        headers = "Transfer-Encoding: chunked" if p.chunked else f"Content-Length: {len(body)}"
        writer.write(f"HTTP/1.1 {status} Response\r\nContent-Type: application/xml\r\n{headers}\r\n\r\n".encode())
        gap = (p.page_ms + cold * p.first_page_ms) / 1000 * count / 1000
        last = (len(body) - 1) // 16384
        for i, offset in enumerate(range(0, len(body), 16384)):
            if i and gap:
                await asyncio.sleep(max(0, now + gap * i / last - time.monotonic()))
            block = body[offset:offset + 16384]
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


async def serve(p, command, root, host, children):
    stats = collections.Counter()
    seen = set()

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
        await stack.enter_async_context(await asyncio.start_server(
            lambda r, w: handle(pages, r, w, p, seen), LOOPBACK, LIST, backlog=256))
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
                status, _ = await asyncio.to_thread(children.run, *CHILD, *command, env=env)
                if proxy.poll() is not None:
                    raise ToolError("test TLS proxy stopped during the copy")
            finally:
                proxy.terminate()
                try:
                    proxy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proxy.kill()
        queues = json.loads(subprocess.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "lo"]))
        names = ["up", "down", *(method for method, _, _ in p.upstreams())]
        labels = {f"{i}0:": name for i, name in enumerate(names, 1)}
        for q in queues:
            if q["kind"] == "netem":
                label = labels[q["handle"]]
                stats[label + "_drops"] = q["drops"]
                stats[label + "_bytes"] = q["bytes"]
        print("S3 test service", json.dumps(stats), file=sys.stderr)
        if status:
            return 128 - status if status < 0 else status
        return int(bool(stats["errors"] or any(stats[m + "_drops"] for m in DATA)))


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
        host = ORDERED if profile.ordered else LOOPBACK
        if profile.ordered:
            with Path("/run/hosts").open("a") as hosts:
                print(LOOPBACK, host, file=hosts)
        with tempfile.TemporaryDirectory(dir="/run") as scratch:
            root = Path(scratch)
            san = ("DNS:" if profile.ordered else "IP:") + host
            subprocess.run([*CHILD, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=" + host, "-addext", "subjectAltName=" + san,
                            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "key.pem",
                            "-out", "cert.pem"], cwd=root, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            (root / "Caddyfile").write_text(caddyfile(profile))
            return asyncio.run(serve(profile, args.command, root, host, children))
    except (OSError, ValueError, TypeError, subprocess.CalledProcessError) as error:
        raise ToolError(str(error)) from error


if __name__ == "__main__":
    sys.exit(report_errors(main))
