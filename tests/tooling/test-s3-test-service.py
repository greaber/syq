#!/usr/bin/env python3
"""Check S3 service profiles without a real endpoint or networking tools."""
from support import SCRIPTS

import asyncio
import collections
import dataclasses
import gzip
import http.client
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

import s3_test_service as service


PROFILE = service.Profile("h1", 50, 900, up_mbit=40, down_mbit=120, get_ms=15, head_ms=4)
PAGE = (b"<ListBucketResult><IsTruncated>true</IsTruncated>"
        b"<NextContinuationToken>x&amp;+==</NextContinuationToken>"
        b"<Contents><Key>A&amp;B</Key></Contents><Contents><Key>%23</Key></Contents>"
        b"</ListBucketResult>")


class Profiles(unittest.TestCase):
    def test_require_non_root_before_using_the_network(self):
        with (mock.patch.object(service.sys, "platform", "linux"),
              mock.patch.object(service.os, "geteuid", return_value=0, create=True),
              mock.patch.dict(os.environ, AWS_ENDPOINT_URL_S3="http://127.0.0.1:9000", SYQ_TEST_BUCKET="syq-test"),
              mock.patch.object(service.socket, "if_nameindex", side_effect=AssertionError)):
            with self.assertRaises(service.ToolError):
                service.check_network()

    def test_require_the_storage_fixture_before_starting_anything(self):
        result = subprocess.run(
            [sys.executable, SCRIPTS / "s3_test_service.py", "missing.json", "unused"],
            env={**os.environ, "AWS_ENDPOINT_URL_S3": ""}, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("run inside scripts/test_network.py --s3 --net-admin", result.stderr)

    def test_reject_ambiguous_units_and_unrecognized_fields(self):
        for bad in [dict(token="early"), dict(protocol="udp"), dict(chunked=1),
                    dict(page_ms=-1), dict(up_mbit="10"), dict(ordered="no"),
                    dict(head_ms=float("nan")), dict(rtt_ms=True), dict(queue_packets=0),
                    dict(first_page_ms=float("inf")), dict(padding=4100), dict(other=0)]:
            with self.subTest(bad=bad), self.assertRaises((ValueError, TypeError)):
                dataclasses.replace(PROFILE, **bad)

    def test_choose_the_endpoint_for_each_listing_order(self):
        self.assertEqual(PROFILE.host(), "127.0.0.1")
        self.assertEqual(dataclasses.replace(PROFILE, ordered=True).host(), "s3.zz-test-1.amazonaws.com")
        suffixes = {"tigris": ".tigris.dev", "backblaze": ".backblazeb2.com",
                    "google": ".googleapis.com", "cloudflare": ".r2.cloudflarestorage.com"}
        self.assertEqual(set(service.ALIASES), set(suffixes))
        for alias, suffix in suffixes.items():
            with self.subTest(alias=alias):
                profile = dataclasses.replace(PROFILE, alias=alias)
                self.assertEqual(profile.host(), "zz-test-1" + suffix)
                self.assertEqual(dataclasses.replace(profile, alias=""), PROFILE)
                with self.assertRaisesRegex(ValueError, "either alias or ordered"):
                    dataclasses.replace(profile, ordered=True)

    def test_alias_cannot_supply_a_host_name(self):
        for alias in ("example.org", "google\nother", "127.0.0.1", None, False, ["tigris"]):
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, "alias"):
                dataclasses.replace(PROFILE, alias=alias)

    def test_only_method_waits_accept_a_nonempty_list_of_durations(self):
        for ms in ([], [True], [1, -2], [1, 1_000_001], [1, float("nan")], [[1]], ["odd"]):
            with self.subTest(ms=ms), self.assertRaisesRegex(ValueError, "get_ms needs a number or a nonempty"):
                dataclasses.replace(PROFILE, get_ms=ms)
        with self.assertRaisesRegex(ValueError, "list_ms needs a number between"):
            dataclasses.replace(PROFILE, list_ms=[1, 2])
        profile = dataclasses.replace(PROFILE, get_ms=[0, 0], put_ms=[0, 50])
        self.assertEqual(profile.waits(), {"PUT": [0, 50], "HEAD": 4})
        conf = service.caddyfile(profile)
        self.assertNotIn("handle @GET", conf)
        self.assertIn("handle @PUT", conf)

    def test_move_both_fields_without_changing_keys_or_token(self):
        self.assertEqual(service.page_body(PAGE, PROFILE), (PAGE, 2))
        p = dataclasses.replace(PROFILE, token="last", padding=11)
        body, size = service.page_body(PAGE, p)
        self.assertEqual(size, 2)
        self.assertEqual(len(body), len(PAGE) + 22)
        items = ET.fromstring(body)
        self.assertEqual([x.tag for x in items],
                         ["Contents", "Contents", "IsTruncated", "NextContinuationToken"])
        self.assertEqual(items.findtext("NextContinuationToken"), "x&+==")
        self.assertEqual([x.text for x in items.findall("Contents/Key")], ["A&B", "%23"])
        final = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
        self.assertEqual(service.page_body(final, p), (final, 0))
        groups = b"<ListBucketResult><CommonPrefixes><Prefix>abc/</Prefix></CommonPrefixes></ListBucketResult>"
        self.assertEqual(service.page_body(groups, p), (groups, 1))
        with self.assertRaises(ValueError):
            service.page_body(b"truncated", p)

    def test_path_queues_follow_the_sender_and_method_waits_precede_the_store(self):
        with mock.patch.object(service.subprocess, "run") as run, \
             mock.patch.object(service.Path, "write_text") as write:
            service.configure_link(PROFILE)
        self.assertEqual(write.call_args_list, [mock.call("0\n"), mock.call("1\n")])
        lines = [" ".join(call.args[0]) for call in run.call_args_list]
        delays = [line[line.index("netem"):] for line in lines if "netem" in line]
        self.assertEqual(delays, [
            "netem limit 900 delay 25.000000ms rate 40000000bit",
            "netem limit 900 delay 25.000000ms rate 120000000bit",
        ])
        filters = [line for line in lines if "filter" in line]
        self.assertIn("match ip dport 9443", filters[0])
        self.assertIn("match ip sport 9443", filters[1])
        self.assertEqual(len(filters), 2)
        for line, label in zip(filters, ["up", "down"]):
            self.assertIn("lo ingress", line)
            self.assertIn("mirred egress redirect dev syq-" + label, line)
        conf = service.caddyfile(PROFILE)
        self.assertIn("protocols h1\n", conf)
        self.assertIn("protocols h1 h2\n", service.caddyfile(dataclasses.replace(PROFILE, protocol="h2")))
        self.assertLess(conf.index("handle @page"), conf.index("handle @GET"))
        self.assertNotIn("handle @PUT", conf)
        self.assertEqual(PROFILE.waits(), {"GET": 15, "HEAD": 4})
        for method in PROFILE.waits():
            route = conf.split(f"handle @{method} ", 1)[1].split("reverse_proxy", 1)[0]
            self.assertNotIn("intercept", route)
            self.assertIn("keepalive off", route)
            self.assertIn("header_up -Authorization", route)
            self.assertIn("forward_auth unix/./delay.sock", route)
            self.assertIn("uri /" + method, route)
            self.assertIn("header_up X-Test-Start {time.now.unix_ms}", route)

    def test_wait_for_small_upload_bodies_before_starting_the_timer(self):
        conf = service.caddyfile(dataclasses.replace(PROFILE, put_ms=40))
        route = conf.split("handle @PUT ", 1)[1]
        self.assertIn(f"reverse_proxy 127.0.0.1:{service.UPLOAD}", route)
        first, second = route.split(f"http://:{service.UPLOAD}")
        self.assertIn("request_buffers 1MiB", first)
        self.assertNotIn("uri /PUT", first)
        self.assertLess(second.index("uri /PUT"), second.index("reverse_proxy 127.0.0.1:9000"))

    def test_command_keeps_its_open_file_limits(self):
        with (mock.patch.object(service.resource, "getrlimit", return_value=(1024, 65536)),
              mock.patch.object(service.resource, "setrlimit") as limits,
              mock.patch.object(service.shutil, "which", return_value="/usr/bin/prlimit")):
            prefix = service.fixture_limits(["syq", "help"])
            limits.assert_called_once_with(service.resource.RLIMIT_NOFILE, (65536, 65536))
            self.assertEqual(prefix, ["prlimit", "--nofile=1024:", "--", "syq", "help"])

    def test_delay_histogram_preserves_tail_and_counts_repeated_values(self):
        slow, fast = service.Timer(100), service.Timer(40)
        for extra in [6, 6, 8] + [1] * 97:
            slow.record(100, extra)
            fast.record(40, extra)
        self.assertEqual(slow.summary(),
                         {"p50": 1, "p99": 6, "max": 8, "overloaded": False})
        self.assertTrue(fast.summary()["overloaded"])

    def test_each_overrun_is_compared_to_its_own_wait(self):
        timer = service.Timer([10, 200])
        for _ in range(50):
            timer.record(200, 19)
        for _ in range(49):
            timer.record(10, 5)
        timer.record(10, 6)
        self.assertFalse(timer.summary()["overloaded"])
        timer.record(10, 6)
        self.assertTrue(timer.summary()["overloaded"])

    def test_count_listener_drops_separately_from_link_drops(self):
        counts = {"/proc/net/snmp": "Tcp: A RetransSegs\nTcp: 1 77\n",
                  "/proc/net/netstat": "TcpExt: ListenDrops B\nTcpExt: 3 2\n"}
        with (mock.patch.object(service.Path, "read_text", lambda p: counts[str(p)]),
              mock.patch.object(service.subprocess, "check_output",
                                return_value=b'[{"stats64":{"rx":{"dropped":0}}}]')):
            self.assertEqual(service.network_counts(), dict(loopback_drops=0, listen_drops=3, retransmits=77))

    def test_reuse_the_listing_connection_and_decode_compressed_results(self):
        response = mock.Mock(status=200)
        response.getheader.return_value = "gzip"
        response.read.return_value = gzip.compress(PAGE)
        headers = {"Accept-Encoding": "gzip"}
        with (mock.patch.object(service, "connections", service.threading.local()),
              mock.patch.object(service.http.client, "HTTPConnection") as constructor):
            constructor.return_value.getresponse.return_value = response
            for _ in range(2):
                self.assertEqual(service.fetch("/?list-type=2", headers), (200, PAGE))
            constructor.assert_called_once()
            constructor.return_value.request.assert_called_with("GET", "/?list-type=2", headers=headers)

    def test_do_not_retry_an_interrupted_error_reply(self):
        with mock.patch.object(service, "connections") as cache:
            store = cache.store
            reply = mock.Mock(status=503)
            reply.read.side_effect = ConnectionResetError
            store.getresponse.return_value = reply
            with self.assertRaises(service.ToolError):
                service.fetch("/?list-type=2", {})
            store.request.assert_called_once()
            store.close.assert_called_once()

    def test_retry_only_a_stale_listing_connection_and_only_once(self):
        reply = mock.Mock(status=200)
        reply.getheader.return_value = None
        reply.read.return_value = PAGE
        with mock.patch.object(service, "connections") as cache:
            store = cache.store
            store.getresponse.side_effect = [http.client.RemoteDisconnected(), reply]
            self.assertEqual(service.fetch("/?list-type=2", {}), (200, PAGE))
            store.close.assert_called_once()
            store.getresponse.side_effect = http.client.RemoteDisconnected
            for sock, attempts in [(object(), 2), (None, 1)]:
                store.sock = sock
                store.request.reset_mock()
                with self.assertRaises(service.ToolError):
                    service.fetch("/?list-type=2", {})
                self.assertEqual(store.request.call_count, attempts)


class Listing(unittest.IsolatedAsyncioTestCase):
    async def test_close_without_waiting_for_a_listing(self):
        # Use a private local socket in place of a TCP listener.
        started = asyncio.Event()
        finish = asyncio.Event()

        async def hold(reader, writer):
            started.set()
            await finish.wait()
            writer.close()

        # A long TMPDIR can exceed the platform's Unix socket path limit.
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "listener"
            server = await asyncio.start_unix_server(hold, path)
            async with asyncio.timeout(3):
                writer = None
                try:
                    async with service.listener(server):
                        reader, writer = await asyncio.open_unix_connection(path)
                        await started.wait()
                    self.assertEqual(await reader.read(), b"")
                finally:
                    finish.set()
                    if writer is not None:
                        writer.close()
                        await writer.wait_closed()

    async def test_one_delay_per_connection(self):
        writer = mock.Mock(drain=mock.AsyncMock())
        stats = collections.Counter()
        timers = PROFILE.timers()
        with (mock.patch.object(service.asyncio, "timeout", wraps=asyncio.timeout) as pause,
              mock.patch.object(service.time, "time", return_value=1.008)):
            for path in (b"/GET?x-id=GetObject", b"/HEAD"):
                reader = asyncio.StreamReader()
                reader.feed_data(b"GET " + path + b" HTTP/1.1\r\nX-Test-Start: 1000\r\n\r\n")
                await service.pause(reader, writer, timers, stats)
        self.assertEqual(pause.call_count, 2)
        self.assertAlmostEqual(pause.call_args_list[0].args[0], .007)
        self.assertEqual(pause.call_args_list[1].args[0], 0)
        self.assertGreaterEqual(timers["HEAD"].summary()["max"], 4)
        self.assertEqual([stats["GET"], stats["HEAD"]], [1, 1])
        self.assertEqual(writer.write.call_args_list, [mock.call(b"HTTP/1.1 204 No Content\r\n\r\n")] * 2)

    async def test_every_method_repeats_its_sequence_independently(self):
        profile = dataclasses.replace(PROFILE, get_ms=[1, 0, 3], put_ms=[2, 1], head_ms=[4, 2])
        timers = profile.timers()
        stats = collections.Counter()
        writer = mock.Mock(drain=mock.AsyncMock())
        with (mock.patch.object(service.asyncio, "timeout", wraps=asyncio.timeout) as pause,
              mock.patch.object(service.time, "time", return_value=1)):
            for name in "GET HEAD GET PUT HEAD GET HEAD PUT GET".split():
                reader = asyncio.StreamReader()
                reader.feed_data(f"GET /{name} HTTP/1.1\r\nX-Test-Start: 1000\r\n\r\n".encode())
                await service.pause(reader, writer, timers, stats)
        self.assertEqual([call.args[0] for call in pause.call_args_list],
                         [.001, .004, 0, .002, .002, .003, .004, .001, .001])
        self.assertEqual(stats, {"GET": 4, "HEAD": 3, "PUT": 2})
        self.assertEqual(next(profile.timers()["HEAD"].waits), 4)

    async def test_overlapping_waits_keep_their_own_targets(self):
        timers = {"HEAD": service.Timer([200, 10])}
        stats = collections.Counter()
        started = asyncio.Event()
        resume = asyncio.Event()

        async def head(hold):
            async def wait(_):
                if hold:
                    started.set()
                    await resume.wait()
                raise TimeoutError

            reader = asyncio.StreamReader()
            reader.feed_data(b"GET /HEAD HTTP/1.1\r\nX-Test-Start: 1000\r\n\r\n")
            writer = mock.Mock(drain=mock.AsyncMock())
            with mock.patch.object(reader, "read", wait):
                await service.pause(reader, writer, timers, stats)

        # Both delays overrun by 19 ms. Only the second exceeds 10%.
        with mock.patch.object(service, "time") as clock:
            clock.time.return_value = 1
            clock.monotonic.side_effect = [0, 0, .029, .219]
            async with asyncio.timeout(3), asyncio.TaskGroup() as group:
                group.create_task(head(True))
                await started.wait()
                await head(False)
                self.assertEqual(timers["HEAD"].late, 1)
                resume.set()
        self.assertEqual(timers["HEAD"].late, 1)
        self.assertEqual(timers["HEAD"].overruns, {19: 2})

    async def test_abandoned_delays_neither_wait_nor_count_requests(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"GET /HEAD HTTP/1.1\r\nX-Test-Start: 1000\r\n\r\n")
        reader.feed_eof()
        writer = mock.Mock(drain=mock.AsyncMock())
        stats = collections.Counter()
        timer = service.Timer([60000, 50])
        with mock.patch.object(service.time, "time", return_value=1):
            async with asyncio.timeout(3):
                await service.pause(reader, writer, {"HEAD": timer}, stats)
        writer.write.assert_not_called()
        self.assertEqual(stats, {"disconnects": 1})
        self.assertEqual(next(timer.waits), 50)
        self.assertFalse(timer.overruns)

    async def test_reject_a_store_request_on_the_delay_socket(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"PUT /bucket/key HTTP/1.1\r\nHost: test\r\n\r\n")
        with self.assertRaisesRegex(ValueError, "unexpected delay request"):
            await service.pause(reader, mock.Mock(), PROFILE.timers(), collections.Counter())

    async def test_count_late_first_bytes_even_when_the_listing_was_ready(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"GET /?list-type=2 HTTP/1.1\r\nX-Test-Port: 2145\r\n\r\n" * 2)
        reader.feed_eof()
        stats = collections.Counter()
        with (mock.patch.object(service, "fetch", return_value=(200, PAGE)),
              mock.patch.object(service, "time") as clock,
              mock.patch.object(service.asyncio, "sleep")):
            clock.monotonic.side_effect = [0, .001, .400, 1, 1.002, 1.103]
            profile = service.Profile("h1", 6, 1000, list_ms=100)
            await service.pages(reader, mock.Mock(drain=mock.AsyncMock()), profile, set(), stats)
        self.assertEqual(stats["late_pages"], 1)
        self.assertEqual(stats["max_list_overrun_ms"], 300)

    async def test_pace_both_short_and_long_pages_on_first_and_reused_ports(self):
        for padding in (0, 17000):
            with self.subTest(padding=padding):
                body = PAGE.replace(b"</ListBucketResult>", b" " * padding + b"</ListBucketResult>")
                profile = dataclasses.replace(PROFILE, list_ms=15, names_ms=500, first_list_ms=9,
                                              page_ms=4000, first_page_ms=2000)
                reader = asyncio.StreamReader()
                reader.feed_data(b"GET /?list-type=2 HTTP/1.1\r\nX-Test-Port: 2145\r\n\r\n" * 2)
                reader.feed_eof()
                writer = mock.Mock(drain=mock.AsyncMock())
                # Patch only the fixture clock. The event loop uses the system clock.
                with (mock.patch.object(service, "fetch", return_value=(200, body)),
                      mock.patch.object(service, "time") as clock,
                      mock.patch.object(service.asyncio, "sleep") as pause):
                    clock.monotonic.return_value = 0
                    await service.pages(reader, writer, profile, set(), collections.Counter())
                self.assertEqual([round(c.args[0] * 1000) for c in pause.call_args_list], [25, 12, 16, 8])

    async def test_preserve_query_and_errors_on_one_upstream_connection(self):
        query = "/syq-test?list-type=2&continuation-token=x%26%2B%3D%3D"
        request = (f"GET {query} HTTP/1.1\r\nHost: test:9443\r\n"
                   "X-Test-Port: 45212\r\nAuthorization: example\r\n\r\n").encode()
        for chunked in [False, True]:
            with self.subTest(chunked=chunked):
                reader = asyncio.StreamReader()
                reader.feed_data(request * 2)
                reader.feed_eof()
                sink = io.BytesIO()
                writer = mock.Mock(write=sink.write, drain=mock.AsyncMock())
                stats = collections.Counter()
                seen = set()
                profile = dataclasses.replace(PROFILE, chunked=chunked, token="last")
                with mock.patch.object(service, "fetch", side_effect=[(200, PAGE), (403, b"denied")]) as fetch:
                    await service.pages(reader, writer, profile, seen, stats)
                self.assertEqual(fetch.call_args_list,
                                 [mock.call(query, {"Host": "test:9443", "Authorization": "example"})] * 2)
                self.assertEqual(stats["names"], 2)
                self.assertEqual(seen, {45212})
                wire = io.BytesIO(sink.getvalue())
                wire.close = mock.Mock()  # Closing a response leaves the connection open.
                connection = mock.Mock(makefile=mock.Mock(return_value=wire))
                for status, body in [(200, service.page_body(PAGE, profile)[0]), (403, b"denied")]:
                    reply = http.client.HTTPResponse(connection)
                    reply.begin()
                    self.assertEqual(reply.status, status)
                    self.assertEqual(reply.chunked, chunked)
                    self.assertEqual(reply.read(), body)
                self.assertEqual(wire.read(), b"")


if __name__ == "__main__":
    unittest.main()
