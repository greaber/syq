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

    def test_path_queues_follow_the_sender_and_method_waits_follow_the_store(self):
        with mock.patch.object(service.subprocess, "run") as run, \
             mock.patch.object(service.Path, "write_text") as write:
            service.configure_link(PROFILE)
        write.assert_called_once_with("0\n")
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
        with mock.patch.object(service.asyncio, "sleep") as pause:
            for path in (b"/GET?x-id=GetObject", b"/HEAD"):
                reader = asyncio.StreamReader()
                reader.feed_data(b"GET " + path + b" HTTP/1.1\r\nHost: test\r\n\r\n")
                reader.feed_eof()
                await service.pause(reader, writer, PROFILE.waits(), stats)
        self.assertEqual(pause.await_args_list, [mock.call(.015), mock.call(.004)])
        self.assertEqual([stats["GET"], stats["HEAD"]], [1, 1])
        self.assertEqual(writer.write.call_args_list, [mock.call(b"HTTP/1.1 204 No Content\r\n\r\n")] * 2)

    async def test_reject_a_store_request_on_the_delay_socket(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"PUT /bucket/key HTTP/1.1\r\nHost: test\r\n\r\n")
        with self.assertRaisesRegex(ValueError, "unexpected delay request"):
            await service.pause(reader, mock.Mock(), PROFILE.waits(), collections.Counter())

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
