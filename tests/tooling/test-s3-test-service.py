#!/usr/bin/env python3
"""Check S3 service profiles without a real endpoint or networking tools."""
from support import SCRIPTS

import asyncio
import collections
import dataclasses
import http.client
import io
import os
import subprocess
import sys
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

    def test_each_direction_and_method_gets_its_own_queue(self):
        with mock.patch.object(service.subprocess, "run") as run, \
             mock.patch.object(service.Path, "write_text") as write:
            service.configure_link(PROFILE)
        write.assert_called_once_with("0\n")
        lines = [" ".join(call.args[0]) for call in run.call_args_list]
        delays = [line[line.index("netem"):] for line in lines if "netem" in line]
        self.assertEqual(delays, [
            "netem limit 900 delay 25.000000ms rate 40000000bit",
            "netem limit 900 delay 25.000000ms rate 120000000bit",
            "netem limit 1000000 delay 15.000000ms",
            "netem limit 1000000 delay 4.000000ms",
        ])
        filters = [line for line in lines if "filter" in line]
        self.assertIn("match ip dport 9443", filters[0])
        self.assertIn("match ip sport 9443", filters[1])
        conf = service.caddyfile(PROFILE)
        self.assertIn("protocols h1\n", conf)
        self.assertIn("protocols h1 h2\n", service.caddyfile(dataclasses.replace(PROFILE, protocol="h2")))
        self.assertLess(conf.index("handle @page"), conf.index("handle @GET"))
        self.assertNotIn("handle @PUT", conf)
        for i, method in enumerate(["GET", "HEAD"]):
            address = conf.split(f"handle @{method} ", 1)[1].split("local_address ", 1)[1].split()[0]
            self.assertIn(f"match ip sport 9000 0xffff match ip dst {address}/32", filters[2 + i])


class Listing(unittest.IsolatedAsyncioTestCase):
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
