#!/usr/bin/env python3
"""S3 runner and container teardown checks; no syq executable or container needed."""
import http.client
import http.server
import importlib.util
import io
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error

spec = importlib.util.spec_from_file_location('runner', Path(__file__).with_name('run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

scripts = Path(__file__).resolve().parents[2] / 'scripts'
sys.path.insert(0, str(scripts))
spec = importlib.util.spec_from_file_location('test_s3', scripts / 'test-s3.py')
test_s3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test_s3)


class ContainerTests(unittest.TestCase):
    def test_run_labels_the_fixture(self):
        with (mock.patch.object(sys, 'argv', ['test-s3.py', 'syq']),
              mock.patch.object(test_s3, 'pid_scope', return_value='local'),
              mock.patch.dict(os.environ), mock.patch.object(os, 'chdir'),
              mock.patch.object(time, 'time', return_value=12345),
              mock.patch.object(test_s3, 'ForwardSignals') as children):
            # Stop after docker run, before connecting to an S3 endpoint.
            children.return_value.run.return_value = (1, '')
            self.assertEqual(test_s3.main(), 1)
        command = children.return_value.run.call_args.args
        docker_args = command[:command.index(test_s3.IMAGE)]
        labels = {docker_args[i + 1] for i, arg in enumerate(docker_args) if arg == '--label'}
        self.assertEqual(labels, {'syq.ephemeral=true', 'syq.script=test-s3.py',
                                  'syq.pid_scope=local', f'syq.pid={os.getpid()}',
                                  'syq.created_at=12345'})

    def test_cleanup_removes_only_a_confirmed_dead_owner(self):
        dead, live, inaccessible, malformed = (c * 64 for c in 'abcd')
        rows = [f'{dead} "123"', f'{live} "124"', f'{inaccessible} "125"']
        rows += [f'{malformed} "{pid}"' for pid in ('', '0', '-1', 'invalid', '9' * 100)]
        with (mock.patch.object(sys, 'argv', ['test-s3.py', '--cleanup-stale']),
              mock.patch.object(test_s3, 'pid_scope', return_value='local'),
              mock.patch.object(subprocess, 'check_output', return_value='\n'.join(rows)) as ps,
              mock.patch.object(os, 'kill', side_effect=[ProcessLookupError, None, PermissionError]) as probe,
              mock.patch.object(subprocess, 'run') as remove):
            test_s3.main()
        cmd = ps.call_args.args[0]
        self.assertEqual(cmd[:4], ['docker', 'ps', '-a', '--no-trunc'])
        self.assertEqual({cmd[i + 1] for i, arg in enumerate(cmd) if arg == '--filter'},
                         {'label=syq.ephemeral=true', 'label=syq.script=test-s3.py',
                          'label=syq.pid_scope=local'})
        self.assertEqual(probe.call_args_list, [mock.call(pid, 0) for pid in (123, 124, 125)])
        remove.assert_called_once_with(['docker', 'rm', '-f', dead], check=True)

    def test_cleanup_requires_a_known_pid_scope(self):
        with (mock.patch.object(sys, 'argv', ['test-s3.py', '--cleanup-stale']),
              mock.patch.object(test_s3, 'pid_scope', return_value=None),
              mock.patch.object(subprocess, 'check_output') as ps,
              self.assertRaisesRegex(SystemExit, 'PID namespace')):
            test_s3.main()
        ps.assert_not_called()


EXPECTED_SCRIPTS = {
    'fast', 'check', 'selection', 'expressions', 'remove', 'prune', 'directories',
    'fast-provider', 'streams', 'server-copy', 'listing', 'enumeration', 'mv', 'outage',
}


class FailureTests(unittest.TestCase):
    def test_a_failed_script_does_not_stop_the_others(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))
        with tempfile.TemporaryDirectory(prefix='syq-s3-runner-') as temporary:
            directory = Path(temporary)
            for script in Path(runner.__file__).parent.glob('*.py'):
                (directory / script.name).write_text(
                    'import os, pathlib, sys\n'
                    'script = pathlib.Path(__file__)\n'
                    'script.with_suffix(".ran").write_text(os.environ["XDG_CACHE_HOME"])\n'
                    'sys.exit(script.stem in ("check", "fast"))\n')
            with (mock.patch.object(runner, '__file__', str(directory / 'run.py')),
                  mock.patch.object(sys, 'argv', ['run.py', 'syq']),
                  self.assertRaisesRegex(SystemExit, 'failed: (check, fast|fast, check)$')):
                runner.main()
            scheduled = [name for group in runner.GROUPS for name in group]
            self.assertEqual(len(scheduled), len(EXPECTED_SCRIPTS))
            self.assertEqual(set(scheduled), EXPECTED_SCRIPTS)
            caches = []
            for name in sorted(EXPECTED_SCRIPTS):
                ran = directory / f'{name}.ran'
                self.assertTrue(ran.exists(), name)
                caches.append(ran.read_text())
            self.assertEqual(len(caches), len(set(caches)), 'parallel scripts must not share XDG_CACHE_HOME')

    def test_heavy_scripts_overlap_from_the_start(self):
        starts = {group[0] for group in runner.GROUPS}
        self.assertTrue({'fast', 'enumeration', 'listing', 'check'}.issubset(starts), runner.GROUPS)
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))
        with tempfile.TemporaryDirectory(prefix='syq-s3-parallel-') as temporary:
            directory = Path(temporary)
            # Every group's first script touches a marker and waits until all
            # group leaders have started, proving they run concurrently.
            leaders = sorted(starts)
            for script in Path(runner.__file__).parent.glob('*.py'):
                (directory / script.name).write_text(
                    'import pathlib, sys, time\n'
                    f'leaders = {leaders!r}\n'
                    'script = pathlib.Path(__file__)\n'
                    'script.with_suffix(".started").touch()\n'
                    'if script.stem in leaders:\n'
                    '    deadline = time.monotonic() + 10\n'
                    '    while time.monotonic() < deadline:\n'
                    '        if all((script.parent / f"{n}.started").exists() for n in leaders):\n'
                    '            break\n'
                    '        time.sleep(0.02)\n'
                    '    else:\n'
                    '        sys.exit(1)\n')
            with (mock.patch.object(runner, '__file__', str(directory / 'run.py')),
                  mock.patch.object(sys, 'argv', ['run.py', 'syq'])):
                runner.main()


class KeepAliveTests(unittest.TestCase):
    def load_checks(self, endpoint, extra_env=None):
        env = {
            'AWS_ENDPOINT_URL_S3': endpoint,
            'SYQ_TEST_BUCKET': 'bucket',
            'AWS_ACCESS_KEY_ID': 'ak',
            'AWS_SECRET_ACCESS_KEY': 'sk',
            'AWS_REGION': 'us-east-1',
        }
        if extra_env:
            env.update(extra_env)
        # Clear inherited proxy settings unless explicitly supplied by the test.
        clean_env = {k: v for k, v in os.environ.items()
                     if k.lower() not in ('http_proxy', 'https_proxy', 'no_proxy', 'all_proxy')}
        clean_env.update(env)
        with mock.patch.dict(os.environ, clean_env, clear=True), mock.patch.object(sys, 'argv', ['check.py', 'syq']):
            spec = importlib.util.spec_from_file_location('check_under_test', Path(__file__).with_name('check.py'))
            checks = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(checks)
        self.addCleanup(self.close_slot, checks)
        return checks

    @staticmethod
    def close_slot(checks):
        slot = getattr(checks._LOCAL, 'slot', None)
        if slot is not None:
            slot.close()
            checks._LOCAL.slot = None

    def start_server(self, handler_cls, closed_event=None):
        class Server(http.server.ThreadingHTTPServer):
            def shutdown_request(self, request):
                super().shutdown_request(request)
                if closed_event is not None:
                    closed_event.set()

        server = Server(('127.0.0.1', 0), handler_cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f'http://127.0.0.1:{server.server_address[1]}'

    def test_reuses_connections_recovers_stale_and_raises_http_error(self):
        connections = 0
        closed = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def setup(self):
                nonlocal connections
                connections += 1
                super().setup()

            def log_message(self, *args):
                pass

            def respond(self, status, body=b''):
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('X-Probe', 'ok')
                self.end_headers()
                if self.command != 'HEAD' and body:
                    self.wfile.write(body)

            def do_GET(self):
                self.respond(200, b'hello')
                if self.path.endswith('/close-silently'):
                    # Close the server socket without sending Connection: close
                    # so the client attempts to reuse a stale keep-alive socket.
                    self.close_connection = True

            def do_PUT(self):
                length = int(self.headers.get('Content-Length', '0'))
                body = self.rfile.read(length) if length else b''
                self.respond(200, body)

            def do_HEAD(self):
                self.respond(404 if self.path.endswith('/missing') else 200)

        endpoint = self.start_server(Handler, closed_event=closed)
        checks = self.load_checks(endpoint)
        with mock.patch.dict(os.environ, {'AWS_ACCESS_KEY_ID': 'ak', 'AWS_SECRET_ACCESS_KEY': 'sk'}):
            headers, body = checks.request('PUT', 'k', b'abc')
            self.assertEqual(body, b'abc')
            self.assertEqual(headers['X-Probe'], 'ok')
            _, body = checks.request('GET', 'k')
            self.assertEqual(body, b'hello')
            with self.assertRaises(urllib.error.HTTPError) as caught:
                checks.request('HEAD', 'missing')
            self.assertEqual(caught.exception.code, 404)
            caught.exception.close()
            # All three requests reused a single TCP connection.
            self.assertEqual(connections, 1)
            # Server closes the idle keep-alive socket without telling the client.
            _, body = checks.request('GET', 'close-silently')
            self.assertEqual(body, b'hello')
            self.assertEqual(connections, 1)
            self.assertTrue(closed.wait(5), 'server did not close idle socket')
            # Next safe read detects the stale socket and reconnects.
            _, body = checks.request('GET', 'k')
            self.assertEqual(body, b'hello')
            self.assertEqual(connections, 2)
            # A tight-loop write reuses the warm socket, while an idle write
            # past _WRITE_IDLE_LIMIT proactively opens a fresh socket.
            _, body = checks.request('PUT', 'k', b'warm')
            self.assertEqual(body, b'warm')
            self.assertEqual(connections, 2)
            checks._LOCAL.slot.last_used -= checks._WRITE_IDLE_LIMIT + 1
            _, body = checks.request('PUT', 'k', b'fresh')
            self.assertEqual(body, b'fresh')
            self.assertEqual(connections, 3)

    def test_put_is_never_replayed_on_stale_or_mid_body_failure(self):
        put_attempts = 0
        closed = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')
                if self.path.endswith('/close-silently'):
                    self.close_connection = True

            def do_PUT(self):
                nonlocal put_attempts
                put_attempts += 1
                length = int(self.headers.get('Content-Length', '0'))
                if length:
                    self.rfile.read(length)
                if self.path.endswith('/drop-headers'):
                    self.close_connection = True
                    return
                if self.path.endswith('/drop-body'):
                    self.send_response(200)
                    self.send_header('Content-Length', '100')
                    self.end_headers()
                    self.wfile.write(b'partial')
                    self.wfile.flush()
                    self.close_connection = True
                    return
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()

        endpoint = self.start_server(Handler, closed_event=closed)
        checks = self.load_checks(endpoint)
        with mock.patch.dict(os.environ, {'AWS_ACCESS_KEY_ID': 'ak', 'AWS_SECRET_ACCESS_KEY': 'sk'}):
            # Prime a pooled socket and close it silently on the server side.
            checks.request('GET', 'close-silently')
            self.assertTrue(closed.wait(5))
            with self.assertRaises(checks._STALE_CONNECTION_ERRORS):
                checks.request('PUT', 'stale-put', b'data')
            self.assertEqual(put_attempts, 0, 'PUT must not replay after a stale-socket failure')

            # Warm a live socket, then have the server drop before headers on PUT.
            checks.request('GET', 'warm')
            with self.assertRaises(http.client.RemoteDisconnected):
                checks.request('PUT', 'drop-headers', b'data')
            self.assertEqual(put_attempts, 1, 'PUT must not replay after RemoteDisconnected')

            # Warm a live socket, then truncate response body mid-read on PUT.
            checks.request('GET', 'warm')
            with self.assertRaises(http.client.IncompleteRead):
                checks.request('PUT', 'drop-body', b'data')
            self.assertEqual(put_attempts, 2, 'PUT must not replay after mid-body reset')

    def test_get_replays_on_ssl_eof_and_never_replays_mid_body(self):
        checks = self.load_checks('https://storage.example')
        env = {'AWS_ACCESS_KEY_ID': 'ak', 'AWS_SECRET_ACCESS_KEY': 'sk'}

        class FakeResponse:
            def __init__(self, status=200, body=b'ok', *, read_error=None):
                self.status = status
                self.reason = 'OK'
                self.headers = http.client.HTTPMessage()
                self.will_close = False
                self._body = body
                self._read_error = read_error

            def read(self):
                if self._read_error is not None:
                    raise self._read_error
                return self._body

        stale_conn = mock.Mock()
        stale_conn.sock = None
        stale_conn.getresponse.side_effect = ssl.SSLEOFError('unexpected EOF')
        fresh_conn = mock.Mock()
        fresh_conn.sock = None
        fresh_conn.getresponse.return_value = FakeResponse(body=b'recovered')

        with (mock.patch.dict(os.environ, env),
              mock.patch.object(checks.http.client, 'HTTPSConnection', side_effect=[fresh_conn]) as ctor):
            # Seed a previously-used pooled slot for https://storage.example.
            checks._LOCAL.slot = checks._ConnectionSlot(('https', 'storage.example', None), stale_conn)
            checks._LOCAL.slot.last_used = time.monotonic()
            _, body = checks.request('GET', 'item')
            self.assertEqual(body, b'recovered')
            stale_conn.close.assert_called_once()
            ctor.assert_called_once()

        # Once headers arrive, a mid-body error must not replay even for GET.
        mid_body_conn = mock.Mock()
        mid_body_conn.sock = None
        mid_body_conn.getresponse.return_value = FakeResponse(read_error=ConnectionResetError('reset mid-body'))
        with (mock.patch.dict(os.environ, env),
              mock.patch.object(checks.http.client, 'HTTPSConnection') as ctor):
            checks._LOCAL.slot = checks._ConnectionSlot(('https', 'storage.example', None), mid_body_conn)
            checks._LOCAL.slot.last_used = time.monotonic()
            with self.assertRaises(ConnectionResetError):
                checks.request('GET', 'item')
            ctor.assert_not_called()
            self.assertIsNone(checks._LOCAL.slot)

    def test_proxy_endpoint_falls_back_to_urlopen(self):
        checks = self.load_checks('http://storage.example:9000')
        fake_response = mock.MagicMock()
        fake_response.__enter__.return_value.headers.items.return_value = [('X-Via', 'proxy')]
        fake_response.__enter__.return_value.read.return_value = b'proxied'
        env = {'AWS_ACCESS_KEY_ID': 'ak', 'AWS_SECRET_ACCESS_KEY': 'sk',
               'HTTP_PROXY': 'http://proxy.internal:8080'}
        with (mock.patch.dict(os.environ, env, clear=True),
              mock.patch.object(checks.urllib.request, 'urlopen', return_value=fake_response) as urlopen,
              mock.patch.object(checks.http.client, 'HTTPConnection') as direct_conn):
            headers, body = checks.request('GET', 'key')
        self.assertEqual(headers, {'X-Via': 'proxy'})
        self.assertEqual(body, b'proxied')
        urlopen.assert_called_once()
        direct_conn.assert_not_called()

    def test_clean_rejects_unexpected_delete_objects_error_key(self):
        checks = self.load_checks('http://127.0.0.1:9000')
        owned = checks.PREFIX + '/owned'
        outside = 'other-prefix/victim'
        calls = []

        def fake_request(method, key='', data=b'', query=None, headers=None, *, timeout=60):
            calls.append((method, key, query))
            if method == 'GET' and query and 'uploads' in query:
                return {}, b'<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>'
            if method == 'GET':
                return {}, (f'<ListBucketResult><IsTruncated>false</IsTruncated>'
                            f'<Contents><Key>{owned}</Key></Contents></ListBucketResult>').encode()
            if method == 'POST' and query and 'delete' in query:
                return {}, (f'<DeleteResult><Error><Key>{outside}</Key>'
                            f'<Code>AccessDenied</Code></Error></DeleteResult>').encode()
            raise AssertionError(f'unexpected call: {method} {key!r}')

        with mock.patch.object(checks, 'request', side_effect=fake_request):
            with self.assertRaisesRegex(AssertionError, 'unexpected error key'):
                checks.clean()
        self.assertFalse(any(method == 'DELETE' for method, _, _ in calls), calls)

    def test_clean_falls_back_to_single_deletes_on_http_501(self):
        checks = self.load_checks('http://127.0.0.1:9000')
        keys = [checks.PREFIX + '/a', checks.PREFIX + '/b']
        remaining = set(keys)
        deleted = []

        def fake_request(method, key='', data=b'', query=None, headers=None, *, timeout=60):
            if method == 'GET' and query and 'uploads' in query:
                return {}, b'<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>'
            if method == 'GET':
                items = ''.join(f'<Contents><Key>{k}</Key></Contents>' for k in sorted(remaining))
                return {}, f'<ListBucketResult><IsTruncated>false</IsTruncated>{items}</ListBucketResult>'.encode()
            if method == 'POST' and query and 'delete' in query:
                raise urllib.error.HTTPError('http://127.0.0.1:9000/bucket?delete=', 501,
                                             'Not Implemented', {}, io.BytesIO(b''))
            if method == 'DELETE':
                deleted.append(key)
                remaining.discard(key)
                return {}, b''
            raise AssertionError(f'unexpected call: {method} {key!r}')

        with mock.patch.object(checks, 'request', side_effect=fake_request):
            checks.clean()
        self.assertEqual(sorted(deleted), sorted(keys))


class CleanupTests(unittest.TestCase):
    def group(self):
        leader = subprocess.Popen(
            [sys.executable, '-c',
             'import signal,time; signal.signal(signal.SIGINT, lambda *_: exit(0)); '
             'print("ready", flush=True); time.sleep(30)'],
            preexec_fn=os.setpgrp, stdout=subprocess.PIPE, text=True)
        self.addCleanup(leader.stdout.close)
        self.addCleanup(self.reap, leader)
        self.assertEqual(leader.stdout.readline().strip(), 'ready')
        member = subprocess.Popen(
            [sys.executable, '-c',
             'import signal,time; signal.signal(signal.SIGINT, signal.SIG_IGN); '
             'print("ready", flush=True); time.sleep(30)'],
            preexec_fn=lambda: os.setpgid(0, leader.pid),
            stdout=subprocess.PIPE, text=True)
        self.addCleanup(member.stdout.close)
        self.addCleanup(self.reap, member)
        self.assertEqual(member.stdout.readline().strip(), 'ready')
        return leader, member

    @staticmethod
    def reap(child):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)

    def test_waits_for_other_group_members_to_be_reaped(self):
        leader, member = self.group()
        killed = threading.Event()
        killpg = os.killpg

        def signal_group(pid, signum):
            killpg(pid, signum)
            if signum == signal.SIGKILL:
                killed.set()

        def delayed_reap():
            if killed.wait(5):
                time.sleep(.05)
                member.wait(timeout=5)

        reaper = threading.Thread(target=delayed_reap)
        reaper.start()
        try:
            with mock.patch.object(runner.os, 'killpg', side_effect=signal_group):
                runner.stop([(leader, [], 0)])
        finally:
            killed.set()
            reaper.join(timeout=6)
        self.assertFalse(reaper.is_alive())
        with self.assertRaises(ProcessLookupError):
            killpg(leader.pid, 0)

    def test_still_rejects_group_surviving_deadline(self):
        leader, member = self.group()
        killpg = os.killpg

        def ignore_kill(pid, signum):
            if signum != signal.SIGKILL:
                killpg(pid, signum)

        started = time.monotonic()
        with mock.patch.object(runner.os, 'killpg', side_effect=ignore_kill):
            with self.assertRaisesRegex(RuntimeError, 'survived cleanup'):
                runner.stop([(leader, [], 0)])
        self.assertLess(time.monotonic() - started, 5)
        self.assertIsNone(member.poll())


if __name__ == '__main__':
    unittest.main()
