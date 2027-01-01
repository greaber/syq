#!/usr/bin/env python3
"""How syq leaves the connections of a big copy to a service that waits for it to close them.

goodbye.py SYQ CASE. The mapping cases need the Python SDK. Makes a certificate with openssl.
"""
from concurrent.futures import ThreadPoolExecutor
import http.server
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

SYQ, CASE = sys.argv[1:]
# Syq only waits for services if it has more than 300 connections at the end.
FILES, REQUESTS = 400, 340
STORED, ENDINGS = set(), []
# Most connections have said goodbye, so syq waits if it ever does.
GOODBYE = threading.Event()


class Storage(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def setup(self):
        self.request = self.server.context.wrap_socket(self.request, server_side=True, suppress_ragged_eofs=False)
        super().setup()

    def reply(self, body=b'', **headers):
        self.send_response(200)
        for name, value in {'Content-Length': len(body), **headers}.items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(b'<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>')

    def do_PUT(self):
        self.rfile.read(int(self.headers['Content-Length']))
        # The others need connections of their own meanwhile.
        time.sleep(0.2)
        STORED.add(self.path)
        self.reply(ETag='"stored"')

    def handle(self):
        try:
            super().handle()
            ENDINGS.append('goodbye')
            if len(ENDINGS) > REQUESTS // 2:
                GOODBYE.set()
        except OSError as error:
            ENDINGS.append(type(error).__name__)
        # Closed here, this holds no port of syq. Otherwise that is left to syq.
        with socket.socket(fileno=self.request.detach()) as raw:
            raw.settimeout(20)
            try:
                while self.server.keeps_open and raw.recv(4096):
                    pass
            except OSError:
                pass

    def finish(self):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024

    def handle_error(self, *args):
        # A connection that was not needed after all.
        pass

    def shutdown_request(self, request):
        request.close()


def environment(temp):
    config = '[req]\ndistinguished_name=dn\n[dn]\ncommonName=name\n[v3]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n'
    (temp / 'config').write_text(config)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost',
                    '-config', 'config', '-extensions', 'v3', '-keyout', 'key.pem', '-out', 'cert.pem'],
                   cwd=temp, check=True, capture_output=True)
    Server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    Server.context.load_cert_chain(temp / 'cert.pem', temp / 'key.pem')
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'SYQ_'))}
    return {**env, 'AWS_ACCESS_KEY_ID': 'fixture', 'AWS_SECRET_ACCESS_KEY': 'fixture', 'AWS_EC2_METADATA_DISABLED': 'true',
            'AWS_CONFIG_FILE': os.devnull, 'AWS_SHARED_CREDENTIALS_FILE': os.devnull, 'SSL_CERT_FILE': str(temp / 'cert.pem'),
            'HOME': str(temp / 'home'), 'XDG_CACHE_HOME': str(temp / 'cache')}


def serve(keeps_open=False):
    STORED.clear()
    ENDINGS.clear()
    GOODBYE.clear()
    server = Server(('127.0.0.1', 0), Storage)
    server.keeps_open = keeps_open
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def check_endings():
    # Syq does not wait for the last 30.
    others = [ending for ending in ENDINGS if ending != 'goodbye']
    assert len(ENDINGS) > 300 and len(others) <= 30, (len(ENDINGS), others)


def mapping(source, env):
    """The connections of both phases of a mapping end with a goodbye. A signal between them ends it."""
    import syq
    client = syq.Client(executable=SYQ, env=env, timeout=60)
    called, children = [], []

    def produce(out):
        called.append(True)
        out.write(b'data')
    callbacks = [syq.MappingEntry(syq.StreamSource(produce), f'callback{n}') for n in range(FILES)]
    files = [syq.MappingEntry(f'file{n}', f'file{n}') for n in range(FILES)]

    def copy(plan, keeps_open=False, **options):
        with serve(keeps_open) as server:
            try:
                client.cp(mapping=plan, to='s3://bucket', into='.', s3_endpoint=f'https://127.0.0.1:{server.server_port}',
                          s3_region='fixture', performance_tuning=f's3-requests={REQUESTS}', **options)
            finally:
                server.shutdown()

    if CASE == 'mapping':
        for plan, options in ((callbacks, {}), (files + callbacks[:1], {'cwd': source})):
            copy(plan, **options)
            assert len(STORED) == len(plan), (len(STORED), len(plan))
            check_endings()
        return

    class Kept(subprocess.Popen):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            children.append(self)
    subprocess.Popen = Kept
    over = threading.Event()

    def interrupt():
        while not GOODBYE.wait(0.01):
            assert not over.is_set(), 'syq ended without a goodbye'
        return interrupted(children[-1])
    failed = False
    with ThreadPoolExecutor(1) as pool:
        sent = pool.submit(interrupt)
        try:
            copy(files + callbacks, keeps_open=True, cwd=source)
        except (syq.SyqOperationError, syq.SyqProtocolError):
            # It usually comes while syq waits, but can also end syq after that.
            failed = True
        finally:
            over.set()
    assert sent.result(), 'syq ended before the signal'
    assert failed, 'the signal had no effect'
    assert not called, len(called)


def interrupted(child):
    """Send the signal. Returns whether the process was still there."""
    there = child.poll() is None
    child.send_signal(signal.SIGINT)
    return there


def signals(temp, source, env):
    """Whenever a signal comes, syq ends as it has reported, or without a report."""
    few = temp / 'few'
    few.mkdir()
    for n in range(32):
        (few / f'file{n}').write_bytes(b'file')

    def command(source, server):
        return [SYQ, 'cp', '--srcs-in', str(source), '--to', 's3://bucket', '--into', '.', '--results-fd', '1',
                '--s3-endpoint', f'https://127.0.0.1:{server.server_port}', '--s3-region', 'fixture',
                '--performance-tuning', f's3-requests={REQUESTS}']

    def wait_for_goodbye(child, meanwhile=lambda: time.sleep(0.005)):
        while not GOODBYE.is_set():
            assert child.poll() is None, 'syq ended without a goodbye'
            meanwhile()

    def read(child):
        status, threads = None, 0
        for line in child.stdout:
            record = json.loads(line)
            if record['type'] == 'result':
                status = record['status']
                if sys.platform == 'linux':
                    try:
                        threads = len(os.listdir(f'/proc/{child.pid}/task'))
                    except FileNotFoundError:
                        pass
        # A signal can still end syq then, so only the exit itself may be left.
        assert threads < 8, f'the report came while {threads} threads still ran'
        return status, child.stderr.read()

    def copy(source, since=None, after=0):
        """Returns how syq ended, what it reported, how long it took and whether the signal found it."""
        began, sent = time.monotonic(), False
        with serve(keeps_open=since == 'goodbye') as server, ThreadPoolExecutor(1) as pool, \
                subprocess.Popen(command(source, server), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                reading = pool.submit(read, child)
                if since == 'goodbye':
                    wait_for_goodbye(child)
                if since:
                    time.sleep(after)
                    sent = interrupted(child)
                status, said = reading.result(50)
                child.wait(50)
            finally:
                child.kill()
                server.shutdown()
        code = child.returncode
        fine = {None: code < 0, 'success': code in (0, -signal.SIGINT)}.get(status, code == 1)
        assert fine, (since, after, code, status, said)
        return (code, status), time.monotonic() - began, sent

    def unread(again):
        """Nobody reads the results when the signal comes, and there is no room for more."""
        results, ours = os.pipe()
        os.set_blocking(ours, False)
        got = []

        def read_some():
            if select.select([results], [], [], 0.005)[0]:
                got.append(os.read(results, 1 << 16))
        with serve(keeps_open=True) as server, subprocess.Popen(command(source, server), env=env, stdout=ours) as child:
            try:
                wait_for_goodbye(child, read_some)
                for size in (4096, 1):
                    try:
                        while True:
                            os.write(ours, b'\n' * size)
                    except BlockingIOError:
                        pass
                os.close(ours)
                assert interrupted(child), 'syq ended before the signal'
                time.sleep(0.5)
                if again:
                    assert interrupted(child), 'syq did not wait for its reader'
                    child.wait(20)
                while piece := os.read(results, 1 << 16):
                    got.append(piece)
                child.wait(20)
            finally:
                os.close(results)
                child.kill()
                server.shutdown()
        last = json.loads(b''.join(got).split()[-1])
        return child.returncode, last.get('status')

    done = (0, 'success')
    end, _, _ = copy(source)
    assert end == done, end
    check_endings()
    _, took, _ = copy(few)
    for n in range(8):
        copy(few, 'start', took * n / 8)
    ends = [copy(source, 'goodbye', after) for after in (0, 0.01, 0.03, 0.1)]
    # The first ones usually come while syq waits, and only end that.
    assert any(sent and end == done for end, _, sent in ends), ends
    assert unread(again=False) == done
    code, status = unread(again=True)
    assert (code, status) == (-signal.SIGINT, None), (code, status)


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 4096:
        print('skipped: this needs 4096 open files')
        return
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 4096), hard))
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp).resolve()
        source = temp / 'source'
        source.mkdir()
        for n in range(FILES):
            (source / f'file{n}').write_bytes(b'file')
        env = environment(temp)
        if CASE == 'signals':
            signals(temp, source, env)
        else:
            mapping(source, env)


main()
