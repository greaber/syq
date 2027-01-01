#!/usr/bin/env python3
"""How syq leaves the connections of a big copy to a service if ports have piled up towards it.

goodbye.py SYQ CASE. The mapping cases need the Python SDK. Makes a certificate with openssl.
"""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import faulthandler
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
# Syq only lets a service close first if it has more than 300 connections at the end. To see to
# that, the first answer of a big copy waits for so many requests.
FILES, REQUESTS, TOGETHER = 400, 340, 310
# On a busy machine, a server can answer too late, or a signal come too late.
ATTEMPTS = 5
# Shells can have SIGINT ignored in the background.
SIGNAL = signal.SIGTERM


class Copy:
    """What the server sees of one."""

    def __init__(self, together=TOGETHER, keeps_open=False):
        self.together, self.keeps_open = together, keeps_open
        self.stored, self.all_there = set(), threading.Event()
        self.lock, self.open, self.ended, self.waiting = threading.Lock(), 0, 0, 0
        # Syq waits for the server to close its connections.
        self.goodbye = threading.Event()

    def count(self, opened=0, ended=0, waiting=0):
        with self.lock:
            self.open += opened
            self.ended += ended
            self.waiting += waiting
            if self.waiting > 30:
                self.goodbye.set()


class Storage(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def setup(self):
        self.copy = self.server.copy
        self.copy.count(opened=1)
        try:
            self.request = self.server.context.wrap_socket(self.request, server_side=True)
            super().setup()
        except OSError:
            self.copy.count(opened=-1)
            raise

    def reply(self, body=b'', **headers):
        self.send_response(200)
        for name, value in {'Content-Length': len(body), **headers}.items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(b'<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>')

    def do_HEAD(self):
        self.send_response(404)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_PUT(self):
        self.rfile.read(int(self.headers['Content-Length']))
        self.copy.stored.add(self.path)
        if len(self.copy.stored) >= self.copy.together:
            self.copy.all_there.set()
        self.copy.all_there.wait(30)
        self.reply(ETag='"stored"')

    def handle(self):
        with contextlib.suppress(OSError):
            super().handle()
        self.copy.count(ended=1)
        # Closed without an answer to the goodbye, like some services do. If syq has closed it
        # before, its port stays held.
        with socket.socket(fileno=self.request.detach()) as raw:
            if self.copy.keeps_open and not select.select([raw], [], [], 0.005)[0]:
                self.copy.count(waiting=1)
                select.select([raw], [], [], 20)
        self.copy.count(opened=-1)

    def finish(self):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024

    def handle_error(self, *args):
        # A connection that was not needed after all.
        pass

    def shutdown_request(self, request):
        request.close()

    def held(self):
        """How many ports closed connections hold towards this server."""
        here = f'0100007F:{self.server_port:04X}'
        lines = Path('/proc/net/tcp').read_text().splitlines()
        return sum(line.split()[2:4] == [here, '06'] for line in lines)

    def pile_up(self):
        """Leave more than a quarter of all ports held, as earlier copies would have done."""
        low, high = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        # Linux takes held ports again within a machine, and lets go of them after a minute.
        while (missing := (high - low + 1) // 4 + 300 - self.held()) > 0:
            for _ in range(missing):
                with socket.create_connection(self.server_address):
                    there, _ = self.socket.accept()
                there.close()

    @contextlib.contextmanager
    def serve(self, copy):
        self.pile_up()
        self.copy = copy
        serving = threading.Thread(target=self.serve_forever, kwargs={'poll_interval': 0.05})
        serving.start()
        try:
            yield
        finally:
            self.shutdown()
            serving.join()

    def frees_ports(self, run):
        """Whether the ports of a big copy are not held after it. It closes more than 300 connections."""
        for attempt in range(ATTEMPTS):
            copy = Copy()
            with self.serve(copy):
                before = self.held()
                run(copy)
                while copy.open:
                    time.sleep(0.01)
            more = self.held() - before
            print('attempt', attempt, copy.ended, 'connections ended,', more, 'more ports held', flush=True)
            assert copy.ended > 300, copy.ended
            # Syq does not wait for the last 30.
            if more < 60:
                return True
        return False


def make_server(temp):
    """Returns it, and the environment for clients."""
    config = '[req]\ndistinguished_name=dn\n[dn]\ncommonName=name\n[v3]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n'
    (temp / 'config').write_text(config)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost',
                    '-config', 'config', '-extensions', 'v3', '-keyout', 'key.pem', '-out', 'cert.pem'],
                   cwd=temp, check=True, capture_output=True)
    server = Server(('127.0.0.1', 0), Storage)
    server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.context.load_cert_chain(temp / 'cert.pem', temp / 'key.pem')
    # Otherwise OpenSSL answers the end of a connection without a goodbye, and that frees its port.
    server.context.options |= ssl.OP_IGNORE_UNEXPECTED_EOF
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'SYQ_'))}
    return server, {
        **env, 'AWS_ACCESS_KEY_ID': 'fixture', 'AWS_SECRET_ACCESS_KEY': 'fixture', 'AWS_EC2_METADATA_DISABLED': 'true',
        'AWS_CONFIG_FILE': os.devnull, 'AWS_SHARED_CREDENTIALS_FILE': os.devnull, 'SSL_CERT_FILE': str(temp / 'cert.pem'),
        'HOME': str(temp / 'home'), 'XDG_CACHE_HOME': str(temp / 'cache')}


def mapping(server, source, env):
    """The ports of both phases of a mapping are not held. A signal between them ends it."""
    import syq
    client = syq.Client(executable=SYQ, env=env, timeout=60)
    called, children = [], []

    def produce(out):
        called.append(True)
        out.write(b'data')
    callbacks = [syq.MappingEntry(syq.StreamSource(produce), f'callback{n}') for n in range(FILES)]
    files = [syq.MappingEntry(f'file{n}', f'file{n}') for n in range(FILES)]

    def run(plan):
        client.cp(mapping=plan, to='s3://bucket', into='.', s3_endpoint=f'https://127.0.0.1:{server.server_port}',
                  s3_region='fixture', performance_tuning=f's3-requests={REQUESTS}', cwd=source)

    if CASE == 'mapping':
        for plan in (callbacks, files + callbacks[:1]):
            def copy(seen):
                run(plan)
                assert len(seen.stored) == len(plan), (len(seen.stored), len(plan))
            assert server.frees_ports(copy)
        return

    class Kept(subprocess.Popen):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            children.append(self)
    subprocess.Popen = Kept

    def interrupt(copy, over):
        while not copy.goodbye.wait(0.01):
            assert not over.is_set(), 'syq did not wait'
        return interrupted(children[-1])
    for attempt in range(ATTEMPTS):
        print('attempt', attempt, flush=True)
        called.clear()
        copy, failed, over = Copy(keeps_open=True), False, threading.Event()
        with server.serve(copy), ThreadPoolExecutor(1) as pool:
            sent = pool.submit(interrupt, copy, over)
            try:
                run(files + callbacks)
            except (syq.SyqOperationError, syq.SyqProtocolError):
                # It usually comes while syq waits, but can also end syq after that.
                failed = True
            finally:
                over.set()
        assert sent.result(), 'syq ended before the signal'
        assert failed, 'the signal had no effect'
        if not called:
            return
    raise AssertionError('the callbacks began whenever the signal came')


def running_threads(pid):
    """Those that have ended can still be listed for a moment, without memory."""
    running = 0
    for status in Path(f'/proc/{pid}/task').glob('*/status'):
        try:
            running += 'VmSize' in status.read_text()
        except (FileNotFoundError, ProcessLookupError):
            pass
    return running


def interrupted(child):
    """Send the signal. Returns whether the process was still there."""
    there = child.poll() is None
    child.send_signal(SIGNAL)
    return there


def signals(server, temp, source, env):
    """Whenever a signal comes, syq ends as it has reported, or without a report."""
    few = temp / 'few'
    few.mkdir()
    for n in range(32):
        (few / f'file{n}').write_bytes(b'file')

    def command(source):
        return [SYQ, 'cp', '--srcs-in', str(source), '--to', 's3://bucket', '--into', '.', '--results-fd', '1',
                '--s3-endpoint', f'https://127.0.0.1:{server.server_port}', '--s3-region', 'fixture',
                '--performance-tuning', f's3-requests={REQUESTS}']

    def read(child):
        status, threads = None, 0
        for line in child.stdout:
            record = json.loads(line)
            if record['type'] == 'result':
                status = record['status']
                threads = running_threads(child.pid)
        # A signal can still end syq then, so only the exit itself may be left.
        assert threads < 8, f'the report came while {threads} threads still ran'
        return status, child.stderr.read()

    def run(copy, source, since=None, after=0):
        """Returns how syq ended and what it reported, and whether the signal found it."""
        print(len(list(source.iterdir())), 'files, signal after', since, after, flush=True)
        sent = False
        with ThreadPoolExecutor(1) as pool, subprocess.Popen(
                command(source), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                reading = pool.submit(read, child)
                while since == 'goodbye' and not copy.goodbye.wait(0.005):
                    assert child.poll() is None, 'syq did not wait'
                if since:
                    time.sleep(after)
                    sent = interrupted(child)
                status, said = reading.result(50)
                child.wait(50)
            finally:
                child.kill()
        code = child.returncode
        fine = {None: code < 0, 'success': code in (0, -SIGNAL)}.get(status, code == 1)
        assert fine, (since, after, code, status, said)
        return (code, status), sent

    done = (0, 'success')

    def whole(copy):
        end, _ = run(copy, source)
        assert end == done, end
    assert server.frees_ports(whole)
    with server.serve(Copy(together=0)):
        began = time.monotonic()
        run(server.copy, few)
        took = time.monotonic() - began
        for n in range(8):
            run(server.copy, few, 'start', took * n / 8)
    ends = []
    for after in (0, 0.01, 0.03, 0.1):
        with server.serve(Copy(keeps_open=True)):
            ends.append(run(server.copy, source, 'goodbye', after))
    # The first ones usually come while syq waits. The copy has gone through by then.
    assert any(sent and end == done for end, sent in ends), ends


def main():
    if sys.platform != 'linux':
        print('skipped: syq only lets services close first on Linux')
        return
    # If it hangs, this tells where.
    faulthandler.dump_traceback_later(55, exit=True)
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
        server, env = make_server(temp)
        if CASE == 'signals':
            signals(server, temp, source, env)
        else:
            mapping(server, source, env)


main()
