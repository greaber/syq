#!/usr/bin/env python3
"""How syq leaves the connections of a big copy to a service that waits for it to close them.

goodbye.py SYQ CASE. The mapping cases need the Python SDK. Makes a certificate with openssl.
"""
from concurrent.futures import ThreadPoolExecutor
import collections
import faulthandler
import http.server
import json
import os
from pathlib import Path
import resource
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

SYQ, CASE = sys.argv[1:]
# Syq only lets a service close first if it has more than 300 connections to it at the end, and if
# ports have piled up. To see to that, the first answer waits for so many requests, and `pile_up`
# leaves ports held as earlier copies would have done.
FILES, REQUESTS, TOGETHER = 400, 340, 310
# Shells can have SIGINT ignored in the background.
SIGNAL = signal.SIGTERM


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
        self.server.stored.add(self.path)
        if len(self.server.stored) >= self.server.together:
            self.server.all_there.set()
        self.server.all_there.wait(30)
        self.reply(ETag='"stored"')

    def handle(self):
        try:
            super().handle()
            self.server.endings.append('goodbye')
            if len(self.server.endings) > REQUESTS // 2:
                self.server.goodbye.set()
        except OSError as error:
            self.server.endings.append(type(error).__name__)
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

    def server_bind(self):
        # The usual one also looks up the name of the address. That can take half a minute on a Mac.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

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


def mac(*names):
    return [int(n) for n in subprocess.run(['sysctl', '-n', *names], check=True, capture_output=True).stdout.split()]


def held(port):
    """How many ports closed connections to this server hold. A Mac only tells how many it is for all servers."""
    if sys.platform != 'linux':
        return mac('net.inet.tcp.tw_pcbcount')[0]
    server = f'0100007F:{port:04X}'
    return sum(line.split()[2:4] == [server, '06'] for line in Path('/proc/net/tcp').read_text().splitlines())


def pile_up(listener):
    """Leave more than a quarter of the ports held towards this server."""
    if sys.platform == 'linux':
        low, high = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    else:
        low, high = mac('net.inet.ip.portrange.first', 'net.inet.ip.portrange.last')
    # New connections take a few of them again, as Linux allows that within a machine.
    for _ in range((high - low + 1) // 4 + 300 - held(listener.getsockname()[1])):
        with socket.create_connection(listener.getsockname()):
            there, _ = listener.accept()
        there.close()


def serve(keeps_open=False, together=TOGETHER, piled_up=True):
    server = Server(('127.0.0.1', 0), Storage)
    if piled_up:
        pile_up(server.socket)
    server.keeps_open = keeps_open
    server.stored, server.endings = set(), []
    server.together, server.all_there = together, threading.Event()
    # Most connections have said goodbye, so syq waits if it ever does.
    server.goodbye = threading.Event()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def check_endings(server):
    # Syq does not wait for the last 30.
    endings = list(server.endings)
    goodbyes = endings.count('goodbye')
    assert goodbyes > 270 and len(endings) - goodbyes <= 30, collections.Counter(endings)


def mapping(source, env):
    """The connections of both phases of a mapping end with a goodbye. A signal between them ends it."""
    import syq
    client = syq.Client(executable=SYQ, env=env, timeout=60)
    called, children, servers = [], [], []

    def produce(out):
        called.append(True)
        out.write(b'data')
    callbacks = [syq.MappingEntry(syq.StreamSource(produce), f'callback{n}') for n in range(FILES)]
    files = [syq.MappingEntry(f'file{n}', f'file{n}') for n in range(FILES)]

    def copy(plan, keeps_open=False, **options):
        with serve(keeps_open) as server:
            servers.append(server)
            try:
                client.cp(mapping=plan, to='s3://bucket', into='.', s3_endpoint=f'https://127.0.0.1:{server.server_port}',
                          s3_region='fixture', performance_tuning=f's3-requests={REQUESTS}', **options)
            finally:
                server.shutdown()

    if CASE == 'mapping':
        for plan, options in ((callbacks, {}), (files + callbacks[:1], {'cwd': source})):
            copy(plan, **options)
            stored = servers[-1].stored
            assert len(stored) == len(plan), (len(stored), len(plan))
            check_endings(servers[-1])
        return

    class Kept(subprocess.Popen):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            children.append(self)
    subprocess.Popen = Kept
    over = threading.Event()

    def interrupt():
        while not servers or not servers[-1].goodbye.wait(0.01):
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


def running_threads(pid):
    """On Linux. Those that have ended can still be listed for a moment, without memory."""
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

    def copy(source, since=None, after=0):
        """Returns how syq ended and what it reported, how long it took, whether the signal found it, and the server."""
        print(len(list(source.iterdir())), 'files, signal after', since, after, flush=True)
        together = TOGETHER if source != few else 0
        with serve(since == 'goodbye', together, source != few) as server, ThreadPoolExecutor(1) as pool, \
                subprocess.Popen(command(source, server), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            began, sent = time.monotonic(), False
            try:
                reading = pool.submit(read, child)
                while since == 'goodbye' and not server.goodbye.wait(0.005):
                    assert child.poll() is None, 'syq ended without a goodbye'
                if since:
                    time.sleep(after)
                    sent = interrupted(child)
                status, said = reading.result(50)
                child.wait(50)
            finally:
                child.kill()
                server.shutdown()
        code = child.returncode
        fine = {None: code < 0, 'success': code in (0, -SIGNAL)}.get(status, code == 1)
        assert fine, (since, after, code, status, said)
        return (code, status), time.monotonic() - began, sent, server

    done = (0, 'success')
    end, _, _, server = copy(source)
    assert end == done, end
    check_endings(server)
    _, took, _, _ = copy(few)
    for n in range(8):
        copy(few, 'start', took * n / 8)
    ends = [copy(source, 'goodbye', after) for after in (0, 0.01, 0.03, 0.1)]
    # The first ones usually come while syq waits. The copy has gone through by then.
    assert any(sent and end == done for end, _, sent, _ in ends), ends


def main():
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
        env = environment(temp)
        if CASE == 'signals':
            signals(temp, source, env)
        else:
            mapping(source, env)


main()
