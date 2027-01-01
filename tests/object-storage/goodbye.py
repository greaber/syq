#!/usr/bin/env python3
"""How syq leaves the connections of a big copy to a service that waits for it to close them.

goodbye.py SYQ CASE. The mapping cases need the Python SDK. Makes a certificate with openssl.
"""
import http.server
import json
import os
from pathlib import Path
import resource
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
FILES, REQUESTS = 600, 400
STORED, ENDINGS = set(), []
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
            GOODBYE.set()
        except OSError as error:
            ENDINGS.append(type(error).__name__)
        # Leave it to syq to close the connection.
        with socket.socket(fileno=self.request.detach()) as raw:
            raw.settimeout(20)
            try:
                while raw.recv(4096):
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


def serve():
    STORED.clear()
    ENDINGS.clear()
    GOODBYE.clear()
    server = Server(('127.0.0.1', 0), Storage)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def check_endings():
    # Syq does not wait for the last 30.
    others = [ending for ending in ENDINGS if ending != 'goodbye']
    assert len(ENDINGS) > 300 and len(others) <= 30, (len(ENDINGS), others)


def mapping(temp, source, env):
    """The connections of both phases of a mapping end with a goodbye. A signal between them ends it."""
    import syq
    started = temp / 'pid'
    program = temp / 'syq'
    program.write_text(f'#!/bin/sh\necho $$ >"{started}"\nexec "{SYQ}" "$@"\n')
    program.chmod(0o755)
    client = syq.Client(executable=program, env=env, timeout=60)
    called = []

    def produce(out):
        called.append(True)
        out.write(b'data')
    callbacks = [syq.MappingEntry(syq.StreamSource(produce), f'callback{n}') for n in range(FILES)]
    files = [syq.MappingEntry(f'file{n}', f'file{n}') for n in range(FILES)]

    def copy(plan, **options):
        with serve() as server:
            try:
                return client.cp(mapping=plan, to='s3://bucket', into='.', s3_endpoint=f'https://127.0.0.1:{server.server_port}',
                                 s3_region='fixture', performance_tuning=f's3-requests={REQUESTS}', **options)
            finally:
                server.shutdown()

    if CASE == 'mapping':
        for plan, options in ((callbacks, {}), (files + callbacks[:1], {'cwd': source})):
            copy(plan, **options)
            assert len(STORED) == len(plan), (len(STORED), len(plan))
            check_endings()
        return

    def interrupt():
        GOODBYE.wait(50)
        os.kill(int(started.read_text()), signal.SIGINT)
    sends = threading.Thread(target=interrupt)
    sends.start()
    try:
        copy(files + callbacks, cwd=source)
    except (syq.SyqOperationError, syq.SyqProtocolError):
        # It usually comes while syq waits, but can also come before that or end syq after it.
        pass
    else:
        raise AssertionError('the signal had no effect')
    finally:
        sends.join()
    assert not called, len(called)


def signals(temp, source, env):
    """Whenever a signal comes, syq ends as it has reported, or without a report."""
    def copy(since=None, after=0):
        with serve() as server:
            command = [SYQ, 'cp', '--srcs-in', str(source), '--to', 's3://bucket', '--into', '.', '--results-fd', '1',
                       '--s3-endpoint', f'https://127.0.0.1:{server.server_port}', '--s3-region', 'fixture',
                       '--performance-tuning', f's3-requests={REQUESTS}']
            began = time.monotonic()
            with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                def interrupt():
                    if since == 'goodbye':
                        GOODBYE.wait(50)
                    time.sleep(after)
                    child.send_signal(signal.SIGINT)
                if since in ('start', 'goodbye'):
                    threading.Thread(target=interrupt).start()
                records, threads = [], 0
                for line in child.stdout:
                    records.append(json.loads(line))
                    if records[-1]['type'] == 'result' and sys.platform == 'linux':
                        try:
                            threads = len(os.listdir(f'/proc/{child.pid}/task'))
                        except FileNotFoundError:
                            pass
                said = child.stderr.read()
            took = time.monotonic() - began
            server.shutdown()
        # A signal can still end syq then, so only the exit itself may be left.
        assert threads < 8, f'the report came while {threads} threads still ran'
        status = records[-1].get('status') if records else None
        return child.returncode, status, took, said
    done = (0, 'success')
    code, status, took, said = copy()
    assert (code, status) == done, (code, status, said)
    check_endings()
    for since, moments in (('start', [took * n / 8 for n in range(8)]), ('goodbye', [n / 100 for n in range(8)])):
        seen = [copy(since, after) for after in moments]
        for after, (code, status, _, said) in zip(moments, seen):
            fine = {None: code < 0, 'success': code in (0, -signal.SIGINT)}.get(status, code == 1)
            assert fine, (since, after, code, status, said)
    # The first ones after a goodbye usually come while syq waits, and only end that.
    assert done in [one[:2] for one in seen[:3]], seen[:3]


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
        {'signals': signals}.get(CASE, mapping)(temp, source, environment(temp))


main()
