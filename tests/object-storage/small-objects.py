#!/usr/bin/env python3
"""Check small copies against a loopback S3 service, with disposable credentials.

With one debug syq, compare what the SDK sends with what syq sends over its own
connections (SYQ_S3_LANES): over several, and over one, which must then have
several requests on their way. Or compare two debug builds, for example
scripts/test_network.py python3 tests/object-storage/small-objects.py OLD NEW
where only the last one gets the SYQ_S3_LANES that this has.
Add --require-pipeline to require several outstanding requests on one HTTP/1.1
connection in the last build. Reusing an idle connection doesn't count.
"""
import argparse
import asyncio
import base64
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import formatdate
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import random
import secrets
import signal
import tempfile
import time
from urllib.parse import parse_qsl, quote, unquote, urlsplit

REGION = 'central-1'
BUCKET = 'fixture'
VERSION = 'v+1/2= ?'
# Check the authority, signing identity and signature directly. These values
# and SDK telemetry can differ from one run to the next.
OMIT_FROM_TRACE = {
    'host', 'authorization', 'user-agent', 'x-amz-user-agent', 'x-amz-date',
    'x-amz-security-token', 'amz-sdk-invocation-id', 'amz-sdk-request',
}


def identity():
    return tuple(secrets.token_hex(16) for _ in range(3))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_signature(method, target, headers, credentials):
    """Recompute SigV4 from the received bytes. Never put credentials in the trace."""
    stamp = headers['x-amz-date']
    scope = f'{stamp[:8]}/{REGION}/s3/aws4_request'
    auth = headers['authorization']
    access, secret, token = credentials
    prefix = f'AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders='
    assert auth.startswith(prefix)
    names, signature = auth[len(prefix):].split(', Signature=')
    signed = names.split(';')
    assert signed == sorted(set(signed))
    assert headers.get('x-amz-security-token') == token
    assert {'host', 'x-amz-date'} <= set(signed)
    for name in headers:
        if (name.startswith('x-amz-') or name in ('content-md5', 'if-none-match', 'range')
                or method == 'PUT' and name in ('content-length', 'content-type')):
            assert name in signed, name
    fields = ''.join(f"{n}:{' '.join(headers[n].split())}\n" for n in signed)
    # Unlike form encoding, spaces in the canonical query are always %20.
    pairs = parse_qsl(target.query, keep_blank_values=True, strict_parsing=True)
    encoded_pairs = sorted((quote(k, safe=''), quote(v, safe='')) for k, v in pairs)
    encoded = [f'{k}={v}' for k, v in encoded_pairs]
    if target.query:
        assert sorted(target.query.split('&')) == sorted(encoded), 'unexpected query encoding'
    query = '&'.join(encoded)
    canonical = '\n'.join([method, target.path, query, fields, names, headers['x-amz-content-sha256']])
    message = '\n'.join(['AWS4-HMAC-SHA256', stamp, scope, digest(canonical.encode())])
    key = ('AWS4' + secret).encode()
    for part in scope.split('/'):
        key = hmac.digest(key, part.encode(), 'sha256')
    assert hmac.compare_digest(signature, hmac.new(key, message.encode(), 'sha256').hexdigest())
    assert len(dict(pairs)) == len(pairs), 'duplicate query parameter'
    return dict(pairs)


@dataclass(frozen=True)
class Case:
    method: str
    event: str
    count: int = 1
    retries: int = 0
    success: bool = True


def files(count):
    # Many equal lengths, distinct bytes and mtimes. A one-place shift in
    # either bodies or metadata must be visible even when all lengths agree.
    rng = random.Random(124)
    for n in range(count):
        name = f'data/{n:03}'
        size = 4096
        if n in range(1, 7):
            name += [' +%2F', '#?&=', '字', '~!.()', ' a  b ', '[]@,;'][n - 1]
            size = [0, 1, 255, 4095, 4097, 65537][n - 1]
        yield name, (rng.randbytes(size), 1700000000 + n)


def encoded(data):
    return base64.b64encode(data).decode()


class Service:
    def __init__(self, case, require_pipeline=False):
        self.case = case
        self.require_pipeline = require_pipeline
        self.files = dict(files(case.count))
        self.stored = {}
        self.trace = defaultdict(list)
        self.credentials = identity()
        if case.event != 'session':
            self.credentials = (*self.credentials[:2], None)
        self.issued = {}
        self.first_get_expiry = None
        self.errors = []
        self.overlap = set()
        self.closed_at_limit = False
        self.interrupt = asyncio.Event()

    def listing(self, prefix):
        body = '<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated>'
        if self.case.method == 'GET':
            for name, (data, _) in self.files.items():
                if name.startswith(prefix):
                    body += (f'<Contents><Key>{quote(name)}</Key><Size>{len(data)}</Size>'
                             f'<ETag>"{digest(data)}"</ETag>'
                             '<LastModified>2020-01-02T03:04:05Z</LastModified></Contents>')
        return (body + '</ListBucketResult>').encode()

    def request(self, method, url, headers, body):
        case = self.case
        target = urlsplit(url)
        assert headers['host'] == self.host
        if case.event == 'refresh' and url == '/credentials':
            # Planning can refresh credentials too. Keep issuing short-lived
            # identities until the first object GET, then let that one expire.
            access, secret, token = credentials = identity()
            lifetime = 2 if self.first_get_expiry is None else 3600
            expires = int(time.time()) + lifetime
            self.issued[token] = credentials, expires
            expiry = datetime.fromtimestamp(expires, timezone.utc)
            response = json.dumps(dict(AccessKeyId=access, SecretAccessKey=secret, Token=token,
                                       Expiration=expiry.strftime('%Y-%m-%dT%H:%M:%SZ')))
            return 200, {'Content-Type': 'application/json'}, response.encode(), ''
        credentials = self.credentials
        if case.event == 'refresh':
            assert headers.get('x-amz-security-token') in self.issued
            credentials, expires = self.issued[headers['x-amz-security-token']]
        query = check_signature(method, target, headers, credentials)
        base = f'/{BUCKET}/'
        assert target.path.startswith(base)
        name = unquote(target.path[len(base):])
        assert target.path == base + quote(name), target.path
        if 'list-type' in query:
            assert method == 'GET' and not name and query['list-type'] == '2'
            return 200, {}, self.listing(query.get('prefix', '')), ''
        if 'x-id' in query:
            assert query.pop('x-id') == {'GET': 'GetObject', 'PUT': 'PutObject'}[method]
        if case.event == 'version':
            assert query.pop('versionId') == VERSION
        assert not query
        if case.event == 'refresh' and method == 'GET':
            if self.first_get_expiry is None:
                self.first_get_expiry = expires
            else:
                assert self.first_get_expiry < time.time(), 'object GETs did not run serially'
                assert expires > time.time(), 'object GET used expired credentials'
        if case.event == 'headers':
            assert headers['x-amz-request-payer'] == 'requester'
            assert headers.get('x-amz-server-side-encryption') == ('AES256' if method == 'PUT' else None)
        assert headers['x-amz-content-sha256'] == ('UNSIGNED-PAYLOAD' if method == 'PUT' else digest(b''))
        if method == 'GET':
            assert headers.get('x-amz-checksum-mode') == ('ENABLED' if case.event != 'unchecked' else None)
        # Compare each object's requests in order across runs. Ignore volatile
        # signing inputs, SDK telemetry and scheduling across different keys.
        fields = {k: v for k, v in headers.items() if k not in OMIT_FROM_TRACE}
        if fields.get('connection', '').lower() == 'keep-alive':
            del fields['connection']  # Already the HTTP/1.1 default.
        history = self.trace[method, name]
        event = case.event if method == case.method and name == 'data/000' and not history else ''
        status, reply, data, action = self.answer(method, name, headers, body, event)
        # After an answer that was cut short, a client can ask for the whole object with or
        # without a range. Either way it gets the same contents.
        seen, whole = status, f'bytes=0-{len(data)-1}'
        if (history and history[-1][-1] == 'cut' and status == 206 and fields.get('range') == whole
                and reply['Content-Range'] == f'bytes 0-{len(data)-1}/{len(data)}'):
            del fields['range']
            seen = 200
        history.append((fields, digest(body), seen, reply.get('ETag'), digest(data), action))
        return status, reply, data, action

    def answer(self, method, name, headers, body, event):
        case = self.case
        if case.event == 'forbidden' and method == 'HEAD':
            return 403, {}, b'', ''
        if method == 'HEAD' and (case.method == 'PUT' or name not in self.files):
            return 404, {}, b'', ''
        data, mtime = self.files[name]
        reply = {'ETag': f'"{digest(data)}"'}
        if method == 'PUT':
            assert body == data and headers['content-length'] == str(len(data)), name
            assert headers['content-type'] == 'application/octet-stream'
            assert headers['x-amz-meta-syq-kind'] == 'file'
            assert headers['x-amz-meta-syq-mtime'] == str(mtime)
            assert headers.get('if-none-match') == ('*' if case.event == 'create' else None)
            needs_md5 = case.event == 'http' or (case.event == 'require-md5' and not event)
            md5 = encoded(hashlib.md5(data).digest()) if needs_md5 else None
            assert headers.get('content-md5') == md5
            if event == 'require-md5':
                return 400, {}, b'<Error><Code>InvalidRequest</Code></Error>', ''
            if event == 'bad-digest':
                return 400, {}, b'<Error><Code>BadDigest</Code></Error>', ''
            if name in self.stored and 'if-none-match' in headers:
                return 412, {}, b'<Error><Code>PreconditionFailed</Code></Error>', ''
            self.stored[name] = body
            return 200, reply, b'', event
        assert method in ('GET', 'HEAD') and not body
        # Storage time differs from the original file's modification time.
        reply.update({'Last-Modified': 'Thu, 02 Jan 2020 03:04:05 GMT',
                      'x-amz-meta-syq-format': '1', 'x-amz-meta-syq-kind': 'file',
                      'x-amz-meta-syq-mode': '420', 'x-amz-meta-syq-uid': '0',
                      'x-amz-meta-syq-gid': '0', 'x-amz-meta-syq-mtime': str(mtime),
                      'x-amz-meta-syq-mtime-nsec': '0'})
        if case.event == 'version':
            reply['x-amz-version-id'] = VERSION
        if event == 'busy':
            return 503, {}, b'<Error><Code>ServiceUnavailable</Code></Error>', 'close'
        if event == 'denied':
            return 403, {}, b'<Error><Code>AccessDenied</Code></Error>', ''
        if event == 'grew':
            data += b'longer now'
        if case.event == 'skew' and method == 'GET':
            reply['Date'] = formatdate(time.time() + 600, usegmt=True)
            signed = datetime.strptime(headers['x-amz-date'], '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
            if event == 'skew':
                assert abs(signed.timestamp() - time.time()) < 10
                return 403, reply, b'<Error><Code>RequestTimeTooSkewed</Code></Error>', ''
            assert abs(signed.timestamp() - time.time() - 600) < 10
        if case.event in ('checksum', 'wrong-sum'):
            reply['x-amz-checksum-sha256'] = encoded(hashlib.sha256(
                data if case.event == 'checksum' else b'other').digest())
        if 'range' in headers:
            assert headers['range'] == f'bytes=0-{len(data)-1}'
            reply['Content-Range'] = f'bytes 0-{len(data)-1}/{len(data)}'
            return 206, reply, data, event
        return 200, reply, data, event

    async def serve(self, reader, writer):
        pending = None
        try:
            for number in range(1, 101):
                head = pending or await reader.readuntil(b'\r\n\r\n')
                pending = None
                line, rest = head.split(b'\r\n', 1)
                method, url, version = line.decode('ascii').split()
                assert version == 'HTTP/1.1'
                parsed = http.client.parse_headers(io.BytesIO(rest))
                headers = {k.lower(): v for k, v in parsed.items()}
                assert len(headers) == len(parsed), 'duplicate header in a fixture request'
                assert 'transfer-encoding' not in headers
                body = await reader.readexactly(int(headers.get('content-length', 0)))
                before = self.first_get_expiry
                status, fields, data, event = self.request(method, url, headers, body)
                if before is None and self.first_get_expiry is not None:
                    # Only one data request is allowed at a time in this case.
                    await asyncio.sleep(self.first_get_expiry - time.time() + .05)
                if (self.case.count > 1 and self.case.event != 'limit'
                        and method == self.case.method and 'list-type=' not in url):
                    # In the pipeline check, hold the interrupted reply long
                    # enough for another object to queue even on a busy host.
                    # A timeout leaves any partial header in the stream buffer.
                    fault = event in ('lost', 'cut', 'cut-header', 'close')
                    wait = 1 if self.require_pipeline and fault else .003
                    try:
                        pending = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), wait)
                        next_method, next_url, _ = pending.split(b'\r\n', 1)[0].decode('ascii').split()
                        other = unquote(urlsplit(next_url).path)
                        if (next_method == method and other != unquote(urlsplit(url).path)
                                and other.startswith(f'/{BUCKET}/')
                                and other.removeprefix(f'/{BUCKET}/') in self.files):
                            self.overlap.add(event or 'ordinary')
                    except (TimeoutError, asyncio.IncompleteReadError):
                        # A client can finish sending before it finishes reading.
                        pass
                if event in ('create', 'lost'):
                    return  # The object was stored, but the client never got its reply.
                # HEAD and ListObjects can overlap even with one data slot.
                # Start the serial GETs with a fresh pool for the limit case.
                if self.case.event == 'limit' and (method == 'HEAD' or 'list-type=' in url):
                    event = 'close'
                if number == 100:
                    self.closed_at_limit = True
                    event = 'close'
                if event == 'close':
                    fields['Connection'] = 'close'
                # Such a reply is never complete.
                fields['Content-Length'] = str(300_000 if event == 'long' else len(data))
                header = f'HTTP/1.1 {status} {http.client.responses[status]}\r\n'
                header += ''.join(f'{k}: {v}\r\n' for k, v in fields.items()) + '\r\n'
                if event == 'information':
                    writer.write(b'HTTP/1.1 103 Early Hints\r\n\r\n')
                if event == 'cut-header':
                    writer.write(header[:len(header)//2].encode())
                    return
                writer.write(header.encode())
                if event == 'long':
                    return
                if method != 'HEAD':
                    if event in ('cut', 'interrupt'):
                        writer.write(data[:len(data)//2])
                        await writer.drain()
                        if event == 'interrupt':
                            self.interrupt.set()
                            await reader.read()
                        return
                    writer.write(data)
                await writer.drain()
                if event == 'close':
                    # A full close with unread requests can reset TCP and lose
                    # the final reply. Discard queued requests after sending FIN.
                    if writer.can_write_eof():
                        writer.write_eof()
                        try:
                            await asyncio.wait_for(reader.read(), 1)
                        except TimeoutError:
                            pass
                    return
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as error:
            self.errors.append(error)
            self.interrupt.set()
        finally:
            writer.close()


async def start(service, root, lanes):
    """Listen for `service`. Returns the server and what syq needs to use it."""
    server = await asyncio.start_server(service.serve, '127.0.0.1', 0)
    service.host = f'127.0.0.1:{server.sockets[0].getsockname()[1]}'
    endpoint = 'http://' + service.host
    env = dict(HOME=str(root), AWS_REGION=REGION, AWS_EC2_METADATA_DISABLED='true',
               SYQ_NO_UPDATE_CHECK='1', AWS_ENDPOINT_URL_S3=endpoint)
    if lanes:
        env['SYQ_S3_LANES'] = lanes
    return server, endpoint, env


async def run(binary, case, root, require_pipeline=False, lanes=None):
    service = Service(case, require_pipeline)
    server, endpoint, env = await start(service, root, lanes)
    if case.event == 'refresh':
        env['AWS_CONTAINER_CREDENTIALS_FULL_URI'] = endpoint + '/credentials'
    else:
        access, secret, token = service.credentials
        env.update(AWS_ACCESS_KEY_ID=access, AWS_SECRET_ACCESS_KEY=secret)
        if token:
            env['AWS_SESSION_TOKEN'] = token
    if case.event != 'http':
        env['SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS'] = '1'
    if case.event == 'unchecked':
        env['AWS_RESPONSE_CHECKSUM_VALIDATION'] = 'when_required'
    parallel = 1 if case.event in ('limit', 'refresh') else 8
    args = [binary, 'cp', '--no-progress', '--results-fd=1', f'--s3-retries={case.retries}',
            f'--performance-tuning=s3-requests={parallel}']
    remote = f's3://{BUCKET}'
    if case.event == 'headers':
        args += ['--s3-header', 'x-amz-request-payer: requester',
                 '--s3-write-header', 'x-amz-server-side-encryption: AES256']
    if case.method == 'PUT':
        source = root / 'source'
        source.mkdir()
        for name, (data, modified) in service.files.items():
            path = source / Path(name).name
            path.write_bytes(data)
            os.utime(path, (modified, modified))
        args += ['--s3-directory-markers=none']
        if case.event == 'create':
            args += [source / '000', '--to', remote, '--as-new', 'data/000']
        else:
            args += ['--srcs-in', source, '--to', remote, '--into', 'data']
    else:
        args += ['--from', remote]
        if case.event in ('version', 'forbidden'):
            if case.event == 'version':
                args += ['--s3-version-id', VERSION]
            args += ['data/000', '--as', root / 'data/000']
        else:
            args += ['--srcs-in', 'data', '--into', root / 'data']
    async with server:
        child = await asyncio.create_subprocess_exec(*args, env=env, stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.PIPE)
        try:
            if case.event == 'interrupt':
                await asyncio.wait_for(service.interrupt.wait(), 10)
                if service.errors:
                    raise service.errors[0]
                # Background jobs can inherit SIG_IGN, which syq preserves.
                ignored = signal.getsignal(signal.SIGINT) is signal.SIG_IGN
                child.send_signal(signal.SIGTERM if ignored else signal.SIGINT)
            stdout, _ = await asyncio.wait_for(child.communicate(), 30)
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
    if service.errors:
        raise service.errors[0]
    # Never echo raw stderr or requests from either client.
    events = [json.loads(line) for line in stdout.splitlines()]
    errors = [(r.get('class'), r.get('os_kind')) for r in events if r['type'] == 'error']
    assert (child.returncode == 0) == case.success, (case, child.returncode, errors)
    result = events[-1]
    assert result['type'] == 'result' and (result['status'] == 'success') == case.success
    assert result['exit_code'] == child.returncode
    assert result['files_transferred'] == (case.count if case.success else 0)
    expected = {name: data for name, (data, _) in service.files.items()}
    outcomes = [r for r in events if r['type'] == 'operation_result' and r['kind'] == 'file']
    # Match observable results even if both copies returned an error.
    service.result = (result['status'], child.returncode, result['errors'], errors,
                      {r['dst']['value']: (r['disposition'], r.get('class'), r.get('retryable'),
                                           r.get('os_kind'), r.get('bytes')) for r in outcomes})
    copied = [r['dst']['value'] for r in outcomes if r['disposition'] == 'succeeded']
    assert sorted(copied) == (sorted(expected) if case.success else []), copied
    if case.event in ('create', 'denied'):
        assert len(outcomes) == 1 and outcomes[0]['disposition'] == 'failed'
        assert outcomes[0]['class'] == ('conflict' if case.event == 'create' else 'io')
        assert outcomes[0]['retryable'] == 'no'
    if case.method == 'PUT':
        assert service.stored == expected
    else:
        found = {str(p.relative_to(root)): p.read_bytes() for p in root.glob('data/*')}
        assert found == (expected if case.success else {}), sorted(found)
        for name in found:
            assert (root / name).stat().st_mtime_ns == service.files[name][1] * 10**9, name
    if case.event == 'limit':
        # A client that rotates connections sooner is also correct. The
        # separate 'close' case forces retirement regardless of pool size.
        print('Connection reached 100 replies', service.closed_at_limit, flush=True)
    if case.event == 'refresh':
        assert service.first_get_expiry is not None and service.first_get_expiry < time.time()
    attempts = 2 if case.event in ('create', 'require-md5', 'skew') else 1
    if case.event in ('busy', 'cut', 'cut-header', 'lost', 'long', 'bad-digest'):
        attempts += case.retries
    if case.event == 'forbidden':
        assert ('GET', 'data/000') not in service.trace
        assert ('HEAD', 'data/000') in service.trace
        return service
    assert len(service.trace[case.method, 'data/000']) == attempts, (case, service.trace.keys())
    return service


class TreeService(Service):
    """Takes what is uploaded, and knows nothing else."""
    def __init__(self):
        super().__init__(Case('PUT', 'batch'))
        self.files = {}
        self.writes = defaultdict(int)

    def answer(self, method, name, headers, body, event):
        if method == 'HEAD':
            return 404, {}, b'', ''
        assert method == 'PUT'
        self.writes[name] += 1
        self.stored[name] = headers['x-amz-meta-syq-kind'], body
        return 200, {'ETag': f'"{digest(body)}"'}, b'', ''


async def check_trees(binary):
    """An upload can begin while its source is still being read, unless something
    else such as --results-fd needs the whole plan. What it stores must not show that."""
    with tempfile.TemporaryDirectory() as work:
        source, expected = Path(work) / 'source', {}
        for d in range(150):
            (source / 'empty' / f'{d:03}').mkdir(parents=True)
            directory = source / f'{d:03}'
            directory.mkdir()
            expected |= {f'data/{d:03}/': ('dir', b''), f'data/empty/{d:03}/': ('dir', b'')}
            for f in range(8):
                (directory / f'{f}').write_text(f'{d}/{f}')
                expected[f'data/{d:03}/{f}'] = 'file', f'{d}/{f}'.encode()
            (directory / 'link').symlink_to('0')
            expected[f'data/{d:03}/link'] = 'symlink', b'0'
        expected['data/empty/'] = 'dir', b''
        for markers, lanes in [('empty', '1'), ('all', '1'), ('none', 'all:2')]:
            service = TreeService()
            server, _, env = await start(service, Path(work), lanes)
            env.update(AWS_ACCESS_KEY_ID=service.credentials[0], AWS_SECRET_ACCESS_KEY=service.credentials[1],
                       SYQ_TEST_S3_SEND_EARLY='1', SYQ_S3_DIAGNOSTICS='1')
            async with server:
                child = await asyncio.create_subprocess_exec(
                    binary, 'cp', '-q', f'--s3-directory-markers={markers}', '--srcs-in', source,
                    '--to', f's3://{BUCKET}', '--into', 'data', env=env,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
                _, stderr = await asyncio.wait_for(child.communicate(), 40)
            if service.errors:
                raise service.errors[0]
            wanted = {k: v for k, v in expected.items() if not k.endswith('/') or markers == 'all'
                      or markers == 'empty' and k.startswith('data/empty/') and k != 'data/empty/'}
            differ = {k for k in service.stored.keys() | wanted.keys() if service.stored.get(k) != wanted.get(k)}
            print(f'Tree with {markers} markers over {lanes}: {len(service.stored)} objects', flush=True)
            assert child.returncode == 0 and not differ, (markers, lanes, child.returncode, len(differ), sorted(differ)[:5])
            assert max(service.writes.values()) == 1, 'an object was sent twice'
            # The plan has what was not sent before. Which directories are empty shows only then.
            report = next(line for line in stderr.splitlines() if b'S3_DIAGNOSTICS ' in line)
            events = json.loads(report.split(b'S3_DIAGNOSTICS ')[1])['events']
            planned = next(event['bytes'] for event in events if event.get('phase') == 'source_plan')
            early = len(service.stored) - planned
            assert (early > 1000) == (markers != 'empty'), (markers, planned, len(service.stored))


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('candidate', type=Path, nargs='?')
    parser.add_argument('--require-pipeline', action='store_true')
    args = parser.parse_args()
    if args.candidate:
        runs = [(args.binary, None), (args.candidate, os.environ.get('SYQ_S3_LANES'))]
    else:
        runs = [(args.binary, lanes) for lanes in (None, 'all', 'all:1')]
        args.require_pipeline = True
    pipelined = defaultdict(set)
    for case in [
        Case('PUT', 'batch', 32), Case('GET', 'batch', 32),
        Case('GET', 'limit', 220), Case('GET', 'close', 16),
        Case('GET', 'information', 16),
        Case('GET', 'session', 8), Case('GET', 'refresh', 3), Case('PUT', 'session', 8),
        Case('PUT', 'http'), Case('PUT', 'headers'), Case('PUT', 'require-md5'),
        Case('PUT', 'bad-digest', retries=1), Case('PUT', 'lost', 16, retries=1),
        Case('PUT', 'lost', success=False), Case('PUT', 'long', retries=1),
        Case('PUT', 'long', success=False), Case('PUT', 'create', retries=1, success=False),
        Case('GET', 'forbidden', success=False), Case('GET', 'grew', success=False),
        Case('GET', 'version'), Case('GET', 'unchecked'), Case('GET', 'checksum'),
        Case('GET', 'wrong-sum', success=False), Case('GET', 'skew', retries=1),
        Case('GET', 'busy', 16, retries=1), Case('GET', 'busy', success=False),
        Case('GET', 'denied', retries=1, success=False), Case('GET', 'cut', 16, retries=1),
        Case('GET', 'cut-header', 16, retries=1), Case('GET', 'cut', success=False),
        Case('GET', 'interrupt', success=False),
    ]:
        print(case, flush=True)
        reference = None
        for i, (binary, lanes) in enumerate(runs):
            require = args.require_pipeline and i == len(runs) - 1
            for _ in range(5):
                with tempfile.TemporaryDirectory() as work:
                    copy = run(binary.resolve(strict=True), case, Path(work), require, lanes)
                    service = await asyncio.wait_for(copy, 45)
                if reference is not None:
                    assert service.result == reference.result, (case, 'copy result differs')
                    for key in service.trace.keys() | reference.trace.keys():
                        assert service.trace.get(key) == reference.trace.get(key), (case, key, 'exchange differs')
                # The object that something happens to can be the last one on its connection.
                short = case.count > 1 and case.event in ('lost', 'cut', 'cut-header')
                if not (require and short) or case.event in service.overlap:
                    break
            reference = service
        if service.overlap:
            pipelined[case.method].update(service.overlap)
    if not args.candidate:
        await check_trees(args.binary.resolve(strict=True))
    print('Observed pipelining', dict(pipelined))
    if args.require_pipeline:
        assert 'lost' in pipelined['PUT'], 'no queued PUT at the lost reply'
        assert {'cut', 'cut-header'} & pipelined['GET'], 'no queued GET at a short reply'


if __name__ == '__main__':
    asyncio.run(main())
