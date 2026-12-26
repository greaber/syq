#!/usr/bin/env python3
"""Opt-in S3 interoperability checks against a disposable unique key prefix.

Uses only Python's standard library. Administrative requests are signed here
independently of syq, so the checks do not validate a writer against itself.
Credentials come from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY; the caller
selects an existing bucket with SYQ_TEST_BUCKET. Never changes bucket policy.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import signal
import selectors
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

ENDPOINT = os.environ['AWS_ENDPOINT_URL_S3'].rstrip('/')
BUCKET = os.environ['SYQ_TEST_BUCKET']
REGION = os.environ.get('AWS_REGION', 'us-east-1')
PREFIX = 'syq-tests/' + uuid.uuid4().hex
SYQ = str(Path(sys.argv[1]).resolve())
HEADERS = json.loads(os.environ.get('SYQ_TEST_HEADERS', '{}'))
OWNED_UPLOADS = set()

_LOCAL = threading.local()
_SSL_LOCK = threading.Lock()
_SSL_CONTEXT = None
_WRITE_IDLE_LIMIT = 5.0
_STALE_CONNECTION_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    ssl.SSLEOFError,
)


def _ssl_context():
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def _uses_proxy(parsed):
    proxies = urllib.request.getproxies()
    if parsed.scheme not in proxies:
        return False
    host = parsed.netloc.rsplit('@', 1)[-1]
    return not (host and urllib.request.proxy_bypass(host))


class _ConnectionSlot:
    def __init__(self, key, conn):
        self.key = key
        self.conn = conn
        self.last_used = 0.0

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            finally:
                self.conn = None

    def __del__(self):
        self.close()


def _connection(parsed, timeout, *, safe_read=True):
    key = (parsed.scheme, parsed.hostname, parsed.port)
    slot = getattr(_LOCAL, 'slot', None)
    if slot is not None and slot.key == key and slot.conn is not None:
        # Proactively open a fresh socket before writes if the pooled socket
        # has been idle long enough that a server or middlebox may have closed
        # it, since writes are never automatically replayed after a lost reply.
        if safe_read or (time.monotonic() - slot.last_used) <= _WRITE_IDLE_LIMIT:
            slot.conn.timeout = timeout
            if slot.conn.sock is not None:
                slot.conn.sock.settimeout(timeout)
            return slot, True
    if slot is not None:
        slot.close()
        _LOCAL.slot = None
    if parsed.scheme == 'https':
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=timeout,
                                           context=_ssl_context())
    elif parsed.scheme == 'http':
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
    else:
        raise ValueError(f'unsupported S3 endpoint scheme: {parsed.scheme}')
    slot = _ConnectionSlot(key, conn)
    _LOCAL.slot = slot
    return slot, False


def request(method, key='', data=b'', query=None, headers=None, *, timeout=60):
    raw_query = query or {}
    path = '/' + urllib.parse.quote(BUCKET, safe='') + '/' + urllib.parse.quote(key, safe='/~')
    encoded_query = urllib.parse.urlencode(sorted(raw_query.items()), quote_via=urllib.parse.quote)
    parsed = urllib.parse.urlsplit(ENDPOINT)
    now = datetime.datetime.now(datetime.timezone.utc)
    date = now.strftime('%Y%m%d')
    stamp = now.strftime('%Y%m%dT%H%M%SZ')
    digest = hashlib.sha256(data).hexdigest()
    hdr = {'host': parsed.netloc, 'x-amz-date': stamp, 'x-amz-content-sha256': digest}
    hdr.update({k.lower(): v for k, v in HEADERS.items()})
    hdr.update({k.lower(): v for k, v in (headers or {}).items()})
    if os.environ.get('AWS_SESSION_TOKEN'):
        hdr['x-amz-security-token'] = os.environ['AWS_SESSION_TOKEN']
    names = ';'.join(sorted(hdr))
    canonical = '\n'.join([method, path, encoded_query, ''.join(k + ':' + ' '.join(hdr[k].split()) + '\n' for k in sorted(hdr)), names, digest])
    scope = date + '/' + REGION + '/s3/aws4_request'
    signed = '\n'.join(['AWS4-HMAC-SHA256', stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    secret = ('AWS4' + os.environ['AWS_SECRET_ACCESS_KEY']).encode()
    for item in [date, REGION, 's3', 'aws4_request']:
        secret = hmac.new(secret, item.encode(), hashlib.sha256).digest()
    signature = hmac.new(secret, signed.encode(), hashlib.sha256).hexdigest()
    hdr['authorization'] = f'AWS4-HMAC-SHA256 Credential={os.environ["AWS_ACCESS_KEY_ID"]}/{scope}, SignedHeaders={names}, Signature={signature}'
    base_path = parsed.path.rstrip('/')
    target = base_path + path + ('?' + encoded_query if encoded_query else '')
    url = ENDPOINT + path + ('?' + encoded_query if encoded_query else '')
    body = data if method in ('PUT', 'POST') else None
    if _uses_proxy(parsed):
        req = urllib.request.Request(url, method=method, headers=hdr, data=body)
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return dict(response.headers.items()), response.read()
    # Only replay safe reads on a stale pooled socket; never replay writes
    # (PUT/DELETE/POST), which could create duplicate versions or delete markers.
    safe_read = method in ('GET', 'HEAD')
    for _ in range(2):
        slot, reused = _connection(parsed, timeout, safe_read=safe_read)
        try:
            slot.conn.request(method, target, body=body, headers=hdr)
            response = slot.conn.getresponse()
        except _STALE_CONNECTION_ERRORS:
            slot.close()
            _LOCAL.slot = None
            if reused and safe_read:
                continue
            raise
        except BaseException:
            slot.close()
            _LOCAL.slot = None
            raise
        try:
            payload = response.read()
        except BaseException:
            slot.close()
            _LOCAL.slot = None
            raise
        if response.will_close:
            slot.close()
            _LOCAL.slot = None
        else:
            slot.last_used = time.monotonic()
        if response.status < 200 or response.status >= 300:
            raise urllib.error.HTTPError(url, response.status, response.reason, response.headers,
                                         io.BytesIO(payload))
        return dict(response.headers.items()), payload


def create_fixture_bucket(timeout, check_cancelled=None):
    """Wait for a freshly started local server, including its bucket API."""
    deadline = time.monotonic() + timeout
    last = 'not checked'
    while True:
        if check_cancelled is not None:
            check_cancelled()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f'Storage fixture readiness timed out after {timeout}s: {last}')
        try:
            with urllib.request.urlopen(ENDPOINT + '/minio/health/ready', timeout=min(1, remaining)) as response:
                ready = response.status == 200
                last = f'health HTTP {response.status}'
        except OSError as error:
            ready = False
            last = str(error)
        if ready:
            # Silo can report healthy before it accepts bucket creation.
            # Only retry a definite 503 here, never a lost write response.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                continue
            try:
                request('PUT', timeout=remaining)
                return
            except urllib.error.HTTPError as error:
                if error.code != 503:
                    raise
                error.close()
                last = 'create bucket HTTP 503'
        print(f'Waiting for storage fixture: {last}', flush=True)
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def listing(prefix=PREFIX + '/', uploads=False):
    query = {'prefix': prefix, 'uploads': ''} if uploads else {'prefix': prefix, 'list-type': '2'}
    result = []
    while True:
        _, data = request('GET', query=query)
        tree = ET.fromstring(data)
        for node in tree.iter():
            node.tag = node.tag.rsplit('}', 1)[-1]
        for node in tree.findall('Upload' if uploads else 'Contents'):
            result.append((node.findtext('Key'), node.findtext('UploadId')) if uploads else node.findtext('Key'))
        if tree.findtext('IsTruncated') != 'true':
            return result
        if uploads:
            query['key-marker'] = tree.findtext('NextKeyMarker')
            query['upload-id-marker'] = tree.findtext('NextUploadIdMarker')
        else:
            query['continuation-token'] = tree.findtext('NextContinuationToken')


def _xml_safe(key):
    """Characters XML 1.0 preserves literally without CR normalization."""
    return all(ch in '\t\n' or (0x20 <= ord(ch) <= 0xD7FF) or (0xE000 <= ord(ch) <= 0xFFFD)
               or (0x10000 <= ord(ch) <= 0x10FFFF) for ch in key)


def clean():
    for key, upload in OWNED_UPLOADS:
        assert key.startswith(PREFIX + '/')
        try: request('DELETE', key, query={'uploadId': upload})
        except urllib.error.HTTPError as error:
            if error.code != 404: raise
    for key, upload in listing(uploads=True):
        assert key.startswith(PREFIX + '/')
        request('DELETE', key, query={'uploadId': upload})
    keys = listing()
    print(f'Removing {len(keys)} owned objects', flush=True)
    for key in keys:
        assert key.startswith(PREFIX + '/')
    batchable = [key for key in keys if _xml_safe(key)]
    singles = [key for key in keys if not _xml_safe(key)]

    def remove_batch(batch):
        submitted = set(batch)
        data = ('<Delete><Quiet>true</Quiet>'
                + ''.join(f'<Object><Key>{escape(k)}</Key></Object>' for k in batch)
                + '</Delete>').encode()
        md5 = base64.b64encode(hashlib.md5(data).digest()).decode()
        try:
            _, body = request('POST', data=data, query={'delete': ''}, headers={'Content-MD5': md5})
        except urllib.error.HTTPError as error:
            if error.code == 501:
                error.close()
                return list(batch)
            raise
        tree = ET.fromstring(body)
        failed = []
        for node in tree:
            if node.tag.rsplit('}', 1)[-1] == 'Error':
                key = None
                for child in node:
                    if child.tag.rsplit('}', 1)[-1] == 'Key':
                        key = child.text
                if not key or key not in submitted or not key.startswith(PREFIX + '/'):
                    raise AssertionError(f'DeleteObjects reported unexpected error key: {key!r}')
                failed.append(key)
        return failed

    if batchable:
        batches = [batchable[i:i + 1000] for i in range(0, len(batchable), 1000)]
        with ThreadPoolExecutor(max_workers=min(8, len(batches))) as workers:
            for failed in workers.map(remove_batch, batches):
                singles.extend(failed)
    if singles:
        def remove_single(key):
            assert key.startswith(PREFIX + '/')
            request('DELETE', key)
        with ThreadPoolExecutor(max_workers=min(16, len(singles))) as workers:
            list(workers.map(remove_single, singles))
    assert not listing(), 'owned test objects remain'
    assert not listing(uploads=True), 'owned multipart uploads remain'


def header_args():
    """The --s3-header options for the headers the provider requires."""
    return [arg for name, value in HEADERS.items() for arg in ('--s3-header', name + ': ' + value)]


def run(args, *, ok=True, env=None, capture=False):
    command = [SYQ, 'cp', '--no-progress', '--performance-tuning=s3-part-size=5M,s3-parts-per-object=3','--s3-retries=1',
               *header_args()]
    completed = subprocess.run(command + list(map(str, args)), env=env, text=True, capture_output=capture, timeout=180)
    assert (completed.returncode == 0) == ok, (args, completed.returncode, completed.stderr if capture else '')
    return completed


def assert_comparison(path, *, changed, unchanged):
    records = [json.loads(line) for line in path.read_text().splitlines()]
    terminal = records[-1]
    assert terminal['type'] == 'result' and terminal['status'] == 'success', records
    assert terminal['dry_run'] and terminal['errors'] == 0, terminal
    assert terminal['files_transferred'] == changed, terminal
    assert terminal['files_unchanged'] == unchanged, terminal
    assert terminal['symlinks_created'] == terminal['specials_created'] == 0, terminal
    changes = [r for r in records if r['type'] == 'trace' and r['action'] == 'transfer_file' and 'bytes' in r]
    assert len(changes) == changed, records
    return changes


def interrupted(args, threshold=5*1024*1024):
    reader, writer = os.pipe()
    command=[SYQ,'cp','--no-progress','--results-fd',str(writer),'--performance-tuning=s3-part-size=5M,s3-parts-per-object=1','--s3-retries=1','--resource-limits=bandwidth=1MiB']
    for name,value in HEADERS.items(): command+=['--s3-header',name+': '+value]
    process=subprocess.Popen(command+list(map(str,args)),stdout=subprocess.DEVNULL,stderr=None,pass_fds=(writer,),start_new_session=True)
    os.close(writer)
    deadline=time.monotonic()+60
    observed=0
    selector=selectors.DefaultSelector();selector.register(reader,selectors.EVENT_READ)
    pending=b''
    try:
        while observed<threshold and time.monotonic()<deadline:
            for _,_ in selector.select(timeout=1):
                block=os.read(reader,65536)
                if not block: raise AssertionError('copy exited before interruption point')
                pending+=block
                while b'\n' in pending:
                    line,pending=pending.split(b'\n',1)
                    try: event=json.loads(line)
                    except ValueError: raise AssertionError(f'invalid results record: {line!r}')
                    if event['type'] == 'progress':
                        observed=max(observed,event['bytes_done'])
            if process.poll() is not None: raise AssertionError('copy exited before interruption point')
        assert observed>=threshold, f'interruption deadline expired; last progress {observed}'
        os.killpg(process.pid,signal.SIGINT)
        process.wait(timeout=15)
        assert process.returncode!=0
    finally:
        selector.close()
        if process.poll() is None:
            os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=15)
        os.close(reader)
        try: os.killpg(process.pid,0)
        except ProcessLookupError: pass
        else: raise AssertionError('copy process group survived interruption')
    return observed


def check():
    with tempfile.TemporaryDirectory(prefix='syq-s3-check-') as temp:
        root = Path(temp).resolve()
        os.environ['XDG_CACHE_HOME'] = str(root / 'cache')
        src = root / 'source'
        src.mkdir()
        (src / 'empty').mkdir()
        (src / 'script').write_bytes(b'#!/bin/sh\nprintf hello\n')
        (src / 'script').chmod(0o751)
        (src / 'link').symlink_to('script')
        (src / 'zero').write_bytes(b'')
        (src / 'space + & %.txt').write_bytes(b'encoded key')
        (src / 'large').write_bytes(os.urandom(13 * 1024 * 1024))
        os.utime(src / 'script', ns=(1_600_000_001_123456789, 1_600_000_001_123456789))
        remote = 's3://' + BUCKET
        placement = PREFIX + '/roundtrip'
        run([src, '--to', remote, '--into', placement, '--copy-metadata=permissions'])
        dst = root / 'download'
        run(['--from', remote, placement + '/source', '--into', dst, '--copy-metadata=permissions'])
        restored = dst / 'source'
        for path in src.iterdir():
            actual = restored / path.name
            if path.is_symlink():
                assert actual.is_symlink() and os.readlink(actual) == os.readlink(path)
            elif path.is_dir():
                assert actual.is_dir()
            else:
                assert actual.read_bytes() == path.read_bytes(), path.name
                assert actual.stat().st_mode & 0o7777 == path.stat().st_mode & 0o7777
                assert actual.stat().st_mtime_ns == path.stat().st_mtime_ns
        run(['--from', remote, placement + '/source', '--into', dst, '--dry-run', '--compare=hash', '--results', root / 'matching.ndjson'])
        assert_comparison(root / 'matching.ndjson', changed=0, unchanged=4)
        owned = root / 'owned'
        owned.mkdir()
        run(['--from', remote, placement + '/source', '--as', owned, '--copy-metadata=ownership'])
        assert owned.stat().st_uid == src.stat().st_uid
        assert owned.stat().st_gid == src.stat().st_gid

        # The independent reader sees ordinary object bytes and metadata.
        hdr, body = request('GET', placement + '/source/script')
        assert body == (src / 'script').read_bytes()
        fields = {k.lower(): v for k, v in hdr.items()}
        assert fields['x-amz-meta-syq-format'] == '1'
        whole = fields['x-amz-meta-syq-blake3']
        assert len(whole) == 64 and int(whole, 16) >= 0, whole
        # Existing outputs remain intact on a dry run and no recovery data is created.
        (restored / 'script').write_bytes(b'local edits')
        run(['--from', remote, placement + '/source/script', '--as', restored / 'script', '--if-exists=update', '--dry-run'])
        assert (restored / 'script').read_bytes() == b'local edits'
        run(['--from', remote, placement + '/source/script', '--as', restored / 'script', '--if-exists=keep'])
        assert (restored / 'script').read_bytes() == b'local edits'
        run(['--from', remote, placement + '/source/script', '--as', restored / 'script', '--if-exists=update', '--dry-run', '--compare=hash', '--results', root / 'different.ndjson'])
        changes = assert_comparison(root / 'different.ndjson', changed=1, unchanged=0)
        assert changes[0]['dst']['value'] == 'script', changes
        assert (restored / 'script').read_bytes() == b'local edits'
        run(['--from', remote, placement + '/source/script', '--as-new', restored / 'script'], ok=False)
        run(['--from', remote, placement + '/source/script', '--as', root / 'absent', '--only-existing'])
        assert not (root / 'absent').exists()
        # A foreign writer's object, without syq metadata, is readable and verifiable.
        foreign = PREFIX + '/foreign'
        request('PUT', foreign, b'foreign contents')
        run(['--from', remote, foreign, '--as', root / 'foreign'])
        assert (root / 'foreign').read_bytes() == b'foreign contents'
        run(['--from', remote, foreign, '--as', root / 'foreign', '--compare=hash'])
        # Future metadata versions cannot be silently reinterpreted.
        request('PUT', PREFIX + '/future', b'x', headers={'x-amz-meta-syq-format': '999'})
        run(['--from', remote, PREFIX + '/future', '--as', root / 'future'], ok=False)
        assert not (root / 'future').exists()
        # Destination ancestors are never followed through symlinks.
        outside = root / 'outside'
        outside.mkdir()
        guarded = root / 'guarded'
        guarded.mkdir()
        (guarded / 'source').symlink_to(outside, target_is_directory=True)
        run(['--from', remote, placement + '/source', '--into', guarded], ok=False)
        assert not list(outside.iterdir())
        # Only explicitly selected mappings are copied, including empty directories.
        mapping = root / 'mapping.jsonl'
        script_md5 = hashlib.md5((src / 'script').read_bytes()).hexdigest()
        entries = [{'src': {'encoding': 'utf-8', 'value': 'script'}, 'dst': {'encoding': 'utf-8', 'value': 'renamed'}, 'kind': 'file', 'expected_hash': {'algorithm': 'md5', 'value': script_md5}}]
        mapping.write_text(''.join(json.dumps(e) + '\n' for e in entries))
        run(['-C', src, '--mapping', mapping, '--to', remote, '--into', PREFIX + '/mapping'])
        subprocess.run([SYQ, 'diff', '-C', src, '--mapping', mapping, '--to',
                        remote + '/' + PREFIX + '/mapping', '--compare', 'sha256,rehash',
                        *header_args()], check=True, timeout=60)
        _, body = request('GET', PREFIX + '/mapping/renamed')
        assert body == (src / 'script').read_bytes()
        entry = {'src': {'encoding': 'utf-8', 'value': PREFIX + '/mapping/renamed'},
                 'dst': {'encoding': 'utf-8', 'value': 'expected'}, 'kind': 'file',
                 'expected_hash': {'algorithm': 'md5', 'value': script_md5}}
        mapping.write_text(json.dumps(entry) + '\n')
        run(['--from', remote, '--mapping', mapping, '--into', root,
             '--integrity-checking=transfer=blake3'])
        assert (root / 'expected').read_bytes() == body
        (root / 'expected').write_bytes(b'keep on mismatch')
        entry['expected_hash']['value'] = '0' * 32
        mapping.write_text(json.dumps(entry) + '\n')
        run(['--from', remote, '--mapping', mapping, '--into', root, '--if-exists=update'], ok=False)
        assert (root / 'expected').read_bytes() == b'keep on mismatch'
        # Directory entries in a mapping are explicit, not recursive selectors.
        manifest = root / 'tree-map.jsonl'
        manifest.write_text('\n'.join(json.dumps(entry) for entry in [
            {'src': {'encoding':'utf-8','value':placement+'/source'}, 'dst':{'encoding':'utf-8','value':'renamed'}, 'kind':'dir'},
            {'src': {'encoding':'utf-8','value':placement+'/source/script'}, 'dst':{'encoding':'utf-8','value':'renamed/program'}, 'kind':'file'},
        ]) + '\n')
        mapped_tree = root / 'mapped-tree'
        run(['--from', remote, '--mapping', manifest, '--into', mapped_tree])
        assert sorted(p.name for p in (mapped_tree / 'renamed').iterdir()) == ['program']
        assert (mapped_tree / 'renamed/program').read_bytes() == (src / 'script').read_bytes()

        # Generated mappings retain source identity while destinations change.
        generated = subprocess.run([SYQ, 'map', '--from', remote, '--srcs-in',
                                    placement + '/source'], capture_output=True, check=True)
        records = [json.loads(line) for line in generated.stdout.splitlines()]
        assert records and all(set(entry) == {'src', 'dst'} for entry in records)
        for entry in records:
            entry['dst']['value'] = 'renamed/' + entry['dst']['value']
        manifest.write_text(''.join(json.dumps(entry) + '\n' for entry in records))
        generated_tree = root / 'generated-map'
        run(['--from', remote, '-C', placement + '/source', '--mapping', manifest,
             '--into', generated_tree])
        assert (generated_tree / 'renamed/script').read_bytes() == (src / 'script').read_bytes()
        subprocess.run([SYQ, 'diff', '--from', remote + '/' + placement + '/source',
                        '--mapping-fd', '0', '--into', generated_tree, '--compare', 'hash',
                        *header_args()], input=manifest.read_bytes(), check=True, timeout=180)
        times = subprocess.run([SYQ, 'map', '--from', remote, '--src',
                                placement + '/source/script', '--include',
                                'mtime,s3_last_modified'], capture_output=True, check=True)
        observed = json.loads(times.stdout)
        assert observed['mtime'] == int((src / 'script').stat().st_mtime)
        assert isinstance(observed['s3_last_modified'], int)

        # An unchanged object keeps metadata only the destination has. Here
        # the destination listing is one key, whose name needs URL encoding.
        kept = root / 'kept'
        kept.mkdir()
        name = 'a\ufffeb'
        (kept / name).write_bytes(b'kept')
        key = PREFIX + '/kept/' + name
        try:
            run(['--srcs-in', kept, '--to', remote, '--into', PREFIX + '/kept'])
            headers, _ = request('HEAD', key)
            headers = {k.lower(): v for k, v in headers.items()}
            replaced = {k: v for k, v in headers.items() if k.startswith('x-amz-meta-')}
            replaced['x-amz-meta-application'] = 'keep'
            replaced['content-type'] = headers.get('content-type', 'application/octet-stream')
            replaced['x-amz-copy-source'] = '/' + urllib.parse.quote(BUCKET + '/' + key)
            replaced['x-amz-metadata-directive'] = 'REPLACE'
            request('PUT', key, headers=replaced)
            (kept / 'new').write_bytes(b'new')
            run(['--srcs-in', kept, '--to', remote, '--into', PREFIX + '/kept'])
            headers, _ = request('HEAD', key)
            headers = {k.lower(): v for k, v in headers.items()}
            assert headers.get('x-amz-meta-application') == 'keep', headers
        finally:
            # `clean` lists without URL encoding, which would alter this name.
            for stale in (key, PREFIX + '/kept/new'):
                request('DELETE', stale)

        # Retrying a partial multipart upload/download must reuse completed work.
        upload_key=PREFIX+'/resume-upload'
        interrupted([src/'large','--to',remote,'--as',upload_key])
        records=[json.loads(path.read_text()) for path in (root/'cache/syq/s3').glob('*.json')]
        uploads=[record for record in records if 'upload_id' in record]
        assert len(uploads)==1, 'interrupted upload lost its recovery handle'
        upload_id=uploads[0]['upload_id']
        OWNED_UPLOADS.add((upload_key,upload_id))
        _, parts=request('GET', upload_key, query={'uploadId': upload_id})
        assert b'<Part>' in parts, 'interrupted upload has no completed parts'
        result_file=root/'upload-result.jsonl'
        run([src/'large','--to',remote,'--as',upload_key,'--results',result_file])
        terminal=json.loads(result_file.read_text().splitlines()[-1])
        assert terminal['bytes_transferred'] < (src/'large').stat().st_size, terminal
        _, body=request('GET',upload_key)
        assert body==(src/'large').read_bytes()
        download_path=root/'resume-download'
        interrupted(['--from',remote,upload_key,'--as',download_path])
        assert not download_path.exists(), 'partial download became visible at final name'
        result_file=root/'download-result.jsonl'
        run(['--from',remote,upload_key,'--as',download_path,'--results',result_file])
        terminal=json.loads(result_file.read_text().splitlines()[-1])
        assert terminal['bytes_transferred'] < (src/'large').stat().st_size, terminal
        assert download_path.read_bytes()==(src/'large').read_bytes()
        # Provider lifecycle expiry must not strand a changed-source retry.
        expired_key = PREFIX + '/expired-upload'
        interrupted([src / 'large', '--to', remote, '--as', expired_key])
        records = [json.loads(path.read_text()) for path in (root / 'cache/syq/s3').glob('*.json')]
        expired_id = next(record['upload_id'] for record in records if 'upload_id' in record)
        OWNED_UPLOADS.add((expired_key, expired_id))
        request('DELETE', expired_key, query={'uploadId': expired_id})
        os.utime(src / 'large', ns=(1_500_000_000_000000000, 1_500_000_000_000000000))
        run([src / 'large', '--to', remote, '--as', expired_key])
        _, body = request('GET', expired_key)
        assert body == (src / 'large').read_bytes()
        print('S3 roundtrip, interoperability, metadata, mapping, policies, path confinement, and resume passed', flush=True)


if __name__ == '__main__':
    print('Disposable S3 test prefix:', PREFIX, flush=True)
    try:
        check()
    finally:
        clean()
        print('Owned S3 test objects and multipart uploads removed', flush=True)
