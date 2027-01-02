#!/usr/bin/env python3
"""Independent HTTP fixture; no credentials, packages or remote services needed."""
import base64
import fake_s3
import hashlib
import fcntl
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import shlex
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

SYQ = sys.argv[1]
CASE = sys.argv[2]
PART = 5 * 1024 * 1024
DATA = bytes(range(256)) * (PART // 256) + b'last part\x00\xff'
if CASE == 'mapping-few-files':
    # Enough parts for each stream to use all requests it starts with.
    DATA *= 7
STATE = {'requests': 0, 'heads': 0, 'writes': 0, 'gets': {}, 'parts': {}, 'aborts': 0, 'completed': False}
LOCK = threading.Lock()
LATER = threading.Event()
PART_UPLOADED = threading.Event()
CHILDREN = []


class Handler(fake_s3.Handler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def do_HEAD(self):
        STATE['requests'] += 1
        STATE['heads'] += 1
        STATE.setdefault('head_paths', []).append(self.path)
        if CASE == 'existing-policy':
            status = STATE.get('head_status', 200 if STATE['existing'] is not None else 404)
            if status != 200:
                self.reply(status)
                return
            self.reply(200, headers={'ETag': '"original"', 'x-amz-tagging-count': '0', **STATE.get('metadata', {})}, length=len(STATE['existing']))
            return
        if ((CASE == 'preview-results' and self.path.endswith('/missing'))
                or (CASE == 'file-metadata' and STATE.get('missing_object'))):
            self.reply(404)
            return
        headers = {'ETag': '"original"', 'x-amz-version-id': 'v1',
                   'Last-Modified': 'Sun, 13 Sep 2020 12:26:40 GMT'}
        if CASE == 'file-metadata':
            headers.update(STATE.get('metadata', {}))
        self.reply(200, headers=headers, length=len(DATA))

    def do_GET(self):
        STATE['requests'] += 1
        if CASE == 'existing-policy':
            if 'list-type=2' in self.path:
                STATE['lists'] = STATE.get('lists', 0) + 1
                self.reply(200, fake_s3.LIST_EMPTY)
            elif STATE['existing'] is None:
                self.reply(404, b'<Error><Code>NoSuchKey</Code></Error>')
            else:
                STATE['reads'] = STATE.get('reads', 0) + 1
                if STATE.get('partial'):
                    size = len(STATE['existing'])
                    self.reply(206, STATE['existing'], {'ETag': '"original"', 'Content-Range': f'bytes 0-{size-1}/{size+12}'})
                    return
                self.reply(200, STATE['existing'], {'ETag': '"original"', **STATE.get('metadata', {})})
            return

        if CASE in ('preview-results', 'file-metadata') and 'list-type=2' in self.path:
            STATE['lists'] = STATE.get('lists', 0) + 1
            child = b'<Contents><Key>object/child</Key><Size>1</Size></Contents>' if STATE.get('prefix_exists') else b''
            self.reply(200, b'<ListBucketResult><IsTruncated>false</IsTruncated>' + child + b'</ListBucketResult>')
            return
        assert 'If-Match' not in self.headers, self.headers
        assert urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)['versionId'] == ['v1']
        start, end = map(int, self.headers['Range'].removeprefix('bytes=').split('-'))
        with LOCK:
            attempt = STATE['gets'].get(start, 0)
            STATE['gets'][start] = attempt + 1
        if start == 0 and CASE == 'download':
            assert LATER.wait(5), 'range requests were not parallel'
        elif start: LATER.set()
        if CASE == 'mapping-few-files':
            # Let as many requests overlap as syq makes.
            time.sleep(.2)
        body = DATA[start:end+1]
        etag = '"changed"' if CASE == 'bad-range' and STATE.get('bad') == 'etag' else '"original"'
        headers = {'ETag': etag, 'x-amz-version-id': 'v1', 'Content-Range': f'bytes {start}-{end}/{len(DATA)}'}
        if CASE == 'bad-range' and STATE.get('bad') == 'range':
            headers['Content-Range'] = f'bytes {start+1}-{end}/{len(DATA)}'
        if CASE == 'truncated' or (CASE == 'retry' and not attempt):
            self.reply(206, body[:100], headers, length=len(body))
        else: self.reply(206, body, headers)

    def do_PUT(self):
        STATE['writes'] += 1
        data = self.body()
        if STATE.get('deny_metadata') and self.headers.get('x-amz-copy-source'):
            self.reply(403, b'<Error><Code>AccessDenied</Code></Error>')
            return
        if CASE == 'existing-policy' and self.headers.get('x-amz-copy-source'):
            assert self.headers['x-amz-copy-source-if-match'] == '"original"'
            assert urllib.parse.unquote(self.headers['x-amz-copy-source']) == 'bucket/object'
            if 'partNumber=' in self.path:
                assert 'uploadId=metadata' in self.path
                assert self.headers['x-amz-copy-source-range'].startswith('bytes=')
                STATE['copied_parts'] = STATE.get('copied_parts', 0) + 1
                self.reply(200, b'<CopyPartResult><ETag>copied</ETag></CopyPartResult>')
                return
            assert self.headers['x-amz-meta-other'] == 'keep'
            assert self.headers['Content-Type'] == 'application/example'
            assert self.headers['x-amz-meta-syq-mode'] == str(0o640)
            assert self.headers['x-amz-meta-syq-mtime'] == '20'
            STATE['metadata_changed'] = True
            self.reply(200, b'<CopyObjectResult><ETag>updated</ETag></CopyObjectResult>')
            return
        if CASE == 'existing-policy' and STATE['existing'] is not None and 'partNumber=' not in self.path and self.headers.get('If-None-Match') == '*':
            self.reply(412, b'<Error><Code>PreconditionFailed</Code></Error>')
            return
        # Ordinary uploads rely on HTTPS: no request checksum and no payload
        # hash. A destination that requires one gets Content-MD5 instead.
        assert not any(k.lower().startswith('x-amz-checksum') for k in self.headers), self.headers
        assert self.headers['x-amz-content-sha256'] == 'UNSIGNED-PAYLOAD'
        if 'Content-MD5' in self.headers:
            assert CASE in ('object-lock', 'plain-http', 'mapping-callbacks')
            assert self.headers['Content-MD5'] == base64.b64encode(hashlib.md5(data).digest()).decode()
        elif CASE in ('plain-http', 'mapping-callbacks'):
            raise AssertionError('plain HTTP upload without Content-MD5')
        elif CASE == 'object-lock':
            with LOCK: STATE['rejected'] = STATE.get('rejected', 0) + 1
            self.reply(400, b'<Error><Code>InvalidRequest</Code><Message>Content-MD5 OR x-amz-checksum- '
                            b'HTTP header is required for Put Object requests with Object Lock parameters'
                            b'</Message></Error>')
            return
        if CASE == 'corrupt-once':
            with LOCK:
                first = not STATE.get('corrupted')
                STATE['corrupted'] = True
            if first:
                self.reply(400, b'<Error><Code>BadDigest</Code></Error>')
                return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if 'partNumber' in query:
            if CASE == 'upload-error':
                self.reply(403, b'<Error><Code>AccessDenied</Code></Error>')
                return
            number = int(query['partNumber'][0])
            if CASE == 'upload-retry':
                with LOCK:
                    attempts = STATE.setdefault('attempts', {})
                    attempt = attempts.get(number, 0)
                    attempts[number] = attempt + 1
                if not attempt:
                    self.reply(503, b'<Error><Code>SlowDown</Code></Error>')
                    return
            with LOCK: STATE['parts'][number] = data
            PART_UPLOADED.set()
        else:
            STATE['published'] = data
            STATE['completed'] = True
            STATE['metadata'] = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith('x-amz-meta-')}
        self.reply(200, headers={'ETag': '"part"'})

    def do_POST(self):
        STATE['writes'] += 1
        body = self.body()
        if CASE == 'existing-policy' and 'uploadId=metadata' in self.path:
            assert self.headers['If-Match'] == '"original"'
            assert STATE['copied_parts'] == 2
            STATE['metadata_changed'] = True
            self.reply(200, b'<CompleteMultipartUploadResult><ETag>updated</ETag></CompleteMultipartUploadResult>')
            return
        if CASE == 'existing-policy' and self.headers.get('x-amz-meta-other'):
            assert self.headers['x-amz-meta-other'] == 'keep'
            assert self.headers['Content-Type'] == 'application/example'
            assert self.headers['x-amz-meta-syq-mode'] == str(0o640)
            assert self.headers['x-amz-meta-syq-mtime'] == '20'
            self.reply(200, b'<InitiateMultipartUploadResult><UploadId>metadata</UploadId></InitiateMultipartUploadResult>')
            return
        if 'uploadId=' in self.path:
            gone = STATE.get('gone')
            if gone and STATE.get('upload_first'):
                self.reply(404, b'<Error><Code>NoSuchUpload</Code></Error>')
                return
            if CASE == 'existing-policy' and STATE['existing'] is not None and self.headers.get('If-None-Match') == '*':
                self.reply(412, b'<Error><Code>PreconditionFailed</Code></Error>')
                return
            if gone:
                self.reply(404, b'<Error><Code>NoSuchUpload</Code></Error>')
                return
            STATE['published'] = b''.join(STATE['parts'][n] for n in sorted(STATE['parts']))
            STATE['completed'] = True
            if STATE.get('loses_answer'):
                STATE.update(existing=STATE.get('left', STATE['published']), gone=True)
                self.close_connection = True
                return
            self.reply(200, b'<CompleteMultipartUploadResult><ETag>"done"</ETag></CompleteMultipartUploadResult>')
        else:
            if CASE != 'existing-policy':
                STATE['metadata'] = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith('x-amz-meta-')}
            self.reply(200, b'<InitiateMultipartUploadResult><UploadId>owned</UploadId></InitiateMultipartUploadResult>')

    def do_DELETE(self):
        STATE['aborts'] += 1
        if STATE.get('gone'):
            self.reply(404, STATE.get('abort_error', b'<Error><Code>NoSuchUpload</Code></Error>'))
            return
        self.reply(204)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    # Many requests of one case can connect at once.
    request_queue_size = 128


def descriptor_command(command):
    command = list(command)
    if '--to' in command and any(flag in command for flag in ('--src', '--src-non-dir')):
        return command
    if '--to' in command:
        if '--src-fd' in command:
            index = command.index('--src-fd')
            fd = command[index + 1]
            del command[index:index + 2]
        else:
            fd = '0'
        command[2:2] = ['--src-fd', fd]
    elif '--as-fd' not in command:
        command += ['--as-fd', '1']
    return command


def run(command, **kwargs):
    return subprocess.run(descriptor_command(command), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25, **kwargs)


def success(result):
    assert result.returncode == 0, result.stderr.decode(errors='replace')


def failure(result):
    assert result.returncode != 0, result


def spawn(*args, **kwargs):
    child = subprocess.Popen(descriptor_command(args[0]), *args[1:], **kwargs, start_new_session=True)
    CHILDREN.append(child)
    return child


def stop(child):
    child.send_signal(signal.SIGTERM)
    try:
        _, error = child.communicate(timeout=8)
        assert child.returncode != 0, error
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate()
        raise AssertionError('stream failed to cancel')


with tempfile.TemporaryDirectory(prefix='syq-stream-') as temp, Server(('127.0.0.1', 0), Handler) as server:
    # macOS TMPDIR may traverse /var, which native source paths reject.
    temp = str(Path(temp).resolve())
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'SYQ_'))}
    env.update(AWS_ACCESS_KEY_ID='test-access', AWS_SECRET_ACCESS_KEY='test-secret',
               AWS_EC2_METADATA_DISABLED='true', AWS_CONFIG_FILE=os.devnull,
               AWS_SHARED_CREDENTIALS_FILE=os.devnull, HOME=temp,
               # This server speaks plain HTTP; test the HTTPS upload behavior
               # except in the plain-http and SDK callback cases.
               SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS='1')
    base = [SYQ, 'cp', '--s3-endpoint', f'http://127.0.0.1:{server.server_port}',
            '--s3-region', 'us-east-1', '--s3-retries=1', '--performance-tuning',
            's3-part-size=5M,s3-parts-per-object=2']
    get = base + ['--from', 's3://bucket', 'object']
    put = base + ['--to', 's3://bucket', '--as', 'object']
    try:
        if CASE == 'existing-policy':
            for payload in (b'stored', DATA):
                STATE.update(existing=payload, metadata={}, published=None)
                success(run(put + ["--if-exists=error-if-different"], input=payload, env=env))
                assert STATE['published'] is None
                failure(run(put + ['--if-exists=error-if-different'], input=b'x' * len(payload), env=env))
                assert STATE['published'] is None
                # Error policy rejects before consuming even a regular-file FD,
                # and performs neither data requests nor multipart preparation.
                source = Path(temp) / 'unread-source'
                source.write_bytes(payload)
                cases = [(put, flags) for flags in ([], ['--only-existing'], ['--copy-metadata=mtime'], ['--dry-run'])]
                placed = base + ['--to', 's3://bucket', '--as-existing', 'object']
                cases.extend((placed, flags) for flags in ([], ['--dry-run']))
                for command, flags in cases:
                    before = (STATE.get('reads', 0), STATE.get('writes', 0), STATE['heads'])
                    with source.open('rb') as stream:
                        response = run(command + ['--if-exists=error', *flags], stdin=stream, env=env)
                        failure(response)
                        assert stream.tell() == 0, 'rejected stream input was consumed'
                    assert b'--if-exists=error' in response.stderr, response.stderr
                    assert (STATE.get('reads', 0), STATE.get('writes', 0), STATE['heads']) == (before[0], before[1], before[2] + 1)
                before = STATE['heads']
                success(run(put, input=b'x' * len(payload), env=env))
                assert STATE['published'] == b'x' * len(payload)
                assert STATE['heads'] == before, 'default uploads must not gain a HEAD'
            fifo = Path(temp) / 'unopened-fifo'
            os.mkfifo(fifo)
            response = run(base + ['--src', str(fifo), '--to', 's3://bucket', '--as', 'object', '--if-exists=error'], env=env)
            failure(response)
            assert b'--if-exists=error' in response.stderr, response.stderr
            # The preflight is optional for write-only credentials. Conditional
            # creation remains authoritative after a denial or a stale absence.
            for payload in (b'new object', DATA):
                for head_status in (404, 403):
                    STATE.update(existing=None, head_status=head_status, parts={}, published=None)
                    success(run(put + ['--if-exists=error'], input=payload, env=env))
                    assert STATE['published'] == payload
                    STATE.update(existing=b'protected', published=None, parts={})
                    response = run(put + ['--if-exists=error'], input=payload, env=env)
                    failure(response)
                    assert b'could not be created as a new object' in response.stderr, response.stderr
                    assert STATE['published'] is None, 'conditional publication lost race protection'
            # New-container inspection already establishes child absence.
            # Do not HEAD that child again, but retain conditional publication
            # if an object appears after the empty-prefix observation.
            into_new = base + ['--src', str(fifo), '--to', 's3://bucket', '--into-new', 'new-container', '--if-exists=error']
            STATE.update(existing=None, head_status=404, head_paths=[], lists=0)
            before = STATE['writes']
            success(run(into_new + ['--dry-run'], env=env))
            assert STATE['head_paths'] == ['/bucket/new-container']
            assert STATE['lists'] == 1 and STATE['writes'] == before
            for payload in (b'new object', DATA):
                source = Path(temp) / 'container-source'
                source.write_bytes(payload)
                for existing in (None, b'late object'):
                    STATE.update(existing=existing, head_status=404, head_paths=[], lists=0, parts={}, published=None)
                    writer = subprocess.Popen([sys.executable, '-c',
                        'import sys; open(sys.argv[1], "wb").write(open(sys.argv[2], "rb").read())',
                        str(fifo), str(source)], start_new_session=True)
                    CHILDREN.append(writer)
                    response = run(into_new, env=env)
                    assert writer.wait(timeout=5) == 0
                    assert STATE['head_paths'] == ['/bucket/new-container']
                    assert STATE['lists'] == 1
                    if existing is None:
                        success(response)
                        assert STATE['published'] == payload
                    else:
                        failure(response)
                        assert STATE['published'] is None, 'new container lost conditional race protection'
            del STATE['head_status']
            for payload in (b'stored', DATA):
                STATE.update(existing=payload, metadata={
                    'Content-Type': 'application/example', 'x-amz-meta-other': 'keep',
                    'x-amz-meta-syq-format': '1', 'x-amz-meta-syq-kind': 'file',
                    'x-amz-meta-syq-mode': str(0o640), 'x-amz-meta-syq-uid': str(os.geteuid()),
                    'x-amz-meta-syq-gid': str(os.getegid()), 'x-amz-meta-syq-mtime': '10',
                    'x-amz-meta-syq-mtime-nsec': '0'}, published=None, metadata_changed=False, copied_parts=0)
                source = Path(temp) / 'source'
                source.write_bytes(payload)
                os.utime(source, (20, 20))
                with source.open('rb') as stream:
                    success(run(put + ['--copy-metadata=mtime', '--if-exists=error-if-different'], stdin=stream, env=env))
                assert STATE.get('metadata_changed')
                assert STATE['published'] is None
            failure(run(base + ['--to', 's3://bucket', '--as-new', 'object'], input=b'stored', env=env))
            # The upload was completed, but the answer to that got lost. Repeating it finds the
            # object or that the upload is gone. The object is the right one, and there is nothing
            # to abort any more.
            def loses(flags, **state):
                for name in ('left', 'abort_error', 'partial', 'deny_metadata'):
                    STATE.pop(name, None)
                STATE.update(existing=None, parts={}, metadata={}, head_status=404, loses_answer=True, gone=False, aborts=0)
                STATE.update(state)
                source = Path(temp) / 'source'
                source.write_bytes(DATA)
                with source.open('rb') as stream:
                    result = run(put + flags, stdin=stream, env=env)
                assert STATE['published'] == DATA and STATE['gone']
                assert STATE['aborts'] >= 1, 'the upload was not aborted'
                return result
            for upload_first in (False, True):
                result = loses(['--if-exists=error-if-different'], upload_first=upload_first)
                success(result)
                assert result.stderr == b'', result.stderr
                # Another 404 does not show that.
                for error in (b'', b'<html>not found</html>', b'<Error><Code>NoSuchBucket</Code></Error>'):
                    result = loses(['--if-exists=error-if-different'], upload_first=upload_first, abort_error=error)
                    failure(result)
                    assert b'could not confirm multipart cleanup' in result.stderr, result.stderr
            # Something else is there by then, or nothing. What the service said counts.
            for left in (b'x' * len(DATA), None):
                result = loses(['--if-exists=error-if-different'], upload_first=True, left=left)
                failure(result)
                assert b'destination may have completed' in result.stderr, result.stderr
                assert b'NoSuchUpload' in result.stderr, result.stderr
            # What is there may be longer than what came.
            for upload_first in (False, True):
                result = loses(['--if-exists=error-if-different'], upload_first=upload_first, partial=True)
                failure(result)
                assert b'only a part' in result.stderr, result.stderr
            # It is the right one, but its metadata cannot be changed.
            for upload_first in (False, True):
                flags = ['--if-exists=error-if-different', '--copy-metadata=mtime']
                result = loses(flags, upload_first=upload_first, head_status=200, deny_metadata=True)
                failure(result)
                assert b'AccessDenied' in result.stderr, result.stderr
                assert (b'NoSuchUpload' in result.stderr) == upload_first, result.stderr
            # Without the option, nothing tells whether the right object is there.
            result = loses([], upload_first=False)
            failure(result)
            assert b'destination may have completed' in result.stderr, result.stderr
            assert b'multipart cleanup' not in result.stderr, result.stderr
        elif CASE == 'mapping-callbacks':
            # Exercise real HTTP checksumming with debug and release binaries.
            env.pop('SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS')
            import syq
            sdk = syq.Client(executable=SYQ, env=env, timeout=15)
            options = dict(s3_endpoint=f'http://127.0.0.1:{server.server_port}', s3_region='us-east-1',
                           performance_tuning='s3-part-size=5M,s3-parts-per-object=2', s3_retries=0,
                           resource_limits='s3-requests=1')
            def produce(out):
                out.write(DATA)
            for payload in (b'', b'bytes', DATA):
                result = sdk.cp(mapping=[syq.MappingEntry(syq.StreamSource(lambda out: out.write(payload), size=len(payload)), 'object',
                    metadata=syq.DestinationMetadata(mode=0o640, mtime=123, mtime_nsec=456))], to='s3://bucket', into='.', **options)
                assert result.bytes_transferred == len(payload), result
                assert STATE['published'] == payload
                assert STATE['metadata']['x-amz-meta-syq-mode'] == str(0o640), STATE['metadata']
            values = []
            result = sdk.cp(mapping=[syq.MappingEntry('object', syq.StreamDestination(lambda inp: values.append(inp.read()))) for _ in range(4)],
                            from_='s3://bucket', stream_concurrency=4, **options)
            assert values == [DATA] * 4, [len(v) for v in values]
            assert result.bytes_transferred == len(DATA) * 4
            # The ordinary download creates this directory. The callback
            # session must recognize it as belonging to this copy.
            destination = Path(temp) / 'new-download'
            result = sdk.cp(mapping=[
                syq.MappingEntry('object', 'ordinary', kind='file'),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b'first')), 'first'),
                syq.MappingEntry(syq.StreamSource(lambda out: out.write(b'second')), 'second'),
            ], from_='s3://bucket', into_new=destination, **options)
            assert result.files_transferred == 3, result
            assert (destination / 'ordinary').read_bytes() == DATA
            assert (destination / 'first').read_bytes() == b'first'
            assert (destination / 'second').read_bytes() == b'second'
            before = STATE['aborts']
            result = sdk.cp(mapping=[syq.MappingEntry(syq.StreamSource(produce), 'object', expected_hash=syq.Hash('sha256', '0' * 64))],
                            to='s3://bucket', into='.', check=False, **options)
            assert result.exit_code == 23 and STATE['aborts'] == before + 1, result
            assert STATE['published'] == DATA
            def late_failure(out):
                out.write(DATA)
                raise ValueError('archive producer failed')
            try:
                sdk.cp(mapping=[syq.MappingEntry(syq.StreamSource(late_failure), 'object')], to='s3://bucket', into='.', **options)
            except ValueError as error:
                assert str(error) == 'archive producer failed'
            else:
                raise AssertionError('callback failure disappeared')
            assert STATE['published'] == DATA

            # More than one entry selects the automatic pipeline. Cancel
            # it after a part has reached storage, before either producer
            # commits, and check cleanup when the SDK returns.
            PART_UPLOADED.clear()
            before = STATE['aborts']
            STATE.update(completed=False, published=None)
            def cancel_after_part(out):
                assert PART_UPLOADED.wait(8), 'first part never reached storage'
                raise ValueError('cancel after part')
            def upload_first_part(out):
                out.write(DATA)
                cancel_after_part(out)
            try:
                sdk.cp(mapping=[
                    syq.MappingEntry(syq.StreamSource(upload_first_part), 'started'),
                    syq.MappingEntry(syq.StreamSource(cancel_after_part), 'waiting'),
                ], to='s3://bucket', into='.', **options)
            except ValueError as error:
                assert str(error) == 'cancel after part'
            else:
                raise AssertionError('pipelined callback failure disappeared')
            assert STATE['aborts'] == before + 1
            assert not STATE['completed'] and STATE['published'] is None

            # A bounded first read must include at least one byte past
            # the promised length, including at the size of its buffer.
            for size in (16384, 65536):
                def too_much(out):
                    out.write(b'x' * (size + 1))
                entries = [syq.MappingEntry(syq.StreamSource(too_much, size=size), key)
                           for key in ('one', 'two')]
                result = sdk.cp(mapping=entries, to='s3://bucket', into='.', check=False, **options)
                assert (result.exit_code, result.errors) == (23, 2), result
                assert not STATE['completed'] and STATE['published'] is None
            CASE = 'truncated'
            values = []
            result = sdk.cp(mapping=[syq.MappingEntry('object', syq.StreamDestination(lambda inp: values.append(inp.read())))],
                            from_='s3://bucket', check=False, **options)
            assert result.exit_code == 23 and values == [], result
            CASE = 'mapping-callbacks'

        elif CASE == 'mapping-few-files':
            # 16 streams would start with 128 requests, each of which needs a
            # connection. Give only syq the low limit, not this server.
            import syq
            limited = Path(temp) / 'syq'
            limited.write_text(f'#!/bin/sh\nulimit -n 96\nexec {shlex.quote(SYQ)} "$@"\n')
            limited.chmod(0o755)
            sdk = syq.Client(executable=limited, env=env, timeout=40)
            sizes = []
            def consume(inp):
                sizes.append(sum(map(len, iter(lambda: inp.read(1 << 18), b''))))
            result = sdk.cp(mapping=[syq.MappingEntry('object', syq.StreamDestination(consume)) for _ in range(16)],
                            from_='s3://bucket', stream_concurrency=16, s3_retries=0,
                            s3_endpoint=f'http://127.0.0.1:{server.server_port}', s3_region='us-east-1')
            assert result.files_transferred == 16 and sizes == [len(DATA)] * 16, (result, sizes)
            # With a number that needs more, syq says once what the matter is.
            try:
                sdk.cp(mapping=[syq.MappingEntry('object', syq.StreamDestination(consume)) for _ in range(16)],
                       from_='s3://bucket', stream_concurrency=16, s3_retries=0, performance_tuning='s3-requests=200',
                       s3_endpoint=f'http://127.0.0.1:{server.server_port}', s3_region='us-east-1')
            except syq.SyqOperationError as error:
                assert error.stderr.count(b'syq: this machine lets syq open 96 files at once') == 1, error.stderr
            else:
                raise AssertionError('more connections than files succeeded')

        elif CASE == 'preview-results':
            results = Path(temp) / 'download.json'
            response = run(get + ['--dry-run', '--results', str(results)], env=env)
            success(response)
            assert not response.stdout
            assert not STATE['gets']
            records = [json.loads(line) for line in results.read_text().splitlines()]
            assert records[-1]['bytes_transferred'] == len(DATA)
            assert records[-1]['bytes_total_known'] is True
            fifo = Path(temp) / 'pipe'
            os.mkfifo(fifo)
            results = Path(temp) / 'upload.json'
            response = run(base + ['--src', str(fifo), '--to', 's3://bucket', '--as', 'object',
                                  '--dry-run', '--results', str(results)], env=env)
            success(response)
            records = [json.loads(line) for line in results.read_text().splitlines()]
            assert records[-1]['bytes_total_known'] is False
            assert not STATE['completed'] and not STATE['parts']
            for flag, key in [('--if-exists=keep', 'object'), ('--only-existing', 'missing')]:
                results = Path(temp) / (flag + '.json')
                response = run(base + ['--src', str(fifo), '--to', 's3://bucket', '--as', key,
                                      flag, '--results', str(results)], env=env)
                success(response)
                records = [json.loads(line) for line in results.read_text().splitlines()]
                assert records[-1]['files_excluded'] == 1
                assert not STATE['completed'] and not STATE['parts']
            response = run(put + ['--only-existing'], input=b'updated', env=env)
            success(response)
            assert STATE['published'] == b'updated'
            response = run(base + ['--to', 's3://bucket', '--as', 'missing', '--if-exists=keep'],
                           input=b'created', env=env)
            success(response)
            assert STATE['published'] == b'created'

        elif CASE == 'file-metadata':
            source = Path(temp) / 'source'
            stamp = 1_600_000_000_123_456_789
            for payload in (b'short', DATA):
                source.write_bytes(payload)
                source.chmod(0o751)
                os.utime(source, ns=(stamp, stamp))
                with source.open('rb') as stream:
                    response = run(put, stdin=stream, env=env)
                success(response)
                assert STATE['published'] == payload
                # A file can inherit its directory's group, independently of
                # the process's effective group (for example on macOS).
                source_meta = source.stat()
                # Existing version-1 format; no digest or new metadata fields.
                stored = {'x-amz-meta-syq-format': '1', 'x-amz-meta-syq-kind': 'file',
                          'x-amz-meta-syq-mode': str(0o751),
                          'x-amz-meta-syq-uid': str(source_meta.st_uid),
                          'x-amz-meta-syq-gid': str(source_meta.st_gid),
                          'x-amz-meta-syq-mtime': '1600000000',
                          'x-amz-meta-syq-mtime-nsec': '123456789'}
                assert STATE['metadata'] == stored, STATE['metadata']
            output_path = Path(temp) / 'output'
            with output_path.open('w+b') as output:
                for preserve in ([], ['--copy-metadata=permissions,ownership'], ['--copy-metadata=times']):
                    output.seek(0)
                    os.fchmod(output.fileno(), 0o600)
                    os.utime(output.fileno(), ns=(stamp, stamp))
                    response = run(get + ['--as-fd', str(output.fileno()), *preserve],
                                   pass_fds=(output.fileno(),), env=env)
                    success(response)
                    assert output_path.read_bytes() == DATA
                    meta = os.fstat(output.fileno())
                    if preserve == ['--copy-metadata=times']:
                        assert meta.st_mtime_ns == stamp, meta.st_mtime_ns
                    else:
                        assert meta.st_mtime_ns > stamp, meta.st_mtime_ns
                    expected_mode = 0o751 if preserve == ['--copy-metadata=permissions,ownership'] else 0o600
                    assert meta.st_mode & 0o7777 == expected_mode
                output.seek(0)
                os.utime(output.fileno(), ns=(stamp, stamp + 2_000_000_000))
                before = dict(STATE['gets'])
                requests = STATE['requests']
                response = run(get + ['--as-fd', str(output.fileno()), '--if-exists=update-if-older'],
                               pass_fds=(output.fileno(),), env=env)
                assert response.returncode == 2, response.stderr
                assert b'--if-exists=update-if-older cannot be used with --as-fd' in response.stderr
                assert b'use --as PATH' in response.stderr
                assert output.tell() == 0 and STATE['gets'] == before
                assert STATE['requests'] == requests and output_path.read_bytes() == DATA
            STATE['metadata']['x-amz-meta-syq-mtime'] = '1600000002'
            for preview in ([], ['--dry-run']):
                with source.open('rb') as stream:
                    response = run(put + ['--if-exists=update-if-older', *preview], stdin=stream, env=env)
                    success(response)
                    assert b'Skipped' in response.stderr and stream.tell() == 0
            # An equal timestamp permits the ordinary copy, even if lengths differ.
            STATE['metadata']['x-amz-meta-syq-mtime'] = str(stamp // 1_000_000_000)
            STATE['metadata']['x-amz-meta-syq-mtime-nsec'] = str(stamp % 1_000_000_000)
            source.write_bytes(b'changed on a timestamp tie')
            os.utime(source, ns=(stamp, stamp))
            with source.open('rb') as stream:
                response = run(put + ['--if-exists=update-if-older'], stdin=stream, env=env)
            success(response)
            assert STATE['published'] == b'changed on a timestamp tie'
            # Timestamp selection concerns the exact object. A sibling prefix
            # must neither add a LIST nor prevent creation of that object.
            source.write_bytes(b'prefix can coexist')
            STATE.update(missing_object=True, prefix_exists=True)
            for options in ([], ['--if-exists=update-if-older']):
                requests = STATE['requests']
                lists = STATE.get('lists', 0)
                with source.open('rb') as stream:
                    response = run(put + options, stdin=stream, env=env)
                success(response)
                assert STATE['published'] == b'prefix can coexist'
                assert STATE['requests'] - requests == int(bool(options))
                assert STATE.get('lists', 0) == lists
            # An explicit placement condition still checks the prefix and
            # fails without consuming the source.
            with source.open('rb') as stream:
                response = run(base + ['--to', 's3://bucket', '--as-new', 'object', '--if-exists=update-if-older'], stdin=stream, env=env)
                failure(response)
                assert b'existence condition failed' in response.stderr
                assert stream.tell() == 0
            STATE.update(missing_object=False, prefix_exists=False)
            # Plain output ignores metadata, including unfamiliar formats,
            # whether stdout is a pipe or an already-open regular file.
            for metadata in ({}, {'x-amz-meta-syq-format': 'unknown'}):
                STATE['metadata'] = metadata
                response = run(get, env=env)
                success(response)
                assert response.stdout == DATA
                with output_path.open('w+b') as output:
                    response = run(get + ['--as-fd', str(output.fileno())],
                                   pass_fds=(output.fileno(),), env=env)
                    success(response)
                    assert output_path.read_bytes() == DATA
                    assert os.fstat(output.fileno()).st_mtime_ns > stamp
            with output_path.open('w+b') as output:
                before = dict(STATE['gets'])
                response = run(get + ['--as-fd', str(output.fileno()), '--copy-metadata=times'],
                               pass_fds=(output.fileno(),), env=env)
                failure(response)
                assert not output_path.read_bytes() and STATE['gets'] == before
            # Explicit time preservation falls back to Last-Modified for objects
            # without syq attributes.
            STATE['metadata'] = {}
            with output_path.open('w+b') as output:
                response = run(get + ['--as-fd', str(output.fileno()), '--copy-metadata=times'],
                               pass_fds=(output.fileno(),), env=env)
                success(response)
                assert os.fstat(output.fileno()).st_mtime_ns == 1_600_000_000_000_000_000
            fifo = Path(temp) / 'pipe'
            os.mkfifo(fifo)
            before = STATE['requests']
            response = run(base + ['--src', str(fifo), '--to', 's3://bucket', '--as', 'object', '--if-exists=update-if-older'], env=env)
            failure(response)
            assert b'regular-file source timestamp' in response.stderr
            assert STATE['requests'] == before

        elif CASE == 'size-filters':
            # Removed native options must fail before reading payload or contacting S3.
            for command in (get, put):
                for option in ('--min-size=1', '--max-size=1'):
                    before = STATE['requests']
                    response = run(command + [option], input=b'unread', env=env)
                    assert response.returncode == 2, response.stderr
                    assert b'unexpected argument' in response.stderr
                    assert STATE['requests'] == before

        elif CASE in ('download', 'retry', 'bad-range', 'truncated'):
            STATE['bad'] = 'etag'
            result = run(get, env=env)
            if CASE in ('bad-range', 'truncated'):
                failure(result)
                assert not result.stdout
                if CASE == 'bad-range':
                    STATE['bad'] = 'range'
                    failure(run(get, env=env))
                else:
                    assert STATE['gets'][0] == 2
            else:
                success(result)
                assert result.stdout == DATA
                if CASE == 'retry': assert STATE['gets'] == {0: 2, PART: 1}, STATE['gets']
                with open(Path(temp) / 'output', 'w+b') as output:
                    output.write(b'prefix')
                    output.flush()
                    result = run(get + ['--as-fd', str(output.fileno())], env=env, pass_fds=(output.fileno(),))
                    success(result)
                    assert result.stdout == b''
                    output.seek(0)
                    assert output.read() == b'prefix' + DATA
        elif CASE in ('upload', 'upload-retry'):
            for data in (b'', b'binary\x00\xff', DATA, DATA[:PART]):
                STATE['parts'] = {}
                STATE['attempts'] = {}
                STATE['completed'] = False
                result = run(put, input=data, env=env)
                success(result)
                assert result.stdout == b''
                assert STATE['published'] == data
            with open(Path(temp) / 'input', 'w+b') as source:
                source.write(b'skip' + DATA)
                source.seek(4)
                result = run(put + ['--src-fd', str(source.fileno())], env=env, pass_fds=(source.fileno(),))
                success(result)
                assert STATE['published'] == DATA
        elif CASE == 'diagnostics':
            result = run(put, input=DATA, env={**env, 'SYQ_S3_DIAGNOSTICS': '1'})
            success(result)
            assert STATE['published'] == DATA
            reports = [line for line in result.stderr.splitlines() if line.startswith(b'S3_DIAGNOSTICS ')]
            assert len(reports) == 1, result.stderr
            events = json.loads(reports[0].removeprefix(b'S3_DIAGNOSTICS '))['events']
            parts = [event for event in events if event.get('operation') == 'UploadPart']
            assert sorted(part['request_bytes'] for part in parts) == [len(DATA) - PART, PART], parts
            assert all(part['status'] == 200 for part in parts), parts
            assert sum(event.get('operation') == 'CompleteMultipartUpload' for event in events) == 1, events
            # How long the input took to fill each part.
            read = [event for event in events if event.get('phase') == 'stream_read']
            assert [event['bytes'] for event in read] == [PART, len(DATA) - PART], events
            # Also that of a short one, from a producer that takes its time.
            fifo = Path(temp) / 'fifo'
            os.mkfifo(fifo)
            child = spawn(base + ['--src', str(fifo), '--to', 's3://bucket', '--as', 'object'],
                          env={**env, 'SYQ_S3_DIAGNOSTICS': '1'}, stderr=subprocess.PIPE)
            time.sleep(1)
            fifo.write_bytes(b'short')
            _, error = child.communicate(timeout=10)
            assert child.returncode == 0, error
            report = next(line for line in error.splitlines() if line.startswith(b'S3_DIAGNOSTICS '))
            events = json.loads(report.removeprefix(b'S3_DIAGNOSTICS '))['events']
            [read] = [event for event in events if event.get('phase') == 'stream_read']
            assert read['bytes'] == 5 and read['elapsed_s'] > .5, events
        elif CASE == 'object-lock':
            for data in (b'binary\x00\xff', DATA):
                STATE.update(parts={}, completed=False, rejected=0)
                success(run(put, input=data, env=env))
                assert STATE['published'] == data
                # One rejection switches the copy to Content-MD5; parts already
                # in flight may each be rejected once.
                assert 1 <= STATE['rejected'] <= 2, STATE['rejected']
        elif CASE == 'plain-http':
            plain = {k: v for k, v in env.items() if k != 'SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS'}
            for data in (b'binary\x00\xff', DATA):
                STATE.update(parts={}, completed=False)
                success(run(put, input=data, env=plain))
                assert STATE['published'] == data
        elif CASE == 'corrupt-once':
            for data in (b'binary\x00\xff', DATA):
                STATE.update(parts={}, completed=False, corrupted=False)
                result = run(put, input=data, env=env)
                success(result)
                assert STATE['published'] == data
                assert b'the destination received corrupted data' in result.stderr, result.stderr
        elif CASE == 'upload-error':
            result = run(put, input=DATA, env=env)
            failure(result)
            assert STATE['aborts'] == 1
            assert not STATE['completed']
        elif CASE == 'cancel':
            child = spawn(put, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            # Leave the pipe open after a full part; upload must progress without EOF.
            writer = threading.Thread(target=lambda: (child.stdin.write(DATA[:PART]), child.stdin.flush()), daemon=True)
            writer.start()
            assert PART_UPLOADED.wait(10), 'upload did not overlap input production'
            assert not STATE['completed']
            # communicate() would close stdin and turn cancellation into ordinary EOF.
            held_input = child.stdin
            child.stdin = None
            stop(child)
            held_input.close()
            writer.join(2)
            assert STATE['aborts'] == 1
            child = spawn(get, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            assert child.stdout.read(1) == DATA[:1]
            held_output = child.stdout
            child.stdout = None
            stop(child)
            held_output.close()
        elif CASE == 'descriptor-flags':
            for upload in (True, False):
                for nonblocking in (False, True):
                    for sig in (signal.SIGTERM, signal.SIGKILL):
                        shared, peer = socket.socketpair()
                        with shared, peer:
                            shared.setblocking(not nonblocking)
                            peer.settimeout(15)
                            # Darwin exposes its kernel FWASWRITTEN bookkeeping
                            # bit through F_GETFL after write(2) returns. Prime it
                            # before the snapshot, retaining the full comparison.
                            os.write(shared.fileno(), b'x')
                            assert peer.recv(1) == b'x'
                            original = fcntl.fcntl(shared, fcntl.F_GETFL)
                            PART_UPLOADED.clear()
                            child = spawn(put if upload else get,
                                          stdin=shared if upload else subprocess.DEVNULL,
                                          stdout=subprocess.DEVNULL if upload else shared,
                                          stderr=subprocess.PIPE, env=env)
                            if upload:
                                peer.sendall(DATA[:PART])
                                assert PART_UPLOADED.wait(10), 'upload did not start'
                            else:
                                assert peer.recv(1) == DATA[:1], 'download did not start'
                            actual = fcntl.fcntl(shared, fcntl.F_GETFL)
                            assert actual == original, (upload, nonblocking, sig, hex(original), hex(actual))
                            aborts = STATE['aborts']
                            child.send_signal(sig)
                            _, error = child.communicate(timeout=8)
                            assert child.returncode != 0, error
                            if upload and sig == signal.SIGTERM:
                                assert STATE['aborts'] == aborts + 1
                            actual = fcntl.fcntl(shared, fcntl.F_GETFL)
                            assert actual == original, (upload, nonblocking, sig, hex(original), hex(actual))
        elif CASE == 'environment-options':
            # Quoted keys and endpoint options must reach the stream parser.
            configured = env | {'SYQ_CP_OPTIONS': shlex.join(base[2:] + ['--src-fd', '0', '--to', 's3://bucket', '--as', 'key with spaces'])}
            result = subprocess.run([SYQ, 'cp'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25, input=b'from environment', env=configured)
            success(result)
            assert STATE['published'] == b'from environment'
            configured['SYQ_CP_OPTIONS'] = "--as 'unterminated"
            result = run(put, input=b'', env=configured)
            assert result.returncode == 2
            assert b'SYQ_CP_OPTIONS is not a valid shell word list' in result.stderr
            # Existing commands reject duplicate scalar options; stream does too.
            configured['SYQ_CP_OPTIONS'] = '--as other'
            result = run(put, input=b'', env=configured)
            assert result.returncode == 2
        elif CASE == 'managed-commit':
            for data in (b'', b'small', DATA):
                for commit in (b'', b'X', b'C'):
                    STATE.pop('published', None)
                    STATE['completed'] = False
                    read_fd, write_fd = os.pipe()
                    os.write(write_fd, commit)
                    os.close(write_fd)
                    try:
                        result = run(put + ['--stream-commit-fd', str(read_fd)],
                                     input=data, pass_fds=(read_fd,), env=env)
                    finally:
                        os.close(read_fd)
                    if commit == b'C':
                        success(result)
                        assert STATE.get('published') == data
                    else:
                        failure(result)
                        assert 'published' not in STATE
                        assert not STATE['completed']
            assert STATE['aborts'] >= 2
        elif CASE == 'pipe-sources':
            for selector in ('--src', '--src-non-dir'):
                fifo = Path(temp) / ('fifo' + selector)
                os.mkfifo(fifo)
                writer = subprocess.Popen([sys.executable, '-c',
                    'import sys; open(sys.argv[1], "wb").write(b"named pipe")', str(fifo)],
                    start_new_session=True)
                CHILDREN.append(writer)
                success(run(base + [selector, str(fifo), '--to', 's3://bucket', '--into', 'prefix'], env=env))
                assert writer.wait(timeout=5) == 0
                assert STATE['published'] == b'named pipe'
            result = subprocess.run(['bash', '-c',
                'exec "$@" --src <(printf "substitution") --to s3://bucket --as object',
                'pipe-source-test', *base], env=env, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=15)
            success(result)
            assert STATE['published'] == b'substitution'
            before = STATE['requests']
            child = spawn(base + ['--src', str(fifo), '--to', 's3://bucket', '--as', 'object'],
                          stderr=subprocess.PIPE, env=env)
            time.sleep(.2)
            child.send_signal(signal.SIGTERM)
            child.communicate(timeout=10)
            assert child.returncode != 0
            assert STATE['requests'] == before
        elif CASE == 'descriptors':
            result = run(get + ['--as-fd', '99999'], env=env)
            failure(result)
            assert STATE['requests'] == 0
            with open(os.devnull, 'rb') as source:
                failure(run(get + ['--as-fd', str(source.fileno())], env=env, pass_fds=(source.fileno(),)))
            child = spawn(get, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            child.stdout.close()
            child.stdout = None
            _, error = child.communicate(timeout=15)
            assert child.returncode != 0, error
        else: raise AssertionError(CASE)
    finally:
        for child in CHILDREN:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
            for file in (child.stdin, child.stdout, child.stderr):
                if file and not file.closed: file.close()
        server.shutdown()
        worker.join(3)
print(CASE, 'passed')
