"""Loopback HTTP and S3 downloads through the installed command-line entry point."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
from urllib.parse import parse_qs, unquote, urlsplit

from fake_s3 import Handler, LIST_EMPTY

VERSION = 'v /+?&='
PAYLOAD = b'historical payload'
URL_MARKER = 'syq-url-secret'
MODIFIED = 'Sun, 13 Sep 2020 12:26:40 GMT'
KEY = 'folder/snap +%.txt'
ARCHIVED = (b'<Error><Code>InvalidObjectState</Code><Message>The operation is not valid'
            b" for the object's storage class</Message></Error>")
SLOW = 4 << 20
NULL_BODY = b'x' * (5 << 20) + b'last range\n'


class Source(Handler):
    def dispatch(self):
        path = urlsplit(self.path)
        self.server.requests.append((self.command, path, self.headers))
        name = unquote(path.path)
        headers = {'ETag': '"archive"', 'Last-Modified': MODIFIED}
        if name == '/loop':
            return self.reply(302, headers={'Location': '/loop'})
        if name == '/get-only' and self.command == 'HEAD':
            return self.reply(403)
        if name == '/get-only-unsized':
            return self.reply(403, b'forbidden') if self.command == 'HEAD' else self.unsized(PAYLOAD)
        if name == '/unsized-down':
            return self.reply(503) if self.command == 'HEAD' else self.unsized(PAYLOAD[:4])
        if name == '/unsized-stuck':
            if self.command == 'HEAD':
                self.server.release.wait(30)
                return self.reply(503)
            return self.unsized(PAYLOAD)
        if name in ('/unsized-longer', '/unsized-empty', '/unsized-changed'):
            # HEAD disagrees with what GET sends until it closes.
            tag, length = {'/unsized-longer': ('one', 4), '/unsized-empty': ('one', 0),
                           '/unsized-changed': ('two', len(PAYLOAD))}[name]
            if self.command == 'HEAD':
                return self.reply(200, headers={**headers, 'ETag': f'"{tag}"'}, length=length)
            return self.unsized(PAYLOAD, {**headers, 'ETag': '"one"', 'Accept-Ranges': 'bytes'})
        if name == '/unsized' and self.command == 'HEAD':
            return self.unsized(b'')
        if name == '/start':
            return self.reply(307, headers={'Location': '/plain'})
        if name == '/signed':
            return self.reply(307, headers={'Location': f'/redirected-{URL_MARKER}?sig={URL_MARKER}'})
        if name == f'/redirected-{URL_MARKER}':
            return self.reply(200, PAYLOAD, {**headers, 'ETag': f'"{URL_MARKER}"'})
        if name == '/disconnect':
            self.close_connection = True
            return
        if name == '/capped':
            return self.reply(200, b'x' * (512 << 10))
        if name == '/fragments':
            return self.reply(302, headers={'Location': '/fragment-target#' + self.command})
        if name == '/fragment-target' and self.command == 'GET':
            return self.unsized(PAYLOAD[:-2])
        if name == '/truncated' and self.command == 'GET':
            return self.reply(200, PAYLOAD[:-2], headers, length=len(PAYLOAD))
        if name == '/no-validator':
            # HEAD gives only a length. GET omits it and closes early.
            if self.command == 'HEAD':
                return self.reply(200, length=len(PAYLOAD))
            return self.unsized(PAYLOAD[:-2])
        if name == '/split' and self.command == 'HEAD':
            return self.reply(302, headers={'Location': '/head-only'})
        if name == '/split':
            return self.unsized(PAYLOAD)
        if name == '/head-only':
            return self.reply(200, headers={'ETag': '"other"'}, length=999)
        if name == '/slow' and self.command == 'GET':
            self.send_response(200)
            self.send_header('Content-Length', str(SLOW))
            self.end_headers()
            self.wfile.write(PAYLOAD * 100)
            self.wfile.flush()
            self.server.release.wait(30)
            return None
        if name == '/slow':
            return self.reply(200, length=SLOW)
        if not name.startswith('/bucket'):
            return self.reply(200, PAYLOAD, headers)
        if 'list-type' in parse_qs(path.query):
            return self.reply(200, LIST_EMPTY)
        if name == '/bucket-missing/file' and self.command == 'PUT':
            return self.reply(404, b'<Error><Code>NoSuchBucket</Code></Error>')
        if name == '/bucket-denied/file' and self.command == 'HEAD':
            return self.reply(403)
        if name == '/bucket/copy' and self.command == 'PUT':
            if unquote(self.headers['x-amz-copy-source']).lstrip('/').startswith('bucket/cold'):
                return self.reply(403, ARCHIVED)
            return self.reply(200, b'<CopyObjectResult><ETag>"archive"</ETag></CopyObjectResult>')
        version = parse_qs(path.query).get('versionId')
        if name == '/bucket2/frozen':
            if self.command == 'PUT':
                return self.reply(403, ARCHIVED)
            return self.reply(200, headers={**headers, 'Content-Type': 'application/octet-stream',
                'x-amz-storage-class': 'GLACIER', 'x-amz-restore': 'ongoing-request="true"'},
                length=len(PAYLOAD))
        if name in ('/bucket/' + KEY, '/bucket/reports', '/bucket/reports/'):
            if version != [VERSION]:
                return self.reply(404)
            body = PAYLOAD if name == '/bucket/' + KEY else name.encode()
            return self.reply(200, body, {**headers, 'x-amz-version-id': VERSION, 'x-amz-tagging-count': '0', 'Content-Type': 'text/plain'})
        if name == '/bucket/unversioned':
            # MinIO answers for the literal null version without naming it.
            if version not in (None, ['null']):
                return self.reply(404)
            return self.reply(200, PAYLOAD, headers)
        if name == '/bucket/null-multipart':
            if version != ['null']:
                return self.reply(404)
            if self.command == 'HEAD':
                return self.reply(200, headers=headers, length=len(NULL_BODY))
            span = self.headers['Range'].removeprefix('bytes=')
            start, end = map(int, span.split('-'))
            return self.reply(206, NULL_BODY[start:end + 1],
                              {**headers, 'Content-Range': f'bytes {span}/{len(NULL_BODY)}'})
        archived = {'/bucket/cold': ('DEEP_ARCHIVE', 'ongoing-request="true"'), '/bucket/frozen': ('GLACIER', None)}
        if name in archived:
            # S3 describes an archived object but refuses its content.
            if self.command == 'GET':
                return self.reply(403, ARCHIVED)
            class_, restore = archived[name]
            extra = {'x-amz-storage-class': class_, **({'x-amz-restore': restore} if restore else {})}
            return self.reply(200, headers={**headers, **extra}, length=len(PAYLOAD))
        if name == '/bucket/restored':
            return self.reply(200, PAYLOAD, {**headers, 'x-amz-storage-class': 'GLACIER',
                'x-amz-restore': 'ongoing-request="false", expiry-date="Fri, 31 Dec 9999 00:00:00 GMT"'})
        if name == '/bucket/thawed':
            # An expired restore on HEAD does not override a readable GET.
            return self.reply(200, PAYLOAD, {**headers, 'x-amz-storage-class': 'GLACIER',
                'x-amz-restore': 'ongoing-request="false", expiry-date="Sun, 13 Sep 2020 00:00:00 GMT"'})
        return self.reply(404)

    def unsized(self, data, headers=None):
        """Send `data` delimited only by closing the connection."""
        self.send_response(200)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    do_HEAD = do_GET = do_PUT = dispatch


def check(binary, directory, server, case):
    env = {**os.environ, 'AWS_ACCESS_KEY_ID': 'fixture', 'AWS_SECRET_ACCESS_KEY': 'fixture',
           'AWS_CONFIG_FILE': str(directory / 'no-config'), 'AWS_SHARED_CREDENTIALS_FILE': str(directory / 'no-creds'),
           'SYQ_NO_UPDATE_CHECK': '1', 'XDG_CACHE_HOME': str(directory / 'cache'),
           'NO_PROXY': '*', 'no_proxy': '*'}
    url = f'http://127.0.0.1:{server.server_port}'

    def cp(*args, error=None):
        opts = ['--s3-region=us-east-1', '--s3-endpoint', url, '--s3-retries=0'] if case == 's3' else []
        completed = subprocess.run([binary, 'cp', *opts, *args], env=env, cwd=directory,
                                   capture_output=True, text=True, timeout=20)
        assert (completed.returncode == 0) == (error is None), completed
        if error is not None:
            assert error in completed.stderr, completed
        return completed

    target = directory / 'out'
    if case == 'http-close':
        env['SYQ_TEST_FAIL_WRITER_CLOSE'] = str(target)
        target.write_bytes(b'original')
        failed = cp(url + '/plain', '--as', target, '--results-fd=1', error='check destination writes')
        check_failure(failed, len(PAYLOAD), 'io', 'no_space')
        assert target.read_bytes() == b'original' and not list(directory.glob('.*syq-tmp*'))
        return
    if case == 'http-results':
        check_results(cp, url, directory, server)
        return
    if case == 'http':
        private = url + '/start?signature=never-print#private-fragment'
        preview = cp(private, '-nv', '--as', 'renamed')
        assert not preview.stdout and 'Would download 18 B → renamed' in preview.stderr, preview
        assert 'write access not tested' in preview.stderr
        assert 'never-print' not in preview.stderr and 'private-fragment' not in preview.stderr
        assert not (directory / 'renamed').exists()
        assert [method for method, _, _ in server.requests] == ['HEAD', 'HEAD']
        unsized = cp(url + '/unsized', '-n', '--into', 'new')
        assert 'Would download → new/unsized · size unknown' in unsized.stderr, unsized
        assert not (directory / 'new').exists()
        downloaded = cp(url + '/a%0Ab?secret=value', '-v', '--into', 'downloads')
        assert r'Downloaded 18 B → "downloads/a\nb"' in downloaded.stderr, downloaded
        assert 'secret' not in downloaded.stderr and not downloaded.stdout
        assert (directory / 'downloads' / 'a\nb').read_bytes() == PAYLOAD
        existing = cp(private, '--as', 'downloads/a\nb', '-n', '--if-exists=keep')
        assert r'Would skip "downloads/a\nb" · destination already exists' in existing.stderr, existing
        assert 'never-print' not in existing.stderr
        quiet = cp(private, '--as', 'downloads/a\nb', '-q', '--if-exists=keep')
        assert not quiet.stdout and not quiet.stderr
        refused = cp(url.replace('://', '://user:do-not-print@') + '/plain?private=123',
                     '--as', target, error='embedded credentials')
        assert 'do-not-print' not in refused.stderr and 'private=123' not in refused.stderr
        count = len(server.requests)
        cp(url + '/start', '--as', target)
        assert target.read_bytes() == PAYLOAD and int(target.stat().st_mtime) == 1_600_000_000
        assert [method for method, _, _ in server.requests[count:]] == ['GET', 'GET']
        cp(url + '/get-only', '--into', 'downloads')
        assert (directory / 'downloads' / 'get-only').read_bytes() == PAYLOAD
        # The length of an error page is not that of the file.
        cp(url + '/get-only-unsized', '--into', 'downloads')
        assert (directory / 'downloads' / 'get-only-unsized').read_bytes() == PAYLOAD
        target.write_bytes(b'keep this file')
        cp(url + '/truncated', '--as', target, error='HTTP download')
        assert target.read_bytes() == b'keep this file'
        assert not list(directory.glob('*.partial'))
        cp(url + '/loop', '--as', target, error='10 redirects')
        assert sum(path.path == '/loop' for _, path, _ in server.requests) == 11
        cp(url + '/plain', '--as', url + '/dest', error='read-only')
        cp('--from', url + '/plain', '--into', 'new', '--dry-run')
        assert not (directory / 'new').exists()
        # A HEAD length still bounds a GET that has none.
        target.write_bytes(b'keep this file')
        cp(url + '/no-validator', '--as', target, error='length differs')
        assert target.read_bytes() == b'keep this file'
        for name, error in (('down', 'returned 503'), ('longer', 'length differs'), ('empty', 'length differs'), ('changed', 'source changed')):
            cp(f'{url}/unsized-{name}', '--as', target, error=error)
            assert target.read_bytes() == b'keep this file'
            # One that serves a single request at a time is done with GET first.
            assert [method for method, _, _ in server.requests[-2:]] == ['GET', 'HEAD']
        # Different redirect fragments name the same resource for the length.
        cp(url + '/fragments', '--as', target, error='length differs')
        assert target.read_bytes() == b'keep this file'
        # HEAD leads to another resource, so its length does not apply.
        count = len(server.requests)
        cp(url + '/split', '--as', target)
        assert target.read_bytes() == PAYLOAD
        assert [(method, path.path) for method, path, _ in server.requests[count:]] == [
            ('GET', '/split'), ('HEAD', '/split'), ('HEAD', '/head-only')]
        # Replacing a set-ID file never publishes a set-ID download.
        target.chmod(0o6755)
        assert target.stat().st_mode & 0o4000
        cp(url + '/plain', '--as', target)
        assert target.read_bytes() == PAYLOAD and target.stat().st_mode & 0o7777 == 0o755
        assert not list(directory.glob('.*syq-tmp*'))
        interrupt(binary, env, directory, url, server)
    else:
        source = ['--from', 's3://bucket', '--s3-version-id', VERSION]
        cp(*source, KEY, '--as', target)
        assert target.read_bytes() == PAYLOAD
        cp(*source, KEY, '--to', 's3://bucket', '--as', 'copy')
        copies = [headers for method, _, headers in server.requests if method == 'PUT']
        assert len(copies) == 1
        src, query = copies[0]['x-amz-copy-source'].split('?', 1)
        assert unquote(src).lstrip('/') == 'bucket/' + KEY and parse_qs(query) == {'versionId': [VERSION]}
        upload = ['out', '--to', 's3://bucket-missing', '--as', 'file']
        count = len(server.requests)
        preview = cp(*upload, '-n')
        assert 'bucket existence and write access' in preview.stdout, preview
        assert [method for method, _, _ in server.requests[count:]] == ['HEAD']
        failed = cp(*upload, error='NoSuchBucket')
        reason = 'S3 upload to s3://bucket-missing failed · bucket does not exist'
        assert reason in failed.stderr and failed.stderr.index(reason) < failed.stderr.index('NoSuchBucket'), failed
        assert failed.returncode == 23 and 'Copy incomplete · 1 error' in failed.stdout, failed
        assert 'Uploaded' not in failed.stdout, failed
        denied = cp('out', '--to', 's3://bucket-denied', '--as', 'file', '-n', error='HTTP 403')
        assert 'S3 inspect s3://bucket-denied failed · access denied' in denied.stderr, denied
        assert 'Preview incomplete · 1 error' in denied.stdout, denied
        cp(*source, '--src-dir', KEY, '--into', 'rejected', error='one exact')
        cp(*source, 'first', 'second', '--into', 'rejected', error='one exact')
        count = len(server.requests)
        cp(*source, 'missing', '--as', target, error='was not found')
        assert not any('list-type' in path.query for _, path, _ in server.requests[count:])
        # A pinned key keeps its exact identity, slash included.
        count = len(server.requests)
        cp(*source, 'reports/', '--as', target, error='trailing /')
        assert len(server.requests) == count
        cp(*source, 'reports', '--as', 'reports')
        assert (directory / 'reports').read_bytes() == b'/bucket/reports'
        cp('--from', 's3://bucket', '--s3-version-id', 'null', 'unversioned', '--as', 'null')
        assert (directory / 'null').read_bytes() == PAYLOAD
        cp('--from', 's3://bucket', '--s3-version-id=null', 'null-multipart',
           '--performance-tuning=s3-part-size=5M', '--as', 'multipart')
        assert (directory / 'multipart').read_bytes() == NULL_BODY
        ranges = [headers['Range'] for method, path, headers in server.requests
                  if method == 'GET' and path.path == '/bucket/null-multipart']
        assert len(ranges) == 2 and all(ranges), ranges
        # A metadata-only copy reads the destination, without the source version pin.
        cp(*source, KEY, '--to', 's3://bucket2', '--as', 'frozen', '--copy-metadata=content-type',
           error='restore is in progress')
        method, path, _ = server.requests[-1]
        assert method == 'HEAD' and path.path == '/bucket2/frozen' and 'versionId' not in parse_qs(path.query)
        # Archived content is refused when it must be read, and explained.
        cp('--from', 's3://bucket', 'cold', '--as', 'cold', error='restore is in progress')
        cp('--from', 's3://bucket', 'frozen', '--as', 'frozen', error='Request a restore')
        assert not (directory / 'cold').exists() and not (directory / 'frozen').exists()
        cp('--from', 's3://bucket', 'cold', '--to', 's3://bucket', '--as', 'copy',
           error='restore is in progress')
        kept = directory / 'kept'
        kept.write_bytes(b'existing')
        count = len(server.requests)
        cp('--from', 's3://bucket', 'frozen', '--as', kept, '--if-exists=keep')
        assert kept.read_bytes() == b'existing'
        assert not any(method == 'GET' for method, _, _ in server.requests[count:])
        cp('--from', 's3://bucket', 'frozen', '--as', 'preview', '--dry-run')
        assert not (directory / 'preview').exists()
        cp('--from', 's3://bucket', 'restored', '--as', 'readable')
        assert (directory / 'readable').read_bytes() == PAYLOAD
        cp('--from', 's3://bucket', 'thawed', '--as', 'thawed')
        assert (directory / 'thawed').read_bytes() == PAYLOAD


def records(text):
    events = [json.loads(line) for line in text.splitlines()]
    assert [r['seq'] for r in events] == list(range(len(events))), events
    assert all(r['schema'] == 'syq.automation' and r['schema_version'] == 4 for r in events)
    assert events[0]['type'] == 'run' and events[0]['mode'] == 'cp'
    assert events[0]['endpoints'] == [{'role': 'destination', 'kind': 'local'}]
    assert events[-2]['type'] == 'progress' and events[-1]['type'] == 'result'
    assert events[-1]['files_transferred'] == events[-2]['files_done']
    assert events[-1]['bytes_transferred'] == events[-2]['bytes_done']
    assert all('src' not in r for r in events)
    return events


def check_failure(failed, size, error_class, os_kind=None):
    events = records(failed.stdout)
    assert failed.returncode == events[-1]['exit_code'] == 1
    assert events[-1]['status'] == 'failed' and events[-1]['errors'] == 1
    assert events[-1]['files_transferred'] == 0 and events[-1]['bytes_transferred'] == size, events
    [operation] = [r for r in events if r['type'] == 'operation_result']
    assert operation['disposition'] == 'failed' and operation['bytes'] == size
    [error] = [r for r in events if r['type'] == 'error']
    for event in (operation, error):
        assert event['class'] == error_class, event
        if os_kind is not None:
            assert event['os_kind'] == os_kind, event


def check_results(cp, url, directory, server):
    # The local destination can include "private", as in macOS temporary paths.
    target = directory / 'private-output'
    signed = url + f'/signed?token={URL_MARKER}#{URL_MARKER}'
    for option in ('--results-fd=2', '--resource-limits=bandwidth=1M,workers=2',
                   '--resource-limits=nice=1', '--resource-limits=bandwidth=bad'):
        invalid = cp(signed, '--as', target, option, error='--')
        assert invalid.returncode == 2 and URL_MARKER not in invalid.stderr
    log = directory / 'results'
    log.write_bytes(b'old')
    cp(signed, '--as', target, '--results', log, error='already exists')
    assert log.read_bytes() == b'old' and not target.exists() and not server.requests
    log.unlink()
    # EOF before the headers is an I/O error. Connecting to a bound port with
    # no listener can time out instead, in which case there is no OS error kind.
    dropped = cp(url + f'/disconnect?signature={URL_MARKER}', '--as', target,
                 '--results-fd=1', error='HTTP source request failed')
    assert server.requests[-1][1].path == '/disconnect'
    check_failure(dropped, 0, 'transport', 'other')
    assert URL_MARKER not in dropped.stdout + dropped.stderr and not target.exists()
    preview = cp('--from', signed, '--into', 'new', '-nv', '--results', log)
    assert not preview.stdout and not (directory / 'new').exists()
    assert URL_MARKER not in log.read_text() + preview.stderr
    events = records(log.read_text())
    [trace] = [r for r in events if r['type'] == 'trace']
    assert trace['dst']['value'] == 'signed' and trace['reason'] == 'destination_missing'
    assert trace['bytes'] == len(PAYLOAD) and events[-1]['bytes_total_known']
    assert events[-1]['dry_run'] and events[-1]['files_transferred'] == 1
    unknown = cp(url + '/unsized', '--as', target, '--results-fd=1', '-nq')
    events = records(unknown.stdout)
    [trace] = [r for r in events if r['type'] == 'trace']
    assert 'bytes' not in trace and not events[-1]['bytes_total_known']
    assert events[-1]['bytes_transferred'] == 0 and not target.exists()
    unsized = cp(url + '/get-only-unsized', '--as', target, '--results-fd=1')
    result = records(unsized.stdout)[-1]
    assert result['bytes_total_known'] and result['bytes_transferred'] == len(PAYLOAD)
    refused = cp(signed, '--as', target, '--if-exists=error', '--results-fd=1', '-n', error='already exists')
    events = records(refused.stdout)
    assert events[-1]['exit_code'] == 1 and events[-1]['errors'] == 1
    assert not any(r['type'] in ('operation_result', 'trace') for r in events)
    live = cp(signed, '--as', target, '--results-fd=1', '--stats', '-v')
    assert URL_MARKER not in live.stdout + live.stderr
    assert '18 bytes in' in live.stderr
    assert target.read_bytes() == PAYLOAD
    events = records(live.stdout)
    [operation] = [r for r in events if r['type'] == 'operation_result']
    assert operation['disposition'] == 'succeeded' and operation['dst']['value'] == ''
    assert events[-1]['status'] == 'success' and events[-1]['bytes_transferred'] == len(PAYLOAD)
    inode = target.stat().st_ino
    for source in (signed, url + '/split'):
        matched = cp(source, '--as', target, '--results-fd=1', '--stats', '--if-exists=error-if-different')
        events = records(matched.stdout)
        assert target.stat().st_ino == inode and '18 bytes in' in matched.stderr
        assert events[-1]['files_transferred'] == events[-1]['bytes_transferred'] == 0
        assert events[-1]['files_unchanged'] == 1 and events[-1]['bytes_unchanged'] == len(PAYLOAD)
        assert events[-2]['files_total'] == events[-2]['files_done'] == 0
        assert not any(r['type'] == 'operation_result' for r in events)
    for options in ([], ['-n']):
        skipped = cp(signed, '--as', target, '--results-fd=1', '--stats', '-q', '--if-exists=keep', *options)
        events = records(skipped.stdout)
        assert not skipped.stderr and events[-1]['files_excluded'] == 1
        assert events[-1]['files_transferred'] == events[-1]['bytes_transferred'] == 0
        assert events[-2]['files_total'] == events[-2]['files_done'] == 0
        assert not any(r['type'] in ('operation_result', 'trace') for r in events)
    failed = cp(url + f'/truncated?sig={URL_MARKER}', '--as', target, '--results-fd=1', error='HTTP download')
    assert URL_MARKER not in failed.stdout + failed.stderr and target.read_bytes() == PAYLOAD
    check_failure(failed, len(PAYLOAD) - 2, 'transport')
    began = time.monotonic()
    capped = cp(url + '/capped', '--as', target, '--resource-limits=bandwidth=512K', '--results-fd=1')
    assert time.monotonic() - began >= 0.85  # one second, less at most 125 ms of credit
    assert records(capped.stdout)[-1]['bytes_transferred'] == 512 << 10
    assert target.read_bytes() == b'x' * (512 << 10)


def interrupt(binary, env, directory, url, server):
    """A signal during the body, or the check after it, removes the private stage."""
    signals = [signal.SIGTERM]
    # An inherited ignored SIGINT stays ignored in syq too.
    if signal.getsignal(signal.SIGINT) is not signal.SIG_IGN:
        signals.append(signal.SIGINT)
    for number, name in [*((number, '/slow') for number in signals), (signal.SIGTERM, '/unsized-stuck')]:
        target = directory / f'interrupted-{number}'
        process = subprocess.Popen([binary, 'cp', url + name, '--as', target], env=env, cwd=directory,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while not list(directory.glob(f'.{target.name}*syq-tmp*')):
                assert process.poll() is None and time.monotonic() < deadline, 'no download stage appeared'
                time.sleep(0.02)
            while name == '/unsized-stuck' and server.requests[-1][0] != 'HEAD':
                assert process.poll() is None and time.monotonic() < deadline, 'no check of the length'
                time.sleep(0.02)
            process.send_signal(number)
            _, stderr = process.communicate(timeout=10)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        assert process.returncode != 0 and 'cancelled' in stderr, stderr
        assert not target.exists() and not list(directory.glob('.*syq-tmp*'))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer(('127.0.0.1', 0), Source) as server:
        server.requests = []
        server.release = Event()
        server.daemon_threads = True
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            check(sys.argv[1], Path(temp).resolve(), server, sys.argv[2])
        finally:
            server.release.set()
            server.shutdown()
            thread.join()
