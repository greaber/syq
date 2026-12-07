"""Loopback HTTP and S3 downloads through the installed command-line entry point."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import parse_qs, unquote, urlsplit

from fake_s3 import Handler, LIST_EMPTY

VERSION = 'v /+?&='
PAYLOAD = b'historical payload'
MODIFIED = 'Sun, 13 Sep 2020 12:26:40 GMT'
KEY = 'folder/snap +%.txt'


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
        if name == '/changed' and self.command == 'GET':
            return self.reply(412)
        if name == '/start':
            return self.reply(307, headers={'Location': '/plain'})
        if name == '/truncated' and self.command == 'GET':
            return self.reply(200, PAYLOAD[:-2], headers, length=len(PAYLOAD))
        if not name.startswith('/bucket'):
            return self.reply(200, PAYLOAD, headers)
        if 'list-type' in parse_qs(path.query):
            return self.reply(200, LIST_EMPTY)
        if name == '/bucket/copy' and self.command == 'PUT':
            return self.reply(200, b'<CopyObjectResult><ETag>"archive"</ETag></CopyObjectResult>')
        if name == '/bucket/' + KEY:
            if parse_qs(path.query).get('versionId') != [VERSION]:
                return self.reply(404)
            return self.reply(200, PAYLOAD, {**headers, 'x-amz-version-id': VERSION, 'x-amz-tagging-count': '0'})
        if name == '/bucket/cold':
            return self.reply(200, PAYLOAD, {**headers, 'x-amz-storage-class': 'DEEP_ARCHIVE',
                                             'x-amz-restore': 'ongoing-request="true"'})
        if name == '/bucket/restored':
            return self.reply(200, PAYLOAD, {**headers, 'x-amz-storage-class': 'GLACIER',
                'x-amz-restore': 'ongoing-request="false", expiry-date="Fri, 31 Dec 9999 00:00:00 GMT"'})
        return self.reply(404)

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

    target = directory / 'out'
    if case == 'http':
        cp(url + '/start', '--as', target)
        assert target.read_bytes() == PAYLOAD and int(target.stat().st_mtime) == 1_600_000_000
        assert server.requests[-1][2]['If-Match'] == '"archive"'
        cp(url + '/get-only', '--into', 'downloads')
        assert (directory / 'downloads' / 'get-only').read_bytes() == PAYLOAD
        cp(url + '/changed', '--as', target, error='source changed')
        target.write_bytes(b'keep this file')
        cp(url + '/truncated', '--as', target, error='HTTP download')
        assert target.read_bytes() == b'keep this file'
        assert not list(directory.glob('*.partial'))
        cp(url + '/loop', '--as', target, error='10 redirects')
        assert sum(path.path == '/loop' for _, path, _ in server.requests) == 11
        cp(url + '/plain', '--as', url + '/dest', error='read-only')
        cp('--from', url + '/plain', '--into', 'new', '--dry-run')
        assert not (directory / 'new').exists()
    else:
        source = ['--from', 's3://bucket', '--s3-version-id', VERSION]
        cp(*source, KEY, '--as', target)
        assert target.read_bytes() == PAYLOAD
        cp(*source, KEY, '--to', 's3://bucket', '--as', 'copy')
        copies = [headers for method, _, headers in server.requests if method == 'PUT']
        assert len(copies) == 1
        src, query = copies[0]['x-amz-copy-source'].split('?', 1)
        assert unquote(src).lstrip('/') == 'bucket/' + KEY and parse_qs(query) == {'versionId': [VERSION]}
        cp(*source, '--src-dir', KEY, '--into', 'rejected', error='one exact')
        cp(*source, 'first', 'second', '--into', 'rejected', error='one exact')
        count = len(server.requests)
        cp(*source, 'missing', '--as', target, error='was not found')
        assert not any('list-type' in path.query for _, path, _ in server.requests[count:])
        cp('--from', 's3://bucket', 'cold', '--as', target, error='restore is in progress')
        cp('--from', 's3://bucket', 'restored', '--as', 'readable')
        assert (directory / 'readable').read_bytes() == PAYLOAD


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer(('127.0.0.1', 0), Source) as server:
        server.requests = []
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            check(sys.argv[1], Path(temp).resolve(), server, sys.argv[2])
        finally:
            server.shutdown()
            thread.join()
