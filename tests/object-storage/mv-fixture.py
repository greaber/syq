#!/usr/bin/env python3
"""syq mv against an in-memory S3 bucket on loopback HTTP.

Usage: mv-fixture.py SYQ CASE. Needs no credentials, packages or remote
services. The bucket keeps whole objects in memory and answers the requests
these commands make; scripts/test-s3.py covers a real S3 server.
"""
import collections
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import fake_s3

SYQ = str(Path(sys.argv[1]).resolve())
CASE = sys.argv[2]
BUCKET = 'bucket'
OBJECTS = {}
# Each object's x-amz-meta-* headers, as stored.
META = {}
UPLOADS = {}
# A key whose first download or copy changes an object: (key, data), or None as
# data to delete it.
ON_GET = {}
# The objects that were stored a second after the others.
LATER = set()
# Whether the service renames objects, as Tigris does. Another one may take the request
# for an upload of nothing, so nobody may send it there. Which objects it has renamed,
# what it does to some, by the key of the source: 'lose' the answer, 'fail', or call a
# function instead and be busy. And functions that it calls before it renames some.
RENAMES = {'known': False, 'done': [], 'trouble': {}, 'before': {}}
# A prefix whose second listing leaves out an object: its key. Of a move's
# sources, the removal asks for the first and the third, and the copy for that.
LEFT_OUT = {}
LISTED = collections.Counter()
# A key whose first upload calls a function.
ON_PUT = {}
# The keys of every deletion, and functions to call before one.
DELETED = []
ON_DELETE = {}
# A batch can succeed for some keys while the store refuses others.
DENY_DELETE = set()
# How often each key's metadata was asked for.
HEADS = collections.Counter()
# Metadata requests being answered, and how many the service takes at once.
# It answers none before it has refused as many, which is too many of the
# first 32 to pass for chance.
ACTIVE = {'now': 0, 'most': None, 'refused': 0}
HAS_REFUSED = threading.Event()
# The most entries on a page of a listing, how many pages were asked for, and
# which of them do not say whether the listing goes on: one by its number, or
# 'all'.
PAGES = {'size': None, 'asked': 0, 'unsaid': None}
LOCK = threading.Lock()
# Set as the trouble of a rename, this tells that the service has asked for a long wait.
BUSY = threading.Event()


class Unreadable(bytes):
    """An object that may be deleted, but not looked at."""


def etag(data):
    return '"' + hashlib.md5(data).hexdigest() + '"'


def object_headers(key, data):
    headers = {'ETag': etag(data), 'Last-Modified': f'Sun, 13 Sep 2020 12:26:4{int(key in LATER)} GMT'}
    headers.update(META.get(key, {}))
    return headers


def read_once(key):
    if key in ON_GET:
        changed, contents = ON_GET.pop(key)
        if contents is None:
            del OBJECTS[changed]
        else:
            if OBJECTS.get(changed) == contents:
                LATER.add(changed)
            OBJECTS[changed] = contents


def metadata(headers):
    return {name.lower(): value for name, value in headers.items()
            if name.lower().startswith('x-amz-meta-')}


class Handler(fake_s3.Handler):
    protocol_version = 'HTTP/1.1'

    def target(self):
        url = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(url.path)
        assert path == '/' + BUCKET or path.startswith('/' + BUCKET + '/'), path
        return path[len(BUCKET) + 2:], urllib.parse.parse_qs(url.query, keep_blank_values=True)

    def do_HEAD(self):
        key, _ = self.target()
        with LOCK:
            HEADS[key] += 1
            refused = ACTIVE['most'] is not None and ACTIVE['now'] >= ACTIVE['most']
            ACTIVE['now'] += 1
            ACTIVE['refused'] += refused
            if refused and ACTIVE['refused'] == ACTIVE['most']:
                HAS_REFUSED.set()
            data = OBJECTS.get(key)
            headers = object_headers(key, data) if data is not None else None
        if ACTIVE['most'] is not None and not refused:
            HAS_REFUSED.wait(10)
            time.sleep(0.05)
        with LOCK:
            ACTIVE['now'] -= 1
        if refused:
            self.reply(503)
            return
        if data is None:
            self.reply(404)
            return
        if isinstance(data, Unreadable):
            self.reply(403)
            return
        self.reply(200, headers=headers, length=len(data))

    def do_GET(self):
        key, query = self.target()
        if 'list-type' in query:
            self.list(query)
            return
        with LOCK:
            # Refuse only what comes before the first download, so that a
            # move's removal is refused in its lookups before the copy.
            ACTIVE['most'] = None
            data = OBJECTS.get(key)
            headers = object_headers(key, data) if data is not None else None
            read_once(key)
        if data is None:
            self.reply(404, b'<Error><Code>NoSuchKey</Code></Error>')
            return
        if 'Range' in self.headers:
            start, end = self.headers['Range'].removeprefix('bytes=').split('-')
            start, end = int(start), min(int(end), len(data) - 1)
            headers['Content-Range'] = f'bytes {start}-{end}/{len(data)}'
            self.reply(206, data[start:end + 1], headers)
        else:
            self.reply(200, data, headers)

    def list(self, query):
        prefix = query.get('prefix', [''])[0]
        delimiter = query.get('delimiter', [''])[0]
        after = query.get('start-after', [''])[0] or query.get('continuation-token', [''])[0]
        with LOCK:
            LISTED[prefix] += 1
            missing = LEFT_OUT.get(prefix) if LISTED[prefix] == 2 else None
            keys = sorted(key for key in OBJECTS
                          if key.startswith(prefix) and key > after and key != missing)
            PAGES['asked'] += 1
            unsaid = PAGES['unsaid'] in ('all', PAGES['asked'])
            size = PAGES['size']
        contents, prefixes = [], []
        ending = '<IsTruncated>false</IsTruncated>'
        for key in keys:
            rest = key[len(prefix):]
            common = prefix + rest.split(delimiter)[0] + delimiter if delimiter and delimiter in rest else None
            if common in prefixes:
                continue
            if len(contents) + len(prefixes) == size:
                ending = ('<IsTruncated>true</IsTruncated>'
                          f'<NextContinuationToken>{escape(last)}</NextContinuationToken>')
                break
            # What a next page starts after: this key, or all below this prefix.
            last = common + chr(0x10ffff) if common else key
            if common:
                prefixes.append(common)
                continue
            with LOCK:
                data = OBJECTS[key]
            contents.append(f'<Contents><Key>{escape(key)}</Key><Size>{len(data)}</Size>'
                            f'<ETag>{escape(etag(data))}</ETag>'
                            f'<LastModified>2020-09-13T12:26:4{int(key in LATER)}.000Z</LastModified></Contents>')
        body = ('<ListBucketResult>' + ('' if unsaid else ending)
                + ''.join(contents)
                + ''.join(f'<CommonPrefixes><Prefix>{escape(p)}</Prefix></CommonPrefixes>' for p in prefixes)
                + f'<KeyCount>{len(contents) + len(prefixes)}</KeyCount></ListBucketResult>')
        self.reply(200, body.encode())

    def do_PUT(self):
        key, query = self.target()
        data = self.body()
        if 'renameObject' in query:
            self.rename(key)
            return
        if 'uploadId' in query:
            assert not self.headers.get('x-amz-copy-source'), 'part copies are not modeled'
            with LOCK:
                UPLOADS[query['uploadId'][0]][int(query['partNumber'][0])] = data
            self.reply(200, headers={'ETag': etag(data)})
            return
        if self.headers.get('x-amz-copy-source'):
            self.copy(key)
            return
        with LOCK:
            uploaded = ON_PUT.pop(key, None)
            if uploaded:
                uploaded()
            if self.headers.get('If-None-Match') == '*' and key in OBJECTS:
                self.reply(412, b'<Error><Code>PreconditionFailed</Code></Error>')
                return
            OBJECTS[key] = data
            META[key] = metadata(self.headers)
        self.reply(200, headers={'ETag': etag(data)})

    def rename(self, key):
        assert RENAMES['known'], 'this service does not rename objects'
        source = urllib.parse.unquote(self.headers['x-amz-rename-source'])
        assert not source.startswith('/'), source
        refuse = lambda status, code: self.reply(status, f'<Error><Code>{code}</Code></Error>'.encode())
        RENAMES['before'].pop(source, lambda: None)()
        with LOCK:
            trouble = RENAMES['trouble'].get(source)
            if callable(trouble):
                del RENAMES['trouble'][source]
                trouble()
                self.reply(503, b'<Error><Code>SlowDown</Code></Error>', {'Retry-After': '20'}
                           if trouble == BUSY.set else {})
                return
            if trouble == 'fail':
                refuse(403, 'AccessDenied')
                return
            if source not in OBJECTS:
                refuse(404, 'NoSuchKey')
                return
            if self.headers['x-amz-rename-source-if-match'] != etag(OBJECTS[source]) or (
                    self.headers.get('If-None-Match') == '*' and key in OBJECTS):
                refuse(412, 'PreconditionFailed')
                return
            OBJECTS[key] = OBJECTS.pop(source)
            META[key] = META.pop(source, {})
            RENAMES['done'].append(source)
            if trouble == 'lose':
                del RENAMES['trouble'][source]
                refuse(503, 'ServiceUnavailable')
                return
        self.reply(200)

    def copy(self, key):
        """CopyObject within this bucket; part copies are not modeled."""
        source = urllib.parse.unquote(self.headers['x-amz-copy-source'].split('?')[0]).lstrip('/')
        bucket, _, source = source.partition('/')
        assert bucket == BUCKET, bucket
        with LOCK:
            data = OBJECTS.get(source)
            if data is None:
                self.reply(404, b'<Error><Code>NoSuchKey</Code></Error>')
                return
            expected = self.headers.get('x-amz-copy-source-if-match')
            if expected is not None and expected != etag(data):
                self.reply(412, b'<Error><Code>PreconditionFailed</Code></Error>')
                return
            if self.headers.get('x-amz-metadata-directive', 'COPY').upper() == 'REPLACE':
                META[key] = metadata(self.headers)
            else:
                META[key] = dict(META.get(source, {}))
            OBJECTS[key] = data
            read_once(source)
        self.reply(200, f'<CopyObjectResult><ETag>{escape(etag(data))}</ETag>'
                        '<LastModified>2020-09-13T12:26:40.000Z</LastModified>'
                        '</CopyObjectResult>'.encode())

    def do_POST(self):
        key, query = self.target()
        data = self.body()
        if 'uploads' in query:
            upload = uuid.uuid4().hex
            with LOCK:
                UPLOADS[upload] = {'meta': metadata(self.headers)}
            self.reply(200, f'<InitiateMultipartUploadResult><UploadId>{upload}</UploadId>'
                            '</InitiateMultipartUploadResult>'.encode())
        elif 'uploadId' in query:
            with LOCK:
                parts = UPLOADS.pop(query['uploadId'][0])
                META[key] = parts.pop('meta')
                OBJECTS[key] = b''.join(parts[number] for number in sorted(parts))
                tag = etag(OBJECTS[key])
            self.reply(200, f'<CompleteMultipartUploadResult><ETag>{escape(tag)}</ETag>'
                            '</CompleteMultipartUploadResult>'.encode())
        elif 'delete' in query:
            # Not every service that is not AWS takes this. Google refuses the batch.
            assert b'ETag' not in data, data
            names = [element.text or '' for element in ET.fromstring(data).iter()
                     if element.tag.endswith('Key')]
            outcomes = []
            with LOCK:
                for name in names:
                    if name in DENY_DELETE:
                        outcomes.append(f'<Error><Key>{escape(name)}</Key><Code>AccessDenied</Code>'
                                        '<Message>Delete denied</Message></Error>')
                        continue
                    DELETED.append(name)
                    OBJECTS.pop(name, None)
                    META.pop(name, None)
                    outcomes.append(f'<Deleted><Key>{escape(name)}</Key></Deleted>')
            self.reply(200, ('<DeleteResult>' + ''.join(outcomes) + '</DeleteResult>').encode())
        else:
            self.reply(400)

    def do_DELETE(self):
        key, query = self.target()
        expected = self.headers.get('If-Match')
        ON_DELETE.pop(key, lambda: None)()
        with LOCK:
            if 'uploadId' in query:
                UPLOADS.pop(query['uploadId'][0], None)
            elif expected and (key not in OBJECTS or expected != etag(OBJECTS[key])):
                # Where old versions are kept, it says the same if the object is gone.
                self.reply(412, b'<Error><Code>PreconditionFailed</Code></Error>')
                return
            else:
                # Not every service takes a condition here.
                assert bool(expected) == ('SYQ_TEST_S3_KNOWN_AS' in ENV), expected
                DELETED.append(key)
                OBJECTS.pop(key, None)
                META.pop(key, None)
        self.reply(204)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    # Lookups side by side connect at once. One that finds the default queue
    # of five full tries again after a second.
    request_queue_size = 128


def run(args, data=None, success=True, timeout=60):
    result = subprocess.run([SYQ, *args], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, env=ENV, cwd=TEMP)
    assert (result.returncode == 0) == success, (args, result.returncode, result.stderr.decode(errors='replace'))
    return result


def connection(port):
    return ['--s3-endpoint', f'http://127.0.0.1:{port}', '--s3-region', 'us-east-1', '--s3-retries=1']


def stand_in_for_ssh():
    # The remote half runs the same executable without storage credentials.
    # The ssh command ends in the shell command for the server.
    ssh = Path(TEMP, 'ssh')
    ssh.write_text("""#!/bin/sh
for arg do
    if [ "$arg" = "-O" ]; then exit 1; fi
done
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
exec /bin/sh -c "$arg"
""")
    ssh.chmod(0o700)
    ENV['PATH'] = TEMP + os.pathsep + ENV['PATH']


def changed_during_comparison(s3):
    stand_in_for_ssh()
    key = 'moving/source'
    target = Path(TEMP, 'target')
    for destination in ([], ['--to', 'server', '--syq-path', SYQ]):
        OBJECTS[key] = b'first'
        ON_GET[key] = (key, b'later')
        target.write_bytes(b'local')
        os.utime(target, (10, 10))
        run(['mv', '--from', 's3://bucket', *s3, '--src-non-dir', key,
             *destination, '--as', 'target'], success=False)
        assert OBJECTS[key] == b'later'
        assert target.read_bytes() == b'local'


def denied_removal(s3):
    OBJECTS.update({'pair/keep': b'protected', 'pair/go': b'other'})
    DENY_DELETE.add('pair/keep')
    args = ['mv', '--from', 's3://bucket', *s3, '--src-dir', 'pair', '--into', 'out', '--results-fd=1']
    result = run(args, success=False)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    summary = records[-1]
    assert summary['type'] == 'result' and summary['mode'] == 'mv', records
    assert result.returncode == summary['exit_code'] == 23 and summary['status'] == 'partial', records
    assert summary['copy_status'] == 'success' and summary['removal_status'] == 'partial', records
    assert summary['files_transferred'] == 2 and summary['entries_kept'] == 0, records
    assert summary['entries_removed'] == summary['entries_failed'] == 1, records
    assert sorted((r['path']['value'], r['disposition']) for r in records if r['type'] == 'removal_result') == [
        ('pair/go', 'removed'), ('pair/keep', 'failed')], records
    assert [r['phase'] for r in records if r['type'] == 'error'] == ['removal'], records
    assert OBJECTS == {'pair/keep': b'protected'}, OBJECTS

    def check_destination():
        assert Path(TEMP, 'out/pair/keep').read_bytes() == b'protected'
        assert Path(TEMP, 'out/pair/go').read_bytes() == b'other'

    check_destination()
    DENY_DELETE.clear()
    retry = json.loads(run(args).stdout.splitlines()[-1])
    assert retry['removal_status'] == 'success' and retry['entries_removed'] == 1, retry
    assert retry['files_transferred'] == 0 and retry['files_unchanged'] == 1, retry
    assert not OBJECTS and sorted(DELETED) == ['pair/go', 'pair/keep'], DELETED
    check_destination()


def linked_results(s3):
    log = Path(TEMP, 'log')
    alias = Path(TEMP, 'alias')
    log.touch()
    os.link(log, alias)
    OBJECTS['key'] = b'data'
    source = ['--from', 's3://bucket', '--src-non-dir', 'key']
    destination = ['--to', 's3://bucket']
    with log.open('ab') as output:
        def move(*args):
            return subprocess.run([SYQ, 'mv', *s3, *args, '--as', 'saved', '--results-fd=1'],
                                  stdout=output, stderr=subprocess.PIPE, timeout=30, cwd=TEMP, env=ENV)

        # Either local endpoint needs the check.
        original = Path(TEMP, 'original')
        original.write_bytes(b'local')
        upload = move('original', *destination)
        assert upload.returncode == 1 and not alias.read_bytes(), upload.stderr
        assert original.read_bytes() == b'local' and 'saved' not in OBJECTS
        download = move(*source)
        assert download.returncode == 1 and not alias.read_bytes(), download.stderr
        assert OBJECTS['key'] == b'data' and not Path(TEMP, 'saved').exists()

        # Between two remote endpoints the local log cannot be part of the move.
        remote = move(*source, *destination)
        assert remote.returncode == 0, remote.stderr
    assert json.loads(alias.read_bytes().splitlines()[-1])['entries_removed'] == 1
    assert 'key' not in OBJECTS and OBJECTS['saved'] == b'data'


def mv_case(s3):
    tree = Path(TEMP, 'outgoing')
    (tree / 'sub').mkdir(parents=True)
    (tree / 'one').write_bytes(b'first')
    (tree / 'sub' / 'two').write_bytes(b'second')
    run(['mv', '--src-dir', 'outgoing', '--to', 's3://bucket', *s3, '--into', 'moved'])
    assert not tree.exists()
    assert OBJECTS['moved/outgoing/one'] == b'first'
    assert OBJECTS['moved/outgoing/sub/two'] == b'second'
    # And back again: the objects are removed only after the download.
    run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'moved/outgoing', '--into', 'back'])
    assert Path(TEMP, 'back', 'outgoing', 'sub', 'two').read_bytes() == b'second'
    assert not any(key.startswith('moved/outgoing/') for key in OBJECTS), OBJECTS.keys()
    # Between a server and the bucket, where the copy runs on the server.
    stand_in_for_ssh()
    (tree / 'sub').mkdir(parents=True)
    (tree / 'sub' / 'two').write_bytes(b'second')
    server = ['--syq-path', SYQ]
    run(['mv', '--from', 'server', *server, '--src-dir', 'outgoing', '--to', 's3://bucket', *s3,
         '--into', 'there'])
    assert not tree.exists()
    assert OBJECTS['there/outgoing/sub/two'] == b'second'
    run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'there/outgoing',
         '--to', 'server', *server, '--into', 'here'])
    assert Path(TEMP, 'here', 'outgoing', 'sub', 'two').read_bytes() == b'second'
    assert not any(key.startswith('there/') for key in OBJECTS), OBJECTS.keys()
    # A key added under the sources once the copy is downloading stays: the
    # move lists its sources before the copy and removes only those.
    OBJECTS['growing/one'] = b'one'
    ON_GET['growing/one'] = ('growing/added', b'added')
    result = run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'growing', '--into', 'grown',
                  '--results-fd=1'])
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert all(r['schema_version'] == 6 and r['type'] != 'move_sources' for r in records)
    assert [r['path']['value'] for r in records if r['type'] == 'source_kept'] == ['growing/added'], records
    assert records[-1]['entries_removed'] == records[-1]['entries_kept'] == 1, records
    assert records[-1]['copy_status'] == records[-1]['removal_status'] == 'success', records
    assert Path(TEMP, 'grown', 'growing', 'one').read_bytes() == b'one'
    assert 'growing/one' not in OBJECTS, OBJECTS.keys()
    assert OBJECTS['growing/added'] == b'added', OBJECTS.keys()
    assert not Path(TEMP, 'grown', 'growing', 'added').exists()
    assert b'kept 1 entry added, changed, replaced or moved in the sources during the move' in result.stderr, result.stderr
    assert b'growing/added' in result.stderr, result.stderr
    # An object that the listing of the copy leaves out is not copied, and stays.
    # So does the marker of a prefix, although the copy also lists what that
    # holds: that does not take the marker along.
    OBJECTS.update({'away/one': b'one', 'away/other': b'other', 'away/sub/': b'', 'away/sub/two': b'two'})
    sources = ['--from', 's3://bucket', *s3, '--src-dir', 'away', '--srcs-in', 'away/sub']
    for left_out, home in ('away/other', 'home1'), ('away/sub/', 'home2'):
        there = {key: data for key, data in OBJECTS.items() if key.startswith('away/')}
        LISTED.clear()
        LEFT_OUT['away/'] = left_out
        result = run(['mv', *sources, '--into', home])
        assert LISTED['away/'] == 3, LISTED
        copied = {str(path.relative_to(TEMP)) for path in Path(TEMP, home).rglob('*') if path.is_file()}
        expected = {f'{home}/{key}' for key in there if key not in (left_out, 'away/sub/')}
        assert copied == expected | {f'{home}/two'}, copied
        assert [key for key in OBJECTS if key.startswith('away/')] == [left_out], OBJECTS.keys()
        assert left_out.encode() in result.stderr, result.stderr
        OBJECTS.update(there)
    LEFT_OUT.clear()
    # Also if nothing else was there.
    OBJECTS.update({'lone/': b'', 'lone/one': b'one'})
    LISTED.clear()
    LEFT_OUT['lone/'] = 'lone/one'
    result = run(['mv', '--from', 's3://bucket', *s3, '--srcs-in', 'lone', '--into', 'lone'])
    assert OBJECTS['lone/one'] == b'one' and b'lone/one' in result.stderr, result.stderr
    LEFT_OUT.clear()
    # A prefix that holds nothing but its marker keeps that.
    OBJECTS['hollow/'] = b''
    run(['mv', '--from', 's3://bucket', *s3, '--srcs-in', 'hollow', '--into', 'hollow'])
    assert 'hollow/' in OBJECTS, OBJECTS.keys()
    # The removal looks a named key up again after the copy. What was created
    # beneath it since was not selected, and stays. One that someone else has
    # deleted is not deleted again.
    HEADS.clear()
    DELETED.clear()
    names = [f'named/{i}' for i in range(40)]
    OBJECTS.update({name: name.encode() for name in names})
    ON_GET['named/0'] = ('named/0/beneath', b'beneath')
    ON_GET['named/1'] = ('named/1', None)
    run(['mv', '--from', 's3://bucket', *s3, '--src-non-dirs', *names, '--into', 'named'])
    assert all(Path(TEMP, name).read_bytes() == name.encode() for name in names)
    assert [key for key in OBJECTS if key.startswith('named/')] == ['named/0/beneath'], OBJECTS.keys()
    assert sorted(DELETED) == sorted(set(names) - {'named/1'}), DELETED
    assert HEADS == {name: 3 for name in names}, HEADS
    # A source that cannot be looked up any more ends the removal before it
    # deletes anything.
    DELETED.clear()
    names = [f'replaced/{i}' for i in range(40)]
    OBJECTS.update({name: name.encode() for name in names})
    ON_GET['replaced/1'] = ('replaced/1', Unreadable(b'newer'))
    run(['mv', '--from', 's3://bucket', *s3, '--src-non-dirs', *names, '--into', 'replaced'], success=False)
    assert not DELETED, DELETED
    assert OBJECTS['replaced/1'] == b'newer'
    assert all(name in OBJECTS for name in names), OBJECTS.keys()
    # The removal's lookups before the copy slow down when the service refuses
    # them. Only the copy, which reports for itself, reads objects.
    names = [f'refused/{i}' for i in range(60)]
    OBJECTS.update({name: name.encode() for name in names})
    ACTIVE['most'] = 4
    ENV['SYQ_S3_DIAGNOSTICS'] = '1'
    patient = ['--s3-retries=10' if option == '--s3-retries=1' else option for option in s3]
    result = run(['mv', '--from', 's3://bucket', *patient, '--src-non-dirs', *names,
                  '--into', 'refused'])
    del ENV['SYQ_S3_DIAGNOSTICS']
    reports = [line for line in result.stderr.splitlines() if line.startswith(b'S3_DIAGNOSTICS')]
    removal, = [line for line in reports if b'"GetObject"' not in line]
    events = json.loads(removal.removeprefix(b'S3_DIAGNOSTICS '))['events']
    limits = [event['limit'] for event in events if event.get('phase') == 'request_pressure']
    assert limits and min(limits) < 32, removal[-2000:]
    assert not any(key.startswith('refused/') for key in OBJECTS), OBJECTS.keys()
    # A named S3 source must say whether it is a prefix, and overlapping keys
    # in one bucket are refused, before anything is copied.
    OBJECTS['keep/x'] = b'x'
    run(['mv', '--from', 's3://bucket', *s3, 'keep/x', '--into', 'local'], success=False)
    run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'keep', '--to', 's3://bucket',
         '--into', 'keep/inner'], success=False)
    assert OBJECTS['keep/x'] == b'x'
    # Without markers, an empty directory would be removed without reaching
    # the bucket.
    (tree / 'empty').mkdir(parents=True)
    run(['mv', '--src-dir', 'outgoing', '--to', 's3://bucket', *s3, '--into', 'none',
         '--s3-directory-markers=none'], success=False)
    assert (tree / 'empty').is_dir()
    assert not any(key.startswith('none/') for key in OBJECTS), OBJECTS.keys()

    # Between two places in one bucket the copy stays server-side. An
    # existing object counts as the same only on content evidence: here
    # syq's metadata gives both the same size and time, so trusting them
    # would delete the only copy of the new contents.
    stored = {'x-amz-meta-syq-format': '1', 'x-amz-meta-syq-kind': 'file',
              'x-amz-meta-syq-mode': '420', 'x-amz-meta-syq-uid': '0', 'x-amz-meta-syq-gid': '0',
              'x-amz-meta-syq-mtime': '1600000000', 'x-amz-meta-syq-mtime-nsec': '0'}
    for contents in (b'old!', b'new!'):
        OBJECTS['pair/x'] = contents
        META['pair/x'] = dict(stored)
        run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'pair', '--to', 's3://bucket',
             '--into', 'kept'])
        assert OBJECTS['kept/pair/x'] == contents, OBJECTS['kept/pair/x']
        assert not any(key.startswith('pair/') for key in OBJECTS), OBJECTS.keys()


def away_during_upload(s3):
    """Once the move has listed its sources, take a file away, and put another
    link in the place of one that it follows. Both are back before they are
    removed, but the upload has seen neither. Only a debug build waits for this."""
    away, aside = Path(TEMP, 'away'), Path(TEMP, 'aside')
    for directory in away, aside:
        directory.mkdir()
    for name in 'one', 'other', 'target', 'another':
        (away / name).write_bytes(name.encode())
    Path(TEMP, 'link').symlink_to('away/target')
    Path(TEMP, 'followed').symlink_to('away/target')
    listed, go_on = Path(TEMP, 'listed'), Path(TEMP, 'go-on')
    ENV.update(SYQ_TEST_HOLD_MOVE_REMOVAL='listing', SYQ_TEST_MOVE_REMOVAL_READY_FILE=str(listed),
               SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE=str(go_on))

    def leave():
        for _ in range(3000):
            if listed.exists():
                break
            time.sleep(0.01)
        (away / 'other').rename(aside / 'other')
        Path(TEMP, 'link').rename(aside / 'link')
        Path(TEMP, 'link').symlink_to('away/another')
        go_on.touch()

    def come_back():
        (aside / 'other').rename(away / 'other')
        (aside / 'link').rename(Path(TEMP, 'link'))

    ON_PUT['moved/away/one'] = come_back
    leaving = threading.Thread(target=leave, daemon=True)
    leaving.start()
    result = run(['mv', '--follow-src', '--src-non-dirs', 'link', 'followed', '--src-dir', 'away',
                  '--to', 's3://bucket', *s3, '--into', 'moved'])
    leaving.join()
    moved = {key: data for key, data in OBJECTS.items() if not key.endswith('/')}
    assert moved == {'moved/away/one': b'one', 'moved/away/target': b'target', 'moved/away/another': b'another',
                     'moved/link': b'another', 'moved/followed': b'target'}, moved
    assert os.listdir(away) == ['other'] and (away / 'other').read_bytes() == b'other'
    assert os.readlink(Path(TEMP, 'link')) == 'away/target'
    assert not Path(TEMP, 'followed').is_symlink()
    for name in 'away/other', 'link':
        assert name.encode() in result.stderr, result.stderr


def replaced_during_move(s3):
    """An object that someone else replaces once it has been copied stays, and so does
    what holds it: to another place, within the bucket, and named by itself."""
    for to in [], ['--to', 's3://bucket']:
        for selector in ['--src-dir', 'tree'], ['--src-non-dirs', 'tree/contents', 'tree/again', 'tree/same']:
            OBJECTS.clear()
            META.clear()
            LATER.clear()
            for made in 'to', 'rest':
                shutil.rmtree(Path(TEMP, made), ignore_errors=True)
            OBJECTS.update({'tree/contents': b'contents', 'tree/again': b'again', 'tree/same': b'same', 'tree/': b''})
            ON_GET.update({'tree/contents': ('tree/contents', b'replaced'), 'tree/again': ('tree/again', b'again')})
            move = ['mv', '--from', 's3://bucket', *s3, *selector, *to, '--into', 'to', '--results-fd=1']
            result = run(move)
            assert not ON_GET, ON_GET
            records = [json.loads(line) for line in result.stdout.splitlines()]
            kept = sorted(r['path']['value'] for r in records if r['type'] == 'source_kept')
            assert kept == ['tree/again', 'tree/contents'], records
            assert records[-1]['entries_kept'] == 2 and records[-1]['removal_status'] == 'success', records
            assert {key: data for key, data in OBJECTS.items() if key.startswith('tree/')} == {
                'tree/': b'', 'tree/contents': b'replaced', 'tree/again': b'again'}, OBJECTS
            assert b'kept 2 entries' in result.stderr, result.stderr
            # Moving what is left takes the new contents along.
            run(['mv', '--from', 's3://bucket', *s3, '--srcs-in', 'tree', *to, '--into', 'rest'])
            assert not any(key.startswith('tree/') and key != 'tree/' for key in OBJECTS), OBJECTS
            first = 'to/tree/contents' if '--src-dir' in selector else 'to/contents'
            moved = [OBJECTS[key] if to else Path(TEMP, key).read_bytes() for key in (first, 'rest/contents')]
            assert moved == [b'contents', b'replaced'], moved


def replaced_before_removal(s3):
    """An object that is replaced right before it is deleted stays, with the markers of
    the directories that hold it, where the service checks its ETag."""
    ENV['SYQ_TEST_S3_KNOWN_AS'] = f'{s3[1]}=t3.storage.dev'
    OBJECTS.update({'tree/': b'', 'tree/one/': b'', 'tree/one/object': b'object', 'tree/other/': b'',
                    'tree/other/gone': b'gone', 'tree/other/object': b'object'})
    ON_DELETE['tree/one/object'] = lambda: OBJECTS.update({'tree/one/object': b'newer!'})
    ON_DELETE['tree/other/gone'] = lambda: OBJECTS.pop('tree/other/gone')
    result = run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'tree', '--into', 'to', '--results-fd=1'])
    assert OBJECTS == {'tree/': b'', 'tree/one/': b'', 'tree/one/object': b'newer!'}, OBJECTS
    assert Path(TEMP, 'to/tree/one/object').read_bytes() == b'object'
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r['path']['value'] for r in records if r['type'] == 'source_kept'] == ['tree/one/object'], records
    assert sorted(r['path']['value'] for r in records if r['type'] == 'removal_result') == [
        'tree/other/', 'tree/other/gone', 'tree/other/object'], records
    assert records[-1]['entries_kept'] == 1 and records[-1]['entries_removed'] == 3, records[-1]
    assert b'kept 1 entry' in result.stderr, result.stderr


def renamed_in_bucket(s3):
    """Within a bucket of a service that can, objects are renamed, and nothing is before
    everything else has succeeded."""
    ENV['SYQ_TEST_S3_KNOWN_AS'] = f'{s3[1]}=t3.storage.dev'
    RENAMES['known'] = True
    sent = {'x-amz-meta-note': 'kept'}
    objects = {'tree/a b+c': b'one', 'tree/sub/two': b'two', 'tree/caf\u00e9%': b'three'}

    def begin(more=()):
        for store in OBJECTS, META, RENAMES['trouble'], RENAMES['before']:
            store.clear()
        DELETED.clear()
        RENAMES['done'].clear()
        OBJECTS.update({**objects, **dict(more)})
        META.update({key: dict(sent) for key in objects})

    def move(*args, success=True):
        result = run(['mv', '--from', 's3://bucket', *s3, *args, '--to', 's3://bucket', '--results-fd=1'],
                     success=success)
        return result, [json.loads(line) for line in result.stdout.splitlines()]

    moved = {key.replace('tree', 'to', 1): data for key, data in objects.items()}
    # A marker is copied and then deleted. What is at the destination is replaced.
    begin({'tree/': b'', 'to/sub/two': b'former'})
    result, records = move('--src-dir', 'tree', '--as', 'to')
    assert OBJECTS == {**moved, 'to/': b''}, OBJECTS
    assert all(META[key] == sent for key in moved), META
    assert sorted(RENAMES['done']) == sorted(objects) and DELETED == ['tree/'], (RENAMES, DELETED)
    assert b'Copied 4 objects' in result.stderr and b'3 of them renamed' in result.stderr, result.stderr
    assert all(r['schema_version'] == 6 and r['type'] != 'move_sources' for r in records)
    def renamed(records):
        return sorted((r['src']['value'], r['disposition'], r.get('replaces')) for r in records
                      if r['type'] == 'rename_result')

    assert [r['src']['value'] for r in records if r['type'] == 'operation_result'] == ['tree/'], records
    assert renamed(records) == [(key, 'renamed', key == 'tree/sub/two') for key in sorted(objects)], records
    counts = {'entries_renamed': 3, 'renames_failed': 0, 'files_transferred': 0, 'bytes_transferred': 0,
              'directories_created': 1, 'entries_removed': 1, 'copy_status': 'success', 'removal_status': 'success'}
    assert {name: records[-1][name] for name in counts} == counts, records[-1]
    # Named ones, one of which the service renames without being heard.
    begin()
    RENAMES['trouble']['tree/a b+c'] = 'lose'
    result, records = move('--src-non-dirs', *objects, '--into-new', 'to')
    assert OBJECTS == {f'to/{key.rsplit("/", 1)[1]}': data for key, data in objects.items()}, OBJECTS
    assert not DELETED, DELETED
    assert b'Renamed 3 objects' in result.stderr and b'missing' not in result.stderr + result.stdout, result
    assert b'Removed' not in result.stderr, result.stderr
    # What is beneath the name of an object has nothing to do with it.
    begin({'tree/sub/two/child': b'child'})
    move('--src-non-dir', 'tree/sub/two', '--into', 'to')
    assert OBJECTS['to/two'] == b'two' and OBJECTS['tree/sub/two/child'] == b'child', OBJECTS
    assert 'tree/sub/two' not in OBJECTS, OBJECTS
    # One that goes to two places has to be copied.
    begin()
    move('--src-dir', 'tree', '--src-non-dir', 'tree/sub/two', '--into', 'to')
    assert OBJECTS == {**{f'to/{key}': data for key, data in objects.items()}, 'to/two': b'two'}, OBJECTS
    assert DELETED == ['tree/sub/two'], DELETED
    # A preview, other metadata, and another bucket's rules need a copy.
    begin()
    run(['mv', '--from', 's3://bucket', *s3, '--src-dir', 'tree', '--to', 's3://bucket', '--as', 'to', '-n'])
    assert OBJECTS == objects and not RENAMES['done'], OBJECTS
    move('--src-dir', 'tree', '--as', 'to', '--s3-header=x-amz-storage-class: GLACIER_IR')
    assert OBJECTS == moved and not RENAMES['done'] and sorted(DELETED) == sorted(objects), (OBJECTS, RENAMES)
    # One that may not be replaced is found before any source goes away.
    begin({'to/sub/two': b'former'})
    result, records = move('--src-dir', 'tree', '--as', 'to', '--if-exists=error-if-different', success=False)
    assert OBJECTS == {**objects, 'to/sub/two': b'former'} and not RENAMES['done'], OBJECTS
    assert b'no source was removed' in result.stderr, result.stderr
    # One that someone replaces or creates just before stays, as does the source.
    for changed, options in ('tree/sub/two', []), ('to/sub/two', ['--if-exists=error-if-different']):
        begin()
        RENAMES['before']['tree/sub/two'] = lambda: OBJECTS.update({changed: b'newer'})
        result, records = move('--src-dir', 'tree', '--as', 'to', *options, success=False)
        assert OBJECTS[changed] == b'newer', OBJECTS
        assert OBJECTS['tree/sub/two'] == (b'newer' if changed.startswith('tree') else b'two'), OBJECTS
        assert ('to/sub/two' in OBJECTS) == changed.startswith('to'), OBJECTS
    # Where the service fails at one, nothing is lost, and what is left can be moved.
    begin()
    RENAMES['trouble']['tree/sub/two'] = 'fail'
    result, records = move('--src-dir', 'tree', '--as', 'to', success=False)
    assert sorted(OBJECTS.values()) == sorted(objects.values()) and 'tree/sub/two' in OBJECTS, OBJECTS
    assert b'no source was removed' not in result.stderr, result.stderr
    assert b'some can be at the destination already' in result.stderr, result.stderr
    assert renamed(records) == [('tree/a b+c', 'renamed', False), ('tree/caf\u00e9%', 'renamed', False),
                                ('tree/sub/two', 'failed', None)], records
    assert records[-1]['status'] == 'partial' and records[-1]['removal_status'] == 'not_started', records
    assert records[-1]['entries_renamed'] == 2 and records[-1]['renames_failed'] == 1, records
    RENAMES['trouble'].clear()
    move('--src-dir', 'tree', '--as', 'to')
    assert OBJECTS == moved, OBJECTS
    # An object with the same contents that was there before is no sign of success.
    begin({'to/sub/two': b'two'})
    META['to/sub/two'] = {'x-amz-meta-note': 'former'}
    RENAMES['trouble']['tree/sub/two'] = lambda: OBJECTS.pop('tree/sub/two')
    result, records = move('--src-dir', 'tree', '--as', 'to', success=False)
    assert not RENAMES['trouble'] and ('tree/sub/two', 'failed', None) in renamed(records), records
    # One that waits for another attempt ends at once when the move is cancelled.
    begin()
    RENAMES['trouble']['tree/sub/two'] = BUSY.set
    waiting = subprocess.Popen([SYQ, 'mv', '--from', 's3://bucket', *s3, '--src-dir', 'tree', '--to', 's3://bucket',
                                '--as', 'to'], env=ENV, cwd=TEMP, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    assert BUSY.wait(30)
    time.sleep(0.5)
    waiting.send_signal(signal.SIGINT)
    began = time.monotonic()
    said = waiting.communicate(timeout=30)[1]
    assert time.monotonic() - began < 8 and waiting.returncode, (time.monotonic() - began, said)
    assert sorted(OBJECTS.values()) == sorted(objects.values()) and 'tree/sub/two' in OBJECTS, OBJECTS
    assert b'no source was removed' not in said, said
    # A source that was renamed is not missing when others have to be removed.
    begin({'tree/': b'', 'lone': b'lone'})
    result, records = move('--src-dir', 'tree', '--src-non-dir', 'lone', '--into', 'to')
    assert OBJECTS['to/lone'] == b'lone' and DELETED == ['tree/'], (OBJECTS, DELETED)
    assert [r['status'] for r in records if r['type'] == 'selection_result'] == ['resolved'], records
    assert b'0 paths missing' in result.stderr, result.stderr


def written_to_after_upload(s3):
    """Write to files that have been uploaded and wait to be removed: they stay,
    also if they are as large as before. Only a debug build waits for this."""
    stand_in_for_ssh()
    tree = Path(TEMP, 'written')
    ready, go_on = Path(TEMP, 'ready'), Path(TEMP, 'go-on')
    held = dict(SYQ_TEST_HOLD_MOVE_REMOVAL='removal', SYQ_TEST_MOVE_REMOVAL_READY_FILE=str(ready),
                SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE=str(go_on))

    def write():
        for _ in range(3000):
            if ready.exists():
                break
            time.sleep(0.01)
        (tree / 'same').write_bytes(b'SAME')
        (tree / 'grows').write_bytes(b'grows more')
        go_on.touch()

    for source in [], ['--from', 'server', '--syq-path', SYQ]:
        tree.mkdir(exist_ok=True)
        for name in 'same', 'grows', 'untouched':
            (tree / name).write_bytes(name.encode())
            os.utime(tree / name, (10, 10))
        ENV.update(held)
        writing = threading.Thread(target=write, daemon=True)
        writing.start()
        move = ['mv', *source, '--src-dir', 'written', '--to', 's3://bucket', *s3, '--into', 'moved']
        result = run(move)
        writing.join()
        for name in 'same', 'grows', 'untouched':
            assert OBJECTS[f'moved/written/{name}'] == name.encode(), OBJECTS
        assert sorted(os.listdir(tree)) == ['grows', 'same'], result.stderr
        assert (tree / 'same').read_bytes() == b'SAME'
        assert (tree / 'grows').read_bytes() == b'grows more'
        assert b'kept 2 entries' in result.stderr, result.stderr
        # Another move takes them.
        for name in held:
            del ENV[name]
        run(move)
        assert not tree.exists()
        assert OBJECTS['moved/written/same'] == b'SAME'
        assert OBJECTS['moved/written/grows'] == b'grows more'
        ready.unlink()
        go_on.unlink()


def undecided(s3):
    """Leave out whether a listing goes on, once in each page that a command
    asks for and then in all. The command must still do all it says, or fail
    and lose nothing: more objects may follow, and it must not take them for
    gone, or not mention that it left them out."""
    local = Path(TEMP, 'local')
    names = [f'{directory}/{i}' for directory in ('a', 'b', 'c') for i in range(3)] + ['top']
    here = lambda: {str(path.relative_to(local)): path.read_bytes()
                    for path in local.rglob('*') if path.is_file()}
    there = lambda prefix: {key.removeprefix(prefix): data for key, data in OBJECTS.items()
                            if key.startswith(prefix)}
    wanted = {name: name.encode() for name in names}
    old = {'a/old': b'old', 'old': b'old'}
    everything = wanted | old

    def reset(files, source, destination):
        shutil.rmtree(local, ignore_errors=True)
        local.mkdir()
        for name, data in files.items():
            (local / name).parent.mkdir(exist_ok=True)
            (local / name).write_bytes(data)
        OBJECTS.clear()
        META.clear()
        OBJECTS.update({'src/' + name: data for name, data in source.items()})
        OBJECTS.update({'dst/' + name: data for name, data in destination.items()})

    bucket = ['s3://bucket', *s3]
    cases = {
        'download that prunes': (
            ['cp', '--from', *bucket, '--srcs-in', 'src', '--into', 'local', '--prune'],
            (everything, wanted, {}), lambda: here() == wanted, lambda: here() == everything),
        'download': (
            ['cp', '--from', *bucket, '--srcs-in', 'src', '--into', 'local'],
            ({}, wanted, {}), lambda: here() == wanted, lambda: True),
        'move': (
            ['mv', '--from', *bucket, '--srcs-in', 'src', '--into', 'local'],
            ({}, wanted, {}), lambda: here() == wanted and not there('src/'),
            lambda: there('src/') == wanted),
        'removal': (
            ['rm', '--on', *bucket, '--src-dir', 'src'],
            ({}, wanted, {}), lambda: not there('src/'), lambda: there('src/') == wanted),
        'copy in the bucket that prunes': (
            ['cp', '--from', *bucket, '--srcs-in', 'src', '--to', 's3://bucket', '--into', 'dst', '--prune'],
            ({}, wanted, everything), lambda: there('dst/') == wanted,
            lambda: there('dst/') == everything),
        'upload that prunes': (
            ['cp', '--srcs-in', 'local', '--to', *bucket, '--into', 'dst', '--prune',
             '--s3-directory-markers=none'],
            (wanted, {}, everything), lambda: there('dst/') == wanted,
            lambda: there('dst/') == everything),
        'upload': (
            ['cp', '--srcs-in', 'local', '--to', *bucket, '--into', 'dst',
             '--s3-directory-markers=none'],
            (wanted, {}, old), lambda: there('dst/') == everything, lambda: False),
    }
    PAGES['size'] = 4
    for name, (command, state, done, safe) in cases.items():
        # With 1, syq takes this service to list in byte order, and lists in
        # other ways.
        for order in ('0', '1'):
            ENV['SYQ_TEST_S3_DIVIDE_LISTINGS'] = order
            failures = 0
            page = 1
            while True:
                reset(*state)
                PAGES.update(asked=0, unsaid=page)
                result = subprocess.run([SYQ, *command], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=60, env=ENV, cwd=TEMP)
                said = result.stderr.decode(errors='replace')
                case = (name, order, page, result.returncode, said)
                assert done() if result.returncode == 0 else safe(), (case, here(), OBJECTS)
                if result.returncode:
                    failures += 1
                    assert 'incomplete S3 listing: the service did not say' in said, case
                    # A copy that only lacks the listing of its destination
                    # goes on without deleting.
                    deletes = name == 'removal' or name.endswith('prunes')
                    kept = 'nothing was deleted' in said or 'skipping deletions' in said
                    assert not deletes or kept, case
                if page == 'all':
                    break
                # One more run finds no page left to spoil.
                if PAGES['asked'] < page:
                    assert result.returncode == 0, case
                    page = 'all'
                else:
                    page += 1
            assert (result.returncode == 0) == (name == 'upload'), case
            assert (failures > 1) == (name != 'upload'), (case, failures)


def unread(s3):
    """A cancelled move ends although nobody reads what it says, on a full pipe
    in which a write fails instead of waiting for room."""
    OBJECTS.update({f'moved/{index}': b'x' for index in range(20)})
    for sent in (signal.SIGTERM, signal.SIGINT):
        LISTED.clear()
        reader, writer = os.pipe()
        os.set_blocking(writer, False)
        # Single bytes last: more fails while there is room for less.
        for size in (4096, 1):
            try:
                while True:
                    os.write(writer, b'.' * size)
            except BlockingIOError:
                pass
        child = subprocess.Popen(
            [SYQ, 'mv', '--from', 's3://bucket', *s3, '--src-dir', 'moved', '--as', 'there', '-nv'],
            stdin=subprocess.DEVNULL, stdout=writer, stderr=writer, env=ENV, cwd=TEMP, start_new_session=True)
        os.close(writer)
        try:
            # The copy handles the signals before it lists.
            deadline = time.monotonic() + 30
            while LISTED['moved/'] < 1:
                assert child.poll() is None and time.monotonic() < deadline, (child.returncode, LISTED)
                time.sleep(0.01)
            time.sleep(0.2)  # and has something to say by now.
            assert child.poll() is None, child.returncode
            child.send_signal(sent)
            assert child.wait(20) == -sent, child.returncode
        finally:
            if child.returncode is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
            os.close(reader)


    # Fill both the public results pipe and the private copy pipe. The S3
    # child handles cancellation itself and must be able to stop writing
    # even while its parent is blocked delivering the preceding records.
    OBJECTS.update({f'moved/{index}-' + 'x' * 200: b'x' for index in range(750)})
    child = subprocess.Popen(
        [SYQ, 'mv', '--from', 's3://bucket', *s3, '--src-dir', 'moved', '--as', 'there',
         '-nq', '--results-fd=1'],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=ENV, cwd=TEMP, start_new_session=True)
    try:
        # Wait until the copy reports its first planned transfer.
        for line in child.stdout:
            if json.loads(line)['type'] == 'trace':
                break
        else:
            raise AssertionError(child.stderr.read())
        time.sleep(0.5)
        assert child.poll() is None, child.returncode
        child.send_signal(signal.SIGTERM)
        assert child.wait(10) == -signal.SIGTERM, child.returncode
    finally:
        if child.returncode is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        child.stdout.close()
        child.stderr.close()


def one_entry(s3):
    """Two objects whose names the destination takes for the same: both stay."""
    # The mount is gone with its namespace, so this also says what is there.
    mounted = """
        mkdir folded && mount -t tmpfs -o casefold tmpfs folded && mkdir folded/d && chattr +F folded/d &&
            : >folded/d/x && [ -e folded/d/X ] && rm folded/d/x || exit 77
        "$@"; ended=$?; find folded/d -type f >found; exit $ended
    """
    command = ['mv', '--from', 's3://bucket', *s3, '--src-dir', 'from', '--into', 'folded/d']
    # Two folders can be one as well, with objects that say that they are there or without.
    for names, there, moves in (
        (('File', 'file', 'other'), 2, False), (('File', 'files', 'other'), 3, True),
        (('A/x', 'a/x', 'other'), 2, False), (('A/x', 'a/y', 'other'), 3, True),
        (('A/', 'a/', 'A/x', 'a/x'), 1, False), (('A/', 'a/', 'A/x', 'a/y'), 2, True),
        (('e\u00e1', '\u00e9a', '\u00c9A'), 2, False),
    ):
        OBJECTS.clear()
        OBJECTS.update({f'from/{name}': b'' if name.endswith('/') else name.encode() for name in names})
        shutil.rmtree(Path(TEMP, 'folded'), ignore_errors=True)
        result = subprocess.run(['unshare', '--user', '--map-root-user', '--mount', 'sh', '-c', mounted,
                                 'sh', SYQ, *command],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, env=ENV, cwd=TEMP)
        said = result.stderr.decode(errors='replace')
        if result.returncode == 77 or 'unshare' in said:
            print(f'skipped: no filesystem that ignores case: {said}')
            return
        assert (result.returncode == 0) == moves, (names, result.returncode, said)
        assert ('are one entry at the destination' in said) != moves, said
        assert len(OBJECTS) == (0 if moves else len(names)), (OBJECTS, said)
        assert len(Path(TEMP, 'found').read_text().splitlines()) == there, said


def pruned_places(s3):
    """What several sources put into one directory stays there, and what is extra goes."""
    # Without such a filesystem, `K` and `k` are two directories.
    script = """
        rm -rf folded; mkdir folded
        [ "$1" = plain ] || mount -t tmpfs -o casefold tmpfs folded; shift
        mkdir folded/d && { chattr +F folded/d 2>/dev/null; : >folded/d/x; [ -e folded/d/X ] && echo folds >&2; rm folded/d/x; }
        while [ "$1" != -- ]; do
            mkdir -p "$(dirname "folded/d/$1")"
            case $1 in *=*) ln "folded/d/${1#*=}" "folded/d/${1%%=*}" ;; *) : >"folded/d/$1" ;; esac; shift
        done; shift
        for run in 1 2; do "$@" >&2 || echo "failed"; (cd folded/d; find . -type f | sort); echo "run $run"; done
    """
    inside = ['unshare', '--user', '--map-root-user', '--mount']
    folds = 'folds' in subprocess.run([*inside, 'sh', '-c', script, 'sh', 'folded', '--', 'true'], cwd=TEMP,
                                      capture_output=True, text=True).stderr if shutil.which('unshare') else False
    for objects, there, sources, left in (
        (('k/one', 'in/K/two'), ('K/old',), ('k', '--srcs-in', 'in'), ('K/two', 'k/one')),
        (('k/one', 'in/K/two'), (), ('k', '--srcs-in', 'in'), ('K/two', 'k/one')),
        (('k/one', 'K/two'), ('k/old', 'old'), ('k', 'K'), ('K/two', 'k/one', 'old')),
        (('x/k/one', 'in/X/K/two'), ('X/old',), ('x', '--srcs-in', 'in'), ('X/K/two', 'x/k/one')),
        # Contents that go to one place are no two spellings of it.
        (('other/foo', 'more/bar'), ('FOO', 'old'), ('--srcs-in', 'other', '--srcs-in', 'more'), ('bar', 'foo')),
        # What is not copied would be beneath a file, which says nothing about the rest.
        (('k/new', 'k/parent/file'), ('k/parent', 'k/old'), ('--where', 'src.size < 9B', 'k'), ('k/new', 'k/parent')),
        (('k/new', 'k/sub/file'), ('k/SUB', 'k/old'), ('--where', 'src.size < 9B', 'k'), ('k/new',)),
        # Another link of an ignored file is extra. But all that is in an ignored directory stays.
        (('k/new',), ('k/keep', 'k/extra=k/keep'), ('--ignore=keep', 'k'), ('k/keep', 'k/new')),
        (('live/new', 'in/other'), ('Live/old',), ('--ignore=/Live/', 'live', '--srcs-in', 'in'),
         ('Live/old', 'live/new', 'other')),
    ):
        for mode in ['plain', *(['folded'] if folds else [])]:
            for option in ('--prune', '--prune-before'):
                OBJECTS.clear()
                OBJECTS.update({key: key.encode() for key in objects})
                result = subprocess.run([*(inside if mode == 'folded' else []), 'sh', '-c', script, 'sh', mode, *there,
                                         '--', SYQ, 'cp', '--from', 's3://bucket', *s3, option, *sources,
                                         '--into', 'folded/d'],
                                        capture_output=True, text=True, timeout=60, env=ENV, cwd=TEMP)
                same = str.lower if 'folds' in result.stderr else str
                found = [sorted(map(same, run.replace('./', '').split())) for run in result.stdout.split('run ')]
                expected = sorted(map(same, left))
                assert found[0] == expected, (mode, option, objects, there, result.stdout, result.stderr)
                assert found[1] == ['1', *expected], (mode, option, objects, there, result.stdout, result.stderr)


def mounted_places(s3):
    """What is in a directory that is mounted at a second place, too, is judged where it is claimed."""
    # Where nothing ignores case, the file is there as it is in the bucket.
    script = """
        rm -rf folded; mkdir folded; name=ONE
        mount -t tmpfs -o casefold tmpfs folded 2>/dev/null && mkdir folded/d && chattr +F folded/d || {
            mount -t tmpfs tmpfs folded || exit 77; mkdir folded/d; name=one; }
        mkdir -p folded/d/k/s "folded/d/$1"
        echo mine >folded/d/k/s/$name; echo old >folded/d/k/s/old
        mount --bind folded/d/k/s "folded/d/$1" || exit 77; shift
        for run in 1 2; do "$@" >&2 || echo failed; (cd folded/d/k/s; ls | tr A-Z a-z | sort; cat $name); done
    """
    keeps, leaves_out = ('--if-exists=keep',), ('--where', 'src.size > 99B')
    for place, options, left in (
        ('k/x', keeps, 'one'), ('k/x', leaves_out, 'one'),
        # In itself, the directory holds its own mount point, which can't be removed.
        ('k/s/in', keeps, 'in\none'), ('k/s/in', leaves_out, 'in\none'),
    ):
        for prune in ('--prune', '--prune-before'):
            OBJECTS.clear()
            OBJECTS.update({'k/s/one': b'theirs', 'k/top': b'top'})
            result = subprocess.run(['unshare', '--user', '--map-root-user', '--mount', 'sh', '-c', script, 'sh',
                                     place, SYQ, 'cp', '--from', 's3://bucket', *s3, prune, *options, 'k',
                                     '--into', 'folded/d'],
                                    capture_output=True, text=True, timeout=60, env=ENV, cwd=TEMP)
            if result.returncode == 77 or 'unshare' in result.stderr:
                print(f'skipped: no mounts here: {result.stderr}')
                return
            assert result.stdout == f'{left}\nmine\n' * 2, (place, prune, options, result.stdout, result.stderr)


with tempfile.TemporaryDirectory(prefix='syq-mv-') as TEMP, \
        Server(('127.0.0.1', 0), Handler) as server:
    TEMP = str(Path(TEMP).resolve())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ENV = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'SYQ_'))}
    ENV.update(AWS_ACCESS_KEY_ID='test-access', AWS_SECRET_ACCESS_KEY='test-secret',
               AWS_EC2_METADATA_DISABLED='true', AWS_CONFIG_FILE=os.devnull,
               AWS_SHARED_CREDENTIALS_FILE=os.devnull, HOME=TEMP, SYQ_NO_UPDATE_CHECK='1',
               XDG_CACHE_HOME=os.path.join(TEMP, 'cache'), XDG_CONFIG_HOME=os.path.join(TEMP, 'config'))
    {'mv': mv_case, 'denied-removal': denied_removal, 'away': away_during_upload, 'written': written_to_after_upload,
     'replaced': replaced_during_move, 'replaced-late': replaced_before_removal, 'renamed': renamed_in_bucket,
     'changed': changed_during_comparison, 'linked-results': linked_results,
     'undecided': undecided, 'unread': unread, 'one-entry': one_entry,
     'pruned-places': pruned_places, 'mounted-places': mounted_places}[CASE](connection(server.server_port))
    print(f'{CASE}: passed')
