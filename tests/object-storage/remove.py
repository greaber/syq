#!/usr/bin/env python3
"""S3 removal interoperability in an exclusively owned versioned bucket."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
import check as c



def versions(prefix=''):
    query = {'versions': '', 'prefix': prefix}
    entries = []
    while True:
        _, body = c.request('GET', query=query)
        tree = ET.fromstring(body)
        for node in tree.iter():
            node.tag = node.tag.rsplit('}', 1)[-1]
        for node in tree:
            if node.tag in ('Version', 'DeleteMarker'):
                entries.append((node.findtext('Key'), node.findtext('VersionId'), node.tag == 'DeleteMarker'))
        if tree.findtext('IsTruncated') != 'true':
            return entries
        query['key-marker'] = tree.findtext('NextKeyMarker')
        query['version-id-marker'] = tree.findtext('NextVersionIdMarker')


def run(args, ok=True):
    command = [c.SYQ, 'rm', '--on', 's3://' + c.BUCKET, '--no-progress', *c.header_args()]
    completed = subprocess.run([*command, *map(str, args)], capture_output=True, text=True, timeout=120)
    assert (completed.returncode == 0) == ok, completed.stderr
    return completed


def check():
    with tempfile.TemporaryDirectory(prefix='syq-s3-remove-') as temp:
        root = Path(temp).resolve()
        os.environ['XDG_CACHE_HOME'] = str(root / 'cache')
        c.request('PUT', 'file', b'old')
        c.request('PUT', 'file', b'new')
        initial = versions('file')
        assert len(initial) == 2
        run(['file'])
        hidden = versions('file')
        assert len(hidden) == 3 and sum(e[2] for e in hidden) == 1
        assert not c.listing('file')
        results = root / 'preview.ndjson'
        preview = run(['file', '--s3-all-versions', '--dry-run', '-v', '--results', results])
        assert sorted(versions('file')) == sorted(hidden)
        records = [json.loads(line) for line in results.read_text().splitlines()]
        traces = [r for r in records if r['type'] == 'removal_trace']
        assert len(traces) == 3 and {r['s3_version_id'] for r in traces} == {e[1] for e in hidden}
        assert sum(r['s3_delete_marker'] for r in traces) == 1
        assert all(e[1] in preview.stdout for e in hidden)
        # Removing just a delete marker reveals the latest data version.
        marker = next(e[1] for e in hidden if e[2])
        run(['file', '--s3-version-id', marker])
        assert c.request('GET', 'file')[1] == b'new'
        run(['file', '--s3-version-id', initial[0][1]])
        assert len(versions('file')) == 1
        run(['file', '--s3-all-versions'])
        assert not versions('file')
        run(['file', '--s3-all-versions'])  # Missing is successful.

        for key in ['tree/', 'tree/child', 'tree/nested/child', 'tree-other/child']:
            c.request('PUT', key, b'')
        c.request('DELETE', 'tree/child')
        for flags in [[], ['--s3-all-versions']]:
            run(['tree', *flags], ok=False)
        run(['--src-non-dir', 'tree', '--s3-all-versions'], ok=False)
        run(['--srcs-in', 'tree', '--s3-all-versions'])
        assert {e[0] for e in versions()} == {'tree/', 'tree-other/child'}
        run(['--src-dir', 'tree', '--s3-all-versions'])
        assert {e[0] for e in versions()} == {'tree-other/child'}
        # Validate all selectors before deleting any selected key.
        c.request('PUT', 'conflict', b'data')
        run(['conflict', 'tree-other', '--s3-all-versions'], ok=False)
        assert versions('conflict') and versions('tree-other/child')
        run(['--root', 'tree-other', '--srcs-in', '.', '--s3-all-versions'])
        assert not versions('tree-other/')

        # Overlaps charge each version only once and preserve encoded names.
        c.request('PUT', 'overlap/a + & %.txt', b'one')
        c.request('PUT', 'overlap/a + & %.txt', b'two')
        results = root / 'removed.ndjson'
        run(['--src-dir', 'overlap', '--src-non-dir', 'overlap/a + & %.txt', '--s3-all-versions', '--results', results])
        records = [json.loads(line) for line in results.read_text().splitlines()]
        assert records[-1]['entries_removed'] == 2
        removals = [r for r in records if r['type'] == 'removal_result']
        assert len(removals) == 2 and all(r['s3_version_id'] and r['s3_delete_marker'] is False for r in removals)
        assert not versions('overlap/')

        # A trailing slash remains part of an explicitly selected marker version.
        c.request('PUT', 'marker/', b'')
        marker_version = versions('marker/')[0][1]
        run(['marker/', '--s3-version-id', marker_version])
        assert not versions('marker/')

        # Multiple pages for a single key require both continuation markers.
        with ThreadPoolExecutor(max_workers=16) as workers:
            list(workers.map(lambda _: c.request('PUT', 'many', b'x'), range(1002)))
        c.request('DELETE', 'many')
        assert len(versions('many')) == 1003
        run(['many', '--s3-all-versions'])
        assert not versions('many')
        # Directories are listed side by side, also one that holds only delete markers.
        large = root / 'large'
        for name in 'abcd':
            (large / name).mkdir(parents=True)
            for i in range(1100):
                (large / name / f'{i:04}').touch()
        copy = [c.SYQ, 'cp', '--no-progress', *c.header_args(), '--srcs-in', large,
                '--to', 's3://' + c.BUCKET, '--into', 'large', '--s3-directory-markers', 'none']
        subprocess.run([*map(str, copy)], check=True, timeout=120)
        for i in range(20):
            c.request('PUT', f'large/c-marked/{i}', b'')
        run(['--src-dir', 'large/b', '--src-dir', 'large/c-marked'])
        for key, version, marker in versions('large/c-marked/'):
            if not marker:
                c.request('DELETE', key, query={'versionId': version})
        c.request('PUT', 'large/file', b'direct')
        stored = versions('large/')
        assert len(stored) == 5521 and sum(e[2] for e in stored) == 1120
        results = root / 'large.ndjson'
        os.environ['SYQ_TEST_S3_REPORT_SPLITS'] = '1'
        preview = run(['--src-dir', 'large', '--s3-all-versions', '--dry-run', '--results', results])
        del os.environ['SYQ_TEST_S3_REPORT_SPLITS']
        assert 'listing split by directory' in preview.stderr, preview.stderr
        records = [json.loads(line) for line in results.read_text().splitlines()]
        traces = [(r['path']['value'], r['s3_version_id'], r['s3_delete_marker'])
                  for r in records if r['type'] == 'removal_trace']
        assert sorted(traces) == sorted(stored)
        run(['--src-dir', 'large', '--s3-all-versions'])
        assert not versions('large/')
        # The literal null version ID remains usable after versioning is suspended.
        c.request('PUT', query={'versioning': ''}, data=b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>')
        c.request('PUT', 'null-version', b'x')
        run(['null-version', '--s3-version-id', 'null'])
        assert not versions('null-version')
        run(['--srcs-in', '.', '--s3-all-versions'])
        assert not versions()
        print('Versioned S3 removal, pagination, dry run, selectors, and results passed', flush=True)


if __name__ == '__main__':
    c.BUCKET = 'syq-remove-' + uuid.uuid4().hex
    c.request('PUT')
    try:
        c.request('PUT', query={'versioning': ''}, data=b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>')
        check()
    finally:
        for key, version, _ in versions():
            c.request('DELETE', key, query={'versionId': version})
        assert not versions()
        c.request('DELETE')
        print('Owned versioned test bucket removed', flush=True)
