#!/usr/bin/env python3
"""Downloads of many small files to what counts as a network mount.

A debug build takes every destination for one with SYQ_TEST_NETWORK_FILESYSTEM.
Then files are written in another order, and those for a crowded directory can
go through hidden directories of the copy's, if they arrive faster than they
get their names.
"""
import datetime
import json
import os
from pathlib import Path
import tempfile
import time
import check as c


def contents(tree):
    return {str(path.relative_to(tree)): path.read_bytes()
            for path in tree.rglob('*') if not path.is_dir()}


def markers(remote, root):
    """With --copy-if a download keeps the order of its plan, in which a
    directory is judged before its files are written."""
    source, prefix = root / 'marked', c.PREFIX + '/marked'
    (source / 'judged').mkdir(parents=True)
    for name in ('one', 'two'):
        (source / 'judged' / name).write_bytes(b'new')
    (source / 'judged').chmod(0o755)
    os.utime(source / 'judged', (2_000, 2_000))
    c.run(['--srcs-in', source, '--to', remote, '--into', prefix])
    # The marker is newer than the directory, but older than what is written now.
    # The directory's change time was before the copy, and it had no others in it.
    for number, (condition, copied) in enumerate([
            ('src.mtime < dst.mtime', False), ('src.mtime > dst.mtime', True),
            ('dst.ctime > @START', False), ('dst.ctime < @START', True)]):
        target = root / f'judged{number}'
        (target / 'judged').mkdir(parents=True)
        (target / 'judged').chmod(0o700)
        os.utime(target / 'judged', (1_000, 1_000))
        time.sleep(0.05)
        start = datetime.datetime.now(datetime.timezone.utc).isoformat()
        condition = condition.replace('@START', f"timestamp('{start}')")
        c.run(['--from', remote, '--srcs-in', prefix, '--into', target,
               '--resource-limits=s3-objects=1', '--copy-metadata=permissions',
               '--copy-if', f'not dst.exists or {condition}'])
        assert (target / 'judged/two').read_bytes() == b'new'
        mode = (target / 'judged').stat().st_mode & 0o777
        assert mode == (0o755 if copied else 0o700), (condition, oct(mode))
    (source / 'judged/sub').mkdir()
    for name in ('one', 'sub/file', 'two'):
        (source / 'judged' / name).write_bytes(b'newer')
    c.run(['--srcs-in', source, '--to', remote, '--into', prefix])
    in_order = ['judged', 'judged/one', 'judged/sub', 'judged/sub/file', 'judged/two']
    for options, expected in [(['--copy-if', 'true'], in_order),
                              ([], [*in_order[:3], 'judged/two', 'judged/sub/file'])]:
        results = root / f'order{len(options)}.ndjson'
        c.run(['--from', remote, '--srcs-in', prefix, '--into', root / f'order{len(options)}',
               '--resource-limits=s3-objects=1', '--results', results, *options])
        records = map(json.loads, results.read_text().splitlines())
        # Without the name of the destination, which is new.
        order = [record['dst']['value'].partition('/')[2]
                 for record in records if record.get('action')]
        assert order == expected, (options, order)


def check():
    remote = 's3://' + c.BUCKET
    with tempfile.TemporaryDirectory(prefix='syq-network-mount-') as temporary:
        root = Path(temporary).resolve()
        source, destination = root / 'source', root / 'destination'
        for index in range(600):
            directory = source / ('many' if index < 400 else f'few{index % 40}')
            directory.mkdir(parents=True, exist_ok=True)
            (directory / f'file{index}').write_bytes(b'%d' % index * (index % 50))
        c.run(['--srcs-in', source, '--to', remote, '--into', c.PREFIX])
        download = ['--from', remote, '--srcs-in', c.PREFIX, '--into', destination]
        (destination / 'many').mkdir(parents=True)
        (destination / 'many/file7').write_bytes(b'mine')
        os.environ['SYQ_TEST_NETWORK_FILESYSTEM'] = '1'
        c.run([*download, '--if-exists=keep'])
        expected = contents(source)
        # Names that are taken stay as they are, or are replaced.
        assert contents(destination) == expected | {'many/file7': b'mine'}
        c.run(download)
        assert contents(destination) == expected
        for path in source.rglob('file*'):
            copied = (destination / path.relative_to(source)).stat()
            assert (copied.st_mtime_ns, copied.st_nlink) == (path.stat().st_mtime_ns, 1), path
        markers(remote, root)
        print('S3 downloads to a network mount passed', flush=True)


if __name__ == '__main__':
    try:
        check()
    finally:
        c.clean()
