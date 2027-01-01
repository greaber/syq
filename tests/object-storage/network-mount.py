#!/usr/bin/env python3
"""Downloads of many small files to what counts as a network mount.

A debug build takes every destination for one with SYQ_TEST_NETWORK_FILESYSTEM.
Then files are written in another order, and those for a crowded directory can
go through hidden directories of the copy's, if they arrive faster than they
get their names.
"""
import concurrent.futures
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
    for number, options in enumerate(([], ['--copy-if', 'true'])):
        target = root / f'order{number}'
        order, _ = one_by_one(['--from', remote, '--srcs-in', prefix, '--into', target, *options])
        # Without the name of the destination, which is new.
        assert [path.partition('/')[2] for path in order] == in_order, (options, order)
    linked(remote, prefix, root)
    shared(remote, root)
    mapped(remote, prefix, root)


def one_by_one(args):
    """Copy one object after another. Return in which order, and the totals."""
    results = Path(args[args.index('--into') + 1]).with_suffix('.ndjson')
    c.run([*args, '--resource-limits=s3-objects=1', '--results', results])
    records = [json.loads(line) for line in results.read_text().splitlines()]
    order = [record['dst']['value'] for record in records if record.get('action')]
    totals = [{key: value for key, value in record.items() if isinstance(value, int)}
              for record in records if record.get('type') == 'result']
    assert len(totals) == 1, records
    return order, totals[0]


def linked(remote, prefix, root):
    """Two of the files are one at the destination. The last in the plan stays."""
    target = root / 'linked'
    (target / 'judged/sub').mkdir(parents=True)
    (target / 'judged/two').write_bytes(b'old')
    os.link(target / 'judged/two', target / 'judged/sub/file')
    before = (target / 'judged/two').stat().st_ino
    one_by_one(['--from', remote, '--srcs-in', prefix, '--into', target, '--prune'])
    for name in ('one', 'two', 'sub/file'):
        copied = target / 'judged' / name
        assert copied.read_bytes() == b'newer', name
        assert (copied.stat().st_nlink, copied.stat().st_ino != before) == (1, True), name


def shared(remote, root):
    """While one name of a file is replaced by a copy of it that differs only in
    its mode, another job replaces the other name. Each gets what it is to."""
    source, prefix = root / 'shared', c.PREFIX + '/shared'
    # In several parts, as only such a download can be held before it is published.
    newer = b'newer' * (6 << 18)
    for name, contents in (('a/first', b'same'), ('b/last', newer)):
        (source / name).parent.mkdir(parents=True)
        (source / name).write_bytes(contents)
        (source / name).chmod(0o755)
        os.utime(source / name, (2_000, 2_000))
    c.run(['--srcs-in', source, '--to', remote, '--into', prefix])
    for changed in (False, True):
        target, ready, go_on = (root / f'{name}{changed}' for name in ('to', 'ready', 'go-on'))
        for name in ('a', 'b'):
            (target / name).mkdir(parents=True)
        first, last = target / 'a/first', target / 'b/last'
        first.write_bytes(b'same')
        first.chmod(0o644)
        os.utime(first, (2_000, 2_000))
        os.link(first, last)
        # The second name is replaced once the first one's copy has begun, and that
        # goes on once the second is replaced.
        env = {**os.environ, 'SYQ_TEST_S3_LOCAL_COPY_READY_FILE': str(ready),
               'SYQ_TEST_S3_LOCAL_COPY_CONTINUE_FILE': str(go_on),
               'SYQ_TEST_S3_PUBLISH_READY_FILE': str(root / 'publishes'),
               'SYQ_TEST_S3_PUBLISH_CONTINUE_FILE': str(ready)}
        with concurrent.futures.ThreadPoolExecutor() as pool:
            copy = pool.submit(c.run, [
                '--from', remote, '--srcs-in', prefix, '--into', target, '--copy-metadata=permissions',
                '--resource-limits=s3-objects=3'], ok=not changed, env=env, capture=True)
            deadline = time.monotonic() + 60
            while last.stat().st_size != len(newer):
                assert not copy.done() and time.monotonic() < deadline, copy
                time.sleep(0.01)
            assert ready.exists() and first.read_bytes() == b'same'
            if changed:
                # Somebody else writes to it, which is still an error.
                first.write_bytes(b'mine')
            go_on.write_text('')
            stderr = copy.result().stderr
        if changed:
            assert 'changed while it was copied' in stderr, stderr
            assert first.read_bytes() == b'mine'
        else:
            assert first.read_bytes() == b'same' and last.read_bytes() == newer
            modes = [path.stat().st_mode & 0o777 for path in (first, last)]
            assert modes == [0o755, 0o755], modes


def mapped(remote, prefix, root):
    """The entry of a directory comes after what is in it, as the plan has it."""
    mapping = root / 'order.jsonl'
    entries = [('judged/one', 'a/1', 'file'), ('judged/two', 'b/1', 'file'),
               ('judged/sub', 'b', 'dir'), ('judged/one', 'a/2', 'file')]
    mapping.write_text(''.join(json.dumps({
        'src': {'encoding': 'utf-8', 'value': source}, 'dst': {'encoding': 'utf-8', 'value': to},
        'kind': kind}) + '\n' for source, to, kind in entries))
    found = []
    for name in ('network', 'local'):
        target = root / f'mapped-{name}'
        target.mkdir()
        if name == 'local':
            del os.environ['SYQ_TEST_NETWORK_FILESYSTEM']
        order, totals = one_by_one(['--from', remote, '-C', prefix, '--mapping', mapping,
                                    '--into', target])
        found.append((order, {key: value for key, value in totals.items()
                              if key.startswith(('directories', 'files', 'objects'))}))
    os.environ['SYQ_TEST_NETWORK_FILESYSTEM'] = '1'
    assert found[0] == found[1], found
    assert found[0][0] == [to for _, to, _ in entries], found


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
