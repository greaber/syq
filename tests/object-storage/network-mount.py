#!/usr/bin/env python3
"""Downloads of many small files to what counts as a network mount.

A debug build takes every destination for one with SYQ_TEST_NETWORK_FILESYSTEM.
Then files for a crowded directory go through hidden directories of the copy's.
"""
import ctypes
import os
from pathlib import Path
import struct
import sys
import tempfile
import check as c

IN_CREATE, IN_ISDIR, IN_NONBLOCK = 0x100, 0x40000000, 0o4000
libc = ctypes.CDLL(None, use_errno=True)


def hidden_directories(watch):
    """The names of those that were made since the watch began."""
    events, names = b'', set()
    try:
        while more := os.read(watch, 1 << 20):
            events += more
    except BlockingIOError:
        pass
    while events:
        _, mask, _, length = struct.unpack_from('iIII', events)
        name = events[16:16 + length].rstrip(b'\0').decode()
        events = events[16 + length:]
        if mask & IN_ISDIR and name.startswith('.syq-tmp.'):
            names.add(name)
    return names


def contents(tree):
    return {str(path.relative_to(tree)): path.read_bytes()
            for path in tree.rglob('*') if not path.is_dir()}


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
        # Only Linux copies have hidden directories.
        linux = sys.platform == 'linux'
        if linux:
            watch = libc.inotify_init1(IN_NONBLOCK)
            assert libc.inotify_add_watch(watch, os.fsencode(destination / 'many'), IN_CREATE) >= 0
        os.environ['SYQ_TEST_NETWORK_FILESYSTEM'] = '1'
        c.run([*download, '--if-exists=keep'])
        if linux:
            assert hidden_directories(watch), 'no files went to the crowded directory together'
            os.close(watch)
        expected = contents(source)
        # Names that are taken stay as they are, or are replaced.
        assert contents(destination) == expected | {'many/file7': b'mine'}
        c.run(download)
        assert contents(destination) == expected
        for path in source.rglob('file*'):
            copied = (destination / path.relative_to(source)).stat()
            assert (copied.st_mtime_ns, copied.st_nlink) == (path.stat().st_mtime_ns, 1), path
        print('S3 downloads to a network mount passed', flush=True)


if __name__ == '__main__':
    try:
        check()
    finally:
        c.clean()
