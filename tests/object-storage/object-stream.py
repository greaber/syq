#!/usr/bin/env python3
"""Exact object streams against the disposable bucket selected by test-s3.py.

The server checks each upload's trailing checksum and stores it, so these
checks show that syq's uploads carry checksums a real S3 server accepts.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import check


def syq(*args):
    result = subprocess.run([check.SYQ, 'cp', '--object-stream', *args], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=120)
    assert result.returncode == 0, result.stderr.decode(errors='replace')


def stored_checksum(key):
    headers, _ = check.request('HEAD', key, headers={'x-amz-checksum-mode': 'ENABLED'})
    headers = {name.lower(): value for name, value in headers.items()}
    return headers.get('x-amz-checksum-crc64nvme'), headers.get('x-amz-checksum-type')


def main():
    bucket = check.BUCKET
    try:
        with tempfile.TemporaryDirectory(prefix='syq-s3-object-stream-') as temp:
            temp = Path(temp)
            # Uploads above 64 MiB use multipart with a whole-object checksum.
            for name, size in [('empty', 0), ('single', 300_001), ('multipart', (64 << 20) + 1)]:
                data = os.urandom(size)
                source = temp / name
                source.write_bytes(data)
                key = check.PREFIX + '/object-stream/' + name
                syq(str(source), '--to', f's3://{bucket}/{key}')
                assert check.request('GET', key)[1] == data, name
                checksum, kind = stored_checksum(key)
                assert checksum and kind == 'FULL_OBJECT', (name, checksum, kind)
                copy = key + '-copy'
                syq('--from', f's3://{bucket}/{key}',
                    '--to', f's3://{bucket}/{copy}')
                assert stored_checksum(copy)[0] == checksum, name
                syq('--from', f's3://{bucket}/{copy}', '--as', str(temp / (name + '.out')))
                assert (temp / (name + '.out')).read_bytes() == data, name
                print('S3 object stream round trip:', name, flush=True)
        assert not check.listing(uploads=True), 'object stream left unfinished multipart uploads'
        print('S3 object stream interoperability passed', flush=True)
    finally:
        check.clean()


if __name__ == '__main__':
    main()
