#!/usr/bin/env python3
"""syq mv against the disposable bucket selected by test-s3.py."""
from pathlib import Path
import subprocess
import tempfile
import check


def verb(args, *, success=True, cwd=None):
    result = subprocess.run([check.SYQ, *args, '--s3-region', check.REGION, '--s3-retries=1',
                             *check.header_args()],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, cwd=cwd)
    assert (result.returncode == 0) == success, (args, result.stderr.decode(errors='replace'))
    return result


def main():
    bucket = 's3://' + check.BUCKET
    prefix = check.PREFIX
    try:
        payload = bytes(range(256)) * 40000
        check.request('PUT', prefix + '/source/one', payload)
        with tempfile.TemporaryDirectory(prefix='syq-s3-mv-') as temp:
            temp = Path(temp).resolve()
            (temp / 'tree' / 'sub').mkdir(parents=True)
            (temp / 'tree' / 'a').write_bytes(b'a')
            (temp / 'tree' / 'sub' / 'b').write_bytes(b'b')
            verb(['mv', '--src-dir', 'tree', '--to', bucket, '--into', prefix + '/moved'], cwd=temp)
            assert not (temp / 'tree').exists()
            assert check.request('GET', prefix + '/moved/tree/sub/b')[1] == b'b'
            verb(['mv', '--from', bucket, '--src-dir', prefix + '/moved/tree', '--into', 'back'],
                 cwd=temp)
            assert (temp / 'back' / 'tree' / 'a').read_bytes() == b'a'
            assert not any(key.startswith(prefix + '/moved/tree/') for key in check.listing())
        verb(['mv', '--from', bucket, '--src-non-dir', prefix + '/source/one', '--to', bucket,
              '--as', prefix + '/renamed'])
        assert check.request('GET', prefix + '/renamed')[1] == payload
        assert prefix + '/source/one' not in check.listing()
        # Again onto that object: its contents differ, so it is replaced.
        other = bytes(reversed(payload))
        check.request('PUT', prefix + '/source/again', other)
        verb(['mv', '--from', bucket, '--src-non-dir', prefix + '/source/again', '--to', bucket,
              '--as', prefix + '/renamed'])
        assert check.request('GET', prefix + '/renamed')[1] == other
        assert prefix + '/source/again' not in check.listing()
        print('S3 mv passed', flush=True)
    finally:
        check.clean()


if __name__ == '__main__':
    main()
