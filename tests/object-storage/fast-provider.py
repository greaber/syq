#!/usr/bin/env python3
"""Opt-in provider checks for the automatic transfer path; owns one key prefix."""
import hashlib, os, pathlib, subprocess, sys, tempfile, urllib.parse
import check as c
binary=str(pathlib.Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix='syq-fast-check-') as tmp:
    root=pathlib.Path(tmp).resolve();source=root/'source';source.mkdir();cache=root/'cache'
    env={**os.environ,'XDG_CACHE_HOME':str(cache)}
    def run(*args):
        subprocess.run([binary,'cp','--no-progress',*map(str,args)],env=env,check=True,timeout=180)
    try:
        block=os.urandom(1024*1024)
        expected={}
        for size in [0,1,65536,9*2**20+17,257*2**20+19]:
            p=source/str(size)
            with p.open('wb') as f:
                left=size
                while left:
                    b=block[:min(left,len(block))];f.write(b);left-=len(b)
            expected[p.name]=hashlib.sha256(p.read_bytes()).digest()
        run('--srcs-in',source,'--to','s3://'+c.BUCKET,'--into',c.PREFIX)
        for name,digest in expected.items():
            headers,body=c.request('GET',c.PREFIX+'/'+name)
            assert hashlib.sha256(body).digest()==digest
            fields={k.lower():v for k,v in headers.items()}
            assert fields['x-amz-meta-syq-format']=='1', fields
            # Digest correctness is checked against the standard BLAKE3 hasher
            # in Rust tests; every body above has an independent SHA256 check.
            # Over HTTPS a file in several parts is sent before its hash is known.
            endpoint=urllib.parse.urlsplit(c.ENDPOINT)
            tigris=endpoint.hostname=='t3.storage.dev' or endpoint.hostname.endswith('.tigris.dev')
            several=int(name)>(8 if tigris else 16)*2**20
            whole=fields.get('x-amz-meta-syq-blake3')
            assert (whole is None)==(several and endpoint.scheme=='https'), fields
            assert whole is None or len(whole)==64 and int(whole,16)>=0, whole
        target=root/'target'
        run('--from','s3://'+c.BUCKET,'--srcs-in',c.PREFIX,'--into',target)
        for name,digest in expected.items():
            p=target/name
            assert hashlib.sha256(p.read_bytes()).digest()==digest
            assert p.stat().st_mtime_ns==(source/name).stat().st_mtime_ns
        before={p.name:p.stat().st_ino for p in target.iterdir()}
        run('--from','s3://'+c.BUCKET,'--srcs-in',c.PREFIX,'--into',target)
        assert {p.name:p.stat().st_ino for p in target.iterdir()}==before
        assert not list((cache/'syq'/'s3').glob('*.json'))
        assert not list(target.glob('.syq-s3-*'))
        # Compare object contents, including same-size corruption.
        comparison = ('--if-exists=update', '--dry-run', '--compare=hash', '--from', 's3://'+c.BUCKET,
                      '--srcs-in', c.PREFIX, '--into', target)
        run(*comparison, '--results', root/'matching.ndjson')
        c.assert_comparison(root/'matching.ndjson', changed=0, unchanged=len(expected))
        corrupted = target/'65536'
        before = corrupted.stat()
        bad = bytearray(corrupted.read_bytes()); bad[0] ^= 1
        corrupted.write_bytes(bad)
        os.utime(corrupted, ns=(before.st_atime_ns, before.st_mtime_ns))
        (target/'1').unlink()
        run(*comparison, '--results', root/'different.ndjson')
        changes = c.assert_comparison(root/'different.ndjson', changed=2, unchanged=len(expected)-2)
        assert {r['dst']['value'] for r in changes} == {'65536', '1'}, changes
        assert corrupted.read_bytes() == bad and not (target/'1').exists()
        print('Automatic sizes, direct-I/O tail, quick check, metadata, and content verification passed',flush=True)
    finally:c.clean()
