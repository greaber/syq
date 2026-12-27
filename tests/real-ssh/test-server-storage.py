"""Copies between a server and a bucket, started from another machine.

The runner holds the storage credentials and types the command. The source
server holds none: it runs the copy with URLs the runner signs over the SSH
session, and exchanges file data with the storage fixture directly.

In the last cases the command is typed on the source about files on the
destination, and the runner, as the source's receiving machine, approves the
request and signs: the source only passes the signing messages on.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import urllib.error

import syq_real_ssh_lab as lab

BUCKET = 'syq-server-storage-test'
REMOTE = '/tmp/syq-server-storage'
PAYLOAD = b'server-storage!!' * (1024 * 1024)


def storage_options(endpoint=None):
    return ['--s3-profile', 'server-storage-test', '--s3-endpoint', endpoint or ENDPOINT,
            '--s3-region', 'us-east-1', '--no-progress', '--s3-retries=0']


def syq(arguments, *, ok=True, endpoint=None, timeout=120):
    """Run `syq cp` on the runner, which signs with the fixture's profile."""
    command = ['syq', 'cp', *storage_options(endpoint), *arguments]
    result = subprocess.run(command, text=True, capture_output=True, timeout=timeout, env=profile_only())
    assert (result.returncode == 0) == ok, (command, result)
    assert 'X-Amz-Signature' not in result.stdout + result.stderr, 'a signed URL reached the output'
    return result


def profile_only():
    """The runner's environment for syq: its storage credentials are in the
    profile alone, and nothing but the command names the endpoint."""
    return {name: value for name, value in os.environ.items()
            if name not in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_ENDPOINT_URL_S3')}


def absent(key):
    try:
        checks.request('HEAD', key)
    except urllib.error.HTTPError as error:
        assert error.code == 404, error
    else:
        raise AssertionError('unexpected object: ' + key)


def server_copies():
    """The processes of storage copies on the source server: the copy and
    the shell that started it."""
    return lab.remote('source', "pgrep -u syq -f -- 'cp --delegated-operands-b6[4]' || true").split()


def data_paths(root, prefix):
    """Keep signing on the runner. Both SSH servers lack storage keys."""
    for host in ('source', 'destination'):
        lab.remote(host, 'test ! -e ~/.aws/credentials && test -z "${AWS_ACCESS_KEY_ID:-}"')
    print('case: many small objects, empty and multipart files through two helpers', flush=True)
    tree = root / 'small'
    tree.mkdir()
    (tree / 'nested').mkdir()
    for index in range(257):
        (tree / 'nested' / str(index)).write_bytes(os.urandom(4096))
    (tree / 'empty').write_bytes(b'')
    (tree / 'large').write_bytes(PAYLOAD + b'end')
    keys = prefix + '/through'
    via = ['--data-via', 'source', '--data-via', 'destination', '--link',
           'source->destination,transport=tcp']
    upload = ['--srcs-in', str(tree), *via, '--to', 's3://' + BUCKET, '--into', keys]
    syq([*upload, '--dry-run'])
    assert not checks.listing(keys)
    syq(upload)
    assert checks.request('GET', keys + '/nested/37')[1] == (tree / 'nested' / '37').read_bytes()
    restored = root / 'restored'
    syq(['--from', 's3://' + BUCKET, '--srcs-in', keys, *via, '--link', 'destination->dst,transport=ssh',
         '--into', str(restored)])
    for item in tree.rglob('*'):
        if item.is_file():
            assert (restored / item.relative_to(tree)).read_bytes() == item.read_bytes(), item

    print('case: storage pipes and stream mappings through two helpers', flush=True)
    key = prefix + '/pipe'
    payload = (tree / 'nested/17').read_bytes()
    common = ['syq', 'cp', *storage_options(), *via, '--quiet']
    subprocess.run([*common, '--src-fd', '0', '--to', 's3://' + BUCKET, '--as', key,
                    '--link', 'destination->dst,bwlimit=8M'],
                   env=profile_only(), input=payload, check=True, timeout=60)
    result = subprocess.run([*common, '--from', 's3://' + BUCKET, key, '--as-fd', '1',
                             '--link', 'src->source,bwlimit=8M'],
                            env=profile_only(), stdout=subprocess.PIPE, check=True, timeout=60)
    assert result.stdout == payload
    spec = importlib.util.spec_from_file_location('stream_checks', '/usr/local/libexec/syq-test-stream-mappings.py')
    streams = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(streams)
    stream_keys = prefix + '/mapping'
    payloads = [b'', os.urandom(16385), PAYLOAD] + [os.urandom(4096) for _ in range(32)]
    upload = [*storage_options(), *via, '--to', 's3://' + BUCKET, '--into', stream_keys]
    download = [*storage_options(), *via, '--from', 's3://' + BUCKET + '/' + stream_keys]
    streams.run(root, True, upload, payloads, pipeline=True, env=profile_only())
    streams.run(root, True, [*upload, '--if-exists=keep'], payloads, skipped=True, pipeline=True, env=profile_only())
    streams.run(root, True, upload, [b'partial', b'bad'], abort=True, pipeline=True, env=profile_only())
    streams.run(root, False, download, payloads, pipeline=True, env=profile_only())

    print('case: an SSH endpoint uses a separate storage helper in both directions', flush=True)
    syq(['--from', 'source', '--srcs-in', REMOTE + '/dataset', '--data-via', 'destination',
         '--to', 's3://' + BUCKET, '--into', prefix + '/routed'])
    syq(['--from', 's3://' + BUCKET, '--srcs-in', prefix + '/routed', '--data-via', 'destination',
         '--to', 'source', '--into', REMOTE + '/routed'])
    assert lab.remote('source', f'cat {REMOTE}/routed/sub/small') == 'small\n'
    assert lab.remote('source', f'sha256sum {REMOTE}/routed/large').split()[0] == hashlib.sha256(PAYLOAD).hexdigest()

    print('case: a UDP link to the storage helper in both directions', flush=True)
    key = prefix + '/udp'
    syq(['--from', 'source', REMOTE + '/dataset/sub/small', '--data-via', 'destination',
         '--link', 'src->destination,transport=udp', '--to', 's3://' + BUCKET, '--as', key])
    assert checks.request('GET', key)[1] == b'small\n'
    syq(['--from', 's3://' + BUCKET, key, '--data-via', 'destination',
         '--link', 'destination->dst,transport=udp', '--to', 'source', '--as', REMOTE + '/udp'])
    assert lab.remote('source', f'cat {REMOTE}/udp') == 'small\n'

    print('case: an SSH-only link through the invoking machine', flush=True)
    syq(['--from', 'source', REMOTE + '/dataset/sub/small', '--data-via', '.', '--no-tcp',
         '--to', 's3://' + BUCKET, '--as', prefix + '/through-ssh'])
    assert checks.request('GET', prefix + '/through-ssh')[1] == b'small\n'
    syq(['--from', 's3://' + BUCKET, prefix + '/through-ssh', '--data-via', '.', '--no-tcp',
         '--to', 'source', '--as', REMOTE + '/through-ssh'])
    assert lab.remote('source', f'cat {REMOTE}/through-ssh') == 'small\n'

    print('case: no-atime source and sparse destination on the SSH server', flush=True)
    original = REMOTE + '/image'
    lab.remote('source', f"printf head > {original} && truncate -s 12582913 {original}")
    for route, options in [('direct', []), ('relay', ['--data-via', '.', '--no-tcp'])]:
        target = original + '-' + route
        key = prefix + '/image-' + route
        common = [*options, '--performance-tuning=s3-part-size=5M', '--integrity-checking=transfer=blake3']
        lab.remote('source', f'touch -a -d @900000000 {original}')
        syq(['--from', 'source', original, '--open-noatime', *common, '--to', 's3://' + BUCKET, '--as', key])
        assert lab.remote('source', f'stat -c %X {original}').strip() == '900000000'
        syq(['--from', 's3://' + BUCKET, key, '--sparse', *common, '--to', 'source', '--as', target])
        lab.remote('source', f'cmp {original} {target} && sync {target}')
        assert int(lab.remote('source', f'stat -c %b {target}')) * 512 < 2 << 20

    print('case: two storage prefixes over two SSH helpers, with a signer for each service', flush=True)
    command = ['syq', 'cp', '--from', 'left://' + BUCKET, '--no-progress']
    for service in ('left', 'right'):
        command.extend(['--s3-profile', service + '=server-storage-test', '--s3-region', service + '=us-east-1',
                        '--s3-endpoint', service + '=' + ENDPOINT, '--s3-retries', service + '=0'])
    def between(selection, destination, *arguments, success=True, stdin=None, placement='--into', route=via):
        result = subprocess.run([*command, *route, *selection, '--to', 'right://' + BUCKET,
                                 placement, destination, *arguments], env=profile_only(), text=True,
                                capture_output=True, timeout=120, input=stdin)
        assert 'X-Amz-Signature' not in result.stdout + result.stderr
        assert (result.returncode == 0) == success, result.stderr
        return result

    between(['--srcs-in', keys], prefix + '/other')
    assert checks.request('GET', prefix + '/other/nested/37')[1] == (tree / 'nested' / '37').read_bytes()
    assert checks.request('GET', prefix + '/other/large')[1] == PAYLOAD + b'end'

    print('case: a storage mapping must not turn into a whole-prefix copy', flush=True)
    selected, target = prefix + '/selection', prefix + '/mapped'
    checks.request('PUT', selected + '/one', b'one')
    checks.request('PUT', selected + '/two', b'two')
    manifest = root / 'selected.ndjson'
    def path(name):
        return {'encoding': 'utf-8', 'value': name}

    mapping = ['-C', selected, '--mapping', str(manifest)]
    missing = between(mapping, target, '--results-fd=1', success=False)
    assert missing.returncode == 1, missing
    records = [json.loads(row) for row in missing.stdout.splitlines()]
    assert any(r['type'] == 'error' and str(manifest) in r['message'] and
               r.get('class') == 'io' and r.get('os_kind') == 'not_found' for r in records), records
    assert records[-1]['errors'] == sum(r['type'] == 'error' for r in records), records
    assert records[-1]['exit_code'] == 1, records[-1]
    line = json.dumps({'src': path('one'), 'dst': path('chosen'), 'size': 3}) + '\n'
    manifest.write_text(line + 'broken\n')
    malformed = between(mapping, target, '--results-fd=1', success=False)
    assert malformed.returncode == 1, malformed
    records = [json.loads(row) for row in malformed.stdout.splitlines()]
    assert any(r['type'] == 'error' and '--mapping line 2' in r['message'] for r in records), records
    assert records[-1]['errors'] == sum(r['type'] == 'error' for r in records), records
    assert records[-1]['exit_code'] == 1, records[-1]
    assert not checks.listing(target)
    manifest.write_text(line)
    between(mapping, target)
    assert checks.request('GET', target + '/chosen')[1] == b'one'
    assert len(checks.listing(target)) == 1
    between(mapping, target + '-local', '--data-via', '.')
    assert checks.request('GET', target + '-local/chosen')[1] == b'one'
    assert len(checks.listing(target + '-local')) == 1
    result = between(mapping, target + '-one', '--results-fd=1', route=['--data-via', 'source'])
    records = [json.loads(row) for row in result.stdout.splitlines()]
    assert records[0]['type'] == 'run' and records[0]['mapping'] is True, records[0]
    assert records[-1]['exit_code'] == 0, records[-1]
    assert checks.request('GET', target + '-one/chosen')[1] == b'one'
    assert len(checks.listing(target + '-one')) == 1

    print('case: a piped mapping, including a plan that checks the whole destination', flush=True)
    pipe = ['-C', selected, '--mapping-fd', '0']
    # Force the first login to bootstrap again in this disposable lab.
    # Even if the first write to SSH succeeds, only the matching build
    # can ask the runner to consume the descriptor.
    identity = lab.run('syq', '--build-identity').strip()
    installed = f'"$HOME/.local/lib/syq/{identity}/linux-$(uname -m)/syq"'
    lab.remote('source', f'mv {installed} {REMOTE}/previous-helper')
    try:
        between(pipe, target + '-fresh', stdin=line, route=['--data-via', 'source'])
        lab.remote('source', f'cmp {installed} {REMOTE}/previous-helper')
    finally:
        lab.remote('source', f'mv {REMOTE}/previous-helper {installed}')
    assert checks.request('GET', target + '-fresh/chosen')[1] == b'one'
    assert len(checks.listing(target + '-fresh')) == 1
    for placement in ('--into', '--into-new'):
        dest = target + placement
        between(pipe, dest, stdin=json.dumps({'src': path('two'), 'dst': path('sub/second')}) + '\n',
                placement=placement)
        assert checks.request('GET', dest + '/sub/second')[1] == b'two'
        assert len(checks.listing(dest)) == 1

    print('case: two storage helpers check mapping hashes before publishing', flush=True)
    dest = target + '-checked'
    checks.request('PUT', dest + '/existing', b'keep this')
    expected = {'algorithm': 'sha256', 'value': hashlib.sha256(b'one').hexdigest()}
    entries = [
        {'src': path('one'), 'dst': path('good'), 'expected_hash': expected},
        {'src': path('two'), 'dst': path('new'), 'expected_hash': expected},
        {'src': path('two'), 'dst': path('existing'), 'expected_hash': expected, 'size': 3},
    ]
    result = between(pipe, dest, '--results-fd=1', success=False,
                     stdin=''.join(json.dumps(entry) + '\n' for entry in entries))
    assert result.returncode == 23, result
    records = [json.loads(row) for row in result.stdout.splitlines()]
    outcomes = [r for r in records if r['type'] == 'operation_result']
    assert sorted((r['dst']['value'], r['disposition']) for r in outcomes) == [
        (dest + '/existing', 'failed'), (dest + '/good', 'succeeded'), (dest + '/new', 'failed'),
    ], records
    assert all(r['expected_hash'] == expected for r in outcomes), records
    assert all(r['class'] == 'conflict' for r in outcomes if r['disposition'] == 'failed'), records
    assert checks.request('GET', dest + '/good')[1] == b'one'
    assert checks.request('GET', dest + '/existing')[1] == b'keep this'
    absent(dest + '/new')

    print('case: metadata, tags and scoped deletion between services', flush=True)
    checks.request('PUT', selected + '/one', b'one', headers={
        'content-type': 'application/x-routed', 'x-amz-meta-kind': 'example', 'x-amz-tagging': 'color=blue',
    })
    for mode in ('--prune', '--prune-before'):
        stale = target + '/stale'
        checks.request('PUT', stale, b'stale')
        between(['--srcs-in', selected], target, '--copy-metadata=tags,user-metadata,content-type', mode)
        absent(stale)
        headers = checks.request('HEAD', target + '/one')[0]
        headers = {k.lower(): v for k, v in headers.items()}
        assert headers.get('x-amz-meta-kind') == 'example'
        assert headers.get('content-type') == 'application/x-routed'
        tags = checks.request('GET', target + '/one', query={'tagging': ''})[1]
        assert b'<Key>color</Key>' in tags and b'<Value>blue</Value>' in tags


with tempfile.TemporaryDirectory(prefix='syq-server-storage-') as directory:
    root = Path(directory)
    address = socket.gethostbyname(socket.gethostname())
    ENDPOINT = f'http://{address}:9110'
    os.environ.update(AWS_REGION='us-east-1', AWS_ENDPOINT_URL_S3=ENDPOINT, SYQ_TEST_BUCKET=BUCKET,
                      AWS_ACCESS_KEY_ID='syq-test-user', AWS_SECRET_ACCESS_KEY='syq-test-password',
                      AWS_EC2_METADATA_DISABLED='true')
    os.environ.pop('AWS_SESSION_TOKEN', None)
    environment = dict(os.environ, MINIO_ROOT_USER='syq-test-user', MINIO_ROOT_PASSWORD='syq-test-password')
    with (root / 's3-server.log').open('w+') as log:
        s3_server = subprocess.Popen(['/usr/local/libexec/syq-test-s3-server', 'server', '--address', ':9110',
                                      '--console-address', ':9111', str(root / 'data')],
                                     env=environment, stdout=log, stderr=log, start_new_session=True)
        credentials = Path.home() / '.aws' / 'credentials'
        assert not credentials.exists(), 'fixture must not overwrite credentials'
        checks = None
        try:
            sys.argv = [sys.argv[0], '/usr/local/bin/syq']
            spec = importlib.util.spec_from_file_location('storage_checks', '/usr/local/libexec/syq-storage-check.py')
            storage = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(storage)
            storage.create_fixture_bucket(30)
            checks = storage
            prefix = checks.PREFIX
            # The environment's credentials are for this script's own checks.
            # syq gets them from the profile, and only on the runner.
            credentials.parent.mkdir(mode=0o700, exist_ok=True)
            credentials.write_text('[server-storage-test]\naws_access_key_id = syq-test-user\n'
                                   'aws_secret_access_key = syq-test-password\n')
            credentials.chmod(0o600)
            script = ("from pathlib import Path; p=Path(%r); (p/'dataset/sub').mkdir(parents=True); "
                      "(p/'dataset/large').write_bytes(%r*(1024*1024)); (p/'dataset/sub/small').write_text('small\\n')"
                      % (REMOTE, PAYLOAD[:16]))
            lab.remote('source', shlex.join(['python3', '-c', script]))
            lab.remote('source', 'test ! -e ~/.aws/credentials && test -z "${AWS_ACCESS_KEY_ID:-}"')
            expected = hashlib.sha256(PAYLOAD).hexdigest()
            upload = ['--from', 'source', '--srcs-in', REMOTE + '/dataset', '--to', 's3://' + BUCKET,
                      '--into', prefix + '/dataset']

            print('case: a dry run from a server changes nothing in the bucket', flush=True)
            result = syq([*upload, '--dry-run'])
            assert 'Would upload 3 objects' in result.stdout, result
            assert not checks.listing()

            print('case: upload from a server with requests the runner signs', flush=True)
            results = root / 'upload.ndjson'
            result = syq([*upload, '--performance-tuning=s3-part-size=5M', '--results', str(results)])
            assert 'this machine signs its storage requests' in result.stderr, result
            assert hashlib.sha256(checks.request('GET', prefix + '/dataset/large')[1]).hexdigest() == expected
            assert checks.request('GET', prefix + '/dataset/sub/small')[1] == b'small\n'
            records = [json.loads(line) for line in results.read_text().splitlines()]
            assert {(e['kind'], e['host']) for e in records[0]['endpoints']} == {
                ('ssh', 'source'), ('s3', 's3://' + BUCKET)}, records[0]
            assert records[-1]['type'] == 'result' and records[-1]['status'] == 'success', records[-1]
            assert records[-1]['files_transferred'] == 2, records[-1]
            assert 'Up to date' in syq(upload).stdout, 'a second run copied again'

            print('case: download to a server with requests the runner signs', flush=True)
            syq(['--from', 's3://' + BUCKET, '--srcs-in', prefix + '/dataset', '--to', 'source',
                 '--into', REMOTE + '/restored'])
            assert lab.remote('source', f'sha256sum {REMOTE}/restored/large').split()[0] == expected
            assert lab.remote('source', f'cat {REMOTE}/restored/sub/small') == 'small\n'
            assert not Path(REMOTE).exists(), 'the runner received file data'

            data_paths(root, prefix)

            print('case: a server asking for another prefix gets nothing signed', flush=True)
            # A server whose syq copies into "other" in place of the last
            # word of its command, the destination the runner named.
            wrapper = REMOTE + '/other-prefix'
            lab.remote('source', 'cat > %s && chmod +x %s' % (wrapper, wrapper), stdin=(
                '#!/bin/sh\ncount=$#\nindex=0\nfor word do\n  index=$((index + 1))\n'
                '  if [ "$index" -eq "$count" ]; then set -- "$@" %s; else set -- "$@" "$word"; fi\n'
                '  shift\ndone\nexec syq "$@"\n' % 'b3RoZXI'))
            checks.request('PUT', 'other/kept', b'kept')
            try:
                result = syq([*upload, '--prune', '--syq-path', wrapper], ok=False)
                assert 'refused to sign a storage request from the server' in result.stderr, result
                assert checks.request('GET', 'other/kept')[1] == b'kept'
                assert not checks.listing('other/dataset'), 'the server wrote outside the command'
            finally:
                checks.request('DELETE', 'other/kept')

            print('case: a server that cannot reach storage says what to check', flush=True)
            result = syq(upload, ok=False, endpoint=f'http://{address}:9119')
            assert 'this server got no answer from the storage service' in result.stderr, result
            assert 'never through the machine that started the copy' in result.stderr, result

            print('case: interrupting the runner stops the copy on the server', flush=True)
            progress = root / 'interrupted.ndjson'
            interrupted = ['--from', 'source', REMOTE + '/dataset/large', '--to', 's3://' + BUCKET,
                           '--as', prefix + '/interrupted', '--performance-tuning=s3-part-size=5M,s3-parts-per-object=1',
                           '--resource-limits=bandwidth=2MiB', '--results', str(progress)]
            process = subprocess.Popen(['syq', 'cp', '--s3-profile', 'server-storage-test', '--s3-endpoint', ENDPOINT,
                                        '--s3-region', 'us-east-1', '--no-progress', *interrupted],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                                       start_new_session=True, env=profile_only())
            try:
                def uploaded():
                    assert process.poll() is None, ('the copy ended early', process.stderr.read())
                    if not progress.exists():
                        return 0
                    events = [json.loads(line) for line in progress.read_text().splitlines() if line]
                    return max((e['bytes_done'] for e in events if e['type'] == 'progress'), default=0)
                lab.wait_for('uploaded bytes', uploaded, 45)
                assert server_copies(), 'no copy is running on the server'
                # The runner ends with no chance to tell the server anything.
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
                lab.wait_for('the copy on the server to stop', server_copies, 20, done=lambda found: not found)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
            absent(prefix + '/interrupted')
            print('case: running the interrupted copy again finishes it', flush=True)
            interrupted[-1] = str(root / 'resumed.ndjson')
            syq([argument for argument in interrupted if not argument.startswith('--resource-limits')])
            assert hashlib.sha256(checks.request('GET', prefix + '/interrupted')[1]).hexdigest() == expected

            print('case: named sources are signed for at their own names only', flush=True)
            named = ['--from', 'source', REMOTE + '/dataset', '--to', 's3://' + BUCKET, '--into', prefix + '/named']
            checks.request('PUT', prefix + '/named/kept', b'kept')
            syq([*named, '--prune'])
            assert checks.request('GET', prefix + '/named/dataset/sub/small')[1] == b'small\n'
            assert checks.request('GET', prefix + '/named/kept')[1] == b'kept', 'pruning left the named source'

            print('case: more deletions than --max-delete are refused together, unsigned', flush=True)
            for name in ('extra-1', 'extra-2'):
                checks.request('PUT', f'{prefix}/named/dataset/{name}', b'extra')
            result = syq([*named, '--prune', '--max-delete=1'], ok=False)
            assert 'planned deletions exceed --max-delete' in result.stdout + result.stderr, result
            assert 'refused to sign' not in result.stderr, result
            for name in ('extra-1', 'extra-2'):
                assert checks.request('GET', f'{prefix}/named/dataset/{name}')[1] == b'extra'
            syq([*named, '--prune', '--max-delete=2'])
            absent(prefix + '/named/dataset/extra-1')
            absent(prefix + '/named/dataset/extra-2')

            print('case: a receiving machine signs for a copy typed on one server about files on another', flush=True)
            # The source types the command and holds nothing: the files are
            # on the destination, and the storage credentials on the runner,
            # which is the source's receiving machine @laptop.
            there = '/tmp/syq-real-ssh/server-storage'
            script = ("from pathlib import Path; p=Path(%r); (p/'tree/sub').mkdir(parents=True); "
                      "(p/'tree/a').write_text('first\\n'); (p/'tree/sub/b').write_text('second\\n')" % there)
            lab.remote('destination', shlex.join(['python3', '-c', script]))
            for host in ('source', 'destination'):
                lab.remote(host, 'test ! -e ~/.aws/credentials && test -z "${AWS_ACCESS_KEY_ID:-}"')
            # The source logs in to the destination with the runner's
            # forwarded agent, and trusts the host key the runner trusts.
            trusted = lab.run('ssh-keygen', '-F', 'destination', '-f', str(Path.home() / '.ssh/known_hosts'))
            lab.remote('source', 'umask 077; cat >> ~/.ssh/known_hosts', stdin=trusted)
            lab.run('syq', 'persist', 'receive', 'on', '--name', 'laptop', '--notify', 'off',
                    '--auto-approve-root', str(Path.home()))
            try:
                lab.run('syq', 'persist', 'connect', 'source')
                lab.run('syq', 'persist', 'receive', 'wait', 'source', '--timeout', '30')

                def typed_on_source(into, approve, via=()):
                    command = ['syq', 'cp', '--from', 'destination', there + '/tree', '--to', 's3://' + BUCKET,
                               '--into', into, '--auth-from', '@laptop', '--s3-profile', 'server-storage-test',
                               '--s3-endpoint', ENDPOINT, '--s3-region', 'us-east-1', '--no-progress',
                               '--s3-retries=0', *via]
                    process = subprocess.Popen(['ssh', '-A', 'source', 'exec ' + shlex.join(command)],
                                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                               stderr=subprocess.PIPE, text=True, start_new_session=True)
                    try:
                        pending = json.loads(lab.run('syq', 'persist', 'receive', 'pending', '--json', '--wait',
                                                     '--timeout', '30'))
                        assert len(pending) == 1 and pending[0]['kind'] == 'storage', pending
                        shown = json.dumps(pending[0])
                        # The prompt shows the command, the one path its named
                        # source produces, and today's lifetime.
                        assert pending[0]['command'][2:5] == ['--from', 'destination', there + '/tree'], shown
                        if via:
                            assert pending[0]['command'][-len(via):] == list(via), shown
                        assert f'"{into}/tree" and descendants' in pending[0]['description'], shown
                        assert '604800 seconds' in pending[0]['description'], shown
                        lab.run('syq', 'persist', 'receive', 'approve' if approve else 'deny', pending[0]['id'])
                        out, err = process.communicate(timeout=90)
                    finally:
                        if process.poll() is None:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait(timeout=5)
                    assert (process.returncode == 0) == approve, (process.returncode, out, err)
                    assert 'X-Amz-Signature' not in out + err, 'a signed URL reached the output'
                    return err

                err = typed_on_source(prefix + '/relayed', True)
                assert '@laptop signs its storage requests' in err, err
                assert 'storage authorization ready; @laptop may disconnect' in err, err
                assert checks.request('GET', prefix + '/relayed/tree/a')[1] == b'first\n'
                assert checks.request('GET', prefix + '/relayed/tree/sub/b')[1] == b'second\n'
                lab.remote('source', 'test ! -e ' + shlex.quote(there))

                print('case: the signer approves a storage path through the requesting machine', flush=True)
                typed_on_source(prefix + '/via-client', True, ('--data-via', '.'))
                assert checks.request('GET', prefix + '/via-client/tree/sub/b')[1] == b'second\n'

                print('case: a receiving machine that denies the request leaves the bucket alone', flush=True)
                typed_on_source(prefix + '/denied', False)
                assert not checks.listing(prefix + '/denied')
            finally:
                lab.run('syq', 'persist', 'receive', 'off')
                subprocess.run(['ssh', 'destination', 'rm -rf ' + there], timeout=30)
        finally:
            try:
                subprocess.run(['ssh', 'source', 'rm -rf ' + REMOTE], timeout=30)
                if checks is not None:
                    checks.clean()
                    checks.request('DELETE')
            finally:
                credentials.unlink(missing_ok=True)
                os.killpg(s3_server.pid, signal.SIGTERM)
                try:
                    s3_server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(s3_server.pid, signal.SIGKILL)
                    s3_server.wait(timeout=5)
                if s3_server.returncode not in (0, -signal.SIGTERM):
                    log.seek(0)
                    print(log.read(), flush=True)
print('Copies between a server and a bucket over real SSH passed', flush=True)
