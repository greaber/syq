"""Different PATH build, pinned return helper, unchanged streams and arguments."""
import json
from pathlib import Path
import shlex
import subprocess
import tempfile


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=40, **kwargs)
    assert result.returncode == 0, (args, result)
    return result.stdout


print("case: discovery and return copies work from a different server PATH build", flush=True)
identity = run("syq", "--build-identity")
other = run("ssh", "source", "syq-other-build --build-identity")
assert identity != other, (identity, other)
run("syq", "persist", "receive", "on", "--auto-approve-root", "/tmp/syq-real-ssh-receive", "--notify", "off")
run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
run("ssh", "source", "syq-other-build persist destinations wait laptop --timeout 5")
root = Path("/tmp/syq-real-ssh-receive")
expected = run("ssh", "source", "cat /tmp/syq-real-ssh/return-source/message.txt")
for name in ("@laptop",):
    target = "skew-explicit"
    run("ssh", "source", shlex.join([
        "syq-other-build", "cp", "/tmp/syq-real-ssh/return-source/message.txt",
        "--to", name, "--as", target,
    ]))
    assert (root / target).read_bytes() == expected
# The command says it runs as the receiving connection's version.
notice = subprocess.run(["ssh", "source", shlex.join([
    "syq-other-build", "cp", "/tmp/syq-real-ssh/return-source/message.txt",
    "--to", "@laptop", "--as", "skew-notice",
])], capture_output=True, timeout=40)
assert notice.returncode == 0, notice
build = identity.strip()
assert (b"syq: @laptop is connected with syq " + build + b", so this command runs as syq "
        + build + b"\n") in notice.stderr, notice.stderr

print("case: handoff preserves inherited results fd and raw path bytes", flush=True)
script = r'''
import base64, json, os, subprocess, tempfile
base = b'/tmp/syq-real-ssh/handoff-source'
os.mkdir(base)
name = b'raw-\xff\n$(false)'
source = base + b'/' + name
with open(source, 'wb') as f:
    f.write(b'raw handoff\x00\xff')
with tempfile.TemporaryFile() as results:
    argv = ['syq-other-build', 'cp', os.fsdecode(source), '--to', '@laptop',
            '--as', 'skew-argv', '--results-fd', str(results.fileno())]
    result = subprocess.run(argv, capture_output=True,
                            pass_fds=(results.fileno(),), timeout=30)
    assert result.returncode == 0, result
    results.seek(0)
    records = [json.loads(line) for line in results]
    assert sum(record.get('type') == 'result' for record in records) == 1, records
    assert records[-1]['status'] == 'success', records

print('case: mapping stdin and results survive return handoff', flush=True)
manifest = json.dumps({'src': {'encoding': 'base64', 'value': base64.b64encode(name).decode()},
                       'dst': {'encoding': 'utf-8', 'value': 'nested/mapped'}}).encode() + b'\n'
with tempfile.TemporaryFile() as results:
    result = subprocess.run(['syq-other-build', 'cp', '-C', os.fsdecode(base), '--mapping-fd', '0',
                             '--to', '@laptop', '--into', 'skew-mapping',
                             '--results-fd', str(results.fileno())],
                            input=manifest, capture_output=True, pass_fds=(results.fileno(),), timeout=30)
    assert result.returncode == 0, result
    results.seek(0)
    records = [json.loads(line) for line in results]
    assert records[-1]['status'] == 'success', records

print('case: handoff preserves a mapping descriptor and its starting offset', flush=True)
with tempfile.TemporaryFile() as mapping:
    mapping.write(b'skip\n' + manifest)
    mapping.seek(5)
    result = subprocess.run(['syq-other-build', 'cp', '-C', os.fsdecode(base),
                             '--mapping-fd', str(mapping.fileno()), '--to', '@laptop',
                             '--into', 'skew-fd', '--results-fd', '1'],
                            input=b'invalid stdin', capture_output=True,
                            pass_fds=(mapping.fileno(),), timeout=30)
    assert result.returncode == 0, result
    assert mapping.tell() == 5 + len(manifest)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert records[-1]['status'] == 'success', records

print('case: invalid return mappings still settle results after handoff', flush=True)
with tempfile.TemporaryFile() as results:
    result = subprocess.run(['syq-other-build', 'cp', '--mapping-fd', '0', '--to', '@laptop',
                             '--into', 'skew-invalid-mapping', '--results-fd', str(results.fileno())],
                            input=b'invalid JSON\n', capture_output=True,
                            pass_fds=(results.fileno(),), timeout=30)
    assert result.returncode != 0 and b'--mapping' in result.stderr, result
    results.seek(0)
    records = [json.loads(line) for line in results]
    assert records[-1]['status'] == 'failed', records
'''
run("ssh", "source", "python3 -c " + shlex.quote(script))
assert (root / "skew-argv").read_bytes() == b"raw handoff\x00\xff"
assert (root / "skew-mapping" / "nested" / "mapped").read_bytes() == b"raw handoff\x00\xff"
assert (root / "skew-fd" / "nested" / "mapped").read_bytes() == b"raw handoff\x00\xff"
assert not (root / "skew-invalid-mapping").exists()
assert json.loads(run("syq", "persist", "receive", "pending", "--json")) == []

print("case: piped and single-writer FIFO ignore rules survive handoff and protect pruning", flush=True)
setup = r'''
from pathlib import Path
base = Path('/tmp/syq-real-ssh/handoff-source')
source = base / 'ignore-source'
source.mkdir()
for name in ['keep.txt', 'drop.tmp', 'allow.tmp', 'skip.log', 'drop.cache', 'keep.cache']:
    (source / name).write_bytes(b'new source contents')
(base / 'extra-rules').write_bytes(b'*.cache\n')
'''
run("ssh", "source", "python3 -c " + shlex.quote(setup))

print("case: SSH source ignore counts agree in live copies and dry runs", flush=True)
with tempfile.TemporaryDirectory(prefix="syq-ignore-counts-") as temp:
    for dry_run in [False, True]:
        results = str(Path(temp) / f"results-{dry_run}.jsonl")
        run("syq", "cp", "--from", "source", "--srcs-in",
            "/tmp/syq-real-ssh/handoff-source/ignore-source",
            "--into", str(Path(temp) / f"destination-{dry_run}"),
            "--ignore", "*.tmp", "--results", results,
            *(["--dry-run"] if dry_run else []))
        terminal = json.loads(Path(results).read_text().splitlines()[-1])
        assert terminal["files_excluded"] == 2, terminal

run("syq", "persist", "receive", "on", "--max-delete", "1", "--notify", "off")
run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
try:
    for binary in ["syq", "syq-other-build"]:
        for kind in ["stdin", "fifo", "descriptor"]:
            target = "ignore-" + binary + "-" + kind
            destination = root / target
            destination.mkdir()
            for name in ["orphan.tmp", "orphan.log", "orphan.cache", "drop.tmp", "stale.txt"]:
                (destination / name).write_bytes(b'protected destination contents')
            script = r'''
import os, subprocess, sys
base = '/tmp/syq-real-ssh/handoff-source'
binary, kind, target = sys.argv[1:]
patterns = b'\xef\xbb\xbf*.tmp\r\n'
path = '/dev/stdin' if kind == 'stdin' else base + '/fifo-' + binary
writer = None
if kind == 'fifo':
    os.mkfifo(path)
    writer = subprocess.Popen([sys.executable, '-c',
        'import sys; f = open(sys.argv[1], "wb"); f.write(bytes.fromhex(sys.argv[2])); f.close()',
        path, patterns.hex()])
try:
    args = [binary, 'cp', '--srcs-in', base + '/ignore-source', '--ignore', '*.log',
            '--ignore', '!drop.tmp', *(['--ignore-from-fd', '0'] if kind == 'descriptor' else ['--ignore-from', path]),
            '--ignore', '!allow.tmp',
            '--ignore-from', base + '/extra-rules', '--ignore', '!keep.cache',
            '--to', '@laptop', '--into', target,
            '--prune', '--max-delete', '1']
    if kind == 'stdin':
        args.append('--follow')  # /dev/stdin is a symlink on Linux.
    result = subprocess.run(args, input=patterns if kind != 'fifo' else None,
                            capture_output=True, timeout=15)
    assert result.returncode == 0, result
    if writer:
        assert writer.wait(timeout=3) == 0
finally:
    if writer and writer.poll() is None:
        writer.kill()
        writer.wait(timeout=3)
'''
            run("ssh", "source", shlex.join(["python3", "-c", script, binary, kind, target]))
            for name in ["keep.txt", "allow.tmp", "keep.cache"]:
                assert (destination / name).read_bytes() == b'new source contents', (target, name)
            for name in ["orphan.tmp", "orphan.log", "orphan.cache", "drop.tmp"]:
                assert (destination / name).read_bytes() == b'protected destination contents', (target, name)
            for name in ["skip.log", "drop.cache", "stale.txt"]:
                assert not (destination / name).exists(), (target, name)
    print("case: pruning without --max-delete keeps to the laptop's limit", flush=True)
    destination = root / "laptop-limit"
    destination.mkdir()
    for name in ["extra-1", "extra-2"]:
        (destination / name).write_bytes(b"extra")
    run("ssh", "source", "mkdir -p /tmp/syq-real-ssh/handoff-source/limit-source && "
        "printf kept > /tmp/syq-real-ssh/handoff-source/limit-source/kept")
    prune = shlex.join(["syq", "cp", "--srcs-in", "/tmp/syq-real-ssh/handoff-source/limit-source",
                        "--to", "@laptop", "--into", "laptop-limit", "--prune", "--no-progress"])
    preview = prune + " --dry-run"
    # Two planned deletions exceed the laptop's limit of one: none happen,
    # and a dry run, whose grant deletes nothing, predicts that.
    for command in [preview, prune]:
        exceeded = subprocess.run(["ssh", "source", command], capture_output=True, timeout=40)
        assert exceeded.returncode == 25, exceeded
        assert (destination / "extra-1").exists() and (destination / "extra-2").exists()
    (destination / "extra-2").unlink()
    run("ssh", "source", preview)
    assert (destination / "extra-1").exists()
    run("ssh", "source", prune)
    assert not (destination / "extra-1").exists()
    assert (destination / "kept").read_bytes() == b"kept"
    # With pruning off on the laptop, the copy is refused, and so is its dry
    # run, the same way, though nothing is left to delete.
    run("syq", "persist", "receive", "on", "--max-delete", "0", "--notify", "off")
    run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
    refusals = []
    for command in [preview, prune]:
        result = subprocess.run(["ssh", "source", command], capture_output=True, timeout=40)
        reasons = [line for line in result.stderr.splitlines() if b"pruning needs a positive --max-delete" in line]
        assert result.returncode != 0 and reasons, result
        refusals.append((result.returncode, reasons))
    assert refusals[0] == refusals[1], refusals
finally:
    run("syq", "persist", "receive", "on", "--max-delete", "0", "--notify", "off")
    run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
print("Return build handoff passed", flush=True)
