#!/usr/bin/env python3
"""Exercise the standalone script, including piped prompts and failure cleanup.

Remote tests here fake only SSH and syq; rsync still runs its real client/server
protocol. tests/real-ssh additionally exercises real syq over real OpenSSH.
"""
from support import SCRIPTS

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import pty
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = SCRIPTS / 'try-benchmark.sh'
FAKE_SYQ = r'''#!/usr/bin/env python3
import json, os, pathlib, shutil, subprocess, sys, time
args=sys.argv[1:]
if os.environ.get('BENCH_TEST_ARGS_LOG'):
    with open(os.environ['BENCH_TEST_ARGS_LOG'], 'a') as log: log.write(json.dumps(args)+'\n')
if args in (['--version'], ['--build-identity']):
    print('syq test double'); sys.exit(0)
config=pathlib.Path(os.environ['XDG_CONFIG_HOME'])/'syq'/'persistence.json'
if args == ['persist', 'off']:
    if os.environ.get('BENCH_TEST_PERSIST_FAIL'): sys.exit(25)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('{"enabled": false}')
    print('SSH connection persistence is off'); sys.exit(0)
assert json.loads(config.read_text()) == {'enabled': False}
assert '--pscope' not in args
# Releases through v0.7.1 spell metadata selection --preserve; later builds
# use --copy-metadata and refuse --preserve.
if ('--copy-metadata=permissions' if os.environ.get('BENCH_TEST_OLD') else '--preserve=permissions') in args:
    print('error: unexpected metadata option', file=sys.stderr); sys.exit(2)
# Releases through v0.7.1 spell in-place writes --inplace; later builds use
# --in-place=MODE and refuse --inplace.
if ('--in-place' if os.environ.get('BENCH_TEST_OLD') else '--inplace') in [a.split('=')[0] for a in args]:
    print('error: unexpected in-place option', file=sys.stderr); sys.exit(2)
if '--dry-run' in args: sys.exit(0)
if os.environ.get('BENCH_TEST_ENV_LOG'):
    with open(os.environ['BENCH_TEST_ENV_LOG'], 'a') as log:
        log.write(json.dumps({'config': str(config), 'runtime': os.environ['XDG_RUNTIME_DIR']})+'\n')
src=pathlib.Path(args[args.index('--srcs-in')+1])
dst=pathlib.Path(args[args.index('--into-existing')+1])
if src.name == 'probe' and os.environ.get('BENCH_TEST_ASK'):
    print('Credentials:', flush=True)
    with open('/dev/tty') as terminal:
        if terminal.readline().strip() != 'test': sys.exit(4)
if not dst.is_dir(): sys.exit(24)
if src.name == 'probe' and os.environ.get('BENCH_TEST_SETUP_FAIL'):
    print('helper installation failed', file=sys.stderr); sys.exit(23)
mode=os.environ.get('BENCH_TEST_FAILURE', '') if src.name != 'probe' else ''
if mode == 'fail': sys.exit(23)
if mode == 'hang':
    child=subprocess.Popen(['sleep','300'])
    pidfile=pathlib.Path(os.environ['BENCH_TEST_PID'])
    # Whoever sees it can end this process at once.
    pidfile.with_suffix('.new').write_text(str(child.pid))
    pidfile.with_suffix('.new').rename(pidfile)
    child.wait(); sys.exit(1)
copy_start=time.monotonic()
shutil.copytree(src,dst,dirs_exist_ok=True)
copy_ms=int((time.monotonic()-copy_start)*1000)
if '--results' in args:
    result={'type': 'result', 'status': 'success'}
    if not os.environ.get('BENCH_TEST_OLD'):
        if dst.name == 'calibration':
            copy_ms=2500 if os.environ.get('BENCH_TEST_GROW') and len(list(src.iterdir())) == 1024 else 5000
        if dst.name == 'warmup':
            copy_ms=1000 if os.environ.get('BENCH_TEST_SHORT_WARMUP') else int(os.environ.get('BENCH_TEST_WARMUP_MS', '60000'))
        result['timings']={'transfer_ms':copy_ms}
    if os.environ.get('BENCH_TEST_BAD_TIMING'):
        result['timings']={'transfer_ms':999999999}
    progress={'type':'progress','activity':{'summary':'Observed worker time: source response 100% (test fixture)'}}
    lines=[] if os.environ.get('BENCH_TEST_OLD') or '--stats' not in args else [json.dumps(progress)]
    pathlib.Path(args[args.index('--results')+1]).write_text('\n'.join(lines+[json.dumps(result)])+'\n')
if '--quiet' not in args and src.name == 'probe':
    print('test double: preparing matching remote helper', flush=True)
if '--quiet' not in args and '--suppress-summary' not in args:
    print('test double: copy statistics')
if mode == 'corrupt':
    next(dst.iterdir()).write_bytes(b'bad')
if dst.name == 'warmup' and os.environ.get('BENCH_TEST_CORRUPT_WARMUP'):
    next(dst.iterdir()).write_bytes(b'bad')
'''
FAKE_SSH = '''#!/usr/bin/env bash
set -eu
if [[ ${BENCH_TEST_SSH_LOG:-} != '' ]]; then
    { printf '%q ' "$@"; printf '\n'; } >> "$BENCH_TEST_SSH_LOG"
fi
while [[ $1 == -o ]]; do shift 2; done
shift
if [[ ${BENCH_TEST_CLEANUP_FAIL:-} == 1 && $* == *cleanup_dir=* ]]; then exit 255; fi
if [[ ${BENCH_TEST_GENERATION_FAIL:-} == 1 && $* == *'openssl enc'* ]]; then exit 23; fi
exec /bin/sh -c "$*"
'''


REQUIRED_TOOLS = (
    'bash', 'rsync', 'openssl', 'dd', 'split', 'cksum', 'cmp',
    'awk', 'mktemp', 'mkdir', 'rm', 'cat', 'ps', 'sleep', 'sed',
    'cp', 'mv', 'python3', 'sh', 'perl', 'df',
)
HOST_TOOLS = {name: shutil.which(name) for name in REQUIRED_TOOLS}


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='syq-benchmark-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        for name, content in [('syq', FAKE_SYQ), ('ssh', FAKE_SSH)]:
            path = self.bin / name
            path.write_text(content)
            path.chmod(0o755)
        self.scratch = self.root / "scratch with 'quotes' and $dollar"
        self.scratch.mkdir()
        self.sentinel = self.scratch / 'keep-me'
        self.sentinel.write_text('existing user data')
        # Do not accidentally discover a developer's installed syq during the
        # missing-install test. All other commands use the host's real tools.
        for name in REQUIRED_TOOLS:
            executable = HOST_TOOLS[name]
            if executable is None:
                self.fail(f'Missing test prerequisite: {name}')
            (self.bin / name).symlink_to(executable)
        self.env = dict(os.environ, PATH=str(self.bin),
                        SYQ_BENCHMARK_TEST_SMALL_FIXTURES='1')

    def invoke(self, *args, env=None, scratch=None):
        target = scratch or self.scratch
        with subprocess.Popen(
            ['/bin/bash', str(SCRIPT), '--yes', '--mode', 'local', '--source-dir', str(target),
             '--dest-dir', str(target), '--rounds', '1', '--workload', 'large', '--size', 'quick', *args],
            env=env or self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as proc:
            try:
                output, errors = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            except KeyboardInterrupt:
                # The script got the signal as well, and is ending its copy.
                # subprocess.run would kill it after a quarter of a second.
                proc.wait()
                raise
        return subprocess.CompletedProcess(proc.args, proc.returncode, output, errors)

    def assert_clean(self):
        self.assertEqual(self.sentinel.read_text(), 'existing user data')
        self.assertEqual(list(self.scratch.iterdir()), [self.sentinel])

    def test_single_syq_trial_with_literal_tuning_options(self):
        import json
        log = self.root / 'args.jsonl'
        tuning = 'batch-files=256,batch-bytes=2M'
        result = self.invoke('--mode', 'push', '--host', 'test-host', '--tool', 'syq',
                             '--', '-vv', '--no-tcp', '--performance-tuning', 'workers=4', '--performance-tuning', tuning,
                             env=dict(self.env, BENCH_TEST_ARGS_LOG=str(log)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count('Command:'), 1)
        self.assertIn('Local scratch:', result.stdout)
        self.assertEqual(result.stdout.count('test double: copy statistics'), 1)
        self.assertEqual(result.stdout.count(', trial 1/1'), 1)
        self.assertNotIn('large rsync', result.stdout)
        # The metadata-option probe is a dry run, not a copy.
        copies = [args for args in map(json.loads, log.read_text().splitlines())
                  if args[0] == 'cp' and '--dry-run' not in args]
        self.assertEqual(len(copies), 2)  # setup and one scored copy
        for args in copies:
            self.assertIn('--no-tcp', args)
            self.assertEqual(args[args.index('--performance-tuning')+1], 'workers=4')
            self.assertEqual([args[i+1] for i, a in enumerate(args) if a == '--performance-tuning'], ['workers=4', tuning])
        self.assert_clean()

    def test_warmup_precedes_scored_copies_in_both_directions(self):
        import json
        for mode in ['push', 'pull']:
            with self.subTest(mode=mode):
                log = self.root / ('warmup-' + mode + '.jsonl')
                result = self.invoke('--mode', mode, '--host', 'test-host', '--tool', 'syq',
                                     '--workload', 'both', '--', '--no-tcp',
                                     env=dict(self.env, BENCH_TEST_ARGS_LOG=str(log)))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                copies = [a for a in map(json.loads, log.read_text().splitlines())
                          if a[0] == 'cp' and '--dry-run' not in a]
                destinations = [Path(a[a.index('--into-existing')+1]).name for a in copies]
                self.assertEqual(destinations, ['probe', 'warmup', 'trial', 'warmup', 'trial'])
                self.assertTrue(all('--no-tcp' in a for a in copies))
                self.assertEqual(result.stdout.count('Verified warm-up;'), 2)
                self.assertEqual(result.stdout.count(', trial 1/1'), 2)
                self.assertIn('small: 65536 bytes per trial', result.stdout)
                if mode == 'pull':
                    self.assertEqual(result.stdout.count('Generating matching remote warm-up data'), 2)
                    self.assertEqual(result.stdout.count('Staging source on remote host'), 2)
                self.assert_clean()

    def test_warmup_can_be_skipped_and_manual_tuning_skips_it(self):
        options = [('--warmup', 'off'), ('--', '--performance-tuning', 'workers=1'),
                   ('--', '--performance-tuning=workers=1'), ('--', '--performance-tuning', 'request-size=1M'),
                   ('--', '--performance-tuning=request-size=1M'), ('--tool', 'rsync')]
        for args in options:
            with self.subTest(args=args):
                result = self.invoke('--mode', 'push', '--host', 'test-host', *args)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn('Warming up syq', result.stdout)
                self.assertIn('Results (MB/s', result.stdout)
                self.assert_clean()

    def test_short_warmup_stops_at_limit_and_keeps_scored_size(self):
        result = self.invoke('--mode', 'pull', '--host', 'test-host', '--tool', 'syq',
                             '--workload', 'small',
                             env=dict(self.env, BENCH_TEST_SHORT_WARMUP='1'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count('Verified warm-up;'), 2)
        self.assertIn('limit before 60 copying seconds', result.stdout)
        self.assertIn('small: 65536 bytes per trial', result.stdout)
        self.assert_clean()

    def test_warmup_failures_stop_before_scoring(self):
        for failure in ['BENCH_TEST_CORRUPT_WARMUP', 'BENCH_TEST_GENERATION_FAIL']:
            with self.subTest(failure=failure):
                result = self.invoke('--mode', 'pull', '--host', 'test-host',
                                     env=dict(self.env, **{failure: '1'}))
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(', trial 1/', result.stdout)
                self.assertNotIn('Results (', result.stdout)
                self.assert_clean()

    def test_thirty_seconds_no_longer_finishes_warmup(self):
        result = self.invoke('--mode', 'push', '--host', 'test-host', '--tool', 'syq',
                             '--workload', 'small',
                             env=dict(self.env, BENCH_TEST_WARMUP_MS='30000'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count('Verified warm-up;'), 3)
        self.assertIn('limit before 60 copying seconds', result.stdout)
        self.assertIn('small: 65536 bytes per trial', result.stdout)
        self.assert_clean()

    def test_warmup_missing_old_timing_does_not_claim_it_settled(self):
        result = self.invoke('--mode', 'push', '--host', 'test-host', '--tool', 'syq',
                             env=dict(self.env, BENCH_TEST_OLD='1'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('cannot report copying time; tuning may not have settled', result.stdout)
        self.assertIn('Results (MB/s', result.stdout)
        self.assert_clean()

    def test_single_baseline_tool(self):
        for tool in ['rsync', 'cp']:
            with self.subTest(tool=tool):
                result = self.invoke('--tool', tool)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn('Command:', result.stdout)
                self.assertNotIn('large syq', result.stdout)
                self.assert_clean()

    def test_activity_summary_is_printed_once_per_scored_trial(self):
        for old in [False, True]:
            result = self.invoke('--tool', 'syq', '--workload', 'small',
                env=dict(self.env, **({'BENCH_TEST_OLD':'1'} if old else {})))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.count('Observed worker time:'), 0 if old else 1)
            self.assert_clean()

    def test_activity_timeline_reports_changes_without_repeating_stable_states(self):
        records = self.root / 'timeline.ndjson'
        def sample(ms, worker, operation):
            return {'type':'progress', 'timings':{'total_ms':ms}, 'activity': {
                'summary':'final summary', 'workers':{'fractions':{worker:1}},
                'endpoints':[{'label':'destination worker 0', 'actors':[
                    {'role':'filesystem', 'fractions':{operation:1}}]}]}}
        records.write_text('\n'.join(json.dumps(row) for row in [
            sample(1000,'destination_ack','filesystem_copy'),
            sample(2000,'destination_ack','filesystem_copy'),
            sample(3000,'source_response','destination_write')])+'\n')
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        result = subprocess.run(['bash', '-c',
            definitions + '\nactivity_summary "$1"', 'timeline-test', str(records)],
            text=True, capture_output=True, env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count('workers: destination ack'), 1)
        self.assertIn('3.00s  workers: source response', result.stdout)
        self.assertIn('destination worker 0 / filesystem: destination write', result.stdout)
        self.assertNotIn('2.00s', result.stdout)

    def test_in_place_option_matches_the_syq_version(self):
        log = self.root / 'args.jsonl'
        for option, old in [(['--in-place=update'], False), (['--in-place', 'new'], False),
                            (['--inplace'], True)]:
            with self.subTest(option=option):
                log.unlink(missing_ok=True)
                env = dict(self.env, BENCH_TEST_ARGS_LOG=str(log))
                if old:
                    env['BENCH_TEST_OLD'] = '1'
                result = self.invoke('--tool', 'syq', '--', *option, env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                copies = [args for args in map(json.loads, log.read_text().splitlines())
                          if args[0] == 'cp' and '--dry-run' not in args]
                self.assertTrue(copies)
                for args in copies:
                    start = args.index(option[0])
                    self.assertEqual(args[start:start + len(option)], option)
                self.assert_clean()

    def test_explicit_stats_survive_concise_output(self):
        result = self.invoke('--tool', 'syq', '--', '--stats')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count('test double: copy statistics'), 1)
        self.assertNotIn('Command:', result.stdout)
        self.assert_clean()

    def test_tuning_cannot_redirect_copy_or_output(self):
        for args in [('--', '--as', str(self.scratch)), ('--', '--results', str(self.sentinel)),
                     ('--', '--prune'), ('--', '--performance-tuning'),
                     ('--tool', 'cp', '--mode', 'push', '--host', 'test-host'),
                     ('--tool', 'rsync', '--', '--no-tcp')]:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Versions:', result.stdout)
                self.assert_clean()

    def test_default_noninteractive_requires_host_before_creating_scratch(self):
        result = subprocess.run(
            ['/bin/bash', str(SCRIPT), '--yes', '--source-dir', str(self.scratch)],
            env=self.env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Pass --host USER@HOST', result.stderr)
        self.assert_clean()

    def test_generation_and_checks_keep_launch_directory(self):
        log = self.root / 'working-directories'
        for name in ['cksum', 'split']:
            executable = shutil.which(name)
            path = self.bin / name
            path.unlink()
            path.write_text('#!/bin/bash\npwd -P >> ' + shlex.quote(str(log)) +
                            '\nexec ' + shlex.quote(executable) + ' "$@"\n')
            path.chmod(0o755)
        result = self.invoke('--workload', 'small')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(log.read_text().splitlines())
        self.assertEqual(set(log.read_text().splitlines()), {str(Path.cwd().resolve())})
        self.assert_clean()

    def test_checksum_command_failure_is_not_hidden_by_path_normalization(self):
        executable = shutil.which('cksum')
        path = self.bin / 'cksum'
        path.unlink()
        path.write_text('#!/bin/bash\nif [[ $* == */trial/* ]]; then exit 23; fi\nexec ' +
                        shlex.quote(executable) + ' "$@"\n')
        path.chmod(0o755)
        for mode in ['local', 'push']:
            with self.subTest(mode=mode):
                result = self.invoke('--mode', mode, '--host', 'test-host')
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Results (', result.stdout)
                self.assert_clean()

    def test_local_summary_reports_seconds_even_for_a_fast_clone(self):
        records = self.root / 'results'
        records.write_text('large cp 0.002 6710886400\nlarge cp 0.004 6710886400\n')
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        result = subprocess.run(['/bin/bash', '-c', definitions +
                                 '\nsummarize_results "$1" seconds', 'summary-test', str(records)],
                                env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(['large', 'cp', '0.003', '0.002', '0.004', '2'],
                      [line.split() for line in result.stdout.splitlines()])

    def test_timing_breakdown_and_short_or_setup_heavy_notes(self):
        records = self.root / 'timings'
        records.write_text('large 10 8000 80000000\nlarge 14 10000 80000000\n'
                           'small 10 3000 6000000\nshort 0.4 100 1000000\n'
                           'zero 0.01 0 1000\nzero 1 500 1000\n'
                           'old 5 n/a 1000000\nold 7 5000 1000000\n'
                           'boundary 10 8000 8000000\nbelow 10 8001 8000000\n')
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        result = subprocess.run(['/bin/bash', '-c', definitions +
                                 '\nsummarize_syq_timings "$1"', 'timing-test', str(records)],
                                env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [line.split() for line in result.stdout.splitlines()]
        self.assertIn(['large', '12.000', '9.000', '3.000', '9.000'], rows)
        self.assertIn(['old', '6.000', 'n/a', 'n/a', 'n/a'], rows)
        self.assertIn(['zero', '0.505', '0.250', '0.255', 'n/a'], rows)
        self.assertIn('Note (zero): copying speed unavailable', result.stdout)
        self.assertIn('Note (small): 70%', result.stdout)
        self.assertIn('Note (short): syq copying averaged under 1 second', result.stdout)
        self.assertIn('Note (large): 25%', result.stdout)
        self.assertIn('Note (boundary): 20%', result.stdout)
        self.assertNotIn('Note (below)', result.stdout)
        self.assertIn('not pure network time', result.stdout)

    def test_fixed_size_with_old_syq_keeps_total_results(self):
        result = self.invoke('--tool', 'syq', env=dict(self.env, BENCH_TEST_OLD='1'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Results (seconds', result.stdout)
        self.assertIn('copying timing unavailable', result.stdout)
        self.assert_clean()

    def test_metadata_option_matches_the_installed_syq(self):
        for old, option in [(False, '--copy-metadata=permissions'), (True, '--preserve=permissions')]:
            with self.subTest(old=old):
                log = self.root / f'args-{old}.log'
                env = dict(self.env, BENCH_TEST_ARGS_LOG=str(log))
                if old:
                    env['BENCH_TEST_OLD'] = '1'
                result = self.invoke('--tool', 'syq', env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                copies = [args for args in map(json.loads, log.read_text().splitlines())
                          if '--into-existing' in args]
                self.assertTrue(copies)
                self.assertTrue(all(option in args for args in copies), copies)
                self.assert_clean()

    def test_copying_interval_reads_released_and_current_results(self):
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        records = self.root / 'timings.json'
        for milliseconds in [0, 5321]:
            for version, timing in [(2, {'copying_elapsed_ms': milliseconds}),
                                    (4, {'timings': {'transfer_ms': milliseconds}})]:
                with self.subTest(version=version, milliseconds=milliseconds):
                    records.write_text(json.dumps(dict(
                        type='result', status='success', schema_version=version,
                        **timing)) + '\n')
                    for required in ['', 'required']:
                        result = subprocess.run(
                            ['/bin/bash', '-c', definitions + '\ncopying_interval "$1" "$2"',
                             'timing-test', str(records), required],
                            env=self.env, capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout, f'{milliseconds}\n')

    def test_invalid_timing_is_rejected(self):
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        records = self.root / 'timings.json'
        for record in ['{}', '{bad json',
                       '{"type":"result","status":"failed","copying_elapsed_ms":1}',
                       '{"type":"result","status":"success","copying_elapsed_ms":-1}']:
            with self.subTest(record=record):
                records.write_text(record + '\n')
                result = subprocess.run(['/bin/bash', '-c', definitions +
                                         '\ncopying_interval "$1"', 'timing-test', str(records)],
                                        env=self.env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
        result = self.invoke('--tool', 'syq', env=dict(self.env, BENCH_TEST_BAD_TIMING='1'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('copying interval exceeds total trial time', result.stderr)
        self.assertNotIn('Results (', result.stdout)
        self.assert_clean()

    def test_auto_sizes_with_syq_for_each_direction(self):
        def run_mode(mode):
            scratch = self.root / f"scratch-{mode} with 'quotes' and $dollar"
            scratch.mkdir()
            sentinel = scratch / 'keep-me'
            sentinel.write_text('existing user data')
            result = self.invoke('--mode', mode, '--host', 'test-host',
                                 '--workload', 'small', '--size', 'auto',
                                 env=dict(self.env, BENCH_TEST_GROW='1',
                                          SYQ_BENCHMARK_TEST_SMALL_FIXTURES='0'),
                                 scratch=scratch)
            return mode, scratch, sentinel, result

        inner = configured_inner_jobs()
        mode_workers = 1 if inner == 1 else min(3, inner) if inner is not None else 3
        if mode_workers <= 1:
            results = [run_mode(mode) for mode in ['local', 'push', 'pull']]
        else:
            with ThreadPoolExecutor(max_workers=mode_workers) as pool:
                results = list(pool.map(run_mode, ['local', 'push', 'pull']))
        for mode, scratch, sentinel, result in results:
            with self.subTest(mode=mode):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('Generating 2048 files', result.stdout)
                self.assertEqual(result.stdout.count('Verified sizing copy'), 2)
                self.assertIn('small: 16777216 bytes per trial', result.stdout)
                self.assertEqual(result.stdout.count('trial 1/1'), 3 if mode == 'local' else 2)
                self.assertEqual(sentinel.read_text(), 'existing user data')
                self.assertEqual(list(scratch.iterdir()), [sentinel])

    def test_auto_rejects_missing_timing_with_fixed_size_recovery(self):
        result = self.invoke('--size', 'auto', '--workload', 'small',
                             env=dict(self.env, BENCH_TEST_OLD='1'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--size quick', result.stderr)
        self.assertNotIn('Results (', result.stdout)
        self.assert_clean()

    def test_auto_stops_at_available_space(self):
        (self.bin / 'df').unlink()
        (self.bin / 'df').write_text('#!/bin/sh\necho "Filesystem 1024-blocks Used Available Capacity Mounted"\necho "test 36409 0 36409 0% /"\n')
        (self.bin / 'df').chmod(0o755)
        result = self.invoke('--size', 'auto', '--workload', 'small',
                             env=dict(self.env, BENCH_TEST_GROW='1',
                                              SYQ_BENCHMARK_TEST_SMALL_FIXTURES='0'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('WARNING: available scratch space', result.stderr)
        self.assertEqual(result.stdout.count('Verified sizing copy'), 1)
        self.assert_clean()

    def test_sizing_math_caps_growth_and_handles_timer_resolution(self):
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        for current, ms, capacity, expected in [(64, 0, 10000, 640),
                (64, 2500, 10000, 128), (64, 2500, 100, 100),
                (64, 4999, 10000, 80), (64, 1, 32, 32)]:
            result = subprocess.run(['/bin/bash', '-c', definitions +
                                     '\nnext_amount "$1" "$2" "$3"', 'sizing-test',
                                     str(current), str(ms), str(capacity)],
                                    env=self.env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(int(result.stdout), expected)

    def test_auto_corruption_is_not_used_for_sizing(self):
        result = self.invoke('--size', 'auto', '--workload', 'small',
                             env=dict(self.env, BENCH_TEST_FAILURE='corrupt'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Sizing copy content check failed', result.stderr)
        self.assertNotIn('Increasing', result.stdout)
        self.assert_clean()

    def test_speed_summary_uses_decimal_bytes_and_mean_trial_speeds(self):
        records = self.root / 'results'
        records.write_text('large syq 1.000 1000000\nlarge syq 2.000 1000000\n'
                           'small cp 0.000 1000000\nsmall cp 1.000 1000000\n')
        # Load the real functions without starting the interactive main.
        definitions = SCRIPT.read_text().removesuffix('main "$@"\n')
        result = subprocess.run(['/bin/bash', '-c', definitions + '\nsummarize_results "$1"',
                                 'summary-test', str(records)],
                                env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [line.split() for line in result.stdout.splitlines()]
        self.assertIn(['large', 'syq', '0.750', '0.500', '1.000', '2'], rows)
        self.assertIn(['small', 'cp', 'n/a', 'n/a', 'n/a', '2'], rows)
        self.assertIn('below timer resolution', result.stdout)

    def test_local_both_and_rotation(self):
        result = self.invoke('--workload', 'both', '--rounds', '3')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = [line for line in result.stdout.splitlines() if line.startswith('large: ') and ', trial ' in line]
        self.assertEqual([line.split()[1].rstrip(',') for line in lines],
                         ['syq', 'rsync', 'cp', 'rsync', 'cp', 'syq', 'cp', 'syq', 'rsync'])
        self.assertIn('small cp', result.stdout)
        self.assertIn('syq: syq test double', result.stdout)
        self.assertNotIn('Command:', result.stdout)
        self.assertNotIn('Local scratch:', result.stdout)
        # Each reported mean must agree with the untimed per-trial records;
        # range columns show the variability hidden by a mean alone.
        import re
        trials = {}
        current = None
        for line in result.stdout.splitlines():
            match = re.match(r'(large|small): (syq|rsync|cp), trial', line)
            if match:
                current = tuple(match.groups())
            match = re.match(r'Verified contents; elapsed ([0-9.]+) seconds', line)
            if match:
                trials.setdefault(current, []).append(float(match[1]))
        summaries = 0
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) == 6 and tuple(fields[:2]) in trials:
                summaries += 1
                values = trials[tuple(fields[:2])]
                self.assertAlmostEqual(float(fields[2]), sum(values)/len(values), delta=0.00101)
                self.assertEqual(float(fields[3]), min(values))
                self.assertEqual(float(fields[4]), max(values))
                self.assertEqual(int(fields[5]), len(values))
        self.assertEqual(summaries, 6)

        self.assertEqual(result.stdout.count('Preparing the benchmark'), 1)
        self.assertNotIn('test double: copy statistics', result.stdout)
        self.assertIn('Setup complete.', result.stdout)
        self.assertIn('test double: preparing matching remote helper', result.stdout)
        for detail in ['14-byte', 'tiny setup copy', 'Caches are NOT flushed', 'twice the selected', 'permissions preserved']:
            self.assertNotIn(detail, result.stdout)
        self.assert_clean()

    def test_push_and_pull_quoted_paths(self):
        for mode in ['push', 'pull']:
            with self.subTest(mode=mode):
                result = self.invoke('--mode', mode, '--host', 'test-host')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn('large cp', result.stdout)
                self.assertIn('Preparing syq syq test double on test-host', result.stdout)
                self.assertIn('test double: preparing matching remote helper', result.stdout)
                self.assertIn('Setup complete: syq syq test double is ready on test-host', result.stdout)
                self.assertEqual(result.stdout.count('Connection profile:'), 1)
                self.assertNotIn('Checking copied data...', result.stdout)
                self.assertIn('Copying:', result.stdout)
                self.assertIn('Copy MB/s', result.stdout)
                self.assert_clean()

    def test_persistence_off_ignores_and_preserves_user_policy_and_runtime(self):
        import json
        config = self.root / 'user-config' / 'syq' / 'persistence.json'
        config.parent.mkdir(parents=True)
        config.write_text('{"enabled": true}')
        runtime = self.root / 'user-runtime'
        runtime.mkdir()
        live = runtime / 'existing-connection'
        live.write_text('user-owned connection')
        env_log = self.root / 'copy-env.jsonl'
        ssh_log = self.root / 'ssh.log'
        env = dict(self.env, XDG_CONFIG_HOME=str(config.parent.parent),
                   XDG_RUNTIME_DIR=str(runtime), BENCH_TEST_ENV_LOG=str(env_log),
                   BENCH_TEST_SSH_LOG=str(ssh_log))
        for mode in ['push', 'pull']:
            with self.subTest(mode=mode):
                result = self.invoke('--mode', mode, '--host', 'test-host', env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('syq persistence OFF; rsync fresh SSH', result.stdout)
                self.assertEqual(json.loads(config.read_text()), {'enabled': True})
                self.assertEqual(live.read_text(), 'user-owned connection')
                for line in env_log.read_text().splitlines():
                    copy_env = json.loads(line)
                    self.assertNotEqual(Path(copy_env['config']), config)
                    self.assertNotEqual(Path(copy_env['runtime']), runtime)
                    self.assertFalse(Path(copy_env['config']).exists())
                    self.assertFalse(Path(copy_env['runtime']).exists())
                for line in ssh_log.read_text().splitlines():
                    self.assertIn('-o ControlMaster=no -o ControlPath=none -o ControlPersist=no', line)
                self.assert_clean()

    def test_persistence_configuration_failure_stops_before_copy(self):
        result = self.invoke(env=dict(self.env, BENCH_TEST_PERSIST_FAIL='1'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Could not disable syq persistence', result.stderr)
        self.assertNotIn('Preparing syq', result.stdout)
        self.assertNotIn('Results (MB/s', result.stdout)
        self.assert_clean()

    def test_setup_errors_stay_visible_and_stop_trials(self):
        result = self.invoke('--mode', 'push', '--host', 'test-host',
                             env=dict(self.env, BENCH_TEST_SETUP_FAIL='1'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('helper installation failed', result.stderr)
        self.assertNotIn('Setup complete', result.stdout)
        self.assertNotIn('trial 1/', result.stdout)
        self.assert_clean()

    def test_failures_do_not_report_success(self):
        for failure in ['fail', 'corrupt']:
            with self.subTest(failure=failure):
                result = self.invoke(env=dict(self.env, BENCH_TEST_FAILURE=failure))
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Results (MB/s', result.stdout)
                self.assert_clean()

    def test_remote_failure_cleans_owned_scratch(self):
        result = self.invoke('--mode', 'push', '--host', 'test-host',
                             env=dict(self.env, BENCH_TEST_FAILURE='fail'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cleaning up remote benchmark files', result.stdout)
        self.assert_clean()

    def test_unreachable_cleanup_reports_leftovers(self):
        result = self.invoke('--mode', 'push', '--host', 'test-host',
                             env=dict(self.env, BENCH_TEST_CLEANUP_FAIL='1'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Could not finish remote cleanup:', result.stderr)
        self.assertEqual(len(list(self.scratch.glob('syq-bench.*'))), 1)
        self.assertEqual(self.sentinel.read_text(), 'existing user data')

    def test_install_is_opt_in_and_uses_official_installer(self):
        template = self.bin / 'syq-template'
        (self.bin / 'syq').rename(template)
        home = self.root / 'home'
        env = dict(self.env, HOME=str(home))
        result = self.invoke(env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(home.exists())
        self.assert_clean()
        installer = '#!/bin/sh\nset -eu\nmkdir -p "$HOME/.local/bin"\ncp ' + shlex.quote(str(template)) + ' "$HOME/.local/bin/syq"\n'
        curl = self.bin / 'curl'
        curl.write_text('#!/usr/bin/env python3\nimport pathlib, sys\n'
                        'assert "https://dl.syq.christmas/latest/install.sh" in sys.argv\n'
                        'pathlib.Path(sys.argv[sys.argv.index("-o")+1]).write_text(' + repr(installer) + ')\n')
        curl.chmod(0o755)
        result = self.invoke('--install', env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((home / '.local/bin/syq').is_file())
        self.assert_clean()

    def test_bad_options_before_scratch(self):
        for args in [('--mode', 'invalid'), ('--rounds', '0'), ('--size', 'huge'),
                     ('--mode', 'push', '--host', '-oProxyCommand=bad')]:
            result = self.invoke(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assert_clean()

    def test_interruption_stops_child_and_cleans(self):
        self.check_interruption('local')

    def test_remote_interruption_stops_child_and_cleans(self):
        self.check_interruption('push')
        self.check_interruption('pull')

    def test_interruption_without_a_reader_cleans_as_well(self):
        # Whoever read the output can have ended before the script does.
        for sig, status in ((signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129)):
            with self.subTest(signal=sig.name):
                self.check_interruption('push', sig=sig, status=status, reader=False)

    def test_losing_the_reader_cleans(self):
        proc = subprocess.Popen(
            ['/bin/bash', str(SCRIPT), '--yes', '--mode', 'push', '--host', 'test-host',
             '--source-dir', str(self.scratch), '--dest-dir', str(self.scratch),
             '--rounds', '1', '--workload', 'large', '--size', 'quick'],
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        # Until it has its directories, the one on the server too.
        while proc.stdout.readline() and len(list(self.scratch.glob('syq-bench.*'))) < 3:
            pass
        proc.stdout.close()
        # The script or what it runs is the first to notice.
        self.assertNotEqual(proc.wait(timeout=30), 0)
        self.assert_clean()

    def check_interruption(self, mode, sig=signal.SIGTERM, status=143, reader=True):
        pidfile = self.root / f'child-{mode}-{sig.name}.pid'
        proc = subprocess.Popen(
            ['/bin/bash', str(SCRIPT), '--yes', '--source-dir', str(self.scratch),
             '--dest-dir', str(self.scratch), '--workload', 'large', '--rounds', '1',
             '--mode', mode, '--host', 'test-host'],
            env=dict(self.env, BENCH_TEST_FAILURE='hang', BENCH_TEST_PID=str(pidfile)),
            stdout=subprocess.DEVNULL if reader else subprocess.PIPE,
            stderr=subprocess.PIPE if reader else subprocess.STDOUT, text=True,
            # A shell lets what it starts in the background ignore SIGINT.
            preexec_fn=lambda: signal.signal(sig, signal.SIG_DFL),
        )
        try:
            deadline = time.monotonic() + 15
            while not pidfile.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    self.fail(f'Exited before hang: {(proc.stderr or proc.stdout).read()}')
                time.sleep(0.05)
            self.assertTrue(pidfile.exists(), 'No child PID within 15 seconds')
            if not reader:
                proc.stdout.close()
            proc.send_signal(sig)
            errors = proc.communicate(timeout=10)[1] if reader else proc.wait(timeout=10)
            self.assertEqual(proc.returncode, status, errors)
            pid = int(pidfile.read_text())
            # A reparented zombie is stopped; do not mistake it for a live worker.
            state = subprocess.run(['ps', '-o', 'stat=', '-p', str(pid)], capture_output=True, text=True)
            self.assertTrue(not state.stdout.strip() or state.stdout.strip().startswith('Z'), state.stdout)
            self.assert_clean()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_keyboard_ctrl_c_cleans_remote_scratch(self):
        self.check_terminal_interruption(keyboard=True)

    def test_terminal_sigterm_cleans_remote_scratch(self):
        self.check_terminal_interruption(keyboard=False)

    def check_terminal_interruption(self, *, keyboard):
        pidfile = self.root / 'ctrl-c-child.pid'
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe('/bin/bash', ['/bin/bash', str(SCRIPT), '--yes', '--mode', 'push',
                       '--host', 'test-host', '--workload', 'large', '--rounds', '1',
                       '--source-dir', str(self.scratch), '--dest-dir', str(self.scratch)],
                       dict(self.env, BENCH_TEST_FAILURE='hang', BENCH_TEST_PID=str(pidfile)))
        output = b''
        interrupted = False
        deadline = time.monotonic() + 20
        try:
            while time.monotonic() < deadline:
                if pidfile.exists() and not interrupted:
                    if keyboard:
                        os.write(fd, b'\x03')
                    else:
                        os.kill(pid, signal.SIGTERM)
                    interrupted = True
                if select.select([fd], [], [], 0.1)[0]:
                    try:
                        data = os.read(fd, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    output += data
            else:
                self.fail(f'Terminal cancellation timed out; last output: {output[-2000:]!r}')
            _, status = os.waitpid(pid, 0)
            self.assertTrue(interrupted)
            self.assertEqual(os.waitstatus_to_exitcode(status), 130 if keyboard else 143, output.decode())
            child = int(pidfile.read_text())
            state = subprocess.run(['ps', '-o', 'stat=', '-p', str(child)], capture_output=True, text=True)
            self.assertTrue(not state.stdout.strip() or state.stdout.strip().startswith('Z'), state.stdout)
            self.assertIn(b'Cleaning up remote benchmark files', output)
            self.assert_clean()
        finally:
            os.close(fd)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_piped_script_reads_answers_from_terminal(self):
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.scratch)
            os.execvpe('/bin/bash', ['/bin/bash', '-c', f'cat {shlex.quote(str(SCRIPT))} | /bin/bash'], dict(self.env, BENCH_TEST_ASK='1'))
        output = b''
        prompts_answered = 0
        # Accept push and small, supply a host and remote scratch parent.
        os.write(fd, b'\ntest-host\n\n\n' + str(self.scratch).encode() + b'\n')
        deadline = time.monotonic() + 90
        try:
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 0.2)[0]:
                    try:
                        data = os.read(fd, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    output += data
                    if output.count(b'Credentials:') > prompts_answered:
                        os.write(fd, b'test\n')
                        prompts_answered += 1
            else:
                self.fail(f'Interactive run timed out; last output: {output[-2000:]!r}')
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0, output.decode())
            self.assertIn(b'Results (MB/s', output)
            self.assertIn(b'Mode: push; workloads: small; size: quick', output)
            self.assertNotIn(b'Generating one ', output)
            self.assert_clean()
        finally:
            os.close(fd)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


# The script ends its own copies when it is interrupted, which takes time on a
# busy machine. Killed before that, it leaves them running.
SHUTDOWN_GRACE_SECONDS = 30.0
POST_KILL_WAIT_SECONDS = 1.0
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

SLOW_TESTS = (
    'test_auto_sizes_with_syq_for_each_direction',
    'test_short_warmup_stops_at_limit_and_keeps_scored_size',
    'test_remote_interruption_stops_child_and_cleans',
    'test_warmup_can_be_skipped_and_manual_tuning_skips_it',
    'test_auto_stops_at_available_space',
    'test_warmup_precedes_scored_copies_in_both_directions',
    'test_persistence_off_ignores_and_preserves_user_policy_and_runtime',
    'test_push_and_pull_quoted_paths',
    'test_piped_script_reads_answers_from_terminal',
    'test_local_both_and_rotation',
)


def available_cpus():
    if hasattr(os, 'process_cpu_count'):
        return os.process_cpu_count() or os.cpu_count() or 2
    if hasattr(os, 'sched_getaffinity'):
        try:
            return len(os.sched_getaffinity(0)) or os.cpu_count() or 2
        except OSError:
            pass
    return os.cpu_count() or 2


def configured_inner_jobs():
    raw = os.environ.get('SYQ_TOOLING_INNER_JOBS')
    if raw is None or not raw.strip():
        return None
    try:
        parsed = int(raw)
    except ValueError:
        return None
    return max(1, parsed)


def discover_test_names(module):
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    names = []

    def walk(item):
        if isinstance(item, unittest.TestSuite):
            for child in item:
                walk(child)
        else:
            names.append(f'{item.__class__.__name__}.{item._testMethodName}')

    walk(suite)
    return names


def _signal_group(pgid, signum):
    try:
        os.killpg(pgid, signum)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        try:
            os.kill(pgid, signum)
            return True
        except (ProcessLookupError, PermissionError):
            return False


def _signal_pid(pid, signum):
    try:
        os.kill(pid, signum)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def run_worker(args, module=None):
    report_path = os.environ.get('_SYQ_TRY_BENCHMARK_REPORT')
    if not report_path:
        unittest.main()
        return 0
    verbosity = 2 if any(a in ('-v', '--verbose') for a in args) else 1
    names = [a for a in args if a not in ('-v', '--verbose')]
    target_module = sys.modules[__name__] if module is None else module
    suite = unittest.defaultTestLoader.loadTestsFromNames(names, module=target_module)
    runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=verbosity)
    result = runner.run(suite)
    report = {
        'tests_run': result.testsRun,
        'skipped': [[test.id(), reason] for test, reason in result.skipped],
        'failures': [[test.id(), tb] for test, tb in result.failures],
        'errors': [[test.id(), tb] for test, tb in result.errors],
        'expected_failures': [[test.id(), tb] for test, tb in result.expectedFailures],
        'unexpected_successes': [test.id() for test in result.unexpectedSuccesses],
        'was_successful': result.wasSuccessful(),
    }
    Path(report_path).write_text(json.dumps(report))
    return 0 if result.wasSuccessful() else 1


def run_parallel(verbosity=1, max_workers=None, module=None, script_path=None,
                 batch_size=3, grace_seconds=None):
    target_module = sys.modules[__name__] if module is None else module
    target_script = os.path.abspath(__file__) if script_path is None else str(script_path)
    grace = SHUTDOWN_GRACE_SECONDS if grace_seconds is None else grace_seconds
    names = discover_test_names(target_module)
    if not names:
        print('----------------------------------------------------------------------\n'
              'Ran 0 tests in 0.000s\n\nNO TESTS RAN', file=sys.stderr)
        return 5

    slow_rank = {name: idx for idx, name in enumerate(SLOW_TESTS)}
    slow = sorted(
        (name for name in names if name.rsplit('.', 1)[-1] in slow_rank),
        key=lambda name: slow_rank[name.rsplit('.', 1)[-1]],
    )
    slow_set = set(slow)
    rest = [name for name in names if name not in slow_set]
    batches = [[name] for name in slow]
    for index in range(0, len(rest), max(1, batch_size)):
        batches.append(rest[index:index + max(1, batch_size)])

    default_workers = min(8, max(2, available_cpus()))
    limit = default_workers if max_workers is None else max(1, max_workers)
    workers = max(1, min(limit, len(batches)))
    # When scripts/run-tooling-tests.py already owns our process group, keep
    # workers in this same group so a parent SIGKILL stops workers and
    # descendants atomically instead of orphaning session-isolated children.
    own_sessions = os.environ.get('SYQ_TOOLING_RUNNER_OWNS_PGROUP') != '1'
    signal_target = _signal_group if own_sessions else _signal_pid
    base_env = dict(os.environ, _SYQ_TRY_BENCHMARK_WORKER='1')
    started = time.monotonic()

    waiting = list(batches)
    running = []  # (proc, batch, log_path, report_path, worker_tmp)
    active_ids = set()  # pgids when own_sessions else child pids
    received = []
    shutdown_deadline = None
    escalated = False
    post_kill_deadline = None
    signaled = {}
    KILL = float('inf')

    def notify_workers():
        count = len(received)
        if not count:
            return
        if escalated:
            for target_id in list(active_ids):
                if signaled.get(target_id, 0) < KILL:
                    signaled[target_id] = KILL
                    if not signal_target(target_id, signal.SIGKILL):
                        active_ids.discard(target_id)
                        signaled.pop(target_id, None)
            return
        signum = received[0]
        for target_id in list(active_ids):
            prev = signaled.get(target_id, 0)
            if prev < count:
                signaled[target_id] = max(prev, count)
                if not signal_target(target_id, signum):
                    active_ids.discard(target_id)
                    signaled.pop(target_id, None)

    def receive(signum, frame):
        nonlocal shutdown_deadline, escalated, post_kill_deadline
        received.append(signum)
        now = time.monotonic()
        if shutdown_deadline is None:
            shutdown_deadline = now + grace
        if len(received) >= 2 and not escalated:
            escalated = True
            post_kill_deadline = now + POST_KILL_WAIT_SECONDS
        notify_workers()

    previous = {sig: signal.getsignal(sig) for sig in SIGNALS}
    for sig in SIGNALS:
        signal.signal(sig, receive)

    total_run = 0
    total_skipped = []
    total_failures = []
    total_errors = []
    total_expected_failures = []
    total_unexpected_successes = []
    worker_failures = []
    launch_index = 0

    # Keep TemporaryDirectory outside try/finally so every worker is stopped and
    # reaped before work_dir (and each worker's scoped TMPDIR) is removed.
    with tempfile.TemporaryDirectory(prefix='syq-bench-') as work:
        work_dir = Path(work)
        try:
            while running or (waiting and not received) or (received and active_ids):
                progressed = False
                while waiting and len(running) < workers and not received:
                    batch = waiting.pop(0)
                    launch_index += 1
                    log_path = work_dir / f'{launch_index:03d}.log'
                    report_path = work_dir / f'{launch_index:03d}.json'
                    worker_tmp = work_dir / f't{launch_index}'
                    worker_tmp.mkdir()
                    cmd = [sys.executable, target_script]
                    if verbosity > 1:
                        cmd.append('-v')
                    cmd.extend(batch)
                    worker_env = dict(
                        base_env,
                        _SYQ_TRY_BENCHMARK_REPORT=str(report_path),
                        TMPDIR=str(worker_tmp),
                    )
                    with open(log_path, 'wb') as log_file:
                        proc = subprocess.Popen(
                            cmd,
                            env=worker_env,
                            stdout=log_file,
                            stderr=subprocess.STDOUT,
                            start_new_session=own_sessions,
                        )
                    running.append((proc, batch, log_path, report_path, worker_tmp))
                    active_ids.add(proc.pid)
                    progressed = True
                    if received:
                        notify_workers()

                for entry in running[:]:
                    proc, batch, log_path, report_path, worker_tmp = entry
                    status = proc.poll()
                    if status is None:
                        continue
                    running.remove(entry)
                    progressed = True
                    if not received or not own_sessions:
                        active_ids.discard(proc.pid)
                        signaled.pop(proc.pid, None)
                    output = log_path.read_text(encoding='utf-8', errors='replace') if log_path.exists() else ''
                    log_path.unlink(missing_ok=True)
                    report = None
                    if report_path.exists():
                        try:
                            report = json.loads(report_path.read_text())
                        except ValueError:
                            report = None
                        report_path.unlink(missing_ok=True)
                    if not received:
                        shutil.rmtree(worker_tmp, ignore_errors=True)
                    if received:
                        continue
                    if report is None:
                        worker_failures.append((batch, status, output))
                        print('E' * len(batch), end='', file=sys.stderr, flush=True)
                        continue
                    total_run += report['tests_run']
                    total_skipped.extend(report['skipped'])
                    total_failures.extend(report['failures'])
                    total_errors.extend(report['errors'])
                    total_expected_failures.extend(report['expected_failures'])
                    total_unexpected_successes.extend(report['unexpected_successes'])
                    if not report['was_successful'] or status != 0:
                        worker_failures.append((batch, status, output))
                    if verbosity > 1:
                        for line in output.splitlines():
                            if ' ... ' in line:
                                print(line, file=sys.stderr, flush=True)
                    else:
                        chars = (
                            'F' * len(report['failures'])
                            + 'E' * len(report['errors'])
                            + 's' * len(report['skipped'])
                            + 'x' * len(report['expected_failures'])
                            + 'u' * len(report['unexpected_successes'])
                        )
                        passed = max(0, report['tests_run'] - len(report['skipped'])
                                     - len(report['failures']) - len(report['errors'])
                                     - len(report['expected_failures'])
                                     - len(report['unexpected_successes']))
                        print('.' * passed + chars, end='', file=sys.stderr, flush=True)

                running_pids = {proc.pid for proc, *_ in running}
                if received:
                    now = time.monotonic()
                    if not escalated and shutdown_deadline is not None and now >= shutdown_deadline:
                        escalated = True
                        post_kill_deadline = now + POST_KILL_WAIT_SECONDS
                        notify_workers()
                    for target_id in list(active_ids):
                        if target_id not in running_pids and not signal_target(target_id, 0):
                            active_ids.discard(target_id)
                            signaled.pop(target_id, None)
                    if escalated and not running_pids and post_kill_deadline is not None and now >= post_kill_deadline:
                        break

                if not progressed and (
                        running or (waiting and not received) or (received and active_ids)):
                    time.sleep(0.05)
        finally:
            if running or active_ids:
                targets = set(active_ids) | {proc.pid for proc, *_ in running}
                if escalated:
                    for target_id in list(targets):
                        signal_target(target_id, signal.SIGKILL)
                    for proc, *_ in running:
                        proc.wait()
                else:
                    for target_id in list(targets):
                        if not signal_target(target_id, signal.SIGTERM):
                            targets.discard(target_id)
                    deadline = time.monotonic() + grace
                    remaining = [proc for proc, *_ in running]
                    while remaining or targets:
                        for proc in remaining[:]:
                            if proc.poll() is not None:
                                remaining.remove(proc)
                        targets = {tid for tid in targets if signal_target(tid, 0)}
                        if not remaining and not targets:
                            break
                        if time.monotonic() >= deadline:
                            for target_id in list(targets):
                                signal_target(target_id, signal.SIGKILL)
                            for proc in remaining:
                                proc.wait()
                            kill_end = time.monotonic() + POST_KILL_WAIT_SECONDS
                            while targets and time.monotonic() < kill_end:
                                targets = {tid for tid in targets if signal_target(tid, 0)}
                                if targets:
                                    time.sleep(0.05)
                            break
                        time.sleep(0.05)
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    if received:
        raise SystemExit(128 + received[0])

    if verbosity <= 1:
        print(file=sys.stderr)
    for batch, status, output in worker_failures:
        print(f"\n--- {', '.join(batch)} (exit {status}) ---", file=sys.stderr)
        if output:
            print(output, end='' if output.endswith('\n') else '\n', file=sys.stderr)
    elapsed = time.monotonic() - started
    print(f'----------------------------------------------------------------------\n'
          f'Ran {total_run} tests in {elapsed:.3f}s\n', file=sys.stderr)
    infos = []
    if total_failures:
        infos.append(f'failures={len(total_failures)}')
    if total_errors:
        infos.append(f'errors={len(total_errors)}')
    if total_skipped:
        infos.append(f'skipped={len(total_skipped)}')
    if total_expected_failures:
        infos.append(f'expected failures={len(total_expected_failures)}')
    if total_unexpected_successes:
        infos.append(f'unexpected successes={len(total_unexpected_successes)}')
    failed = bool(total_failures or total_errors or total_unexpected_successes or worker_failures)
    if failed:
        if not infos:
            infos.append(f'failed batches={len(worker_failures)}')
        print(f"FAILED ({', '.join(infos)})", file=sys.stderr)
        return 1
    suffix = f" ({', '.join(infos)})" if infos else ''
    print(f'OK{suffix}', file=sys.stderr)
    return 0


if __name__ == '__main__':
    args = sys.argv[1:]
    if os.environ.get('_SYQ_TRY_BENCHMARK_WORKER') == '1':
        sys.exit(run_worker(args))
    inner = configured_inner_jobs()
    if inner != 1 and all(a in ('-v', '--verbose') for a in args):
        sys.exit(run_parallel(verbosity=2 if args else 1, max_workers=inner))
    unittest.main()
