#!/usr/bin/env python3
"""S3 runner and container teardown checks; no syq executable or container needed."""
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('runner', Path(__file__).with_name('run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

scripts = Path(__file__).resolve().parents[2] / 'scripts'
sys.path.insert(0, str(scripts))
spec = importlib.util.spec_from_file_location('test_s3', scripts / 'test-s3.py')
test_s3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test_s3)


class ContainerTests(unittest.TestCase):
    def test_run_labels_the_fixture(self):
        with (mock.patch.object(sys, 'argv', ['test-s3.py', 'syq']),
              mock.patch.object(test_s3, 'pid_scope', return_value='local'),
              mock.patch.dict(os.environ), mock.patch.object(os, 'chdir'),
              mock.patch.object(time, 'time', return_value=12345),
              mock.patch.object(test_s3, 'ForwardSignals') as children):
            # Stop after docker run, before connecting to an S3 endpoint.
            children.return_value.run.return_value = (1, '')
            self.assertEqual(test_s3.main(), 1)
        command = children.return_value.run.call_args.args
        docker_args = command[:command.index(test_s3.IMAGE)]
        labels = {docker_args[i + 1] for i, arg in enumerate(docker_args) if arg == '--label'}
        self.assertEqual(labels, {'syq.ephemeral=true', 'syq.script=test-s3.py',
                                  'syq.pid_scope=local', f'syq.pid={os.getpid()}',
                                  'syq.created_at=12345'})

    def test_cleanup_removes_only_a_confirmed_dead_owner(self):
        dead, live, inaccessible, malformed = (c * 64 for c in 'abcd')
        rows = [f'{dead} "123"', f'{live} "124"', f'{inaccessible} "125"']
        rows += [f'{malformed} "{pid}"' for pid in ('', '0', '-1', 'invalid', '9' * 100)]
        with (mock.patch.object(sys, 'argv', ['test-s3.py', '--cleanup-stale']),
              mock.patch.object(test_s3, 'pid_scope', return_value='local'),
              mock.patch.object(subprocess, 'check_output', return_value='\n'.join(rows)) as ps,
              mock.patch.object(os, 'kill', side_effect=[ProcessLookupError, None, PermissionError]) as probe,
              mock.patch.object(subprocess, 'run') as remove):
            test_s3.main()
        cmd = ps.call_args.args[0]
        self.assertEqual(cmd[:4], ['docker', 'ps', '-a', '--no-trunc'])
        self.assertEqual({cmd[i + 1] for i, arg in enumerate(cmd) if arg == '--filter'},
                         {'label=syq.ephemeral=true', 'label=syq.script=test-s3.py',
                          'label=syq.pid_scope=local'})
        self.assertEqual(probe.call_args_list, [mock.call(pid, 0) for pid in (123, 124, 125)])
        remove.assert_called_once_with(['docker', 'rm', '-f', dead], check=True)

    def test_cleanup_requires_a_known_pid_scope(self):
        with (mock.patch.object(sys, 'argv', ['test-s3.py', '--cleanup-stale']),
              mock.patch.object(test_s3, 'pid_scope', return_value=None),
              mock.patch.object(subprocess, 'check_output') as ps,
              self.assertRaisesRegex(SystemExit, 'PID namespace')):
            test_s3.main()
        ps.assert_not_called()


class FailureTests(unittest.TestCase):
    def test_a_failed_script_does_not_stop_the_others(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))
        with tempfile.TemporaryDirectory(prefix='syq-s3-runner-') as temporary:
            directory = Path(temporary)
            for script in Path(runner.__file__).parent.glob('*.py'):
                (directory / script.name).write_text(
                    'import pathlib, sys\n'
                    'script = pathlib.Path(__file__)\n'
                    'script.with_suffix(".ran").touch()\n'
                    'sys.exit(script.stem in ("check", "fast"))\n')
            with (mock.patch.object(runner, '__file__', str(directory / 'run.py')),
                  mock.patch.object(sys, 'argv', ['run.py', 'syq']),
                  self.assertRaisesRegex(SystemExit, 'failed: (check, fast|fast, check)$')):
                runner.main()
            # The last script of each group.
            for name in ('fast', 'mv', 'outage'):
                self.assertTrue((directory / f'{name}.ran').exists(), name)


class CleanupTests(unittest.TestCase):
    def group(self):
        leader = subprocess.Popen(
            [sys.executable, '-c',
             'import signal,time; signal.signal(signal.SIGINT, lambda *_: exit(0)); '
             'print("ready", flush=True); time.sleep(30)'],
            preexec_fn=os.setpgrp, stdout=subprocess.PIPE, text=True)
        self.addCleanup(leader.stdout.close)
        self.addCleanup(self.reap, leader)
        self.assertEqual(leader.stdout.readline().strip(), 'ready')
        member = subprocess.Popen(
            [sys.executable, '-c',
             'import signal,time; signal.signal(signal.SIGINT, signal.SIG_IGN); '
             'print("ready", flush=True); time.sleep(30)'],
            preexec_fn=lambda: os.setpgid(0, leader.pid),
            stdout=subprocess.PIPE, text=True)
        self.addCleanup(member.stdout.close)
        self.addCleanup(self.reap, member)
        self.assertEqual(member.stdout.readline().strip(), 'ready')
        return leader, member

    @staticmethod
    def reap(child):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)

    def test_waits_for_other_group_members_to_be_reaped(self):
        leader, member = self.group()
        killed = threading.Event()
        killpg = os.killpg

        def signal_group(pid, signum):
            killpg(pid, signum)
            if signum == signal.SIGKILL:
                killed.set()

        def delayed_reap():
            if killed.wait(5):
                time.sleep(.05)
                member.wait(timeout=5)

        reaper = threading.Thread(target=delayed_reap)
        reaper.start()
        try:
            with mock.patch.object(runner.os, 'killpg', side_effect=signal_group):
                runner.stop([(leader, [], 0)])
        finally:
            killed.set()
            reaper.join(timeout=6)
        self.assertFalse(reaper.is_alive())
        with self.assertRaises(ProcessLookupError):
            killpg(leader.pid, 0)

    def test_still_rejects_group_surviving_deadline(self):
        leader, member = self.group()
        killpg = os.killpg

        def ignore_kill(pid, signum):
            if signum != signal.SIGKILL:
                killpg(pid, signum)

        started = time.monotonic()
        with mock.patch.object(runner.os, 'killpg', side_effect=ignore_kill):
            with self.assertRaisesRegex(RuntimeError, 'survived cleanup'):
                runner.stop([(leader, [], 0)])
        self.assertLess(time.monotonic() - started, 5)
        self.assertIsNone(member.poll())


if __name__ == '__main__':
    unittest.main()
