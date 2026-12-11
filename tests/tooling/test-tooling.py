#!/usr/bin/env python3
"""Tests for the shared helpers in scripts/tooling.py."""
import support  # Make production tooling importable.

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import tooling  # noqa: E402


class ForwardSignalsTests(unittest.TestCase):
    def setUp(self):
        saved = {signum: signal.getsignal(signum) for signum in tooling.ForwardSignals.SIGNALS}
        self.addCleanup(lambda: [signal.signal(signum, handler)
                                 for signum, handler in saved.items()])

    def test_signal_while_the_child_starts_is_forwarded(self):
        # The signal arrives after the child exists but before run() records it,
        # so the handler cannot forward it. run() must pass it on itself instead
        # of waiting for the child to finish.
        children = tooling.ForwardSignals()
        real_popen = subprocess.Popen

        def popen_then_signal(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            os.kill(os.getpid(), signal.SIGTERM)
            return child

        started = time.monotonic()
        with mock.patch.object(tooling.subprocess, "Popen", popen_then_signal):
            with self.assertRaises(SystemExit) as raised:
                children.run("sleep", "30")
        self.assertEqual(raised.exception.code, 128 + signal.SIGTERM)
        self.assertLess(time.monotonic() - started, 10)

    def test_signal_during_the_child_is_forwarded(self):
        children = tooling.ForwardSignals()
        timer = subprocess.Popen([sys.executable, "-c",
                                  f"import os, signal, time; time.sleep(1); "
                                  f"os.kill({os.getpid()}, signal.SIGINT)"])
        self.addCleanup(timer.wait)
        started = time.monotonic()
        with self.assertRaises(SystemExit) as raised:
            children.run("sleep", "30")
        self.assertEqual(raised.exception.code, 128 + signal.SIGINT)
        self.assertLess(time.monotonic() - started, 10)


class TmuxSshHelperTests(unittest.TestCase):
    def test_tmux_ssh_exec_source_and_fallback(self):
        helper = support.SCRIPTS / "tmux-ssh.sh"
        with tempfile.TemporaryDirectory(prefix="syq-tmux-ssh-") as td:
            stub_bin = Path(td) / "bin"
            stub_bin.mkdir()
            stub_tmux = stub_bin / "tmux"
            stub_tmux.write_text(
                "#!/usr/bin/env bash\n"
                'if [ "$1" = "show-env" ] && [ "$2" = "-s" ]; then\n'
                "  printf \"SSH_AUTH_SOCK='/tmp/from-tmux.sock'; export SSH_AUTH_SOCK;\\n\"\n"
                "  printf \"unset SSH_CONNECTION;\\n\"\n"
                "  printf \"UNRELATED_VAR='ignored'; export UNRELATED_VAR;\\n\"\n"
                "  exit 0\n"
                "fi\n"
                "exit 1\n",
                encoding="utf-8",
            )
            stub_tmux.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
            env["SSH_AUTH_SOCK"] = "/tmp/stale.sock"
            env["SSH_CONNECTION"] = "1.2.3.4 22 5.6.7.8 22"
            env["UNRELATED_VAR"] = "keep-me"

            res = subprocess.run(
                [str(helper), "bash", "-c",
                 'printf "%s|%s|%s" "$SSH_AUTH_SOCK" "${SSH_CONNECTION:-UNSET}" "$UNRELATED_VAR"'],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(res.stdout, "/tmp/from-tmux.sock|UNSET|keep-me")

            res_src = subprocess.run(
                ["bash", "-eu", "-c",
                 f'source "{helper}"; printf "%s|%s|%s" "$SSH_AUTH_SOCK" "${{SSH_CONNECTION:-UNSET}}" "$UNRELATED_VAR"'],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(res_src.stdout, "/tmp/from-tmux.sock|UNSET|keep-me")

            res_noargs = subprocess.run([str(helper)], env=env, capture_output=True, text=True)
            self.assertEqual(res_noargs.returncode, 2)
            self.assertIn("Usage:", res_noargs.stderr)

            stub_tmux.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            res_notmux = subprocess.run(
                [str(helper), "bash", "-c", 'printf "%s" "$SSH_AUTH_SOCK"'],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(res_notmux.stdout, "/tmp/stale.sock")


if __name__ == "__main__":
    unittest.main()
