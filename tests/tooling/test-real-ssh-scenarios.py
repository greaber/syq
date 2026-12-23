#!/usr/bin/env python3
"""How the real-SSH runner divides the core suite into labs; needs no Docker."""
from support import ROOT, SCRIPTS

import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("real_ssh", SCRIPTS / "test-real-ssh.py")
real_ssh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(real_ssh)

DEFINITION = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\(\)\s*\{", re.MULTILINE)


def functions_used_elsewhere(text):
    """Return (function, defining case, using part) for cross-case calls."""
    setup, cases, final = real_ssh.scenario_parts(text)
    parts = [(name, "".join(lines)) for name, lines in cases]
    parts.append(("final checks", "".join(final)))
    defined = {name: set(DEFINITION.findall(body)) for name, body in parts}
    shared = set(DEFINITION.findall("".join(setup)))
    problems = []
    for owner, functions in defined.items():
        for function in sorted(functions - shared):
            word = re.compile(rf"(?<![\w-]){re.escape(function)}(?![\w-])")
            for user, body in parts:
                if user != owner and function not in defined[user] and word.search(body):
                    problems.append((function, owner, user))
    return problems


class ScenarioFunctionTests(unittest.TestCase):
    def test_cases_call_only_setup_functions_or_their_own(self):
        # The runner splits scenarios.sh at case headers for --case subsets and
        # profile skip lists, so a function defined in one case is missing when
        # another case that calls it runs without it.
        text = (ROOT / real_ssh.SCENARIOS).read_text()
        self.assertEqual(functions_used_elsewhere(text), [],
                         "define shared functions before the first case")

    def test_detects_a_function_from_another_case(self):
        text = ("shared() { :; }\n"
                "printf 'case: one\\n'\n"
                "helper() { :; }\nhelper\nshared\n"
                "printf 'case: two\\n'\n"
                "helper\nshared\n"
                "printf 'case: three\\n'\n"
                "helper() { true; }\nhelper\n"
                f"{real_ssh.FINAL_CHECKS}\n")
        self.assertEqual(functions_used_elsewhere(text),
                         [("helper", "one", "two"), ("helper", "three", "two")])

# Stands in for Docker: a run of the lab prints the headers of the cases in the
# scenario script that it was given, and fails at one named in $FAILING. With
# $HANG, it waits for a signal instead.
DOCKER = r"""#!/bin/sh
set -eu
case " $* " in *" run --rm "*) ;; *) exit 0 ;; esac
script=tests/real-ssh/scenarios.sh
for argument; do
    case "$argument" in *:/usr/local/libexec/*) script=${argument%%:*} ;; esac
done
if [ -n "${HANG:-}" ]; then
    trap 'echo stopped >"$cases"; kill "$sleep"; exit 143' TERM
    sleep 60 &
    sleep=$!
fi
cases=$(mktemp "$RUNS/XXXXXX")
if [ -n "${HANG:-}" ]; then wait; fi
if [ "${SYQ_REAL_SSH_ROOT_SECURITY:-1}" = 1 ]; then
    echo 'case: privileged copies keep root security checks' >"$cases"
fi
grep "^printf 'case: " "$script" | while read -r header; do
    eval "$header" | tee -a "$cases"
    if tail -n 1 "$cases" | grep -Fxq "$FAILING"; then exit 3; fi
done
"""


class GroupTests(unittest.TestCase):
    def stub(self, temporary):
        """The suite's command, with Docker replaced: its environment, and the
        directory that gets a file for each lab."""
        docker = Path(temporary) / "docker"
        docker.write_text(DOCKER)
        docker.chmod(0o755)
        runs = Path(temporary) / "runs"
        runs.mkdir()
        environment = dict(os.environ, PATH=f"{temporary}:{os.environ['PATH']}", RUNS=str(runs))
        return [sys.executable, SCRIPTS / "test-real-ssh.py", "--image", "lab"], environment, runs

    def suite(self, failing, *arguments):
        """Run the suite: its status, the cases of each lab, and its output."""
        with tempfile.TemporaryDirectory(prefix="syq-real-ssh-runner-") as temporary:
            command, environment, runs = self.stub(temporary)
            environment["FAILING"] = "\n".join(f"case: {name}" for name in failing) or "none"
            result = subprocess.run([*command, *arguments], cwd=ROOT, text=True, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            for retained in re.findall(r"diagnostics retained in (.*)", result.stdout):
                self.addCleanup(shutil.rmtree, retained)
            labs = [[line.removeprefix("case: ") for line in run.read_text().splitlines()]
                    for run in runs.iterdir()]
            return result.returncode, sorted(labs), result.stdout

    def groups(self):
        groups = real_ssh.case_groups((ROOT / real_ssh.SCENARIOS).read_text())
        self.assertEqual(groups[0][0], real_ssh.ROOT_SECURITY)
        return groups

    def test_each_group_runs_in_its_own_lab(self):
        groups = self.groups()
        status, labs, output = self.suite([])
        self.assertEqual((status, labs), (0, sorted(groups)), output)
        status, labs, output = self.suite([], "--case", groups[2][0], "--case", groups[4][0])
        self.assertEqual((status, labs), (0, sorted([groups[2][:1], groups[4][:1]])), output)
        # The profile with one session per connection skips cases.
        skipped = (ROOT / "tests/real-ssh/max-sessions-1.skip").read_text().splitlines()
        rest = [[name for name in group if name not in skipped] for group in groups]
        status, labs, output = self.suite([], "--profile", "max-sessions-1", "--skip-cases-from",
                                          "tests/real-ssh/max-sessions-1.skip")
        self.assertEqual((status, labs), (0, sorted(group for group in rest if group)), output)
        # In one lab, the whole suite in its order.
        status, labs, output = self.suite([], "--jobs", "1")
        self.assertEqual((status, labs), (0, [sum(groups, [])]), output)

    def test_a_failed_case_ends_only_its_group(self):
        groups = self.groups()
        failing = [groups[0][2], groups[-1][-1]]
        status, labs, output = self.suite(failing)
        self.assertEqual(status, 1, output)
        self.assertEqual(labs, sorted([groups[0][:3], *groups[1:]]), output)
        self.assertIn("failed real-SSH groups", output)

    def test_a_signal_ends_every_lab(self):
        with tempfile.TemporaryDirectory(prefix="syq-real-ssh-runner-") as temporary:
            command, environment, runs = self.stub(temporary)
            suite = subprocess.Popen([*command, "--jobs", "2"], cwd=ROOT, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     env=dict(environment, HANG="1"))
            try:
                deadline = time.monotonic() + 30
                while len(list(runs.iterdir())) < 2 and time.monotonic() < deadline:
                    time.sleep(0.05)
                suite.terminate()
                output, _ = suite.communicate(timeout=30)
            finally:
                suite.kill()
                suite.wait()
            for retained in re.findall(r"diagnostics retained in (.*)", output):
                self.addCleanup(shutil.rmtree, retained)
            self.assertEqual(suite.returncode, 128 + signal.SIGTERM, output)
            self.assertEqual([run.read_text() for run in runs.iterdir()], ["stopped\n"] * 2)

    def test_a_signal_before_the_first_lab_starts_none(self):
        for signum in real_ssh.ForwardSignals.SIGNALS:
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))
        with (mock.patch.object(real_ssh.subprocess, "Popen") as started,
              self.assertRaises(SystemExit) as ended):
            real_ssh.run_groups(self.groups(), 2, "default", "lab", "unused",
                                SimpleNamespace(received=signal.SIGTERM))
        self.assertEqual(ended.exception.code, 128 + signal.SIGTERM)
        started.assert_not_called()

    def test_each_case_name_selects_only_that_case(self):
        # The runner lists a group's cases by name in a file for --cases-from.
        names = [name for group in self.groups() for name in group]
        for name in names:
            self.assertEqual(real_ssh.matching_cases(names, [name]), {name})
            self.assertFalse(name.startswith("#"), name)
        self.assertEqual(len(names), len(set(names)))

    def test_schedule_groups_puts_heavy_groups_first(self):
        groups = self.groups()
        scheduled = real_ssh.schedule_groups(groups)
        self.assertEqual(sorted(scheduled), sorted(groups))
        # Known heavy groups that appear late in scenarios.sh must start early.
        names = [group[0] for group in scheduled]
        self.assertLess(names.index("login keys sign restricted copies"), 6)
        self.assertLess(names.index("forward copies authorized through the return connection"), 3)
        self.assertLess(names.index("storage authorization through the return connection"), 8)
        # Every weighted case name still exists in scenarios.sh.
        all_cases = {name for group in groups for name in group}
        self.assertTrue(set(real_ssh.HEAVY_CASE_WEIGHTS).issubset(all_cases),
                        set(real_ssh.HEAVY_CASE_WEIGHTS) - all_cases)

    def test_default_jobs_scales_for_small_hosts(self):
        self.assertEqual(real_ssh.default_jobs(1), 2)
        self.assertEqual(real_ssh.default_jobs(2), 2)
        self.assertEqual(real_ssh.default_jobs(4), 4)
        self.assertEqual(real_ssh.default_jobs(6), 6)
        self.assertEqual(real_ssh.default_jobs(8), 6)
        self.assertEqual(real_ssh.default_jobs(0), 2)


if __name__ == "__main__":
    unittest.main()
