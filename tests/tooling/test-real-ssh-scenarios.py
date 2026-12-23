#!/usr/bin/env python3
"""How the real-SSH runner divides the core suite into labs; needs no Docker."""
from support import ROOT, SCRIPTS

import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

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
# scenario script that it was given, and fails at one named in $FAILING.
DOCKER = r"""#!/bin/sh
set -eu
case " $* " in *" run --rm "*) ;; *) exit 0 ;; esac
script=tests/real-ssh/scenarios.sh
for argument; do
    case "$argument" in *:/usr/local/libexec/*) script=${argument%%:*} ;; esac
done
cases=$(mktemp "$RUNS/XXXXXX")
grep "^printf 'case: " "$script" | while read -r header; do
    eval "$header" | tee -a "$cases"
    if tail -n 1 "$cases" | grep -Fxq "$FAILING"; then exit 3; fi
done
"""


class GroupTests(unittest.TestCase):
    def suite(self, failing, *arguments):
        """Run the suite: its status, the cases of each lab, and its output."""
        with tempfile.TemporaryDirectory(prefix="syq-real-ssh-runner-") as temporary:
            docker = Path(temporary) / "docker"
            docker.write_text(DOCKER)
            docker.chmod(0o755)
            runs = Path(temporary) / "runs"
            runs.mkdir()
            result = subprocess.run(
                [sys.executable, SCRIPTS / "test-real-ssh.py", "--image", "lab", *arguments],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                env=dict(os.environ, PATH=f"{temporary}:{os.environ['PATH']}", RUNS=str(runs),
                         FAILING="\n".join(f"case: {name}" for name in failing) or "none"))
            for retained in re.findall(r"diagnostics retained in (.*)", result.stdout):
                self.addCleanup(shutil.rmtree, retained)
            labs = [[line.removeprefix("case: ") for line in run.read_text().splitlines()]
                    for run in runs.iterdir()]
            return result.returncode, sorted(labs), result.stdout

    def groups(self):
        groups = real_ssh.case_groups((ROOT / real_ssh.SCENARIOS).read_text())
        self.assertEqual(groups[0].pop(0), real_ssh.ROOT_SECURITY)
        return groups

    def test_each_group_runs_in_its_own_lab(self):
        groups = self.groups()
        status, labs, output = self.suite([])
        self.assertEqual((status, labs), (0, sorted(groups)), output)
        status, labs, output = self.suite([], "--case", groups[2][0], "--case", groups[4][0])
        self.assertEqual((status, labs), (0, sorted([groups[2][:1], groups[4][:1]])), output)
        # In one lab, the whole suite in its order.
        status, labs, output = self.suite([], "--jobs", "1")
        self.assertEqual((status, labs), (0, [sum(groups, [])]), output)

    def test_a_failed_case_ends_only_its_group(self):
        groups = self.groups()
        failing = [groups[0][1], groups[-1][-1]]
        status, labs, output = self.suite(failing)
        self.assertEqual(status, 1, output)
        self.assertEqual(labs, sorted([groups[0][:2], *groups[1:]]), output)
        self.assertIn("failed real-SSH groups", output)

    def test_no_case_name_contains_another(self):
        # The runner selects a group's cases by name.
        names = [name for group in self.groups() for name in group]
        self.assertEqual([(a, b) for a in names for b in names
                          if a != b and a.casefold() in b.casefold()], [])


if __name__ == "__main__":
    unittest.main()
