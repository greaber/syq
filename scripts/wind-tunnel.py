#!/usr/bin/env python3
"""Judge syq's automatic worker counts by running real copies in virtual time.

compare  Run the known situations. Say where a change helps and hurts, and how
         close automatic counts come to the best fixed one.
search   Hunt for the situations that treat a build worst, and simplify them.
real     Repeat situations in real time on this machine, with the builds users
         run. Say how well virtual time predicted them, and what they cost.
         Leaves out those with a second machine.
list     Describe the known situations.

A build is a Git revision, a syq executable, or `worktree` for this checkout
as it is. It is compared with the commit its branch started from.
"""
import argparse
import ast
import os
from pathlib import Path
import platform
import random
import sys

from tooling import ToolError, output, report_errors
from wind_tunnel import evaluate, judge, machine, report, situations
from wind_tunnel.search import Hunt


def builds(options, release=False):
    """The build to judge and, if it has one, the build it changes."""
    new = machine.build(options.build, release)
    base = options.base
    if base is None:
        if new.program.parent != machine.WORK / "builds":
            return new, None
        base = output("git", "-C", str(machine.ROOT), "merge-base", "origin/master",
                      machine.revision_of(options.build)).strip()
    base = machine.build(base, release)
    # A revision that is already on master changes nothing to compare with.
    return (new, None) if base.program == new.program else (base, new)


def choose(names):
    """Known situations by name, or ones written out as the search does."""
    known = {situation.name: situation for situation in situations.KNOWN}
    chosen = []
    for name in names:
        if name.startswith("{"):
            try:
                dials = ast.literal_eval(name)
                chosen.append(situations.Situation(name, situations.words(dials), dials))
            except (SyntaxError, ValueError) as error:
                raise ToolError(f"cannot run {name}: {error}") from error
        elif name in known:
            chosen.append(known[name])
        else:
            raise ToolError(f"no situation named {name}; see `scripts/wind-tunnel.py list`")
    return chosen or situations.KNOWN


def compare(options):
    chosen = [situation for situation in choose(options.only)
              if situations.possible(situation, real=False)]
    base, new = builds(options)
    judged = evaluate.compare(machine.Tunnel(options.jobs), chosen, options.draws, base, new)
    names = [build.name for build in (base, new) if build]
    about = f"{base.name}, {base.revision}."
    if new:
        about = f"Before: {base.revision}. After: {new.name}, {new.revision}."
    draws = "1 draw" if options.draws == 1 else f"{options.draws} draws"
    about += (f" {len(judged)} situations, {draws} each, run as real copies in "
              "virtual time. The best fixed count is out of "
              f"{', '.join(map(str, judge.FIXED[:-1]))} and {judge.FIXED[-1]}.")
    print(about + "\n")
    if new:
        print(report.changes(judged, *names) + "\n")
    print(report.standings(judged, names) + "\n")
    print("Every situation\n" + report.details(judged, names))
    if options.html:
        Path(options.html).write_text(report.page(judged, names, about), encoding="utf-8")
        print(f"\nCharts: {options.html}")


def real(options):
    chosen = [situation for situation in choose(options.only)
              if situations.possible(situation, real=True)]
    both = [situation for situation in chosen if situations.possible(situation, real=False)]
    virtual = evaluate.Runs(machine.Tunnel(options.jobs), *builds(options))
    virtual.add([(situation, build, options.draws) for situation in both
                 for build in (virtual.base, virtual.new) if build], "automatic copies")
    virtual.sweep(both, options.draws)
    best = {situation.name: judge.best_fixed(virtual.results[situation.name])
            for situation in both}
    actual = evaluate.Runs(machine.Tunnel(options.jobs and max(1, options.jobs // 4), real=True),
                           *builds(options, release=True))
    automatic = [build for build in (actual.base, actual.new) if build]
    actual.add([(situation, build, options.draws) for situation in chosen for build in automatic]
               + [(situation, best[situation.name], options.draws) for situation in both],
               "copies in real time")
    print(report.reality(chosen, virtual.results, actual.results,
                         [build.name for build in automatic], best,
                         (machine.KERNEL, os.uname().release)))


def search(options):
    base, new = builds(options)
    runs = evaluate.Runs(machine.Tunnel(options.jobs), base, new)
    hunt = Hunt(runs, random.Random(options.seed))
    hunt.explore(options.rounds, options.width)
    print(f"Tried {len(hunt.seen)} situations.\n")
    print(report.finds(hunt.finds(options.finds), new))


def describe(_):
    for situation in situations.KNOWN:
        print(f"{situation.name}: {situation.title}\n  {situations.words(situation.dials)}")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, action in (("compare", compare), ("search", search), ("real", real)):
        command = commands.add_parser(name)
        command.set_defaults(action=action)
        command.add_argument("build", nargs="?", default="worktree")
        command.add_argument("--base", help="compare with this build instead")
        command.add_argument("--jobs", type=int, help="copies to run at the same time")
        if name != "search":
            command.add_argument("--only", nargs="+", default=[], metavar="SITUATION",
                                 help="names from `list`, or dials as `search` prints them")
            command.add_argument("--draws", type=int, default=3 if name == "compare" else 2)
        if name == "compare":
            command.add_argument("--html", metavar="FILE", help="also write a page of charts")
        if name == "search":
            command.add_argument("--rounds", type=int, default=5)
            command.add_argument("--width", type=int, default=60, help="situations in each round")
            command.add_argument("--finds", type=int, default=5)
            command.add_argument("--seed", type=int, default=1)
    commands.add_parser("list").set_defaults(action=describe)
    options = parser.parse_args()
    if options.action != describe and (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ToolError("copies run on x86-64 Linux only")
    options.action(options)


if __name__ == "__main__":
    sys.exit(report_errors(main))
