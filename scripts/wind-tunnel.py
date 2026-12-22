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
import signal
import sys

from tooling import ToolError, report_errors
from wind_tunnel import evaluate, judge, machine, report, situations
from wind_tunnel.search import Hunt


def subjects(options):
    """What to judge and first, if there is such a thing, what it changes, as
    names with what each stands for."""
    new, base = machine.source_of(options.build), options.base
    if base is None and isinstance(new, str):
        base = machine.git("merge-base", "origin/master", new)
    return [(name, machine.source_of(name)) for name in [base] if name] + [(options.build, new)]


def builds(chosen, release=False):
    """The build to judge and None, or the build it changes and itself."""
    made = [machine.build(name, source, release) for name, source in chosen]
    # A revision that is already on master changes nothing to compare with.
    return made if made[0].program != made[-1].program else (made[-1], None)


def choose(names, real=False):
    """Known situations by name, or ones written out as the search does."""
    known = {situation.name: situation for situation in situations.KNOWN}
    chosen = []
    for name in dict.fromkeys(names):
        if name.startswith("{"):
            try:
                dials = ast.literal_eval(name)
                chosen.append(situations.Situation(name, situations.words(dials), dials))
            except (SyntaxError, TypeError, ValueError) as error:
                raise ToolError(f"cannot run {name}: {error}") from error
        elif name in known:
            chosen.append(known[name])
        else:
            raise ToolError(f"no situation named {name}; see `scripts/wind-tunnel.py list`")
        if not situations.possible(chosen[-1], real):
            raise ToolError(f"{name} needs a second machine, which only virtual time has" if real
                            else f"{name} is all computing, which only `real` can time")
    return chosen or [situation for situation in situations.KNOWN
                      if situations.possible(situation, real)]


def compare(options):
    chosen = choose(options.only)
    base, new = builds(subjects(options))
    judged = evaluate.compare(machine.Tunnel(options.jobs), chosen, options.draws, base, new)
    names = [build.name for build in (base, new) if build]
    about = f"{base.name}, {base.revision}."
    if new:
        about = f"Before: {base.revision}. After: {new.name}, {new.revision}."
    draws = "1 draw" if options.draws == 1 else f"{options.draws} draws"
    about += (f" {len(judged)} situations, {draws} each, run as real copies in "
              "virtual time. The best fixed count is out of "
              f"{situations.listed([str(count) for count in judge.FIXED])}.")
    print(about + "\n")
    if new:
        print(report.changes(judged, *names) + "\n")
    print(report.standings(judged, names) + "\n")
    print("Every situation\n" + report.details(judged, names))
    if options.html:
        Path(options.html).write_text(report.page(judged, names, about), encoding="utf-8")
        print(f"\nCharts: {options.html}")


def real(options):
    chosen, judged = choose(options.only, real=True), subjects(options)
    both = [situation for situation in chosen if situations.possible(situation, real=False)]
    virtual, best = {}, {}
    if both:
        runs = evaluate.Runs(machine.Tunnel(options.jobs), *builds(judged))
        runs.add([(situation, build, options.draws) for situation in both
                  for build in (runs.base, runs.new) if build], "automatic copies")
        runs.sweep(both, options.draws)
        virtual = runs.results
        best = {name: judge.best_fixed(found) for name, found in virtual.items()}
    runs = evaluate.Runs(None, *builds(judged, release=True))
    automatic = [build for build in (runs.base, runs.new) if build]
    # Copies that wait for storage can share the machine. Those that only
    # compute would slow each other down, so they run alone.
    alone = [situation for situation in chosen if situation not in both]
    for group, jobs in ((both, options.jobs and max(1, options.jobs // 4)), (alone, 1)):
        runs.tunnel = machine.Tunnel(jobs, real=True)
        runs.add([(situation, arm, options.draws) for situation in group
                  for arm in [*automatic, best.get(situation.name)] if arm],
                 "copies in real time")
    print(report.reality(chosen, virtual, runs.results, [build.name for build in automatic], best,
                         (machine.KERNEL, os.uname().release)))
    if not options.only:
        left = [situation.title for situation in situations.KNOWN if situation not in chosen]
        print(f"\nLeft out, for want of a second machine: {', '.join(left)}")


def search(options):
    base, new = builds(subjects(options))
    runs = evaluate.Runs(machine.Tunnel(options.jobs), base, new)
    hunt = Hunt(runs, random.Random(options.seed))
    hunt.explore(options.rounds, options.width)
    print(f"Tried {len(hunt.seen)} situations.\n")
    print(report.finds(hunt.finds(options.finds), new))


def describe(_):
    for situation in situations.KNOWN:
        print(f"{situation.name}: {situation.title}\n  {situations.words(situation.dials)}")


def positive(text):
    if int(text) < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return int(text)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, action in (("compare", compare), ("search", search), ("real", real)):
        command = commands.add_parser(name)
        command.set_defaults(action=action)
        command.add_argument("build", nargs="?", default="worktree")
        command.add_argument("--base", help="compare with this build instead")
        command.add_argument("--jobs", type=positive, help="copies to run at the same time")
        if name != "search":
            command.add_argument("--only", nargs="+", default=[], metavar="SITUATION",
                                 help="names from `list`, or dials as `search` prints them")
            command.add_argument("--draws", type=positive, default=3 if name == "compare" else 2)
        if name == "compare":
            command.add_argument("--html", metavar="FILE", help="also write a page of charts")
        if name == "search":
            command.add_argument("--rounds", type=positive, default=5)
            command.add_argument("--width", type=positive, default=60,
                                 help="situations in each round")
            command.add_argument("--finds", type=positive, default=5)
            command.add_argument("--seed", type=int, default=1)
    commands.add_parser("list").set_defaults(action=describe)
    options = parser.parse_args()
    if options.action != describe and (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ToolError("copies run on x86-64 Linux only")
    # Being asked to stop has to stop the machines too.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))
    options.action(options)


if __name__ == "__main__":
    sys.exit(report_errors(main))
