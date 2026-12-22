#!/usr/bin/env python3
"""Judge syq's automatic worker counts by running real copies in virtual time.

compare  Run the known situations. Say where a change helps and hurts, and how
         close automatic counts come to the best fixed one.
search   Hunt for the situations that treat a build worst, and simplify them.
list     Describe the known situations.

A build is a Git revision, a syq executable, or `worktree` for this checkout
as it is. It is compared with the commit its branch started from.
"""
import argparse
import json
import random
import sys

from tooling import ToolError, output, report_errors
from wind_tunnel import evaluate, machine, report, situations
from wind_tunnel.search import Hunt


def builds(options):
    """The build to judge and, if it has one, the build it changes."""
    new = machine.build(options.build)
    base = options.base
    if base is None:
        if new.program.parent != machine.WORK / "builds":
            return new, None
        base = output("git", "-C", str(machine.ROOT), "merge-base", "origin/master",
                      machine.revision_of(options.build)).strip()
    base = machine.build(base)
    # A revision that is already on master changes nothing to compare with.
    return (new, None) if base.program == new.program else (base, new)


def choose(names):
    known = {situation.name: situation for situation in situations.KNOWN}
    unknown = [name for name in names if name not in known]
    if unknown:
        raise ToolError(f"no situation named {', '.join(unknown)}; "
                        "see `scripts/wind-tunnel.py list`")
    return [known[name] for name in names] or situations.KNOWN


def compare(options):
    chosen = choose(options.only)
    base, new = builds(options)
    judged = evaluate.compare(machine.Tunnel(options.jobs), chosen, options.draws, base, new)
    names = [build.name for build in (base, new) if build]
    if new:
        print(f"Before: {base.revision}. After: {new.name}, {new.revision}.")
    else:
        print(f"{base.name}, {base.revision}.")
    print(f"{len(judged)} situations, {options.draws} draws each. Every copied byte was checked.\n")
    if new:
        print(report.changes(judged, *names) + "\n")
    print(report.standings(judged, names) + "\n")
    print("Every situation\n" + report.details(judged, names))
    if options.json:
        with open(options.json, "w", encoding="utf-8") as out:
            json.dump(judged, out)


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
    for name, action in (("compare", compare), ("search", search)):
        command = commands.add_parser(name)
        command.set_defaults(action=action)
        command.add_argument("build", nargs="?", default="worktree")
        command.add_argument("--base", help="compare with this build instead")
        command.add_argument("--jobs", type=int, help="copies to run at the same time")
        if name == "compare":
            command.add_argument("--only", nargs="+", default=[], metavar="SITUATION")
            command.add_argument("--draws", type=int, default=3)
            command.add_argument("--json", metavar="FILE", help="also write what was found here")
        else:
            command.add_argument("--rounds", type=int, default=4)
            command.add_argument("--width", type=int, default=48, help="situations in each round")
            command.add_argument("--finds", type=int, default=5)
            command.add_argument("--seed", type=int, default=1)
    commands.add_parser("list").set_defaults(action=describe)
    options = parser.parse_args()
    options.action(options)


if __name__ == "__main__":
    sys.exit(report_errors(main))
