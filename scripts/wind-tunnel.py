#!/usr/bin/env python3
"""Judge syq's automatic worker counts by running real copies in virtual time.

compare  Run the known situations. Say where a change helps and hurts, and how
         close automatic counts come to the best fixed one.
search   Hunt for the situations that treat a build worst. For a change, the
         tuner's simulator first looks at many of its own situations, and
         real copies check the worst of each kind.
real     Repeat situations in real time on this machine, with the builds users
         run. Say how well virtual time predicted them, and what they cost.
         Leaves out those with a second machine.
list     Describe the known situations.

For real-time SSH, TCP and UDP copies with separate rate and delay queues,
use scripts/test_network.py --ssh. The virtual machine uses sender queues
and larger segments to search many situations quickly.

A build is a Git revision, a syq executable, or `worktree` for this checkout
as it is. It is compared with the commit its branch started from. A situation
has a name from `list`, or `sim:` and a case of the simulator, such as
`sim:late-pause` or `sim:random-42`.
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
from wind_tunnel import evaluate, judge, machine, report, simulator, situations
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


def everything():
    return [*situations.KNOWN, *simulator.known()]


def choose(names, real=False):
    """Known situations by name, the simulator's by theirs, or ones written
    out as the search does."""
    known = {situation.name: situation for situation in everything()}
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
        elif name.startswith(simulator.PREFIX):
            chosen.append(simulator.find(name.removeprefix(simulator.PREFIX)))
        else:
            raise ToolError(f"no situation named {name}; see `scripts/wind-tunnel.py list`")
        if not chosen[-1].possible(real):
            raise ToolError(f"{name} needs a second machine, which only virtual time has" if real
                            else f"{name} has no slow storage, so only `real` can time it")
    return chosen or [situation for situation in everything() if situation.possible(real)]


def compare(options):
    chosen = choose(options.only)
    if options.no_sweep and options.html:
        raise ToolError("--html needs fixed worker counts; omit --no-sweep")
    if options.html:
        Path(options.html).parent.mkdir(parents=True, exist_ok=True)
    machine.require_guest_visible(machine.WORK, "wind-tunnel cache")
    base, new = builds(subjects(options))
    if options.no_sweep and not new:
        raise ToolError("--no-sweep requires two different builds to compare")
    judged = evaluate.compare(machine.Tunnel(options.jobs), chosen, options.draws, base, new,
                              sweep=not options.no_sweep)
    names = [build.name for build in (base, new) if build]
    about = f"{base.name}, {base.revision}."
    if new:
        about = f"Before: {base.revision}. After: {new.name}, {new.revision}."
    about += (f" {len(judged)} situations, run as real copies in virtual time: {options.draws} "
              f"of each kind, or {options.draws * situations.TIMINGS} where the storage changes "
              "midway, at slightly different times.")
    if not options.no_sweep:
        about += (" The best fixed count is the lowest within 3% of the fastest in the first "
                  f"draw, out of {situations.listed([str(count) for count in judge.FIXED])} and "
                  "up to four in between.")
    if new:
        about += f" {report.exercised(judged)}"
    about += report.forgotten(judged)
    print(about + "\n")
    if new:
        print(report.changes(judged, *names) + "\n")
    if not options.no_sweep:
        print(report.standings(judged, names) + "\n")
    print("Every situation\n" + report.details(judged, names))
    if options.html:
        Path(options.html).write_text(report.page(judged, names, about), encoding="utf-8")
        print(f"\nCharts: {options.html}")


def real(options):
    # Before it raises the load itself, by building and by waiting for storage.
    load = report.load_words(os.getloadavg()[0], os.cpu_count())
    machine.say(load)
    chosen, judged = choose(options.only, real=True), subjects(options)
    both = [situation for situation in chosen if situation.possible(real=False)]
    virtual, best = {}, {}
    if both:
        machine.require_guest_visible(machine.WORK, "wind-tunnel cache")
        runs = evaluate.Runs(machine.Tunnel(options.jobs), *builds(judged))
        runs.add([(situation, build, evaluate.draws_of(situation, options.draws))
                  for situation in both for build in (runs.base, runs.new) if build],
                 "automatic copies")
        runs.sweep(both, options.draws)
        virtual = runs.results
        best = {name: judge.best_fixed(found) for name, found in virtual.items()}
    runs = evaluate.Runs(None, *builds(judged, release=True))
    automatic = [build for build in (runs.base, runs.new) if build]
    # Copies that wait for storage can share the machine. Those that only
    # compute would slow each other down, so they run alone.
    alone = [situation for situation in chosen if situation not in both]
    for group, jobs in ((both, options.jobs and max(1, options.jobs // 4)), (alone, 1)):
        if not group:
            continue
        runs.tunnel = machine.Tunnel(jobs, real=True)
        runs.add([(situation, arm, evaluate.draws_of(situation, options.draws))
                  for situation in group for arm in [*automatic, best.get(situation.name)] if arm],
                 "copies in real time")
    print(load + "\n")
    print(report.reality(chosen, virtual, runs.results, [build.name for build in automatic], best,
                         (machine.KERNEL, os.uname().release)))
    if not options.only:
        left = [situation.title for situation in everything() if situation not in chosen]
        print(f"\nLeft out, for want of a second machine: {', '.join(left)}")


def scout(runs, options):
    """Have the simulator look at many of its situations, or, if it cannot
    judge these builds, the wind tunnel at a few of them. Then give the worst
    a closer look with real copies, and some where the simulator saw nothing."""
    def cases(names):
        found = (simulator.find(name.removeprefix(simulator.PREFIX)) for name in names)
        return simulator.different(found)[:2 * options.finds]
    quiet, simulated = [], True
    try:
        tried = simulator.scout((runs.base, runs.new), options.scout)
        quiet = cases(name for name in tried if not judge.loses(tried[name]))
    except ToolError as error:
        print(f"The simulator cannot scout this change: {error}\n")
        simulated = False
        some = [simulator.find(f"random-{number}") for number in range(1, options.width + 1)]
        tried = evaluate.changes(runs, some, 1)
    worst = cases(sorted((name for name in tried if judge.loses(tried[name])),
                         key=lambda name: -tried[name]["worst"]))
    print(report.scouted(tried, simulated, worst, quiet, evaluate.changes(runs, worst + quiet, 3),
                         runs) + "\n", flush=True)


def search(options):
    machine.require_guest_visible(machine.WORK, "wind-tunnel cache")
    base, new = builds(subjects(options))
    runs = evaluate.Runs(machine.Tunnel(options.jobs), base, new)
    if new:
        scout(runs, options)
    hunt = Hunt(runs, random.Random(options.seed))
    hunt.explore(options.rounds, options.width)
    print(f"The wind tunnel tried {len(hunt.seen)} situations of its own.\n")
    print(report.finds(hunt.finds(options.finds), new))


def describe(_):
    for situation in everything():
        print(f"{situation.name}: {situation.title}\n  {situation.sentence()}")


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
            command.add_argument("--draws", type=positive, default=3,
                                 help="copies of each kind, or three times as many where storage "
                                 "changes midway")
        if name == "compare":
            command.add_argument("--html", metavar="FILE", help="also write a page of charts")
            command.add_argument("--no-sweep", action="store_true",
                                 help="compare the two builds directly without fixed worker counts")
        if name == "search":
            command.add_argument("--scout", type=positive, default=1000,
                                 help="situations for the simulator to try")
            command.add_argument("--rounds", type=positive, default=5)
            command.add_argument("--width", type=positive, default=60,
                                 help="situations in each round")
            command.add_argument("--finds", type=positive, default=5)
            command.add_argument("--seed", type=int, default=1)
    commands.add_parser("list").set_defaults(action=describe)
    options = parser.parse_args()
    if options.action != describe and (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ToolError("copies run on x86-64 Linux only")
    # Being asked to stop has to stop the machines too. `nohup` still works.
    signals = [number for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
               if signal.getsignal(number) != signal.SIG_IGN]

    def stop(received, _):
        # Asking twice must not interrupt that.
        for number in signals:
            signal.signal(number, signal.SIG_IGN)
        sys.exit(128 + received)
    for number in signals:
        signal.signal(number, stop)
    options.action(options)


if __name__ == "__main__":
    sys.exit(report_errors(main))
