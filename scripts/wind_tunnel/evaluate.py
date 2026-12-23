"""Runs situations with each build and with fixed worker counts."""
import json

from tooling import ToolError
from wind_tunnel import judge, situations
from wind_tunnel.machine import Copy


def name_of(arm):
    return arm if isinstance(arm, int) else arm.name


class Runs:
    """Results by situation, then by fixed count or build name, then draw."""

    def __init__(self, tunnel, base, new=None):
        self.tunnel, self.base, self.new = tunnel, base, new
        self.results = {}

    def add(self, wanted, label="copies"):
        """Bring `(situation, arm)` up to a number of draws, given as triples.
        An arm is a build to tune automatically, or a fixed count for the base
        build."""
        plan = [(situation, arm, draw) for situation, arm, draws in wanted
                for draw in range(len(self.of(situation, arm)) + 1, draws + 1)]
        copies = [Copy(self.base, situation.cases(draw, arm)) if isinstance(arm, int)
                  else Copy(arm, situation.cases(draw, None)) for situation, arm, draw in plan]
        for (situation, arm, draw), result in zip(plan, self.tunnel.run(copies, label)):
            # A copy that had to be stopped counts as taking that long. A
            # change that never finishes somewhere is a result, not an error.
            if "error" in result or not (result["correct"] or judge.stopped(result)):
                short = result | {"arrived_s": None, "trace": None}
                raise ToolError(f"{situation.name} with {name_of(arm)}, draw {draw}: "
                                + json.dumps(short, indent=1)[:4000])
            self.of(situation, arm).append(result)

    def of(self, situation, arm):
        """The results so far, one for each draw."""
        return self.results.setdefault(situation.name, {}).setdefault(name_of(arm), [])

    def sweep(self, chosen, draws):
        """Find each situation's best fixed count, and run it in all draws, to
        compare like with like."""
        self.add([(situation, count, 1) for situation in chosen for count in judge.FIXED],
                 "copies with fixed counts")
        for _ in range(2):
            self.add([(situation, count, 1) for situation in chosen
                      for count in judge.between(self.results[situation.name])],
                     "copies with counts in between")
        best = {}
        for situation in chosen:
            best[situation.name] = judge.best_fixed(self.results[situation.name])
        self.add([(situation, best[situation.name], draws_of(situation, draws))
                  for situation in chosen if best[situation.name]],
                 "copies with the best fixed counts")
        for situation in chosen:
            count = best[situation.name]
            if count is None or any(map(judge.stopped, self.of(situation, count))):
                raise ToolError(f"{situation.name} is too slow to judge: no fixed worker count "
                                f"finished every draw in {situations.LIMIT_S} s")

    def judge(self, chosen, fixed=True):
        return [judge.judge(situation, self.results[situation.name], self.base.name,
                            self.new and self.new.name, fixed=fixed) for situation in chosen]


def draws_of(situation, draws):
    return draws * (situations.TIMINGS if situation.moments(1) else 1)


def strayed(situation, results):
    """Whether copies meant to go over TCP did not. One that was stopped cannot
    tell. What counts is the way a copy set out. A worker that turns to SSH
    while the link is down is part of the situation."""
    return situation.over_tcp() and not all(
        result["trace"] and any("Tcp" in transport for transport in result["trace"]["transports"])
        for result in results if not judge.stopped(result))


def changes(runs, chosen, draws):
    """What the new build changes in each situation, by name, without fixed
    counts."""
    runs.add([(situation, build, draws_of(situation, draws)) for situation in chosen
              for build in (runs.base, runs.new)], "copies of the simulator's situations")
    return {situation.name: judge.compare(runs.of(situation, runs.base), runs.of(situation, runs.new))
            for situation in chosen}


def compare(tunnel, chosen, draws, base, new, sweep=True):
    runs = Runs(tunnel, base, new)
    runs.add([(situation, build, draws_of(situation, draws)) for situation in chosen
              for build in (base, new) if build], "automatic copies")
    if sweep:
        runs.sweep(chosen, draws)
    for situation in chosen:
        for name, results in runs.results[situation.name].items():
            if strayed(situation, results):
                raise ToolError(f"{situation.name} with {name}: nothing shows that the data went "
                                "over TCP")
    return runs.judge(chosen, fixed=sweep)
