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
        copies = [Copy(self.base, situations.cases(situation.dials, draw, arm))
                  if isinstance(arm, int) else
                  Copy(arm, situations.cases(situation.dials, draw, None))
                  for situation, arm, draw in plan]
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

    def sweep(self, chosen, draws=1):
        """Find each situation's best fixed count in one draw, then run that
        count in all of them to compare like with like."""
        while True:
            wanted = [(situation, count, 1) for situation in chosen
                      for count in judge.untried(self.results.get(situation.name, {}),
                                                 "change" in situation.dials)]
            if not wanted:
                break
            self.add(wanted, "copies with fixed counts")
        self.add([(situation, judge.best_fixed(self.results[situation.name]), draws)
                  for situation in chosen], "copies with the best fixed counts")

    def judge(self, chosen):
        return [judge.judge(situation, self.results[situation.name], self.base.name,
                            self.new and self.new.name) for situation in chosen]


def strayed(situation, results):
    """Whether copies meant to send their data over TCP fell back to SSH."""
    return situation.dials.get("place") == "tcp" and not all(
        any("Tcp" in transport for transport in result["trace"]["transports"])
        for result in results if result.get("trace"))


def compare(tunnel, chosen, draws, base, new):
    runs = Runs(tunnel, base, new)
    automatic = [(situation, build, draws) for situation in chosen
                 for build in (base, new) if build]
    runs.add(automatic, "automatic copies")
    for situation, build, _ in automatic:
        if strayed(situation, runs.of(situation, build)):
            raise ToolError(f"{situation.name} with {build.name}: the data did not go over TCP")
    runs.sweep(chosen, draws)
    return runs.judge(chosen)
