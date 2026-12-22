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
            stopped = result.get("failure", {}).get("timed_out")
            if "error" in result or not (result["correct"] or stopped):
                raise ToolError(f"{situation.name} with {name_of(arm)}, draw {draw}, failed:\n"
                                f"{json.dumps(result | {'arrived_s': None}, indent=1)[:4000]}")
            self.of(situation, arm).append(result)

    def of(self, situation, arm):
        """The results so far, one for each draw."""
        return self.results.setdefault(situation.name, {}).setdefault(name_of(arm), [])

    def sweep(self, chosen):
        """Find each situation's best fixed count, one draw each."""
        while True:
            wanted = [(situation, count, 1) for situation in chosen
                      for count in judge.untried(self.results.get(situation.name, {}))]
            if not wanted:
                return
            self.add(wanted, "copies with fixed counts")

    def judge(self, chosen):
        return [judge.judge(situation, self.results[situation.name], self.base.name,
                            self.new and self.new.name) for situation in chosen]


def compare(tunnel, chosen, draws, base, new):
    runs = Runs(tunnel, base, new)
    runs.add([(situation, build, draws) for situation in chosen
              for build in (base, new) if build], "automatic copies")
    runs.sweep(chosen)
    return runs.judge(chosen)
