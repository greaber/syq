"""Hunts for the situations that treat a build worst.

A list of known situations only shows regressions someone thought of. This
draws situations at random, keeps changing the worst of them to make them
worse, and then takes away everything that turns out not to matter, so that
what remains is short enough to understand.
"""
import json
import math
from typing import NamedTuple

from wind_tunnel import evaluate, judge, situations

# What counts as a find: this many times as long, and this many seconds more.
TIMES, SECONDS = 1.25, 0.5


class Find(NamedTuple):
    dials: dict
    ratio: float


def key(dials):
    return json.dumps(dials, sort_keys=True)


def shape(dials):
    """What kind of situation this is, whatever its numbers."""
    return frozenset(dials) - {"files", "request_ms", "file_kb"}


class Hunt:
    """Searches with one measure: how many times longer the build under test
    takes than the base build, or than the best of a few fixed counts."""

    def __init__(self, runs, rng):
        self.runs, self.rng = runs, rng
        self.seen = {}

    def measure(self, candidates, draws=1, label="copies searched"):
        """The typical ratio of each candidate, or 0 when the difference in
        seconds is too small to matter or it was not the situation it says."""
        chosen = [situations.Situation(key(dials), "", dials) for dials in candidates]
        base, new = self.runs.base, self.runs.new
        yardstick = [base] if new else judge.FEW
        self.runs.add([(situation, arm, draws)
                       for situation in {situation.name: situation for situation in chosen}.values()
                       for arm in (new or base, *yardstick)], label)
        ratios = []
        for situation in chosen:
            tested = judge.seconds(self.runs.of(situation, new or base)[:draws])
            against = [min(times) for times in zip(
                *(judge.seconds(self.runs.of(situation, arm)[:draws]) for arm in yardstick))]
            ratio = judge.typical([a / b for a, b in zip(tested, against)])
            more = judge.typical(tested) - judge.typical(against)
            strayed = any(evaluate.strayed(situation, self.runs.of(situation, build))
                          for build in (base, new) if build)
            ratios.append(ratio if more > SECONDS and not strayed else 0.0)
        return ratios

    def worst(self, count, each=3):
        """The worst candidates so far, no more than `each` of one kind."""
        kinds, chosen = {}, []
        for name, (ratio, dials) in sorted(self.seen.items(), key=lambda item: -item[1][0]):
            kind = shape(dials)
            if ratio and kinds.get(kind, 0) < each:
                kinds[kind] = kinds.get(kind, 0) + 1
                chosen.append(dials)
            if len(chosen) == count:
                break
        return chosen

    def explore(self, rounds, width):
        for number in range(rounds):
            parents = self.worst(width // 4)
            batch = {}
            while len(batch) < width:
                # A quarter stays random, so one early find cannot take over.
                if parents and len(batch) >= width // 4:
                    dials = situations.nudge(self.rng.choice(parents), self.rng)
                else:
                    dials = situations.draw(self.rng)
                if key(dials) not in self.seen:
                    batch[key(dials)] = dials
            ratios = self.measure(list(batch.values()), label=f"copies in round {number + 1}")
            self.seen |= {name: (ratio, dials)
                          for (name, dials), ratio in zip(batch.items(), ratios)}

    def simplify(self, dials):
        """Bring every dial that does not matter back to calm. A generator: it
        yields the candidates it needs measured and is sent their ratios. It
        returns None when the difference does not hold over several draws."""
        ratio, = yield [dials]
        if ratio < TIMES:
            return None
        # Keep most of the effect, on a scale where it is a multiple.
        floor = max(TIMES, math.exp(0.6 * math.log(ratio)))
        while options := situations.simpler(dials):
            ratios = yield [option for _, option in options]
            good = {}
            for (dial, option), found in zip(options, ratios):
                if found >= floor:
                    good.setdefault(dial, (option, found))
            if not good:
                break
            # Often everything that could go alone can go together.
            together = dict(dials)
            for dial, (option, _) in good.items():
                together.pop(dial, None)
                if dial in option:
                    together[dial] = option[dial]
            together = situations.repair(together)
            found, = yield [together]
            if found >= floor and together != dials:
                dials, ratio = together, found
            else:
                dials, ratio = max(good.values(), key=lambda option: option[1])
        return Find(dials, ratio)

    def finds(self, count, draws=3):
        """The worst few, simplified, each of a different kind."""
        working = [self.simplify(dials) for dials in self.worst(2 * count, each=1)]
        asked = [(work, next(work)) for work in working]
        found = {}
        while asked:
            # One step of every simplification at a time, all measured at once.
            ratios = iter(self.measure([dials for _, wanted in asked for dials in wanted], draws,
                                       "copies simplified"))
            answered = [(work, [next(ratios) for _ in wanted]) for work, wanted in asked]
            asked = []
            for work, answer in answered:
                try:
                    asked.append((work, work.send(answer)))
                except StopIteration as done:
                    find = done.value
                    if find and find.ratio > found.get(shape(find.dials), Find({}, 0)).ratio:
                        found[shape(find.dials)] = find
        return sorted(found.values(), key=lambda find: -find.ratio)[:count]
