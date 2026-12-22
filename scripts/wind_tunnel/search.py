"""Hunts for the situations that treat a build worst.

A list of known situations only shows regressions someone thought of. This
draws situations at random, keeps changing the worst of them to make them
worse, and then takes away everything that turns out not to matter, so that
what remains is short enough to understand.
"""
import json
import math
from typing import NamedTuple

from wind_tunnel import judge, situations

# What counts as a find: this many times as long, and this many seconds more.
TIMES, SECONDS = 1.25, 0.5
# Fixed counts to hold a build against while searching. Each candidate costs a
# copy with every one of them.
YARDSTICK = (8, 32, 128)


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
        """The typical ratio of each candidate, or 0 when it is too small a
        difference in seconds to matter."""
        chosen = {key(dials): situations.Situation(key(dials), "", dials)
                  for dials in candidates}
        results = self.runs.results
        base, new = self.runs.base, self.runs.new
        arms = [base, new] if new else [base, *YARDSTICK]
        self.runs.add([(situation, arm, draws) for name, situation in chosen.items()
                       for arm in arms
                       if len(results.get(name, {}).get(getattr(arm, "name", arm), [])) < draws],
                      label)
        ratios = []
        for dials in candidates:
            mine = results[key(dials)]
            tested = judge.seconds(mine[(new or base).name])[:draws]
            if new:
                against = judge.seconds(mine[base.name])[:draws]
            else:
                against = [min(times) for times in
                           zip(*(judge.seconds(mine[count])[:draws] for count in YARDSTICK))]
            ratio = judge.typical([a / b for a, b in zip(tested, against)])
            more = judge.typical(tested) - judge.typical(against)
            ratios.append(ratio if more > SECONDS else 0.0)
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

    def simplify(self, dials, draws=3):
        """Bring every dial that does not matter back to calm. None when the
        difference does not hold over several draws."""
        ratio = self.measure([dials], draws)[0]
        if ratio < TIMES:
            return None
        # Keep most of the effect, on a scale where it is a multiple.
        floor = max(TIMES, math.exp(0.6 * math.log(ratio)))
        while True:
            options = situations.simpler(dials)
            ratios = self.measure([option for _, option in options], draws, "copies simplified")
            good = {}
            for (dial, option), found in zip(options, ratios):
                if found >= floor:
                    good.setdefault(dial, (option, found))
            if not good:
                return Find(dials, ratio)
            # Often everything that could go alone can go together.
            together = dict(dials)
            for dial, (option, _) in good.items():
                together.pop(dial, None)
                if dial in option:
                    together[dial] = option[dial]
            together = situations.repair(together)
            found = self.measure([together], draws, "copies simplified")[0]
            if found >= floor and together != dials:
                dials, ratio = together, found
            else:
                dials, ratio = max(good.values(), key=lambda option: option[1])

    def finds(self, count):
        """The worst few, simplified, each of a different kind."""
        found = {}
        for dials in self.worst(3 * count, each=1):
            find = self.simplify(dials)
            if find and (shape(find.dials) not in found
                         or found[shape(find.dials)].ratio < find.ratio):
                found[shape(find.dials)] = find
            if len(found) == count:
                break
        return sorted(found.values(), key=lambda find: -find.ratio)
