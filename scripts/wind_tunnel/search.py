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
# The fixed counts to hold a build against when it changes no other. Each
# candidate costs a copy with every one of them.
FEW = (8, 32, 128)


class Find(NamedTuple):
    dials: dict
    ratio: float
    # Whether a copy ran into the time limit, so that the ratio is a minimum.
    stopped: bool = False


def key(dials):
    return json.dumps(dials, sort_keys=True)


def shape(dials):
    """What kind of situation this is, whatever its numbers."""
    kinds = {dial: value if dial in ("place", "slow") else None for dial, value in dials.items()
             if dial not in ("files", "request_ms", "file_kb")}
    if dials.get("change"):
        by = dials["change"]["by"]
        kinds["change"] = "pause" if by == 0 else "slower" if by < 1 else "faster"
    return frozenset(kinds.items())


class Hunt:
    """Searches with one measure: how many times longer the build under test
    takes than the base build, or than the best of a few fixed counts."""

    def __init__(self, runs, rng):
        self.runs, self.rng = runs, rng
        self.seen = {}

    def measure(self, candidates, draws=1, label="copies searched"):
        """The typical ratio of each candidate, or 0 when the difference in
        seconds is too small to matter, there is nothing to hold it against,
        or it was not the situation it says."""
        chosen = [situations.Situation(key(dials), "", dials) for dials in candidates]
        base, new = self.runs.base, self.runs.new
        yardstick = [base] if new else FEW
        self.runs.add([(situation, arm, draws)
                       for situation in {situation.name: situation for situation in chosen}.values()
                       for arm in (new or base, *yardstick)], label)
        ratios = []
        for situation in chosen:
            tested = judge.seconds(self.runs.of(situation, new or base)[:draws])
            others = [self.runs.of(situation, arm)[:draws] for arm in yardstick]
            against = min((judge.seconds(results) for results in others
                           if not any(map(judge.stopped, results))),
                          key=judge.typical, default=None)
            if against is None or any(evaluate.strayed(situation, self.runs.of(situation, arm))
                                      for arm in (new or base, *yardstick)):
                ratios.append(0.0)
                continue
            ratio = judge.typical([a / b for a, b in zip(tested, against)])
            more = judge.typical(tested) - judge.typical(against)
            ratios.append(ratio if more > SECONDS else 0.0)
        return ratios

    def worst(self, count, each=3, least=0.0):
        """The worst candidates so far that are worse than `least`, no more
        than `each` of one kind."""
        kinds, chosen = {}, []
        for ratio, dials in sorted(self.seen.values(), key=lambda seen: -seen[0]):
            kind = shape(dials)
            if ratio > least and kinds.get(kind, 0) < each:
                kinds[kind] = kinds.get(kind, 0) + 1
                chosen.append(dials)
        return chosen[:count]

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
        # Keeping a copy affordable can undo what made it simpler, so a
        # candidate that has had its turn does not get another.
        tried = {key(dials)}
        while options := [(dial, option) for dial, option in situations.simpler(dials)
                          if key(option) not in tried]:
            tried |= {key(option) for _, option in options}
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
            if key(together) not in tried:
                tried.add(key(together))
                found, = yield [together]
                if found >= floor:
                    dials, ratio = together, found
                    continue
            dials, ratio = max(good.values(), key=lambda option: option[1])
        return Find(dials, ratio)

    def finds(self, count, draws=3):
        """The worst few, simplified, each of a different kind."""
        working = [self.simplify(dials) for dials in self.worst(2 * count, 1, TIMES)]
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
                        copies = self.runs.results[key(find.dials)]
                        tested = copies[(self.runs.new or self.runs.base).name]
                        found[shape(find.dials)] = find._replace(
                            stopped=any(map(judge.stopped, tested)))
        return sorted(found.values(), key=lambda find: -find.ratio)[:count]
