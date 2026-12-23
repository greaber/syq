"""What the runs of a situation say.

Three questions, each answered from the same copies: did the new build help or
hurt here, how far is the automatic count from the best fixed one, and what
was the time lost to.
"""
import bisect
import math
import statistics

# The fixed counts to start from. `between` then closes in on the best, which
# rarely is a power of two.
FIXED = (2, 4, 8, 16, 32, 64, 128, 256)
# A difference has to pass both to count. Virtual time charges nothing for
# computing, so a real copy can differ by a tenth of a second or two.
RELATIVE, SECONDS = 0.05, 0.25
# A single draw counts as lost from here on.
LOST = 1.1
# The verdicts of a change that is slower, in most draws or in some.
LOSSES = ("worse", "mixed")
# A worker count is good enough at this share of the best one's speed.
GOOD = 0.9

CAUSES = {
    "climbing": "starting low and climbing",
    "stuck": "settling with too few workers",
    "dropped": "backing off from a good count",
    "crowded": "too many workers",
    "rest": "everything else",
}

ROLES = ("coordinator", "receiver")


def typical(values):
    """The geometric mean, which treats twice and half as long alike."""
    return math.exp(sum(math.log(value) for value in values) / len(values))


def seconds(results):
    return [result["elapsed_s"] for result in results]


def counts_of(runs):
    return sorted(arm for arm in runs if isinstance(arm, int))


def first_times(runs):
    """How long the first draw took with each fixed count that finished it."""
    return {count: seconds(runs[count])[0] for count in counts_of(runs)
            if not stopped(runs[count][0])}


def best_fixed(runs):
    """The fewest workers within 3% of the shortest time, in the first draw,
    which every count has. None if no count finished it."""
    times = first_times(runs)
    least = min(times.values(), default=None)
    return min((count for count, time in times.items() if time <= least * 1.03), default=None)


def between(runs):
    """Counts halfway from the fastest one so far to those beside it."""
    times, counts = first_times(runs), counts_of(runs)
    if not times:
        return []
    fastest = counts.index(min(times, key=times.get))
    beside = [pair for pair in zip(counts, counts[1:]) if counts[fastest] in pair]
    middles = {round(math.sqrt(low * high)) for low, high in beside}
    return sorted(middles - set(counts))


def stopped(result):
    """Whether the copy ran into the time limit instead of finishing."""
    return bool(result.get("failure", {}).get("timed_out"))


def decisions(result):
    """What the tuner did, in order, and why, whenever that was. None if the
    copy could not tell."""
    trace = result.get("trace")
    return trace and [trace["start"], [count for _, count in trace["workers"]],
                      [step[1:] for step in trace["decisions"]]]


def compare(base, new):
    """How the new build's times relate to the base's, draw by draw."""
    before, after = seconds(base), seconds(new)
    ratios = [b / a for a, b in zip(before, after)]
    ends = [(stopped(a), stopped(b)) for a, b in zip(base, new)]
    paths = [(decisions(a), decisions(b)) for a, b in zip(base, new)]
    out = {"ratios": ratios, "worst": max(ratios), "newly_stopped": (False, True) in ends,
           "no_longer_stopped": (True, False) in ends, "still_stopped": (True, True) in ends,
           # Whether the tuner did anything else, if that is known.
           "acted": True if any(a != b for a, b in paths if a and b)
                    else None if any(None in pair for pair in paths) else False}
    # A copy that was stopped has no time to compare.
    pairs = [pair for pair, end in zip(zip(before, after), ends) if not any(end)]
    if not pairs:
        verdict = ("worse" if out["newly_stopped"] else
                   "better" if out["no_longer_stopped"] else "unfinished")
        return out | {"verdict": verdict, "ratio": typical(ratios), "lost": 0}
    ratio = typical([b / a for a, b in pairs])
    moved = abs(typical([b for _, b in pairs]) - typical([a for a, _ in pairs]))
    slower = sum(b / a > 1 + RELATIVE / 2 for a, b in pairs)
    faster = sum(b / a < 1 - RELATIVE / 2 for a, b in pairs)
    most = len(pairs) * 2 / 3
    lost = sum(b / a > LOST and b - a > SECONDS for a, b in pairs)
    slowed = ratio > 1 + RELATIVE and moved > SECONDS
    if out["newly_stopped"] or slowed and slower >= most:
        verdict = "worse"
    elif any(b - a > SECONDS and b / a > 1.25 for a, b in pairs):
        # Whatever the others gained, one draw lost a lot.
        verdict = "mixed"
    elif ratio < 1 / (1 + RELATIVE) and moved > SECONDS and faster >= most:
        verdict = "better"
    elif slowed or lost:
        # However the draws even out, a loss in some of them is not nothing.
        verdict = "mixed"
    elif out["no_longer_stopped"]:
        verdict = "better"
    else:
        verdict = "same"
    return out | {"verdict": verdict, "ratio": ratio, "lost": lost}


def loses(change):
    """Whether a change is slower anywhere, even if it is faster on the whole."""
    return change["verdict"] in LOSSES or change["lost"] > 0


def arrived_by(result, at):
    """The share of a copy's files in place at a time."""
    curve = result["arrived_s"]
    if not curve or at <= 0:
        return 0.0
    if at >= curve[-1]:
        return 1.0
    after = bisect.bisect_right(curve, at)
    if after == 0:
        return 0.0
    left, right = curve[after - 1], curve[after]
    return (after - 1 + (at - left) / (right - left)) / 100


def standings_of(fixed, best, periods):
    """How fast each fixed count moved files, as a share of the best one's
    speed, in each period between changes of the storage. None for a period
    in which no count could have helped."""
    known = {count: fixed[best]["elapsed_s"] / result["elapsed_s"]
             for count, result in fixed.items()}
    if len(periods) == 1:
        return [known]
    table = []
    for start, end in periods:
        moved, speeds = {}, {}
        for count, result in fixed.items():
            finish = min(end, result["elapsed_s"])
            if result["arrived_s"] and finish - start > 0.2:
                moved[count] = arrived_by(result, finish) - arrived_by(result, start)
                speeds[count] = moved[count] / (finish - start)
        if moved.get(best, 1) < 0.015:
            # Even the best stood still, but for the line drawn between two
            # hundredths of its files.
            table.append(None)
            continue
        # Without a speed to compare, or a single file yet, a count keeps the
        # standing it had.
        known = {count: speeds[count] / speeds[best]
                 if speeds.get(count) and speeds.get(best) else known[count] for count in fixed}
        table.append(known)
    return table


def speed_of(row, workers):
    """Between the counts that were run, read off the line that joins them.
    Fewer than the fewest are slower in proportion."""
    counts = sorted(row)
    if workers <= counts[0]:
        return row[counts[0]] * workers / counts[0]
    workers = min(workers, counts[-1])
    right = bisect.bisect_left(counts, workers)
    low, high = counts[right - 1], counts[right]
    share = math.log(workers / low) / math.log(high / low)
    return math.exp((1 - share) * math.log(row[low]) + share * math.log(row[high]))


def periods_of(moments):
    """The spans between the moments when the storage changes."""
    edges = sorted({0, *moments})
    return list(zip(edges, edges[1:] + [math.inf]))


def losses(automatic, least, best, standings, moments):
    """Seconds an automatic copy took beyond `least`, by cause.

    This is an estimate. Each moment with a worker count that moved files more
    slowly than the best one when it was fixed loses the difference. What that
    leaves unexplained, such as the time before any worker started or uneven
    work at the end, is `rest`. It can be negative."""
    lost = dict.fromkeys(CAUSES, 0.0)
    trace, end = automatic.get("trace"), automatic["elapsed_s"]
    extra = end - least
    if not trace or not trace["workers"]:
        return lost | {"rest": extra}
    steps = trace["workers"]
    last_climb = max((at for (_, low), (at, high) in zip(steps, steps[1:]) if high > low),
                     default=0.0)
    good = 0
    for index, (start, workers) in enumerate(steps):
        finish = steps[index + 1][0] if index + 1 < len(steps) else end
        for (opened, closed), row in zip(periods_of(moments), standings):
            left, right = max(start, opened), min(finish, closed)
            if right <= left or row is None:
                continue
            share = min(1.0, speed_of(row, workers))
            if share >= GOOD:
                good = workers
            elif workers > best:
                lost["crowded"] += (right - left) * (1 - share)
            elif workers < good:
                lost["dropped"] += (right - left) * (1 - share)
            else:
                lost["climbing" if left < last_climb else "stuck"] += (right - left) * (1 - share)
    lost["rest"] = extra - sum(lost.values())
    return lost


def summary(results):
    """How long the draws of one arm took, and how many had to be stopped."""
    return {"s": typical(seconds(results)), "stopped": sum(map(stopped, results)),
            "elapsed_s": seconds(results)}


def judge(situation, runs, base, new=None, fixed=True):
    """Everything the report says about one situation. `runs` maps a fixed
    count or a build's name to one result per draw. Fixed counts other than
    the best have only the first. What each count is worth comes from there,
    where all of them met the same storage at the same moments."""
    if not fixed and not new:
        raise ValueError("fixed counts are required when judging a single build")
    draws = len(runs[base])
    out = {"name": situation.name, "title": situation.title, "words": situation.sentence(),
           "builds": {}}
    if fixed:
        best = best_fixed(runs)
        first = {count: runs[count][0] for count in counts_of(runs)}
        standings = standings_of(first, best, periods_of(situation.moments(1)))
        reference = seconds(runs[best])
        out |= {"best": best, "best_s": typical(reference),
                "best_arrived_s": [result["arrived_s"] for result in runs[best]],
                "fixed_s": {count: result["elapsed_s"] for count, result in first.items()}}
    if len(situation.cases(1, None)) > 1:
        # A copy that was stopped cannot tell.
        out["remembered"] = any(not result["trace"] or result["trace"]["start"] == "history"
                                for build in filter(None, (base, new)) for result in runs[build])
    for build in filter(None, (base, new)):
        results = runs[build]
        entry = summary(results) | {
            "first_s": statistics.median(result["arrived_s"][0] for result in results)
                       if all(result["arrived_s"] for result in results) else None,
            "peak_mb": max((sum(cost(result, role, "peak_kb") for role in ROLES) / 1024
                            for result in results if told(result)), default=None),
            "traces": [result.get("trace") for result in results],
            "arrived_s": [result["arrived_s"] for result in results],
        }
        if fixed:
            ratios = [time / least for time, least in zip(seconds(results), reference)]
            causes = [losses(result, reference[draw], best, standings, situation.moments(draw + 1))
                      for draw, result in enumerate(results)]
            entry |= {
                "behind": typical(ratios),
                # As shares of the best fixed time, so long copies do not drown
                # out short ones when these are averaged.
                "lost": {cause: sum(part[cause] / least for part, least in zip(causes, reference))
                         / len(causes) for cause in CAUSES},
            }
        out["builds"][build] = entry
    if new:
        out["change"] = compare(runs[base], runs[new])
        ratios = out["change"]["ratios"]
    # The draw to show: the worst when only some went wrong, or a typical one.
    judged = runs[new or base]
    order = sorted(range(draws), key=lambda draw: (stopped(judged[draw]), ratios[draw]))
    some = any(map(stopped, judged)) or new and out["change"]["verdict"] == "mixed"
    out["shown"] = order[-1 if some else draws // 2]
    return out


def told(result):
    """Whether a copy lived to say what it cost."""
    return "coordinator" in result["costs"]


def cost(result, role, what):
    return result["costs"].get(role, {}).get(what, 0)


def standing(judged, build):
    """How a build does over all situations."""
    behind = [entry["builds"][build]["behind"] for entry in judged]
    finished = [entry["builds"][build]["behind"] for entry in judged
                if not entry["builds"][build]["stopped"]]
    return {
        "within": {limit: sum(ratio <= 1 + limit for ratio in finished)
                   for limit in (0.1, 0.25, 1.0)},
        "middle": statistics.median(behind), "worst": max(behind),
        "lost": {cause: sum(entry["builds"][build]["lost"][cause] for entry in judged)
                 / len(judged) for cause in CAUSES},
    }
