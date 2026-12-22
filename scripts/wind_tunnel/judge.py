"""What the runs of a situation say.

Three questions, each answered from the same copies: did the new build help or
hurt here, how far is the automatic count from the best fixed one, and what
was the time lost to.
"""
import bisect
import math

FIXED = (2, 4, 8, 16, 32, 64, 128, 256)
# A few of them, spread out: where to start looking for the best, and what the
# search makes do with.
FEW = (8, 32, 128)
# A difference has to pass both to count. Virtual time charges nothing for
# computing, so a real copy can differ by a tenth of a second or two.
RELATIVE, SECONDS = 0.05, 0.25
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


def middle(values):
    return sorted(values)[len(values) // 2]


def typical(values):
    """The geometric mean, which treats twice and half as long alike."""
    return math.exp(sum(math.log(value) for value in values) / len(values))


def seconds(results):
    return [result["elapsed_s"] for result in results]


def untried(runs, changing=False):
    """The fixed counts still to run before the best one is known. Storage
    that stays the same gets faster with more workers until it is full, and
    then no faster, so the best is beside whatever comes close to it. When
    storage changes during the copy any count may happen to suit it."""
    tried = {count for count in FIXED if count in runs}
    if changing or not tried:
        return [count for count in (FIXED if changing else FEW) if count not in tried]
    times = {count: seconds(runs[count])[0] for count in tried}
    close = [FIXED.index(count) for count, time in times.items()
             if time <= 1.1 * min(times.values())]
    beside = {FIXED[index] for place in close for index in (place - 1, place + 1)
              if 0 <= index < len(FIXED)}
    return sorted(beside - tried)


def best_fixed(runs):
    """The fewest workers within 3% of the shortest time, in the first draw,
    which every count has."""
    times = {count: seconds(runs[count])[0] for count in FIXED if count in runs}
    least = min(times.values())
    return min(count for count, time in times.items() if time <= least * 1.03)


def stopped(result):
    """Whether the copy ran into the time limit instead of finishing."""
    return bool(result.get("failure", {}).get("timed_out"))


def compare(base, new):
    """How the new build's times relate to the base's, draw by draw."""
    before, after = seconds(base), seconds(new)
    ratios = [b / a for a, b in zip(before, after)]
    ratio = typical(ratios)
    moved = abs(typical(after) - typical(before))
    slower = sum(r > 1 + RELATIVE / 2 for r in ratios)
    faster = sum(r < 1 - RELATIVE / 2 for r in ratios)
    most = len(ratios) * 2 / 3
    ends = {(stopped(a), stopped(b)) for a, b in zip(base, new)}
    if (False, True) in ends:
        verdict = "worse"
    elif (True, True) in ends:
        # Equal times would say nothing here but that both hit the limit.
        verdict = "unfinished"
    elif (True, False) in ends:
        verdict = "better"
    elif ratio > 1 + RELATIVE and moved > SECONDS and slower >= most:
        verdict = "worse"
    elif ratio < 1 / (1 + RELATIVE) and moved > SECONDS and faster >= most:
        verdict = "better"
    elif any(b - a > SECONDS and b / a > 1.25 for a, b in zip(before, after)):
        verdict = "mixed"
    else:
        verdict = "same"
    return {"verdict": verdict, "ratio": ratio, "worst": max(ratios), "ratios": ratios}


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


def speeds(fixed, periods):
    """The share of the files each fixed count moves per second, in each
    period between changes of the storage."""
    table = []
    for start, end in periods:
        row = {}
        for count, result in fixed.items():
            elapsed = result["elapsed_s"]
            row[count] = 1 / elapsed
            finish = min(end, elapsed)
            if len(periods) > 1 and finish - start > 0.2:
                moved = arrived_by(result, finish) - arrived_by(result, start)
                row[count] = max(moved / (finish - start), 1e-6)
        table.append(row)
    return table


def speed_of(row, workers):
    """Between the counts that were run, read off the line that joins them."""
    counts = sorted(row)
    workers = min(max(workers, counts[0]), counts[-1])
    right = bisect.bisect_left(counts, workers)
    if counts[right] == workers:
        return row[workers]
    low, high = counts[right - 1], counts[right]
    share = math.log(workers / low) / math.log(high / low)
    return math.exp((1 - share) * math.log(row[low]) + share * math.log(row[high]))


def periods_of(dials):
    change = dials.get("change")
    if not change:
        return [(0, math.inf)]
    edges = [0, change["at_s"]]
    if change.get("for_s"):
        edges.append(change["at_s"] + change["for_s"])
    edges = sorted(set(edges))
    return list(zip(edges, edges[1:] + [math.inf]))


def losses(automatic, fixed, best, dials):
    """Seconds an automatic copy took beyond the best fixed count, by cause.

    Each moment with a worker count that moves files more slowly than the best
    fixed count did loses the difference. What that leaves unexplained, such
    as uneven work at the end, is `rest`. It can be negative."""
    lost = dict.fromkeys(CAUSES, 0.0)
    trace, end = automatic.get("trace"), automatic["elapsed_s"]
    behind = end - fixed[best]["elapsed_s"]
    if not trace or not trace["workers"]:
        return lost | {"rest": behind}
    periods = periods_of(dials)
    table = speeds(fixed, periods)
    steps = [(max(0.0, at), workers) for at, workers in trace["workers"]]
    steps[0] = (0.0, steps[0][1])
    pieces = []
    for index, (start, workers) in enumerate(steps):
        finish = steps[index + 1][0] if index + 1 < len(steps) else end
        for (opened, closed), row in zip(periods, table):
            left, right = max(start, opened), min(finish, closed)
            if right > left:
                share = min(1.0, speed_of(row, workers) / row[best])
                pieces.append((left, right, workers, share))
    arrived = next((left for left, _, _, share in pieces if share >= GOOD), None)
    climbs = [at for (_, low), (at, high) in zip(steps, steps[1:]) if high > low]
    last_climb = max(climbs, default=0.0)
    for left, right, workers, share in pieces:
        if share >= GOOD:
            continue
        if workers > best:
            cause = "crowded"
        elif arrived is not None:
            cause = "climbing" if left < arrived else "dropped"
        else:
            cause = "climbing" if left < last_climb else "stuck"
        lost[cause] += (right - left) * (1 - share)
    lost["rest"] = behind - sum(lost.values())
    return lost


def judge(situation, runs, base, new=None):
    """Everything the report says about one situation. `runs` maps a fixed
    count or a build's name to one result per draw. Fixed counts other than
    the best may have fewer draws, and then stand for the rest of them."""
    best = best_fixed(runs)
    draws = len(runs[base])
    fixed = {count: [runs[count][draw % len(runs[count])] for draw in range(draws)]
             for count in FIXED if count in runs}
    reference = seconds(fixed[best])
    out = {"name": situation.name, "title": situation.title, "dials": situation.dials,
           "best": best, "best_s": typical(reference),
           "best_arrived_s": fixed[best][0]["arrived_s"],
           "fixed_s": {count: typical(seconds(results)) for count, results in fixed.items()},
           "builds": {}}
    for build in filter(None, (base, new)):
        results = runs[build]
        ratios = [time / least for time, least in zip(seconds(results), reference)]
        causes = [losses(result, {count: draws[draw] for count, draws in fixed.items()}, best,
                         situation.dials) for draw, result in enumerate(results)]
        out["builds"][build] = {
            "s": typical(seconds(results)), "behind": typical(ratios), "worst": max(ratios),
            "stopped": sum(map(stopped, results)),
            "first_s": middle([result["arrived_s"][0] for result in results])
                       if all(result["arrived_s"] for result in results) else None,
            "peak_mb": max(sum(cost(result, role, "peak_kb") for role in ROLES)
                           for result in results) / 1024,
            # As shares of the best fixed time, so long copies do not drown
            # out short ones when these are averaged.
            "lost": {cause: sum(part[cause] / least for part, least in zip(causes, reference))
                     / len(causes) for cause in CAUSES},
            "traces": [result.get("trace") for result in results],
            "elapsed_s": seconds(results),
            "arrived_s": [result["arrived_s"] for result in results],
        }
    if new:
        out["change"] = compare(runs[base], runs[new])
    return out


def cost(result, role, what):
    return result["costs"].get(role, {}).get(what, 0)


def standing(judged, build):
    """How a build does over all situations."""
    behind = sorted(entry["builds"][build]["behind"] for entry in judged)
    worst = max(judged, key=lambda entry: entry["builds"][build]["behind"])
    return {
        "within": {limit: sum(ratio <= 1 + limit for ratio in behind)
                   for limit in (0.1, 0.25, 0.5, 1.0)},
        "middle": middle(behind), "worst": behind[-1], "worst_in": worst["title"],
        "lost": {cause: sum(entry["builds"][build]["lost"][cause] for entry in judged)
                 / len(judged) for cause in CAUSES},
    }
