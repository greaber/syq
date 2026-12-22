"""Says what the judge found, in the terminal and as a page of charts."""
import json
from pathlib import Path
import statistics

from wind_tunnel import judge, search, situations
from wind_tunnel.situations import number

HEADINGS = {"worse": "Slower", "mixed": "Slower in some draws",
            "unfinished": "Stopped at the time limit both before and after",
            "better": "Faster", "same": "No real difference"}


def times(ratio):
    return f"{ratio:.1f}×" if ratio >= 1.95 else f"{ratio:.2f}×"


def span(value):
    return f"{value:.{2 if value < 1 else 1 if value < 100 else 0}f} s"


def lasted(summary):
    """How long an arm's copies took, or that some had to be stopped."""
    if not summary["stopped"]:
        return span(summary["s"])
    text, draws = f"over {situations.LIMIT_S} s", len(summary["elapsed_s"])
    return text if summary["stopped"] == draws else f"{text} in {summary['stopped']} of {draws}"


def in_words(entry, base, new):
    """The verdict on one situation. How many times as long a stopped copy
    would have taken is not known."""
    change, draws = entry["change"], len(entry["change"]["ratios"])
    often = f", slower in {change['lost']} of {draws} draws" if 0 < change["lost"] < draws else ""
    before, after = (entry["builds"][build]["stopped"] for build in (base, new))
    if change["verdict"] == "same":
        return "no real difference"
    if change["verdict"] == "unfinished":
        return "stopped at the time limit both before and after"
    if change["verdict"] == "mixed":
        return f"{times(change['worst'])} as long at worst{often}"
    if change["verdict"] == "worse" and after:
        return "stopped at the time limit"
    if change["verdict"] == "better" and before:
        return "no longer stopped at the time limit"
    if change["verdict"] == "better":
        return f"{times(1 / change['ratio'])} as fast{often}"
    return f"{times(change['ratio'])} as long{often}"


def effect(before, after):
    """What a change did, in words, from the results before and after it."""
    return in_words({"change": judge.compare(before, after), "builds": {
        "before": judge.summary(before), "after": judge.summary(after)}}, "before", "after")


def table(rows):
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]))]
    return "\n".join("  " + "  ".join(
        cell.ljust(width) if column == 0 else cell.rjust(width)
        for column, (cell, width) in enumerate(zip(row, widths))).rstrip() for row in rows)


def changes(judged, base, new):
    """Where the change helped and hurt."""
    parts = []
    for verdict, heading in HEADINGS.items():
        chosen = [entry for entry in judged if entry["change"]["verdict"] == verdict]
        if not chosen:
            continue
        chosen.sort(key=lambda entry: -abs(entry["change"]["ratio"] - 1))
        if verdict in ("same", "unfinished"):
            names = ", ".join(entry["title"] for entry in chosen)
            parts.append(f"{heading} in {len(chosen)}\n  {names}")
            continue
        rows = [(entry["title"], lasted(entry["builds"][base]), "→", lasted(entry["builds"][new]),
                 in_words(entry, base, new)) for entry in chosen]
        parts.append(f"{heading} in {len(chosen)}\n{table(rows)}")
    late = []
    for entry in judged:
        before, after = (entry["builds"][build]["first_s"] for build in (base, new))
        if None in (before, after):
            continue
        if after > 1.25 * before and after - before > judge.SECONDS:
            late.append((entry["title"], span(before), "→", span(after)))
    if late:
        parts.append(f"First file later in {len(late)}\n{table(late)}")
    return "\n\n".join(parts)


def standings(judged, builds):
    """How close each build comes to the best fixed count."""
    found = [judge.standing(judged, build) for build in builds]
    count = len(judged)
    rows = [("", *(["before", "after"] if len(builds) > 1 else ["this build"]))]
    for limit, text in ((0.1, "within 10%"), (0.25, "within 25%"), (1.0, "within twice")):
        rows.append((text, *(f"{one['within'][limit]} of {count}" for one in found)))
    rows.append(("in the middle", *(times(one["middle"]) for one in found)))
    rows.append(("at worst", *(times(one["worst"]) for one in found)))
    lost = [("", *rows[0][1:])]
    for cause, text in judge.CAUSES.items():
        lost.append((text, *(f"{one['lost'][cause]:+.0%}" for one in found)))
    memory = [("", *rows[0][1:])]
    for text, pick in (("in the middle", statistics.median), ("at most", max)):
        memory.append((text, *(f"{pick([entry['builds'][build]['peak_mb'] for entry in judged]):.0f} MB"
                               for build in builds)))
    return ("Time taken, against the best fixed worker count\n" + table(rows)
            + "\n\nWhat the extra time went to, as an estimate, on average, as a share of that "
            "best time\n"
            + table(lost) + "\n\nPeak memory, coordinator and receiver together\n" + table(memory))


def details(judged, builds):
    """One line per situation: every build against the fixed counts."""
    names = ["before", "after"] if len(builds) > 1 else ["this build"]
    rows = [("", "best fixed count", *names)]
    for entry in judged:
        rows.append((entry["title"], f"{span(entry['best_s'])} with {entry['best']}",
                     *(f"{lasted(entry['builds'][build])} ({times(entry['builds'][build]['behind'])})"
                       for build in builds)))
    return table(rows)


def headline(judged):
    counts = {verdict: sum(entry["change"]["verdict"] == verdict for entry in judged)
              for verdict in HEADINGS}
    text = f"Faster in {counts['better']} situations, slower in {counts['worse']}"
    if counts["mixed"]:
        text += f", slower in some draws of {counts['mixed']}"
    if counts["unfinished"]:
        text += f", stopped at the time limit in {counts['unfinished']}"
    return f"{text}, no real difference in {counts['same']}"


def page(judged, builds, about):
    """The same findings with charts, as one HTML file."""
    found = [judge.standing(judged, build) for build in builds]
    if len(builds) > 1:
        title = headline(judged)
    else:
        title = (f"Within a quarter of the best fixed count in {found[0]['within'][0.25]} "
                 f"of {len(judged)} situations")
    for entry in judged:
        for build in builds:
            entry["builds"][build]["took"] = lasted(entry["builds"][build])
    data = {"headline": title, "about": about, "builds": builds, "limit": situations.LIMIT_S,
            "situations": [entry | {"verdict": in_words(entry, *builds) if "change" in entry
                                    else ""} for entry in judged],
            "causes": [(text, *(one["lost"][cause] for one in found))
                       for cause, text in judge.CAUSES.items()]}
    template = Path(__file__).with_name("report.html").read_text(encoding="utf-8")
    return template.replace("__DATA__", json.dumps(data).replace("</", "<\\/"))


def scouted(tried, simulated, chosen, changes, runs):
    """What the simulator made of its situations, and real copies of the ones
    it was worried about. `simulated` has its ratios, or None if the wind
    tunnel had to try the situations itself."""
    count = len(tried)
    slower, faster = (sum(verdict(ratio) for ratio in tried.values())
                      for verdict in (lambda ratio: ratio > judge.LOST,
                                      lambda ratio: ratio < 1 / judge.LOST))
    text = (f"{'The simulator' if simulated else 'The wind tunnel'} tried {number(count)} of the "
            f"simulator's situations. Over 10% slower: {slower}. Over 10% faster: {faster}.")
    if not chosen:
        return text + " None needs a closer look."
    rows = []
    for situation in chosen:
        before, after = (runs.of(situation, build) for build in (runs.base, runs.new))
        row = (situation.name, lasted(judge.summary(before)), "→", lasted(judge.summary(after)),
               effect(before, after))
        rows.append(row + ((f"simulator {times(simulated[situation.name])}",) if simulated else ()))
    text += "\nReal copies of the worst of each kind:\n" + table(rows)
    lost = [situation for situation, change in zip(chosen, changes)
            if change["verdict"] in ("worse", "mixed")]
    return "\n".join([text] + [f"\n{situation.name}\n  {situation.sentence()}"
                               for situation in lost])


def finds(found, new):
    """What the search turned up."""
    if not found:
        return "Nothing found."
    lines = []
    for place, find in enumerate(found, 1):
        few = situations.listed([str(count) for count in search.FEW])
        against = "before the change" if new else f"with the best of {few} workers"
        lines.append(f"{place}. {'Over ' if find.stopped else ''}{times(find.ratio)} as long as "
                     f"{against}\n"
                     f"   {situations.words(find.dials)}\n   {find.dials}")
    return "\n".join(lines)


def reality(chosen, virtual, real, builds, best, kernels):
    """Virtual against real seconds, and what the real copies cost. `kernels`
    names the virtual machine's version and this machine's."""
    headings = [*(["before", "after"] if len(builds) > 1 else ["this build"]), "best fixed count"]
    rows = [("", *(f"{heading}: virtual, real" for heading in headings))]
    costs = [("", *headings)]
    ratios = []
    for situation in chosen:
        guesses, truths = virtual.get(situation.name), real[situation.name]
        cells = []
        for arm in [*builds, best.get(situation.name)]:
            if arm is None:
                cells.append("")
                continue
            truth = judge.summary(truths[arm])
            if guesses:
                guess = judge.summary(guesses[arm])
                if not truth["stopped"] and not guess["stopped"]:
                    ratios.append(truth["s"] / guess["s"])
                cells.append(f"{lasted(guess)}, {lasted(truth)}")
            else:
                cells.append(f"–, {lasted(truth)}")
        rows.append((situation.title, *cells))
        costs.append((situation.title, *(cost_words(truths[arm]) if arm else ""
                                         for arm in [*builds, best.get(situation.name)])))
    ratios.sort()
    text = f"Seconds in virtual time and on this machine\n{table(rows)}\n\n"
    if ratios:
        text += (f"Real copies took {statistics.median(ratios):.2f} times as long as virtual ones "
                 f"in the middle, from {ratios[0]:.2f} to {ratios[-1]:.2f}.\n")
        if (any(situation.writes_slowly() for situation in chosen)
                and len({tuple(kernel.split(".")[:2]) for kernel in kernels}) > 1):
            text += (f"The virtual machine runs Linux {kernels[0]} and this one {kernels[1]}. "
                     "Versions differ in what they ask\na slow destination after writing to it, "
                     "so copies to one can differ too.\n")
        text += "\n"
    if len(builds) > 1:
        text += predicted(chosen, virtual, real, builds) + "\n\n"
    return (text + "What real copies cost: CPU seconds and peak memory, coordinator + receiver\n"
            + table(costs))


def predicted(chosen, virtual, real, builds):
    """Whether virtual time was right about what the change does."""
    rows, same, both = [("", "virtual", "real")], 0, 0
    for situation in chosen:
        found = [[runs[situation.name][build] for build in builds] if situation.name in runs
                 else None for runs in (virtual, real)]
        rows.append((situation.title, *(effect(*pair) if pair else "–" for pair in found)))
        if all(found):
            both += 1
            guess, truth = (judge.compare(*pair)["verdict"] for pair in found)
            same += guess == truth
    return (f"What the change does, in virtual time and on this machine\n{table(rows)}\n"
            f"The two agree in {same} of {both}.")


def cost_words(results):
    cpu, memory = ([statistics.median(judge.cost(result, role, what) for result in results)
                    for role in judge.ROLES] for what in ("cpu_s", "peak_kb"))
    return (f"{cpu[0]:.1f}+{cpu[1]:.1f} s, "
            f"{memory[0] / 1024:.0f}+{memory[1] / 1024:.0f} MB")
