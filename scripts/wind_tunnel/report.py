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


def figures(seconds):
    return f"{seconds:.{2 if seconds < 1 else 1 if seconds < 100 else 0}f}"


def span(seconds):
    return f"{figures(seconds)} s"


def lasted(summary):
    """How long an arm's copies took, or that some had to be stopped."""
    if not summary["stopped"]:
        return span(summary["s"])
    text, draws = f"over {situations.LIMIT_S} s", len(summary["elapsed_s"])
    return text if summary["stopped"] == draws else f"{text} in {summary['stopped']} of {draws}"


def ranged(summary):
    """The same, and from where to where if the draws lie far apart."""
    low, high = min(summary["elapsed_s"]), max(summary["elapsed_s"])
    if summary["stopped"] or high < 1.25 * low:
        return lasted(summary)
    return f"{lasted(summary)} ({figures(low)}–{figures(high)})"


def in_words(change):
    """A verdict from the judge. How many times as long a stopped copy would
    have taken is not known."""
    draws, often = len(change["ratios"]), ""
    if 0 < change["lost"] < draws:
        often = f", over {judge.LOST - 1:.0%} slower in {change['lost']} of {draws} draws"
    if change["verdict"] == "same":
        return "no real difference"
    if change["verdict"] == "unfinished":
        return "stopped at the time limit both before and after"
    if change["newly_stopped"]:
        return "stopped at the time limit"
    less = "less often" if change["still_stopped"] else "no longer"
    ends = f"{less} stopped at the time limit" if change["no_longer_stopped"] else ""
    if change["verdict"] in judge.LOSSES:
        words = (f"{times(change['worst'])} as long at worst" if change["verdict"] == "mixed"
                 else f"{times(change['ratio'])} as long")
        return words + often + (f", but {ends}" if ends else "")
    return (ends or f"{times(1 / change['ratio'])} as fast") + often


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
        chosen.sort(key=lambda entry: -(entry["change"]["worst"] if verdict == "mixed"
                                        else abs(entry["change"]["ratio"] - 1)))
        if verdict in ("same", "unfinished"):
            names = ", ".join(entry["title"] for entry in chosen)
            parts.append(f"{heading} in {len(chosen)}\n  {names}")
            continue
        rows = [(entry["title"], ranged(entry["builds"][base]), "→", ranged(entry["builds"][new]),
                 in_words(entry["change"])) for entry in chosen]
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


def exercised(judged):
    """Whether the situations put the change to the test at all."""
    acted = [entry["change"]["acted"] for entry in judged]
    if True in acted:
        return f"The tuner decided differently in {acted.count(True)} of them."
    if None in acted or any(entry["change"]["verdict"] != "same" for entry in judged):
        return "The tuner was not seen to decide differently in any of them."
    return ("The tuner decided alike in all of them and none got noticeably faster or slower, so "
            "they say nothing about this change.")


def forgotten(judged):
    """Names the situations that were to show what a remembered count does,
    and in which no copy had one."""
    names = [entry["title"] for entry in judged if not entry.get("remembered", True)]
    if not names:
        return ""
    return f" In {situations.listed(names)} nothing was remembered from the copies that came before."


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
    peaks = [[entry["builds"][build]["peak_mb"] for entry in judged
              if entry["builds"][build]["peak_mb"] is not None] for build in builds]
    for text, pick in (("in the middle", statistics.median), ("at most", max)):
        memory.append((text, *(f"{pick(peak):.0f} MB" if peak else "–" for peak in peaks)))
    return ("Time taken, against the best fixed worker count\n" + table(rows)
            + "\n\nWhat the extra time went to, as an estimate, on average, as a share of that "
            "best time\n"
            + table(lost) + "\n\nPeak memory, coordinator and receiver together\n" + table(memory))


def details(judged, builds):
    """One line per situation: every build against the fixed counts, or side by
    side when fixed counts were skipped."""
    names = ["before", "after"] if len(builds) > 1 else ["this build"]
    if all("best" in entry for entry in judged):
        rows = [("", "best fixed count", *names)]
        for entry in judged:
            rows.append((entry["title"], f"{span(entry['best_s'])} with {entry['best']}",
                         *(f"{ranged(entry['builds'][build])}, {times(entry['builds'][build]['behind'])}"
                           for build in builds)))
        return table(rows)
    rows = [("", *names)]
    for entry in judged:
        rows.append((entry["title"], *(ranged(entry["builds"][build]) for build in builds)))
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
            entry["builds"][build]["took"] = ranged(entry["builds"][build])
    data = {"headline": title, "about": about, "builds": builds, "limit": situations.LIMIT_S,
            "situations": [entry | {"verdict": in_words(entry["change"]) if "change" in entry
                                    else ""} for entry in judged],
            "causes": [(text, *(one["lost"][cause] for one in found))
                       for cause, text in judge.CAUSES.items()]}
    template = Path(__file__).with_name("report.html").read_text(encoding="utf-8")
    return template.replace("__DATA__", json.dumps(data).replace("</", "<\\/"))


def closer(chosen, changes, runs, tried=None):
    """Real copies of the simulator's situations, beside what it said."""
    rows = []
    for situation in chosen:
        before, after = (ranged(judge.summary(runs.of(situation, build)))
                         for build in (runs.base, runs.new))
        row = (situation.name, before, "→", after, in_words(changes[situation.name]))
        rows.append(row + ((f"simulator: {in_words(tried[situation.name])}",) if tried else ()))
    return "\n".join([table(rows)] + [f"\n{situation.name}\n  {situation.sentence()}"
                                      for situation in chosen
                                      if judge.loses(changes[situation.name])])


def scouted(tried, simulated, worst, quiet, changes, runs):
    """What the simulator made of its situations, or the wind tunnel if it had
    to try them itself. Then what real copies say of the `worst`, and of some
    in which the simulator saw no loss."""
    parts = [f"{'The simulator' if simulated else 'The wind tunnel'} tried {number(len(tried))} of "
             f"the simulator's situations. {headline([{'change': one} for one in tried.values()])}."]
    if worst:
        parts.append("Real copies of the worst of each kind:\n"
                     + closer(worst, changes, runs, tried if simulated else None))
    if quiet:
        missed = [situation for situation in quiet if judge.loses(changes[situation.name])]
        parts.append(f"Real copies of {len(quiet)} others, one of each kind, in which it saw no "
                     f"loss: slower in {len(missed) or 'none'}."
                     + ("\n" + closer(missed, changes, runs, tried) if missed else ""))
    return "\n\n".join(parts)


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


def load_words(load, cpus):
    text = f"Load of the machine before this began: {load:.1f} on {cpus} CPUs."
    if load > cpus / 4:
        text += " That is too much to rely on their times. Repeat them on a quiet machine."
    return text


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
    rows, agree = [("", "virtual", "real")], []
    for situation in chosen:
        changes = [judge.compare(*(runs[situation.name][build] for build in builds))
                   if situation.name in runs else None for runs in (virtual, real)]
        rows.append((situation.title, *(in_words(change) if change else "–" for change in changes)))
        if all(changes) and "unfinished" not in (change["verdict"] for change in changes):
            kinds = ["slower" if judge.loses(change) else change["verdict"] for change in changes]
            agree.append(kinds[0] == kinds[1])
    text = f"What the change does, in virtual time and on this machine\n{table(rows)}"
    return text + (f"\nOn whether it is slower in any draw, faster, or neither, they agree in "
                   f"{sum(agree)} of {len(agree)}." if agree else "")


def cost_words(results):
    """What copies cost, from those that lived to tell."""
    told = list(filter(judge.told, results))
    if not told:
        return "–"
    cpu, memory = ([statistics.median(judge.cost(result, role, what) for result in told)
                    for role in judge.ROLES] for what in ("cpu_s", "peak_kb"))
    return (f"{cpu[0]:.1f}+{cpu[1]:.1f} s, "
            f"{memory[0] / 1024:.0f}+{memory[1] / 1024:.0f} MB")
