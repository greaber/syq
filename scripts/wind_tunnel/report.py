"""Says what the judge found, in the terminal."""
from wind_tunnel import judge, situations

HEADINGS = {"worse": "Slower", "mixed": "Slower in some draws", "better": "Faster",
            "same": "No real difference"}


def times(ratio):
    return f"{ratio:.1f}×" if ratio >= 1.95 else f"{ratio:.2f}×"


def span(value):
    return f"{value:.1f} s" if value < 100 else f"{value:.0f} s"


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
        if verdict == "same":
            names = ", ".join(entry["title"] for entry in chosen)
            parts.append(f"{heading} in {len(chosen)}\n  {names}")
            continue
        rows = []
        for entry in chosen:
            before, after = (entry["builds"][build]["s"] for build in (base, new))
            ratio = entry["change"]["worst"] if verdict == "mixed" else entry["change"]["ratio"]
            if verdict == "better":
                note = f"{times(1 / ratio)} as fast"
            else:
                note = f"{times(ratio)} as long" + (" at worst" if verdict == "mixed" else "")
            rows.append((entry["title"], span(before), "→", span(after), note))
        parts.append(f"{heading} in {len(chosen)}\n{table(rows)}")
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
    return ("Time taken, against the best fixed worker count\n" + table(rows)
            + "\n\nWhat the extra time went to, on average, as a share of that best time\n"
            + table(lost))


def details(judged, builds):
    """One line per situation: every build against the fixed counts."""
    names = ["before", "after"] if len(builds) > 1 else ["this build"]
    rows = [("", "best fixed count", *names)]
    for entry in judged:
        rows.append((entry["title"], f"{span(entry['best_s'])} with {entry['best']}",
                     *(f"{span(entry['builds'][build]['s'])} ({times(entry['builds'][build]['behind'])})"
                       for build in builds)))
    return table(rows)


def finds(found, new):
    """What the search turned up."""
    if not found:
        return "Nothing found."
    lines = []
    for number, find in enumerate(found, 1):
        against = "before the change" if new else "with the best fixed count tried"
        lines.append(f"{number}. {times(find.ratio)} as long as {against}\n"
                     f"   {situations.words(find.dials)}\n   {find.dials}")
    return "\n".join(lines)
