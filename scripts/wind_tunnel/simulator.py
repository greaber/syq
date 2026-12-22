"""The simulator's situations for the real program, and the simulator as a scout.

`scripts/evaluate-tuner.py` runs the tuner by itself against a model of the
rest of syq. That takes a thousandth of the work of a copy, so it can look at
far more situations. The guest has storage that follows the same rules for
every single file, so whatever the simulator finds can be tried for real under
the same name.
"""
import collections
import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

from tooling import ToolError
import tuner_cases
from wind_tunnel import judge, machine, situations
from wind_tunnel.situations import listed, number, size_words

PREFIX = "sim:"
# What the simulator consists of, besides the tuner it runs.
CASES = "scripts/tuner_cases.py"
MODEL = ("scripts/evaluate-tuner.py", CASES, "crates/syq-tune/src/sim/batches.rs",
         "crates/syq-tune/src/sim/batches/driver.rs")
# What a case can only tell a model of syq.
MODEL_ONLY = {"ssh", "scan_us", "scan_gap_us", "setup_us"}
# What the simulator charges every case for syq's own work. The real program
# does that itself. So are other costs per file below `SMALL` microseconds,
# and setting up a worker takes the real program as long as it takes.
OWN = tuner_cases.simulated({})
SMALL, SETUP = 500, 250_000
# Cases that belong with the known situations: remembered counts that no longer
# fit, a slow destination, and capacity that opens up or stops late.
KNOWN = ("stale-high", "stale-low", "backpressure", "random-4375", "random-4617", "random-5015")


class Simulated(NamedTuple):
    """A case from `tuner_cases`: one or more copies, the last of which is
    judged. Its interface is that of `situations.Situation`."""
    name: str
    title: str
    copies: list

    def sentence(self):
        parts = []
        for copy, spec in enumerate(self.copies, 1):
            text = words(spec)
            if len(self.copies) > 1:
                again = copy > 1 and spec == self.copies[copy - 2]
                text = f"Copy {copy}: {'the same again.' if again else text}"
            parts.append(text)
        return " ".join(parts)

    def moments(self, draw):
        return [at / 1e6 for at in moments(shifted(self.copies[-1], draw))]

    def cases(self, draw, workers):
        copies = self.copies if workers is None else self.copies[-1:]
        return [case(shifted(spec, draw), draw, workers, version)
                for version, spec in enumerate(copies, 1)]

    def possible(self, real):
        # Without a slow side it is all computing.
        return real or any(storage(self.copies[-1], 1))

    def over_tcp(self):
        return False

    def writes_slowly(self):
        return storage(self.copies[-1], 1)[1] is not None


def moments(spec):
    """When the storage of a copy changes, in microseconds."""
    return sorted([at for stall in spec.get("stalls", []) for at in stall]
                  + ([spec["change"][0]] if spec.get("change") else []))


def shifted(spec, draw):
    before = moments(spec)
    if not before:
        return spec
    after = situations.moved([at / 1e6 for at in before], draw)
    by = round(after[-1] * 1e6) - before[-1]
    return spec | {"stalls": [[at + by for at in stall] for stall in spec.get("stalls", [])],
                   "change": spec.get("change") and [spec["change"][0] + by, spec["change"][1]]}


def given(spec):
    """What a case says about storage beyond the cost of syq's own work."""
    least = {"read_us": SMALL, "write_us": SMALL, "setup_us": SETUP}
    return {name: value for name, value in tuner_cases.simulated(spec).items()
            if value and value != OWN.get(name) and (name not in least or value >= least[name])}


def storage(spec, seed):
    """The guest's description of the source and the destination. Each is
    memory if a case gives it no cost."""
    costs = given(spec)

    def place(draw, disk, **names):
        rules = {name: costs[known] for name, known in names.items() if known in costs}
        if not rules.keys() & {"each_us", "stamp_us", "bytes_per_second"}:
            return None
        rules["jitter_pct"] = costs.get("jitter_pct", 0)
        return {"rules": rules | {"draw": draw}, "seed": seed, "disk": disk}
    source = place(0, 1, each_us="read_us", slots="read_slots", bytes_per_second="read_bps",
                   contention_pct="contention_pct", straggler_every="straggler_every",
                   straggler_us="straggler_us", change="change", stalls="stalls")
    destination = place(1, 2, each_us="write_us", slots="write_slots", stamp_us="stamp_us",
                        bytes_per_second="write_bps")
    return source, destination


def case(spec, seed, workers, version):
    sizes = spec["sizes"]
    counts = collections.Counter(sizes[number % len(sizes)] for number in range(spec["files"]))
    source, destination = storage(spec, seed)
    arguments = ["cp", "--srcs-in", "{source}", "--into", "{destination}"]
    if workers is not None:
        arguments += ["--performance-tuning", f"workers={workers}"]
    return {
        "arguments": arguments, "automatic": workers is None, "version": version,
        # The guest takes the sizes in turn. The groups are for our own sums.
        "files": {"in_turn": sizes, "count": spec["files"], "seed": seed,
                  "groups": [[count, size] for size, count in counts.items()]},
        "update": True, "source": source, "destination": destination, "link": None,
        "cpus": situations.CALM["cpus"], "memory_gb": situations.CALM["memory_gb"],
        "limit_s": situations.LIMIT_S,
    }


def words(spec):
    """A copy in a sentence or a few."""
    costs = given(spec)
    sizes = sorted(set(spec["sizes"]))
    size = size_words(sizes[0] / 1024)
    if len(sizes) > 1:
        size += f" to {size_words(sizes[-1] / 1024)}"
    text = [f"Update {number(spec['files'])} files of {size}"]

    vary = f", give or take {costs['jitter_pct']}%" if "jitter_pct" in costs else ""

    def ms(name):
        return f"{number(costs[name] / 1000)} ms"
    if "read_us" in costs:
        reading = f"Reading one takes {ms('read_us')}{vary}"
        if "read_slots" in costs:
            reading += f", with {costs['read_slots']} at once"
            if "contention_pct" in costs:
                reading += f" and {costs['contention_pct']}% more for as many again that wait"
        text.append(reading)
    if "straggler_every" in costs:
        text.append(f"1 in {costs['straggler_every']} takes {ms('straggler_us')} longer")
    if "read_bps" in costs:
        text.append(f"All reads share {size_words(costs['read_bps'] / 1024)}/s")
    if costs.get("change"):
        text.append(f"After {number(costs['change'][0] / 1e6)} s it reads "
                    f"{costs['change'][1]} at once")
    if costs.get("stalls"):
        stalls = [f"for {number((until - at) / 1e6)} s after {number(at / 1e6)} s"
                  for at, until in costs["stalls"]]
        text.append("Reading stops " + (listed(stalls) if len(stalls) <= 3 else
                                        f"{len(stalls)} times, first {stalls[0]}"))
    writing = costs.get("write_us", 0) + costs.get("stamp_us", 0)
    if writing:
        text.append(f"Writing one takes {number(writing / 1000)} ms"
                    + (vary if "write_us" in costs else "")
                    + (f", with {costs['write_slots']} at once" if "write_slots" in costs else ""))
    if "write_bps" in costs:
        text.append(f"All writes share {size_words(costs['write_bps'] / 1024)}/s")
    return ". ".join(text) + "."


def find(name):
    """The situation for a case, by its name in `tuner_cases`."""
    if name.startswith("random-") and name.removeprefix("random-").isdecimal():
        cases = tuner_cases.suite("random", 1, int(name.removeprefix("random-")))
    else:
        cases = tuner_cases.suite("matrix", 0, 0) | tuner_cases.suite("holdout", 0, 0)
    if name not in cases:
        raise ToolError(f"the simulator has no case {name}")
    strange = sorted({part for spec in cases[name] for part in given(spec)} & MODEL_ONLY)
    if strange:
        raise ToolError(f"{PREFIX}{name} needs {listed(strange)}, which only the simulator has")
    return Simulated(PREFIX + name, name.replace("-", " ").capitalize() + " (simulator's)",
                     cases[name])


def known():
    return [find(name) for name in KNOWN]


def scout(builds, count, first=1, rounds=3):
    """Simulate random cases for two builds. Pairs of the base's and the new
    build's times by case, one for each round. Raises ToolError when that would
    say nothing about the change."""
    for build in builds:
        if build.commit is None:
            raise ToolError(f"it is part of syq's sources, and {build.name} is a program")
    commits = [build.commit for build in builds]
    if machine.git("diff", "--name-only", *commits, "--", *MODEL):
        raise ToolError("it is itself not the same in both builds")
    if machine.git("diff", "--name-only", commits[0], "--", CASES):
        raise ToolError("its cases are not the ones that this checkout has under the same names")
    base, new = (simulate(build, count, first, rounds) for build in builds)
    if base == new:
        raise ToolError("it sees no difference at all between these builds")
    return {name: [(before, new[name][seed]) for seed, before in base[name].items()]
            for name in base}


def simulate(build, count, first, rounds):
    """Automatic seconds by case and round, kept for the next time."""
    kept = machine.WORK / "simulated" / f"{build.commit}-{count}-{first}-{rounds}.json"
    if kept.exists():
        return json.loads(kept.read_text(encoding="utf-8"))
    with machine.checkout(build.commit, "quick") as tree, \
            tempfile.TemporaryDirectory(dir=machine.WORK) as scratch:
        script = tree / "scripts/evaluate-tuner.py"
        if not script.exists():
            raise ToolError(f"{build.name} does not have it yet")
        machine.say(f"Simulating {count} situations with {build.name}")
        process = subprocess.Popen(
            ["nice", sys.executable, str(script), "simulate", str(Path(scratch) / "out"),
             "--suite", "random", "--samples", str(count), "--seed", str(first),
             "--rounds", str(rounds), "--workers", "32"],
            env=os.environ | {"CARGO_TARGET_DIR": str(machine.WORK / "cargo-simulator")},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        try:
            said, _ = process.communicate()
        finally:
            if process.poll() is None:
                # It passes this on to everything it started.
                process.terminate()
                process.wait()
        if process.returncode:
            raise ToolError(f"it failed for {build.name}:\n{said[-2000:]}")
        times = collections.defaultdict(dict)
        with open(Path(scratch) / "out/runs.ndjson", encoding="utf-8") as rows:
            for row in map(json.loads, rows):
                if row["workers"] == 0:
                    times[row["case"]][str(row["seed"])] = row["metrics"]["elapsed_us"] / 1e6
    machine.keep(times, kept)
    return times


def ratios(times):
    """The typical ratio of each case, by its name here."""
    return {PREFIX + name: judge.typical([new / base for base, new in pairs])
            for name, pairs in times.items()}


def suspects(times):
    """The cases that got noticeably slower, worst first."""
    found = ratios(times)
    more = {PREFIX + name: judge.typical([new for _, new in pairs])
            - judge.typical([base for base, _ in pairs]) for name, pairs in times.items()}
    return sorted((name for name, ratio in found.items()
                   if ratio > 1 + judge.RELATIVE and more[name] > judge.SECONDS),
                  key=lambda name: -found[name])


def different(cases):
    """The first case of every kind, whatever its numbers. Otherwise one
    weakness can fill a list and hide the others."""
    kinds = {}
    for found in cases:
        kind = []
        for place in filter(None, storage(found.copies[-1], 1)):
            rules = place["rules"]
            kind.append((rules["draw"], frozenset(rules) - {"jitter_pct", "contention_pct"},
                         "change" in rules and rules["change"][1] > rules.get("slots", math.inf)))
        kinds.setdefault(tuple(kind), found)
    return list(kinds.values())
