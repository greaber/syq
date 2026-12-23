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
import signal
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
# What the simulator consists of, besides the tuner it runs. The guest repeats
# the rules in these files as they are in this checkout.
MODEL = ("scripts/evaluate-tuner.py", "scripts/tuner_cases.py",
         *(f"crates/syq-tune/src/sim/{part}.rs" for part in ("batches", "batches/driver", "rng")))
# What a case can only tell a model of syq.
MODEL_ONLY = {"ssh", "scan_us", "scan_gap_us", "setup_us"}
# What the simulator charges every case for syq's own work. The real program
# does that itself. So are other costs per file below `SMALL` microseconds,
# and setting up a worker takes the real program as long as it takes.
OWN = tuner_cases.simulated({})
SMALL, SETUP = 500, 250_000
# Cases that belong with the known situations. In order: a count remembered from
# faster storage, and back on that storage; one from slower storage, and the
# copy after that; one from a small first copy, also on storage that serves few
# requests at once and of larger files, from one that storage interrupted, and
# from one on storage that served more; slow writes; capacity that opens up or
# stops late, or that goes away for good. None is from the suite that
# `tuner_cases` holds out for independent checks. Its own `stale-high` is missing
# because it is unsteady: the same build takes up to twice as long by chance.
KNOWN = ("random-468,random-410", "random-468,random-410,random-468", "stale-low/2", "stale-low/3",
         "first-small-then-update", "first-few-then-update", "first-large-then-update",
         "first-paused-then-update", "first-stale-high",
         "balanced-short", "both-slow", "random-4375", "random-4617", "random-5015", "random-4840")


class Simulated(NamedTuple):
    """A case from `tuner_cases`: one or more copies, the last of which is
    judged. Its interface is that of `situations.Situation`."""
    name: str
    title: str
    copies: list

    def sentence(self):
        if len(self.copies) == 1:
            return words(self.copies[0])
        parts = [f"{len(self.copies)} copies, the last of which counts."]
        for copy, spec in enumerate(self.copies, 1):
            again = copy > 1 and spec == self.copies[copy - 2]
            parts.append(f"Copy {copy}: {'the same again.' if again else words(spec)}")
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

    def later(at):
        return at + by if at else at
    return spec | {"stalls": [[later(at) for at in stall] for stall in spec.get("stalls", [])],
                   "change": spec.get("change") and [later(spec["change"][0]), spec["change"][1]]}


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
        "arguments": arguments, "version": version,
        # The guest takes the sizes in turn. The groups are for our own sums.
        "files": {"in_turn": sizes, "count": spec["files"], "seed": seed,
                  "groups": [[count, size] for size, count in counts.items()]},
        "update": not spec.get("new"), "source": source, "destination": destination, "link": None,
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
    does = "Copy" if spec.get("new") else "Update"
    text = [f"{does} {number(spec['files'])} files of {size}"]

    vary = f", give or take {costs['jitter_pct']}%" if "jitter_pct" in costs else ""

    def ms(name):
        return f"{number(costs[name] / 1000)} ms"
    if "read_us" in costs:
        text.append(f"Reading one takes {ms('read_us')}{vary}"
                    + (f", with {costs['read_slots']} at once" if "read_slots" in costs else ""))
    if "straggler_every" in costs:
        text.append(f"1 in {costs['straggler_every']} takes {ms('straggler_us')} longer")
    if "read_bps" in costs:
        text.append(f"All reads share {size_words(costs['read_bps'] / 1024)}/s")
    if costs.get("change"):
        text.append(f"After {number(costs['change'][0] / 1e6)} s it reads "
                    f"{costs['change'][1]} at once")
    if "contention_pct" in costs and ("read_slots" in costs or costs.get("change")):
        text.append(f"When as many again wait, each takes {costs['contention_pct']}% longer")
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
    """The situation for a case, by its name in `tuner_cases`. As in the
    simulator's reports, `/2` after it stands for the second copy of a case
    with several. Names with commas between them run one after another. The
    last copy counts."""
    copies, titles = [], []
    for part in name.split(","):
        case, numbered, copy = part.partition("/")
        if case.startswith("random-") and case.removeprefix("random-").isdecimal():
            cases = tuner_cases.suite("random", 1, int(case.removeprefix("random-")))
        else:
            cases = tuner_cases.suite("matrix", 0, 0) | tuner_cases.suite("holdout", 0, 0)
        found = cases.get(case, [])
        if numbered:
            found = found[:int(copy)] if copy.isdecimal() and int(copy) <= len(found) else []
        if not found:
            raise ToolError(f"the simulator has no case {part}")
        copies += found
        titles.append(case.replace("-", " ") + (f", copy {copy}" if copy else ""))
    strange = sorted({cost for spec in copies for cost in given(spec)} & MODEL_ONLY)
    if strange:
        raise ToolError(f"{PREFIX}{name} needs {listed(strange)}, which only the simulator has")
    title = ", then ".join(titles)
    return Simulated(PREFIX + name, f"{title[0].upper()}{title[1:]} (simulator's)", copies)


def known():
    return [find(name) for name in KNOWN]


def scout(builds, count, first=1, rounds=3):
    """What the new build changes in random cases, by name, as `judge.compare`
    has it. Raises ToolError when that would say nothing."""
    for build in builds:
        if build.commit is None:
            raise ToolError(f"it is part of syq's sources, and {build.name} is a program")
        if machine.git("diff", "--name-only", build.commit, "--", *MODEL):
            raise ToolError(f"the one that comes with {build.name} is not this checkout's")
    base, new = (simulate(build, count, first, rounds) for build in builds)
    if base == new:
        raise ToolError("it sees no difference at all between these builds")

    def results(times):
        return [{"elapsed_s": times[seed]} for seed in sorted(times)]
    return {PREFIX + name: judge.compare(results(base[name]), results(new[name])) for name in base}


SIMULATOR_INPUTS = (
    "crates/syq-tune", "Cargo.toml", "Cargo.lock", ".cargo/config.toml",
    "rust-toolchain.toml", "scripts/tooling.py", "scripts/tuner_report.py", *MODEL,
)


def simulate(build, count, first, rounds):
    """Automatic seconds by case and round, kept for the next time."""
    key = machine.tree_digest(build.commit, SIMULATOR_INPUTS)
    kept = machine.WORK / "simulated" / f"{key}-{count}-{first}-{rounds}.json"
    if kept.exists():
        return json.loads(kept.read_text(encoding="utf-8"))
    with machine.checkout(build.commit, "simulator") as tree, \
            tempfile.TemporaryDirectory(dir=machine.WORK) as scratch:
        if kept.exists():
            return json.loads(kept.read_text(encoding="utf-8"))
        machine.say(f"Simulating {count} situations with {build.name}")
        with open(Path(scratch) / "said", "w+", encoding="utf-8") as said:
            process = subprocess.Popen(
                ["nice", sys.executable, str(tree / MODEL[0]), "simulate", str(Path(scratch) / "out"),
                 "--suite", "random", "--samples", str(count), "--seed", str(first),
                 "--rounds", str(rounds), "--workers", "0"],
                env=os.environ | {"CARGO_TARGET_DIR": str(machine.WORK / "cargo-simulator"),
                                  "PYTHONDONTWRITEBYTECODE": "1"},
                stdout=said, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                process.wait()
            finally:
                if process.poll() is None:
                    # It runs tests in process groups of their own, which only
                    # it can stop.
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(10)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
            if process.returncode:
                said.seek(0)
                raise ToolError(f"it failed for {build.name}:\n{said.read()[-2000:]}")
        times = collections.defaultdict(dict)
        with open(Path(scratch) / "out/runs.ndjson", encoding="utf-8") as rows:
            for row in map(json.loads, rows):
                if row["workers"] == 0:
                    times[row["case"]][str(row["seed"])] = row["metrics"]["elapsed_us"] / 1e6
        machine.keep(times, kept)
    return times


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
