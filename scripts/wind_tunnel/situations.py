"""What a copy can meet: its files, the storage, the machine, and what changes.

A situation sets a few dials and leaves the rest calm. That keeps every
situation short enough to say in a sentence, and gives the search a direction
in which to simplify what it finds.
"""
import math
from typing import NamedTuple

LARGE_MB = 64
# What one copy may cost the host in real work: files and bytes to handle, and
# virtual seconds during which syq's idle threads keep waking up.
MOST_REQUESTS = 30_000
MOST_MB = 300
MOST_SECONDS = 60
# A copy is stopped after this many virtual seconds: long enough for two
# workers where 32 take a minute.
LIMIT_S = 3000

CALM = {
    "files": 2000,
    "file_kb": 4,
    "large_files": 0,       # files of 64 MB among them
    "per_directory": 64,
    "new": False,           # a new destination, not an update of every file
    "slow": "source",       # or "destination", or "both"
    "place": "mount",       # what the slow side is: see PLACES
    "request_ms": 10,       # what each request takes on its own, or the round trip
    "link_mb_s": None,
    # Only storage this tool serves itself can do these.
    "jitter": 0.1,          # how much requests vary
    "stragglers": 0,        # the share of files that take 20 times as long
    "at_once": None,        # requests served at the same time
    "requests_per_s": None,
    "crowd": None,          # [requests, share of speed each doubling past them costs]
    "change": None,         # {"at_s", "by", "for_s", "of"}: see `change_words`
    "cpus": 16,
    "memory_gb": 64,
    "earlier": None,        # {"copies": how many came before, and `EARLIER` dials that differed}
}


# `mount` and `disk` are storage this tool serves with the timing it is given.
# syq sees a network mount or a local disk. The others are a second machine at
# the far end of an emulated link: a real NFS mount, or a server that syq
# reaches over SSH and sends file data to over SSH (`ssh`) or TCP (`tcp`).
# `memory` is this machine's own, where only computing takes time, so virtual
# time has nothing to say about it.
PLACES = {
    "mount": ("a network mount", "one network mount to another"),
    "disk": ("a local disk", "one local disk to another"),
    "nfs": ("an NFS mount", "one NFS directory to another"),
    "ssh": ("a server over SSH", None),
    "tcp": ("a server over TCP", None),
    "memory": ("memory", None),
}
FAR = ("nfs", "ssh", "tcp")
SERVED_ONLY = ("jitter", "stragglers", "at_once", "requests_per_s", "crowd")
LIMITS = ("at_once", "requests_per_s", "link_mb_s", "crowd")
COUNTS = ("files", "large_files", "per_directory", "at_once", "cpus")
EARLIER = ("files", "file_kb", "request_ms", *LIMITS)
# Draws of a situation whose storage changes midway, for each of any other.
# How a copy fares there can hinge on tenths of a second.
TIMINGS = 3


class Situation(NamedTuple):
    name: str
    title: str
    dials: dict

    def sentence(self):
        return words(self.dials)

    def cases(self, draw, workers):
        return cases(self.dials, draw, workers)

    def moments(self, draw):
        """When the storage changes in one draw, in seconds."""
        return moved(moments(self.dials.get("change")), draw)

    def possible(self, real):
        """Whether it can be judged in real time, or in virtual time. A far
        machine needs a network and mounts that only the virtual one can have."""
        place = self.dials.get("place", CALM["place"])
        return place not in FAR if real else place != "memory"

    def over_tcp(self):
        return self.dials.get("place") == "tcp"

    def writes_slowly(self):
        return self.dials.get("slow", CALM["slow"]) != "source"


def moments(change):
    if not change:
        return []
    return [change["at_s"]] + ([change["at_s"] + change["for_s"]] if change.get("for_s") else [])


def moved(times, draw):
    """The moments of a storage's changes as one draw meets them: all of them
    up to half a second earlier or later than said. Starting up takes a real
    copy a few tenths longer than a virtual one, and no two copies as long.
    The first draw keeps to the letter, and more spread evenly."""
    first = next((at for at in times if at > 0), None)
    if draw == 1 or first is None:
        return times
    by = (2 * (draw * 0.6180339887 % 1) - 1) * min(0.5, first / 2)
    return [round(at + by, 4) if at > 0 else at for at in times]


def full(dials):
    """Every dial. Refuses a setting that would be described but not run."""
    unknown = set(dials) - set(CALM)
    if unknown:
        raise ValueError(f"no such dial: {', '.join(sorted(unknown))}")
    s = CALM | dials
    if s["place"] not in PLACES or s["slow"] not in ("source", "destination", "both"):
        raise ValueError(f"no such place: {s['place']}, slow {s['slow']}")
    for dial in COUNTS:
        if s[dial] is not None and s[dial] != int(s[dial]):
            raise ValueError(f"{dial} has to be a whole number")
        s[dial] = None if s[dial] is None else int(s[dial])
    if not s["files"] and not s["large_files"]:
        raise ValueError("there is nothing to copy")
    if s["place"] not in ("mount", "disk"):
        ignored = SERVED_ONLY + (("request_ms", "link_mb_s", "change", "slow")
                                 if s["place"] == "memory" else ())
        idle = [dial for dial in ignored if s[dial] != CALM[dial]]
        if idle:
            raise ValueError(f"{s['place']} has no {' or '.join(idle)}")
        if s["place"] != "nfs" and s["slow"] == "both":
            raise ValueError(f"{s['place']} can be slow on one side only")
    if s["change"] and (not {"at_s", "by"} <= set(s["change"]) <= {"at_s", "by", "for_s", "of"}
                        or s["change"].get("of", "all") not in ("all", "capacity")):
        raise ValueError("a change says at_s and by, perhaps for_s, and of: all or capacity")
    if s["change"] and s["change"]["by"] == 0:
        if not s["change"].get("for_s"):
            raise ValueError("a pause has to end")
        # It stops everything, not only what requests share.
        s["change"] = s["change"] | {"of": "all"}
    if s["change"] and not does_something(s):
        raise ValueError("the change would not change anything")
    if s["change"] and s["change"].get("of") == "capacity" and crowds_without_rate(s):
        raise ValueError("a change of capacity needs requests_per_s where storage crowds")
    if s["earlier"] and (not isinstance(s["earlier"].get("copies"), int)
                         or set(before(s)) - set(EARLIER) or before(s).get("crowd")):
        raise ValueError(f"earlier says how many copies there were, and may change "
                         f"{listed(EARLIER)} except to add a crowd")
    return s


def does_something(s):
    """Whether the change makes any difference to requests."""
    change = s["change"]
    if change.get("of", "all") == "all" or change["by"] == 1:
        return change["by"] != 1
    return (any(s[dial] for dial in LIMITS if dial != "at_once")
            or bool(s["at_once"]) and at_once(s, change["by"]) != s["at_once"])


def crowds_without_rate(s):
    """Whether storage slows down when crowded and no rate is set. What it can
    serve then follows from its request time, and cannot change alone."""
    return bool(s.get("crowd")) and not s.get("requests_per_s")


def at_once(s, by):
    """Requests served at the same time, at `by` times the usual capacity."""
    return max(1, round(s["at_once"] * by))


def before(s):
    """The dials that differed for earlier copies."""
    return {dial: value for dial, value in s["earlier"].items() if dial != "copies"}


def earlier_words(s):
    dials, then, copies = before(s), s | before(s), s["earlier"]["copies"]
    copies = f"{copies} {'copy' if copies == 1 else 'copies'}"
    if "files" in dials or "file_kb" in dials:
        copies += f" of {number(then['files'])} files of {size_words(then['file_kb'])}"
    if not dials:
        return f"{copies} just like it ran before"
    text = f"{copies} ran before"
    if any(dial in dials and not dials[dial] for dial in LIMITS):
        text += " it had these limits"
    storage = [f"{number(dials[dial])} {unit}" for dial, unit in
               (("request_ms", "ms a request"), ("at_once", "at once"),
                ("requests_per_s", "requests a second"), ("link_mb_s", "MB/s")) if dials.get(dial)]
    return text + (f", at {listed(storage)}" if storage else "")


def number(value):
    """A count or a size without noise: 1,500 or 0.25."""
    if value >= 100:
        return f"{value:,.0f}"
    return f"{value:.3g}"


def factor_words(factor):
    """How many times more, or less."""
    return f"{number(tidy(max(factor, 1 / factor)))} times"


def size_words(kilobytes):
    if kilobytes >= 1024:
        return f"{number(kilobytes / 1024)} MB"
    return f"{number(kilobytes)} KB"


def listed(parts):
    """`a`, `a and b`, or `a, b and c`."""
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def limit_words(s, by=1):
    """The limits that requests share, at `by` times their usual capacity."""
    facts = []
    if s["at_once"]:
        facts.append(f"serves {number(at_once(s, by))} at once")
    if s["requests_per_s"]:
        facts.append(f"allows {number(s['requests_per_s'] * by)} a second")
    if s["link_mb_s"]:
        facts.append(f"sends {number(s['link_mb_s'] * by)} MB/s")
    return facts


def change_words(s):
    """`by` scales speed: 0 pauses, 0.2 is five times slower. `of` is `all`,
    or `capacity` for only what requests share. Without `for_s` it lasts."""
    change, by = s["change"], s["change"]["by"]
    if by == 0:
        effect = "it stops responding"
    elif change.get("of", "all") == "all":
        effect = f"it is {factor_words(by)} {'slower' if by < 1 else 'faster'}"
    else:
        effect = f"it {listed(limit_words(s, by))}"
    lasting = f" for {number(change['for_s'])} s" if change.get("for_s") else ""
    if not change["at_s"]:
        return f"at first {effect}{lasting}"
    return f"after {number(change['at_s'])} s {effect}{lasting}"


def words(dials):
    """One sentence that says everything about a situation."""
    s = full(dials)
    files = []
    if s["files"]:
        files.append(f"{number(s['files'])} files of {size_words(s['file_kb'])}")
    if s["large_files"]:
        files.append(f"{s['large_files']} files of {LARGE_MB} MB")
    one, two = PLACES[s["place"]]
    place = {"source": f"from {one}", "destination": f"to {one}", "both": f"from {two}"}[s["slow"]]
    text = f"{'Copy' if s['new'] else 'Update'} {' and '.join(files)} {place}"
    away = "is {} ms away" if s["place"] in FAR else "takes {} ms a request"
    facts = [away.format(number(s["request_ms"])), *limit_words(s)]
    if s["crowd"]:
        most, loss = number(s["crowd"][0]), f"{s['crowd'][1]:.0%}"
        if s["requests_per_s"]:
            facts.append(f"loses {loss} of that with every doubling past {most} requests at once")
        else:
            facts.append(f"is fastest with {most} at once, losing {loss} of its speed with every "
                         "doubling")
    if s["place"] == "memory":
        text += " to memory"
    elif s["slow"] == "both":
        text += f". {'The server' if s['place'] in FAR else 'Each'} {listed(facts)}"
    else:
        text += f". It {listed(facts)}"
    more = []
    if s["stragglers"]:
        more.append(f"{s['stragglers']:.1%} of the files take 20 times as long")
    if s["jitter"] != CALM["jitter"]:
        more.append(f"request times vary by about {s['jitter']:.0%}")
    if s["change"]:
        more.append(change_words(s))
    if s["per_directory"] != CALM["per_directory"]:
        more.append(f"{number(s['per_directory'])} files are in each directory")
    machine = []
    if s["cpus"] != CALM["cpus"]:
        machine.append(f"{s['cpus']} CPU{'s' if s['cpus'] > 1 else ''}")
    if s["memory_gb"] != CALM["memory_gb"]:
        machine.append(f"{number(s['memory_gb'])} GB of free memory")
    if machine:
        more.append(f"the machine has {' and '.join(machine)}")
    if s["earlier"]:
        more.append(earlier_words(s))
    return ". ".join([text] + [part[0].upper() + part[1:] for part in more]) + "."


def link(s, seed):
    """The guest's description of the way to the far machine."""
    if s["place"] not in FAR:
        return None
    # Nothing on a link is random, so let it differ a little between draws.
    way = {"round_trip_ms": s["request_ms"] * (1 + 0.03 * (seed % 3 - 1)),
           "megabytes_per_second": s["link_mb_s"] or 1000}
    if s["change"]:
        change, by = s["change"], s["change"]["by"]
        during = {"at_s": change["at_s"], "cut": by == 0}
        if by:
            during["megabytes_per_second"] = way["megabytes_per_second"] * by
            if change.get("of", "all") == "all":
                during["round_trip_ms"] = way["round_trip_ms"] / by
        way["schedule"] = [during]
        if change.get("for_s"):
            way["schedule"].append({"at_s": change["at_s"] + change["for_s"]})
    return way


def volume(s, seed, disk):
    """The guest's description of a slow place."""
    if s["place"] == "memory":
        return None
    if s["place"] in FAR:
        return {"far": "nfs" if s["place"] == "nfs" else "ssh"}
    rate = s["requests_per_s"]
    if s["crowd"] and not rate:
        # Full speed at exactly the number of requests that begin to crowd.
        rate = s["crowd"][0] / (s["request_ms"] / 1000)
    place = {"latency_ms": s["request_ms"], "jitter": s["jitter"], "seed": seed,
             "slow_share": s["stragglers"], "slow_factor": 20, "channels": s["at_once"],
             "requests_per_second": rate, "megabytes_per_second": s["link_mb_s"],
             "disk": disk if s["place"] == "disk" else None}
    if s["crowd"]:
        place |= {"crowd_from": s["crowd"][0], "crowd_loss": s["crowd"][1]}
    if s["change"]:
        change, by = s["change"], s["change"]["by"]
        capacity = change.get("of", "all") == "capacity"
        during = {"at_s": change["at_s"], "speed": 1 if capacity else by, "shared_speed": by}
        if capacity and s["at_once"]:
            during["channels"] = at_once(s, by)
        place["schedule"] = [during]
        if change.get("for_s"):
            place["schedule"].append({"at_s": change["at_s"] + change["for_s"]})
    return {key: value for key, value in place.items() if value is not None}


def cases(dials, seed, workers):
    """What the guest runs in one draw: any earlier copies, then the one to
    measure. `workers` is a fixed count, or None to let syq choose."""
    s = full(dials)
    if s["change"]:
        at, *end = moved(moments(s["change"]), seed)
        s["change"] = s["change"] | {"at_s": at} | ({"for_s": end[0] - at} if end else {})
    steps = [s]
    if s["earlier"] and workers is None:
        steps = [s | before(s)] * s["earlier"]["copies"] + [s]
    out = []
    for version, step in enumerate(steps, 1):
        server = ["far"] if s["place"] in ("ssh", "tcp") else []
        up = s["slow"] == "destination"
        arguments = ["cp", *(["--from", *server] if server and not up else []),
                     "--srcs-in", "{source}", *(["--to", *server] if server and up else []),
                     "--into", "{destination}"]
        if server:
            arguments += ["--syq-path", "{program}"]
            # Without these, syq picks UDP by itself on a link like these.
            arguments += ["--no-tcp"] if s["place"] == "ssh" else ["--no-udp"]
        if workers is not None:
            arguments += ["--performance-tuning", f"workers={workers}"]
        groups = [[step["files"], round(step["file_kb"] * 1024)],
                  [step["large_files"], LARGE_MB << 20]]
        out.append({
            "arguments": arguments, "version": version,
            "files": {"groups": [group for group in groups if group[0]],
                      "per_directory": step["per_directory"], "seed": seed},
            "update": not step["new"],
            "source": volume(step, 2 * seed, 1) if step["slow"] != "destination" else None,
            "destination": volume(step, 2 * seed + 1, 2) if step["slow"] != "source" else None,
            "link": link(step, seed),
            "cpus": step["cpus"], "memory_gb": step["memory_gb"],
            "limit_s": LIMIT_S,
        })
    return out


def _known():
    far = {"files": 4000, "request_ms": 20}
    pause = {"at_s": 2, "by": 0, "for_s": 1}
    return [
        # Storage that behaves the same throughout.
        ("far", "Far mount", far),
        ("far-long", "Far mount, long copy", {"files": 8000, "request_ms": 100}),
        ("far-511", "Far mount, 511 files", {"files": 511, "request_ms": 20}),
        ("far-512", "Far mount, 512 files", {"files": 512, "request_ms": 20}),
        ("far-to", "To a far mount", {"files": 1500, "request_ms": 20, "slow": "destination"}),
        ("far-to-new", "To a far mount, new destination",
         {"files": 1500, "request_ms": 20, "slow": "destination", "new": True}),
        ("small-server", "Server with 8 threads", {"files": 4000, "request_ms": 5, "at_once": 8}),
        ("throttled", "Request limit", {"files": 4000, "requests_per_s": 800}),
        ("crowded", "Slows down when crowded", {"files": 4000, "crowd": [8, 0.35]}),
        ("crowded-short", "Slows down sharply when crowded",
         {"files": 2000, "request_ms": 15, "crowd": [16, 0.6]}),
        # Long enough to settle, so that trying other counts again has a price.
        ("crowded-long", "Slows down when crowded, long copy",
         {"files": 9000, "request_ms": 40, "crowd": [16, 0.5]}),
        ("one-disk", "Single spinning disk", {"files": 2000, "request_ms": 8, "at_once": 1,
                                              "place": "disk"}),
        ("disk-writes", "Slow local disk, writing", {"files": 2000, "request_ms": 4,
                                                     "at_once": 32, "slow": "destination",
                                                     "place": "disk"}),
        ("stragglers", "A few very slow files", far | {"stragglers": 0.01}),
        ("jittery", "Unsteady network", far | {"jitter": 0.7}),
        ("medium", "Medium files", {"files": 300, "file_kb": 1024, "request_ms": 20,
                                    "link_mb_s": 100}),
        ("mixed", "Small and large files", {"files": 3000, "large_files": 3, "request_ms": 10,
                                            "link_mb_s": 200}),
        # First copies. syq handles them differently from updates.
        ("far-new", "Far mount, new destination", far | {"new": True}),
        ("far-few-new", "Far mount, 500 files, new destination",
         {"files": 500, "request_ms": 20, "new": True}),
        ("far-long-new", "Far mount, long copy, new destination",
         {"files": 8000, "request_ms": 100, "new": True}),
        ("crowded-new", "Slows down when crowded, new destination",
         {"files": 4000, "crowd": [8, 0.35], "new": True}),
        ("crowded-short-new", "Slows down sharply when crowded, new destination",
         {"files": 2000, "request_ms": 15, "crowd": [16, 0.6], "new": True}),
        # Too few files to find out that the first few workers were enough.
        ("crowded-few-new", "Easily crowded, 500 files, new destination",
         {"files": 500, "crowd": [4, 0.5], "new": True}),
        # Storage that changes during the copy.
        ("pause", "Short pause", far | {"change": pause}),
        ("long-pause", "Long pause", far | {"change": pause | {"for_s": 5}}),
        ("late-pause", "Pause during the first trial",
         {"files": 8000, "request_ms": 43, "change": pause | {"at_s": 2.4}}),
        ("opens-up", "Capacity grows during the copy",
         {"files": 8000, "request_ms": 42, "at_once": 32,
          "change": {"at_s": 4.5, "by": 4, "of": "capacity"}}),
        ("speeds-up", "Capacity comes back",
         {"files": 5000, "requests_per_s": 2000,
          "change": {"at_s": 0, "by": 0.15, "for_s": 5, "of": "capacity"}}),
        ("slows-down", "Capacity goes away",
         {"files": 5000, "requests_per_s": 3000,
          "change": {"at_s": 3, "by": 0.15, "of": "capacity"}}),
        ("slow-start", "Slow to wake up", far | {"change": {"at_s": 0, "by": 0.1, "for_s": 3}}),
        # Real protocols over an emulated link.
        ("nfs-office", "Office NFS", {"place": "nfs", "files": 4000, "request_ms": 0.5,
                                      "link_mb_s": 110}),
        ("nfs-far", "Distant NFS", {"place": "nfs", "files": 4000, "request_ms": 20,
                                    "link_mb_s": 100}),
        ("nfs-far-to", "To distant NFS", {"place": "nfs", "files": 1500, "request_ms": 20,
                                          "link_mb_s": 100, "slow": "destination"}),
        ("ssh-up", "Upload over SSH", {"place": "ssh", "files": 4000, "file_kb": 16,
                                       "request_ms": 50, "link_mb_s": 10, "slow": "destination",
                                       "new": True}),
        ("ssh-down", "Download over SSH", {"place": "ssh", "files": 4000, "file_kb": 16,
                                           "request_ms": 50, "link_mb_s": 10, "new": True}),
        ("tcp-up", "Large upload over TCP", {"place": "tcp", "files": 0, "large_files": 3,
                                             "request_ms": 80, "link_mb_s": 40,
                                             "slow": "destination", "new": True}),
        # Small machines and remembered counts.
        ("two-cpus", "Two CPUs", far | {"cpus": 2}),
        ("laptop", "Little free memory", far | {"memory_gb": 4}),
        # The tuner remembers a count only once a copy has lasted long enough to
        # compare two, and only for local disks. An NFS client gives nothing
        # that would tell one server from another.
        ("again", "Same copy again", {"files": 8000, "request_ms": 40, "place": "disk",
                                      "earlier": {"copies": 1}}),
        ("stale", "Remembered from better days",
         {"files": 4000, "crowd": [8, 0.35], "place": "disk",
          "earlier": {"copies": 1, "files": 8000, "request_ms": 40, "crowd": None}}),
        # Copies that only computing holds back, for `real`.
        ("fast-small", "Fast storage, small files", {"place": "memory", "files": 20_000}),
        ("fast-large", "Fast storage, large files",
         {"place": "memory", "files": 0, "large_files": 16}),
    ]


KNOWN = [Situation(*entry) for entry in _known()]


def _between(rng, low, high):
    """Spread evenly over orders of magnitude, to two digits."""
    return tidy(math.exp(rng.uniform(math.log(low), math.log(high))))


def _near(rng, value, low, high):
    return tidy(min(high, max(low, value * math.exp(rng.gauss(0, 0.5)))))


def tidy(value, digits=2):
    if value == 0:
        return 0
    scale = digits - 1 - math.floor(math.log10(abs(value)))
    value = round(value, scale)
    return int(value) if value == int(value) else value


# The range of each dial that takes a number, for the search.
RANGES = {"files": (200, 10_000), "file_kb": (1, 2048), "request_ms": (0.3, 300),
          "jitter": (0.05, 0.8), "stragglers": (0.002, 0.03), "at_once": (1, 256),
          "requests_per_s": (30, 10_000), "link_mb_s": (2, 2000)}


# And of the parts of a change.
CHANGES = {"at_s": (0.3, 20), "for_s": (0.3, 15), "by": (1 / 15, 15)}


def _change(rng):
    kind = rng.choice(["pause", "slower", "faster", "busy"])
    change = {"at_s": _between(rng, *CHANGES["at_s"])}
    if kind == "pause":
        return change | {"by": 0, "for_s": _between(rng, *CHANGES["for_s"])}
    change["by"] = tidy(_between(rng, 2, 15) ** (1 if kind == "faster" else -1))
    change["of"] = rng.choice(["all", "capacity"])
    if kind == "busy":
        change["for_s"] = _between(rng, *CHANGES["for_s"])
    return change


def draw(rng):
    """A random situation, long enough for tuning to matter."""
    while True:
        dials = _draw(rng)
        if rough_seconds(dials) > 1:
            return dials


def _draw(rng):
    """Most dials stay calm."""
    dials = {dial: _between(rng, *RANGES[dial]) for dial in ("files", "request_ms")}
    if rng.random() < 0.4:
        dials["file_kb"] = _between(rng, *RANGES["file_kb"])
    options = {
        "large_files": lambda: rng.choice([1, 2, 4]),
        "per_directory": lambda: rng.choice([4, 1000]),
        "new": lambda: True,
        "slow": lambda: rng.choice(["destination", "both"]),
        "place": lambda: rng.choice(["disk", "nfs", "ssh", "tcp"]),
        "jitter": lambda: _between(rng, *RANGES["jitter"]),
        "stragglers": lambda: _between(rng, *RANGES["stragglers"]),
        "crowd": lambda: [_between(rng, 2, 128), tidy(rng.uniform(0.1, 0.6))],
        "cpus": lambda: rng.choice([1, 2, 4]),
        "memory_gb": lambda: rng.choice([2, 4, 8, 16]),
    }
    for dial, option in options.items():
        if rng.random() < {"new": 0.5, "place": 0.35}.get(dial, 0.15):
            dials[dial] = option()
    if dials.get("place") == "disk" and rng.random() < 0.5:
        # Counts are remembered for local disks only.
        dials["earlier"] = {"copies": rng.choice([1, 2])} | {
            dial: _between(rng, *RANGES[dial]) for dial in ("files", "request_ms")
            if rng.random() < 0.5}
    limit = rng.choice(["at_once", "requests_per_s", "link_mb_s", None])
    if limit:
        dials[limit] = _between(rng, *RANGES[limit])
    if rng.random() < 0.45:
        dials["change"] = _change(rng)
    return repair(dials)


def nudge(dials, rng):
    """A situation near this one."""
    changed = dict(dials)
    for dial in rng.sample(sorted(changed), min(len(changed), rng.choice([1, 1, 2, 3]))):
        value = changed[dial]
        if dial in RANGES and value:
            changed[dial] = _near(rng, value, *RANGES[dial])
        elif dial == "change":
            changed[dial] = value | {part: _near(rng, value[part], *bounds)
                                     for part, bounds in CHANGES.items() if value.get(part)}
        elif dial == "crowd":
            changed[dial] = [tidy(max(2, value[0] * math.exp(rng.gauss(0, 0.5)))),
                             tidy(min(0.7, max(0.05, value[1] + rng.gauss(0, 0.1))))]
    if rng.random() < 0.35:
        # Borrow a dial from an unrelated situation.
        other = draw(rng)
        dial = rng.choice(sorted(other))
        changed[dial] = other[dial]
    return repair(changed)


def requests_per_file(dials):
    """Opening, reading and checking a file. Creating one takes more."""
    return {"source": 3, "destination": 10, "both": 13}[dials.get("slow", "source")]


def rough_seconds(dials, workers=32):
    """About how long a copy takes with a middling number of workers."""
    s = full(dials)
    megabytes = s["files"] * s["file_kb"] / 1024 + s["large_files"] * LARGE_MB
    requests = s["files"] * requests_per_file(s) + megabytes
    each = s["request_ms"] / 1000
    rate = s["requests_per_s"] or (s["crowd"][0] / each if s["crowd"] else math.inf)
    if s["crowd"] and workers > s["crowd"][0]:
        rate *= (1 - s["crowd"][1]) ** math.log2(workers / s["crowd"][0])
    slower = 1
    if s["change"] and not s["change"].get("for_s") and s["change"]["by"] < 1:
        slower = 1 / s["change"]["by"]
    return slower * max(requests * each / min(workers, s["at_once"] or workers),
                        requests / rate, megabytes / (s["link_mb_s"] or math.inf))


def repair(dials):
    """Drop dials that say nothing and keep the copy affordable."""
    s = {dial: value for dial, value in dials.items()
         if value != CALM[dial] or dial in ("files", "request_ms")}
    if s.get("place") != "disk":
        s.pop("earlier", None)
    if s.get("place") in FAR:
        s = {dial: value for dial, value in s.items() if dial not in SERVED_ONLY}
        s.setdefault("link_mb_s", 100)
        if s["place"] != "nfs" and s.get("slow") == "both":
            s["slow"] = "destination"
    s["files"] = min(int(s.get("files", CALM["files"])), MOST_REQUESTS // requests_per_file(s))
    each = s.get("file_kb", CALM["file_kb"]) / 1024
    room = MOST_MB - LARGE_MB * s.get("large_files", 0)
    if s["files"] * each > room:
        s["files"] = int(tidy(max(1, room / each)))
    if s.get("at_once"):
        s["at_once"] = max(1, round(s["at_once"]))
    if s.get("change") and (crowds_without_rate(s)
                            or not any(s.get(dial) for dial in LIMITS)):
        s["change"] = s["change"] | {"of": "all"}
    if s.get("change") and s["change"]["by"] == 0:
        # A pause has to end, and stops everything alike.
        s["change"] = {"at_s": s["change"]["at_s"], "by": 0, "for_s": s["change"].get("for_s", 1)}
    if s.get("change") and not does_something(CALM | s):
        del s["change"]
    for _ in range(10):
        # A little more than enough, so that rounding cannot undo it.
        long = 1.2 * rough_seconds(s) / MOST_SECONDS
        if long <= 1.2:
            break
        if s["files"] > 400:
            s["files"] = max(400, int(tidy(s["files"] / long)))
        else:
            # Too few files say little about tuning; make the place faster.
            for dial, faster in (("request_ms", 1 / long), ("requests_per_s", long),
                                 ("link_mb_s", long)):
                if s.get(dial):
                    s[dial] = tidy(s[dial] * faster)
    if s.get("earlier"):
        # So do the copies before it have to be, which differ in what is said.
        then = repair({dial: value for dial, value in (s | before(s)).items() if dial != "earlier"})
        now, then = CALM | s, CALM | then
        s["earlier"] = {"copies": s["earlier"]["copies"]} | {
            dial: then[dial] for dial in EARLIER if then[dial] != now[dial]}
    return s


def simpler(dials):
    """Each way to bring one dial closer to calm, simplest first."""
    options = []
    for dial, value in dials.items():
        calm = CALM[dial]
        if value == calm:
            continue
        options.append((dial, {**dials, dial: calm}))
        if dial in RANGES and value and calm:
            middle = tidy(math.sqrt(value * calm))
            if middle not in (value, calm):
                options.append((dial, {**dials, dial: middle}))
        elif dial == "change":
            for part, plain in (("at_s", 2), ("for_s", 1), ("by", 0)):
                if value.get(part) not in (None, plain):
                    options.append((dial, {**dials, dial: value | {part: plain}}))
    repaired = [(dial, repair(option)) for dial, option in options]
    return [(dial, option) for dial, option in repaired if option != dials]
