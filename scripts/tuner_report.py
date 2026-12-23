"""Paired tuner measurements. Never select the best individual timing in a round."""
import json
from statistics import median

from tooling import ToolError


def require(condition, message):
    if not condition:
        raise ToolError(message)


def distribution(values):
    ordered = sorted(values)
    # Nearest-rank p90 deliberately reports the worst for fewer than 10 runs.
    return dict(median=median(ordered), p90=ordered[(len(ordered) * 9 - 1) // 10],
                low=ordered[0], high=ordered[-1])


def paired(x, y, seeds, metric="elapsed_us"):
    ratios = [a[metric] / b[metric] for a, b in zip(x, y, strict=True)]
    return dict(**distribution(ratios), worst_seed=seeds[ratios.index(max(ratios))],
                slower_10=sum(r > 1.10 for r in ratios), faster_10=sum(r < 0.90 for r in ratios),
                ratios=ratios)


def profile(rows, files):
    def measure(f):
        return distribution([f(row) for row in rows])

    def field(name):
        return measure(lambda row: row[name])

    result = {k: field(k) for k in ("elapsed_us", "first_us", "p25_us", "p75_us", "last_us")}
    if all(r["p75_us"] > r["p25_us"] for r in rows):
        result["middle_files_per_s"] = measure(
            lambda r: (files * 3 // 4 - files // 4) * 1e6 / (r["p75_us"] - r["p25_us"]))
    if "processes" in rows[0]:
        result["observed_workers"] = field("observed_workers")
        result["processes"] = {}
        for role in sorted(rows[0]["processes"]):
            samples = [r["processes"][role] for r in rows]
            result["processes"][role] = {
                k: distribution([sample[k] for sample in samples]) for k in
                ("user_ns", "system_ns", "peak_bytes")}
        result["cpu_ns"] = measure(lambda r: sum(p["user_ns"] + p["system_ns"]
                                                for p in r["processes"].values()))
        result["timings_ms"] = {
            k: measure(lambda r: r["timings_ms"][k]) for k in ("setup_ms", "planning_ms", "transfer_ms")}
    else:
        for k in ("connections", "peak_open", "peak_read_queue", "peak_write_queue",
                  "peak_unacknowledged", "active_worker_us", "open_worker_us", "busy_worker_us"):
            result[k] = field(k)
        result["recovery"] = []
        for batch in zip(*(row["recovery"] for row in rows), strict=True):
            event = {"at_us": batch[0]["at_us"]}
            require(all(r["at_us"] == event["at_us"] for r in batch), "misaligned recovery events")
            for k in ("first_us", "next_256_us", "next_2048_us"):
                observed = [r[k] for r in batch if r[k] is not None]
                event[k] = dict(observed=len(observed), delay=distribution(observed) if observed else None)
            result["recovery"].append(event)
    if "path" in rows[0]:
        result.update(start=measure(lambda r: r["path"][0][1]),
                      max_active=measure(lambda r: max(n for _, n in r["path"])),
                      history_hits=sum(r["learned"] is not None for r in rows))
    return result


def compare(arms, seeds, files):
    summaries = {n: profile(rows, files) for n, rows in arms.items()}
    times = {n: s["elapsed_us"]["median"] for n, s in summaries.items() if n}
    if not times:
        return dict(arms=summaries)
    best = min(times, key=lambda n: (times[n], n))
    close = min(n for n, t in times.items() if t <= 1.05 * times[best])
    result = dict(arms=summaries, best=best, within_5=close, ratio=paired(arms[0], arms[best], seeds),
                  first=paired(arms[0], arms[best], seeds, "first_us"))
    # Choosing the count on the same observations favours fixed. Also report
    # a two-fold check. Select once on odd runs and score the choice on even
    # runs, and vice versa. A single round has no independent check.
    if len(seeds) > 1:
        choices = [min(times, key=lambda n: (
            median(row["elapsed_us"] for row in arms[n][fold::2]), n)) for fold in (1, 0)]
        out_of_sample = [arms[choices[i % 2]][i] for i in range(len(seeds))]
        result["cross_fit"] = dict(choices=choices, **paired(arms[0], out_of_sample, seeds))
    return result


def recovery_change(candidate, baseline):
    """Paired delay difference in microseconds. A delay can be zero or absent."""
    events = []
    for batch in zip(*(row["recovery"] for row in candidate + baseline), strict=True):
        event = {"at_us": batch[0]["at_us"]}
        require(all(r["at_us"] == event["at_us"] for r in batch), "misaligned recovery events")
        for k in ("first_us", "next_256_us", "next_2048_us"):
            pairs = zip(batch[:len(candidate)], batch[len(candidate):], strict=True)
            delta = [a[k] - b[k] for a, b in pairs if a[k] is not None and b[k] is not None]
            event[k] = dict(paired=len(delta), delta=distribution(delta) if delta else None)
        events.append(event)
    return events


def read(directory, writing=False):
    require(writing or (directory / "complete").is_file(), f"incomplete evaluation in {directory}")
    meta = json.loads((directory / "manifest.json").read_text())
    require(meta["schema"] == 1 and meta["mode"] in ("simulate", "copy"),
            "unsupported evaluator format")
    data = {}
    versions = {}
    with (directory / "runs.ndjson").open() as stream:
        for line in stream:
            r = json.loads(line)
            key = (r["variant"], r["case"], r["copy"], r["workers"], r["seed"])
            require(key[0] in meta["sources"], f"unexpected variant {key[0]}")
            require(key not in data, f"duplicate row {key}")
            m = data[key] = r["metrics"]
            times = [m[name] for name in ("first_us", "p25_us", "p75_us", "last_us", "elapsed_us")]
            require(times == sorted(times) and all(type(t) is int and t > 0 for t in times),
                    f"invalid timings at {key}")
            if meta["mode"] == "copy":
                require(versions.setdefault(key[0], m["version"]) == m["version"],
                        f"mixed binary versions for {key[0]}")
                require(m["initial"] != m["verified"] and set(m["processes"]) == {"coordinator", "receiver"},
                        f"incomplete copy evidence at {key}")
            else:
                require(versions.setdefault(key[0], r["policy"]) == r["policy"],
                        f"mixed tuning policies for {key[0]}")
    return meta | {"versions": versions}, data


def aggregate(rows, key):
    # Weight workload/copy pairs equally, even if a real repeat is much longer.
    ratios = [(r[key]["median"], r["case"], r["copy"]) for r in rows]
    require(ratios, "empty evaluation")
    tail = sorted(((r[key]["high"], r["case"], r["copy"], r[key]["worst_seed"])
                   for r in rows), reverse=True)
    return dict(count=len(rows), **distribution([r for r, _, _ in ratios]),
                paired_worst=tail[:5], paired_above_1_1=sum(r[key]["slower_10"] for r in rows),
                above_1_3=sum(r > 1.30 for r, _, _ in ratios),
                above_2=sum(r > 2 for r, _, _ in ratios),
                above_1_1=sum(r > 1.10 for r, _, _ in ratios),
                below_0_9=sum(r < 0.90 for r, _, _ in ratios),
                worst=sorted(ratios, reverse=True)[:5])


def report(directory, baseline=None, display=True, writing=False):
    try:
        meta, data = read(directory, writing)
        variants = set(meta["sources"])
        prior = None
        if baseline:
            require(meta["mode"] == "simulate",
                    "compare real copies together using copy --baseline")
            prior, old = read(baseline)
            require(all(meta[k] == prior[k] for k in ("mode", "plan", "environment", "evaluator")),
                    "baseline has different inputs, environment or evaluator")
            require(variants == set(prior["sources"]) == {"candidate"},
                    "supply two single-variant evaluations")
            data.update({("baseline", *k[1:]): v for k, v in old.items()})
            variants.add("baseline")
        require(variants in ({"candidate"}, {"candidate", "baseline"}), "unexpected variants")
        config = meta["plan"]
        seeds = config["seeds"]
        results = []
        for name, copies in config["cases"].items():
            counts = config["workers"]
            for i, spec in enumerate(copies, 1):
                whole, tail = divmod(spec["files"], len(spec["sizes"]))
                expected = whole * sum(spec["sizes"]) + sum(spec["sizes"][:tail])
                arms = {v: {n: [data.pop((v, name, i, n, s)) for s in seeds]
                            for n in [0, *sorted(counts)]} for v in sorted(variants)}
                for n, seed in enumerate(seeds):
                    matched = [a[n] for group in arms.values() for a in group.values()]
                    require(all(m["bytes"] == expected for m in matched)
                            and len({(m.get("initial"), m.get("verified")) for m in matched}) == 1,
                            f"mismatched fixtures at {name} copy {i} seed {seed}")
                row = dict(case=name, copy=i, **compare(arms["candidate"], seeds, spec["files"]))
                if "baseline" in arms:
                    old = arms["baseline"]
                    row["baseline"] = compare(old, seeds, spec["files"])
                    row["change"] = paired(arms["candidate"][0], old[0], seeds)
                    row["first_change"] = paired(arms["candidate"][0], old[0], seeds, "first_us")
                    row["controls"] = {n: paired(arms["candidate"][n], old[n], seeds) for n in counts}
                    if meta["mode"] == "simulate":
                        row["recovery_change"] = recovery_change(arms["candidate"][0], old[0])
                results.append(row)
        require(not data, "unexpected measurements in results")
        require(results, "no measurements in results")
    except (ValueError, KeyError, TypeError, IndexError) as error:
        raise ToolError(f"invalid or missing measurement: {error}") from error
    has_fixed = bool(config["workers"])
    summary = dict(candidate=meta, baseline=prior, results=results)
    long = []
    if has_fixed:
        summary["fixed"] = aggregate(results, "ratio")
        # Classify duration using fixed counts so an unusually slow automatic
        # run cannot promote itself to the long-job cohort.
        long = [r for r in results if r["arms"][r["best"]]["elapsed_us"]["median"] >= 10_000_000]
        if long:
            summary["long_fixed"] = aggregate(long, "ratio")
    if "baseline" in variants:
        summary["change"] = aggregate(results, "change")
        summary["first_change"] = aggregate(results, "first_change")
        # A fixed-count change is a negative control for the policy comparison.
        tolerance = 0 if meta["mode"] == "simulate" else 0.1
        summary["control_shifts"] = [
            (r["case"], r["copy"], count, seed, ratio) for r in results
            for count, d in r["controls"].items() for seed, ratio in zip(seeds, d["ratios"], strict=True)
            if not 1 - tolerance <= ratio <= 1 + tolerance]
        if long:
            summary["long_change"] = aggregate(long, "change")
        # A bad round can disappear from the fixed median. Include that
        # round's controls next to the largest automatic slowdowns.
        examples = summary["slowdowns"] = []
        index = {(r["case"], r["copy"]): r for r in results}
        for ratio, name, i, seed in summary["change"]["paired_worst"]:
            if ratio <= 1.10:
                break
            controls = index[name, i]["controls"]
            n = seeds.index(seed)
            examples.append(dict(case=name, copy=i, seed=seed, change=ratio,
                                 fixed={count: d["ratios"][n] for count, d in controls.items()}))
    if len(seeds) > 1 and has_fixed:
        summary["cross_fit"] = aggregate(results, "cross_fit")
    if display:
        fixed_note = " Fixed count chosen by median, cheap within 5%." if has_fixed else ""
        print(f"{len(seeds)} rounds. Elapsed ratios > 1 favour the comparison.{fixed_note}")
        print("case/copy   auto_s first_s best cheap auto/fixed cross-fit candidate/base [min..max]")
        for r in results:
            auto = r["arms"][0]
            ratio = r.get("change")
            change = f"{ratio['median']:.2f} [{ratio['low']:.2f}..{ratio['high']:.2f}]" if ratio else "-"
            best = r.get("best", "-")
            cheap = r.get("within_5", "-")
            fixed_ratio = f"{r['ratio']['median']:.2f}" if "ratio" in r else "-"
            cross = f"{r['cross_fit']['median']:.2f}" if "cross_fit" in r else "-"
            print(f"{r['case']}/{r['copy']}  {auto['elapsed_us']['median']/1e6:.3f} "
                  f"{auto['first_us']['median']/1e6:.3f} {best} {cheap} "
                  f"{fixed_ratio} {cross} {change}")
            if "processes" in auto:
                profiles = {"auto": auto}
                if "best" in r:
                    profiles["fixed"] = r["arms"][r["best"]]
                if "baseline" in r:
                    profiles["base"] = r["baseline"]["arms"][0]
                for label, p in profiles.items():
                    peaks = ", ".join(f"{role} {s['peak_bytes']['median']/2**20:.1f}"
                                      for role, s in p["processes"].items())
                    print(f"  {label} CPU {p['cpu_ns']['median']/1e9:.3f}s, peak MiB {peaks}, "
                          f"workers observed {p['observed_workers']['median']}")
            for i, event in enumerate(auto.get("recovery", [])):
                for files in (256, 2048):
                    key = f"next_{files}_us"
                    progress = event[key]
                    delay = progress["delay"]
                    seconds = f"{delay['median']/1e6:.3f}s" if delay else "unobserved"
                    line = (f"  after {event['at_us']/1e6:.3f}s, next {files} in {seconds} "
                            f"({progress['observed']}/{len(seeds)} rounds)")
                    if "recovery_change" in r:
                        check = r["recovery_change"][i][key]
                        if delta := check["delta"]:
                            line += f", change {delta['median']/1e6:+.3f}s ({check['paired']} pairs)"
                    print(line)
        for key in ("fixed", "long_fixed", "cross_fit", "change", "long_change", "first_change"):
            if key in summary:
                s = summary[key]
                print(f"{key} median {s['median']:.2f}, p90 {s['p90']:.2f}, "
                      f"worst {s['high']:.2f} at {s['worst'][0][1]}/{s['worst'][0][2]}")
                ratio, name, i, seed = s["paired_worst"][0]
                print(f"  worst individual pair {ratio:.2f} at {name}/{i}, seed {seed}")
        if shifts := summary.get("control_shifts"):
            threshold = " by over 10%" if meta["mode"] == "copy" else ""
            print(f"{len(shifts)} fixed-count seed pairs also moved{threshold}. "
                  "Check host noise and non-policy changes before attributing differences.")
        if summary.get("slowdowns"):
            print("Largest elapsed slowdowns with fixed controls from the same seed"
                  if has_fixed else "Largest elapsed slowdowns")
        for r in summary.get("slowdowns", []):
            fixed = list(r["fixed"].values())
            controls = f" fixed changes [{min(fixed):.2f}..{max(fixed):.2f}]" if fixed else ""
            print(f"  {r['case']}/{r['copy']} seed {r['seed']} auto {r['change']:.2f}{controls}")
    return summary
