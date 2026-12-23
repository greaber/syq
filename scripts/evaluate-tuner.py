#!/usr/bin/env python3
r"""Compare automatic tuning with fixed worker counts and another revision.

Run from the repo root after eval "$(scripts/setup.sh env)". Both simulated
revisions need this evaluator, including its Rust test and clock hooks.

  python3 scripts/evaluate-tuner.py simulate target/base --suite matrix --rounds 9
  # Repeat in the candidate checkout, with the same evaluator and arguments.
  python3 scripts/evaluate-tuner.py simulate target/new --suite matrix --rounds 9
  python3 scripts/evaluate-tuner.py report target/new --baseline /path/to/target/base

Run the named development matrix before freezing a candidate. Reserve --suite
holdout for an independent check. Expand with --suite random --samples 1000.
Replay one pair in a fresh directory with its reported workload and seed.

  python3 scripts/evaluate-tuner.py simulate target/replay --suite random \
      --case random-42 --seed 6 --rounds 1

The case number determines the workload. Rounds change the file timing seed.
The manifest records every input. Simulation uses the checkout's syq-tune
driver, real evidence windows and SQLite learning. Files move in groups. The model omits
range splitting, OS caches, CPU, the full scheduler and actual SSH or TCP.
A shared byte server follows separate read/write queues. Slot changes affect
admission and future queue samples. Existing reads keep their slots. For
contention, sample the waiting queue halfway through each ordinary read and
add the modeled delay once. Rapid changes inside a read can still be missed.
Read stalls leave queued bytes and writes in flight.

For local calibration on Linux, build the same profile at both revisions.

  RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --release \
      --target x86_64-unknown-linux-gnu -p syq --bin syq
  python3 scripts/evaluate-tuner.py copy target/copies --binary /path/to/new/syq \
      --baseline /path/to/old/syq --scratch /path/to/scratch --rounds 4 \
      --case read-511 read-512 read-513 --workers 16 32 64 128 256

Use a quiet machine and the same CPU affinity throughout. Fixtures use new
directories inside scratch. Broker sockets use private directories in /tmp.
The runner makes local copies and leaves system cache settings alone.
--cold discards only the private source data pages, verifies their absence
with mincore, and leaves metadata, device and destination caches alone.
Requires strace with --seccomp-bpf, --kill-on-exit and delay injection, plus
/proc. Use a static binary for read delays. Never mix syscall delays with
claims about real storage latency. A write delay holds entry into renameat.
The balanced case instead delays metadata on the staged file. First output
approximates the first completed final rename. The middle
half can be a single burst. Elapsed includes tracing through coordinator exit
entry. wall_us includes an additional 80 ms exit pause for VmHWM. User and
system CPU come from /proc at exit in clock ticks. Observed workers include
parked workers. Multi-copy cases use isolated history and restore the original
destination, so an unchanged tree cannot turn a repeat into a no-op.
Compare real revisions together with copy --baseline. Separate directories
cannot establish that real copies ran on the same host and storage.

Results are descriptive. The best fixed count minimizes median elapsed time
per case and copy. Cross-fit selects that count on odd rounds and scores it on
even rounds, then vice versa. A long job takes at least 10 s at the best fixed
count. Inspect individual paired runs, the fixed controls and the spread before
attributing a slowdown. Repeating an unjittered simulation adds no independent
evidence. Keep outputs private under target/.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile

import tuner_cases
import tuner_copy
import tuner_report
from tooling import ForwardSignals, ToolError, output, report_errors, sha256_file

ROOT = Path(__file__).resolve().parents[1]
TUNE = ROOT / "crates/syq-tune/src"


def fingerprint(paths):
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(ROOT)).encode() + b"\0")
        digest.update(bytes.fromhex(sha256_file(path)))
    return digest.hexdigest()


def plan(args):
    if not (1 <= args.limit <= 256 and 1 <= args.rounds <= 1000
            and 1 <= args.samples <= 10000 and 0 <= args.seed < 2**63):
        raise ToolError("out of range seed, rounds, samples or worker limit")
    real = args.mode == "copy"
    selected = "calibration" if real else args.suite
    if args.case and selected == "random":
        cases = {}
        for name in args.case:
            number = name.removeprefix("random-")
            if not (number.isdecimal() and len(number) <= 20 and name == f"random-{int(number)}"):
                raise ToolError("random cases must use a name like random-42")
            cases.update(tuner_cases.suite(selected, 1, int(number)))
    else:
        cases = tuner_cases.suite(selected, args.samples, args.seed)
    if args.case and selected != "random":
        for name in args.case:
            if name not in cases:
                raise ToolError(f"unknown case {name}, choose from {', '.join(cases)}")
        cases = {name: cases[name] for name in args.case}
    if not real:
        cases = {name: list(map(tuner_cases.simulated, copies)) for name, copies in cases.items()}
    default = [16, 32, 64, 128, 256] if real else [1, 4, 8, 16, 32, 64, 128, 256]
    if args.workers == [0]:
        workers = []
    else:
        workers = sorted(args.workers or {min(w, args.limit) for w in default})
        if workers[0] < 1 or workers[-1] > args.limit or len(workers) != len(set(workers)):
            raise ToolError("worker counts must be distinct and within the limit (or 0 for automatic only)")
    return dict(cases=cases, limit=args.limit, workers=workers, suite=selected,
                seeds=list(range(args.seed, args.seed + args.rounds)))


def trials(plan):
    for name, copies in plan["cases"].items():
        for seed in plan["seeds"]:
            yield dict(case=name, copies=copies, seed=seed, limit=plan["limit"],
                       workers=[0, *plan["workers"]])


# Matches .config/nextest.toml's 30 s * 4 = 120 s termination limit.
CHUNK_TIMEOUT_S = 120


def chunks(config):
    """Keep long multi-copy sequences well inside each chunk timeout."""
    budget = 3_000_000
    batch = []
    files = 0
    for trial in trials(config):
        # A dense sweep can exceed the budget for a single seed. Each
        # worker count is independent, but its history spans all copies.
        size = sum(c["files"] for c in trial["copies"])
        if size > budget:
            raise ToolError(f"{trial['case']} exceeds the file budget for a single sequence")
        for workers in itertools.batched(trial["workers"], budget // size):
            work = size * len(workers)
            if batch and (len(batch) == 64 or files + work > budget):
                yield batch
                batch, files = [], 0
            batch.append(trial | {"workers": list(workers)})
            files += work
    if batch:
        yield batch


def simulator_binary(children):
    """Build the syq-tune test binary once with release optimizations."""
    env = dict(os.environ)
    env.setdefault("CARGO_PROFILE_RELEASE_LTO", "off")
    status, stdout = children.run(
        "cargo", "test", "--locked", "--release", "-p", "syq-tune", "--lib",
        "--no-run", "--message-format=json", cwd=ROOT, capture=True, env=env)
    if status:
        messages = []
        for line in (stdout or "").splitlines():
            if not line.startswith("{"):
                continue
            message = json.loads(line)
            rendered = (message.get("message") or {}).get("rendered")
            if message.get("reason") == "compiler-message" and rendered:
                messages.append(rendered.rstrip())
        detail = ("\n" + "\n".join(messages)[-2000:]) if messages else ""
        raise ToolError(f"failed to build syq-tune simulator (exit {status}){detail}")
    for line in (stdout or "").splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if (message.get("reason") == "compiler-artifact"
                and message.get("target", {}).get("name") in ("syq_tune", "syq-tune")
                and "lib" in message.get("target", {}).get("kind", [])
                and message.get("profile", {}).get("test")
                and message.get("executable")):
            return Path(message["executable"])
    raise ToolError("cargo did not report a syq-tune test executable")


def simulate(directory, config, log):
    children = ForwardSignals()
    binary = simulator_binary(children)
    for chunk, batch in enumerate(chunks(config)):
        # Keep each invocation independently bounded. No history is shared
        # across rows of the input, even within a chunk.
        plan_path = directory / f"part-{chunk}.ndjson"
        with plan_path.open("x") as stream:
            for trial in batch:
                print(json.dumps(trial), file=stream)
        print(f"Simulating part {chunk+1}, {len(batch)} matched trials", flush=True)
        try:
            status, _ = children.run(
                str(binary), "--exact", "sim::batches::driver::evaluate",
                "--ignored", "--nocapture",
                cwd=ROOT, env=dict(os.environ, SYQ_TUNER_PLAN=str(plan_path)),
                timeout=CHUNK_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            raise ToolError(
                f"simulation timed out after {CHUNK_TIMEOUT_S} s in {plan_path}") from None
        if status:
            raise ToolError(f"simulation failed in {plan_path}")
        with plan_path.with_suffix(".results").open() as rows:
            for line in rows:
                print(json.dumps(dict(json.loads(line), variant="candidate")), file=log)
        log.flush()


def copies(args, config, binaries, log):
    def interrupted(signum, frame):
        raise SystemExit(128 + signum)

    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, interrupted)
    for t in trials(config):
        # Keep the two revisions adjacent for each count, then reverse the
        # whole block on the next seed to counterbalance order.
        offset = t["seed"] - args.seed
        random.Random(args.seed + offset // 2).shuffle(t["workers"])
        order = list(itertools.product(t["workers"], binaries))
        if offset % 2:
            order.reverse()
        for workers, variant in order:
            with tempfile.TemporaryDirectory(dir=args.scratch) as root:
                history = Path(root).resolve() / "history.sqlite" if len(t["copies"]) > 1 else None
                for index, spec in enumerate(t["copies"], 1):
                    print(f"{t['case']} seed {t['seed']} copy {index} {variant} "
                          f"{workers or 'auto'}", flush=True)
                    metrics = tuner_copy.copy(binaries[variant], spec, t["seed"], workers,
                                              args.limit, args.scratch, args.timeout, history, index, args.cold)
                    row = dict(case=t["case"], seed=t["seed"], copy=index,
                               workers=workers, variant=variant, metrics=metrics)
                    print(json.dumps(row), file=log, flush=True)


def checkout_revision(root=None):
    """Git commit and dirty state for `root`, falling back to `.cargo_vcs_info.json`
    in exported trees outside a Git checkout."""
    root = ROOT if root is None else root
    vcs_info = root / ".cargo_vcs_info.json"
    if vcs_info.is_file() and not (root / ".git").exists():
        return json.loads(vcs_info.read_text(encoding="utf-8"))["git"]["sha1"], False
    return (output("git", "rev-parse", "HEAD", cwd=root).strip(),
            bool(output("git", "status", "--porcelain", cwd=root)))


def run(args):
    config = plan(args)
    real = args.mode == "copy"
    evaluator = [Path(__file__).resolve(), Path(tuner_cases.__file__)]
    if real:
        if platform.system() != "Linux" or args.timeout < 1:
            raise ToolError("copy requires Linux and a positive timeout")
        binaries = {"candidate": args.binary.resolve(strict=True)}
        if args.baseline:
            binaries["baseline"] = args.baseline.resolve(strict=True)
        if not args.scratch.is_dir() or not shutil.which("strace"):
            raise ToolError("copy requires a scratch directory and strace")
        evaluator.append(Path(tuner_copy.__file__))
        environment = dict(kernel=platform.release(), cpus=sorted(os.sched_getaffinity(0)),
                           ticks_per_second=os.sysconf("SC_CLK_TCK"),
                           machine=platform.machine(), cold=args.cold,
                           scratch_device=args.scratch.stat().st_dev, timeout=args.timeout,
                           strace=output("strace", "--version").splitlines()[0])
        def sources():
            return {key: sha256_file(path) for key, path in binaries.items()}
    else:
        # A new policy often changes its tests. Hash only the shared event
        # model and its driver, leaving unrelated test assertions out.
        evaluator += [TUNE / "sim" / path for path in ("batches.rs", "batches/driver.rs", "rng.rs")]
        environment = dict(rustc=output("rustc", "-V").strip())
        def sources():
            return {"candidate": fingerprint(TUNE.rglob("*.rs"))}
    directory = args.directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    revision, dirty = checkout_revision()
    metadata = dict(schema=1, mode=args.mode, plan=config, environment=environment,
                    revision=revision, dirty=dirty,
                    sources=sources(), evaluator=fingerprint(evaluator))
    with (directory / "manifest.json").open("x") as stream:
        json.dump(metadata, stream, indent=2)
    with (directory / "runs.ndjson").open("x") as log:
        if real:
            copies(args, config, binaries, log)
        else:
            simulate(directory, config, log)
    if sources() != metadata["sources"] or fingerprint(evaluator) != metadata["evaluator"]:
        raise ToolError("inputs changed during the evaluation")
    summary = tuner_report.report(directory, writing=True)
    with (directory / "summary.json").open("x") as stream:
        json.dump(summary, stream, indent=2)
    (directory / "complete").touch(exist_ok=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("simulate", "copy", "report"):
        p = modes.add_parser(mode, usage="%(prog)s directory [options]",
                             formatter_class=argparse.ArgumentDefaultsHelpFormatter)
        p.add_argument("directory", type=Path, help="result directory (must be new except for report)")
        if mode == "report":
            p.add_argument("--baseline", type=Path, help="matching simulation result directory")
            p.add_argument("--json", action="store_true", help="print the full paired summary")
            continue
        p.add_argument("--case", nargs="+", help="limit to these case names")
        p.add_argument("--seed", type=int, default=1, help="first timing seed and first random case ID")
        p.add_argument("--rounds", type=int, default=4 if mode == "copy" else 7,
                       help="matched rounds per case, use an even number for real copies")
        p.add_argument("--limit", type=int, default=256, help="automatic worker ceiling")
        p.add_argument("--workers", type=int, nargs="+",
                       help="fixed counts to compare within the ceiling, or 0 for automatic only")
        if mode == "copy":
            p.add_argument("--binary", type=Path, required=True, help="candidate syq executable")
            p.add_argument("--baseline", type=Path, help="baseline syq executable to interleave")
            p.add_argument("--scratch", type=Path, required=True, help="existing local scratch directory")
            p.add_argument("--cold", action="store_true", help="evict and check source data pages")
            p.add_argument("--timeout", type=int, default=180, help="seconds per timed copy")
            p.set_defaults(samples=1)
        else:
            p.add_argument("--suite", choices=["smoke", "calibration", "matrix", "holdout", "random"],
                           default="smoke", help="workload family")
            p.add_argument("--samples", type=int, default=100, help="number of random workload shapes")
    args = parser.parse_args()
    try:
        if args.mode == "report":
            summary = tuner_report.report(args.directory, args.baseline, display=not args.json)
            if args.json:
                print(json.dumps(summary, indent=2))
        else:
            run(args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise ToolError(str(error)) from error


if __name__ == "__main__":
    sys.exit(report_errors(main))
