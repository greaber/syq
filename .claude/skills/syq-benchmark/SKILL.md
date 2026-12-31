---
name: syq-benchmark
description: How to measure syq performance and support a performance claim - benchmark duration, long campaign handoffs, which resources to record, exact peak-memory measurement, and what to check when new code replaces an existing path. Use when benchmarking, comparing performance, writing a performance claim, or replacing or bypassing an existing copy or I/O path.
---

# Performance evidence

## Long campaigns

Give each batch one question, a baseline and a stopping condition. Keep long
jobs independent of the conversation when the runner supports it. Keep
local logs under ignored `target/` and follow each host's storage rules.
Use completion notifications or bounded readiness checks, and inspect
summaries before pulling in raw logs.

At a batch boundary, carry only the following into the next fresh context.

- Record the question, comparison commits, worktree, inputs and result so far.
- For live jobs, include the host, original handle, log and result locations,
  how to check completion, who is watching and who owns cleanup.
- State the next decision, remaining evidence and limits on time or resources.

Keep the coordinator responsible until the next worker can observe the job.
Verify the original job before starting another run. If a handle only works
in the current session, keep its owner active through completion. Preserve
unfinished work and all measurement requirements across handoffs.

## Measurements

Run one benchmark job per host at a time, including on each remote peer you
control. Record competing CPU and I/O load before and after each run and
during long ones. Pinning CPUs does not isolate memory, caches, disks or the
network.

Run a local server and its clients together in a private network, because
127.0.0.1 and container addresses belong to the host's network, where a
benchmark can use up ports that other programs need. On Linux start both in one
`scripts/test_network.py` command (`--s3` starts the pinned S3 server for you,
`--rtt 50` adds a 50 ms round trip, and `--help` has examples). Measure copies
between machines on the real network.

For a rough comparison on a shared host, repeat matched runs in both orders.
Report the spread and any competing load. Use the result to guide further
work only when both orders agree, the effect clearly exceeds run-to-run
variation and contention is unlikely to favor either version. Otherwise
report an inconclusive result or repeat on a quiet host. Counts, functional
checks and virtual-time simulations can often answer the question directly.

Use quiet hosts for close calls, precise estimates and published speed
claims. Confirm any timing or CPU result that a merge depends on, including
a claim of no regression, on quiet hosts.

Rent only within the user's spending approval. An existing approval covers
runs within its scope and limits. Ask before spending outside them.

Choose benchmark duration to suit the behavior being measured; there is no
fixed minimum. Short tests can measure startup or small operations, but do not
infer sustained performance from subsecond runs unless there is evidence that
they reach a representative steady state quickly. Consider startup, autotuning
and variability, and lengthen or repeat the test as needed to support the claim.

Record resource use with every benchmark, not only elapsed time. At minimum,
report CPU time (user and system) and peak memory for each process, the
coordinator and every helper, and compare both with the baseline. Also record
the other resources the change could affect, such as bytes sent or written,
threads and open files, filesystem or network requests, and disk space. A
change can be faster while using several times the memory or CPU, and timing
alone hides that.

Measure peak memory exactly. `ru_maxrss` (what `wait4` and `/usr/bin/time`
report) reads the kernel's per-CPU RSS counters without their pending deltas.
Each CPU can hold back up to twice the CPU count in pages, so on a 96-CPU
Linux host a reading can be about 768 KiB low for each CPU the process ran on,
and few-run medians jump between values that far apart with no real change.
Read `VmHWM` and `VmRSS` from `/proc/PID/status`, or `/proc/PID/smaps_rollup`,
before the process exits, or compare enough samples to see the clusters. Avoid
scanning all of `/proc` in tight polling loops or leaving non-daemon watcher
threads without timeouts and `try`/`finally` cleanup; read only known child PIDs
or capture `VmHWM` at exit via an `LD_PRELOAD` `.fini_array` hook (as
`tests/wind-tunnel/src/preload.rs` does).

When new code replaces or bypasses an existing path, first list what the
existing path does for performance and resource use: preallocation, cloning
or in-kernel copies, read-ahead and access hints, request sizes, memory bounds
and batching. Either carry each one over, or
measure the cases it was meant to help. Quantify any regressions and apply the
performance rules in `PRINCIPLES.md` and the resource and cost rules in
`AGENTS.md`. Measure on the kinds of
system those choices target, such as filesystems with and without cloning
(XFS or btrfs against ext4), network filesystems, and slow and fast links. A
choice that only matters elsewhere is invisible on the development machine's
own filesystem.
