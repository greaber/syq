---
name: syq-wind-tunnel
description: How to judge a change to syq's automatic worker counts with scripts/wind-tunnel.py, which runs real copies in virtual time. Use when changing crates/syq-tune, starting worker counts, batch sizes, history, or anything else that decides how many workers run, and when asked whether tuning got better or worse.
---

# Judging automatic worker counts

`scripts/wind-tunnel.py` runs the real `syq` binary in a small virtual machine
whose clock skips every wait. Copies that would take minutes against slow
storage finish in seconds, and it does not matter how busy the machine is.
Copies from slow storage repeat exactly. Copies to it, or over a network, can
differ by up to about 3% between identical builds, so a difference counts only
from 5%.

```sh
scripts/wind-tunnel.py compare                 # this checkout against where its branch started
scripts/wind-tunnel.py compare origin/topic --html target/report.html
scripts/wind-tunnel.py search                  # hunt for the worst regressions
scripts/wind-tunnel.py real --only crowded far # repeat situations in real time
scripts/wind-tunnel.py list                    # the known situations, in words
```

A build is a Git revision or an executable. Judge only what you would run
anyway: compiling a revision runs its build scripts on this machine.

The first run builds a kernel, which needs `flex` and `bison`, or `nix` to
fetch them. It runs on x86-64 Linux without root, at idle priority.

## Working on the tuner

1. Run `compare` on the branch as it is. Results are kept in
   `target/wind-tunnel/results`, so later runs only repeat the build that
   changed. Delete that directory to run everything again.
2. After each change run `compare`, and `search` before calling it done. A
   change that helps the known situations often hurts one nobody listed.
3. Explain every situation that got slower. Its chart shows the worker count
   and the files arriving, before and after. The results directory also has
   the requests that the storage saw and every decision the tuner recorded.
4. Repeat the ones that matter with `real` before claiming a speedup or a
   regression. That also gives the coordinator's and the receiver's CPU time
   and peak memory. It cannot run NFS, SSH or TCP situations. Those need a
   real second machine.
5. Add a find worth keeping to `KNOWN` in `scripts/wind_tunnel/situations.py`.

## The simulator beside it

`scripts/evaluate-tuner.py` judges the same changes a different way. It runs
the real tuner against a model of the rest of syq, so it gets through hundreds
of times as many copies for the same work. In twelve situations with small
files read from slow storage, its automatic copies took 0.89 to 0.99 times as
long as the wind tunnel's. Use it to look widely at such changes to
`crates/syq-tune`. Use the wind tunnel for what it does not model
(slow destinations, NFS, SSH and TCP, large files, limits on memory), for
changes outside that crate, for revisions without the evaluator, and to find
out whether what the simulator found is so.

## Changing the wind tunnel itself

The unit tests run no copies. After changing the guest or how it is started,
also make one copy to and from each kind of place. A copy that is not right in
every byte and time stops the run:

```sh
scripts/wind-tunnel.py compare --draws 1 --only far-to again nfs-far nfs-far-to ssh-up ssh-down tcp-up
```

## What it cannot tell you

- **Anything that depends on CPU.** Computing takes no virtual time, so there
  is no cost for extra workers, compression or lock contention. A real copy
  takes about a tenth of a second longer, and more on fast local storage. Use
  `real`, or the `syq-benchmark` skill, for those.
- **How often a situation occurs.** The report counts situations, not users.
- **What real devices do.** `mount` and `disk` are storage with the timing it
  was given. `nfs`, `ssh` and `tcp` run the real protocols over an emulated
  link that loses packets only when its buffer is full.
- **What another kernel does.** The machine runs one long-term release. Newer
  ones ask a FUSE mount for less after a write, so real copies to a slow
  mount can take a third less time there.
