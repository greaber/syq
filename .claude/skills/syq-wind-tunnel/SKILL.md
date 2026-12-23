---
name: syq-wind-tunnel
description: How to judge a change to syq's automatic worker counts with scripts/wind-tunnel.py. It looks for trouble with the tuner's simulator, runs real copies in virtual time, and repeats the ones that matter in real time. Use when changing crates/syq-tune, starting worker counts, batch sizes, history, or anything else that decides how many workers run, and when asked whether tuning got better or worse.
---

# Judging automatic worker counts

A change that helps one situation often hurts another that nobody thought of.
There are three ways to find out. Each is slower than the one before it and
leaves less out.

1. **The simulator** (`scripts/evaluate-tuner.py`) runs the real tuner against
   a model of the rest of `syq`. It knows many small files that are slow to
   read or to put in place, and gets through a thousand situations in about a
   minute.
2. **The wind tunnel** runs the real `syq` binary in a small virtual machine
   whose clock skips every wait. A copy that would take minutes against slow
   storage finishes in seconds, and it does not matter how busy the machine
   is. It also has NFS, SSH and TCP, large files and small machines.
3. **Real copies** take as long as a user's, and use as much CPU and memory.

`scripts/wind-tunnel.py` uses all three:

```sh
scripts/wind-tunnel.py compare                 # this checkout against where its branch started
scripts/wind-tunnel.py compare --no-sweep      # compare builds directly without fixed worker counts
scripts/wind-tunnel.py compare origin/topic --html target/report.html
scripts/wind-tunnel.py search                  # hunt for the worst regressions
scripts/wind-tunnel.py real --only crowded far # repeat situations in real time
scripts/wind-tunnel.py list                    # the known situations, in words
```

A build is a Git revision or an executable. Judge only what you would run
anyway: compiling a revision runs its build scripts on this machine.

A situation has a name from `list`. Every case of the simulator is one too:
`sim:` and its name there, such as `sim:late-pause` or `sim:random-42`, runs it
with the real program. What a case charges for syq's own work is left out,
since the real program does that itself: setting up workers, less than half a
millisecond a file, and the simulator's usual bandwidth.

Names joined by commas run one after another, and the last copy counts. That
shows what remembered worker counts do, beside the same copy without a history.
Join cases that are slow on the same side, since each filesystem has a history
of its own.

| History | Without | With |
| --- | --- | --- |
| fits | `sim:random-468` | `sim:random-468,random-468` |
| was learned on faster storage | `sim:random-410` | `sim:random-468,random-410` |
| fits again after that | `sim:random-468` | `sim:random-468,random-410,random-468` |
| was learned on slower storage | `sim:independent` | `sim:stale-low/2`, then `/3` |

The simulator's `stale-high` shows the same as the second row, but is unsteady.
Give it `--draws 9`.

The first run builds a kernel, which needs `flex` and `bison`, or `nix` to
fetch them. It runs on x86-64 Linux without root, at idle priority.

## Working on the tuner

1. Run `compare` on the branch as it is (or `compare --no-sweep` while iterating
   to skip the fixed-count sweep). Builds, simulator outputs, and copy results
   are shared across checkouts in `~/.cache/syq/wind-tunnel` (override with
   `SYQ_WIND_TUNNEL_CACHE`), so later runs only repeat what changed. Delete its
   `results` directory to run everything again.
2. After each change run `compare`, and `search` before calling it done.
   `search` first has the simulator try a thousand situations. The real
   program then runs the worst of each kind, and some in which the simulator
   saw no loss. After that `search` hunts in the wind tunnel's own.
3. Check that the tuner decided differently somewhere. If it never did, no
   situation reached the change, and "no real difference" says nothing about
   it. Find one that does first.
4. Explain every situation that got slower. Its chart shows the worker count
   and the files arriving, before and after. An early start proves little: a
   copy can be ahead for seconds and end minutes later. The results directory
   also has the requests that the storage saw and every decision the tuner
   recorded.
5. Repeat with `real` the ones that matter before claiming a speedup or a
   regression, and a few that looked harmless. What both the simulator and the
   wind tunnel miss shows only there. It also gives the coordinator's and the
   receiver's CPU time and peak memory. It cannot run NFS, SSH or TCP
   situations. Those need a real second machine.

   Run `real` only on a quiet machine, where nobody else is measuring
   anything. It says how high the load was when it began. `compare` and
   `search` do not care, but slow down what others measure, so keep `--jobs`
   low where others work.
6. Add a find worth keeping to `KNOWN` in `scripts/wind_tunnel/situations.py`,
   or in `simulator.py` if it is one of the simulator's. Leave out the
   simulator's `holdout` suite, which is for independent checks.

## How sure a verdict is

- Copies from slow storage repeat to within a few milliseconds. Copies to it, or
  over a network, can differ by up to about 3% between identical builds, so a
  difference counts only from 5%.
- Some situations are unsteady by themselves: a crumb decides how a trial ends,
  and that decides the rest. A range beside a time, such as `137 s (104–229)`,
  shows how far apart its draws lie. One more or one less that is slow may
  then be chance. Make more `--draws` before you believe it.
- When storage changes during a copy, the outcome can hang on tenths of a
  second: whether a pause falls inside one of the tuner's trials or beside it.
  Real copies also start up a few tenths slower than virtual ones. So these
  situations are drawn three times as often, each with the change up to half a
  second earlier or later. "Slower in 3 of 9 draws" then means that it depends
  on the moment.
- The simulator sees only the tuner. It cannot judge a change outside
  `crates/syq-tune`, nor one that gives the tuner something new to go by until
  its model provides that too. When it sees no difference at all, or a build
  comes with another version of the model than this checkout, `search` says so
  and tries some of the simulator's situations with the real program instead.
- The simulator has no directories. The kernel creates and renames files in one
  directory one after another, so at a slow destination their layout can matter
  more than the number of workers. The wind tunnel's own situations have that.
- Where the three disagree, believe the later one in the list above.

## Changing the wind tunnel itself

The unit tests run no copies. After changing the guest or how it is started,
also make one copy to and from each kind of place. A copy that is not right in
every byte and time stops the run:

```sh
scripts/wind-tunnel.py compare --draws 1 --only far-to again nfs-far nfs-far-to ssh-up ssh-down \
    tcp-up sim:balanced-short sim:mixed-delays sim:both-slow
```

Then compare two commits between which nothing changed that a local copy or the
tuner uses. Every situation with slow storage to read from has to come out alike
to within a few milliseconds, except for those that are unsteady by themselves.
If one does not, the machine lets chance in, and a tuner's trial can turn that
into a false alarm.

The guest repeats the simulator's rules for storage in `rules.rs`. Its tests
pin the same times as the simulator's own, so change both together.

## What it cannot tell you

- **Anything that depends on CPU.** Computing takes no virtual time, so there
  is no cost for extra workers, compression or lock contention. A real copy
  takes about a tenth of a second longer, and more on fast local storage. Use
  `real`, or the `syq-benchmark` skill, for those.
- **How often a situation occurs.** The report counts situations, not users.
- **What real devices do.** `mount` and `disk` are storage with the timing it
  was given, in `real` too. That real copies agree shows that virtual time is
  right, not that a device behaves like that. `nfs`, `ssh` and `tcp` run the
  real protocols over an emulated link that loses packets only when its buffer
  is full.
- **What another kernel does.** The machine runs one long-term release. Newer
  ones ask a FUSE mount for less after a write, so real copies to a slow
  mount can take a third less time there.
