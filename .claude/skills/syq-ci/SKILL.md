---
name: syq-ci
description: syq CI mechanics - dispatching suites and the macOS workflow, resolving a failed dispatched check that blocks a PR, and running one focused check on a Linux or macOS runner. Use when dispatching CI, when a CI or dispatched check fails, or when a test must run on another platform.
---

# syq CI mechanics

The rules for when to run what are in `AGENTS.md` under Verification. This
skill holds the commands and their details.

## Dispatching suites

An ordinary PR push refreshes the `dispatched-checks` status. It does not
launch the slow suites. Dispatch each one that applies when the first review
starts, so that the results arrive while reviewers work. Before merging,
recheck the gate at the reviewed head and report any pending suites. Do not
wait for them or set a watcher for them. This does not apply to retries of a
known failure, explicit requests to wait, or release certification.

```bash
gh workflow run ci.yml --ref <task-branch> -f suites=rust
```

`suites` takes the names listed in `SUITES` in `scripts/ci-scope.py`. Runs
continue after merge and GitHub keeps the results. A later run with the
same `suites` value on the branch cancels the earlier run of those jobs.
A check is a job name, and a combined selection names
the `rust` job after all its parts, so to clear a failed check, dispatch the
same `suites` value again or rerun the failed run.

The macOS suite is `gh workflow run macos.yml --ref <task-branch>`. Each run
occupies a macOS runner for half an hour or more. On a task branch it runs SDK
packaging and the release tooling suites only when the branch changes them or
with `-f complete=true`, and a newer dispatch on the same branch cancels the
older run.

## Local Docker suites (`real-ssh` and `s3`)

Two suites cover behavior Rust unit/local tests cannot reach. Both run in
Docker and can run locally or in CI (`suites='real-ssh s3'`):

```bash
scripts/test-real-ssh.py          # use --case <name> for one scenario
scripts/test-s3.py                # disposable local S3 (~1 min after build)
```

`tests/real-ssh/README.md` describes the three-container OpenSSH coverage. The
S3 suite covers upload, download, server copy, expressions, directory markers,
pruning, streams, and listing. Decide from scenarios, not just changed files
(copy planning, expressions, directory creation, and restricted-receiver
behavior reach both suites). Neither runs in `cargo test` or in `ci.yml` after a merge.
`after-merge.yml` runs both on `master`, one run at a time for the newest
merge, without the real-SSH benchmark suite. Nightly and full manual `ci.yml`
runs include everything.

## Random copies (`scripts/random-copies.py`)

Runs random copies, moves and prunings in private namespaces, disturbs many of
them (signals, failing system calls, cut connections, full disks, sources that
change), and compares what is left with a model of its own. Use it when a
change touches how files are written, published, resumed or removed, for a few
minutes on the routes concerned:

```bash
cargo build --locked
scripts/random-copies.py --seconds 300 --routes local,push-tcp,pull-ssh
scripts/random-copies.py --seconds 300 --routes local --mounts --faults full,any
scripts/random-copies.py --routes signed-tcp,push-real-ssh   # with a real sshd
scripts/random-copies.py --seed N [the same options] -v      # one case again
```

`--help` explains routes and faults. Look into every case it calls wrong: the
model covers only what it knows, so some are its own mistakes, and fixing
those keeps it useful. Injected errors can also be unlike any real one, such
as a lookup that finds nothing where there is a file. When a new option or
behavior changes what a copy leaves, teach the model in the same PR. CI runs
only the checks of the tester itself. A fault strikes at a certain time or
call, so on a busy machine a case may need several tries to fail again.

## The `dispatched-checks` merge gate

Branch protection requires `dispatched-checks`. Failed checks dispatched on
the branch block merge even if the same checks fail on `master`. Pending
checks alone do not block.

An in-place rerun can hide the previous attempt from status reports. Treat a
known failure as blocking even if the status turns green during a retry.
Confirm a later pass of that check or an authorized resolution before
merging. Only the user decides to override all failures with the
`merge-despite-failures` label.

## Resolving a failed dispatched check

`AGENTS.md` says when you may resolve a failure without asking. Use the job ID
at the end of its GitHub job URL:

```bash
GITHUB_REPOSITORY=greaber/syq scripts/dispatched-checks-status.py <pr> \
  --resolve-job <job-id> --reason 'Why this failure no longer blocks' \
  --replacement <https-url>
```

The reason is one line of at most 140 characters; the replacement URL is
optional. This records a separate GitHub status with the author and time, then
refreshes the gate. It covers only that PR and exact failed job, not other or
future failures. The command needs permission to write commit statuses.
Resolutions do not count as passing tests or release validation; the original
failures remain visible.

## Focused checks on a Linux or macOS runner

A workflow lacking a focused option is not a reason to run its full suite.
For arbitrary checks on a Linux or macOS runner, use the manual focused
runner from a clean, pushed task branch:

```bash
scripts/run-focused-check.py --runner macos --cargo-cache -- \
  cargo nextest run --locked -p syq --lib --run-ignored all --no-tests fail \
  -- --exact 'module::tests::name'
scripts/run-focused-check.py --runner linux --script target/check.sh
```

The script file is local and need not be committed; it may contain setup and
multiple commands. It runs with Bash `-euo pipefail` in the checked-out
repository. With `--cargo-cache`, the runner also installs the pinned
cargo-nextest. Use pinned setup commands for other tools; the runner does not
install all SDK toolchains or reproduce another workflow's setup
automatically. For a workflow setup regression, reproduce the relevant setup
as well as the failing command. Inputs and logs are public: do not include
secrets.

The helper selects the current remote branch, pins its checkout commit,
prints the SHA and run URL, and watches that exact run through
`gh run watch`; run it in the background when you do not need the result
before replying. Checks run on GitHub-hosted runners; `--ref` explicitly tests
another pushed branch or tag; `--timeout` changes the default 15-minute limit.
Only enable `--cargo-cache` for checks needing Rust builds.
No builds or test suites run implicitly, and these checks do not certify a
full suite for release. Add reusable focused checks when repeated use
justifies them rather than adding a permanent option for every repair.

For an exact Rust test on another platform, pass `--run-ignored all` and
`--no-tests fail` as in the first example: the test runs even where it is
marked ignored, and the check fails when the name does not exist on that
platform. For a unit test in one of the workspace crates under `crates/`,
replace `-p syq --lib` with `-p <crate> --lib`; for an integration test, with
`--test <target>`.
