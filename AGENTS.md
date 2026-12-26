# Agent guidance

## Branches, PRs and merging

- **Task worktrees:** Check `git worktree list` first. Create `.worktrees/<task>` from fetched `origin/master`. Never modify two worktrees in parallel.
- **PR status:** Omit CI checks from the local-check table, since GitHub tracks them. Explain non-obvious suite dispatches in prose. Report known failures honestly with the work, and fix failures your change causes before merge unless the user decides otherwise.
- **Merging:** Merge your own in-scope PR once required reviews finish (findings fixed or declined with reason), including clear improvements to defaults or automatic behavior, unless the next rule applies. Report minor costs. A failed dispatched check on the branch blocks merge via `dispatched-checks` until a later run passes, it is resolved (see `syq-ci`), or the user adds `merge-despite-failures`. Pre-existing `master` failures do not block opening or reviewing a PR (name the `master` run).
- **Ask before merging** (unless already approved) when a change risks data loss or exposure, weakens security or moves a trust boundary, breaks compatibility, adds or changes CLI/SDK/output contracts, slows startup or transfers in a way `PRINCIPLES.md` says to discuss, materially increases users' resource use or costs, or depends on how people use `syq`. Also ask about recurring CI/hosting cost, `PRINCIPLES.md`/`AGENTS.md` edits, consequential reviewer disagreement, or `merge-despite-failures` (report each failure and whether `master` shows it too). Use the question tool where available, with the tradeoff in plain English and your recommendation. An explicit release request authorizes merging release prep/repair PRs.
- **Combining existing features:** Accepting a previously rejected combination needs no separate CLI/SDK/output approval when its meaning is clear, its behavior and output follow established conventions, and existing uses stay unchanged. For example, `diff` can accept `--root` with the same meaning as `cp`. Ask before merging a new option or other new user-visible name unless already approved. All other merge gates still apply.
- **Committed files:** Do not commit `design/`, investigation reports, benchmark dumps, or experiment diaries. Put logs, binaries and dumps in ignored `target/`. Put task-specific procedures in `.claude/skills/` with a one-line pointer here.
- Reviewers follow `.claude/skills/syq-review/SKILL.md`.

## Release authorization

Publishing `master` documentation automatically through GitHub Pages is routine documentation work and needs no separate deployment approval. Get approval before making changes that could break documentation for any released version, including through shared site tooling, navigation or redirects.

Cutting a release, creating/pushing a release tag, approving a publication deployment, or publishing a package requires an explicit user instruction in the conversation (release code, merge requests, and skill edits do not authorize it). For a full release, read and follow [`.agents/skills/syq-release/SKILL.md`](.agents/skills/syq-release/SKILL.md) directly (one request per release). For a one-off publication request (e.g. registering a new crate), perform only that action. Never move or force-update a release tag, and never delete one that has reached any published destination.

## Working on syq

- Check designs against [`PRINCIPLES.md`](PRINCIPLES.md) first and raise conflicts before implementing (only the user decides its contents; propose changes in a PR and raise them in chat).
- **Make features work together by default.** Check what each feature needs from the source, destination and route. For example, `--open-noatime` depends on how syq opens the source file, regardless of the destination. Keep restrictions narrow and explain why they’re needed.
- **S3 is not AWS.** S3 support is for S3-compatible storage from any provider, and AWS is only one of them. The AWS SDK and `AWS_*` variables in the code do not make it the target. Do not use AWS as the default example, test target or yardstick, and never assume that one provider's service limits, speeds, prices or infrastructure apply to others. Use the S3 API reference for protocol behavior, and tune from what copies measure. Where behavior is specific to one provider, say so in code, tests and docs.
- `README.md` (brief front door) and `docs/` (`docs/copy-files.md` carries detail) are the user-facing contract describing current `master` only—no plans, roadmaps, or internal notes; state limitations as facts. Keep CLI behavior, help text, docs, and integration tests in sync, following `.claude/skills/syq-docs-writing/SKILL.md`.
- Minimize new CLI flags/options; explain any new user-facing API or option in plain English before merge.
- Reconsider costly or incidental requirements early, and present technical reasons and alternatives before changing them.
- **Tooling languages:** Write repo tooling in stdlib-only Python (run via `scripts/setup.sh`'s pinned interpreter; `tests/real-ssh/*.py` must work on the Debian image's `python3`). Use portable shell only for user/host scripts (the installer that `scripts/generate-installer.py` writes, `scripts/try-benchmark.sh`), `scripts/setup.sh`, real-SSH container scripts, and thin wrappers (no Bash 3.2 effort for dev scripts).
- Exercise copy, resume, verify, and removal in disposable temp dirs; treat `syq --rm`, remote destinations, bootstrap install, and real user data as destructive.
- Rely on exit status or structured output rather than parsing prose.

## Compatibility

Backward compatibility is a low priority while syq has few users. Prefer a simple implementation and a short migration. Keep compatibility where the benefit to users justifies the cost. Revisit this guidance as adoption grows.

- **Internal transfer messages are private to one build.** Both peers check the exact build identity before decoding them. Change requests, replies and tests together without supporting older helpers. Remove fallbacks and frozen payloads kept only for that purpose. Keep tests that reject mismatched builds before decoding. If a change breaks the protocol of a release still named in `Cargo.toml`, set `src/incompatible-release.txt` to that tag so these sources cannot claim its identity.
- **Across builds,** check actual callers of public interfaces, saved data, shared hosts and exchanges before identity verification. Explain the impact and recovery path for real breaks, including unreadable shared files, and get approval before merging them. Test upgrade behavior you rely on with an unchanged released fixture or binary. Protect user data. Never reset replay protection or reinterpret signed authority.

## Public repository and release secrets

This repo is public: keep account IDs, credential paths, private infrastructure details, secrets, tokens, keys, and encrypted credential inventories out of commits, PRs, and docs. Keep public tooling independent of any credential manager or local layout; accept credentials via standard tool interfaces. CI receives individual release secrets only (never a vault decryption key). Preserve existing release signing authority (see `RELEASING.md`).

## Performance evidence

Record CPU time (user + sys) and exact peak memory per process alongside elapsed time vs baseline. Follow `.claude/skills/syq-benchmark/SKILL.md` for benchmarks, performance claims and copy/I/O path replacements. Judge changes to automatic worker counts as `.claude/skills/syq-wind-tunnel/SKILL.md` describes. Split long campaigns into bounded questions with brief handoffs while jobs continue.

## Verification

- **Fix problems, don't skip work:** When a tool/dependency is missing, run `scripts/setup.sh` (installs pinned Rust toolchain and `scripts/setup.lock` tools into a shared cache) and `eval "$(scripts/setup.sh env)"` rather than skipping checks. Never install/upgrade tools globally, use unpinned package sources, or change system configuration without explicit user approval; ask the user if local setup cannot fix it or requires privileges/credentials.
- **Rust tests:** Use `scripts/test.py` even for a single test or retry. It passes `--locked` to Cargo, enforces nextest timeouts and isolates discovery and execution from the Internet on Linux. macOS uses the host network. If isolation fails, fix the setup or report the blocker. Never bypass it with raw nextest or Cargo. Confirm the named test ran. Follow [the Rust testing skill](.claude/skills/syq-rust-tests/SKILL.md) when running or editing tests.
- **3-tier scope:** Keep pre-merge fast (build + focused tests covering the change, plus targeted tests for data loss, authorization, and compatibility); post-merge CI selects by changed paths; nightly and release certification run everything (leaving a test out of nightly requires user agreement). Distinguish product defects from test/fixture/runner issues before expanding suites.
- **Local checks:** Choose checks from changed behavior:
  - For Rust changes, run `cargo fmt --all -- --check` and focused tests with `scripts/test.py`. Always pass `--locked` for direct Cargo validation so `Cargo.lock` stays unchanged. Skip a routine separate build before testing to avoid compiling the dependency graph twice. Use `cargo build --locked` or `cargo check --locked` for normal features, `#[cfg(not(test))]` code or other non-test targets the tests don't compile. For exploratory optimized builds use `cargo build --locked --profile release-fast`. Run `scripts/check-macos-lint.py` when changing platform `cfg`s.
  - Code, tooling, tests, or executable docs: run `scripts/run-tooling-tests.py --quick` once on the final relevant changes (reuse when later edits can't affect it).
  - Shell scripts: run ShellCheck on changed scripts.
  - After syncing with `master`, rebuild (and rerun focused tests if conflicts touched code). Commit intended generated changes before reporting the SHA.
- **CI, slow suites, and gates:** Push checkpoints freely. A failure found after a merge is acceptable, since nothing is released before everything passes, and waiting for tests slows development more. Dispatch a suite below via `gh workflow run` once per PR, when the first review starts or a later change first needs it. After it has passed, do not repeat it, whatever changes. Once reviews, focused local checks and any needed approvals are done, verify the required `dispatched-checks` status on the reviewed head and merge without waiting for pending suites. A known failure still blocks the merge until a retry passes or it is resolved. If a suite fails after the merge, fix that in a new PR or revert. Keep slow suites with the coordinator.
  - `suites=rust` for substantial runtime changes (instead of running clippy and every target locally);
  - `macos.yml` only for platform-sensitive changes (platform-differing paths, filesystem/process behavior, packaging).
  - Leave the `real-ssh` and `s3` suites to `master`, which runs them after merges and nightly. Where a change touches a scenario they cover, such as receiving, authorization, copies between servers, copy planning or expressions, run that locally (`scripts/test-real-ssh.py --case <name>`, `scripts/test-s3.py`).
  Load [`.claude/skills/syq-ci/SKILL.md`](.claude/skills/syq-ci/SKILL.md) for dispatch flags, local Docker suite details, focused remote Linux/macOS checks, and resolving failed dispatched checks (resolve without asking only when you introduced the check by mistake with requirements covered or a replacement run passed with its link recorded; otherwise ask). Release validation follows `.agents/skills/syq-release/SKILL.md`.
