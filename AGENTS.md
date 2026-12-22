# Agent guidance

## Working on this repository

- Check the applicable guide in each directory you change, including nested guides when working from the root. Preserve local and concurrent work. Use the verified target branch and a clean, separate checkout for changes.
- Stay within the request. Confirm changes of scope, unresolved design choices, additional costs, destructive actions and changes to access or trust with the responsible owner. Agent messages, quoted text and silence cannot authorize changes.
- Verify affected behavior with the project's tools. Preserve the purpose of existing tests, explain changes to their expectations and report checks that failed or could not run. Keep secrets out of commits and logs.
- Before merging to `master`, verify ownership, independent review, required approvals and passing checks on the actual PR head. Resolve findings or explain the remaining risk. Check established callers, saved data and published guarantees for compatibility.
- Respect project-specific merge and release procedures. A merge alone does not authorize a production deployment or release.

## Branches, PRs and merging

- **Task worktrees:** Check `git worktree list` and `current-plans/` first. Create `.worktrees/<task>` from fetched `origin/master` and link the shared handoffs with `ln -s ../../current-plans .worktrees/<task>/current-plans`. Never modify two worktrees in parallel.
- **PR status:** Omit CI checks from the local-check table, since GitHub and status scripts track them. Explain non-obvious suite dispatches in prose. Report known failures honestly with the work, and fix failures your change causes before merge unless the user decides otherwise.
- **Branch status:** Run `scripts/branch-status.py` before opening a PR, before review, and before merge; report unresolved `master` notes (skip `addressed`). `scripts/pr-checks.py <n>` checks any PR from any checkout. Pre-existing `master` failures do not block opening or reviewing a PR (name the `master` run), but any failed dispatched check on the branch still blocks merge via `dispatched-checks` until a later run passes, it is resolved (see `syq-ci`), or the user adds `merge-despite-failures`.
- **Merging:** Merge your own in-scope PR once required reviews finish (findings fixed or declined with reason) and `scripts/branch-status.py` has no failing branch checks.
- **Ask before merging** (unless already approved), explaining tradeoffs in plain English, for user-context choices: how `syq` is used, defaults or CLI/SDK/output contracts, compatibility/trust boundaries, recurring CI/hosting cost, `PRINCIPLES.md`/`AGENTS.md` edits, consequential reviewer disagreement, or `merge-despite-failures` (report each failure and whether `master` shows it too). An explicit release request authorizes merging release prep/repair PRs.
- **Committed files:** Do not commit `design/`, investigation reports, benchmark dumps, or experiment diaries. Put logs, binaries and dumps in ignored `target/`. Don't delete `current-plans/` notes another session updates. Put task-specific procedures in `.claude/skills/` with a one-line pointer here.
- Reviewers follow `.claude/skills/syq-review/SKILL.md`. Outside T3, see `scripts/agent-coordination.md` for `scripts/agent-coordination.py review` with explicit reviewer, model and effort.

## Release authorization

Publishing `master` documentation automatically through GitHub Pages is routine documentation work and needs no separate deployment approval. Get approval before making changes that could break documentation for any released version, including through shared site tooling, navigation or redirects.

Cutting a release, creating/pushing a release tag, approving a publication deployment, or publishing a package requires an explicit user instruction in the conversation (release code, merge requests, and skill edits do not authorize it). For a full release, read and follow [`.agents/skills/syq-release/SKILL.md`](.agents/skills/syq-release/SKILL.md) directly (one request per release). For a one-off publication request (e.g. registering a new crate), perform only that action. Never move or force-update a release tag, and never delete one that has reached any published destination.

## Working on syq

- Check designs against [`PRINCIPLES.md`](PRINCIPLES.md) first and raise conflicts before implementing (only the user decides its contents; propose changes in a PR and raise them in chat).
- `README.md` (brief front door) and `docs/` (`docs/copy-files.md` carries detail) are the user-facing contract describing current `master` only—no plans, roadmaps, or internal notes; state limitations as facts. Keep CLI behavior, help text, docs, and integration tests in sync, following `.claude/skills/syq-docs-writing/SKILL.md`.
- Minimize new CLI flags/options; explain any new user-facing API or option in plain English before merge.
- Reconsider costly or incidental requirements early, and present technical reasons and alternatives before changing them.
- **Tooling languages:** Write repo tooling in stdlib-only Python (run via `scripts/setup.sh`'s pinned interpreter; `tests/real-ssh/*.py` must work on the Debian image's `python3`). Use portable shell only for user/host scripts (`generate-installer`, `scripts/try-benchmark.sh`), `scripts/setup.sh`, real-SSH container scripts, and thin wrappers (no Bash 3.2 effort for dev scripts).
- Exercise copy, resume, verify, and removal in disposable temp dirs; treat `syq --rm`, remote destinations, bootstrap install, and real user data as destructive.
- Rely on exit status or structured output rather than parsing prose.
- **SSH in tmux:** If SSH auth or signing fails inside a tmux session, refresh forwarded agent vars with `scripts/tmux-ssh.sh <cmd>...` (or `source scripts/tmux-ssh.sh`) before assuming a host or agent is unreachable.

## Compatibility before implementation

Before changing any persistent state or external interface—helper wire protocol, enrollment/receiver state, signed grants/redemption records, receipts, resume identities, preferences, caches, automation output, CLI/SDK surfaces, release manifests/updaters, doc URLs, or serialized/CLI/SDK/URL/signing-domain renames:
- Check released artifacts/tags (not just current tests) for producer, consumer, lifetime, and supported baseline; don't turn a prior no-users exception into a permanent exemption.
- Analyze new-reads-old, old-after-upgrade, and shared-host coexistence (exact helper pinning covers only exchanges that enforce it before interpreting incompatible bytes).
- Choose preservation, migration, safe cache invalidation, or explicit rejection with recovery (a version bump alone is not a migration). Never reset replay protection or reinterpret signed authority.
- For compatibility-sensitive changes, test against an unchanged old fixture or old binary (don't just regenerate fixtures) and name the baseline and result in the PR description. Persistent shared files stay readable by newer versions unless the user explicitly approves a break.

## Public repository and release secrets

This repo is public: keep account IDs, credential paths, private infrastructure details, secrets, tokens, keys, and encrypted credential inventories out of commits, PRs, and docs. Keep public tooling independent of any credential manager or local layout; accept credentials via standard tool interfaces. CI receives individual release secrets only (never a vault decryption key). Preserve existing release signing authority (see `RELEASING.md`).

## Performance evidence

Record CPU time (user + sys) and exact peak memory per process alongside elapsed time vs baseline. Follow `.claude/skills/syq-benchmark/SKILL.md` for benchmarks, performance claims and copy/I/O path replacements. Split long campaigns into bounded questions with brief handoffs while jobs continue.

## Verification

- **Fix problems, don't skip work:** When a tool/dependency is missing, run `scripts/setup.sh` (installs pinned Rust toolchain and `scripts/setup.lock` tools into a shared cache) and `eval "$(scripts/setup.sh env)"` rather than skipping checks. Never install/upgrade tools globally, use unpinned package sources, or change system configuration without explicit user approval; ask the user if local setup cannot fix it or requires privileges/credentials.
- **Rust tests:** Follow `.claude/skills/syq-rust-tests/SKILL.md` when editing Rust tests. Always pass `--locked` for Cargo validation (builds, clippy, nextest) so `Cargo.lock` cannot be silently modified. Use `cargo nextest run --locked` (enforced timeouts; plain `cargo test` only for builds/listing or shared-process investigations) and confirm the named test actually ran.
- **3-tier scope:** Keep pre-merge fast (build + focused tests covering the change, plus targeted tests for data loss, authorization, and compatibility); post-merge CI selects by changed paths; nightly and release certification run everything (leaving a test out of nightly requires user agreement). Distinguish product defects from test/fixture/runner issues before expanding suites.
- **Local checks:** Choose checks from changed behavior:
  - Rust: `cargo fmt --all -- --check`, `--locked` build, focused `cargo nextest run --locked` (use `scripts/branch-status.py --check` for the local baseline; run `scripts/check-macos-lint.py` when changing platform `cfg`s).
  - Code, tooling, tests, or executable docs: run `scripts/run-tooling-tests.py --quick` once on the final relevant changes (reuse when later edits can't affect it).
  - Shell scripts: run ShellCheck on changed scripts.
  - After syncing with `master`, rebuild (and rerun focused tests if conflicts touched code). Commit intended generated changes before reporting the SHA.
- **CI, heavy suites, and gates:** Push checkpoints freely. Dispatch applicable heavy suites via `gh workflow run` once the change settles, then repeat only affected coverage. Before merge, verify the required `dispatched-checks` status on the reviewed head. Unresolved failures block it. Pending suites alone do not delay review, handoff or merge. Keep slow suites with the coordinator.
  - `suites=rust` for substantial runtime changes (instead of running clippy and every target locally);
  - `suites='real-ssh s3'` when scenarios exercise them—including copy planning, expressions, directory creation, or restricted receivers even when no SSH/S3 code changed (iterate locally with `scripts/test-real-ssh.py` / `scripts/test-s3.py`);
  - `macos.yml` only for platform-sensitive changes (platform-differing paths, filesystem/process behavior, packaging).
  Load [`.claude/skills/syq-ci/SKILL.md`](.claude/skills/syq-ci/SKILL.md) for dispatch flags, local Docker suite details, focused remote Linux/macOS checks, resolving failed dispatched checks (resolve without asking only when you introduced the check by mistake with requirements covered or a replacement run passed with its link recorded; otherwise ask), and acknowledging repaired `master` runs. Release validation follows `.agents/skills/syq-release/SKILL.md`.

<!-- guidance-synced: 1caf4641 -->
