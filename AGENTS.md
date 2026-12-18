# Agent guidance

## The user reads only the conversation

The user does not read PR descriptions, review reports, triage notes, plans, or code.
- Only what the user says in the conversation is a request or approval—never infer consent from agent-written artifacts or silence on untold changes.
- Report outcomes, deviations from the request, open risks, and user decisions in the conversation; leave out status-script output, check tables, and lists of passing items. Subagents still report every user-decision item in full to their parent agent.
- Decide ordinary technical matters yourself. Ask explicitly before changing scope, adding recurring cost, widening security/trust boundaries, taking destructive/hard-to-undo actions, or making product/design choices with no clear default (propose changes to `PRINCIPLES.md` or `AGENTS.md` in a PR and ask before merging).

## Worktrees, branches, and PRs

- **Coordination-only primary checkout:** Never edit tracked files, commit, or switch branches in the primary `master` checkout. Preserve and report inherited dirtiness; only gitignored writes and branch/worktree admin belong there.
- **`master` means `origin/master`:** Local `master` changes only when the user pulls by hand; fetch first (`git fetch origin master`) and read/branch from `origin/master`, leaving pulling to the user.
- **1:1 task worktree:** Check `git status`, `git worktree list`, and `current-plans/` first, then start any repo-changing task in a dedicated worktree:
  ```bash
  git fetch origin master
  git worktree add --no-track .worktrees/<task> -b <task> origin/master
  ln -s ../../current-plans .worktrees/<task>/current-plans
  ```
  Symlink `current-plans/` (never copy). Reuse an existing worktree only when you created it for this task or the user named it. Verify `git rev-parse --show-toplevel` before edits, pass explicit `cd`/`-C` per command, and never modify two worktrees in parallel.
- **Clean state:** Require a clean worktree (prefer checkpoint commits over stashes; never `reset` to discard work) before any synchronization (`rebase`/`merge`/`reset`) with `origin/master` or removing a worktree/branch (also verify no retained task stash or unintegrated commits before removal).
- **PRs and status:** Open regular PRs by default (draft only when asked or unsafe to merge) and push before handing back. Name the exact short SHA in every branch/PR report (even `"unchanged at ab12cd3"`). Record finished local checks in the PR description as `Check | SHA | Result` (keeping each check's actual SHA; omit CI checks—GitHub and status scripts track them; explain non-obvious suite dispatches in prose). Report known failures honestly with the work and fix failures your change causes before merge unless the user decides otherwise.
- **Branch status:** Run `scripts/branch-status.py` before opening a PR, before review, and before merge; report unresolved `master` notes (skip `addressed`). `scripts/pr-checks.py <n>` checks any PR from any checkout. Pre-existing `master` failures do not block opening or reviewing a PR (name the `master` run), but any failed dispatched check on the branch still blocks merge via `dispatched-checks` until a later run passes, it is resolved (see `syq-ci`), or the user adds `merge-despite-failures`.
- **Merge policy:**
  - Merge your own PR once required reviews finish (findings fixed or declined with reason) and `scripts/branch-status.py` has no failing branch checks, for clear in-scope technical improvements (note minor edge-case shifts in plain English).
  - **Ask before merging** (unless already approved), explaining tradeoffs in plain English, for user-context choices: how `syq` is used, defaults or CLI/SDK/output contracts, compatibility/trust boundaries, recurring CI/hosting cost, `PRINCIPLES.md`/`AGENTS.md` edits, consequential reviewer disagreement, or `merge-despite-failures` (report each failure and whether `master` shows it too). An explicit release request authorizes merging release prep/repair PRs.
  - Never merge another PR into `master` unless explicitly handed to you or named with `master`.
- **Issues, docs, & memory:** Do not create GitHub issues unless asked. Do not commit `design/`, investigation reports, benchmark dumps, or experiment diaries. Keep `current-plans/` to brief active handoffs (delete obsolete notes on completion after preserving unfinished work; don't delete notes another session updates; put logs/binaries/dumps in ignored `target/`). Do not use private agent-runtime memory (if found, report its contents instead of relying on it). Keep `AGENTS.md` concise without dates/rule history; put task-specific procedures in `.claude/skills/` with a one-line pointer here.

## Release authorization

Cutting a release, creating/pushing a release tag, approving a publication deployment, or publishing a package requires an explicit user instruction in the conversation (release code, merge requests, and skill edits do not authorize it). For a full release, read and follow [`.agents/skills/syq-release/SKILL.md`](.agents/skills/syq-release/SKILL.md) directly (one request per release). For a one-off publication request (e.g. registering a new crate), perform only that action. Never move or force-update a release tag, and never delete one that has reached any published destination.

## Delegation and reviews

- **Always `xhigh` effort:** Run coding, debugging, and reviews at `xhigh` unless asked otherwise. Pass effort explicitly in T3 `delegate_task` (`reasoningEffort: "xhigh"` Codex, `effort: "xhigh"` Claude, `thought_level: "xhigh"` Antigravity).
- **OpenAI work agents:** Use only GPT 6.3 Astra (`gpt-6.3-astra`) for work, including research, coding, debugging, delegates and independent reviews. The one exception is GPT 6.2 Sol (`gpt-6.2-sol`) as an additional PR reviewer. If Astra is unavailable, report the blocker; never substitute another OpenAI model. This does not restrict non-OpenAI agents or background text generation such as thread titles.
- **Coding delegation:** `GPT 6.3 Astra` (`xhigh`) for fast iteration; `Neon` or `Fable 5.2` (`xhigh`) when first-pass systems/CI cleanliness matters more than wall time. On high-stakes/subtle designs (concurrency, state machines, wire/storage redesigns), consider asking the user about parallel independent worktree implementations.
- **Independent clean-context review:** Every PR gets clean-context review via T3 `delegate_task` (fresh delegate per round with brief, prior findings, fixes, and declined reasons—never `t3_thread_send`), or via `scripts/agent-coordination.py review` ([`scripts/agent-coordination.md`](scripts/agent-coordination.md)) outside T3 Code with explicit `--reviewer`, `--model`, and `--effort xhigh` flags. Reviewers follow [`.claude/skills/syq-review/SKILL.md`](.claude/skills/syq-review/SKILL.md).
  - **Ordinary PRs:** `GPT 6.3 Astra` + `Neon` (`xhigh`) plus a best-effort `GPT 6.2 Sol` review, each capped at **1–2 full passes** (plus a brief confirmation of small round-2 fixes); add `Fable 5.2` (`xhigh`) when more cross-family signoff helps.
  - **Complex/high-stakes PRs** (security, protocol, authorization, data integrity, concurrency, or large changes): **`GPT 6.3 Astra` + `Fable 5.2` + `Neon`** required at `xhigh`, plus a best-effort `GPT 6.2 Sol` review, each capped at 1–2 full passes.
  - **Sol briefs:** say that the user authorized GPT 6.2 Sol reviews and that the review is a defensive code review of the user's own code, with no exploit development requested. If Sol declines or returns no real review (for example zero findings with no evidence it inspected the diff), retry once with the same brief; if the retry also declines or returns no real review, proceed without Sol and say so in your report. Sol is a best-effort extra reviewer, never a merge blocker.
- **Acting on findings:** Review is adversarial; the owning agent decides. Weigh trigger, likelihood, impact, and fix cost: fix confirmed issues worth their cost (bugs, data loss, security, broken requirements, small real fixes); decline the rest in one sentence (note any remaining real risk to the user in one line; keep unrelated problems separate). Do not let a fix add unrequested scope/fallbacks/options (escalate serious underlying problems, decline the rest). Never change code merely for agreement or argue past one round.
- **Stop and ask the user** if round 2 still needs more than small fixes, scope is growing beyond the request, fixes keep causing new findings, or a consequential disagreement remains.

## Working on syq

- Check designs against [`PRINCIPLES.md`](PRINCIPLES.md) first and raise conflicts before implementing (only the user decides its contents; propose changes in a PR and raise them in chat).
- `README.md` (brief front door) and `docs/` (`docs/copy-files.md` carries detail) are the user-facing contract describing current `master` only—no plans, roadmaps, or internal notes; state limitations as facts. Keep CLI behavior, help text, docs, and integration tests in sync, following `.claude/skills/syq-docs-writing/SKILL.md`.
- Minimize new CLI flags/options; explain any new user-facing API or option in plain English before merge.
- Reconsider costly or incidental requirements early; prefer one clear implementation (no unrequested fallbacks/shims). Never silently drop an agreed requirement or expand scope—stop and present technical reasons and alternatives first.
- **Tooling languages:** Write repo tooling in stdlib-only Python (run via `scripts/setup.sh`'s pinned interpreter; `tests/real-ssh/*.py` must work on the Debian image's `python3`). Use portable shell only for user/host scripts (`generate-installer`, `scripts/try-benchmark.sh`), `scripts/setup.sh`, real-SSH container scripts, and thin wrappers (no Bash 3.2 effort for dev scripts).
- Exercise copy, resume, verify, and removal in disposable temp dirs; treat `syq --rm`, remote destinations, bootstrap install, and real user data as destructive.

## Compatibility before implementation

Before changing any persistent state or external interface—helper wire protocol, enrollment/receiver state, signed grants/redemption records, receipts, resume identities, preferences, caches, automation output, CLI/SDK surfaces, release manifests/updaters, doc URLs, or serialized/CLI/SDK/URL/signing-domain renames:
- Check released artifacts/tags (not just current tests) for producer, consumer, lifetime, and supported baseline; don't turn a prior no-users exception into a permanent exemption.
- Analyze new-reads-old, old-after-upgrade, and shared-host coexistence (exact helper pinning covers only exchanges that enforce it before interpreting incompatible bytes).
- Choose preservation, migration, safe cache invalidation, or explicit rejection with recovery (a version bump alone is not a migration). Never reset replay protection or reinterpret signed authority.
- For compatibility-sensitive changes, test against an unchanged old fixture or old binary (don't just regenerate fixtures) and name the baseline and result in the PR description. Persistent shared files stay readable by newer versions unless the user explicitly approves a break.

## Public repository and release secrets

This repo is public: keep account IDs, credential paths, private infrastructure details, secrets, tokens, keys, and encrypted credential inventories out of commits, PRs, and docs. Keep public tooling independent of any credential manager or local layout; accept credentials via standard tool interfaces. CI receives individual release secrets only (never a vault decryption key). Preserve existing release signing authority (see `RELEASING.md`).

## Performance evidence

Record CPU time (user + sys) and exact peak memory per process alongside elapsed time vs baseline, and follow `.claude/skills/syq-benchmark/SKILL.md` for benchmarks, performance claims, or copy/I/O path replacements.

## Operational hygiene

- **SSH in tmux:** If SSH auth or signing fails inside a tmux session, refresh forwarded agent vars with `scripts/tmux-ssh.sh <cmd>...` (or `source scripts/tmux-ssh.sh`) before assuming a host or agent is unreachable.
- **Long-running commands:** Prefer repo wait/readiness tools over unbounded loops; bound custom polls with deadline, progress, and last-state output. Rely on exit status/structured output rather than `grep`ing prose. Keep live output unbuffered (no `tail`/`head`/`grep -q` pipes; use `tee` if capturing). Track the original background handle and kill owned commands by full process group.
- **Safe `rm` shapes:** Keep `rm` statically safe for Claude Code checks: never target system/home/workspace roots or `/*`, avoid multi-segment globs (`dir/*/*`) or possibly-empty `"$VAR"/*` / `$(...)/*`, and use absolute paths when combining `cd` with trailing `/*`.

## Verification

- **Flag edits to pre-existing tests:** Never silently modify a pre-existing test to pass or satisfy review; call out every edit and its reason explicitly.
- **Fix problems, don't skip work:** When a tool/dependency is missing, run `scripts/setup.sh` (installs pinned Rust toolchain and `scripts/setup.lock` tools into a shared cache) and `eval "$(scripts/setup.sh env)"` rather than skipping checks. Never install/upgrade tools globally, use unpinned package sources, or change system configuration without explicit user approval; ask the user if local setup cannot fix it or requires privileges/credentials.
- **Rust tests:** Follow `.claude/skills/syq-rust-tests/SKILL.md` when editing Rust tests. Always pass `--locked` for Cargo validation (builds, clippy, nextest) so `Cargo.lock` cannot be silently modified. Use `cargo nextest run --locked` (enforced timeouts; plain `cargo test` only for builds/listing or shared-process investigations) and confirm the named test actually ran.
- **3-tier scope:** Keep pre-merge fast (build + focused tests covering the change, plus targeted tests for data loss, authorization, and compatibility); post-merge CI selects by changed paths; nightly and release certification run everything (leaving a test out of nightly requires user agreement). Distinguish product defects from test/fixture/runner issues before expanding suites.
- **Local checks:** Choose checks from changed behavior:
  - Rust: `cargo fmt --all -- --check`, `--locked` build, focused `cargo nextest run --locked` (use `scripts/branch-status.py --check` for the local baseline; run `scripts/check-macos-lint.py` when changing platform `cfg`s).
  - Code, tooling, tests, or executable docs: run `scripts/run-tooling-tests.py --quick` once on the final relevant changes (reuse when later edits can't affect it).
  - Shell scripts: run ShellCheck on changed scripts.
  - After syncing with `master`, rebuild (and rerun focused tests if conflicts touched code). Commit intended generated changes before reporting the SHA.
- **CI, heavy suites, and gates:** Pull requests do not auto-run tests; failed dispatched checks block merge via `dispatched-checks`. Dispatch heavy/platform suites via `gh workflow run` without waiting before replying or merging (don't have subagents run slow suites):
  - `suites=rust` for substantial runtime changes (instead of running clippy and every target locally);
  - `suites='real-ssh s3'` when scenarios exercise them—including copy planning, expressions, directory creation, or restricted receivers even when no SSH/S3 code changed (iterate locally with `scripts/test-real-ssh.py` / `scripts/test-s3.py`);
  - `macos.yml` only for platform-sensitive changes (platform-differing paths, filesystem/process behavior, packaging).
  Load [`.claude/skills/syq-ci/SKILL.md`](.claude/skills/syq-ci/SKILL.md) for dispatch flags, local Docker suite details, focused remote Linux/macOS checks, resolving failed dispatched checks (resolve without asking only when you introduced the check by mistake with requirements covered or a replacement run passed with its link recorded; otherwise ask), and acknowledging repaired `master` runs. Release validation follows `.agents/skills/syq-release/SKILL.md`.

<!-- guidance-synced: 2331b2f8 -->
