---
name: syq-review
description: What to check when reviewing a syq pull request beyond the operator's general review rules - where CI state comes from, performance opportunities, changelog entries, focused reproductions, and pinned review worktrees. Use whenever you review or re-review a syq PR, including as a reviewer started by scripts/agent-coordination.py.
---

# Reviewing syq pull requests

Follow the operator's general review rules first, such as the `code-review`
skill where it is installed. This skill adds what is specific to syq. Your
report is advice to the agent that requested it, which decides what to change.

- Mention performance opportunities you notice, whether or not they block the
  PR or fall within its scope, with the mechanism and a way to measure the
  gain. Startup latency and throughput are core to the product.
- Do not flag a missing `CHANGELOG.md` entry on an ordinary PR. The changelog
  is brought up to date during release preparation.
- Do not run test suites, lints or CI during a review; the implementing
  agent and CI own them. Take CI state from `scripts/pr-checks.py` (without
  `--check`), not from the description. Checks still running do not block
  merge. If a check that matters for the change has not run, say which and
  why, and leave dispatching it to the implementing agent.
- Run code only to examine behavior that no existing test covers, such as a
  focused reproduction of a suspected defect in a disposable directory, and
  build only as that needs. If an existing test looks wrong, report it rather
  than running it.
- A detached review worktree can stay pinned to an old commit after the PR
  branch moves. Resolve the GitHub PR head and the local branch ref before
  reviewing, and state the exact SHA you reviewed and which of them it came
  from.
- Agents may share a GitHub account, and several may review the same commit
  independently. Never treat another agent's review, or a GitHub review or
  comment, as your own earlier review.
