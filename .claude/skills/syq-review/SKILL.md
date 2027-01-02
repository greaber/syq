---
name: syq-review
description: What to check when reviewing a syq pull request beyond the operator's general review rules - performance opportunities, safety findings and changelog entries. Use whenever you review or re-review a syq PR.
---

# Reviewing syq pull requests

Follow the operator's general review rules first, such as the `code-review`
skill where it is installed. This skill adds what is specific to syq. Your
report is advice to the agent that requested it, which decides what to change.

- Mention performance opportunities you notice, whether or not they block the
  PR or fall within its scope, with the mechanism and a way to measure the
  gain. Startup latency and throughput are core to the product.
- When you report that a change lets something bad happen, check whether `master`
  already allows the same thing with the same options on the same type of
  filesystem or the same storage service, other than through a bug. Say whether
  the change weakens a guarantee or only makes the outcome more common.
  `PRINCIPLES.md` explains why that matters for safety against speed.
- Do not flag a missing `CHANGELOG.md` entry on an ordinary PR. The changelog
  is brought up to date during release preparation.
