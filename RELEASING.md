# Releasing syq

Releases are deliberately fail-closed: all four binaries, a matching signing
key, a protected release environment, and the Homebrew tap must be configured
before a tag can publish anything. The workflow uses a draft until every file
is uploaded and checked, then publishes it once. Enable GitHub's immutable
releases setting so published assets and tags cannot be changed afterward.

The Python SDK shares the version of the syq release it pins and uses
`sdk-python-v*` tags. Its registry setup and release procedure live in
[`sdk/RELEASING.md`](sdk/RELEASING.md).

## One-time repository setup

1. Rename the existing GitHub repository to `greaber/syq` and make it public;
   do not delete and recreate it. GitHub redirects old repository web and Git
   URLs after a rename. Create a public `greaber/homebrew-tap` repository; the
   formula will be written to `Formula/syq.rb` there.
2. Create a GitHub Actions environment named `release`. Add required reviewers
   and restrict deployments to release tags. Keep the default workflow token
   read-only; the workflow grants write permissions only to its release job.
3. Enable immutable releases, artifact attestations, branch protection for
   `master` without required status checks, dependency review/Dependabot, secret
   scanning, and a ruleset that restricts creation, update, and deletion of
   `v*` tags to release maintainers. GitHub's ruleset signature rule applies to
   commits, not annotated tag-object signatures; the release workflow checks
   the latter explicitly through GitHub's tag verification API.
   The repository's selected-actions policy permits GitHub-owned actions and
   the exact full-SHA
   `rust-lang/crates-io-auth-action@3268eb413133e2960fa4ae0e963ca76380c54cd9`
   reference used by `release.yml`, while continuing to require full-SHA pins
   and deny verified actions generally. This narrow exception lets the release
   exchange GitHub OIDC identity for a crates.io credential without broadening
   the Actions trust boundary beyond the one official Rust action it needs.
4. Each release publishes five crates: `syq-expr`, `syq-proto`, `syq-rooted`,
   `syq-tune`, and `syq`. Trusted publishing cannot create a crate, so publish
   a first version of each new crate to crates.io manually, at a version below
   the next release's so that the release workflow still publishes that one.
   Then add a GitHub trusted publisher to each of the five crates for
   repository `greaber/syq`, workflow `release.yml`, and environment `release`.
   Do not put a long-lived crates.io token in GitHub secrets. After the first
   automated publication succeeds, enable trusted-publishing-only mode on each
   crate and revoke the bootstrap token.
5. Create a dedicated SSH deploy key for `greaber/homebrew-tap`. Install its
   public half on that repository with write access and supply its private
   half as `HOMEBREW_TAP_DEPLOY_KEY` in the protected `release` environment.
   Keep this key scoped to the tap repository.

<a id="encrypted-release-inventory"></a>

## Release credentials

Credential storage and provisioning are managed separately from this public
repository. No local credential manager is required to build or test syq.

The GitHub Actions release environment needs two secrets:

- SYQ_RELEASE_SIGNING_KEY_PEM_B64: a base64-encoded Ed25519 private PEM key
  used to sign release manifests.
- HOMEBREW_TAP_DEPLOY_KEY: an SSH private key whose public half has write
  access to the Homebrew tap.

The repository variable SYQ_RELEASE_PUBLIC_KEY contains the matching
base64-encoded raw Ed25519 public key. Official builds embed this verification
key. Provision these individual values using your credential-management tools;
never give CI a key that decrypts a broader credential store.

Automated crates.io publication uses GitHub OIDC. A local crates.io token is
not needed for that workflow.

Keep protected backups of release signing authority. Do not regenerate the
signing key as a recovery shortcut: installed clients trust the existing key,
and changing it requires a migration plan. The tap deploy key can be rotated
by replacing the public deploy key and its matching environment secret.

## Signing releases from the Linux server

GitHub authentication and tag signing use separate credentials. The server's
GitHub CLI login handles HTTPS pushes and API operations. The private SSH tag
signing key stays on the maintainer's Mac and is made available to a trusted
server session with SSH agent forwarding; it is never copied to the server,
the repository, the encrypted release inventory, or GitHub Actions.

Connect from the Mac with agent forwarding enabled for that session:

```sh
ssh -A user@host
```

On the server, confirm that the forwarded signing key is visible before
creating a tag. The expected fingerprint is public and can safely be checked
into this maintainer documentation:

```sh
ssh-add -l -E sha256 | grep -F 'SHA256:y3++huNJminuTLAOkyb635Vohfph9TfrzbtmVzM0dk0'
gh auth status
```

Release CI also verifies tag signatures against this key in
`scripts/release-tag-signers`; GitHub verification by another signer is not
sufficient. A tag-key rotation must update that public allowlist.

Configure each fresh clone once to use the public half of that forwarded key:

```sh
git config --local gpg.format ssh
git config --local user.signingkey \
  'key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIISayu4yojryfTmgi9qKUTlNkWkwNfVmA0GyVjbhHCQK'
git config --local tag.gpgSign true
```

Agent forwarding lets the server request signatures for the duration of the
connection, so enable it only for a trusted release host rather than globally.

## Agent-driven releases

An explicit user instruction in the conversation authorizes an agent to perform
a release. For a full release, the agent reads and follows the
[release skill](.agents/skills/syq-release/SKILL.md) (which leaves implicit
invocation disabled) through preparation and repair PR merges, CI, tag
creation, publication, eligible environment approvals, and verification without
repeated user confirmations. Release-related code, merge requests, and skill
edits do not authorize publication; a one-off publication request authorizes
only that specified action. Validation and repository protections still apply.

## Cutting a release

Start with `scripts/release-readiness.py v<version>` (add `--json` for automation).
Exit 0 means the candidate is ready for preflight, 1 means work is missing, and
2 means inspection failed. Readiness and preflight check the same preparation,
evidence, and CI requirements, so a ready candidate passes those parts of
preflight. The report includes the candidate SHA, remote master, local real-SSH
evidence, all three CI certifications, and next actions. Apart
from `--check-ssh` and the macOS lint described next, it is read-only. It never
tags, publishes, dispatches CI, or merges a PR. If the requested tag exists,
inspect `release-status.py` and resume or verify that release rather than
preparing another version.

Until `macos.yml` certifies the candidate, readiness also runs
`scripts/check-macos-lint.py`. It runs the macOS suite's first step, clippy on
every Rust target, for Apple Silicon on any host: about a minute from a cold
build. It adds that target's standard library and clippy to the pinned Rust
toolchain when they are missing, downloads the locked crates, and writes build
output. No macOS SDK is needed: C and Objective-C sources get a compiler that
writes nothing, which is safe because checking never links. Code gated to one
platform, such as an import that only Linux tests use, fails there as it would
on the macOS runner. A lint failure is listed before the SSH and CI items. When
its errors are in syq's own code, repair them through a PR and use the repaired
commit as the candidate, so no validation is spent on one that cannot pass.
`ci.yml` runs the same lint as its `macos-lint` job, so any lint failure there,
in syq's code or in a dependency build script that needs a real C compiler,
fails the full run and blocks certification just as `macos.yml` would. A lint
that cannot run at all only warns in that job, and readiness lists it last; it
does not hold up validation. The macOS suite remains the release gate: the lint
skips C warnings and runs no tests.

For an already-prepared version with matching evidence, start at step 2. A new
release request does not require another preparation PR or another test run.

1. Update the version in `Cargo.toml`: `version` under `[workspace.package]`
   and the four exact `=<version>` requirements of `syq-expr`, `syq-proto`,
   `syq-rooted`, and `syq-tune` under `[workspace.dependencies]`. Run
   `cargo check` to refresh `Cargo.lock`, then run the normal locked checks to
   validate it. Finalize the
   `Unreleased` entry in `CHANGELOG.md` with the version and release date,
   checking it against the changes since the previous release. Use that entry
   to write the curated introduction and breaking-change notes in
   `.github/release-notes/v<version>.md`; the release workflow prepends that
   file to GitHub's generated contributor and change list. Merge the version
   and release notes through the protected branch. Peer compatibility is
   the immutable release identity, so there is no separate protocol number to
   maintain. Native command changes must also be classified in
   `sdk/python/native-api.json`. A feature may use the `follow_up` disposition
   so its merge is not blocked on SDK work, but `scripts/check-python-api-sync.py`
   and the tag workflow refuse a release until every follow-up is resolved.
   Run proportionate local checks for the preparation changes, then commit.
   Run `scripts/release-readiness.py v<version> --check-ssh` for the local
   live-OpenSSH release check. It exercises all three coordinator placements
   in isolated containers and records success only for a clean, unchanged
   checkout. Evidence records the commit, complete Git tree, default profile,
   host, Docker/Compose versions, and completion time under the shared Git
   directory's `syq-release/real-ssh-inputs/`. Evidence can be reused across
   worktrees and release preparation when only the syq package version or
   recognized prose changes. Executable documentation is checked separately and
   does not invalidate the SSH lab. Source, dependencies, tests, workflows, and
   other build inputs must match. Older full-tree receipts
   remain readable. Dirty runs cannot certify a release. A deliberately rerun
   check invalidates its earlier receipt before execution, so failure cannot leave stale success.
   These are local maintainer records, not portable CI certificates. An
   independent clone needs its own check. `scripts/test-real-ssh.py` remains
   available for development checks without release recording.

2. Once the release commit is the exact `master` tip, start the release binary
   builds and source-crate validation while the test suites run:

   ```sh
   gh workflow run reproducible-builds.yml --ref master
   ```

   Pin that commit as the release candidate. Later merges into `master` do not
   block its release; consider a newer candidate only for important changes,
   such as a significant bug fix that should ship now. Keep the pinned checkout
   and its existing runs rather than synchronizing it automatically.

   Start this once per release candidate and track the returned run with
   `gh run watch --exit-status`. These four platform builds need no publication
   credentials. The signed-tag workflow reuses a successful manual build from
   the exact same master commit, including its platform smoke tests and validated
   source crate. Before publication, it checks that the crate bytes match a fresh
   package from the tag. It waits if that build is still running. Missing or expired artifacts cause fresh
   builds; a changed candidate needs its own builds. A failed candidate stops
   publication. Investigate before deliberately retrying its failed jobs with
   `gh run rerun <candidate-run-id> --failed`; successful platform jobs remain
   reusable. Once the candidate passes, rerun the failed publication jobs. Failed validation can
   therefore waste a build, but cannot publish it. This does not add builds to
   ordinary pushes. Artifacts remain available for seven days.

   Check for existing full validation on that commit before starting more tests:

   ```sh
   candidate=$(git rev-parse HEAD)
   scripts/verify-release-ci.py greaber/syq "$candidate"
   ```

   A successful full nightly or manual run is reusable. Each workflow records a
   `release-certification` job only when all its release suites were selected
   and passed. Green selective runs with skipped suites do not qualify. The
   verifier requires the latest push or manual run of each workflow on the
   candidate or an eligible first-parent ancestor, from this repository's
   `master`, to succeed and carry that certificate in its current attempt.
   `scripts/release_test_inputs.py` permits reuse only across changes to the syq
   version in Cargo.toml/Cargo.lock (the workspace version, with the workspace
   crates' requirements and lock entries moving to the same version) and
   recognized prose: root project
   guides, changelog, release notes, and Markdown under docs except the executable
   examples in mappings.md, automation.md, and commands/map.md. It compares all
   remaining committed inputs. Changes to those examples require successful
   focused documentation tests on matching inputs, while native/platform
   certification remains reusable. If that focused evidence is missing, the
   verifier requests `ci.yml` with `documentation_only=true`. Routine version,
   changelog, and release-note preparation does not change executable examples
   and needs no repeated suites. The report names the tested commits. A newer
   failed or pending run is never hidden by earlier successful evidence. Runs made before
   certificates were introduced need a fresh manual run.

   If evidence is missing, dispatch only the workflow that needs it (all three
   commands are shown here):

   ```sh
   gh workflow run ci.yml --ref master
   gh workflow run rsync-compat.yml --ref master
   gh workflow run macos.yml --ref master
   ```

   If the latest run is still running, wait for it instead of starting a copy.
   A failed latest run must be investigated and repaired or rerun; an older
   success does not override it. Follow the runs side by side and start on the
   first failure when it happens: a macOS build or lint failure ends `macos.yml`
   within minutes, while `ci.yml` takes about half an hour. Manual runs select
   every suite. After the needed runs succeed, repeat verification and run the
   read-only preflight:

   ```sh
   scripts/verify-release-ci.py greaber/syq "$candidate"
   scripts/release-preflight.py v0.1.9
   ```

   It accepts a clean task branch or detached checkout at the pinned candidate,
   provided that commit remains an ancestor of the live remote `master` tip.
   Fetch current master for the ancestry check without moving the candidate
   checkout. The local coordination branch may remain stale. It also requires matching local
   real-SSH evidence; curated release notes; no pending Python
   API follow-ups; matching Cargo metadata; successful `rust`, `sdks`,
   `macos`, `linux-arm64`, and `conformance` checks on the certified commits;
   all three full-suite workflow certifications; an SSH tag-signing key registered with
   GitHub; the selected-Actions allowlist; the protected `release` environment,
   tag policy, variables, and secret names; and absence of the tag or version
   from GitHub, from each of the five crates on crates.io, which must already
   exist there (setup step 4), and from the Homebrew tap. It makes no local or remote
   changes. Do not wait for candidate binary builds once these checks pass:
   the tag workflow waits for the candidate binaries and source crate. Then create and push a signed annotated tag matching the package
   version. Its signing key and email must be configured on your GitHub account
   so GitHub reports the tag-object signature as verified:

   ```sh
   git tag -s v0.1.0 -m 'syq 0.1.0'
   git push origin v0.1.0
   ```

3. Approve the protected `release` environment once. The same protected job
   publishes the release and updates Homebrew, so the deploy key is never
   exposed to an unapproved job and a second approval adds no distinct trust
   boundary. The workflow
   first verifies that the annotated tag's signature is valid and that it
   directly targets the workflow commit, that this commit is reachable
   from protected `master`, that the `rust`, `sdks`, `macos`, `linux-arm64`,
   and `conformance` checks all succeeded on its certified commits, and that
   all three full-suite workflow certifications succeeded. It then uses `flake.lock` and
   the pinned Nix recipe to build static GNU Linux x86-64/ARM64 binaries and
   native macOS Apple Silicon/Intel binaries once per target, with deterministic
   gzip and zstd archives. The embedded public key must
   match the repository variable. It reuses the candidate binaries and source
   crate when available; otherwise it builds the binaries and compiles the
   source crate in parallel. The protected publishing job repackages it
   without compiling and requires byte-for-byte equality with that validated
   artifact before any permanent publication. `cargo publish --no-verify`
   later uploads from those same locked inputs without repeating compilation.
   The job installs the actual generated installer and Linux x86-64 artifact
   over loopback HTTPS into a temporary directory, once from the zstd archive
   and once from gzip, and exercises a native copy each time.
   The installer fixture suite remains in CI. Signing the release manifest and
   the separate manifest of zstd archives (Ed25519 over RFC 8785 canonical
   JSON), and exact asset-inventory checks, also finish before publication. The
   job creates provenance attestations, uploads a draft, checks every uploaded
   byte, publishes it, publishes the five matching source crates to crates.io
   with a short-lived OIDC credential (`syq-expr`, `syq-proto`, `syq-rooted`,
   and `syq-tune`, then `syq`, which requires their exact versions), and
   finally updates the tap.
   Once the entire release workflow succeeds, the Python SDK preparation
   workflow opens and merges a pull request for the matching SDK release using
   this immutable syq manifest. The release flow waits for the exact
   merge-commit checks, signs the Python tag, approves its protected environment,
   and verifies PyPI as required phases of the same release. A PyPI outage does
   not roll back already-published syq artifacts; it leaves the release
   incomplete and the idempotent Python workflow is retried from the same tag.
   Track the complete state at any time with:

   ```sh
   scripts/release-status.py v0.1.9
   scripts/release-status.py --json v0.1.9
   scripts/release-timings.py v0.1.9
   ```

   The report correlates the exact tag commit, release runs and pending
   environments, GitHub release state, each crate on crates.io, the matching
   PyPI SDK version, and the Homebrew formula without modifying any of them.
   The timing report
   reconstructs the observable GitHub wall-clock window and the duration of
   each workflow, job, and (in JSON) step. Workflow and job times can overlap
   and should not be added together.
4. Verify one or more downloaded artifacts and exercise all install paths:

   ```sh
   gh attestation verify syq-linux-x86_64 --repo greaber/syq
   curl --proto '=https' --tlsv1.2 -LsSf https://dl.syq.christmas/latest/install.sh -o install.sh
   less install.sh
   sh install.sh --bin-dir "$(mktemp -d)"
   brew install greaber/tap/syq
   cargo install --locked syq --root "$(mktemp -d)"
   ```

If a job stops after creating a draft, inspect that draft rather than
overwriting it. The workflow refuses to reuse drafts. It may safely be rerun
after a fully published release: it downloads every published asset and
requires byte-for-byte equality with the rebuilt release before forwarding the
formula to the tap job. The same rerun validates and compares the source crate again and
requires its SHA-256 to match the immutable crates.io version; a missing
version is published, while a divergent version fails closed.

### Failed tag cleanup and the permanence boundary

A pushed tag is provisional until the release reaches permanent published
state. If an attempt is abandoned before then, do not burn the version merely
because the tag existed: verify that no GitHub release, package-registry
version, Homebrew update, module-proxy entry, or durable attestation exists,
clean any recoverable draft, and delete the exact local and remote tag refs.
Never force-update the tag. Once the cause is fixed, a maintainer may create a
new signed tag for the still-unpublished version from a fully checked `master`
commit.

Once any permanent destination accepts the version, the tag is immutable even
if later publication steps fail. Do not delete or move it. Rerun the idempotent
steps from the same tag when their checks permit it; otherwise repair the
remaining channel without changing published bytes or advance to a new
version. Record the exact tag object, target commit, failed workflow, and every
destination checked whenever deciding which side of this boundary an attempt
is on.

Once the workspace version advances beyond the incompatible release named in
`src/incompatible-release.txt`, the Nix release build sets
`SYQ_RELEASE_BUILD=1` and each platform reports the new tag as its build
identity. Until then the same recipe builds an optimized source binary for
use with matching helpers. Release manifests and published binaries continue
to use the release tag as their sole release identity.

Release builds cache compiled Rust dependencies separately from the executable.
The cache key is the Nix dependency output identity, including the platform,
toolchain, dependency versions/features, and build settings. Source-only edits
and syq version bumps reuse dependencies; the final executable is built from
the selected candidate and smoke-tested. A missing cache builds dependencies
normally. Release optimization remains enabled; debug information is omitted.

## CI scope

Pull requests do not start automated test or documentation workflows, and
branch protection does not require test status contexts. The working agent runs
the proportionate local checks described in `AGENTS.md` and reports exactly
what was verified. A merge does not wait for GitHub to repeat those checks.

Post-merge checks select affected areas: native changes run Linux formatting,
linting, and unit tests, plus directly edited integration-test targets; SDK changes select the corresponding language checks;
rsync compatibility changes run Linux conformance. Explicit macOS source,
or test changes select the Apple Silicon suite. Workflow changes select workflow
lint and orchestration fixtures, without selecting product suites in `ci.yml`. Tooling
changes select their owning test scripts where mapped in `scripts/ci-scope.py`;
unmapped tooling retains the broad tooling checks. Cargo package identity is
checked for packaging inputs and full runs, rather than every tooling edit.
Matching automatic jobs cancel superseded work only when their selected checks
match.

Apart from `ci.yml`, `after-merge.yml` runs the S3 suite and the core real-SSH
suite in both SSH profiles when a push to `master` changes the code, these
suites, or the workflows that run them. One run goes at a time. The last to
arrive waits for it and replaces any other that waits. `after-merge-rust.yml`
does the same with the whole Rust suite on Linux. These runs are not release
evidence.

At 02:17 UTC each day, `ci.yml`, `rsync-compat.yml`, and `macos.yml` run their
full suites if test inputs differ from their last successful nightly run.
The comparison uses the same version/prose exclusions as release evidence;
executable documentation changes still count. The first nightly run executes
all suites, and a failed nightly is retried on subsequent nights. Unchanged
inputs only run the small scope checks. Full runs include SDKs, both rsync
platforms, Linux ARM64, Intel macOS compilation/updater tests, the complete
Apple Silicon suite with its root-only and live-network tests, the disposable
S3 suite, every real-SSH suite and profile, the documentation checks, the
compatibility checks against released binaries, and, in scheduled runs only, the release
builds for every platform. These nightly-only `ci.yml`
jobs are outside `release-certification`, but a failure in any of them fails
the `ci.yml` run, so that run cannot serve as release evidence. Intel compilation/updater checks use unoptimized binaries
without debug information; the shipped release binaries remain optimized.
Focused Intel checks use that same test profile and Cargo cache. Manual runs remain available at any time and are not
cancelled by new pushes.

A release requires successful full-suite certificates from `ci.yml`,
`rsync-compat.yml`, and `macos.yml` for the candidate or unchanged test inputs
under the release-preparation exception above. Version-only preparation does
not automatically rerun native suites; changed dependencies or other build
inputs do. Manual dispatch on master runs full suites unless `documentation_only` is selected. The stable `macos` check
in `ci.yml` represents Intel validation; the separate macOS certificate establishes full
Apple Silicon coverage. Old runs without the required certificates need one
manual certification. Failed latest runs must be investigated, not replaced by
older success.

Cargo caches in CI and release builds prefer a matching platform/architecture,
toolchain, lockfile, and job/build mode. If the lockfile changes, they can reuse
a cache for the same platform, toolchain, and job; Cargo checks the current
locked inputs and rebuilds affected artifacts. This also preserves dependency
builds across package-version bumps. Release builds can restore trusted master
dependency/build caches, but still build and check the shipping identity with
release flags and the configured public key. A cache hit never substitutes
for a test or certificate. GitHub scopes tag caches to that tag; later tags can
reuse master caches, not earlier tag caches. Source-package identity testing
extracts and compiles the crate once, using a separate reusable target directory.
It clears only syq's own build outputs before compiling: normalized archive
mtimes cannot prove unchanged source or VCS identity across cached packages.

Release and publishing jobs install the tools pinned in `scripts/setup.lock`
afresh on every run instead of restoring them from a cache. `scripts/setup.sh`
verifies a download's checksum but trusts a tool that is already installed, so
a restored cache would bypass that check. The downloads are small.

The checked-in classifier uses each push's exact diff. Documentation-only
changes select no test jobs unless a document is consumed by a test or
generator. Unknown paths fail safe by selecting every affected suite. Manual
workflow runs select everything. Documentation site checks and deployment also
happen only after a relevant change reaches `master`, or on manual dispatch.

## macOS signing

The supported install paths use terminal download tools or Homebrew, which
normally do not set `com.apple.quarantine`; unsigned command-line binaries
therefore do not normally trigger the warning seen for browser downloads. The
current workflow does not hold an Apple Developer credential. If syq later
offers browser downloads as a primary path, add Developer ID signing and Apple
notarization in the macOS build jobs before advertising that path.

### Python distribution inputs

Python release preparation runs `scripts/pin-python-native-source.py` after
updating the embedded release manifest. It resolves that release tag to a commit
and records its source-tree hash in `sdk/python/native-source.json`. When
preparing the SDK manually, run that command with Nix installed and the native
release tag fetched, and commit the pin alongside the SDK changes.

`scripts/build-python-dist.sh OUTPUT_DIRECTORY` builds the same artifacts as
the Python publisher. See [reproducing Python distributions](CONTRIBUTING.md#reproduce-a-python-distribution)
for the locked recipe and optional rebuild comparison. Updating the native pin
or build inputs changes future outputs; it does not reproduce packages published
with an earlier recipe.
