# Developing syq

## Set up a checkout

Install Git, [rustup](https://rustup.rs), and a C compiler (on macOS,
`xcode-select --install`; on Debian or Ubuntu,
`sudo apt-get install build-essential curl git`). Then, in a fresh clone:

```sh
git clone https://github.com/greaber/syq.git
cd syq
scripts/setup.sh
eval "$(scripts/setup.sh env)"
```

`scripts/setup.sh` checks those prerequisites, installs the Rust toolchain
from `rust-toolchain.toml` with rustfmt and clippy, and installs the tools
pinned in `scripts/setup.lock`: ShellCheck, jq, mdBook, uv, Python,
Node.js, and cargo-nextest. Downloads are checked against the pinned SHA-256
sums; uv installs Python using the checksums built into the pinned uv. Tools
are kept in
`~/.cache/syq/tools` (or
`$XDG_CACHE_HOME/syq/tools`) and shared by every checkout; set
`SYQ_TOOLS_DIR` to use another directory. Running the script again installs
only what is missing.

The `eval` line puts the pinned tools first on `PATH` in the current shell;
repeat it in each new shell. It also sets `UV_PYTHON` to the pinned Python, and
`NEXTEST_DOUBLE_SPAWN=0`, which stops nextest from starting a second copy of
itself before every test and saves a large share of its CPU; suspending a
nextest run with Ctrl-Z can then occasionally hang it. Pass tool
names to select only some of them, for example `scripts/setup.sh env python jq`.
CI runs the same script.

## Build and try a remote copy

```sh
cargo build --locked --release
./target/release/syq cp data --to server --into /tmp/syq-dev-copy
```

Use test data and a disposable destination. Run `./target/release/syq`
explicitly to test your build. Source builds upload their running executable
for SSH copies, so the remote OS, CPU, and system libraries must be compatible.
Rebuild after edits and rerun the copy. Each build identity gets its own
directory in the server's `~/.local/lib/syq`, and syq does not remove them, so
delete old ones when you are done. Source builds do not support self-update.

## Choose official helpers

The development protocol changed after v0.12.0. While the package version
still names that release, this tree rejects both build settings that would
claim its identity. Use the published release on both machines or
[build matching source helpers](#another-platform-with-your-own-helpers).
During this period, the optimized Nix build from a clean Git checkout has
the same development identity as a Cargo build of that commit. Nix and Cargo
identify uncommitted changes differently. Commit changes before mixing build
methods across machines.

From compatible release source, compile with
`SYQ_HELPER_RELEASE` set to `v` plus the version in `Cargo.toml`:

```sh
SYQ_HELPER_RELEASE=vX.Y.Z cargo build --locked --release
```

The release must exist, and your source must be compatible with its protocol
and shared state. Use unchanged release source unless you have checked that
compatibility; matching the package version alone is insufficient. Helpers are
verified with the included public key.

Unset `SYQ_HELPER_RELEASE` and rebuild to return to self-upload. Keep
`SYQ_RELEASE_BUILD` unset for custom builds; release packaging uses it.

## Another platform with your own helpers

Build the same source on both machines, including any uncommitted edits.
Compare build identities, then select the remote executable:

```sh
./target/release/syq --build-identity
ssh server /home/me/syq/target/release/syq --build-identity
./target/release/syq cp data --to server --into /tmp/syq-dev-copy \
  --syq-path /home/me/syq/target/release/syq
```

The identities must match exactly. Rebuild both sides after edits.
Use `--no-bootstrap` if the matching executable is on the remote SSH `PATH`.
The rsync spellings are `--rsync-path` and `--syq-no-bootstrap`.

## Direct server-to-server copies

Follow the [remote-copy prerequisites](docs/remote-to-remote.md#what-you-need).
The first copy enrolls the destination account automatically, and the next
copy after a rebuild installs the matching receiver. To enroll explicitly:

```sh
./target/release/syq receiver enroll hostB
./target/release/syq cp --from hostA --srcs-in data \
  --to hostB --into /tmp/syq-dev-copy
```

Each build identity installs its own receiver in hostB's
`~/.local/lib/syq`, and refreshing keeps the enrollment's keys. Use
`receiver list` and `receiver revoke ID` to remove access when finished; add
`--via hostA` if management needs a jump host.

Enrollment uploads your executable by default, so it must run on the destination.
A build selecting official helpers installs the released receiver instead.
`--syq-path` selects ordinary SSH helpers, not this receiver. For incompatible
platforms, run from a compatible machine or use `--coordinate-at local` with
matching SSH helpers to relay through your machine.

## Source archives and debugging

A source archive uses its packaged Git revision as its build identity, even
after edits. Use a Git checkout for custom changes that need distinct identities.

For an optimized build with symbols:

```sh
CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release
```

The same override works with `python -m pip install ./sdk/python`.
`cargo build --locked` includes assertions and overflow checks at optimization
level 1, without debug information. Panic messages still name the file and
line; backtraces show function names only. For file and line numbers in
backtraces, set `CARGO_PROFILE_DEV_DEBUG=line-tables-only`; for debugger
variable information, set `CARGO_PROFILE_DEV_DEBUG=full`, and for easier
stepping also `CARGO_PROFILE_DEV_OPT_LEVEL=0`. BLAKE3 remains optimized at
level 3.

## Reproduce a release binary

Install [Nix](https://nix.dev/install-nix) and check out the release tag on the
same OS and architecture as the published executable:

```sh
nix --extra-experimental-features 'nix-command flakes' build .#release --no-update-lock-file
cmp result/bin/syq /path/to/downloaded/syq
```

Use a tag containing `flake.nix` and `flake.lock`. The lock pins the toolchain
and libraries; `Cargo.lock` pins Rust dependencies. `result/bin/syq.gz` is the
compressed asset. Add `--rebuild` to compile again and compare with the first
output. Editing source or lock files changes the reproduction inputs.

The recipe trusts downloaded build tools and cached dependencies. It embeds
the public verification key and requires no signing credentials. See
[code integrity](docs/security.md#code-and-transport-integrity) for the trust boundary.

## Reproduce a Python distribution

Check out the Python release tag (`sdk-python-v<version>`) on the same OS and
architecture as the wheel:

```sh
nix --extra-experimental-features 'nix-command flakes' build .#python-dist --no-update-lock-file
```

Compare the wheel in `result/` with the downloaded PyPI file using `cmp`.
Use Linux x86-64 to compare source archives. Add `--rebuild` for a fresh build
and comparison. The tag must contain the `python-dist` recipe.

`flake.lock` pins the build environment, `sdk/python/uv.lock` pins maturin,
and `sdk/python/native-source.json` pins the native source. Installing a source
archive uses maturin and does not require Nix.

## Before a pull request

Choose checks using [AGENTS.md](AGENTS.md#verification). For Rust changes,
the usual baseline is:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
scripts/test.py -p syq --lib
```

Code gated to one platform, such as tests that only run on Linux, can leave an
unused import or other warning on another. `scripts/check-macos-lint.py` runs
the clippy check above for macOS on any host, without a macOS SDK. It adds the
macOS standard library and clippy to the pinned Rust toolchain if they are
missing.

Run `scripts/test.py` from the checkout. On Linux it builds with the host's
Cargo cache, then discovers and runs the tests without Internet access.
It needs a local Docker Engine that preserves host user IDs, iproute2 and
util-linux with unprivileged user namespaces enabled. Rootless Docker and
Docker with user ID remapping are unsupported because they can leave test
files the host user cannot remove. Docker runs the binaries with the host's system
libraries and tools. Tests for bind mounts, deep paths and sparse files
use a separate network namespace on the host. A setup failure stops the
run. The first run may download a pinned base image and build dependencies.
If `unshare` reports `Operation not permitted`, check whether the host permits
unprivileged user namespaces and mounts. Ubuntu's AppArmor policy can restrict
these even when Docker works. Use a Linux VM that permits them for testing
if your host does not. The test scripts do not change host policy.

```sh
scripts/test.py
scripts/test.py --test local remote::a_copy_waits_less
scripts/test.py --profile full
```

On macOS this runs native nextest without network isolation. Direct
`cargo nextest run` and `cargo test` also use the host network. Use
`scripts/test.py --help` for the supported nextest options.

Nextest runs each Rust test in a separate process. Tests time out
at two minutes, with five seconds to stop before forced termination; the
remaining tests still run. The settings live in `.config/nextest.toml` and
apply on Linux and macOS. Plain `cargo test` does not enforce these timeouts.

A plain `scripts/test.py` leaves out the S3 integration tests in
`tests/s3.rs`. After a change that can affect S3, run
`scripts/test.py --profile s3`, with test names to narrow it down.
`--profile full` includes them in a complete run. GitHub runs them after merges
that change S3 code or these tests, and in the nightly run.

Run integration tests for the affected behavior. Use
[`scripts/test-real-ssh.py`](tests/real-ssh/README.md) for SSH integration and
`scripts/test-s3.py` for isolated tests against a local S3 server (PGSTY Silo,
a maintained fork of the MinIO server). On Linux both the S3 client and
server share a loopback-only network. On macOS the client runs on the host.
To test another provider, run
`python3 tests/object-storage/check.py target/debug/syq` with
`AWS_ENDPOINT_URL_S3`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
and `SYQ_TEST_BUCKET` set. It creates and removes a unique test prefix in the
existing bucket. See `python3 scripts/benchmark-s3.py --help` for
benchmark options.

For another Linux test command such as an SDK check, install its dependencies
first, then run it with `scripts/test_network.py`. For example, in the Python
environment containing the built SDK and its test dependencies, run
`scripts/test_network.py python -m unittest discover -s sdk/python/tests`.
The same command on macOS runs the tests natively.

On Linux `scripts/test_network.py` also runs benchmarks against local servers,
so that they don't use up the host's ports. `--s3` starts the storage server
above beside your command, and `--rtt 50` gives the network a 50 ms round trip.
See `--help` for examples.

Repository tooling tests run with `scripts/run-tooling-tests.py` after
`scripts/setup.sh` and `eval "$(scripts/setup.sh env)"`. The full runner executes
every `test-*.py`, `test-*.sh`, and `test-*.cjs` file directly inside `tests/tooling/`,
plus `tests/rsync-compat/harness_test.py`. Use `--quick` for the inexpensive group
that needs no builds or external services, or `--group NAME...` for the groups
that CI selects by changed path. The runner keeps each test's output
visible and reports all failures. Use `--list` (optionally with `--quick` or
`--group`) to see what it will run. To isolate a single file, use
`scripts/test_network.py python3 tests/tooling/test-test-network.py`.
On Linux the runner isolates each test's network. Cargo dependency downloads and registry package
assembly run outside isolation. Run the full suite from a clean checkout.

Add ordinary tooling tests to that directory and to a group in `GROUPS` in
`scripts/run-tooling-tests.py`; `tests/tooling/test-tooling-discovery.py` fails
until every test has a group. No workflow change is needed. Python tests can import `ROOT` and `SCRIPTS` from
`support` to locate the checkout and import production tooling. Docker, Nix, and
platform-specific suites such as Homebrew retain their own setup and CI entry points. Benchmarks
and release operations live outside the discovered test directory.

For docs, run `python3 scripts/check-doc-links.py` and build with the pinned mdBook.
The published site defaults to the latest stable release, with tagged versions
and `master` available through the documentation selector. Archives start at
v0.2.0, the first release containing the mdBook sources. Each version uses its
own documentation and search index. Existing unversioned links to pages only
available on `master` redirect there. The latest selector option follows the
unversioned site URL. Stable pages declare that URL as canonical and appear in
`sitemap.xml`; older releases and `master` carry `noindex` metadata and a notice
linking to stable. They remain available through the selector and direct links.

To build the complete site, fetch release tags and run
`python3 scripts/build-doc-site.py` with mdBook and the GitHub CLI available.
It writes to a fresh `target/doc-site/` directory; use `--dest-dir` to choose
another directory. The build reads published stable releases from GitHub and
uses the current checkout for the `master` preview. Run
`python3 tests/tooling/test-doc-site.py` and `node --test tests/tooling/test-doc-selector.cjs`
to check version selection and navigation.
The Pages workflow rebuilds on documentation changes and after release
publication. A manual run on a task branch produces an artifact without
deploying it.

After CLI changes, update and check the command tables:

```sh
cargo build --locked --bin syq
python3 tests/cli_reference.py target/debug/syq
python3 tests/cli_reference.py --check target/debug/syq
```

The updater preserves prose outside marked blocks. Add sections for new commands
and update the advanced-key tables as needed. The help integration test checks coverage.

## Machine-facing completion commands

Shell adapters use `syq completion __complete SHELL INDEX -- WORDS...` or
`syq completion __complete-bash REPLACEMENT -- LINE`. `INDEX` is the zero-based
cursor-word index; `WORDS` are dequoted words including `syq`. `REPLACEMENT`
is Readline's current fragment and `LINE` ends at the cursor. These entry points
are for the generated adapters and are omitted from user help.
