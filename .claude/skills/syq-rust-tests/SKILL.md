---
name: syq-rust-tests
description: Run syq Rust tests with scripts/test.py and set up their fixtures. Use when running, writing or changing a Rust unit or integration test, or debugging a flaky failure such as "Text file busy" or a leftover background service.
---

# Running syq Rust tests

Use `scripts/test.py` from the checkout for every run, including retries.
It builds with the host's Cargo cache and passes `--locked` itself. On Linux
it isolates discovery and execution using Docker and private network
namespaces. On macOS it runs nextest natively with host network access.
If isolation fails, check [the setup requirements](../../../CONTRIBUTING.md#before-a-pull-request)
or report the blocker. Do not retry with raw nextest or disable isolation.

For a single test, pass its full name after `-- --exact` and check that it ran.

```sh
scripts/test.py --test local -- --exact \
  remote::a_copy_waits_less_for_a_data_route_that_did_not_answer_the_last_one
```

See `scripts/test.py --help` for supported options. Use `--cargo-profile release-fast`
for an optimized test build. Some fixtures need debug assertions.

## Test fixtures

Rust fixtures use `test_support::tempdir()` or `test_support::temp_dir()`
from `tests/support/temp.rs` (re-exported by `src/test_support.rs` for unit
tests). These resolve the ambient temporary root before creating fixtures,
so macOS `/var` and other host symlinks do not become paths under test.
Create intentional symlinks inside that root; do not canonicalize product
arguments or add follow flags merely to make a fixture pass. After changing
fixtures, run `scripts/test.py --test temp_paths` to find temporary
directories made another way. For fixtures that must fit Unix socket path
limits, use `test_support::short_tempdir()`. It centralizes the canonical
short-root exception without changing `TMPDIR`.

Create any file that a test or the product code under test executes with
`write_executable` or `copy_executable` from `tests/support/executable.rs`.
They write it in a child process; a file the test process writes itself can
stay open in a process that another thread starts at that moment, so running
it fails with "Text file busy". Nextest gives each test its own process, but
plain `cargo test` shares one, and tests and product code also start
processes from several threads.

A test that starts a background service, such as `persist receive on`, must
stop it even when the test fails (for example with `PersistenceOff` in
`tests/local.rs`); deleting the test's temporary directory leaves the service
running.

## Selection and timeouts

The repository's nextest configuration gives each test a two-minute deadline
and a five-second termination grace period, then continues the remaining
tests. Keep a long test within that. CI uses nextest on Linux and macOS,
including selected ignored tests.

A plain `scripts/test.py` leaves out the S3 integration tests
(`tests/s3.rs`), even when `--test s3` or a test's name asks for them. Use
`scripts/test.py --profile s3` with optional name filters for these and the unit
tests of `src/s3`. `--profile full` includes them in a complete run. After a
merge, `ci.yml` runs them only if `src/s3`, these tests or their helpers
changed. So run them yourself when a change elsewhere can affect S3.

Prefer exact or narrow filters in the `local` target (`tests/local.rs` holds
the shared helpers and `tests/local/<topic>.rs` the tests, named
`<topic>::<test>`); those tests invoke the built binary against temporary
trees.

Reserve `cargo test --locked` for builds, listing or shared-process
investigations. Listing also executes test binaries. On Linux, fetch
dependencies first and keep these investigations isolated with
`scripts/test_network.py cargo test --locked --offline` plus the relevant flags.
