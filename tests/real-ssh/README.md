# Real-SSH integration tests

This suite runs the candidate syq build through live OpenSSH clients
and servers. Docker Compose creates three containers on an internal network:

```text
runner --SSH--> source --SSH--> destination
   |                              ^
   +----------- enrollment ------+
```

The source and destination have separate filesystems, homes, host keys, sshd
processes, and network namespaces. The runner generates a new test-only client
key for every invocation. Only its public key enters the endpoint containers;
the source has no independent destination credential. A successful default
direct transfer therefore exercises the entry key that syq hands to the source
for its connections to the destination's restricted receiver.
The destination's network namespace also rejects one dedicated TCP port with a
real firewall rule; a transfer aimed at that port must automatically fall back
to SSH data connections. At ten more ports, its firewall lets in only answers to
what the destination has sent, as one that opens nothing but SSH does; data must
get past it over UDP.

Run the suite from any syq checkout:

```sh
scripts/test-real-ssh.py
```

The core suite's cases form groups that need nothing from each other. The runner
gives each group a lab of its own and runs up to six at once, or fewer on a
small machine; `--jobs` changes that. It prints a group's output when the group
ends. A failed case ends its group, and the other groups still run. With
`--jobs 1`, every case runs in one lab, in order.

To iterate on particular cases, list their names and select them by any part
of the name, or skip cases the same way. The run keeps the suite's shared
setup and final checks:

```sh
scripts/test-real-ssh.py --list-cases
scripts/test-real-ssh.py --case 'relaying between two SSH endpoints'
scripts/test-real-ssh.py --skip-case 'shell completion'
```

Shell functions that more than one case calls are defined before the first case
in `scenarios.sh`. Four of them set up what earlier cases leave for later ones,
such as this machine receiving as `@laptop`, an enrollment on the destination or
connections kept open: `receive_on_laptop`, `continue_after_forward_copies`,
`receive_unattended` and `continue_after_receiving`. A few cases also build on
files from earlier cases of their group: if a selected case fails before its own
checks, add those. A subset is for iteration: run the whole suite when it is
relevant to a change.

When you add a case, put it in the group it builds on. Start a new group with the
line `# The cases from here on run in another lab.` when the case takes long, so
that no group holds up the end of the run.

Full nightly and manual `ci.yml` runs build the lab image once, then run the
core suite, the benchmark suite below, and the alternate SSH profile as
parallel jobs on GitHub's Linux runners. The core suite includes the storage
and metadata checks. The alternate profile skips the cases listed in
`max-sessions-1.skip`: cases unaffected by the destination limit, and workflows
that require concurrent sessions on one connection. New cases run in both profiles. After merges that
change the code or these tests, `after-merge.yml` runs the core suite in both
profiles on `master`. Pull requests do not run these suites.

The suite also runs a pinned local S3 server fixture on the runner: PGSTY Silo,
a maintained fork of the MinIO server. Storage checks approve
requests through the return connection and disconnect receiving before uploads
and downloads finish. They also copy between the source and a bucket from the
runner, which signs the source's storage requests over its SSH session, and
between the destination and a bucket from the source, with the runner
approving and signing as the source's receiving machine. Neither server has
storage credentials. To run only these checks:

```sh
scripts/test-real-ssh.py --suite storage
```

To check metadata reconciliation and interrupted or failed copies over SSH and
TCP, without running the other scenarios:

```sh
scripts/test-real-ssh.py --suite metadata
```

These checks inspect remote contents, modes, ownership, timestamps, ACLs,
xattrs, and hardlink relationships directly after recovery.

The host runner is a Python script. Run it with the Python installed by
`scripts/setup.sh`.

Use the alternate destination sshd profile to exercise syq's fallback from a
rejected multiplexed worker channel to independent SSH connections. The
native fallback cases keep their files below syq's 4 MiB multiplexing threshold
and require evidence of both a rejected real OpenSSH multiplexed attempt and a
successful `ControlPath=none` retry:

```sh
scripts/test-real-ssh.py --profile max-sessions-1 \
  --skip-cases-from tests/real-ssh/max-sessions-1.skip
```

OpenSSH normally hides this condition by opening an independent connection
inside the original client process. In this profile, the test's thin `ssh`
wrapper gives only multiplexed destination workers a failing `ProxyCommand`.
The live control socket is still tried over real SSH, but OpenSSH's internal
fallback returns 255 so syq must issue the independently authenticated retry.
All successful connections continue to run through `/usr/bin/ssh`.

Approved-account uploads and downloads also run in this profile, with larger
files and overlapping independent SSH data connections. The requester-config
fixture disables idle helper prewarming only for its completion calls in this
profile: a ready helper would occupy the sole session needed by its later shell
commands. Other workflows requiring
concurrent sessions run only in the default profile; those cases are listed in
`max-sessions-1.skip`.

The first build downloads the pinned Rust toolchain image, Debian packages, and
Cargo dependencies. Test execution itself uses only the Compose project's
internal Docker network: no ports are published and no real SSH configuration,
agent, keys, homes, or remote hosts are used. The destination service alone gets
`NET_ADMIN`, solely to install the test's port-specific firewall rules.

Endpoint binary stores (`~/.local/lib/syq`) start empty. The suite copies a
file to each endpoint using the source build, exercising automatic executable
upload over real SSH, and checks that the helper landed in the store and not in
the old `~/.cache/syq/helpers`, before the remaining scenarios reuse those
helpers.

The source sshd permits remote Unix socket forwarding for named return transfers
(OpenSSH 7.8 and later also require remote TCP forwarding permission). The destination
keeps forwarding disabled. Only the destination lets root, and toor, another
name for user ID 0 listed after root, log in with the lab's key, so a download
from root runs on a real root enrollment; other cases log in as ordinary
accounts. The core runner also hosts a loopback sshd for an
isolated requester account without the laptop's keys. The ordinary-provider case
uses a separate disposable SSH listener that permits local Unix forwarding;
it does not change the other scenarios' forwarding restrictions. Return scenarios cover
copies from independent source shells without a forwarded agent, encrypted TCP
workers dialed by the laptop, explicit SSH data, TCP interruption and resume, destination
background startup through persistence, `--root` traversal refusal, unconfined
`--cwd` paths, conflicting names, offline ownership and explicit receiver replacement, reconnection after killing the owned SSH
transport, recovery after a server heartbeat times out while the client is
paused, and stopping receiving with persistence. Approval cases cover local
allow/deny, one-use IDs, disconnect and settings cancellation, and explicit
automatic approval. An isolated D-Bus notification service exercises the real
Linux `notify-send` client with Allow, Deny, dismissal, unexpected actions, and
service failure; only Allow starts a copy. This does not exercise a particular desktop's visual
layout or the macOS dialog.

SSH authorization cases cover laptop return connections and ordinary SSH
providers, requester-side aliases and identity selection, separate ProxyJump
account approvals, and reuse by native `ssh`, `scp`, `sftp`, and `rsync`. They
check command status and interruption, session and remembered approvals, scope
isolation, and provider disconnects. The three-server case checks that one
approval sets up the source's enrollment and copies between two other servers,
that a dry run sets nothing up and a denial changes nothing, that the source's
enrolled receiver runs the copy and sends TCP and SSH data directly to the
destination's, that the requester checks the destination's results, that the
copy outlives the laptop, and that killing the requester stops it on the source.
A second three-server case has an ordinary SSH provider approve such copies: its
prompt says it can't confirm which server asks, the first approval enrolls the
source, a dry run or denial changes nothing, a saved choice selects it, each of
two provider logins gets only its own decision, and an upload that selects the
provider asks for account access instead.
The download case also enrolls the destination's root account: its receiver
reads a file only root can read, while an upload to root and a copy between
servers to root started on the runner are refused before anything is asked or
written to root's account. An approved upload to toor is refused once its
enrollment session reports user ID 0, before anything reaches toor's home.

Source-shell remote copies also cover cached helper reuse, bootstrap after a
missing or unexecutable helper, a delayed approval relay before Hello, and
remote-home tilde paths alongside literal `./~` paths.

Revocation and resume are exercised with both encrypted TCP and restricted SSH workers.

The smoke suite also checks that pooled helpers keep the spawning command’s
`SendEnv` values, while direct sessions and restarted persistence use the new
values. A remote wrapper records one test variable and executes the candidate
helper, so the check exercises real OpenSSH environment forwarding.

The smoke suite currently covers rejection of a restricted destination that
overlaps the receiver's SSH control plane, source-side direct coordination with
automatic restricted-destination enrollment over encrypted TCP with an approved
congestion algorithm, firewall-triggered fallback to restricted SSH workers,
explicitly selected restricted SSH data channels (including receivers with long
account-home paths for both SSH modes), destination-side coordination through
the reversed constrained-agent edge, and an explicit local relay. Every path
uses real SSH for control and bootstrap, and the suite compares the complete
source and destination manifests afterward. Mapping checks cover file and stdin
manifests across these routes, more than 1,024 mapped destinations, chunked
manifest delivery, nonrecursive directory entries, verification, timestamp
skipping, and named receiving destinations.

Range-transfer checks also copy a large file with a 64-request pipeline and
2 MiB requests with average bandwidth pacing over TCP and SSH, then through
source, destination, and local coordinators. Batch overrides also run through
a restricted receiver. Each result is compared byte for byte with the original.

The experimental streaming path also runs over TCP and SSH, with push, pull,
source/destination coordination and a local relay. Each streaming copy has a
25-second deadline and is compared byte for byte, including a signed receiver.

This suite is outside `cargo test`. Use the
[verification guidance](../../AGENTS.md#verification) to decide when a change
needs the full suite or focused tests, and run it before cutting a release.
For release preparation, use
`scripts/release-readiness.py v<version> --check-ssh` after committing: it records
successful default-profile validation for the complete clean tree, reusable
across an identical-tree merge. See `RELEASING.md` for the evidence rules.
A failure retains public logs
under `target/real-ssh.*`; the ephemeral private key is always removed.

The default suite also runs interactive Bash, Zsh, and fish completion checks
in disposable PTYs. They verify that the detail view shows metadata while
completion inserts only the pathname. To run the Bash check locally:

```sh
python3 tests/real-ssh/test-completion-display.py --syq target/debug/syq
```

The shell dependencies are installed only in the test image.

The source-shell remote-copy checks use working source SSH without an approval
request, then discover the authorizer automatically when the source has no key
or agent. Explicit `--auth-from @laptop` uses the same
route; `--auth-from ssh` fails without
those source credentials and creates no approval request. The automatic cached
helper case still needs just one destination SSH connection. The checks cover local approval despite automatic local receiving, denial,
direct TCP, cached and missing helper startup, a second approval during slow
SSH setup, preview/verification, protected destination authority files,
unreachable data ports falling back to direct SSH, explicit SSH data with temporary
forced keys, key cleanup preserving unrelated authorized_keys contents, and
revocation followed by an approved retry.

The benchmark-script integration checks run separately:

```sh
scripts/test-real-ssh.py --suite benchmark
```

Run these when changing `scripts/try-benchmark.sh` or interfaces it uses, such
as CLI arguments, results JSON, tuning output, or cancellation. They exercise
push and pull with synthetic workloads and scratch paths containing spaces
and quotes, plus cancellation cleanup that preserves unrelated files. They use
the lab's debug binary to check correctness, not measure performance. This
suite uses the default SSH profile and does not run the core scenarios.

The default core suite retains the transfer and receiving checks. It collects
source and destination manifests concurrently and runs the three isolated
shell-completion checks concurrently. The runner reports image-build time
separately from lab startup and test execution.


Return command scenarios exercise local Allow/Deny even under automatic copy
approval, literal arguments, command working directories beyond the copy root,
binary stdout/stderr larger than pipe buffers, exit codes and signals, missing
programs, sender interruption, receiving shutdown, process-group cleanup, and
execution after reconnect. The D-Bus fixture also verifies separate command
notification titles and Allow/Deny behavior. macOS UI rendering is not tested
by this Linux container suite.

The default lab also builds a second executable with a distinct development
identity from synthetic Cargo package metadata and a different return wire
version. It checks return copies, commands, and automatic or explicit remote
authorization from that different PATH build.
The receiving connection still uses its own pinned helper. Raw path arguments,
inherited result descriptors, output bytes, and exit status are checked across
the handoff. Unsupported mapping copies still fail with a terminal result;
the local handoff test separately checks that stdin is not consumed before exec.

Ignore-source regressions compare copies from matching and different builds
using piped rules and a named FIFO with a single writer. They check ordered
patterns, reinclusion, and protection of ignored destination entries during
pruning, plus piped filters with automatic and explicit remote authorization.

Multiple-profile checks keep a pending copy and an approved command alive while
another profile is added, changed, and stopped. They verify independent copy
roots and approval decisions, then connect a second isolated client to the same
server account: distinct names receive successfully, a duplicate name is rejected,
and retrying that failure preserves the healthy profile.

Desktop approval checks verify that compact prompts keep the destination or
command prominent and preserve escaped remote text through the notification
service. Full copy limits and permission details remain available through
`persist receive pending`; macOS also offers Details and Back buttons.

The disposable runner also checks privileged copies before dropping to its
normal test user: foreign-owned partials are replaced without modifying their
inodes, requested final ownership still works, and `--insecure-links` permits
foreign-owned symlinks in typed local paths. No host files are used.

The persistence cases establish receiving with `persist connect` without a copy,
verify that repeating it preserves a pending approval and the service process,
and check that it respects disabled receiving. An ephemeral connect establishes
forward SSH without creating a return service or enabling durable persistence.
Network interruption and heartbeat
expiry cases verify automatic recovery and successful subsequent copies.

The suite also revokes an enrollment while two restricted copies are writing,
checks that both fail without publishing their files, and verifies that a fresh
enrollment can resume their partials.

For receiver-state compatibility against an unchanged v0.5.2 binary, run
`python3 tests/receiver_identity_compat.py target/debug/syq /path/to/v0.5.2/syq`
from the repository root. It accepts the official release or a clean build of tag
commit `fd2b17c642e6`, checks its version and build identity, and uses disposable
local sockets and state. It also checks that reconnect probes send only Ping
to an unresponsive old connection without displacing it, and that readiness
checks verify the identity of the registered receiver. Dirty baseline builds
are rejected.

The OpenSSH 8.8 enrollment case uses a checksum-pinned OpenSSH 8.8 build for
both clients, the laptop agent, and a second destination server, and repeats
on an RSA-only server. It checks that a dry run does not enroll, SSH and TCP
copies, rejection of an untrusted destination key, forced-command confinement,
and that repeating enrollment keeps the receiver's state. The unchanged
v0.7.1 state fixtures are exercised by the Rust tests, which check that
released enrollments are never read or changed.

The login-key case enrolls the destination with each kind of login key: key
files, passphrase-protected and agent-only keys in the agent, FIDO keys
through the agent with the lab's test provider (with and without touch, with
a PIN, and with the device unavailable), and a certificate login. It checks
that keys which cannot sign, such as keys added with `ssh-add -h`, are refused
before anything is installed; that a stored build others could change, or
one that is not exactly this build, is never started; that a new login key
replaces only the trusted
signer; that a connection opened before a refresh cannot start a new copy
while a copy running through it finishes, with workers that join it after
the refresh; and that replacing the destination directory, as a remount
does, needs no new enrollment.
