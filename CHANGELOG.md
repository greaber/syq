# Changelog

User-facing changes are recorded here starting with the release after
[0.5.2](https://github.com/greaber/syq/releases/tag/v0.5.2).
Earlier releases have notes on [GitHub Releases](https://github.com/greaber/syq/releases).

## 0.12.0 — 2026-12-10

Changes since 0.11.0. Syq adds `syq mv`, `syq diff`, `syq manifest`, and
`syq doctor`; replaces `--hash` with `--compare`; streams copies directly
between different S3-compatible storage services with resumable checkpoints;
adds snapshot deduplication (`--link-dest`, `--dedupe`), HTTP(S) downloads,
S3 version pinning, rsync filter rules and `-R`/`--remove-source-files`/`-i`,
Linux receiver sandboxing, and broad memory and speed improvements across
filesystem, SSH, and S3 operations.

### Upgrade notes

- **Install the same version on every machine.** As before, machines running
  different syq versions refuse to work together.
- **`--compare` replaces `--hash` and `--integrity-checking compare=...`.**
  Use `--compare hash` (or `blake3`, `sha256`, `md5`, `xxh3-128`, `size`, or
  the default `metadata`) with `syq cp`, and pass `compare=` instead of
  `hash=True` in the Python SDK. The syq-specific
  `--integrity-checking compare=...` option is removed from both CLI syntaxes;
  `--integrity-checking transfer=...` and rsync `-c` / `--checksum` are
  unchanged.
- **Set-ID bits on replaced files.** When `syq cp` replaces an existing file,
  the new file keeps the old file's setuid bit only if it ends with the same
  owner and its setgid bit only if it ends with the same group, and only on
  trusted local filesystems (ext2/3/4, XFS, Btrfs, tmpfs, overlayfs, ZFS, and
  F2FS on Linux; APFS and HFS+ volumes that enforce ownership on macOS). On
  NFS, FUSE, SMB, and other filesystems, both bits are stripped; inside a
  Linux user namespace on a trusted filesystem, an unmapped owner prevents
  setuid retention and an unmapped group prevents setgid retention
  independently.
- **Streaming bucket `--mapping` collision checks and partial writes.** For
  bucket-to-bucket copies that stream a mapping larger than 65,536 entries
  (or `--mapping -` over 64 MiB), syq checks duplicate destinations and
  file-versus-directory conflicts within a 65,536-entry window instead of
  refusing the whole mapping before copying. Entries targeting the same key
  further apart can overwrite each other, and a planning error encountered
  after copying begins leaves already-copied objects in place. See
  [Copy a mapping between buckets](docs/object-storage.md#copy-a-mapping-between-buckets).
- **Literal `./~` destinations.** A destination starting with `./~` now stays
  literal instead of expanding to the home directory.
- **AWS endpoint-ignore settings.** `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`
  and the profile setting `ignore_configured_endpoint_urls = true` now take
  effect for `s3://` operations (an explicit `--s3-endpoint` still takes
  precedence).
- **Pre-signed S3 download URLs for unversioned objects.** S3 `GetObject`
  requests and pre-signed GET URLs no longer send `If-Match` (verifying the
  response ETag and version ID instead) so edge-cached stores can serve reads
  locally. For an unversioned object, an already-issued download URL can read
  newer contents written to that key until it expires; versioned buckets and
  `--s3-version-id` still pin the version.

### New

- **`syq mv`** moves files, directories, and symlinks locally, over SSH, and
  to, from, or between S3 buckets. Same-filesystem local moves to new names
  rename atomically; other moves record the source listing, copy while
  comparing existing destination files by digest (`--compare`, defaulting to
  BLAKE3 or, between buckets, any stored syq hash or whole-object checksum),
  and remove only listed entries once the entire copy succeeds.
- **`syq diff` and `syq manifest`** compare files or directory trees across
  local filesystems, SSH servers, and S3 buckets (`--compare` with
  `metadata`, `size`, `hash`/`blake3`, `sha256`, and optional `,rehash`, plus
  `--where` and `--json`), and record or verify portable NDJSON digest
  manifests (`syq manifest create` / `verify`).
- **Copy between different S3-compatible storage services.** Name services by
  custom prefixes (`PREFIX://BUCKET[/PATH]`, such as `r2://bucket/prefix`)
  configured with repeatable `[PREFIX=]VALUE` `--s3-*` options or `SYQ_S3_*`
  environment variables, and stream objects directly between services without
  staging to disk. Copies between buckets also save SQLite checkpoints under
  `~/.cache/syq/s3/`: interrupted multipart relays between services reuse
  already-uploaded parts on any provider, and qualifying single-prefix copies
  that plan as they list from AWS general-purpose buckets resume after the
  last completed source key (skipping earlier keys until the next complete
  copy). See
  [Resume a copy between buckets](docs/object-storage.md#resume-a-copy-between-buckets).
- **`--compare`** selects how `syq cp` and `syq mv` compare existing regular
  files (`metadata`, `size`, `hash`/`blake3`, `sha256`, `md5`, or `xxh3-128`;
  `syq mv` accepts digest modes only).
- **Snapshot links (`--link-dest` and `--dedupe`).** `syq cp` can hard-link
  matching regular files from up to 20 earlier local snapshot directories
  (`--link-dest`), and on Linux `--dedupe` shares identical extents on
  reflinking filesystems (such as XFS or Btrfs) when metadata differences
  prevent a hard link.
- **HTTP(S) URL downloads and S3 version pinning.** `syq cp` downloads a
  single `http://` or `https://` URL to a staged local file (following up to
  10 redirects without HTTPS-to-HTTP downgrades), and `--s3-version-id` pins
  single-object S3 copies to an exact object version. Archived S3 objects
  (such as Glacier or Deep Archive) report whether a restore is needed or
  already in progress when read.
- **`syq rsync` compatibility additions:** filter rules (`--exclude`,
  `--include`, `--exclude-from`, `--include-from`, `-f`/`--filter`,
  `--delete-excluded`), `-R`/`--relative`, `--remove-source-files`, and
  `-i`/`--itemize-changes`.
- **`syq find` and `syq ls` enhancements:** `--sort FIELD[:asc|desc]`
  (`path`, `name`, `size`, `mtime`, `depth`), `--limit N`, `--print0` alias
  for `--null`, and `find`/`ls`-only `--where` expression fields
  `xattr(...)`, `has_xattr(...)`, `etag`, `storage_class`, `s3_meta(...)`,
  `s3_tag(...)`, and `has_s3_tag(...)`.
- **`syq doctor`** inspects the local host's open-file limit, TCP statistics,
  SSH and agent reachability, kernel sandboxing support, directory
  writability, and (with `--path DIR`) filesystem details.
- **Linux receiver sandboxing.** As defense in depth for supported
  restricted-receiver roles on Linux, the receiver confines itself in the
  kernel with Landlock (limiting filesystem access to approved paths, or to
  the destination's parent when creating a destination, replacing an exact
  path, or widening directories) and seccomp-bpf on `x86_64` and `aarch64`
  (denying `execve`, `ptrace`, `mount`, `bpf`, `io_uring_setup`, and other
  unnecessary syscalls). A restricted source coordinating a server-to-server
  copy is not confined, and older kernels or restricted containers fall back
  cleanly. See
  [Destination permissions](docs/security.md#destination-permissions).
- **Python SDK:** replaces `hash=` with `compare=` on copy methods and adds
  `sort=` and `limit=` to `find()` and `ls()`.

### Performance

- **Streaming and bounded-memory bucket copies:** copies from AWS
  general-purpose buckets plan and queue objects as listing runs (joining
  listings key-by-key under `--prune` when both sides list in byte order),
  `syq map` lists AWS prefixes in parallel in byte order with bounded
  duplicate tracking, and most `syq cp --mapping` copies between buckets
  stream entries through a bounded queue (directory buckets, `--auth-from`,
  `--into-new`, and overlapping same-bucket copies still load the whole
  mapping; see
  [Copy a mapping between buckets](docs/object-storage.md#copy-a-mapping-between-buckets)).
- **S3 throughput and resilience:** multi-VIP DNS rotation within address
  families, pooled aligned `O_DIRECT` buffers, reusing provider full-object
  `CRC64NVME`/`SHA256` checksums for default timestamp-mismatch quick-checks
  on local-S3 copies, higher per-file download concurrency on Tigris, and
  bounded stall recovery on a single shared connection pool (60-second header
  and body idle timeouts on ordinary reads, 600-second response limits on
  server-side copies and multipart completion, and no header timeout on
  uploads so slow uploads can finish).
- **Filesystem, SSH, and wire hot paths:** zero-copy vectored writes and
  pooled `Response::Block` frame slicing on the TCP wire protocol;
  `SEEK_DATA`/`SEEK_HOLE` sparse extent transport so holes are neither read
  nor transmitted; macOS `getattrlistbulk` and Linux `getdents64` `d_type`
  directory scanning (skipping `fstatat` for ignored entries) and reusable
  APFS clone staging directories; overlapping reads and hashing of large
  uncached files on Linux; compact queued job storage for lower planner
  memory; skipping redundant same-size `ftruncate` calls; local
  cross-filesystem receiver copies for medium files (such as ZFS to XFS); and
  TCP congestion-aware concurrency tuning using OS queueing delay, ECN, and
  retransmission signals.

### Fixes

- Fixed S3 same-service bucket overlap checks for AWS China partitions and
  VPC interface endpoints, destination-absence checks under `--prune` with
  `--if-exists=update-if-older` or `--copy-if`, and rejecting truncated S3
  ordered listings that neither continue nor report completion.
- Fixed S3 batch deletions to send `Content-MD5` and fall back to individual
  deletions when a service returns HTTP 501.
- Fixed macOS S3 `--as` downloads failing with `EACCES` when replacing an
  unreadable destination file.
- Fixed `syq diff` without hashing opening unnecessary hashing-worker
  descriptors under low open-file limits.
- Respected inherited `SIGINT`/`SIGTERM` ignores in Tokio operations and
  retried transient macOS `EPERM` errors during Python SDK process-group
  cleanup.
- Fixed `globset` POSIX character-class handling in S3 expression pushdown
  and updated `serde_json` and other Cargo dependencies for security
  advisories.
- Audited and tightened documentation across guides and command references.

## 0.11.0 — 2026-11-27

Changes since 0.10.1. Syq adds `syq find` and `syq ls` across local
filesystems, SSH servers and S3 buckets (with Python SDK support), copies
directly between an SSH server and an S3 bucket from your own machine,
lowers the Python SDK requirement to Python 3.10+, and delivers broad
performance improvements across S3 and filesystem copies.

### Upgrade notes

- **Install the same version on every machine.** As before, machines running
  different syq versions refuse to work together.
- **Receiving services from before 0.8.0** can no longer report whether a
  copy is in progress, so syq no longer switches them automatically and tells
  you to replace them with `syq persist connect HOST` or
  `syq persist receive on`.
- **Standalone install receipts** now live in `.syq-install.json` beside the
  `syq` executable (installs from before 0.6.0 migrate from
  `~/.config/syq/install.json` on self-update). `syq --self-update` now
  declines to replace a `syq` executable installed by the Python package.
- **Removed `bw-pacing` tuning key.** Under `--resource-limits bandwidth=RATE`,
  local and filesystem descriptor copies automatically split file data into
  requests of at most 125 ms of the rate (at least 512 bytes).
- **Expression `null` logic.** `--where` and `--copy-if` expressions now use
  3-valued logic for unavailable or absent metadata (`null`) instead of
  erroring on comparisons, arithmetic, or pattern checks on `null`. Use
  `is null` / `is not null` instead of `= null` / `!= null`. Directories report
  `size` as `null`.
- **Restricted copy accounting and `--if-exists=keep`.** Restricted copies
  count each requested entry change when accepted (including repeated requests
  after a dropped connection and every name of a multiply linked file under
  `-H`). With `--if-exists=keep`, restricted copies no longer widen existing
  directories included in the copy; `--widen-dirs all` still widens the
  destination directory itself and its parent when needed.
- **Server-to-server build mismatch.** Syq no longer retries automatically
  after a build-mismatch refusal when your laptop's receiver record is out of
  date; rerunning the copy updates the receiver first.

### New

- **`syq find` and `syq ls`** list files and directories locally, on an SSH
  server (`--on HOST`), or in an S3 bucket (`--on s3://BUCKET`), streaming
  output as paths, `--null`, `--long`, or `--json` (`--include` selects
  fields). Supports `--depth`, `--ignore`/`--ignore-from`, and `--where` with
  bare field names.
- **Copy directly between an SSH server and an S3 bucket** from your own
  machine (`syq cp --from server ... --to s3://bucket ...` and the reverse).
  Data travels directly between the server and storage while your machine (or
  `--auth-from @NAME`) signs scoped URLs without exposing credentials to the
  server.
- **`--s3-directory-markers=all|empty|none`** controls which copied
  directories create 0-byte `dir/` marker objects on S3 destinations (default
  `all`).
- **Python SDK:** supports Python 3.10+ (previously 3.13.4+), tags Linux
  wheels for musl as well as glibc systems, and adds `syq.find()` and
  `syq.ls()` streaming wrappers (`FindStream`, `AsyncFindStream`, `FindEntry`).
- **Smaller standalone release binaries and zstd archives.** Standalone
  installers, `--self-update`, `--use-version`, and server helpers prefer
  smaller `.tar.zst` release archives where zstd unpacking is available (with
  gzip fallback) and verify both the downloaded archive and the unpacked
  executable against signed manifests.

### Performance

- **S3 listing and discovery:** parallel prefix listing on large AWS
  general-purpose buckets and directory-based splitting elsewhere, concurrent
  listing of named destination prefixes and pruned prefixes, parallel filtered
  S3 listings, and skipping per-key `HEAD` requests when an S3 destination
  prefix is known empty.
- **S3 concurrency and transfers:** unified `s3-requests` concurrency control
  covering checks and transfers together with automatic backoff on HTTP
  429/503 throttling, immediate failure on permanent S3 errors, single-pass
  pooled uploads, batched storage-authorization signing, streamlined
  single-object downloads, and fewer redundant requests and multipart readbacks.
- **Filesystem and SSH copies:** lower startup latency by keeping SQLite
  tuning history off the startup and small-copy paths and inferring starting
  worker counts from pooled transport-aware history; pipelined destination
  lookups (including for `--where` and `--files-from`); batched parent
  directory reads and hard-link rerun checks; pipelined, chunked final
  directory metadata passes; byte-bounded streamed patch windows; fewer
  read-ahead, open, and close syscalls on local filesystems; and scanning
  sparse ranges for zeros before taking the write gate.
- **SSH setup and teardown:** single bounded SSH configuration query, single
  persistence scope check per command, and single-login revocation through the
  install session.

### Fixes

- Fixed resumed S3 downloads where the direct-write probe could zero the first
  4 KiB of the partial file.
- Fixed S3 delimiter listing gaps and unknown-order destination listings so
  keys skipped after a common prefix or returned out of order are not missed.
- Let `--s3-header` and `--s3-write-header` take precedence over stored
  attributes during S3 metadata updates.
- Descriptor copies now stage into `.FILENAME.syq-tmp.RANDOM` so
  `syq clean-partials` cleans up interrupted descriptor copies.
- Prevented aborted copies from publishing newly read or rechecked patches or
  stalling on bandwidth pacing.
- Bounded persistent SSH master shutdown to 5 seconds and fixed service-switch
  races when stop-if-idle replies arrive late, half-written scope markers, and
  macOS `EINVAL` handling.
- Bounded helper wire replies for small-file batches, directory operations,
  and remote removals so large failure sets cannot overflow a reply frame.
- Fixed hard-link dry-run previews and counts, shell completion after
  `--opt=value`, variadic selectors with an attached `-`, rsync `--files-from`
  error ordering, and constant-time named-destination secret checks.

## 0.10.1 — 2026-11-15

Changes since 0.10.0: clearer help text and documentation.

### Changed

- Help text and messages call the separate set of connections and settings
  that `syq persist on --ephemeral` creates and `--pscope` selects a *scope*,
  replacing "isolated set" and "persistence domain".
- The message for rsync's `--exclude`, `--include` and `--filter` now links to
  [Ignoring paths](https://greaber.github.io/syq/copy-files.html#ignoring-paths)
  in the published guide.

### Documentation

- The Copy files guide moved from `reference.html` to `copy-files.html`; the
  old address is not redirected.
- Fixed a truncated command description, an option `syq cp` doesn't have, and
  a version example that rejected the current release. The list of files syq
  writes now includes the authorization, account-permission and receiving
  identity files.
- Details that belong in reference moved out of the guides, "Copying between
  servers" in the security page is now a table of what each machine holds and
  can do, and repeated caveats appear once.

## 0.10.0 — 2026-11-10

Changes since 0.9.0. Every copy that goes through an enrolled receiver is now
approved from the command alone, downloads that a server starts read through
the source's enrollment, and copies are faster on long links, network
filesystems and trees of small files. This release also fixes the findings
of a pre-release security review and bug hunt.

### Upgrade notes

- **Install the same version on every machine.** As before, machines running
  different syq versions refuse to work together; a copy that finds the other
  side on another version says so.
- **Downloads a server starts with your laptop's approval** (`syq cp --from
  hostB ...` on hostA with `--auth-from @NAME`) now read through hostB's
  enrolled receiver instead of relaying through your laptop. The first such
  download enrolls hostB's account, as uploads already did. hostA must reach
  hostB's SSH port by itself, as for uploads.
- **Copies to and from your laptop** (`--to @laptop`, `--from @laptop`) are
  approved from the server's command; the laptop shows and checks the same
  command. A bandwidth limit is applied once, by the sending side.

### New

- An SSH authorization provider can approve a copy between two other servers,
  with one prompt per copy.
- `--detach`, `--no-tcp-encryption` and `--follow-dst` (to wherever the
  destination's links lead, outside syq's protected paths) work on copies
  through an enrolled receiver. When a copy between two servers finds that
  the destination's receiver runs another version than your laptop expects,
  syq refreshes that enrollment and retries once.
- A copy to a receiving machine prints where its files went.
- Server-to-server copies with many long source names send them over the
  connection instead of the SSH command line.

### Performance

- Large replaced files are compared with requests and block sizes that adapt
  to the link, so long links stay busy and scattered edits send less data.
- Each file's publication round trips overlap the next file's work.
- On network filesystems, files start copying as soon as their directory has
  been created, instead of after the whole batch's directories.
- Workers started while a copy is still planning share the copy's SSH login
  for trees of small new files, and copies through an enrolled receiver share
  one login the way ordinary copies do.
- An idle worker can send the changes for a file another worker compared.
- Under a bandwidth limit, the small-file shortcut is used only when it takes
  at most about a second at the limit, and restricted destinations use it too.

### Security

- A restricted receiver checks a directive's signature before reading the rest
  of it and limits how many unverified sessions one source can hold.
- A copy whose enrollment was refreshed while its session started is refused.
- `--no-tcp` in the approved command is enforced on every restricted route.
- Workers join a receiver's sockets by name in a directory the receiver
  chooses, never at a path the other side supplies.
- Copies through an enrolled receiver cannot write into the folder holding the
  sockets of the account's running copies, and a link planted where syq's
  runtime folders could be no longer blocks restricted copies.
- A hang-up (closing the terminal or SSH session) cleans up like SIGTERM,
  including temporary entry keys and socket folders.
- Smaller fixes to protected symlinks, preview-only dry runs and provider
  start-up. The bundled SQLite is updated for RUSTSEC-2026-0459.

### Fixes

- Restricted copies with many nested new `--mapping` folders, or with
  `--if-exists=keep`, no longer fail partway because a folder was created
  after its contents.
- A folder that cannot be created reports one error instead of two.
- Cancelled S3 copies still remove their unfinished multipart uploads,
  `--prune` keeps S3 download partials, and destination errors name the host.
- Each syq version keeps its own connection to an SSH authorization provider,
  so versions no longer cut each other's requests; the build-mismatch message
  says how to update the provider's service.
- Enrollment records a version cannot use are reported, and fields written by
  newer versions are kept when a record is rewritten.
- Several races that could fail a finished copy, stall `persist off`, or keep
  a waiting approval from ending on Ctrl-C are fixed.

## 0.9.0 — 2026-11-08

Changes since 0.8.0. A server can now copy files from your laptop with its
approval, copies between two other servers need only one approval per copy,
and receiving services switch to new versions more reliably. This release
also fixes the findings of a security review.

### Upgrade notes

- **Copies between two other servers** that a third server starts with
  `--auth-from @NAME` no longer use account approvals. Your laptop approves
  each copy once, and the source server runs it and connects to the
  destination directly; the requesting server gets no access to either
  account beyond that copy. The first copy enrolls the source account, as
  uploads already did. Lines starting `syq-copy-worker-` that earlier copies
  left in `~/.ssh/authorized_keys` grant nothing and can be deleted.
- **SSH authorization providers** (`--auth-from USER@HOST`) can no longer
  approve direct copies between two servers. Use `--auth-from @NAME`, or
  `--coordinate-at local` to copy through the requesting server with the
  provider's access.
- **Persistent SSH connections forward nothing.** Connections that syq keeps
  open after a command, including `syq ssh` with persistence on, no longer
  forward your agent or the port forwards in your SSH configuration, because
  the server could keep using them after the command ends. Use `ssh -A` when
  you need agent forwarding. Connections an older syq opened keep their
  forwarding until `syq persist off`.
- **New `--into` directories follow the umask**, as `mkdir` does, instead of
  always being `0755`. Under the common `022` umask nothing changes.

### New

- `syq cp --from @NAME` copies files from a receiving machine, such as your
  laptop, to the server you run it on. The laptop shows the exact paths and
  asks each time; these requests are read-only and `--auto-approve-root`
  never approves them.
- A rerun that publishes a file now removes the partial files an earlier
  interrupted copy left for it, when nothing has them open for writing
  (Linux local filesystems). Elsewhere, `syq clean-partials` is still needed.
- Shell completion completes directories for `--auto-approve-root`, handles
  quoted words in zsh and fish, and keeps a leading `~`. `--cwd`, `--root`,
  `--auto-approve-root` and `--pscope` expand `~` after `--option=`.

### Receiving and updates

- After an update, `syq persist on`, `persist connect`, `persist status` and
  `persist receive status` switch an idle receiving service from another
  version right away, including one an older syq started. Before, receiving
  could stay on the old version or stop until reconnected.
- Approved account connections no longer keep the old version running after an
  update: a switch ends the ones nothing is using and waits for the rest.
- A switch hands the login it checked over to the new service, so receiving no
  longer goes down if a second login fails, and hardware keys need one touch
  fewer.
- Services started with `--use-version` switch to the installed syq once idle,
  instead of keeping the selected release.

### Security

- Approval prompts show where a request writes, and its warnings, before the
  list of files; quote every name the server supplies; and list paths outside
  the profile's directory and hidden paths first.
- A command on a server checks that the receiving socket belongs to the same
  user before sending anything, and the laptop passes the connection's secret
  on standard input instead of the command line.
- Servers count decompressed data against a shared memory allowance, so small
  compressed requests can't make a receiver hold far more than was sent.
- Other fixes to TCP connection identifiers, revocation of hostA's access, and
  advertised addresses.

### Fixes

- Error messages use the same words as the help, for example for
  `--src-dir LINK` and the `--receiver-max-*` options.
- `syq rsync` prints "skipping non-regular file" on standard output, as rsync
  does.
- Tuning history shrinks to its size limit correctly.
- S3 mappings check their selectors before starting.

## 0.8.0 — 2026-11-06

Changes since 0.7.1. Copies between servers now set up one enrollment per
server account, authorized by your own SSH key. Copies can preserve hard
links, ACLs, extended attributes and more, select files with expressions, and
choose how existing files are handled. Updates of existing files, small files
and network filesystems are much faster.

### Upgrade notes

- **Copies between servers enroll again.** Restricted copying now uses one
  enrollment per server account, and your own SSH login key signs each copy.
  Enrollments made by syq 0.7.1 and earlier are ignored and not listed; the
  first copy sets up a new one beside them, and an older syq can keep using
  the old ones. `syq receiver list` says when old enrollments remain and how
  to remove them.
  `syq receiver enroll` now takes an account, `[USER@]HOST`, instead of
  `HOST:DESTINATION`.
- **Enrollment needs a key login and an ordinary account.** The login to the
  destination must use an SSH key syq can sign with: one in your SSH agent or
  a key file without a passphrase. Password, keyboard-interactive and other
  non-key logins no longer authorize these copies, RSA keys need at least
  2048 bits, and DSA keys are refused. The receiver refuses to run as root.
  These copies no longer require OpenSSH 8.9; the destination needs OpenSSH
  7.2 or newer.
- **Host keys for copies between servers follow ssh.** The coordinating server
  checks the destination's host key the way its own `ssh` would, including
  `Match` blocks, `KnownHostsCommand` and host certificates, and also accepts
  the keys your laptop knows. `StrictHostKeyChecking ask` is treated as
  `accept-new`; set `StrictHostKeyChecking yes` on that server to refuse hosts
  neither machine knows. See
  [how hostA checks hostB's key](docs/security.md#how-hosta-checks-hostbs-key).
- **Renamed and removed options.** Most old spellings now fail with a message
  that names the replacement. Python keywords changed the same way.
  - `--inplace` becomes `--in-place=new` (write only new files at their final
    names) or `--in-place=update` (also update existing files in place where
    syq can vouch for them, and replace the rest). `syq rsync --inplace` now
    means `update`.
  - `--preserve` becomes `--copy-metadata`, which also accepts `times` for
    `mtime`.
  - `--only-new` becomes `--if-exists=keep`, and the hidden `--skip-newer`
    becomes `--if-exists=update-if-older`.
  - `--tcp-plain` becomes `--no-tcp-encryption` (`--syq-no-tcp-encryption` in
    `syq rsync`). It now also checks payloads with XXH3-128 unless
    `--integrity-checking` sets `transfer`.
  - `--receiver-receipt` and the Python receipt types are removed. `--results`
    now works for every copy between servers, without `--coordinate-at local`.
  - `--performance-tuning s3-retries=N` becomes `--s3-retries N`.
  - `syq persist receive on --server` and `--all-servers` become `--connection`
    and `--all-connections`.
  - `--mapping` no longer combines with `--ignore` or `--ignore-from`; leave
    unwanted entries out of the mapping instead.
- **Unchanged files keep their metadata.** In `syq cp`, files whose contents
  already match, and existing directories, keep their modification time and
  other metadata unless `--copy-metadata` selects it, for example
  `--copy-metadata=mtime`. `--if-exists` chooses how existing files are
  handled; the default, `update`, updates files whose contents differ. See
  [choose which existing files to update](docs/copy-files.md#choose-which-existing-files-to-update).
- **`syq map` lists only `src` and `dst`** unless you add fields with
  `--include`, for example `--include kind,size,mtime`.
- **Automation output** now uses schema 4 for ordinary calls and schema 5 for
  stream mappings. Top-level `elapsed_ms` moves to `timings.total_ms`;
  `copying_elapsed_ms` moves to `timings.transfer_ms` for filesystem and S3
  copies. In activity objects, including per-endpoint entries, `elapsed_ms`
  is now `sample_duration_ms`. Receipt fields and records are gone, and a
  copy that fails outright now writes an `error` record. The Python SDK
  exposes the measurements through `Timings`; update the SDK and executable
  together, since older and newer versions reject each other's output.
- **Helpers live in `~/.local/lib/syq`.** Syq keeps the helpers it installs on
  servers, and releases chosen with `--use-version`, in `~/.local/lib/syq`
  instead of `~/.cache`, so servers need a writable `~/.local/lib`. Helpers
  are installed again on first use, and `~/.cache/syq/helpers` can be deleted.
- **HTTPS uses the system's root certificates** for release and helper
  downloads and S3. Minimal Linux systems may need the `ca-certificates`
  package; `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the system roots. See
  [HTTPS certificates](docs/security.md#https-certificates).
- **Interrupted S3 multipart uploads** started by 0.7.1 start over after the
  upgrade, and older versions refuse to resume uploads this version started.
- **Receiving machines:** after you upgrade, a syq copy, `ssh` or `exec`
  command on the receiving machine starts switching its 0.7.1 receiving
  connections in the background once no approval is waiting. A copy running
  through an old connection at that moment can be interrupted. Services
  started by this release follow later executable updates once idle,
  waiting for active copies and commands to finish.
- **Builds from source**, including `cargo install syq` and Python source
  builds, now report their development version, such as
  `0.8.0+dev.0123456789ab`, from `--version` and in results.

### Behavior changes

- A symlink named as a `syq cp` source now stops the copy with an explanation.
  Use `--follow-src` to copy its target or `--src-non-dir` to copy the link
  itself. This includes links matched by shell globs such as `dir/*`;
  `--srcs-in dir` copies the directory's contents and keeps its links as links.
  `syq map` follows the same rule.
- `--auth-from auto`, the default, first tries the server's own SSH login. It
  asks a receiving machine for approval only when that login fails: the key is
  refused, the host key is not trusted, the name does not resolve, or the
  connection is refused. Use `--auth-from @NAME` to always ask.
- `syq cp` no longer changes the permissions of read-only directories you own
  to copy into them; `--widen-dirs rsync` or `all` allows it. `syq rsync`
  briefly widens the directories it copies, as rsync does (`--syq-widen-dirs`).
- Without `--copy-metadata=permissions` (`syq rsync -p`), new files and
  directories follow the destination's default ACL or umask on every route,
  and `syq rsync` keeps read-only source directory modes, as rsync does. When
  permissions are copied, an existing destination directory that is wider
  than its source is narrowed before files are copied into it.
- Ignore rules match paths relative to each selected source directory on every
  route, including S3, and skip named file sources whose names match.
- Bandwidth limits on SSH and TCP copies count bytes sent after compression,
  shared by all workers. A copy relayed through a server limits each direction
  separately.
- Copies on one machine, including onto mounted network filesystems, copy
  changed files whole instead of reading the old file to reuse its blocks;
  copies with a remote syq endpoint still reuse matching blocks. See
  `--transfer-strategy`.
- Copies no longer refuse to start for lack of free space; they start copying
  while still scanning. `--dry-run` shows the space estimate, and a copy that
  runs out of space keeps the files it finished.
- Tuning history uses a new format and a 10 MiB default size, so starting
  worker counts are learned again. Syq 0.7.1 on the same machine ignores the
  new history.
- Relative `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` and `XDG_RUNTIME_DIR` values are
  ignored.
- `--version`, `--help`, `completion` and `persist status --json` exit 0
  quietly when their output is closed early, and 1 when writing fails.

### Copies between servers and receiving machines

- When your laptop approves an upload that a server starts with
  `--auth-from @NAME`, the first approval sets up an enrollment on the
  destination. The server then connects to it directly, and the copy keeps
  going if your laptop disconnects.
- Restricted receivers use the ordinary copy path. They are faster and use
  much less memory, no longer stop near four million files, and support hard
  links, ACLs, extended attributes, access and birth times, sparse files,
  ownership and special files. Approval prompts are shorter, show the
  server's actual syq command, and add a warning line for each such option.
- Pruning on a copy a receiving machine approves uses that machine's
  `--max-delete` as its limit; the server no longer needs its own.
- A server can open SSH sessions to another account by asking your laptop or
  an SSH provider host for approval instead of forwarding your SSH agent: see
  `syq ssh`, `syq persist auth-from` and `syq persist ssh-config`. This needs
  OpenSSH 8.9 or newer. `--pscope` selects an isolated set of connections and
  settings on every `persist` command.
- `--rsh` commands that run `ssh` share and keep connections like the default
  ssh.
- One copy accepts up to 1,024 named sources, including on approved copies.
- Ending the syq command that started a copy between servers stops the copy,
  unless it used `--detach`.
- Receiving no longer redials forever a server that refuses forwarding; it
  names the sshd setting to change. After a rejected login it backs off, and
  `syq persist status` shows why. `persist receive on` no longer fails
  intermittently while the receiving service starts.
- `SYQ_AUTH_FROM` sets the SSH authorization choice for every command run in
  a shell or script. It overrides saved choices, and `--auth-from` still wins
  over it.
- Inside tmux, commands that can use SSH replace an `SSH_AUTH_SOCK` that no
  longer exists with the tmux session's current agent: `syq ssh`, `persist`
  and `receiver`, copies, removals and listings with an SSH endpoint
  (including descriptor and pipe copies), and remote path completion.
- When `auto` asks a receiving machine because this machine's own SSH keys or
  agent did not work, syq first prints one line saying what went wrong and how
  to fix it. Every wait for approval says so at once on stderr, even without a
  terminal. A command queued behind another one says it is waiting for that
  command to finish setting up SSH access.
- A command that starts background connections or receiving says so once and
  names `syq persist off`.
- Receiving services and SSH authorization providers follow updates to their
  executable when idle, preserving their settings. Active copies and commands
  finish first; a login that needs your SSH key waits for a terminal command.
  `syq persist status` shows services waiting to switch and why. Session
  approvals (**Allow**) end at the switch, as at any reconnect.
- Receiving approval prompts warn when mappings can set file permissions or
  group ownership. Automatically approved copies can make these changes
  inside the root without asking.
- A receiving name (`@NAME`) given as a copy source, a `syq rsync` operand,
  or to `rm`, `map` or `clean-partials` is refused instead of being tried as
  an SSH host. Copying from a receiving name explains that the copy must start
  on that machine. Receiving-name errors say which machine runs which command
  and suggest a registered name.

### Copying

- `--copy-metadata=hardlinks,acls,xattrs,atimes,crtimes`
  (`syq rsync -H -A -X -U -N`) preserves hard links, ACLs and extended
  attributes on Linux and macOS, access times, and macOS birth times, and
  `syq rsync -aHAX` now works. `--open-noatime` reads sources without
  updating their access times, and `--sparse` (`syq rsync -S`) writes zero
  ranges as holes.
- `--where` selects files with typed expressions and `--copy-if` decides which
  ones may be created or updated; `syq map` accepts `--where` too. See
  [expressions](docs/expressions.md).
- `syq map --from HOST` and `--from s3://BUCKET` list remote sources.
- `--if-exists` chooses between `update`, `error-if-different`, `error`,
  `keep` and `update-if-older`.
- `--in-place=update` writes only the changed parts of existing files, and
  updates small files in groups.
- `--transfer-strategy` chooses whether to reuse blocks of the existing
  destination file; `syq rsync` accepts `-W` and `--no-W`. `--hash-or-copy`
  compares only the files the strategy would compare, and `syq rsync` accepts
  `-I`.
- `--prune-before` removes extra destination entries before copying, to free
  space.
- `syq --use-version VERSION` runs an exact official release, and
  `--version-is` stops a script unless the invoked release matches.
- Copies report setup, planning, transfer, finalization and total time
  separately, and show a compact timing line. Transfer time and speed leave out
  setup and helper installation.
- An interrupted copy removes its temporary files, except partial files a
  later copy can resume from. A rerun that finds leftover partial files from
  earlier attempts names the `syq clean-partials` command that removes them,
  and `clean-partials` now also removes S3 download partials.
- The TCP check waits a few SSH round trips for an answer instead of a full
  second, and says when file data falls back to SSH. The summary shows data
  reused inside transferred files separately from unchanged files.

### S3

- `--s3-write-header` adds headers only to requests that create objects, and
  `--s3-retries` sets the retry count. S3-to-S3 copies can update content
  headers, user metadata, tags and storage class with `--copy-metadata`.
- Uploads store a BLAKE3 hash of each file, so later `--hash` runs compare
  without downloading, and a file with matching contents but a different time
  is not uploaded again.
- Uploads over HTTPS no longer send request checksums or the signed payload
  hash that 0.7.1 added, and rely on TLS in transit; this cuts CPU use
  sharply. Buckets that require a checksum get Content-MD5, and uploads over
  plain HTTP always send it.
- Bucket-to-bucket copies decide whether a destination matches from syq's
  hashes, full-object SHA-256 or CRC64NVME, and otherwise ETags or stored size
  and time; 32-bit CRCs and SHA-1 no longer count.
- Each request keeps its own retries under throttling and honors
  `Retry-After`. Copies and removals stop after the service stops answering,
  uploads the service received corrupted are sent again, and a missing
  recovery cache no longer stops a copy.
- Permanent version deletions work on Tigris.
- Storage approvals (`--auth-from @NAME`) never sign requests that create or
  delete a bucket, and sign only the headers syq sends or you named.
- Downloads make fewer requests, and planning large S3 mappings is much
  faster.

### Performance

- Fresh local copies scan in parallel and start copying before the scan
  finishes, short copies start faster, and replacing many small files uses
  far less CPU.
- Updating existing files over a remote connection compares files in groups,
  with 64 KiB blocks. In one test, 1,024 changed 16 KiB files at 100 ms round
  trip took 2.7 s instead of 31.9 s. `--hash` keeps the fast paths and, on one
  machine, hashes both sides in parallel.
- Remote copies spend fewer round trips setting up and closing. On slow links,
  workers size their requests from measured completion times and share unread
  work.
- Copies onto NFS, SMB, SSHFS and other network filesystems make far fewer
  requests per file, write in parallel, and start more workers for small
  files.
- Removal and pruning tune their own concurrency and use much less CPU on many
  small files.
- `syq map` uses up to about 40% less memory on large trees, and published
  binaries for Linux and Apple Silicon macOS are 16-20% smaller.
- Files on compressed btrfs are no longer preallocated, so they stay
  compressed.
- Copies use more workers under low open-file limits, and recover when they
  run short of file descriptors or threads.

### Fixes

- A failed copy no longer ends on a progress line that looks like a finished
  copy. A copy refused before it starts shows only its error; one stopped by
  an error ends with a failure notice pointing to the errors above.
- A same-machine in-place copy could leave an existing file empty when its
  fallback write failed, for example on an rclone mount or a full disk.
- Delayed write errors, such as a full NFS export, are reported before the file
  is put in place. In filesystem copies, a source that changes during the copy
  is usually detected before the destination is replaced.
- On Linux ext4, XFS, Btrfs, ZFS and tmpfs, destination blocks syq reuses are
  checked with a read lease, so another program writing them during the copy
  is noticed.
- New files and directories stay private until their permissions are set,
  and metadata changes never briefly widen permissions. In ordinary copies, a
  file another program swaps in during the copy never receives the copy's
  data or metadata; `--in-place=update` and `--as-fd` write into existing
  files. The receiver of a local copy listens only on the loopback interface.
- SSHFS, FAT, exFAT and macOS FAT32 destinations are handled safely: hard
  links and symlink copies work on SSHFS, FAT files with odd-second times are
  no longer copied again on every run, and a replacement on macOS FAT32 no
  longer destroys the target.
- `syq rm` no longer reports failures after removing directories on NFS,
  SSHFS and other FUSE mounts.
- Hangs fixed: several SSH helpers starting at once on macOS, undecodable
  replies from a helper, a crashing worker, and a closed stderr pipe. Remote
  command output on macOS is no longer lost.
- On Linux, long copies keep working when syq is upgraded during the copy.
- Copies keep working, with a warning, when persistent connections or SSH
  connection sharing cannot be used, and SSH control socket directories are
  always private. Installing a helper on a server no longer needs a writable
  cache on your machine.
- Python: `timeout=` holds when a child process keeps syq's output open, and
  mapping callbacks keep per-entry failures separate.
- Dependency updates for TLS advisories RUSTSEC-2026-0346 to 0349 (rustls),
  RUSTSEC-2026-0381 (webpki-roots), RUSTSEC-2026-0382 (rustls-webpki) and
  RUSTSEC-2026-0385 (ctutils).

## 0.7.1 — 2026-09-22

- Strengthen single-part S3 upload integrity by reusing the prepared SHA-256
  checksum for signed payload validation. This lets providers such as Tigris
  reject corrupted payloads even when they do not enforce the additional
  checksum header. It applies to direct and delegated uploads without another
  hashing pass; multipart and MD5-based uploads keep their existing behavior.
- Reduce release preparation time with reusable validation evidence and Cargo
  caches, native builds alongside validation, and Python packaging alongside
  SDK checks. Python wheels reuse the verified native release executables.

## 0.7.0 — 2026-09-22

Changes since 0.6.0. This release adds S3-compatible storage, byte streams and
callback mappings, and new controls for receiving and automatic tuning.

### Upgrade notes

- Native `--connections` / `-j` and `--tuning-options` are replaced by
  `--performance-tuning`, for example `workers=4`. Native `--bwlimit` becomes
  `--resource-limits bandwidth=RATE`. Resource limits can also cap automatic
  concurrency. S3 uses separate `s3-requests`, `s3-objects`, and
  `s3-parts-per-object` counts; `workers` is filesystem-only.
  The corresponding Python keywords changed too. In `syq rsync`, standard
  `--bwlimit` remains, while `--syq-connections` becomes
  `--performance-tuning workers=N`.
- `--verify-only` and `--syq-verify-only` are removed. Use `--dry-run --hash`
  (rsync: `--dry-run --checksum`) to compare contents without copying.
  Differences are planned changes, not a failing exit status; scripts that
  need to detect differences must inspect the results.
- `--progress-json` and `--syq-progress-json` are removed. Native `--results`
  includes progress and final outcomes, with optional rate and ETA estimates.
  Automation uses schema 2, or schema 3 for stream mappings; schema-1 consumers
  must be updated. Use the matching Python SDK with the new executable.
- Native `cp --min-size`, `--max-size`, and the `--via` authorization alias
  are removed. Filter mapping entries to select sizes, and use
  `--auth-from @NAME` for authorization. Native `--only-existing` and
  `--skip-newer` are hidden experimental options that warn when used;
  rsync's standard `--existing` and `--update` remain available.
- Extra payload integrity checks are now opt-in with
  `--integrity-checking transfer=blake3`, independently of encryption.
  Transport authentication, content comparison, resume checks, and required
  storage-provider checks remain active when needed. Mapping entries can
  supply an `expected_hash` to require complete known contents before a staged
  replacement is published; `--inplace` may leave changes on failure.
- Before upgrading receiving machines, stop background services with
  `syq persist off`, including any script scopes. Upgrade both machines, then
  reconnect with `syq persist connect SERVER`. Saved names and directories
  carry over, but former `--approve always` settings now require approval.
  Choose `--auto-approve-root DIR` explicitly for unattended downloads within
  a directory. Older binaries reject the updated preferences; manage them
  with the new binary. See [updating connections](docs/persistence-reference.md#updating-connections).
- The Python SDK now requires Python 3.13.4+. Platform wheels include the
  matching executable and expose the `syq` command. Source installations
  require Rust and a C compiler. JavaScript and Go SDK releases are separate.

### S3 storage and programmable copies

- Copy to, from, and between S3-compatible buckets with `syq cp`; remove
  objects with `syq rm`, including explicitly selected historical versions.
  Support includes pruning, metadata preservation, AWS region discovery,
  custom providers and request headers, and resumable multipart transfers.
  Bucket-to-bucket copies stay within one storage service.
- Use `--auth-from @NAME` to approve S3 work with credentials on a connected
  receiving machine. After storage authorization is ready, that machine can
  disconnect while the server transfers directly to storage. Authorization
  is bounded by its approved lifetime and the provider's credential policies.
- `--src-fd` and `--as-fd` connect local, SSH, and S3 copies to open files and
  shell pipelines. Python `open_reader` / `open_writer` provide managed byte
  streams; `StreamSource` / `StreamDestination` callbacks support generated
  or consumed data across mapping entries with shared transfer capacity.
- Mapping entries can specify destination metadata and expected hashes.
  Failed-entry results preserve those values for retries. Dry-run hash
  comparison reports content differences without changing destination data.
- `SYQ_CP_OPTIONS`, `SYQ_RSYNC_OPTIONS`, and `SYQ_RM_OPTIONS` supply options
  for commands inside scripts without passing those settings to child helpers.

### Receiving, performance, and installation

- Receiving profiles support a hard directory root, a separate automatic
  approval root, and allowed-server selection. Commands and credential
  authorization always require approval. Copies to a named receiving machine
  can use encrypted TCP initiated by that machine, with SSH fallback.
- Filesystem transfers save local tuning histories and reuse starting worker
  counts matched to their context. `syq tuning-cache` inspects and clears this
  history. Remote hints also distinguish known local networks. History stays
  on the coordinator, defaults to a 128 MiB retention target, and can be
  disabled with `SYQ_TUNING_HISTORY=`.
- Automatic tuning prepares and reuses connections, explores startup counts,
  and evaluates changes against current throughput. Compression adapts to
  channel speed. TCP discovery includes IPoIB and uses available macOS link
  speed information.
- Local macOS copies can use APFS cloning. Small-file batching, metadata
  lookup reuse, sparse updates, and transfer-buffer reuse reduce repeated
  work. Removal no longer waits unnecessarily after its last task finishes.
- Release downloads, helper installation, managed Python downloads, and update
  checks use `dl.syq.christmas`, a maintainer-run cache for GitHub release files.
  It records request and location data described in the
  [install guide](docs/install.md#update-check-data). Homebrew installations
  receive update reminders too; `SYQ_NO_UPDATE_CHECK=1` or `DO_NOT_TRACK=1`
  disables reminders.
- Release binaries and Python distributions have pinned reproducible build
  recipes. The documentation site provides separate stable, archived-release,
  and development versions, with command and Python reference pages.

## 0.6.0 — 2026-09-13

Changes since 0.5.2.

Highlights include safer concurrent copies, lower CPU use for large Linux
transfers, and receiving names that remain assigned while a machine is offline.

### Upgrade notes

- Receiving machines now require `@NAME`: use `--to @laptop`,
  `--auth-from @laptop`, `--via @laptop`, and `syq exec --on @laptop`.
  **`--to laptop` now always selects an SSH host**, even when a receiving
  machine has that name.
- Receiving names stay assigned to the same machine while it is offline.
  Before upgrading, stop receiving services with `syq persist off`, including
  any script scopes. Upgrade the commands on both machines, then reconnect
  with `syq persist connect SERVER`. Older commands do not enforce the new
  assignments. To replace a receiving machine, stop its connection and run
  `syq persist destinations forget NAME` on the server. See
  [updating connections](docs/persistence-reference.md#updating-connections).
- Interrupted copies now leave private `.FILENAME.syq-tmp.RANDOM` files.
  Partials from 0.5.2 (`.syq-part.`) are not reused or selected by the new
  cleanup command. Finish interrupted transfers before upgrading if you need
  to preserve their resume progress; otherwise, retry the copy and inspect
  old partials before removing them manually.
- Both `syq cp` and `syq rsync` refuse replacement between a directory and
  any non-directory, even an empty directory. Move or remove the obstruction
  before retrying. Replacements between non-directory types remain supported.
- When an official release bootstraps an SSH helper, it also tries to install
  an independent command at `~/.local/bin/syq`. This can happen during dry runs,
  completion, and background connection setup. Existing commands are kept;
  installation failure does not fail the copy. See
  [automatic installation](docs/install.md#automatic-installation-on-ssh-servers).
- New standalone installations keep their self-update receipt beside the
  executable, normally `.syq-install.json`. Existing receipts in the syq
  configuration directory remain supported.

### Copying and cleanup

- Concurrent copies use separate partial files and check reused blocks against
  the source. A successful retry can leave earlier partials behind.
  `syq clean-partials --dry-run TREE` previews their removal; stop copies before
  running `syq clean-partials TREE`. Remote cleanup uses `--on SERVER`.
- Resume discovery is bounded: directories with more than 256 partials may
  not reuse all of them. Shortened or omitted filename prefixes may also
  prevent reuse. These cases resend data rather than compromising the result.
- Scan or copy errors now prevent pruning. Pruning also protects recognized
  partials, replacement recovery entries, and their parent directories, and
  refuses source overlap it can identify. See
  [pruning rules and coverage](docs/copy-files.md#mirror-a-directory).
- Failed non-directory replacements preserve the previous destination when
  staging fails. Truncated local copies and failed or cancelled range writes
  cannot be published as complete files.
- Native copies now compare fractional modification times at the precision
  suggested by the destination timestamp. This catches more same-size edits
  within a second. `syq rsync` keeps its whole-second file comparison;
  `--hash` (`-c` in rsync mode) checks content regardless of timestamps.
- macOS copies handle directory permission repair more consistently and no
  longer mistake exFAT's unavailable inode count for a full filesystem.

### Performance and tools

- Large transfers on Linux can use substantially less CPU when several workers
  write one file. This benefits TCP and local range copies while keeping
  reception and hashing parallel. [PR #336](https://github.com/greaber/syq/pull/336)
  records the measured CPU savings and copy times, which vary by workload.
  Independent SSH helpers do not share this optimization.
- Local destinations use directory descriptors directly without a loopback
  data connection. Metadata workers are reused between batches, large prune
  plans use less temporary storage, and remote alias checks are pipelined.
- The benchmark script defaults to small SSH uploads, adds an untimed tuning
  warm-up, supports individual tools and explicit syq tuning options, and
  separates total time from copying time. Use `--mode local` for local tests
  and `--warmup off` to skip warm-up.
- Documentation separates task guides from persistence and tuning references.
  Existing documentation heading links are preserved.
