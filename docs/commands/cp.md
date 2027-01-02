# syq cp

Copy files, directories, and symlinks between local paths, SSH servers, and S3
buckets. For examples, start with [Copy files](../copy-files.md).

```sh
syq cp --srcs-in project --to server --into backup --dry-run -v
```

Put source options such as `--from`, `-C`, `--root`, `--src-fd`, `--mapping`,
`--mapping-fd`, and source selectors before `--to` and the placement option.
For a name that starts with a dash, use `./-receipt` or `--src=-receipt`.
Read a mapping from stdin with `--mapping-fd 0`. Both `--mapping -` and
`--mapping=-` read a file named `-`.

For [NDJSON results](../automation.md#writing-results), use `--results-fd 1` for stdout
or `--results FILE` for a new file. `SYQ_CP_OPTIONS` adds arguments through
the [environment](../environment.md).

<!-- CLI: cp -->
```text
syq cp [OPTIONS] SOURCE... [--into DIR | --as PATH]
```

<a id="sources-and-selection"></a>

## Sources and filtering

| Argument / option | Meaning |
|---|---|
| `--src-fd <FD>` | Read raw bytes from an inherited local descriptor (0 for stdin), instead of a source path |
| `--from <ENDPOINT>` | Source endpoint ([USER@]HOST[:PORT], receiving name (@NAME), s3://BUCKET[/PREFIX] or another configured PREFIX://, or an http(s):// URL to download); omitted means local |
| `-C, --cwd <DIR>` | Resolve relative source paths from DIR |
| `--root <DIR>` | Resolve source paths inside DIR and refuse any that lead outside it |
| `--src <PATH>` | Select a named source object (repeatable) |
| `--srcs-in <DIR>` | Select a directory's contents (repeatable) |
| `--src-non-dir <PATH>` | Select a named non-directory source object, such as a symlink itself (repeatable) |
| `--src-dir <DIR>` | Select a named source directory (repeatable) |
| `--src-non-dirs <PATH>...` | Select several named non-directory source objects |
| `--src-dirs <DIR>...` | Select several named source directories |
| `--srcs <PATH>...` | Select several named source objects |
| `--where <EXPR>` | Copy only the non-directory entries that match a source expression; directories are not filtered |
| `--ignore <PATTERN>` | Skip paths matching a gitignore-style pattern (repeatable) |
| `--ignore-from <FILE>` | Read gitignore-style patterns from FILE (repeatable; applied in command-line order with --ignore) |
| `--ignore-from-fd <FD>` | Read ignore patterns from an open local descriptor (0 for stdin or 3 and above). Repeat with distinct descriptors. Rules apply in command-line order with --ignore and --ignore-from. |
| `[PATH]...` | Named source objects (shorthand for --src) |

<a id="destination-placement"></a>

## Destination and mapping

| Argument / option | Meaning |
|---|---|
| `--as-fd <FD>` | Write raw bytes to an inherited local descriptor (1 for stdout), instead of a destination path |
| `--to <ENDPOINT>` | Destination SSH endpoint, receiving name (@NAME), or s3://BUCKET[/PREFIX] or another configured PREFIX://; without a placement option, copy into its starting directory (--into .) |
| `--into <DIR>` | Put selected names inside DIR, creating it if necessary |
| `--into-new <DIR>` | Put selected names inside DIR, which must not exist |
| `--into-existing <DIR>` | Put selected names inside an existing directory |
| `--as <PATH>` | Copy one named source to exactly PATH; a symlink at PATH is not followed |
| `--as-new <PATH>` | Like --as, but PATH must not exist |
| `--as-existing <PATH>` | Like --as, but PATH must already exist |
| `--mapping <FILE>` | Copy entries from a local NDJSON mapping file instead of selecting sources. src paths are relative to -C and dst paths to the --into directory. Cannot be combined with ignore rules. For stdin use --mapping-fd 0 |
| `--mapping-fd <FD>` | Like --mapping, reading once from an open local descriptor at its current position (0 for stdin or 3 and above) |

<a id="copy-policy-and-filtering"></a>

## Updates and deletion

| Argument / option | Meaning |
|---|---|
| `--if-exists <POLICY>` | How to handle existing destination files<br><br>Possible values:<br>- error-if-different: Reject differences detected by the selected comparison<br>- error: Report an error for every existing destination file<br>- keep: Leave existing entries and their metadata alone<br>- update: Update contents when they differ and apply requested metadata<br>- update-if-older: Keep newer destinations; otherwise update differing contents<br><br>[default: update] |
| `--copy-if <EXPR>` | Update only entries satisfying a source/destination expression |
| `--in-place <MODE>` | Write files directly at their final names, with no staging file; interruption can leave them incomplete<br><br>Possible values:<br>- new: Only files the copy creates; an existing file is still replaced through a staging file<br>- update: Also existing files that syq can update where they are, writing only what changed; others are replaced. Anyone who has such a file open can read its new contents, and an interruption leaves it partly updated |
| `--prune` | After copying, remove destination entries the source does not have, within the copied directories; ignored paths are kept |
| `--prune-before` | Like --prune, but remove the extra entries before copying to free space; a later copy failure does not restore them |
| `--max-delete <N>` | With --prune or --prune-before, refuse all removals if more than N are planned |

## Metadata and symlinks

| Argument / option | Meaning |
|---|---|
| `--follow` | Follow symlinks in all the paths you give |
| `--follow-src` | Follow symlinks in the source paths you give |
| `--follow-dst` | Follow symlinks in the destination paths you give |
| `--copy-metadata <FEATURE>` | Match selected source metadata, including on unchanged files (repeatable/comma-separated)<br><br>Possible values:<br>- mtime: Match source modification times<br>- permissions: Preserve permission bits<br>- ownership: Preserve owner and group IDs<br>- specials: Copy device nodes and special files<br>- hardlinks: Preserve hard links between selected regular files<br>- acls: Preserve native Linux or macOS ACLs and permission bits<br>- xattrs: Preserve Linux or macOS extended attributes<br>- atimes: Preserve access times captured before reading<br>- crtimes: Preserve birth times; requires a macOS destination<br>- content-type: Content-Type (S3-to-S3 only)<br>- content-encoding: Content-Encoding (S3-to-S3 only)<br>- content-language: Content-Language (S3-to-S3 only)<br>- content-disposition: Content-Disposition (S3-to-S3 only)<br>- cache-control: Cache-Control (S3-to-S3 only)<br>- expires: Expires (S3-to-S3 only)<br>- website-redirect: Website redirect (S3-to-S3 only)<br>- user-metadata: User metadata, except syq-* keys (S3-to-S3 only)<br>- tags: The complete tag set (S3-to-S3 only)<br>- storage-class: Storage class (S3-to-S3 only) |
| `--widen-dirs <MODE>` | Which directories you own may briefly get the owner permission the copy needs; each is restored afterwards<br><br>Possible values:<br>- none: Never change directory permissions<br>- rsync: Directories the copy includes, as rsync does, but not the directory it copies into<br>- all: Also the directory the copy goes into and the directories above it<br><br>[default: none] |
| `--open-noatime` | Read named source files without updating access times; warn and continue if unavailable |
| `--sparse` | Turn zero ranges written to named destination files into sparse holes |

<a id="integrity-checking"></a>

## Verification

| Argument / option | Meaning |
|---|---|
| `--compare <MODE>` | Compare existing files by size and modification time (metadata), size alone, or digest (hash means blake3)<br><br>[default: metadata] [possible values: metadata, size, hash, blake3, sha256, md5, xxh3-128] |
| `--hash-or-copy` | Compare contents only where the transfer strategy reuses blocks (by default, between different machines) and copy other files whole, even if identical |
| `--integrity-checking <transfer=ALGORITHM>` | [Payload checks](../integrity-checking.md) |

<a id="ssh-and-transport"></a>

<a id="remote-to-remote-transfers"></a>

## Connections and remote execution

| Argument / option | Meaning |
|---|---|
| `--data-via <HOST>` | Carry file data through this SSH host, or . for this machine. Repeat in source-to-destination order |
| `--link <FROM->TO,SETTING=VALUE,...>` | Set transport=auto\|tcp\|udp\|ssh or bwlimit=RATE on one link, e.g. 'src->nearby,transport=tcp'. Use src and dst for the ends |
| `--no-compress` | Disable transport compression |
| `--receiver-max-entries <N>` | Between two servers, refuse a restricted copy that would change more than N destination entries |
| `--receiver-max-bytes <SIZE>` | Between two servers, refuse a restricted copy that would write more than SIZE bytes of file data |
| `--auth-from <auto\|ssh\|@NAME\|HOST>` | Whose SSH access to use for servers (default: SYQ_AUTH_FROM, then the saved choice, then auto):<br>- auto: this machine's own, else a receiving machine's approval for a copy with one server<br>- ssh: only this machine's own<br>- @NAME: access approved by that receiving machine; also authorizes S3 copies<br>- HOST: access approved by an SSH authorization provider, a server holding your SSH keys |
| `--coordinate-at <WHERE>` | Choose which machine runs the copy<br><br>Possible values:<br>- auto: This machine, unless both endpoints are remote; then the source<br>- src: The source endpoint<br>- dst: The destination endpoint<br>- local: This machine, relaying the data through it<br><br>[default: auto] |
| `--rsh <COMMAND>` | Remote shell command (default: ssh); when set, it controls SSH options and agent forwarding |
| `--syq-path <PATH>` | Run the remote syq at PATH instead of syq's automatically installed copy |
| `--no-bootstrap` | Run the syq found in the remote $PATH instead of syq's automatically installed copy |
| `--no-tcp-encryption` | Send TCP data without encryption or authentication; use only on trusted networks |
| `--no-tcp` | Send file data through SSH rather than separate TCP or UDP data connections |
| `--no-udp` | Send file data over TCP or SSH even on long routes where UDP gets through |
| `--tcp-ports <LO-HI>` | Port range that remote machines listen on for TCP and UDP data connections<br><br>[default: 47600-47699] |
| `--tcp-congestion <ALGO>` | Use this congestion-control algorithm for TCP data sockets (Linux only) |
| `--detach` | Return as soon as the copy starts on the server that runs it |
| `--peer-auth <MODE>` | How the server running the copy logs in to the other server; --rsh takes over this choice<br><br>Possible values:<br>- restricted: Let the other server accept only this copy, through restricted copying (see syq receiver); forwards no agent<br>- broker: Let it use your agent for that host and user, with full access to that account<br>- own-credentials: Forward nothing; it must have its own credentials for the other server<br>- full-agent: Forward your whole SSH agent, as ssh -A does<br><br>[default: restricted] |
| `--pscope <PATH>` | Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings |

## S3 connection settings

| Argument / option | Meaning |
|---|---|
| `--s3-endpoint <[PREFIX=]URL>` | S3 API endpoint URL; PREFIX=URL sets it for PREFIX:// buckets (repeatable; also SYQ_S3_ENDPOINT, and for s3:// AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL) |
| `--s3-region <[PREFIX=]REGION>` | S3 signing region, used as given (otherwise syq asks AWS where the bucket is); PREFIX=REGION sets it for PREFIX:// buckets (repeatable; also SYQ_S3_REGION) |
| `--s3-profile <[PREFIX=]NAME>` | AWS shared configuration/credentials profile; PREFIX=NAME sets it for PREFIX:// buckets (repeatable; also SYQ_S3_PROFILE) |
| `--s3-header <[PREFIX=]NAME: VALUE>` | Add a header before signing every S3 request; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_HEADER; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-retries <[PREFIX=]N>` | Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries); PREFIX=N sets it for PREFIX:// buckets (repeatable; also SYQ_S3_RETRIES) |
| `--s3-version-id <ID>` | Read one exact source object at this S3 version |
| `--s3-write-header <[PREFIX=]NAME: VALUE>` | Add a header to S3 requests that create or replace objects; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_WRITE_HEADER; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-directory-markers <MODE>` | Which directories get 0-byte dir/ marker objects on an S3 destination<br><br>Possible values:<br>- all: Create 0-byte dir/ markers for every copied directory (preserves empty directories and directory metadata)<br>- empty: Create 0-byte dir/ markers only for copied directories with no selected entries beneath them (before --if-exists/--copy-if)<br>- none: Create no 0-byte dir/ markers<br><br>[default: all] |

<a id="performance-tuning"></a>

<a id="resource-limits"></a>

## Performance and resource limits

| Argument / option | Meaning |
|---|---|
| `--performance-tuning <KEY=VALUE,...>` | [Workers, request sizes, and copy methods](../tuning.md) |
| `--link-dest <DIR>` | Link matching files from an earlier snapshot on the destination (up to 20 directories) |
| `--dedupe` | Share identical extents when a snapshot file cannot be hardlinked (Linux destination) |
| `--transfer-strategy <STRATEGY>` | Choose whether filesystem copies reuse matching blocks of the destination file they replace (default: locality; mounted network filesystems count as local).<br><br>Possible values:<br>- whole-file: Copy selected files without comparing blocks in the final destination<br>- aligned-block: Reuse matching blocks at the same offsets in the corresponding destination file<br>- locality: Whole-file when source and destination are on the same machine, aligned-block when they are on different machines |
| `--resource-limits <KEY=VALUE,...>` | [Bandwidth and concurrency ceilings](../resource-limits.md) |

<a id="progress-and-results"></a>

<a id="preview-and-output"></a>

## Preview, progress, and results

| Argument / option | Meaning |
|---|---|
| `--results <FILE>` | Write NDJSON results to a new FILE, even in a dry run. Existing files are refused. --results=- creates a file named "-". For a separate stream, use --results-fd |
| `--results-fd <FD>` | Write NDJSON results to an open descriptor. Use 1 for stdout (messages go to stderr) or a descriptor above 2 for a separate stream |
| `-n, --dry-run` | Preview without changing files; remote setup may still install syq, and requested results files are still written |
| `-v, --verbose...` | List files with -v; show connection details with -vv |
| `-q, --quiet` | Suppress non-error messages |
| `--progress` | Show progress even when stderr is not a terminal |
| `--no-progress` | Never show the human progress display |
| `--stats` | Print transfer statistics at the end |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `-V, --version` | Print version |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## SSH names

For ordinary SSH copies, use `[USER@]HOST[:PORT]`. Login and host names
accept letters, digits, `.`, `_`, `-`, `+` and `%`. Neither name may start
with `-`. Enclose an IPv6 address and its optional zone in brackets, as in
`--to '[fe80::1%eth0]'`. Ports range from 1 to 65535.

If a name needs other characters, set `HostName` and `User` under a simple
alias in your SSH configuration and pass the alias to syq.

<a id="copying-and-failures"></a>

<a id="capacity-checks"></a>

## Update policies

`--if-exists` decides what happens to destination files that already exist;
see [existing-file policies](../copy-files.md#choose-which-existing-files-to-update)
and, before retrying a failed copy,
[resuming a copy](../copy-files.md#resume-an-interrupted-copy).

`error-if-different` uses the selected comparison. By default, matching size
and modification time suffice. When only the time differs, syq compares
contents before rejecting the file. [Between S3 buckets](../object-storage.md#copies-between-s3-buckets)
it uses stored metadata.
A file rejected for its contents keeps its metadata too.

`--in-place` cannot be combined with `--if-exists=keep` or `update-if-older`,
because a retry would then skip a file left incomplete. Even with `--in-place`,
a new file that must not replace anything (`--as-new`, or a new file under
`--if-exists=error` or `error-if-different`) is written under a temporary name
first. S3 destinations do not support `--in-place`. See
[In-place writes](../copy-files.md#in-place-writes).

## Pruning

Before pruning, keep the source outside the destination and let other copies
into it finish; otherwise pruning can delete files you want. Syq refuses to
prune a destination that it can see contains the source, even through another
mount. It can't see an overlap through different SSH aliases for one server,
shared storage, or an overlay or similar stacked mount, nor one where a single
file, or a source directory the copy ignores, is mounted. Pruning never removes
ignored paths, partial files, or
[recovery entries](clean-partials.md#which-files-are-removed).

Two source directories can end up in one at the destination, because it takes
`Photos` and `photos` for the same name or because one directory is mounted in
both places. Pruning keeps the files of both. Through an SSHFS or similar mount,
syq notices this only if the names look alike. Don't prune there if a link or a
mount, on either machine, gives one directory two different names.

If you press Ctrl-C while syq prunes on a server, or the connection breaks, up
to 16,000 more of the planned deletions can still happen. Syq sends them ahead
so that a distant server doesn't have to wait for each batch. It's usually
fewer, because the server starts no further deletion once it notices that the
connection is closed. In a copy between two servers it can be more, since the
server that runs the copy goes on until it notices that you're gone. The output
and the results may not list all of these deletions. Run the copy again to
finish pruning.

## Filename and type conflicts

On a case-insensitive destination, `Report.txt` and `report.txt` (or two
Unicode spellings of one name) collide. Syq does not check for this, so one
replaces the other or is reported as a conflict. Rename one source, or use a
destination that can tell them apart.

Cloudflare R2 takes two Unicode spellings of a name for one object, such as `é`
written as one character or as `e` and an accent. Syq refuses to copy two files
with such names there. A copy between buckets that
[starts before it knows all names](../object-storage.md#large-prefixes), or that
reads them from a `--mapping`, doesn't notice this, and one file replaces the
other. `syq mv` always does. Name a folder there in the spelling that `syq ls`
shows, or commands that list it stop with an error.

Syq never replaces a directory with a non-directory or the reverse, even an
empty one; move or remove the conflicting entry first.

## Metadata details

When you copy metadata to another machine, check how it carries over. Setuid,
setgid, and sticky bits are copied only with `--copy-metadata=permissions`.
Ownership and ACL entries are copied as numeric IDs (UUIDs for macOS ACLs), not
translated to account names, so on another host they apply to whichever
account has that ID there.

With `--copy-metadata=ownership`, an unprivileged receiver keeps the owner
when updating an entry in place. It sets the group if the receiving account
is in it, and otherwise can keep the old one. A replacement can belong to
the receiving account. If an owner or group must match,
[set it in a mapping](map.md#mapping-format).
The copy fails for that entry if the receiver can't apply it.

For existing files and directories, `owner kept` or `group kept` means the
receiver left that field unchanged even though the requested value differed.
Syq counts an entry once if any metadata changed. For example, changing only
the group counts as an update, as does changing permissions while keeping
the owner. If the receiver kept both the owner and group and nothing else
changed, the entry doesn't count as an update.

If a symlink already points to the right target and only ownership differs,
syq keeps the original link when it can't apply either change. The receiver
can check the group on a temporary symlink before replacing the original.
This check needs write access to the parent directory and can change its
modification time.

A preview can mark ownership changes as subject to permissions. It also
predicts which files the receiver can update in place. If the receiver
can't verify that it's safe, it replaces the file instead.

By default, a new `--into` directory, and any missing directory above an
`--into` or `--as` target, gets the mode `mkdir` would give it: `0777` limited
by the umask on the destination.

### Set-ID bits of replaced files

When syq replaces an existing file, as it does by default when it updates
one, the new file keeps the old file's setuid bit only if it ends with the
same owner, and its setgid bit only if it ends with the same group. When root
updates another account's file, for example, the file becomes root's and
loses its setuid bit. Either bit is kept only on ext2, ext3, ext4, XFS, Btrfs,
tmpfs, overlayfs, ZFS and F2FS on Linux, and on APFS and HFS+ volumes on macOS
that are not set to ignore ownership. On NFS, FUSE, SMB and other filesystems
a replaced file loses both bits, because the owners syq sees there may not be
the real ones. Inside a Linux user namespace, an owner or group the namespace
does not map, shown as `nobody` (usually ID 65534), never counts as the same.

### ACLs and extended attributes

`acls` copies POSIX ACLs on Linux and native ACLs on macOS, and refuses to copy
them between the two. On a Linux source, `xattrs` copies `user.*` attributes
for a non-root user, and for root every namespace except `system.*`, including
`security.selinux` and `security.capability`. Both remove destination entries
the source lacks, and a failure to read or set them makes the copy fail.

### How syq changes existing files and directories

When only an existing file's metadata differs, syq changes the metadata in
place if all of these hold:

- syq can tell the file has no other names (hard links),
- the file belongs to the account syq runs as, and
- the change adds no set-ID bit and changes no security attribute.

Run as root, syq changes in place whatever the file's owner could change, and
replaces the file to give it another owner or group.

Otherwise syq rewrites the file as if its contents had changed. That takes as
long as copying it, needs room for a second copy, gives the file a new inode
number, and drops attributes the copy doesn't select, such as ACLs. Access
times are always set in place.

Syq can't tell whether a file has other names on some filesystems, such as
SMB, SSHFS and other FUSE filesystems, and on macOS anything but APFS and
HFS+. There every metadata-only change rewrites the file, and
`--in-place=update` replaces files instead of updating them.

A directory gets its copied permissions after its contents, so an interrupted
copy can leave a new directory open only to its owner.

If a directory you own lacks the write or search permission a change needs,
`syq cp` names it and the changes in it fail;
[`--widen-dirs`](#metadata-and-symlinks) lets syq briefly add the missing
owner permission and restore it afterwards, as `syq rsync` does by default.
A [restricted copy](../remote-reference.md#limits-and-unsupported-options)
with `--if-exists=keep` is the exception: it does not widen the existing
directories the copy includes, so the changes in them still fail.

## Snapshot links

With [`--link-dest`](../copy-files.md#make-a-snapshot-from-an-earlier-copy),
a regular file in the earlier snapshot is hard-linked into the new one when
its size, modification time and the metadata the copy asks for match the
source. Syq copies the file instead when the snapshot file needs different
permissions or other requested metadata, has extended attributes or macOS
file flags that a new copy wouldn't get, or lacks a security label a new copy
would get. Attributes your account can't read, such as `trusted.*` attributes
without root, aren't compared. When both paths are local or use the same
SSH login and host, syq makes a separate copy if the snapshot file is the
source file itself.
If the same files are accessible through different logins or mounts, keep
your source separate from the earlier snapshot. Syq cannot always tell
that two paths on different hosts name the same file.

Each `--link-dest` directory is on the destination machine. Over SSH,
quote `'~/snapshots/yesterday'` to use the remote account's home directory.
The destination must run Linux for `--dedupe`. If you select a coordinator
with `--syq-path` or `--no-bootstrap` for a copy between servers, use a
version that supports SSH snapshots.
With `--dedupe`, syq finishes files that have earlier versions individually
so it can try sharing their contents. This can slow down copies of many
small changed files over SSH.

A symlink in a `--link-dest` path is followed only with `--follow-dst` or
`--follow`, as in the destination path, and symlinks inside the earlier
snapshot are never followed. `--prune` refuses to run when a `--link-dest`
directory is inside the directory it would prune, and deletes nothing if that
would remove files of one it sees there through another mount. It doesn't
recognize a mount of only a part of one.

## File descriptors

Use a descriptor copy to connect syq to another program without a temporary
file. It streams raw bytes through an inherited file descriptor, a named pipe,
or a process substitution. `--src-fd 0` reads standard input and `--as-fd 1`
writes standard output;
[Shell pipelines and file descriptors](../copy-files.md#shell-pipelines-and-file-descriptors)
has examples. Process substitution and named pipes work as sources:

```sh
syq cp --src <(gzip -c data) --to server --as data.gz
syq cp incoming.fifo --into saved
```

Each descriptor copy takes one source, and input without a filename needs `--as`
or `--as-fd`. The second example waits for a writer and saves its bytes as the
regular file `saved/incoming.fifo`. Syq reads or writes from a descriptor's
current position and never truncates it. Progress and `-v` output go to
standard error, so descriptor 2 cannot carry a payload.

Use `--open-noatime` when reading a named file into a descriptor, or
`--sparse` when saving a descriptor's contents to a named file. Both work
with a file on an SSH server. See [times and sparse files](../copy-files.md#times-and-sparse-files).

Some files have contents although their size is shown as 0, such as those in
`/proc` and documents on some rclone mounts. Syq refuses to copy or move them by
name. Copy one with `syq cp --src-fd 0 --as NAME < FILE`.

### Completion and failures

A named destination is replaced only after the transfer succeeds, but syq cannot
tell whether the producer succeeded: if the producer fails partway, syq still
saves the bytes it received. Check the producer's status, for example with
Bash's `set -o pipefail`; Python
[managed streams](../python-streams.md#byte-streams)
do this for you. Likewise, check syq's exit status before using what it wrote
to an output descriptor, which can be incomplete after a failure.

A killed copy can leave a `.FILENAME.syq-tmp.RANDOM` file beside the
destination; once no copy is writing there, remove it with
[`syq clean-partials`](clean-partials.md). Older versions named it
`.syq-stream-*`; delete such a file yourself.

<a id="options-and-file-behavior"></a>

<a id="selection-and-previews"></a>

### Skips and previews

`--if-exists=keep` skips an existing destination without reading input, so a
shell producer can get SIGPIPE. An output descriptor always exists, so
`--as-fd` with `keep` always skips; `update-if-older` is refused, and other
`--if-exists` values do not apply. `--dry-run` reads no input, so it cannot
check a payload hash or a pipe's length. `--results` reports one
[`stream_result`](../automation.md#stream_result) record.

### Transport and limits

Descriptor copies refuse options for file trees, such as `--compare hash`, `--prune`,
`--where`, and `--detach`, and cannot use a receiving name (`@NAME`). An
interrupted one starts over. Filesystem descriptor copies accept only the
`workers`, `request-size`, and `pipeline-depth`
[tuning keys](../tuning.md); for S3, see
[Descriptor copies](../object-storage.md#descriptor-copies).

<a id="descriptor-offsets-and-metadata"></a>

### Descriptor metadata

A file written through `--as-fd` gets ordinary write timestamps unless you add
`--copy-metadata=mtime`, which sets the time of the whole file.
`--copy-metadata=permissions,ownership` copies those attributes too. A pipe,
socket, or device source has no metadata; a new named destination for one gets
mode `0666`, limited by the umask.
