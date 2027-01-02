# syq mv

Move files, directories, and symlinks between local paths, SSH servers, and S3
buckets. Sources, placement, and most options work as in [`syq cp`](cp.md).

Preview a local move to `archive/report.txt`. Remove `-nv` to move it.

```sh
syq mv report.txt --into archive -nv
```

To move a directory to an SSH server, preview both the destination copy
and removal of the local source.

```sh
syq mv photos --to nas --into /backup -nv
```

To move a tree out of a bucket, name it with `--src-dir`.

```sh
syq mv --from s3://bucket --src-dir runs/42 --into results -nv
```

For a script, save the [move results](../automation.md#move-records) in a
new file outside the sources and destination, or use `--results-fd 1` for
stdout. When either end is local, syq refuses a results file with multiple
hard links, even for a preview. Another name for that file could be inside
the move. Use a fresh file or a pipe.

```sh
syq mv photos --into archive --results move.ndjson
```

Check the exit code and the final `result`. If `copy_status` is `success`
and `removal_status` is `partial` or `failed`, the copy finished but some
sources may remain. Check which entries were removed before retrying.
A successful move can also leave new or changed entries in the source.
Look for `source_kept` records to see their paths.

## How syq moves

Syq renames each source that is on the same local filesystem as the
destination. A rename takes no time, needs no extra space, and keeps
everything about the entry, including its inode. A file or symlink replaces
an existing file at the destination name. The replaced file's owner,
permissions, and other attributes go with it, and the moved file keeps its
own. `-v` and `--dry-run` show what is replaced.

Syq copies a source and then removes it when a rename can't do the job:

- it is on another filesystem or machine;
- it is a directory, and the destination name already exists, so the two
  directories are merged;
- a file with its name exists, and you use `--if-exists=error`,
  `--if-exists=error-if-different`, or `--in-place=update`;
- it is a special file, such as a named pipe, its name exists, and you don't
  use `--copy-metadata=specials`;
- you use `--as-new`, `--if-exists=error`, or
  `--if-exists=error-if-different` to move files on a filesystem that has no
  rename that leaves existing files alone, such as NFS, Lustre, or SSHFS;
- one source holds another, as in `syq mv tree tree/file --into dest`.

If some sources need copying and others don't, syq copies first and renames
the others once that copy has succeeded. It copies all of them where that
could make a difference, for example with `--copy-metadata=hardlinks`,
`--widen-dirs`, or `--if-exists=error`. If a rename fails after others
succeeded, syq says which sources moved and which are still in place.

Tigris renames objects, so syq has it do that when you move them within one bucket
there. This takes one request for an object of any size and copies nothing. The
object keeps its metadata, tags and storage class, and has either its old or its
new key at any moment. If someone replaces it right before, it stays and the move
fails. If everything was renamed, syq doesn't look for what was added meanwhile.

Nothing is renamed until everything else has succeeded. But Tigris renames one
object at a time. So a move that fails or is interrupted after that can leave some
objects at the destination and others where they were;
[move those](#moving-what-is-left).

Syq still copies the markers of directories, objects that go to two places, those
in a bucket that keeps old versions, and all objects if you set headers for them
with `--s3-header` or `--s3-write-header`.

Everywhere else, the copy works as `syq cp` would, and the removal as
[`syq rm`](rm.md) would. Before the copy starts, syq notes what the sources
hold, and afterwards it removes only those entries; if it cannot read part of
the sources, it stops before copying anything. It removes nothing unless the
whole copy succeeded: a failed file, a refused file, or an entry the copy
left out, such as a named pipe without `--copy-metadata=specials`, keeps
every source where it was, and the command fails. Fix the problem and
[move the sources again](#moving-what-is-left).
`--dry-run` previews the copy and the source removal separately.
It can still [install syq on a server](../install.md#automatic-installation-on-ssh-servers).
Interrupting `syq mv`, with Ctrl-C or a signal such as SIGTERM, stops the copy
or removal it is running too; an interrupted copy removes nothing.

Many filesystems, such as those of most Macs and Windows shares, take two names
for the same if they differ only in case, like `Report.txt` and `report.txt`, or
in how an accented letter is stored. A copy of both files there leaves only one.
`syq mv` notices that after the copy: it names the two, leaves every source where
it was, and fails. Rename one and
[move them again](#moving-what-is-left). Directories with
such names are merged unless what they hold clashes. An rclone mount of a service
that ignores case, such as OneDrive or Dropbox, hides this from syq: for a while
it shows both files, though the service has only one. Don't move such names there.

A source can't be its own destination: then syq leaves every source where it
was, and the command fails. It notices that behind a server too, if that is this
machine or shares its storage, such as home directories on NFS. There, it goes by
the inode number, the size and the change time that both ends show. If such a file
changes while the move runs, syq may keep only that one and move the rest. An NFS
client can show the old size and time for a minute or so after a file has changed.
If you move the file onto itself in that time, you can lose it. Many SMB, SSHFS,
and other FUSE mounts always show other numbers or times for the same file. Don't
move files onto their own storage through one of those: syq finds each of them at
the destination already and removes the only copy. Between two SSHFS or rclone
mounts, a finished copy can also look like the source itself. Only if you are sure
that the two are separate files, and their contents match, remove the source with
[`syq rm`](rm.md). Two mounts can also show one and the same file.

The copy keeps what `syq cp` keeps: contents, modification times, and the
permission bits of new files. Unlike a rename, it leaves out owners, extended
attributes, ACLs, and hard links between the moved files unless you ask for
them, for example with `--copy-metadata=ownership,xattrs,acls,hardlinks`; see
[Copy metadata](../copy-files.md#preserve-metadata).

A destination file that already exists counts as copied only if its contents
match. Use `--compare` to select a digest. A move refuses `size` and
`metadata`, because different files can have the same size and timestamp.
To compare a local file with an object that has
[no stored hash](../integrity-checking.md#comparison), such as a large file
that `syq cp` uploaded, syq downloads the object, which can incur charges.
Between two places in S3, where the provider copies objects without syq
reading them, the match has to come from what the provider stores: syq's own
hash or a whole-object checksum. An equal ETag is not enough; without such a
match, the object is copied again. Copying into a new destination reads
nothing extra.

`--srcs-in DIR` moves what the directory holds and leaves the empty directory.
To move a symlink itself, name it with `--src-non-dir`; other selectors refuse
it. With `--follow-src`, syq copies what the link names and then removes the
link, leaving the file or directory it names where it was.

A renamed directory takes along whatever it holds at that moment. In the
sources that syq copies, files stay where they are if they are added, written to
or replaced while the move runs, and directories and symlinks if they are added
or replaced. They also stay if they were away, or another file was in their
place, when syq copied the sources. So does every directory that holds one. The
copy may have taken them as they were before, as they are now, or not at all.
Through an SMB mount, a file that was written just before the move can stay as
well, because the server can still change its time for a moment.

When it finishes, syq says how many of these it came across and names the first
20, but not with `--quiet`. The exit status is still 0. You can
[move what is left](#moving-what-is-left) then.

syq looks at each file once more right before it removes it, and goes by the inode
number, the size and the modification time. It misses a change that leaves these
as they were: new permissions or extended attributes, a program that sets the old
time again or that writes through a memory map, and what another computer wrote
if a network mount does not show it yet. Some clocks are coarse: SSHFS shows whole
seconds, and FAT steps of two. There, syq also misses a file that is written once
more at the same size within the same step. It also misses what happens in the
instant between that look and the removal, a directory or symlink whose
replacement got the same inode number, and something that takes the place of a
file, a symlink, or what a directory holds just for the moment in which syq reads
it. USB sticks and memory cards (FAT and exFAT) and FUSE filesystems such as SSHFS
can give a file another inode number at any time. There, syq goes without that,
and by the name of a directory, and misses that another one like it has taken its
place.

For objects in a bucket, syq goes by the size, the ETag and the time that the
service shows after the copy, before syq removes anything. Tigris checks the ETag
once more as it deletes an object, and so does AWS for up to 2,000 objects in a
general purpose bucket, unless you limit syq to fewer than 32 S3 requests at a
time. Otherwise, syq misses an object that is replaced in between, which can take a
while if there are many. It always misses new tags, and new metadata for the same
contents that is stored in between.

So don't change files while a move runs.

Moving objects out of a versioned S3 bucket leaves their earlier versions in
the bucket, where they are still stored and billed until you delete them.

### Moving what is left

After a failure, or if some files stayed, move the sources that are still there
once more. Name only those: syq refuses a source that is gone.

`--into-new`, `--as-new` and `--if-exists=error` refuse what the first move left
at the destination, and `--if-exists=error-if-different` refuses a file there
unless syq can tell that its contents match. Look at the destination first. Only
if what is in the way came from the first move, use `--into` or `--as` without
these options. Otherwise you would replace files that have nothing to do with this
move.

Files that reached the destination already are not copied again if syq can tell
that their contents match, as described above. With `--hash-or-copy`, it can copy
them again all the same. Don't remove what stayed with `syq rm` instead: it can be
newer than its copy.

<!-- CLI: mv -->
```text
syq mv [OPTIONS] SOURCE... [--into DIR | --as PATH]
```

## Sources and filtering

| Argument / option | Meaning |
|---|---|
| `--from <ENDPOINT>` | Source endpoint ([USER@]HOST[:PORT], or s3://BUCKET or another configured PREFIX://BUCKET); omitted means local |
| `-C, --cwd <DIR>` | Resolve relative source paths from DIR |
| `--root <DIR>` | Resolve source paths inside DIR and refuse any that lead outside it |
| `--src <PATH>` | Select a named source object (repeatable) |
| `--srcs-in <DIR>` | Select a directory's contents (repeatable) |
| `--src-non-dir <PATH>` | Select a named non-directory source object, such as a symlink itself (repeatable) |
| `--src-dir <DIR>` | Select a named source directory (repeatable) |
| `--src-non-dirs <PATH>...` | Select several named non-directory source objects |
| `--src-dirs <DIR>...` | Select several named source directories |
| `--srcs <PATH>...` | Select several named source objects |
| `[PATH]...` | Named source objects (shorthand for --src) |

## Destination and mapping

| Argument / option | Meaning |
|---|---|
| `--to <ENDPOINT>` | Destination SSH endpoint, receiving name (@NAME), or s3://BUCKET[/PREFIX] or another configured PREFIX://; without a placement option, copy into its starting directory (--into .) |
| `--into <DIR>` | Put selected names inside DIR, creating it if necessary |
| `--into-new <DIR>` | Put selected names inside DIR, which must not exist |
| `--into-existing <DIR>` | Put selected names inside an existing directory |
| `--as <PATH>` | Copy one named source to exactly PATH; a symlink at PATH is not followed |
| `--as-new <PATH>` | Like --as, but PATH must not exist |
| `--as-existing <PATH>` | Like --as, but PATH must already exist |

## Updates and deletion

| Argument / option | Meaning |
|---|---|
| `--if-exists <POLICY>` | How to handle existing destination files<br><br>Possible values:<br>- error-if-different: Reject differences detected by the selected comparison<br>- error: Report an error for every existing destination file<br>- update: Update contents when they differ and apply requested metadata<br><br>[default: update] |
| `--in-place <MODE>` | Write files directly at their final names, with no staging file; interruption can leave them incomplete<br><br>Possible values:<br>- new: Only files the copy creates; an existing file is still replaced through a staging file<br>- update: Also existing files that syq can update where they are, writing only what changed; others are replaced. Anyone who has such a file open can read its new contents, and an interruption leaves it partly updated |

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

## Verification

| Argument / option | Meaning |
|---|---|
| `--compare <MODE>` | Compare existing files by digest before removing sources (default: BLAKE3; between buckets, any stored syq hash or whole-object checksum)<br><br>[possible values: hash, blake3, sha256, md5, xxh3-128] |
| `--hash-or-copy` | Compare contents only where the transfer strategy reuses blocks (by default, between different machines) and copy other files whole, even if identical |
| `--integrity-checking <transfer=ALGORITHM>` | [Payload checks](../integrity-checking.md) |

## Connections and remote execution

| Argument / option | Meaning |
|---|---|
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
| `--s3-write-header <[PREFIX=]NAME: VALUE>` | Add a header to S3 requests that create or replace objects; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_WRITE_HEADER; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-directory-markers <MODE>` | Which directories get 0-byte dir/ marker objects on an S3 destination<br><br>Possible values:<br>- all: Create 0-byte dir/ markers for every copied directory (preserves empty directories and directory metadata)<br>- empty: Create 0-byte dir/ markers only for copied directories with no selected entries beneath them (before --if-exists/--copy-if)<br>- none: Create no 0-byte dir/ markers<br><br>[default: all] |

## Performance and resource limits

| Argument / option | Meaning |
|---|---|
| `--performance-tuning <KEY=VALUE,...>` | [Workers, request sizes, and copy methods](../tuning.md) |
| `--transfer-strategy <STRATEGY>` | Choose whether filesystem copies reuse matching blocks of the destination file they replace (default: locality; mounted network filesystems count as local).<br><br>Possible values:<br>- whole-file: Copy selected files without comparing blocks in the final destination<br>- aligned-block: Reuse matching blocks at the same offsets in the corresponding destination file<br>- locality: Whole-file when source and destination are on the same machine, aligned-block when they are on different machines |
| `--resource-limits <KEY=VALUE,...>` | [Bandwidth and concurrency ceilings](../resource-limits.md) |

## Preview, progress, and results

| Argument / option | Meaning |
|---|---|
| `--results <FILE>` | Write NDJSON results to a new FILE, even in a dry run. Existing files are refused. --results=- creates a file named "-". For a separate stream, use --results-fd |
| `--results-fd <FD>` | Write NDJSON results to an open descriptor. Use 1 for stdout (messages go to stderr) or a descriptor above 2 for a separate stream. With a local source or destination, syq refuses results files with multiple hard links |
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

## Limits

`syq mv` refuses the `syq cp` options that would let the copy pass over a
source: `--where`, `--copy-if`, `--ignore`, `--ignore-from`, `--mapping`,
`--prune`, `--prune-before`, and `--if-exists=keep` or `update-if-older`. It
also refuses `--src-fd`, `--as-fd`, `--detach`, and
`--s3-directory-markers=none`, which would leave empty directories out of the
bucket and still remove them. It cannot move one version of an S3 object,
since the removal would delete the key's current object instead; copy it with
`syq cp --s3-version-id` and then remove it with `syq rm --s3-version-id`. It
cannot move an HTTP(S) URL either; download it with `syq cp`.

On this machine, syq refuses a move whose destination is a source, lies inside
one, or contains one, such as `syq mv tree/inner --as tree`: the removal would
delete what the copy wrote. It also refuses `--follow-src` with a `--src-dir`
or `--srcs-in` that names a symlink, since the removal could not remove the
link as a directory, and a destination that uses `..` after a directory that
does not exist yet, such as `new/../file`. On a filesystem that ignores the
case of names, it refuses two sources that would replace the same existing
entry, such as `a/File` and `b/file`.

On S3, name each source with `--src-dir`, `--src-non-dir`, or `--srcs-in`, so
that syq knows which keys to remove. `--auth-from @NAME` can authorize a move
into a bucket but not out of one, since listing, copying, and removing the
sources would each need that machine's approval; copy them with `syq cp` and
then remove them with `syq rm` instead. A move within one bucket whose source
and destination overlap is refused. On Cloudflare R2 this includes a rename that
only changes the [Unicode spelling](cp.md#filename-and-type-conflicts) of a
name. A move within one server is refused too; run
`mv` there instead, for example with [`syq ssh`](ssh.md). Syq counts a server
named with another user, another port, other letter case, or another spelling
of the same address, such as `::ffff:192.0.2.1` for `192.0.2.1`, as the same
server. An alias, or a name and an address, hides that both ends are the same
place, so don't use two names for one server in one move.

A source on a server can't be combined with `--rsh`, nor with
`--coordinate-at dst` and `--peer-auth own-credentials` or `full-agent`: the
destination server would then reach the source with its own SSH settings,
possibly as another account than the one syq removes the sources from. A
receiving machine (`@NAME`) can be a destination but not a source.
