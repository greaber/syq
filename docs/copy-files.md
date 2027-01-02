# Copy files

`syq cp` copies files locally, to and from SSH servers, and to and from S3
buckets. It can also download a single HTTP or HTTPS URL to a local file.
This page covers the choices you make in a copy: what to copy, where
it lands, and what happens to files already there.

```sh
syq cp project --into backup
```

This copies the whole directory to `backup/project`. By default, syq skips
regular files whose size and modification time match, even if the bytes
differ. It updates other files and leaves extra names alone.

To check the result, [compare the two trees](commands/diff.md) with the
same placement. This reads the files on both sides to check their contents.
A match prints nothing and exits with status 0.

```sh
syq diff project --into backup --compare hash
```

<a id="more-options"></a>

See [`syq cp`](commands/cp.md) for every option, or run `syq cp --help-all`. To
move files instead, use [`syq mv`](commands/mv.md), which takes the same
arguments.

## Download a URL

```sh
syq cp https://example.org/data.csv --as report.csv -nv
```

Substitute your URL. The preview contacts the server and shows the local
name (`report.csv`) and size when known. Remove `-nv` to download.
Use `--into DIR` to keep the filename from the URL. The file gets the
server's Last-Modified time, and a file the download replaces keeps its
permissions, except set-ID bits. Syq follows up to ten redirects, but refuses
one from HTTPS to HTTP.

Use `--resource-limits bandwidth=10M` to limit the whole download to
10 MiB/s. Add `--stats` to see how much syq downloaded and how much it reused.
For [automation results](automation.md#run), add `--results-fd 1` or
`--results FILE`. A successful file result means syq finished putting the
file in place.

If the server supports it, syq downloads a large file over several
connections. It starts with up to 16, depending on the size of the file and
how far away the server is, and opens up to 32 if that makes the download
faster. When one breaks, syq asks again for what is missing. The copy fails if
the file changes on the server and syq can't get the rest of the version it
began with, or if the file arrives at a different length than announced.

Some servers redirect to a link that expires, often after an hour or less. If a
download takes longer, syq asks the URL for a new link to the same file and goes
on.

If a download stops, run the same command again. Syq keeps what it has in a
hidden partial file beside the destination, and downloads only the rest. It
starts over if the URL differs or now leads elsewhere, if the file has changed
on the server, or if the server doesn't send parts of a file or doesn't say
which version it has. For a moment, resuming needs room for a second copy of
what is already there. If you don't want to finish the download, remove the
partial file with [`syq clean-partials`](commands/clean-partials.md).

To copy a local path that starts with `http://` or `https://`, write it as
`./http://…` or `./https://…`.

## See where files go

Naming a directory copies the directory itself, so its name appears in the
destination. `--srcs-in` copies only its contents, and `--as` gives the copy a
name you choose.

<div class="copy-demo" data-examples="assets/copy-examples.json">
  <div class="copy-demo-controls" hidden></div>
  <pre class="copy-demo-command"><code>syq cp project --to server --into /backup</code></pre>
  <p class="copy-demo-description" aria-live="polite">Copies project into /backup/project on server. Existing files outside that directory stay.</p>
  <p class="copy-demo-reset">Each example starts from the same files shown under Before.</p>
  <div class="copy-demo-trees">
    <section class="copy-demo-source" aria-label="Source on your machine">
      <h3>Your machine</h3>
      <pre>project/
├── index.html
└── images/
    └── logo.svg</pre>
    </section>
    <section class="copy-demo-before" aria-label="Destination before copying">
      <h3>Server · Before</h3>
      <pre>/backup/
├── index.html (old)
└── notes.txt</pre>
    </section>
    <section class="copy-demo-after" aria-label="Destination after copying">
      <h3>Server · After</h3>
      <pre>/backup/
├── index.html (kept)
├── notes.txt (kept)
└── project/ (new)
    ├── index.html
    └── images/
        └── logo.svg</pre>
    </section>
  </div>
</div>

In `syq cp`, a trailing slash on a local or SSH path doesn't select the
contents or force the destination to be a directory. For rsync's slash
rules, use [`syq rsync`](rsync.md).

## Copy over the network

Preview a copy to `backup/project` in your home directory on the SSH
server `nas`. Check the list before sending a working tree. It includes
hidden entries such as `.git` and `.env` unless you
[ignore them](#ignoring-paths). Even a preview can
[install syq on the server](install.md#automatic-installation-on-ssh-servers).

```sh
syq cp project --to nas --into backup -nv
```

To fetch the same directory into `restore/project` here, put the server
after `--from`. Remove `-nv` from either command to run it.

```sh
syq cp --from nas -C backup project --into restore -nv
```

`-C DIR` (`--cwd DIR`) sets the source directory, here `backup` on `nas`.
Without `--into` or `--as`, `--to nas` puts files in your home directory
there, and `--from nas` puts them in your current directory.

Write a server as `[USER@]HOST[:PORT]`, for example `alice@server:2222`.
Enclose IPv6 addresses in brackets and quote the argument for your shell,
as in `--to 'alice@[2001:db8::1]:2222'`. A colon in a file path is just
part of the path. If syq rejects a login or host name, use an
[SSH alias](commands/cp.md#ssh-names).

Syq sends file data over encrypted TCP when it can, or over encrypted UDP to
distant servers, often even if
[only SSH is open](server-tuning.md#when-only-ssh-is-open) there. If a copy falls
back to SSH, see
[TCP and UDP access](server-tuning.md#make-tcp-and-udp-reachable).

Other routes use the same options:

- `--to @NAME` sends files to your laptop from a server's shell, and
  `--from @NAME` copies files from it; without the `@`, `laptop` names an SSH
  server. See [Use your laptop from a server](receive.md).
- `--from s3://BUCKET` and `--to s3://BUCKET` copy to and from S3, including
  directly between a server and a bucket. See
  [Use S3 storage](object-storage.md).
- `--from` and `--to` with two servers copy directly between them. See
  [Copy between servers](remote-to-remote.md).

<a id="transport-compression"></a>

Copies to and from servers compress data in transit. Use `--no-compress` to
compare its effect on CPU use and copy speed.

## Choose where the data travels

Use `--data-via HOST` on `syq cp` to send the data through a machine
you can reach with SSH. For example, put a machine close to an S3-compatible
storage service to handle many small objects there. These commands copy the
contents of `dataset` in either direction, keeping each file a separate object.

```sh
syq cp --from s3://bucket/dataset --data-via nearby --into dataset
syq cp --srcs-in dataset --data-via nearby --to s3://bucket/dataset
```

Syq streams the data through the helper. It needs memory for work in progress
and may need space to [install syq](install.md#automatic-installation-on-ssh-servers).
It needs no disk space for a copy of the dataset. Choose a helper you trust
with the contents, names and [storage requests](security.md#data-paths).
Check the cost of moving data between the machines and the storage service.

Repeat `--data-via` in order from source to destination. For a copy between
two remote endpoints, use `.` for the machine where you start syq.

```sh
syq cp --from hostA --srcs-in data --data-via . --to hostB --into /archive
syq cp --from hostA --srcs-in data --data-via west --data-via east \
  --to hostB --into /archive
```

You can leave the connections to syq. To choose a transport or limit
the bandwidth on one link, name its two ends with `--link`. Use `src` for the
source, `dst` for the destination and the name from `--data-via` for a helper.
Quote the argument so the shell doesn't treat `>` as redirection.

```sh
syq cp --from hostA --srcs-in data --data-via west --data-via east \
  --to hostB --into /archive \
  --link 'west->east,transport=tcp' --link 'east->dst,bwlimit=100M'
```

- By default, syq chooses a transport for each link. Use `transport=tcp`
  or `transport=udp` to require encrypted TCP or encrypted UDP between two
  syq machines. `transport=ssh` requires SSH. Syq can make the connection
  in either direction.
  See [Connection requirements](remote-reference.md#data-path-connections).
- `bwlimit` takes the same units as [`--bwlimit`](commands/cp.md#connections-and-remote-execution).
  You can put both settings on a link, separated by a comma.
  Storage links use the service's HTTP or HTTPS endpoint and accept only
  a bandwidth limit. On a syq link the limit includes framing. Each storage
  limit applies to that service's request and response bodies together,
  so headers and network buffering can affect the rate you observe. A
  slow link can reduce simultaneous storage requests, even when you set
  a higher count, to keep requests from timing out in the queue.
- You can also set `--link 'src->dst,bwlimit=100M'` without a helper.
  A limit alone leaves syq free to choose the transport.
  If syq cannot use a link, the copy fails. It never skips a helper.
- On filesystem copies, `--resource-limits nice=100` lets each link
  [give way to other traffic](resource-limits.md#give-way-to-other-traffic)
  independently.

The route says where file data travels. The machine you type the command
on can still set up connections, authorize work and collect results.
Use `--data-via` and `--link` with the default `--coordinate-at auto`.

<a id="output-and-diagnostics"></a>
<a id="performance-and-time-limits"></a>

## Progress

In a terminal, a short copy shows a brief summary with the destination.
Add `-v` to see individual paths. A copy can change permissions or create
a link or directory without transferring any file data.

Longer copies also show a progress bar when stderr is a terminal and
`TERM` isn't `dumb`. Use `--no-progress` to hide it or `--progress` to
request it even when stderr is redirected.

For a slow filesystem copy, add `--stats` to see time spent in setup,
planning, transfer and finalization. Explicit `--progress` also prints
these timings. See [Speed](speed.md) for diagnostics and
[Automation results](automation.md) for scripts.

## Choose a destination

| Option | Meaning |
|---|---|
| `--into DIR` | Put the selected names inside `DIR`, creating it if needed |
| `--as PATH` | Give one source this exact destination name |
| `--into-new DIR`, `--as-new PATH` | Also require the destination not to exist |
| `--into-existing DIR`, `--as-existing PATH` | Also require it to exist |

```sh
# Rename the copy and refuse to overwrite an existing entry.
syq cp report.txt --as-new reports/final.txt
```

`--as` can rename a directory too. To rename several sources, use
[mappings](mappings.md).

If you don't trust the server you copy from, use `--into-new` or `--as-new`. It
may otherwise learn what is in files you already have. See
[Copying from a server you don't trust](security.md#copying-from-a-server-you-dont-trust).

<a id="conflicting-names-and-file-types"></a>

Syq refuses to replace a directory with a file, or a file with a directory.
See [filename and type conflicts](commands/cp.md#filename-and-type-conflicts)
when copying between filesystems with different naming rules.

As a destination, an rclone mount needs rclone's `--vfs-cache-mode writes` or
`full`; otherwise most copies fail. See
[rclone's file caching](https://rclone.org/commands/rclone_mount/#vfs-file-caching).

## Choose which existing files to update

Syq copies missing files and uses existing directories as containers.
Choose how to handle existing files with `--if-exists`.

| Value | Existing files |
|---|---|
| `error-if-different` | Reject differences detected by the selected comparison |
| `error` | Reject every existing file, including identical files |
| `keep` | Leave contents and metadata alone |
| `update` (default) | Update differing contents and apply requested metadata |
| `update-if-older` | Keep newer destinations; otherwise update differing contents |

`error-if-different` normally accepts a file with the same size and
modification time. When only the time differs, it checks contents before
rejecting the file, except [between S3 buckets](object-storage.md#copies-between-s3-buckets).
Use [`--compare hash`](#check-file-contents) to detect changes that preserve
both size and time.

When [preserving hard links](#hard-links-acls-and-extended-attributes),
`error-if-different` checks contents at the first selected name for each
multiply linked source file. It also checks contents before replacing a file
to apply metadata. Both checks apply even with `--compare size` and in previews.

`--as-new` and `--into-new` check only the destination you name; `--if-exists`
applies to every entry the copy writes.

`keep`, `error`, `error-if-different` and `--as-new` also keep a file that
another program creates at the same name during the copy, except that:

- `keep` can replace it on filesystems without an atomic no-replace rename,
  such as NFS, SSHFS and rclone mounts, and FAT and exFAT on macOS.
- The others can replace one created just before syq moves its copy into
  place on rclone mounts and on FAT and exFAT on macOS.
- On S3, all four depend on whether the storage service
  [checks for such a file](object-storage.md#filesystem-differences).

`update-if-older` compares times only before it copies a file, so it can
replace a newer one that another program creates or changes during the copy.
[Some storage services](object-storage.md#filesystem-differences) prevent that.

See [Update policies](commands/cp.md#update-policies) for supported
combinations.

## Choose a transfer strategy

Use `--transfer-strategy` to choose whether syq reuses data from the
file it replaces. By default, copies between machines reuse matching
blocks at the same offset. This saves traffic for appended data, but
an insertion near the start can shift every block.

| Strategy | Behavior |
|---|---|
| `whole-file` | Copy each selected file without reusing blocks from the file it replaces |
| `aligned-block` | Send only the blocks that differ from the old destination file, matching blocks at the same offset |
| `locality` (default) | `whole-file` within one machine, including mounted network filesystems, and `aligned-block` between machines |

```sh
syq cp --srcs-in source --to server --into destination \
  --transfer-strategy whole-file
```

With `whole-file`, [`--compare hash`](#check-file-contents) still checks
for matching contents, while `--hash-or-copy` recopies even identical
files. Either way, syq can reuse a partial file when you
[resume an interrupted copy](#resume-an-interrupted-copy).

In `syq rsync`, `-W` (`--whole-file`) selects `whole-file` and `--no-W`
selects `aligned-block`. S3 and descriptor copies don't accept the option. See
[comparison tuning](tuning.md#compare-block-reuse-with-full-replacement) for
block size and controlled comparisons.

### Make a snapshot from an earlier copy

```sh
syq cp --srcs-in project --into snapshots/today --link-dest=snapshots/yesterday
```

For each file the copy would create or replace, syq looks for the same name
in the earlier snapshot, and hard-links a regular file whose size,
modification time and requested metadata match instead of copying it. Add
`--compare hash` to check the contents before sharing a file. Treat
hard-linked snapshots as read-only: editing a shared file through either name
changes both.

From another machine, syq sends only the blocks of a changed file that differ
from the earlier version, as when it
[replaces a file](#choose-a-transfer-strategy). It sends files under 1 MiB
whole.

Give the path to the earlier snapshot **on the destination machine**. A
relative path starts in your current working directory for a local copy or
download, and in the SSH login's working directory (usually its home
directory) for an upload. For example, both snapshots here are on `backup`.

```sh
syq cp --srcs-in project --to backup --into snapshots/today --link-dest=snapshots/yesterday
```

Supply up to 20 directories in the order syq should try them. A missing
one stops the copy. A matching file whose permissions or other metadata
must differ gets a separate copy. If the destination runs Linux, add
`--dedupe` to let a filesystem such as XFS or Btrfs share identical ranges
with the earlier file.
Where linking or sharing is unavailable, for example because the earlier
snapshot is on another filesystem, the copy still finishes and says why it
used more space.

These options work with named filesystem sources and a local destination
or an ordinary SSH login. Between two servers, the default
[restricted receiver](remote-reference.md#limits-and-unsupported-options)
has no permission to use an earlier snapshot. Use `--coordinate-at local`
to relay the copy through your machine with your own logins. Direct copies
also work when the server running the copy has an
[ordinary login to the other server](remote-reference.md#other-authentication-modes),
for example with `--peer-auth own-credentials`.

S3 copies, descriptor streams and `--in-place` do not support these options. See
[Snapshot links](commands/cp.md#snapshot-links) for which files are linked
and how symlinks in these paths are treated.

## Preview changes

Use `-n` (`--dry-run`) to preview without copying or deleting files. Add
`-v` to list the paths and `--compare hash` to compare file contents.

```sh
syq cp -nv --compare hash project --into backup
```

A preview can still [install syq on an SSH server](install.md#automatic-installation-on-ssh-servers)
and writes any [results file](automation.md#writing-results) you request.
It can't guarantee that every source can be read or the destination written.
To copy while keeping existing files, use `--if-exists keep`.

## Mirror a directory

Use `--prune` to delete extra destination entries after a successful copy.
**Check the deletion boundary first.** These previews differ by one option.

With a named directory, only extras inside **`backup/build`** can be
deleted. A file such as `backup/notes.txt` stays.

```sh
syq cp -nv --prune build --into backup
```

With `--srcs-in`, pruning reaches **all of `backup`**, including
`backup/notes.txt` if there's no `build/notes.txt`.

```sh
syq cp -nv --prune --srcs-in build --into backup
```

To limit deletions, add `--max-delete`. Here `deploy` must already exist.

```sh
syq cp -nv --prune --max-delete 100 --srcs-in build --into-existing deploy
```

Remove `-nv` only after checking the paths. If more than 100 removals are
planned, syq blocks **all** deletions and exits with status 25. Use
`-nv` to see which paths were blocked. With `--prune`, files may already
have been copied or updated. A scan or copy error also prevents pruning.
Ignored paths are kept.

To free space first, use `--prune-before`. It removes extras after syq has
listed the source but before copying. If the copy then fails, the extras stay
deleted. `--max-delete` applies as with `--prune`. See
[Pruning](commands/cp.md#pruning) for restrictions, what can still be deleted
after an interruption, and files kept for recovery.

## Select files by metadata

Use `--where` to select source entries, and `--copy-if` to decide, for each
entry, whether the copy may create or update its destination:

```sh
syq cp --srcs-in project --into backup \
  --where 'src.kind = "file" and src.size >= 1MiB' \
  --copy-if 'not dst.exists or src.mtime > dst.mtime'
```

Excluded source entries protect their destination counterparts from pruning.
See [expressions](expressions.md) for fields and operators.

## Ignoring paths

From the directory containing `project`, preview a copy using the project's
ignore file. `--ignore-from` reads that one file. Syq doesn't look for
nested `.gitignore` files or automatically skip `.git` or other dotfiles.

```sh
syq cp -nv --ignore-from project/.gitignore --srcs-in project --into backup
```

Use `--ignore-from-fd 0` to read patterns from standard input. You can mix
`--ignore`, `--ignore-from`, and `--ignore-from-fd` in command-line order.
For example, this preview includes `keep.o` even though the first rule
excludes object files.

```sh
printf '%s\n' '*.o' '!keep.o' | syq cp -nv --ignore-from-fd 0 --srcs-in project --into backup
```

Alternatively, skip only `node_modules` and object files. This command
doesn't apply the project's ignore file.

```sh
syq cp -nv --ignore node_modules --ignore '*.o' --srcs-in project --into backup
```

Patterns use gitignore syntax and match paths relative to each selected source
directory, in filesystem and S3 copies alike. For example, `/build/` excludes
the top-level `build` directory inside every selected source, but not a
selected directory named `build`. Rules apply in command-line order, the last
match wins, and `!` re-includes a path. `syq rsync` uses the same rules with
`--syq-ignore` and `--syq-ignore-from`, and also takes rsync's own
[filter rules](rsync-compat.md#filter-rules).

| Pattern | Matches |
|---|---|
| `foo` | A file or directory named foo at any depth |
| `/foo` | foo at the source root |
| `foo/` | Directories named foo |
| `*` | Within one path component |
| `**` | Across path components |

Ignored directories are not scanned. To keep part of one, include the parent:

```sh
# Skip other logs, but copy logs/keep and its contents.
syq cp -nv --ignore 'logs/*' --ignore '!logs/keep/' --srcs-in project --into backup
```

## Resume an interrupted copy

If an ordinary copy stops, rerun the same command. If you used `--results`,
give it a fresh filename for each attempt. There's no `--resume` option.
Leave partial files in place so syq can reuse matching data as well as
completed files. A preview can show the full size of a missing file before
syq knows how much it can reuse. Check `bytes_unchanged` in the
[final result](automation.md#result) to see how much data the receiver
already had.

For example, if the connection drops while copying a new
file to or from a server, syq can keep a partial file once it has written
at least 1 MiB. Smaller files may start over. If the source is missing at
the final check, syq reports a failure and can leave even a complete file
under a temporary name.

If your laptop joins another network during a copy, its connections die
without notice. Syq mostly finds out within seconds. It can take about a minute
if the laptop keeps its address or the data goes over SSH. Then:

- A download finishes over new connections. But it stops like an upload if syq was
  still looking for the files to copy, if it moves files or copies hard links, or if
  the server is a Mac and sends the data over SSH.
- An upload mostly still sends its files, but stops before the end, up to about a
  minute later, and asks you to run the command again, which takes a moment. So does a copy
  between two servers that goes through your laptop.
- If the two servers copy directly, the command stops and says so. The copy can go
  on without you.

A short interruption or a slow connection doesn't count as lost. To tell the
difference, syq logs in to the server again. As long as that fails, the copy
waits for the network, for up to a quarter of an hour. On macOS, it may give up
after five minutes.

In some cases syq can't tell, and a copy whose connection is lost waits just as
long, or rarely for half an hour. If you don't want to wait, interrupt it and
rerun the command. This happens when:

- logging in again needs a password, the touch of a security key, a jump host or
  other special SSH options;
- an [enrolled receiver](remote-to-remote.md) or your laptop approved the copy;
- other machines [carry the data](#choose-where-the-data-travels);
- a copy started within seconds of another command, whose login it shares;
- syq was still connecting, or installing itself on the server;
- the copy reads or writes [a pipe](#shell-pipelines-and-file-descriptors).

For connections over SSH, `ServerAliveInterval 15` in your SSH configuration makes
that about a minute. But then an interruption of a minute ends the copy, too.

The rerun applies the same placement and `--if-exists` checks, so a `-new`
placement or `--if-exists=error` refuses entries the first run created, and
`error-if-different` refuses files that differ, because it can't tell a partly
written file from one it must leave alone. To finish such a copy, rerun with
`--if-exists=update`, which also updates every other differing file the first
policy protected, or, for a `-new` placement, with `--into` or `--as`. To
give directories the first run created their source permissions, add
`--copy-metadata=permissions,mtime` to the rerun.

When a rerun finishes a file, it removes its partial files only if it can
tell that no other program has them open for writing. If a writer is
still active or syq can't tell, as on macOS and network filesystems, syq
leaves them and reports how many files have leftovers. It does the same when
one of them could be a file the copy itself reads or writes: when a source
file has such a name, or the source and destination directories overlap.
Partial files of files of a few MiB or less can stay without a report. Let all
copies into the directory finish, then preview the cleanup.

```sh
syq clean-partials --dry-run -v backup
```

Check the list for files of your own that match syq's temporary names
before running `syq clean-partials backup`. See
[`syq clean-partials`](commands/clean-partials.md) for what it removes
and which recovery entries need inspection.

## Check file contents

With `--compare metadata` (the default), syq skips files whose size and
modification time match. Use `--compare size` to skip regular files of equal
size even if their timestamps or contents differ. To detect edits that preserve
both size and time, select a digest:

```sh
syq cp --compare hash --srcs-in project --into backup
```

`--hash-or-copy` also rechecks those files, but compares contents only where
the [transfer strategy](#choose-a-transfer-strategy) compares blocks, and
recopies other files whole. With the default strategy, it recopies every file
in a copy within one machine.

To require known contents, give
[expected hashes in a mapping](integrity-checking.md#expected-hashes). See
[Integrity checking](integrity-checking.md) for timestamp precision and the
algorithms. For consistent source data, stop other writers or copy a snapshot.

## In-place writes

Syq normally writes each file under a temporary name and renames it into place
when it's complete. Replacing a file this way needs write permission on its
directory and room for a second copy. Use `--in-place` when that cost matters:

- `--in-place=new` writes new files directly at their final names, which
  saves a temporary name and a rename for each one; existing files are still
  replaced as usual. Readers can see a file before it's complete, and an
  interruption can leave it incomplete.
- `--in-place=update` also updates existing files where they are, writing
  only the changed parts, so a small change to a large file needs no second
  copy.
  Anyone who has the file open, or opens it during the copy, can read the new
  contents, and an interruption can leave a mix of old and new contents.
  Nothing else should write to the file during the copy.
  `syq rsync --inplace` does the same.

```sh
syq cp --in-place=update disk.img --to server --into /vm
```

Even a shrinking file can need free space. If syq has to write data into a
hole in a sparse file, it may need to allocate blocks before it can safely
shorten the file.

After a failed or interrupted in-place copy, retry with `syq cp --compare hash`
or `syq rsync --checksum`. An incomplete file can already have the source's
size, and `--compare size` can then skip it. If it also has the source's
modification time, `syq cp` can skip it by default, and so can `syq rsync` with
`-t` or `-a`. With
[`--remove-source-files`](rsync-compat.md#remove-source-files), `syq rsync` can
then delete the source.

Syq writes into an existing file only when doing so gives nobody access to
the new contents that an ordinary copy wouldn't. It replaces other files as
usual, such as a file with other hard links or another owner, or one on a
filesystem
[where syq can't tell whether it has other names](commands/cp.md#how-syq-changes-existing-files-and-directories);
the summary says how many and why. Until the copy succeeds, files written in
place stay writable by their owner, and some are readable only by their
owner; an interrupted copy can leave them that way, and a rerun fixes this
only with `--copy-metadata=permissions`. See
[Update policies](commands/cp.md#update-policies) before combining in-place
writes with other policies.

When syq finds that a source changed while it was being copied, it copies it
again. If the source has also become more private, and others could read the new
file that syq had begun in place, syq first replaces that file with a private
one. What it had written before then can include some of the new contents.

<a id="preserve-metadata"></a>

## Copy metadata

By default, new and updated files get the source's modification time. New
files also get the source's read, write and execute permissions, limited by
the umask or the directory's default ACL; existing files and directories keep
theirs. The exception is the setuid and setgid bits of a file syq replaces, as
it does by default when it updates one: the new file keeps the setuid bit
only if it ends with the same owner, and the setgid bit only if it ends with
the same group, and on some filesystems it loses both (see
[Set-ID bits of replaced files](commands/cp.md#set-id-bits-of-replaced-files)).
Files whose contents already match keep all their metadata, so if their times
differ, they can be read again on every run; add `--copy-metadata=mtime`
(alias `times`) to make the times match.

To preserve more, choose what to copy, as with rsync's options:

```sh
syq cp --copy-metadata=permissions,ownership project --into backup
```

| Syq option | Corresponding rsync option |
|---|---|
| `--copy-metadata=permissions` | `-p` |
| `--copy-metadata=ownership` | `-o -g --numeric-ids` |
| `--copy-metadata=specials` | `-D` (devices and special files) |
| `--copy-metadata=hardlinks` | `-H` (regular files) |
| `--copy-metadata=acls` | `-A` (native ACLs; implies permissions) |
| `--copy-metadata=xattrs` | `-X` (extended attributes) |
| `--copy-metadata=atimes` | `-U` (access times; on Linux, kernel 5.8 or later) |
| `--copy-metadata=crtimes` | `-N` (birth times; macOS destination) |
| `--open-noatime` | `--open-noatime` (ask to read without updating source access times); rsync's `-UU` selects both this and `-U` |

`--open-noatime` works on named source files, including uploads to S3 and
copies to an output descriptor. Syq warns and continues with ordinary reads
if the system or your permissions prevent this.

Setting ownership needs suitable privileges on the destination. Hard links,
ACLs, xattrs, access times and birth times are not part of `syq rsync -a`, and
descriptor, stream-mapping and S3 copies reject them. No option preserves
filesystem flags such as immutable, or restores ctime or inode numbers. See
[metadata details](commands/cp.md#metadata-details), and
[Copies between S3 buckets](object-storage.md#copies-between-s3-buckets) for
S3 headers, tags and storage class.

<a id="times-and-sparse-files"></a>

A sparse file, such as a disk image, has holes: areas that read as zeros and take up
no space. Local and SSH copies keep most of them if syq can rely on the source's
filesystem to say where they are, and if the destination's can have holes. In a local
copy on Linux, that usually means a source on ext4, XFS or Btrfs, because older
versions of others, such as ZFS and tmpfs, can take new data for a hole. Otherwise
syq writes zeros. It can also do so for short holes, for most files of up to 64 MiB
that go to or come from another machine, and for files that it writes in place on a
Mac. A new file on another filesystem or machine usually needs room for its whole
length at first.

`--sparse` turns runs of zeros into holes when syq writes a named destination
file, including downloads from S3 and copies from a pipe or descriptor. Syq
doesn't reserve space for the whole file up front. The destination filesystem
must support holes, or the copy can fail. Short or unaligned runs can still take
up space, and blocks cloned from an existing file can keep their allocation.
Files that syq skips keep their existing layout.

At the end of a sparse descriptor copy, syq frees space allocated as the file
grew. On a Mac, syq reads the whole staged file again. On XFS, syq checks for
unwritten gaps and frees them one by one. Older kernels can fill some of
these gaps with zeros, which still take up space.

Both options work on files here or on an SSH server. Neither applies to the
descriptor itself, to stream mappings or to copies between buckets.

### Hard links, ACLs, and extended attributes

For archival copies on Linux or macOS:

```sh
syq cp --copy-metadata=permissions,ownership,specials,hardlinks,acls,xattrs --srcs-in source --into backup
```

Or use rsync syntax.

```sh
syq rsync -aHAX --numeric-ids source/ backup/
```

With `hardlinks`, selected names for the same file share one destination file
in local and SSH copies; links to files outside the selection are not
reconstructed. A large tree takes longer to start copying. On a filesystem
without hard links, such as FAT, exFAT or an rclone mount, syq copies one name
of each group and reports the others as failed.

`acls` copies ACLs along with permissions, and `xattrs` copies extended
attributes; see
[ACLs and extended attributes](commands/cp.md#acls-and-extended-attributes)
for which ones, between which systems, and what happens to the destination's
own.

<a id="how-syq-changes-existing-files-and-directories"></a>

If destination files have other hard links or another owner, a directory's
permissions block a change, or updating only metadata is unexpectedly slow,
see
[How syq changes existing files and directories](commands/cp.md#how-syq-changes-existing-files-and-directories).

## Symlinks

Syq copies the symlinks inside a directory as links. A symlink you name as a
source stops the copy: pass `--follow-src` to copy what it points to, or name
it with `--src-non-dir` to copy the link itself. If a shell glob such as
`project/*` names links, `--srcs-in project` copies the directory's contents
instead and keeps its links as links. A symlink elsewhere in a path
you supply also stops the copy unless you pass `--follow-src` for source paths
or `--follow-dst` for destination paths. `--follow` does both, and also
follows paths given to options such as `--ignore-from`. None of them follows a
link another user made in a shared sticky directory such as `/tmp`; see
[Which symlinks are followed?](security.md#which-symlinks-are-followed).

Preview copying the directory `current-project` points to as `backup/current-project`.

```sh
syq cp -nv --follow-src current-project --into backup
```

Or copy the link itself.

```sh
syq cp -nv --src-non-dir current-project --into backup
```

If `backup` is a link, put `project` inside the directory it points to.

```sh
syq cp -nv project --follow-dst --into backup
```

`--as PATH` names the entry to replace, so `--follow-dst` only applies to its
parent directories: `syq cp report.txt --as latest --follow-dst` replaces a
symlink named `latest`, leaving its target unchanged. See
[Filesystem attacks](security.md#filesystem-attacks) for the security details.

<a id="keep-sources-inside-a-directory"></a>

## Choose a source directory

Use `-C DIR` (or `--cwd DIR`) to resolve source paths from another directory:

```sh
syq cp -C /srv/data reports photos --into backup
```

This copies `/srv/data/reports` and `/srv/data/photos` into `backup`. `-C`
applies on the machine selected by `--from`, and doesn't change where relative
destination paths start.

Use `--root DIR` instead when selections must stay inside that directory.
Sources must then be relative: `../private` is refused, and even with
`--follow-src`, symlinks can't lead outside the root.

One copy accepts up to 1,024 named sources, such as a shell glob's expansion.
For more, select their parent directory with `--srcs-in` and leave out what
you don't want with `--ignore` or `--where`, or split the copy.

## Shell pipelines and file descriptors

Use `--src-fd 0` to read bytes from standard input. For example, save
generated data directly on the server.

```sh
python make_report.py | syq cp --src-fd 0 --to server --as report.csv
```

Use `--as-fd 1` to feed a remote file to a local program. Only the file
bytes go to stdout.

```sh
syq cp --from server report.csv --as-fd 1 | python analyze_report.py
```

The same options work with local files and S3 objects. Check the whole
pipeline's status: a failed producer can leave syq with an incomplete stream
that ends normally. See [file descriptors](commands/cp.md#file-descriptors)
for process substitution, named pipes, and failure handling.

<a id="environment-variables-and-local-files"></a>

For environment overrides and cache locations, see
[Environment and local files](environment.md).
