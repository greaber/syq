# syq bisync

Keep two local directories in sync in both directions, such as a folder on
your laptop and its copy on a USB disk. Each run compares both directories
with a baseline, the state the previous run left them in, so it can tell a
file you created on one side from a file you deleted on the other.

```sh
syq bisync --resync ~/notes /mnt/usb/notes   # the first time
syq bisync ~/notes /mnt/usb/notes            # every time after that
```

Both directories must be on this machine. Neither may be inside the other,
and they must not contain the same directory through different paths, such
as bind mounts.

## What a run does

| On one side since the last run | On the other side | Result |
|---|---|---|
| Created or changed | Unchanged | Copied to the other side |
| Deleted | Unchanged | Deleted on the other side, unless `--no-delete` |
| Changed | Changed the same way | Recorded; nothing to copy |
| Deleted | Deleted | Forgotten |
| Changed | Changed differently, or deleted | A [conflict](#conflicts) |

Bisync compares contents. A file whose size, modification time, change time
and inode are as the last run recorded them counts as unchanged; otherwise
bisync reads it and compares its BLAKE3 hash. `--hash` reads every file
instead. Symlinks are copied as symlinks and never followed; their target is
their content. A copied file keeps its permission bits and modification
time, but changing only a file's permissions or times is not a change.
Bisync leaves FIFOs, sockets and devices alone and warns about them; when
one takes the place of a directory, what was in that directory stays as it
is on the other side.

Each copy is written to a temporary file beside its destination, flushed to
disk, and renamed into place, one file at a time. A large first `--resync`
is therefore slower than [`syq cp`](cp.md). Before replacing or deleting
anything, bisync checks that it is still what the run found; an entry that
changes during the run is reported and left for the next run.

Bisync ignores the temporary files of interrupted syq copies, named
`.NAME.syq-tmp.…`, but a directory that holds one cannot be deleted.
[`syq clean-partials`](clean-partials.md) removes those that are files;
delete a symlink with such a name yourself.

Bisync reads every directory in both trees before it changes anything, and
a directory it cannot read stops the run, so that its contents never look
deleted. The root-only `lost+found` at the top of an ext4 disk is such a
directory: synchronize a directory below the top instead.

## Conflicts

A path changed differently on both sides is a conflict. `--conflict` decides
what happens to it:

| `--conflict` | Result |
|---|---|
| `error` (default) | Neither side changes. Bisync reports the path, synchronizes everything else, and exits with status 23. Later runs report it again until you make the two sides agree. |
| `keep-both` | The newer version, by modification time (the left one on a tie), keeps the name. The other is saved beside it on both sides as `NAME.syq-conflict-YYYYMMDDTHHMMSSZ-SIDE`, where SIDE is the side it came from. |
| `left`, `right` | That side's version replaces the other one. |
| `newer` | The version modified more recently replaces the other one. Equal times leave the conflict unresolved, as `error` does. |

A deletion never wins a conflict: under every policy but `error`, a file
deleted on one side and changed on the other is restored from the changed
side. A directory on one side against a file or symlink on the other, or a
directory replaced on one side while its contents changed on the other, is
always left for you to resolve.

## The baseline

Without a baseline, bisync cannot tell a deletion from a new file, so it
refuses to run until you pass `--resync`. A resync copies whatever is
missing on each side, deletes nothing, treats a path that differs between
the two sides as a conflict, and records a new baseline. Under
`--conflict left`, `right` or `newer`, a resync therefore replaces the
differing files of one side. Use it again whenever you want to start over,
for example after moving one of the directories, or when the baseline is
damaged or was written by a newer syq; a resync does not read the old one.
If a resync is interrupted, run it again: an ordinary run would still
compare with the old baseline.

The baseline is a JSON file in `~/.local/state/syq/bisync/` (or
`$XDG_STATE_HOME/syq/bisync/`), named after a hash of both directories'
resolved paths in order. Swapping LEFT and RIGHT, or reaching a directory by
another real path, therefore needs `--resync`. `--state FILE` keeps it in
FILE instead, which must be outside both directories.

Bisync needs to write there: it holds a lock, `FILE.lock` beside the
baseline, for the whole run, so a second run on the same pair fails instead
of waiting, and it stops before changing anything when it cannot create the
lock. At the end it replaces the baseline atomically. The baseline records
only what the run synchronized, so a path that failed or stayed in conflict
is compared with its old baseline next time. If the baseline cannot be
saved, the run fails; the next run finds the copied changes on both sides,
identical, and records them.

## Mass deletions

If one side looks empty, perhaps because a disk is not mounted, a run would
delete everything on the other side. `--max-delete` refuses to run, changing
nothing, when it would delete more than this from either side: a count `N`,
or `N%` of the entries in the baseline (default `50%`). A directory and each
entry inside it count separately. The run exits with status 25. Check that both directories are what you expect, then run again
with `--force` if the deletions are intended.

## Output

Bisync reports conflicts, failures and a summary on stderr. `-v` lists each
change on stdout, and `--dry-run` lists them without changing either
directory or the baseline.

`--json` writes one JSON object per line to stdout instead. Paths are
tagged as in [automation results](../automation.md#record-envelope).

| `type` | Fields |
|---|---|
| `copy` | `path`, `from` and `to` (`left` or `right`), `kind` (`file`, `dir` or `symlink`), `status` |
| `delete` | `path`, `side`, `kind`, `status` |
| `keep-both` | `path`, `loser` (the side whose version was saved), `saved_as`, `status` |
| `conflict` | `path`, `reason` (`both-changed`, `both-created`, `changed-deleted` with `deleted`, or `directory`), `left` and `right` kinds (null when absent), `resolution` (`unresolved`, `left`, `right` or `keep-both`) |
| `skip` | `path`, `reason` (`special`, or `no-delete` with `side`) |
| `error` | `path`, `message`: the path could not be compared |
| `summary` | Last: `status` (`success`, `partial` or `refused`), `dry_run`, `copied_to_left`, `copied_to_right`, `deleted_from_left`, `deleted_from_right`, `conflicts`, `unresolved`, `failed`, `baseline`, and for a refused run `refused` with `side`, `deletions` and `baseline_entries` |

`status` is `planned` in a dry run or a refused run, `done`, or `failed` with
an `error` message.

| Exit status | Meaning |
|---|---|
| `0` | Both directories are in sync |
| `1` | The run stopped: before changing anything, for lack of a baseline, a lock held by another run, or a directory that could not be read; or after synchronizing, when the changes could not be flushed to disk or the baseline could not be saved |
| `2` | Invalid arguments |
| `23` | Some paths stayed in conflict or failed; everything else was synchronized |
| `25` | `--max-delete` refused the run; nothing changed |

<!-- CLI: bisync -->
```text
syq bisync [OPTIONS] <LEFT> <RIGHT>
```

## Arguments

| Argument / option | Meaning |
|---|---|
| `<LEFT>` | One directory |
| `<RIGHT>` | The other directory |

## Baseline

| Argument / option | Meaning |
|---|---|
| `--resync` | Merge both directories as if neither had deleted anything, then record a new baseline; required the first time |
| `--state <FILE>` | Keep the baseline in FILE, outside both directories, instead of under ~/.local/state/syq/bisync/ |

## Changes and conflicts

| Argument / option | Meaning |
|---|---|
| `--conflict <POLICY>` | How to settle a path changed differently on both sides<br><br>Possible values:<br>- error: Change neither side, report the path, and exit with status 23<br>- keep-both: Keep the newer version under the name and save the other beside it on both sides as NAME.syq-conflict-TIME-SIDE<br>- left: The left version replaces the right one<br>- right: The right version replaces the left one<br>- newer: The version modified more recently replaces the other; equal times leave the conflict unresolved<br><br>[default: error] |
| `--no-delete` | Do not carry deletions to the other side; they are carried by a later run without this option |
| `--max-delete <N\|N%>` | Refuse to run if it would delete more than N entries, or N% of the baseline's entries, from either side<br><br>[default: 50%] |
| `--force` | Run even when --max-delete would refuse |
| `--hash` | Hash every file to find changes, instead of trusting an unchanged size, modification and change time, and inode |

## Preview and output

| Argument / option | Meaning |
|---|---|
| `-n, --dry-run` | Show what would change, without changing either directory or the baseline |
| `--json` | Write NDJSON records of each change, conflict and the outcome to stdout |
| `-v, --verbose` | List each change |
| `-q, --quiet` | Print only conflicts, failures and errors |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->
