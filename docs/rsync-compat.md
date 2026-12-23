# Rsync compatibility

For examples, start with [Use rsync-style commands](rsync.md).
See [`syq rsync`](commands/rsync.md) for all accepted options.

## Differences to check before switching

| Area | Syq behavior |
|---|---|
| Filters | `--exclude`, `--include`, rule files, and `-f` work as in rsync, but per-directory rules and rule modifiers are refused ([details](#filter-rules)) |
| Deletion timing | Extras are deleted after copying, and not at all after scan or copy errors; no delete-before or delete-during mode ([rules](copy-files.md#mirror-a-directory)) |
| Positive `--max-delete N` | Deletes nothing if the plan exceeds N; rsync deletes up to N |
| Destination collisions | Distinct sources claiming the same destination fail before copying |
| `--ignore-existing` | Keeps an existing non-directory even where the source would create a directory |
| Type changes | Refuses replacement between a directory and any non-directory, even when the directory is empty |
| `--update` | Checks mtimes only for regular files; replacements between non-directory types still occur |
| Read-only destination directories | Briefly adds owner access, as rsync does, but then restores each directory's exact mode; `--syq-widen-dirs` changes this ([details](commands/rsync.md#copy-policy-and-filtering)) |
| Resume | Keeps syq partial files a later copy can resume from; cannot reuse rsync partials |
| Existing files | Often replaced where rsync changes them in place; see [below](#existing-files) |
| Delta transfer | Reuses matching blocks only at the same offsets in the destination file. Local copies default to whole-file and remote copies to block reuse; `-W` / `--whole-file` disables reuse and `--no-W` enables it |
| `--rsync-path PATH` | Exact syq executable path, not a shell fragment |
| SSH login and host | The [same name restrictions as ordinary SSH copies](commands/cp.md#ssh-names) apply before the colon in `[USER@]HOST:PATH`. For IPv6, use an SSH config alias because the first colon starts the path |
| `--remove-source-files` | Local sources only; removes regular files after the whole copy finishes ([details](#remove-source-files)) |
| `-R` / `--relative` | All sources must share the directory before the kept path; can't be combined with `--delete` ([details](#relative-paths)) |
| `-i` / `--itemize-changes` | `-ii` is refused; a few columns differ ([details](#itemized-changes)) |
| Remote-to-remote | Refused; use native `syq cp` |

### Existing files

Rsync changes some existing files in place, so every hard link to the file
sees the change. In these cases syq instead replaces the file at the name it
copies to, and other hard links keep the old file:

- With `--inplace`, a file with other hard links, another owner, or wider
  permissions than the copy gives it ([In-place writes](copy-files.md#in-place-writes)).
- When only metadata changed, a file with other hard links or an unexpected
  owner, and any file where syq can't tell it has no other names, such as on
  SMB, SSHFS, and some NFS and macOS volumes.
- Symlinks, named pipes, and devices whose metadata changes.

See [Copy metadata](copy-files.md#copy-metadata) for the details.

### Filter rules

Rules from `--exclude`, `--include`, `--exclude-from`, `--include-from`, and
`-f`/`--filter` apply in command-line order, and the first rule that matches a
path decides. An excluded directory is not scanned, so nothing below it can be
included again; put `--include='*/'` before a final `--exclude='*'` to keep
directories open:

```sh
# Copy only .jpg files, with the directories they are in.
syq rsync -a --include='*/' --include='*.jpg' --exclude='*' photos/ backup/
```

Patterns match as in rsync. A leading `/` anchors a pattern to the top of the
transfer, a trailing `/` matches only directories, and a pattern without a `/`
matches a name at any depth. `*` and `?` stay within one name, `**` crosses
directories, `[...]` is a character class, and `dir/***` matches a directory
and everything in it. A source without a trailing slash is part of the paths,
so `syq rsync -a --exclude=/src/build src backup/` skips `src/build`, and a
rule can exclude that source itself.

In rule files, blank lines and lines starting with `#` or `;` are skipped, and
`-` reads standard input. A value or line may start with `+ ` or `- `, and `!`
clears the rules before it. `-f` takes `+`/`include`, `-`/`exclude`,
`.`/`merge FILE` (whose rules take its place), and `!`/`clear`. With
`--delete`, excluded destination paths are kept; `--delete-excluded` removes
them.

Syq refuses these rather than approximating them:

- Per-directory rules: `dir-merge` (`:`), `-F`, and `-C`/`--cvs-exclude`.
- `hide`, `show`, `protect`, and `risk` rules, and rule modifiers such as
  `-/` or `exclude,s`.
- `**` inside a name (`a**b`), `**/**`, `[[:alpha:]]` and other classes
  inside a class, non-ASCII characters in a class, and patterns that are not
  UTF-8.
- Filter rules with `--syq-ignore`, `--files-from`, or `-R`, and `-R` with
  `--syq-ignore`.
- Rules that mean different things for different sources, because they name
  a source given without a trailing slash. Give each source a trailing slash,
  or copy them separately.

`--from0` applies only to `--files-from`, not to rule files.

### Relative paths

`-R` keeps each source's path at the destination, and gives the directories
leading to it their source permissions and times:

```sh
syq rsync -aR photos/2024/june backup/          # creates backup/photos/2024/june
syq rsync -aR /data/./photos/2024 backup/       # creates backup/photos/2024
```

`/./` marks where the kept path starts; without it, a relative path is kept
from the current directory and an absolute one from `/`. All sources must
share that starting directory on the same machine. A kept path can't contain
`..`; put `/./` after it instead. `-R` can't be combined with `--delete`,
`--files-from`, filter rules, or `--syq-ignore`, and syq refuses a
destination where a kept path's copy would land inside a kept path. Without
`-r`, a named directory is created without its contents, where rsync skips
it.

`-R` copies a kept symlink as a symlink. Rsync follows one named with a
trailing slash (`link/`) and copies the directory it points to; syq reports
that path as an error instead, and copies the rest.

### Remove source files

**Use `--checksum` with `--remove-source-files` if you need to verify
existing files before deleting the originals.** With `-t` or `-a`, syq can
count a file as up to date if its size matches and its modification time
matches to the second.
An interrupted `--inplace` copy can leave a file that passes this check
even though some bytes are missing or wrong. A retry can then delete the
good source, even if you leave off `--inplace`.

For a move, [`syq mv`](commands/mv.md#how-syq-moves) compares the contents
of existing files by default.

`--remove-source-files` removes each regular source file that the copy wrote
to the destination or found already up to date there, as rsync does. Syq
removes them once the whole copy has finished, and none if the copy stopped on
an error. A file that was skipped, failed, or changed after the copy read it
stays, as does one whose destination is the source file itself, reached
through another name, `localhost:`, or another mount of the same storage
that shows the same inode numbers, as NFS does; each such file, and each one
syq can't remove, is an error (exit 23). Through a mount that shows other
inode numbers, as many SMB, SSHFS, and other FUSE mounts do, syq can't tell
that the destination is the source and removes it, so don't copy onto a
source's own storage through one. A dry run removes nothing. Rsync also
removes the symlinks and special files it copied; syq keeps them, and every
directory.

Just before removing a file, syq checks that it is still the file the copy
read. On USB sticks and memory cards (FAT and exFAT) and filesystems such as
SSHFS, whose inode numbers don't last, it goes by the file's size and
modification time. Someone who can rename entries in its directory can still
swap in another file between that check and the removal (see
[Limits of path protection](security.md#limits-of-path-protection)), so use
`--remove-source-files` on files nothing else is changing.

Sources must be local: a pull with `--remove-source-files` is refused, as is
`-H`. Like rsync without `--fsync`, syq doesn't wait for copied files to reach
the destination's disk before removing their sources, so a crash or power
loss soon after can lose them.

### Itemized changes

`-i` lists each change on standard output as rsync does, in place of `-v`'s
file list:

```text
cd+++++++++ photos/
>f+++++++++ photos/a.jpg
>f.st...... notes.txt
.f...p..... script.sh
cL+++++++++ latest -> photos/a.jpg
*deleting   old.txt
```

The first column is `>` for a file written locally, `<` for one sent to a
server, `c` for a created directory, symlink, or special file, `.` when only
attributes change, and `h` for a hard link. As in rsync, `c` in the third
column marks a regular file only with `-c`; syq sets it only when it knows
the contents differed. `u`, `n`, or `b` (access and creation times), `a`, and
`x` show changes only for attributes the copy preserves. `-q` hides the list,
and `-ii`, which also lists unchanged files, is refused. A control
character (a tab too) or a byte that isn't UTF-8 in a name is shown as `\#`
and its octal value, rsync's escape, so a name can't start a line of its own.

### Comparison

When you preserve modification times with `-t` or `-a`, `syq rsync` skips
files whose size and modification time match to the whole second
([details](integrity-checking.md#comparison)). Use `-c` to compare their
contents too. `-I` (`--ignore-times`) also stops trusting size
and time, but compares only the files block reuse would compare (by default,
every file in a remote copy) and copies the rest whole, so files that already
match can be rewritten. `-c` wins when both are given.

### Other options

`--numeric-ids` and `--partial` are accepted and change nothing: syq always
uses numeric IDs and keeps
[partial files to resume from](copy-files.md#resume-an-interrupted-copy). `-P`
shows progress. Compression is on by default, so `-z` adds nothing. `-B` /
`--block-size` sets syq's comparison and reuse block size, within the range in
the [tuning table](tuning.md#transfer-controls).

`-H` preserves hardlinks between selected regular files. On Linux and macOS,
`-A` preserves ACLs and `-X` extended attributes. `-S` turns written zero
ranges into sparse holes. See the
[preservation rules and limits](copy-files.md#copy-metadata).

## Unsupported features

| Feature | Options or syntax |
|---|---|
| Per-directory and advanced filter rules | `-F`, `-C` / `--cvs-exclude`, `dir-merge`, `hide`, `show`, `protect`, `risk`, rule modifiers |
| Backup and alternate destination trees | `--backup`, `--backup-dir`, `--suffix`, `--link-dest`, `--compare-dest`, `--copy-dest` |
| Following descendant links | `-L`, `--copy-links`, `--copy-unsafe-links`, `-k`, `--copy-dirlinks`, `-K`, `--keep-dirlinks` |
| Link filtering or rewriting | `--safe-links`, `--munge-links` |
| Other placement and filesystem controls | `--no-implied-dirs`, `--partial-dir`, `-x` / `--one-file-system` |
| Early deletion | `--delete-before`, `--delete-during`, `--force` |
| Other comparison and output controls | `--size-only`, `--modify-window` (FAT destinations are compared at two seconds automatically), `--chmod`, `--log-file`, `--out-format` |
| Daemon connections | `rsync://`, `host::module` |

For hard-linked snapshots, use
[`syq cp --link-dest`](copy-files.md#make-a-snapshot-from-an-earlier-copy)
instead of `syq rsync`.

Symlinks are copied with their targets unchanged. `--insecure-links` only
relaxes the ownership check on symlinks in paths you type; it does not follow
symlinks beneath a selected source, nor a link another user made in a shared
sticky directory such as `/tmp` (see
[Which symlinks are followed?](security.md#which-symlinks-are-followed)).

## File-list parsing and help

With `--files-from`:

- `dir/` and `dir` select the same entry. Neither selects contents unless
  `-r` is explicitly supplied; `-a` alone does not enable recursion here.
- Blank entries and names starting with `#` or `;` are ignored, also with
  `--from0`; use `./#name` for a literal name.
- A listed source whose parent is a symlink fails that entry with exit 23.
- Use `--from0`, not `-0`, for NUL separators.

`-h` alone does not show help; use `--help` or `--help-all`.

## Syq extensions

Most syq-specific options carry a `--syq-` prefix. `syq rsync` also accepts
syq's `--performance-tuning`, `--resource-limits`, and
[`--integrity-checking`](integrity-checking.md) for extra payload checks.

`--syq-ignore` and `--syq-ignore-from` take
[gitignore patterns](copy-files.md#ignoring-paths), where the last match wins
and `!` re-includes a path; they can't be combined with rsync's filter rules.

## Compare without copying

```sh
syq rsync -ancv project/ backup/
```

Compares contents without copying and lists planned changes.
