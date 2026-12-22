# syq find

List files and directories beneath paths on this machine, on an SSH server,
or in an S3 bucket:

```sh
syq find src --where 'extension = "rs" and size > 10KiB'
syq find --on nas /backup --depth 2 --long
syq find --on s3://backups laptop/photos --json
```

Paths print relative to where the listing starts, beginning with each `PATH`
as you gave it: `syq find src` prints `src/main.rs`, and `syq find` alone lists
the current directory, or the bucket's root on S3, printing `main.rs` without
a `./`. A directory `PATH` lists what it holds, not the directory itself; any
other `PATH` lists only itself. `-C DIR` sets where relative paths start, and
`--root DIR` also refuses paths that lead outside it. Directories print
without a trailing slash.

`--depth N` lists `N` levels beneath each path, counting the entries directly
in it as level 1; [`syq ls`](ls.md) is `syq find --depth 1`. Symlinks inside
directories are listed, never followed; `--follow` follows symlinks only in
the paths you give.

By default, output streams while the listing runs. Entries in one directory
come in byte order on filesystems; on S3, entries from different directories
arrive in no particular order. A nonzero exit status means the listing is
incomplete. An entry that can't be read is reported on stderr and skipped, and
the listing goes on and fails at its end; a `PATH` that doesn't exist fails the
command before anything prints.

Use `--limit N` to stop after the first N matches across all paths. With
`--sort FIELD[:asc|desc]`, the listing scans all matches before printing.
For example, `syq find --where 'kind = "file"' --sort size:desc --limit 20`
prints the 20 largest files and keeps only 20 matches in memory.
`--limit 0` checks the search roots and prints nothing.

Sort by `path`, `name`, `size`, `mtime`, or `depth`. The default direction is
ascending. Names and paths use raw byte order, and ties use ascending path
order in either direction; if an S3 object and directory share that path and
sort key, the directory prints first. Size uses the listed file size, and
time uses the filesystem modification time or S3 Last-Modified. Missing
values sort first in ascending order and last in descending order. Depth
counts direct children and individually named files as level 1.

## Output

By default, `find` and `ls` print one path followed by a newline. In a
terminal, both the default and `--long` output quote names and symlink
targets containing control characters, invalid UTF-8, double quotes or
backslashes. A newline in a name appears as `\n`.

Pipes and redirected files get the original bytes, so a name can span
several lines. To pass paths to another program, use `-0` (`--null` or
`--print0`) to separate them with NUL bytes. Here `--` tells `du` to
treat names beginning with a dash as paths.

```sh
syq find -0 | xargs -0 du --
```

`--long` prints each entry's kind, size, modification time in UTC, and path,
and `-> TARGET` after a symlink. On S3, the time is the S3 Last-Modified time.

`--json` prints one object per line. On filesystems it holds `path`, `kind`,
`size` for regular files, and `mtime` in Unix seconds; on S3, `path`, `kind`,
`size`, `s3_last_modified` and `etag` from the listing, without a request for
each object:

```json
{"path":"src/main.rs","kind":"file","size":1824,"mtime":1795517300}
```

`--include` chooses the fields after `path` instead, from `kind`, `size`,
`mtime`, `s3_last_modified`, `etag`, `mode`, `uid`, `gid`, `ctime` and
`link_target`. `s3_last_modified` and `etag` apply only to S3, and `ctime` and
`link_target` apply only to filesystems; requesting another endpoint's field is
an error. An entry without a selected field, such as a directory's `size`,
leaves it out. On S3, passing `--include kind` checks each object's stored kind
(distinguishing symlinks from regular files), whereas the default `--json`
fields read only the listing. `--json` fails if a path or a requested
symlink target isn't valid UTF-8.

## Filtering

`--where` filters every entry, directories included, with an
[expression](../expressions.md#find-and-ls). You can omit `src.` in a
listing. Keep it to [reuse a filter in a copy](../expressions.md), as in
`src.extension = "txt"`. Use units for sizes, as in `size > 2B`.

```sh
syq find --where 'kind = "dir" and name glob "*-old"'
syq find logs --where 'path glob "logs/2026-*/**" and mtime > now - 7d'
```

`path` in an expression is the path before display quoting. To skip whole
directories without reading them, use `--ignore PATTERN` or
`--ignore-from FILE`. Their [gitignore-style rules](../copy-files.md#ignoring-paths)
match paths relative to each `PATH`.

On S3, see [List objects](../object-storage.md#list-objects) for the requests
`find` makes and the permissions it needs.

<!-- CLI: find -->
```text
syq find [OPTIONS] [PATH]...
```

## What to list

| Argument / option | Meaning |
|---|---|
| `--on <ENDPOINT>` | Endpoint to list ([USER@]HOST[:PORT], or s3://BUCKET[/PREFIX] or another configured PREFIX://); omitted means local |
| `-C, --cwd <DIR>` | Resolve relative paths from DIR; on S3, a key prefix |
| `--root <DIR>` | Resolve paths inside DIR and refuse any that lead outside it |
| `--follow` | Follow symlinks in the paths you give, never inside directories |
| `--follow-src` | Follow symlinks in the paths you give (same as --follow) |
| `[PATH]...` | Paths to list beneath, taken literally (default: the base directory) |

## Selection

| Argument / option | Meaning |
|---|---|
| `-d, --depth <N>` | List at most N levels beneath each path; direct children are level 1 |
| `--ignore <PATTERN>` | Skip paths matching a gitignore-style pattern, with everything beneath them (repeatable) |
| `--ignore-from <FILE>` | Read gitignore-style patterns from FILE (repeatable; applied in command-line order with --ignore) |
| `--ignore-from-fd <FD>` | Read ignore patterns from an open local descriptor (0 for stdin or 3 and above). Repeat with distinct descriptors. Rules apply in command-line order with --ignore and --ignore-from. |
| `--where <EXPR>` | List only entries, directories included, that match an expression |
| `--sort <FIELD[:asc\|desc]>` | Sort matches by path, name, size, mtime or depth (default direction: asc) |
| `--limit <N>` | Print at most N matches across all paths |

## Output

| Argument / option | Meaning |
|---|---|
| `-l, --long` | Print kind, size, modification time (UTC) and path |
| `--json` | Print one JSON object per line |
| `-0, --null` | End each path with NUL instead of a newline, keeping names exactly |
| `--include <FIELD>` | JSON fields to print after path, instead of the default ones (comma-separated or repeatable)<br><br>[possible values: kind, size, mtime, s3_last_modified, etag, mode, uid, gid, ctime, link_target] |

## Performance tuning

| Argument / option | Meaning |
|---|---|
| `--performance-tuning <KEY=VALUE,...>` | Simultaneous S3 listing requests: [s3-requests=N](../tuning.md#listing) |

## SSH and transport

| Argument / option | Meaning |
|---|---|
| `--rsh <COMMAND>` | Remote shell command (default: ssh) |
| `--syq-path <PATH>` | Run the remote syq at PATH instead of syq's automatically installed copy |
| `--no-bootstrap` | Run the syq found in the remote $PATH instead of syq's automatically installed copy |
| `--auth-from <auto\|ssh\|@NAME\|HOST>` | Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST) |
| `--pscope <PATH>` | Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings |

## Object storage

| Argument / option | Meaning |
|---|---|
| `--s3-endpoint <[PREFIX=]URL>` | S3 API endpoint URL; PREFIX=URL sets it for PREFIX:// buckets (repeatable; also SYQ_S3_ENDPOINT, and for s3:// AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL) |
| `--s3-region <[PREFIX=]REGION>` | S3 signing region, used as given (otherwise syq asks AWS where the bucket is); PREFIX=REGION sets it for PREFIX:// buckets (repeatable; also SYQ_S3_REGION) |
| `--s3-profile <[PREFIX=]NAME>` | AWS shared configuration/credentials profile; PREFIX=NAME sets it for PREFIX:// buckets (repeatable; also SYQ_S3_PROFILE) |
| `--s3-header <[PREFIX=]NAME: VALUE>` | Add a header before signing every S3 request (repeatable) |
| `--s3-retries <[PREFIX=]N>` | Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries); PREFIX=N sets it for PREFIX:// buckets (repeatable; also SYQ_S3_RETRIES) |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `-V, --version` | Print version |
| `--help-all` | Show all options and details |

<!-- /CLI -->
