# syq ls

List the entries directly in a directory, on this machine, on an SSH server,
or in an S3 bucket. `syq ls` is [`syq find`](find.md) with `--depth 1`, and
takes the same options; `--depth N` lists `N` levels instead.

Dotfiles are included. Use `-l` (`--long`) to see file types, readable
sizes, modification times in UTC and symlink targets.

```sh
syq ls -l photos
```

Use `--on` to choose an SSH server or a bucket, for example
`syq ls --on nas photos` or `syq ls --on s3://backups laptop/`.

Without a `PATH`, `ls` lists the current directory, or the selected bucket
or prefix on S3. A directory `PATH` lists what it holds. Any other `PATH`
lists only itself.
Paths print starting with each `PATH` as you gave it, and directories print
without a trailing slash. On a terminal, `ls` escapes control characters in
names and symlink targets. See [Output](find.md#output) for how to pass
exact names to another program.

On S3, `ls` needs only permission to list the bucket, unless `--where` or
`--include` asks for metadata that listings lack; see
[List objects](../object-storage.md#list-objects).

<!-- CLI: ls -->
```text
syq ls [OPTIONS] [PATH]...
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
| `-d, --depth <N>` | List N levels beneath each path instead of 1 |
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
