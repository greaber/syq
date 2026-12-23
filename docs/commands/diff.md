# syq diff

Compare two files or directory trees without changing them. Give two paths,
or use `--srcs-in` and `--into` to compare directory contents. Each path is
local unless you give its endpoint. Use `--follow` to resolve symlinks in
the paths you give; symlinks found inside a tree are compared by target.
Restricted helper endpoints reject listing.

To check a local copy made with `syq cp project --into backup`, use the
same placement. This reads the files in `project` and `backup/project`
to check contents even when size and modification time match.

```sh
syq diff project --into backup --compare hash
```

To compare a server directory with a bucket prefix, name both endpoints.

```sh
syq diff --from nas -C /archive --srcs-in photos --to s3://backup --into photos
```

To check current object bytes in two buckets, request a fresh hash.

```sh
syq diff --from aws://original/logs --to r2://archive/logs --compare blake3,rehash
```

Choose the comparison with `--compare`.

| Value | When files match |
|---|---|
| `metadata` (default) | Sizes and modification times match at the coarser fractional precision. Between S3 buckets, listed sizes and ETags match. |
| `size` | Sizes match. Against S3, a filesystem symlink matches an object of its target's byte length. |
| `blake3` or `hash`, `sha256` | Sizes and content digests match. Each filesystem hashes on its own host. S3 can supply a stored syq digest or an AWS full-object SHA-256. |
| `blake3,rehash` or `hash,rehash`, `sha256,rehash` | Sizes and content digests match after reading current object bytes, even if an object has a stored digest. |

To compare digests, syq reads the files that both sides have in the same size.
The contents of other files can't change the result. If a server or bucket is
involved, syq starts to read local and server files before it knows which ones
those are, and may read up to 256 MiB of others on each side. It never does that
in a bucket.

A file whose contents can't be read is an error only if the other side has one of
the same size. An S3 object counts as a file here, even if it holds a symlink.
The size of a symlink is the byte length of its target.

In a bucket, syq also looks up the metadata of every object that is a file or
symlink on the other side, whatever its size. If that fails, it is an error.
Syq downloads objects of more than 1 MiB only if they have no stored digest to
use, or if you add `rehash`.

Between two buckets, the default comparison needs only their listings. It
can report identical contents as modified, since their ETags can differ, and
it can't tell a symlink that syq stored from a file holding the link's target
text. Use `--compare hash,rehash` when another tool may have copied syq's
stored metadata onto changed objects. See
[Use S3 storage](../object-storage.md) for endpoint settings.

Use `--where` with the same `src.` fields as `syq cp` to select files on each
side. Each difference prints `only-left`, `only-right`, `modified`, or
`kind-changed` and a relative path. For two single files, `.` means the
files themselves. `--json` writes one JSON object per line, with the path
tagged as UTF-8 or base64.

On a match, syq prints nothing. Exit status **0** means the selected
comparison found no differences, **1** means different, and **2** means
the comparison failed. Check the status even if some output arrived. On S3,
the comparison fails when a key names both a file and a directory.

<!-- CLI: diff -->
```text
syq diff [OPTIONS] [PATH]...
```

## Arguments

| Argument / option | Meaning |
|---|---|
| `[PATH]...` | Paths on the selected endpoints |

## Options

| Argument / option | Meaning |
|---|---|
| `--from <FROM>` | Source endpoint ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH]) |
| `--to <TO>` | Destination endpoint ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH]) |
| `--into <INTO>` | Compare the source with its name inside DIR, or compare --srcs-in with DIR itself |
| `--as <PATH>` | Compare with this exact destination path |
| `--compare <COMPARE>` | Compare metadata, size or content. Add ,rehash to a digest to read current S3 bytes<br><br>[default: metadata] [possible values: metadata, size, hash, blake3, sha256, hash,rehash, blake3,rehash, sha256,rehash] |
| `--json` | Write one JSON object per difference |
| `-C, --cwd <CWD>` | Resolve tree paths relative to this directory or S3 prefix |
| `--srcs-in <DIR>` | Select the contents of this directory |
| `--follow` | Follow symlinks in the filesystem paths you give |
| `--where <EXPR>` | Select files matching a copy selection expression |
| `--ignore <IGNORE>` | Exclude matching paths (repeatable) |
| `--ignore-from <FILE>` | Read ignore patterns from FILE (repeatable) |
| `--ignore-from-fd <FD>` | Read ignore patterns from an open local descriptor (0 for stdin or 3 and above). Repeat with distinct descriptors. Rules apply in command-line order with --ignore and --ignore-from. |
| `--rsh <RSH>` | Remote shell command |
| `--syq-path <PATH>` | Run the remote syq at PATH instead of syq's automatically installed copy |
| `--no-bootstrap` | Run the syq found in the remote $PATH instead of syq's automatically installed copy |
| `--auth-from <AUTH_FROM>` | Whose SSH access to use |
| `--no-tcp` | Use SSH for every helper connection |

## Object storage

| Argument / option | Meaning |
|---|---|
| `--s3-endpoint <[PREFIX=]URL>` | S3 API endpoint URL; PREFIX=URL sets it for PREFIX:// buckets (repeatable; also SYQ_S3_ENDPOINT, and for s3:// AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL) |
| `--s3-region <[PREFIX=]REGION>` | S3 signing region, used as given (otherwise syq asks AWS where the bucket is); PREFIX=REGION sets it for PREFIX:// buckets (repeatable; also SYQ_S3_REGION) |
| `--s3-profile <[PREFIX=]NAME>` | AWS shared configuration/credentials profile; PREFIX=NAME sets it for PREFIX:// buckets (repeatable; also SYQ_S3_PROFILE) |
| `--s3-header <[PREFIX=]NAME: VALUE>` | Add a header before signing every S3 request; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_HEADER; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-retries <[PREFIX=]N>` | Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries); PREFIX=N sets it for PREFIX:// buckets (repeatable; also SYQ_S3_RETRIES) |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->
