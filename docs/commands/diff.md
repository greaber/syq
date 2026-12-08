# syq diff

Compare two files or directory trees without changing them. Give two paths,
or use `--srcs-in` and `--into` to compare directory contents. Each path is
local unless you give its endpoint. Use `--follow` to resolve symlinks in
the paths you give. Symlinks discovered inside a tree are compared by target.
Restricted helper endpoints reject listing.

```sh
syq diff photos backup/photos
syq diff --from nas -C /archive --srcs-in photos --to s3://backup --into photos
syq diff --from aws://original/logs --to r2://archive/logs --compare blake3,rehash
```

Choose the comparison with `--compare`.

| Value | When files match |
|---|---|
| `metadata` (default) | Sizes and modification times match at the coarser fractional precision. Between S3 buckets, listed sizes and ETags match. |
| `size` | Sizes match. Against S3, a filesystem symlink matches an object of its target's byte length. |
| `blake3` or `hash`, `sha256` | Sizes and content digests match. Each filesystem hashes on its own host. S3 can supply a stored syq digest or an AWS full-object SHA-256. |
| `blake3,rehash` or `hash,rehash`, `sha256,rehash` | Sizes and content digests match after reading current object bytes, even if an object has a stored digest. |

The default S3-to-S3 comparison only needs listings. Identical contents can
have different ETags, and an S3 symlink can have the same ETag as a file
containing its target text. Against a filesystem, syq checks S3 metadata for
equal-size files whose upload times differ and for candidate symlinks. Use
`--compare hash,rehash` when syq metadata might have been copied to changed
objects. See [object storage](../object-storage.md) for endpoint settings.

Use `--where` with the same `src.` fields as `syq cp` to select files on each
side. Each difference prints `only-left`, `only-right`, `modified`, or
`kind-changed` and a relative path. A dot denotes the operand itself.
`--json` writes newline-delimited JSON with a tagged UTF-8 or base64 path.
Exit status **0** means identical, **1** means different, and **2** means
the comparison failed. Read the exit status even if some output arrived.

A filesystem scan sorts each directory's children. Syq streams S3 listings
a page at a time and reports an error for duplicate or out-of-order keys, or
if a key names both a file and a directory. AWS directory buckets allow
unordered listings, so syq sorts their selected prefix in memory.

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
| `-C, --cwd <CWD>` | Resolve tree paths relative to this directory or S3 prefix |
| `--srcs-in <DIR>` | Compare the contents of this source directory |
| `--follow` | Follow symlinks in the filesystem paths you give |
| `--where <EXPR>` | Select files matching a copy selection expression on each endpoint |
| `--ignore <IGNORE>` | Exclude matching paths (repeatable) |
| `--ignore-from <FILE>` | Read ignore patterns from FILE (repeatable) |
| `--json` | Write one JSON object per difference |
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
