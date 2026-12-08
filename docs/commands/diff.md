# syq diff

Compare two files or directory trees without changing them. Give two paths,
or use `--srcs-in` and `--into` to compare directory contents. Each path is
local unless you give its endpoint. Use `--follow` to resolve symlinks in
the paths you give. Symlinks discovered inside a tree are compared by target.
Restricted helper endpoints reject listing and cannot be used for comparison.

```sh
syq diff photos backup/photos
syq diff --from nas -C /archive --srcs-in photos --to s3://backup --into photos
syq diff --from s3://original . --to s3://replica . --summary
```

By default, filesystem files match when their sizes and modification times
match at the coarser fractional precision of the two timestamps. Directories match by kind and symlinks by target,
including dangling links. Between S3 buckets, files match by listed size and
ETag. This avoids reading each object's metadata. Objects with identical
contents can have different ETags, and an S3 symlink can have the same ETag as
a file containing its target text. In a filesystem-to-S3 comparison, syq
checks stored metadata when an equal-size file has a different upload time
or the filesystem entry is a symlink of the listed size. In `--size-only`
mode, a filesystem symlink matches an S3 object of its target's byte length.

Use `--where` with the same `src.` fields as `syq cp` to select files on each side.

Use `--size-only` to skip time and content checks, or `--hash` to compare
file contents and symlink targets. Hashing happens on each filesystem's own
machine. S3 objects are read through memory. With SHA-256, syq can use a
full-object checksum reported by AWS. Use `--strict` to read the bytes.
An S3 prefix with both a file and a directory of the same name cannot be
represented as a filesystem tree and comparison fails.

Each difference prints a status and a relative path. The statuses are
`only-left`, `only-right`, `modified` and `kind-changed`; a dot denotes the
operand itself. `--summary` gives the number of differences. `--json` writes
newline-delimited JSON, with a tagged UTF-8 or base64 path for each change.
Exit status **0** means identical, **1** means different, and **2** means
the comparison failed. Read the exit status even if some output arrived.

A filesystem scan sorts each directory's children. Syq streams S3 listings a page at a time
and reports an error if a compatible store returns keys out of byte order.
AWS directory buckets allow unordered listings, so syq sorts their selected
prefix in memory.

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
| `--from <FROM>` | Source endpoint ([USER@]HOST[:PORT] or s3://BUCKET) |
| `--to <TO>` | Destination endpoint ([USER@]HOST[:PORT] or s3://BUCKET) |
| `-C, --cwd <CWD>` | Resolve the source relative to this directory or S3 prefix |
| `--srcs-in <DIR>` | Compare the contents of this source directory |
| `--into <INTO>` | Compare the source with its name inside DIR, or compare --srcs-in with DIR itself |
| `--as <PATH>` | Compare with this exact destination path |
| `--follow` | Follow symlinks in the filesystem paths you give |
| `--hash-algorithm <HASH_ALGORITHM>` | Digest for content comparisons and manifests<br><br>[possible values: blake3, sha256] |
| `--strict` | Read and digest every selected object's current bytes |
| `--where <EXPR>` | Select files matching a copy selection expression on each endpoint |
| `--ignore <IGNORE>` | Exclude matching paths on both sides (repeatable) |
| `--ignore-from <FILE>` | Read ignore patterns from FILE (repeatable) |
| `--json` | Write one JSON object per difference |
| `--summary` | Print only the number of differences |
| `--rsh <RSH>` | Remote shell command |
| `--syq-path <PATH>` | Run the remote syq at PATH instead of syq's automatically installed copy |
| `--no-bootstrap` | Run the syq found in the remote $PATH instead of syq's automatically installed copy |
| `--auth-from <AUTH_FROM>` | Whose SSH access to use |
| `--no-tcp` | Use SSH for every helper connection |
| `--hash` | Compare file contents by cryptographic digest |
| `--size-only` | Compare file sizes and ignore modification times |

## Object storage

| Argument / option | Meaning |
|---|---|
| `--s3-endpoint <URL>` | S3 API endpoint URL (also AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL) |
| `--s3-region <REGION>` | S3 signing region, used as given (otherwise syq asks AWS where the bucket is) |
| `--s3-profile <NAME>` | AWS shared configuration/credentials profile |
| `--s3-header <NAME: VALUE>` | Add a header before signing every S3 request (repeatable; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-retries <N>` | Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries) |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->
