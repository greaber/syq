# syq verify

Verify two paths by content, or save a manifest to verify a tree later. A
manifest lives on the machine running the command and can describe a local
tree, an SSH host or an S3 prefix. Use `--follow` to resolve symlinks in
operand paths. Restricted helper endpoints reject listing and cannot be verified.

```sh
syq verify --from nas /archive/photos --to s3://backup photos
syq verify --on nas --write-manifest photos.ndjson /archive/photos
syq verify --on s3://backup --manifest photos.ndjson photos
```

Direct verification compares each regular file by size and BLAKE3 digest.
Use `--hash-algorithm sha256` for SHA-256. Symlinks match by target and
directories by kind. Modification times and permission bits do not affect
the result. The two-path form takes the same endpoints, paths, filters and
output options as [syq diff](diff.md). Syq reads S3 object bytes unless AWS
supplies a full-object SHA-256 for the requested algorithm. `--strict` always
reads the bytes. A copied checksum in user metadata is insufficient to verify
the current object.

Write the manifest outside the tree it describes, using a new filename.
Syq publishes it after the scan completes. It records relative path bytes,
entry kinds, symlink targets, and file sizes and digests. Verification reads
it in order and uses the algorithm in its header. Keep the manifest somewhere
you trust if you use it to detect tampering.

Checking a manifest reports `missing`, `extra`, `size-mismatch`,
`hash-mismatch`, `kind-changed` or `modified` (a changed symlink target).
Use `--json` for a record per difference or `--summary` for a count.
Exit status **0** means all entries matched, **1** means verification found
differences, and **2** means a read, scan or manifest error.

<!-- CLI: verify -->
```text
syq verify [OPTIONS] [PATH]...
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
| `--on <ON>` | Endpoint holding the tree described by a manifest |
| `--write-manifest <FILE>` | Write a new manifest to a local file |
| `--manifest <FILE>` | Verify a tree against this local manifest |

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
