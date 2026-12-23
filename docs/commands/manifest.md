# syq manifest

Record a file or directory tree's names, sizes, and content digests in a
portable manifest, and check a tree against it later. The manifest is a local
file. The tree can be local, on an SSH host, or in an S3 bucket. Give the
tree's path after the manifest filename, or use the endpoint's current
directory or bucket prefix. Use `--follow` to resolve symlinks in the paths
you give; symlinks found inside a tree are recorded by target. Restricted
helper endpoints reject listing.

Start beside `photos` so the new manifest is outside the directory it
describes. Omitting `photos` would select the current directory and syq
would refuse to write the manifest inside it.

```sh
syq manifest create photos.ndjson photos
```

Check the tree later. A match prints nothing and exits with status 0.

```sh
syq manifest verify photos.ndjson photos
```

To check a copy on an SSH server instead, name its location.

```sh
syq manifest verify photos.ndjson --on nas /backup/photos
```

For a bucket, use `--compare rehash` to read the current object bytes.

```sh
syq manifest verify photos.ndjson --on r2://archive/photos --compare rehash
```

<!-- CLI: manifest -->
```text
syq manifest <COMMAND>
```

| Command | Purpose |
|---|---|
| [`manifest create`](#syq-manifest-create) | Write a new local manifest of a file or directory tree |
| [`manifest verify`](#syq-manifest-verify) | Compare a file or directory tree with a local manifest |

**Help (also available on subcommands)**

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## syq manifest create

Write the manifest outside the tree, using a new filename. Syq publishes it
after the scan succeeds. It records relative path bytes, entry kinds, symlink
targets, and file sizes and digests. The default digest is BLAKE3. Use
`--compare sha256` for SHA-256. For S3, append `,rehash` to read object bytes
even when S3 has a matching stored digest. Keep the manifest somewhere you
trust if you use it to detect tampering.

<!-- CLI: manifest create -->
```text
syq manifest create [OPTIONS] <FILE> [PATH]
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<FILE>` | Local manifest file |
| `[PATH]` | File or tree on the selected endpoint (default .) |

**Options**

| Argument / option | Meaning |
|---|---|
| `--compare <COMPARE>` | Digest to record. Add ,rehash to read current S3 bytes<br><br>[default: blake3] [possible values: blake3, sha256, hash, hash,rehash, blake3,rehash, sha256,rehash] |
| `--on <ON>` | Endpoint holding the tree ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH]) |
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

**Object storage**

| Argument / option | Meaning |
|---|---|
| `--s3-endpoint <[PREFIX=]URL>` | S3 API endpoint URL; PREFIX=URL sets it for PREFIX:// buckets (repeatable; also SYQ_S3_ENDPOINT, and for s3:// AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL) |
| `--s3-region <[PREFIX=]REGION>` | S3 signing region, used as given (otherwise syq asks AWS where the bucket is); PREFIX=REGION sets it for PREFIX:// buckets (repeatable; also SYQ_S3_REGION) |
| `--s3-profile <[PREFIX=]NAME>` | AWS shared configuration/credentials profile; PREFIX=NAME sets it for PREFIX:// buckets (repeatable; also SYQ_S3_PROFILE) |
| `--s3-header <[PREFIX=]NAME: VALUE>` | Add a header before signing every S3 request; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_HEADER; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-retries <[PREFIX=]N>` | Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries); PREFIX=N sets it for PREFIX:// buckets (repeatable; also SYQ_S3_RETRIES) |

<!-- /CLI -->

## syq manifest verify

Verification uses the digest algorithm recorded in the manifest. For S3 it
can reuse a stored syq digest or an AWS full-object SHA-256. If another tool
may have changed the bytes while copying syq's metadata, use `--compare rehash`
to read the current bytes. See [Use S3 storage](../object-storage.md) for
named endpoints and their credentials.

Syq reads the files that the manifest has with the same size. On a server, it
may also read up to 256 MiB of others. A file whose contents can't be read is an
error only if the manifest has it with the same size. An S3 object counts as a
file here, even if it holds a symlink. The size of a symlink is the byte length
of its target.

In a bucket, syq also looks up the metadata of every object that the manifest has
as a file or symlink, whatever its size. If that fails, it is an error.

Verification reports `missing`, `extra`, `size-mismatch`, `hash-mismatch`,
`kind-changed`, or `modified` for a changed symlink target. Use `--json` for
a record per difference. Exit status **0** means all entries matched,
**1** means differences were found, and **2** means verification failed.

<!-- CLI: manifest verify -->
```text
syq manifest verify [OPTIONS] <FILE> [PATH]
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<FILE>` | Local manifest file |
| `[PATH]` | File or tree on the selected endpoint (default .) |

**Options**

| Argument / option | Meaning |
|---|---|
| `--compare <COMPARE>` | Read current S3 bytes using the manifest's digest algorithm<br><br>[possible values: rehash, hash,rehash, blake3,rehash, sha256,rehash] |
| `--json` | Write one JSON object per difference |
| `--on <ON>` | Endpoint holding the tree ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH]) |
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

**Object storage**

| Argument / option | Meaning |
|---|---|
| `--s3-endpoint <[PREFIX=]URL>` | S3 API endpoint URL; PREFIX=URL sets it for PREFIX:// buckets (repeatable; also SYQ_S3_ENDPOINT, and for s3:// AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL) |
| `--s3-region <[PREFIX=]REGION>` | S3 signing region, used as given (otherwise syq asks AWS where the bucket is); PREFIX=REGION sets it for PREFIX:// buckets (repeatable; also SYQ_S3_REGION) |
| `--s3-profile <[PREFIX=]NAME>` | AWS shared configuration/credentials profile; PREFIX=NAME sets it for PREFIX:// buckets (repeatable; also SYQ_S3_PROFILE) |
| `--s3-header <[PREFIX=]NAME: VALUE>` | Add a header before signing every S3 request; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_HEADER; S3-to-S3 metadata/tag overrides are refused) |
| `--s3-retries <[PREFIX=]N>` | Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries); PREFIX=N sets it for PREFIX:// buckets (repeatable; also SYQ_S3_RETRIES) |

<!-- /CLI -->
