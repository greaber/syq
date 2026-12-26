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

For two trees, `--where` selects files on each side with the same `src.` fields
as `syq cp`. Each difference prints `only-left`, `only-right`, `modified`, or
`kind-changed` and a relative path. For two single files, `.` means the
files themselves. `--json` writes one JSON object per line, with the path
tagged as UTF-8 or base64.

On a match, syq prints nothing. Exit status **0** means the selected
comparison found no differences, **1** means different, and **2** means
the comparison failed. Check the status even if some output arrived. On S3,
the comparison fails when a key names both a file and a directory.

## Check a renamed copy

Give `diff` the [mapping](../mappings.md) you used for the copy. If one row
maps `cat.jpg` to `cover.jpg`, these commands copy `photos/cat.jpg` to
`album/cover.jpg` and check that their contents match.

```sh
syq cp -C photos --mapping pairs.ndjson --into album
syq diff -C photos --mapping pairs.ndjson --into album --compare hash
```

Each row selects one pair. A directory row checks the directory itself.
List its children separately to check them too. Other files in either tree
can differ freely. One source can appear several times. Each destination
must be unique.

Use the same source base (`-C` or `--root`) and destination (`--into`) as
for the copy. `--root` confines source paths to that directory. `--follow`
applies only to paths given on the command line. With `--from` or `--to`,
`--into` defaults to the destination's current directory or bucket root.
A prefix in a bucket URL supplies the corresponding base.
Both endpoints must allow listing.

Syq reads the whole mapping locally before connecting. Use `--mapping-fd 0`
for standard input. An empty mapping verifies no entries. Syq still checks
the filesystem directories and access to list each S3 prefix, which can be
empty.
[Check that the generator succeeded](../mappings.md#check-the-producer-before-copying)
before relying on the result. The mapping takes the place of path arguments,
`--srcs-in` and `--as`. Leave out unwanted rows or use `--where` on the
source instead of ignore patterns. As in `cp`, directories always remain.
Exclude special files such as FIFOs, which `diff` can't compare.

For each difference, syq prints the status, source name and destination
name, separated by tabs, in destination order. For example, if the original
photo exists and its copy is missing, you see

```text
only-left	cat.jpg	cover.jpg
```

With `--json`, a mapped difference has `status` and the two tagged names
from the mapping. Comparisons without a mapping keep their single `path`.

```json
{"status":"only-left","src":{"encoding":"utf-8","value":"cat.jpg"},"dst":{"encoding":"utf-8","value":"cover.jpg"}}
```

`only-right` means the source is missing, even with `--where`, since
there is no source to filter. Both filesystem bases must exist. If both
names are missing or the source disagrees with a row's `kind`, the
comparison stops with exit status 2.

`--compare` checks the two entries as they are now. Copy instructions such as
`metadata` and `expected_hash` don't change that comparison. If the copy set
a new modification time, use `--compare hash` to check the contents.
To compare against saved hashes, use [syq manifest](manifest.md).

On S3, syq starts with a listing under the common directory of the mapped
names. For a few names in a large directory, it can finish by looking up
their individual prefixes. If the bucket allows only the exact prefix you
gave, syq can list all the objects under that prefix. A declared source
`kind` can require a metadata request even when comparing by size or ETag.
When comparing mapped files in a bucket with files on a filesystem,
`--compare metadata` looks up each paired object's type and stored time
even when the listing time matches. This can add one request per object.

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
| `--root <DIR>` | Resolve source paths inside DIR and refuse any that lead outside it |
| `--mapping <FILE>` | Compare only the pairs in a local NDJSON mapping. Resolve src under -C or --root and dst under --into. Use --mapping-fd 0 for stdin |
| `--mapping-fd <FD>` | Like --mapping, reading once from an open local descriptor at its current position (0 for stdin or 3 and above) |
| `--to <TO>` | Destination endpoint ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH]) |
| `--into <INTO>` | Compare the source with its name inside DIR, or compare --srcs-in with DIR itself |
| `--as <PATH>` | Compare with this exact destination path |
| `--compare <COMPARE>` | Compare metadata, size or content. Add ,rehash to a digest to read current S3 bytes<br><br>[default: metadata] [possible values: metadata, size, hash, blake3, sha256, hash,rehash, blake3,rehash, sha256,rehash] |
| `--json` | Write one JSON object per difference, with src and dst for a mapping or path otherwise |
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
