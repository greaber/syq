# syq diff

Compare two local files or directory trees. Each reported change describes
how the right side differs from the left.

```sh
syq diff photos backup/photos
syq diff --hash --metadata photos backup/photos
syq diff --hash --hash-algo sha256 --json original.iso backup.iso
```

By default, regular files match when their sizes and modification times
match, down to the nanosecond. Use `--hash` to compare sizes and content
digests instead. Symlinks match when their target bytes match, including
dangling links. Directory sizes and timestamps are ignored. `--metadata`
also compares the Unix permission and special mode bits on files and
directories, including the root.

The command reads both operands without following symlinks. A symlink in a
parent component of an operand is an error. Use `./` before a local name
such as `./host:notes` to distinguish it from an SSH operand. SSH, S3,
and special files such as sockets are unsupported.

## Output and exit status

The default output lists each change and ends with a count. Exit **0**
means the operands match, **1** means they differ, and **2** means the
comparison failed, including invalid usage or a missing operand.

`--json` prints one JSON object per difference, sorted by relative path
bytes. Identical trees produce empty output. Each record has a `kind`
of `added`, `removed`, `modified`, `type_changed`, or `metadata_changed`.
A mode-only change is `metadata_changed`. A scan failure stops the command
and produces an `error` record with `side` and `message`.

`path` holds the exact relative name as an object with `encoding` and
`value`. The encoding is `utf-8` or standard padded `base64`. The empty
path denotes the operand itself. `display` is a printable, possibly lossy
label. `left` and `right` describe each entry, with `null` for an absent
side. They include kind, size in bytes (zero for directories), numeric mode,
regular-file `mtime` and `mtime_nsec`, and the tagged `target` of a symlink.
With `--hash`, regular files also have a hexadecimal `hash`, and
`hash_algorithm` names its algorithm.

<!-- CLI: diff -->
```text
syq diff [OPTIONS] <LEFT> <RIGHT>
```

## Arguments

| Argument / option | Meaning |
|---|---|
| `<LEFT>` | Local file or tree used as the baseline |
| `<RIGHT>` | Local file or tree to compare against the baseline |

## Options

| Argument / option | Meaning |
|---|---|
| `--hash` | Compare regular files by content (BLAKE3 by default) |
| `--hash-algo <HASH_ALGO>` | Hash algorithm for content comparison<br><br>[possible values: blake3, sha256] |
| `--metadata` | Also compare Unix permission bits |
| `--json` | Print one JSON record per difference or scan error |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `-V, --version` | Print version |
| `--help-all` | Show all options and details |

<!-- /CLI -->
