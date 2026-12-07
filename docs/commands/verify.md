# syq verify

Record a local tree's contents and permissions, then check a copy against
that record. Both operations also accept a single file or symlink.

```sh
syq verify --write photos.ndjson photos
syq verify photos.ndjson backup/photos
```

Choose a **new manifest path outside the tree**. Creation needs write
access to the manifest's parent directory. Both operations work with
read-only trees. Keep the tree stable during the scan if you need the
manifest to represent one point in time.

Verification checks each entry's type, file and directory permission bits,
regular file sizes and content digests, and exact symlink targets. Moving the root
or changing a timestamp does not affect the result. Symlinks are inspected
without following them, and a symlink in a parent component of the root
path is an error. The tree may contain regular files, directories, and
symlinks.

Missing, modified, and extra entries produce exit **1**. An extra directory
is reported once for its whole subtree. Use `--allow-extra` to check just
the recorded entries. Exit **0** means creation succeeded or verification
matched. Exit **2** means a usage, I/O, manifest-format, or signature error.

## Signed manifests

```sh
syq verify --write --sign-key ~/.ssh/archive_ed25519 photos.ndjson photos
syq verify --verify-key ~/.ssh/archive_ed25519.pub photos.ndjson backup/photos
```

Signing takes an unencrypted OpenSSH Ed25519 private-key file. Key files
must be regular files of at most 1 MiB.
`--verify-key` accepts a public-key file or a quoted OpenSSH public key.
Supply a key you obtained independently of the manifest. With this option,
a missing signature, a changed payload, or a signature from another key
fails before syq scans the tree. Without the option, syq accepts unsigned
manifests and checks any embedded signature against its own public key.

## File format

A manifest must be a regular file of at most 256 MiB. Version 1 uses
newline-delimited JSON. The header records `version` and
`hash_algorithm` (`blake3` by default, or `sha256` with `--hash-algo`).
Entries follow in ascending order of raw relative path bytes, starting
with the root's empty path. Each has `path`, `kind`, numeric `mode`, and
`size` in bytes (zero for directories). Regular files include a lowercase
hexadecimal `hash`. Symlinks include `target`. Paths and link targets
use `{"encoding":"utf-8","value":"..."}` for UTF-8 bytes and
`{"encoding":"base64","value":"..."}` for other bytes. Absolute entry
paths and components such as `..` are invalid. Link targets may contain either.

A signed manifest begins with one extra JSON record containing the armored
OpenSSH `signature`. It covers every subsequent byte, including the header
and final newline, in the SSHSIG namespace `syq-manifest-v1@greaber.github`.

<!-- CLI: verify -->
```text
syq verify [OPTIONS] <MANIFEST> <ROOT>
```

## Arguments

| Argument / option | Meaning |
|---|---|
| `<MANIFEST>` | Manifest to check, or to create with --write |
| `<ROOT>` | Local file, directory, or symlink to inspect |

## Options

| Argument / option | Meaning |
|---|---|
| `--write` | Create a new manifest outside the tree |
| `--hash-algo <HASH_ALGO>` | Hash algorithm for the new manifest (default blake3)<br><br>[possible values: blake3, sha256] |
| `--allow-extra` | Allow entries absent from the manifest |
| `--sign-key <FILE>` | Sign with an unencrypted OpenSSH Ed25519 private key |
| `--verify-key <KEY>` | Require a signature from this OpenSSH Ed25519 public key or public-key file |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `-V, --version` | Print version |
| `--help-all` | Show all options and details |

<!-- /CLI -->
