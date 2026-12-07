# syq pack

`syq pack` bundles files, directories and symbolic links into one compact
file or stream, and extracts it again. A tree of many small files then moves
or sits in storage as a single object, and every entry is checked when the
pack is read.

```sh
syq pack create photos -o photos.syqpack
syq pack list photos.syqpack
syq pack extract photos.syqpack --into restored

# Without a file in between:
syq pack create project -o - | ssh server syq pack extract - --into backup
```

A pack keeps each file's contents, permissions and modification time,
directories, and symbolic links as links. It keeps names exactly, including
ones that aren't valid UTF-8. It doesn't keep owners, ACLs, extended
attributes or hard links: each name of a hard-linked file is packed as its own
file. The same syq version packing the same files again makes a byte-for-byte
identical pack.

<!-- CLI: pack -->
```text
syq pack <COMMAND>
```

| Command | Purpose |
|---|---|
| [`pack create`](#syq-pack-create) | Write files and directories into a pack |
| [`pack extract`](#syq-pack-extract) | Recreate a pack's files and directories inside a directory |
| [`pack list`](#syq-pack-list) | Print a pack's paths, checking every entry |

**Help (also available on subcommands)**

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## syq pack create

Name a file, directory or link to pack it under its own name, as
[`syq cp`](cp.md) does; `--srcs-in DIR` packs a directory's contents instead.
Symbolic links are packed as links and never followed, including a link you
name, which `syq cp` would refuse or, with `--follow-src`, copy the target of.
FIFOs, sockets and devices stop the command with an error that names them, and
so does a file that changes size while it is being packed. A file that another
program rewrites at the same size while it is being packed isn't detected: the
pack holds whatever was read, possibly part old and part new.

Links in the directories you name, such as `--srcs-in DIR` or the directory
`-o` writes into, are followed, except one that another user made in a shared
sticky directory such as `/tmp` (see
[Which symlinks are followed?](../security.md#which-symlinks-are-followed)).

Written to a file, the pack replaces it only once it's complete, and keeps the
replaced file's permissions, without set-user-ID, set-group-ID or sticky bits;
a new pack gets the usual permissions for a new file. Until then it is written
privately as `.NAME.syq-tmp.RANDOM` beside the file, which an interrupted
command can leave behind; remove it with
[`syq clean-partials`](clean-partials.md). The pack replaces a symbolic link
at that name rather than writing through it. It never replaces a directory,
FIFO, socket or device, or a link to one of those or to the command's own
standard output, such as `/dev/stdout`; use `-o -` to write to standard
output. It never includes itself or the file or link it replaces, so you can
write it inside the tree you pack; naming that file as a source is an error.

zstd compression suits most data; `lz4` uses less CPU and compresses less,
and `none` stores the data as it is.

<!-- CLI: pack create -->
```text
syq pack create [OPTIONS] --output <PACK> <SOURCE|--srcs-in <DIR>>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `[SOURCE]...` | File, directory or symbolic link to pack under its own name |

**Options**

| Argument / option | Meaning |
|---|---|
| `--srcs-in <DIR>` | Pack a directory's contents rather than the directory (repeatable) |
| `-o, --output <PACK>` | Write the pack to this file, or - for standard output |
| `--compress <MODE>` | Compress the pack with zstd, with lz4, or not at all<br><br>[default: zstd] [possible values: zstd, lz4, none] |

<!-- /CLI -->

## syq pack extract

Extraction checks that the input is a pack, then recreates the pack's entries
inside the directory, creating it and any missing parents. Links in the
directory's path are followed as they are for `pack create`. Each file is
written under a temporary name, `.NAME.syq-tmp.RANDOM`, and renamed into place
only after its checksum matches, so it replaces a file or symbolic link
already at its name but never a directory, FIFO, socket or device. An
interrupted extraction can leave temporary files; remove them with
[`syq clean-partials`](clean-partials.md), which leaves temporary symbolic
links of the same form for you to delete. New files and directories get the
pack's permissions, limited by your umask; directories that already exist
keep their own.

On a filesystem that ignores case, as macOS's usually does, two entries such
as `Foo` and `foo` would be one file or directory. Extraction stops at the
second with an error that names both, rather than let it replace or merge with
the first.

Extraction refuses a pack whose entries could land outside the directory: an
absolute path, a `..` component, the same path twice, or an entry beneath a
file or a symbolic link. It never writes through a symbolic link already in
the destination, so a directory entry whose name exists there as a link
stops the command.

A damaged pack, a truncated one, or one with data after its end makes the
command fail, naming the problem. Entries before the damaged one stay
extracted. The checksums detect damage, not deliberate changes: whoever
makes a pack can make its checksums match.

<!-- CLI: pack extract -->
```text
syq pack extract --into <DIR> <PACK>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<PACK>` | Pack file to read, or - for standard input |

**Options**

| Argument / option | Meaning |
|---|---|
| `--into <DIR>` | Extract into DIR, creating it if needed |

<!-- /CLI -->

## syq pack list

Print each entry's path once it has been checked; directories end with `/`.
The whole pack is read and checked as it would be for extraction.

<!-- CLI: pack list -->
```text
syq pack list [OPTIONS] <PACK>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<PACK>` | Pack file to read, or - for standard input |

**Options**

| Argument / option | Meaning |
|---|---|
| `-0, --null` | End each path with NUL instead of a newline, keeping names exactly |

<!-- /CLI -->
