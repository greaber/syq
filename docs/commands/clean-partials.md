# syq clean-partials

An interrupted copy keeps partial files so that a retry can resume (see
[Resume an interrupted copy](../copy-files.md#resume-an-interrupted-copy)).
A retry removes the partial files of each file it finishes, but only where it
can tell that no other program has them open for writing: on Linux, on local
filesystems such as ext4, XFS, Btrfs, ZFS and tmpfs. It also leaves those that
could be files the retry itself reads or writes, and may leave partial files of
small files. When you no longer need to resume, or a retry left some, remove
them with this command. Let copies into the directories finish first, and
preview:

```sh
syq clean-partials --dry-run -v backup
```

Check for your own files with matching names before running
`syq clean-partials backup` to delete the listed files.

Add `--on server` to clean a directory on an SSH server. For `--results-fd 1`
or `--results FILE`, see [Removal records](../automation.md#removal-records).

## Which files are removed

It removes regular files named `.FILENAME.syq-tmp.RANDOM`, left by copies,
including [descriptor copies](cp.md#completion-and-failures) and
[downloads from a URL](../copy-files.md#download-a-url), and
`.syq-s3-HASH.partial`, left by [S3 downloads](../object-storage.md), including
any file of yours with such a name. It does not follow symlinks, and it leaves
alone the `.syq-stream-*` files that descriptor copies of older versions
left.

A copy that is killed while it adds files to a directory on NFS or a FUSE
mount can also leave hidden directories named `.syq-tmp.RANDOM` there, and so
can an interrupted one if the mount is slow. The command removes them with
the temporary files in them, unless they hold anything else. That includes an
empty directory of yours with such a name.

Neither this command nor pruning removes `.syq-swap-...` recovery entries.
Each holds either a file that a copy moved aside while replacing it (after an
interruption, or when another program wrote the same name at the same time) or
a killed copy's own unfinished entry. Once no copy is using the destination,
recover what you need from them and delete them yourself.

<!-- CLI: clean-partials -->
```text
syq clean-partials [OPTIONS] <TREE>...
```

## Sources and selection

| Argument / option | Meaning |
|---|---|
| `--on <ENDPOINT>` | Removal endpoint ([USER@]HOST[:PORT]); omitted means local |
| `-C, --cwd <DIR>` | Resolve relative trees from DIR at the removal endpoint |
| `--root <DIR>` | Confine traversal beneath DIR |
| `<TREE>...` | Directory trees to search |

## Preview and output

| Argument / option | Meaning |
|---|---|
| `-n, --dry-run` | Preview without changing files; remote setup may still install syq, and requested results files are still written |
| `-v, --verbose...` | List removed paths, escaping control characters |
| `-q, --quiet` | Suppress non-error messages |

## Performance tuning

| Argument / option | Meaning |
|---|---|
| `--performance-tuning <KEY=VALUE,...>` | Filesystem removal workers: [workers=N](../tuning.md#deletion) |

## Progress and results

| Argument / option | Meaning |
|---|---|
| `--progress` | Show progress even when stderr is not a terminal |
| `--no-progress` | Never show the human progress display |
| `--results <FILE>` | Write NDJSON results to a new FILE, even in a dry run. Existing files are refused. --results=- creates a file named "-". For a separate stream, use --results-fd |
| `--results-fd <FD>` | Write NDJSON results to an open descriptor. Use 1 for stdout (messages go to stderr) or a descriptor above 2 for a separate stream |

## SSH and transport

| Argument / option | Meaning |
|---|---|
| `--syq-path <PATH>` | Run the remote syq at PATH instead of syq's automatically installed copy |
| `--no-bootstrap` | Run the syq found in the remote $PATH instead of syq's automatically installed copy |
| `--auth-from <auto\|ssh\|@NAME\|HOST>` | Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST) |
| `--pscope <PATH>` | Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `-V, --version` | Print version |
| `--help-all` | Show all options and details |

<!-- /CLI -->
