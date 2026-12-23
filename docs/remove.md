# Remove files

Start with `-nv` (`--dry-run -v`) to list the paths that would be removed.
Check the list, then omit `-nv` to delete them. Completed deletions can't
be undone.

Preview removing a file or symlink.

```sh
syq rm -nv old-file
```

Paths you name, and `--src` and `--srcs`, refuse directories. To remove a
directory and everything in it, use `--src-dir`:

```sh
syq rm -nv --src-dir old-output
```

If another program adds or replaces files in the directory while syq removes
it, they can be removed too, as with `rm -r`.

To remove everything inside a directory but keep the directory itself:

```sh
syq rm -nv --srcs-in cache
```

## On another machine

```sh
syq rm -nv --on server --src-dir /scratch/old-output
```

Removal on a server stops if the command stops, so let it finish. A dry run
can still install syq on the server; see
[Automatic installation on SSH servers](install.md#automatic-installation-on-ssh-servers).

For object storage, use `--on s3://BUCKET`:

```sh
syq rm --on s3://backups --src-dir old-backup --dry-run -v
```

In a versioned bucket, removal keeps older versions unless you add
`--s3-all-versions` or `--s3-version-id`; see
[Versions and deletion](object-storage.md#versions-and-deletion).

## Limit the selection

```sh
syq rm -nv --root /srv --src-dir cache --src-dir old-output
```

This selects `/srv/cache` and `/srv/old-output`, with selection confined to
`/srv`. Syq refuses paths or symlinks that lead outside that directory.
See [Selection rules](commands/rm.md#selection-rules) for the supported selectors.

## Symlinks

Removing a symlink leaves its target alone. This applies to selected links and
links found inside a directory being removed.

Use `--follow-src` to reach a file through a symlink in its parent path:

```sh
# If current points to releases/v1, preview removal of releases/v1/log.txt.
syq rm -nv --follow-src current/log.txt
```

`syq rm --follow-src current` still removes only the link. To remove a linked
directory or its contents, select the actual directory. With `--root`, paths
must stay inside that root.

## Results

A missing path is not an error. If some entries can't be removed, syq
reports the errors and continues with the rest. The verbose listing
escapes control characters so each name stays on one line. For exact
paths and their outcomes in a script, use
[`--results FILE`](automation.md#removal-records).

See [`syq rm`](commands/rm.md) for all options.
