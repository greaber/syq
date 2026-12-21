# Use rsync-style commands

`syq rsync` accepts familiar rsync flags and source and destination syntax,
and copies with syq. Preview a local copy with `-n`, then leave it off
to copy.

```sh
syq rsync -avhn project/ backup/project/
```

`-a` selects archive mode, `-v` lists files and `-h` shows readable sizes.
Use `--help` for help. A trailing slash on the source copies the directory's
contents. Without it, the directory itself is copied.

To send those contents to an SSH server, name it on the destination side.

```sh
syq rsync -avhn project/ server:backup/project/
```

To fetch them, name it on the source side.

```sh
syq rsync -avhn server:backup/project/ restore/project/
```

Remote copies run syq on the server, which it installs automatically over
SSH; see [Automatic installation on SSH servers](install.md#automatic-installation-on-ssh-servers).
They can't talk to an rsync server or daemon. To copy between two
servers, use [native `syq cp`](remote-to-remote.md).

Before adapting an existing command or script, check
[Rsync compatibility](rsync-compat.md): some options are unsupported, and
some filter rules and deletion limits differ. See [`syq rsync`](commands/rsync.md)
for all accepted options.
