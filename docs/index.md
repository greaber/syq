<h1 class="landing-title" id="copy-files-with-syq" aria-label="syq: Fast, programmable file transfer">
<span class="landing-wordmark">syq</span>
<span class="landing-subtitle">Fast, programmable file transfer.</span>
</h1>

Copy, list, reorganize, and remove files across local filesystems, remote machines,
and S3-compatible storage. Choose which files to copy and
where they should land, preview the changes, and rerun interrupted copies to resume.

<nav class="landing-actions" aria-label="Explore syq">
<a class="landing-primary" href="install.html">Install syq</a>
<a href="https://greaber.github.io/syq-bench/">Benchmarks ↗</a>
</nav>

## Try a copy

Start in an empty directory on your computer. Make a small project with a
file and an empty folder.

```sh
mkdir project project/empty && printf 'hello\n' > project/notes.txt
```

Preview the copy with `-n` (`--dry-run`). Adding `-v` lists the paths so you
can check that both entries will land under `backup/project`.

```sh
syq cp project --into backup -nv
```

Remove `-nv` to copy. Run the same command again to see what syq skips.

```sh
syq cp project --into backup
```

By default, matching size and modification time are enough to skip a file.
If the copy stops early, [rerun it to resume](copy-files.md#resume-an-interrupted-copy).

Inspect the result to see `notes.txt` and the directory `empty`.

```sh
syq ls -l backup/project
```

To check the contents, have [`syq diff`](commands/diff.md) read and hash the
files on both sides. A match prints nothing and exits with status 0.

```sh
syq diff project --into backup --compare hash
```

Directories copy recursively. A trailing slash on `project/` makes no
difference in `syq cp`. To put the contents directly in `backup`, preview
`--srcs-in` instead.

```sh
syq cp --srcs-in project --into backup -nv
```

`--into` keeps the name, and `--as` chooses an exact path.
[Try the interactive examples](copy-files.md#see-where-files-go) to see
how placement changes the tree.

For rsync's trailing slash rules, [`syq rsync -avhn project/ backup/`](rsync.md)
previews a copy of the contents with readable sizes (`-h`). Use `--help`
for help.

## Send the same project elsewhere

Before uploading a real project, check the preview. Syq includes dotfiles
and directories such as `.env` and `.git` unless you
[exclude them](copy-files.md#ignoring-paths).

Add `--to nas` to put `backup/project` in your home directory on an SSH
server. Replace `nas` with your SSH hostname or alias. Even a preview can
[install syq on the server](install.md#automatic-installation-on-ssh-servers).

```sh
syq cp project --to nas --into backup -nv
```

Or replace `backups` with an [existing S3 bucket](object-storage.md#s3-options)
to preview an upload under `s3://backups/backup/project/`.

```sh
syq cp project --to s3://backups --into backup -nv
```

Remove `-nv` to send the files. To fetch them instead, choose the source
with [`--from`](copy-files.md#copy-over-the-network).

<a id="already-use-rsync"></a>

## Start with a tool you know

{{#include assets/tool-examples.html}}

<a id="put-syq-in-your-workflow"></a>

## Common tasks

| I want to… | Start here |
|---|---|
| Look up commands and options | [Command reference](commands/index.md) |
| Choose exactly where files land | [Copy files](copy-files.md) |
| Preview changes | [Preview changes](copy-files.md#preview-changes) |
| Skip build files or use `.gitignore` | [Ignoring paths](copy-files.md#ignoring-paths) |
| Mirror a directory | [Mirror a directory](copy-files.md#mirror-a-directory) |
| Move files instead of copying them | [`syq mv`](commands/mv.md) |
| Compare two trees, or check a copy later | [`syq diff`](commands/diff.md) and [`syq manifest`](commands/manifest.md) |
| Find or list files locally, on SSH, or in S3 | [`syq find`](commands/find.md) and [`syq ls`](commands/ls.md) |
| Remove files in parallel | [Remove files](remove.md) |
| Send files to my laptop from a server’s shell | [Use your laptop from a server](receive.md) |
| Run a build or open an artifact on my desktop from a server | [Run commands on your laptop](receive.md#run-commands-on-your-laptop) |
| Copy between two servers | [Copy between servers](remote-to-remote.md) |
| Copy to, from, or between S3 buckets | [Use S3 storage](object-storage.md) |
| Rename or reorganize files during a copy | [Rename and reorganize](mappings.md) |
| Use syq from Python | [Python SDK](python.md) |
| Read results from a script | [Automation results](automation.md) |
| Make copies faster | [Speed](speed.md) |
