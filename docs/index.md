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

Start with a local directory named `project`. The same copy can go to a local
folder, an SSH server, or an S3 bucket:

```sh
syq cp project --into backup
syq cp project --to server --into backup
syq cp project --to s3://backups --into backup
```

Each command puts `project` inside `backup`. Replace `server` with an SSH
hostname or alias you normally use, or `backups` with an existing bucket.
A relative SSH destination starts in your home directory on that server.
See [S3 setup](object-storage.md#s3-options) for credentials and other providers.

`--from` and `--to` choose the source and destination machines or buckets.
Without them, paths are local. `--into` puts selected names inside a directory;
`--as` chooses an exact destination name.

To copy the contents of `project` directly into `backup`, use `--srcs-in`:

```sh
syq cp --srcs-in project --to server --into backup
```

Use `--dry-run` to preview a summary without copying, or `--dry-run -v`
to list the planned changes by path. Files already in the destination are
updated when they differ, and other files there stay unless you add
`--prune`.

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
