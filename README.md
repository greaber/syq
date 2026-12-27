# syq

Fast, programmable file transfer.

Syq (pronounced "sick") copies, lists, reorganizes, and removes files across local
filesystems, remote machines, and S3-compatible storage.
It aims to perform well across file sizes, directory sizes, and network speeds.

[Documentation](https://greaber.github.io/syq/) ·
[Benchmarks](https://greaber.github.io/syq-bench/) ·
[Changelog](https://github.com/greaber/syq/blob/master/CHANGELOG.md)

Quick links to docs for common tasks:

- [Send files to your laptop from a server you’re SSHed into](https://greaber.github.io/syq/receive.html).
  Your laptop needs no SSH server or incoming network port.
- [Run commands on your laptop from a server](https://greaber.github.io/syq/receive.html#run-commands-on-your-laptop)
- [Copy directly between servers without forwarding your SSH agent](https://greaber.github.io/syq/remote-to-remote.html)
- [Run commands on servers that go on without you](https://greaber.github.io/syq/commands/job.html)
- [Copy to, from, and between S3-compatible buckets](https://greaber.github.io/syq/object-storage.html)
- [Find and list files locally, over SSH, or in S3](https://greaber.github.io/syq/commands/find.html)
- [Rename and reorganize files during a copy](https://greaber.github.io/syq/mappings.html)
- Script syq using [structured results](https://greaber.github.io/syq/automation.html)
  or the [Python SDK](https://greaber.github.io/syq/python.html).

## Install

On Linux or macOS (x86-64 or ARM64):

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://dl.syq.christmas/latest/install.sh | sh
```

The script installs syq into `~/.local/bin` without `sudo`; make sure that
directory is on your `PATH`. Or install with Homebrew:

```sh
brew install greaber/tap/syq
```

See [installation details](https://greaber.github.io/syq/install.html) for
updates and shell completion.

## Try a copy

Start in an empty directory on your computer. Make a file and an empty folder.

```sh
mkdir project project/empty && printf 'hello\n' > project/notes.txt
```

Preview the paths that would appear under `backup/project`.

```sh
syq cp project --into backup -nv
```

Copy the directory. Run this again to skip files whose size and
modification time match, or to resume after an interruption.

```sh
syq cp project --into backup
```

Inspect the copy.

```sh
syq ls -l backup/project
```

Check the file contents too. A match prints nothing and exits with status 0.

```sh
syq diff project --into backup --compare hash
```

See [Copy files](https://greaber.github.io/syq/copy-files.html) for
[interactive placement examples](https://greaber.github.io/syq/copy-files.html#see-where-files-go)
and copies over SSH or to S3.

## Developing syq

In a fresh clone, run `scripts/setup.sh` to install the Rust toolchain and
the pinned development tools. See
[CONTRIBUTING.md](https://github.com/greaber/syq/blob/master/CONTRIBUTING.md)
for details, source builds, and contribution checks.

## License

MIT. See [LICENSE](LICENSE).
