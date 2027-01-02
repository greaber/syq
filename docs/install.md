# Install

Syq runs on Linux and macOS, on x86-64 and ARM64. HTTPS downloads need a system
CA trust store, usually provided by `ca-certificates` on Linux. See
[HTTPS certificates](security.md#https-certificates) for private CAs.

## Standalone installer

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://dl.syq.christmas/latest/install.sh | sh
```

The script installs syq into `~/.local/bin` without `sudo`; make sure that
directory is on your `PATH`. To choose another directory, download the script
and run `sh install.sh --bin-dir DIR`.

## Homebrew

```sh
brew install greaber/tap/syq
```

## Build from source

See [source builds](https://github.com/greaber/syq/blob/master/CONTRIBUTING.md) for Cargo builds, custom compilation options,
and choosing between your own executable and compatible official SSH helpers.

## Choose a version for a script

To run a script with an exact release, put `--use-version` before the
command. Replace `X.Y.Z` with a version from the
[releases page](https://github.com/greaber/syq/releases).

```sh
syq --use-version X.Y.Z cp photos --into backup
```

Syq downloads and verifies the release if needed, then
[keeps it for offline use](environment.md#stored-releases-and-helpers).
Your installation stays unchanged. The selected version runs the whole
command, including on servers, so its limitations and bugs apply too.
If it starts receiving or the SSH authorization provider on your laptop,
your usual syq [switches them back](persistence-reference.md#connection-lifetime-and-waits)
as it would after an update.

### Check the invoked version

If your script needs a minimum version, use `--version-is` before the
command. Replace `X.Y.Z` with the oldest release your script supports.

```sh
syq --version-is '>=X.Y.Z' cp photos --into backup
```

This checks the syq you invoked, even when you also pass `--use-version`.
A mismatch or a development build stops the command with status 1. An
invalid expression or misplaced option exits with status 2. See the
[command reference](commands/index.md#syq) for ranges and other comparisons.

## Automatic installation on SSH servers

When a command needs syq on a server, syq installs a matching copy in the
server's `~/.local/lib/syq` and keeps it for later commands. Official releases
also try to add a `syq` command at `~/.local/bin/syq` for you to use in the
server's shell, without changing existing commands or shell startup files. To
update that command, run `syq --self-update` on the server; if it's missing,
use the standalone installer above. See
[SSH helper installation](environment.md#ssh-helper-installation) for custom
helpers and installation exceptions.

<a id="try-a-benchmark"></a>

## Updates

Use `syq --self-update` for a standalone installation, or `brew upgrade syq`
for Homebrew. A `syq` that a Python package installed is upgraded with the
tool that installed it, such as `pip install --upgrade syq`;
`syq --self-update` declines to replace it and says so. Commands already
running keep their own version, and receiving
[switches to the new version](persistence-reference.md#connection-lifetime-and-waits)
once nothing is in progress.

When a newer release is out, standalone and Homebrew installs remind you in a
terminal, at most once a day after a successful command, and name the upgrade
command. Nothing updates automatically. Set `SYQ_NO_UPDATE_CHECK=1` or
`DO_NOT_TRACK=1` to turn reminders off.

### Update-check data

Downloads, and the daily reminder check in a terminal, go through
`dl.syq.christmas`, a host run by the maintainer that serves the GitHub release
files from a cache. It records each request's time, syq version, platform, the
connection's IP address, and the country, region, and city derived from that
address, so the project can see how many installs exist and which versions are
in use. Nothing identifies an install, and the check sends nothing else.
When an installed syq downloads a release, it verifies it against a signed
release manifest; see [Downloaded executables](security.md#downloaded-executables).

## If something unexpected happens

When syq crashes, notices a mistake of its own, such as losing track of a file,
or meets an S3 service that does something it never should, it says so and
prints a link to a form at `report.syq.christmas`, which the maintainer runs.
Please use it: you need no account, and reports aren't public. syq sends nothing
by itself, and the form sends nothing until you press **Send report**. There is
no link when the system ends syq, for example for lack of memory, or has no more
threads to give.

Programs that use the [Python SDK](python-results.md#reporting-something-unexpected)
get the link with the error or the result.

The link holds syq's version, your platform, the place in syq's code, the command
with its options, and what syq noticed, such as the kind of the service. After a
crash it also holds the error text and how syq got there. In the command, `_`,
`ssh`, `s3`, and `url` stand for your files, servers, buckets, and patterns. The
link also names environment variables that are set and can change what syq does,
without their values. The error text can contain names of yours, such as that of a
file. The form lets you leave out the error text, and your platform and variables.

## Shell completion

Add the line for your shell to its startup file:

```bash
# Bash (~/.bashrc)
eval "$(syq completion bash)"

# Zsh (~/.zshrc), after autoload -Uz compinit && compinit
source <(syq completion zsh)

# fish (~/.config/fish/config.fish)
syq completion fish | source
```

Completion suggests options, hosts, and paths, including remote paths over
your usual SSH login. Open a new shell after adding the setup line. See
[`syq completion`](commands/completion.md) for all options.

## Keep connections open

Use [persistence](persistence.md) to reuse SSH connections across syq commands
and make your laptop available to connected servers.
