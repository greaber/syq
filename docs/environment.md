# Environment and local files

Syq has no configuration file of its own: it uses your SSH configuration for
SSH and your AWS configuration for S3 (see
[S3 options](object-storage.md#s3-options)), and `SYQ_S3_*` variables for
[other storage services](object-storage.md#other-storage-services). Commands
without an `--rsh` option, such as `syq rm`, `syq receiver`, and
`syq persist`, as well as completion and [receiving](receive.md), always run
your `ssh`, so put per-host keys, ports, and jump hosts in your SSH
configuration.

## Add options through the environment

To add options to a script's syq commands without editing the script, set
`SYQ_CP_OPTIONS`, `SYQ_RSYNC_OPTIONS`, or `SYQ_RM_OPTIONS`:

```sh
SYQ_CP_OPTIONS='--resource-limits bandwidth=10M' ./nightly-backup.sh
```

The value is split with shell-style quoting and inserted before the command's
other arguments. The variables apply only to the command you run: `syq mv`
ignores them, although it runs a copy and a removal of its own.

<a id="choose-authorization-through-the-environment"></a>

## Other variables

| Variable | Purpose |
|---|---|
| `SYQ_AUTH_FROM` | Set `--auth-from` for a shell or script, as in `SYQ_AUTH_FROM=@laptop ./agent-task.sh`; see [Authorization defaults](persistence-reference.md#authorization-defaults) |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Replace the system CA roots for HTTPS; see [HTTPS certificates](security.md#https-certificates) |
| `SYQ_NO_UPDATE_CHECK`, `DO_NOT_TRACK` | Disable update reminders; see [Updates](install.md#updates) |
| `SYQ_TUNING_CACHE` | Base path for tuning history; empty turns history off, even when `SYQ_TUNING_HISTORY` is set. See [Remembered connection counts](tuning.md#remembered-connection-counts) |
| `SYQ_TUNING_HISTORY` | Tuning history file to use instead; empty turns history off. See [Tuning history](tuning.md#inspect-tuning-history) |
| `SYQ_TUNING_HISTORY_SIZE` | Size to keep tuning history to; default and minimum `10M` |
| `SYQ_DEBUG` | Add internal diagnostics to stderr |
| `SYQ_S3_DIAGNOSTICS=1` | Add S3 request diagnostics to stderr |
| `SYQ_S3_ENDPOINT`, `SYQ_S3_REGION`, `SYQ_S3_PROFILE`, `SYQ_S3_RETRIES`, `SYQ_S3_HEADER`, `SYQ_S3_WRITE_HEADER` | S3 settings, as `PREFIX=VALUE` entries separated by `\|`, for buckets named with each prefix; see [Other storage services](object-storage.md#other-storage-services) |
| `SYQ_S3_ACCESS_KEY_ID`, `SYQ_S3_SECRET_ACCESS_KEY`, `SYQ_S3_SESSION_TOKEN` | Access keys in the same form; for `s3://` they replace the AWS credentials |
| `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR` | Move cache, preference, and runtime files, but not [stored releases](#stored-releases-and-helpers); relative values are ignored |

Diagnostic output can change between versions; scripts should use
[automation results](automation.md). Standard variables such as `HOME`,
`TMPDIR`, and `SSH_AUTH_SOCK` also apply.

Inside tmux, a shell keeps the `SSH_AUTH_SOCK` it started with, which stops
working when you reattach from a new SSH login. When that socket is gone, syq
uses the tmux session's current agent, if one you own answers. To fix the
shell itself, run `eval "$(tmux show-environment -s SSH_AUTH_SOCK)"`.

## Local state

| Default location | Contents |
|---|---|
| `~/.cache/syq/tuning.history-v1.sqlite` | Tuning timelines and filesystem startup hints |
| `~/.cache/syq/completion-endpoints.json` | Hosts offered by completion |
| `~/.cache/syq/last-listings` | When the files of your last 256 uploads and downloads over SSH had last changed, so that the next one can send or ask for what has changed since right away. It has no names |
| `~/.cache/syq/no-tcp/` | Servers whose [data ports](server-tuning.md#make-tcp-reachable) did not answer, which counts for a day |
| `~/.cache/syq/data-port/` | Servers whose data ports answered, which counts for 30 days |
| `~/.cache/syq/slow-udp/` | Servers that syq [reached faster over TCP or SSH than over UDP](server-tuning.md#make-tcp-reachable), which counts for a day |
| `~/.cache/syq/s3/` | Records of interrupted [object storage](object-storage.md#filesystem-differences) uploads, downloads and bucket copies, which a rerun resumes from |
| `~/.cache/syq/http/` | Records of interrupted [downloads from a URL](copy-files.md#download-a-url), which a rerun resumes from |
| `~/.cache/syq/s3-seen/` | What the last copies saw of objects in [object storage](object-storage.md#filesystem-differences), so that a rerun needn't ask about unchanged ones |
| `~/.config/syq/persistence.json`, `receive.json` | Persistence setting and receiving profiles |
| `~/.config/syq/auth-from.json` | Choices saved with [`syq persist auth-from`](commands/persist.md#syq-persist-auth-from) |
| `~/.config/syq/account-permissions-v1.json` | [Account permissions](persistence-reference.md#account-permissions) you chose to remember |
| `~/.syq-receiver-identity/` | The key your [receiving names](persistence-reference.md#back-up-the-receiving-identity) are tied to; keep it in private backups |
| `~/.config/syq/last-update-check` | Update-check timing |
| `.syq-install.json` beside a standalone install's `syq` | Install receipt that `syq --self-update` reads. Installs made before 0.6.0 keep theirs in `~/.config/syq/install.json`, and the next self-update copies it here |
| `~/.local/lib/syq/` | [Stored releases and helpers](#stored-releases-and-helpers) |
| `$XDG_RUNTIME_DIR/syq-persist-UID/` | Persistent connection sockets |
| `$TMPDIR/syq-persist-UID/`, or in `/tmp` on macOS | Sockets of other SSH connections, during a command and [for five seconds after it](security.md#after-a-command) |
| `$XDG_RUNTIME_DIR/syq-UID/` | Sockets of copies that are running |
| `~/.local/state/syq/jobs/` | The [jobs](commands/job.md) of this machine with their logs, for at least 14 days after they end, and the servers where you started some |
| `~/.syq-destinations-v3/` | Registered receiving names on a server |
| `~/.local/state/syq/enrollments/` | Your [restricted-copy enrollments](remote-reference.md#enrollment), with their entry keys |
| `~/.local/share/syq/enrollments/` | A server's enrollment state |

Copies still work when caches cannot be written, but each machine needs a
little space for the private sockets in `syq-persist-UID` and `syq-UID`.
[`syq doctor`](commands/doctor.md) shows whether syq can write
`XDG_RUNTIME_DIR` and the temporary directory, where these usually go; it
doesn't check the private directories inside them.
Without a private `XDG_RUNTIME_DIR`, these go in the temporary directory:
`TMPDIR`, or `/tmp` when it is unset, except on macOS, where `syq-UID` then goes
in your own temporary directory (the one `getconf DARWIN_USER_TEMP_DIR`
prints). On macOS, persistent connection sockets use `/tmp` rather than
`TMPDIR`.
Then all your SSH logins to a machine must see the same `TMPDIR`, and if
another user creates `syq-UID` there first, copies stop and say so; set
`TMPDIR` to a directory of your own to get around it. When syq can't keep
persistent connection sockets, a copy warns and connects without persistence.

## Stored releases and helpers

Syq keeps exact releases at paths such as
`~/.local/lib/syq/vX.Y.Z/linux-x86_64/syq` for version `X.Y.Z`. These are the
releases you select with
[`--use-version`](install.md#choose-a-version-for-a-script), helpers (the
copies of syq that run on SSH servers) that it uploads, and, on a server, the
helper installed there, which also receives restricted copies.

Syq never removes old releases. To remove one you no longer use, or replace a
damaged one, delete its directory, such as `~/.local/lib/syq/vX.Y.Z`; syq
downloads or installs it again when needed. On a server that accepts
restricted copies, keep every release that a syq line in
`~/.ssh/authorized_keys` names.

Before starting a release you selected with `--use-version`, syq checks that
its files and directories are yours and that nobody else can write them. See
[Downloaded executables](security.md#downloaded-executables) for what the
store trusts.

## SSH helper installation

Syq [installs its helper](install.md#automatic-installation-on-ssh-servers)
under `~/.local/lib/syq/` on the server. If that directory cannot be created,
point to an installed helper with `--syq-path`, or use `--no-bootstrap` when a
matching syq is on the server's `PATH`. Syq installs the `syq` command on the
server only together with the helper, so if the command goes missing later,
use the standalone installer.
