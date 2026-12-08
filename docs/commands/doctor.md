# syq doctor

Check how this machine is set up for syq:

```sh
syq doctor
syq doctor --path /backup
```

`syq doctor` reports what affects syq's speed and reliability here: the
open-file limit, TCP statistics, where `ssh` is and whether your SSH agent's
socket accepts connections, and whether syq's temporary, runtime, and cache
directories are writable. It only reads: it makes no network connections and
changes nothing.

It prints the paths it checks, which come from `HOME`, `TMPDIR`, the `XDG_*`
variables, `SYQ_TUNING_CACHE`, `SYQ_TUNING_HISTORY`, and `PATH`, but no other
environment values: never your agent's socket path (`SSH_AUTH_SOCK`), keys, or
credentials.

Problems it finds are advice. Lines starting with `warning:` name something
syq needs, `advice:` something that makes syq slower or less convenient, and
`info:` context. It exits with status 0 whatever it finds, 2 for an invalid
command line, and 1 when it can't inspect `--path`.

<!-- CLI: doctor -->
```text
syq doctor [OPTIONS]
```

## Options

| Argument / option | Meaning |
|---|---|
| `--path <DIR>` | Also describe the filesystem DIR is on: its type, free space, and what copies there can expect |
| `--json` | Write the report as one JSON object |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## What it reports

| Line | Meaning |
|---|---|
| System | Kernel or macOS version, architecture, and how many CPUs syq can use |
| Open files | The open-file limit syq runs with: syq raises its own limit as far as the hard limit allows when it starts |
| TCP | Whether TCP connections report round-trip times and retransmissions for [performance measurements](../performance-measurements.md#tcp-counters); on Linux, the default and available [congestion control](../server-tuning.md#test-congestion-control) |
| Kernel | Linux only: whether the kernel offers Landlock, with its ABI version, and seccomp, which syq's receivers use to [confine themselves](../security.md#destination-permissions) |
| SSH | The first `ssh` on `PATH`, or on the system search path when `PATH` is unset |
| SSH agent | Whether `SSH_AUTH_SOCK` is set and something accepts connections on its socket; doctor doesn't ask the agent for anything |
| Temporary dir, Runtime dir | Where syq keeps small temporary files and sockets; see [Local state](../environment.md#local-state) |
| Cache dir, Tuning history | Optional caches: when they can't be written, copies and removals still work |

Each directory is `writable`; `creatable` when it doesn't exist yet but its
nearest existing parent is writable; `not writable`; `not a directory`;
`unavailable` when there is no home directory or absolute XDG variable to place
it; `disabled` by `SYQ_TUNING_CACHE` or `SYQ_TUNING_HISTORY`; or, for the
runtime directory, `unset`. The tuning history is a file, so it is `not a file`
when its path names a directory, a symlink, or anything else that isn't a
regular file. A symlink in a parent directory makes the history `not writable`.

## Check a filesystem

`--path DIR` adds the filesystem `DIR` is on: its type, whether it is a network
filesystem and read-only, its free space, and what copies there can expect.
syq judges these from the filesystem's type, as copies do, without trying them
on `DIR`. A filesystem can still refuse one, as OpenZFS before 2.2 refuses
atomic replacement; copies then fall back to the slower way.

| Item | Meaning |
|---|---|
| clones | Whether files can share data instead of copying it: `yes`, `possible` for XFS and ZFS when formatted or configured for it, `no`, or `unknown` |
| sparse files | Whether files keep their holes: `yes`, `no`, or `unknown` |
| hard links | Whether the filesystem has hard links: `yes`, `no`, or `unknown` for a type syq doesn't know |
| atomic replace | `yes` when copies first try to replace an existing file in one step there; `no` when they move the old one aside first |

On kernel filesystems such as `/proc` and `/sys`, individual entries may be
readable. Their contents and the operations they accept depend on the entry.

## JSON report

`--json` writes the report as one JSON object: `schema` (`"syq.doctor"`),
`schema_version` (1), then `syq`, `system`, `open_files`, `tcp`, `kernel`
(Linux only), `ssh`, `directories`, `path` (with `--path`), and `notes`, each
with the information above. Paths have an `encoding` and a `value`, as in
[automation results](../automation.md#record-envelope). A limit is a number, `"unlimited"`, or
`"unknown"` when the system doesn't report it. The SSH agent is `"unset"`,
`"reachable"`, or `"unreachable"`; a directory's `status` and the `--path`
items use the words above, with hyphens, as in `"not-a-file"`.
