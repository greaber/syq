# syq watch

Keep a second local directory up to date as files change in the first.

```sh
syq watch project backup
```

Each cycle copies the contents of `project` directly into `backup`. Choose
directories with no shared subtree. Syq checks whether the destination lies
in a watched directory or is a parent of the source. A bind mount can hide
an overlap. For example, if a source directory is also mounted below the
destination, `--prune` can delete source files.

Links inside the source are copied as links. The paths you give must not
lead through symlinks. As with `syq cp`, a file whose size and modification
time match its copy counts as unchanged. With **`--hash`**, every cycle
compares contents instead, which reads both copies of every file. By
default, removing a source file leaves its copy in place. With **`--prune`**,
every cycle also removes destination-only entries, including unrelated
files already there on startup.

Syq watches directories on Linux and polls file metadata on other systems
and recognized network filesystems. Use `--poll-interval 1s` for a mount
that does not report changes made elsewhere. Polling observes the state at
each scan and can miss changes that are undone between scans. On Linux,
writes through a hard link outside the source or through a long-lived memory
mapping may not start a cycle; the next cycle copies them. When the system's
limit on directory watches is reached, syq says so and polls instead.

For a script, `--no-initial --once --json` waits for a change, synchronizes
the tree and exits. Each line on stdout has an `event` field. `watching`
comes first, once changes from then on will be noticed. `cycle_start`,
`cycle_done` and `cycle_error` include the one-based `cycle` number.
A `cycle_error` includes an `error` message. `overflow_rescan` means Linux
lost change notifications and syq will check the whole tree. Diagnostics go
to stderr. A fatal error outside a cycle, such as a source directory that
disappears while the watcher is idle, ends the watcher with status 1.
Only a cycle that has started can emit `cycle_error`.

A failed copy is retried after 1 second, and after each further failure in a
row the wait doubles, up to a minute. The watcher stops with an error when
the source directory is moved, removed or replaced, when syq detects overlap
between the directories, or when it cannot start the copy command. SIGINT,
as from Ctrl-C, or SIGTERM stops the watcher after any active copy finishes.
A second signal cancels that copy. If the last copy failed, the watcher
exits unsuccessfully.

<!-- CLI: watch -->
```text
syq watch [OPTIONS] <SOURCE> <DESTINATION>
```

## Arguments

| Argument / option | Meaning |
|---|---|
| `<SOURCE>` | Local directory whose contents to watch |
| `<DESTINATION>` | Separate local directory to update, created if needed |

## Options

| Argument / option | Meaning |
|---|---|
| `--debounce <DEBOUNCE>` | Wait this long after the last change (ms, s or m)<br><br>[default: 250ms] |
| `--max-wait <MAX_WAIT>` | Start a cycle by this time after the first change (ms, s or m)<br><br>[default: 2s] |
| `--poll-interval <POLL_INTERVAL>` | Poll metadata at this interval instead of watching directories (ms, s or m) |
| `--initial` | Copy on startup (default) |
| `--no-initial` | Wait for a source change before the first copy |
| `--prune` | Remove destination-only entries after each successful copy |
| `--hash` | Hash existing source and destination files instead of trusting size and modification time |
| `--once` | Exit after the first successful change batch following startup |
| `--max-cycles <N>` | Exit after N copy attempts, counting the initial copy and retries |
| `--json` | Write one JSON event per line to stdout |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->
