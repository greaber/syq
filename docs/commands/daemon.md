# syq daemon

Run many `ls`, `find`, `cp`, and `rm` commands from one program without
starting syq for each. The program writes one JSON request per line, and the
daemon runs each command as `syq <op> <args>` would and answers in JSON lines:

```sh
printf '%s\n' \
  '{"id": 1, "op": "ls", "args": ["photos"]}' \
  '{"id": 2, "op": "cp", "args": ["-q", "photos", "--into", "backup"]}' |
  syq daemon
```

```json
{"id":1,"type":"event","stream":"stdout","encoding":"utf-8","data":"photos/a.jpg\n"}
{"id":1,"type":"result","ok":true,"exit_code":0,"error":null}
{"id":2,"type":"result","ok":true,"exit_code":0,"error":null}
```

The daemon answers requests one at a time, in order, and exits at the end of
its input. A program should read replies while it writes requests, for
example on another thread: the daemon reads no further requests while
earlier replies wait to be read, so a program that writes many requests
before reading any can wait forever.

<!-- CLI: daemon -->
```text
syq daemon [OPTIONS]
```

## Options

| Argument / option | Meaning |
|---|---|
| `--socket <PATH>` | Listen on a new Unix socket at PATH, in a directory only you can access, instead of stdin and stdout |
| `--idle-timeout <SECS>` | Exit after SECS seconds without a request |
| `--max-requests <N>` | Exit after answering N requests |

## Help and version

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## Requests

Each request is a JSON object on one line of at most 1 MiB:

| Field | Value |
|---|---|
| `id` | A string or non-negative integer, repeated in every reply to the request |
| `op` | `ls`, `find`, `cp`, `rm`, `ping`, `version`, or `shutdown` |
| `args` | For `ls`, `find`, `cp`, and `rm`, an optional array of the command's arguments |

Arguments are passed as they are, without a shell, so there is no quoting,
globbing, or `~` expansion, and they can't contain NUL bytes. An argument can
also be written as `{"encoding": "utf-8", "value": "..."}`, the form syq's
JSON output gives paths in, and one that is not valid UTF-8, such as an
unusual file name, as `{"encoding": "base64", "value": "..."}` with the
standard base64 of its bytes.

Each command runs in the daemon's working directory and environment, with
empty input. It gets only its own output streams, so descriptor options such
as `--results-fd` can't reach the daemon's; `--results FILE` works as usual.

`ping` only answers, `version` answers with the daemon's version in a
`version` field, and `shutdown` answers and stops the daemon without reading
further requests.

## Replies

Every reply is a JSON object on one line with the request's `id` and a `type`.
Ignore fields you don't know; later versions may add some.

- **`event`**: one line of the command's output, newline included, in `data`.
  `stream` is `stdout` or `stderr`, and `encoding` is `utf-8`, or `base64` when
  the output is not valid UTF-8. A stream's `data`, joined in order, is exactly
  what the command wrote; a line longer than 64 KiB arrives in pieces. The
  order between `stdout` and `stderr` events is approximate.
- **`result`**: the last reply to every request. `exit_code` is the command's
  exit status, as listed in [Automation results](../automation.md#exit-codes),
  or 128 plus the signal number when a signal ended the command. `ok` is
  `true` when `exit_code` is 0. `error` is `null` on success and otherwise a
  short reason; the command's own messages are in its `stderr` events.

A request the daemon can't run, such as malformed JSON, an unknown `op`, or a
line over 1 MiB, gets a `result` with `exit_code` 2 and the reason in `error`.
Its `id` is `null` when the request has no usable one. The daemon then goes on
to the next line. Blank lines are ignored.

## Stopping

The daemon exits with status 0 at the end of its input, after `shutdown`,
after `--max-requests` requests, or after `--idle-timeout` seconds without a
request, once its clients have read their replies. If it can't write replies
to stdout, it stops: with status 0 when the reader has closed its end, and
otherwise with status 1.

SIGINT, SIGTERM, or SIGHUP also stops it: the daemon sends the same signal to
a running command's own process, not to processes that command started,
answers for it, and then ends by that signal. Replies that a client isn't
reading at that point are dropped.

Each command runs the version of syq the daemon started with. After
upgrading syq, restart the daemon; on macOS, until then, a command that
starts syq again, as a copy over SSH can, fails because the installed syq is
a different version.

## Listening on a socket

With `--socket PATH`, the daemon listens on a new Unix socket instead of
stdin and stdout, so that several programs can share it:

```sh
syq daemon --socket "$XDG_RUNTIME_DIR/syq.sock" &
```

The socket's directory must be yours, closed to everyone else (mode 700), and
not a symbolic link, as `$XDG_RUNTIME_DIR` is. On macOS, where
`$XDG_RUNTIME_DIR` is usually unset, `$TMPDIR` is such a directory. `PATH`
must fit in a Unix socket address, about 100 bytes. The daemon creates the
socket with mode 600 and disconnects any client running as another user. It
never replaces anything already at `PATH`, not even a socket left by a daemon
that crashed; remove that yourself. The socket appears once the daemon
accepts connections, and the daemon removes it when it exits.

Each connection carries requests and replies as described above. The daemon
still runs one request at a time, taking connections in turn. While a client
isn't reading its replies, the daemon takes no more of its requests, and a
command running for it waits, which holds up the other clients too. Closing
a connection doesn't stop the daemon, and a request already running for it
runs to completion.
