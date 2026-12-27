# syq jobs

List, follow and stop the copies that go on by themselves after
[`syq cp --detach`](../remote-reference.md#detached-copies).

```sh
syq jobs
```

```text
hostA:9v4x2  running 5 min  project → hostB:backup  61% 210 MiB/s, 3:12 left
hostA:kq7wd  done           photos → hostB:backup   2 h ago
```

This asks all servers where you started a copy with `--detach` from this
machine and account. The jobs themselves are on the server that runs the copy,
so from another machine, name that server: `syq jobs list hostA`. Do the same if
you started the copy with `--rsh`, `--syq-path` or `--no-bootstrap`, and give that
option again.

A job needs no daemon. Besides the copy itself, one small process runs until the
copy ends, and only its log and result stay, in `~/.local/state/syq/jobs` on that
server. After 14 days, syq removes them when it next starts or lists jobs there.

| State | Meaning |
|---|---|
| `running` | It is under way. The list shows how much of the data is there, once syq has found all files |
| `done` | It copied everything |
| `failed` | It ended with an error. The number is its exit status, and its log says why |
| `cancelled` | You stopped it |
| `lost` | It was killed, or the server restarted. Nothing starts it again |
| `unknown` | Several servers share this home directory, and only the one that the list names can tell |

A copy that was cancelled, failed or lost goes on where it was if you run the
same command again.

<!-- CLI: jobs -->
```text
syq jobs [OPTIONS] [COMMAND]
```

| Command | Purpose |
|---|---|
| [`jobs list`](#syq-jobs-list) | List jobs, those that began last first |
| [`jobs log`](#syq-jobs-log) | Show what a job has printed |
| [`jobs wait`](#syq-jobs-wait) | Wait until a job ends, and exit with the status of its command |
| [`jobs cancel`](#syq-jobs-cancel) | Stop a job, with all that it has started. What does not end by itself within 10 seconds is killed |
| [`jobs remove`](#syq-jobs-remove) | Forget a job that has ended, with its log. This happens by itself after 14 days |

**Options**

| Argument / option | Meaning |
|---|---|
| `-e, --rsh <COMMAND>` | Remote-shell command, e.g. "ssh -p 2222" |
| `--syq-path <PATH>` | Run this syq on the servers instead of the one that syq installs |
| `--no-bootstrap` | Run the `syq` on the servers' PATH, and install nothing |

**Help (also available on subcommands)**

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## syq jobs list

List jobs, those that began last first. If a server does not answer, the command
says so, lists the others and exits with 1.

`--json` prints one object per job, for scripts. What is not known is `null`.

| Field | Contents |
|---|---|
| `job` | The name for the other commands |
| `server`, `id` | Its two parts |
| `name` | What is copied to where |
| `state` | As in the table above |
| `code` | The exit status of the copy |
| `age`, `ended` | Seconds since it began and ended |
| `status` | How far it is, or came: the bytes `done`, their `total` (0 until syq has found all files) and a `note` |
| `elsewhere` | The server that knows more, if the state is `unknown` |

<!-- CLI: jobs list -->
```text
syq jobs list [OPTIONS] [SERVER]...
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `[SERVER]...` | Ask only these servers, rather than all where jobs were started from here |

**Options**

| Argument / option | Meaning |
|---|---|
| `--json` | Print one JSON object per job |

<!-- /CLI -->

## syq jobs log

Show what a copy has printed. With `--follow`, it goes on until the job ends,
also after your connection was lost for a while. Press Ctrl-C to stop watching.
The copy goes on.

<!-- CLI: jobs log -->
```text
syq jobs log [OPTIONS] <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as the list shows it |

**Options**

| Argument / option | Meaning |
|---|---|
| `-f, --follow` | Go on until the job ends. That you stop watching does not stop it |

<!-- /CLI -->

## syq jobs wait

Wait until a job ends, and exit with the status of its copy. That is never 0 for a
cancelled one, and 1 for one that was lost.

<!-- CLI: jobs wait -->
```text
syq jobs wait <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as the list shows it |

<!-- /CLI -->

## syq jobs cancel

Stop a copy. Files that are already there stay, and so do the partial files that
[a rerun resumes from](../copy-files.md#resume-an-interrupted-copy).

<!-- CLI: jobs cancel -->
```text
syq jobs cancel <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as the list shows it |

<!-- /CLI -->

## syq jobs remove

Forget a job that has ended, with its log, before its 14 days are over.

<!-- CLI: jobs remove -->
```text
syq jobs remove <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as the list shows it |

<!-- /CLI -->
