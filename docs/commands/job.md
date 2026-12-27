# syq job

Run a command on a server, or on this machine, that goes on when you log out,
close the laptop or lose the network. Look at it, wait for it or stop it later,
from any terminal.

```sh
syq job run nas -- python train.py    # prints its name, such as nas:k9v4x
syq job list
syq job log -f nas:k9v4x
syq job cancel nas:k9v4x
```

A server needs nothing but SSH. Syq puts itself there at first use, as for a copy.
No daemon runs there. Besides the command, a job has one small process, which ends
with it. Copies that you start with
[`syq cp --detach`](../remote-reference.md#detached-copies) are jobs, too.

`syq job list` asks this machine and all servers where you started a job from
here:

```text
:k7wdq       running 5 min   make test
nas:k9v4x    running 3 h     python train.py   40% epoch 4; silent for 12 min
hostA:t3qmp  done            project → hostB:backup  2 h ago
```

A job on this machine has nothing before the colon. The jobs are on the machine
that runs them, so from another laptop, name the server: `syq job list nas`. Do
the same if you started the job with `--rsh`, `--syq-path` or `--no-bootstrap`,
and give that option again.

| State | Meaning |
|---|---|
| `running` | The command, or something that it has left in the background, still runs |
| `done` | It ended with exit status 0 |
| `failed` | It ended with the exit status in parentheses |
| `cancelled` | You stopped it |
| `lost` | It was killed, or the machine restarted. Nothing starts it again |
| `unknown` | Several servers share this home directory, and only the one that the list names can tell |

<!-- CLI: job -->
```text
syq job [OPTIONS] [COMMAND]
```

| Command | Purpose |
|---|---|
| [`job run`](#syq-job-run) | Start a command, and print the name of the job |
| [`job list`](#syq-job-list) | List jobs, those that began last first |
| [`job log`](#syq-job-log) | Show what a job has printed, or have a command read that on its server |
| [`job wait`](#syq-job-wait) | Wait until a job ends, and exit with the status of its command, or with 255 if nobody can tell that |
| [`job cancel`](#syq-job-cancel) | Stop a job, with all that it has started. What does not end by itself within 10 seconds is killed |
| [`job remove`](#syq-job-remove) | Forget a job that has ended, with its log. This happens by itself after 14 days |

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

## syq job run

Start a command, and print the name of the job. If the command cannot run, you
see why, and there is no job.

The command runs in the environment that you get when you log in, without any
input. On a server, it starts in your home directory, and on this machine in the
current one. Use `-C` for another. For what a shell does, start one:

```sh
syq job run nas -- sh -c 'make && make install'
```

If the connection is lost while the job starts, syq asks the server what became of
it. It never starts the command twice, and says so if it cannot tell.

<!-- CLI: job run -->
```text
syq job run [OPTIONS] [SERVER] -- <COMMAND>...
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `[SERVER]` | Where to run it, as you would tell ssh. Without this, on this machine |
| `<COMMAND>...` | The command and its arguments |

**Options**

| Argument / option | Meaning |
|---|---|
| `-C, --cwd <DIR>` | Run the command in this directory. Without it, that is your home directory on a server, or the current one on this machine |
| `--name <NAME>` | What the list calls the job, instead of its command |
| `-t, --terminal` | Give the command a terminal to write to, as `ssh -t` does. Many programs hold their output back without one |

<!-- /CLI -->

### The log stays empty

Many programs hold their output back for a while if they do not write to a
terminal. Give them one with `-t`, and you see each line at once. Such a program
may also draw progress bars. Some have an option of their own instead, such as
`python -u`.

### Progress

To show how far it is, a command can write JSON to the file that `$JOB_STATUS`
names, as often as it likes. `total` and `note` can be left out.

```sh
echo '{"done": 30, "total": 40, "note": "epoch 4"}' > "$JOB_STATUS"
```

### Docker

A container belongs to Docker, and not to the job. So use `docker run --init`,
without `-d`. Without `--init`, many programs ignore that they are to stop, and
the container goes on after `syq job cancel`. With `-d`, the job is over at once.
What you start with `docker exec` goes on after a cancel, too.

### One after another

On Linux, `flock` lets jobs take turns, for instance on a GPU. Each waits until no
other one holds the file, which can have any name:

```sh
syq job run nas -- flock /tmp/gpu.lock python train1.py
syq job run nas -- flock /tmp/gpu.lock python train2.py
```

The list shows both as running.

### Restarts and logouts

After a restart, a job is lost. Some machines also end everything of yours when you
log out: most Linux desktops, and servers with `KillUserProcesses` of systemd. A
job survives that only if you are allowed to linger, which
`loginctl enable-linger` sets.

If a service of your own systemd starts a job, that gets a scope of its own and goes
on when the service ends. Limits of the service do not apply to it, but those of its
slice do.

## syq job list

If a server does not answer, the command says so, lists the others and exits with
1.

`--json` prints one object per job, for scripts. What is not known is `null`.

| Field | Contents |
|---|---|
| `job` | The name for the other commands |
| `server`, `id` | Its two parts |
| `name` | The command, or what you gave with `--name`, or what is copied to where |
| `command`, `directory` | The words of the command, and where it began. A copy has no `command` here |
| `state` | As in the table above |
| `code` | The exit status |
| `age`, `ended` | Seconds since it began and ended |
| `silent` | Seconds since it last wrote to the log or said how far it is, while it runs |
| `status` | How far it is, or came: `done`, `total` (0 if that is not known) and `note`. A copy counts bytes |
| `log` | The file on its machine with all that it has printed |
| `elsewhere` | The server that knows more, if the state is `unknown` |

<!-- CLI: job list -->
```text
syq job list [OPTIONS] [SERVER[:JOB]]...
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `[SERVER[:JOB]]...` | Only these jobs, or those of these servers. Without this, all here and on servers where some were started from here |

**Options**

| Argument / option | Meaning |
|---|---|
| `--json` | Print one JSON object per job |

<!-- /CLI -->

## syq job log

Show what a job has printed. With `--follow`, this goes on until the job ends,
also after your connection was lost for a while. Press Ctrl-C to stop watching.
The job goes on.

A command after `--` runs on the server and reads the log there, so that a long
one need not be copied. Syq exits as that command does, with 254 for 255.

```sh
syq job log nas:k9v4x -- tail -n 50
syq job log nas:k9v4x -- grep -c error
```

<!-- CLI: job log -->
```text
syq job log [OPTIONS] <SERVER:JOB> [-- <COMMAND>...]
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as `run` and `list` show it. One on this machine has no SERVER |
| `[COMMAND]...` | Run this command where the log is, and let it read that, such as `tail -n 50` |

**Options**

| Argument / option | Meaning |
|---|---|
| `-f, --follow` | Go on until the job ends. That you stop watching does not stop it |

<!-- /CLI -->

## syq job wait

Wait until a job ends, and exit with the status of its command. That is never 0
for a cancelled one. It is 255, as with `ssh`, if nobody can tell: the job was
lost or removed, or there never was a connection. While the network is gone, syq
goes on trying. For a limit, use `timeout 1h syq job wait nas:k9v4x`.

<!-- CLI: job wait -->
```text
syq job wait <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as `run` and `list` show it. One on this machine has no SERVER |

<!-- /CLI -->

## syq job cancel

Stop a job, with all that it has started. Only what makes itself a daemon, in a
session of its own, is no longer part of the job. A cancelled copy keeps the files
that are there and the partial ones that
[a rerun resumes from](../copy-files.md#resume-an-interrupted-copy).

<!-- CLI: job cancel -->
```text
syq job cancel <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as `run` and `list` show it. One on this machine has no SERVER |

<!-- /CLI -->

## syq job remove

Forget a job that has ended, with its log. Those that ended more than 14 days ago
go when syq next starts or lists jobs on their machine. The files are in
`~/.local/state/syq/jobs` there.

<!-- CLI: job remove -->
```text
syq job remove <SERVER:JOB>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<SERVER:JOB>` | The job, as `run` and `list` show it. One on this machine has no SERVER |

<!-- /CLI -->
