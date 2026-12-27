# job

Start commands on any machine that you can log in to with SSH, list them, follow
them and stop them. They go on when you log out, close the laptop or lose the
network.

```sh
job run hosta -- python train.py    # prints hosta:9v4x2
job list                            # on all servers where you have started some
job log -f hosta:9v4x2
job wait hosta:9v4x2                # ends with the command's exit status
job cancel hosta:9v4x2
```

A server needs nothing but SSH. The first job copies this one program to
`~/.local/lib/job` there, and so does the first one after an update. You can
delete older ones there. While a job runs, so does one small process for it, and
its files are in `~/.local/state/jobs`. When it ends, only the files stay, for 14
days. No daemon runs and no port is open.

A command starts in the environment that you get when you log in, in your home
directory or the one that you give with `-C`. Without a server, it runs on this
machine.

A job lasts until its command has ended, and whatever that left running in the
background. `job cancel` stops all of them. Only what starts a session of its own,
as daemons do, is no longer part of the job, and goes on.

To show how far it is, a command can write JSON to the file that `$JOB_STATUS`
names, as often as it likes:

```sh
echo '{"done": 30, "total": 40, "note": "0:05 left"}' > "$JOB_STATUS"
```

`total` and `note` can be left out. `job list --json` is for scripts.

If a job was killed, or its server restarted, the list shows it as lost. Nothing
starts it again. Some servers end everything of yours when you log out
(`KillUserProcesses` of systemd). A job is lost there, too.

If several servers share your home directory, each of them lists the jobs of all.
Only the one where a job runs can say how it is, and cancel it.

## Install

```sh
cargo install --locked --path crates/job
```

For servers with another system or processor, put a program for them beside it,
named `job-linux-x86_64`, `job-linux-aarch64`, `job-macos-x86_64` or
`job-macos-aarch64`. One for Linux that runs on any distribution:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release -p job --target x86_64-unknown-linux-musl
```
