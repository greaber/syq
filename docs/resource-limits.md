# Resource limits

Use `--resource-limits` with `syq cp`, `syq mv` or `syq rsync` to limit
bandwidth or the number of transfers in progress, or to
[give way to other traffic](#give-way-to-other-traffic). Syq adjusts concurrency
up to the ceilings you set for this command. To fix a count instead, use
[`--performance-tuning`](tuning.md). You can't set the same count with both
options.

Supply limits as comma-separated `KEY=VALUE` pairs.

| Key | Default | Meaning |
|---|---|---|
| `bandwidth` | `0` (unlimited) | Total byte rate across the copy's workers |
| `nice` | `0` | 0–100: how much of its speed, in percent, a copy [gives up when others want the network](#give-way-to-other-traffic) |
| `workers` | Automatic | 1–65536 filesystem copy workers |
| `s3-requests` | Automatic | 1–65536 simultaneous [S3 data requests](tuning.md#s3-copies) across all objects |
| `s3-objects` | Automatic | 1–65536 objects in progress, including preparation and finalization |
| `s3-parts-per-object` | Automatic | 1–1024 simultaneous parts or ranges per object |

<a id="where-the-limit-applies"></a>

## Bandwidth

```sh
syq cp data --to server --into backup --resource-limits bandwidth=10M
```

This limits the copy to 10 MiB/s across all workers. With `syq rsync`, you
can use `--bwlimit 10M` instead. What counts toward the limit depends on the route.

- SSH, TCP and UDP copies count compressed bytes, so compressible files can copy
  faster. A relay between two servers applies the rate to each leg separately.
- Local copies and file descriptor copies count file data before compression.
  On a local copy, a bandwidth limit prevents syq from cloning the
  source file directly.
- [URL downloads](copy-files.md#download-a-url) count response body bytes read
  across all connections, including retries and overlapping ranges. Data
  reused from a previous download costs no bandwidth. Only the `bandwidth`
  key applies to these downloads.
- S3 uploads and downloads count file data, including objects that are
  downloaded only to compare them. For a
  [copy between services](object-storage.md#copy-between-services), the limit
  applies to the upload to the destination. It doesn't cap traffic from the
  source. Copies made entirely inside one service have no bandwidth limit.

Expect short bursts, especially with groups of small files. Local and
filesystem descriptor copies can send about an eighth of a second's allowance
at once, and S3 uploads can send a whole part at once.

## Bandwidth units

Rates accept decimals and case-insensitive suffixes:

| Spelling | Unit |
|---|---|
| No suffix, `K`, `KiB` | 1,024 bytes per second |
| `M`, `MiB`; `G`, `GiB`; `T`, `TiB`; `P`, `PiB` | Successive powers of 1,024 bytes per second |
| `KB`, `MB`, `GB`, `TB`, `PB` | Successive powers of 1,000 bytes per second |
| `B` | Bytes per second |

For example, `1024` and `1M` both select 1 MiB/s. Syq accepts rates of at
least 512 bytes/s and rounds them to the nearest KiB/s. Zero turns the
limit off.

## Give way to other traffic

```sh
syq cp data --to server --into backup --resource-limits nice=100
```

This copy uses the bandwidth that nobody else wants, and makes room when others want
more. The number is how much of its best speed the copy gives up at most, in percent.
With `nice=50` it keeps about half. With `nice=100` it goes on at about 1%, but no
slower than 64 KiB/s. By default, a copy competes for bandwidth like any other
connection. Add `bandwidth` if the copy should also never go beyond a certain rate.

This works in both directions, whether data goes over UDP, TCP or SSH. It is only
about the network, so it changes nothing for local copies.

The copy sees that others want bandwidth when packets begin to queue somewhere on
the way. Usually it measures that with small messages over one more session on
its SSH connection. If the data goes over SSH as well, syq tries to log in once more
after ten seconds, so that these messages don't wait behind the data.

With [`--data-via` or `--link`](copy-files.md#choose-where-the-data-travels),
each pair of neighbors measures delays on its own data connection and gives
way independently. This needs no extra SSH session. Both the copy's
`bandwidth` limit and each link's `bwlimit` still apply.

For example, to give way on a direct copy between two servers, name the
link and let syq choose the transport.

```sh
syq cp --from hostA data --to hostB --into backup \
  --link 'src->dst,transport=auto' --resource-limits nice=100
```

- It begins slowly, and takes about a second to reach its full speed. Over long
  distances it can take half a minute if packets get lost all the time, as on some
  wireless networks and VPNs. A copy with `--data-via` or `--link` can stay slow there.
- With `nice=100`, traffic that was there first usually keeps nearly all of its speed.
  If it keeps the queue full all the time, as large downloads that use BBR can, the
  copy may take up to half a minute to notice it, above all over TCP. With a lower
  number, the copy first competes like any other to see how fast it can be, for up to
  three seconds, or longer over long distances. The higher the number, the less time
  it takes for that. So with `nice=80`, for example, it can end up with less than a
  fifth of the bandwidth.
- To what begins later, it gives way step by step. Over long distances it can take
  twenty seconds or more until that has most of the bandwidth. It can take minutes if
  the router soon drops packets instead of letting them queue. If some also get lost on
  the way, other traffic may never get most of it.
- It can't tell where packets don't queue for long, or where every connection has a
  queue of its own, as with some routers. There it takes as much as any other copy.
  On busy wireless networks, packets sometimes wait longer than the router has room
  for. Then other traffic can lose more than half of its speed.
- If the tightest spot is the network card of the sending computer, as on many
  servers, the copy watches how much that card sends in all. This works only on
  Linux, if all of the copy goes through one card, and if that card's speed is
  known, which it often isn't in virtual machines. Several nice copies at one
  card make room for each other as well, and leave about a tenth of it unused.
  On SSH links with `--link` or `--data-via`, and on SSH uploads with `ProxyJump`
  or `ProxyCommand`, syq can only measure delays.
- Where the speed of the network changes all the time, as over some wireless
  networks, it doesn't use all that is left. On networks of several gigabits per
  second, it can also be slower than an ordinary copy, above all over SSH, since a
  busy computer delays the messages as well.
- A copy that needs the extra SSH session might be unable to open it. For
  example, the server may allow only one session per connection (`MaxSessions 1`),
  or you may use a remote shell other than `ssh`. If that happens or that session
  gets no answers for ten seconds, syq says so and copies as it would without `nice`.

S3 copies and URL downloads refuse `nice`. For a stream to or from a file on
a server, or a copy straight between two servers that you start on a third
machine, use `--data-via` or `--link` to give way. This also works with a
[restricted destination](remote-reference.md#limits-and-unsupported-options)
between two SSH servers. A receiving machine named as `@NAME` or asked to
approve a filesystem login can't authorize such a path.

## Concurrency ceilings

```sh
syq cp data --to server --into backup --resource-limits workers=4,bandwidth=10M
```

Here syq uses up to four filesystem copy workers. With
`--performance-tuning workers=4` it uses four when there's enough work.
The ceiling excludes directory scans and control connections. It doesn't
limit total threads, sockets, CPU or memory.

[Restricted receiver limits](remote-reference.md#limits-and-unsupported-options)
also apply to default copies between servers and to SSH copies
[approved by a receiving machine](remote-reference.md#authorization-selection).

For S3 copies, use the `s3-` keys in place of `workers`. All objects and
their parts share the `s3-requests` ceiling, even across two services.

## When resources are scarce

A low [open-file limit](#raise-the-open-file-limit) on either machine can
reduce the automatic worker count. Syq reports when this happens unless you
pass `--quiet`. On Linux, available memory and visible cgroup v2 limits on memory, processes
and threads can also reduce the count.

When memory is tight, automatic filesystem copies can keep less data in
flight. A `workers` ceiling preserves that adjustment. Overriding transfer
settings with `--performance-tuning` disables it.

Even one worker can run out of memory, especially on large directories or
when preserving hard links across a large tree. On Linux, data waiting for
disk writes can exhaust the receiver's memory allowance even when syq
itself uses little memory. The copy may pause while writes catch up, even
with fixed settings. Waiting for writes can delay completion on slow
storage and doesn't guarantee that data will survive a power failure.

## Raise the open-file limit

Each program has a limit on how many files and connections it can have open.
If it is low, syq uses fewer workers, and a copy can stop with
`Too many open files`. `syq doctor` shows the limit on the machine you run it
on, so check both machines of a copy.

There are two limits. Syq raises the soft limit, often 1024, by itself. You
only have to act if the hard limit is low too: `ulimit -Hn` shows it. 65536 is
plenty.

On Linux and macOS, `ulimit -n 1024` in a shell startup file such as
`~/.bashrc` lowers both limits, except in zsh. Remove it, or use
`ulimit -Sn 1024`, which leaves the hard limit alone. On Linux, a low hard limit
can also come from where the session started:

- **Logins:** as root, add a line for the user to `/etc/security/limits.conf`,
  which most distributions apply at login. A file in `/etc/security/limits.d`
  can override it.

  ```text
  alice  hard  nofile  65536
  ```

  Keep your session open until a new login works. A limit that the system
  can't grant, such as one above `fs.nr_open`, can prevent logins.

  On most distributions, this also holds for programs started from a desktop,
  once you have restarted the machine. If it doesn't, look for
  `DefaultLimitNOFILE=` in `/etc/systemd/user.conf` and
  `/etc/systemd/system.conf`.
- **systemd services:** use `systemctl edit NAME` to set
  `LimitNOFILE=1024:65536` in the `[Service]` section, and restart the service.
- **Containers:** create the container with `--ulimit nofile=1024:65536`. An
  existing one keeps its limit when it restarts.

A running `tmux` or `screen` keeps the old limit.

On macOS, the system caps each program at `kern.maxfilesperproc`, even if the
hard limit is `unlimited`. That is usually enough.

Linux can also limit how many files all programs together have open. If that
is the problem, the error says `Too many open files in system`. As root, raise
`fs.file-max` with `sysctl`. The same error can come from
`fs.pipe-user-pages-hard`, if someone has set that limit on the memory of a
user's pipes.
