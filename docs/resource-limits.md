# Resource limits

Use `--resource-limits` to keep syq's automatic choices under a ceiling, for
example to leave bandwidth for other work. To fix a setting instead, use
[`--performance-tuning`](tuning.md). Both work with `syq cp` and `syq rsync`;
S3 copies use `syq cp`.

Supply comma-separated `KEY=VALUE` pairs:

| Key | Default | Meaning |
|---|---|---|
| `bandwidth` | `0` (unlimited) | Aggregate byte rate across the copy's workers; what is counted depends on the route |
| `workers` | Automatic | Ceiling of 1–65536 filesystem copy-worker slots |
| `s3-requests` | Automatic | Ceiling of 1–65536 simultaneous S3 data requests across objects, counting the requests that check whether an object [needs copying](tuning.md#s3-copies); excludes idle sockets and other metadata requests, apart from each object's own metadata requests in a copy between buckets; a copy between two services counts both services' requests |
| `s3-objects` | Automatic | Ceiling of 1–65536 S3 objects in progress, including preparation and finalization |
| `s3-parts-per-object` | Automatic | Ceiling of 1–1024 simultaneous parts or ranges per S3 object |

<a id="where-the-limit-applies"></a>

## Bandwidth

```sh
syq cp data --to server --into backup --resource-limits bandwidth=10M
```

Over SSH and TCP, this limits the bytes syq sends to 10 MiB/s across all
workers. It counts compressed bytes, so compressible files can copy faster. A
relay between two servers applies the rate to each leg separately. Local, S3
and descriptor copies count file data before compression.

Buffering allows short bursts, up to about an eighth of a second of the rate
for local and filesystem descriptor copies (though small files can still go out
in groups).
S3 uploads can burst by up to one part, and copies between buckets aren't
limited, since their data doesn't pass through this machine. A capped local
copy uses normal copying instead of filesystem cloning.

In `syq rsync`, `--bwlimit RATE` sets the same limit.

## Bandwidth units

Rates accept decimals and case-insensitive suffixes:

| Spelling | Unit |
|---|---|
| No suffix, `K`, `KiB` | 1,024 bytes per second |
| `M`, `MiB`; `G`, `GiB`; `T`, `TiB`; `P`, `PiB` | Successive powers of 1,024 bytes per second |
| `KB`, `MB`, `GB`, `TB`, `PB` | Successive powers of 1,000 bytes per second |
| `B` | Bytes per second |

For example, `1024` and `1M` both select 1 MiB/s. Rates are rounded to the
nearest KiB/s, and zero turns the limit off.

## Concurrency ceilings

```sh
syq cp data --to server --into backup --resource-limits workers=4,bandwidth=10M
```

Here syq adjusts the number of filesystem copy workers up to four, whereas
`--performance-tuning workers=4` fixes it at four. Workers don't include
directory scanning or control connections, and the ceiling doesn't cap total
threads, sockets, CPU, or memory.

Syq can reduce the automatic worker count to fit an endpoint's open-file
limit. Syq tells you when it reaches this limit unless you pass `--quiet`.
On Linux it also checks available memory and any visible cgroup v2 limits
on memory, processes and threads. A limit at either end of a copy can
reduce the worker count.

When memory is tight, syq can also keep less data in flight per worker.
Fixing the worker count or setting transfer sizes with
[`--performance-tuning`](tuning.md) disables this buffer adjustment.

On Linux, syq can pause a directory scan until workers finish a group
of files, then release the memory used to plan them. This applies to
automatic local and remote copies when syq recognizes local storage at
both ends. During a remote copy, syq checks available memory again and
can keep scanning while there is room. For a local copy to tmpfs,
smaller groups leave more room for the files themselves. Waiting for a
group to finish can slow a copy, especially on a slow link.

A Linux source with little free memory can release directory entries
as it scans and send smaller batches of names. A slow connection can
make the extra batches noticeable. Syq still needs space to sort each
directory and keep destination names for conflict checks. These names
and the filesystem's own records can use substantial memory on large
trees. Some options, including preserving hard links, require keeping
the full plan.

On Linux, syq can use more workers to copy whole files than to copy
parts of a file in parallel. This applies when copying within one ZFS
or OverlayFS filesystem, or from an NFS mount to ext2, ext3, ext4, XFS
or tmpfs. For example, even with limited memory, syq can read several
files from an NFS server at once, each with a small buffer. If a file
needs range copies, for example to resume a partial transfer, the lower
worker limit applies to the rest of the copy too. A worker count or
ceiling you set still applies.

On Linux with glibc, syq can also share allocation arenas between threads
and return large buffers to the system sooner. This can save memory even
with fixed worker counts or transfer sizes. Sharing arenas or allocating
buffers again can cost time. Each process keeps the settings it chose at
startup, including a long-running receiver.

On Linux, data waiting to be written to disk uses memory.
If a copy gets ahead of the disk, that data can use up the receiver's
memory allowance even when syq itself uses very little. On XFS, ext2,
ext3, ext4, Btrfs, NFS and OverlayFS, syq can ask Linux to write temporary
files sooner and wait for writes as available memory falls. This applies
to new files and replacements, even with fixed worker counts or transfer
sizes. It excludes sparse output and in-place writes.

When copying between NFS paths, syq can pace the client's writes on
NFS versions before v4.2. With v4.2 or later, or if syq cannot tell the
version, it lets Linux ask the server to copy a whole file directly.
If Linux instead copies through the client without telling syq, those
writes can still fill the client's memory.

Linux can use spare memory to cache files it has read. When estimating
how much room remains for writes, syq counts some of that cache as
available if Linux can discard it without writing it first. A high
memory reading alone can include this cache. Syq checks the detailed
cache counters less often when space is plentiful, so it can sometimes
wait for writes even when Linux could reclaim more cache.

On slow storage, waiting for writes can delay the end of a copy. It
does not guarantee that the data will survive a power failure.

Syq estimates available resources at startup and checks memory again
while writing when it can. Other jobs can use the same memory, and even
a single worker can run out.

Use `workers` for filesystem copies and the S3 keys for S3 copies. S3 ceilings
are nested: object and per-object part counts also share the request ceiling.
[Restricted receiver limits](remote-reference.md#limits-and-unsupported-options)
still apply.
