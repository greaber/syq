# Resource limits

Use `--resource-limits` with `syq cp`, `syq mv` or `syq rsync` to limit
bandwidth or the number of transfers in progress. Syq adjusts concurrency
up to the ceilings you set for this command. To fix a count instead, use
[`--performance-tuning`](tuning.md). You can't set the same count with both
options.

Supply limits as comma-separated `KEY=VALUE` pairs.

| Key | Default | Meaning |
|---|---|---|
| `bandwidth` | `0` (unlimited) | Total byte rate across the copy's workers |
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

The open-file limit at either endpoint can reduce the automatic worker
count. Syq reports when this happens unless you pass `--quiet`.
On Linux, available memory and visible cgroup v2 limits on memory, processes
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
