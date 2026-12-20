# Performance tuning

`--performance-tuning` overrides syq's automatic choices for troubleshooting
and controlled benchmarks; leave it unset for everyday copies. To keep the
automatic choices under a ceiling instead, use
[resource limits](resource-limits.md). These experimental keys can change or
disappear between releases without deprecation.

`syq cp` and `syq rsync` accept the keys below; for `syq rm` and
`syq clean-partials`, see [Deletion](#deletion).

## Transfer controls

Supply comma-separated `KEY=VALUE` pairs:

```sh
syq cp large-file --to server --as /scratch/benchmark-copy -v \
  --performance-tuning workers=1,copy-path=ranges,request-size=1M,pipeline-depth=8
```

| Key | Default | Accepted values |
|---|---|---|
| `workers` | Automatic | 1 through 65536 filesystem workers, fewer when there is less work |
| `comparison-block-size` | 4 MiB; 64 KiB for replaced files up to 64 MiB; automatic for larger files between machines (see [Scattered edits](#scattered-edits-in-existing-files)) | 64 KiB through 64 MiB; filesystem copies only. Comparison can use up to 64 MiB of memory per worker |
| `request-size` | Automatic, normally up to 4 MiB. Up to 1 MiB for ordinary upload ranges and 2 MiB for streaming | 512 bytes through 64 MiB |
| `pipeline-depth` | Normally 4. Automatic for uploads, large comparisons and copies with limited memory | 1 through 64 outstanding range requests per endpoint per worker |
| `copy-path` | `auto` | `auto`, `ranges`, `streaming`, `auto-streaming`; see below |
| `batch-files` | Up to 2048 | 1 through 4096 files per worker batch |
| `batch-bytes` | Up to 16 MiB | 512 bytes through 64 MiB per worker batch |
| `split-min-size` | 32 MiB | 1 byte through 1 GiB: the smallest part of a file an idle worker can take over from another |

<a id="streaming-and-request-windows"></a>

`copy-path=auto` uses local clones and small-file batches where possible.
It can stream long remote ranges. For ordinary uploads with block reuse,
syq waits for acknowledgments as it goes to limit how much data can queue
at the receiver. `ranges` copies every file in range requests without those
shortcuts. The experimental `streaming`
streams every range without shortcuts, and `auto-streaming` keeps the
shortcuts and streams all other ranges.

<a id="average-rate-and-burst-patterns"></a>

Under a `--resource-limits bandwidth=RATE` cap, local copies and filesystem
descriptor copies split file data into requests of at most 125 ms of the rate
(and at least 512 bytes), even when `request-size` is larger.

Sizes accept `K`, `M`, and `G`, using powers of 1024. Setting a request, block,
pipeline, split, or batch value also stops syq from adjusting it during the
copy, which keeps comparisons controlled.

## S3 copies

Use these keys for `syq cp` with S3 endpoints:

| Key | Default | Accepted values / meaning |
|---|---|---|
| `s3-requests` | Automatic | 1–65536 simultaneous data requests across objects, counting the requests that check whether an object needs copying; excludes idle sockets and other metadata requests, apart from each object's own metadata requests in a copy between buckets |
| `s3-objects` | Automatic | 1–65536 objects in progress, including preparation and finalization |
| `s3-parts-per-object` | Automatic | 1–1024 simultaneous parts or ranges per object |
| `s3-part-size` | 16 MiB for uploads and copies between services, 8 MiB for downloads, 256 MiB for copies inside one service; adjusted for some providers and fast links | 5 MiB–5 GiB per upload part or download range. Larger parts take fewer requests; smaller ones let one object use more requests at once and resend less after a failure |

The concurrency limits are nested. For example:

```sh
syq cp data --to s3://backups --into archive \
  --performance-tuning s3-objects=4,s3-parts-per-object=8,s3-requests=16
```

This allows four objects in progress and up to eight parts per object, with at
most sixteen simultaneous data requests across them. Each count you set is
fixed, and unused slots can stay idle; to let syq choose counts under these
ceilings, pass the same keys to `--resource-limits` instead. Part size grows
when needed to stay within S3's limit of 10,000 parts per upload. For retries,
see [`--s3-retries`](object-storage.md#retries).

Unless you fix it, syq adjusts S3 concurrency automatically within any
`--resource-limits` ceiling and what memory and the open-file limit allow,
backing off when the service throttles requests (HTTP 429 or 503). Checking
whether an object needs copying takes a request alongside transfers, so
`s3-requests` bounds checks and transfers together.

On Linux with less than 512 MiB available at startup, syq uses a smaller
buffer for files it hashes before uploading. It can upload fewer files at
once to avoid reading them twice. Fixing `s3-objects` or `s3-requests` with
`--performance-tuning` disables this adjustment.

<a id="s3-streams"></a>

For S3 streams, see [Descriptor copies](object-storage.md#descriptor-copies).

## Deletion

Removal and pruning adjust their concurrency automatically. To fix it, use
`--performance-tuning workers=N` with `syq rm` and `syq clean-partials`, or
`s3-requests=N` for S3 removal; in a copy, `s3-requests` also applies to S3
pruning. Filesystem pruning always tunes its own workers.

## Listing

`syq find` and `syq ls` send up to 32 S3 listing requests at a time. Use
`--performance-tuning s3-requests=N` to change that (1–256; larger values
count as 256); per-object HEAD requests are not affected. With `s3-requests=1`,
`syq find` without a depth lists one request at a time without splitting the
prefix; see [Listing large prefixes](object-storage.md#listing-large-prefixes).
Filesystem listings have no tuning keys.

## Remembered connection counts

Syq starts each filesystem copy from the number of workers that worked
for earlier copies of the same kind, then keeps
adjusting. `--performance-tuning workers=N`
bypasses the remembered count, and `--resource-limits workers=N` caps it. The
counts come from the tuning history below. To turn it off, so that each copy
starts from the default count, set `SYQ_TUNING_CACHE` to an empty value.

When file data goes over SSH, several workers can share a login. On an
automatic copy of several files to a new or empty directory, syq uses the
file count and total size found so far to decide how many workers
share the first login. It also considers setup time and any available
TCP buffer limits at both ends. With many small files and a short round
trip, syq can save time by sending more over the first login before
opening another. Separate logins can carry more data in parallel on a
longer copy. With more TCP buffer space, more workers can start on the
first login while their separate logins open. Fewer workers need this
head start on nearby links.
If the server limits sessions on a login, SSH may open a separate login
itself. When setup takes long enough to suggest that happened, the worker
keeps its connection for the rest of the copy. Sharing applies only within
the current copy.

## Inspect tuning history

To see why syq chose its worker counts, inspect the local tuning history:

```sh
syq tuning-cache list
syq tuning-cache show 42
syq tuning-cache show 42 --html > tuning-42.html
syq tuning-cache export 42 > tuning-42.ndjson
syq tuning-cache clear
```

The HTML file plots worker counts and progress with the evidence for each
decision, and `export` without an ID exports every recorded transfer. On
direct TCP copies, that evidence includes queueing delay, ECN marks, and
retransmissions, measured on the machine that runs the copy where its OS
reports them. The retransmissions are of data that machine sent, so they say
nothing about a server's sending in a download, and macOS reports no ECN
counts. These records can change between versions and are not part of the
[automation results](automation.md) contract. Clearing history also resets
remembered counts. When a server coordinates a copy, the history is on that
server; S3 copies record none.

Very short copies, such as empty or single-file copies, often leave no record.
Copies that run longer save progress periodically and appear as `incomplete`
until they finish (or if they are interrupted); a copy interrupted right away
leaves no record. When many copies finish at the same time, a copy may skip its
final save rather than wait on the history file, leaving no record or one still
marked `incomplete`.

The history holds opaque endpoint, filesystem, and network-address
identifiers, the UTC date, copy settings, progress numbers, and tuning
decisions, but no filenames, command lines, file contents, or Wi-Fi names, and
nothing is uploaded. Timing and sizes still reveal activity, so it isn't
anonymous. See [Environment](environment.md#other-variables) for the file's
location and size.

## Filesystem tuning examples

<a id="recording-a-comparison"></a>

Compare settings on disposable destinations, restoring the same starting
destination before each run. With overrides, `-v` reports the settings in
effect. See [Quick comparison](speed.md#quick-comparison) for a benchmark
script.

### Compare block reuse with full replacement

To measure what [block reuse](copy-files.md#choose-a-transfer-strategy) costs
and saves, run the same copy with `--transfer-strategy aligned-block` and with
`whole-file`, adding `--performance-tuning copy-path=ranges` to both so that
copy shortcuts don't hide the difference. Block reuse saves network traffic,
but the destination still writes a complete new file unless its filesystem
supports reflinks.

### Scattered edits in existing files

Smaller comparison blocks send less data around scattered edits, and larger
ones need fewer requests. For a replaced file over 64 MiB copied between
machines, syq adjusts the block size as the copy runs, between 64 KiB and
4 MiB, or at most 256 KiB when copying from a server to this machine. To
compare with one fixed size instead, for example to see what block size costs
on your link:

```sh
syq cp --srcs-in source --to host --into destination \
  --performance-tuning comparison-block-size=64K,request-size=4M
```

Set `request-size` too, since it otherwise follows the comparison block size.
In `syq rsync`, `-B` / `--block-size` sets the comparison block size. Setting
`request-size`, `pipeline-depth` or `split-min-size` also fixes the block:
4 MiB unless you set another, or `request-size` if that is smaller.

### Batch size and splitting

Tune small-file batches with `batch-files` and `batch-bytes`:

```sh
syq cp --srcs-in small-files --to server --into /scratch/benchmark-small \
  --performance-tuning workers=1,batch-files=256,batch-bytes=8M -v
```

Larger batches hold more data in memory. An interrupted whole-file batch
restarts its unfinished files from the beginning.

With automatic settings, syq can send new remote files from 1 MiB through
64 MiB in pieces. It checks for earlier partial files in groups, then starts
sending the next file while the receiver acknowledges the previous one.
If the connection drops, syq can [resume](copy-files.md#resume-an-interrupted-copy)
from matching data once the receiver has written at least 1 MiB. If the
source disappears after the last piece arrives, syq keeps those bytes in
a private partial file and reports the failure.

For ordinary uploads from this machine with automatic settings and block
reuse, syq aims to keep at most 128 MiB of file data waiting for the
receiver to acknowledge it. This includes changed blocks of existing
files. Reading hashes or matching blocks uses no share of that allowance.

Each sender gets 1 to 16 MiB, depending on how many are busy. The total
can exceed the target when more than 128 workers send at once, when a
block crosses a worker's share, or when new senders join before earlier
writes finish. Other buffers and the operating system also use memory.

Limiting this backlog helps if the receiver slows down. It can cost
throughput on fast links with high latency. Setting `--performance-tuning`
turns off this shared target. A `--resource-limits workers=N` ceiling
keeps it in effect.

Lower `split-min-size` values let idle workers share large files more finely.
Higher values mean fewer handoffs.
