# Performance tuning

`--performance-tuning` overrides syq's automatic choices for troubleshooting
and controlled benchmarks; leave it unset for everyday copies. To keep the
automatic choices under a ceiling instead, use
[resource limits](resource-limits.md). These experimental keys can change or
disappear between releases without deprecation.

Use the filesystem controls below with `syq cp`, `syq mv` or `syq rsync`.
For other operations, see [S3 copies](#s3-copies), [Deletion](#deletion)
and [Listing](#listing).

## Transfer controls

Supply comma-separated `KEY=VALUE` pairs. Sizes accept `K`, `M` and `G`
in powers of 1024.

```sh
syq cp large-file --to server --as /scratch/benchmark-copy -v \
  --performance-tuning workers=1,copy-path=ranges,request-size=1M,pipeline-depth=8
```

| Key | Default | Accepted values |
|---|---|---|
| `workers` | Automatic | 1 through 65536 filesystem workers, fewer when there is less work |
| `comparison-block-size` | 4 MiB; 64 KiB for replaced files up to 64 MiB; automatic for larger files between machines (see [Scattered edits](#scattered-edits-in-existing-files)) | 64 KiB through 64 MiB, rounded down to a multiple of 64 KiB in copies to a restricted receiver or from a source that a prompt approved. Larger blocks can use more memory per worker |
| `request-size` | Automatic, normally up to 4 MiB. Up to 1 MiB for ordinary upload ranges, 2 MiB for streaming, and 512 KiB for streaming over UDP | 512 bytes through 64 MiB |
| `pipeline-depth` | Normally 4. Automatic for uploads, large comparisons and copies with limited memory | 1 through 64 outstanding range requests per endpoint per worker |
| `copy-path` | `auto` | `auto`, `ranges`, `streaming`, `auto-streaming`; see below |
| `batch-files` | Up to 2048 | 1 through 4096 files per worker batch |
| `batch-bytes` | Up to 16 MiB | 512 bytes through 64 MiB per worker batch |
| `split-min-size` | 32 MiB | 1 byte through 1 GiB. Sets the minimum size for splitting work on a file, with a floor of two comparison blocks. See [Batch size and splitting](#batch-size-and-splitting) for exceptions with automatic tuning |

<a id="streaming-and-request-windows"></a>

`copy-path=auto` allows direct clones of source files, small-file batches
and streaming for long remote ranges. To skip those clones and batches,
choose `ranges` for individual range requests or `streaming` to stream
every range. Both conflict with `batch-files` and `batch-bytes`. Use
`auto-streaming` to keep clones and batches and stream the remaining
ranges. The two streaming modes conflict with `pipeline-depth`.

<a id="average-rate-and-burst-patterns"></a>

A [bandwidth limit](resource-limits.md#bandwidth) can reduce `request-size`
for local copies and filesystem descriptor copies. It caps the setting at
one eighth of the per-second rate, with a minimum of 512 bytes. Copies between
machines compare existing files in blocks of at least 64 KiB. For a restricted
receiver, syq rounds the size down to a multiple of 64 KiB.

Syq adds workers while that makes a copy clearly faster. When it copies
small files from slow storage, such as a network mount, to a disk of
the same machine, it can reach 256 workers within a second or two.

On a network mount, changes to one directory happen one after another. On
Linux, a download from object storage therefore fills several directories at
a time, unless you use `--copy-if`. So does a copy within one machine when
it writes small files there, unless it writes them in place. On NFS and FUSE
mounts such as SSHFS, both put the temporary files of many new small files
for the same directory in hidden directories of their own there, and remove
those again. That is often much faster. If files arrive too slowly that way,
for example because the server has too much to do, syq does it less, or not
at all for a while. Thousands of files in a single directory still take much
longer than the same files in several, and more workers help little.

Unless you use `--copy-if`, a download writes at most 64 of the small files
that it has fetched to a network mount at a time. A higher `s3-objects` does
not raise that.

To limit workers while keeping automatic adjustments for
[low memory](resource-limits.md#when-resources-are-scarce) and slow
receivers, use `--resource-limits workers=N`. Manual transfer settings
can increase memory use on both machines.

## S3 copies

Use these keys for `syq cp` or `syq mv` with S3 endpoints.

| Key | Default | Accepted values / meaning |
|---|---|---|
| `s3-requests` | Automatic | 1–65536 simultaneous data requests across objects per service |
| `s3-objects` | Automatic | 1–65536 objects in progress, including preparation and finalization |
| `s3-parts-per-object` | Automatic | 1–1024 simultaneous parts or ranges per object |
| `s3-part-size` | Up to 16 MiB for uploads, and up to 8 MiB for most downloads and copies between services, less when that divides a small copy more evenly; 256 MiB for copies inside one service. Some providers and fast links use other sizes | 5 MiB–5 GiB per upload part or download range, up to 1 GiB [between services](object-storage.md#copy-between-services) |

This example allows four uploads at a time, with up to eight parts per
object and sixteen simultaneous requests across all four uploads.

```sh
syq cp data --to s3://backups --into archive \
  --performance-tuning s3-objects=4,s3-parts-per-object=8,s3-requests=16
```

The request count includes checks for whether an object needs copying. It also
limits how many of the sources you name, on the command line or in a mapping,
syq looks up at once. Listing a directory takes at most 32 requests at a time, or
64 if syq lists several ranges of its keys and you haven't set a limit.
Where syq lists the sources before it copies, a lower count lowers that too.
Other metadata requests count only for individual objects in copies between
buckets. When `syq mv` moves objects out of S3, its removal step also keeps to
the count, both to list the sources and to delete them.

Each request counts once, even when several share a connection. With HTTPS
services that offer HTTP/2, syq can spread small whole-object downloads and
nonempty buffered uploads (up to about 14 KB each) over several connections.
As more requests run at once, syq can use both more connections and more
streams on each one. A copy can negotiate HTTP/2 on its first listing.
When downloading small objects, syq can use those connections to
check the metadata of objects whose files already exist.

When you name more than 2,560 objects on the command line, syq can try
HTTP/2 while checking their metadata. This applies to direct downloads
that syq signs locally. Explicit directories and names in mappings don't
count. With ignore patterns or selection expressions, syq waits until
more than 2,560 named objects have entered the download plan.

Syq keeps the first checks on ordinary connections until the request
limit reaches the most checks it can run at once. This keeps the cost
of trying a new protocol out of the first speed measurements. When syq
adds a named object larger than 14,600 bytes to the download plan, it
starts new checks over HTTP/1.1 so connections are ready for larger reads.
Checks already scheduled and dry runs can keep sharing.

If a connection offering HTTP/2 for those checks or the reads that
follow fails to open, syq can use a spare stream or an ordinary HTTPS
connection. It stops making new offers to that endpoint for the rest
of the download. A silent endpoint can cost one connection timeout.

Small reads can reuse those connections even if a filter leaves only
a few files to download. When all the shared connections are busy,
checks and short lists of small reads can use the HTTP/1.1 connections
from earlier checks.

On a distant service, if the checks left the protocol undecided,
syq can also try HTTP/2 when it starts reading more than 2,560 small
objects. It first reuses up to 64 connections from the checks. The number
of simultaneous attempts grows with the work left, up to 64. This way of
starting the reads requires a complete plan with no object over 14,600
bytes, room for at least 512 objects and requests at once, automatic
request tuning, retries enabled and no bandwidth limit.

If the checks already negotiated HTTP/1.1, a long list of small reads
can wait up to one round trip (at most one second) for a connection
that syq has already started opening. This can save opening connections
that would only become ready after the last few reads.

On the same kind of distant download, even a few replacements can use
free streams on existing shared connections. This applies to range
requests starting at the first byte. If syq runs out of local ports,
it can also use a stream that becomes free while the request waits for
a port. An HTTP/1.1 service may still see extra connections. More reads
in flight can increase peak memory.

In a batch of [stream callbacks](stream-mappings.md), syq can also share
connections for small buffered uploads and the first read of each object
(up to 16 KiB), even if the object is larger. This works both directly and
through a storage helper. Syq can reuse connections opened for metadata
checks before opening more. Other callback ranges, retries of these
callback requests, large or empty uploads and uploads streamed from disk
use HTTP/1.1.

If syq finishes listing before it starts a download and all objects
are small, it can double the number of requests in flight to a distant
service. It does this when many objects remain and most share connections
and still arrive in about one round trip. If the extra requests do little
for throughput or the service asks for fewer, syq goes back to smaller
steps.

Idle connections don't count. An upload to a distant service can open
connections while it looks at what is there already: one for each file that
it may soon send at once, up to 256. 32 of them set up TLS right away. The
others do as well if the path is fast, or else once they're needed. A
download of one source from a distant service to a new directory can open up to
16 while it lists the source, or fewer if you allow fewer requests or objects.
It opens none in advance if you limit the bandwidth. These connections can open
before syq knows whether the service offers HTTP/2. For a batch of small
uploads, syq can use some of them for HTTP/2.

So uploading thousands of small files can open thousands of connections at once.
That takes CPU time and memory, and if the server can't accept them that fast,
some of them wait for a second. Files of up to about 14 KB on average start with
fewer connections where that is enough, such as over a slow link. With larger
files, up to 24 MiB each, syq goes by how many uploads keep a path of 10 Gbit/s
busy, given their size and how soon the service answers. It does so if most
files are new and the service takes about 8 ms or more to answer. If a round
trip takes more than 8 ms, the files have to be 256 KiB or more on average.
Files under 1 MiB start with no more than that. Larger ones start with 32
uploads, and go on with that many as soon as the first ones show that the path
is fast, which takes more than 1 Gbit/s. If a round trip takes 20 ms or more,
uploads can also be slow because the service takes only little at a time from a
new connection. Then their number doubles with each round trip while the path
has room. Both need Linux.

Right beside the service, where a round trip takes 2 ms or less, such uploads of
up to 2 MiB on average go on with at least 256 at once as soon as the path
proves much faster than 10 Gbit/s, from about 20 Gbit/s on. This needs Linux,
too. Otherwise, the number grows step by step from there.

Some services take long to answer an upload once they have the whole file. If
most uploads wait for that for 80 ms or more, or for eight round trips if that
is longer, syq goes on with others meanwhile, so that 96 can send at any time,
or 192 if the files are under 1 MiB on average. There can be up to four times as
many uploads in progress then, but at most 1,024 more, and fewer with less than
2 GiB of free memory. That needs Linux, files of up to 24 MiB each and of 128
KiB or more on average (256 KiB if a round trip takes more than 8 ms), and no
number or limit of your own for requests, objects or the bandwidth. If answers
then take twice as long as at first, there are fewer again. All of it ends if
the service refuses requests. Uploads to Tigris and through a storage helper
don't do this.

Right beside the service, uploads and downloads of files of up to about 14 KB on
average start with at least 64 requests for each of the computer's processor
threads, up to 512. That's so if the service uses HTTPS and its first answers
take 8 ms or more, and without a bandwidth limit. Uploads to Tigris, and Linux
computers with less than 512 MiB of free memory, keep their usual start.

Other downloads of files under 1 MiB on average start with at most 256 requests.
With new files of 200 KiB or more on average, and a round trip of 8 ms or less,
they start with as many as keep a path of 10 Gbit/s busy if that is fewer. On
Linux they go on with 256 if the path is faster than that.

Each connection needs a local port. Some S3 services leave it to syq to hold
that port for a minute after a connection over HTTPS is closed, so several large
uploads in a row can use up the ports. On Linux, syq tries to prevent that. At
the end of a copy with more than 300 open connections, it lets the service close
them first if, for one of the service's addresses:

- closed connections still hold more than 300 ports, and
- all connections from this computer take more than a quarter of the system's
  ports.

That takes about one round trip, and half a second at most. It usually frees the
ports of this copy, except for a few whose connections the service closes late.
A mapping with both files and stream callbacks can wait after each.

On Linux 6.3 or later, connections to S3 services also leave about a quarter of
the ports to other programs. If there are still no more ports that syq can take,
it says so and waits for one. If an upload is slow, try a lower limit, such as
`--resource-limits s3-requests=512`.

With two services, `--performance-tuning s3-requests=N` sets a count for
each service. Use `--resource-limits s3-requests=N` for a single ceiling
across both.

If you fix `s3-requests` but not `s3-objects`, syq has as many objects in
progress as these requests need, if each takes one. That can be up to 4,096, or
fewer if the limit on open files is low. More at once take more memory: an
upload keeps up to 256 MiB of its files there, and reads the others while it
sends them, which can take about 2 MiB each. A download can need more space for
unfinished files.

Fixed counts can leave slots idle. Automatic counts can drop when memory
or open files are scarce, when a service throttles requests (HTTP 429 or
503), or when uploads [get stuck](object-storage.md#retries). On Linux,
leave both `s3-objects` and `s3-requests` automatic if you want syq to
reduce simultaneous uploads when memory is low.

Larger parts take fewer requests. Smaller ones let one object use more
requests at once and reduce how much data a failed request has to resend.
Part size grows when needed to stay within S3's limit of 10,000 parts per
upload. See [Retries](object-storage.md#retries).

With objects in several parts, syq usually copies 32 at a time if each has
many parts, and up to 256 if most have only one or a few. On long copies
to or from a distant service, a few larger files among thousands of small
ones can still leave room for more requests. Within the 256 MiB budget
for data, syq allows 64 KiB for each object in progress and enough for
all the larger files' extra bytes, even if they come together. If just
one file needs a multipart upload, syq can count its full size against
available memory separately, leaving that budget for the other files.

When copying within one service, syq by itself can also try more than 256
requests for small objects. Objects over 64 KiB can total up to 16 MiB if each
takes a single copy request. If a later page exceeds either limit, syq goes back
to 256. Copies from a mapping keep their usual limits.

In both cases, syq adds requests gradually and cuts back if they do
little. For small uploads it can also use the time it took to open
connections to choose how many requests to start with.

The room to grow depends on the open-file limit and, on Linux,
the memory available at the start. With enough descriptors and mostly
small files, 3 GiB can allow 512 requests, 4 GiB can allow 1,024 and
6 GiB or more can allow 2,048. Before opening a new connection, syq may
wait up to one round trip for one that is already opening.
More connections may be open than are in use. Such a copy can take
several hundred megabytes of memory. Use
`--resource-limits s3-objects=32` to keep fewer files in progress, or
`--resource-limits s3-requests=100` to limit the requests in flight.

One object usually has at most 64 parts in progress. When only one to three
large objects are being copied, they share up to 256 requests instead, as long
as more requests keep making the copy faster. That can take a few hundred
megabytes more memory. On Linux, syq allows the extra requests only within
about an eighth of the available memory. Use
`--resource-limits s3-parts-per-object=N` for a lower limit.

On low-latency links, syq can split a single download between 64 and
256 MiB into four balanced ranges. Above 256 MiB it can start more reads
if the first few spend much of their time waiting for data. This can use
more memory and issue more GET requests. Use
`--resource-limits s3-parts-per-object=N` to cap simultaneous reads.

On high-latency links, automatic sizing can combine two 8 MiB parts in one
request for downloads of 4 GiB or more. A retry can then transfer up to
16 MiB, but a resumed download can still reuse either 8 MiB part independently.

<a id="s3-streams"></a>

Unless you set `s3-part-size`, S3 streams upload in parts of 16 MiB and
usually download 4 MiB per request, or up to 16 MiB with few requests. See [Descriptor copies](object-storage.md#descriptor-copies)
for the memory they use.

## Deletion

Removal and pruning adjust their concurrency automatically. To fix it, use
`--performance-tuning workers=N` with `syq rm` and `syq clean-partials`, or
`s3-requests=N` for S3 removal; in a copy, `s3-requests` also applies to S3
pruning. Filesystem pruning always tunes its own workers.

S3 removal looks up all the objects and prefixes you select before it removes
anything. `s3-requests=N` also sets how many of those requests run at a time,
and with `s3-requests=1` syq lists each prefix without splitting it.

## Listing

`syq find` and `syq ls` send up to 32 S3 listing requests at a time, or 64 where
they [list several ranges of keys](object-storage.md#listing-large-prefixes) at
once. Where they also need [the metadata or tags of each
object](object-storage.md#list-objects), they adjust the number of those
requests as they run, as copies do. To fix the number of requests of both kinds
together, use `--performance-tuning s3-requests=N` (1–256; larger values count
as 256). With `s3-requests=1`, `syq find` without a depth lists one request at a
time without splitting the prefix; see [Listing large
prefixes](object-storage.md#listing-large-prefixes). Filesystem listings have no
tuning keys.

## Remembered connection counts

Syq can use [tuning history](#inspect-tuning-history) from similar
filesystem copies to choose a starting worker count. It usually keeps
adjusting during the copy. History can make a copy on the same machine
start with more workers than usual. If that copy starts out far slower than
the earlier one, with less than about a quarter of its files and of its
bytes per second, syq drops the count and looks for a new one.

When syq divides a single file into two shares for an SSH update or four
for a new UDP upload, it leaves that copy out of future recommendations.
It keeps both workers active on SSH downloads and can adjust the count
on uploads.

`--resource-limits workers=N` caps the count, while
`--performance-tuning workers=N` fixes it and bypasses history. To turn
history off, set `SYQ_TUNING_HISTORY` to an empty value.

With automatic tuning, a small copy between two machines usually opens no
further connections. One worker copies the files over the
connection that planned the copy, and `--stats` reports no data connections.
What counts as small depends on how the data would travel otherwise:

| Route | Files | Data |
|---|---|---|
| TCP | 2,048, or 512 for a nearby server | 4 MiB |
| UDP | 128 | 16 KiB for an upload, 256 KiB for a download, or 88 KiB from a server 8 ms or more away that UDP reached before |
| SSH, because the [data port](server-tuning.md#make-tcp-reachable) didn't answer the last copy, or with `--no-tcp` | 2,048 | 16 MiB |
| Not known yet | 2,048 | 4 MiB |

Over UDP, an upload can also send its files along with its first request, which
saves several round trips when the server is far away. It does that with up to
2,048 files and 8 MiB in all if a round trip takes 8 ms or more and no file has
1 MiB or more. If that request, which lists the files, takes more than about 12
KiB, a round trip has to take 40 ms. `--stats` then reports one connection over
UDP. If the files are there already, the server leaves them as they are, and syq
stops sending as soon as it hears that. An upload that keeps existing files,
refuses to replace them or updates them in place doesn't send its files this
early, nor does one to a server where something else [was faster than
UDP](server-tuning.md#make-tcp-reachable) within the last day. If the files need
more than about ten seconds, syq sends only some of them like this, and the rest as
it would otherwise.

No single file may have more than 4 MiB, and fewer files may replace existing
ones. Files that went to the server along with an earlier request don't count.
The limits are lower for downloads with some options. An upload with a bandwidth
limit or `nice` counts as one over TCP, but sends at most about a second's worth
this way. Copies from a network filesystem keep their workers, since each file
can take a while there, and so do copies to one on Linux. Uploads of a single file
do without.

When a larger copy's data travels over SSH, several workers can share a login
during the copy. Those of a small update usually do, in either direction, and fewer
start when only a few files need copying. On a local network, automatic
tuning usually also uses one login for an update below 24 MiB. The
workers still compare and transfer files in parallel. If the server limits
channels per login, OpenSSH may report refused sessions and open separate
logins. This can make the copy slightly slower. Over a connection that
persistence keeps open, each worker logs in separately.

On high-latency connections, automatic tuning can also split the upload
of a new file among up to three workers. One of them uses the channel
that planned the copy. This also works when a few small files accompany
the large one. If syq finds a partial file during setup, it uses the
number of ranges available for comparison to decide how many more workers
to start. Syq leaves these shared uploads out of future recommendations.

Splitting a new upload can use more CPU and memory even when the link is
too slow to save time. If the planning channel drops during the upload,
[rerun the copy](copy-files.md#resume-an-interrupted-copy). The partial file
can take up the full size of the file on disk even when only a few blocks
have arrived.

When you resume one upload into an existing directory over a high-latency
connection, syq can give two workers separate parts of the file to compare
from the start. This helps when the first worker would otherwise read too
far ahead for the second to take a share.

Commands that follow each other within five seconds can share a login, and find
syq already running on the server. To reuse connections for longer, see
[Keep connections open](persistence.md).

## Remembered connections

Copies between two machines also remember what they found out about the way to
a server, so that the next ones needn't find it out again:

- that its [data port](server-tuning.md#make-tcp-reachable) didn't answer, for a
  day. Copies then wait less for it
- that the port did answer, for 30 days
- which of the server's addresses didn't answer although another one did, for 30 days
  or until it answers. A server behind a router often has one that only its private
  network knows. Copies then don't wait for it once another address answers
- which of the server's addresses UDP got through to, for a day. The next copy
  sends its data there at once, and doesn't wait a round trip to hear whether UDP
  still gets through. If it doesn't, that copy takes TCP or SSH instead, which
  can cost it a second or two, and the one after it waits again
- that the server heard nothing of files that an upload sent over UDP [along with
  its first request](#remembered-connection-counts), for a day. The next uploads
  then ask first
- that UDP didn't get through while TCP did, for a day or until it does. [Small
  copies](#remembered-connection-counts) then don't wait for UDP
- that TCP or SSH was faster than UDP, or the other way round on an
  [explicit path](remote-reference.md#data-path-connections), for a day
- that a round trip took less than 4 ms, for a day or until it takes longer. An
  upload of up to 16 files with up to 4 MiB in all then asks the server to open a
  data port only if it turns out to need workers
- that UDP got through from a server whose round trip takes 8 ms or more, for a
  day or until it doesn't. A
  [small download](#remembered-connection-counts) then gets less over the
  connection that planned the copy, unless the line holds less than 128 KiB at
  once or a download from that server ended just before
- how fast data went over UDP each way, for an hour. If a round trip still
  takes about as long, the next copy begins near that speed, which it would
  otherwise find out over a few round trips. If something else now uses the
  connection too, or it has become slower, the copy sends too much at first and
  loses a round trip or two

How long a round trip takes, whether UDP gets through from far away, and whether the
server heard of files sent along with a first request, counts for the server's name.
The rest counts for one server as you reach it from one
network, which syq tells by the address that the server sees you at. So a laptop
that goes to another network starts afresh there. Through a jump host, all your
networks look the same. Where your address changes often, each new one starts
afresh, except IPv6 addresses of the same `/64` network.

If a copy takes another route than you expect, run it with `-vv`. Lines that begin
with `from earlier copies` say what syq remembered of the server as the copy
began, how long ago that was, and in which file it is. Add `--dry-run` to see that
without copying anything. To forget only what one file says, delete it on the
machine that coordinates the copy, which is usually the source in a copy between
two servers.

The files hold no names or addresses, only digits that syq computes from them. `syq tuning-cache clear` deletes them along
with the history, and an empty `SYQ_TUNING_CACHE` turns both off. What the
machines on an explicit path remember of their links stays on those machines.

## Inspect tuning history

To see why syq chose its worker counts, inspect the history on the machine
that coordinated the copy. S3 copies leave no history, and a small copy between
two machines that opens no further connections often leaves none either.

```sh
syq tuning-cache list
syq tuning-cache show 42
syq tuning-cache show 42 --html > tuning-42.html
syq tuning-cache export 42 > tuning-42.ndjson
```

Replace `42` with the ID from `list`. The HTML file shows how worker counts
changed as the copy progressed. Omit the ID from `export` to save all
recorded transfers. The format can change between versions and is outside
the [automation results](automation.md) contract.

For direct TCP copies, the history includes queueing delay, ECN marks and
retransmissions where the operating system reports them. Retransmissions
cover only data sent by the machine recording the history. On a download,
they tell you nothing about retransmissions from the server. macOS reports
no ECN counts.

Very short copies can leave no record. An `incomplete` entry can mean the
copy is still running, was interrupted or couldn't save its final update.
If several copies finish together, some records may be missing or
incomplete. Once the history is full, its oldest entries go. What later copies
learn from them is kept apart, so the entries of many small copies don't push it out.

To delete the history and reset remembered counts and connections,
run `syq tuning-cache clear`.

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
ones need fewer requests. In copies between machines, syq adjusts the block
size as the copy runs for a replaced file over 64 MiB, and for a file that
starts from its version in a `--link-dest` directory. It stays between 64 KiB
and 4 MiB, or at most 256 KiB when copying from a server to this machine. To
compare with one fixed size instead, for example to see what block size costs
on your link:

```sh
syq cp --srcs-in source --to host --into destination \
  --performance-tuning comparison-block-size=64K,request-size=4M
```

Set `request-size` too, since it otherwise follows the comparison block size.
In `syq rsync`, `-B` / `--block-size` sets the comparison block size. Setting
`request-size`, `pipeline-depth` or `split-min-size` also fixes the block:
4 MiB unless you set another, or `request-size` if that is smaller, but between
machines never less than 64 KiB.

### Batch size and splitting

Tune small-file batches with `batch-files` and `batch-bytes`:

```sh
syq cp --srcs-in small-files --to server --into /scratch/benchmark-small \
  --performance-tuning workers=1,batch-files=256,batch-bytes=8M -v
```

Larger batches use more memory. Unfinished files in a whole-file batch
restart from the beginning. See
[Resume an interrupted copy](copy-files.md#resume-an-interrupted-copy) for
what a rerun can reuse.

Lowering `split-min-size` lets an idle worker take over a smaller part of a
file. Raising it leaves larger pieces for each worker. With automatic tuning,
syq can also divide work before transferring the data. When updating
an existing directory over SSH, two workers can each download half of a
48 MiB file even though neither could take 32 MiB from the other.
On a large SSH download, automatic tuning also lets an idle worker take
less than 32 MiB from a connection that has fallen behind.
