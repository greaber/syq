# Stream-mapping protocol

Use this subprocess interface when your program supplies or consumes several
byte streams in one `syq cp` process;
[Python callback mappings](python-streams.md#callback-mappings) use it for you. For a single stream in a shell pipeline, use
[`--src-fd` or `--as-fd`](commands/cp.md#file-descriptors).

## Start a session

Create a connected Unix stream socket pair, pass one end to syq across exec,
and close that end in the parent after spawning:

```sh
syq cp --mapping entries.jsonl --stream-mapping-fd FD \
  --stream-concurrency 8 --results-fd RESULTS_FD \
  --to server --into archives
```

`FD` must be above 2 and differ from both the results descriptor and any
mapping input descriptor.
`--stream-concurrency` sets how many entries are active at once, from 1 to 256
(default 4 unless the client requests automatic tuning). Each entry can have
a producer, a consumer, or both. By default, each has its own descriptors.
Keep reading the control connection and results while they run.

To let syq read ahead and send completed uploads together, reply to the
handshake with `{"version":1,"pipeline":true}`. With this option the limit
counts entries with live callbacks.
Once a small producer commits and closes both descriptors, another entry can
start while its upload is still in flight. For filesystem entries syq can
queue up to 128 MiB of short payloads besides the range buffers. For object
storage the ceiling is 64 MiB besides the part buffers. The space in use
depends on the entries in flight. Entries using descriptors receive a
`transferred` message. Every entry has an individual result, including
those that [share a socket](#share-a-socket-for-small-entries).
With `--stream-concurrency 1`, syq finishes each entry before starting the next.

To let syq adjust how many entries run callbacks as the copy proceeds, omit
`--stream-concurrency` and include `max_callbacks` in the reply. For example,
`{"version":1,"pipeline":true,"max_callbacks":32}` lets syq start with up to
four entries and try more when other callbacks are waiting. Syq compares
completed work at different counts and adjusts up or down, keeping at least
the initial number of slots available. The maximum is
an entry count from 1 to 256. It also caps a larger explicit limit. Allow
room for both endpoints of a pair to run at once. For mappings with file
callbacks, a file worker limit also caps the automatic starting count
and any increase. With either automatic or explicit limits, before starting
a storage callback that may need a part buffer, syq reserves space for it.
This can be less than one part when the stream has a known length.
The Python SDK requests this behavior by default. A paced copy or one
following links retains the original entry limit.

With `"pipeline":false`, syq can batch work within the entry limit. The
Python SDK uses this when you set `stream_concurrency` explicitly. Omit
`pipeline` to keep the whole-entry limit and transfer entries individually.
In all three cases syq can wait for storage buffer space before sending
`start`.

The manifest uses the [mapping format](commands/map.md#mapping-format), with
a stream endpoint in place of either tagged path:

```json
{"src":{"stream":0},"dst":{"encoding":"utf-8","value":"first.tar"}}
{"src":{"stream":1,"size":1024},"dst":{"encoding":"utf-8","value":"second.bin"}}
```

`stream` is the entry's zero-based line number in the manifest, counting blank
lines, not a descriptor number. An optional source `size` promises the exact
byte count; a mismatch fails the entry before publication. `kind` can be
omitted or `file`. `expected_hash` checks the transferred bytes, and explicit
`metadata` applies to a named destination without `--copy-metadata`.

Syq rejects an invalid manifest before copying anything. Once copying starts,
entries that succeed stay in place when another fails.

## Control framing and version

Every frame contains:

1. The single byte `S`. Read exactly this byte with `recvmsg`, so that
   attached `SCM_RIGHTS` descriptors arrive with it; reading ahead across
   frames can lose a descriptor.
2. A four-byte unsigned big-endian JSON length, from 1 to 65,536.
3. That many bytes of UTF-8 JSON holding one object.

Reject truncated ancillary data and close every descriptor of a rejected
frame. Received descriptors belong to you: mark them close-on-exec promptly,
with `MSG_CMSG_CLOEXEC` on Linux. On macOS, don't start subprocesses between
receiving a descriptor and marking it close-on-exec.

Syq first sends `{"type":"hello","version":1}` without descriptors, and the
client replies `{"version":1}` the same way. Reject an unsupported version
before producing bytes. Syq changes the version for any incompatible change.
Older versions ignore the optional `pipeline`, `max_callbacks`, `short_batches`,
and `batch_receipt` fields they don't support.
If your client can handle fewer than four entries at once, also pass that
limit with `--stream-concurrency` when running an older syq.
Ignore unknown optional JSON fields, but reject unknown message types and
unexpected descriptors. A failed handshake can end without an `end` message, so
still check the process exit and results.

## Entry lifecycle

| Message from syq | Attached descriptors | Meaning |
|---|---|---|
| `{"type":"start","entry":N,"direction":"produce"}` | payload, completion | Write this entry's bytes |
| `{"type":"start","entry":N,"direction":"consume"}` | payload, completion | Read this entry's bytes |
| `{"type":"transferred","entry":N,"error":null}` | none | Byte transfer and requested validation succeeded |
| `{"type":"transferred","entry":N,"error":"..."}` | none | Transfer failed |
| `{"type":"end"}` | none | No further control messages |

Each direction of an entry gets at most one `start`. Skipped and dry-run
entries get none. Handle each descriptor independently. Their numbers are
unrelated to manifest indexes.

A producer writes its payload and closes that descriptor. Only after its work
has succeeded does it write the single byte `C` to the completion descriptor
and close it; EOF without `C` fails the entry. Don't write `C` just because a
buffered writer was closed. Syq publishes a named destination only after the
producer succeeds and the transfer is validated, and sends an upload's
`transferred` after publishing it.

A consumer reads through payload EOF and checks `transferred` before reporting
success: then it closes the payload, writes `C` to completion, and closes that.
A consumer that stops early must drain the rest of the payload so validation
can finish. It may acknowledge before `transferred` only if it publishes
nothing until the whole session succeeds. Syq can't undo a consumer's side
effects, so extract archives into a staging directory.

To fail an entry, close completion without writing `C`. To cancel the whole
session, send SIGTERM to syq so it can remove partly written files and abort
multipart uploads, and keep draining its output while it exits; if your
deadline passes, kill its process group. A lost control connection or payload
EOF never means success. Streams that can't be replayed aren't retried
automatically; regenerate the entry.

## Share a socket for small entries

Reply to `hello` with `{"version":1,"pipeline":true,"short_batches":true}`
to exchange small payloads over one socket. On macOS, also include
`"batch_receipt":true` or syq will use per-entry descriptors. You can include
`max_callbacks` as usual. The Python SDK requests socket sharing automatically
for multiple callback entries unless you set `stream_concurrency`.

Syq can then send one `{"type":"batch"}` control message. The first descriptor
is a connected Unix stream socket. If you offered `batch_receipt`, syq can
also attach the write end of a pipe as the second descriptor. Immediately
write the single byte `R` to that pipe and close it. Syq can send requests
right away but waits for this receipt before closing its copy of your socket
and reading replies. A single descriptor needs no receipt.

Read and write the socket concurrently and keep servicing the control
connection. Any entry can still start with
`start`, including all entries when using an older syq. If callbacks
repeatedly need descriptors, syq starts most of them with descriptors
directly and periodically tries the shared socket again. Clients that
omit `short_batches` never receive `batch`.

Each frame on the shared socket has an unsigned 64-bit entry number followed
by an unsigned 32-bit value, both big-endian. A length from 0 to 16,384
includes exactly that many payload bytes after the header. Other values
carry no payload. Frames can arrive together or split across reads.

| Request from syq | Successful reply for the same entry |
|---|---|
| `0xffffffff` asks the client to produce bytes | Length and bytes, sent only after the producer succeeds |
| Length and bytes deliver a complete, validated payload | Zero after the consumer succeeds |

Reply once per request, in any order. A zero-length producer reply commits
an empty file. To decline an entry, reply with `0xfffffffe`. To switch that
entry to descriptors, reply with `0xffffffff` and wait for `start` or a
`transferred` error on the control connection. The pipe starts at byte zero.
Send any buffered prefix again for a producer, or skip any bytes already
read for a consumer. Continue the same callback.

For entries completed on the shared socket, the reply replaces the completion
descriptor and there is no `transferred` message. Syq closes the socket
before sending `end`. Check the individual `stream_result` for publication
or validation errors. Reject unexpected
entry numbers, invalid lengths and incomplete frames. An interrupt can stop
syq partway through a frame. When `end` includes `"interrupted":true` and
syq exits with status 23, discard that incomplete frame and report the
failed entries from the results. An interrupt can also close the receipt
pipe before you write to it. In either case, stop any queued callbacks,
including those using per-entry descriptors. Socket closure alone cannot
confirm success.

## Results and applicable options

Each stream entry gets one [`stream_result`](automation.md#stream_result) in
schema version 5. The session succeeded only when the terminal result and exit
status agree and every expected entry has a result. A failure in your own
processing must fail the caller even after the terminal record.

Placement, preview, existence policies, compression, reporting, transfer
tuning, and resource limits apply. Stream entries can't use a remote
coordinator, `--detach`, a [receiving machine](receive.md) (`@NAME`),
`--in-place`, pruning, tree filters, source metadata policies, content
comparison, or size filters; use an expected hash instead of comparison. These
limits also apply to pathname entries in the same mapping, so run separate
commands when they need different options.
