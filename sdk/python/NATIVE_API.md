<!-- ANCHOR: operations-title -->
<a id="python-native-api"></a>

<a id="positioning"></a>

<a id="scope"></a>

<a id="product-readiness"></a>

<!-- ANCHOR_END: operations-title -->

# API reference

<!-- ANCHOR: operations -->

The module functions `syq.cp`, `syq.mv`, `syq.rm`, `syq.map`, `syq.find`, `syq.ls`,
`syq.open_reader`, and `syq.open_writer` use a default `Client`; create your
own client to share settings across calls. `AsyncClient` takes the same
arguments and returns the same types. Await its operations, except `map`,
`find`, `ls`, `open_reader`, and `open_writer`, which return async context
managers.

<a id="synchrony-asyncio-and-resource-ownership"></a>

## Client and executable selection

`Client(*, executable=None, cache_dir=None, process_cwd=None, env=None, timeout=None)`
and `AsyncClient(...)` accept:

| Argument | Meaning |
|---|---|
| `executable` | Path of another syq, or a name to find on `PATH`; default: the bundled syq |
| `cache_dir` | Download a verified syq into this cache directory instead of using the bundled one |
| `process_cwd` | Working directory of the syq process; default: inherited |
| `env` | Environment of the syq process; default: inherited |
| `timeout` | Timeout for each operation, in seconds; default: none |

`client.version()` and `syq.version(executable=None)` return the executable's
version. See
[Compatibility](https://greaber.github.io/syq/python-operations.html#compatibility)
for how the executable is chosen.

<a id="the-native-vocabulary-is-the-python-vocabulary"></a>

## Arguments and validation

Arguments use the CLI option names, with underscores for hyphens and a trailing
underscore on Python keywords (`from_`, `as_`). Paths can be `str`, `bytes`, or
`os.PathLike`, and a selector takes one path or an iterable of paths:
`src=["a", "b"]` is the CLI's `--srcs a b`.

| Shared by `cp`, `mv`, `rm`, and `map` | Meaning |
|---|---|
| `*sources`, `src` | Select named objects |
| `srcs_in` | Select a directory's contents |
| `src_non_dir`, `src_dir` | Select objects that must be non-directories or directories |
| `cwd` | Directory that relative source paths start from, on the source machine |
| `root` | Like `cwd`, but refuse any path that escapes it; selectors must be relative; cannot combine with `cwd` |
| `follow`, `follow_src` | Follow source symlinks. For `cp` and `mv`, `follow` also follows destination symlinks |
| `auth_from` | `"auto"`, `"ssh"`, `"@NAME"`, or an SSH provider endpoint, as for `--auth-from`. For S3 `cp` and `rm`, `"@NAME"` asks that machine to authorize the operation |
| `timeout` | Seconds, or `None` for no timeout; omitted: the client's timeout |

Flags default to `False` and other optional arguments to `None`, except `check`,
which defaults to `True`, and `timeout`, which defaults to the client's
timeout. The SDK raises `SyqInvocationError` for invalid combinations it
detects. The syq executable checks which options work on the selected route.

<a id="a-normal-copy"></a>

<a id="copy-and-prune"></a>

<a id="dry-runs"></a>

## cp

`cp(*sources, **options)` → [CpResult](https://greaber.github.io/syq/python-results.html#cpresult)
copies files. Choose one placement argument unless every destination is a
callback. Besides the shared arguments, it accepts the following;
[Copy files](https://greaber.github.io/syq/copy-files.html),
[Remote copy details](https://greaber.github.io/syq/remote-reference.html), and
[Object storage](https://greaber.github.io/syq/object-storage.html) describe
what they do.

To [download one URL](https://greaber.github.io/syq/copy-files.html#download-a-url)
to a local file, use `client.cp(url, as_="report.csv")` or
`await client.cp(url, into="downloads")`. You can also pass the URL as
`from_` without a source path. Use `resource_limits="bandwidth=10M"` to share
a limit of 10 MiB/s across the download's connections. The run event lists
only the local destination.

| Options | Values / purpose |
|---|---|
| `from_`, `to` | SSH endpoint or `s3://BUCKET`; omitted means local. With one of each, [the server runs the copy](https://greaber.github.io/syq/object-storage.html#copy-between-a-server-and-a-bucket) and this machine signs its storage requests |
| `into`, `into_new`, `into_existing` | Destination directory |
| `as_`, `as_new`, `as_existing` | Exact destination path |
| `mapping` | `Mapping`, `MapStream`, manifest path, or iterable of `MappingEntry`, instead of selectors; conflicts with `as_*`, `prune`, and `prune_before`. Async clients also accept `AsyncMapping` and async iterables |
| `stream_concurrency` | By default (`None`), tune callback concurrency and overlap network work. Set `1` through `256` to limit whole active entries |
| `follow_dst` | Follow destination symlinks |
| `prune`, `dry_run` | Mirror or preview the copy |
| `compare` | `"metadata"` (size and modification time, the default), `"size"`, `"hash"` (BLAKE3), `"blake3"`, `"sha256"`, `"md5"`, or `"xxh3-128"` |
| `prune_before` | Like `prune`, but remove extras before copying, to free space; a later failure does not restore them |
| `max_delete` | Refuse all deletions if more than this many are planned; requires `prune` or `prune_before` |
| `hash_or_copy` | Compare where blocks can be reused and copy other files whole. Conflicts with `compare` |
| `integrity_checking` | Payload check such as `"transfer=sha256"` (default `"transfer=off"`) |
| `if_exists` | `"error-if-different"`, `"error"`, `"keep"`, `"update"` (default), or `"update-if-older"` |
| `where`, `copy_if` | [Expressions](https://greaber.github.io/syq/expressions.html): `where` selects non-directory sources; `copy_if` decides which entries may be created or updated |
| `ignore` | Pattern, `IgnoreFrom(path)`, or an ordered iterable of both |
| `ignore_from` | Rule file path or paths; applied after `ignore` |
| `copy_metadata` | String or iterable of [`--copy-metadata`](https://greaber.github.io/syq/commands/cp.html#metadata-and-symlinks) values (`times` is an alias for `mtime`); applies to unchanged files too |
| `widen_dirs` | `"none"` (default), `"rsync"`, or `"all"`: which of your directories may briefly get the owner permission the copy needs, as `--widen-dirs` describes |
| `open_noatime` | Read without updating access times where possible; warns otherwise |
| `sparse` | Write zero ranges as sparse holes on filesystem destinations |
| `link_dest` | One [earlier snapshot](https://greaber.github.io/syq/copy-files.html#make-a-snapshot-from-an-earlier-copy) directory on the destination machine or an iterable of up to 20, tried in order. Hard-link matching files. Conflicts with `in_place` |
| `dedupe` | On a Linux destination, let the filesystem share identical ranges with a snapshot file when syq cannot hard-link it. Supply the snapshot with `link_dest` or `--link-dest` in `SYQ_CP_OPTIONS` |
| `in_place` | `"new"`: write new files at their final names instead of under a temporary name, except a new file that must not replace anything (`as_new`, or under `if_exists="error"` or `"error-if-different"`). `"update"`: also update existing files in place, as `--in-place=update` describes |
| `no_compress` | Disable compression |
| `transfer_strategy` | `"whole-file"`, `"aligned-block"`, or `"locality"` (default); filesystem copies only; see [transfer strategies](https://greaber.github.io/syq/copy-files.html#choose-a-transfer-strategy) |
| `performance_tuning` | Overrides such as `"workers=4"` or `"s3-objects=4,s3-parts-per-object=8"`; default: automatic |
| `resource_limits` | Ceilings such as `"bandwidth=10M,workers=4"`, below which tuning stays automatic; a concurrency key cannot also appear in `performance_tuning`. `"nice=100"` [gives way to other traffic](https://greaber.github.io/syq/resource-limits.html#give-way-to-other-traffic) |
| `s3_endpoint`, `s3_region`, `s3_profile` | S3 endpoint URL, signing region, and AWS profile |
| `s3_header` | Iterable of `"NAME: VALUE"` headers added before signing to every S3 request |
| `s3_version_id` | Read a [specific version](https://greaber.github.io/syq/object-storage.html#versions-and-deletion) of one exact S3 source key. Pass the nonempty version ID as a string |
| `s3_write_header` | Like `s3_header`, but only on requests that create or replace objects |
| `s3_directory_markers` | `"all"` (default), `"empty"`, or `"none"`: which directories get 0-byte `dir/` markers on an S3 destination |
| `s3_retries` | Retries per S3 request after a temporary failure or throttling, 0 to 100; default 10 |
| `data_via`, `link` | A host or ordered sequence of SSH helpers and per-link settings, as in [Choose where the data travels](https://greaber.github.io/syq/copy-files.html#choose-where-the-data-travels). For example, `data_via=["west", "east"], link="west->east,transport=tcp"`. Use `"."` for this machine between two remote endpoints. |
| `coordinate_at`, `rsh`, `peer_auth` | As `--coordinate-at`, `--rsh`, and `--peer-auth` |
| `pscope` | A [persistence scope](https://greaber.github.io/syq/persistence-reference.html#isolated-script-scopes) for connections and saved authorization choices |
| `syq_path`, `no_bootstrap` | Use this remote syq, or the one on the remote `PATH`, instead of installing one |
| `no_udp` | Skip UDP data connections and use TCP or SSH. Requires a syq executable that supports `--no-udp` |
| `no_tcp_encryption`, `no_tcp`, `tcp_ports`, `tcp_congestion` | As the CLI options of the same names |
| `receiver_max_entries`, `receiver_max_bytes` | Limits for a restricted copy: an entry count, and a size string or byte count |
| `on_event`, `results`, `check` | See [events and failures](https://greaber.github.io/syq/python-results.html) |

To copy between two SSH servers, `cp` uses
[restricted copying](https://greaber.github.io/syq/remote-to-remote.html) on
the destination (the first copy sets it up, as in the CLI), approved account
access to both servers, or your direct logins with `data_via="."` or
`coordinate_at="local"`. For `--detach` and
human-readable output options, use `run`.

For example, `syq.cp(srcs_in="project", into="today", link_dest=["yesterday", "monday"])`
looks for matching files in `yesterday` first. With `to="backup"`, syq looks
up both earlier snapshots and writes `today` on the SSH server `backup`.
A restricted receiver cannot
use earlier snapshots. Treat hard-linked snapshots as read-only. Editing a
shared file through either name changes both.

`IgnoreFrom(path)` names a rule file, so you can interleave files and patterns:
`ignore=[syq.IgnoreFrom("rules"), "!keep.tmp"]`. The last matching rule wins.
<!-- ANCHOR_END: operations -->

<!-- ANCHOR: streams -->
## Byte streams

Use a byte stream to read one source or write one destination without
saving an intermediate copy yourself. Streams follow the CLI's
[descriptor-copy rules](https://greaber.github.io/syq/commands/cp.html#file-descriptors)
for permissions, metadata, and which endpoints work. They are sequential and
not seekable, and start over if interrupted.

`client.open_writer(*, as_=None, as_new=None, as_existing=None, to=None,
follow_dst=False, ...)` returns a `StreamWriter`. Give exactly one of `as_`,
`as_new`, or `as_existing`.

`client.open_reader(src, *, from_=None, cwd=None, root=None, follow_src=False, ...)`
returns a `StreamReader`. `cwd` and `root` work as in `cp`; give at most one.

Both also accept these `cp` arguments: `rsh`, `syq_path`, `pscope`,
`no_bootstrap`, `no_compress`, `no_tcp`, `no_udp`, `no_tcp_encryption`, `tcp_ports`,
`tcp_congestion`, `auth_from`, `s3_endpoint`, `s3_region`, `s3_profile`,
`s3_header`, `s3_retries`, `performance_tuning`, `resource_limits`,
`integrity_checking`, `if_exists`, `dry_run`, `stats`, `verbose`, `quiet`,
`progress`, `no_progress`, and `timeout`. `open_reader` also accepts
`s3_version_id` to read one version of an S3 object. `open_writer` also
accepts `s3_write_header`. Only some tuning settings apply; see
[descriptor copy limits](https://greaber.github.io/syq/commands/cp.html#transport-and-limits).
A stream always raises on a transfer failure; it has no `check` argument.

| Object | Operations |
|---|---|
| `StreamWriter` | `write(bytes)` writes the whole buffer and returns its length; `flush()` does nothing; `close()` ends the input without publishing; `commit()` publishes and waits for success; `abort()` cancels |
| `StreamReader` | `read(size=-1)` and `readinto(buffer)`, where `read()` with no size reads everything left into memory and returns once the transfer succeeds; `close()` reads the rest and waits for success; `abort()` cancels |

### Writer completion

Use a `with` block: the writer publishes when the block exits without an
exception. An exception inside either block cancels the transfer and propagates
unchanged; a cancelled writer leaves its destination as it was. Calling
`close()` in the block does not stop publication; only `abort()` does. If you
wrap the writer in `io.BufferedWriter` or `io.TextIOWrapper`, close the wrapper
before the writer commits, so its buffered data is written.

Without a `with` block, finish with `commit()` or `abort()`; after `close()`
alone, the transfer stays pending, and an uncommitted writer is aborted only
when it is garbage-collected, which can block. `commit()` publishes at once, so
a later error in your program cannot undo it. If a timeout or lost connection
interrupts it, `commit()` raises without knowing whether the file was published.

### Skips and previews

`open_writer` returns before the destination is ready, so setup errors can
appear at `write()` or `commit()`. With `if_exists="keep"` or `dry_run=True`,
it waits for syq's decision instead; check `output.skipped` before producing
data:

```python
with client.open_writer(to="server", as_="archive.tar", if_exists="keep") as output:
    if not output.skipped:
        produce_archive(output)
```

A skipped writer rejects `write()`, and its block exits without publishing. A
skipped reader returns no data, and its `skipped` is set once it completes.

With `dry_run=True`, entering and leaving the block checks placement without
transferring data: writers reject `write()`, readers return nothing, and the
result has the planned totals.

### Results and failures

After completion, `stream.result` holds a `CpResult`, or `None` if syq never
reported one, as after a forced kill.

`read(size)` can return data before a later transfer error, so treat the data
as complete only when the reader's block exits without an exception.

`timeout` covers the stream's whole life, including time blocked in reads and
writes, and raises `subprocess.TimeoutExpired` unless the transfer already
succeeded. A failed transfer raises `SyqProcessError`, whose result holds the
exit status and the last 8 KiB of diagnostics. The stream's `stderr` holds the
same bytes, also after success; for example, pass `stats=True` and read
`output.stderr.decode()` after the writer's block.

### Async streams

Async streams use `async with` and await reads, writes, and closing:

```python
client = syq.AsyncClient()
async with client.open_writer(to="server", as_="generated.bin") as output:
    await output.write(b"generated bytes")
async with client.open_reader("generated.bin", from_="server") as source:
    while chunk := await source.read(65536):
        await consume(chunk)
```

An async stream starts when its block is entered, and cancellation stops the
transfer. Their `read` or `write`, `close`, `abort`, and (on writers) `commit`
methods are coroutines.
<!-- ANCHOR_END: streams -->

<!-- ANCHOR: removal -->
## mv

`mv(*sources, **options)` →
[MvResult](https://greaber.github.io/syq/python-results.html#mvresult) moves
files and directories locally, over SSH, or between local, SSH and S3
endpoints. Use `syq.mv`, `client.mv`, or `await async_client.mv`.
Choose one placement as for `cp`, such as `into="archive"` or `as_="new.csv"`.
To preview the rename, copy and removal work, pass `dry_run=True`.
If syq cannot inspect an S3 destination, even a preview can report a
failed `OperationResult`. No source is removed.

```python
def observe(event):
    if isinstance(event, syq.SourceKept):
        print("Still at source", event.path.display)

result = syq.mv("reports", into="archive", on_event=observe, check=False)
if result.status != syq.OperationStatus.SUCCESS:
    print(result.status, result.copy_status, result.removal_status)
```

The [native move rules](https://greaber.github.io/syq/commands/mv.html) apply.
Syq can rename and copy different sources in one call. It removes copied
sources only after the entire copy and any pending renames succeed.
If removal fails, check individual `RemovalResult` events. A remaining file
can have newer contents than its copy. Fix the cause and
[move what is left](https://greaber.github.io/syq/commands/mv.html#moving-what-is-left).

Use the `cp` options above with these differences.

- Select whole sources. Moves have no mappings, streams, URL downloads,
  filters (`ignore`, `ignore_from`, `where`, `copy_if`, `only_existing`),
  pruning (`prune`, `prune_before`, `max_delete`), `link_dest`, or `dedupe`.
- `if_exists` defaults to `"update"`. You can also use `"error"` or
  `"error-if-different"`. For `compare`, select a digest. Moves refuse
  `"metadata"` and `"size"` because either can miss content changes.
- Use `src_dir`, `src_non_dir`, or `srcs_in` to move from S3. Give only
  the bucket in `from_`, such as `"s3://bucket"` or `"backup://bucket"`
  for a configured storage prefix. Put any key prefix in `cwd`. You cannot select an
  S3 version, use `auth_from` for an S3 source, or set
  `s3_directory_markers="none"`.
- Moves have no `data_via` or `link`. Use `rsh` only with local sources.
  Destination coordination between SSH servers needs brokered authentication.

Keep the binary `results` stream outside the source and destination trees.
When either endpoint is local and `fileno()` exposes a regular file, the SDK
passes a duplicate descriptor to the local executable to check for overlap
before moving anything. A custom executable also receives access to that
file. Syq keeps the descriptor out of copy and removal helpers. Use a file
with no other hard links for this check, since another name could be inside
the move. If syq refuses an overlap before opening the stream, see
`SyqProtocolError.stderr` for the reason.

The SDK skips the descriptor check when both endpoints are remote or the
stream hides its underlying file. Asking a spooled stream for its descriptor
can move it to disk. If you use POSIX record locks with a third-party event
loop that closes a duplicate descriptor during process launch, such as
uvloop 0.23, lock a separate file to avoid losing the lock.

Use an executable that supports move results (schema version 6) and
the SDK file check when applicable.

<a id="removal"></a>

## rm

`rm(*sources, **options)` →
[RmResult](https://greaber.github.io/syq/python-results.html#rmresult) removes
the selected entries locally, on an SSH server (`on="server"`), or in S3
(`on="s3://bucket"`); see
[Remove files](https://greaber.github.io/syq/remove.html). Besides the shared
arguments, it accepts `on`, `dry_run`, `performance_tuning`, `syq_path`,
`no_bootstrap`, `pscope`, `on_event`, `results`, and `check`, as on `cp`.
`performance_tuning="workers=N"` sets how many filesystem deletions run at once,
and `"s3-requests=N"` does the same for S3.

Selectors follow the
[`syq rm` rules](https://greaber.github.io/syq/commands/rm.html#selection-rules):
positional sources and `src` refuse directories, `src_dir` removes a directory,
and `srcs_in` empties it.

For S3, `s3_endpoint`, `s3_region`, `s3_profile`, `s3_header`, `s3_retries`,
and `auth_from="@NAME"` work as on `cp`. In a versioned bucket,
`s3_all_versions=True` permanently removes all versions and delete markers of
the selected keys, and `s3_version_id="ID"` removes one version of one exact
key; use at most one of them.
<!-- ANCHOR_END: removal -->

<!-- ANCHOR: listing -->
<a id="listing"></a>

## find and ls

`find(*paths, **options) → FindStream` lists files and directories locally, on an
SSH server (`on="server"`), or in an S3 bucket (`on="s3://bucket"`);
`ls(*paths, **options) → FindStream` defaults `depth` to `1`. See
[`syq find`](https://greaber.github.io/syq/commands/find.html) and
[`syq ls`](https://greaber.github.io/syq/commands/ls.html) for listing rules.

They accept `on`, `cwd`, `root`, `follow`, `follow_src`, `depth`, `sort`, `limit`, `ignore`,
`ignore_from`, `where`, `include`, `performance_tuning`, `rsh`, `syq_path`,
`no_bootstrap`, `auth_from`, `pscope`, `s3_endpoint`, `s3_region`, `s3_profile`,
`s3_header`, `s3_retries`, and `timeout`. On S3, `cwd` and `root` name a key
prefix; `follow` and `follow_src` apply only to filesystems.

Use a `FindStream` in a `with` block and an `AsyncFindStream` in `async with`.
Iterating to the end checks that the listing succeeded and raises
`SyqProtocolError` if the listing failed or was incomplete; leaving the block
early stops the listing. Streams cannot be reused after closing or exhaustion.

Each item is a frozen `FindEntry` dataclass:

```python
path: str
kind: str | None = None
size: int | None = None
mtime: int | None = None
s3_last_modified: int | None = None
etag: str | None = None
mode: int | None = None
uid: int | None = None
gid: int | None = None
ctime: int | None = None
link_target: str | None = None
```

By default, `include` is `None`: filesystem listings populate `kind`, `size`
(omitted for directories), and `mtime`, and S3 listings populate `kind`, `size`,
`s3_last_modified`, and `etag` from the listing alone. Pass `include` with
field names (such as `["kind", "mode", "link_target"]`) to select specific
fields after `path`. On S3, requesting `kind`, `mtime`, `mode`, `uid`, or `gid`
via `include`, or a `where` condition on fields the listing lacks, sends a
per-object `HEAD` request; see
[List objects](https://greaber.github.io/syq/object-storage.html#list-objects).

Paths must be valid UTF-8 strings, as must symlink targets when `link_target` is
included; to handle non-UTF-8 byte names call `run(["find", "--null", ...])`,
and for human-readable long output call `run(["find", "--long", ...])`.
<!-- ANCHOR_END: listing -->

<!-- ANCHOR: mappings -->
<a id="complete-input-guarantee"></a>

<a id="mapping-transformation-and-copy"></a>

## map

`map(*sources, **options) → MapStream` lists source entries without copying,
locally or from `from_="server"` or `from_="s3://bucket"`. Besides the shared
arguments, it accepts `as_` to rename one selected object, and `include`, an
iterable of the extra fields to add to each entry: `kind`, `size`, `mtime`, or
`s3_last_modified`. `where`, `srcs_in`, and these fields work as for
[`syq map`](https://greaber.github.io/syq/commands/map.html#mapping-format).

The connection options are `auth_from`, `rsh`, `syq_path`, `no_bootstrap`,
`pscope`, `s3_endpoint`, `s3_region`, `s3_profile`, and `s3_header`. The
mapping keeps the ones you pass and uses them when you copy it, so here the
copy reaches the same service as the listing:

```python
with client.map(from_="s3://photos", srcs_in="originals",
                s3_endpoint="https://objects.example.com",
                s3_region="us-east-1") as mapping:
    client.cp(mapping=mapping, into="restored")
```

`s3_retries` applies only to the listing; pass it to `cp` too if the copy needs
it.

Use a `MapStream` in a `with` block and an `AsyncMapStream` in `async with`,
and consume it inside the block; it cannot be reused afterwards. Reading it to
the end checks that the listing succeeded, and leaving the block early stops
the listing.

### Mapping and AsyncMapping

A `Mapping` holds entries together with their source machine, base
directory, and the connection options you passed, so `cp(mapping=...)` reads
the same sources on any client, even one with another `process_cwd`.

`Mapping(entries, *, from_=None, cwd=None, root=None, follow_src=False,
**connection_options)` takes an iterable of `MappingEntry`, and
`AsyncMapping(...)` an async iterable, with the connection options listed for
`map`. Give at most one of `cwd` and `root`. A local base is resolved when you
create the mapping, against the Python process's directory rather than
`process_cwd`; a remote base is left for the source machine to interpret.

| Member | Type | Meaning |
|---|---|---|
| `from_` | `str` or `None` | Source endpoint; `None` means local |
| `cwd` | `pathlib.Path` or `str` | Absolute local base, or the remote base as given |
| `root` | `pathlib.Path`, `str`, or `None` | Confining base, when created with `root` |
| `follow_src` | `bool` | Whether the copy follows source symlinks |
| `transform(function)` | `Mapping` or `AsyncMapping` | A new mapping with the same sources that applies `function` to each entry as it is read |

`function` receives each `MappingEntry` and returns a replacement, or `None`
to drop it; transforms can be chained, and an async mapping's function can be
async. Mappings do not store entries, so whether you can read one twice depends
on the iterable you supplied.

When you copy a mapping that knows its sources, do not pass `from_`, `cwd`,
`root`, or a conflicting connection option. Settings the mapping does not carry
come from the copy's environment and configuration, so pass `s3_endpoint`
explicitly if the copy must reach the same service as the listing. The mapping
holds no credentials or data; `cp` reads the sources again.

When you pass an iterable to `cp(mapping=...)`, the SDK reads it to the
end before starting the copy. If iteration, transformation or encoding
fails, nothing is copied. For a plain iterable or manifest path, supply
the source location with `cwd`, `root` or `from_` as needed.

The CLI's [mapping checks](https://greaber.github.io/syq/commands/map.html#mapping-restrictions)
apply to both iterables and manifest paths. In a
[large mapping between buckets](https://greaber.github.io/syq/object-storage.html#copy-a-mapping-between-buckets),
widely separated entries can write to the same destination undetected.

<a id="callback-mappings"></a>

### Callback mappings

Use callbacks to produce or consume an entry's bytes in your own code.
`StreamSource(produce, *, size=None)` produces one entry's bytes, and
`StreamDestination(consume)` receives them; use either or both as the `src` and
`dst` of a `MappingEntry` whose `kind` is `None` or `"file"`. Callbacks work
only in a `cp(mapping=...)` call, not in a saved manifest.

Entries with paths copy first. By default syq starts callbacks for up to
four entries at a time. When more callbacks are waiting, syq tries different
counts and keeps increases that improve throughput. It can return to the
initial count, keeping those slots available throughout. Callbacks that wait for
I/O can overlap. Callbacks that share a CPU or lock may run best with fewer
workers. The SDK allows up to 256 callback workers per copy, fewer when
resources are limited. An entry with both a producer and a consumer needs
two workers. A paced copy or one following links keeps the initial limit.
If the mapping includes file callbacks, a ceiling on file transfer workers
can also lower the automatic starting count and caps any increase. This
leaves room for an active callback to start transferring large files.

Before starting a storage callback that might need a part buffer, syq
reserves enough space for that callback to make progress. This also applies
with an explicit `stream_concurrency`. When the size is known, short
streams can use smaller buffers. For unknown lengths syq allows for a full
part. This can limit how many callbacks run at once, especially with large
part sizes. It keeps a callback that holds an application lock from waiting
for space held by other callbacks waiting for that lock.

Avoid waiting on another callback while holding a lock or other resource.
Let each callback finish independently. The number of available slots
depends on the machine, and an entry can be skipped entirely.

Syq can read ahead and send small files together. After a producer returns,
the next one can start while syq finishes publishing the previous upload.
If your code needs to limit memory, connections or other resources it owns,
set `stream_concurrency`. This counts each entry until it finishes,
including publication. Use `stream_concurrency=1` if each entry must finish
before the next starts. A failed entry does not undo the others.

A producer gets a writable binary file object. Its entry is published only if
it returns normally, and cancelled if it raises, even after closing the file
object. A consumer gets a readable one. A call to `read(size)` can return
fewer bytes than requested. For a positive size, keep reading until you get
`b""` to check that the transfer succeeded. If the consumer returns early,
the SDK reads and checks the rest. If it raises, the remaining work is
cancelled. Syq cannot undo what a consumer did, so write extracted files to
a staging directory and publish it after `cp` succeeds.

`Client` reuses worker threads across entries. `AsyncClient` also accepts
`async def` callbacks, which await `read`, `write`, and `close` on your event
loop. With automatic concurrency, syq can send many small files or objects
over one socket. Async callbacks can then read and write up to 16 KiB per
entry on the loop. If a producer outgrows the buffer or a blocking callback
asks for `fileno()`, the same callback continues on a pipe. Pipe I/O uses
the SDK's workers, leaving the event loop's executor available to your code.
Cancellation interrupts blocked reads and writes, but code that computes
without I/O must check for cancellation itself.

`StreamSource(size=...)` promises the exact byte count, and a mismatch fails
the entry before publication; `MappingEntry.size` stays informational.
`expected_hash` is checked as the bytes transfer, and `metadata` sets a named
destination's attributes without `copy_metadata`.

A skip policy or dry run never calls the callbacks of entries it excludes,
but a selected callback always transfers. Callback mappings cannot use size or digest comparison,
content comparison, `in_place`, pruning, or ignore rules; leave unwanted
entries out instead. Callbacks run on this machine, so a mapping that also
copies paths between two SSH servers needs this machine on its data path
(`data_via="."` or `coordinate_at="local"`).

Each callback entry is reported as a `MappingStreamResult` event, using
automation schema version 5:

```python
entry: int                     # zero-based index in your mapping
source: PathValue | None       # None for a callback
destination: PathValue | None  # None for a callback
disposition: str               # "succeeded", "failed", "skipped", or "planned"
dry_run: bool
bytes: int | None
message: str | None            # on failure
```

Callbacks are never rerun automatically; to retry, build a new mapping from
the indices of the failed entries.

<a id="digest-and-hashalgorithm"></a>

### Hash and HashAlgorithm

To require known contents for a mapped file, give its entry an `expected_hash`.
`Hash(algorithm, value)` is the expected hash of a whole regular file.
`algorithm` is a `HashAlgorithm` or its string: `"blake3"`, `"sha256"`, `"md5"`,
or `"xxh3-128"`. `value` is hexadecimal: 64 digits for BLAKE3 and SHA-256, 32
for MD5 and XXH3-128.

A file fails if its complete contents do not match; see
[expected hashes](https://greaber.github.io/syq/integrity-checking.html#expected-hashes)
for when syq checks. MD5 and XXH3-128 catch accidental errors, not deliberate
collisions.

### MappingEntry

A frozen dataclass for one source-to-destination pair. Pass an iterable of
them to `cp(mapping=...)`, and use `dataclasses.replace` to change one.

| Attribute | Type | Meaning |
|---|---|---|
| `src` | `RelativePath` or `StreamSource` | Path relative to the source base, or a producer callback |
| `dst` | `RelativePath` or `StreamDestination` | Path relative to the destination directory, or a consumer callback |
| `kind` | `EntryKind` or `None` | Object kind, when known; default `None` |
| `size` | `int` or `None` | Size in bytes; default `None` |
| `mtime` | `int` or `None` | Informational filesystem modification time in Unix seconds; default `None` |
| `s3_last_modified` | `int` or `None` | S3 object modification time in Unix seconds; default `None` |
| `expected_hash` | `Hash` or `None` | Expected whole-file hash; requires a regular file; default `None` |
| `metadata` | `DestinationMetadata` or `None` | Explicit destination attributes; default `None` |

For [copies between buckets](https://greaber.github.io/syq/object-storage.html#copy-a-mapping-between-buckets),
supply `size` and leave `kind=None` so syq can plan each object without
an extra `HEAD` request. If you filter by `s3_last_modified`, supply it
too. Syq can use both fields to filter entries before reading the objects.
For other copies these fields are informational.

`MappingEntry(src, dst, kind=None, size=None, mtime=None, expected_hash=None,
metadata=None, s3_last_modified=None)` also accepts text or byte paths and
converts them to `RelativePath`. For example, a DVC adapter can require the MD5
that DVC recorded:

```python
entry = syq.MappingEntry(
    "cache/object", "data.bin", kind="file",
    expected_hash=syq.Hash("md5", "900150983cd24fb0d6963f7d28e17f72"),
)
client.cp(mapping=[entry], cwd="source", into="download")
```

### DestinationMetadata

Give a destination attributes that differ from its source:

```python
entry = syq.MappingEntry(
    "source.bin", "payload.bin",
    metadata=syq.DestinationMetadata(mode=0o640, mtime=1700000000),
)
client.cp(mapping=[entry], cwd="source", into="output")
```

The optional keyword-only fields are `mode` (permission bits), numeric `uid`
and `gid`, `mtime` in Unix seconds, and `mtime_nsec` (zero when omitted).
Attributes you set apply without `copy_metadata`, and the others follow normal
copy behavior. The
[mapping format](https://greaber.github.io/syq/commands/map.html#mapping-format)
says how S3 handles them.

### RelativePath and PathValue

`RelativePath(value)` takes text, bytes, or `os.PathLike`, and refuses empty or
absolute paths, NUL bytes, and empty, `.`, or `..` components. Join paths with
`/`, as in `syq.RelativePath("archive") / entry.dst`. It is also
`os.PathLike`, returning bytes.

`PathValue(raw: bytes)` holds a path from an event, which can be absolute. Both
types are immutable and provide:

| Member | Type | Meaning |
|---|---|---|
| `raw` | `bytes` | Original filename bytes; also returned by `bytes(path)` |
| `text` | `str` | UTF-8 decoding; raises `UnicodeDecodeError` for invalid UTF-8 |
| `str(path)` | `str` | Filesystem decoding with `os.fsdecode` |
| `PathValue.display` | `str` | Same as `str(path)` |

<!-- ANCHOR_END: mappings -->

<!-- ANCHOR: results -->
<a id="retry-data-not-automatic-retry-policy"></a>

<a id="events-and-terminal-results"></a>

## Operation results

`cp`, `mv`, and `rm` return a frozen dataclass once syq has exited and its results
stream has been checked; a stream cut short raises even if syq exits
successfully. A dry run returns the same type with planned totals, and a failed
call counts the work done before it stopped.

### CpResult

Returned by `cp()`, and available as `SyqOperationError.result` after an
unsuccessful copy. Besides the common result fields below, it has:

| Attribute | Type | Meaning |
|---|---|---|
| `files_transferred` | `int` | Regular files transferred |
| `files_unchanged` | `int` | Regular files skipped as unchanged |
| `files_excluded` | `int` | Source entries excluded from copying, including ignore matches; an ignored directory counts once |
| `directories_created` | `int` | Directories created |
| `container_created` | `bool` or `None` | Whether syq created the destination directory itself, or would create it in a dry run |
| `metadata_updates` | `int` or `None` | Entries with metadata-only changes planned in a dry run or confirmed in a live copy |
| `symlinks_created` | `int` | Symbolic links created |
| `specials_created` | `int` | Special filesystem objects created |
| `bytes_transferred` | `int` | File-content bytes transferred, not compressed network traffic |
| `bytes_total_known` | `bool \| None` | For byte streams and URL downloads, whether the source length is known. Otherwise `None` |
| `bytes_unchanged` | `int` | Bytes not copied because the destination already had them: unchanged files and data reused inside transferred files |
| `deletions_planned` | `int` or `None` | Entries selected for pruning; `None` without `prune` or `prune_before` |
| `deletions_completed` | `int` or `None` | Entries pruned; `None` without pruning |
| `deletions_blocked` | `int` or `None` | Deletions blocked by a safety limit; `None` without pruning |
| `replaced_not_in_place` | `dict[str, int]` or `None` | With `in_place="update"`, existing files replaced instead of updated in place, by [reason](https://greaber.github.io/syq/automation.html#result) |

Copies between filesystem paths report `container_created` separately from
`directories_created` for `into`, `into_new`, and `into_existing`.
Filesystem and S3 copies can report `metadata_updates`. This count excludes
conditional changes in a dry run and unconfirmed best-effort changes in a
live copy. `container_created` and `metadata_updates` are `None` when
unavailable, including on a live copy through a restricted receiver.

### MvResult

The overall `status` covers the entire move. A preview describes the
outcome of planning each step. After a move that only renames local files,
both phases remain `NOT_STARTED`. If a local rename fails after copying, the
copy can be `SUCCESS` while removal stays `NOT_STARTED`. Within a bucket of
Tigris, renames are part of the copy phase.

| Attribute | Type | Meaning |
|---|---|---|
| `mode` | `str` | Always `"mv"` |
| `copy_status`, `removal_status` | `MovePhaseStatus` | Outcome of each step |
| `renames_planned` | `int` | Renames in a preview |
| `entries_renamed` | `int` | Completed renames. A directory moved as a unit counts once |
| `renames_failed` | `int` | Failed attempts, excluding skipped renames |
| `entries_kept` | `int` | Entries left at the source for safety, even on success. Failed removals count separately |

Phase totals are integers when available and `None` if a step never ran or
did not report that count. The copy can report `files_transferred`,
`files_unchanged`, `files_excluded`, `directories_created`, `symlinks_created`,
`specials_created`, `metadata_updates`, `bytes_transferred`, and `bytes_unchanged`
as in `CpResult`. Removal can report `entries_planned`, `entries_removed`,
`entries_already_absent`, and `entries_failed` as in `RmResult`.

### RmResult

Returned by `rm()`, and available as `SyqOperationError.result` after an
unsuccessful removal. Besides the common result fields below, it has:

| Attribute | Type | Meaning |
|---|---|---|
| `selectors_total` | `int` | Explicit source selectors supplied |
| `selectors_resolved` | `int` | Selectors that resolved to an object |
| `selectors_missing` | `int` | Selectors already missing; this is not an error |
| `entries_planned` | `int` | Entries a dry run would remove; zero in live runs |
| `entries_removed` | `int` | Entries removed; zero in dry runs |
| `entries_already_absent` | `int` | Entries gone by removal time; zero in dry runs |
| `entries_failed` | `int` | Removal or inspection failures, including during dry runs |
| `mode` | `str` | Always `"rm"` |

A selector is one path you asked to remove, and an entry is one object that
removal visits, so a directory selector can account for many entries.

### Common result fields

`CpResult`, `MvResult`, and `RmResult` share these fields.

| Attribute | Type | Meaning |
|---|---|---|
| `status` | `OperationStatus` | Outcome from the table below |
| `exit_code` | `int` | syq process exit code |
| `dry_run` | `bool` | Whether this was a preview |
| `errors` | `int` | Counted errors |
| `timings` | `Timings` | Time spent in each phase, in milliseconds |
| `report_url` | `str \| None` | Where to [report something unexpected](#reporting-something-unexpected), which can also happen in a successful run. Not set on the event that `on_event` gets |
| `protocol` | `ProtocolMetadata` | Automation envelope; also present on every event |

### Timings

To see where a run spent its time, read `result.timings`, or `event.timings`
on progress events. Values are wall-clock milliseconds. They overlap, so do not
add them together. `None` means syq does not measure that phase for this
operation; zero means there was no such work, or it took under a millisecond.
See [measurement boundaries](https://greaber.github.io/syq/automation.html#result).

| Attribute | Type | Meaning |
|---|---|---|
| `total_ms` | `int` | The whole measured run, including installing syq on servers |
| `setup_ms` | `int \| None` | Preparing and connecting to the source and destination, excluding installation |
| `planning_ms` | `int \| None` | Finding source entries, checking destinations, and deciding what to copy |
| `transfer_ms` | `int \| None` | From the first file operation to the last |
| `finalization_ms` | `int \| None` | Work after file copying ends, such as pruning and directory metadata |
| `helper_install_ms` | `int \| None` | Installing syq on servers |
| `stalled_ms` | `int \| None` | Only on the final result of a copy to or from object storage: time in which no request succeeded, while some kept failing or waited for a local port, or had no answer although all data was sent and confirmed |

### ProtocolMetadata

Frozen dataclass at `result.protocol` and `event.protocol`. The SDK checks
these fields; you need them only to record or diagnose a results stream.

| Attribute | Type | Meaning |
|---|---|---|
| `schema` | `str` | `"syq.automation"` |
| `schema_version` | `int` | `4` for ordinary copies and removals, `5` for callback mappings, `6` for moves |
| `seq` | `int` | Record sequence number, starting at zero |
| `type` | `str` | Record type; `"result"` for the final totals |

### OperationStatus

String enum: compare with `syq.OperationStatus.SUCCESS`, or use `.value` for
`"success"`.

| Member | Value | Exit code | Meaning |
|---|---|---|---|
| `SUCCESS` | `"success"` | `0` | Requested operation succeeded |
| `PARTIAL` | `"partial"` | `23` | Some entries failed; the rest of the work finished |
| `REFUSED` | `"refused"` | `25` | A safety limit refused the operation |
| `ABORTED` | `"aborted"` | `1` | The copy stopped partway, for example when the destination filled up; `cp` only |
| `FAILED` | `"failed"` | `1` or `2` | Fatal failure. A move can return `2` if a step rejects an argument after the results stream opens |

### Event callbacks

`on_event` receives each event in the order syq reports it; events are not
kept in the result. With
`AsyncClient`, the callback can be async, and awaiting it counts toward the
timeout.

An event is one of the event types below, a final `CpResult`, `MvResult` or `RmResult`, or
a `MappingStreamResult` from
[callback mappings](https://greaber.github.io/syq/python-streams.html#callback-mappings).
Each is a frozen dataclass with `protocol: ProtocolMetadata`. Fields match the
[automation results](https://greaber.github.io/syq/automation.html) records,
except that `class` is `class_` and paths are `PathValue`; optional fields are
`None` when absent.

`results=` saves the checked records as NDJSON to a binary file-like object,
whose `write(bytes)` must return a positive count for nonempty data, and leaves
it open. If checking the stream, the process, or a callback fails,
the final record is left out, so the saved stream shows an incomplete run. If
writing fails, the operation is aborted and the error raised.

For a failed pathname mapping, `OperationResult.retry_entry()` can recover
one `MappingEntry` with its `expected_hash` and `metadata`. It returns
`None` if the entry cannot be reconstructed or is marked non-retryable.
`is_retryable` includes unknown retryability. Before retrying a subset,
require a final `partial` result and account for every error. The
[recovery example](https://greaber.github.io/syq/automation.html#retry-failed-mapping-entries)
checks saved results against the original manifest and the process exit code.

## Event types

Each event type lists its `protocol.type` and its fields besides `protocol`.

### RunEvent

Sent first. `started_at` is Unix seconds, `mode` is `"cp"`, `"mv"` or `"rm"`, and
`prune` and `mapping` are `None` for moves and removal.

When `prune` is true, `prune_before` tells you whether deletions come before
copying. `max_delete` gives the requested limit, if specified. An approver
can lower it. Both fields are `None` when omitted.

`protocol.type = "run"`:

```python
run_id: str
started_at: int
syq_version: str
mode: str
prune: bool | None
mapping: bool | None
dry_run: bool
endpoints: tuple[Endpoint, ...]
prune_before: bool | None
max_delete: int | None
```

### ProgressEvent

Periodic progress for displays; use the final result for totals. `activity`
holds [diagnostic measurements](https://greaber.github.io/syq/performance-measurements.html)
when syq collects them.

`protocol.type = "progress"`:

```python
bytes_done: int
bytes_total: int
bytes_unchanged: int
files_done: int
files_total: int
files_unchanged: int
files_excluded: int
scanned: int
scan_done: bool
timings: Timings
activity: dict[str, Any] | None
rate_bytes_per_second: int | None
eta_ms: int | None
phase: MovePhase | None
```

### TraceEvent

One planned change in a dry run, and the `reason` for it. `dst` is relative
to the destination directory. For mapping entries and S3 copies, `src` gives
the source path when available.
A filesystem or S3 preview sets `ownership_conditional` to `True` when the receiver
must try an ownership change to know whether it will succeed. For a matching
symlink that can mean a possible replacement. The field is `None` if omitted.

`protocol.type = "trace"`:

```python
action: OperationAction
dst: PathValue
src: PathValue | None
kind: EntryKind
bytes: int | None
reason: TraceReason
ownership_conditional: bool | None
```

### BlockedDeletion

A pruning dry run reports each destination entry that a safety limit would
prevent syq from deleting. `dst` is relative to the destination directory and
`class_` is `ErrorClass.SAFETY_LIMIT`. Only deletions that would proceed
appear as `TraceEvent` changes. A live copy reports blocked deletions as
`OperationResult` events.

`protocol.type = "blocked_deletion"`

```python
dst: PathValue
kind: EntryKind
class_: ErrorClass
```

### OperationResult

The outcome of one copy operation. An S3 copy preview can report a failed
operation for an individual entry, for example if syq cannot inspect its
destination or finds a directory where a file would go.

A failed preview can have no `OperationResult` events, for example if syq
stops before checking individual entries. With `check=False`, `cp` returns
the partial or failed `CpResult`. By default, the same result is available
on `SyqOperationError.result`.

The event includes `src` when available for mapping entries and S3 copies,
and error fields when known. A restricted receiver reports no `src`,
`attempts`, or `retryable`.

`protocol.type = "operation_result"`:

```python
action: OperationAction
dst: PathValue
src: PathValue | None
kind: EntryKind | None
disposition: Disposition
bytes: int | None
attempts: int | None
retryable: Retryability | None
class_: ErrorClass | None
os_kind: OsKind | None
message: str | None
expected_hash: Hash | None
metadata: DestinationMetadata | None
```

### SelectionResult

One removal selector, indexed from zero, and whether it resolved.

`protocol.type = "selection_result"`:

```python
selector: int
path: PathValue
status: SelectionStatus
kind: EntryKind | None
```

### RemovalTrace

One entry a dry run would remove, under the selector it came from.

`protocol.type = "removal_trace"`:

```python
selector: int
path: PathValue
kind: EntryKind
disposition: RemovalDisposition
s3_version_id: str | None
s3_delete_marker: bool | None
```

### RemovalResult

One removal outcome, or a dry run's failure to inspect an entry.

`protocol.type = "removal_result"`:

```python
selector: int
path: PathValue
kind: EntryKind | None
disposition: RemovalDisposition
attempts: int
retryable: Retryability | None
class_: ErrorClass | None
os_kind: OsKind | None
message: str | None
s3_version_id: str | None
s3_delete_marker: bool | None
```

### RenameResult

`protocol.type = "rename_result"` reports one move by rename. The tagged
paths `src` and `dst` are `PathValue` objects. `kind` is an `EntryKind`.
`disposition` is a `RenameDisposition`. For `WOULD_RENAME` and `RENAMED`,
`replaces` tells you whether a destination existed. It can otherwise be
`None`.

### SourceKept

`protocol.type = "source_kept"` gives the `path` (`PathValue`) of an entry
kept because it changed, appeared, was replaced or was away during the move.
Directories left only to contain these entries do not count separately.

### ErrorEvent

One error. It counts toward the result's `errors` unless it has
`diagnostic_for`: then it explains why a restricted receiver reported that
destination path as failed, and the receiver's own error counts the failure.

`protocol.type = "error"`:

```python
message: str
class_: ErrorClass | None
os_kind: OsKind | None
diagnostic_for: PathValue | None
phase: MovePhase | None
```

During a move, progress and errors from the copy or removal identify that
step in `phase`. Other errors, including rename failures, leave it `None`.

### Endpoint

A nested frozen dataclass used by run events:

| Type | Fields | Meaning |
|---|---|---|
| `Endpoint` | `role: EndpointRole`, `kind: EndpointKind`, `host: str \| None`, `user: str \| None` | Source/destination and local/SSH/S3 identity; host and user are optional |

## Enums

All enums are string enums exported by `syq`. Members use uppercase names and
values lowercase, for example `EntryKind.FILE.value == "file"`.
`OperationStatus` is described with the results above.

| Type | Members |
|---|---|
| `EntryKind` | `FILE`, `DIR`, `SYMLINK`, `SPECIAL` |
| `EndpointKind` | `LOCAL`, `SSH`, `S3` |
| `EndpointRole` | `SOURCE`, `DESTINATION` |
| `OperationAction` | `TRANSFER_FILE`, `CREATE_DIRECTORY`, `CREATE_SYMLINK`, `CREATE_SPECIAL`, `DELETE` |
| `Disposition` | `SUCCEEDED`, `FAILED`, `BLOCKED` |
| `Retryability` | `YES`, `NO`, `UNKNOWN` |
| `ErrorClass` | `IO`, `TRANSPORT`, `CONFLICT`, `INTEGRITY`, `SAFETY_LIMIT`, `USAGE`, `INTERNAL` |
| `OsKind` | `NOT_FOUND`, `PERMISSION_DENIED`, `ALREADY_EXISTS`, `INVALID_INPUT`, `NO_SPACE`, `QUOTA_EXCEEDED`, `READ_ONLY`, `OTHER` |
| `TraceReason` | `DESTINATION_MISSING`, `TYPE_DIFFERS`, `CONTENT_DIFFERS`, `METADATA_DIFFERS`, `DESTINATION_ONLY` |
| `SelectionStatus` | `RESOLVED`, `MISSING` |
| `RemovalDisposition` | `WOULD_REMOVE`, `REMOVED`, `ALREADY_ABSENT`, `FAILED` |
| `RenameDisposition` | `WOULD_RENAME`, `RENAMED`, `FAILED`, `NOT_ATTEMPTED` |
| `MovePhase` | `COPY`, `REMOVAL` |
| `MovePhaseStatus` | `NOT_STARTED`, `SUCCESS`, `PARTIAL`, `REFUSED`, `FAILED` |

## Failure model

Catch `SyqError` for every exception the SDK defines, or a subclass to tell an
unsuccessful operation from a broken results stream:

| Exception | Meaning / useful attributes |
|---|---|
| `SyqInstallError` | Bundled executable is missing, or a managed download or its verification failed |
| `SyqInvocationError` | Invalid Python arguments |
| `SyqOperationError` | Typed operation was unsuccessful; `.result` and `.stderr` (last 8 KiB) |
| `SyqProtocolError` | Results stream was invalid, unsupported, inconsistent, or incomplete; `.returncode`, `.stderr` |
| `SyqProcessError` | Raw `run` exited nonzero; `.result` contains complete output |
| `SyqOutputError` | A function such as `version()` got output it could not parse |

`check=False` makes `cp`, `mv`, and `rm` return an unsuccessful result instead of
raising, and `run` return a nonzero exit; it suppresses nothing else. Failures
to start syq, timeouts (`subprocess.TimeoutExpired`), and ordinary type and
value errors are standard Python exceptions, not `SyqError`. Exceptions from
your callbacks and mapping iterators propagate unchanged, and async
cancellation stays `asyncio.CancelledError`.

A timeout, cancellation, early exit from a mapping, or stream failure stops
syq and every process it started locally, including SSH. Completed changes are
not rolled back.

### Reporting something unexpected

When something happens that never should, such as a crash of syq, every
`SyqError` has a link in `.report_url`, which is `None` otherwise. It leads to a
form for telling syq's maintainer. Nothing is sent until a person opens the link
and presses **Send report**, so show it to someone if your program can:

```python
try:
    syq.cp("data", to="s3://bucket", into="backup")
except syq.SyqError as error:
    if error.report_url:
        show_to_user(error.report_url)
    raise
```

The text of the error ends with the link as well, so it also shows up in
tracebacks and logs. Results have a `.report_url` too, since something
unexpected can also happen in a run that succeeds. See
[what the link holds](https://greaber.github.io/syq/install.html#if-something-unexpected-happens).
<!-- ANCHOR_END: results -->

<!-- ANCHOR: execution -->
<a id="deliberate-exclusions"></a>

<a id="raw-execution"></a>

## run

`client.run(args, *, check=True, cwd=None, env=None, timeout=CLIENT_DEFAULT, input=None)`
runs syq with any arguments and returns a
[Result](https://greaber.github.io/syq/python-operations.html#result) with the
captured output. Use it for commands without a typed method. `args` are the
arguments after the executable name, passed without a shell; `input` is
optional bytes for standard input.

Here `cwd` is the working directory of the syq process. `cwd` and `env` fall
back to the client's settings when omitted or `None`; `timeout` falls back only
when omitted, and `None` disables it. Module-level `syq.run` also takes
`executable=None`, and has no timeout by default.

To pass the client's timeout through your own wrapper, give its parameter the
default `syq.CLIENT_DEFAULT`. `syq.Timeout` is the type of a timeout: a number,
`None`, or that sentinel:

```python
def copy_data(client: syq.Client, *, timeout: syq.Timeout = syq.CLIENT_DEFAULT):
    return client.cp("data", into="backup", timeout=timeout)
```

A timeout covers only the syq process, not downloading a managed executable or
reading a mapping iterable before syq starts.

For `syq exec`, `cwd=` sets only the local directory; put `--cwd DIR` in `args`
for the receiving machine, as in the
[command example](https://greaber.github.io/syq/python.html#run-other-commands).

### Result

Frozen dataclass returned by `run()` and held in `SyqProcessError.result`:

| Attribute | Type | Meaning |
|---|---|---|
| `argv` | `tuple[str \| bytes, ...]` | Executed argument list, including the executable |
| `returncode` | `int` | Process exit status |
| `stdout` | `bytes` | Complete captured standard output |
| `stderr` | `bytes` | Complete captured standard error |
| `report_url` | `str \| None` | The [link for a report](https://greaber.github.io/syq/python-results.html#reporting-something-unexpected) in it, if any |

<a id="compatibility-and-versioning"></a>
<a id="syq-language-sdks"></a>

## Compatibility

The package supports Python 3.10 and later on Linux and macOS, with no
runtime Python dependencies. Each package version runs one syq release;
`syq.__version__` and `syq.PINNED_SYQ_VERSION` report them. Pin the package
version in your dependencies to keep the same syq.

### Bundled executable

By default the SDK runs the syq installed with its wheel, without searching
`PATH` or downloading anything.

### Managed executable

`Client(cache_dir=DIR)` instead downloads the matching syq on first use into
`DIR/syq/sdk/python/v<version>/<target>/`, where `<target>` names the platform,
such as `linux-x86_64`. It verifies the download against the release manifest
in the package and checks it again before every use. `DIR` must belong to you
or root. Other accounts may write it only if it is a sticky directory such as
`/tmp`, except that your own private group may: your primary group, when it
is named after you and has no other members. The SDK keeps the directories it
creates in `DIR` private to you. It does not check macOS access control lists
on them.
`syq.managed_executable(cache_dir=None)` downloads ahead of time and returns the
executable's path. Without `cache_dir`, `DIR` is `$XDG_CACHE_HOME` when that is
an absolute path, and `~/.cache` otherwise.

### Custom executable

`Client(executable="/opt/bin/syq")` runs that file, and
`Client(executable="syq")` searches `PATH`. The SDK then skips its bundled and
downloaded copies and their verification, so the executable's compatibility
and origin are up to you. If it cannot run, the call fails without falling back
to another syq.
<!-- ANCHOR_END: execution -->
