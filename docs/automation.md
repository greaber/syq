# Automation results

`syq cp`, `syq mv`, `syq rm` and `syq clean-partials` write one JSON record
per line (NDJSON). Use `--results FILE` for a new file or `--results-fd 1`
for stdout. With results on stdout, human messages go to stderr. Keep the
two streams separate.

```sh
syq cp project --into backup -n --results-fd 1
```

**Check the final `result` record and the exit code.** If the stream ends
without a result, the outcome is unknown. A refused run can still copy files.
Before running the copy, check the preview's paths and any deletion limits.

For listings and comparisons, use `--json`. [`ls` and `find`](commands/find.md#output)
write paths as UTF-8 strings. [`diff`](commands/diff.md) and the results
stream use [tagged paths](#record-envelope) that can also hold raw bytes.

The [JSON Schema](https://github.com/greaber/syq/blob/master/schemas/automation.schema.json)
gives exact field shapes, and the
[example streams](https://github.com/greaber/syq/tree/master/tests/fixtures/automation)
show complete runs. For mapping manifests, see [Mapping format](commands/map.md#mapping-format).
The last sections describe the JSON that the `syq persist` status,
pending-request, and permission commands print.

## Files and open descriptors

Use a filename with `--mapping`, `--ignore-from`, or `--results`. To use an
already open stream, append `-fd` to the option and give its number. This
preview reads a mapping from stdin and writes one result record per line
to stdout.

```sh
syq map --srcs-in project | syq cp -n -C project --mapping-fd 0 --into backup --results-fd 1
```

For mapping and ignore inputs, use a blocking descriptor, either 0 (stdin)
or a number above 2. Syq reads from the current position on the machine where
you start the command. Use a separate descriptor for each stream. If you have
no rules, omit the ignore option or supply an empty stream. A closed descriptor
is an error. A filename of `-` is literal in native syq commands.
`syq rsync` follows rsync's conventions.

<a id="the-channel"></a>

## Writing results

Choose one output.

- `--results FILE` creates a new file, even for previews. Choose a fresh
  name outside the trees being copied, moved or removed. Syq follows symlinks in
  the path only with `--follow`. `--results=-` creates a file named `-`.
- `--results-fd N` writes to an open file descriptor. Choose `1` for stdout
  or a number above 2 for a separate stream. If `--as-fd 1` sends file data
  to stdout, send results elsewhere, for example with
  `--results-fd 3 3>run.ndjson`. The shell opens that file and can overwrite it.

```sh
syq cp project --into backup -nv --results copy.ndjson
```

Results are written on the machine where you run syq, also for remote removal
and for copies between two servers. In a
[restricted copy between servers](remote-reference.md#results-from-the-destination),
the destination runs a restricted receiver, which reports its own changes,
including the ones it refused or failed. `clean-partials` writes
[removal records](#removal-records). A detached copy can't return
a result stream.

If writing the stream fails, syq warns and stops writing it. The operation
can continue. Once the stream is open, a completed run or a fatal
failure ends with a terminal record, preceded for a fatal failure by an `error`
record. A crash or interruption can leave the terminal record missing.

## Consumer rules

- Check the terminal record and process exit code; a mismatch is a protocol
  error. Use terminal totals, not progress or a count of operation records.
- Ignore unknown record types and optional fields within a supported schema
  version.
- Reject unknown `schema`, `schema_version`, terminal `status`, or path
  `encoding` values.
- Treat human `message` text as display only; parse structured fields.

## Exit codes

| Code | Terminal status | Meaning |
|---|---|---|
| `0` | `success` | Requested operation succeeded |
| `1` | `failed` / `aborted`, or no stream | Fatal failure or abort; with no stream, the results sink could not be opened |
| `2` | No stream or `failed` | Invalid arguments. A move can already have opened its stream when the copy or removal rejects an option |
| `23` | `partial` | Per-entry failures; independent work finished |
| `25` | `refused` | A safety cap refused deletions |

Removal terminals use only `success`, `partial`, or `failed`.

## Record envelope

Every record carries:

| Field | Value |
|---|---|
| `schema` | `"syq.automation"` |
| `schema_version` | `4` for ordinary copies and removals, `5` for stream mappings, `6` for moves |
| `seq` | Integer starting at 0, strictly increasing |
| `type` | Record type |

Paths are tagged: `{"encoding":"utf-8","value":"docs/a.txt"}`, or
`encoding: "base64"` with standard base64 of raw filename bytes. Byte and
count fields are non-negative integers within the `u64` range.

## Record types

### `run`

Always first: `run_id`, `started_at` (Unix seconds), `syq_version` (as
`syq --version` prints it), `mode` (`cp`, `mv` or `rm`), `dry_run`, and `endpoints`,
plus `prune` and `mapping` for copies. Each endpoint has a role and kind
(`local`, `ssh`, or `s3`). SSH endpoints carry host and user, and S3 endpoints
`host: "s3://BUCKET"`; none include credentials, headers, ports, or command
arguments. Removal has one source endpoint however many selectors it has.

For a [URL download](copy-files.md#download-a-url), only the local destination
appears in `endpoints`. Syq leaves the URL and redirect addresses out of the
results. The `dst` in a `trace` or `operation_result` is the local filename for
`--into` or the empty path for `--as`. A skipped download counts as one
excluded file and has neither record.

On a resumed download, a successful operation gives the full file size.
Progress and the terminal result count only newly downloaded data toward
the transfer and put reused data in `bytes_unchanged`. If
`--if-exists=error-if-different` finds identical contents and keeps the
existing file, the result counts it as unchanged. There is no operation
record. `--stats` includes the download used to compare contents.

When `prune` is true, `prune_before` tells you when syq can delete extras.
With `true`, it can delete them before copying, even if a later copy fails.
With `false`, syq waits for transfers to finish without errors. On a
filesystem, applying directory metadata can still fail after deletions
and leave a partial copy. `max_delete` gives the caller's
limit when specified. An approving machine can set a lower limit. Older
records can omit both fields. Record sequence alone doesn't tell you the
order in which a live run will change files.

### `progress`

About once a second, for progress displays rather than accounting: bytes,
files, exclusions, scan state, `timings`, and optional `rate_bytes_per_second`
and `eta_ms` estimates. With `--stats`, a filesystem copy's progress records
also carry [performance measurements](performance-measurements.md) in
`activity`, a diagnostic object whose fields can change between versions.
Removal reports zero bytes and zero unchanged and excluded counts.
A copy that finishes transferring always emits a final progress record.

### `trace`

In a dry run, each planned change has a record with its action, destination,
kind and, where applicable, byte count. For mapping entries and S3 copies,
`src` gives the source path when available. The `reason` is
`destination_missing`, `type_differs`, `content_differs`, `metadata_differs`,
or `destination_only`.

For regular files in filesystem copies, `content_differs` means the sizes or
compared hashes differ; `metadata_differs` also covers files selected by the
size-and-time check. A `transfer_file` trace has no `bytes` when only metadata
would change in place, but has them when syq would
[replace the file](commands/cp.md#how-syq-changes-existing-files-and-directories)
to change its metadata; that file counts as transferred.

In filesystem and S3 previews, `ownership_conditional: true` means the receiver
has to try an ownership change to find out whether it can apply it. For
example, a `create_symlink` trace with `metadata_differs` can describe a
link that syq will replace only if it can set the requested group. The
preview lists the path without counting that possible replacement.

A URL preview plans a transfer without comparing file contents. For an
existing regular file it reports `content_differs`. If the server doesn't
give the size, the trace omits `bytes` and the terminal result reports
`bytes_total_known: false` and zero planned bytes.

A separate access-time repair on a matching link can use the same action
and reason. An in-place repair counts toward `metadata_updates` and leaves
`symlinks_created` unchanged.

A directory copied to an exact path with `--as` uses an empty destination
path for that directory itself. A separate destination directory created
for `--into` appears in the totals.

### `blocked_deletion`

When a preview exceeds a deletion limit, syq lists each blocked `dst` and
its `kind` with `class: "safety_limit"`. These entries have no delete trace.
The limit blocks the entire deletion pass. Check `deletions_blocked` even
if the command also reported a copy error.

### `operation_result`

An outcome for a completed copy change or a failed mapping entry. An S3 copy
preview can also report `disposition: "failed"` for an individual entry, for
example if syq cannot inspect its destination or finds a directory where a
file would go. Planned changes appear in `trace` records.

An error that stops the whole preview can occur before syq checks individual
entries. Check the terminal `result` even if there are no `operation_result`
records.

| Field | Meaning |
|---|---|
| `action` | `transfer_file`, `create_directory`, `create_symlink`, `create_special`, or `delete` |
| `dst` | Path relative to the destination container |
| `src` | Source path when available for mapping entries and S3 copies, including failed previews. Absent for deletions. |
| `kind` | `file`, `dir`, `symlink`, or `special`, when known |
| `disposition` | `succeeded`, `failed`, or `blocked` |
| `bytes`, `attempts` | Optional transfer information |
| `expected_hash` | Expected whole-file digest, when supplied: an object with `algorithm` and hexadecimal `value`; preserve it in retry mappings |
| `metadata` | Explicit destination attributes from the mapping, when supplied; preserve them in retry mappings |
| `retryable` | On failures: `yes`, `no`, or `unknown` |
| `class`, `os_kind`, `message` | Error details where available |

A live deletion blocked by `--max-delete` has `disposition: "blocked"`,
`class: "safety_limit"` and `retryable: "no"`. Check the paths in a
preview before changing the limit.

A file that failed its [payload check](integrity-checking.md#payload-checks)
has `class: "integrity"` and, where the record has the field,
`retryable: "yes"`.

A restricted receiver's own records have no `src`, `attempts`, or
`retryable`, and a deletion has no `kind`. A file it didn't finish is `failed`,
and a change it refused is `failed` with `class: "safety_limit"`. A request
the receiver refuses, for example one that would go over its limits, is
refused as a whole, with a record for every change in it. Syq can then resend
some of those changes individually, so a file with such a record may still
succeed, or appear a second time if refused again; the terminal `result` says
the copy was refused.

Unchanged and excluded entries appear only in totals, and a live run emits no
record for a metadata-only update. A parent directory that syq failed to
create implicitly can lack `src` and is not retryable.

### `stream_ready`

Tells the program supplying a
[descriptor copy's](commands/cp.md#file-descriptors) data that it can start
writing. Skipped copies and dry runs never emit it. The copy can still fail
afterwards, so wait for the terminal result.

### `stream_result`

Descriptor copies emit one `stream_result` instead of `operation_result` or
`trace` records. `source` and `destination` each contain either `path` (a
tagged path) or `fd` (the caller's descriptor number). Paths are the operands
you gave, with the source's basename appended for `--into`. An FD means
something only within this run.

`disposition` is `succeeded`, `failed`, `skipped`, or `planned`, and `dry_run`
marks a preview. `bytes` counts the bytes transferred, including partial work
on failure, or the planned bytes in a dry run; a preview of input of unknown
length omits it. A skipped copy reads no data, reports zero bytes, and counts
as one excluded file. In the terminal `result`, `bytes_total_known` is false
when the source length is unknown, and preview byte totals then count only
known bytes.

Stream mappings use schema version 5 and emit one `stream_result` for each
callback entry, with a zero-based `entry` index. Each endpoint is
`{"path": <tagged path>}` or `{"entry": N, "callback": true}`, and failed
entries include `message`. These records can't become a pathname retry
manifest; the
[Python callback reference](python-streams.md#callback-mappings)
describes publication and application retries. Pathname entries in the same
mapping still emit their usual records. These runs don't emit `stream_ready`:
the [stream-mapping protocol](stream-mappings.md#entry-lifecycle) starts each
entry instead.

### Removal records

| Type | Meaning |
|---|---|
| `selection_result` | One explicit selector resolved or found missing |
| `removal_trace` | One entry that a dry run would remove |
| `removal_result` | One finished removal or inspection failure |

`selection_result` has a zero-based `selector` index, the original `path`,
`status` (`resolved` or `missing`), and `kind` when resolved. A missing
selector is not an error. Overlapping or duplicate selectors each get their own
index.

`removal_trace` has the selector, path, kind, and
`disposition: "would_remove"`; a directory comes after its contents.

`removal_result` has the selector, path, kind when known, attempts, and a
`disposition` of `removed`, `already_absent` (a success), or `failed`. A
failure includes error details and retryability where available, and also
produces a counted `error` record. A dry run reports failed inspections as
failed results.

S3 version removal adds optional `s3_version_id` (string) and
`s3_delete_marker` (boolean) fields to `removal_trace` and `removal_result`;
each record and count then refers to one version or delete marker.

### Move records

[`syq mv`](commands/mv.md) writes one stream, even when it copies some
sources and renames others. Check the exit code and the last `result` for
the whole move. A successful copy can be followed by a failed rename or
removal.

| Record | What it tells you |
|---|---|
| `rename_result` | One source and its destination, including a directory moved as a unit |
| `trace`, `operation_result` | Planned or completed copy work, as for `cp` |
| `selection_result`, `removal_trace`, `removal_result` | Source removal after copying, as for `rm` |
| `source_kept` | The tagged `path` of an entry kept because it was added, changed, replaced or away while the move ran |

A `rename_result` has tagged `src` and `dst` paths, a `kind`, and a
`disposition` of `would_rename`, `renamed`, `failed`, or `not_attempted`.
The first two include `replaces`, a boolean. The source path uses the
source base you chose. The destination path includes the destination
directory. The copy's paths keep their usual meaning. Removal selector
numbers refer to the sources passed to removal, which can be a subset
or individual children of a `--srcs-in` directory. Progress and errors
from either step include `phase` (`copy` or `removal`).

The final record has `mode: "mv"`. Read `copy_status` and `removal_status`
separately. Each is `not_started`, `success`, `partial`, `refused`, or
`failed`. A preview reports how the preview went. A move that only renames
local files leaves both steps at `not_started`.

- If the copy fails or leaves anything out, removal stays at `not_started`.
  It also stays there if the copy succeeds but a subsequent rename fails.
  Check the rename records before retrying. What they call `renamed` is gone
  from the source.
- Within a bucket of Tigris, the copy step [renames objects](commands/mv.md#how-syq-moves)
  once all else in it has succeeded. Each has a `rename_result` with its keys.
  If one fails, `copy_status` is `partial`. A preview shows these as copies.
- If the copy succeeds and removal is `partial` or `failed`, the copies
  are complete. Check `removal_result` for individual outcomes. A fatal
  failure can leave some outcomes unknown. A remaining source may be
  newer than its copy. [Move what is left](commands/mv.md#moving-what-is-left)
  instead of deleting it.
- A successful removal can keep entries added or replaced while the
  move ran, or away when the copy looked. It also keeps files that it
  detects were written to during the move. `entries_kept` counts
  the `source_kept` records. Directories kept only because they contain those
  entries do not count separately. A failure to remove an entry counts
  toward `entries_failed` instead.

`renames_planned` counts previews, `entries_renamed` completed renames,
and `renames_failed` failed attempts. Copy counts and removal entry counts
appear when those steps report totals. They exclude renames.

Keep files used for results, including redirected descriptors, outside
the trees being moved. Syq refuses overlaps it detects locally. It cannot
always recognize another name for the same storage, especially through
a server.

### `error`

One per counted error. `message` is display text; `class` and `os_kind` are
given where known. Classes are `io`, `transport`, `conflict`, `integrity`,
`safety_limit`, `usage`, and `internal`. OS kinds are `not_found`,
`permission_denied`, `already_exists`, `invalid_input`, `no_space`,
`quota_exceeded`, `read_only`, and `other`.

For example, a file in the way of a destination directory is a `conflict`.
Check the intended placement before retrying. An `io` error with
`os_kind: "permission_denied"` calls for checking access on the named
machine. A blocked deletion needs a change to the selection or the limit.
Review the paths before raising a limit.

A restricted receiver's refusals use `class: "safety_limit"` and name
the refused path, or the receiver when the request named none. An error with
`diagnostic_for`, a destination path, is not counted in `errors`: it explains
why the receiver reported that path as failed.

### `result`

The terminal record: exactly one, always last when the stream completes.
Common fields are `status`, `exit_code`, `dry_run`, `errors`, and `timings`.

`timings` gives wall-clock milliseconds. Progress records carry the same
object without `stalled_ms`, advancing as the work runs:

| Field | What it measures |
|---|---|
| `total_ms` | The whole measured run, including helper installation but not process startup and shutdown; use an external timer for those |
| `setup_ms` | Preparing endpoints and connections and choosing the data transport, excluding helper installation. Connections added while files are copying also count, so it can approach `total_ms` |
| `planning_ms` | Finding source entries, inspecting destinations, and deciding what to copy, including directories created meanwhile |
| `transfer_ms` | From the first file operation to the last, including reads, hashing, writes, per-file metadata, waits, and retries |
| `finalization_ms` | Work after file workers finish: remaining hardlinks, pruning, and directory metadata |
| `helper_install_ms` | Installing matching helpers and remote syq commands |
| `stalled_ms` | Time in which an S3 copy stood still: no request succeeded, while some kept failing or waited for a local port, or there was no answer although all data was sent and confirmed. Shorter stalls than about 10 seconds don't count |

The measurements overlap, so don't add them up: copying can start while
planning continues, for example. Filesystem copies report all of them but
`stalled_ms`, with zero for work that wasn't needed or took under a millisecond.
Copies to or from object storage report `stalled_ms` once they have begun, with
zero if there was no stall, and `transfer_ms` once file work starts, except for
streams. Moves, removal and other copies report `total_ms` and omit the rest.

The time in which uploads only wait for an answer counts if the other end of
the connection has confirmed all their data, and no other request is under way.
Until then, the connection may just be slow. syq can't see that on macOS, or if an
[SSH helper](object-storage.md#use-an-ssh-helper-close-to-storage) sends the
requests, so `stalled_ms` leaves out such waits there. It also leaves out the
helper's waits for a local port.

Copy totals count transferred, unchanged, and excluded files, created
directories, symlinks and specials, and transferred and unchanged bytes;
pruning runs add `deletions_planned`, `deletions_completed`, and
`deletions_blocked`. `bytes_transferred` counts the file data syq copied.
`bytes_unchanged` counts data the destination already had: the whole size of
each unchanged file, plus the parts of transferred files syq reused, such as
matching blocks or a partial file from an interrupted copy. So
`bytes_unchanged` can be nonzero while `files_unchanged` is zero.

Two optional fields help distinguish a no-op from a copy with no file data
to transfer. A missing field means the information is unavailable.

- `metadata_updates` counts entries with metadata-only changes, planned in
  a preview or confirmed in a live copy. An existing file can also count
  as unchanged because its contents matched. A request to change ownership
  that depends on permissions alone does not count in a preview.
- `container_created` is true when a filesystem copy creates the destination
  directory named by `--into`, even for an empty selection. It is separate
  from `directories_created`, which counts entries in the copy.

With `--in-place=update`, `replaced_not_in_place` counts the existing files syq
replaced instead of updating them in place, by reason: `not_regular`,
`other_names`, `untrusted_filesystem`, `owner`, `privileges`,
`wider_permissions` and `not_writable`, each present only when nonzero (see
[In-place writes](copy-files.md#in-place-writes)). In a dry run these counts are
estimates.

A fatal failure reports what finished before it stopped. Dry-run totals
describe planned work, not committed changes. `files_excluded` counts
ignore-rule skips; an ignored directory counts once, without its contents.

Through a restricted receiver, the totals of what changed come from
the receiver, and `errors` counts the error records in the stream. Live
copies between servers using that receiver omit `metadata_updates` and
`container_created` when the receiver cannot confirm them.

Removal terminals have `mode: "rm"` and totals for selectors, resolved and
missing selectors, planned, removed, already-absent, and failed entries. A live
removal leaves `entries_planned` zero. A dry run leaves `entries_removed` and
`entries_already_absent` zero, but failed inspections can increase
`entries_failed`.

## Compatibility

Within a schema version, required fields keep their types and meanings;
existing types, actions, dispositions, statuses, classes, and reasons are not
renamed or reused. New record types and optional fields may be added. Human
messages may change at any time.

## Connection status

`syq persist status --json` reports the persistence setting, scope, and
endpoints without starting connections. Each endpoint has a state (`starting`,
`connecting`, `ready`, `reconnecting`, `failed`, or `inactive`), whether SSH is
connected, and its receiving state and errors. With receiving enabled, `ready`
means the endpoint's allowed receiving profiles are online, even if SSH must
reconnect.

For a connection opened by an `--rsh` ssh command, `ssh_options` lists that
command's options, with relative paths made absolute, and
`ssh_options_directory` the directory where an option's local command ran; its
`receiving_enabled` is `null`. If receiving preferences
can't be read, every `receiving_enabled` is `null` and `receiving_error` says
why.

`receiving_build` names the syq build an endpoint's receiving service runs.
While it switches to a newer installed syq, `receiving_switch` has `to` (the
new build), `phase` (`waiting` until nothing is in progress, `switching`,
`login` until a syq command run in a terminal tries again, or `failed`), and
`error`.
`provider` reports the same `build` and `switch` for the local SSH
authorization provider when it runs another build or switches.

`authorized_ssh` lists approved account connections, each with `authorizer`,
`requested` (the original selection), `endpoint` (the resolved account and
address), `control`, `connected`, and `closing` (it takes no new sessions and
ends once those running end, as after a switch to a new version); the two
endpoint objects have `user`, `host`, and `port`. When a receiving machine
approved the connection, `authorizer` is that machine's name as a string; for
an SSH authorization provider, it is an object whose `ssh` field holds the
provider endpoint.
`authorized_ssh_errors` lists account records that couldn't be read; the command
then exits nonzero after printing the valid entries.

`persist receive status --json` reports the receiving settings:

| Field | Meaning |
|---|---|
| `profiles` | Every profile's `cwd`, `cwd_explicit`, `root`, `auto_approve_root` (null when every download asks), and `servers` (the endpoints set with `--connection`; empty means all) |
| `settings` | The first selected profile's settings |
| `connections` | One entry for each endpoint's receiving service, described below |
| `provider` | The local SSH authorization service, or null when it isn't running; its `profiles` contain `settings`, `sessions`, and `pending` requests, and `decision_error` reports a failed local approval |

Each `connections` entry includes:

| Field | Meaning |
|---|---|
| `profiles` | The profiles allowed on this endpoint |
| `identity` | The syq build the service runs |
| `busy` | What keeps the service from switching to a new build, described below |
| `started_from` | The syq path the service follows to switch to a new build, when it can |
| `switch` | Its switch to a new build, while it waits for one or after one failed |

`busy` counts `requests` in progress, `pending` approvals, and `accounts`, the
open account connections the switch waits for. Of those, `accounts_in_use`
have a session running; the rest can't tell and count until they close.

`syq persist receive pending --json` prints the requests waiting for approval,
from receiving connections and the local SSH provider. Each has `id`, `from`,
`expires_at` (Unix seconds), `notification`, and, when present, `command`: the
requesting syq command, one displayed argument per element. The other fields
depend on the request:

| `kind` | Request | Fields |
| --- | --- | --- |
| Absent | Copy to this machine or an approved destination | `destination`, `permission`, `max_bytes`, `max_entries`, `max_delete`, `preserve_permissions`, optional `warnings` |
| `command` | Command on this machine | `argv`, `cwd`, `permission` |
| `ssh` | SSH account access through a receiving connection | `destination`, `permission`, `reusable`, optional `account` |
| `provider_ssh` | SSH account access through an ordinary SSH provider login | `destination`, `permission`, `provider_account` |
| `source` | Read selected source paths for a copy | `source`, `scopes`, `permission`, `max_bytes`, `max_entries` |
| `send` | Send files from this machine to the requesting server | `paths`, `permission`, `max_bytes`, `max_entries` |
| `storage` | Storage access | `description` |

`destination`, `paths` and `scopes` (the selected source paths) are display text, as the prompt shows them:
each path is quoted, and a destination is the place the copy writes, such as
`/data` for another server's `~//data`.

`warnings` lists what a copy lets the server do beyond copying plain files, as
display text that completes "The server …", for example
`can delete up to 3 files or folders anywhere in the destination`. It is absent
or empty when there is nothing to warn about.

`account` contains `profile`, `source`, and `destination`. Each account
identity has an `endpoint`, trusted SHA256 fingerprints in `host_keys`, and an
optional `trusted_host` lookup name. `provider_account` instead contains
`profile`, `provider`, and `destination`; its provider identity has `user` and
`receiver_identity`, the fingerprint of the provider's receiving identity, not
an SSH host key or a verified requesting machine.

The `command`, `argv`, and `cwd` strings are escaped for display; don't run
them as shell input. `ssh` and `provider_ssh` requests grant
[full account access](security.md#ssh-account-access), whatever `command`
shows. Don't treat an unknown kind as a copy request.

## Remembered account permissions

`syq persist receive permissions list --json` prints an array of objects with
`id` and `permission`; pass the ID to `persist receive permissions remove`.
Both take `--pscope PATH` to select the authorizing scope.

Permissions approved through receiving contain `profile`, `source`, and
`destination`, and those for an SSH authorization provider contain `profile`,
`provider`, and `destination`, with identities as in
[Connection status](#connection-status). There is no `kind` field; tell them
apart by `source` or `provider`. Removing a remembered
permission doesn't close a connection that already authenticated. See
[account permissions](persistence-reference.md#account-permissions).

## Retry failed mapping entries

Keep the original manifest, the fresh results file and the **actual exit
code** together. In a shell, save `syq_status=$?` immediately after `syq cp`.
If the shell exits on failure, start with `syq_status=0` and append
`|| syq_status=$?` to the copy command. A missing terminal record, a mismatch
with the exit code or a stopped or refused run leaves no reliable subset
to retry.

For a partial pathname copy (exit 23), install the [Python SDK](python.md)
and save [retry_mapping.py](https://github.com/greaber/syq/blob/master/sdk/python/examples/retry_mapping.py).
It prepares a new manifest without running syq. It checks every failure
against the original source and destination paths, kind, expected hash and
destination metadata. It keeps the original order and optional fields.
If you omitted the kind, the script leaves it out. A failed lookup can
report a file before syq knows the source type. Check the type in the
preview after restoring access to the source.

For example, suppose the original copy used `--mapping big.ndjson -C src
--into backup --results r.ndjson`. After investigating the errors and
fixing their causes, prepare the retry and preview it. Use fresh filenames
in a private directory outside the copy trees. The script uses temporary
space there to check for repeated destinations and needs hard link support
to publish the finished file without overwriting an existing one.

```sh
python3 retry_mapping.py --exit-code "$syq_status" big.ndjson r.ndjson retry.ndjson &&
  syq cp --mapping retry.ndjson -C src --into backup --dry-run -v --results preview.ndjson
```

The script stops if a failure is marked `retryable: "no"`, lacks a source
(for example a restricted receiver's report), has conflicting outcomes or
leaves any error unaccounted for. For example, an S3 result can include
a prefix absent from the mapping. The script requires an exact path
match and stops if adding prefixes to another entry could produce the
same source and destination.

`unknown` means you must judge whether another attempt makes sense.
If the script stops, inspect the whole run
and preview the original mapping again. Never pipe a partial list into a
live copy.

Check the preview's exit code and final result. A successful preview
still leaves the failed entries to copy. Before a live retry, review the
entries and reuse the original endpoints, source base, destination and
copy options. Results alone cannot reconstruct these. Never prune from
a subset. Use a fresh results file for each attempt.
