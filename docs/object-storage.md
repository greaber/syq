<a id="copy-to-and-from-object-storage"></a>

<a id="s3-options-and-behavior"></a>

# Use S3 storage

[`syq cp`](commands/cp.md) copies files to, from and between S3-compatible
buckets, [`syq rm`](commands/rm.md) removes objects, and
[`syq find`](commands/find.md) and [`syq ls`](commands/ls.md) list them. Name
the bucket with `--from s3://BUCKET`, `--to s3://BUCKET`, or
`--on s3://BUCKET`; source names and placement options then name keys within
it. The bucket must already exist. `s3://` uses your AWS configuration; other
prefixes, such as `r2://`, name [other storage services](#other-storage-services)
that you configure.

A path after the bucket names a key prefix:

| Endpoint | Same as |
|---|---|
| `--from s3://BUCKET/logs` | `--from s3://BUCKET --srcs-in logs`, or with source names, `--from s3://BUCKET -C logs` |
| `--to s3://BUCKET/logs` | `--to s3://BUCKET --into logs` |
| `--on s3://BUCKET/logs` | `--on s3://BUCKET -C logs` |

So `syq cp --from s3://data/logs --to r2://backup/logs` copies the contents
of `logs` into `logs`. The path can't be combined with the option it stands
for, or with another placement option.

<a id="credentials-and-providers"></a>
<a id="parallelism"></a>

## S3 options

Syq uses your AWS credentials and finds an AWS bucket's region automatically.
These options change that:

| Option | Use |
|---|---|
| `--s3-profile NAME` | Select an AWS profile |
| `--s3-endpoint URL` | Use an S3-compatible service; also accepts `AWS_ENDPOINT_URL_S3` or `AWS_ENDPOINT_URL` |
| `--s3-region REGION` | Set the signing region explicitly |
| `--s3-header 'NAME: VALUE'` | Add a provider header to every request; repeatable |
| `--s3-write-header 'NAME: VALUE'` | Add a header only to requests that create or replace objects, such as storage class or server-side encryption settings; repeatable, and overrides an `--s3-header` of the same name |
| `--s3-directory-markers MODE` | Which directories get 0-byte `dir/` markers when writing to S3: `all` (default), `empty`, or `none` |
| `--s3-retries N` | Retry each request up to N times (0–100, default 10) after a dropped connection, a timeout, a server error or throttling; 0 disables retries |

Each option except `--s3-directory-markers` also takes `PREFIX=VALUE`, which
applies to that prefix's buckets only, and has a matching `SYQ_S3_*`
variable; see [Other storage services](#other-storage-services).

Pass customer-provided encryption key headers
(`x-amz-server-side-encryption-customer-*`) with `--s3-header`, since reads
need them too. See [S3 copies](tuning.md#s3-copies) for concurrency and part
sizes.

## Other storage services

Name any S3-compatible service with a prefix of your choosing, such as
`r2://BUCKET`, and give that prefix its settings in `SYQ_S3_*` variables or
prefixed options:

```sh
export SYQ_S3_ENDPOINT='r2=https://ACCOUNT.r2.cloudflarestorage.com'
export SYQ_S3_REGION='r2=auto'
export SYQ_S3_ACCESS_KEY_ID='r2=KEY_ID'
export SYQ_S3_SECRET_ACCESS_KEY='r2=SECRET'
syq ls --on r2://bucket
```

A prefix other than `s3` uses only its own settings. Nothing from the AWS
environment variables or default profile reaches it, so one command can copy
between `s3://` and `r2://` with different credentials for each. Such a
prefix needs credentials: access keys, or a profile selected with
`--s3-profile r2=NAME`, of which syq reads only the credentials and region; a
profile that takes its credentials from the environment
(`credential_source = Environment`) is refused. Syq refuses a prefix with
neither before sending any request.

| Variable | Option | Setting |
|---|---|---|
| `SYQ_S3_ENDPOINT` | `--s3-endpoint` | Endpoint URL |
| `SYQ_S3_REGION` | `--s3-region` | Signing region |
| `SYQ_S3_PROFILE` | `--s3-profile` | AWS profile |
| `SYQ_S3_RETRIES` | `--s3-retries` | Retries of each request |
| `SYQ_S3_HEADER` | `--s3-header` | Header for every request |
| `SYQ_S3_WRITE_HEADER` | `--s3-write-header` | Header for requests that write objects |
| `SYQ_S3_ACCESS_KEY_ID`, `SYQ_S3_SECRET_ACCESS_KEY`, `SYQ_S3_SESSION_TOKEN` | None, so that keys stay out of process listings | Access keys |

Each entry is `PREFIX=VALUE`, or a bare `VALUE`. Separate a variable's entries
with `|`, as in `SYQ_S3_REGION='aws=us-east-1|r2=auto'`, and repeat an option
instead: `--s3-region aws=us-east-1 --s3-region r2=auto`. A value may contain
`=`; text before the first `=` counts as a prefix only when it is one (a
lowercase letter, then lowercase letters, digits, `+` or `-`) and a value that
does not start with `=` follows, so a bare base64 secret ending in `=` stays
whole. Write the prefix out for any other value that starts like
`PREFIX=`, as in `s3=abc=def`.

For each prefix, a setting comes from the first of:

1. an option naming the prefix, such as `--s3-endpoint r2=URL`;
2. an option without a prefix, when the command names only one prefix;
3. a variable entry naming the prefix;
4. a variable entry without a prefix, for `s3://`, or when the command names
   only one prefix.

For `s3://`, the AWS configuration supplies whatever these leave unset, and
`SYQ_S3_ACCESS_KEY_ID` with `SYQ_S3_SECRET_ACCESS_KEY` replace the AWS
credentials. An option without a prefix is refused when a command names two
prefixes, as is an option naming a prefix the command doesn't use, or two
different values for one prefix. Variables may name prefixes the command
doesn't use, so one shell can configure several services.

Only `s3://` buckets work with `--auth-from` and in
[copies through a server](#copy-between-a-server-and-a-bucket).

### Retries

With the default of 10, one request can keep retrying for several minutes if
the service stops answering. Read and control requests time out after 60
seconds without response headers or body progress (10 minutes for server-side
copy and multipart completion), and retry within that budget; slow downloads
making steady progress, and uploads, have no fixed total duration limit. If 8
requests in a row still fail, syq stops; rerun the command once the service is
back.

### Listing large prefixes

Before copying or removing a prefix, for `--prune`, and for `syq find` without
`--depth`, syq lists the keys under it; a copy from an AWS bucket to another
bucket can [list while it copies](#large-prefixes). On large prefixes, syq may
divide the work into parallel listings, trading extra list requests (typically
up to about a quarter more on large trees) for lower latency.

On AWS general purpose buckets, which document that they list keys in UTF-8
byte order, each of these listings covers a range of keys and relies on that
order. Syq checks the order of the keys it reads, but could not notice a key
returned out of order in a range that another listing had taken over.

`syq map` lists such a bucket in ranges too and still writes its entries in
key order, holding a bounded number of keys however many the prefix has. From
other services it reads one page after another. If the bucket returns keys
out of byte order after all, `map` says so and reads one page after another
when it has written nothing yet; after that it fails, and the entries already
written are not a complete mapping.

When a bucket policy allows listing only the requested prefix and denies
narrower prefixes, copies and removals fall back to a sequential listing.
`syq find` does the same if nothing has printed yet; otherwise it fails and
tells you to rerun with `--performance-tuning s3-requests=1`.

## Upload and download

```sh
syq cp photos --to s3://backups --into laptop
syq cp --from s3://backups laptop/photos --into restored
```

The first command copies `photos` under `laptop/photos` in the bucket; the
second downloads it into `restored/photos`. Add `--dry-run` to preview either
copy. Use `--srcs-in` when you want a directory or prefix's contents instead
of its name. See [Copy files](copy-files.md) for placement and filtering.

To copy between buckets in the same service:

```sh
syq cp --from s3://backups --srcs-in laptop --to s3://archive --into laptop
```

For removal examples, see [Remove files](remove.md#on-another-machine).
Read [Versions and deletion](#versions-and-deletion) before deleting versioned
objects.

## List objects

[`syq find`](commands/find.md) lists keys as paths, and
[`syq ls`](commands/ls.md) lists one level:

```sh
syq ls --on s3://backups
syq find --on s3://backups laptop/photos --long
syq find --on s3://backups -C laptop --where 'path glob "photos/2026-*/**"'
```

A `PATH` that ends with `/` names a prefix. Another `PATH` names the object
with that key if there is one, and otherwise the `PATH/` prefix, as in
copies; `-C` sets the prefix that paths start from. Directories are the
prefixes that keys imply, including empty directory markers. Each prints
once, without a trailing slash, and has no size or times. An object can
share its name with a directory, as an object `a` beside keys under `a/`
does; both print as `a`, and `--long` and `--json` show their kinds.

Listing needs only permission to list the bucket (`s3:ListBucket`).
`syq ls`, and `syq find` with `--depth`, read one directory at a time, with a
request for each thousand entries. `syq find` without a depth lists every key
under the prefix, dividing the work as copies do (see
[Listing large prefixes](#listing-large-prefixes)). A `path glob` or `path =`
condition joined to the rest of `--where` with `and` limits requests to the
prefixes that can hold a match, such as `laptop/photos/2026-*/` rather than all
of `laptop/`, unless an earlier condition could fail (such as arithmetic on a
field or reading stored object metadata like `mtime`). When `--where` rules out
directories, a `path` pattern can also skip unmatched subtrees in a recursive
listing. On S3 directory buckets whose names end with `--x-s3` or `--xa-s3`,
`syq ls` and `--depth` can also show a prefix that holds only an in-progress
multipart upload.

Conditions on `path`, `name`, `extension`, `size`, `s3_last_modified`,
`etag`, `storage_class`, a
directory's `kind`, and whether `kind` is `"dir"` use the listing alone. Tag conditions use `GetObjectTagging` and need
`s3:GetObjectTagging` permission. User metadata and stored Unix fields,
including whether the object is a file or a symlink that syq stored, need a HEAD request for each object the listed fields haven't ruled
out, as do `--include` `kind`, `mtime`, `mode`, `uid` and `gid`; syq sends
those requests in parallel. `--long` and the default `--json` fields do not
need a HEAD request on their own; without one, objects (including symlinks)
print as files and directory markers as directories. Without `--s3-region`, syq
also asks AWS where the bucket is, with one HEAD request for the bucket itself.

<a id="metadata-and-integrity"></a>
<a id="overwrites-and-recovery"></a>

## Filesystem differences

- **Keys and prefixes:** Keys must be relative UTF-8 paths. A source name
  selects the object with that key if there is one, and otherwise everything
  under the `NAME/` prefix; use `--srcs-in` for a prefix's contents. A prefix
  exists when it contains objects, including an empty directory marker.
- **Metadata:** Uploads store each file's modification time, permissions,
  ownership, and symlink target with the object. By default
  (`--s3-directory-markers=all`), copies to S3 write a 0-byte `dir/` marker for
  every directory so empty directories and directory permissions and
  modification times survive downloads. With `empty`, markers are written only
  for copied directories with no selected entries beneath them (decided before
  `--if-exists` or `--copy-if`); with `none`, no markers are written.
  Directories without a marker lose their permissions and modification times on
  download, while existing destination markers for copied directories stay in
  place. Downloads restore symlinks and modification times, using the S3
  Last-Modified time when an object has no stored time; add
  `--copy-metadata=permissions,ownership` to restore permissions and ownership
  too. Changing an existing object's metadata rewrites it; see
  [Copies between S3 buckets](#copies-between-s3-buckets). Special files are
  unsupported.
- **Updates:** `--if-exists=keep`, `--into-new`, and `--as-new` protect
  individual objects against concurrent creation, as far as your storage
  service's consistency allows, but not a whole prefix.
  `--if-exists=update-if-older` compares stored file times, falling back to S3
  Last-Modified, which is the upload time rather than the file's age.
  `--in-place` is unsupported.
- **Recovery:** A rerun can resume interrupted uploads and downloads, and
  [copies between buckets](#resume-a-copy-between-buckets). A resumed
  download needs room for a second copy of its `.syq-s3-*.partial` file; to
  start over instead, remove the partial or run
  [`syq clean-partials`](commands/clean-partials.md) on the destination. If
  you abandon an upload, remove its unfinished parts with provider tools or a
  lifecycle rule.

<a id="copy-between-buckets-or-prefixes"></a>

## Copies between S3 buckets

Copies between buckets with the same prefix run inside the service, so both
buckets must use the same endpoint, region, and credentials. To copy between
services, give the buckets different prefixes; see
[Copy between services](#copy-between-services). New or changed copies keep
the source's user metadata, content headers, and tags. To update these on objects
whose contents already match, select them with `--copy-metadata`, along with
`mtime`, `permissions` or `ownership` if you need them:

| Selection | Source attribute to match |
|---|---|
| `content-type`, `content-encoding`, `content-language`, `content-disposition` | The corresponding content header |
| `cache-control`, `expires` | Cache response headers |
| `website-redirect` | Website redirect location |
| `user-metadata` | All application user metadata, excluding reserved `syq-*` keys |
| `tags` | The complete tag set |
| `storage-class` | Storage class, including for new or changed copies |

A selected attribute absent on the source is cleared at the destination, and
selecting `user-metadata` or `tags` also removes destination-only keys.

Updating anything but tags rewrites the object within S3: it gets a new
Last-Modified time, and a new version in a versioned bucket. It keeps its
storage class and encryption settings unless `--s3-header` or
`--s3-write-header` overrides them, but loses its ACLs, Object Lock settings,
and custom KMS encryption contexts.

New uploads and bucket copies use the provider's storage and encryption
defaults unless overridden with `--s3-write-header` or, for bucket copies,
`--copy-metadata=storage-class`. A storage-class header takes precedence over
`--copy-metadata=storage-class`. Copying a storage class can affect storage
costs and require restoring an archived object first.

Syq compares objects without downloading them. With `--compare size`, regular
objects of the same size count as unchanged. With a digest such as
`--compare hash` (BLAKE3), matching objects need a stored hash of that
algorithm at both ends. For `--compare sha256`, matching full-object SHA-256
checksums from the provider also count. Otherwise syq copies the object again,
or reports an error with `--if-exists=error-if-different`. Server-side copies
do not support `--hash-or-copy`, payload checks, or expected hashes.

### Large prefixes

AWS documents that general purpose buckets list keys in UTF-8 byte order. A
copy from such a bucket lists it in that order and copies while the listing
goes on, so the keys it holds in memory stay bounded however many objects the
prefix has. With `--prune`, when the destination is such a bucket too, it
lists the destination alongside and also holds the keys it is going to delete.

Because copying starts before the listing ends, a problem the listing meets
later, such as an object and a prefix with the same name, stops a copy that
has already copied the objects before it. Nothing is deleted in that case.

Other copies between buckets list everything before they copy, and hold
every key: copies from other services, and with `--prune` copies to them;
`syq mv`; copies with `--auth-from`, `--prune-before`,
`--s3-version-id`, or `--s3-directory-markers=empty` together with `--where`
or `--copy-if`; copies from more than 16 sources or from sources whose
destinations lie inside one another; and copies to directory buckets. A copy
with `--mapping` lists no source at all; see
[Copy a mapping between buckets](#copy-a-mapping-between-buckets).

If a bucket returns keys out of byte order after all, what syq does depends
on whether it has begun to copy. Before any object's copy has begun, it says
so and lists everything before copying instead. After that it stops with an
error: the objects already copied stay, the others are not copied, and
nothing is deleted.

### Copy a mapping between buckets

A copy between buckets reads its [mapping](mappings.md) a line at a time and
copies while it reads, from a file or from `--mapping -`. The memory it uses
stays bounded however long the mapping is, and it sends the source bucket no
listing request, whichever service the source is.

An entry that gives the object's `size`, and no `kind`, is planned from the
mapping alone. Syq sends the source nothing about that object until it copies
it, and then only what a copy that lists the prefix sends: the GET that reads
it for a [copy between services](#copy-between-services), or one HEAD and the
copy request inside one service. An entry without `size`, or with `kind`,
costs one HEAD when it is planned, and a second when no object has its name
and syq looks for a directory marker.

`--min-size` and `--max-size` use the entry's `size`. `--where` and
`--copy-if` use its `size` and `s3_last_modified` to rule an entry out
without a request; an entry they do not rule out is tested again against the
object itself when it is copied, which takes a HEAD. An entry without
`s3_last_modified` is looked up when a filter asks for that time.

A mapping can be older than the objects it names. An object that no longer
has the size its entry gives is looked up and copied as it is now, and one
whose path has become a directory is copied as its marker. One that is gone
fails, and the others still copy. If the storage service rejects the
credentials, region or bucket for each of the first 32 objects the copy
tries, the copy stops there instead of trying every entry.

So one listing can feed several copies. List the prefix once with sizes,
divide the lines, and run each part on its own machine:

```sh
syq map --from s3://data --srcs-in logs --include size,s3_last_modified > all.ndjson

# Four parts of about equal bytes: each line goes to the part with the
# fewest bytes so far.
awk -v parts=4 '{
  size = match($0, /"size":[0-9]+/) ? substr($0, RSTART + 7, RLENGTH - 7) : 0
  least = 0
  for (part = 1; part < parts; part++) if (bytes[part] < bytes[least]) least = part
  bytes[least] += size
  print > ("part-" least ".ndjson")
}' all.ndjson

syq cp --from s3://data -C logs --mapping part-0.ndjson --to r2://backup --into logs
```

The parts share nothing, so they can run at the same time or one after
another. Give each part its own file name: copies between services that run
on one machine with the same `--mapping` name, such as `-`, share one record
of [unfinished large objects](#resume-a-copy-between-buckets), and only one
of them at a time can use it. Mapping lines made from any other list with
sizes, such as an S3 Inventory report, are planned the same way.

Syq reads a mapping file through once before it copies anything, so a
malformed line refuses the run whatever the file's length. A mapping of up to
65,536 entries is checked whole, and nothing is copied from one that is
refused. From `--mapping -` or a pipe, its lines must also take no more than
64 MiB for that. In a longer one, each entry is compared with the 65,536
before it: two entries with one destination, or an entry copied beneath
another entry's file, are found only that close together. Two entries with
one destination that are further apart are both copied, and the one copied
last stays. A longer mapping from `--mapping -` is checked as it arrives. A
problem found after a long mapping's copy has begun stops the copy: the
objects already copied stay, and the others are not copied. A line longer
than 1 MiB is refused, and so is a mapping file whose entry count changes
while it is read.

Some copies read the whole mapping into memory and look up every entry
before they copy: those with `--auth-from`, `--s3-directory-markers=empty`
or `--into-new`, copies to a directory bucket, and the path entries of a
[stream mapping](stream-mappings.md). So does a copy within one bucket,
unless its source path (`-C` or `--root`) and its destination path are both
named and neither is the other or lies inside it: only then can no key be
both read and written, however long the mapping.

### Resume a copy between buckets

A copy that lists and copies at once need not list its prefix from the start
when it is run again after being interrupted: by Ctrl-C or a signal, by a
storage service that stopped answering, or by a listing that failed part
way. While it runs, syq saves the last key up to which every object was
copied or found as it should be. The same command, run again, says which key
that is and starts its listing after it:

```text
syq: resuming after "logs/2024/03/17.gz": an earlier run of this copy finished every source key up to it, and this run does not look at them again
```

An object that failed before the interruption is copied again, and every
object after the saved key is compared again. The keys before it are not
looked at, so a change made to them since the first run waits for the next
complete copy.

Only an interrupted copy leaves a key to go on from. A copy that reaches the
end of its listing forgets the key, even when some objects failed: the next
run looks at the whole prefix again and tries those objects with it.
Otherwise an object that fails every time would keep changes to the keys
before it from ever being copied.

Only a copy of one prefix resumes this way. Copies with `--prune`, copies
from several sources, copies to a new destination (`--into-new`, `--as-new`)
and previews with `--dry-run` always start at the first key. So does a
command that differs in anything that decides what is copied or written: the
buckets, their endpoints, profiles, long-term access keys or headers, the `--ignore`
rules (the rules in an `--ignore-from` file, not its name), `--where`,
`--copy-if`, `--compare`, `--if-exists`, `--copy-metadata`, and the part
size.

A [copy between services](#copy-between-services) also resumes the large
objects that were in flight. Syq keeps both records in
`~/.cache/syq/s3`. Without a cache directory it can write, it says so once
and copies as usual, without saving its progress. Only one copy with the
same settings uses the saved progress at a time: started while another is
running, a copy that resumes from a key stops with an error, and any other
copy between services fails each large object.

### Copy between services

When the buckets have different prefixes, as in
`--from s3://data --to r2://backup`, each service gets its own client, with its
own credentials, endpoint, region, retries and request limit, and syq copies
each object through the machine where it runs. The data crosses that
machine's network twice but never touches its disk, and at most 1 GiB of it is
in memory at once. `--resource-limits s3-requests=N` limits both services'
requests together.

```sh
syq cp --from s3://data/logs --to r2://backup/logs
```

An object of up to one part (16 MiB unless you set
`--performance-tuning s3-part-size=SIZE`, at most `1G`) takes one GET and one
PUT. Larger objects go in parts. Each part's read checks its response ETag
against the source object's first, so an object that changes during the copy
fails rather than mixing versions.

When you interrupt the copy, or a larger object fails for a reason that may
pass, such as throttling that outlasts the retries, the object's multipart
upload stays at the destination. Running the same command again asks the
destination which parts it holds and uploads only the others. It keeps a
part only if the destination lists it exactly as the first run recorded it.
If the source object, the part size or what the copy would write has
changed, or the destination does not let the copy list the parts, it aborts
the old upload and starts the object again. It also aborts the old upload of
an object that now fits in one request or that the destination already
holds. Where the destination refuses the abort, an object that would start
again fails instead and names the upload, so that its parts are not left
behind unnoticed.

A failure that a rerun would meet again, such as a source that changed or a
write the destination refuses, aborts the upload at once, and so does any
failure when syq
[could not save its progress](#resume-a-copy-between-buckets). An upload
left by a command that you give up or change is not found again: remove its
parts with provider tools or a lifecycle rule.

The destination keeps the source's user metadata and content headers; tags
and storage class are copied only when selected with `--copy-metadata`. Syq
also stores its own metadata with each object: the source's, or for an object
without it, the source's Last-Modified time as its modification time. An
object copied in one request also gets the hash of its contents, checked
against a hash the source stores; a larger object keeps the source's hash,
checked as its parts arrive. A resumed upload of an object with a stored
hash reads the parts the destination already holds once more for that
check, without uploading them again; other objects skip those parts
entirely. With `--integrity-checking transfer=ALGORITHM`,
each request also sends a checksum of what it writes for the destination to
check, and a new hash uses that algorithm.

A rerun compares objects without reading them. Matching sizes and stored
modification times count as unchanged, as do syq's stored hashes or the
provider's whole-object checksums; ETags don't count, since services need not
compute them alike. An explicit `--compare` mode works as for copies within one service. A destination object the listing shows absent needs
no HEAD request; an existing one of the same size needs one at each end.
Mappings with expected hashes and `--auth-from` are unsupported here.

Two prefixes can name one bucket, when their endpoints reach the same service.
Syq then refuses source and destination keys that overlap, as for buckets with
one prefix.

## Copy between a server and a bucket

Name an SSH server as the other end to copy between its files and a bucket
without logging in to it:

```sh
syq cp --from server --srcs-in dataset --to s3://bucket --into dataset
syq cp --from s3://bucket --srcs-in dataset --to server --into dataset
```

The copy runs on the server, and file data travels directly between the
server and the storage service, never through the machine where you typed the
command. That machine reads `--s3-profile`, `--s3-endpoint`, `--s3-region`,
and the AWS environment variables, and signs each storage request the server
needs, so the server never receives your credentials. Typing the command is the
approval; there is no prompt. It signs only the bucket, paths, and operations
the command implies; see [Storage authorization](security.md#storage-authorization)
for the exact scope and limits.

When the storage credentials are on a third machine, add `--auth-from @NAME`
to have that [receiving machine](receive.md#set-up-receiving) approve the copy
and sign instead:

```sh
syq cp --from server project --to s3://bucket --into backups \
  --auth-from @laptop --s3-profile storage
```

You approve the request on `NAME`, as for
[any storage authorization](#authorize-from-your-laptop), and `--s3-profile`
selects a profile there. The machine where you typed the command needs no
storage credentials; it logs in to the server with its own SSH access and
relays signing requests and signed URLs between the server and `NAME`. Once syq
reports **storage authorization ready**, `NAME` may disconnect.

The server needs network access to the storage service (with the usual
[CA certificates](security.md#https-certificates) for HTTPS), a roughly right
clock, and the same syq build as your machine, which syq installs for you as
for any copy to a server.

`--dry-run`, `--results`, `-v`, progress and exit codes work as they do for a
copy run on the server itself. Keep the command running: if it ends or loses
its connection, the copy on the server stops. Run it again to continue; the
server keeps the records of interrupted uploads and downloads, and your
machine signs again. Signed requests last up to seven days, or until the
signing credentials expire if sooner (syq says when); a copy that runs longer
fails its remaining files and can be rerun.

Headers added with `--s3-header` and `--s3-write-header` are sent to the
server, so customer-provided encryption key headers
(`x-amz-server-side-encryption-customer-*`) are refused; run syq on the server
to copy with such a key.

These copies do not support `--detach`, `--mapping`,
[stream mappings](stream-mappings.md), or the options for copies between two
servers (`--coordinate-at`, `--peer-auth`, and the TCP options). `syq rm`,
copies between two buckets, buckets named with a prefix other than `s3://`,
and copies that also name a second server or a receiving machine (`@NAME`)
cannot run through a server this way.

## Authorize from your laptop

Add `--auth-from @NAME` to an S3 `cp` or `rm` command on a server to use
credentials on a connected [receiving machine](receive.md#set-up-receiving).
`--s3-profile` selects a profile there:

```sh
syq cp results --to s3://my-bucket --into runs \
  --auth-from @laptop --s3-profile storage
```

Approve on your laptop, then wait for **storage authorization ready** before
disconnecting. The prompt lists the paths the command covers; data travels
directly between the server and storage. Authorization lasts up to seven days,
subject to credentials and provider policies; restarting requires fresh
approval. Both machines need the same syq build. See
[Storage authorization](security.md#storage-authorization) for the scope rules
and security implications.

<a id="shell-pipelines"></a>

## Descriptor copies

With `--src-fd` or `--as-fd`, `cp` streams the raw contents of one object,
named by its exact UTF-8 key, without a local temporary file. See
[File descriptors](commands/cp.md#file-descriptors) for examples.

An upload of unknown length stops at 10,000 parts, which is 156.25 GiB at
the default 16 MiB part size; set a larger
`--performance-tuning s3-part-size=SIZE` before starting a larger upload.
Descriptor copies can't be resumed.

An upload replaces the object only when it completes. If it fails, syq tries
to abort the multipart upload; if that fails too, clean it up with provider
tools. A lost completion response can mean an upload was published despite a
reported failure.

<a id="remove-objects-and-versions"></a>

## Versions and deletion

To download an older version, name one exact key and its version ID. The same
option selects the source version for a copy between buckets.

```sh
syq cp --from s3://my-bucket reports/january.csv --s3-version-id "$version" --as january.csv
```

A key with no matching version fails. Prefixes, multiple keys and mappings
cannot share a version ID. For Glacier Flexible Retrieval or Deep Archive,
request a restore through the provider and retry after the restore completes.

In a versioned bucket, `rm` and `cp --prune` keep older versions. Use
`rm --s3-all-versions` to permanently remove the selected objects' versions and
delete markers, or `--s3-version-id ID` for one version. Deleting a marker can
reveal an older version. Preview version deletions with `--dry-run -v`. When
deleting an exact directory-marker version, keep the trailing `/` in its key.

Syq normally deletes up to 1,000 objects per request. A partial failure lists
the affected objects. If the endpoint rejects batch deletion with HTTP 501,
syq switches to individual requests.

On Tigris, permanent version deletion needs a Tigris endpoint
(`t3.storage.dev` or under `tigris.dev`). Through a custom proxy hostname it
fails and can add delete markers that hide current objects; remove them with
`--s3-version-id` through a Tigris endpoint.
