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
(`x-amz-server-side-encryption-customer-*`, or `x-goog-encryption-*` for Google
Cloud Storage) with `--s3-header`, since reads need them too. Tigris ignores such
keys and would store objects that anyone with access can read without them. So syq
doesn't copy anything to Tigris with the `x-amz-` headers, if it recognizes the
service by its own address. Google also takes
other headers of its own, such as `--s3-header 'x-goog-user-project: PROJECT'`
for a bucket whose readers pay. See [S3 copies](tuning.md#s3-copies) for
concurrency and part sizes.

Uploads to AWS, and parts of them, carry the header `Expect: 100-continue` from
2 MiB on, as AWS answers sooner then. Their contents follow at once.

Syq needs a service that accepts HTTP/1.1. Over HTTPS it can also
[share HTTP/2 connections](tuning.md#s3-copies) for small objects.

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
instead: `--s3-region aws=us-east-1 --s3-region r2=auto`. A bare value may
end in `=`, as a base64 secret does. Write the prefix out for a value that
itself starts like `PREFIX=`, as in `s3=abc=def`.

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

With the default of 10, one request can keep retrying for several minutes if the
service stops answering. A request other than an upload counts as failed, and is
retried, when the service sends nothing for 60 seconds; a copy inside the
service, or the request that completes a multipart upload, may take 10 minutes
to answer. The service may take any time to answer an upload in a single
request, except for some [new files](#late-uploads). That one is retried if its
connection is dead, for example because your computer changed networks. That can
take a quarter of an hour to notice; if you don't want to wait, interrupt the
copy and rerun the command. If the service accepts a connection, but doesn't go
on to set up encryption within a second, syq opens another one beside it, or
several one after another. A transfer that keeps making progress has no time
limit. If 8 requests in a row still fail, syq stops; rerun the command once the
service is back. If the service refuses requests (HTTP 429 or 503), syq first
gives it about a minute to answer any other. That time grows with the number of
retries. In an upload or a download, one object that the service can't store or
read doesn't stop the others by itself, however many parts it has.

syq sends a part of a multipart upload again if the service has all of it, but
doesn't answer for four times as long as usual, and at least 30 seconds. It
waits up to 20 minutes if it doesn't know yet what's usual, and on the last try.
It also sends a part again if none of its data moves for 5 minutes. If the
service never answers, the copy fails after about 40 minutes to a little over an
hour, or after several hours if it usually takes minutes to answer.

Some proxies take parts whole and send them on slowly. If one needs more than 20
minutes for all parts that are on their way, [fewer requests at
once](tuning.md#s3-copies) help.

If requests keep failing for about 10 seconds and none succeeds meanwhile, syq
says so on stderr, with how many it is trying again and the last error. It does
the same if they wait for a [local port](tuning.md#s3-copies).

```text
syq: no S3 request has succeeded for 10 s: 32 failed and are being tried again. Last error: a connection was refused
```

It also says so if the other end of the connection has confirmed all data of the
uploads, and only the answers are missing. Then the service may be slow, or a
proxy on the way to it, or the answers are late on their way back:

```text
syq: no S3 request has succeeded for 10 s: all data of 1 upload was sent and confirmed, but there is no answer yet
```

syq can't be sure of that on macOS, through an SSH helper, or while a slow
connection is still sending. It then tells you once large uploads have waited a
minute for an answer. After one of these messages, you see another only if the
copy gets further and then stops once more, and no more than five in all.
`--quiet` turns them off.

With `--stats`, the copy ends with a line such as `stalled: 41 s` if it stood
still like that. It adds up the time of all such stalls, but not of waits for
uploads that may still have been on their way. The
[results](automation.md#result) have it as `stalled_ms`.

A few requests can be much slower than the others, for example on a crowded
network. At the end of a download, connections that have nothing left to do
fetch part of what the slowest requests still lack. Before that, syq only
replaces a request that takes several times as long as usual and would hold the
copy up. This usually adds a few dozen requests to a large copy, and up to a few
hundred if many run at once. A few percent of the data can come twice. Over a
very uneven connection, the number of requests can nearly double. If you limit a
copy to a few objects at a time, syq can add requests at the end of each of
them.

If an upload would end up waiting for a slow request, syq sends it again. That
starts its part over, or its file if that takes only one request. At the end of
the upload, the slow attempt carries on as well. If the request sends a whole
file, the attempt that is first to send everything counts. For a part, it is the
one that is answered first. So syq also sends a part again if the service has all
of it and takes much longer than usual to answer. An upload can send up to an
eighth more data that way. If the service then can't complete it with one of
these parts, syq sends them again, twice at most.

<a id="late-uploads"></a>

Now and then, a service has all of a file but never answers. If a copy to AWS,
Cloudflare R2, Google Cloud Storage or Tigris only waits for such files, syq may
send them a second time: after four times as long as usual, and at least a
second, or after 5 seconds if it doesn't know what's usual. If there's still no
answer, the file counts as failed after as long as a [part](#retries), and the
usual retries follow. With `--s3-retries 0`, it fails for good.

A service far away can also hold some files up, by taking only little of them at a
time over a new connection. If a round trip takes 20 ms or more, syq sends such
files a second time once all files are under way, and then mostly over a
connection that has carried a file before. That can save a second at the end of a
copy. The attempt that is answered first counts, and syq ends the other one.

This is only for files that the destination doesn't have and that take a single
request, with the default, `--if-exists update`. They must have at least 64 KiB,
unless they're among the few small files that syq [sends without asking
first](#filesystem-differences). It needs Linux, and isn't used with
`--copy-if`, `--as-new`, `--into-new`, `--auth-from`, an SSH helper, or headers
of your own for Google. All other files wait for their answer without a limit.

An upload that syq sends again, for example after a broken connection, can
arrive twice, and the second time after the copy. It then replaces what someone
has stored there since, or brings back an object that someone has deleted.

These second attempts hardly add to that, as syq tells the service to store such
a file only if nothing has its name (`If-None-Match: *`). Tigris checks that
reliably only within one region. If something has the name by then, which can be
the first attempt, syq may send the file once more without that condition and
replace it, like any object that was there before. A versioned bucket keeps one
more version.

There is no limit for second requests that help a file without an answer. What
files and parts otherwise send twice stays within an eighth of the data, plus
one file or two. Some services charge for these requests, and they don't count
as retries. Nothing is sent beside another attempt with `--s3-retries 0` or a
bandwidth limit, nor with a fixed [request count](tuning.md#s3-copies), apart
from files that are held up, within that count.

When a service refuses requests because there are too many (HTTP 429 or 503),
syq finds how many it accepts, keeps to about that many, and tries a few more
from time to time. If it keeps refusing only some objects, the others usually go
on meanwhile. A fixed [request count](tuning.md#s3-copies) doesn't adapt, so
leave it automatic for a service that does this.

### Listing large prefixes

Before copying or removing a prefix, for `--prune`, and for `syq find` without
`--depth`, syq lists the keys under it; a copy from an AWS bucket to another
bucket can [list while it copies](#large-prefixes).

A page of a listing shows up to a thousand objects. For a prefix with more, syq
lists several ranges of keys at the same time, also if they are all in one
directory. With a million objects that can take seconds instead of minutes, above
all from far away. Syq guesses from the names it has seen where a range could
start, so it sends more list requests than there are pages: about three times as
many for ten thousand objects, and a third more for a million. Names that are
hard to guess can take more.

A download of one prefix whose directory does not exist yet at the destination
starts with the first objects that the service lists, while syq lists the rest.
If the listing then fails, or shows a name that no file can have, the download
stops with an error and keeps the files it has copied. Other downloads list
everything before they copy anything, as do those from directory buckets of AWS
or with `--prune` or `--auth-from`, and `syq mv`.

Ranges rely on the order in which a service lists keys. So syq uses them only
for AWS, Backblaze B2, Cloudflare R2, Google Cloud Storage, Tigris and services
that run Ceph, which it recognizes from their first answer. It checks the order
as it goes. If something does not fit, it warns you and lists the prefix again
by directory. Only AWS documents the order. For the others,
`--prune` lists the source once more by directory before it deletes anything,
which takes longer for a directory with many objects. If that shows one of them,
syq deletes nothing and the copy fails.

Listings are divided by directory for other services, with `--ignore`, for
directory buckets of AWS, and for `syq find` with a pattern, with `--limit` or on
Cloudflare R2. So are those of a copy with `--prune` and `--auth-from`, unless
AWS has the source. When a bucket policy allows listing only the requested prefix and
denies narrower prefixes, copies and removals then list one page after another.
`syq find` does the same if nothing has printed yet; otherwise it fails and tells
you to rerun with `--performance-tuning s3-requests=1`.

Each answer to a listing says whether more keys follow. If a service leaves
that out, syq can't tell whether it has seen every key. Unless it can find out
in another way, it then fails and deletes nothing. A copy to a bucket can
usually do without the listing of its destination: it asks about each object
instead, and with `--prune` it reports an error and doesn't prune.

## Upload and download

Preview uploading `photos` under `s3://backups/laptop/photos/`.

```sh
syq cp photos --to s3://backups --into laptop -nv
```

Remove `-nv` to copy. A successful preview doesn't prove you can write
to the bucket. A single-file upload can even preview successfully when
the bucket doesn't exist.

To download that directory into `restored/photos`, preview the reverse copy.

```sh
syq cp --from s3://backups laptop/photos --into restored -nv
```

Use `--srcs-in` for a directory or prefix's contents. See
[Copy files](copy-files.md) for placement and filtering.

To copy between buckets in the same service:

```sh
syq cp --from s3://backups --srcs-in laptop --to s3://archive --into laptop
```

For removal examples, see [Remove files](remove.md#on-another-machine).
Read [Versions and deletion](#versions-and-deletion) before deleting versioned
objects.

### One file or a prefix

Choose one of these two placements. The path in a bucket URL is a
**prefix**, even if it looks like a filename. This upload would create
`s3://backups/final.txt/notes.txt`.

```sh
syq cp project/notes.txt --to s3://backups/final.txt -nv
```

To create exactly `s3://backups/final.txt`, put the key after `--as`.

```sh
syq cp project/notes.txt --to s3://backups --as final.txt -nv
```

To fetch one file from the [first project upload](index.md#send-the-same-project-elsewhere),
separate the filename from the prefix. This would create `pulled/notes.txt`.

```sh
syq cp --from s3://backups/backup/project notes.txt --into pulled -nv
```

To check the whole upload, [`syq diff`](commands/diff.md) with
`--compare hash` can use a hash stored with an object, and downloads objects
[without one](integrity-checking.md#comparison), such as most large files. Use
`--compare hash,rehash` to read the current bytes of every object whose size
matches. Downloads can incur charges.

```sh
syq diff project --to s3://backups --into backup --compare hash,rehash
```

## List objects

[`syq find`](commands/find.md) lists keys as paths, and
[`syq ls`](commands/ls.md) lists one level:

```sh
syq ls --on s3://backups
syq find --on s3://backups laptop/photos --long
syq find --on s3://backups -C laptop --where 'path glob "photos/2026-*/**"'
```

`syq ls --on s3://backups/typo` lists the prefix `typo/`, so a misspelling
can give an empty listing and success. `syq ls --on s3://backups typo`
looks up the name and reports a missing path if neither an object nor a
directory exists.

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
[Listing large prefixes](#listing-large-prefixes)). It prints them as they arrive,
in any order; add `--sort path` to sort them. A `path glob` or `path =`
condition joined to the rest of `--where` with `and` limits requests to the
prefixes that can hold a match, such as `laptop/photos/2026-*/` rather than all
of `laptop/`, unless an earlier condition could fail (such as arithmetic on a
field or reading stored object metadata like `mtime`). When `--where` rules out
directories, a `path` pattern can also skip unmatched subtrees in a recursive
listing. On S3 directory buckets whose names end with `--x-s3` or `--xa-s3`,
`syq ls` and `--depth` can also show a prefix that holds only an in-progress
multipart upload.

Conditions on `path`, `name`, `extension`, `size`, `s3_last_modified`,
`etag`, `storage_class`, a directory's `kind`, and whether `kind` is `"dir"`
use the listing alone. Tag conditions send a tagging request for each object
and need `s3:GetObjectTagging` permission. User metadata and stored Unix
fields, including whether the object is a file or a symlink that syq stored,
need a HEAD request for each object the listed fields haven't ruled out, as
do `--include` `kind`, `mtime`, `mode`, `uid` and `gid`. `--long` and the
default `--json` fields do not need a HEAD request on their own; without one,
objects (including symlinks) print as files and directory markers as
directories. Without `--s3-region`, syq also asks AWS where the bucket is,
with one HEAD request for the bucket itself.

<a id="metadata-and-integrity"></a>
<a id="overwrites-and-recovery"></a>

## Filesystem differences

- With `--open-noatime`, syq asks to read files for upload without changing
  their access times. With [`--sparse`](copy-files.md#times-and-sparse-files),
  syq looks for zeros when writing downloaded files, including parts it reuses
  after an interruption. This can save disk space at the cost of scanning
  the data. Both options work with a file on an SSH server. Objects still
  contain all the bytes of a file, including zeros.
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
  too. When updating an entry in place, the receiver keeps its current owner
  or group if it lacks permission to set the stored one. If only the group
  differs on a symlink, syq keeps the original link unless a replacement
  can take the stored group. A replacement file can belong to the receiving
  account. A mapping that explicitly sets an owner or group requires that
  change to succeed. Changing an existing object's metadata rewrites it. See
  [Copies between S3 buckets](#copies-between-s3-buckets). Special files are
  unsupported.
- **Unchanged files:** A file whose size and time match those of its object
  counts as unchanged. If only the times differ, syq compares the contents. If
  they are the same, it leaves the file and the object as they are, with their
  times; add `--copy-metadata=mtime` to make these match. Otherwise it copies
  the file again.

  To compare, syq uses the hash it stored with the object, or else a checksum
  or MD5 that the service reports. With `--auth-from`, only the stored hash
  counts. If there is none of these, it copies the file again. That is so for
  objects uploaded in parts without a stored hash, unless the service reports a
  checksum, and with some kinds of encryption. Large files that syq uploads
  usually have no [stored hash](integrity-checking.md).

  Comparing takes reading the file. On Linux, syq reads a large file of yours
  on ext4, XFS, Btrfs or ZFS again only after it changed, or while a program has
  it open for writing. Elsewhere, and in a new container, each copy reads it. To
  avoid that, copy once with `--copy-metadata=mtime`: after that, the times
  match.

  Syq doesn't need a request for each file to find this out. It goes by the
  bucket listing, and by what earlier copies on the same machine found. This
  changes how long a copy takes, not what it does. There is one exception: if
  syq hasn't seen an object before, it takes a symlink's object for a file's if
  the target ends in a line break and the file has the same contents. Copies
  with `--auth-from`, `--compare hash`, `--integrity-checking`, `--copy-if`,
  `--only-existing` or any `--if-exists` other than `update`, and `syq mv`,
  look at each object. So does the first repeat after an upload with
  `--copy-metadata`.

  To save time over long distances, a repeated copy of a directory with 500
  objects or more asks for its directories' listings at the same time. On AWS,
  Backblaze B2, Cloudflare R2, Google Cloud Storage, Tigris and services that run
  Ceph, it also asks for several parts of a large directory at the same time. It
  sends up to one LIST request for each 250 objects, or two where the
  directories' names have little in common, instead of one for each 1,000. The
  first repeat of a download on another machine can send up to 30 more, and so
  can the first copies between two directories of one service.

  A small upload to AWS, Cloudflare R2, Google Cloud Storage or Tigris, of up to
  64 files with up to 2 MiB in all, doesn't ask first what is there. It tells the
  service to refuse a file if something has its name, and then copies the refused
  ones as usual. So nothing is replaced unseen, but if the files are there
  already, syq has sent them in vain. To avoid that, it does so only for names
  that this machine hasn't sent before, starting an hour after its first upload to
  the bucket. `~/.cache/syq/s3-sent/` holds 8 bytes for each name. Copies with
  `--prune`, `--auth-from`, `--copy-if`, `--only-existing`, `--compare size`, a
  bandwidth limit, or any `--if-exists` other than `update` always ask first. So
  do `syq mv`, and copies to Google with headers of your own.

  Since it goes by the listing, a repeated copy doesn't notice an object that
  someone else replaces after syq has listed it, or that the listing doesn't
  show as replaced yet; the next copy does. If someone else stores the same
  contents with other metadata within seconds of syq's own upload, later copies
  can miss that too. In a Google bucket with a hierarchical namespace, they can
  also miss new metadata after someone has renamed one folder to the name of
  another. That takes a file with the same name and contents in both folders,
  which Google created in the same microsecond. A repeated copy doesn't report an
  object that you may no longer read while it stays the same. Once it changes, a
  download reports it.
  An upload replaces it if your file changed. What syq remembers is in
  `~/.cache/syq/s3-seen/`, which holds 120 bytes per object and the names of
  some directories and objects, and which you can delete.
- **Updates:** `--if-exists=keep`, `error` and `error-if-different`, `--as-new`,
  and `--into-new` also keep an object that another program creates during the
  copy, but don't protect a whole prefix. Syq asks your storage service to write
  each object only if nothing is there. Whether and how reliably it checks that
  is up to the service, and can differ between uploads and copies inside the
  service, within or between buckets. Without the check, syq's object replaces
  the other one. If an upload gets no answer and its retry finds an object, that
  can be syq's own. `error-if-different` then [compares it as
  usual](copy-files.md#choose-which-existing-files-to-update). `keep` keeps it,
  but fails for a stream, whose contents may not be stored. The others fail with
  an error that says so. See [New objects on Google Cloud
  Storage](#new-objects-on-google-cloud-storage) for what is different there.
  Backblaze B2 has no way to create a file only if nothing is there yet, so syq
  refuses these options there. `--if-exists=update-if-older` compares stored
  file times, falling back to S3 Last-Modified, which is the upload time rather
  than the file's age. `--in-place` is unsupported.
- **Updates that look first:** `--if-exists=update-if-older`, `--copy-if` and
  `--only-existing` decide by what is there. On AWS (general purpose buckets),
  Cloudflare R2, Google Cloud Storage and Tigris, syq then only writes if the
  object's contents haven't changed since. If another program was faster, syq
  looks and decides again. So `update-if-older` keeps what is newer by then, and
  `--only-existing` doesn't bring back a deleted object. If the object keeps
  changing, the file fails. Syq doesn't notice if only the object's metadata has
  changed, such as the stored file time. It also can't protect an update of only
  the tags. Tigris checks reliably only within one region. On Google, this
  doesn't work for files that are sent in parts, or with headers of your own. It
  doesn't work on other services, nor for [descriptor
  copies](#descriptor-copies). With `--auth-from`, nobody may be left to sign
  for a second attempt. Then that file fails, and the next copy decides about
  it.
- **Recovery:** A rerun can resume interrupted uploads and downloads, and
  [copies between buckets](#resume-a-copy-between-buckets). If someone has
  deleted or replaced the object since a large upload began, AWS and Backblaze
  B2 complete the upload but don't show it. So syq looks for the object at the
  end of a resumed upload, and uploads the file again if it isn't there. Your
  key must allow reading it, or listing it unless another machine signs the
  requests. Before it removes a source, `syq mv` does this for each large
  object. On Backblaze B2, and on services that could do the same with smaller
  objects, it also does this for each one that took more than a second. Where
  another machine signs, the file fails instead, and a rerun uploads it. A
  resumed download needs room for a second copy of its `.syq-s3-*.partial` file;
  to start over instead, remove the partial or run [`syq
  clean-partials`](commands/clean-partials.md) on the destination. That also
  removes what a killed copy leaves of small objects, and of others it had begun
  in the last 10 seconds, all of which start over. If you abandon an upload,
  remove its unfinished parts with provider tools or a lifecycle rule.

### New objects on Google Cloud Storage

`--if-exists=keep`, `error` and `error-if-different`, `--as-new` and
`--into-new` protect existing objects on Google Cloud Storage as they do
elsewhere, but large files take another way there. Google can't check that an
object is new when an upload in parts ends. So syq uploads such a file under a
temporary name beside its own, `.NAME.syq-tmp.` and 16 characters. Then it
copies the object to its name, which takes a moment whatever the size, and
deletes the temporary one.

- Your keys must also allow reading and deleting objects. If syq may not delete
  the temporary object, for example because the bucket has a retention policy, it
  names it in a warning.
- Google charges for the temporary object as for any that you delete: for 7 days
  unless you change how long the bucket keeps deleted objects. In the Nearline,
  Coldline and Archive classes, it charges for the minimum storage duration, and
  for the copy as if you read the object.
- If syq is stopped right before the end, the temporary object can stay. Delete it
  yourself if a repeat of the upload doesn't.

With `--auth-from`, the last steps of such a large file need signatures after the
upload. So syq asks you to keep the machine that signs connected, and reports
**storage authorization ready** only when the last of these files is complete.

<a id="copy-between-buckets-or-prefixes"></a>

## Copies between S3 buckets

Copies between buckets with the same prefix run inside the service, so both
buckets must use the same endpoint, region, and credentials. To copy between
services, give the buckets different prefixes; see
[Copy between services](#copy-between-services). New or changed copies keep
the source's user metadata, content headers, and tags. To update these on
objects whose contents already match, select them with `--copy-metadata`,
along with `mtime`, `permissions` or `ownership` if you need them:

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
Last-Modified time, and a new version in a versioned bucket. On Google Cloud
Storage, only an object that was uploaded in parts or composed of others gets
them. For the rest, the old metadata is gone. The object keeps its storage class
and encryption settings unless `--s3-header` or `--s3-write-header` overrides
them, but loses its ACLs, Object Lock settings, and custom KMS encryption
contexts.

New uploads and bucket copies use the provider's storage and encryption
defaults unless overridden with `--s3-write-header` or, for bucket copies,
`--copy-metadata=storage-class`. A storage-class header takes precedence over
`--copy-metadata=storage-class`. Copying a storage class can affect storage
costs and require restoring an archived object first.

Syq compares objects without downloading them. With `--compare size`, regular
objects of the same size count as unchanged. With a digest such as
`--compare hash` (BLAKE3), matching objects need a stored hash of that
algorithm at both ends; large files that syq uploaded
[may have none](integrity-checking.md#comparison). For `--compare sha256`,
matching full-object SHA-256 checksums from the provider also count. Otherwise
syq copies the object again, or reports an error with
`--if-exists=error-if-different`. Server-side copies do not support
`--hash-or-copy`, payload checks, or expected hashes.

Within one service, by default and with `--only-existing`, syq lists both sides
and leaves each object as it is that has the size and ETag of its source and was
written after it. It asks about the others, such as large objects that the
service gave another ETag when it copied them. A later change on either side, or
one that the listings don't show yet, shows in the next copy. If the hash that
syq stored with one of the two is wrong, that goes unnoticed; `--compare hash`
compares these hashes and copies the object again. Syq also asks about each
object with `--copy-metadata`, `--where`, `--compare` with a digest,
`--auth-from`, a mapping, or `--if-exists` set to `update-if-older`, `error` or
`error-if-different`. Without these options, syq may not notice if the
destination has the same contents as another kind of object, written after the
source, such as a file in place of a symlink, or if you may no longer read an
object that has not changed.

Inside AWS (general purpose buckets), Cloudflare R2 and Tigris, syq copies an
object of more than 128 MiB in parts of 32 MiB or more at the same time, which
takes much less time than a single request, but some 34 requests for each GiB.
The copy has another ETag then. If syq is killed meanwhile, the parts stay until
you remove them with provider tools or a lifecycle rule. An object of up to 5
GiB takes one request all the same if:

- AWS says that it has annotations, which a copy in parts loses. For this, your
  key must allow `s3:ListObjectAnnotations`, and
  `s3:ListObjectVersionAnnotations` in a bucket that keeps versions. If it
  doesn't, syq uses one request for each object, and says so. Larger objects
  lose their annotations.
- Another tool has uploaded it, since syq could not tell later that a copy with
  another ETag has the same contents.
- You use `--compare sha256`. A single request keeps the kind of checksum that
  the service stores with the object, such as a SHA-256, and a copy in parts can
  have another or none.
- You use `--performance-tuning s3-part-size=5G`. With a smaller size, syq
  copies every larger object in such parts without asking for annotations. Such
  a copy fails if the service refuses parts, for example because your key may
  not use the encryption key of the bucket to decrypt.

Inside Google Cloud Storage, syq copies an object of any size in one request,
which can take too long for a very large one between two locations or storage
classes.

With `--if-exists=keep` or `--only-existing`, listings show what is there, also
between services. Syq then skips an object without asking about it, or its
source, if it is there with `keep`, or if it is missing with `--only-existing`.
It still asks about an object before it writes it, unless a copy between
services finds the destination empty when it starts to copy. So `keep` also
keeps what someone else has created since the listing, and `--only-existing`
does not make anew what someone has deleted. Because of the shortcut:

- You get no error for a skipped object if you may not read it or its source, if
  the metadata that syq stored with either is damaged or in a newer format, or
  if the source has vanished or changed its size since it was listed. So with
  `--prune`, which deletes nothing after an error, syq then goes on to delete.
- A listing can be a moment old. So a copy can skip an object that someone has
  just deleted, or with `--only-existing`, just created. The next copy doesn't.
- In the [results](automation.md), `files_unchanged` also counts the symlinks
  among the skipped objects.

Syq asks about every object if you may not list the destination, or if you add
`--where`, `--copy-if`, `--auth-from`, `--s3-version-id` or a mapping. So does
`syq mv`.

### Large prefixes

A copy from an AWS general purpose bucket to another bucket copies while it
lists, so the memory it uses does not grow with the number of objects. With
`--prune`, when the destination is such a bucket too, it also holds the keys
it is going to delete. Because copying starts before the listing ends, a
problem the listing meets later, such as an object and a prefix with the same
name, stops a copy that has already copied the objects before it. Nothing is
deleted in that case.

Other copies between buckets list everything before they copy, and hold
every key. Among them are copies from other storage services, copies to them
with `--prune`, `syq mv`, copies to directory buckets, and copies with
`--auth-from`, `--prune-before` or `--s3-version-id`. A copy with `--mapping`
lists no source at all.

### Copy a mapping between buckets

Most copies between buckets read their [mapping](mappings.md) while they
copy, from a file or from an open descriptor (`--mapping-fd 0` for stdin).
Their memory use stays bounded as the mapping grows. Some modes, including
`--into-new`, need the whole mapping in memory, as described below.
Syq sends no listing request to the source bucket.

The machine where you start a copy between services reads the mapping.
It can send the entries to a helper while signing for both services.
For example, with two configured storage prefixes, you can run

```sh
syq cp --from weststore://bucket --root photos --mapping picks.ndjson \
  --data-via west --data-via east --to eaststore://backup --into chosen
```

Here `west` plans the copy and reads the objects. It sends their contents
to `east` for upload. Keep the machine where you started syq connected.
Include `--data-via .` between the helpers to have that machine plan the
copy and carry the object data too.

Use helpers you trust. The [signing limits](security.md#storage-authorization)
cover all of `photos` for reading and all of `chosen` for reading and writing,
including keys absent from `picks.ndjson`. A bucket without a path gives
access to the whole bucket on that side.

Give each entry its object's `size` and no `kind`, and syq plans the copy
from the mapping alone; any other entry costs an extra HEAD request. `--where`
and `--copy-if` can rule an entry out by its `size` and `s3_last_modified`
without a request, and test an entry that passes again against the object
itself when it is copied.

A mapping can be older than the objects it names. An object that no longer
has the size its entry gives is copied as it is now, and one whose path has
become a directory is copied as its marker. One that is gone fails, and the
others still copy.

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
another. Give each part its own mapping file. Otherwise identical copies
between services on one machine share a record of
[unfinished large objects](#resume-a-copy-between-buckets) when they use
the same `--mapping` filename or both use `--mapping-fd`, even with different
descriptor numbers. Only one copy at a time can use that record.
Mapping lines made from any other list with sizes, such as an S3 Inventory
report, work the same way.

Syq reads a mapping file through once before it copies anything, so a
malformed line refuses the run, and it checks a mapping of up to 65,536
entries whole, as [other copies do](commands/map.md#mapping-restrictions). In
a longer one, or one over 64 MiB read from a descriptor or pipe, it notices two
entries with the same destination, or an entry beneath another entry's file,
only within 65,536 entries of each other; further apart, both are copied and
the one copied last stays. A problem found after the copy has begun stops it:
the objects already copied stay, and the others are not copied.

Some copies still read the whole mapping into memory and look up every entry
before they copy, such as copies to a directory bucket or copies with
`--auth-from` or `--into-new`. So does a copy within one bucket, unless its
source path (`-C` or `--root`) and its destination path are both named and
neither is the other or lies inside it.

### Resume a copy between buckets

A copy that [copies while it lists](#large-prefixes) need not list its prefix
from the start when it is run again after being interrupted: by Ctrl-C or a
signal, by a storage service that stopped answering, or by a listing that
failed part way. The same command, run again, says where it goes on:

```text
syq: resuming after "logs/2024/03/17.gz": an earlier run of this copy finished every source key up to it, and this run does not look at them again
```

An object that failed before the interruption is copied again, and every
object after that key is compared again. The keys before it are not looked
at, so a change made to them since the first run waits for the next complete
copy. A copy that reaches the end of its listing starts at the first key next
time, even when some objects failed.

Only a copy of one prefix resumes this way. Copies with `--prune`, copies
from several sources, copies to a new destination (`--into-new`, `--as-new`)
and previews with `--dry-run` always start at the first key. So does a
command that differs in anything that decides what is copied or written: the
buckets, their endpoints, profiles, long-term access keys or headers, the
ignore rules, `--where`, `--copy-if`, `--compare`, `--if-exists`,
`--copy-metadata`, and the part size.

A [copy between services](#copy-between-services) also resumes the large
objects that were in flight. Syq keeps both records in `~/.cache/syq/s3`;
without a cache directory it can write, it says so once and copies without
saving its progress. Only one copy with the same settings uses the saved
progress at a time: started while another is running, a copy that resumes
from a key stops with an error, and any other copy between services fails
each large object.

### Copy between services

When the buckets have different prefixes, as in
`--from s3://data --to r2://backup`, each service gets its own credentials,
endpoint, region, retries and request limit, and syq copies each object
through the machine where it runs:

```sh
syq cp --from s3://data/logs --to r2://backup/logs
```

The data crosses that machine's network twice but never touches its disk, and
at most 1 GiB of it is in memory at once. `--resource-limits s3-requests=N`
limits both services' requests together. An object that changes during the
copy fails rather than mixing versions.

An object larger than 16 MiB, or than the part size you set with
`--performance-tuning s3-part-size=SIZE` (at most `1G`), is copied as a
multipart upload. When you interrupt the copy, or such an object fails for a
reason that may pass, such as throttling that outlasts the retries, its
upload stays at the destination, and running the same command again uploads
only the parts the destination lacks. If the source object or what the copy
would write has changed, the rerun aborts the old upload and starts the object
again. An upload left by a command that you give up or change, such as with
another part size, is not found again: remove its parts with provider tools or a
lifecycle rule.

The destination keeps the source's user metadata and content headers; tags
and storage class are copied only when selected with `--copy-metadata`.
Backblaze B2 doesn't store tags, so with `tags` selected, copying an object
that has tags to B2 fails. Google Cloud Storage stores neither tags nor website
redirects, so syq refuses to copy there with `tags` or `website-redirect`
selected. Syq also stores its own metadata with each object:
the source's, or for an object without it, the source's Last-Modified time as
its modification time. It checks the data against a hash the source stores,
and with `--integrity-checking transfer=ALGORITHM` each request also sends a
checksum of what it writes for the destination to check.

By default, a rerun compares objects without reading them. Matching sizes and stored
modification times count as unchanged, as do syq's stored hashes or the
provider's whole-object checksums. ETags don't count, since services need not
compute them alike. An explicit `--compare` mode works as for copies within
one service. Copies between services don't support `--auth-from`.

If a mapping gives an [expected hash](integrity-checking.md#expected-hashes),
syq checks the whole file before publishing the object. On resume it rereads
the source ranges for parts already uploaded and sends them again only if it
can't verify that the saved parts contain those bytes. When a comparison
finds a match, syq reads the current destination to check its contents before
keeping them. If that check fails, syq copies the file again when the
existing-file policy allows it. Dry runs and entries skipped by policy
don't check the hash.

Two prefixes can name one bucket, when their endpoints reach the same service.
Syq then refuses source and destination keys that overlap, as for buckets with
one prefix. The endpoints or bucket names may not show it, as when a
service has a public and an internal address or a bucket has an alias. Then
`syq mv`, `--prune` and `--prune-before` refuse to delete objects that both
sides turn out to have in common. They can't tell with `--auth-from`, or if you
may not list one of the two.

## Use an SSH helper close to storage

Use [`--data-via`](copy-files.md#choose-where-the-data-travels) to make
storage requests from a server that can reach the service with low latency.
This can help with many small files over a long-distance connection. The
helper shares one connection to syq across many requests and can open
multiple connections to storage. syq can send several small reads or
buffered uploads together over the long connection. Each object keeps
its name and contents and still has its own request to storage.

The extra login and forwarding work can make a short copy slower.
Without a path, syq keeps its usual direct connections.

```sh
syq cp --from s3://bucket/photos --data-via nearby --into photos
syq cp --srcs-in photos --data-via nearby --to s3://bucket/photos
```

The helper must be able to resolve and reach the service endpoint and
verify its HTTPS certificate. Keep your credentials where you run syq, or
use [`--auth-from @NAME`](#authorize-from-your-laptop) for the storage
operations it supports. The machine next to the service sees the signed
requests, including any extra headers, and the object contents. Use a
trusted machine. Customer-provided encryption key headers aren't supported.

For a copy between [two services](#copy-between-services), you can
name a machine near each one. The following example uses two configured
prefixes, `weststore` and `eaststore`.

```sh
syq cp --from weststore://bucket/photos --data-via west --data-via east \
  --to eaststore://backup/photos
```

With this path, `west` runs the transfer and `east` handles requests to
the destination. The machine where you start syq signs for each service
separately. The helper sends batches for signing while earlier replies
are still on the way. Keep the signing machine connected during the copy.
Include `--data-via .` at
the appropriate point if you want data to travel through it too.
A server-side copy within one storage service has no data path to configure.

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
reports **storage authorization ready**, `NAME` may disconnect. A download can
start copying before then.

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
(`x-amz-server-side-encryption-customer-*` and Google's `x-goog-encryption-key*`)
are refused; run syq on the server to copy with such a key.

These copies do not support `--detach`, `--mapping`,
[stream mappings](stream-mappings.md), or the options for copies between two
servers (`--coordinate-at` and `--peer-auth`). To set up TCP or use a
custom storage prefix here, name an [explicit data path](#use-an-ssh-helper-close-to-storage).
`syq rm` and copies that also name a second server or a receiving machine
(`@NAME`) as a filesystem endpoint cannot run through a server this way.

## Authorize from your laptop

Add `--auth-from @NAME` to an S3 `cp` or `rm` command on a server to use
credentials on a connected [receiving machine](receive.md#set-up-receiving).
`--s3-profile` selects a profile there:

```sh
syq cp results --to s3://my-bucket --into runs \
  --auth-from @laptop --s3-profile storage
```

Approve on your laptop, then wait for **storage authorization ready** before
disconnecting, even if a download is already copying. The prompt lists the
paths the command covers, including any storage helper. Without a helper,
data travels directly between the server and storage.
Authorization lasts up to seven days, subject to credentials and provider
policies; restarting requires fresh approval. Both machines need the same syq
build. See [Storage authorization](security.md#storage-authorization) for the
scope rules and security implications.

<a id="shell-pipelines"></a>

## Descriptor copies

With `--src-fd` or `--as-fd`, `cp` streams the raw contents of one object,
named by its exact UTF-8 key, without a local temporary file. See
[File descriptors](commands/cp.md#file-descriptors) for examples.

Syq moves a stream in several parts at once and holds them in memory: when
uploading, until each is sent, and when downloading, until your program has
read everything before it. It starts with 8 requests at once and adds more as
long as that makes the stream faster and your program keeps up. The parts of
one stream take up to 256 MiB. The streams of a
[stream mapping](stream-mappings.md) share 256 MiB for each that
`--stream-concurrency` allows, up to 1 GiB in all. They can take more if you
use `--performance-tuning` to set a larger `s3-part-size`, or a number of
`s3-parts-per-object`: there is room for that many parts of each stream, or
four, up to 64 in all or the number you set if it is larger. To use less
memory, set `--resource-limits s3-parts-per-object=N`.

Once syq has read all of an upload's input, it sends late parts
[a second time](#retries), as it does for files. It keeps those parts in
memory until the object is complete. In a mapping, this starts when syq has
read all streams. As an upload may only send an eighth more that way, one of up
to eight full parts usually waits for a late one. With the usual part size, that
is up to 128 MiB.

On Linux, syq keeps this within half of the memory that is available when it
starts, including under a container's limit (cgroup v2). With little memory, a
stream uses fewer requests at once and can be slower. However little there is,
it takes up to 64 MiB for an upload, and up to 20 MiB for most downloads. A
mapping takes room for one part of each stream and three more, up to the limit
above. Larger parts, or a number of them that you set, can take more. On macOS,
syq does not check how much memory is available.

An upload of unknown length stops at 10,000 parts, which is 156.25 GiB at
the default 16 MiB part size; set a larger
`--performance-tuning s3-part-size=SIZE` before starting a larger upload.
Descriptor copies can't be resumed.

For small callback entries syq can start the next request while a previous
one finishes. With automatic concurrency and local signing, a download
can get the size and first bytes in one request. These uploads and
downloads can hold up to 64 MiB more data
in all, besides the part buffers. When a mapping uses delegated signing
and automatic concurrency with several uploads of unknown length, those
producers can start before **storage authorization ready**. Syq waits to
see which fill a whole part before requesting multipart signatures. Wait
for the ready message before disconnecting.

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

Naming a version needs the `s3:GetObjectVersion` permission. Other downloads need
only `s3:GetObject` to read an object, unless another machine signs the requests
for a versioned bucket, as with `--auth-from` or when you
[copy from a bucket to a server](#copy-between-a-server-and-a-bucket).

A key with no matching version fails. Prefixes, multiple keys and mappings
cannot share a version ID. Inside Tigris, syq copies a version only up to 5 GiB. For Glacier Flexible Retrieval or Deep Archive,
request a restore through the provider and retry after the restore completes.

In a versioned bucket, `rm` and `cp --prune` keep older versions. Use
`rm --s3-all-versions` to permanently remove the selected objects' versions and
delete markers, or `--s3-version-id ID` for one version. Deleting a marker can
reveal an older version. Preview version deletions with `--dry-run -v`. When
deleting an exact directory-marker version, keep the trailing `/` in its key.

On Tigris, permanent version deletion needs a Tigris endpoint
(`t3.storage.dev`, `t3.storageapi.dev`, or under `tigris.dev`). Through a custom proxy hostname it
fails and can add delete markers that hide current objects; remove them with
`--s3-version-id` through a Tigris endpoint.
