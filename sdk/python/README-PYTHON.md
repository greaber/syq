<a id="syq-for-python"></a>
<a id="python-sdk"></a>
<a id="guide-and-examples"></a>

# Python

The `syq` package runs syq from Python. Copy, list, remove, and reorganize
files, and get typed results and events back, with a synchronous or asyncio
client. The [operations reference](https://greaber.github.io/syq/python-operations.html)
lists every argument.

<a id="preview-a-copy"></a>

## Install

The [syq package on PyPI](https://pypi.org/project/syq/) supports Python 3.10+
on Linux and macOS:

```sh
python -m pip install syq
```

Prebuilt wheels include the matching syq executable, also available as the
`syq` command in the Python environment.

On Linux, `pip install --user syq` puts the `syq` command in `~/.local/bin`,
the same place the
[standalone installer](https://greaber.github.io/syq/install.html) uses. If
you use both for the same account, whichever you ran last replaces the
other's command; a virtual environment avoids that.

<a id="try-a-copy"></a>

## Copy files

Copy a directory named `data` into `backup`, producing `backup/data`:

```python
import syq

result = syq.cp("data", into="backup")
print(result.files_transferred, result.bytes_transferred)
```

To copy just its contents, use `srcs_in`:

```python
result = syq.cp(srcs_in="data", into="backup")
```

Arguments use the command-line names, with underscores for hyphens and a
trailing underscore on Python keywords such as `from_` and `as_`. The
[copy guide](https://greaber.github.io/syq/copy-files.html) explains the
options.

## Copy over SSH

Use `to` for an SSH destination.

```python
syq.cp("data", to="user@server", into="/backup")
```

Use `from_` for an SSH source.

```python
syq.cp("report.csv", from_="user@server", cwd="/exports", into="downloads")
```

Pass both `from_` and `to` to
[copy between servers](https://greaber.github.io/syq/remote-to-remote.html).

## Preview changes

Pass `dry_run=True` to preview a copy or removal; the result counts the
planned changes:

```python
preview = syq.cp("data", into="backup", dry_run=True)
print(preview.files_transferred, preview.bytes_transferred)
```

## Mirror a directory

`prune=True` removes extra entries anywhere under `staging` after a
successful copy. Here `staging` must already exist. Preview first, then
omit `dry_run=True` to copy. If more than 100 deletions are planned,
syq blocks all of them, even if some files have already been updated.

```python
result = syq.cp(
    srcs_in="build",
    into_existing="staging",
    prune=True,
    max_delete=100,
    dry_run=True,
)
print(result.deletions_planned)
```

## Filter with expressions

`where` selects source files, and `copy_if` decides which files the copy may
create or update:

```python
syq.cp(srcs_in="project", into="backup",
       where='src.kind = "file" and src.size >= 1MiB',
       copy_if='not dst.exists or src.mtime > dst.mtime')
```

See [Select entries with expressions](https://greaber.github.io/syq/expressions.html)
for the fields and operators.

## Move files

Preview a move before changing the source or destination.

```python
preview = syq.mv("data", into="archive", dry_run=True)
print(preview.renames_planned, preview.files_transferred, preview.entries_planned)
```

Omit `dry_run=True` to move the files. A local rename can move a whole tree
without copying files, and Tigris renames objects that stay in their bucket.
Otherwise syq copies first and removes sources only
after a successful copy. Read `result.entries_kept` even on success. A file
that changed during the move may still be at the source.

If the call raises `syq.SyqOperationError`, check `error.result.copy_status`
and `error.result.removal_status` separately. After a successful copy and a
failed removal, [move what is left](https://greaber.github.io/syq/commands/mv.html#moving-what-is-left)
so you keep any newer contents. See the [move reference](https://greaber.github.io/syq/python-operations.html#mv).

## Remove files

```python
result = syq.rm(src_dir="old-output", root="/srv/jobs", dry_run=True)
print(result.entries_planned, result.selectors_missing)
```

Omit `dry_run=True` to delete the selected tree.
Positional paths and `src` refuse directories; use `src_dir` to remove a tree
or `srcs_in` to empty it. `root` keeps removal inside that directory. Pass
`on="server"` or `on="s3://bucket"` to remove files elsewhere; see
[Remove files](https://greaber.github.io/syq/remove.html).

## List files

Stream matching files and directories locally, on an SSH server, or in an S3
bucket:

```python
with syq.ls("photos", on="s3://backups") as entries:
    for entry in entries:
        print(entry.path, entry.kind, entry.size)

with syq.find("src", where='extension = "rs" and size > 10KiB') as entries:
    paths = [entry.path for entry in entries]
```

See [`syq find`](https://greaber.github.io/syq/commands/find.html) and
[`syq ls`](https://greaber.github.io/syq/commands/ls.html) for options and
[the operations reference](https://greaber.github.io/syq/python-operations.html#find-and-ls)
for `FindEntry` fields.

## Handle failures

A failed copy or removal can raise `SyqOperationError`. For example, after
the first copy above, refuse any existing files. The exception might say
only `syq partial with status 23`. Read `.stderr` for the path and reason
(the last 8 KiB of diagnostics) and `.result` for the status and counts.

```python
import syq

try:
    result = syq.cp("data", into="backup", if_exists="error")
except syq.SyqOperationError as error:
    print(error.stderr.decode(errors="replace"))
    print(error.result.status, error.result.exit_code, error.result.errors)
```

Pass `check=False` to get unsuccessful results back instead. Catch
`syq.SyqError` for any SDK exception. Completed changes are not rolled back.

## Watch events and save results

`on_event` receives records while the operation runs, for example each copied
entry or planned change:

```python
def observe(event: syq.AutomationEvent) -> None:
    if isinstance(event, (syq.TraceEvent, syq.OperationResult)):
        print(event.action, event.dst)

result = syq.cp("data", into="backup", on_event=observe)
```

Events are not kept in the result. To save them as NDJSON, pass a binary
file:

```python
with open("run.ndjson", "wb") as records:
    result = syq.cp("data", into="backup", results=records)
```

## Rename while copying

Create a mapping, change its destination paths, then copy:

```python
from dataclasses import replace

with syq.map(srcs_in="photos") as mapping:
    renamed = mapping.transform(
        lambda entry: replace(entry, dst=syq.RelativePath("archive") / entry.dst)
    )
    result = syq.cp(mapping=renamed, into="published")
```

This puts the contents of `photos` under `published/archive`. Return `None`
from the transform to skip an entry. The mapping remembers where its sources
are, so the same code works with `map(from_="server")` or
`map(from_="s3://bucket")`. A failed transform copies nothing. See
[Rename and reorganize](https://greaber.github.io/syq/mappings.html), or
[Pull and push DVC data](https://greaber.github.io/syq/dvc.html) for a complete
program.

## Generated data and binary streams

Use `open_writer` to send data as you generate it. For example, you can
write an archive to S3 without saving a local copy.

```python
import tarfile
import syq

with syq.open_writer(to="s3://backups", as_="dataset.tar") as output:
    with tarfile.open(fileobj=output, mode="w|") as archive:
        archive.add("dataset", arcname="dataset")
```

`open_reader` reads one local file, SSH file, or S3 object:

```python
with syq.open_reader("dataset.tar", from_="s3://backups") as source:
    while chunk := source.read(65536):
        consume(chunk)
```

Unless you call `commit()` or `abort()` yourself, a writer publishes its
file only when its `with` block exits without an exception. A reader checks
that the transfer succeeded when its block exits, so if you extract files
from a stream, use them only after both decoding and the reader's block
finish successfully. See
[Byte streams](https://greaber.github.io/syq/python-streams.html#byte-streams).

To generate several files in one copy, put producers in a mapping:

```python
from functools import partial

def pack(directory, output):
    with tarfile.open(fileobj=output, mode="w|") as archive:
        archive.add(directory, arcname=directory)

syq.cp(mapping=[syq.MappingEntry(syq.StreamSource(partial(pack, name)), f"{name}.tar")
                for name in ("images", "labels")],
       to="s3://backups", into="dataset")
```

`StreamDestination(consumer)` receives downloaded bytes the same way; see
[Callback mappings](https://greaber.github.io/syq/python-streams.html#callback-mappings).

## Use asyncio

`AsyncClient` takes the same arguments and returns the same results; await
its operations:

```python
import asyncio
import syq

async def main():
    client = syq.AsyncClient()
    result = await client.cp("data", into="backup")
    print(result.files_transferred)

asyncio.run(main())
```

Use mappings and listings with `async with`, without `await` before
`client.map()`, `client.find()`, or `client.ls()`:

```python
async def copy_photos():
    client = syq.AsyncClient()
    async with client.map(srcs_in="photos") as mapping:
        return await client.cp(mapping=mapping, into="published")
```

<a id="custom-executable-override"></a>

## Configure a client

Share a local working directory and timeout across calls:

```python
client = syq.Client(process_cwd="/srv/jobs", timeout=3600)
result = client.cp("data", into="backup")
```

`process_cwd` sets the local working directory, while `cwd` sets the source
base, which can be on a remote host. Pass `timeout=None` to disable the
client's timeout for one call:

```python
result = client.cp("data", into="backup", timeout=None)
```

`Client(executable="/opt/bin/syq")` runs another syq instead of the bundled one;
see
[Compatibility](https://greaber.github.io/syq/python-operations.html#compatibility).

<a id="native-api-reference"></a>

## Run other commands

`run` runs any syq command, such as `rsync` or receiver administration, and
returns its captured output:

```python
result = syq.run(["--help"])
print(result.stdout.decode())
```

To request a command on your receiving machine, use the syq executable you use
for receiving:

```python
import syq

result = syq.run(
    ["exec", "--on", "@laptop", "--cwd", "work/project", "--", "cargo", "test"],
    executable="/path/to/syq",
    timeout=600,
)
print(result.stdout.decode())
```

The receiving machine asks for approval first, and `run` raises if the
command exits nonzero. See
[Run commands on your laptop](https://greaber.github.io/syq/receive.html#run-commands-on-your-laptop).

## Building from source

Installing from a source distribution builds the executable, which needs Rust
and a C compiler. By default, a source build uploads its own executable to SSH
servers, so they must be able to run it. See
[source builds](https://github.com/greaber/syq/blob/master/CONTRIBUTING.md).
