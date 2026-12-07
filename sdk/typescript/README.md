# syq for Node.js

Use Node.js 24 or later on Linux or macOS with a syq executable on `PATH`.
Import the TypeScript source directly from the checkout. For example, save this
as `preview.mts` at the repository root and run `node preview.mts`.

```ts
import { Client } from "./sdk/typescript/index.ts";

const syq = new Client();
const run = syq.copy({ src: ["README.md"], into: "backup", dryRun: true });
for await (const event of run) {
  if (event.type === "trace") console.log(event.action, event.dst);
  if (event.type === "result") console.log(event.files_transferred);
}
process.stderr.write(run.stderr);
```

`copy(options, signal?)` and `rm(options, signal?)` stream automation events.
`ls(paths?, options?, signal?)` and `find(paths?, options?, signal?)` stream
entries with a string `path`. Options use camel case, so `--src-dir` becomes
`srcDir`. Repeatable options accept a string or an array. The clients own the
results descriptor. Use a file path for a mapping manifest.
See the [command options](../../docs/commands/index.md).

The last matching ignore rule wins. The SDK emits `--ignore` and `--ignore-from`
in the order of the `ignore` and `ignoreFrom` properties, preserving the array
order within each. Put rules in one ignore file when they need to interleave.

Iterate to completion to establish success. The iterator's `stderr` property
holds the last 8 KiB of diagnostics, including transport fallback warnings.
Copy and removal yield their terminal `result` after checking the schema-4
stream and the process exit code.
A failed command throws `SyqError`, with `exitCode`, the last 8 KiB of
`stderr`, parsed `errors`, and the terminal `result` when available. Breaking
out of the loop or aborting the signal stops the local process group. An
aborted operation throws the signal's reason.

`new Client({ syqPath })` selects the local executable, followed in precedence
by `SYQ_PATH` and then `syq` on `PATH`. The per-command `syqPath` option selects
the executable on a remote host.

Pass well-formed Unicode strings as arguments. A JavaScript string cannot
represent an arbitrary byte filename. Automation events keep the native
`utf-8` or `base64` path tag. Listing a non-UTF-8 filename fails in syq's
JSON mode. Event integers beyond the safe JavaScript number range arrive as
`bigint`. See [automation results](../../docs/automation.md).

Run the tests from the repository root with syq on `PATH` or `SYQ_PATH` set.

```sh
eval "$(scripts/setup.sh env)"
scripts/sync-sdk-api.py --check
node --test sdk/typescript/client.test.ts
```
