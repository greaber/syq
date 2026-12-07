# syq for Go

Use Go 1.20 or later on Linux or macOS with a syq executable on `PATH`.
The module is `github.com/greaber/syq/sdk/go`. To use a local checkout, point
your application's `go.mod` at its directory.

```go
require github.com/greaber/syq/sdk/go v0.0.0
replace github.com/greaber/syq/sdk/go => /path/to/syq/sdk/go
```

Preview a copy and print its planned changes.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    "github.com/greaber/syq/sdk/go"
)

func main() {
    client := syq.Client{}
    opts := syq.CopyOptions{Src: []string{"README.md"}, Into: "backup", DryRun: true}
    result, err := client.Copy(context.Background(), opts, func(e syq.Event) error {
        if e["type"] == "trace" {
            fmt.Println(e["action"], e["dst"])
        }
        return nil
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Fprint(os.Stderr, result.Stderr)
}
```

`Copy` and `Rm` stream automation events. `Ls` and `Find` take a `[]string`
of paths before their options and stream JSON entries. Pass a nil handler to
wait for completion without processing events. Use slices for repeatable
options and a `*uint64` to distinguish an explicit zero from an omitted numeric
option. Empty scalar strings omit the option. The clients own the results
descriptor. Use a file path for a mapping manifest. See the
[command options](../../docs/commands/index.md).

The last matching ignore rule wins. The SDK emits all `--ignore` patterns
in slice order, followed by all `--ignore-from` files in slice order. To mix
patterns and file rules in another order, put them in a single ignore file.

On success each method returns a `Result` whose `Stderr` holds the last 8 KiB
of diagnostics, including transport fallback warnings. Copy and removal deliver
the terminal result after checking the schema-4 stream and the process exit
code. Use `errors.As` with
`*syq.SyqError` to read `ExitCode`, the last 8 KiB of `Stderr`, parsed
`Errors`, and the terminal `Result` when available. Cancel the context or
return an error from the handler to stop the local process group.

`Client.SyqPath` selects the local executable, followed in precedence by
`SYQ_PATH` and then `syq` on `PATH`. An operation's `SyqPath` option selects
the executable on a remote host. Go strings can carry Unix path bytes.
Automation events keep the native `utf-8` or `base64` path tag. Listing a
non-UTF-8 filename fails in syq's JSON mode. Event numbers use `json.Number`.
See [automation results](../../docs/automation.md).

Run the tests from the repository root with Python 3 available and syq on
`PATH` or `SYQ_PATH` set.

```sh
scripts/sync-sdk-api.py --check
(cd sdk/go && go test ./...)
```
