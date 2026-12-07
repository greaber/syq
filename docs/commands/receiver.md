# syq receiver

`syq receiver` manages restricted copying, which lets one server
[copy into your account on another server](../remote-to-remote.md) without
being given your SSH access to that account. See
[access management](../remote-to-remote.md#first-copy-and-access-management)
and [enrollment details](../remote-reference.md#enrollment).

<!-- CLI: receiver -->
```text
syq receiver <COMMAND>
```

| Command | Purpose |
|---|---|
| [`receiver enroll`](#syq-receiver-enroll) | Manually enroll or refresh a server account |
| [`receiver list`](#syq-receiver-list) | List this machine's enrollments: active, pending, and any this syq cannot use |
| [`receiver verify-audit`](#syq-receiver-verify-audit) | Check a receiver audit log's hash chain and signatures |
| [`receiver revoke`](#syq-receiver-revoke) | Stop an enrollment's active copies and remove it from both machines |

**Help (also available on subcommands)**

| Argument / option | Meaning |
|---|---|
| `-h, --help` | Show common usage and options |
| `--help-all` | Show all options and details |

<!-- /CLI -->

## syq receiver enroll

Copies enroll an account automatically, so use this to set one up ahead of
time or to refresh it. It installs the receiver for this syq build and trusts
the key you log in with; copies already running continue. With `--co-signer`
and `--required-signers`, copies need signatures from several of your keys;
see [Requiring several keys](../remote-reference.md#requiring-several-keys).

<!-- CLI: receiver enroll -->
```text
syq receiver enroll [OPTIONS] <[USER@]HOST>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<[USER@]HOST>` | Server account, e.g. alice@nas |

**Options**

| Argument / option | Meaning |
|---|---|
| `--co-signer <PUBLIC-KEY-FILE>` | Also trust this OpenSSH public key to sign copies to the account; repeat for more keys |
| `--required-signers <N>` | How many distinct keys, of your login key and the co-signers, must sign each copy [default: all of them]; 1 alone trusts only your login key |
| `--via <ENDPOINT>` | Retry through this SSH jump host if the connection along your SSH configuration's route fails |

<!-- /CLI -->

## syq receiver list

Prints one tab-separated line per enrollment: its ID, `active` or `pending`,
and the account. Active enrollments add the receiver's release and the
fingerprint of the login key it trusts. An enrollment whose record this syq
can't use, such as one a newer syq wrote, is listed as `unusable`, with the
account when its record names one; syq explains each on standard error.
See [Changing keys and updating syq](../remote-reference.md#enrollments-from-older-versions).

<!-- CLI: receiver list -->
```text
syq receiver list
```

<!-- /CLI -->

## syq receiver verify-audit

Checks a [receiver audit log](../remote-reference.md#receiver-audit-log), or a
copy of one in a regular file: each line's form and hash, that it follows the
line before it, and its signature. When the log is intact, it exits with status 0 and prints
`intact: N entries`, then `head: HASH`, the hash the next entry will follow,
then `signed by FINGERPRINT: N entries` for each key that signed and
`unsigned: N entries` when some are not signed. Otherwise it exits with status
1 and names the first line that fails.

<!-- CLI: receiver verify-audit -->
```text
syq receiver verify-audit [OPTIONS] <LOG>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<LOG>` | Audit log, e.g. ~/.local/share/syq/enrollments/audit/receiver.log on the server |

**Options**

| Argument / option | Meaning |
|---|---|
| `--public-key <PUBLIC-KEY-FILE>` | Require every entry to be signed by this Ed25519 key, such as signing-key.pub from the audit directory |

<!-- /CLI -->

## syq receiver revoke

Stops copies running through the enrollment, removes syq's `authorized_keys`
line and state from the server account, then removes this machine's record. If
the server cannot be reached, nothing is removed; run it again later.

<!-- CLI: receiver revoke -->
```text
syq receiver revoke [OPTIONS] <ENROLLMENT-ID>
```

**Arguments**

| Argument / option | Meaning |
|---|---|
| `<ENROLLMENT-ID>` | Enrollment ID printed by syq receiver list |

**Options**

| Argument / option | Meaning |
|---|---|
| `--via <ENDPOINT>` | Retry through this SSH jump host if the connection along your SSH configuration's route fails |

<!-- /CLI -->
