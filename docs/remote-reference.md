# Remote copy reference

This page answers questions about copies between two servers, hostA (the
source) and hostB (the destination). To set one up, start with
[Copy between servers](remote-to-remote.md); [`syq cp`](commands/cp.md) and
[`syq receiver`](commands/receiver.md) list the options.

## SSH configurations

To change how hostA connects to hostB, for example to require a known host
key, edit hostA's SSH configuration for the address hostA is given. Your
laptop's SSH configuration decides hostB's login, address, and port, and hostA
looks up its own configuration under that address, not the name you typed.
HostA checks hostB's host key as described in
[how hostA checks hostB's key](security.md#how-hosta-checks-hostbs-key).

## Enrollment

In syq's default mode, restricted copying, hostB accepts only copies you
signed; see [Copies between servers](security.md#copies-between-servers). The
first copy to a server account sets this up there, once for each of your
machines; this is called enrollment. To do it ahead of time, run
`syq receiver enroll HOST`. Enrollment needs an SSH key or certificate login,
under the account's own name: another name for the same user ID, such as
`toor` for root, is refused. A root account can be enrolled, but its receiver
only serves downloads; it refuses copies that write to the account or that it
would run.

Enrollment adds one line to the server's `~/.ssh/authorized_keys`. Its key,
the entry key, can only start syq's receiver, and its comment,
`syq-enrollment:ID signer TYPE KEY`, names the login key the receiver trusts.
It also installs syq under `~/.local/lib/syq` and keeps state in
`~/.local/share/syq/enrollments/ID`; your machine keeps the entry key in
`~/.local/state/syq/enrollments/ID`. Manage both with `syq receiver` commands
rather than deleting files.

Copies cannot write the account's `~/.ssh` or syq's own programs and state, such
as `~/.local/lib/syq`, `~/.local/libexec`, `~/.config/syq`, enrollment and
receiving state, and the `syq-UID` directory where running copies keep their
sockets (see [Local state](environment.md#local-state)). A copy that puts a
directory's contents into, prunes, or replaces a directory holding one of these
is refused. That includes your home directory, and the temporary directory
itself, such as `/tmp`, because `syq-UID` can be there even when the account
has an `XDG_RUNTIME_DIR`. Copy into a subdirectory instead, or copy named files
or directories into it. A copy from the account reads whatever its command
names, these included, as a login to the account could.

### Which key signs

Your machine signs each copy with the key you logged in with during
enrollment, through your SSH agent or from a key file without a passphrase.
Syq never asks for a passphrase, so load passphrase-protected, FIDO, and
PKCS#11 or PIV keys into your agent. A key added with `ssh-add -h` cannot sign
copies.

- **FIDO keys** need one touch for each copy, and about three when the copy
  enrolls. The receiver also requires a PIN whenever your login would; a PIN
  needs an `SSH_ASKPASS` program the agent can run.
- **Certificates:** the receiver stops accepting copies when the certificate
  expires; the next copy logs in again and records the new one.
- **Other logins** cannot enroll: passwords, keyboard-interactive, Kerberos,
  host-based, and logins that need a second factor. Use
  [account access](persistence-reference.md#account-access) with
  `--auth-from @NAME` instead.

<a id="enrollments-from-older-versions"></a>

### Changing keys and updating syq

When the key syq recorded can no longer sign, for example because you removed
it from your agent after switching keys, the next copy logs in again and
trusts your current key. While the old key can still sign, syq keeps using it;
run `syq receiver enroll HOST` to switch to your current login key now.
`syq receiver list` shows the key each enrollment trusts.

The receiver runs one syq build at a time. After you change builds, the next
copy logs in to update it, so switching back and forth between two builds,
such as a development build and an installed one, logs in after each switch.
A server that connects to the receiver itself, to run or coordinate a copy,
needs the same build as the machine that approves the copy. Otherwise the receiver
refuses the copy and names both builds; update syq on whichever machine is
older. If your laptop's record of the receiver is out of date, for example
after you restore the laptop's state from a backup, a copy between two
servers fails saying that the receiver runs another syq build. Run the copy
again: syq updates the receiver first.

If `syq receiver list` shows an enrollment as `unusable`, this syq can't read
the record your laptop keeps for it, for example because a newer syq wrote it.
Its line in the server's `authorized_keys` still works, so syq won't enroll
that account again, or any account if the record doesn't say which one it's
for, until you clear it. Use or revoke the enrollment with the syq that made
it. Without that syq, delete the line containing `syq-enrollment:ID` from the
server's `~/.ssh/authorized_keys`, then the enrollment's directory on your
laptop, which syq names. If only the directory's owner or permissions changed,
for example after restoring a backup, give it back to your account with mode
0700, and its files mode 0600, instead.

Only `syq receiver revoke ID`, or deleting syq's line from `authorized_keys`,
ends an enrollment. Removing or revoking your login key, certificate, or
certificate authority on the server does not stop copies your key signs, and
neither do options such as `from=` or `expiry-time=` on your key's line, or a
certificate's critical options, such as `source-address`.

## Limits and unsupported options

A restricted copy may make up to 100 million entries and write up to 8 TiB of
file data by default; change these for one copy with
`--receiver-max-entries N` and `--receiver-max-bytes SIZE`. Entries are the
changes the copy asks hostB to make: files written, directories, links and
special files created, metadata changes, and deletions. Each counts when hostB
accepts the request for it, even if hostB then finds nothing to change, and
one sent again after a dropped connection counts again; under
`--copy-metadata=hardlinks` (`-H`), a multiply linked file counts even when
nothing changes, and each of its names may. The copy must start within 24 hours
of authorization and finish within seven days of it.

A copy between two servers can name up to 1,024 sources, like any copy, but
long paths lower that number. A restricted copy's signed command holds at most
256 KiB, enough for 1,024 paths of about 250 characters. With `--detach`,
`--syq-path` or `--no-bootstrap`, the sources go on the command line of the
server that runs the copy, which holds 128 KiB, or about 90 characters for
each of 1,024 paths.

Restricted copies cannot use `--performance-tuning workers=N` above 128,
and `syq rm` cannot go through the receiver. Use a normal SSH login for those.
To [give way to other traffic](resource-limits.md#give-way-to-other-traffic)
with `--resource-limits nice=N` on a restricted copy between two SSH servers,
choose the data path with `--link` or `--data-via`.
The restricted receiver also cannot use
[`--link-dest` or `--dedupe`](copy-files.md#make-a-snapshot-from-an-earlier-copy).
The approval gives it no access to earlier snapshots.
`--no-tcp-encryption` works, and an approval prompt for such a copy warns that
anyone on the network between the servers can read or change the files; see
[Network security](security.md#network-security).

As in any copy, a symlink in the destination path you give stops the copy
unless you pass `--follow-dst`. With it, hostB follows the links, including
one at the destination itself, wherever they lead, as the account would,
except into its SSH configuration or syq's own programs and state.
`--widen-dirs all` widens nothing above the destination's parent directory,
and can't be combined with `--follow-dst` and `--into`.

With `--if-exists=keep`, a restricted copy leaves existing destination files,
directories, and their metadata untouched, so `--widen-dirs` does not widen
existing directories included in the copy: changes needing owner permissions
there fail while other entries still copy. `--widen-dirs all` still briefly
widens the destination directory itself and its parent when needed to reach or
create it.

<a id="signed-results"></a>

## Results from the destination

HostB reports each change it makes, refuses, or fails, and your machine checks
that hostA passed on every report unaltered. A refusal or failure on hostB
fails the copy even if hostA reports success. Use `-v` for hostB's totals,
`--results FILE` for [automation](automation.md), and `--dry-run --results` to
preview. The reports cannot prove that hostA sent the right files; see
[A compromised source server](security.md#a-compromised-source-server).

## Other authentication modes

When restricted copying does not fit, for example because hostB should pull
from hostA, choose another mode. Each gives the server running the copy
(hostA unless you set `--coordinate-at`) more authority:

| Option | Authority available to the server running the copy |
|---|---|
| `--peer-auth own-credentials` | Credentials already on that server |
| `--peer-auth broker` | Your full destination-account authority, limited to that host and user |
| `--peer-auth full-agent` | Your whole SSH agent, as with `ssh -A` |
| `--rsh COMMAND` | Whatever your supplied SSH command permits |

`broker` needs OpenSSH 8.9 or newer on all three machines, and your laptop must
trust both servers through plain host keys in known_hosts; it does not work with
host certificates alone, `KnownHostsCommand`, or `RevokedHostKeys`. A copy run
by the destination needs one of these modes; for example, to make hostB pull
from hostA with its own credentials:

```sh
syq cp --coordinate-at dst --peer-auth own-credentials --from hostA data --to hostB --into /archive
```

## Data path connections

[Choose a data path](copy-files.md#choose-where-the-data-travels) for
`syq cp` by naming the intermediate machines. Each must run the same syq
build. Name each machine once. The endpoint labels `src` and `dst` are
reserved for `--link`. A link must join two neighbors in source-to-destination
order. You can set each option once on each link.

The default between syq machines is `transport=auto`. Syq tries encrypted
TCP and UDP together. It can choose UDP when a round trip between those
neighbors takes at least 8 ms or TCP doesn't answer. If neither works, syq tries the reverse
direction. This can open a temporary TCP or UDP listener on this machine's
network interfaces. On a link from this machine to its neighbor, syq can
use its existing SSH login if neither direction works.

Use `transport=udp` to require encrypted UDP even on a short link. The
listener must be reachable on a port in the `--tcp-ports` range. Explicit
paths don't use [firewall traversal](server-tuning.md#when-only-ssh-is-open).
Use `transport=tcp` to require encrypted TCP. Both `--no-udp` and
`--tcp-congestion` rule out UDP throughout the path. To require SSH, use
`transport=ssh` on one link or `--no-tcp` throughout. An SSH link between
other machines requires one to reach the other with its own noninteractive
SSH access to the same account that runs syq there. Syq doesn't forward
your agent for this.

Syq authenticates each link before sending file data. Use `-vv` to see
which transport each link starts with. Syq numbers links from 1 at the
source, in the order the data travels.

On an automatic UDP link, syq can keep one TCP connection to the same
neighbor open. If UDP looks throttled, syq tries sending file data over
encrypted TCP and tells you which link is trying it. Traffic in the other
direction stays on UDP. Syq switches back unless TCP is clearly faster.
A link's bandwidth limit applies throughout the comparison.

The machine that made the connection remembers the result for 24 hours
for that link, direction and pair of network addresses. If UDP wins,
syq can skip the next comparison. If TCP wins, syq can start on TCP.
You can still require either transport with `--link`. If an active link
breaks, the copy fails without skipping a helper.

With the default restricted copy between two SSH servers, your machine
logs in to both and to the named helpers. The source still needs the
restricted destination's approval for each copy. With
`--peer-auth own-credentials` or `--rsh` on a copy run by the source, the
source needs its own access to the helpers and the destination.
`--data-via .` uses the invoking machine's logins on the two sides.
It can't enforce `--receiver-max-entries` or `--receiver-max-bytes`, so
syq refuses that combination. Between storage and a server, an SSH link
from `.` starts a separate noninteractive login. These SSH links work
without TCP forwarding.

Use an attached copy. Explicit paths aren't available with `--detach`,
`--peer-auth broker`, `--peer-auth full-agent`, an unencrypted TCP
connection, a URL download, or a copy performed inside one storage service.
A path involving a filesystem on a server needs SSH access.
A receiving machine named as a filesystem endpoint or approving a
filesystem login can't authorize an additional helper. Storage signing
with `--auth-from @NAME` is separate.

## Detached copies

`--detach` keeps the copy running after your command exits, and cannot use
`--results`. It prints the name of a job, such as `hostA:k9v4x`.
[`syq job`](commands/job.md) shows how far it is, follows its log, waits for
it or cancels it:

```sh
syq cp --from hostA --src project --to hostB --into backup --detach
syq job list
syq job log -f hostA:k9v4x
```

Your laptop only has to be connected while the copy starts. If hostA restarts,
the copy ends there, and the list shows it as lost. Run it again, and it goes
on where it was.

A detached restricted copy runs until it finishes, its seven days to finish
run out, or you revoke hostB's enrollment. Your laptop doesn't see hostB's
reports of it, so the log on hostA is the copy's only record, and only as
trustworthy as hostA.

## Authorization selection

With the default `--auth-from auto`, a `syq cp` between the machine you run it
on and one SSH server first tries that machine's own SSH access. If SSH rejects
the login or cannot verify the host key, syq asks the first available
receiving machine, in alphabetical order of name, to approve just this copy.
The approved copy still connects from the machine you run it on, so after any
other SSH error, such as a name that does not resolve, a refused connection or
a timeout, or with no receiving machine available, syq reports the SSH error.
A refusal or failure on the receiving machine ends the copy.

Per-copy approval does not work for an upload to a root login, nor with
`--detach`, `--rsh`, `--syq-path`, `--no-bootstrap`, or other `--peer-auth` or
`--coordinate-at` values, and an approved upload cannot preserve hard links,
ACLs, extended attributes, or access or birth times, or use `--open-noatime`
or `--sparse`. Such copies need this machine's own SSH access. The receiving
machine's copy limits apply, including its `--max-delete` and
`--max-entries`.

The receiving machine sets up the other server's
[enrollment](#enrollment), the destination of an upload or the source of a
download, on the first approved copy, and again after you upgrade syq, over
its own SSH login without prompts; a dry run never sets it up. Its key must
therefore sign without a terminal: in its agent, or an unencrypted key file.
Unless its SSH configuration sets `StrictHostKeyChecking yes`, that login
accepts a host key it has not seen before; see
[how hostA checks hostB's key](security.md#how-hosta-checks-hostbs-key). If it
cannot reach the other server, it goes through the server you run the command
on, whose SSH server must then allow TCP forwarding.

The server you run the command on then logs in to the other server's
restricted receiver itself, with its own SSH configuration, so it must resolve
that server's name and reach its SSH port directly, without a `ProxyJump`. It
checks the host key as
[hostA checks hostB's](security.md#how-hosta-checks-hostbs-key). From then
on, the copy doesn't need the receiving machine, and stops when the command
that started it ends. File data can go over [encrypted UDP](server-tuning.md)
or direct TCP. TCP is encrypted unless the command passes `--no-tcp-encryption`.
The copy uses SSH with `--no-tcp`, when neither direct transport gets through,
or in a [small copy](tuning.md#remembered-connection-counts).

For a download, the source's receiver serves only the files and directory
trees the command names, which the approval prompt shows as the source reads
them: relative paths start in the `-C` or `--root` directory you give, or else
in the source account's home directory. A source given with `--src-non-dir`
allows only that entry; any other source allows the whole tree if it is a
directory. Filters narrow the copy but not what may be read, and with
`--follow-src` symlinks are followed wherever they lead. Descriptor streams do
not work. Approving a dry run allows only a preview: the source lists those
files and compares them with yours by their hashes, but doesn't send their
contents.

For uploads, quoted `~` and `~/archive` mean the destination account's home
directory, and `~//archive` means `/archive`, as with SSH. Use `./~/archive`
for a directory named `~`.

<a id="approved-account-copies"></a>

## Copies between two other servers

To copy from hostB to hostC while working on a third server, select a
receiving machine with `--auth-from @NAME` or an
[SSH authorization provider](persistence-reference.md#ssh-authorization-providers)
with `--auth-from [USER@]HOST[:PORT]`, or save either for one of the servers
(`auto` and `ssh` never ask). The receiving machine or provider asks you once,
applies its copy limits, and sets up or updates the [enrollment](#enrollment)
on each account when needed, over its own SSH logins without prompts, as for an
upload (see [Authorization selection](#authorization-selection)); a dry run
never sets them up. If a receiving machine can't reach hostB or hostC along
its own SSH configuration's route, it logs in through the server you run the
command on, whose SSH server must then allow TCP forwarding and which must
reach that server's SSH port. A provider can't tell which server is asking, so
it reaches both only along its own route, and its prompt names the provider
account instead of your server; see
[provider trust](security.md#ordinary-ssh-authorization-providers). Account
approvals are not used for these copies.

The server you run the command on logs in to hostB's restricted receiver,
which runs the copy and sends file data directly to hostC's receiver. Your
server must reach hostB's SSH port, and hostB must reach hostC's, each with
its own SSH configuration; hostB looks hostC up under the name in your
command. Your server checks hostB's host key, and hostB checks hostC's, as
[hostA checks hostB's](security.md#how-hosta-checks-hostbs-key), also
trusting what the approving machine's known_hosts lists. The copy stops when
the command that started it ends.

The copy supports `--no-tcp`, `--no-tcp-encryption` and `--results`, and your
server checks [results from the destination](#results-from-the-destination).
It does not support `--mapping`, whose contents the approving machine never
sees, `--coordinate-at dst`, `--detach`, `--rsh`, `--syq-path`,
`--no-bootstrap`, or other `--peer-auth` values, and neither login may be
root. As for an upload, a saved choice does not apply to a copy with one of
these options: your server's own SSH access runs it. An explicit
`--auth-from` with one of them is refused.
[Restricted-copy limits](#limits-and-unsupported-options) apply. With
`--coordinate-at local`, file data goes through your server instead, which
then needs
[account access](persistence-reference.md#account-access) to both servers.

## Verification

To compare files on two servers without enrolling either, use
`--dry-run --compare hash --coordinate-at local`. The servers hash their own files and
send your machine hashes, listings, and results, so you can add
`--results FILE`. Syq still installs itself on the servers if needed.
