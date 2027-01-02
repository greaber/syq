# Security

Syq often acts with more authority than the files or machines involved in a
copy. A backup account may read another user's directory, or your laptop may
authorize a copy between two servers. The protections below limit how those
files and servers can use that authority:

- Someone who can change a directory you copy cannot use symlinks or renames
  to redirect syq to other files.
- A server you let copy to another server gets only that copy, unless you
  choose a mode that grants more.
- Servers connected to your laptop act there only as your approvals allow.
- Syq checks the release signature of every executable it downloads.

**They do not keep your existing files secret from a server you copy from.** If
you don't trust it, copy to a new directory or a new name. See
[Copying from a server you don't trust](#copying-from-a-server-you-dont-trust).

Report vulnerabilities through
[SECURITY.md](https://github.com/greaber/syq/blob/master/SECURITY.md).

## Copying from a server you don't trust

**A server you copy from may learn what is in files that are already at the
destination.** Don't count on syq to keep them secret from it. The safe way is to
copy to a place where it finds nothing to compare with:

| Destination | Safe if |
|---|---|
| `--into-new DIR` | Always. Syq stops if `DIR` exists |
| `--as-new PATH` | Always, unless an interrupted copy left a part of the same file beside it. Syq stops if `PATH` exists |
| `--as PATH` | The same, and nothing exists at `PATH`. Other files beside it don't matter |
| `--into DIR`, `--into-existing DIR` | `DIR` has nothing with the names you copy |

```sh
syq cp --from server project --into-new incoming
```

Three things can undo that:

- **Copying what is in a directory straight into `DIR`,** as `--srcs-in` does.
  The server then chooses the names, so it can name any file you have there. Use
  `--into-new`, or an empty directory.
- **What an interrupted copy left.** A later copy of the same file compares with
  its partial file, which is hidden and named like `.FILENAME.syq-tmp.RANDOM`.
  Remove those first.
- **`--link-dest`,** which compares with the files of an earlier copy.

### What the server can learn

To avoid sending what you already have, the machine the files come from can
receive hashes of the existing files. A hash is not the contents, but it lets the
server check guesses: whether you have a file it knows, or which password is in a
small settings file, by trying many.

When the server runs the copy itself, as in a signed copy between servers or one
it sends to your laptop, it chooses what to ask for. It can then also list
everything in the directory that `--into` names, with sizes, times, and other
metadata, and see how much space is free. That goes for dry runs and
`--if-exists=keep` too.

If someone has broken into that server, they may manage to read existing files.
Syq makes that hard: it hashes blocks of 64 KiB or more, or what is left at the
end of a file, and tries to keep the server from mixing its own bytes into a
block of yours to find out the rest. Copies with `--sparse`, and files that
already have holes, do without that last part, which would slow them down. Don't
treat any of this as safe.

Other programs that send only what changed have the same problem. rsync also
sends the server hashes of existing files, and its write-only mode, `rrsync -wo`,
lets the other side ask for hashes of single bytes, which gives the contents
away. rclone sends no hashes, as it doesn't copy parts of files, but a server can
still tell which files you skip because you have them.

### What arrives

The server still chooses what it sends: false contents, any names, symlinks to
anywhere, and programs that are ready to run. Check what arrived before you move
it, and don't run or load any of it unseen.

Uploading to a server you don't trust shows it the files you upload, and which
of its files matched them, but nothing about your other files. Comparing with
it through `syq diff --compare hash` can show it which of its files have a
counterpart of the same name and size on your side.

## Filesystem safety

### Filesystem attacks

People who can change a directory that syq copies from or into, but who do
not control the account running syq, cannot redirect its reads, writes, or
deletions to other files, even by swapping names while the copy runs.
[Limits of path protection](#limits-of-path-protection) lists what this does
not cover.

For example, a user who can change an upload directory that a backup account
copies could swap a subdirectory for a symlink to private files, which a
naive copy program would then read with the backup account's permissions.
Syq keeps directories open and works on their entries through them, so a
renamed directory or a swapped-in symlink does not redirect later operations.
In particular:

- **A remote source tries to escape the destination.** A peer cannot make an
  entry named `../private/key` or `/private/key` write outside the
  destination; syq rejects such names.
- **A directory becomes a symlink during copying.** Syq either continues
  through the directory it already opened or refuses to traverse the link. It
  does not write into the link's target.
- **A new destination is swapped.** When a local copy, one over your own SSH
  login, or a download from S3 creates the directory that `--into` names, it
  checks who owns the one it then opens. If that is another account, the copy
  stops. On a network drive syq knows only the owner that the drive shows, and
  goes on if that does not settle it. Once open, that directory gets the whole
  copy, whatever happens to its name.
- **An entry changes during removal.** If a file selected for removal becomes
  a symlink, removing it leaves the link's target alone. If it becomes a
  directory, syq does not delete that directory's contents.

### Which symlinks are followed?

<a id="relationship-to-rsync-350"></a>

Syq's own commands follow a symlink only in a path you supply, and only when you
ask; links found inside a directory are never followed. (`syq rsync` instead
follows the rule from
[rsync 3.5.0's security design](https://github.com/RsyncProject/rsync/blob/v3.5.0/SECURITY.md#symlink-race-safe-path-resolution):
it follows a link in a supplied path that root or the running user owns. With
`--insecure-links`, which applies to local paths only, it follows any link in
a supplied path except the ones in shared directories described below the
table.)

| Where the symlink appears | Treatment |
|---|---|
| In a source path you supply | Followed only with `--follow-src`. Without it, a link in the path, even a system one such as macOS's `/tmp`, stops the copy. To copy a link you name rather than what it points to, select it with `--src-non-dir` |
| In a destination path you supply | Followed only with `--follow-dst`; without it, a link in the path stops the copy. `--as PATH` replaces a link at its final entry instead of following it |
| Inside a source directory being copied | Copied as a link; its target is not read |
| Inside a destination directory | Not followed. A copied file can replace the link, but a copied directory cannot use it as a directory |

`--follow` enables both. Even then, syq doesn't follow a link that another
user made in a shared sticky directory such as `/tmp`, unless that directory's
owner made it, since such a link could send a copy anywhere you can write.
This is the rule Linux's `fs.protected_symlinks` applies to every program;
syq applies it on every system, also in copies through an enrollment or a
receiving name. See [Symlinks](copy-files.md#symlinks) for examples.

<a id="limits-to-keep-in-mind"></a>
<a id="privileged-copies-and-hard-links"></a>

### Limits of path protection

Path protection stops names from redirecting an operation, also when syq runs
as root, but it does not make every change inside the selected directory
safe. Watch for these risks, especially when syq has more permissions than the
people who can change that directory.

**Existing files and their other names.** Syq replaces an existing file by
renaming a new one over its name, so another name for the old file, or anyone
who has it open, keeps the old contents. `--in-place=update`
(`syq rsync --inplace`) instead writes into the existing file, so anyone who
has it open sees the new contents; syq does that only when it gives no one
access the copy would not, and replaces the file otherwise (see
[In-place writes](copy-files.md#in-place-writes)).

Syq changes an existing file's metadata in place only when that cannot affect
another name or grant privileges, and otherwise replaces the file (see
[How syq changes existing files](commands/cp.md#how-syq-changes-existing-files-and-directories)).
So a hard link planted in the destination never takes the copy's metadata, and
root never gives a file another user planted there another owner, group, or
privileges. The exception is access times copied with `--copy-metadata=atimes`,
which are set in place on all of a file's names. Narrowing permissions in place
does not cut off someone who already has the file or directory open.

An `--as-fd` output is written, and given any copied metadata, through
whatever file the descriptor refers to, without these checks.

**Permissions supplied by the source.** Copied permissions are only as
trustworthy as the source. `--copy-metadata=permissions` can make a file
writable by everyone or keep its set-user-ID bit, and
`--copy-metadata=ownership` gives it to whatever account the source's user ID
names. As root, that can grant other users access or privileges, so use these
options only when you trust the source's settings.

**Partial files.** Syq writes partial files, and the files `--in-place=new`
creates, only through files it created or opened itself. A symlink or hard
link planted at a partial file's name is never followed or written into; syq
replaces it with its own file. Syq resumes only from a partial file that is
owned by the account running syq and has no other names, and only reads it.
Once it has published the file, it removes such a partial file when no program
has it open for writing, because another copy could still be working on it. A
download from object storage or a URL locks a private record instead, and
removes the partial file that the record names once the new one holds its
contents. A file swapped in during the copy gets none of the copy's data or
metadata, and when syq detects the swap, it reports the file as failed instead
of publishing it.

**Concurrent replacement of directory entries.** Someone who can rename
entries in a directory can swap in a new entry between syq's check and its
removal, so syq removes the new entry instead, and publishing a copied file
can replace another writer's new file. Syq never follows a swapped-in symlink,
but a concurrent writer's changes can be lost. A directory inside the
destination that is swapped for another one can receive what is copied there
afterwards. If this matters, copy into a destination other processes cannot
modify.

**Named pipes.** Swapping an input file for a named pipe just before syq opens
it can discard data the pipe's writer sends. Keep pipes used by sensitive
producers in directories untrusted users cannot modify.

<a id="code-and-transport-integrity"></a>
<a id="encryption-and-authentication"></a>
<a id="tcp-data-connections"></a>
<a id="malformed-or-stalled-peers"></a>

## Network security

Remote copies encrypt and authenticate file data, over SSH and over syq's
direct TCP and UDP connections. Both ends get new keys over SSH for each copy.
Over UDP, syq answers no packet that wasn't encrypted with those keys.
`--no-tcp-encryption` turns encryption off for TCP, and keeps data off UDP, so
anyone on the network can read or alter the traffic, including its
authentication token. Use it only on a network you trust. A restricted
receiver accepts unencrypted TCP only when the signed command passes
`--no-tcp-encryption`; someone on the network can then change what the copy
writes, within what the command allows. Copies to and from your laptop through
a receiving connection always encrypt their data.

On encrypted TCP connections, syq sends data in chunks called records.
Before encrypting a record smaller than 1 KiB, syq pads it to the next
multiple of 16 bytes. This hides the record's exact size. Someone watching
the network can still see when data moves, how much traffic passes and
the sizes of larger records.

Restricted copies can use encrypted UDP in either direction. Each connection
uses the same permissions and counts toward the same limits as it would over
TCP or SSH. Pass `--no-udp` in the command you sign or approve to keep data off
UDP, or `--no-tcp` to keep it on SSH. Choosing TCP congestion control also keeps
data off UDP.

For TCP and UDP, a server lists addresses to connect to, and syq also tries the
server's SSH address. Syq doesn't look up names a server lists, and doesn't
connect to loopback, link-local, or multicast addresses it lists, except
loopback when the server's SSH address is your own machine. If UDP got
through to one of these addresses within the last day, the next copy
[sends its encrypted data there](tuning.md#remembered-connections) without
waiting for an answer first.

An ordinary upload of some small files to a distant server can send some or all of
them, encrypted, before it knows whether UDP gets through. They go to the address
that its SSH login went to, only if syq opened that connection itself, and only once
the login has checked the server and both ends have got the keys over it. If another
machine forwards SSH from that address, it can receive these packets and see their
sizes and timing, but can't read them.

To get UDP through a firewall, syq on the server can send a byte toward
ports the client requests at the IP address its SSH login comes from.
For a receiving connection, that's the laptop's address on that connection,
even if you start the copy in another shell.

If UDP arrives from a different IP address, or syq doesn't know the SSH
address, the client must first reach the server over UDP and return a random
value from the server's encrypted reply. The server can then send a byte
toward other ports at that IP address for this copy. This check applies to
ordinary and restricted copies alike. It shows the client can receive replies
there. On a shared address, another port can belong to a different machine.
Every data connection still needs the copy's keys and permissions.
[When only SSH is open](server-tuning.md#when-only-ssh-is-open) says how to turn
this off or prevent it.

## Downloaded executables

Syq uses a downloaded executable only if it matches a release manifest signed
with the release key built into your installed syq, so a download server
cannot substitute code. This relies on the release signing key, your installed
syq, and the SSH accounts involved staying trustworthy.

Syq downloads official executables, served through `dl.syq.christmas`, for
self-updates, `--use-version`, and helpers on SSH servers, and verifies each
downloaded archive and the executable it unpacks to against the sizes and
SHA-256 hashes in the signed release manifests. Source builds also carry the
release key for `--use-version`. When an SSH server downloads its own helper,
your machine checks the manifests and the archive hash the server reports
before allowing installation, and the server checks the unpacked helper's size
and hash from the signed manifest before running it. If either check fails, or
the download cannot be verified, syq uploads a verified helper over SSH instead.

A release you select with `--use-version` is verified once, when syq stores it
in `~/.local/lib/syq`. Later runs on your machine start it without hashing it
again, but refuse it if its files or directories there are not yours, or if
their permission bits or a macOS access control list let others change them.
Anyone who can write the directories above the store can replace it, just as
anyone who can write `~/.local/bin` can replace syq, so keep them writable only
by you. On SSH servers, syq starts the stored helper without these checks, so
keep `~/.local/lib/syq` there writable only by you too.

Your first installation establishes this trust. The standalone installer checks
both the downloaded archive and the unpacked executable against sizes and
SHA-256 hashes embedded in the script, but not the release signature, so you
trust the script you fetched over HTTPS.
Homebrew installations trust Homebrew and the tap. A source build is trusted
as built, and by default syq uploads that executable as its helper on
servers. See [Install](install.md) for the installation methods.

## HTTPS certificates

Release downloads and S3 connections trust your operating system's root
certificates; syq bundles none and does not check revocation online. Keep the
system trust store up to date; minimal Linux installations may need the
`ca-certificates` package before HTTPS works.

To use a private CA or a restricted trust store, set `SSL_CERT_FILE` to a PEM
bundle or `SSL_CERT_DIR` to a colon-separated list of directories of PEM
certificates. Setting `SSL_CERT_FILE`, even to an empty value, or a non-empty
`SSL_CERT_DIR` replaces the system roots, and syq loads both when both are set.
A missing or empty file or directory does not fall back to the system roots.
Unset both to restore system trust, and restart running syq processes to load
changes. These settings do not affect SSH host-key checks or release signature
checks.

## Copies between servers

When your laptop starts a copy from hostA to hostB, syq's default mode gives
hostA permission for that one copy and nothing more: no private key, no access
to your SSH agent, and no shell on hostB. A compromised hostA can still misuse
that copy; see [A compromised source server](#a-compromised-source-server).

### Destination permissions

The protection has four parts:

1. **A restricted entry point on hostB.** The first copy uses your normal SSH
   login to install syq's receiver and add one `authorized_keys` line, whose
   entry key can only start the receiver, with SSH forwarding disabled. The
   receiver refuses to write or run a copy as root. An enrolled root account
   can still serve downloads, which can read any file on the machine that the
   copy names, and its receiver runs as root, before checking a signature,
   whenever a server that holds the entry key connects.
2. **Only the entry key for hostA.** With each copy, hostA receives the entry
   key and uses it to reach the receiver, checking hostB's host key as described
   [below](#how-hosta-checks-hostbs-key). Syq on hostA deletes the key when the
   copy ends, also when you interrupt it or its terminal closes; only a copy
   killed before it can clean up, for example with `kill -9`, leaves it behind
   in a private temporary directory. The entry key authorizes nothing by
   itself: anyone who holds it, such as a server that was compromised during an
   earlier copy and kept it, still needs a copy you newly signed, and the
   receiver checks that signature before reading the rest of the request. Such
   a server can, however, tie up the receiver's connections, which slows or
   fails new copies until you revoke the enrollment and enroll again. Don't add
   the entry key to any other `authorized_keys` file: hostA holds it, so it
   would gain that access too. Your laptop stores it unencrypted.
3. **A signature on each copy.** Your laptop signs the copy's command, exactly
   as you ran it, with an expiry time, using the key you log in to hostB with.
   The receiver checks the signature, requiring the touch and PIN your login
   needs and, for a certificate, that it has not expired. From the command, it
   works out where the copy may write, whether it may overwrite or delete, and
   its limits, and it enforces them throughout. HostA cannot change the command
   or use it twice, and the signature cannot be used to log in.
4. **Reports from hostB.** The receiver reports each change it makes, protected
   by a key hostB created during setup. Your laptop checks that the reports
   hostA passes on are hostB's, and that hostA left none out, added none, and
   did not cut them short. A [detached](remote-reference.md#detached-copies)
   copy has no reports: its log on hostA is only as trustworthy as hostA.

An enrollment covers the whole account. Each signed command names its own
destination, which can be anywhere the account can write except its SSH
configuration and syq's own programs and state (see
[Enrollment](remote-reference.md#enrollment)). As in any copy, a symlink in
the destination path stops the copy unless the command passes `--follow-dst`,
which follows it wherever it leads, except into those paths; links in the
account's home directory's own path are fine. The receiver does not follow
symlinks below the destination. Because a copy can write a file that
runs code as the account, such as a shell startup file, a signed copy is as
strong as a login. That is acceptable because only your login key can sign one,
and you choose each destination.

On Linux, after checking the signature, a restricted receiver serving a copy's
destination or source also confines itself in the kernel, as defense in depth
on top of syq's own checks. Landlock limits the files it can open, create,
rename, or remove to the approved read-only source paths or the approved
destination directory, along with the few procfs, sysfs, and private socket
paths the receiver uses. When the copy creates its destination, replaces an
exact path, or widens directories, the limit is the destination's parent
instead: for a destination of `~/report`, the whole home directory, so files
beside it, including the account's SSH configuration and syq's enrollment
state, are protected by syq's own checks alone. Landlock also does not limit
changes to an existing file's permissions, ownership, timestamps, or extended
attributes. On `x86_64` and `aarch64`, a seccomp-bpf filter also denies
`execve` and other high-risk system calls the receiver never needs (such as
`ptrace`, `mount`, `bpf`, and `io_uring_setup`).

A restricted source that runs a copy to another server has to start `ssh`,
so it is not confined this way. On older kernels without Landlock, or in
containers that block `PR_SET_NO_NEW_PRIVS` or seccomp, syq continues without
those kernel limits so that copies still work, and reports the sandbox status
when `SYQ_DEBUG` is set. [`syq doctor`](commands/doctor.md) shows what a
machine's kernel offers.

An enrollment outlives removing or revoking your login key on hostB; end it with
`syq receiver revoke`. See
[Changing keys](remote-reference.md#changing-keys-and-updating-syq) for what
does and does not stop a signed copy.

Other modes grant more: `--peer-auth broker` limits authentication to the
chosen host and user but grants that account's full authority, and
`--peer-auth full-agent` exposes your SSH agent as `ssh -A` does. See
[Other authentication modes](remote-reference.md#other-authentication-modes).

### How hostA checks hostB's key

HostA checks hostB's host key with its own SSH configuration, as its own `ssh`
would. It also trusts the keys and host certificate authorities your laptop's
known_hosts lists for hostB, and refuses keys marked `@revoked` there. Your
laptop's `RevokedHostKeys` and `KnownHostsCommand` settings are not passed on;
syq says so when it leaves them out. If hostA's SSH configuration can't take
your laptop's entries, hostA checks hostB without them and syq says so, unless
they revoke a key: then syq refuses the copy. If your laptop trusts hostB only
through a certificate authority and hostB presents a plain key, hostA treats
hostB as unknown.

For a copy between two other servers, the server you start it on checks
hostB's key this way, and hostB checks hostC's, with your laptop's entries for
hostC signed into hostB's copy.

When neither machine knows hostB, nobody can answer a prompt on hostA, so its
default `StrictHostKeyChecking ask` works like `accept-new`: it accepts the key
it sees the first time and checks later connections against it. Your laptop's
own login does the same when it sets up restricted copying for a copy a server
asked it to approve. When you start the copy or `syq receiver enroll` on your
laptop, its login asks you as `ssh` would. Someone who can intercept that first
connection could receive the copy's data and report that it completed, though
they could not use the entry key or the signed copy against the real hostB. For
a copy started on your laptop, your laptop would detect that from hostB's
reports (step 4).

To refuse a host neither machine has seen, set `StrictHostKeyChecking yes` in
hostA's SSH configuration, and add hostB's key to your laptop's known_hosts,
which syq passes to hostA. HostA looks hostB up under the address your laptop's
SSH configuration gives it for a copy started on your laptop, and under the
name in the server's command for a copy a server started. For copies a server
asks your laptop to approve, also set `StrictHostKeyChecking yes` on your
laptop.

### A compromised source server

A compromised hostA can misuse the access a signed copy needs, but cannot give
itself more. Suppose the signed copy lets hostA copy into hostB's `/archive`.

HostA can:

- Supply false contents, names, sizes, or timestamps.
- Set any metadata the copy preserves, such as permissions, ACLs, or extended
  attributes, and with hard links give files in the scope new names.
- Overwrite files where the signed copy permits overwriting.
- Omit a source file and, if pruning is authorized, cause its destination copy
  to be deleted.
- List the files in the signed destination, with their metadata, and get
  hashes of them, as planning and comparing require. That
  [can show what is in them](#copying-from-a-server-you-dont-trust).
- Use up the allowed space.
- Ignore `--where` and `--copy-if`; hostB enforces only the destination, the
  write and deletion permissions, and the limits.
- Stop the transfer or withhold hostB's reports, which fails the copy.
- Have hostB remove syq's leftover partial files beside the files the copy
  writes, as any copy does, even when the copy may not otherwise delete. These
  are files named like `.FILENAME.syq-tmp.RANDOM` that the account owns, that
  have no other names, and that no program has open for writing.

HostA cannot:

- Change the signed destination to write into `/etc` or an SSH configuration
  directory.
- Overwrite existing files, change their permissions, owner, or other
  metadata, or give them new names with hard links when the signed copy
  permits only creating new ones, or delete files without permission. Such a
  copy does not briefly widen the existing directories it includes for
  `--widen-dirs` either.
- Exceed the signed byte, entry, or deletion limits.
- Reuse the signed copy for another copy, use the entry key to start a later
  copy without one you newly signed, even if it keeps the key, or use that key
  to run a shell.
- Forge, alter, or cut short hostB's reports of its changes.

On some filesystems, such as NFS, FAT and exFAT on macOS, and rclone mounts,
a copy permitted only to create new files can still replace a file that
another program creates at the same name while the copy runs, and hostA
controls how long the copy runs.

HostB's account and receiver remain trusted to enforce the signed copy and
report accurately. HostB's reports describe what hostB did; they cannot prove
that hostA supplied the right files, and can accurately report, for example,
that hostB wrote false contents hostA provided.

<a id="file-contents"></a>
<a id="expected-contents-and-corruption-checks"></a>
<a id="consistency-and-durability"></a>

To check contents against a trusted hash, see
[Expected hashes](integrity-checking.md#expected-hashes); for corruption,
consistency, and durability in general, see
[Integrity checking](integrity-checking.md).

## Persistent connections

While a persistent connection is open, any process running as your local user
can use it to reach the server without another key touch or agent approval, even
with receiving off. `syq persist off` closes the default scope's connections,
including receiving; add `--pscope PATH` for another scope.

A server can use a forwarded SSH agent for as long as the connection stays
open, not just while your command runs. The connections that persistence keeps
for later commands therefore forward neither your agent nor the port forwards
in your SSH configuration, and receiving's connection doesn't forward your
agent. An `--rsh` command that asks for forwarding, as with `-A`, gets its own
connection, which persistence doesn't keep.

<a id="after-a-command"></a>

Without persistence, and for such an `--rsh` command, a command's SSH connection
stays open for five seconds after the command ends, so that commands in a loop
don't each log in. The next command uses it only if it would log in to the same
account with the same SSH settings and the same agent, if the files with your
keys and with known or revoked host keys have not changed, and only within a
minute of the login. Until then, changes to your account on the server, such as
a new group, don't apply to it. An interrupted command closes its connection at
once. While the connection is open, your processes can use it as described
above. If your SSH settings forward your agent, the server can use it until the
connection closes. A server that keeps using the agent can hold the connection
open longer, with or without these five seconds.

Unless you use `--no-compress` or an `--rsh` command with options, syq also keeps
running on the server for these five seconds, so that the next command starts
sooner. Commands in a loop can keep two running.

A connection through a jump host or another proxy closes with its command. So
does that of a [stream mapping](stream-mappings.md), and one made with SSH debug
output or a log file, or with SSH settings that forward ports or name a file by
a relative path. To close another connection with its command, add
`--rsh 'ssh -o ControlPersist=no'` if the command takes `--rsh`. Each of its data
connections over SSH then logs in separately.

A copy from or to a pipe can end while more of its logins are under way, also
through a jump host. Each of these connections closes as soon as it has logged
in. Nothing can use it, and it forwards nothing.

Scopes keep separate connections, authorization choices,
receiving profiles, and remembered account permissions, but share your
account's SSH configuration, keys, agents, and receiver identity. They are not
a security boundary between processes running as that account.

## Receivers

With receiving on, servers you have persistent connections to can make these
requests of your machine:

| Request | Approval on your machine |
|---|---|
| Send files to your machine | Required by default; `--auto-approve-root` permits unattended downloads confined to that directory |
| Copy files from your machine | Always required |
| Authorize one copy to, from, or between other servers | Always required |
| Run a command on your machine | Always required |
| Authorize an SSH login to another server account | Required unless this source and destination account pair has a session or remembered permission |
| Use your storage credentials for a transfer | Always required |

Persistence is off by default, and nothing receives while it is off. Once
persistence is on, the default scope receives unless you turn receiving off;
`syq persist receive on` also turns persistence on. A new scope
starts with receiving off. `syq persist receive off` turns receiving off but
keeps SSH reuse.

The prompt shows the server account and the requested command. For copies and
authorizations, that is the syq command the server ran, including options from
its environment variables. A desktop prompt shows where a request writes, and
its warnings, before the files the command names, and lists only three of
those; `syq persist receive pending` lists them all. Paths on
your machine appear with `..` resolved, as syq uses them, except paths a
request reads while following symlinks, which keep their spelling. Your laptop
derives what it enforces from that command and rejects a request that does not
match it, but it cannot prove who typed the command. Approving a copy does not
approve a later command.

The server also supplies any ignore rules and mapping entries read from files
or descriptors (`--ignore-from`, `--ignore-from-fd`, `--mapping`, `--mapping-fd`).
Your laptop does not check their contents. Ignore rules can only narrow a copy.
A mapping can only name destinations inside the approved destination, but
it can set the
permissions, including set-ID bits, the modification times, and the group of
the files it lists, even when the command copies no metadata.

By default, every connected server in a scope can use that scope's enabled
receiving profiles; a profile's `--connection` list limits it to the servers you
name, matched by the name your laptop connects with. All processes in an allowed
server account share this authority, and a different profile name does not
isolate them.

<a id="named-receiving-destinations"></a>

### Receiving files on your laptop

Approving a copy permits the destination, overwrite policy, and limits of the
command shown, and syq enforces them on every filesystem operation. Within
those limits, the server can supply false contents, list the files in the
destination, get hashes that
[can show what is in them](#copying-from-a-server-you-dont-trust), and use disk
space. Like any copy, it also removes
syq's leftover partial files beside the files it writes, even when the copy
may not otherwise delete; these are files named like
`.FILENAME.syq-tmp.RANDOM` that are owned by you, have no other names, and that
no program has open for writing.

By default, copies start in your home directory and are not confined to it;
`syq persist receive on --root DIRECTORY` confines them. Automatic approval
(`--auto-approve-root`) trusts the allowed server accounts to overwrite files
inside its root without asking and, when the profile sets `--max-delete`, to
delete up to that many entries per copy. These copies can also set the
permissions of files inside the root, including set-ID bits and write access
for others, and give them any group you belong to. A copy with
`--widen-dirs all`, or one that replaces the root directory itself, still asks.
Choose an inbox whose contents are not automatically executed or loaded as
trusted configuration, and keep nothing secret in it: those servers can also
[learn what is in it](#copying-from-a-server-you-dont-trust).

Copies to your laptop can't write your `~/.ssh`, or syq's own programs and
state. These include the directory of the `syq` receiving was started from,
such as Homebrew's `bin` directory, because receiving runs a new file there by
itself after an update.

Another client cannot claim your receiving name: reconnecting under it needs
your receiver's private key, which stays on your machine and grants no SSH
login. The server account itself can still change its stored name
assignments.

<a id="sending-files-from-your-laptop"></a>

### Sending files from your laptop

A server can ask for files from your laptop with `syq cp --from @laptop`. The
prompt lists the exact paths it would read and says that they will leave your
laptop. A desktop prompt lists paths outside the profile's directory and hidden
ones first and says how many there are; `syq persist receive pending` lists
them all. Once approved, the server can list and read only those files and
directory trees, with the symlink behavior the command chose, within the
profile's byte and entry limits and, when the profile sets `--root`, only
inside that root: symlinks can't lead out of it, and neither can a directory
replaced while the copy runs. When the command follows symlinks, the prompt
says so, since the files read may then be elsewhere than the paths shown.
Approving a dry run lets the server list and compare those files by their
hashes, but not read them. It cannot write, rename or remove anything on your
laptop. As with copies between
servers, the server can ask for hashes of approved files beyond the data
limit. File data travels over your laptop's receiving connection, as downloads
do, and reads stop when the copy ends or receiving stops.
`--auto-approve-root` never applies: every request asks.

<a id="authorizing-copies-to-another-server"></a>

### Copying between servers

A connected server can ask your laptop to authorize a copy to another server.
Your laptop shows the command, sets up or updates the destination account's
enrollment when needed, and signs the approved copy with your login key. It
gives the server the entry key and what your laptop's known_hosts lists for
the destination. The protection then works as in
[Copies between servers](#copies-between-servers), with the server that asked
in hostA's place, and the destination's receiver also enforces your laptop's
copy limits. Your credentials and signing agent stay on the laptop.

Two things differ. Your laptop does not check the destination's reports
(step 4); the server reports the outcome itself, as for any copy it runs. And
once approved, the copy continues even if your laptop disconnects or stops
receiving, until it finishes, someone interrupts it on the server, or you
revoke the enrollment. The server chooses the contents written within the
approval, and holds the entry key while the copy runs, as hostA does.

A connected server, hostX, can also ask your laptop to approve a copy between
two other servers, from hostB to hostC. Your laptop shows the command once and
signs a copy for each server's receiver: hostC's as above, and hostB's naming
hostC's enrollment, hostC's signed copy, where it writes there, and what your
laptop's known_hosts lists for hostC. HostX then logs in to hostB's receiver
with hostB's entry key and presents both signed copies, and hostB sends the
files directly to hostC. Your login key stays on your laptop.

| Server | Holds | Can | Can't |
|---|---|---|---|
| hostX | Both entry keys and both signed copies, while the copy runs | Start and end the copy, and choose what hostC gets, as far as hostC's signed copy allows | See file data, or change or reuse a signed copy |
| hostB | hostC's entry key and signed copy, while the copy runs | Read the files the copy names, as the hostB account | Send them to any server but hostC, or accept writes |
| hostC | Its own signed copy | Write only what its signed copy allows | Send files |

In more detail:

- HostX receives the copy's progress and hostC's reports, and checks the
  reports as your laptop would. Because it holds hostC's entry key and signed
  copy while the copy runs, it can do what a
  [compromised source server](#a-compromised-source-server) uploading to
  hostC can.
- HostB's receiver checks its signed copy as hostC's does and refuses a hostC
  copy that wasn't approved with it. It follows symlinks only as the command
  says, and only the hostB account's permissions limit what it reads: a
  command that names syq's own files there, or a source symlink that leads to
  them, sends those to hostC like any other file. It holds hostC's entry key
  while the copy runs, as hostA does.
- HostC's receiver also enforces your laptop's copy limits and reports each
  change. Neither signed copy works in the other direction: hostB's can't be
  used as a copy to hostB, and hostC's can't be used to read from hostC.

The copy stops when hostX's command ends, and continues if your laptop
disconnects.

A server can also ask your laptop to approve a download from another server,
hostB, to itself. Your laptop shows the command and each source as hostB will
read it, sets up or updates hostB's enrollment when needed, and signs the
command for hostB's receiver as the copy's source. The server logs in to that
receiver with hostB's entry key, checking hostB's host key as
[hostA checks hostB's](#how-hosta-checks-hostbs-key), and holds the entry key
while the copy runs, as hostA does. The receiver checks the signature as for a
destination, and then reads only the files and directory trees the command
names, with the symlink behavior the command chose, accepts no writes or
removals, and limits the file data, entries, and connections it returns to the
command's and your laptop's limits. A signed download cannot be used as a copy
to hostB, and a copy signed for hostB as a destination cannot be used to read
from it.

Reads are not limited further within the account: a command that names
hostB's `~/.ssh` or syq's own files there, or a symlink it follows to them,
sends those files like any other, as a login to the account could. The prompt
shows the paths, and says when the command follows symlinks and when the
account is root, whose reads file permissions don't limit. The server can also
ask for hashes of approved files; these do not count toward the data limit,
so that limit does not bound what the server can learn from them. Once
approved, the copy goes on without your laptop until it finishes, someone
interrupts it on the server, its signature's seven days run out, or you revoke
the enrollment.

<a id="approved-commands-on-receiving-machines"></a>

### Running commands on your laptop

A command a server runs with
[`syq exec`](receive.md#run-commands-on-your-laptop) runs, once approved, with
your local user's full permissions. It is not sandboxed or confined to a copy
destination.

### Data paths

An [explicit data path](copy-files.md#choose-where-the-data-travels)
lets you name SSH hosts that carry file data. Your usual SSH host checks
apply on login. Syq sets up encrypted links before using the path and
encrypts the data again between the two ends of a chain with intermediate
forwarders. Your SSH logins can set up UDP links between neighbors, including
for a copy that the restricted receiver must approve. These links don't
send packets to open extra firewall ports. A host that only forwards bytes
can observe traffic timing and volume, interrupt a copy, and cause you to
incur transfer charges.

Use machines you trust at both ends of each chain. A helper making storage
requests can read or change the data and see object names, metadata and
signed requests. A signed request can be reused within its scope until it
expires. Treat any additional headers as visible on that helper. Syq doesn't
copy your long-term storage secret to it. A machine running the transfer
between two services can see requests for both. With `--auth-from @NAME`
the storage approval includes the chosen helpers. Use HTTPS for the
connection from the helper to the storage service.

### Storage authorization

[Storage authorization](object-storage.md#authorize-from-your-laptop) gives the
server signed URLs for the approved paths and operations while keeping the
secret access key on the signing machine. This is narrower than forwarding
credentials to the server, which would grant everything those credentials allow
for as long as they last. Within the signing credentials' permissions, however,
approval trusts the server to choose uploaded contents and object settings such
as tags or Object Lock retention, because some services accept request headers
that a signature does not cover. The protections for filesystem copies do not
apply: receiving roots, the receiving machine's own byte, entry, and deletion
limits, and single-use signed copies.

The machine that signs works out what to allow from the command alone, and
signs nothing else:

- **The bucket** the command names.
- **The paths.** A download covers each source path and everything under it.
  With `--s3-version-id`, it covers only that exact key at that version, and
  so does the source side of a copy between two buckets.
  An upload whose sources the command names covers each source's own name
  inside the destination and everything under it: `syq cp project --to
  s3://bucket --into backups` covers `backups/project`, not the rest of
  `backups`, and with no placement option it covers `project`, not the rest
  of the bucket. An upload covers the whole destination path instead when the
  command does not fix the names: with `--srcs-in`, `--mapping`,
  `--into-existing`, or `--into-new`, and with more than 1,024 named sources
  (a copy between a server and a bucket refuses that many instead). A copy
  between two buckets covers each source in the source bucket and the whole
  destination path. When a helper runs a [mapping between services](object-storage.md#copy-a-mapping-between-buckets),
  the source path is the base you selected with `--root` or `-C`. The
  helper can request signatures to read other keys under that base and
  to read or overwrite other keys under the destination, even if they
  are absent from the mapping. Omitting either path covers its whole bucket.
- **The operations.** A download can only read. An upload can also write. It
  can delete only with `--prune` or `--prune-before`, and then no more objects
  than `--max-delete` allows: the signing machine counts the deletions it
  signs and refuses the rest. With `--dry-run` it can only read. On Google Cloud
  Storage, an upload can also delete objects with the
  [temporary names](object-storage.md#new-objects-on-google-cloud-storage) that
  syq gives to large files under these paths, which don't count for
  `--max-delete`. One that protects existing objects can create and read them
  too.

Because the signing machine does not see the server's files, `--where`,
`--ignore`, and `--copy-if` do not narrow what is signed: a compromised server
can read, replace, or (with pruning) delete any object under the covered paths
up to `--max-delete`, and choose the uploaded contents. Name a destination used
for nothing else when that matters.

Upload approval is not a write-only grant. It includes reading object contents
and metadata within the covered paths to compare with existing files. When
updates are allowed, it also permits reading destination tags, updating tags on
the current destination object, and copying an object onto itself to update
metadata, but not changing tags on older versions or copying another
destination object as the source (bucket-to-bucket copies need a separately
approved source).

A [copy between a server and a bucket](object-storage.md#copy-between-a-server-and-a-bucket)
started from another machine uses the same signed URLs and limits:

- **Without `--auth-from`**, the machine where you type the command signs with
  no prompt (typing the command is the approval) and refuses any request
  outside those limits, which ends the copy.
- **With `--auth-from @NAME`**, the receiving machine `NAME` approves and signs
  as usual. The machine where you typed the command logs in to the server with
  its own SSH access, holds no storage credentials, and relays only signing
  requests and signed URLs between the server and `NAME` (so it sees those URLs
  as the server does).

Values given with `--s3-header` and `--s3-write-header` are sent to the server,
so syq refuses customer-provided encryption key headers
(`x-amz-server-side-encryption-customer-*` and Google's `x-goog-encryption-key*`)
on copies between a server and a bucket; run syq on the server to copy with such
a key.

Signed URLs last up to seven days, or until the signing credentials expire if
that is sooner. Anyone who obtains the URLs, including a compromised server,
can reuse them within their limits until they expire; for an unversioned
object, a download URL also reads newer contents written to that key until it
expires (when the bucket returns a version ID or `--s3-version-id` is set, the
URL pins that version). Ending the command or stopping receiving stops further
signing, but nothing revokes URLs already signed short of revoking the
credentials that signed them.

## SSH account access

Approving SSH account access, as requested by
`syq ssh --auth-from @laptop` or a copy with `--auth-from @laptop`, gives the
requesting server that account's full authority: it can run any command and
read or change any file the account can. The command the prompt shows is
context from the requester, not a restriction, and copy paths, download roots,
and byte limits do not apply. Copies your laptop approves one at a time keep
their own narrower limits.

**Allow** covers this pair of source and destination accounts for the current
receiving connection from your laptop to the source. **Remember** also covers
later connections through the same receiving profile and scope, while your
laptop is available. Either is bound to both accounts, the route, and the host
names and plain host keys your laptop trusts for them; a request cannot add a
host key, and a changed one needs fresh approval. With `ProxyJump`, each jump
account needs its own approval.

Any process running as the requesting account can use the approved
connection, not just the shell that asked. Your laptop signs logins only for
the approved account and host keys; its agent is not forwarded, and the
permission cannot reach another account or sign anything else. Custom proxy
commands use the requesting machine's own authentication.

To prepare a request, a server with a receiving connection can ask, without a
prompt, which host keys your laptop trusts for any host name it chooses; the
answer leaves out the commands, file paths, and other host names in your SSH
configuration.

Stopping receiving ends further authorization through that connection, and
removing a remembered permission makes later logins ask again. Neither ends
sessions already authenticated, undoes remote changes, stops detached
processes, or revokes other access created with the account in the meantime.
See [Account permissions](persistence-reference.md#account-permissions) for
the commands.

### Ordinary SSH authorization providers

Anyone who can log in to a provider account can run programs there and use
its credentials outside syq; syq's prompts control only syq's own requests.
When the requesting server must not have a full login to the machine holding
the credentials, use a receiving connection from a laptop instead.

With `--auth-from [USER@]HOST[:PORT]`, the requesting machine logs in to the
provider account with its own SSH access, and the provider's receiving service
asks for access to each destination account. The provider cannot tell which
machine made that login, so its prompts name the provider account rather than
a source server. **Allow** lasts for the current provider connection;
**Remember** covers later logins to that provider account through the same
profile and scope. Stopping receiving prevents further syq authorizations but
does not revoke SSH access to the provider.

A provider can also approve a
[copy between two other servers](remote-reference.md#copies-between-two-other-servers),
asking each time, as your laptop does for hostX above. Its prompt says that it
can't confirm which server is asking. An approval goes back only over the
provider login that sent the request, and allows only the copy the prompt
shows, once. So if you approve the wrong one of two similar requests, the
server that sent it gets what that prompt showed: like hostX, it holds both
entry keys and could write content of its choosing to the destination shown,
within the approval's limits, but it can't change the accounts or paths. Any
server that can log in to the provider account could already do more than
that, so the prompt guards against mistakes, not against those servers.
