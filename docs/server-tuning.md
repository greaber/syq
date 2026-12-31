# Server setup

These server settings can make syq copies faster. Start with TCP and UDP
access, and use test data when comparing settings.

<a id="make-tcp-reachable"></a>

## Make TCP and UDP reachable

During a copy, syq on the server listens for file data on a free TCP port and a
free UDP port in `47600–47699`; choose another range with `--tcp-ports LO-HI`.
For a server using ufw, an administrator can allow a trusted client:

```sh
sudo ufw allow from <trusted-client-address> to any port 47600:47699 proto tcp
sudo ufw allow from <trusted-client-address> to any port 47600:47699 proto udp
```

Allow the range in any cloud firewall too. UDP often gets through
[without that](#when-only-ssh-is-open). When neither does, copies that would use
them fall back to SSH and say so. If a firewall drops the connection without an
answer, the first copy waits a moment for one, and those in the next 24 hours
usually wait less. [Small copies](tuning.md#remembered-connection-counts) hardly
wait and go over SSH. `syq cp -vv` shows which one a copy used. On Linux, syq also uses
IP over InfiniBand (IPoIB) addresses.

Syq sends data over UDP when a round trip to the server takes 8 ms or more. Over
such distances TCP can slow down a lot when the network loses packets, even a few in
ten thousand, and some networks take TCP connections apart and handle them
their own way. If UDP stops getting through, a copy goes on over TCP, or over SSH
where TCP is blocked, except that a stream from `--src-fd` or to `--as-fd` fails,
as it does when its TCP connection breaks. Where only UDP is blocked, copies use
TCP, and say so if the sender's TCP is one that loss slows down.

Some networks limit UDP to a low speed. When something seems to hold a copy back,
one or two of its connections try TCP. Where TCP is blocked, one tries SSH, over
the login that the copy already has, so it asks you for nothing. Only if SSH then
looks faster do the others log in as well, as they would without UDP. If the other
way is faster, the whole copy changes over and says so. If the new way soon falls
behind, as it can where packets are lost, the copy changes back. Over long
distances it can take ten to twenty seconds until a copy has changed over.

If it doesn't change back, copies in the same direction between your network and
that server keep file data off UDP from the start for the next 24 hours. `--no-udp`
always does that. Streams from `--src-fd` or to `--as-fd` never change over. Where
TCP is blocked, neither do copies whose login takes no second session, for example
through a remote shell other than `ssh`.

TCP can also be faster on servers with several fast network cards, of which UDP
uses only one, and on fast routes without loss when the sender runs short of CPU
time. If a distant copy is slower than it should be, compare it with `--no-udp`.

The same choices apply to [restricted copies](remote-to-remote.md) between
servers. With a [receiving connection](receive.md), your laptop opens the data
connections to the server in both directions. You need no incoming port on
the laptop. The `--tcp-ports` range applies to both TCP and UDP on the server.

With [an explicit data path](remote-reference.md#data-path-connections),
your SSH logins set up the links between neighbors. Each link can use UDP
on a reachable port, even when it carries a restricted copy. An automatic
link can compare UDP with encrypted TCP and remember a faster TCP connection
for that direction for 24 hours. Explicit paths don't use the firewall
technique below.

### When only SSH is open

If a server's firewall lets in nothing but SSH, or SSH and syq's TCP ports, syq can
often still send data over UDP. Such a firewall lets in answers to what the server
sends, so syq has the server send first. Your machine tells syq on the server which
UDP ports it will use, starting with one over SSH. The server sends a few tiny
packets toward those ports at the address your SSH connection comes from.
They travel at most five hops, usually far enough to pass the server's
firewall. It then takes the copy's data for the answer and usually forgets
the opening a few minutes after the copy. Syq on the server
ignores packets that aren't encrypted with the copy's own keys.

If SSH and UDP come from different addresses, as with an SSH jump host,
a firewall that allows only replies will usually block even the first UDP
packet. If one UDP port can already get through, syq can
[check the new address](security.md#network-security)
and ask the server to send to more ports there. This can take one extra
round trip while syq chooses how to send the data, even if the check fails.
Later connections in the same copy can use the address right away.

Where that doesn't work, data goes over TCP if it gets through, and else over SSH.
Syq tries UDP and TCP at the same time, or uses UDP at once if an earlier copy's
data [got through that way](tuning.md#remembered-connections). This technique can fail if your network
changes the ports your machine sends from, as some mobile and company networks
do, or if a firewall on either side blocks outgoing UDP.

To turn this off, use `--no-udp`, or set `SYQ_CP_OPTIONS=--no-udp` to turn it off
for [every `syq cp`](environment.md#add-options-through-the-environment). An
administrator can prevent it by blocking the server's outgoing UDP. Blocking it
from ports 47600–47699 is enough unless someone chooses others with
`--tcp-ports`.

### Tailscale

[Tailscale](https://tailscale.com/kb/1181/firewalls) can make servers reachable
across NAT and firewalls. Allow syq's data ports through the host firewall and
tailnet rules; syq can discover Tailscale addresses. Use `tailscale status` to
check whether the connection is direct or relayed. See
[Tailscale's performance guide](https://tailscale.com/docs/reference/best-practices/performance).

## Test congestion control

This is worth doing where copies use TCP over a long distance. It makes no
difference to copies over UDP, and choosing an algorithm keeps a copy's data on
TCP.

On Linux, check which TCP congestion-control algorithms are available and allowed
on both endpoints:

```sh
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_allowed_congestion_control
```

If `bbr` is listed in both, compare it with `cubic` on your route:

```sh
syq cp --tcp-congestion bbr --stats data --to server --into /backup
```

Use the same data, a fresh destination, and both transfer directions.
If BBR is missing, see the
[administrator setup guidance](https://github.com/google/bbr/blob/master/Documentation/bbr-faq.md#how-can-i-try-out-linux-tcp-bbr).

<a id="let-ssh-connections-start-promptly"></a>
<a id="reduce-allocation-contention"></a>
<a id="check-local-storage-placement"></a>
<a id="keep-free-space-available"></a>

## Other server limits

- OpenSSH's [`MaxStartups`](https://man.openbsd.org/sshd_config#MaxStartups)
  limit drops some logins when many start at once, which slows the start of a
  copy with many workers while syq retries them.
- OpenSSH 9.8 and later refuse new connections for a while from an address
  whose logins often fail or close early
  ([`PerSourcePenalties`](https://man.openbsd.org/sshd_config#PerSourcePenalties)).
  When a copy ends, syq gives logins it no longer needs up to ten seconds to
  finish so that they do not count. A copy from or to a pipe does not wait
  for them, so a few `ssh` processes can remain for a moment after it.
  Pressing Ctrl-C while a copy is still logging in can count.
- An XFS filesystem with few allocation groups (`agcount` in the
  [`mkfs.xfs` manual](https://man7.org/linux/man-pages/man8/mkfs.xfs.8.html))
  can slow copies that write many files at once.

## Measure and track improvements

Use [syq-bench](https://greaber.github.io/syq-bench/reproduce.html) for
repeatable comparisons, and see [performance tuning](tuning.md) to compare
settings.
