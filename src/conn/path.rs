//! An explicit link has just one stream. Probe the two transports together
//! but never start worker comparisons or make connections outside this link.
use super::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use syq_proto::udp as datagrams;

pub(crate) enum PathConnection {
    Tcp(TcpStream),
    Udp(datagrams::Client, datagrams::Stream, Option<TcpStream>),
}

pub(crate) fn path_connection(
    mut candidates: Vec<TcpCandidate>,
    tcp: Option<u16>,
    udp: Option<(u16, [u8; datagrams::SECRET_LEN])>,
    require_udp: bool,
) -> Result<PathConnection> {
    let wait = TCP_PROBE_CEILING;
    let port = tcp
        .or(udp.as_ref().map(|u| u.0))
        .context("missing listener")?;
    let resolved = resolve_candidates(&mut candidates, port, wait, look_up)?;
    let shortest = if require_udp {
        Duration::ZERO
    } else {
        udp::shortest_round_trip()
    };
    let since = Instant::now();
    let probes = udp.map(|(port, secret)| -> Result<_> {
        let mut addresses = Vec::new();
        for mut at in resolved.iter().flatten().copied() {
            // A scoped IPv6 address also identifies the interface.
            at.set_port(port);
            if !addresses.contains(&at) {
                addresses.push(at);
            }
        }
        anyhow::ensure!(
            !addresses.is_empty(),
            "no UDP addresses for the selected data link"
        );
        // No firewall negotiation. The control login need not be from
        // this neighbour, and the listener accepts only this one stream.
        let probes = datagrams::Probes::start(addresses.clone(), &secret, wait, Vec::new())?;
        Ok((Arc::new(probes), addresses, secret))
    });
    let mut accepted = if tcp.is_some() {
        let over_udp = |tx| {
            if let Some(Ok((probes, asked, _))) = &probes {
                // On a single path even nearby UDP can be the only way
                // through. With several, don't let a short UDP reply cut
                // off the TCP probe to a potentially faster interface.
                signal_udp(
                    tx,
                    probes,
                    asked,
                    if asked.len() == 1 {
                        Duration::ZERO
                    } else {
                        shortest
                    },
                    wait,
                    Duration::from_millis(8),
                );
            }
        };
        probe_resolved(
            &mut candidates,
            &resolved,
            wait,
            false,
            over_udp,
            &Memory::default(),
        )?
        .1
    } else {
        Vec::new()
    };
    let chosen = select_tcp_candidates(candidates);
    let selected = chosen
        .iter()
        .zip(&resolved)
        .filter(|(candidate, _)| candidate.selected);
    // Keep every accepted address on comparable NICs, including both
    // families of a dual-stack host. Only one may answer over UDP.
    let eligible = selected
        .flat_map(|(_, addresses)| addresses)
        .copied()
        .filter(|address| accepted.iter().any(|a| a.address == *address))
        .collect::<Vec<_>>();
    // A name can resolve to several selected interfaces. Keep the
    // other probes until we know which address answered over UDP.
    let mut take = |address: SocketAddr| {
        let i = accepted.iter().position(|a| a.address == address)?;
        let probe = accepted.swap_remove(i);
        tested::usable(probe.socket, probe.opened)
    };
    let stream = eligible.iter().copied().find_map(&mut take);

    if let Some(probes) = probes {
        let open = || -> Result<_> {
            let (probes, mut addresses, secret) = probes?;
            if let (Some(port), Some(_)) = (tcp, &stream) {
                addresses.retain(|address| {
                    let mut peer = *address;
                    peer.set_port(port);
                    eligible.contains(&peer)
                });
            }
            // No control RTT is known between two arbitrary neighbours.
            // Never delay a nearby TCP connection waiting for UDP.
            let elapsed = since.elapsed();
            let until = if stream.is_none() || shortest.is_zero() {
                since + wait
            } else if elapsed < shortest {
                Instant::now()
            } else {
                Instant::now()
                    + (elapsed / 16).clamp(Duration::from_millis(2), Duration::from_millis(10))
            };
            let route = probes
                .first(&addresses, until)
                .filter(|route| stream.is_none() || route.round_trip >= shortest)
                .context("no eligible UDP address for the selected data link")?;
            let client =
                datagrams::Client::new(route, &secret, None, Default::default(), || false, || {})?;
            let connection = client.connect()?;
            Ok((client, connection, route.address))
        };
        match open() {
            Err(_) if stream.is_some() => {}
            result => {
                let (client, udp, address) = result?;
                // Only retain a probe to the same interface. In particular,
                // don't let a comparison pick a different network card.
                let spare = stream
                    .filter(|tcp| {
                        tcp.peer_addr().is_ok_and(|mut peer| {
                            peer.set_port(address.port());
                            peer == address
                        })
                    })
                    .or_else(|| {
                        let mut peer = address;
                        peer.set_port(tcp?);
                        eligible.contains(&peer).then(|| take(peer)).flatten()
                    });
                return Ok(PathConnection::Udp(client, udp, spare));
            }
        }
    }
    stream
        .map(PathConnection::Tcp)
        .context("no reachable TCP address for the selected data link")
}
