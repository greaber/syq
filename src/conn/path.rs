//! An explicit link has just one stream. Probe the two transports together
//! but never start worker comparisons or make connections outside this link.
use super::*;
use std::time::{Duration, Instant};
use syq_proto::udp as datagrams;

pub(crate) enum PathConnection {
    Tcp(TcpStream),
    Udp(datagrams::Client, datagrams::Stream),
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
        for address in resolved.iter().flatten() {
            let at = SocketAddr::new(address.ip(), port);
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
        Ok((probes, addresses, secret))
    });
    let accepted = if tcp.is_some() {
        probe_resolved(&mut candidates, &resolved, wait, false, |_| ())?.1
    } else {
        Vec::new()
    };
    let chosen = select_tcp_candidates(candidates);
    let selected = chosen
        .iter()
        .zip(&resolved)
        .filter(|(candidate, _)| candidate.selected);
    let tested = tested::Tested::keep(selected, accepted);
    let stream = chosen
        .iter()
        .find_map(|candidate| tested.take(&candidate.address));

    if let Some(probes) = probes {
        let open = || -> Result<_> {
            let (probes, mut addresses, secret) = probes?;
            if let Some(stream) = &stream {
                // Keep the NIC chosen by the TCP speed and address rules.
                let peer = stream.peer_addr()?.ip();
                addresses.retain(|a| a.ip() == peer);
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
                .filter(|route| route.round_trip >= shortest)
                .context("no eligible UDP address for the selected data link")?;
            let client = datagrams::Client::new(route, &secret, None, || false, || {})?;
            let stream = client.connect()?;
            Ok(PathConnection::Udp(client, stream))
        };
        match open() {
            Err(_) if stream.is_some() => {}
            result => return result,
        }
    }
    stream
        .map(PathConnection::Tcp)
        .context("no reachable TCP address for the selected data link")
}
