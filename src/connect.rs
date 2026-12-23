//! HTTP connections to hosts that have several addresses.
//!
//! An address can be silent, most often because the path over IPv6 is broken.
//! ureq tries one after another, and waits for the first of two for two thirds
//! of the time that connecting may take. So others are tried soon, as browsers
//! do. The connections that follow avoid those that did not answer. Otherwise
//! they keep the order that the system gives, which often spreads them over
//! several servers.
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{mpsc, Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use ureq::{
    config::Config,
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{time, ConnectionDetails, Connector, DefaultConnector, Transport},
    },
    Agent, Error,
};

/// How long to wait for an address before the next one is tried as well. RFC
/// 8305 recommends half of that, but here it includes the TLS handshake. For
/// further ones it is twice as long.
const NEXT: Duration = Duration::from_millis(500);

pub(crate) fn agent(config: Config) -> Agent {
    agent_with(config, DefaultResolver::default())
}

fn agent_with(config: Config, resolver: impl Resolver) -> Agent {
    Agent::with_parts(config, Race::default(), resolver)
}

#[derive(Debug, Default)]
struct Race {
    one: Arc<DefaultConnector>,
    /// By host and port. Another host can have some of the same addresses, and
    /// need not be served by all of them.
    seen: Mutex<HashMap<String, Seen>>,
}

#[derive(Debug, Default)]
struct Seen {
    /// Addresses that have answered before others did.
    answered: Vec<SocketAddr>,
    /// Those that had more time and still did not, or failed.
    lost: Vec<SocketAddr>,
}
impl Seen {
    /// The addresses in the order to try them. If one of a kind has lost,
    /// others are more likely to.
    fn order(&self, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let lost: Vec<_> = (addresses.iter().filter(|a| self.lost.contains(a))).collect();
        let mut all = alternate(addresses);
        all.sort_by_key(|address| {
            let kind = lost.iter().any(|lost| lost.is_ipv6() == address.is_ipv6());
            (lost.contains(&address), kind)
        });
        all
    }
    fn won(&mut self, address: SocketAddr, before: Vec<SocketAddr>) {
        self.lost.retain(|lost| *lost != address);
        self.lost.extend(before);
        self.answered.push(address);
    }
}

impl Connector for Race {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, Error> {
        // With a proxy, these need not be the addresses that are connected to.
        // ureq connects to the proxy itself through this connector again.
        if details.addrs.len() < 2 || details.config.proxy().is_some() {
            return self.one.connect(details, chained);
        }
        let seen = || self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let host = details.uri.authority().map(ToString::to_string);
        let host = host.unwrap_or_default();
        let (order, known) = {
            let mut seen = seen();
            let seen = seen.entry(host.clone()).or_default();
            let order = seen.order(&details.addrs);
            let known = seen.answered.contains(&order[0]);
            (order, known)
        };
        if known {
            let mut addrs = details.addrs.clone();
            addrs.copy_from_slice(&order);
            return self.one.connect(&details_with(details, addrs), chained);
        }
        let limit = match details.timeout.after {
            time::Duration::Exact(limit) => Some(limit),
            time::Duration::NotHappening => None,
        };
        let raced = race(&order, limit, self.attempt(details))?;
        let (transport, address, before) = raced.ok_or(Error::Timeout(details.timeout.reason))?;
        seen().entry(host).or_default().won(address, before);
        Ok(transport)
    }
}
impl Race {
    /// What connects to one address within a time, in another thread.
    fn attempt(
        &self,
        details: &ConnectionDetails,
    ) -> impl Fn(SocketAddr, Option<Duration>) -> Result<Option<Box<dyn Transport>>, Error>
           + Clone
           + Send
           + 'static {
        let one = self.one.clone();
        let (uri, config) = (details.uri.clone(), details.config.clone());
        let (request_level, now, timeout) = (details.request_level, details.now, details.timeout);
        let current_time = details.current_time.clone();
        let run_connector = details.run_connector.clone();
        let register_shutdown = details.register_shutdown.clone();
        move |address, left| {
            let resolver = DefaultResolver::default();
            let mut addrs = resolver.empty();
            addrs.push(address);
            let mut timeout = timeout;
            timeout.after = left.map_or(time::Duration::NotHappening, time::Duration::Exact);
            let details = ConnectionDetails {
                uri: &uri,
                addrs,
                config: &config,
                request_level,
                resolver: &resolver,
                now,
                timeout,
                current_time: current_time.clone(),
                run_connector: run_connector.clone(),
                register_shutdown: register_shutdown.clone(),
            };
            one.connect(&details, None)
        }
    }
}

/// The same connection with the addresses in another order.
fn details_with<'a>(
    details: &ConnectionDetails<'a>,
    addrs: ResolvedSocketAddrs,
) -> ConnectionDetails<'a> {
    ConnectionDetails {
        uri: details.uri,
        addrs,
        config: details.config,
        request_level: details.request_level,
        resolver: details.resolver,
        now: details.now,
        timeout: details.timeout,
        current_time: details.current_time.clone(),
        run_connector: details.run_connector.clone(),
        register_shutdown: details.register_shutdown.clone(),
    }
}

/// The addresses in the order in which the system prefers them, but with those
/// of IPv6 and IPv4 in turn. If one of a kind is silent, others often are too.
fn alternate(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let preferred = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (mut some, mut others): (Vec<_>, Vec<_>) =
        (addresses.iter().copied()).partition(|address| address.is_ipv6() == preferred);
    let mut all = Vec::with_capacity(addresses.len());
    some.reverse();
    others.reverse();
    while !(some.is_empty() && others.is_empty()) {
        all.extend(some.pop());
        all.extend(others.pop());
    }
    all
}

/// Connect to the first address that answers, or to none within `limit`. Each
/// attempt is told the time that is left. Returns the connection, its address,
/// and those tried before that. The attempts that are still under way end on
/// their own.
fn race<T: Send + 'static>(
    addresses: &[SocketAddr],
    limit: Option<Duration>,
    connect: impl Fn(SocketAddr, Option<Duration>) -> Result<T, Error> + Clone + Send + 'static,
) -> Result<Option<(T, SocketAddr, Vec<SocketAddr>)>, Error> {
    let end = limit.map(|limit| Instant::now() + limit);
    let left = || end.map(|end| end.saturating_duration_since(Instant::now()));
    let (sender, results) = mpsc::channel();
    let mut waiting = addresses.iter().copied();
    let (mut running, mut wait) = (0, NEXT);
    loop {
        if let Some(address) = waiting.next() {
            let (sender, connect, left) = (sender.clone(), connect.clone(), left());
            std::thread::Builder::new()
                .name("http-connect".into())
                .spawn(move || sender.send((address, connect(address, left))).ok())?;
            running += 1;
        }
        let pause = match (waiting.len() as u32, left()) {
            (0, left) => left,
            // Each of the others has to get some of the time.
            (others, Some(left)) => Some(wait.min(left / (others + 1))),
            (_, None) => Some(wait),
        };
        let result = match pause {
            Some(pause) => results.recv_timeout(pause),
            None => results.recv().map_err(Into::into),
        };
        match result {
            Ok((address, Ok(connection))) => {
                let before = addresses
                    .iter()
                    .copied()
                    .take_while(|other| *other != address);
                return Ok(Some((connection, address, before.collect())));
            }
            Ok((_, Err(error))) => {
                running -= 1;
                if running == 0 && waiting.len() == 0 {
                    return Err(error);
                }
            }
            Err(_) if left().is_some_and(|left| left.is_zero()) => return Ok(None),
            Err(_) => wait = NEXT * 2,
        }
    }
}

#[cfg(test)]
mod tests;
