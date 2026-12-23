//! HTTP connections to hosts that have several addresses.
//!
//! An address can be silent, most often because the path over IPv6 is broken.
//! ureq tries one after another, and waits for the first of two for two thirds
//! of the time that connecting may take. So others are tried soon, as browsers
//! do. The connections that follow avoid those that did not answer. Otherwise
//! they keep the order that the system gives, which often spreads them over
//! several servers.
use std::{
    net::SocketAddr,
    sync::{mpsc, Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use ureq::{
    config::Config,
    unversioned::{
        resolver::{DefaultResolver, Resolver},
        transport::{time, ConnectionDetails, Connector, DefaultConnector, Transport},
    },
    Agent, Error,
};

/// How long to wait for an address before the next one is tried as well. RFC
/// 8305 recommends that. The time doubles with each, so that a server that is
/// only far away does not get many connections.
const NEXT: Duration = Duration::from_millis(250);

pub(crate) fn agent(config: Config) -> Agent {
    agent_with(config, DefaultResolver::default())
}

fn agent_with(config: Config, resolver: impl Resolver) -> Agent {
    Agent::with_parts(config, Race::default(), resolver)
}

#[derive(Debug, Default)]
struct Race {
    one: Arc<DefaultConnector>,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    /// Addresses that have answered before others did.
    answered: Vec<SocketAddr>,
    /// Those that had more time and still did not, or failed.
    lost: Vec<SocketAddr>,
}
impl Seen {
    /// The addresses in the order to try them, if one of them is known to
    /// answer. If one of a kind has lost, others are more likely to.
    fn order(&self, addresses: &[SocketAddr]) -> Option<Vec<SocketAddr>> {
        let known = addresses
            .iter()
            .any(|address| self.answered.contains(address));
        let lost: Vec<_> = (addresses.iter().filter(|a| self.lost.contains(a))).collect();
        let mut all = addresses.to_vec();
        all.sort_by_key(|address| {
            let kind = lost.iter().any(|lost| lost.is_ipv6() == address.is_ipv6());
            (lost.contains(&address), kind)
        });
        known.then_some(all)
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
        if details.addrs.len() < 2 || details.config.proxy().is_some() {
            return self.one.connect(details, chained);
        }
        let seen = || self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let known = seen().order(&details.addrs);
        if let Some(order) = known {
            let mut addrs = details.addrs.clone();
            addrs.copy_from_slice(&order);
            return self.one.connect(&with(details, addrs), chained);
        }
        let limit = match details.timeout.after {
            time::Duration::Exact(limit) => Some(limit),
            time::Duration::NotHappening => None,
        };
        let connect = {
            let one = self.one.clone();
            let (uri, config) = (details.uri.clone(), details.config.clone());
            let (request_level, now) = (details.request_level, details.now);
            let (timeout, current_time) = (details.timeout, details.current_time.clone());
            let run_connector = details.run_connector.clone();
            let register_shutdown = details.register_shutdown.clone();
            move |address| {
                let resolver = DefaultResolver::default();
                let mut addrs = resolver.empty();
                addrs.push(address);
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
        };
        let raced = race(&alternate(&details.addrs), limit, connect);
        let (transport, answered, lost) = raced?.ok_or(Error::Timeout(details.timeout.reason))?;
        let mut seen = seen();
        seen.answered.push(answered);
        seen.lost.extend(lost);
        Ok(transport)
    }
}

/// The same connection with other addresses.
fn with<'a>(
    details: &ConnectionDetails<'a>,
    addrs: ureq::unversioned::resolver::ResolvedSocketAddrs,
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

/// Connect to the first address that answers, or to none within `limit`.
/// Returns the connection, its address, and those tried before that. The
/// attempts that are still under way end on their own.
fn race<T: Send + 'static>(
    addresses: &[SocketAddr],
    limit: Option<Duration>,
    connect: impl Fn(SocketAddr) -> Result<T, Error> + Clone + Send + 'static,
) -> Result<Option<(T, SocketAddr, Vec<SocketAddr>)>, Error> {
    let end = limit.map(|limit| Instant::now() + limit);
    let (sender, results) = mpsc::channel();
    let all = addresses;
    let mut addresses = addresses.iter().copied().peekable();
    let (mut running, mut wait) = (0, NEXT);
    loop {
        if let Some(address) = addresses.next() {
            let (sender, connect) = (sender.clone(), connect.clone());
            std::thread::Builder::new()
                .name("http-connect".into())
                .spawn(move || sender.send((address, connect(address))).ok())?;
            running += 1;
        }
        let next = (addresses.peek()).map(|_| Instant::now() + wait);
        let until = next.into_iter().chain(end).min();
        let result = match until {
            Some(until) => results.recv_timeout(until.saturating_duration_since(Instant::now())),
            None => results.recv().map_err(Into::into),
        };
        match result {
            Ok((address, Ok(connection))) => {
                let before = all.iter().copied().take_while(|other| *other != address);
                return Ok(Some((connection, address, before.collect())));
            }
            Ok((_, Err(error))) => {
                running -= 1;
                if running == 0 && addresses.peek().is_none() {
                    return Err(error);
                }
            }
            Err(_) if end.is_some_and(|end| Instant::now() >= end) => return Ok(None),
            Err(_) => wait *= 2,
        }
    }
}

#[cfg(test)]
mod tests;
