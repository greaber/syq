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
        resolver::{DefaultResolver, Resolver},
        transport::{time, ConnectionDetails, Connector, DefaultConnector, Transport},
    },
    Agent, Error,
};

/// How long to wait for an address before the next one is tried as well. RFC
/// 8305 recommends half of that, but here it includes the TLS handshake. For
/// further ones it is twice as long.
const NEXT: Duration = Duration::from_millis(500);
/// The same for an address that has answered before. It may have stopped, but a
/// server that is far away should not get twice as many connections.
const KNOWN: Duration = Duration::from_secs(2);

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
    seen: Mutex<HashMap<(String, u16), Seen>>,
}

#[derive(Debug, Default)]
struct Seen {
    /// Addresses that have answered before others did.
    answered: Vec<SocketAddr>,
    /// Those that had more time and still did not, or failed.
    lost: Vec<SocketAddr>,
}
impl Seen {
    /// The addresses in the order to try them. Those of a kind that has only
    /// lost so far come after others.
    fn order(&self, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let has = |all: &[SocketAddr], v6| all.iter().any(|address| address.is_ipv6() == v6);
        let mut all = alternate(addresses);
        all.sort_by_key(|address| {
            let v6 = address.is_ipv6();
            let kind = has(&self.lost, v6) && !has(&self.answered, v6);
            (self.lost.contains(address), kind)
        });
        all
    }
    fn won(&mut self, address: SocketAddr, before: Vec<SocketAddr>) {
        self.answered
            .retain(|other| *other != address && !before.contains(other));
        self.lost
            .retain(|other| *other != address && !before.contains(other));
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
        let proxy = details.config.proxy();
        if details.addrs.len() < 2 || proxy.is_some_and(|proxy| !proxy.is_no_proxy(details.uri)) {
            return self.one.connect(details, chained);
        }
        let seen = || self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let host = details.uri.host().unwrap_or_default().to_owned();
        let host = (host, details.addrs[0].port());
        let (order, patience) = {
            let mut seen = seen();
            let seen = seen.entry(host.clone()).or_default();
            let order = seen.order(&details.addrs);
            let known = seen.answered.contains(&order[0]);
            (order, if known { KNOWN } else { NEXT })
        };
        let limit = match details.timeout.after {
            time::Duration::Exact(limit) => Some(limit),
            time::Duration::NotHappening => None,
        };
        let raced = race(&order, limit, patience, self.attempt(details))?;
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
        let (request_level, timeout) = (details.request_level, details.timeout);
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
                // The time that is left counts from here.
                now: current_time(),
                timeout,
                current_time: current_time.clone(),
                run_connector: run_connector.clone(),
                register_shutdown: register_shutdown.clone(),
            };
            one.connect(&details, None)
        }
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

/// Connect to the first address that answers, or to none within `limit`. The
/// first one gets `patience` before the next one is tried. Each attempt is told
/// the time that is left. Returns the connection, its address,
/// and those tried before that. The attempts that are still under way end on
/// their own.
fn race<T: Send + 'static>(
    addresses: &[SocketAddr],
    limit: Option<Duration>,
    patience: Duration,
    connect: impl Fn(SocketAddr, Option<Duration>) -> Result<T, Error> + Clone + Send + 'static,
) -> Result<Option<(T, SocketAddr, Vec<SocketAddr>)>, Error> {
    // When the last address was due. A wait can end late: those that follow are
    // counted from when it should have, so that such delays do not add up.
    let mut due = Instant::now();
    let end = limit.map(|limit| due + limit);
    let left = || end.map(|end| end.saturating_duration_since(Instant::now()));
    let (sender, results) = mpsc::channel();
    let mut waiting = addresses.iter().copied();
    let (mut running, mut wait, mut failed) = (0, patience, None);
    loop {
        if let Some(address) = waiting.next() {
            let (sender, connect, left) = (sender.clone(), connect.clone(), left());
            std::thread::Builder::new()
                .name("http-connect".into())
                .spawn(move || sender.send((address, connect(address, left))).ok())?;
            running += 1;
        }
        let next = match (waiting.len() as u32, end) {
            (0, end) => end,
            // Each of the others has to get some of the time.
            (others, Some(end)) => {
                Some(due + wait.min(end.saturating_duration_since(due) / (others + 1)))
            }
            (_, None) => Some(due + wait),
        };
        let result = match next {
            Some(next) => results.recv_timeout(next.saturating_duration_since(Instant::now())),
            None => results.recv().map_err(Into::into),
        };
        due = match (&result, next) {
            (Err(_), Some(next)) => next,
            _ => Instant::now(),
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
                // Any other reason says more than that an address was silent.
                if !matches!(error, Error::Timeout(_)) {
                    failed = Some(error);
                }
                if running == 0 && waiting.len() == 0 {
                    return failed.map_or(Ok(None), Err);
                }
            }
            Err(_) if left().is_some_and(|left| left.is_zero()) => {
                return failed.map_or(Ok(None), Err);
            }
            Err(_) => {}
        }
        wait = NEXT * 2;
    }
}

#[cfg(test)]
mod tests;
