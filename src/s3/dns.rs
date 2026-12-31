//! Share concurrent system lookups and briefly reuse successful answers.
use aws_smithy_runtime_api::client::dns::{
    DnsFuture, ResolveDns, ResolveDnsError, SharedDnsResolver,
};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    time::Duration,
};
use tokio::{sync::OnceCell, time::Instant};

type Lookup = OnceCell<Result<Arc<Resolved>, Arc<ResolveDnsError>>>;

const MAX_CONCURRENT_LOOKUPS: usize = 8;
const CACHE_CAPACITY: usize = 64;
// The system resolver does not expose record TTLs.
const CACHE_TTL: Duration = Duration::from_secs(5);

/// One answer, handed out with each address family's addresses in turn, so
/// connections spread over a service's addresses. Each position keeps the
/// family the resolver gave it: the connector prefers the first address's
/// family (Happy Eyeballs), which rotation must not change.
#[derive(Debug)]
struct Resolved {
    addresses: Vec<IpAddr>,
    v4: Vec<IpAddr>,
    v6: Vec<IpAddr>,
    next: AtomicUsize,
}

impl Resolved {
    fn new(addresses: Vec<IpAddr>) -> Self {
        let (v4, v6) = addresses.iter().partition(|ip| ip.is_ipv4());
        Self {
            addresses,
            v4,
            v6,
            next: AtomicUsize::new(0),
        }
    }

    fn rotated(&self) -> Vec<IpAddr> {
        if self.v4.len() <= 1 && self.v6.len() <= 1 {
            return self.addresses.clone();
        }
        fn rotate(family: &[IpAddr], turn: usize) -> impl Iterator<Item = IpAddr> + '_ {
            let (front, back) = family.split_at(turn % family.len().max(1));
            back.iter().chain(front).copied()
        }
        let turn = self.next.fetch_add(1, Ordering::Relaxed);
        let (mut v4, mut v6) = (rotate(&self.v4, turn), rotate(&self.v6, turn));
        self.addresses
            .iter()
            .map(|ip| {
                let family = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
                family.next().expect("one address per position")
            })
            .collect()
    }
}

#[derive(Debug, Default)]
struct Lookups {
    inflight: HashMap<String, Weak<Lookup>>,
    cached: HashMap<String, (Instant, Arc<Resolved>)>,
}

#[derive(Clone, Debug)]
pub(super) struct CoalescingDns {
    resolver: SharedDnsResolver,
    lookups: Arc<Mutex<Lookups>>,
}

impl Default for CoalescingDns {
    fn default() -> Self {
        Self::new(SharedDnsResolver::new(SystemDns))
    }
}

impl CoalescingDns {
    pub(super) fn new(resolver: SharedDnsResolver) -> Self {
        Self {
            resolver,
            lookups: Default::default(),
        }
    }
    /// Whether this machine has an address from which it can reach `host`.
    pub(super) async fn reaches(&self, host: &str) -> bool {
        match host.trim_matches(['[', ']']).parse() {
            Ok(address) => has_route(address),
            Err(_) => (self.resolve_dns(host).await)
                .is_ok_and(|addresses| addresses.into_iter().any(has_route)),
        }
    }
}

/// Whether there is an address on this machine from which it can reach this one.
fn has_route(address: IpAddr) -> bool {
    let any = match address {
        IpAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::from(Ipv6Addr::UNSPECIFIED),
    };
    // This sends nothing. UDP has ports of its own, so a lack of those for TCP does not matter.
    UdpSocket::bind((any, 0)).is_ok_and(|socket| socket.connect((address, 443)).is_ok())
}

/// The connector tries the addresses of one family after those of the other, and reports only
/// what came of the last. So leave out a family that this machine cannot use.
fn usable(mut addresses: Vec<IpAddr>, has_route: impl Fn(IpAddr) -> bool) -> Vec<IpAddr> {
    let first = |v4| addresses.iter().find(move |ip| ip.is_ipv4() == v4).copied();
    if let (Some(v4), Some(v6)) = (first(true), first(false)) {
        match (has_route(v4), has_route(v6)) {
            (true, false) => addresses.retain(IpAddr::is_ipv4),
            (false, true) => addresses.retain(IpAddr::is_ipv6),
            _ => {}
        }
    }
    addresses
}

impl ResolveDns for CoalescingDns {
    fn resolve_dns<'a>(&'a self, name: &'a str) -> DnsFuture<'a> {
        DnsFuture::new(async move {
            let cached = {
                let mut lookups = self.lookups.lock().expect("DNS lookup lock poisoned");
                let now = Instant::now();
                if let Some((expires, resolved)) = lookups.cached.get(name) {
                    if now < *expires {
                        Ok(Arc::clone(resolved))
                    } else {
                        lookups.cached.remove(name);
                        lookups.inflight.retain(|_, value| value.strong_count() > 0);
                        Err(inflight_lookup(&mut lookups.inflight, name))
                    }
                } else {
                    lookups.inflight.retain(|_, value| value.strong_count() > 0);
                    Err(inflight_lookup(&mut lookups.inflight, name))
                }
            };
            let resolved = match cached {
                Ok(resolved) => resolved,
                Err(lookup) => lookup
                    .get_or_init(|| async {
                        let addresses = self.resolver.resolve_dns(name).await.map_err(Arc::new)?;
                        let resolved = Arc::new(Resolved::new(usable(addresses, has_route)));
                        if !resolved.addresses.is_empty() {
                            let mut lookups =
                                self.lookups.lock().expect("DNS lookup lock poisoned");
                            if lookups.cached.len() == CACHE_CAPACITY {
                                let oldest = lookups
                                    .cached
                                    .iter()
                                    .min_by_key(|(_, (expires, _))| expires)
                                    .map(|(name, _)| name.clone())
                                    .unwrap();
                                lookups.cached.remove(&oldest);
                            }
                            lookups.cached.insert(
                                name.into(),
                                (Instant::now() + CACHE_TTL, Arc::clone(&resolved)),
                            );
                            lookups.inflight.remove(name);
                        }
                        Ok(resolved)
                    })
                    .await
                    .clone()
                    .map_err(ResolveDnsError::new)?,
            };
            Ok(resolved.rotated())
        })
    }
}

fn inflight_lookup(inflight: &mut HashMap<String, Weak<Lookup>>, name: &str) -> Arc<Lookup> {
    if let Some(lookup) = inflight.get(name).and_then(Weak::upgrade) {
        lookup
    } else {
        let lookup = Arc::new(OnceCell::new());
        inflight.insert(name.into(), Arc::downgrade(&lookup));
        lookup
    }
}

#[derive(Debug)]
struct SystemDns;

impl ResolveDns for SystemDns {
    fn resolve_dns<'a>(&'a self, name: &'a str) -> DnsFuture<'a> {
        static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
        // The S3 suite reaches its loopback server by AWS endpoint names, to
        // run copies whose settings name AWS endpoints.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK").is_some_and(|v| v == "1")
            && super::aws::endpoint(name).is_some()
        {
            return DnsFuture::new(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) });
        }
        DnsFuture::new(async move {
            let slots =
                SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOOKUPS)));
            let name = name.to_owned();
            system_lookup(slots.clone(), move || {
                (name.as_str(), 0)
                    .to_socket_addrs()
                    .map(|addresses| addresses.map(|a| a.ip()).collect())
            })
            .await
        })
    }
}

// A pooled HTTP connection can satisfy a request while a speculative connection
// is resolving DNS. libc lookups cannot be cancelled. This process-wide pool
// runs only DNS, so it does not delay shutdown of the transfer's runtime.
async fn system_lookup(
    slots: Arc<tokio::sync::Semaphore>,
    lookup: impl FnOnce() -> std::io::Result<Vec<IpAddr>> + Send + 'static,
) -> Result<Vec<IpAddr>, ResolveDnsError> {
    static POOL: OnceLock<std::io::Result<tokio::runtime::Runtime>> = OnceLock::new();
    let permit = slots.acquire_owned().await.map_err(ResolveDnsError::new)?;
    let pool = POOL.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .thread_name("syq-s3-dns")
            .max_blocking_threads(MAX_CONCURRENT_LOOKUPS)
            .build()
    });
    let pool = pool
        .as_ref()
        .map_err(|error| ResolveDnsError::new(std::io::Error::other(error.to_string())))?;
    let (send, receive) = tokio::sync::oneshot::channel();
    pool.spawn_blocking(move || {
        if !send.is_closed() {
            let result = lookup();
            drop(permit);
            let _ = send.send(result);
        }
    });
    receive
        .await
        .map_err(ResolveDnsError::new)?
        .map_err(ResolveDnsError::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn cancelled_lookup_does_not_delay_runtime_shutdown() {
        use std::sync::mpsc;
        use std::time::Duration;
        let (entered, started) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let (stopped, shutdown) = mpsc::channel();
        let (cancel, cancellation) = tokio::sync::oneshot::channel::<()>();
        let owner = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let request = tokio::spawn(system_lookup(
                    Arc::new(tokio::sync::Semaphore::new(1)),
                    move || {
                        entered.send(()).unwrap();
                        blocked.recv_timeout(Duration::from_secs(10)).unwrap();
                        Ok(vec!["127.0.0.1".parse().unwrap()])
                    },
                ));
                cancellation.await.unwrap();
                request.abort();
                assert!(request.await.unwrap_err().is_cancelled());
            });
            drop(runtime);
            stopped.send(()).unwrap();
        });
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        cancel.send(()).unwrap();
        let finished = shutdown.recv_timeout(Duration::from_secs(1));
        // Always release the worker and join the owner, including the regression case.
        release.send(()).unwrap();
        owner.join().unwrap();
        assert!(finished.is_ok(), "cancelled DNS blocked runtime shutdown");
    }

    #[tokio::test]
    async fn cancelled_lookup_holds_capacity_until_system_call_finishes() {
        use std::sync::mpsc;
        use std::time::Duration;
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, blocked) = mpsc::channel();
        let first = tokio::spawn(system_lookup(slots.clone(), move || {
            entered.send(()).unwrap();
            blocked.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(Vec::new())
        }));
        started.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(slots.available_permits(), 0);
        release.send(()).unwrap();
        let next = tokio::time::timeout(
            Duration::from_secs(5),
            system_lookup(slots.clone(), || Ok(vec!["127.0.0.1".parse().unwrap()])),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(next, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn system_lookup_preserves_failure_and_releases_capacity() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let error = system_lookup(slots.clone(), || {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "test DNS failure",
            ))
        })
        .await
        .unwrap_err();
        assert!(format!("{error:?}").contains("test DNS failure"));
        assert_eq!(slots.available_permits(), 1);
    }

    #[derive(Debug)]
    struct Resolver(Arc<AtomicUsize>);
    impl ResolveDns for Resolver {
        fn resolve_dns<'a>(&'a self, name: &'a str) -> DnsFuture<'a> {
            self.0.fetch_add(1, Ordering::SeqCst);
            DnsFuture::new(async move {
                tokio::task::yield_now().await;
                if name == "missing" {
                    Err(ResolveDnsError::new(std::io::Error::other("missing")))
                } else {
                    Ok(vec!["127.0.0.1".parse().unwrap()])
                }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shares_inflight_lookups_and_caches_only_successes_until_expiry() {
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = CoalescingDns::new(SharedDnsResolver::new(Resolver(calls.clone())));
        for name in ["example", "missing"] {
            let before = calls.load(Ordering::SeqCst);
            let results =
                futures_util::future::join_all((0..256).map(|_| resolver.resolve_dns(name))).await;
            assert!(results.iter().all(|r| r.is_ok() == (name == "example")));
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
            let _ = resolver.resolve_dns(name).await;
            if name == "example" {
                assert_eq!(calls.load(Ordering::SeqCst), before + 1);
                tokio::time::advance(CACHE_TTL).await;
                resolver.resolve_dns(name).await.unwrap();
            }
            assert_eq!(calls.load(Ordering::SeqCst), before + 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cache_evicts_the_oldest_answer_at_capacity() {
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = CoalescingDns::new(SharedDnsResolver::new(Resolver(calls.clone())));
        for index in 0..=CACHE_CAPACITY {
            resolver.resolve_dns(&index.to_string()).await.unwrap();
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        resolver.resolve_dns("1").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), CACHE_CAPACITY + 1);
        resolver.resolve_dns("0").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), CACHE_CAPACITY + 2);
    }

    #[tokio::test]
    async fn distinct_names_are_resolved_independently() {
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = CoalescingDns::new(SharedDnsResolver::new(Resolver(calls.clone())));
        let (a, b) = tokio::join!(
            resolver.resolve_dns("example"),
            resolver.resolve_dns("missing")
        );
        assert!(a.is_ok());
        assert!(b.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[derive(Debug)]
    struct MultiResolver {
        calls: Arc<AtomicUsize>,
        answers: Mutex<Vec<Vec<IpAddr>>>,
    }
    impl MultiResolver {
        fn new(answers: Vec<Vec<IpAddr>>) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    calls: calls.clone(),
                    answers: Mutex::new(answers),
                },
                calls,
            )
        }
    }
    impl ResolveDns for MultiResolver {
        fn resolve_dns<'a>(&'a self, _: &'a str) -> DnsFuture<'a> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = {
                let answers = self.answers.lock().unwrap();
                answers[call.min(answers.len() - 1)].clone()
            };
            DnsFuture::new(async move {
                tokio::task::yield_now().await;
                Ok(answer)
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rotates_cached_and_coalesced_multi_ip_answers_keeping_all_addresses() {
        let ips: Vec<IpAddr> = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
            .into_iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        let (inner, calls) = MultiResolver::new(vec![ips.clone()]);
        let resolver = CoalescingDns::new(SharedDnsResolver::new(inner));

        // Coalesced cold-start callers share one lookup and spread evenly across all VIPs.
        let burst = futures_util::future::join_all((0..12).map(|_| resolver.resolve_dns("bucket")))
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut first_counts = [0usize; 3];
        for list in &burst {
            assert_eq!(list.len(), 3);
            let start = ips.iter().position(|ip| *ip == list[0]).unwrap();
            assert_eq!(list[1], ips[(start + 1) % 3]);
            assert_eq!(list[2], ips[(start + 2) % 3]);
            first_counts[start] += 1;
        }
        assert_eq!(first_counts, [4, 4, 4]);

        // Sequential cache hits rotate round-robin without skew from other hostnames.
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![ips[0], ips[1], ips[2]]
        );
        assert_eq!(
            resolver.resolve_dns("other").await.unwrap(),
            vec![ips[0], ips[1], ips[2]]
        );
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![ips[1], ips[2], ips[0]]
        );
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![ips[2], ips[0], ips[1]]
        );
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![ips[0], ips[1], ips[2]]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn mixed_family_answers_rotate_within_each_family_in_place() {
        let ips =
            |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|ip| ip.parse().unwrap()).collect() };
        // IPv6 first, as getaddrinfo commonly sorts them: the first address
        // stays IPv6 and each family's addresses take turns at its positions.
        let resolved = Resolved::new(ips(&[
            "2001:db8::1",
            "2001:db8::2",
            "10.0.0.1",
            "10.0.0.2",
            "10.0.0.3",
        ]));
        let turns: Vec<_> = (0..6).map(|_| resolved.rotated()).collect();
        assert_eq!(turns[0], resolved.addresses);
        assert_eq!(
            turns[1],
            ips(&[
                "2001:db8::2",
                "2001:db8::1",
                "10.0.0.2",
                "10.0.0.3",
                "10.0.0.1"
            ])
        );
        assert_eq!(
            turns[2],
            ips(&[
                "2001:db8::1",
                "2001:db8::2",
                "10.0.0.3",
                "10.0.0.1",
                "10.0.0.2"
            ])
        );
        let mut first_v6 = HashMap::new();
        let mut first_v4 = HashMap::new();
        for turn in &turns {
            let mut sorted = turn.clone();
            sorted.sort();
            let mut all = resolved.addresses.clone();
            all.sort();
            assert_eq!(sorted, all);
            for (ip, original) in turn.iter().zip(&resolved.addresses) {
                assert_eq!(ip.is_ipv4(), original.is_ipv4());
            }
            *first_v6.entry(turn[0]).or_insert(0) += 1;
            *first_v4.entry(turn[2]).or_insert(0) += 1;
        }
        assert!(first_v6.values().all(|&n| n == 3), "{first_v6:?}");
        assert!(first_v4.values().all(|&n| n == 2), "{first_v4:?}");

        // Interleaved families and one IPv4 first keep that pattern too.
        let resolved = Resolved::new(ips(&["10.0.0.1", "2001:db8::1", "10.0.0.2", "2001:db8::2"]));
        assert_eq!(resolved.rotated(), resolved.addresses);
        assert_eq!(
            resolved.rotated(),
            ips(&["10.0.0.2", "2001:db8::2", "10.0.0.1", "2001:db8::1"])
        );

        // One address per family has nothing to rotate.
        let resolved = Resolved::new(ips(&["2001:db8::1", "10.0.0.1"]));
        for _ in 0..3 {
            assert_eq!(resolved.rotated(), resolved.addresses);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn single_ip_and_empty_answers_preserve_fast_path_and_cache_rules() {
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        let (single, single_calls) = MultiResolver::new(vec![vec![ip]]);
        let single_resolver = CoalescingDns::new(SharedDnsResolver::new(single));
        for _ in 0..4 {
            assert_eq!(single_resolver.resolve_dns("one").await.unwrap(), vec![ip]);
        }
        assert_eq!(single_calls.load(Ordering::SeqCst), 1);

        let (empty, empty_calls) = MultiResolver::new(vec![Vec::new()]);
        let empty_resolver = CoalescingDns::new(SharedDnsResolver::new(empty));
        assert!(empty_resolver.resolve_dns("none").await.unwrap().is_empty());
        assert!(empty_resolver.resolve_dns("none").await.unwrap().is_empty());
        assert_eq!(empty_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_expiry_refreshes_and_rotates_new_addresses() {
        let first: Vec<IpAddr> = vec!["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()];
        let second: Vec<IpAddr> = vec!["10.0.1.1".parse().unwrap(), "10.0.1.2".parse().unwrap()];
        let (inner, calls) = MultiResolver::new(vec![first.clone(), second.clone()]);
        let resolver = CoalescingDns::new(SharedDnsResolver::new(inner));

        assert_eq!(resolver.resolve_dns("bucket").await.unwrap(), first);
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![first[1], first[0]]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(CACHE_TTL).await;
        assert_eq!(resolver.resolve_dns("bucket").await.unwrap(), second);
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![second[1], second[0]]
        );
        assert_eq!(
            resolver.resolve_dns("bucket").await.unwrap(),
            vec![second[0], second[1]]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn leaves_out_only_a_family_that_this_machine_cannot_use() {
        let all: Vec<IpAddr> = ["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"]
            .map(|ip| ip.parse().unwrap())
            .into();
        let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = all.iter().partition(|ip| ip.is_ipv4());
        assert_eq!(usable(all.clone(), |ip| ip.is_ipv4()), v4);
        assert_eq!(usable(all.clone(), |ip| ip.is_ipv6()), v6);
        assert_eq!(usable(all.clone(), |_| true), all);
        assert_eq!(usable(all.clone(), |_| false), all);
        assert_eq!(usable(v6.clone(), |_| false), v6);
    }

    #[tokio::test]
    async fn tells_whether_this_machine_reaches_a_host() {
        let resolver = CoalescingDns::default();
        assert!(resolver.reaches("127.0.0.1").await);
        // On Linux, a broadcast address needs a permission.
        #[cfg(target_os = "linux")]
        assert!(!resolver.reaches("255.255.255.255").await);
    }
}
