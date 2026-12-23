use super::*;
use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    sync::atomic::{AtomicUsize, Ordering},
};
use ureq::unversioned::{resolver::ResolvedSocketAddrs, transport::NextTimeout};

const LONG: Duration = Duration::from_secs(60);

fn address(last: u16, v6: bool) -> SocketAddr {
    let ip = if v6 { "[2001:db8::1]" } else { "192.0.2.1" };
    format!("{ip}:{last}").parse().unwrap()
}

fn refused() -> Error {
    Error::Io(std::io::ErrorKind::ConnectionRefused.into())
}

/// Race with what each of the addresses with ports 1, 2 and so on does: wait so
/// long, and then answer or fail. Returns who won, who was asked, and the time.
fn run(each: &[(Duration, bool)], limit: Option<Duration>) -> (Option<u16>, usize, Duration) {
    let addresses: Vec<_> = (1..).zip(each).map(|(n, _)| address(n, n == 1)).collect();
    let (each, asked) = (each.to_vec(), Arc::new(AtomicUsize::new(0)));
    let (count, began) = (asked.clone(), Instant::now());
    let won = race(&addresses, limit, NEXT, move |address, _| {
        count.fetch_add(1, Ordering::SeqCst);
        let (wait, answers) = each[usize::from(address.port()) - 1];
        std::thread::sleep(wait);
        answers.then_some(()).ok_or_else(refused)
    });
    let won = won.ok().flatten().map(|((), address, lost)| {
        assert_eq!(lost.len() + 1, usize::from(address.port()));
        address.port()
    });
    (won, asked.load(Ordering::SeqCst), began.elapsed())
}

#[test]
fn a_silent_address_does_not_hold_up_another() {
    let (won, asked, time) = run(&[(LONG, true), (Duration::ZERO, true)], None);
    assert_eq!((won, asked), (Some(2), 2));
    assert!(time >= NEXT && time < LONG / 4, "{time:?}");
}

#[test]
fn others_are_not_asked_when_the_first_answers() {
    let (won, asked, _) = run(&[(Duration::ZERO, true), (Duration::ZERO, true)], None);
    assert_eq!((won, asked), (Some(1), 1));
}

/// The first one is slow but not silent, and nobody is faster.
#[test]
fn an_address_that_was_tried_first_can_still_win() {
    let (won, asked, _) = run(&[(NEXT * 2, true), (LONG, true)], None);
    assert_eq!((won, asked), (Some(1), 2));
}

#[test]
fn a_refused_connection_is_followed_by_the_next_at_once() {
    let failed = (Duration::ZERO, false);
    let (won, asked, _) = run(&[failed, failed, (Duration::ZERO, true)], None);
    assert_eq!((won, asked), (Some(3), 3));
    assert_eq!(run(&[failed, failed], None).0, None);
}

#[test]
fn silent_addresses_do_not_take_longer_than_allowed() {
    let (won, _, time) = run(&[(LONG, true), (LONG, true)], Some(NEXT * 2));
    assert_eq!(won, None);
    assert!(time >= NEXT * 2 && time < LONG / 4, "{time:?}");
}

/// As when a check for updates may take two seconds to connect.
#[test]
fn the_last_of_many_addresses_is_still_tried_in_time() {
    let mut each = vec![(LONG, true); 7];
    each.push((Duration::ZERO, true));
    let limit = Duration::from_secs(2);
    let (won, asked, time) = run(&each, Some(limit));
    assert_eq!((won, asked), (Some(8), 8));
    assert!(time < limit, "{time:?}");
}

#[test]
fn an_attempt_gets_only_the_time_that_is_left() {
    let limit = NEXT * 4;
    let (first, second) = (address(1, true), address(2, false));
    let raced = race(&[first, second], Some(limit), NEXT, move |address, left| {
        if address == first {
            std::thread::sleep(LONG);
        }
        Ok(left.unwrap())
    });
    let (left, _, before) = raced.unwrap().unwrap();
    assert!(left <= limit - NEXT && !left.is_zero(), "{left:?}");
    assert_eq!(before, [first]);
}

#[test]
fn both_kinds_of_addresses_take_turns() {
    let [a, b, c] = [1, 2, 3].map(|n| address(n, true));
    let [d, e] = [4, 5].map(|n| address(n, false));
    assert_eq!(alternate(&[a, b, c, d, e]), [a, d, b, e, c]);
    assert_eq!(alternate(&[d, a, e]), [d, a, e]);
    assert_eq!(alternate(&[a, b]), [a, b]);
}

/// The system often gives another order each time, to spread connections over
/// several servers.
#[test]
fn only_what_lost_is_avoided() {
    let [a, b] = [1, 2].map(|n| address(n, true));
    let [d, e] = [4, 5].map(|n| address(n, false));
    let mut seen = Seen::default();
    seen.won(d, vec![a]);
    // Nothing has answered over IPv6.
    assert_eq!(seen.order(&[a, b, e, d]), [e, d, b, a]);
    assert_eq!(seen.order(&[b, d]), [d, b]);
    // One of them does, and the other one stopped.
    seen.won(b, vec![d]);
    assert_eq!(seen.order(&[a, b, e, d]), [b, e, a, d]);
    seen.won(a, vec![]);
    assert_eq!((seen.answered, seen.lost), (vec![b, a], vec![d]));
}

#[test]
fn an_address_that_stops_answering_is_given_up() {
    let (first, second) = (address(1, true), address(2, false));
    let began = Instant::now();
    let raced = race(&[first, second], None, NEXT / 2, move |address, _| {
        if address == first {
            std::thread::sleep(LONG);
        }
        Ok(())
    });
    assert_eq!(raced.unwrap().unwrap(), ((), second, vec![first]));
    assert!(began.elapsed() < LONG / 4);
}

/// One address refuses, and the other one is silent, or runs out of time.
#[test]
fn a_reason_is_told_rather_than_the_time() {
    let (first, second) = (address(1, true), address(2, false));
    for wait in [LONG, NEXT / 2] {
        let raced = race(&[first, second], Some(NEXT), NEXT, move |address, _| {
            if address == first {
                return Err(refused());
            }
            std::thread::sleep(wait);
            Err::<(), _>(Error::Timeout(ureq::Timeout::Connect))
        });
        assert!(matches!(raced, Err(Error::Io(_))));
    }
}

/// The first address accepts a connection, but no TLS handshake follows. With
/// one address after another, the second one would never be tried.
#[test]
fn hosts_that_need_no_proxy_race_too() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let gone = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    for exception in ["several.test", "other.test"] {
        let proxy = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
            .host("127.0.0.1")
            .port(silent.local_addr().unwrap().port())
            .no_proxy(exception)
            .build()
            .unwrap();
        let config = crate::tls::config_builder()
            .proxy(Some(proxy))
            .timeout_connect(Some(NEXT * 2))
            .build();
        let agent = agent_with(config, Fixed(vec![silent.local_addr().unwrap(), gone]));
        let error = agent.get("https://several.test/").call().unwrap_err();
        let refused = matches!(error, Error::Io(_));
        assert_eq!(
            refused,
            exception == "several.test",
            "{exception}: {error:?}"
        );
    }
}

/// Two hosts with the same addresses, of which each serves only one.
#[test]
fn what_is_known_of_one_host_says_nothing_about_another() {
    let race = Race::default();
    let (a, b) = (address(1, true), address(2, false));
    let [one, two] = ["one.test", "two.test"].map(|host| (host.to_owned(), 443));
    let mut seen = race.seen.lock().unwrap();
    seen.entry(one.clone()).or_default().won(b, vec![a]);
    assert_eq!(seen[&one].order(&[a, b]), [b, a]);
    assert_eq!(seen.entry(two).or_default().order(&[a, b]), [a, b]);
}

/// Two addresses accept a connection, but no TLS handshake follows. The third
/// one is tried when more than half of the time is over, and needs the rest.
#[test]
fn a_late_attempt_has_time_for_tls() {
    let name = "several.test".to_owned();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed([name]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(signing_key.serialize_der().into());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let listeners = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let addresses = listeners
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    let [first, second, good] = listeners;
    std::thread::spawn(move || {
        let (stream, _) = good.accept().unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        let mut stream = rustls::StreamOwned::new(connection, stream);
        let _ = stream.read(&mut [0; 4096]);
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
        stream.write_all(answer).unwrap();
        stream.flush().unwrap();
    });
    let root = ureq::tls::Certificate::from_der(cert.der()).to_owned();
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(vec![root])))
        .unversioned_rustls_crypto_provider(provider)
        .build();
    let config = Config::builder()
        .proxy(None)
        .tls_config(tls)
        .timeout_connect(Some(NEXT * 4))
        .build();
    let began = Instant::now();
    let agent = agent_with(config, Fixed(addresses.to_vec()));
    let mut response = agent.get("https://several.test/").call().unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "hi");
    assert!(began.elapsed() > NEXT * 2);
    drop((first, second));
}

#[derive(Debug)]
struct Fixed(Vec<SocketAddr>);
impl Resolver for Fixed {
    fn resolve(
        &self,
        _: &ureq::http::Uri,
        _: &Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let mut all = self.empty();
        self.0.iter().for_each(|address| all.push(*address));
        Ok(all)
    }
}

/// The first request finds the address that answers, and the others use it.
#[test]
fn an_agent_downloads_from_the_address_that_answers() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let good = server.local_addr().unwrap();
    // Nobody listens there any more.
    let gone = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    std::thread::spawn(move || {
        for stream in server.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
            stream.write_all(answer).unwrap();
        }
    });
    let config = Config::builder().proxy(None).build();
    let agent = agent_with(config, Fixed(vec![gone, good]));
    for _ in 0..3 {
        let mut response = agent.get("http://several.test/").call().unwrap();
        assert_eq!(response.body_mut().read_to_string().unwrap(), "hi");
    }
}
