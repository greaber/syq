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
    let won = race(&addresses, limit, move |address| {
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
    let [a, b, c] = [1, 2, 3].map(|n| address(n, true));
    let [d, e] = [4, 5].map(|n| address(n, false));
    let mut seen = Seen::default();
    assert_eq!(seen.order(&[a, b, d]), None);
    seen.answered.push(a);
    assert_eq!(seen.order(&[b, c, a, d]).unwrap(), [b, c, a, d]);
    // Another host.
    assert_eq!(seen.order(&[c, e]), None);
    let mut seen = Seen {
        answered: vec![d],
        lost: vec![a],
    };
    assert_eq!(seen.order(&[a, b, e, d]).unwrap(), [e, d, b, a]);
    seen.lost.push(e);
    assert_eq!(seen.order(&[a, b, e, d]).unwrap(), [b, d, a, e]);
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
    let agent = agent_with(
        Config::builder().proxy(None).build(),
        Fixed(vec![gone, good]),
    );
    for _ in 0..3 {
        let mut response = agent.get("http://several.test/").call().unwrap();
        assert_eq!(response.body_mut().read_to_string().unwrap(), "hi");
    }
}
