//! A firewall for tests, as many servers have one: it lets in only what
//! answers something that was sent from inside, and forgets that after a while
//! without packets.

use super::socket::{now, Peer};
use super::Time;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

struct Firewall {
    port: u16,
    remembers: Time,
    /// How many more ports it does not let in, although something was sent
    /// there first. So it seems when a router at the client's end has given
    /// them other numbers.
    refuses: usize,
    refused: Vec<SocketAddr>,
    /// Who was let in, and when something last passed.
    let_in: HashMap<SocketAddr, Time>,
}

static ON: AtomicBool = AtomicBool::new(false);
static FIREWALLS: Mutex<Vec<Firewall>> = Mutex::new(Vec::new());

/// Protect this machine's `port` like this from now on.
pub(super) fn protect(port: u16, remembers: Time, refuses: usize) {
    let mut firewalls = FIREWALLS.lock().unwrap();
    match firewalls.iter_mut().find(|one| one.port == port) {
        Some(firewall) => (firewall.remembers, firewall.refuses) = (remembers, refuses),
        None => firewalls.push(Firewall {
            port,
            remembers,
            refuses,
            refused: Vec::new(),
            let_in: HashMap::new(),
        }),
    }
    ON.store(true, Ordering::SeqCst);
}

/// Do not protect `port` any more.
#[cfg(test)]
pub(super) fn open(port: u16) {
    FIREWALLS.lock().unwrap().retain(|one| one.port != port);
}

fn with<T>(socket: &UdpSocket, act: impl FnOnce(&mut Firewall) -> T) -> Option<T> {
    if !ON.load(Ordering::Relaxed) {
        return None;
    }
    let port = socket.local_addr().ok()?.port();
    let mut firewalls = FIREWALLS.lock().unwrap();
    let firewall = firewalls.iter_mut().find(|one| one.port == port)?;
    Some(act(firewall))
}

/// Something was sent from `socket`, `to` someone unless it is connected.
pub(super) fn sent(socket: &UdpSocket, to: Option<&Peer>) {
    let to = to.map(|to| to.address).or_else(|| socket.peer_addr().ok());
    let Some(to) = to else { return };
    with(socket, |firewall| {
        let is_new = !firewall.let_in.contains_key(&to) && !firewall.refused.contains(&to);
        if is_new && firewall.refuses > 0 {
            firewall.refuses -= 1;
            firewall.refused.push(to);
        }
        if !firewall.refused.contains(&to) {
            firewall.let_in.insert(to, now());
        }
    });
}

/// Whether what arrived at `socket` passes.
pub(super) fn lets_in(socket: &UdpSocket, from: Option<Peer>) -> bool {
    let Some(from) = from else { return true };
    let passes = with(socket, |firewall| {
        let remembers = firewall.remembers;
        let passed = firewall.let_in.get_mut(&from.address);
        passed.is_some_and(|at| {
            let remembered = now() < *at + remembers;
            if remembered {
                *at = now();
            }
            remembered
        })
    });
    passes.unwrap_or(true)
}
