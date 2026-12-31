//! What requests do while no local port is free for another connection.
//!
//! Each connection to a service takes a local port, and Linux keeps that of a closed one
//! for a minute. So a few large batches of small files soon after each other can use up
//! all of them. A request then waits until a connection that is open has nothing else to
//! do, or until there is a port again.
//!
//! It must not fail and try again later instead. Before a connection fails for this
//! reason, the kernel has looked at every port, which takes long enough for another
//! request to be done. Hyper hands the connection of that one to the request that still
//! waits for its own, and drops it if that fails. Each failure would cost the copy a
//! connection that works, whose port would be taken for another minute.
use super::BoxError;
use std::{
    error::Error,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

/// How often one of the requests that wait looks whether there is a port. The kernel
/// takes about a millisecond of processor time to find out that there is none.
const PAUSE: Duration = Duration::from_millis(100);
/// Longer than any system that syq runs on keeps the port of a closed connection.
const LONGEST: Duration = Duration::from_secs(90);

#[derive(Debug, Default)]
pub(super) struct Ports {
    /// Set while there is none, to when it is worth it to look again.
    look: Mutex<Option<Instant>>,
    /// The first in line looks, and the others wait for that.
    line: tokio::sync::Mutex<()>,
    said: AtomicBool,
    /// So many connections can be made, as if there were no port for others.
    #[cfg(test)]
    room: Option<std::sync::atomic::AtomicUsize>,
}
#[cfg(test)]
impl Ports {
    pub fn with_room(connections: usize) -> Self {
        Self {
            room: Some(connections.into()),
            ..Self::default()
        }
    }
    pub fn set_room(&self, connections: usize) {
        self.room.as_ref().unwrap().store(connections, Relaxed);
    }
}

/// Whether this machine has an address from which it can reach one of these. If not, a
/// connection fails as if there were no port. UDP has ports of its own.
pub(super) fn reaches(addresses: impl IntoIterator<Item = IpAddr>) -> bool {
    addresses.into_iter().any(|address| {
        let any: IpAddr = match address {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        // This sends nothing.
        UdpSocket::bind((any, 0)).is_ok_and(|socket| socket.connect((address, 443)).is_ok())
    })
}

/// There was no port a moment ago.
fn none() -> BoxError {
    std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into()
}

/// Whether a connection failed because it got no port.
pub(super) fn are_taken(error: &BoxError) -> bool {
    let mut next: Option<&(dyn Error + 'static)> = Some(&**error);
    while let Some(error) = next {
        if let Some(error) = error.downcast_ref::<std::io::Error>() {
            return error.kind() == std::io::ErrorKind::AddrNotAvailable;
        }
        next = error.source();
    }
    false
}

impl Ports {
    /// Make a connection, unless there was no port a moment ago.
    pub async fn connect<T, E: Into<BoxError>>(
        &self,
        connect: impl Future<Output = Result<T, E>>,
    ) -> Result<T, BoxError> {
        let looks = {
            let mut look = self.look.lock().unwrap();
            if let Some(at) = *look {
                let now = Instant::now();
                if now < at {
                    return Err(none());
                }
                *look = Some(now + PAUSE);
            }
            look.is_some()
        };
        #[cfg(test)]
        if let Some(room) = &self.room {
            let less = |room: usize| room.checked_sub(1);
            if room.fetch_update(Relaxed, Relaxed, less).is_err() {
                *self.look.lock().unwrap() = Some(Instant::now() + PAUSE);
                return Err(none());
            }
        }
        let connected = connect.await.map_err(Into::into);
        if connected.as_ref().is_err_and(are_taken) {
            *self.look.lock().unwrap() = Some(Instant::now() + PAUSE);
        } else if looks {
            // One that got its port before there was none for others says nothing.
            *self.look.lock().unwrap() = None;
        }
        connected
    }

    /// Make a connection to `host` with `connect` once there is a port.
    pub async fn wait<T, F>(
        &self,
        host: &str,
        mut connect: impl FnMut() -> F,
    ) -> Result<T, BoxError>
    where
        F: Future<Output = Result<T, BoxError>>,
    {
        if !self.said.swap(true, Relaxed) {
            crate::open_files::no_port(host);
        }
        let began = Instant::now();
        loop {
            {
                let _first = self.line.lock().await;
                loop {
                    let look = *self.look.lock().unwrap();
                    match look.filter(|at| *at > Instant::now()) {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => break,
                    }
                }
            }
            match connect().await {
                Err(error) if are_taken(&error) && began.elapsed() < LONGEST => {}
                connected => return connected,
            }
        }
    }
}
