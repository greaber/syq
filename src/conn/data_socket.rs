//! A direct data connection's socket, apart from the bytes it carries.

use super::tcp_socket_stats;
use crate::proto::TcpSocketStats;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use syq_proto::udp;

/// Clones refer to the same connection.
#[derive(Clone)]
pub(crate) enum DataSocket {
    Tcp(Arc<TcpStream>),
    Udp(udp::Stream),
}

impl From<TcpStream> for DataSocket {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(Arc::new(stream))
    }
}

impl DataSocket {
    pub(crate) fn tcp(&self) -> Option<&Arc<TcpStream>> {
        match self {
            Self::Tcp(stream) => Some(stream),
            Self::Udp(_) => None,
        }
    }

    /// End both directions, which also ends reads and writes that wait.
    pub(crate) fn shutdown(&self) {
        match self {
            Self::Tcp(stream) => {
                // Once the peer has ended its side, macOS refuses `Both`.
                if stream.shutdown(std::net::Shutdown::Both).is_err() {
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                }
            }
            Self::Udp(stream) => stream.shutdown(),
        }
    }

    /// End both directions, and lose what is still on its way.
    pub(crate) fn abort(&self) {
        match self {
            // The peer's next segment is refused once this end is closed.
            Self::Tcp(_) => self.shutdown(),
            Self::Udp(stream) => stream.abort(),
        }
    }

    /// The peer has authenticated, so reads and writes may take any time.
    pub(crate) fn end_handshake(&self) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => {
                stream.set_read_timeout(None)?;
                stream.set_write_timeout(None)
            }
            Self::Udp(stream) => {
                stream.set_read_deadline(None);
                Ok(())
            }
        }
    }

    /// Where the peer is.
    pub(crate) fn peer(&self) -> Option<IpAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr().ok(),
            Self::Udp(stream) => Some(stream.peer()),
        }
        .map(|peer| peer.ip())
    }

    /// Whether the peer has closed the connection.
    pub(crate) fn is_closed(&self) -> bool {
        match self {
            Self::Tcp(stream) => crate::bwlimit::transport::socket_closed(&**stream),
            Self::Udp(stream) => stream.is_closed(),
        }
    }

    pub(crate) fn stats(&self) -> Option<TcpSocketStats> {
        match self {
            Self::Tcp(stream) => tcp_socket_stats(stream),
            Self::Udp(stream) => Some(udp_stats(stream)),
        }
    }

    pub(crate) fn watch(&self) -> WatchedSocket {
        match self {
            Self::Tcp(stream) => WatchedSocket::Tcp(Arc::downgrade(stream)),
            Self::Udp(stream) => WatchedSocket::Udp(stream.clone()),
        }
    }
}

/// A data socket to read counters from. It does not keep a TCP socket open.
pub(crate) enum WatchedSocket {
    Tcp(std::sync::Weak<TcpStream>),
    Udp(udp::Stream),
}

impl WatchedSocket {
    pub(crate) fn stats(&self) -> Option<TcpSocketStats> {
        match self {
            Self::Tcp(stream) => tcp_socket_stats(&*stream.upgrade()?),
            Self::Udp(stream) => Some(udp_stats(stream)),
        }
    }
}

fn udp_stats(stream: &udp::Stream) -> TcpSocketStats {
    let report = stream.report();
    // Neither is known before the first answer.
    let known = |nanoseconds: u64| (nanoseconds > 0).then_some(nanoseconds / 1000);
    TcpSocketStats {
        congestion_control: Some(TcpSocketStats::UDP.into()),
        bytes_sent: Some(report.counters.bytes_sent),
        bytes_retransmitted: Some(report.counters.bytes_resent),
        segments_sent: Some(report.counters.packets_sent),
        segments_received: Some(report.counters.packets_received),
        retransmissions: Some(report.counters.packets_resent),
        rtt_us: known(report.round_trip),
        min_rtt_us: known(report.shortest_round_trip),
        bytes_delivered: Some(report.counters.bytes_delivered),
        ..TcpSocketStats::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_connection_ends_after_the_peer_has_ended_its_side() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        // Later, macOS would refuse this, too.
        let time = std::time::Duration::from_secs(20);
        peer.set_read_timeout(Some(time)).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!((&stream).read(&mut [0]).unwrap(), 0);
        let socket = DataSocket::from(stream);
        socket.shutdown();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        drop(socket);
    }
}
