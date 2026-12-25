//! An SSH link that cannot reuse a control login. The new login hands
//! its descriptors to the waiting syq on the same account. There is no
//! forwarded port, arbitrary socket path or extra copy of the payload.
use super::pipe::Pipe;
use crate::{
    descriptor_broker::{self, HandedConnection, HandedOff},
    private_broker::{
        BrokerBase, BrokerDirectory, BrokerTicket, PrivateBroker, PrivateBrokerConfig,
        TrackedStream, TICKET_SECRET_LEN,
    },
};
use anyhow::{ensure, Result};
use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;
use subtle::ConstantTimeEq;

pub(super) struct Waiting {
    _broker: PrivateBroker,
    incoming: mpsc::Receiver<Pipe>,
}

impl Waiting {
    pub fn start(timeout: Duration) -> Result<(Self, BrokerTicket)> {
        let mut secret = [0; TICKET_SECRET_LEN];
        getrandom::fill(&mut secret)?;
        let (send, incoming) = mpsc::sync_channel(1);
        let broker = PrivateBroker::start_managed(
            PrivateBrokerConfig {
                directory: BrokerDirectory::Ticketed {
                    prefix: "p-",
                    base: BrokerBase::Account,
                },
                listener_thread: "data-login",
                client_thread: "data-join",
                inline_on_thread_failure: false,
                max_connections: 1,
                io_timeout: timeout,
            },
            move |stream, _| {
                if let Ok(pipe) = admit(stream, &secret) {
                    let _ = send.try_send(pipe);
                }
            },
        )?;
        let ticket = broker.ticket(secret)?;
        Ok((
            Self {
                _broker: broker,
                incoming,
            },
            ticket,
        ))
    }

    pub fn accept(self, timeout: Duration) -> Result<Pipe> {
        Ok(self.incoming.recv_timeout(timeout)?)
    }
}

fn admit(mut stream: TrackedStream, secret: &[u8; TICKET_SECRET_LEN]) -> Result<Pipe> {
    let mut offered = [0; TICKET_SECRET_LEN];
    stream.read_exact(&mut offered)?;
    ensure!(bool::from(offered.ct_eq(secret)), "invalid data login");
    let socket = stream.try_clone()?;
    let (input, output) = descriptor_broker::receive_standard_streams(&socket)?;
    HandedConnection::accept(&mut stream)?;
    // Remove this socket from the broker's shutdown list before dropping
    // the one-use listener. The SSH session lives as long as the pipe.
    drop(stream);
    let mut pipe = Pipe::login(input, output);
    pipe.lifetime.handoff = Some(socket);
    Ok(pipe)
}

pub(super) fn join(ticket: BrokerTicket, timeout: Duration) -> Result<HandedOff> {
    let mut socket = ticket.connect(BrokerBase::Account)?;
    socket.set_write_timeout(Some(timeout))?;
    socket.write_all(ticket.secret())?;
    descriptor_broker::hand_over_streams(socket, 0, 1)
}
