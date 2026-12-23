use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Stops a connection that the client has given up (`server::given_up`). Others
/// do its work again, once it can change nothing more. Nobody needs what its
/// long requests still find out or prepare.
#[derive(Clone, Default)]
pub(crate) struct Stop(Arc<State>);

#[derive(Default)]
struct State {
    stopped: AtomicBool,
    /// Locked while the connection can change something.
    busy: Mutex<()>,
    cut_short: AtomicBool,
}

impl Stop {
    /// From now on the connection begins nothing. `wait` for what it is doing.
    pub(crate) fn set(&self) {
        self.0.stopped.store(true, Ordering::SeqCst);
    }

    pub(crate) fn wait(&self) {
        drop(self.lock());
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.stopped.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.0.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hold the result while a request is carried out. None once this is set.
    pub(crate) fn turn(&self) -> Option<MutexGuard<'_, ()>> {
        let turn = self.lock();
        (!self.is_set()).then_some(turn)
    }

    /// Do what others may not overlap with, unless this is set. It can be part
    /// of a request, which then has the turn, or follow the last one.
    pub(super) fn unless_set(&self, act: impl FnOnce()) {
        let _turn = self.0.busy.try_lock();
        if !self.is_set() {
            act();
        }
    }

    /// Fail if it is set. Ask between two steps of what can take long, but
    /// finishes nothing.
    pub(crate) fn check(&self) -> io::Result<()> {
        if self.is_set() {
            self.0.cut_short.store(true, Ordering::Relaxed);
            return Err(io::Error::other("this connection was given up"));
        }
        Ok(())
    }

    /// Whether `check` has ended a request. Do not answer that one. The client
    /// may still listen, and would take it for a failure of the file.
    pub(crate) fn cut_short(&self) -> bool {
        self.0.cut_short.load(Ordering::Relaxed)
    }

    /// Read `inner` until it is set.
    pub(super) fn reading<R: Read>(&self, inner: R) -> impl Read + use<'_, R> {
        struct Reading<'a, R>(&'a Stop, R);
        impl<R: Read> Read for Reading<'_, R> {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                self.0.check()?;
                self.1.read(bytes)
            }
        }
        Reading(self, inner)
    }
}
