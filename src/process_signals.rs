//! Process-wide termination defaults while no operation owns a signal.
//!
//! signal-hook and Tokio keep their OS handlers after a listener is dropped.
//! Each listener therefore needs an ownership lease: a permanent fallback
//! applies the normal termination action when no live operation handles it.
use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;
use tokio::signal::unix::{signal, Signal, SignalKind};

static OPERATION_CANCELS: AtomicBool = AtomicBool::new(false);
/// Which signals such an operation has received.
static OPERATION_CANCELLED: AtomicBool = AtomicBool::new(false);
static OPERATION_HUNG_UP: AtomicBool = AtomicBool::new(false);
static OPERATION_ENDS_ITS_LOGIN: AtomicBool = AtomicBool::new(false);
static OPERATION_COMPLETE: AtomicBool = AtomicBool::new(false);
static SERVICE_IS_ENDING: AtomicBool = AtomicBool::new(false);

/// This process runs an operation that cancels gracefully on SIGINT and
/// SIGTERM (`interrupt_and_terminate`), such as a descriptor copy: nothing
/// it starts should take those signals over to end the process.
pub(crate) fn mark_operation_cancels_on_signals() {
    OPERATION_CANCELS.store(true, Ordering::Relaxed);
}

/// Whether `mark_operation_cancels_on_signals` was called.
pub(crate) fn operation_cancels_on_signals() -> bool {
    OPERATION_CANCELS.load(Ordering::Relaxed)
}

/// Such an operation handles these signals from now on until it has ended its
/// SSH login. Until then, one that ends the process could leave it open.
pub(crate) fn mark_operation_ends_its_login() {
    OPERATION_ENDS_ITS_LOGIN.store(true, Ordering::Relaxed);
}

/// Whether a signal can end this process while its SSH login stays open.
pub(crate) fn operation_may_leave_its_login() -> bool {
    operation_cancels_on_signals() && !OPERATION_ENDS_ITS_LOGIN.load(Ordering::Relaxed)
}

/// Whether such an operation has received one of them.
pub(crate) fn operation_is_cancelled() -> bool {
    OPERATION_CANCELLED.load(Ordering::SeqCst)
}

/// The signals so far came when there was nothing left to cancel.
pub(crate) fn operation_was_not_cancelled() {
    OPERATION_CANCELLED.store(false, Ordering::SeqCst);
    OPERATION_HUNG_UP.store(false, Ordering::SeqCst);
}

/// Whether one of them was that its terminal closed.
pub(crate) fn operation_was_hung_up() -> bool {
    OPERATION_HUNG_UP.load(Ordering::SeqCst)
}

/// Such an operation has done all that it should.
pub(crate) fn mark_operation_complete() {
    OPERATION_COMPLETE.store(true, Ordering::SeqCst);
}

pub(crate) fn operation_is_complete() -> bool {
    OPERATION_COMPLETE.load(Ordering::SeqCst)
}

/// Whether such an operation ends without that. A signal can be the reason
/// before it is noted here, if it has ended an ssh of the operation, too.
pub(crate) fn operation_has_failed() -> bool {
    OPERATION_ENDS_ITS_LOGIN.load(Ordering::Relaxed) && !operation_is_complete()
}

/// Whether one of them is about to end this process as if it had no listener.
pub(super) fn operation_is_ending() -> bool {
    OPERATION_ENDS_ITS_LOGIN.load(Ordering::Relaxed) && operation_is_cancelled()
}

/// The service that this process runs got one of them
/// (`service::Server::stop_on_signals`). A signal handler can call this.
pub(crate) fn mark_service_is_ending() {
    SERVICE_IS_ENDING.store(true, Ordering::SeqCst);
}

/// Whether `mark_service_is_ending` was called. The process ends once the
/// service has closed its connections, which it does itself.
pub(crate) fn service_is_ending() -> bool {
    SERVICE_IS_ENDING.load(Ordering::SeqCst)
}

struct State {
    signal: i32,
    owners: AtomicUsize,
    fallback: OnceLock<io::Result<Option<signal_hook::SigId>>>,
}
impl State {
    const fn new(signal: i32) -> Self {
        Self {
            signal,
            owners: AtomicUsize::new(0),
            fallback: OnceLock::new(),
        }
    }
    fn install(&'static self) -> io::Result<bool> {
        let result = self.fallback.get_or_init(|| {
            // Preserve inherited ignore/custom dispositions. signal-hook
            // already chains a previous custom handler; only an original
            // default disposition needs our fallback after listeners vanish.
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(self.signal, std::ptr::null(), &mut previous) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // Leave SIG_IGN installed: replacing it with a caught handler
            // would reset it to SIG_DFL when an owned child execs (nohup).
            if previous.sa_sigaction == libc::SIG_IGN {
                return Ok(None);
            }
            let default = previous.sa_sigaction == libc::SIG_DFL;
            // The action uses only atomics and signal-hook's signal-safe
            // default emulation. It must outlive every individual listener.
            unsafe {
                signal_hook::low_level::register(self.signal, move || {
                    if default && self.owners.load(Ordering::Acquire) == 0 {
                        let _ = signal_hook::low_level::emulate_default_handler(self.signal);
                    }
                })
                .map(Some)
            }
        });
        result.as_ref().map(Option::is_none).map_err(|error| {
            error
                .raw_os_error()
                .map(io::Error::from_raw_os_error)
                .unwrap_or_else(|| io::Error::new(error.kind(), error.to_string()))
        })
    }
}
static INTERRUPT: State = State::new(libc::SIGINT);
static TERMINATE: State = State::new(libc::SIGTERM);
static HANGUP: State = State::new(libc::SIGHUP);

/// An inherited ignored signal applies to the operation and its exec children.
/// Callers must omit all listeners for it, including wakeup-only handlers.
pub(crate) fn inherited_is_ignored(signal: i32) -> io::Result<bool> {
    state(signal)?.install()
}

fn state(signal: i32) -> io::Result<&'static State> {
    match signal {
        libc::SIGINT => Ok(&INTERRUPT),
        libc::SIGTERM => Ok(&TERMINATE),
        libc::SIGHUP => Ok(&HANGUP),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported termination signal",
        )),
    }
}

pub(crate) struct Owned<T> {
    listeners: T,
    states: Vec<&'static State>,
}
impl<T> Deref for Owned<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.listeners
    }
}
impl<T> DerefMut for Owned<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.listeners
    }
}
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // Release ownership before unregistering/dropping the listeners.
        // A signal during teardown still has either another owner or its
        // default action; there is no interval with neither one.
        for state in &self.states {
            state.owners.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Install listeners before claiming their signals. Until installation has
/// succeeded, default termination (or an existing owner) remains responsible.
/// The install closure must clean up partial registrations on failure.
pub(crate) fn owned<T>(
    signals: &[i32],
    install: impl FnOnce() -> io::Result<T>,
) -> io::Result<Owned<T>> {
    let mut states = Vec::new();
    for signal in signals {
        let state = state(*signal)?;
        if !states.iter().any(|old: &&State| old.signal == state.signal) {
            state.install()?;
            states.push(state);
        }
    }
    let listeners = install()?;
    for state in &states {
        state.owners.fetch_add(1, Ordering::AcqRel);
    }
    Ok(Owned { listeners, states })
}

/// Drop all successfully installed signal-hook registrations, including when
/// a later registration in the same operation fails.
#[derive(Default)]
pub(crate) struct Registrations(Vec<signal_hook::SigId>);
impl Registrations {
    pub(crate) fn push(&mut self, id: signal_hook::SigId) {
        self.0.push(id);
    }
}
impl Drop for Registrations {
    fn drop(&mut self) {
        for id in &self.0 {
            signal_hook::low_level::unregister(*id);
        }
    }
}

pub(crate) struct OperationSignal(Option<Signal>);

impl OperationSignal {
    fn new(kind: SignalKind) -> io::Result<Self> {
        if inherited_is_ignored(kind.as_raw_value())? {
            Ok(Self(None))
        } else {
            // The listener can be polled much later, or not any more. This comes
            // first, so that it is known when the listener wakes.
            let number = kind.as_raw_value();
            let note = move || {
                if number == libc::SIGHUP {
                    OPERATION_HUNG_UP.store(true, Ordering::SeqCst);
                }
                OPERATION_CANCELLED.store(true, Ordering::SeqCst);
            };
            // Only atomics are used in the handler.
            unsafe { signal_hook::low_level::register(number, note) }?;
            Ok(Self(Some(signal(kind)?)))
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<()> {
        match &mut self.0 {
            Some(signal) => signal.recv().await,
            None => std::future::pending().await,
        }
    }
}

/// Construct the non-ignored Tokio listeners eagerly. `ctrl_c()` registers only when
/// polled, which would leave a gap after ownership had already been claimed.
pub(crate) fn interrupt_and_terminate() -> io::Result<Owned<(OperationSignal, OperationSignal)>> {
    owned(&[libc::SIGINT, libc::SIGTERM], || {
        Ok((
            OperationSignal::new(SignalKind::interrupt())?,
            OperationSignal::new(SignalKind::terminate())?,
        ))
    })
}

/// The terminal or the SSH session that started this process closed.
pub(crate) fn hang_up() -> io::Result<Owned<OperationSignal>> {
    owned(&[libc::SIGHUP], || {
        OperationSignal::new(SignalKind::hangup())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::sync::{atomic::AtomicBool, Arc};
    use std::time::{Duration, Instant};

    const CHILD: &str = "SYQ_TEST_SIGNAL_OWNERSHIP";
    fn listener(flag: Arc<AtomicBool>) -> Owned<Registrations> {
        owned(&[libc::SIGTERM], || {
            let mut registrations = Registrations::default();
            registrations.push(signal_hook::flag::register(libc::SIGTERM, flag)?);
            Ok(registrations)
        })
        .unwrap()
    }
    fn terminate() {
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    }

    #[test]
    fn ownership_subprocess() {
        let Ok(mode) = std::env::var(CHILD) else {
            return;
        };
        let first = Arc::new(AtomicBool::new(false));
        let initial = listener(first.clone());
        match mode.as_str() {
            "short" => drop(initial),
            "next" => {
                drop(initial);
                let second = Arc::new(AtomicBool::new(false));
                let owner = listener(second.clone());
                terminate();
                assert!(second.load(Ordering::Acquire));
                assert!(!first.load(Ordering::Acquire));
                drop(owner);
            }
            "first-drop" | "last-drop" => {
                let second = Arc::new(AtomicBool::new(false));
                let other = listener(second.clone());
                if mode == "first-drop" {
                    drop(initial);
                    terminate();
                    assert!(second.load(Ordering::Acquire));
                    assert!(!first.load(Ordering::Acquire));
                    drop(other);
                } else {
                    drop(other);
                    terminate();
                    assert!(first.load(Ordering::Acquire));
                    assert!(!second.load(Ordering::Acquire));
                    drop(initial);
                }
            }
            "inherited-ignore" => {
                let flag = Arc::new(AtomicBool::new(false));
                let owner = owned(&[libc::SIGHUP], || {
                    let mut registrations = Registrations::default();
                    if !inherited_is_ignored(libc::SIGHUP)? {
                        registrations
                            .push(signal_hook::flag::register(libc::SIGHUP, flag.clone())?);
                    }
                    Ok(registrations)
                })
                .unwrap();
                assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
                assert!(!flag.load(Ordering::Acquire));
                drop(owner);
                assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
                drop(initial);
            }
            "failed-install" => {
                drop(initial);
                let result = owned(&[libc::SIGTERM], || {
                    let mut registrations = Registrations::default();
                    registrations.push(signal_hook::flag::register(libc::SIGTERM, first)?);
                    Err::<Registrations, _>(io::Error::other("incomplete listener setup"))
                });
                assert!(result.is_err());
            }
            "tokio-ignore-interrupt" => {
                drop(initial);
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let mut signals = interrupt_and_terminate().unwrap();
                    let mut disposition: libc::sigaction = unsafe { std::mem::zeroed() };
                    assert_eq!(
                        unsafe {
                            libc::sigaction(libc::SIGINT, std::ptr::null(), &mut disposition)
                        },
                        0
                    );
                    assert_eq!(disposition.sa_sigaction, libc::SIG_IGN);
                    assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
                    terminate();
                    let (interrupt, terminate) = &mut *signals;
                    tokio::select! {
                        biased;
                        _ = interrupt.recv() => panic!("ignored SIGINT woke the operation"),
                        result = tokio::time::timeout(Duration::from_secs(2), terminate.recv()) => {
                            result.unwrap().unwrap();
                        }
                    }
                });
            }
            "operation-ends-its-login" => {
                drop(initial);
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let entered = runtime.enter();
                let signals = interrupt_and_terminate().unwrap();
                let is_terminating = crate::process::termination::is_terminating;
                assert!(!operation_is_cancelled());
                // Nothing polls the listeners.
                terminate();
                assert!(operation_is_cancelled() && !operation_was_hung_up());
                assert!(!is_terminating());
                assert!(!operation_has_failed());
                mark_operation_ends_its_login();
                assert!(is_terminating() && operation_has_failed());
                mark_operation_complete();
                assert!(is_terminating() && !operation_has_failed());
                drop((signals, entered));
            }
            _ => panic!("unknown signal test mode"),
        }
        terminate();
        panic!("termination default was not restored");
    }

    #[test]
    fn listeners_restore_defaults_without_displacing_live_owners() {
        for mode in [
            "short",
            "next",
            "first-drop",
            "last-drop",
            "failed-install",
            "tokio-ignore-interrupt",
            "operation-ends-its-login",
            "inherited-ignore",
        ] {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "process::signals::tests::ownership_subprocess",
                    "--nocapture",
                ])
                .env(CHILD, mode);
            let ignored = match mode {
                "inherited-ignore" => Some(libc::SIGHUP),
                "tokio-ignore-interrupt" => Some(libc::SIGINT),
                _ => None,
            };
            if let Some(signal) = ignored {
                use std::os::unix::process::CommandExt;
                unsafe {
                    command.pre_exec(move || {
                        if libc::signal(signal, libc::SIG_IGN) == libc::SIG_ERR {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let output = crate::process::capture_output_bounded(
                "test subprocess",
                &mut command,
                Instant::now() + Duration::from_secs(5),
                &|| false,
                64 * 1024,
            )
            .unwrap();
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGTERM),
                "{mode}: status={:?}, stdout={}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
