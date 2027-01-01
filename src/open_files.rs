//! What to tell users whose limit on open files gets in the way.
use crate::proto::WireError;
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        OnceLock,
    },
};

/// `syq doctor` says how to raise a limit below this. It is plenty for any copy
/// on Linux. macOS often allows less, which is enough for most.
pub(crate) const PLENTY: u64 = if cfg!(target_os = "macos") {
    1 << 12
} else {
    1 << 16
};

/// Whether this process runs a command of the user, not a helper. The user
/// could take what a helper elsewhere says for something about their machine.
static COMMAND: AtomicBool = AtomicBool::new(false);
/// The name of the machine this process runs on, if the user's command runs on
/// another one.
static HERE: OnceLock<String> = OnceLock::new();
/// Whether this process has asked another machine to do something.
static ELSEWHERE: AtomicBool = AtomicBool::new(false);

pub(crate) fn runs_a_command() {
    COMMAND.store(true, Relaxed);
}
pub(crate) fn runs_at(host: &str) {
    let _ = HERE.set(host.to_owned());
}
pub(crate) fn uses_another_machine() {
    ELSEWHERE.store(true, Relaxed);
}

/// How to name `machine`, or the one this process runs on, and its doctor.
fn named(machine: Option<&str>) -> (&str, &'static str) {
    match machine.or(HERE.get().map(String::as_str)) {
        Some(host) => (host, "`syq doctor` there"),
        None => ("this machine", "`syq doctor`"),
    }
}

/// `machine`, or the one this process runs on, has room for only so many `workers`.
pub(crate) fn few_workers(machine: Option<&str>, limit: u64, workers: usize) -> String {
    let (machine, doctor) = named(machine);
    let s = if workers == 1 { "" } else { "s" };
    format!("syq: {machine} lets syq open {limit} files at once, which is room for {workers} worker{s}; {doctor} says how to raise that limit")
}

/// This process may open too few files `to` do something. `or` names what else
/// would help than to raise that limit.
pub(crate) fn too_few(limit: u64, to: &str, or: &str) -> String {
    let (machine, doctor) = named(None);
    format!("{machine} lets syq open {limit} files at once, too few to {to}; {or}raise that limit ({doctor} says how)")
}
pub(crate) fn raise_it() -> String {
    let (machine, doctor) = named(None);
    format!("raise the open-file limit on {machine} ({doctor} says how)")
}

/// Every port with which syq could open another connection to `host` from this machine is
/// taken. Others may be left, but not for syq.
pub(crate) fn no_port(host: &str) {
    let machine = match COMMAND.load(Relaxed) || HERE.get().is_some() {
        true => named(None).0,
        // A helper that does not know what machine it runs on.
        false => "one of the machines",
    };
    crate::output::diagnostic!("syq: {}", ports_taken(machine, host));
}
fn ports_taken(machine: &str, host: &str) -> String {
    format!("{machine} has no local port to spare for another connection to {host}. Syq waits for one and goes on with the connections it has. A closed connection can hold its port for a minute; copies with `--resource-limits s3-requests=N` open fewer")
}

/// The first time that an `error` is due to a limit on open files, say which.
/// It is for errors that the user sees, not for those of optional steps.
pub(crate) fn explain(error: &anyhow::Error) {
    if let Some(reached) = reached(error) {
        reached.say();
    }
}
pub(crate) fn explain_wire(error: &WireError) {
    if let Some(reached) = Reached::elsewhere(error) {
        reached.say();
    }
}

fn explanation(by_all: bool, unknown: bool, limit: u64) -> String {
    let (machine, doctor) = named(None);
    match (by_all, unknown) {
        (false, false) if limit < PLENTY => format!("syq: {machine} lets syq open {limit} files at once, too few for this; {doctor} says how to raise that limit"),
        (false, false) => format!("syq: {machine} lets syq open {limit} files at once, and all of them were open"),
        (false, true) => "syq: too many files were open on one of the machines; `syq doctor` on each says how many syq can open there, and how to raise that limit".into(),
        // Linux also says so when a user's pipes take all the memory they may.
        (true, _) => {
            let machine = if unknown { "one of the machines" } else { machine };
            format!("syq: the programs on {machine} together have as many files or pipes open as it allows (`fs.file-max` limits files on Linux, `kern.maxfiles` on macOS)")
        }
    }
}

struct Reached {
    /// By all programs together, not by syq.
    by_all: bool,
    /// In this process.
    here: bool,
}
impl Reached {
    /// Both numbers are the same on Linux and macOS.
    fn with(code: i32, here: bool) -> Option<Self> {
        let by_all = code == libc::ENFILE;
        (by_all || code == libc::EMFILE).then_some(Self { by_all, here })
    }
    /// Perhaps, as this process can also report its own errors so.
    fn elsewhere(error: &WireError) -> Option<Self> {
        Self::with(error.raw_os_error?, false)
    }
    fn say(&self) {
        static SAID: AtomicBool = AtomicBool::new(false);
        if COMMAND.load(Relaxed) && !SAID.swap(true, Relaxed) {
            let limit = crate::fsops::nofile_limits().map_or(0, |limits| limits.rlim_cur);
            let unknown = !self.here && ELSEWHERE.load(Relaxed);
            crate::output::diagnostic!("{}", explanation(self.by_all, unknown, limit));
        }
    }
}

fn reached(error: &anyhow::Error) -> Option<Reached> {
    // An error can hold another one that its `source` skips.
    fn code(error: &io::Error) -> Option<i32> {
        let inner = || error.get_ref()?.downcast_ref().and_then(code);
        error.raw_os_error().or_else(inner)
    }
    let mut codes = error
        .chain()
        .filter_map(|cause| cause.downcast_ref().and_then(code));
    codes
        .find_map(|code| Reached::with(code, true))
        .or_else(|| Reached::elsewhere(crate::conn::wire_error_of(error)?))
}

/// How to raise the hard limit, which syq runs with. 65536 is less than the
/// kernel allows by default. More than that can prevent logins.
#[cfg(target_os = "linux")]
pub(crate) fn how_to_raise() -> String {
    // It gives no user name, as looking that up could take a request to a
    // directory service.
    format!(
        "Raise it where it is set, then log in again, restart the service or create the container again:
  Shell startup file: except in zsh, `ulimit -n N` also lowers the hard limit. Use `ulimit -Sn N`
  Logins: as root, add `NAME hard nofile {PLENTY}` with your user name to /etc/security/limits.conf. Test a new login before you end this one. For a desktop, then restart the machine
  systemd system service: set LimitNOFILE=1024:{PLENTY}
  Container: create it with --ulimit nofile=1024:{PLENTY}"
    )
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn how_to_raise() -> String {
    "Except in zsh, `ulimit -n N` in a shell startup file lowers it. Use `ulimit -Sn N` there, then open a new terminal".into()
}

/// How many files all programs have open together, and may have.
#[cfg(target_os = "linux")]
pub(crate) fn of_all_programs() -> Option<(u64, u64)> {
    let numbers = std::fs::read_to_string("/proc/sys/fs/file-nr").ok()?;
    let mut numbers = numbers.split_whitespace().map(str::parse);
    let open = numbers.next()?.ok()?;
    Some((open, numbers.nth(1)?.ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn errors_of_open_file_limits_are_told_from_others() {
        let here = |code| {
            let error = io::Error::from_raw_os_error(code);
            let error = io::Error::new(error.kind(), error);
            Err::<(), _>(error).context("open").unwrap_err()
        };
        let wire = |code| {
            let mut error = WireError::from("open");
            error.raw_os_error = Some(code);
            anyhow::Error::from(error).context("remote")
        };
        let found = |error| reached(&error).map(|reached| (reached.by_all, reached.here));
        assert_eq!(found(here(libc::EMFILE)), Some((false, true)));
        assert_eq!(found(here(libc::ENFILE)), Some((true, true)));
        assert_eq!(found(wire(libc::EMFILE)), Some((false, false)));
        assert_eq!(found(wire(libc::ENFILE)), Some((true, false)));
        assert_eq!(found(here(libc::ENOENT)), None);
        assert_eq!(found(wire(libc::ENOENT)), None);
        assert_eq!(found(anyhow::anyhow!("Too many open files")), None);
    }

    #[test]
    fn messages_name_the_machine_and_only_help_with_low_limits() {
        assert_eq!(few_workers(None, 256, 5), "syq: this machine lets syq open 256 files at once, which is room for 5 workers; `syq doctor` says how to raise that limit");
        assert_eq!(few_workers(Some("server"), 96, 1), "syq: server lets syq open 96 files at once, which is room for 1 worker; `syq doctor` there says how to raise that limit");
        assert!(explanation(false, false, 96).contains("says how to raise"));
        assert!(!explanation(false, false, PLENTY).contains("doctor"));
        assert!(explanation(false, true, PLENTY).contains("on each"));
    }
}
