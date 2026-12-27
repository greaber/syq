//! What to tell users whose limit on open files gets in the way.
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        OnceLock,
    },
};

/// Enough for any copy. `syq doctor` says how to raise a limit below this.
pub(crate) const PLENTY: u64 = 1 << 16;

/// The name of the machine this process runs on, if the user's command runs on
/// another one.
static HERE: OnceLock<String> = OnceLock::new();
/// Whether this process has asked another machine to do something.
static ELSEWHERE: AtomicBool = AtomicBool::new(false);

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

/// The first time that an `error` is due to a limit on open files, say which.
pub(crate) fn explain(error: &anyhow::Error) {
    static EXPLAINED: AtomicBool = AtomicBool::new(false);
    if let Some(reached) = reached(error) {
        if !EXPLAINED.swap(true, Relaxed) {
            let limit = crate::fsops::nofile_limits().map_or(0, |limits| limits.rlim_cur);
            let unknown = !reached.here && ELSEWHERE.load(Relaxed);
            crate::output::diagnostic!("{}", explanation(reached.by_all, unknown, limit));
        }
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

fn reached(error: &anyhow::Error) -> Option<Reached> {
    // An error can hold another one that its `source` skips.
    fn code(error: &io::Error) -> Option<i32> {
        let inner = || error.get_ref()?.downcast_ref().and_then(code);
        error.raw_os_error().or_else(inner)
    }
    let of = |code, here| match code {
        libc::EMFILE => Some(Reached {
            by_all: false,
            here,
        }),
        libc::ENFILE => Some(Reached { by_all: true, here }),
        _ => None,
    };
    let here = error
        .chain()
        .filter_map(|cause| cause.downcast_ref().and_then(code))
        .find_map(|code| of(code, true));
    // Both numbers are the same on Linux and macOS.
    here.or_else(|| of(crate::conn::wire_error_of(error)?.raw_os_error?, false))
}

/// How to raise the hard limit, which `syq` runs with.
#[cfg(target_os = "linux")]
pub(crate) const HOW_TO_RAISE: &str =
    "Raise it where it is set, then log in again or restart the service or container:
  Shell startup file: `ulimit -n N` also lowers the hard limit. Use `ulimit -Sn N`
  Logins: add `* hard nofile 524288` to /etc/security/limits.conf, and for root the same with `root`
  systemd system service: set LimitNOFILE=1024:524288
  Container: start it with --ulimit nofile=1024:524288";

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
            let mut error = crate::proto::WireError::from("open");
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
