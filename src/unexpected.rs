//! Ask people to tell us about what should never happen. syq prints a link that
//! holds what it knows, and sends nothing: `infra/syq-report` is the page behind
//! it. That page reads the links of every released version, so the names of the
//! parts keep their meaning.

use clap::{Arg, ArgAction};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use std::any::TypeId;
use std::collections::BTreeSet;
use std::ffi::{c_int, c_void, OsStr, OsString};
use std::fmt::Write as _;
use std::panic::{Location, PanicHookInfo};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};

const FORM: &str = "https://report.syq.christmas/";

/// The longest link. A longer one is hard to copy from a terminal.
const MOST: usize = 600;
/// What its parts can take of that, so that some room stays for the error text.
const PLACE: usize = 80;
const COMMAND: usize = 120;
const NAMES: usize = 90;
const FRAMES: usize = 24;

/// What a query cannot hold, and what ends an address in a terminal or a chat.
const ENCODED: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b'<')
    .add(b'>')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// The variables that change what syq does, those that say most first. A link names
/// the ones that are set, and never holds a value: some are keys.
const VARIABLES: [&str; 33] = [
    "SYQ_TUNING_CACHE",
    "SYQ_TUNING_HISTORY",
    "SYQ_S3_ENDPOINT",
    "SYQ_S3_REGION",
    "SYQ_S3_PROFILE",
    "SYQ_S3_HEADER",
    "SYQ_S3_WRITE_HEADER",
    "SYQ_S3_RETRIES",
    "SYQ_S3_ACCESS_KEY_ID",
    "SYQ_AUTH_FROM",
    "AWS_ENDPOINT_URL_S3",
    "AWS_ENDPOINT_URL",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_PROFILE",
    "AWS_CONFIG_FILE",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYQ_DEBUG",
    "TMPDIR",
    "TMUX",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "SYQ_TUNING_HISTORY_SIZE",
];

/// How syq starts itself for a part of its work. What follows these is its own
/// business, so they stand for the command line.
const HELPERS: [&str; 16] = [
    "--destination-register",
    "--internal-data-hop",
    "--job",
    "--job-guarded",
    "--receive-provider-service",
    "--receive-service",
    "--receive-successor",
    "--restricted-install",
    "--restricted-receiver",
    "--restricted-revoke",
    "--return-prepare",
    "--return-send-probe",
    "--return-source-probe",
    "--server",
    "--session-pool",
    "--ssh-connect",
];

/// Options whose values are settings of syq's own, and name nothing.
const SETTINGS: [&str; 3] = [
    "integrity-checking",
    "performance-tuning",
    "resource-limits",
];

struct Link(String);
impl Link {
    fn new(event: &str) -> Self {
        Self(format!("{FORM}#event={event}"))
    }

    fn with(mut self, name: &str, value: &str) -> Self {
        if !value.is_empty() {
            let value = utf8_percent_encode(value, ENCODED).to_string();
            let _ = write!(self.0, "&{name}={}", value.replace("%20", "+"));
        }
        self
    }

    /// Add `text`, or its start if it is too long, so that `after` still fits.
    fn with_start(self, name: &str, text: &str, after: usize) -> Self {
        let taken = self.0.len() + "&=".len() + name.len() + after;
        let room = MOST.saturating_sub(taken);
        // How much of it fits beside "...", and whether all of it does.
        let (mut used, mut end) = (0, 0);
        for (at, ch) in text.char_indices() {
            if used + "...".len() <= room {
                end = at;
            }
            let encoded = utf8_percent_encode(ch.encode_utf8(&mut [0; 4]), ENCODED).to_string();
            used += if ch == ' ' { 1 } else { encoded.len() };
            if used > room {
                let start = &text[..end];
                return match start {
                    "" => self,
                    start => self.with(name, &format!("{start}...")),
                };
            }
        }
        self.with(name, text)
    }
}

/// What every link tells of the run.
struct Facts {
    version: String,
    system: String,
    command: String,
    variables: String,
}
impl Facts {
    fn gather() -> Self {
        // Helpers start before syq notes its command line.
        let argv = match crate::destination::handoff::command_line() {
            Ok(argv) => argv.to_vec(),
            Err(_) => std::env::args_os().collect(),
        };
        Self {
            version: crate::identity::version().into(),
            system: crate::identity::platform(),
            command: helper(&argv).map_or_else(|| outline(&argv), str::to_owned),
            variables: variables(),
        }
    }
}

/// What a link tells of an event. It cannot hold text from the run, which could
/// name something.
#[derive(Clone, Copy)]
pub(crate) enum Detail {
    Word(&'static str),
    Number(u64),
}
impl std::fmt::Display for Detail {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Word(word) => out.write_str(word),
            Self::Number(number) => write!(out, "{number}"),
        }
    }
}

fn link(
    event: &str,
    at: &str,
    details: &[(&'static str, Detail)],
    facts: &Facts,
    said: &str,
    stack: &str,
) -> String {
    let link = Link::new(event).with("at", at);
    let link = details.iter().fold(link, |link, (name, detail)| {
        link.with(name, &detail.to_string())
    });
    // The stack comes last: some terminals leave the punctuation at the end of an
    // address out of a link.
    link.with("syq", &facts.version)
        .with("sys", &facts.system)
        .with("run", &facts.command)
        .with("env", &facts.variables)
        .with_start("said", said, "&stack=".len() + stack.len())
        .with("stack", stack)
        .0
}

const ALWAYS: &str = "This should never happen. Please";

fn asking(why: &str, link: &str) -> String {
    format!("{why} tell us by opening this link. Nothing is sent until you press Send report:\n  {link}")
}

/// Tell people of an event that should never happen, and ask for a report, once for
/// each `event` in a process. This is for what syq notices and gets by, not for what
/// can happen in ordinary use. `what` is only shown here. `unless` names the one
/// innocent cause, if there is one: "If nobody was changing the bucket".
#[track_caller]
pub(crate) fn surprise(
    event: &'static str,
    details: &[(&'static str, Detail)],
    what: std::fmt::Arguments<'_>,
    unless: Option<&str>,
) {
    static TOLD: Mutex<BTreeSet<&str>> = Mutex::new(BTreeSet::new());
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    if !told.insert(event) {
        return;
    }
    drop(told);
    let location = Location::caller();
    let at = format!("{}:{}", place(location.file()), location.line());
    let link = link(event, &at, details, &Facts::gather(), "", "");
    let (kind, why) = match unless {
        Some(unless) => ("warning", format!("{unless}, please")),
        None => ("unexpected", ALWAYS.into()),
    };
    crate::output::diagnostic!("syq: {kind}: {what}\n{}", asking(&why, &link));
}

/// Check what has to hold, where syq can still copy everything right without it: a
/// released syq asks for a report once, and a development build fails. Where it might
/// copy the wrong thing, leave something out or delete too much, use `assert!`. That
/// ends the copy, and asks for a report too.
#[track_caller]
pub(crate) fn check(holds: bool) {
    if holds {
        return;
    }
    if cfg!(debug_assertions) {
        panic!("this has to hold");
    }
    let what = format_args!("syq found a mistake of its own, and went on.");
    surprise("check-failed", &[], what, None);
}

/// Tell people about a crash, which is any panic: a failed assertion, an
/// `unwrap` of nothing, an index out of bounds.
pub(crate) fn report_crashes() {
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |crash| {
        // Development builds have the names in the call stack.
        let backtrace = std::env::var_os("RUST_BACKTRACE");
        if backtrace.is_some_and(|wanted| !wanted.is_empty() && wanted != "0") {
            usual(crash);
        }
        tell(crash);
    }));
}

fn tell(crash: &PanicHookInfo<'_>) {
    static TOLD: AtomicBool = AtomicBool::new(false);
    let text = crash.payload_as_str().unwrap_or("no text");
    let at = crash.location().map_or_else(String::new, |location| {
        format!("{}:{}", place(location.file()), location.line())
    });
    // Later crashes mostly follow from the first, such as at a lock it held.
    let first = !TOLD.swap(true, Relaxed);
    if out_of_threads(text) {
        let line = format!("syq: the system refused to start a thread ({at}): {text}");
        return crate::output::emit_from_panic(&line, false);
    }
    // Before anything else here can fail.
    let line = format!("syq: unexpected: syq crashed. It panicked at {at}: {text}");
    crate::output::emit_from_panic(&line, false);
    if first {
        let (facts, stack) = (Facts::gather(), syq_crash_stack());
        let link = link("crash", &at, &[], &facts, text, &stack);
        crate::output::emit_from_panic(&asking(ALWAYS, &link), true);
    }
}

/// Whether the system refused a thread, which it does at the limit of processes of
/// the machine or the account. That is no surprise, so nobody need tell us of it.
/// These are the words of Rust's library, which others here use too, and of tokio's.
fn out_of_threads(text: &str) -> bool {
    text.starts_with("failed to spawn thread") || text.starts_with("OS can't spawn worker thread")
}

/// A source file without the directories of the machine that built syq, which can
/// be the user's: `tokio-1.48.0/src/lib.rs`. A very long one loses its start.
fn place(file: &str) -> String {
    let start = match file.starts_with('/') {
        false => 0,
        true => file
            .rfind("/src/")
            .and_then(|src| file[..src].rfind('/'))
            .or_else(|| file.rfind('/'))
            .map_or(0, |slash| slash + 1),
    };
    let plain = |ch: char| ch.is_ascii_alphanumeric() || "._/@+-".contains(ch);
    let known = |ch| if plain(ch) { ch } else { '_' };
    let told: String = file[start..].chars().map(known).collect();
    // Each of its characters is one byte now.
    told[told.len().saturating_sub(PLACE)..].into()
}

fn variables() -> String {
    let set = VARIABLES.into_iter();
    // An empty one can matter too: it turns off the tuning history.
    let set = set.filter(|name| std::env::var_os(name).is_some());
    let mut told = String::new();
    for name in set {
        if told.len() + name.len() + ",,...".len() > NAMES {
            return told + ",...";
        }
        if !told.is_empty() {
            told.push(',');
        }
        told += name;
    }
    told
}

/// The role of a process that syq started for itself.
fn helper(argv: &[OsString]) -> Option<&'static str> {
    let first = match argv {
        [_, name, server, ..] if name == "rsync" && server == "--server" => server,
        [_, first, ..] => first,
        _ => return None,
    };
    HELPERS.into_iter().find(|name| first == name)
}

/// The command line with its options, and without anything that names a file, a
/// host, a bucket or a key: `cp _ --as s3 --compare hash`.
fn outline(argv: &[OsString]) -> String {
    let name = argv.get(1).and_then(|name| name.to_str());
    let Some((name, mut command)) =
        name.and_then(|name| Some((name, crate::completion::public_command(name)?)))
    else {
        return String::new();
    };
    command.build();
    let mut words = vec![name.to_owned()];
    let mut given = argv[2..].iter();
    while let Some(word) = given.next() {
        // A name can be any bytes, and is left out whatever becomes of them here.
        let text = &*word.to_string_lossy();
        if text == "--" {
            words.push(text.into());
            words.extend(given.by_ref().map(|word| kind(word).to_owned()));
        } else if let Some(long) = text.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let Some(option) = command.get_arguments().find(|option| {
                option.get_long() == Some(name)
                    || option
                        .get_all_aliases()
                        .is_some_and(|names| names.contains(&name))
            }) else {
                words.push("_".into());
                continue;
            };
            words.push(format!("--{name}"));
            if let Some(value) = value {
                words.push(setting(option, OsStr::new(value)));
            } else if needs_value(option) {
                words.extend(given.next().map(|value| setting(option, value)));
            }
        } else if let Some(letters) = text.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            for (at, letter) in letters.char_indices() {
                let options = command.get_arguments();
                let Some(option) = { options }.find(|option| option.get_short() == Some(letter))
                else {
                    words.push("_".into());
                    break;
                };
                words.push(format!("-{letter}"));
                if needs_value(option) {
                    let attached = &letters[at + letter.len_utf8()..];
                    let value = match attached.is_empty() {
                        true => given.next().map(OsString::as_os_str),
                        false => Some(OsStr::new(attached)),
                    };
                    words.extend(value.map(|value| setting(option, value)));
                    break;
                }
            }
        } else if let Some(child) = command.find_subcommand(text) {
            words.push(child.get_name().into());
            command = child.clone();
        } else {
            words.push(kind(word).into());
        }
    }
    shorten(&words)
}

fn needs_value(option: &Arg) -> bool {
    matches!(option.get_action(), ArgAction::Set | ArgAction::Append)
        && option.get_num_args().is_none_or(|n| n.min_values() > 0)
}

/// An option's value, if it can only be a number or a word of syq's own.
fn setting(option: &Arg, value: &OsStr) -> String {
    let text = value.to_str().unwrap_or_default();
    let parsed = option.get_value_parser().type_id();
    let numbers = [
        TypeId::of::<u16>(),
        TypeId::of::<u32>(),
        TypeId::of::<u64>(),
        TypeId::of::<usize>(),
    ];
    let word = |ch: char| ch.is_ascii_alphanumeric() || ".,:=-".contains(ch);
    let is_number = numbers.iter().any(|number| parsed == *number);
    let is_setting = option
        .get_long()
        .is_some_and(|name| SETTINGS.contains(&name));
    let mut one_of = option.get_possible_values().into_iter();
    let known = one_of.any(|known| known.get_name() == text)
        || is_number && text.bytes().all(|b| b.is_ascii_digit())
        || is_setting && text.chars().all(word);
    if known && !text.is_empty() {
        return text.into();
    }
    kind(value).into()
}

/// What kind of thing a word names, which tells how syq reaches it.
fn kind(word: &OsStr) -> &'static str {
    let text = &*word.to_string_lossy();
    if crate::s3::prefix::is_storage(text) {
        return "s3";
    }
    match text.split_once(':') {
        Some(("http" | "https", rest)) if rest.starts_with("//") => "url",
        Some((host, _)) if !host.contains('/') => "ssh",
        _ => "_",
    }
}

/// Count what repeats, as the names of many sources do, and keep the start.
fn shorten(words: &[String]) -> String {
    let mut text = String::new();
    for same in words.chunk_by(|a, b| a == b) {
        let mut next = same[0].clone();
        if same.len() > 1 {
            let _ = write!(next, " x{}", same.len());
        }
        if text.len() + next.len() + "  ...".len() > COMMAND {
            return text + " ...";
        }
        if !text.is_empty() {
            text.push(' ');
        }
        text += &next;
    }
    text
}

unsafe extern "C" {
    fn _Unwind_Backtrace(
        each: extern "C" fn(*mut c_void, *mut c_void) -> c_int,
        data: *mut c_void,
    ) -> c_int;
    fn _Unwind_GetIP(context: *mut c_void) -> usize;
}

/// How the crash was reached, which `scripts/crash-stack.py` can read with an
/// executable of the same build that has its symbols. Released ones have none.
/// Each address is told as its distance from the last, and the first as that from
/// this function, in base 32 from the lowest digit, where a letter of the second
/// half of the alphabet goes on. The lowest bit is the sign.
#[unsafe(no_mangle)]
#[inline(never)]
fn syq_crash_stack() -> String {
    extern "C" fn each(context: *mut c_void, data: *mut c_void) -> c_int {
        // SAFETY: the unwinder passes the vector from below, and its own context.
        let (found, address) = unsafe { (&mut *data.cast::<Vec<usize>>(), _Unwind_GetIP(context)) };
        // Any other result ends the walk.
        if found.len() == found.capacity() {
            return 5;
        }
        found.push(address);
        0
    }
    let mut found = Vec::<usize>::with_capacity(FRAMES);
    // SAFETY: `each` has the type the unwinder calls, and `found` outlives the walk.
    unsafe { _Unwind_Backtrace(each, (&raw mut found).cast()) };

    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    let mut last = syq_crash_stack as *const () as usize;
    for address in found {
        let distance = address.wrapping_sub(last) as isize;
        // The system's libraries lie elsewhere, at addresses that tell nothing.
        if distance.unsigned_abs() > 1 << 30 {
            continue;
        }
        last = address;
        let mut left = distance.unsigned_abs() << 1 | usize::from(distance < 0);
        loop {
            let goes_on = left > 31;
            text.push(DIGITS[(left & 31) + 32 * usize::from(goes_on)] as char);
            left >>= 5;
            if !goes_on {
                break;
            }
        }
    }
    text
}

#[cfg(test)]
mod tests;
