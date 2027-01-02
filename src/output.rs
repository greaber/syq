//! Human output must not change the outcome of a filesystem operation.
//! These writes can still block; they deliberately do not buffer or drop slow
//! output. Output that fails to write, as to a closed pipe, is dropped.

use crate::descriptor_copy::fd::stream_ready;
use std::borrow::Cow;
use std::ffi::OsStr;
use std::fmt::Arguments;
use std::io::{self, IsTerminal, Write};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) fn terminal_control(ch: char) -> bool {
    ch.is_control()
        || matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Output that waits for room where a write fails for lack of it, instead of
/// waiting itself. An `ssh` makes its output streams such, and with them what
/// syq writes to, where they are the same pipe, as under `2>&1 |`.
pub(crate) struct Waiting<W, E = fn() -> bool> {
    output: W,
    descriptor: RawFd,
    /// Whether to wait no more, so that a cancelled operation ends although
    /// nobody reads. A write that finds no room then fails.
    ended: E,
}

/// For a process that handles the signals that would end it, and does not note
/// them as `process::signals::operation_is_cancelled` does.
static STOP_WAITING: AtomicBool = AtomicBool::new(false);

/// Wait for room no more. A signal handler can call this.
pub(crate) fn stop_waiting() {
    STOP_WAITING.store(true, Relaxed);
}

impl<W> Waiting<W> {
    /// `output` writes to `descriptor`.
    pub(crate) fn new(output: W, descriptor: RawFd) -> Self {
        Self::until(output, descriptor, || {
            STOP_WAITING.load(Relaxed) || crate::process::signals::operation_is_cancelled()
        })
    }
}

impl<W, E: Fn() -> bool> Waiting<W, E> {
    pub(crate) fn until(output: W, descriptor: RawFd, ended: E) -> Self {
        Self {
            output,
            descriptor,
            ended,
        }
    }

    fn once_there_is_room<T>(
        &mut self,
        mut attempt: impl FnMut(&mut W) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let result = attempt(&mut self.output);
            let full = matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock);
            if !full || (self.ended)() {
                return result;
            }
            // Then try again in any case: a pipe can have room for a short
            // write that this does not report.
            if stream_ready(self.descriptor, libc::POLLOUT, 100) < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

impl<W: Write, E: Fn() -> bool> Write for Waiting<W, E> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.once_there_is_room(|output| output.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.once_there_is_room(|output| output.flush())
    }

    // `write_all` stays the one that calls `write` for each part: that of
    // stdout does not say how much it wrote before it failed. So a line and
    // its end have to be one part, or what another process writes to the same
    // pipe can come between them.
    fn write_fmt(&mut self, args: Arguments<'_>) -> io::Result<()> {
        self.write_all(args.to_string().as_bytes())
    }
}

/// Stdout or stderr. As in the standard library, all of a `write_all` is under
/// one lock, so what another thread says meanwhile comes after it.
pub(crate) struct Stream<L>(fn() -> Waiting<L>);

pub(crate) fn stdout() -> Stream<io::StdoutLock<'static>> {
    Stream(|| Waiting::new(io::stdout().lock(), libc::STDOUT_FILENO))
}

pub(crate) fn stderr() -> Stream<io::StderrLock<'static>> {
    Stream(|| Waiting::new(io::stderr().lock(), libc::STDERR_FILENO))
}

impl<L> Stream<L> {
    pub(crate) fn lock(&self) -> Waiting<L> {
        (self.0)()
    }
}

impl<L: Write> Write for Stream<L> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.lock().write(buffer)
    }

    fn write_all(&mut self, buffer: &[u8]) -> io::Result<()> {
        self.lock().write_all(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lock().flush()
    }

    fn write_fmt(&mut self, args: Arguments<'_>) -> io::Result<()> {
        self.lock().write_fmt(args)
    }
}

/// One name in a human-readable line. Quote literal backslashes and quotes
/// too, so a displayed escape cannot be confused with a different name.
pub(crate) fn display_name(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text)
            if !text
                .chars()
                .any(|ch| terminal_control(ch) || matches!(ch, '\\' | '"')) =>
        {
            Cow::Borrowed(text)
        }
        _ => Cow::Owned(format!("{:?}", OsStr::from_bytes(bytes))),
    }
}

/// Escape text from names or peer diagnostics without allowing terminal control.
/// Human messages may contain our own line breaks and tabs for layout.
fn safe_message(args: Arguments<'_>) -> String {
    let mut result = String::new();
    for ch in args.to_string().chars() {
        if terminal_control(ch) && !matches!(ch, '\n' | '\t') {
            result.extend(ch.escape_default());
        } else {
            result.push(ch);
        }
    }
    result
}

/// Whether `SYQ_DEBUG` asks for internal diagnostics on stderr.
pub fn debug() -> bool {
    std::env::var_os("SYQ_DEBUG").is_some()
}

/// One lock owns both the live row and writes that can disturb it. Diagnostic
/// writers never take a Progress lock, so worker warnings cannot invert the
/// ticker's lock order. Redirected stdout stays outside this lock.
static TERMINAL: Mutex<Terminal> = Mutex::new(Terminal { line: None });

#[derive(Default)]
pub(crate) struct Terminal {
    line: Option<String>,
}

impl Terminal {
    pub(crate) fn draw(&mut self, out: &mut impl Write, line: String) -> io::Result<()> {
        if self.line.as_ref() != Some(&line) {
            out.write_all(format!("\r{line}\x1b[K").as_bytes())?;
            out.flush()?;
            self.line = Some(line);
        }
        Ok(())
    }

    fn clear(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.line.take().is_some() {
            out.write_all(b"\r\x1b[2K")?;
            out.flush()?;
        }
        Ok(())
    }

    fn diagnostic(&mut self, out: &mut impl Write, args: Arguments<'_>) -> io::Result<()> {
        self.write_line(out, format_args!("{}", safe_message(args)))
    }

    fn write_line(&mut self, out: &mut impl Write, args: Arguments<'_>) -> io::Result<()> {
        let line = self.line.clone();
        self.clear(out)?;
        // Helpers can inherit the same stderr pipe but have their own locks.
        // Keep the newline in the same write as the message so lines within
        // PIPE_BUF cannot be interleaved by those other processes.
        out.write_all(format!("{args}\n").as_bytes())?;
        if let Some(line) = line {
            self.draw(out, line)?;
        }
        out.flush()
    }
}

pub(crate) fn draw_progress(line: String) {
    let _ = TERMINAL.lock().unwrap().draw(&mut stderr().lock(), line);
}

pub(crate) fn clear_progress() {
    let _ = TERMINAL.lock().unwrap().clear(&mut stderr().lock());
}

pub(crate) fn finish_progress() {
    let mut terminal = TERMINAL.lock().unwrap();
    if terminal.line.take().is_some() {
        let _ = writeln!(stderr().lock());
    }
}

pub(crate) fn emit_diagnostic(args: Arguments<'_>) {
    let _ = TERMINAL
        .lock()
        .unwrap()
        .diagnostic(&mut stderr().lock(), args);
}

/// Text from the panic hook. The thread that panicked can hold any lock here, and
/// others may wait for it to unwind. So this waits for no lock, and only shortly for
/// room where a write fails for lack of it. What is `optional` is left out or cut off
/// where there is no room for it, since a pipe that nobody reads would stop syq there,
/// or at what it says next.
pub(crate) fn emit_from_panic(text: &str, optional: bool) {
    use std::os::fd::FromRawFd as _;
    const PATIENCE: Duration = Duration::from_secs(1);
    // SAFETY: nothing closes stderr, and this does not either.
    let raw = unsafe { std::fs::File::from_raw_fd(libc::STDERR_FILENO) };
    let raw = std::mem::ManuallyDrop::new(raw);
    let end = Instant::now() + PATIENCE;
    let mut out = Waiting::until(&*raw, libc::STDERR_FILENO, || Instant::now() >= end);
    // The progress is drawn again with its next change.
    let drawn = TERMINAL
        .try_lock()
        .is_ok_and(|mut terminal| terminal.line.take().is_some());
    let clear = if drawn { "\r\x1b[2K" } else { "" };
    let text = format!("{clear}{}\n", safe_message(format_args!("{text}")));
    // A pipe says that it is ready once it has room for this much, which is less than
    // a link on macOS.
    let pieces = match optional {
        true => libc::PIPE_BUF,
        false => text.len(),
    };
    for piece in text.as_bytes().chunks(pieces) {
        let patience = end.saturating_duration_since(Instant::now()).as_millis();
        if optional
            && stream_ready(libc::STDERR_FILENO, libc::POLLOUT, patience as libc::c_int) <= 0
            || out.write_all(piece).is_err()
        {
            return;
        }
    }
}

// Set in the invoking process before starting any workers. Helpers still
// use their own stdout for protocol traffic or tagged relay lines.
static RESULTS_ON_STDOUT: AtomicBool = AtomicBool::new(false);

pub(crate) fn reserve_stdout_for_results() {
    RESULTS_ON_STDOUT.store(true, Relaxed);
}

pub(crate) fn results_on_stdout() -> bool {
    RESULTS_ON_STDOUT.load(Relaxed)
}

pub(crate) fn emit_human_stdout(args: Arguments<'_>) {
    if results_on_stdout() {
        emit_diagnostic(args);
    } else if let Err(error) = write_stdout(format_args!("{}", safe_message(args))) {
        warn_stdout(&error);
    }
}

/// Essential output (such as a relayed results line or detach handoff) must let
/// its caller handle failure. The stdout lock is released before returning.
pub(crate) fn write_stdout(args: Arguments<'_>) -> io::Result<()> {
    // A full pipe must not freeze stderr progress or diagnostics.
    if !io::stdout().is_terminal() {
        let mut out = stdout().lock();
        return writeln!(out, "{args}").and_then(|()| out.flush());
    }
    let mut terminal = TERMINAL.lock().unwrap();
    let _ = terminal.clear(&mut stderr().lock());
    let mut out = stdout().lock();
    writeln!(out, "{args}").and_then(|()| out.flush())
}

/// Set once stdout's reader has gone away, as `head` does after its lines:
/// a command's later output to stdout is dropped without trying.
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);
/// Set once a command's output could not be written for another reason, as
/// to a full disk: the failure has been reported, later output is dropped,
/// and `exit` fails the command.
static STDOUT_FAILED: AtomicBool = AtomicBool::new(false);

pub(crate) fn warn_stdout(error: &io::Error) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Relaxed) {
        emit_diagnostic(format_args!(
            "syq: warning: could not write human output to stdout: {error}"
        ));
    }
}

fn command_stdout_lost() -> bool {
    STDOUT_CLOSED.load(Relaxed) || STDOUT_FAILED.load(Relaxed)
}

/// Print a command's own output as written, such as `--version`, a listing
/// or JSON. As coreutils do, a closed stdout ends the output quietly, as
/// when piped into `head`: the reader has what it wanted. Any other write
/// failure, as to a full disk, is reported once and fails the command when
/// it exits (`exit`), so truncated output never looks complete. A copy's
/// human output (`human_stdout!`) instead only warns.
pub(crate) fn emit_command_stdout(args: Arguments<'_>) {
    if command_stdout_lost() {
        return;
    }
    let mut out = stdout().lock();
    if let Err(error) = out.write_fmt(args).and_then(|()| out.flush()) {
        command_stdout_failed(&error);
    }
}

/// A command's own human output, escaped and placed as `human_stdout!`
/// does, with failures handled as `emit_command_stdout` handles them.
pub(crate) fn emit_command_human_stdout(args: Arguments<'_>) {
    if command_stdout_lost() {
        return;
    }
    if let Err(error) = write_stdout(format_args!("{}", safe_message(args))) {
        command_stdout_failed(&error);
    }
}

pub(crate) fn command_stdout_failed(error: &io::Error) {
    if error.kind() == io::ErrorKind::BrokenPipe {
        STDOUT_CLOSED.store(true, Relaxed);
    } else if !STDOUT_FAILED.swap(true, Relaxed) {
        emit_diagnostic(format_args!("syq: cannot write to stdout: {error}"));
    }
}

/// End the process with `code`. A command whose output could not all be
/// written, except to a closed stdout, fails with 1 instead of succeeding.
pub(crate) fn exit(code: i32) -> ! {
    let code = if code == 0 && STDOUT_FAILED.load(Relaxed) {
        1
    } else {
        code
    };
    match code {
        0 => crate::conn::ssh_messages::catch_up(),
        _ => crate::conn::ssh_messages::hand_over(),
    }
    std::process::exit(code)
}

/// Print a command-line error, help or version from clap, and exit as
/// `Error::exit` does, except that help or a version that could not be
/// written to stdout fails as other command output does.
pub(crate) fn exit_with(error: impl std::borrow::Borrow<clap::Error>) -> ! {
    let error = error.borrow();
    let printed = error.print();
    if !error.use_stderr() {
        if let Err(failure) = printed {
            command_stdout_failed(&failure);
        }
    }
    exit(error.exit_code())
}

/// Stdout for a command that writes its output as a stream. A failure ends
/// the stream: the first is reported as `emit_command_stdout` reports it,
/// and it and every later write return an error, so the command stops
/// through its usual `?` instead of doing work nobody will read; then
/// `exit_on_error` ends it quietly for a closed stdout. Dropping it flushes
/// what it holds.
pub(crate) fn command_stdout() -> CommandStdout {
    CommandStdout(stdout().lock())
}

pub(crate) struct CommandStdout(Waiting<io::StdoutLock<'static>>);

/// Set once a command's stdout stream has returned an error: the command's
/// own failure that follows is that end, already handled. Serializers such
/// as serde_json replace the error they were given, so the error itself
/// cannot carry this.
static STREAM_ENDED: AtomicBool = AtomicBool::new(false);

fn stream_ended(error: io::Error) -> io::Error {
    STREAM_ENDED.store(true, Relaxed);
    error
}

impl Write for CommandStdout {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if command_stdout_lost() {
            return Err(stream_ended(io::ErrorKind::BrokenPipe.into()));
        }
        self.0.write(buffer).map_err(|error| {
            command_stdout_failed(&error);
            stream_ended(error)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        if command_stdout_lost() {
            return Err(stream_ended(io::ErrorKind::BrokenPipe.into()));
        }
        self.0.flush().map_err(|error| {
            command_stdout_failed(&error);
            stream_ended(error)
        })
    }
}

impl Drop for CommandStdout {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// End a command that failed with `error`. When its stdout stream ended the
/// command, that end has been handled: a closed stdout exits quietly with 0,
/// as for a reader that stopped early, and another failure, reported when
/// it happened, exits 1. Otherwise print `context: error` and exit with
/// `code`.
pub(crate) fn exit_on_error(error: &anyhow::Error, code: i32, context: &str) -> ! {
    if STREAM_ENDED.load(Relaxed) {
        exit(i32::from(STDOUT_FAILED.load(Relaxed)));
    }
    emit_diagnostic(format_args!("{context}: {error:#}"));
    crate::open_files::explain(error);
    exit(code)
}

/// A comparison reserves status 1 for differences. Incomplete output,
/// including a closed pipe, cannot certify that the trees matched.
pub(crate) fn exit_comparison_error(error: &anyhow::Error) -> ! {
    if STREAM_ENDED.load(Relaxed) {
        exit(2);
    }
    // The local resolver and wire errors use advice shared with cp. These
    // comparison commands expose a single follow option for both endpoints.
    if let Some(prefix) =
        format!("{error:#}").strip_suffix(crate::rooted::OPERATOR_SYMLINK_FOLLOW_ADVICE)
    {
        emit_diagnostic(format_args!(
            "syq: {prefix}pass --follow to follow symlinks in the paths you give"
        ));
        exit(2);
    }
    exit_on_error(error, 2, "syq")
}

/// Pass another process's human output through to ours. After a write
/// fails, keep reading and drop the rest. Closing the pipe instead would fail
/// the other process's writes, and an OpenSSH client that cannot write a
/// session's stderr stops crediting its flow-control window, which stalls
/// the session once enough stderr arrives. Returns the first write error.
pub(crate) fn pass_through(
    mut input: impl io::Read,
    output: &mut impl Write,
) -> io::Result<Option<io::Error>> {
    let mut buffer = [0; 8192];
    let mut failed = None;
    loop {
        let count = match input.read(&mut buffer) {
            Ok(0) => return Ok(failed),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if failed.is_none() {
            if let Err(error) = output
                .write_all(&buffer[..count])
                .and_then(|()| output.flush())
            {
                failed = Some(error);
            }
        }
    }
}

macro_rules! command_print {
    ($($arg:tt)*) => { $crate::output::emit_command_stdout(format_args!($($arg)*)) };
}
pub(crate) use command_print;

macro_rules! command_human_stdout {
    ($($arg:tt)*) => { $crate::output::emit_command_human_stdout(format_args!($($arg)*)) };
}
pub(crate) use command_human_stdout;

macro_rules! command_println {
    ($($arg:tt)*) => {
        $crate::output::emit_command_stdout(format_args!("{}\n", format_args!($($arg)*)))
    };
}
pub(crate) use command_println;

macro_rules! diagnostic {
    ($($arg:tt)*) => { $crate::output::emit_diagnostic(format_args!($($arg)*)) };
}
pub(crate) use diagnostic;

macro_rules! human_stdout {
    ($($arg:tt)*) => { $crate::output::emit_human_stdout(format_args!($($arg)*)) };
}
pub(crate) use human_stdout;

#[cfg(test)]
mod tests {
    use super::*;

    /// The panic hook runs on the thread that panicked, whatever that holds.
    #[test]
    fn a_crash_is_told_while_its_thread_holds_the_terminal() {
        let _held = TERMINAL.lock().unwrap();
        let (sender, told) = std::sync::mpsc::channel();
        // Another thread can hold the library's own lock.
        let _stderr = io::stderr().lock();
        std::thread::spawn(move || {
            emit_from_panic("told", false);
            emit_from_panic("and asked", true);
            sender.send(()).unwrap();
        });
        told.recv_timeout(Duration::from_secs(20)).unwrap();
    }

    #[test]
    fn a_displayed_name_cannot_change_lines_or_imitate_an_escape() {
        assert_eq!(display_name("café/data set".as_bytes()), "café/data set");
        assert_eq!(display_name(b"a\nb"), r#""a\nb""#);
        assert_eq!(display_name(br"a\nb"), r#""a\\nb""#);
        assert_eq!(display_name(b"bad\xff"), r#""bad\xFF""#);
        let name =
            display_name("\t\r\u{1b}\u{85}\u{061c}\u{200e}\u{2028}\u{202e}\u{2069}".as_bytes());
        assert!(!name.chars().any(terminal_control), "{name:?}");
    }

    #[test]
    fn pass_through_keeps_reading_after_its_output_fails() {
        struct Closed(usize);
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let input = vec![7; 100_000];
        let mut reader = io::Cursor::new(input);
        let mut output = Closed(0);
        let error = pass_through(&mut reader, &mut output).unwrap().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(reader.position(), 100_000, "the writer must be drained");
        assert_eq!(output.0, 1, "output stops at the first failure");

        let mut output = Vec::new();
        let input = b"passed through".as_slice();
        assert!(pass_through(input, &mut output).unwrap().is_none());
        assert_eq!(output, b"passed through");
    }

    /// Then nothing that another thread says comes between its parts.
    #[test]
    fn a_message_is_under_one_lock_while_it_waits_for_room() {
        static LOCKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        /// Takes a byte at a time, and has no room before each.
        struct Slow {
            room: bool,
        }
        impl Write for Slow {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.room = !self.room;
                if self.room {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    Ok(1)
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = Stream(|| {
            LOCKED.fetch_add(1, Relaxed);
            Waiting::new(Slow { room: false }, libc::STDERR_FILENO)
        });
        stream.write_all(b"message").unwrap();
        assert_eq!(LOCKED.load(Relaxed), 1);
    }

    #[test]
    fn concurrent_process_diagnostics_do_not_split_lines() {
        // Model another process writing to the same stderr pipe after each
        // write. The in-process terminal lock cannot exclude that writer.
        #[derive(Default)]
        struct SharedPipe(Vec<u8>);
        impl Write for SharedPipe {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(bytes);
                self.0.extend_from_slice(b"syq: helper closed\n");
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut output = SharedPipe::default();
        let mut terminal = Terminal::default();
        let counters = serde_json::json!({"range_requests": 0});
        terminal
            .diagnostic(
                &mut output,
                format_args!("syq: tuning observed: {counters}"),
            )
            .unwrap();
        terminal
            .write_line(&mut output, format_args!("{counters}"))
            .unwrap();
        assert_eq!(
            String::from_utf8(output.0).unwrap(),
            format!("syq: tuning observed: {counters}\nsyq: helper closed\n{counters}\nsyq: helper closed\n")
        );
    }

    #[test]
    fn json_output_preserves_unicode_and_json_escapes() {
        let message = "quote \" slash \\ newline\n control \u{1b} separators \u{2028}\u{2029} bidi \u{061c}\u{202e}";
        let warning = serde_json::json!({"type": "warning", "message": message});
        let mut output = Vec::new();
        Terminal::default()
            .write_line(&mut output, format_args!("{warning}"))
            .unwrap();
        let decoded: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(decoded["message"], message);
        assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
        assert!(!output.contains(&0x1b));
    }

    #[test]
    fn peer_diagnostics_cannot_control_the_terminal() {
        let mut output = Vec::new();
        Terminal::default()
            .diagnostic(
                &mut output,
                format_args!("name: \x1b]52;c;ZXZpbA==\x07\r\u{202e}"),
            )
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\x07'));
        assert!(!text.contains('\r'));
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("\\u{1b}]52"));
    }

    #[test]
    fn human_messages_escape_unicode_separators_and_directional_marks() {
        let text = safe_message(format_args!(
            "a\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}z\n\t"
        ));
        assert_eq!(text, "a\\u{61c}\\u{200e}\\u{200f}\\u{2028}\\u{2029}z\n\t");
    }

    #[test]
    fn diagnostics_get_a_clean_row_and_restore_the_bar() {
        let mut terminal = Terminal::default();
        let mut output = Vec::new();
        let bar = "[========= ]  93%";
        terminal.draw(&mut output, bar.into()).unwrap();
        terminal
            .diagnostic(&mut output, format_args!("syq: warning: broken pipe"))
            .unwrap();
        terminal
            .diagnostic(&mut output, format_args!("syq: worker connection lost"))
            .unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), format!(
            "\r{bar}\x1b[K\r\x1b[2Ksyq: warning: broken pipe\n\r{bar}\x1b[K\r\x1b[2Ksyq: worker connection lost\n\r{bar}\x1b[K"));
        assert_eq!(terminal.line.as_deref(), Some(bar));
    }
}
