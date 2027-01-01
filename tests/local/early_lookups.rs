//! Destination lookups a remote copy sends before their batch's turn.
//!
//! `SYQ_TEST_SCAN_AHEAD_WAIT` makes the scan hold every batch it may before
//! the planner takes the next one, so each lookup that can be sent early is,
//! and fill its first batch however slow it is, so batches split at the same
//! entries on every machine.
//! `SYQ_TEST_EARLY_LOOKUPS` records what became of each: `sent`, then `used`,
//! `deferred` to chunked lookups, `refused` to a preview, `repeated` in the
//! batch's turn, `withdrawn` while its batch still waits, or `discarded`.
//! `SYQ_TEST_EARLY_LOOKUPS_UNFILTERED` makes an early lookup
//! ask about the entries `--where` leaves out too.
//! `SYQ_TEST_COMPARE=none` leaves every lookup to the planner (`compared`).

use super::*;

/// Scan batch size used by early-lookup tests so fixtures span multiple
/// batches without creating tens of thousands of files.
const SCAN_BATCH: usize = 64;
const SCAN_BATCH_ENV: &str = "64";

/// Files in each of the fixtures' large directories: more than two scan batches
/// (and a multiple of five for `FIFTH`).
const FILES: usize = 150;
const _: () = assert!(FILES.is_multiple_of(5));

/// Representative wide-directory size above `scan::FIRST_BATCH` (1,000) paired
/// with a >1,000 batch cap so ordinary early lookups still exercise stepped
/// wide-directory reads (`Contents::Wide` / `Reader::take_part`) and
/// multi-chunk batch assembly (two 1,000-entry chunks per batch, yielding 3
/// batches across `2 * WIDE_FILES` entries).
const WIDE_FILES: usize = 2100;
const _: () = assert!(WIDE_FILES.is_multiple_of(5));
const WIDE_SCAN_BATCH_ENV: &str = "1024";

/// Format a file count with thousands separators as syq's summary lines do.
fn count_text(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().enumerate() {
        let remaining = digits.len() - idx;
        if idx > 0 && remaining.is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Put `files` files named `prefix` and a number in `directory`.
fn fill(directory: &Path, prefix: &str, files: usize) {
    fs::create_dir_all(directory).unwrap();
    for index in 0..files {
        fs::write(directory.join(format!("{prefix}{index:05}")), b"data").unwrap();
    }
}

/// A source whose directory `a/<last>` comes at least two batches after the
/// first, behind files that sort before it, with its own files filling the
/// batches after: by then lookups are being sent more than one batch ahead.
fn fill_with_late_directory(t: &Tmp, last: Option<&str>) {
    fill(&t.path("src/a"), "f", 2 * FILES);
    if let Some(last) = last {
        fill(&t.path(&format!("src/a/{last}")), "g", FILES);
    }
}

/// Shared helper for other `tests/local` modules; leaves the production scan
/// batch size untouched so oversized-reply tests still hit full 4,096-entry
/// batches.
#[cfg(target_os = "linux")]
pub(super) fn copy(t: &Tmp, rsh: &Path, extra: &[&str]) -> Output {
    copy_with_batch(t, rsh, extra, &[], None)
}

fn batched_copy(t: &Tmp, rsh: &Path, extra: &[&str]) -> Output {
    batched_copy_with(t, rsh, extra, &[])
}

fn batched_copy_with(t: &Tmp, rsh: &Path, extra: &[&str], env: &[(&str, &str)]) -> Output {
    copy_with_batch(t, rsh, extra, env, Some(SCAN_BATCH_ENV))
}

fn copy_with_batch(
    t: &Tmp,
    rsh: &Path,
    extra: &[&str],
    env: &[(&str, &str)],
    scan_batch: Option<&str>,
) -> Output {
    for log in ["early", "lookups"] {
        let _ = fs::remove_file(t.path(log));
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    // How much is looked up together does not depend on the temporary directory then.
    command
        .current_dir(&t.0)
        .args(["cp", "--srcs-in", &t.s("src"), "--to", "host"])
        .args(["--into", "dst", "--rsh"])
        .arg(rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--no-tcp", "--no-progress"])
        .args(extra)
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .env("SYQ_TEST_COMPARE", "none")
        .env("SYQ_TEST_EARLY_LOOKUPS", t.path("early"))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"));
    if let Some(batch) = scan_batch {
        command.env("SYQ_TEST_SCAN_BATCH_ENTRIES", batch);
    }
    command.envs(env.iter().copied()).run().unwrap()
}

/// How many early lookups met each fate, in the order of the module comment.
fn fates(t: &Tmp) -> [usize; 5] {
    let log = fs::read_to_string(t.path("early")).unwrap_or_default();
    ["sent", "used", "repeated", "withdrawn", "discarded"].map(|fate| {
        log.lines()
            .filter(|line| line.split(' ').next() == Some(fate))
            .count()
    })
}

fn batch_lookups(t: &Tmp) -> usize {
    fs::read_to_string(t.path("lookups"))
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("batch "))
        .count()
}

/// How many non-directory paths the batch lookups asked about.
fn looked_up(t: &Tmp) -> usize {
    fs::read_to_string(t.path("lookups"))
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("batch "))
        .map(|counts| counts.split(' ').nth(1).unwrap().parse::<usize>().unwrap())
        .sum()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Selects the fixtures' files whose number ends in 0 or 5: a fifth.
const FIFTH: &str = r#"src.name matches "[05]$""#;

/// Whether the destination holds exactly the files `FIFTH` selects.
fn holds_the_fifth(t: &Tmp, files: usize) -> bool {
    [("a", "f"), ("b", "g")].iter().all(|(directory, prefix)| {
        (0..files).all(|index| {
            t.path(&format!("dst/{directory}/{prefix}{index:05}"))
                .exists()
                == index.is_multiple_of(5)
        })
    })
}

/// A preview asks about each batch once and ahead of its turn, as the copy does,
/// even if directories are missing.
#[test]
fn a_preview_uses_every_lookup_it_sent_early() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    fill(&t.path("src/b/deep/er"), "g", FILES);
    fill(&t.path("src/c/new"), "h", 3);
    assert_output_ok(&batched_copy(&t, &rsh, &[]));
    fs::remove_dir_all(t.path("dst/c")).unwrap();
    fs::remove_file(t.path("dst/b/deep/er/g00007")).unwrap();

    let output = batched_copy(&t, &rsh, &["--dry-run", "-v"]);
    assert_output_ok(&output);
    let out = stdout(&output);
    let listed = |name: &str| out.lines().filter(|line| line.contains(name)).count();
    assert_eq!(listed("b/deep/er/g00007"), 1, "{out}");
    assert_eq!(listed("c/new/h0"), 3, "{out}");
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
    assert_eq!(batch_lookups(&t), sent + 1);
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    assert!(!lookups.contains("stat "), "{lookups}");
}

/// A preview that is refused a batch, for a directory that it cannot search,
/// looks for that directory without asking for the whole batch again. One that
/// compares access times, which looking at a symlink can change, never asks for
/// whole batches.
#[test]
fn a_refused_preview_does_not_ask_for_a_batch_twice() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can search all of them
    }
    let t = Tmp::new();
    fill_with_late_directory(&t, Some("late"));
    let closed = t.path("dst/a/late");
    fs::create_dir_all(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let preview = |options: &str| {
        for log in ["early", "lookups"] {
            let _ = fs::remove_file(t.path(log));
        }
        let _ = fs::remove_dir_all(t.path("remote-bin"));
        let out = remote::confinement_remote_command(&t, false)
            .args([options, "--dry-run", &t.s("src/")])
            .arg(format!("fake:{}/", t.s("dst")))
            .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
            .env("SYQ_TEST_COMPARE", "none")
            .env("SYQ_TEST_COMPARE", "none")
            .env("SYQ_TEST_SCAN_BATCH_ENTRIES", SCAN_BATCH_ENV)
            .env("SYQ_TEST_EARLY_LOOKUPS", t.path("early"))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(23), "{out:?}");
        let reports = stderr_of(&out).matches("late: not inspected").count();
        assert_eq!(reports, 1, "{out:?}");
    };
    preview("-ri");
    let early = fs::read_to_string(t.path("early")).unwrap();
    assert!(early.contains("refused"), "{early}");
    // All but the first were sent ahead, and none was sent again.
    assert_eq!(batch_lookups(&t), fates(&t)[0] + 1, "{early}");
    preview("-riU");
    assert!(!t.path("early").exists());
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
}

/// An unchanged tree asks about every batch after the first before its
/// turn, uses each reply, and asks about none twice.
#[test]
fn unchanged_rerun_uses_every_lookup_it_sent_early() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    fill(&t.path("src/b"), "g", FILES);
    assert_output_ok(&batched_copy(&t, &rsh, &[]));

    let output = batched_copy(&t, &rsh, &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(2 * FILES))),
        "{out}"
    );
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
    // The first batch asks in its turn.
    assert_eq!(batch_lookups(&t), sent + 1);

    // Pruning plans the same way, then removes what the source lacks.
    fs::write(t.path("dst/b/extra"), b"extra").unwrap();
    let output = batched_copy(&t, &rsh, &["--prune"]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(!t.path("dst/b/extra").exists());
    assert!(t.path(&format!("dst/b/g{:05}", FILES - 1)).exists());
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
}

/// A destination directory without search permission hides its files. The
/// batch holding the directory widens it, after the lookups for the batches
/// holding its files have been sent: those replies call the files missing,
/// and must not be used.
#[test]
fn lookups_sent_before_a_directory_was_widened_are_repeated() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill_with_late_directory(&t, Some("locked"));
    assert_output_ok(&batched_copy(&t, &rsh, &[]));
    let locked = t.path("dst/a/locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();

    let output = batched_copy(&t, &rsh, &["--widen-dirs=rsync"]);
    let restored = fs::metadata(&locked).unwrap().mode() & 0o7777;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(3 * FILES))),
        "{out}"
    );
    assert_eq!(restored, 0o600);
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(
        withdrawn + repeated >= 1,
        "no lookup was in flight when the directory was widened: \
         sent {sent}, used {used}, discarded {discarded}"
    );
    // The first batch asks in its turn, and so does the first batch after
    // the widening, whose early lookup was dropped.
    assert!(batch_lookups(&t) >= sent + 2);
}

/// A new source directory is created by the batch that holds it, after the
/// lookups for the batches holding its files have been sent. Those lookups
/// are dropped before the creations go out, and their batches ask again.
#[test]
fn lookups_sent_before_a_directory_was_created_are_repeated() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill_with_late_directory(&t, None);
    assert_output_ok(&batched_copy(&t, &rsh, &[]));
    fill(&t.path("src/a/new"), "g", FILES);

    let output = batched_copy(&t, &rsh, &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(
        out.contains(&format!("transferred {} files", count_text(FILES))),
        "{out}"
    );
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(2 * FILES))),
        "{out}"
    );
    assert!(out.contains("1 dir created"), "{out}");
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(
        withdrawn + repeated >= 1,
        "no lookup was in flight when the directory was created: \
         sent {sent}, used {used}, discarded {discarded}"
    );
    for index in [0, FILES - 1] {
        assert_eq!(
            read(&t.path(&format!("dst/a/new/g{index:05}"))),
            b"data",
            "file {index}"
        );
    }

    // And the copy that follows finds everything there.
    let output = batched_copy(&t, &rsh, &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(3 * FILES))),
        "{out}"
    );
}

/// Planning that fails with lookups in flight takes their replies before it
/// reports the failure, and reports what it would have without them: here a
/// destination directory that `--copy-if` cannot look inside, whose files
/// the early lookups asked about too.
#[test]
fn a_failed_batch_leaves_no_early_reply_unread() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill_with_late_directory(&t, Some("locked"));
    assert_output_ok(&batched_copy(&t, &rsh, &[]));
    let locked = t.path("dst/a/locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();

    let output = batched_copy(&t, &rsh, &["--copy-if", "not dst.exists"]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!output.status.success(), "{}", stdout(&output));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("a/locked"), "{err}");
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 1, "no lookup was sent early\n{err}");
    assert_eq!(
        used + repeated + withdrawn + discarded,
        sent,
        "an early reply was left unread"
    );
    assert!(
        repeated + withdrawn + discarded >= 1,
        "none was in flight at the failure"
    );
}

/// A copy with `--where` asks early about the entries it selects and no
/// others, so every early reply is used.
#[test]
fn a_filtered_rerun_uses_every_lookup_it_sent_early() {
    let files = WIDE_FILES;
    let selected = 2 * files / 5;
    let last_selected = format!("dst/b/g{:05}", files - 5);
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", files);
    fill(&t.path("src/b"), "g", files);
    let output = copy_with_batch(
        &t,
        &rsh,
        &["--where", FIFTH],
        &[],
        Some(WIDE_SCAN_BATCH_ENV),
    );
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(
        out.contains(&format!("transferred {} files", count_text(selected))),
        "{out}"
    );
    assert!(holds_the_fifth(&t, files));

    let output = copy_with_batch(
        &t,
        &rsh,
        &["--where", FIFTH],
        &[("SYQ_TEST_SCANNED_SELECTION", &t.s("selection"))],
        Some(WIDE_SCAN_BATCH_ENV),
    );
    assert_output_ok(&output);
    assert_eq!(
        fs::read_to_string(t.path("selection"))
            .unwrap()
            .lines()
            .count(),
        2 * files
    );
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(selected))),
        "{out}"
    );
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
    // The first batch asks in its turn, and none asks about a file the
    // expression leaves out.
    assert_eq!(batch_lookups(&t), sent + 1);
    assert_eq!(looked_up(&t), selected);

    // Changed and missing selected files are copied, and pruning keeps the
    // destination's copy of a source file the expression leaves out.
    fs::write(t.path("src/a/f00005"), b"longer").unwrap();
    fs::remove_file(t.path(&last_selected)).unwrap();
    fs::write(t.path("dst/b/g00001"), b"kept").unwrap();
    fs::write(t.path("dst/b/extra"), b"extra").unwrap();
    let output = copy_with_batch(
        &t,
        &rsh,
        &["--where", FIFTH, "--prune"],
        &[],
        Some(WIDE_SCAN_BATCH_ENV),
    );
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 2 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(selected - 2))),
        "{out}"
    );
    assert_eq!(read(&t.path("dst/a/f00005")), b"longer");
    assert_eq!(read(&t.path(&last_selected)), b"data");
    assert_eq!(read(&t.path("dst/b/g00001")), b"kept");
    assert!(!t.path("dst/b/extra").exists());
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
}

/// An early lookup that names entries the batch turns out not to hold once
/// `--where` has been applied is not used: the batch asks again in its turn
/// and the copy does what it would have.
#[test]
fn an_early_lookup_naming_unselected_entries_is_repeated() {
    let selected = 2 * FILES / 5;
    let last_selected = format!("dst/b/g{:05}", FILES - 5);
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    fill(&t.path("src/b"), "g", FILES);
    assert_output_ok(&batched_copy(&t, &rsh, &["--where", FIFTH]));
    fs::remove_file(t.path(&last_selected)).unwrap();
    // A file the expression leaves out is at the destination with other
    // content: the unfiltered lookup finds it, and it must stay as it is.
    fs::write(t.path("dst/b/g00001"), b"kept").unwrap();

    let output = batched_copy_with(
        &t,
        &rsh,
        &["--where", FIFTH],
        &[("SYQ_TEST_EARLY_LOOKUPS_UNFILTERED", "1")],
    );
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 1 file"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(selected - 1))),
        "{out}"
    );
    assert_eq!(read(&t.path("dst/b/g00001")), b"kept");
    fs::remove_file(t.path("dst/b/g00001")).unwrap();
    assert!(holds_the_fifth(&t, FILES));
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (0, sent, 0, 0));
    // Every batch holds selected files, so each asked again in its turn.
    assert_eq!(batch_lookups(&t), 2 * sent + 1);
    assert!(looked_up(&t) > selected);
}

/// An entry `--where` cannot be evaluated for ends the copy in its batch's
/// turn with the error it always gave. Nothing is asked early for that
/// batch, and no reply to an earlier one is left unread.
#[test]
fn a_batch_whose_selection_fails_is_not_looked_up_early() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    fill(&t.path("src/b"), "g", FILES);
    assert_output_ok(&batched_copy(&t, &rsh, &[]));

    // Dividing by zero fails evaluation on the last file's batch.
    let last = format!("g{:05}", FILES - 1);
    let failing = format!(r#"src.name != "{last}" or src.size / 0 = 0B"#);
    let output = batched_copy(&t, &rsh, &["--where", &failing]);
    assert!(!output.status.success(), "{}", stdout(&output));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("--where"), "{err}");
    assert!(err.contains(&format!("b/{last}")), "{err}");
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    // The last batch holds the file. Had its lookup been sent, the failure
    // would have discarded the reply; the earlier ones were used.
    assert!(sent >= 1, "no lookup was sent early\n{err}");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
}

#[test]
fn remote_metadata_rerun_uses_early_lookups() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    // Preserve mtime for the unchanged-file comparison. Only macOS
    // destinations can set arbitrary birth times.
    let flags = if cfg!(target_os = "macos") {
        "--copy-metadata=mtime,permissions,acls,xattrs,atimes,crtimes"
    } else {
        "--copy-metadata=mtime,permissions,acls,xattrs,atimes"
    };
    // Reading a file during the first copy may advance its source atime.
    // Give both scans the same atimes so the rerun needs no metadata fixes.
    let times = fs::FileTimes::new().set_accessed(std::time::SystemTime::now());
    let reset_atimes = || {
        for index in 0..FILES {
            fs::File::open(t.path(&format!("src/a/f{index:05}")))
                .unwrap()
                .set_times(times)
                .unwrap();
        }
    };
    reset_atimes();
    assert_output_ok(&batched_copy(&t, &rsh, &[flags]));
    reset_atimes();
    let output = batched_copy(&t, &rsh, &[flags]);
    assert_output_ok(&output);
    assert!(
        stdout(&output).contains("transferred 0 files"),
        "{}",
        stdout(&output)
    );
    let early = fs::read_to_string(t.path("early")).unwrap();
    assert!(early.lines().any(|line| line == "used"), "{early}");
    assert!(!early.lines().any(|line| line == "deferred"), "{early}");
}

/// Shared helper for other `tests/local` modules; leaves the production
/// explicit-list chunk size untouched.
#[cfg(target_os = "linux")]
pub(super) fn files_from_copy_with(
    t: &Tmp,
    rsh: &Path,
    list: &Path,
    extra: &[&str],
    env: &[(&str, &str)],
) -> Output {
    files_from_copy_with_batch(t, rsh, list, extra, env, None)
}

fn batched_files_from_copy_with(
    t: &Tmp,
    rsh: &Path,
    list: &Path,
    extra: &[&str],
    env: &[(&str, &str)],
) -> Output {
    files_from_copy_with_batch(t, rsh, list, extra, env, Some(SCAN_BATCH_ENV))
}

fn files_from_copy_with_batch(
    t: &Tmp,
    rsh: &Path,
    list: &Path,
    extra: &[&str],
    env: &[(&str, &str)],
    scan_batch: Option<&str>,
) -> Output {
    for log in ["early", "lookups"] {
        let _ = fs::remove_file(t.path(log));
    }
    let mut command = compat_command();
    command
        .args(["-a", "--files-from"])
        .arg(list)
        .args(["-e"])
        .arg(rsh)
        .args([
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            "--syq-no-tcp",
            "--no-progress",
        ])
        .args(extra)
        .arg(t.path("src"))
        .arg(format!("host:{}", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .env("SYQ_TEST_COMPARE", "none")
        .env("SYQ_TEST_EARLY_LOOKUPS", t.path("early"))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"));
    if let Some(batch) = scan_batch {
        command.env("SYQ_TEST_SCAN_BATCH_ENTRIES", batch);
    }
    command.envs(env.iter().copied()).run().unwrap()
}

#[test]
fn files_from_explicit_list_uses_early_lookups_on_rerun() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let total = 2 * FILES + 10;
    fill(&t.path("src/a"), "f", total);
    let list: String = (0..total).map(|i| format!("a/f{i:05}\n")).collect();
    write(&t.path("list"), list.as_bytes());
    assert_output_ok(&batched_files_from_copy_with(
        &t,
        &rsh,
        &t.path("list"),
        &[],
        &[],
    ));

    let output = batched_files_from_copy_with(&t, &rsh, &t.path("list"), &[], &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(total))),
        "{out}"
    );
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
    assert_eq!(batch_lookups(&t), sent + 1);
}

/// Repeat each name to fill one list chunk without needing thousands
/// of files. Each chunk should yield exactly one lookup on an unchanged run.
#[test]
fn files_from_rerun_keeps_four_batch_replies_in_flight() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let mut list = String::new();
    for i in 0..10 {
        write(&t.path(&format!("src/f{i}")), b"data");
        list.push_str(&format!("f{i}\n").repeat(SCAN_BATCH));
    }
    write(&t.path("list"), list.as_bytes());
    for _ in 0..2 {
        assert_output_ok(&batched_files_from_copy_with(
            &t,
            &rsh,
            &t.path("list"),
            &[],
            &[],
        ));
    }
    let events = fs::read_to_string(t.path("early")).unwrap();
    let mut pending = 0usize;
    let mut peak = 0;
    for event in events.lines() {
        match event {
            "sent 0 1" => pending += 1,
            "used" => pending = pending.checked_sub(1).unwrap(),
            other => panic!("unexpected lookup event {other}: {events}"),
        }
        peak = peak.max(pending);
    }
    assert_eq!((pending, peak), (0, 4), "{events}");
    assert_eq!(batch_lookups(&t), 10);
}

#[test]
fn files_from_recursive_selected_dirs_use_early_lookups_on_rerun() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    fill(&t.path("src/b"), "g", FILES);
    write(&t.path("list"), b"a\nb\n");
    assert_output_ok(&batched_files_from_copy_with(
        &t,
        &rsh,
        &t.path("list"),
        &["-r"],
        &[],
    ));

    let output = batched_files_from_copy_with(&t, &rsh, &t.path("list"), &["-r"], &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(2 * FILES))),
        "{out}"
    );
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
    // One lookup for the list chunk (`["a", "b"]`), one for the first scan batch.
    assert_eq!(batch_lookups(&t), sent + 2);
}

#[test]
fn files_from_recursive_with_explicit_child_before_dir_deduplicates_with_early_lookups() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    fill(&t.path("src/b"), "g", FILES);
    write(
        &t.path("list"),
        format!("a/f00000\nb/g{:05}\na\nb\n", FILES / 2).as_bytes(),
    );
    let first = batched_files_from_copy_with(&t, &rsh, &t.path("list"), &["-r"], &[]);
    assert_output_ok(&first);
    assert_eq!(transferred(&stdout(&first)), (2 * FILES) as u64);

    let output = batched_files_from_copy_with(&t, &rsh, &t.path("list"), &["-r"], &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("transferred 0 files"), "{out}");
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(2 * FILES))),
        "{out}"
    );
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "{sent} lookups were sent early");
    assert_eq!((used, repeated, withdrawn, discarded), (sent, 0, 0, 0));
    assert_eq!(batch_lookups(&t), sent + 2);
}

#[test]
fn files_from_late_directory_and_apply_failure_keep_early_replies_balanced() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", 2 * FILES);
    let mut initial_list = String::new();
    for i in 0..2 * FILES {
        initial_list.push_str(&format!("a/f{i:05}\n"));
    }
    write(&t.path("initial-list"), initial_list.as_bytes());
    assert_output_ok(&batched_files_from_copy_with(
        &t,
        &rsh,
        &t.path("initial-list"),
        &[],
        &[],
    ));

    // Add a late directory in chunks after `a` so early lookups for `z_late`
    // are in flight when creating `dst/z_late`.
    fill(&t.path("src/z_late"), "g", FILES);
    let mut full_list = initial_list.clone();
    for i in 0..FILES {
        full_list.push_str(&format!("z_late/g{i:05}\n"));
    }
    write(&t.path("full-list"), full_list.as_bytes());
    let output = batched_files_from_copy_with(&t, &rsh, &t.path("full-list"), &[], &[]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(
        out.contains(&format!("transferred {} files", count_text(FILES))),
        "{out}"
    );
    assert!(
        out.contains(&format!("unchanged ({} files)", count_text(2 * FILES))),
        "{out}"
    );
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "expected early lookups: {sent}");
    assert_eq!(used + repeated + withdrawn + discarded, sent);
    assert!(
        withdrawn + repeated >= 1,
        "expected withdrawn/repeated lookups when creating late directory"
    );
    assert_eq!(
        read(&t.path(&format!("dst/z_late/g{:05}", FILES - 1))),
        b"data"
    );

    // Failing directory creation mid-stream with ENOSPC while later chunks'
    // early lookups are in flight must still consume every sent lookup.
    write(&t.path("src/z_fail/h00000"), b"fail");
    fill(&t.path("src/z_more"), "k", FILES);
    let mut fail_list = initial_list;
    fail_list.push_str("z_fail/h00000\n");
    for i in 0..FILES {
        fail_list.push_str(&format!("z_more/k{i:05}\n"));
    }
    write(&t.path("fail-list"), fail_list.as_bytes());
    let output = batched_files_from_copy_with(
        &t,
        &rsh,
        &t.path("fail-list"),
        &[],
        &[("SYQ_TEST_FAIL_APPLY_ENOSPC", "z_fail")],
    );
    assert!(!output.status.success(), "{}", stdout(&output));
    let err = stderr_of(&output);
    assert!(err.contains("z_fail"), "{err}");
    let [sent, used, repeated, withdrawn, discarded] = fates(&t);
    assert!(sent >= 2, "expected early lookups before failure: {sent}");
    assert_eq!(used + repeated + withdrawn + discarded, sent);
    assert!(
        repeated + withdrawn + discarded >= 1,
        "expected unconsumed early lookups drained on failure"
    );
}

#[test]
fn files_from_across_chunks_handles_duplicates_bad_chains_and_late_parents() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src/a"), "f", FILES);
    write(&t.path("src/bad/ok"), b"valid");
    write(&t.path("src/file_as_dir"), b"plain");
    let mut list = String::from("bad/missing/x\nfile_as_dir\n");
    for i in 0..FILES {
        list.push_str(&format!("a/f{i:05}\n"));
    }
    // Past the chunk boundary: duplicate spellings, valid child under
    // `bad` whose earlier chain failed, and a child through a non-directory leaf.
    list.push_str("a//f00000\n./a/./f00000/\nbad/ok\nfile_as_dir/sub\n");
    write(&t.path("list"), list.as_bytes());
    let output = batched_files_from_copy_with(&t, &rsh, &t.path("list"), &[], &[]);
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("bad/missing/x"), "{err}");
    assert!(err.contains("file_as_dir/sub"), "{err}");
    assert_eq!(transferred(&stdout(&output)), (FILES + 2) as u64);
    assert_eq!(read(&t.path("dst/bad/ok")), b"valid");
    assert!(!t.path("dst/bad/missing").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn oversized_link_lookup_allows_later_ordinary_batches() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // The full second batch needs more than one reply. The earlier and
    // later batches contain only matching regular files. Keep the fixture
    // small by giving each side a single inode for each kind of entry.
    // Leave `SYQ_TEST_SCAN_BATCH_ENTRIES` unset so this test exercises the
    // production 4,096-entry batch size and overflows the reply budget.
    let mut target = "segment/".repeat(300);
    for side in ["src", "dst"] {
        let dir = t.path(side);
        fs::create_dir(&dir).unwrap();
        let file = t.path(&format!("{side}-file"));
        let link = t.path(&format!("{side}-link"));
        fs::write(&file, b"data").unwrap();
        if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
            // Some filesystems permit only short targets.
            assert_eq!(e.raw_os_error(), Some(libc::ENAMETOOLONG));
            target.truncate(80);
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }
        set_mtime(&file, 1_600_000_000);
        set_mtime(&link, 1_600_000_000);
        for (prefix, seed, count) in [('a', &file, 5000), ('b', &link, 5000), ('c', &file, 12000)] {
            for i in 0..count {
                fs::hard_link(seed, dir.join(format!("{prefix}{i:05}"))).unwrap();
            }
        }
    }

    let output = copy(&t, &rsh, &["--copy-metadata=mtime"]);
    assert_output_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("unchanged (17,000 files)"), "{out}");
    assert_eq!(
        fs::read_link(t.path("dst/b04999")).unwrap(),
        Path::new(&target)
    );
    let log = fs::read_to_string(t.path("lookups")).unwrap();
    let mut lines = log.lines();
    if target.len() > 80 {
        assert!(lines.any(|l| l == "deferred"), "{log}");
        assert!(lines.any(|l| l.starts_with("stat ")), "{log}");
    } else {
        assert!(!log.lines().any(|l| l == "deferred"), "{log}");
    }
    assert!(lines.any(|l| l.starts_with("batch ")), "{log}");
    let early = fs::read_to_string(t.path("early")).unwrap();
    assert!(early.lines().any(|l| l == "used"), "{early}");
}

/// A small source is looked up along with preparing its destination, so its
/// batches ask nothing themselves.
#[test]
fn a_small_upload_is_looked_up_as_its_destination_is_prepared() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src"), "f", 20);
    fill(&t.path("src/a/b"), "g", 20);
    std::os::unix::fs::symlink("f00000", t.path("src/link")).unwrap();
    // How many batches asked nothing themselves, and all lookups of batches.
    let run = |extra: &[&str], env: &[(&str, &str)]| {
        let _ = fs::remove_file(t.path("foreseen"));
        let log = t.s("foreseen");
        let env = [&[("SYQ_TEST_FORESEEN_LOOKUPS", &log[..])], env].concat();
        let output = copy_with_batch(&t, &rsh, extra, &env, None);
        assert_output_ok(&output);
        let early = fs::read_to_string(t.path("early")).unwrap_or_default();
        let used = early.lines().filter(|line| *line == "shared used");
        (used.count(), batch_lookups(&t), stdout(&output))
    };
    let changes = |output: &str| {
        let lines = output.lines().filter(|line| !line.starts_with("skip "));
        lines.filter(|line| line.contains("g0000")).count()
    };
    // Nothing is asked about a new destination, nor an empty one.
    assert_eq!(&run(&[], &[]).1, &0);
    fs::remove_dir_all(t.path("dst")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    assert_eq!(&run(&[], &[]).1, &0);

    let (foreseen, asked, output) = run(&[], &[]);
    assert_eq!((foreseen, asked), (1, 1), "{output}");
    assert!(output.contains("transferred 0 files"), "{output}");
    assert!(output.contains(" 0 dirs created"), "{output}");
    // A preview takes it too, and a copy that has something to do.
    fs::write(t.path("src/a/b/g00007"), b"changed").unwrap();
    fs::remove_file(t.path("dst/a/b/g00008")).unwrap();
    let (foreseen, asked, output) = run(&["--dry-run", "-v"], &[]);
    assert_eq!((foreseen, asked), (1, 1), "{output}");
    assert_eq!(changes(&output), 2, "{output}");
    let (foreseen, asked, output) = run(&["-v"], &[]);
    assert_eq!((foreseen, asked), (1, 1), "{output}");
    assert_eq!(changes(&output), 2, "{output}");
    assert_eq!(read(&t.path("dst/a/b/g00007")), b"changed");
    // Without a directory, the receiver leaves what others hold open, and
    // the batch asks for it once the directory is there.
    fs::remove_dir_all(t.path("dst/a")).unwrap();
    let (foreseen, _, output) = run(&[], &[]);
    assert_eq!(foreseen, 1, "{output}");
    for index in 0..20 {
        let file = format!("a/b/g{index:05}");
        assert_eq!(
            read(&t.path(&format!("dst/{file}"))),
            read(&t.path(&format!("src/{file}")))
        );
    }

    // Rules that leave some out go with this too. What a large source holds is not
    // told to the receiver.
    for rules in [["--ignore", "g*"], ["--where", "src.name != 'link'"]] {
        let (foreseen, asked, output) = run(&rules, &[]);
        assert_eq!((foreseen, asked), (1, 1), "{output}");
    }
    fill(&t.path("src/c"), "h", 2100);
    let (foreseen, _, output) = run(&[], &[]);
    assert_eq!(foreseen, 0, "{output}");
    fs::remove_dir_all(t.path("src/c")).unwrap();
    fs::remove_dir_all(t.path("dst/c")).unwrap();

    // Names that compress badly would hold up the reply of a new destination.
    let random = prng(10_000, 1430);
    fs::create_dir(t.path("src/e")).unwrap();
    for name in random.chunks(20) {
        let name: String = name.iter().map(|byte| format!("{byte:02x}")).collect();
        fs::write(t.path(&format!("src/e/{name}")), b"data").unwrap();
    }
    fs::remove_dir_all(t.path("cache")).unwrap();
    run(&[], &[]);
    assert!(!told(&t));
    // One that this was copied to before has a use for them.
    run(&[], &[]);
    assert!(told(&t));
    fs::remove_dir_all(t.path("src/e")).unwrap();

    // More than the reply should hold: 4 KB for each link.
    fill(&t.path("src/d"), "i", 1500);
    let target = "t".repeat(4000);
    fs::create_dir(t.path("dst/d")).unwrap();
    for index in 0..1500 {
        let link = t.path(&format!("dst/d/i{index:05}"));
        if let Err(error) = std::os::unix::fs::symlink(&target, link) {
            // Some systems permit only short targets.
            assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG));
            return;
        }
    }
    let (foreseen, _, output) = run(&[], &[]);
    assert!(told(&t));
    assert_eq!(foreseen, 0, "{output}");
    assert_eq!(read(&t.path("dst/d/i00007")), b"data");
}

/// Whether the last copy told the receiver the names in its source.
fn told(t: &Tmp) -> bool {
    let log = fs::read_to_string(t.path("foreseen")).unwrap_or_default();
    log.contains("told ")
}

/// A copy that will not take place, or that leaves the source out altogether, does not
/// tell the receiver what the source holds.
#[test]
fn a_receiver_is_told_no_names_that_it_has_no_use_for() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src"), "f", 20);
    fill(&t.path("dst"), "f", 5);
    // Each previews a copy of `src` to `dst`, which exists. The numbers are
    // how the command ends.
    for (command, tells, status) in [
        ("cp src --to host --into DST", true, 0),
        ("cp --srcs-in src --to host --into DST", true, 0),
        ("cp --srcs-in src --to host --into-new DST", false, 1),
        ("cp --src-non-dir src --to host --into DST", false, 1),
        (
            "cp --srcs-in src --to host --into DST --copy-if src.size>9B",
            true,
            0,
        ),
        ("rsync -a src/ host:DST/", true, 0),
        ("rsync -a src/ host:DST/ --max-size=1", true, 0),
        ("rsync -a src host:DST/ --exclude=src", false, 0),
        // It must look at a symlink only once.
        ("rsync -a --atimes src/ host:DST/", false, 0),
        (
            "cp --srcs-in src --to host --into DST --copy-if src.size>9B --copy-metadata=xattrs",
            false,
            0,
        ),
    ] {
        let _ = fs::remove_file(t.path("foreseen"));
        let command = command.replace("DST", &t.s("dst"));
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(command.split(' '))
            .args(["-n", "--rsh"])
            .arg(&rsh)
            .args(if command.starts_with("cp") {
                ["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")]
            } else {
                ["--syq-no-tcp", "--rsync-path", env!("CARGO_BIN_EXE_syq")]
            })
            .current_dir(t.path(""))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
            .env("SYQ_TEST_COMPARE", "none")
            .env("SYQ_TEST_COMPARE", "none")
            .env("SYQ_TEST_FORESEEN_LOOKUPS", t.path("foreseen"))
            .env("SYQ_TEST_EARLY_LOOKUPS", t.path("foreseen"))
            .run()
            .unwrap();
        assert_eq!(output.status.code(), Some(status), "{command}: {output:?}");
        assert_eq!(told(&t), tells, "{command}: {output:?}");
        let used = fs::read_to_string(t.path("foreseen")).unwrap_or_default();
        assert_eq!(used.contains("shared used"), tells, "{command}: {used}");
    }
}

/// The destination is prepared while a slow source is still being scanned. If
/// it is refused, nobody waits for that. Otherwise the copy goes on with the
/// same scan.
#[cfg(debug_assertions)]
#[test]
fn a_slow_scan_holds_up_neither_the_destination_nor_its_refusal() {
    for refused in [true, false] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        fill(&t.path("src"), "f", 5);
        fill(&t.path("src/nested"), "g", 5);
        if refused {
            write(&t.path("dst"), b"in the way");
        } else {
            fill(&t.path("dst"), "f", 5);
        }
        let started = std::time::Instant::now();
        let child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--srcs-in", &t.s("src"), "--to", "host", "--into"])
            .arg(t.path("dst"))
            .arg("--rsh")
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--no-tcp", "--no-progress"])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .env("SYQ_TEST_FORESEEN_LOOKUPS", t.path("foreseen"))
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "nested")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", t.path("ready"))
            .env(
                "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                t.path("continue"),
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        if !refused {
            // Both, although the listing is held for a minute.
            wait_for(
                "the preparation during the scan",
                std::time::Duration::from_secs(30),
                || t.path("ready").exists() && t.path("lookups").exists(),
            );
            release_confinement_barrier(&t.path("continue"));
        }
        let output = child.wait_with_output().unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(45), "{elapsed:?}");
        assert_eq!(output.status.success(), !refused, "{output:?}");
        assert!(!told(&t));
        if refused {
            let errors = String::from_utf8_lossy(&output.stderr);
            assert!(errors.contains("exists but is not a directory"), "{errors}");
        } else {
            assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 6);
            assert_eq!(fs::read_dir(t.path("dst/nested")).unwrap().count(), 5);
        }
    }
}

/// The files of a small source that differ in size or time are hashed at the
/// destination as it is prepared, so that a worker can compare them at once.
#[cfg(debug_assertions)]
#[test]
fn differing_files_are_hashed_as_the_destination_is_prepared() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fill(&t.path("src"), "f", 30);
    let large = prng(3 << 20, 1431);
    let medium = prng(700 << 10, 1432);
    for (name, contents) in [
        ("large", &large),
        ("sub/medium", &medium),
        ("sub/moved", &medium),
    ] {
        write(&t.path(&format!("src/{name}")), contents);
    }
    let run = |extra: &[&str], env: &[(&str, &str)]| {
        let _ = fs::remove_file(t.path("foreseen"));
        let log = t.s("foreseen");
        let hashes = t.s("hashes");
        let _ = fs::remove_file(&hashes);
        let ours = [
            ("SYQ_TEST_FORESEEN_LOOKUPS", &log[..]),
            ("SYQ_TEST_DESTINATION_HASHES", &hashes[..]),
        ];
        let output = copy_with_batch(&t, &rsh, extra, &[&ours, env].concat(), None);
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/large")), read(&t.path("src/large")));
        for name in ["sub/medium", "sub/moved", "f00003", "f00004", "f00005"] {
            let name = |side: &str| t.path(&format!("{side}/{name}"));
            assert_eq!(read(&name("dst")), read(&name("src")));
        }
        let count = |log: &str, start: &str| {
            let log = fs::read_to_string(log).unwrap_or_default();
            log.lines().filter(|line| line.starts_with(start)).count()
        };
        // How many groups needed no request, and how many files were hashed.
        (count(&log, "hashed "), count(&hashes, "existing "))
    };
    assert_eq!(run(&[], &[]).0, 0);
    assert_eq!(run(&[], &[]), (0, 0));

    // One block of a file that keeps its size, another size, the same
    // contents with another time, and a new file. The second one is copied
    // whole, so nothing reads it.
    let change = |seed: u64| {
        let mut medium = medium.clone();
        medium[300 << 10..][..100].copy_from_slice(&prng(100, seed));
        fs::write(t.path("src/sub/medium"), &medium).unwrap();
        fs::write(t.path("src/f00003"), format!("longer {seed}")).unwrap();
        set_mtime(&t.path("src/f00004"), 1_500_000_000 + seed as i64);
        for name in ["sub/medium", "f00003"] {
            set_mtime(&t.path(&format!("src/{name}")), 1_600_000_000 + seed as i64);
        }
    };
    change(1);
    fs::remove_file(t.path("dst/f00005")).unwrap();
    let kept = fs::metadata(t.path("dst/f00004")).unwrap().ino();
    let (groups, hashed) = run(&[], &[]);
    assert!(groups > 0);
    assert_eq!(hashed, 2);
    // It holds the same, so it stays, with its own time: it is compared again.
    assert_eq!(fs::metadata(t.path("dst/f00004")).unwrap().ino(), kept);
    assert_eq!(run(&[], &[]), (1, 1));
    // In one group with it one that is large here, for which the worker asks:
    // still, each is hashed once.
    fs::write(t.path("dst/sub/moved"), &large[..1 << 20]).unwrap();
    let one_worker = "--performance-tuning=workers=1";
    assert_eq!(run(&[one_worker], &[]), (1, 2));
    let log = fs::read_to_string(t.path("foreseen")).unwrap();
    assert!(log.contains("hashed 1 of 2"), "{log}");

    // A large one is compared as before, and so are copies that compare in
    // another way.
    let mut changed = large.clone();
    changed[5] ^= 1;
    fs::write(t.path("src/large"), &changed).unwrap();
    set_mtime(&t.path("src/large"), 1_600_000_009);
    // The other one that differs is done with first.
    fs::copy(t.path("src/f00004"), t.path("dst/f00004")).unwrap();
    set_mtime(&t.path("dst/f00004"), 1_500_000_001);
    assert_eq!(run(&[], &[]).0, 0);
    for (option, known, asks) in [
        ("--compare=hash", true, true),
        ("--in-place=update", true, true),
        ("--transfer-strategy=whole-file", false, false),
        ("--performance-tuning=copy-path=ranges", false, false),
    ] {
        change(option.len() as u64);
        let (groups, hashed) = run(&[option], &[]);
        assert_eq!((groups > 0, hashed > 0), (known, asks), "{option}");
    }
    // It keeps what is newer.
    change(100);
    set_mtime(&t.path("dst/f00004"), 1_600_000_000);
    let (groups, hashed) = run(&["--if-exists=update-if-older"], &[]);
    assert!(groups > 0);
    assert_eq!(hashed, 1);

    // A block that is reused, and was changed after it was hashed.
    change(101);
    let (ready, resume) = (t.s("ready"), t.s("continue"));
    let interfere = std::thread::scope(|scope| {
        scope.spawn(|| {
            wait_for("the hashes", std::time::Duration::from_secs(30), || {
                t.path("ready").exists()
            });
            let file = fs::File::options();
            let file = file.clone().write(true).open(t.path("dst/sub/medium"));
            std::os::unix::fs::FileExt::write_all_at(&file.unwrap(), b"other", 10).unwrap();
            release_confinement_barrier(&t.path("continue"));
        });
        run(
            &[],
            &[
                ("SYQ_TEST_HASHED_AHEAD_READY_FILE", &ready),
                ("SYQ_TEST_HASHED_AHEAD_CONTINUE_FILE", &resume),
            ],
        )
    });
    assert!(interfere.0 > 0);
}
