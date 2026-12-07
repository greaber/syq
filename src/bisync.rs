//! `syq bisync`: keep two local directories in sync in both directions.
//!
//! Each run compares both trees with the baseline the previous run saved,
//! so it can tell a file created on one side from one deleted on the other.
//! Changes made on one side are carried to the other; a path changed
//! differently on both sides is a conflict, settled by `--conflict` or left
//! for the user. The baseline records only what each run actually
//! synchronized, so a path that failed or stayed in conflict is compared
//! with its old baseline again next time.

mod plan;
mod state;
#[cfg(test)]
mod tests;
mod tree;

use anyhow::{bail, Context, Result};
use clap::{value_parser, Arg, ArgAction, Command};
use plan::{Action, ConflictKind, Kind, Obs, Policy, Row, Side};
use serde_json::json;
use state::{Base, Baseline, PathKey};
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use tree::{Scanned, Touched, Tree};

/// Some paths stayed in conflict or failed; the rest was synchronized.
const PARTIAL: i32 = 23;
/// `--max-delete` refused the run; nothing changed.
const REFUSED: i32 = 25;

pub(crate) fn command_for_help() -> Command {
    const BASELINE: &str = "Baseline";
    const CHANGES: &str = "Changes and conflicts";
    const OUTPUT: &str = "Preview and output";
    let flag = |id: &'static str, long: &'static str, help: &'static str| {
        Arg::new(id)
            .long(long)
            .action(ArgAction::SetTrue)
            .help(help)
    };
    crate::help::configure(
        Command::new("syq bisync")
            .about("Keep two local directories in sync in both directions")
            .long_about(
                "Keep two local directories in sync in both directions. Each run compares both \
                 with the baseline the last run saved, carries changes made on one side to the \
                 other, and reports paths changed differently on both sides as conflicts. The \
                 first run needs --resync.",
            )
            .override_usage("syq bisync [OPTIONS] <LEFT> <RIGHT>")
            .before_help("Examples:\n  syq bisync --resync ~/notes /mnt/usb/notes\n  syq bisync ~/notes /mnt/usb/notes")
            .arg(
                Arg::new("left")
                    .required(true)
                    .value_name("LEFT")
                    .value_parser(value_parser!(PathBuf))
                    .help("One directory"),
            )
            .arg(
                Arg::new("right")
                    .required(true)
                    .value_name("RIGHT")
                    .value_parser(value_parser!(PathBuf))
                    .help("The other directory"),
            )
            .arg(flag(
                "resync",
                "resync",
                "Merge both directories as if neither had deleted anything, then record a new \
                 baseline; required the first time",
            )
            .help_heading(BASELINE))
            .arg(
                Arg::new("conflict")
                    .long("conflict")
                    .value_name("POLICY")
                    .value_parser(value_parser!(Policy))
                    .default_value("error")
                    .help("How to settle a path changed differently on both sides")
                    .help_heading(CHANGES),
            )
            .arg(
                Arg::new("state")
                    .long("state")
                    .value_name("FILE")
                    .value_parser(value_parser!(PathBuf))
                    .help(
                        "Keep the baseline in FILE, outside both directories, instead of under \
                         ~/.local/state/syq/bisync/",
                    )
                    .help_heading(BASELINE),
            )
            .arg(flag(
                "no_delete",
                "no-delete",
                "Do not carry deletions to the other side; they are carried by a later run \
                 without this option",
            )
            .help_heading(CHANGES))
            .arg(
                Arg::new("max_delete")
                    .long("max-delete")
                    .value_name("N|N%")
                    .value_parser(parse_limit)
                    .default_value("50%")
                    .help(
                        "Refuse to run if it would delete more than N entries, or N% of the \
                         baseline's entries, from either side",
                    )
                    .help_heading(CHANGES),
            )
            .arg(flag(
                "force",
                "force",
                "Run even when --max-delete would refuse",
            )
            .help_heading(CHANGES))
            .arg(flag(
                "hash",
                "hash",
                "Hash every file to find changes, instead of trusting an unchanged size, \
                 modification and change time, and inode",
            )
            .help_heading(CHANGES))
            .arg(
                flag(
                    "dry_run",
                    "dry-run",
                    "Show what would change, without changing either directory or the baseline",
                )
                .short('n')
                .help_heading(OUTPUT),
            )
            .arg(flag(
                "json",
                "json",
                "Write NDJSON records of each change, conflict and the outcome to stdout",
            )
            .help_heading(OUTPUT))
            .arg(
                flag("verbose", "verbose", "List each change")
                    .short('v')
                    .help_heading(OUTPUT),
            )
            .arg(
                flag("quiet", "quiet", "Print only conflicts, failures and errors")
                    .short('q')
                    .conflicts_with("verbose")
                    .help_heading(OUTPUT),
            ),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    Count(u64),
    Percent(u64),
}

fn parse_limit(value: &str) -> Result<Limit, String> {
    let invalid = || format!("{value:?} is not a count N or a percentage N%");
    match value.strip_suffix('%') {
        Some(percent) => {
            let percent: u64 = percent.parse().map_err(|_| invalid())?;
            if percent > 100 {
                return Err("a percentage cannot exceed 100%".into());
            }
            Ok(Limit::Percent(percent))
        }
        None => value.parse().map(Limit::Count).map_err(|_| invalid()),
    }
}

struct Options {
    left: PathBuf,
    right: PathBuf,
    state: Option<PathBuf>,
    resync: bool,
    policy: Policy,
    no_delete: bool,
    max_delete: Limit,
    force: bool,
    hash: bool,
    dry_run: bool,
    json: bool,
    verbose: bool,
    quiet: bool,
}

pub(crate) fn run(args: &[OsString]) -> Result<i32> {
    let matches = match command_for_help().try_get_matches_from(
        std::iter::once(OsString::from("syq bisync")).chain(args.iter().cloned()),
    ) {
        Ok(matches) => matches,
        Err(error) => crate::output::exit_with(error),
    };
    crate::fsops::reserve_startup_descriptors();
    let path = |id| matches.get_one::<PathBuf>(id).cloned();
    let options = Options {
        left: path("left").expect("required"),
        right: path("right").expect("required"),
        state: path("state"),
        resync: matches.get_flag("resync"),
        policy: *matches.get_one::<Policy>("conflict").expect("default"),
        no_delete: matches.get_flag("no_delete"),
        max_delete: *matches.get_one::<Limit>("max_delete").expect("default"),
        force: matches.get_flag("force"),
        hash: matches.get_flag("hash"),
        dry_run: matches.get_flag("dry_run"),
        json: matches.get_flag("json"),
        verbose: matches.get_flag("verbose"),
        quiet: matches.get_flag("quiet"),
    };
    sync(&options)
}

/// A path for messages: lossy UTF-8 with control characters escaped.
fn shown(path: &[u8]) -> String {
    let mut text = String::new();
    for ch in String::from_utf8_lossy(path).chars() {
        if ch.is_control() {
            text.extend(ch.escape_default());
        } else {
            text.push(ch);
        }
    }
    text
}

/// `path` with every symlink in its existing part resolved, so that it can
/// be compared with the resolved roots before it exists.
fn resolved_location(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(mut resolved) = std::fs::canonicalize(&existing) {
            resolved.extend(rest.iter().rev());
            return resolved;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                existing = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// One path through planning and execution.
struct Entry {
    path: Vec<u8>,
    base: Option<Base>,
    left: Option<Scanned>,
    right: Option<Scanned>,
    left_hash: Option<[u8; 32]>,
    right_hash: Option<[u8; 32]>,
    /// For `keep-both`: where the losing version is saved.
    saved_as: Option<Vec<u8>>,
    /// What a copy put in place, for the baseline.
    result: Option<Base>,
    /// What `keep-both` saved under `saved_as` on both sides.
    saved_result: Option<Base>,
    outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Planned,
    Done,
    /// Not synchronized: a special file, which is not a failure.
    Skipped(String),
    Failed(String),
}

impl Entry {
    fn scanned(&self, side: Side) -> Option<&Scanned> {
        match side {
            Side::Left => self.left.as_ref(),
            Side::Right => self.right.as_ref(),
        }
    }

    fn hash(&self, side: Side) -> Option<[u8; 32]> {
        match side {
            Side::Left => self.left_hash,
            Side::Right => self.right_hash,
        }
    }

    fn set_hash(&mut self, side: Side, hash: [u8; 32]) {
        match side {
            Side::Left => self.left_hash = Some(hash),
            Side::Right => self.right_hash = Some(hash),
        }
    }
}

struct Trees {
    left: Tree,
    right: Tree,
}

impl Trees {
    fn get(&self, side: Side) -> &Tree {
        match side {
            Side::Left => &self.left,
            Side::Right => &self.right,
        }
    }

    fn walk(
        &self,
        (state_path, state_directory): (&Path, (u64, u64)),
        listings: Option<(&mut tree::Listing, &mut tree::Listing)>,
    ) -> Result<()> {
        let (left, right) = listings.unzip();
        let mut left_dirs = HashSet::new();
        for (tree, listing, side) in [
            (&self.left, left, Side::Left),
            (&self.right, right, Side::Right),
        ] {
            tree.walk_tree(listing, |path, id| {
                if id == state_directory {
                    bail!(
                        "{} is the baseline directory or its ancestor {}; pass --state with a \
                         file outside both directories",
                        tree.shown(path),
                        state_path.display()
                    );
                }
                if (!path.is_empty() && id == tree.identity)
                    || (side == Side::Left && id == self.right.identity)
                    || (side == Side::Right && left_dirs.contains(&id))
                {
                    bail!(
                        "{} reaches a shared directory (through a bind mount, for example); \
                         LEFT and RIGHT must be separate directories, neither inside the other",
                        tree.shown(path)
                    );
                }
                if side == Side::Left {
                    left_dirs.insert(id);
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// Compare one side with the baseline, hashing a file only when its stamp
/// does not settle the question.
fn observe(tree: &Tree, entry: &mut Entry, side: Side, hash_all: bool) -> Result<Obs, String> {
    let Some(scanned) = entry.scanned(side) else {
        return Ok(Obs::Absent);
    };
    let kind = scanned
        .kind()
        .expect("special files are skipped before this");
    let Some(base) = &entry.base else {
        return Ok(Obs::Changed(kind));
    };
    Ok(match (base, scanned) {
        (Base::Dir, Scanned::Dir { .. }) => Obs::Unchanged,
        (Base::Symlink { target: was }, Scanned::Symlink { target, .. }) => {
            if was == target {
                Obs::Unchanged
            } else {
                Obs::Changed(Kind::Symlink)
            }
        }
        (
            Base::File {
                hash: was,
                left,
                right,
            },
            Scanned::File { stamp, .. },
        ) => {
            let recorded = match side {
                Side::Left => left,
                Side::Right => right,
            };
            if stamp.size != recorded.stamp.size {
                Obs::Changed(Kind::File)
            } else if !hash_all && !recorded.racy && *stamp == recorded.stamp {
                Obs::Unchanged
            } else {
                let was = *was;
                let stamp = *stamp;
                let hash = tree.hash(&entry.path, &stamp)?;
                entry.set_hash(side, hash);
                if hash == was {
                    Obs::Unchanged
                } else {
                    Obs::Changed(Kind::File)
                }
            }
        }
        _ => Obs::Changed(kind),
    })
}

/// Whether both sides hold the same contents.
fn same_contents(trees: &Trees, entry: &mut Entry) -> Result<bool, String> {
    match (&entry.left, &entry.right) {
        (Some(Scanned::Dir { .. }), Some(Scanned::Dir { .. })) => Ok(true),
        (Some(Scanned::Symlink { target: a, .. }), Some(Scanned::Symlink { target: b, .. })) => {
            Ok(a == b)
        }
        (Some(Scanned::File { stamp: a, .. }), Some(Scanned::File { stamp: b, .. })) => {
            if a.size != b.size {
                return Ok(false);
            }
            let stamps = [(Side::Left, *a), (Side::Right, *b)];
            for (side, stamp) in stamps {
                if entry.hash(side).is_none() {
                    let hash = trees.get(side).hash(&entry.path, &stamp)?;
                    entry.set_hash(side, hash);
                }
            }
            Ok(entry.left_hash == entry.right_hash)
        }
        _ => Ok(false),
    }
}

/// The name a `keep-both` conflict saves the losing version under:
/// `NAME.syq-conflict-TIME-SIDE`, with `-2`, `-3`... if that is taken.
fn conflict_name(path: &[u8], time: &str, loser: Side, taken: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
    let (parent, leaf) = match path.iter().rposition(|byte| *byte == b'/') {
        Some(at) => (&path[..=at], &path[at + 1..]),
        None => (&path[..0], path),
    };
    for attempt in 1u32.. {
        let mut suffix = format!(".syq-conflict-{time}-{}", loser.name());
        if attempt > 1 {
            suffix.push_str(&format!("-{attempt}"));
        }
        let room = crate::sys::COMMON_NAME_MAX.saturating_sub(suffix.len());
        let mut name = parent.to_vec();
        name.extend_from_slice(tree::truncated(leaf, room));
        name.extend_from_slice(suffix.as_bytes());
        if !taken(&name) {
            return name;
        }
    }
    unreachable!("some attempt is free")
}

/// `YYYYMMDDTHHMMSSZ` for a time in nanoseconds since the epoch.
fn utc_time(ns: i64) -> String {
    let seconds = ns.div_euclid(1_000_000_000);
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

fn sync(options: &Options) -> Result<i32> {
    let left = Tree::open(&options.left).context("LEFT")?;
    let right = Tree::open(&options.right).context("RIGHT")?;
    if left.path.starts_with(&right.path)
        || right.path.starts_with(&left.path)
        || left.identity == right.identity
    {
        bail!(
            "LEFT {} and RIGHT {} must be separate directories, neither inside the other",
            left.path.display(),
            right.path.display()
        );
    }
    let trees = Trees { left, right };
    let (state_path, default_state) = match &options.state {
        Some(path) => (
            std::path::absolute(path).with_context(|| format!("--state {}", path.display()))?,
            false,
        ),
        None => (
            state::default_path(&trees.left.path, &trees.right.path)?,
            true,
        ),
    };
    let location = resolved_location(&state_path);
    for tree in [&trees.left, &trees.right] {
        if location.starts_with(&tree.path) {
            bail!(
                "the baseline {} would be inside {}, where it would be synchronized too; pass \
                 --state with a file outside both directories",
                state_path.display(),
                tree.path.display()
            );
        }
    }
    // State setup can create directories, chmod the default directory and
    // create or chmod a lock. Check aliases while all paths are still untouched.
    let state_directory = existing_state_directory(&state_path)?;
    trees.walk(state_directory, None)?;
    if default_state && !options.dry_run {
        state::create_default_directory(&state_path)?;
    }
    let _lock = state::lock(&state_path, !options.dry_run)?;
    let left_bytes = trees.left.path.as_os_str().as_bytes().to_vec();
    let right_bytes = trees.right.path.as_os_str().as_bytes().to_vec();
    // A resync records a new baseline whatever the old one holds, so that
    // it can replace one that is damaged or from a newer syq.
    let loaded = if options.resync {
        state::check_replaceable(&state_path)?;
        None
    } else {
        state::load(&state_path)?
    };
    let baseline = match loaded {
        _ if options.resync => Baseline::new(),
        None => bail!(
            "there is no baseline for these directories at {}. The first run must merge them \
             and record one: syq bisync --resync {} {}",
            state_path.display(),
            trees.left.path.display(),
            trees.right.path.display()
        ),
        Some(loaded) if loaded.left != left_bytes || loaded.right != right_bytes => bail!(
            "the baseline {} belongs to LEFT {} and RIGHT {}; to start a new baseline for these \
             directories, run with --resync",
            state_path.display(),
            shown(&loaded.left),
            shown(&loaded.right)
        ),
        Some(loaded) => loaded.entries,
    };
    // Only the listings taken under the pair lock may drive the plan.
    let mut left_listing = tree::Listing::new();
    let mut right_listing = tree::Listing::new();
    trees.walk(
        existing_state_directory(&state_path)?,
        Some((&mut left_listing, &mut right_listing)),
    )?;
    let started = tree::now_ns();

    let paths: BTreeSet<&PathKey> = baseline
        .keys()
        .chain(left_listing.keys())
        .chain(right_listing.keys())
        .collect();
    let mut entries = Vec::with_capacity(paths.len());
    let mut rows = Vec::with_capacity(paths.len());
    let mut names: HashSet<Vec<u8>> = HashSet::new();
    let time = utc_time(started);
    for key in paths {
        let mut entry = Entry {
            path: key.0.clone(),
            base: baseline.get(key).cloned(),
            left: left_listing.get(key).cloned(),
            right: right_listing.get(key).cloned(),
            left_hash: None,
            right_hash: None,
            saved_as: None,
            result: None,
            saved_result: None,
            outcome: Outcome::Planned,
        };
        let special = |scanned: &Option<Scanned>| matches!(scanned, Some(Scanned::Other));
        let mut row = Row {
            path: entry.path.clone(),
            left: entry
                .left
                .as_ref()
                .map(|s| s.kind().unwrap_or(Kind::Special)),
            right: entry
                .right
                .as_ref()
                .map(|s| s.kind().unwrap_or(Kind::Special)),
            action: Action::Skip,
            conflict: None,
        };
        if special(&entry.left) || special(&entry.right) {
            entry.outcome = Outcome::Skipped(
                "a FIFO, socket or device file, which bisync does not synchronize".into(),
            );
        } else {
            match plan_one(&trees, &mut entry, options) {
                Ok((action, conflict)) => {
                    row.action = action;
                    row.conflict = conflict;
                }
                Err(error) => entry.outcome = Outcome::Failed(error),
            }
        }
        if let Action::KeepBoth { loser } = row.action {
            let taken = |name: &[u8]| {
                let key = PathKey(name.to_vec());
                left_listing.contains_key(&key)
                    || right_listing.contains_key(&key)
                    || baseline.contains_key(&key)
                    || names.contains(name)
            };
            let name = conflict_name(&entry.path, &time, loser, &taken);
            names.insert(name.clone());
            entry.saved_as = Some(name);
        }
        entries.push(entry);
        rows.push(row);
    }
    plan::reconcile(&mut rows);

    let total = baseline.len() as u64;
    let deletions = |side| {
        rows.iter()
            .filter(|row| row.action == Action::Delete { on: side })
            .count() as u64
    };
    let refused = [Side::Left, Side::Right].into_iter().find_map(|side| {
        let count = deletions(side);
        let over = match options.max_delete {
            Limit::Count(limit) => count > limit,
            Limit::Percent(percent) => count * 100 > percent * total,
        };
        (over && !options.force).then_some((side, count))
    });

    if !options.dry_run && refused.is_none() {
        execute(&trees, &mut entries, &rows)?;
    }

    let mut next = baseline;
    if !options.dry_run && refused.is_none() {
        for (entry, row) in entries.iter().zip(&rows) {
            update_baseline(&mut next, entry, row);
        }
        state::save(&state_path, &trees.left.path, &trees.right.path, &next).context(
            "the directories were synchronized, but the baseline could not be saved; the next \
             run will find these changes on both sides and compare them",
        )?;
    }

    let report = Report::new(&entries, &rows);
    report.print(
        options,
        &trees,
        &entries,
        &rows,
        &state_path,
        refused,
        total,
    )?;
    Ok(if refused.is_some() {
        REFUSED
    } else if report.unresolved > 0 || report.failed > 0 {
        PARTIAL
    } else {
        0
    })
}

/// The nearest existing directory beneath which state setup would write.
fn existing_state_directory(state_path: &Path) -> Result<(&Path, (u64, u64))> {
    use std::os::unix::fs::MetadataExt;
    for directory in state_path.ancestors().skip(1) {
        match std::fs::metadata(directory) {
            Ok(meta) => return Ok((directory, (meta.dev(), meta.ino()))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspect {}", directory.display()))
            }
        }
    }
    bail!(
        "cannot find a parent directory for {}",
        state_path.display()
    )
}

/// Classify one path, decide its action, and settle a conflict.
fn plan_one(
    trees: &Trees,
    entry: &mut Entry,
    options: &Options,
) -> Result<(Action, Option<ConflictKind>), String> {
    let left = observe(&trees.left, entry, Side::Left, options.hash)?;
    let right = observe(&trees.right, entry, Side::Right, options.hash)?;
    let same =
        matches!((left, right), (Obs::Changed(_), Obs::Changed(_))) && same_contents(trees, entry)?;
    let base_kind = entry.base.as_ref().map(|base| match base {
        Base::File { .. } => Kind::File,
        Base::Dir => Kind::Dir,
        Base::Symlink { .. } => Kind::Symlink,
    });
    let (action, conflict) = plan::decide(base_kind, left, right, same, options.no_delete);
    let Some(conflict) = conflict else {
        return Ok((action, None));
    };
    let newer = match (
        entry.left.as_ref().and_then(Scanned::modified),
        entry.right.as_ref().and_then(Scanned::modified),
    ) {
        (Some(left), Some(right)) => Some(left.cmp(&right)),
        _ => None,
    };
    Ok((
        plan::resolve(conflict, options.policy, newer),
        Some(conflict),
    ))
}

/// What a copy put in place.
enum Placed {
    File(tree::Copied),
    Symlink(Vec<u8>),
    Dir,
}

/// Copy the entry `from` saw at `from.1` on side `from.0` to `to.1` on side
/// `to.0`, which may be the same side, replacing `existing` there.
fn copy_entry(
    trees: &Trees,
    from: (Side, &[u8]),
    to: (Side, &[u8]),
    scanned: &Scanned,
    existing: Option<&Scanned>,
    touched: &mut Touched,
) -> Result<Placed, String> {
    let (source, destination) = (trees.get(from.0), trees.get(to.0));
    match scanned {
        Scanned::File { .. } => tree::copy_file(
            source,
            from.1,
            destination,
            to.1,
            scanned,
            existing,
            touched,
        )
        .map(Placed::File),
        Scanned::Symlink { target, .. } => {
            tree::copy_symlink(
                source,
                from.1,
                destination,
                to.1,
                scanned,
                existing,
                touched,
            )?;
            Ok(Placed::Symlink(target.clone()))
        }
        Scanned::Dir { mode } => {
            destination.make_directory(to.1, *mode, existing, touched)?;
            Ok(Placed::Dir)
        }
        Scanned::Other => Err("a special file".into()),
    }
}

/// The baseline entry for an entry copied to `to` from the other side.
fn copied_base(to: Side, placed: Placed) -> Base {
    match placed {
        Placed::File(copied) => {
            let (left, right) = match to {
                Side::Right => (copied.source, copied.destination),
                Side::Left => (copied.destination, copied.source),
            };
            Base::File {
                hash: copied.hash,
                left,
                right,
            }
        }
        Placed::Symlink(target) => Base::Symlink { target },
        Placed::Dir => Base::Dir,
    }
}

/// The baseline entry for a `keep-both` copy of the losing version, made
/// on `loser`'s side as `kept` and on the other side as `copied`.
fn saved_base(loser: Side, kept: Placed, copied: Placed) -> Option<Base> {
    match (kept, copied) {
        (Placed::File(kept), Placed::File(copied)) if kept.hash == copied.hash => {
            let (left, right) = match loser {
                Side::Left => (kept.destination, copied.destination),
                Side::Right => (copied.destination, kept.destination),
            };
            Some(Base::File {
                hash: kept.hash,
                left,
                right,
            })
        }
        (Placed::Symlink(target), Placed::Symlink(_)) => Some(Base::Symlink { target }),
        _ => None,
    }
}

/// Carry out the plan: removals deepest first, then copies parents first.
/// Each entry's outcome says whether its change happened.
fn execute(trees: &Trees, entries: &mut [Entry], rows: &[Row]) -> Result<()> {
    let mut touched = Touched::default();
    for (entry, row) in entries.iter_mut().zip(rows).rev() {
        if let Action::Delete { on } = row.action {
            let scanned = entry.scanned(on).cloned().expect("deleted entries exist");
            entry.outcome = match trees.get(on).remove(&entry.path, &scanned, &mut touched) {
                Ok(()) => Outcome::Done,
                Err(error) => Outcome::Failed(error),
            };
        }
    }
    for (entry, row) in entries.iter_mut().zip(rows) {
        match row.action {
            Action::Copy { to } => {
                let from = entry
                    .scanned(to.other())
                    .cloned()
                    .expect("copied entries exist");
                let existing = entry.scanned(to).cloned();
                entry.outcome = match copy_entry(
                    trees,
                    (to.other(), &entry.path),
                    (to, &entry.path),
                    &from,
                    existing.as_ref(),
                    &mut touched,
                ) {
                    Ok(placed) => {
                        entry.result = Some(copied_base(to, placed));
                        Outcome::Done
                    }
                    Err(error) => Outcome::Failed(error),
                };
            }
            Action::KeepBoth { loser } => {
                keep_both(trees, entry, loser, &mut touched);
            }
            Action::Converge => {
                // The two sides agree, perhaps because a run copied one to
                // the other and stopped before it flushed the copy's
                // directory. Flush both names before the baseline records
                // them, or a power loss could make one look deleted.
                for side in [Side::Left, Side::Right] {
                    if let Err(error) = trees.get(side).flush_parent(&entry.path, &mut touched) {
                        entry.outcome = Outcome::Failed(error);
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    touched.sync().context(
        "sync the directories' changes to disk; the baseline was not updated, so the next run \
         will compare with the previous one",
    )?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Stop a `keep-both` after this step, as an interruption would.
    pub(crate) static INTERRUPT_KEEP_BOTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

fn keep_both_step(step: u8) {
    #[cfg(test)]
    if INTERRUPT_KEEP_BOTH.with(std::cell::Cell::get) == step {
        panic!("interrupted after keep-both step {step}");
    }
    let _ = step;
}

/// Save the losing version under its conflict name on both sides, then put
/// the winning version in its place. The losing version keeps its own name
/// until the winning one replaces it, so wherever a run stops, each side
/// still has every name it had: the next run cannot mistake a half-done
/// keep-both for a deletion. Each step that fails leaves both versions in
/// place for the next run.
fn keep_both(trees: &Trees, entry: &mut Entry, loser: Side, touched: &mut Touched) {
    let winner = loser.other();
    let path = entry.path.clone();
    let saved = entry.saved_as.clone().expect("keep-both names its copy");
    let losing = entry.scanned(loser).cloned().expect("both sides exist");
    let winning = entry.scanned(winner).cloned().expect("both sides exist");
    // Flush the actual directory where the losing copy was published before
    // replacing its original name, even if a later directory flush fails.
    let mut saved_directory = Touched::default();
    let kept = match copy_entry(
        trees,
        (loser, &path),
        (loser, &saved),
        &losing,
        None,
        &mut saved_directory,
    )
    .and_then(|kept| {
        saved_directory.sync().map_err(|error| error.to_string())?;
        Ok(kept)
    }) {
        Ok(kept) => kept,
        Err(error) => {
            entry.outcome = Outcome::Failed(format!(
                "saving the {} version as {}: {error}",
                loser.name(),
                shown(&saved)
            ));
            return;
        }
    };
    keep_both_step(1);
    let copied = match copy_entry(
        trees,
        (loser, &path),
        (winner, &saved),
        &losing,
        None,
        touched,
    ) {
        Ok(copied) => copied,
        Err(error) => {
            entry.outcome = Outcome::Failed(format!(
                "copying {} to the {} side: {error}",
                shown(&saved),
                winner.name()
            ));
            return;
        }
    };
    let Some(saved_entry) = saved_base(loser, kept, copied) else {
        entry.outcome = Outcome::Failed("the two saved conflict copies differ".into());
        return;
    };
    entry.saved_result = Some(saved_entry);
    keep_both_step(2);
    let placed = copy_entry(
        trees,
        (winner, &path),
        (loser, &path),
        &winning,
        Some(&losing),
        touched,
    );
    entry.outcome = match placed {
        Ok(placed) => {
            entry.result = Some(copied_base(loser, placed));
            Outcome::Done
        }
        Err(error) => Outcome::Failed(format!(
            "{error} (the {} version is saved as {})",
            loser.name(),
            shown(&saved)
        )),
    };
}

/// What both sides hold after they changed the same way.
fn converged(entry: &Entry) -> Option<Base> {
    Some(match (&entry.left, &entry.right) {
        (Some(Scanned::Dir { .. }), Some(Scanned::Dir { .. })) => Base::Dir,
        (Some(Scanned::Symlink { target, .. }), Some(Scanned::Symlink { .. })) => Base::Symlink {
            target: target.clone(),
        },
        (Some(left @ Scanned::File { .. }), Some(right @ Scanned::File { .. })) => Base::File {
            hash: entry.left_hash?,
            left: left.seen()?,
            right: right.seen()?,
        },
        _ => return None,
    })
}

/// Record in the baseline what this path now is on both sides. Only a
/// change that happened is recorded; any other path keeps its old entry,
/// so the next run compares it with the same baseline again.
fn update_baseline(next: &mut Baseline, entry: &Entry, row: &Row) {
    let key = || PathKey(entry.path.clone());
    match row.action {
        Action::Keep => {
            // Unchanged, perhaps after hashing: refresh the stamps.
            if let (Some(Base::File { hash, .. }), Some(left), Some(right)) = (
                &entry.base,
                entry.left.as_ref().and_then(Scanned::seen),
                entry.right.as_ref().and_then(Scanned::seen),
            ) {
                next.insert(
                    key(),
                    Base::File {
                        hash: *hash,
                        left,
                        right,
                    },
                );
            }
        }
        Action::Converge if !matches!(entry.outcome, Outcome::Failed(_)) => {
            if let Some(base) = converged(entry) {
                next.insert(key(), base);
            }
        }
        Action::Drop => {
            next.remove(&key());
        }
        Action::Delete { .. } if entry.outcome == Outcome::Done => {
            next.remove(&key());
        }
        Action::Copy { .. } | Action::KeepBoth { .. } => {
            if let Some(base) = &entry.result {
                next.insert(key(), base.clone());
            }
            if let (Some(saved), Some(base)) = (&entry.saved_as, &entry.saved_result) {
                next.insert(PathKey(saved.clone()), base.clone());
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct Report {
    copied_to_left: u64,
    copied_to_right: u64,
    deleted_from_left: u64,
    deleted_from_right: u64,
    conflicts: u64,
    unresolved: u64,
    failed: u64,
}

impl Report {
    fn new(entries: &[Entry], rows: &[Row]) -> Report {
        let mut report = Report::default();
        for (entry, row) in entries.iter().zip(rows) {
            if matches!(entry.outcome, Outcome::Failed(_)) {
                report.failed += 1;
                continue;
            }
            if row.conflict.is_some() && row.action != Action::Covered {
                report.conflicts += 1;
            }
            match row.action {
                Action::Copy { to: Side::Left } => report.copied_to_left += 1,
                Action::Copy { to: Side::Right } => report.copied_to_right += 1,
                Action::Delete { on: Side::Left } => report.deleted_from_left += 1,
                Action::Delete { on: Side::Right } => report.deleted_from_right += 1,
                Action::Unresolved => report.unresolved += 1,
                _ => {}
            }
        }
        report
    }

    #[allow(clippy::too_many_arguments)]
    fn print(
        &self,
        options: &Options,
        trees: &Trees,
        entries: &[Entry],
        rows: &[Row],
        state_path: &Path,
        refused: Option<(Side, u64)>,
        total: u64,
    ) -> Result<()> {
        if options.json {
            return self.print_json(options, entries, rows, state_path, refused, total);
        }
        for (entry, row) in entries.iter().zip(rows) {
            let path = shown(&entry.path);
            if let (Some(conflict), true) = (row.conflict, row.action != Action::Covered) {
                crate::output::emit_diagnostic(format_args!(
                    "syq bisync: conflict: {path}: {}; {}",
                    conflict_reason(conflict, row),
                    resolution_text(row, entry)
                ));
            }
            match &entry.outcome {
                Outcome::Failed(error) => {
                    crate::output::emit_diagnostic(format_args!(
                        "syq bisync: {path}: {error}; not synchronized"
                    ));
                    continue;
                }
                Outcome::Skipped(reason) if !options.quiet => {
                    crate::output::emit_diagnostic(format_args!(
                        "syq bisync: warning: {path}: {reason}; left as it is"
                    ));
                }
                _ => {}
            }
            if !(options.verbose || options.dry_run) {
                continue;
            }
            let line = match row.action {
                Action::Copy { to } => format!("copy {}->{}  {path}", to.other().name(), to.name()),
                Action::Delete { on } => format!("delete {}  {path}", on.name()),
                Action::KeepBoth { loser } => format!(
                    "keep both  {path}  ({} version saved as {})",
                    loser.name(),
                    shown(entry.saved_as.as_deref().unwrap_or_default())
                ),
                Action::SkipDelete { on } => {
                    format!("not deleting {} (--no-delete)  {path}", on.name())
                }
                _ => continue,
            };
            crate::output::emit_command_human_stdout(format_args!("{line}"));
        }
        if let Some((side, count)) = refused {
            let tree = match side {
                Side::Left => &trees.left,
                Side::Right => &trees.right,
            };
            crate::output::emit_diagnostic(format_args!(
                "syq bisync: refusing to run: it would delete {count} of the baseline's {total} \
                 entries from the {} directory {}, more than --max-delete {} allows. If that side \
                 is missing its files (for example, a disk that is not mounted), fix that first; \
                 if the deletions are intended, run again with --force.",
                side.name(),
                tree.path.display(),
                match options.max_delete {
                    Limit::Count(count) => count.to_string(),
                    Limit::Percent(percent) => format!("{percent}%"),
                }
            ));
            return Ok(());
        }
        if !options.quiet {
            crate::output::emit_diagnostic(format_args!("syq bisync: {}", self.summary(options)));
        }
        Ok(())
    }

    fn summary(&self, options: &Options) -> String {
        let (copy, delete) = if options.dry_run {
            ("would copy", "would delete")
        } else {
            ("copied", "deleted")
        };
        let mut parts = Vec::new();
        for (verb, count, direction) in [
            (copy, self.copied_to_right, "to the right"),
            (copy, self.copied_to_left, "to the left"),
            (delete, self.deleted_from_right, "from the right"),
            (delete, self.deleted_from_left, "from the left"),
        ] {
            if count > 0 {
                parts.push(format!("{verb} {count} {direction}"));
            }
        }
        if self.conflicts > 0 {
            parts.push(format!(
                "{} conflict{}, {} left unresolved",
                self.conflicts,
                if self.conflicts == 1 { "" } else { "s" },
                self.unresolved
            ));
        }
        if self.failed > 0 {
            parts.push(format!(
                "{} not synchronized because of errors",
                self.failed
            ));
        }
        let dry = if options.dry_run { "dry run: " } else { "" };
        if parts.is_empty() {
            format!("{dry}already in sync")
        } else {
            format!("{dry}{}", parts.join("; "))
        }
    }

    fn print_json(
        &self,
        options: &Options,
        entries: &[Entry],
        rows: &[Row],
        state_path: &Path,
        refused: Option<(Side, u64)>,
        total: u64,
    ) -> Result<()> {
        use std::io::Write;
        let mut output = crate::output::command_stdout();
        let mut emit = |record: serde_json::Value| -> Result<()> {
            serde_json::to_writer(&mut output, &record)?;
            output.write_all(b"\n")?;
            Ok(())
        };
        let status = |entry: &Entry| match &entry.outcome {
            Outcome::Planned if options.dry_run || refused.is_some() => {
                json!({"status": "planned"})
            }
            Outcome::Failed(error) => json!({"status": "failed", "error": error}),
            _ => json!({"status": "done"}),
        };
        let merge = |mut record: serde_json::Value, extra: serde_json::Value| {
            if let (Some(record), Some(extra)) = (record.as_object_mut(), extra.as_object()) {
                record.extend(extra.clone());
            }
            record
        };
        for (entry, row) in entries.iter().zip(rows) {
            let path = crate::results::tagged(&entry.path);
            let kind = |side: Side| row.kind(side).map(Kind::name);
            if let (Some(conflict), true) = (row.conflict, row.action != Action::Covered) {
                let mut record = json!({
                    "type": "conflict",
                    "path": path,
                    "reason": conflict.name(),
                    "left": kind(Side::Left),
                    "right": kind(Side::Right),
                    "resolution": resolution_name(row),
                });
                if let ConflictKind::ChangedDeleted { deleted } = conflict {
                    record["deleted"] = json!(deleted.name());
                }
                emit(record)?;
            }
            let record = match (row.action, &entry.outcome) {
                (_, Outcome::Skipped(reason)) => {
                    json!({"type": "skip", "path": path, "reason": "special", "message": reason})
                }
                (Action::Skip | Action::Converge, Outcome::Failed(error)) => {
                    json!({"type": "error", "path": path, "message": error})
                }
                (Action::Copy { to }, _) => merge(
                    json!({
                        "type": "copy",
                        "path": path,
                        "from": to.other().name(),
                        "to": to.name(),
                        "kind": kind(to.other()),
                    }),
                    status(entry),
                ),
                (Action::Delete { on }, _) => merge(
                    json!({"type": "delete", "path": path, "side": on.name(), "kind": kind(on)}),
                    status(entry),
                ),
                (Action::KeepBoth { loser }, _) => merge(
                    json!({
                        "type": "keep-both",
                        "path": path,
                        "loser": loser.name(),
                        "saved_as": crate::results::tagged(
                            entry.saved_as.as_deref().unwrap_or_default()
                        ),
                    }),
                    status(entry),
                ),
                (Action::SkipDelete { on }, _) => {
                    json!({"type": "skip", "path": path, "reason": "no-delete", "side": on.name()})
                }
                _ => continue,
            };
            emit(record)?;
        }
        let status = if refused.is_some() {
            "refused"
        } else if self.unresolved > 0 || self.failed > 0 {
            "partial"
        } else {
            "success"
        };
        let mut summary = json!({
            "type": "summary",
            "status": status,
            "dry_run": options.dry_run,
            "copied_to_left": self.copied_to_left,
            "copied_to_right": self.copied_to_right,
            "deleted_from_left": self.deleted_from_left,
            "deleted_from_right": self.deleted_from_right,
            "conflicts": self.conflicts,
            "unresolved": self.unresolved,
            "failed": self.failed,
            "baseline": crate::results::tagged(state_path.as_os_str().as_bytes()),
        });
        if let Some((side, deletions)) = refused {
            summary["refused"] = json!({
                "side": side.name(),
                "deletions": deletions,
                "baseline_entries": total,
            });
        }
        emit(summary)
    }
}

fn conflict_reason(conflict: ConflictKind, row: &Row) -> String {
    match conflict {
        ConflictKind::BothChanged => "changed differently on both sides".into(),
        ConflictKind::BothCreated => "created on both sides with different contents".into(),
        ConflictKind::ChangedDeleted { deleted } => format!(
            "deleted on the {} side and changed on the {} side",
            deleted.name(),
            deleted.other().name()
        ),
        ConflictKind::Directory => match (row.left, row.right) {
            (Some(left), Some(right)) if left != right => format!(
                "a {} on the left and a {} on the right",
                left.name(),
                right.name()
            ),
            _ => "a directory replaced on one side while its contents changed on the other".into(),
        },
    }
}

fn resolution_name(row: &Row) -> &'static str {
    match row.action {
        Action::Copy { to } => to.other().name(),
        Action::KeepBoth { .. } => "keep-both",
        _ => "unresolved",
    }
}

fn resolution_text(row: &Row, entry: &Entry) -> String {
    match row.action {
        Action::Copy { to } => format!("kept the {} version", to.other().name()),
        Action::KeepBoth { loser } => format!(
            "kept the {} version; the {} version is saved as {}",
            loser.other().name(),
            loser.name(),
            shown(entry.saved_as.as_deref().unwrap_or_default())
        ),
        _ if row.conflict == Some(ConflictKind::Directory) => {
            "left as it is on both sides; resolve it yourself".into()
        }
        _ => "left as it is on both sides".into(),
    }
}
