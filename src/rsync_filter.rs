//! Rsync filter rules for `syq rsync`: `--exclude`, `--include`,
//! `--exclude-from`, `--include-from`, and `-f`/`--filter` (with `merge`).
//!
//! Rsync applies its rules in order and the first matching rule decides.
//! Syq's scanners, deletion pass and every remote helper already apply
//! gitignore-style patterns, where the last matching pattern decides. Each
//! accepted rsync rule is translated into gitignore lines that match exactly
//! the paths the rule matches, and the rule list is reversed, so that the
//! last matching gitignore line is the first matching rsync rule. Nothing new
//! crosses the helper protocol or a signed grant.
//!
//! Only the patterns whose translation is exact are accepted; everything else
//! is refused with an explanation rather than approximated.
//!
//! Rsync matches patterns against paths relative to the transfer root. For a
//! source given with a trailing slash that is the source directory, as for
//! syq's own patterns. For a source given without one, rsync's paths start
//! with the source's own name (`src/a/b`), and rsync applies the rules to that
//! top-level entry too. Syq's patterns are relative to the inside of each
//! selected directory, so a rule that can match the source's own name (an
//! anchored `/src/build`, or `src/build`) is rewritten for that source, and
//! the top-level entry is checked separately (`Rules::excludes_top_level`).

use anyhow::{bail, Context, Result};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

/// One filter option, in command-line order.
#[derive(Clone, Debug)]
pub(crate) enum Input {
    Exclude(String),
    Include(String),
    ExcludeFrom(OsString),
    IncludeFrom(OsString),
    Filter(String),
}

/// How deep `merge` files may nest, so a file that merges itself fails.
const MAX_MERGE_DEPTH: usize = 16;

/// The most rule-file bytes read in all, counting a file each time it is
/// merged, and the most rules, so that files merging each other many times
/// stop with an error instead of exhausting memory.
const MAX_RULE_BYTES: usize = 16 << 20;
const MAX_RULES: usize = 100_000;

/// The parsed rules, in rsync's order (first match wins).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rules {
    rules: Vec<Rule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    include: bool,
    anchored: bool,
    dir_only: bool,
    comps: Vec<Comp>,
}

/// A path component of a pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Comp {
    /// `**` as a whole component: one or more components, or, at the start
    /// of an unanchored pattern, zero or more.
    Any,
    Glob(Vec<Tok>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Lit(u8),
    Star,
    Question,
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClassItem {
    Byte(u8),
    Range(u8, u8),
}

/// Where the rules come from, for error messages.
struct Origin<'a> {
    option: &'a str,
    file: Option<&'a OsStr>,
}

impl Origin<'_> {
    fn describe(&self) -> String {
        match self.file {
            Some(file) => format!("{} {}", self.option, std::path::Path::new(file).display()),
            None => self.option.to_string(),
        }
    }
}

/// The kind of rule an `--exclude`-family value or file line makes when it
/// has no `+ ` or `- ` prefix.
#[derive(Clone, Copy)]
enum Default {
    Exclude,
    Include,
    /// `-f`/`--filter` and `merge` files: the full rule syntax.
    None,
}

/// Reads rule files (`-` is standard input) with the given symlink policy.
pub(crate) struct Reader<'a> {
    symlink_policy: crate::proto::OperatorSymlinkPolicy,
    /// Read `-` from here instead of standard input (tests).
    stdin: Option<&'a mut dyn std::io::Read>,
    stdin_read: bool,
    /// Rule-file bytes read so far, at most `limit`.
    bytes_read: usize,
    limit: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(symlink_policy: crate::proto::OperatorSymlinkPolicy) -> Self {
        Self {
            symlink_policy,
            stdin: None,
            stdin_read: false,
            bytes_read: 0,
            limit: MAX_RULE_BYTES,
        }
    }

    fn read(&mut self, path: &OsStr, option: &str) -> Result<Vec<u8>> {
        use std::io::Read;
        let mut bytes = Vec::new();
        // One byte past the limit shows that it was exceeded.
        let allowed = (self.limit - self.bytes_read) as u64 + 1;
        let shown = std::path::Path::new(path).display();
        if path.as_bytes() == b"-" {
            if std::mem::replace(&mut self.stdin_read, true) {
                bail!("{option} -: standard input was already read by an earlier filter option");
            }
            match self.stdin.as_mut() {
                Some(stdin) => stdin.take(allowed).read_to_end(&mut bytes),
                None => std::io::stdin()
                    .lock()
                    .take(allowed)
                    .read_to_end(&mut bytes),
            }
            .with_context(|| format!("{option} -: read standard input"))?;
        } else {
            let file = crate::fsops::open_operator_file_read(path.as_bytes(), self.symlink_policy)
                .map_err(|error| anyhow::anyhow!("{option} {shown}: {error}"))?;
            file.take(allowed)
                .read_to_end(&mut bytes)
                .map_err(|error| anyhow::anyhow!("{option} {shown}: {error}"))?;
        }
        self.bytes_read += bytes.len();
        if self.bytes_read > self.limit {
            bail!(
                "{option} {shown}: the filter rule files add up to more than {} MiB (do merge files include each other many times?)",
                self.limit >> 20
            );
        }
        Ok(bytes)
    }
}

impl Rules {
    /// Parse the options in order, reading rule files as they come.
    pub(crate) fn parse(inputs: &[Input], reader: &mut Reader<'_>) -> Result<Rules> {
        let mut rules = Rules::default();
        for input in inputs {
            match input {
                Input::Exclude(value) => rules.add_value(
                    value.as_bytes(),
                    Default::Exclude,
                    &Origin {
                        option: "--exclude",
                        file: None,
                    },
                    reader,
                    0,
                )?,
                Input::Include(value) => rules.add_value(
                    value.as_bytes(),
                    Default::Include,
                    &Origin {
                        option: "--include",
                        file: None,
                    },
                    reader,
                    0,
                )?,
                Input::Filter(value) => rules.add_value(
                    value.as_bytes(),
                    Default::None,
                    &Origin {
                        option: "--filter",
                        file: None,
                    },
                    reader,
                    0,
                )?,
                Input::ExcludeFrom(path) => {
                    rules.add_file(path, "--exclude-from", Default::Exclude, reader, 0)?
                }
                Input::IncludeFrom(path) => {
                    rules.add_file(path, "--include-from", Default::Include, reader, 0)?
                }
            }
        }
        Ok(rules)
    }

    fn add_file(
        &mut self,
        path: &OsStr,
        option: &str,
        default: Default,
        reader: &mut Reader<'_>,
        depth: usize,
    ) -> Result<()> {
        let bytes = reader.read(path, option)?;
        let origin = Origin {
            option,
            file: Some(path),
        };
        // As rsync: a line ends at a newline or carriage return, and empty
        // lines and lines starting with `#` or `;` are comments. Nothing
        // else is trimmed.
        for line in bytes.split(|byte| matches!(byte, b'\n' | b'\r')) {
            if line.is_empty() || matches!(line[0], b'#' | b';') {
                continue;
            }
            self.add_value(line, default, &origin, reader, depth)?;
        }
        Ok(())
    }

    fn add_value(
        &mut self,
        value: &[u8],
        default: Default,
        origin: &Origin<'_>,
        reader: &mut Reader<'_>,
        depth: usize,
    ) -> Result<()> {
        let shown = String::from_utf8_lossy(value);
        let parsed = match default {
            Default::None => parse_rule(value),
            Default::Exclude | Default::Include => {
                Ok(parse_old_style(value, matches!(default, Default::Include)))
            }
        }
        .with_context(|| format!("{}: filter rule {shown:?}", origin.describe()))?;
        match parsed {
            Parsed::Clear => self.rules.clear(),
            Parsed::Merge(file) => {
                if depth >= MAX_MERGE_DEPTH {
                    bail!(
                        "{}: merge files nest more than {MAX_MERGE_DEPTH} deep (does a merge file include itself?)",
                        origin.describe()
                    );
                }
                let file = OsStr::from_bytes(file).to_os_string();
                self.add_file(&file, "merge", Default::None, reader, depth + 1)?;
            }
            Parsed::Pattern { include, pattern } => {
                let pattern = std::str::from_utf8(pattern).map_err(|_| {
                    anyhow::anyhow!(
                        "{}: filter pattern {shown:?} is not valid UTF-8",
                        origin.describe()
                    )
                })?;
                let parsed = parse_pattern(pattern.as_bytes()).with_context(|| {
                    format!("{}: filter pattern {pattern:?}", origin.describe())
                })?;
                for (anchored, dir_only, comps) in parsed {
                    if self.rules.len() >= MAX_RULES {
                        bail!(
                            "{}: more than {MAX_RULES} filter rules (do merge files include each other many times?)",
                            origin.describe()
                        );
                    }
                    self.rules.push(Rule {
                        include,
                        anchored,
                        dir_only,
                        comps,
                    });
                }
            }
        }
        Ok(())
    }

    /// The gitignore lines equivalent to these rules for a source whose
    /// rsync paths start with `name` (one not copied with a trailing slash),
    /// or whose paths are relative to its own inside (`None`). They match
    /// paths below the selected directory, as syq's `--syq-ignore` does.
    pub(crate) fn gitignore_lines(&self, name: Option<&[u8]>) -> Vec<String> {
        let mut lines = Vec::new();
        for rule in self.rules.iter().rev() {
            let prefix = if rule.include { "!" } else { "" };
            let suffix = if rule.dir_only { "/" } else { "" };
            for line in rule.translate(name) {
                lines.push(format!("{prefix}{line}{suffix}"));
            }
        }
        lines
    }

    /// Whether the rules exclude the top-level entry `name` that a source
    /// given without a trailing slash selects.
    pub(crate) fn excludes_top_level(&self, name: &[u8], is_dir: bool) -> bool {
        self.first_match(&[name], is_dir)
            .is_some_and(|include| !include)
    }

    /// Whether the first rule matching `path` (relative to the transfer
    /// root) is an include (`Some(true)`), an exclude, or none matches.
    fn first_match(&self, path: &[&[u8]], is_dir: bool) -> Option<bool> {
        self.rules
            .iter()
            .find(|rule| rule.matches(path, is_dir))
            .map(|rule| rule.include)
    }
}

impl Rule {
    /// Rsync's matching, by whole path components.
    fn matches(&self, path: &[&[u8]], is_dir: bool) -> bool {
        if path.is_empty() || (self.dir_only && !is_dir) {
            return false;
        }
        if self.anchored {
            return comps_match(&self.comps, path, false);
        }
        // An unanchored pattern matches the end of the path: it may start at
        // any component.
        (0..path.len()).any(|start| comps_match(&self.comps, &path[start..], true))
    }

    /// Gitignore globs (without the `!` or the trailing `/`) matching, below
    /// a selected directory, exactly the paths this rule matches. See the
    /// module comment for `name`.
    fn translate(&self, name: Option<&[u8]>) -> Vec<String> {
        let comps = &self.comps;
        let mut lines = Vec::new();
        if !self.anchored {
            lines.push(match comps.as_slice() {
                [Comp::Any] => "**".to_string(),
                [Comp::Any, ..] => emit(comps, true),
                [_] => emit(comps, false),
                _ => format!("**/{}", emit(comps, false)),
            });
        }
        match (self.anchored, name) {
            (true, None) => lines.push(match comps.as_slice() {
                [Comp::Any] => "**".to_string(),
                _ => format!("/{}", emit(comps, false)),
            }),
            // Rsync paths start with the source's name: it is the first
            // component the pattern must match.
            (true, Some(name)) => match comps.as_slice() {
                [Comp::Any] => lines.push("**".to_string()),
                // `**` takes the name and any components after it.
                [Comp::Any, rest @ ..] => lines.push(format!("**/{}", emit(rest, false))),
                [Comp::Glob(first), rest @ ..] if !rest.is_empty() && glob_matches(first, name) => {
                    lines.push(anchored(rest))
                }
                _ => {}
            },
            (false, None) => {}
            // Also where the matched end of the path starts at the name.
            (false, Some(name)) => match comps.as_slice() {
                [Comp::Glob(first), rest @ ..] if !rest.is_empty() && glob_matches(first, name) => {
                    lines.push(anchored(rest))
                }
                // A leading `**` that takes nothing.
                [Comp::Any, Comp::Glob(second), rest @ ..]
                    if !rest.is_empty() && glob_matches(second, name) =>
                {
                    lines.push(anchored(rest))
                }
                _ => {}
            },
        }
        lines
    }
}

/// An anchored gitignore glob for `comps`.
fn anchored(comps: &[Comp]) -> String {
    match comps {
        [Comp::Any] => "**".to_string(),
        _ => format!("/{}", emit(comps, false)),
    }
}

/// Gitignore text for components. `**` takes one or more components, written
/// `*/**` except at the end, where gitignore's `/**` already takes one or
/// more; with `leading_any_zero`, a leading `**` takes zero or more.
fn emit(comps: &[Comp], leading_any_zero: bool) -> String {
    let last = comps.len() - 1;
    let mut parts = Vec::with_capacity(comps.len());
    for (index, comp) in comps.iter().enumerate() {
        parts.push(match comp {
            Comp::Any if index == 0 && leading_any_zero => "**".to_string(),
            Comp::Any if index == last => "**".to_string(),
            Comp::Any => "*/**".to_string(),
            Comp::Glob(tokens) => emit_glob(tokens),
        });
    }
    parts.join("/")
}

fn emit_glob(tokens: &[Tok]) -> String {
    let mut out = Vec::new();
    for token in tokens {
        match token {
            Tok::Lit(byte) => {
                // Every ASCII character other than a letter, digit or `_` is
                // escaped, so that none is read as glob syntax (`{a,b}`), a
                // comment, a negation, or trailing space. Bytes of other
                // characters are copied whole.
                if byte.is_ascii() && !(byte.is_ascii_alphanumeric() || *byte == b'_') {
                    out.push(b'\\');
                }
                out.push(*byte);
            }
            Tok::Star => out.push(b'*'),
            Tok::Question => out.push(b'?'),
            Tok::Class { negated, items } => emit_class(&mut out, *negated, items),
        }
    }
    String::from_utf8(out).expect("patterns are UTF-8 and only ASCII escapes are added")
}

/// A character class as the gitignore matcher reads one: `]` is literal only
/// first, `-` only first or last, `!` or `^` first negates the class, `[:`
/// starts a POSIX class, and nothing inside is escaped. The class is written
/// from the set of bytes it matches, ordered so that none of these applies by
/// accident: `]` or `-` first if the class has them, otherwise a character
/// that does not negate it, then the rest in ascending runs.
fn emit_class(out: &mut Vec<u8>, negated: bool, items: &[ClassItem]) {
    let mut set = [false; 128];
    for item in items {
        let (low, high) = match *item {
            ClassItem::Byte(byte) => (byte, byte),
            ClassItem::Range(low, high) => (low, high),
        };
        for byte in low..=high {
            set[usize::from(byte)] = true;
        }
    }
    // Neither rsync nor the gitignore matcher matches `/` with a class, and
    // a `/` written into the line (from a range such as `.-0`) would anchor
    // the pattern to the transfer root.
    set[usize::from(b'/')] = false;
    let close = std::mem::take(&mut set[usize::from(b']')]);
    let dash = std::mem::take(&mut set[usize::from(b'-')]);
    out.push(b'[');
    if negated {
        out.push(b'!');
    }
    if close {
        out.push(b']');
    } else if dash {
        out.push(b'-');
    } else if !negated {
        // A class that is not negated starts with a character other than
        // `!` or `^` (`parse_class`), so there is one to put first. The
        // smallest such character is never `[` followed by `:`, since `:`
        // is smaller.
        let first = (0..128u8)
            .find(|byte| set[usize::from(*byte)] && !matches!(byte, b'!' | b'^'))
            .expect("a class that is not negated has a character that does not negate it");
        set[usize::from(first)] = false;
        out.push(first);
    }
    let mut byte = 0;
    while byte < set.len() {
        if !set[byte] {
            byte += 1;
            continue;
        }
        let start = byte;
        while byte + 1 < set.len() && set[byte + 1] {
            byte += 1;
        }
        let (low, high) = (start as u8, byte as u8);
        match byte - start {
            0 => out.push(low),
            1 => out.extend_from_slice(&[low, high]),
            _ => out.extend_from_slice(&[low, b'-', high]),
        }
        byte += 1;
    }
    if close && dash {
        out.push(b'-');
    }
    out.push(b']');
}

/// Rsync's matching of pattern components against path components. `**`
/// takes one or more components, or zero or more at the start of an
/// unanchored pattern (rsync prefixes the path with `/` for those).
fn comps_match(comps: &[Comp], path: &[&[u8]], leading_any_zero: bool) -> bool {
    match comps.split_first() {
        None => path.is_empty(),
        Some((Comp::Any, rest)) => {
            let least = usize::from(!leading_any_zero);
            (least..=path.len()).any(|taken| comps_match(rest, &path[taken..], false))
        }
        Some((Comp::Glob(tokens), rest)) => match path.split_first() {
            Some((first, others)) => {
                glob_matches(tokens, first) && comps_match(rest, others, false)
            }
            None => false,
        },
    }
}

fn glob_matches(tokens: &[Tok], name: &[u8]) -> bool {
    match tokens.split_first() {
        None => name.is_empty(),
        Some((Tok::Star, rest)) => (0..=name.len()).any(|taken| glob_matches(rest, &name[taken..])),
        Some((token, rest)) => match name.split_first() {
            Some((byte, others)) => {
                let matched = match token {
                    Tok::Lit(literal) => byte == literal,
                    Tok::Question => true,
                    Tok::Class { negated, items } => {
                        items.iter().any(|item| match item {
                            ClassItem::Byte(value) => byte == value,
                            ClassItem::Range(low, high) => (low..=high).contains(&byte),
                        }) != *negated
                    }
                    Tok::Star => unreachable!(),
                };
                matched && glob_matches(rest, others)
            }
            None => false,
        },
    }
}

enum Parsed<'a> {
    Clear,
    Merge(&'a [u8]),
    Pattern { include: bool, pattern: &'a [u8] },
}

/// An `--exclude`/`--include` value or a line of an `-from` file: an
/// optional `- ` or `+ ` prefix, or `!` alone to clear the rules so far.
fn parse_old_style(value: &[u8], include: bool) -> Parsed<'_> {
    if value == b"!" {
        Parsed::Clear
    } else if let Some(pattern) = value.strip_prefix(b"- ") {
        Parsed::Pattern {
            include: false,
            pattern,
        }
    } else if let Some(pattern) = value.strip_prefix(b"+ ") {
        Parsed::Pattern {
            include: true,
            pattern,
        }
    } else {
        Parsed::Pattern {
            include,
            pattern: value,
        }
    }
}

/// A full filter rule: `+`/`include`, `-`/`exclude`, `.`/`merge`, or
/// `!`/`clear`, then one space or underscore and the pattern or file name.
fn parse_rule(value: &[u8]) -> Result<Parsed<'_>> {
    const LONG: [(&[u8], u8); 9] = [
        (b"include", b'+'),
        (b"exclude", b'-'),
        (b"merge", b'.'),
        (b"clear", b'!'),
        (b"dir-merge", b':'),
        (b"hide", b'H'),
        (b"show", b'S'),
        (b"protect", b'P'),
        (b"risk", b'R'),
    ];
    let (kind, rest) = LONG
        .iter()
        .find_map(|(name, kind)| {
            value
                .strip_prefix(*name)
                .filter(|rest| matches!(rest.first(), None | Some(b' ' | b'_' | b',')))
                .map(|rest| (*kind, rest))
        })
        .or_else(|| value.split_first().map(|(kind, rest)| (*kind, rest)))
        .context("empty filter rule")?;
    let unsupported = |what: &str| -> Result<Parsed<'_>> {
        bail!("{what} rules are not supported; syq supports include (+), exclude (-), merge (.) and clear (!) rules")
    };
    match kind {
        b'+' | b'-' | b'.' | b'!' => {}
        b':' => return unsupported("dir-merge (:)"),
        b'H' => return unsupported("hide (H)"),
        b'S' => return unsupported("show (S)"),
        b'P' => return unsupported("protect (P)"),
        b'R' => return unsupported("risk (R)"),
        _ => bail!("unknown filter rule; syq supports include (+), exclude (-), merge (.) and clear (!) rules"),
    }
    let rest = match rest.split_first() {
        None => rest,
        Some((b' ' | b'_', pattern)) => pattern,
        Some(_) => bail!("filter rule modifiers are not supported"),
    };
    if kind == b'!' {
        if !rest.is_empty() {
            bail!("a clear rule takes no pattern");
        }
        return Ok(Parsed::Clear);
    }
    if rest.is_empty() {
        bail!("the rule has no pattern");
    }
    Ok(match kind {
        b'.' => Parsed::Merge(rest),
        include => Parsed::Pattern {
            include: include == b'+',
            pattern: rest,
        },
    })
}

/// Parse a pattern into `(anchored, dir_only, components)`. A trailing
/// `/***` yields two: the directory itself and everything below it.
type ParsedPattern = (bool, bool, Vec<Comp>);

fn parse_pattern(pattern: &[u8]) -> Result<Vec<ParsedPattern>> {
    let mut rest = pattern;
    let dir_only = rest.len() > 1 && rest.ends_with(b"/");
    if dir_only {
        rest = &rest[..rest.len() - 1];
    }
    let anchored = rest.starts_with(b"/");
    if anchored {
        rest = &rest[1..];
    }
    if rest.is_empty() {
        bail!("the pattern names no path");
    }
    // As rsync: backslashes escape only in a pattern with wildcards.
    let wild = rest.iter().any(|byte| matches!(byte, b'*' | b'?' | b'['));
    let mut comps = Vec::new();
    let mut wild3 = false;
    let segments = split_components(rest, wild)?;
    let last = segments.len() - 1;
    for (index, segment) in segments.into_iter().enumerate() {
        let stars = segment
            .iter()
            .take_while(|token| **token == Tok::Star)
            .count();
        if stars >= 2 && stars == segment.len() {
            if stars == 3 && index == last && index > 0 {
                wild3 = true;
                continue;
            }
            if comps.last() == Some(&Comp::Any) {
                bail!("`**/**` is not supported; use a single `**`");
            }
            comps.push(Comp::Any);
            continue;
        }
        if segment
            .windows(2)
            .any(|pair| pair == [Tok::Star, Tok::Star])
        {
            bail!("`**` is supported only as a whole path component, as in `a/**/b`");
        }
        if segment.is_empty() {
            bail!("the pattern has an empty path component (`//`)");
        }
        if segment == [Tok::Lit(b'.')] || segment == [Tok::Lit(b'.'), Tok::Lit(b'.')] {
            bail!("`.` and `..` components never match a path");
        }
        comps.push(Comp::Glob(segment));
    }
    if wild3 {
        if dir_only {
            bail!("`/***/` is not supported");
        }
        let mut below = comps.clone();
        if below.last() == Some(&Comp::Any) {
            bail!("`**/***` is not supported");
        }
        below.push(Comp::Any);
        return Ok(vec![(anchored, true, comps), (anchored, false, below)]);
    }
    Ok(vec![(anchored, dir_only, comps)])
}

fn split_components(pattern: &[u8], wild: bool) -> Result<Vec<Vec<Tok>>> {
    let mut comps = vec![Vec::new()];
    let mut index = 0;
    while index < pattern.len() {
        let byte = pattern[index];
        index += 1;
        let current = comps.last_mut().expect("at least one component");
        if byte == b'/' {
            comps.push(Vec::new());
            continue;
        }
        if !wild {
            current.push(Tok::Lit(byte));
            continue;
        }
        match byte {
            b'\\' => {
                let Some(&escaped) = pattern.get(index) else {
                    bail!("the pattern ends with a backslash");
                };
                if escaped == b'/' {
                    bail!("an escaped `/` is not supported");
                }
                index += 1;
                current.push(Tok::Lit(escaped));
            }
            b'*' => current.push(Tok::Star),
            b'?' => current.push(Tok::Question),
            b'[' => {
                let (class, used) = parse_class(&pattern[index..])?;
                index += used;
                current.push(class);
            }
            other => current.push(Tok::Lit(other)),
        }
    }
    Ok(comps)
}

/// A character class after its `[`, and how many bytes it used. Only ASCII
/// characters and ranges are supported.
fn parse_class(rest: &[u8]) -> Result<(Tok, usize)> {
    let mut index = 0;
    let negated = matches!(rest.first(), Some(b'!' | b'^'));
    if negated {
        index += 1;
    }
    let mut items = Vec::new();
    let mut first = true;
    loop {
        let Some(&byte) = rest.get(index) else {
            bail!("unclosed character class `[`");
        };
        index += 1;
        if byte == b']' && !first {
            break;
        }
        first = false;
        match byte {
            b'\\' => bail!("a backslash inside a character class is not supported"),
            b'/' => bail!("a `/` inside a character class is not supported"),
            b'[' => bail!(
                "`[` inside a character class, as in `[[:alpha:]]`, is not supported; list the characters or ranges instead"
            ),
            _ if !byte.is_ascii() => {
                bail!("character classes support only ASCII characters")
            }
            _ => {}
        }
        // A range: `-` between two characters, not before the closing `]`.
        if rest.get(index) == Some(&b'-') && rest.get(index + 1).is_some_and(|next| *next != b']') {
            let high = rest[index + 1];
            if !high.is_ascii() || matches!(high, b'\\' | b'/' | b'[') {
                bail!("unsupported character class range");
            }
            if high < byte {
                bail!(
                    "character class range `{}-{}` is reversed",
                    byte as char,
                    high as char
                );
            }
            items.push(ClassItem::Range(byte, high));
            index += 2;
        } else {
            items.push(ClassItem::Byte(byte));
        }
    }
    Ok((Tok::Class { negated, items }, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(inputs: &[Input]) -> Rules {
        let mut reader = Reader::new(crate::proto::OperatorSymlinkPolicy::Refuse);
        Rules::parse(inputs, &mut reader).unwrap()
    }

    fn error(inputs: &[Input]) -> String {
        let mut reader = Reader::new(crate::proto::OperatorSymlinkPolicy::Refuse);
        format!("{:#}", Rules::parse(inputs, &mut reader).unwrap_err())
    }

    fn exclude(pattern: &str) -> Input {
        Input::Exclude(pattern.into())
    }

    fn include(pattern: &str) -> Input {
        Input::Include(pattern.into())
    }

    fn filter(rule: &str) -> Input {
        Input::Filter(rule.into())
    }

    /// Every path of a small tree, with whether it is a directory.
    fn corpus() -> Vec<(Vec<u8>, bool)> {
        let names: [&[u8]; 9] = [
            b"a",
            b"b",
            b"src",
            b"build",
            b"x.o",
            b"foo",
            b"bar",
            b"a b",
            b"\xff.tmp",
        ];
        let mut paths = Vec::new();
        for first in names {
            paths.push((first.to_vec(), true));
            paths.push((first.to_vec(), false));
            for second in names {
                let two = [first, b"/", second].concat();
                paths.push((two.clone(), true));
                paths.push((two.clone(), false));
                for third in [b"a".as_slice(), b"foo", b"build", b"x.o"] {
                    let three = [two.as_slice(), b"/", third].concat();
                    paths.push((three.clone(), true));
                    paths.push((three.clone(), false));
                    for fourth in [b"bar".as_slice(), b"a"] {
                        paths.push(([three.as_slice(), b"/", fourth].concat(), false));
                    }
                }
            }
        }
        paths
    }

    /// Rsync's decision for `path` below the transfer root, with pruning:
    /// an excluded directory hides everything below it. The first `skip`
    /// components (a named source's own name) are checked separately.
    fn rsync_excludes(rules: &Rules, path: &[&[u8]], is_dir: bool, skip: usize) -> bool {
        (skip + 1..=path.len()).any(|len| {
            let directory = len < path.len() || is_dir;
            rules.first_match(&path[..len], directory) == Some(false)
        })
    }

    fn components(path: &[u8]) -> Vec<&[u8]> {
        path.split(|byte| *byte == b'/').collect()
    }

    /// The translation agrees with rsync's matching on every corpus path,
    /// both for a contents copy and for a source named `src` or `foo`.
    fn assert_equivalent(inputs: &[Input]) {
        let rules = rules(inputs);
        let corpus = corpus();
        for name in [None, Some(b"src".as_slice()), Some(b"foo")] {
            let lines = rules.gitignore_lines(name);
            let matcher = crate::scan::build_ignore(&lines).unwrap();
            for (path, is_dir) in &corpus {
                let mut parts: Vec<&[u8]> = name.into_iter().collect();
                parts.extend(components(path));
                let syq = matcher
                    .as_ref()
                    .is_some_and(|matcher| crate::scan::path_is_ignored(matcher, path, *is_dir));
                assert_eq!(
                    syq,
                    rsync_excludes(&rules, &parts, *is_dir, usize::from(name.is_some())),
                    "{inputs:?} source {:?}: {:?} dir={is_dir}: {lines:?}",
                    name.map(String::from_utf8_lossy),
                    String::from_utf8_lossy(path),
                );
            }
        }
    }

    #[test]
    fn translations_match_rsync_on_a_corpus() {
        for case in [
            vec![exclude("foo")],
            vec![exclude("*.o")],
            vec![exclude("/foo")],
            vec![exclude("foo/")],
            vec![exclude("/foo/")],
            vec![exclude("foo/bar")],
            vec![exclude("/foo/bar")],
            vec![exclude("src/build")],
            vec![exclude("/src/build")],
            vec![exclude("/src")],
            vec![exclude("s?c/a")],
            vec![exclude("[sf]*/a")],
            vec![exclude("**/foo")],
            vec![exclude("**/foo/a")],
            vec![exclude("**/src/a")],
            vec![exclude("/**/foo")],
            vec![exclude("/**")],
            vec![exclude("**")],
            vec![exclude("**/")],
            vec![exclude("foo/**")],
            vec![exclude("/foo/**")],
            vec![exclude("/src/**")],
            vec![exclude("foo/**/bar")],
            vec![exclude("a/**/a")],
            vec![exclude("foo/***")],
            vec![exclude("/src/***")],
            vec![exclude("a b")],
            vec![exclude("*.tmp")],
            vec![exclude("*")],
            vec![include("*/"), include("*.o"), exclude("*")],
            vec![
                include("/a/"),
                include("/a/foo/"),
                include("/a/foo/**"),
                exclude("*"),
            ],
            vec![include("foo/"), exclude("foo")],
            vec![exclude("foo"), include("foo")],
            vec![include("src/build"), exclude("build")],
            vec![exclude("a"), exclude("!"), exclude("b")],
            vec![filter("+ */"), filter("- *.o"), filter("exclude bar")],
            vec![filter("-_foo"), filter("include_bar"), filter("- *")],
            vec![exclude("+ foo"), exclude("*")],
            vec![exclude("[!a]*")],
            vec![exclude("[^a-c]*")],
            vec![exclude("[]a]*")],
            vec![exclude("x[.]o")],
            vec![exclude("x\\.o*")],
        ] {
            assert_equivalent(&case);
        }
    }

    /// Classes with `-`, `]`, `!` and `^`, which the gitignore matcher reads
    /// by position, match exactly the names rsync's matching does.
    #[test]
    fn character_classes_keep_their_literal_characters() {
        let names: Vec<&[u8]> = vec![
            b"-x", b"!x", b"^x", b"]x", b"ax", b"bx", b"zx", b"_x", b"[x", b"\\x", b":x", b"x",
            b"-", b"!", b"^", b"]", b"a", b"`x", b"(x", b"%x",
        ];
        for pattern in [
            "[-!]*",
            "[-^]*",
            "[!-]*",
            "[^-]*",
            "[]-a]*",
            "[a!]*",
            "[!!]*",
            "[^^]*",
            "[-]*",
            "[]]*",
            "[]!]*",
            "[]-]*",
            "[!]-]*",
            "[--a]*",
            "[a-c--z]*",
            "[(--]*",
            "[%!]*",
            "[!-!]*",
            "[A-z]*",
            "[x!^-]*",
        ] {
            let rules = rules(&[exclude(pattern)]);
            let lines = rules.gitignore_lines(None);
            let matcher = crate::scan::build_ignore(&lines)
                .unwrap_or_else(|error| panic!("{pattern}: {lines:?}: {error:#}"))
                .unwrap();
            for name in &names {
                assert_eq!(
                    crate::scan::path_is_ignored(&matcher, name, false),
                    rules.first_match(&[name], false) == Some(false),
                    "{pattern} {lines:?}: {:?}",
                    String::from_utf8_lossy(name)
                );
            }
        }
    }

    /// A range that spans `/` matches below the top level too: the `/` is
    /// left out of the line, so it does not anchor the pattern.
    #[test]
    fn character_ranges_spanning_a_slash_do_not_anchor() {
        let rules = rules(&[exclude("[.-0]x")]);
        let lines = rules.gitignore_lines(None);
        assert!(lines.iter().all(|line| !line.contains('/')), "{lines:?}");
        let matcher = crate::scan::build_ignore(&lines).unwrap().unwrap();
        for (path, excluded) in [
            (b"0x".as_slice(), true),
            (b".x", true),
            (b"sub/0x", true),
            (b"sub/.x", true),
            (b"sub/ax", false),
            (b"0/x", false),
        ] {
            assert_eq!(
                crate::scan::path_is_ignored(&matcher, path, false),
                excluded,
                "{lines:?}: {:?}",
                String::from_utf8_lossy(path)
            );
            assert_eq!(
                rsync_excludes(&rules, &components(path), false, 0),
                excluded,
                "{:?}",
                String::from_utf8_lossy(path)
            );
        }
    }

    #[test]
    fn first_match_wins_and_lines_are_reversed() {
        let rules = rules(&[include("keep.o"), exclude("*.o")]);
        assert_eq!(rules.gitignore_lines(None), ["*\\.o", "!keep\\.o"]);
        assert_eq!(rules.first_match(&[b"keep.o"], false), Some(true));
        assert_eq!(rules.first_match(&[b"other.o"], false), Some(false));
        assert_eq!(rules.first_match(&[b"other"], false), None);
    }

    #[test]
    fn named_sources_rewrite_rules_that_name_them() {
        let rules = rules(&[exclude("/src/build"), exclude("src/tmp")]);
        assert_eq!(
            rules.gitignore_lines(Some(b"src")),
            ["**/src/tmp", "/tmp", "/build"]
        );
        assert_eq!(rules.gitignore_lines(Some(b"other")), ["**/src/tmp"]);
        assert_eq!(rules.gitignore_lines(None), ["**/src/tmp", "/src/build"]);
    }

    #[test]
    fn top_level_entries_follow_rsync() {
        let rules = rules(&[include("*/"), exclude("*")]);
        assert!(!rules.excludes_top_level(b"photos", true));
        assert!(rules.excludes_top_level(b"photo.jpg", false));
        let rules = self::rules(&[exclude("/src")]);
        assert!(rules.excludes_top_level(b"src", true));
        assert!(!rules.excludes_top_level(b"other", true));
        let rules = self::rules(&[exclude("src/a")]);
        assert!(!rules.excludes_top_level(b"src", true));
        let rules = self::rules(&[exclude("**/src")]);
        assert!(rules.excludes_top_level(b"src", false));
    }

    #[test]
    fn literal_patterns_escape_glob_syntax() {
        let rules = rules(&[
            exclude("{a,b}"),
            exclude("#x"),
            exclude("!y"),
            exclude("z "),
        ]);
        assert_eq!(
            rules.gitignore_lines(None),
            ["z\\ ", "\\!y", "\\#x", "\\{a\\,b\\}"]
        );
        // Without wildcards a backslash is literal; with them it escapes.
        let rules = self::rules(&[exclude("a\\b"), exclude("c\\*d*")]);
        assert_eq!(rules.gitignore_lines(None), ["c\\*d*", "a\\\\b"]);
    }

    #[test]
    fn unsupported_syntax_is_refused() {
        for (input, message) in [
            (
                filter("dir-merge .rsync-filter"),
                "dir-merge (:) rules are not supported",
            ),
            (
                filter(": .rsync-filter"),
                "dir-merge (:) rules are not supported",
            ),
            (filter("hide foo"), "hide (H) rules are not supported"),
            (filter("S foo"), "show (S) rules are not supported"),
            (filter("protect foo"), "protect (P) rules are not supported"),
            (filter("R foo"), "risk (R) rules are not supported"),
            (filter("-/ foo"), "modifiers are not supported"),
            (filter("-! foo"), "modifiers are not supported"),
            (filter("exclude,s foo"), "modifiers are not supported"),
            (filter("x foo"), "unknown filter rule"),
            (filter(" - foo"), "unknown filter rule"),
            (filter("-"), "no pattern"),
            (filter("! foo"), "takes no pattern"),
            (exclude("a**"), "whole path component"),
            (exclude("**/**/a"), "single `**`"),
            (exclude("a//b"), "empty path component"),
            (exclude("/"), "names no path"),
            (exclude("../a"), "never match"),
            (exclude("[[:alpha:]]*"), "inside a character class"),
            (exclude("[a\\]]*"), "backslash inside"),
            (exclude("[a/b]*"), "`/` inside"),
            (exclude("[é]*"), "only ASCII"),
            (exclude("[abc*"), "unclosed"),
            (exclude("a*\\"), "ends with a backslash"),
            (exclude("a*\\/b"), "escaped `/`"),
            (exclude("[z-a]*"), "reversed"),
            (exclude("a/***/"), "`/***/`"),
        ] {
            let error = error(std::slice::from_ref(&input));
            assert!(error.contains(message), "{input:?}: {error}");
        }
    }

    #[test]
    fn rule_files_skip_comments_and_merge_in_place() {
        let dir = crate::test_support::tempdir().unwrap();
        let merged = dir.path().join("merged");
        std::fs::write(&merged, b"+ keep.o\n").unwrap();
        let excludes = dir.path().join("excludes");
        std::fs::write(
            &excludes,
            b"# comment\n; comment\n\n*.o\r+ *.c\n!\n*.h\n- *.tmp\n",
        )
        .unwrap();
        let rules = rules(&[
            filter(&format!("merge {}", merged.display())),
            Input::ExcludeFrom(excludes.into_os_string()),
        ]);
        // `!` cleared the merged rule and the first two lines.
        assert_eq!(rules.gitignore_lines(None), ["*\\.tmp", "*\\.h"]);
    }

    #[test]
    fn include_from_defaults_to_include_and_reads_stdin() {
        let mut stdin: &[u8] = b"*.c\n- *.o\n";
        let mut reader = Reader::new(crate::proto::OperatorSymlinkPolicy::Refuse);
        reader.stdin = Some(&mut stdin);
        let rules = Rules::parse(&[Input::IncludeFrom("-".into())], &mut reader).unwrap();
        assert_eq!(rules.gitignore_lines(None), ["*\\.o", "!*\\.c"]);
        // Standard input can be read only once.
        let mut stdin: &[u8] = b"*.c\n";
        let mut reader = Reader::new(crate::proto::OperatorSymlinkPolicy::Refuse);
        reader.stdin = Some(&mut stdin);
        let error = Rules::parse(
            &[
                Input::IncludeFrom("-".into()),
                Input::Filter("merge -".into()),
            ],
            &mut reader,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("already read"), "{error:#}");
    }

    #[test]
    fn self_merging_files_stop_at_a_depth_limit() {
        let dir = crate::test_support::tempdir().unwrap();
        let looped = dir.path().join("loop");
        std::fs::write(&looped, format!("merge {}\n", looped.display())).unwrap();
        let error = error(&[filter(&format!("merge {}", looped.display()))]);
        assert!(error.contains("nest more than"), "{error}");
    }

    #[test]
    fn merge_fan_out_stops_at_a_size_limit() {
        let dir = crate::test_support::tempdir().unwrap();
        // Each file merges the next one twice: 2^12 copies of the last.
        let path = |level: usize| dir.path().join(format!("level{level}"));
        std::fs::write(path(12), "- a\n- b\n".repeat(16)).unwrap();
        for level in 0..12 {
            let next = path(level + 1).display().to_string();
            std::fs::write(path(level), format!("merge {next}\nmerge {next}\n")).unwrap();
        }
        let mut reader = Reader::new(crate::proto::OperatorSymlinkPolicy::Refuse);
        reader.limit = 64 << 10;
        let fanned = Rules::parse(
            &[filter(&format!("merge {}", path(0).display()))],
            &mut reader,
        )
        .unwrap_err();
        assert!(
            format!("{fanned:#}").contains("add up to more than"),
            "{fanned:#}"
        );
        // The rule count is bounded too.
        std::fs::write(path(13), "- a\n".repeat(MAX_RULES + 1)).unwrap();
        let error = error(&[Input::ExcludeFrom(path(13).into_os_string())]);
        assert!(error.contains("more than 100000 filter rules"), "{error}");
    }

    #[test]
    fn non_utf8_patterns_are_refused() {
        let dir = crate::test_support::tempdir().unwrap();
        let file = dir.path().join("excludes");
        std::fs::write(&file, b"\xff*\n").unwrap();
        let error = error(&[Input::ExcludeFrom(file.into_os_string())]);
        assert!(error.contains("not valid UTF-8"), "{error}");
    }

    #[test]
    fn missing_rule_files_name_their_option() {
        let error = error(&[Input::ExcludeFrom("/nonexistent/excludes".into())]);
        assert!(
            error.contains("--exclude-from /nonexistent/excludes"),
            "{error}"
        );
    }
}
