//! Compact storage for the path spellings of a queued file job.
//!
//! A job names its file six ways: the source path, its registered source
//! reference, the destination path, the destination-relative path, the
//! display name, and with `--mapping` the source path relative to the
//! source base. Held separately, these are six allocations per queued file
//! and about half of the memory a queued file takes. Here a job keeps its
//! destination-relative path, and every other spelling is derived from it
//! and a few roots shared by all jobs of a source. Each derivation is
//! checked when the job is stored: a spelling it would not reproduce byte
//! for byte is kept as given.

use crate::descriptor_broker::RegisteredRootId;
use crate::fsops::join;
use crate::proto::{PathBytes, RegisteredPath};
use std::sync::Arc;

/// The spellings of a job's paths, as `JobPaths::new` takes them.
pub struct JobPathSpellings {
    pub src: PathBytes,
    pub source: RegisteredPath,
    pub dst: PathBytes,
    pub rel: String,
    pub rel_bytes: PathBytes,
    pub src_rel: Option<PathBytes>,
}

/// The prefixes a source's jobs share.
#[derive(Debug, PartialEq, Eq)]
struct Roots {
    /// A job's destination is `join(dst, rel_bytes)`, unless stored as given.
    dst: Box<[u8]>,
    /// A job's source path is `join(src, source.relative)`, unless stored
    /// as given.
    src: Box<[u8]>,
    /// The registered root of a job's source reference.
    source: RegisteredRootId,
}

/// Recently stored roots, so the jobs of one source share them.
#[derive(Default)]
pub struct JobRoots {
    recent: Vec<Arc<Roots>>,
}

/// Distinct roots come from distinct sources (and the rare spelling that
/// does not derive): a few, searched newest first.
const RECENT_ROOTS: usize = 16;

impl JobRoots {
    fn intern(&mut self, dst: &[u8], src: &[u8], source: RegisteredRootId) -> Arc<Roots> {
        if let Some(position) = self
            .recent
            .iter()
            .rposition(|roots| *roots.dst == *dst && *roots.src == *src && roots.source == source)
        {
            let roots = self.recent.remove(position);
            self.recent.push(roots.clone());
            return roots;
        }
        let roots = Arc::new(Roots {
            dst: dst.into(),
            src: src.into(),
            source,
        });
        if self.recent.len() == RECENT_ROOTS {
            self.recent.remove(0);
        }
        self.recent.push(roots.clone());
        roots
    }
}

/// How `--mapping`'s source-relative path is spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SrcRel {
    None,
    /// The source reference's relative path.
    Source,
    /// The destination-relative path.
    Rel,
    /// Stored in `Extra::src_rel`.
    Stored,
}

/// Spellings that do not derive from the roots.
#[derive(Clone, Debug, Default)]
struct Extra {
    dst: Option<Box<[u8]>>,
    src: Option<Box<[u8]>>,
    rel: Option<Box<str>>,
    src_rel: Option<Box<[u8]>>,
}

/// A queued job's path spellings (see the module documentation).
#[derive(Clone, Debug)]
pub struct JobPaths {
    roots: Arc<Roots>,
    /// `rel_bytes`, then the source reference's relative path when it is
    /// not a suffix of `rel_bytes`.
    bytes: Box<[u8]>,
    rel_end: u32,
    source_start: u32,
    source_end: u32,
    src_rel: SrcRel,
    extra: Option<Box<Extra>>,
}

/// The length of `join(root, relative)`, without building it.
fn joined_len(root: &[u8], relative: &[u8]) -> usize {
    let separator = !root.is_empty() && !relative.is_empty() && !root.ends_with(b"/");
    root.len() + usize::from(separator) + relative.len()
}

/// Append `join(root, relative)` to `out`.
fn join_into(root: &[u8], relative: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(root);
    if !root.is_empty() && !relative.is_empty() && !root.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(relative);
}

/// Whether `join(root, relative)` is `full`, without building it.
fn joins_to(root: &[u8], relative: &[u8], full: &[u8]) -> bool {
    if relative.is_empty() {
        return root == full;
    }
    if root.is_empty() {
        return relative == full;
    }
    let separator = !root.ends_with(b"/");
    full.len() == root.len() + usize::from(separator) + relative.len()
        && full.starts_with(root)
        && (!separator || full[root.len()] == b'/')
        && full.ends_with(relative)
}

/// The root `R` for which `join(R, relative)` is `full`, if there is one.
fn root_of<'a>(full: &'a [u8], relative: &[u8]) -> Option<&'a [u8]> {
    let root = if relative.is_empty() {
        full
    } else {
        let prefix = full.strip_suffix(relative)?;
        match prefix.strip_suffix(b"/") {
            // `join` adds the separator after a root that lacks one.
            Some(root) if !root.is_empty() && !root.ends_with(b"/") => root,
            // A root ending in a separator is joined without another.
            Some(_) => prefix,
            None if prefix.is_empty() => prefix,
            None => return None,
        }
    };
    joins_to(root, relative, full).then_some(root)
}

impl JobPaths {
    pub fn new(roots: &mut JobRoots, spellings: JobPathSpellings) -> Self {
        let JobPathSpellings {
            src,
            source,
            dst,
            rel,
            rel_bytes,
            src_rel,
        } = spellings;
        let source_relative = source.relative();
        let mut bytes = rel_bytes;
        let rel_end = bytes.len();
        let (source_start, source_end) = if bytes.ends_with(source_relative) {
            (rel_end - source_relative.len(), rel_end)
        } else {
            bytes.extend_from_slice(source_relative);
            (rel_end, bytes.len())
        };
        let rel_bytes = &bytes[..rel_end];
        let mut extra = Extra::default();
        let dst_root = root_of(&dst, rel_bytes);
        if dst_root.is_none() {
            extra.dst = Some(dst.as_slice().into());
        }
        let src_root = root_of(&src, source_relative);
        if src_root.is_none() {
            extra.src = Some(src.as_slice().into());
        }
        if std::str::from_utf8(rel_bytes).ok() != Some(rel.as_str()) {
            extra.rel = Some(rel.into());
        }
        let src_rel = match src_rel {
            None => SrcRel::None,
            Some(path) if path == source_relative => SrcRel::Source,
            Some(path) if path == rel_bytes => SrcRel::Rel,
            Some(path) => {
                extra.src_rel = Some(path.into());
                SrcRel::Stored
            }
        };
        let roots = roots.intern(
            dst_root.unwrap_or_default(),
            src_root.unwrap_or_default(),
            source.root(),
        );
        let has_extra = extra.dst.is_some()
            || extra.src.is_some()
            || extra.rel.is_some()
            || extra.src_rel.is_some();
        let to_u32 = |n: usize| u32::try_from(n).expect("job path length fits in 32 bits");
        Self {
            roots,
            bytes: bytes.into_boxed_slice(),
            rel_end: to_u32(rel_end),
            source_start: to_u32(source_start),
            source_end: to_u32(source_end),
            src_rel,
            extra: has_extra.then(|| Box::new(extra)),
        }
    }

    fn extra(&self) -> Option<&Extra> {
        self.extra.as_deref()
    }

    /// The source reference's path below its registered root.
    pub fn source_relative(&self) -> &[u8] {
        &self.bytes[self.source_start as usize..self.source_end as usize]
    }

    /// The length of `src()`, without building it.
    pub fn src_len(&self) -> usize {
        match self.extra().and_then(|extra| extra.src.as_deref()) {
            Some(src) => src.len(),
            None => joined_len(&self.roots.src, self.source_relative()),
        }
    }

    /// Destination-root-relative path, used in machine-readable results.
    pub fn rel_bytes(&self) -> &[u8] {
        &self.bytes[..self.rel_end as usize]
    }

    /// The path as messages show it.
    pub fn rel(&self) -> &str {
        match self.extra().and_then(|extra| extra.rel.as_deref()) {
            Some(rel) => rel,
            None => std::str::from_utf8(self.rel_bytes()).expect("stored as UTF-8"),
        }
    }

    pub fn dst(&self) -> PathBytes {
        match self.extra().and_then(|extra| extra.dst.as_deref()) {
            Some(dst) => dst.to_vec(),
            None => join(&self.roots.dst, self.rel_bytes()),
        }
    }

    /// `dst()`, in place of what `out` held.
    pub fn dst_into(&self, out: &mut Vec<u8>) {
        out.clear();
        match self.extra().and_then(|extra| extra.dst.as_deref()) {
            Some(dst) => out.extend_from_slice(dst),
            None => join_into(&self.roots.dst, self.rel_bytes(), out),
        }
    }

    /// The length of `dst()`, without building it.
    pub fn dst_len(&self) -> usize {
        match self.extra().and_then(|extra| extra.dst.as_deref()) {
            Some(dst) => dst.len(),
            None => joined_len(&self.roots.dst, self.rel_bytes()),
        }
    }

    pub fn src(&self) -> PathBytes {
        match self.extra().and_then(|extra| extra.src.as_deref()) {
            Some(src) => src.to_vec(),
            None => join(&self.roots.src, self.source_relative()),
        }
    }

    pub fn source(&self) -> RegisteredPath {
        RegisteredPath::new_checked(self.roots.source, self.source_relative().to_vec())
    }

    /// Every spelling, as `new` was given them.
    #[cfg(test)]
    pub fn spellings(&self) -> JobPathSpellings {
        JobPathSpellings {
            src: self.src(),
            source: self.source(),
            dst: self.dst(),
            rel: self.rel().to_string(),
            rel_bytes: self.rel_bytes().to_vec(),
            src_rel: self.src_rel().map(<[u8]>::to_vec),
        }
    }

    pub fn src_rel(&self) -> Option<&[u8]> {
        match self.src_rel {
            SrcRel::None => None,
            SrcRel::Source => Some(self.source_relative()),
            SrcRel::Rel => Some(self.rel_bytes()),
            SrcRel::Stored => self.extra().and_then(|extra| extra.src_rel.as_deref()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(id: u64) -> RegisteredRootId {
        serde_json::from_str(&id.to_string()).unwrap()
    }

    fn spellings(
        src: &[u8],
        source: &[u8],
        dst: &[u8],
        rel: &str,
        rel_bytes: &[u8],
        src_rel: Option<&[u8]>,
    ) -> JobPathSpellings {
        JobPathSpellings {
            src: src.to_vec(),
            source: RegisteredPath::new(root(3), source.to_vec()).unwrap(),
            dst: dst.to_vec(),
            rel: rel.to_string(),
            rel_bytes: rel_bytes.to_vec(),
            src_rel: src_rel.map(<[u8]>::to_vec),
        }
    }

    fn assert_round_trip(roots: &mut JobRoots, given: JobPathSpellings) -> JobPaths {
        let expected = (
            given.src.clone(),
            given.source.clone(),
            given.dst.clone(),
            given.rel.clone(),
            given.rel_bytes.clone(),
            given.src_rel.clone(),
        );
        let paths = JobPaths::new(roots, given);
        assert_eq!(paths.src(), expected.0);
        assert_eq!(paths.source(), expected.1);
        assert_eq!(paths.dst(), expected.2);
        assert_eq!(paths.rel(), expected.3);
        assert_eq!(paths.rel_bytes(), expected.4);
        assert_eq!(paths.src_rel(), expected.5.as_deref());
        assert_eq!(paths.src_len(), expected.0.len());
        assert_eq!(paths.dst_len(), expected.2.len());
        let mut out = b"left over".to_vec();
        paths.dst_into(&mut out);
        assert_eq!(out, expected.2);
        paths
    }

    #[test]
    fn root_of_inverts_join() {
        let roots: [&[u8]; 8] = [
            b"", b"/", b"//", b"/dst", b"/dst/", b"dst//", b"a", b"/a/b/c",
        ];
        let relatives: [&[u8]; 6] = [b"", b"f", b"/f", b"d/f", b"\xff/\xfe", b"a/b/c"];
        for root in roots {
            for relative in relatives {
                let full = join(root, relative);
                let found = root_of(&full, relative).expect("derivable");
                assert_eq!(join(found, relative), full, "{root:?} {relative:?}");
                for other in roots.iter().chain(relatives.iter()) {
                    for candidate in [*other, &full[..full.len() / 2]] {
                        assert_eq!(
                            joined_len(candidate, relative),
                            join(candidate, relative).len()
                        );
                        let mut out = Vec::new();
                        join_into(candidate, relative, &mut out);
                        assert_eq!(out, join(candidate, relative));
                        assert_eq!(
                            joins_to(candidate, relative, &full),
                            join(candidate, relative) == full,
                            "{candidate:?} {relative:?} {full:?}"
                        );
                    }
                }
            }
        }
        // Not a separator boundary: the destination is kept as given.
        assert_eq!(root_of(b"/a/xb", b"b"), None);
        assert_eq!(root_of(b"/a/x", b"y"), None);
    }

    #[test]
    fn common_jobs_keep_only_their_relative_path() {
        let mut roots = JobRoots::default();
        let first = assert_round_trip(
            &mut roots,
            spellings(
                b"/src/tree/a/b/file",
                b"a/b/file",
                b"/dst/tree/a/b/file",
                "tree/a/b/file",
                b"tree/a/b/file",
                None,
            ),
        );
        let second = assert_round_trip(
            &mut roots,
            spellings(
                b"/src/tree/a/c/other",
                b"a/c/other",
                b"/dst/tree/a/c/other",
                "tree/a/c/other",
                b"tree/a/c/other",
                None,
            ),
        );
        assert!(first.extra.is_none() && second.extra.is_none());
        assert_eq!(&*first.bytes, b"tree/a/b/file");
        assert!(Arc::ptr_eq(&first.roots, &second.roots));
        assert_eq!(roots.recent.len(), 1);
    }

    #[test]
    fn non_utf8_and_deep_names_round_trip_exactly() {
        let mut roots = JobRoots::default();
        let deep: Vec<u8> = (0..200)
            .flat_map(|i| format!("d{i}/").into_bytes())
            .chain(b"\xff\xfe name\n".iter().copied())
            .collect();
        let src = join(b"/s", &deep);
        let dst = join(b"/d/", &deep);
        let rel = String::from_utf8_lossy(&deep).into_owned();
        let paths = assert_round_trip(
            &mut roots,
            spellings(&src, &deep, &dst, &rel, &deep, Some(&deep)),
        );
        // Only the lossy display name needs storing.
        let extra = paths.extra.as_deref().unwrap();
        assert!(extra.rel.is_some() && extra.dst.is_none() && extra.src.is_none());
        assert_eq!(paths.src_rel, SrcRel::Source);
    }

    #[test]
    fn spellings_that_do_not_derive_are_kept() {
        let mut roots = JobRoots::default();
        // A single file copied to another name: the display name is the
        // source's, the relative path is empty.
        assert_round_trip(
            &mut roots,
            spellings(
                b"/s/report.txt",
                b"",
                b"/d/backup.txt",
                "report.txt",
                b"",
                None,
            ),
        );
        // Unrelated spellings, as test fixtures use.
        let paths = assert_round_trip(
            &mut roots,
            spellings(b"name", b"name", b"name-dst", "7", b"7", Some(b"other")),
        );
        let extra = paths.extra.as_deref().unwrap();
        assert!(extra.dst.is_some() && extra.rel.is_none() && extra.src_rel.is_some());
        // A --mapping source elsewhere than the destination's name.
        assert_round_trip(
            &mut roots,
            spellings(
                b"/base/real/name",
                b"real/name",
                b"/d/mapped/name",
                "mapped/name",
                b"mapped/name",
                Some(b"real/name"),
            ),
        );
        assert_round_trip(
            &mut roots,
            spellings(b"/s/f", b"f", b"/d/f", "f", b"f", Some(b"f")),
        );
    }

    #[test]
    fn roots_are_shared_between_interleaved_sources() {
        let mut roots = JobRoots::default();
        let mut seen = Vec::new();
        for i in 0..3 * RECENT_ROOTS {
            let source = format!("s{}", i % 3);
            let src = format!("/{source}/f{i}");
            let dst = format!("/d/{source}/f{i}");
            let rel = format!("{source}/f{i}");
            let paths = assert_round_trip(
                &mut roots,
                spellings(
                    src.as_bytes(),
                    format!("f{i}").as_bytes(),
                    dst.as_bytes(),
                    &rel,
                    rel.as_bytes(),
                    None,
                ),
            );
            seen.push(paths.roots);
        }
        assert_eq!(roots.recent.len(), 3);
        for (i, roots) in seen.iter().enumerate().skip(3) {
            assert!(Arc::ptr_eq(roots, &seen[i - 3]));
        }
    }
}
