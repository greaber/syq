//! Destination claims and directory scopes for local/S3 pruning.
use super::spelling::{composed, decomposed, path_in, Form, Spelling};
use std::{borrow::Cow, collections::BTreeSet, ffi::OsStr, os::unix::ffi::OsStrExt};

#[derive(Clone, Default)]
pub(super) struct Plan {
    pub scopes: Vec<Vec<u8>>,
    pub claims: BTreeSet<Vec<u8>>,
    protected: BTreeSet<Vec<u8>>,
    files: BTreeSet<Vec<u8>>,
    /// Source prefixes whose listing could leave something out if the service changed,
    /// and the scopes that they are copied to.
    listed: Vec<(String, Vec<u8>)>,
    /// How the destination tells the paths above apart.
    spelling: Spelling,
}

pub(super) fn beneath<'a>(path: &'a [u8], root: &[u8]) -> Option<&'a [u8]> {
    if root.is_empty() {
        Some(path)
    } else if path == root {
        Some(b"")
    } else {
        path.strip_prefix(root)?.strip_prefix(b"/")
    }
}

impl Plan {
    /// Go by what the destination takes for one name.
    pub fn spell(&mut self, spelling: Spelling) {
        if spelling == self.spelling {
            return;
        }
        self.spelling = spelling;
        for paths in [&mut self.claims, &mut self.protected, &mut self.files] {
            let as_it_is = |path: &Vec<u8>| matches!(spelling.of_path(path), Cow::Borrowed(_));
            if paths.iter().all(as_it_is) {
                continue;
            }
            let spelled = |path: Vec<u8>| match spelling.of_path(&path) {
                Cow::Owned(path) => path,
                Cow::Borrowed(_) => path,
            };
            *paths = std::mem::take(paths).into_iter().map(spelled).collect();
        }
    }
    pub fn scope(&mut self, destination: &[u8]) {
        self.scopes.push(destination.to_vec());
        self.claim(destination);
    }
    /// Note that what is in `destination` comes from a listing of `prefix` that relies
    /// on more than the service documents.
    pub fn relies_on(&mut self, prefix: &str, destination: &[u8]) {
        self.listed.push((prefix.into(), destination.to_vec()));
    }
    /// The keys that would be copied to `path` if such a listing had shown them.
    pub fn sources<'a>(&'a self, path: &'a [u8]) -> impl Iterator<Item = String> + 'a {
        self.listed.iter().filter_map(move |(prefix, root)| {
            let rest = std::str::from_utf8(beneath(path, root)?).ok()?;
            (!rest.is_empty()).then(|| format!("{prefix}{rest}"))
        })
    }
    pub fn claim(&mut self, path: &[u8]) {
        self.claims.insert(self.spelling.of_path(path).into());
    }
    pub fn claim_file(&mut self, path: &[u8]) {
        self.files.insert(self.spelling.of_path(path).into());
    }
    fn ancestor(&self, path: &[u8]) -> bool {
        let mut prefix = path.to_vec();
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        [&self.claims, &self.files].into_iter().any(|set| {
            set.range(prefix.clone()..)
                .next()
                .is_some_and(|p| p.starts_with(&prefix))
        })
    }
    pub fn keeps_object(&self, path: &[u8], directory: bool) -> bool {
        let path = &*self.spelling.of_path(path);
        self.shields(path)
            || if directory {
                self.claims.contains(path) || self.ancestor(path)
            } else {
                self.files.contains(path)
            }
    }
    pub fn claimed_paths(&self) -> impl Iterator<Item = &[u8]> {
        self.claims.iter().chain(&self.files).map(Vec::as_slice)
    }
    pub fn protect(&mut self, path: &[u8]) {
        self.claim(path);
        self.protected.insert(self.spelling.of_path(path).into());
    }
    pub fn keeps(&self, path: &[u8]) -> bool {
        let path = &*self.spelling.of_path(path);
        self.claims.contains(path)
            || self.files.contains(path)
            || self.ancestor(path)
            || self.shields(path)
    }
    pub fn shields(&self, path: &[u8]) -> bool {
        let path = &*self.spelling.of_path(path);
        self.protected.contains(path)
            || self.protected.contains(b"".as_slice())
            || path
                .iter()
                .enumerate()
                .any(|(i, &c)| c == b'/' && self.protected.contains(&path[..i]))
    }
    pub fn ignores(
        &self,
        path: &[u8],
        directory: bool,
        matcher: Option<&ignore::gitignore::Gitignore>,
    ) -> bool {
        let Some(matcher) = matcher else {
            return false;
        };
        // Each destination scope corresponds to a selected source root. Nested
        // roots restart anchoring, just as they do during source selection.
        let spelled = self.spelling.of_path(path);
        let scopes = self.scopes.iter().map(|root| self.spelling.of_path(root));
        let Some(root) = scopes
            .filter(|root| beneath(&spelled, root).is_some())
            .max_by_key(|root| root.len())
        else {
            return false;
        };
        // The rest of the path as it is: only the root can have another length.
        let depth = match root.is_empty() {
            true => 0,
            false => 1 + root.iter().filter(|&&c| c == b'/').count(),
        };
        let mut parts = path.splitn(depth + 1, |c| *c == b'/');
        let relative = parts.nth(depth).unwrap_or_default();
        let ignored = |path: &[u8]| crate::scan::path_is_ignored(matcher, path, directory);
        // A source can be ignored under another name of the same object.
        let mut forms = [composed as Form, decomposed].into_iter();
        ignored(relative)
            || self.spelling.hides(relative) && forms.any(|form| ignored(&path_in(form, relative)))
    }
}

use crate::fsops::{S3_PARTIAL_PREFIX as PARTIAL_PREFIX, S3_PARTIAL_SUFFIX as PARTIAL_SUFFIX};

/// The name of a download's partial file. `syq clean-partials` selects it
/// (`fsops::is_s3_partial_name`).
pub(super) fn partial_name(random: &[u8]) -> String {
    format!(
        "{PARTIAL_PREFIX}{}{PARTIAL_SUFFIX}",
        blake3::hash(random).to_hex()
    )
}

pub(super) fn recovery(path: &[u8]) -> bool {
    path.split(|c| *c == b'/').any(|name| {
        let name = OsStr::from_bytes(name);
        crate::fsops::is_partial_name(name)
            || crate::fsops::is_recovery_name(name)
            || (name.as_bytes().starts_with(PARTIAL_PREFIX.as_bytes())
                && name.as_bytes().ends_with(PARTIAL_SUFFIX.as_bytes()))
    })
}

#[derive(Debug)]
pub(super) struct Limit;
impl std::fmt::Display for Limit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("planned deletions exceed --max-delete; deleting nothing")
    }
}
impl std::error::Error for Limit {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_and_prefix_claims_are_distinct() {
        let mut plan = Plan::default();
        plan.scope(b"root");
        plan.claim_file(b"root/file");
        plan.claim(b"root/dir");
        plan.claim_file(b"root/dir/child");
        assert!(plan.keeps_object(b"root/file", false));
        assert!(!plan.keeps_object(b"root/file", true));
        assert!(!plan.keeps_object(b"root/file/old", false));
        assert!(plan.keeps_object(b"root/dir", true));
        assert!(!plan.keeps_object(b"root/dir", false));
        assert!(plan.keeps(b"root"));
        assert_eq!(plan.claims.len(), 2);
    }

    #[test]
    fn protected_children_keep_ancestors_without_protecting_siblings() {
        let mut plan = Plan::default();
        plan.scope(b"backup/tree");
        plan.protect(b"backup/tree/old/ignored");
        assert!(plan.keeps(b"backup/tree/old"));
        assert!(plan.keeps(b"backup/tree/old/ignored/child"));
        assert!(!plan.keeps(b"backup/tree/old/extra"));
        assert!(!plan.keeps(b"backup/tree/old/ignored-other"));
        assert_eq!(beneath(b"backup/tree-other", b"backup/tree"), None);
    }

    #[test]
    fn ignores_are_relative_to_each_scope_and_keep_recovery_descendants() {
        let mut plan = Plan::default();
        plan.scope(b"renamed");
        let matcher = crate::scan::build_ignore(&["/ignored/".into()]).unwrap();
        assert!(plan.ignores(b"renamed/ignored/child", false, matcher.as_ref()));
        assert!(!plan.ignores(b"renamed/extra", false, matcher.as_ref()));
        assert!(!plan.ignores(b"renamed/nested/ignored/child", false, matcher.as_ref()));
        plan.scope(b"renamed/ignored");
        assert!(!plan.ignores(b"renamed/ignored", true, matcher.as_ref()));
        assert!(!plan.ignores(b"renamed/ignored/child", false, matcher.as_ref()));
        assert!(plan.ignores(b"renamed/ignored/ignored/child", false, matcher.as_ref()));
        plan.scope(b"other");
        assert!(plan.ignores(b"other/ignored/child", false, matcher.as_ref()));
        assert!(recovery(b"old/.syq-swap-123-4/data"));
        assert!(recovery(b"old/.syq-s3-123.partial"));
        assert!(!recovery(b"old/normal.partial"));
    }

    /// Cloudflare can list an object under another name than that of its source.
    #[test]
    fn other_spellings_are_kept_and_ignored_as_well() {
        const NAMES: [&str; 2] = ["caf\u{e9}", "cafe\u{301}"];
        for (ours, listed) in [(NAMES[0], NAMES[1]), (NAMES[1], NAMES[0])] {
            let ours = |name: &str| format!("tree/{ours}{name}").into_bytes();
            let listed = |name: &str| format!("tree/{listed}{name}").into_bytes();
            let rules = [
                "/ignored".into(),
                format!("/{}/old", &NAMES[0]),
                "/cafe*/*.tmp".into(),
                // With the sign for Kelvin, which Cloudflare makes an ordinary letter.
                "/300\u{212a}".into(),
            ];
            let matcher = crate::scan::build_ignore(&rules).unwrap();
            let matcher = matcher.as_ref();
            for spelling in [Spelling::Exact, Spelling::Composed] {
                let one = spelling == Spelling::Composed;
                let mut plan = Plan::default();
                plan.scope(b"tree");
                plan.claim_file(&ours("/claimed"));
                plan.spell(spelling);
                plan.protect(&ours("/protected"));
                assert_eq!(plan.keeps_object(&listed("/claimed"), false), one);
                assert_eq!(plan.keeps_object(&listed("/protected"), false), one);
                assert_eq!(plan.shields(&listed("/protected/x")), one);
                assert!(!plan.keeps_object(&listed("/other"), false));
                for name in ["/old", "/x.tmp"] {
                    // One of the two is as the rule has it.
                    let both = [ours(name), listed(name)];
                    let ignored = both.map(|path| plan.ignores(&path, false, matcher));
                    assert!(ignored.contains(&true) && ignored.contains(&false) != one);
                }
                // The rule is for what is right beneath a root.
                assert!(!plan.ignores(&listed("/ignored"), false, matcher));
                plan.scope(&ours(""));
                assert_eq!(plan.ignores(&listed("/ignored"), false, matcher), one);
                assert!(plan.ignores(&ours("/ignored"), false, matcher));
                assert_eq!(plan.ignores(&listed("/300\u{212a}"), false, matcher), one);
            }
        }
    }

    #[test]
    fn clean_partials_selects_the_names_downloads_give_partials() {
        for random in [&b""[..], b"one", &[0xff; 32]] {
            let name = partial_name(random);
            assert!(
                crate::fsops::is_s3_partial_name(OsStr::new(&name)),
                "{name}"
            );
            assert!(recovery(name.as_bytes()), "{name}");
        }
    }
}
