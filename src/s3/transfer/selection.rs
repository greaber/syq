//! What the plans of a download or a copy between buckets decide alike about
//! each source object: the plan listed first (`Engine::download_plan`), the
//! one made as the source lists ([`super::streaming`]), and the one that
//! follows a mapping (`streaming::mapped`). Each plan keeps its own claims
//! and pruning between these steps.
use super::Object;
use crate::expression::{Facts, Policy};
use anyhow::{bail, Context, Result};

/// Whether the ignore rules leave out a file the copy names. A key that a
/// listing found was filtered as it was listed.
pub(super) fn ignores_named(
    matcher: Option<&ignore::gitignore::Gitignore>,
    key: &str,
    directory: bool,
) -> bool {
    !directory && crate::scan::selected_file_is_ignored(matcher, key.as_bytes())
}

/// Refuse a file whose destination path is the destination directory
/// itself.
pub(super) fn check_placement(path: &str, directory: bool) -> Result<()> {
    if path.is_empty() && !directory {
        bail!("cannot replace the destination directory with an object");
    }
    Ok(())
}

/// A source object, as much as a plan knows of it.
pub(super) struct Source<'a> {
    pub key: &'a str,
    pub size: u64,
    /// Whether the key is a directory marker's.
    pub directory: bool,
    /// The service's time for the object, where a listing gave it.
    pub service_time: Option<(i64, u32)>,
    /// The object as a request for it showed it, if the plan made one.
    pub read: Option<&'a Object>,
}

/// What names a source object's path in an expression.
pub(super) enum Named<'a> {
    /// A mapping's entry keeps its complete path beneath the mapping's
    /// base.
    Mapping { base: &'a str },
    /// An object a selector found or named: its path beneath the selector's
    /// key, or that key's own name.
    Selector { key: &'a str },
}

/// What `--where` and `--copy-if` say about a source object before its
/// destination is read.
pub(super) struct Judged {
    /// The paths the expressions name the source and its destination by,
    /// which a job keeps for when its destination is read. Both are empty
    /// without expressions.
    pub expression_path: String,
    pub expression_destination_path: String,
    /// What `--where` says: `None` when it reads something the plan does
    /// not know of the source.
    pub selected: Option<bool>,
    /// `--where` selects the object and `--copy-if` refuses it whatever the
    /// destination holds.
    pub refused: bool,
}

impl Judged {
    /// Whether the object is left out of the plan.
    pub(super) fn excluded(&self) -> bool {
        self.selected == Some(false) || self.refused
    }
}

/// Judge `source`, which is copied to `path`, a key path beneath `target`.
pub(super) fn judge(
    expressions: &Policy,
    source: &Source<'_>,
    named: Named<'_>,
    path: &str,
    target: &str,
) -> Result<Judged> {
    let (mut expression_path, mut expression_destination_path) = (String::new(), String::new());
    if expressions.active() {
        expression_destination_path = path
            .strip_prefix(target)
            .and_then(|s| s.strip_prefix('/'))
            .filter(|s| !s.is_empty())
            .unwrap_or(if target.is_empty() {
                path
            } else {
                path.rsplit('/').next().unwrap_or(path)
            })
            .to_owned();
        // Directory markers use the same path spelling as filesystem
        // directories.
        let key = if source.directory {
            source.key.trim_end_matches('/')
        } else {
            source.key
        };
        expression_path = match named {
            Named::Mapping { base: "" } => key.to_owned(),
            Named::Mapping { base } => key
                .strip_prefix(base)
                .and_then(|s| s.strip_prefix('/'))
                .context("mapped S3 source is outside its base")?
                .to_owned(),
            Named::Selector { key: selector } => {
                let relative = if selector.is_empty() {
                    key
                } else {
                    key.strip_prefix(selector)
                        .and_then(|s| s.strip_prefix('/'))
                        .unwrap_or("")
                };
                String::from_utf8(
                    crate::expression::source_path(selector.as_bytes(), relative.as_bytes())
                        .to_vec(),
                )?
            }
        };
    }
    let read = source.read.map(Object::expression_file);
    let facts = read.as_ref().map_or(
        Facts::S3Listing {
            size: source.size,
            directory_marker: source.directory,
            last_modified: source.service_time,
        },
        Facts::Complete,
    );
    let selected = expressions.selects_known(facts, expression_path.as_bytes())?;
    let refused = selected == Some(true)
        && expressions.permits_known(
            facts,
            expression_path.as_bytes(),
            Facts::Unread,
            expression_destination_path.as_bytes(),
        )? == Some(false);
    Ok(Judged {
        expression_path,
        expression_destination_path,
        selected,
        refused,
    })
}
