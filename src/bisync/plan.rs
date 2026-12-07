//! The three-way decision for each path, without any filesystem access.
//!
//! A path's baseline is what the last run left on both sides. Each side is
//! observed relative to it: absent, unchanged, or changed (created, edited,
//! or turned into another kind of entry). [`decide`] maps one path's
//! observations to an action, [`resolve`] settles a conflict under the
//! chosen policy, and [`reconcile`] makes directory actions agree with the
//! actions inside them, so that no directory is removed while something in
//! it stays and nothing is copied into a directory that will not exist.

use std::cmp::Ordering;

/// What a path is on one side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    File,
    Dir,
    Symlink,
    /// A FIFO, socket or device, which bisync leaves alone.
    Special,
}

impl Kind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Dir => "dir",
            Kind::Symlink => "symlink",
            Kind::Special => "special",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Side {
    Left,
    Right,
}

impl Side {
    pub(crate) fn other(self) -> Side {
        match self {
            Side::Left => Side::Right,
            Side::Right => Side::Left,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Side::Left => "left",
            Side::Right => "right",
        }
    }
}

/// One side of a path compared with its baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Obs {
    /// Not there: deleted since the baseline, or never there.
    Absent,
    /// The same kind and contents as the baseline.
    Unchanged,
    /// Created (no baseline), or different from the baseline: other
    /// contents, another symlink target, or another kind of entry.
    Changed(Kind),
}

/// How to settle a path changed differently on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Policy {
    /// Change neither side, report the path, and exit with status 23.
    Error,
    /// Keep the newer version under the name and save the other beside it
    /// on both sides as NAME.syq-conflict-TIME-SIDE.
    KeepBoth,
    /// The left version replaces the right one.
    Left,
    /// The right version replaces the left one.
    Right,
    /// The version modified more recently replaces the other; equal
    /// times leave the conflict unresolved.
    Newer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConflictKind {
    /// Changed on both sides since the baseline, differently.
    BothChanged,
    /// Created on both sides without a baseline, differently.
    BothCreated,
    /// Changed on one side and deleted on `deleted`.
    ChangedDeleted { deleted: Side },
    /// A directory on one side and a file or symlink on the other, or a
    /// directory replaced on one side while its contents changed on the
    /// other. No policy settles these; the user does.
    Directory,
}

impl ConflictKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ConflictKind::BothChanged => "both-changed",
            ConflictKind::BothCreated => "both-created",
            ConflictKind::ChangedDeleted { .. } => "changed-deleted",
            ConflictKind::Directory => "directory",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// Already in sync.
    Keep,
    /// Both sides changed the same way: record the result, copy nothing.
    Converge,
    /// Copy the other side's entry to `to`, creating it or replacing what
    /// is there.
    Copy { to: Side },
    /// Remove the entry from `on`.
    Delete { on: Side },
    /// Deleted on both sides: forget it.
    Drop,
    /// Save `loser`'s version under a conflict name on both sides and copy
    /// the other version over it.
    KeepBoth { loser: Side },
    /// A conflict left for the user: neither side changes.
    Unresolved,
    /// `--no-delete`: the deletion is not carried to `on`.
    SkipDelete { on: Side },
    /// A directory deleted on one side whose removal on the other waits
    /// for entries inside it that stay.
    Pending,
    /// Inside a directory conflict or a path left alone: nothing changes.
    Covered,
    /// Not synchronized this run (a special file, or a file that could not
    /// be compared); nothing changes.
    Skip,
}

/// One path's state for [`reconcile`], in depth-first order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) path: Vec<u8>,
    pub(crate) left: Option<Kind>,
    pub(crate) right: Option<Kind>,
    pub(crate) action: Action,
    pub(crate) conflict: Option<ConflictKind>,
}

impl Row {
    pub(crate) fn kind(&self, side: Side) -> Option<Kind> {
        match side {
            Side::Left => self.left,
            Side::Right => self.right,
        }
    }

    /// Whether the entry exists on `side` once the action has run.
    fn present_after(&self, side: Side) -> bool {
        match self.action {
            Action::Delete { on } => on != side && self.kind(side).is_some(),
            Action::Drop => false,
            Action::Copy { to } if to == side => true,
            Action::KeepBoth { .. } => true,
            _ => self.kind(side).is_some(),
        }
    }
}

/// Order paths component by component, so that a directory's descendants
/// directly follow it: `a`, `a/b`, `a.txt`.
pub(crate) fn path_order(a: &[u8], b: &[u8]) -> Ordering {
    a.split(|byte| *byte == b'/')
        .cmp(b.split(|byte| *byte == b'/'))
}

pub(crate) fn is_descendant(path: &[u8], ancestor: &[u8]) -> bool {
    path.len() > ancestor.len() && path.starts_with(ancestor) && path[ancestor.len()] == b'/'
}

/// The action for one path from its baseline kind and the two sides.
/// `same` says whether two present sides hold the same contents (equal
/// file hashes or symlink targets; two directories are always the same).
/// A conflict comes back as [`Action::Unresolved`] with its kind, for
/// [`resolve`].
pub(crate) fn decide(
    base: Option<Kind>,
    left: Obs,
    right: Obs,
    same: bool,
    no_delete: bool,
) -> (Action, Option<ConflictKind>) {
    use Obs::{Absent, Changed, Unchanged};
    let delete = |on| {
        if no_delete {
            Action::SkipDelete { on }
        } else {
            Action::Delete { on }
        }
    };
    let both_changed = |left: Kind, right: Kind, kind| {
        if left == right && (left == Kind::Dir || same) {
            (Action::Converge, None)
        } else if left != right && (left == Kind::Dir || right == Kind::Dir) {
            (Action::Unresolved, Some(ConflictKind::Directory))
        } else {
            (Action::Unresolved, Some(kind))
        }
    };
    match (base, left, right) {
        (None, Changed(_), Absent) => (Action::Copy { to: Side::Right }, None),
        (None, Absent, Changed(_)) => (Action::Copy { to: Side::Left }, None),
        (None, Changed(left), Changed(right)) => {
            both_changed(left, right, ConflictKind::BothCreated)
        }
        // Without a baseline neither side can be unchanged, and a path
        // absent on both sides is not listed.
        (None, _, _) => (Action::Keep, None),
        (Some(_), Unchanged, Unchanged) => (Action::Keep, None),
        (Some(_), Changed(_), Unchanged) => (Action::Copy { to: Side::Right }, None),
        (Some(_), Unchanged, Changed(_)) => (Action::Copy { to: Side::Left }, None),
        (Some(_), Absent, Unchanged) => (delete(Side::Right), None),
        (Some(_), Unchanged, Absent) => (delete(Side::Left), None),
        (Some(_), Absent, Absent) => (Action::Drop, None),
        (Some(_), Absent, Changed(_)) => (
            Action::Unresolved,
            Some(ConflictKind::ChangedDeleted {
                deleted: Side::Left,
            }),
        ),
        (Some(_), Changed(_), Absent) => (
            Action::Unresolved,
            Some(ConflictKind::ChangedDeleted {
                deleted: Side::Right,
            }),
        ),
        (Some(_), Changed(left), Changed(right)) => {
            both_changed(left, right, ConflictKind::BothChanged)
        }
    }
}

/// Settle a conflict under `policy`. `newer` compares the left version's
/// modification time with the right one's. A change never loses to a
/// deletion: unless the policy is `error`, the changed version is restored
/// to the side that deleted it.
pub(crate) fn resolve(conflict: ConflictKind, policy: Policy, newer: Option<Ordering>) -> Action {
    if policy == Policy::Error {
        return Action::Unresolved;
    }
    match conflict {
        ConflictKind::Directory => Action::Unresolved,
        ConflictKind::ChangedDeleted { deleted } => Action::Copy { to: deleted },
        ConflictKind::BothChanged | ConflictKind::BothCreated => match policy {
            Policy::Error => Action::Unresolved,
            Policy::Left => Action::Copy { to: Side::Right },
            Policy::Right => Action::Copy { to: Side::Left },
            Policy::Newer => match newer {
                Some(Ordering::Greater) => Action::Copy { to: Side::Right },
                Some(Ordering::Less) => Action::Copy { to: Side::Left },
                _ => Action::Unresolved,
            },
            // The newer version keeps the name; on equal times, the left.
            Policy::KeepBoth => Action::KeepBoth {
                loser: if newer == Some(Ordering::Less) {
                    Side::Left
                } else {
                    Side::Right
                },
            },
        },
    }
}

/// Make directory actions agree with the actions inside them. `rows` are in
/// [`path_order`], so each directory's descendants directly follow it.
///
/// - An unresolved conflict with a directory on either side freezes
///   everything inside it, and so does a path left alone ([`Action::Skip`]):
///   a directory replaced by a FIFO on one side must not make its contents
///   look deleted there.
/// - A directory deleted on one side is created again there when something
///   inside it is copied there, and otherwise stays (pending) on the other
///   side while anything inside it stays.
/// - A directory that a file or symlink would replace, while something
///   inside it stays, becomes an unresolved directory conflict.
pub(crate) fn reconcile(rows: &mut [Row]) {
    let subtree_end = |rows: &[Row], index: usize| {
        let mut end = index + 1;
        while end < rows.len() && is_descendant(&rows[end].path, &rows[index].path) {
            end += 1;
        }
        end
    };
    let cover = |rows: &mut [Row], index: usize, end: usize| {
        for row in &mut rows[index + 1..end] {
            row.action = Action::Covered;
        }
    };
    let freezes = |row: &Row| {
        row.action == Action::Skip
            || (row.action == Action::Unresolved
                && (row.left == Some(Kind::Dir) || row.right == Some(Kind::Dir)))
    };
    let mut index = 0;
    while index < rows.len() {
        let end = subtree_end(rows, index);
        if freezes(&rows[index]) {
            cover(rows, index, end);
            index = end;
        } else {
            index += 1;
        }
    }
    for index in (0..rows.len()).rev() {
        let row = &rows[index];
        let (side, removes) = match row.action {
            Action::Delete { on } | Action::SkipDelete { on } => (on, true),
            Action::Copy { to } => (to, row.kind(to.other()) != Some(Kind::Dir)),
            _ => continue,
        };
        if row.kind(side) != Some(Kind::Dir) || !removes {
            continue;
        }
        let end = subtree_end(rows, index);
        let inside = &rows[index + 1..end];
        let stays = inside.iter().any(|row| row.present_after(side));
        let other = side.other();
        let copied_to_other = inside
            .iter()
            .any(|row| row.action == Action::Copy { to: other });
        match rows[index].action {
            Action::Delete { .. } | Action::SkipDelete { .. } if copied_to_other => {
                rows[index].action = Action::Copy { to: other };
            }
            Action::Delete { .. } if stays => rows[index].action = Action::Pending,
            Action::Copy { .. } if stays => {
                rows[index].action = Action::Unresolved;
                rows[index].conflict = Some(ConflictKind::Directory);
                cover(rows, index, end);
            }
            _ => {}
        }
    }
}
