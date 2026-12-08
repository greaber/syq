//! Root binary adapter around [`syq_expr`].
pub(crate) use syq_expr::{
    source_path, Expression, Facts, File, ListingFields, Need, PathToken, Policy, Xattrs,
};

use crate::proto::{Entry, Kind};

pub(crate) fn file_from_entry(e: &Entry) -> File<'_> {
    File::from_metadata(
        e.kind,
        e.size,
        (e.mtime, e.mtime_nsec),
        (e.ctime, e.ctime_nsec),
        e.mode,
        e.uid,
        e.gid,
        e.dev,
        e.ino,
        e.nlink,
        e.link.as_deref().map(Into::into),
    )
}

pub(crate) fn file_owned_entry(e: &Entry) -> File<'static> {
    File::from_metadata(
        e.kind,
        e.size,
        (e.mtime, e.mtime_nsec),
        (e.ctime, e.ctime_nsec),
        e.mode,
        e.uid,
        e.gid,
        e.dev,
        e.ino,
        e.nlink,
        e.link.clone().map(Into::into),
    )
}

pub(crate) fn file_from_root(m: crate::rooted::RootMetadata) -> File<'static> {
    let kind = match (m.mode as libc::mode_t) & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFLNK => Kind::Symlink,
        libc::S_IFIFO => Kind::Fifo,
        libc::S_IFSOCK => Kind::Socket,
        libc::S_IFCHR => Kind::CharDev,
        libc::S_IFBLK => Kind::BlockDev,
        _ => Kind::Other,
    };
    File::from_metadata(
        kind,
        m.len,
        (m.mtime, m.mtime_nsec),
        (m.ctime, m.ctime_nsec),
        m.mode,
        m.uid,
        m.gid,
        m.dev,
        m.ino,
        m.nlink,
        None,
    )
}
