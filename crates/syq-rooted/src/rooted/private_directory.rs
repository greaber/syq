//! A new directory for this account alone, held open.
//!
//! What is done in it goes through its handle. So it happens in the directory
//! that was created here, whatever its name leads to by then.
use super::{
    component_cstring, known_created_owner, open_directory_at, own_uid, unlink_at, RelativePath,
    ResolvedParent, Root, SiblingDirectory,
};
use crate::sys::{open_at, proc_fd_path, retry_zero};
use anyhow::{ensure, Result};
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

pub struct PrivateDirectory {
    parent: File,
    name: CString,
    directory: File,
    /// The owner that it shows, and so do the files that are created in it.
    owner: u32,
}

impl Root {
    /// Create the missing directory `path` for this account alone. This fails
    /// on a filesystem whose permissions do not keep others out. It also fails
    /// if new entries beside it get something of an access list, since what is
    /// created in this directory may not get the same.
    pub fn create_private_directory(&self, path: &RelativePath) -> Result<PrivateDirectory> {
        let parent = self.resolve_parent(path)?;
        ensure!(
            !crate::inode_metadata::passes_on_acl(parent.directory())?,
            "new entries of the directory inherit an access list"
        );
        parent.create_directory(0o700)?;
        PrivateDirectory::adopt(&parent)
    }
}

impl PrivateDirectory {
    /// Take the directory that was just created as `parent`'s leaf, or remove
    /// it if it cannot be used.
    fn adopt(parent: &ResolvedParent<'_>) -> Result<Self> {
        Self::open(parent).inspect_err(|_| {
            let directory = parent.directory().as_raw_fd();
            let _ = unlink_at(directory, &parent.leaf, libc::AT_REMOVEDIR);
        })
    }

    fn open(parent: &ResolvedParent<'_>) -> Result<Self> {
        let directory = open_directory_at(parent.directory(), parent.leaf.as_bytes())?;
        let metadata = directory.metadata()?;
        // Whoever can write to the parent can have put another one there.
        let owner = metadata.uid();
        ensure!(
            owner == own_uid() || Some(owner) == known_created_owner(metadata.dev()),
            "a new directory belongs to somebody else"
        );
        ensure!(
            metadata.mode() & 0o077 == 0,
            "a new directory is open to others"
        );
        Ok(Self {
            parent: parent.directory().try_clone()?,
            name: parent.leaf.clone(),
            directory,
            owner,
        })
    }

    /// Create the file `name` for writing. Nobody else creates any here, so
    /// that this does not insist on a new one, which costs an NFS client a
    /// further request.
    pub fn create_file(&self, name: &[u8], mode: u32) -> Result<(File, Metadata)> {
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC;
        let name = component_cstring(name);
        let file = open_at(self.directory.as_raw_fd(), &name, flags, mode & 0o777)?;
        let created = file.metadata()?;
        ensure!(
            created.is_file()
                && (created.nlink(), created.len()) == (1, 0)
                && created.uid() == self.owner
                && created.mode() & 0o7777 & !mode == 0,
            "a new file is not as it was asked for"
        );
        Ok((file, created))
    }

    pub fn remove_file(&self, name: &[u8]) -> io::Result<()> {
        unlink_at(self.directory.as_raw_fd(), &component_cstring(name), 0)
    }

    /// Remove the directory, which has to be empty.
    pub fn remove(&self) -> io::Result<()> {
        unlink_at(self.parent.as_raw_fd(), &self.name, libc::AT_REMOVEDIR)
    }
}

impl SiblingDirectory<'_> {
    /// Give `file` the new name `leaf` here by a hard link from its
    /// descriptor. That links exactly this file and replaces nothing.
    pub fn link(&self, leaf: &[u8], file: &File) -> io::Result<()> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(error) = super::publication::LINK_ERROR.get() {
            return Err(io::Error::from_raw_os_error(error));
        }
        let from = CString::new(proc_fd_path(file))?;
        let leaf = component_cstring(leaf);
        // SAFETY: both paths are NUL-terminated strings that outlive the call.
        retry_zero(|| unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                from.as_ptr(),
                self.directory.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::path_handle;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn relative(path: &str) -> RelativePath {
        RelativePath::new(path.as_bytes()).unwrap()
    }

    #[test]
    fn everything_happens_in_the_directory_that_was_created() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = |name: &str| tree.path().join(name);
        fs::create_dir(path("many")).unwrap();
        let root = Root::open(tree.path()).unwrap();
        let own = root
            .create_private_directory(&relative("many/own"))
            .unwrap();
        let mode = |name: &str| fs::metadata(path(name)).unwrap().mode() & 0o777;
        assert_eq!(mode("many/own"), 0o700);
        // Somebody puts another one in its place.
        fs::rename(path("many/own"), path("moved")).unwrap();
        fs::create_dir(path("many/own")).unwrap();
        fs::write(path("many/own/first"), b"not ours").unwrap();
        for name in [&b"first"[..], b"second"] {
            let (mut file, created) = own.create_file(name, 0o640).unwrap();
            assert_eq!((created.len(), created.nlink()), (0, 1));
            file.write_all(name).unwrap();
        }
        assert_eq!(fs::read(path("moved/first")).unwrap(), b"first");
        assert_eq!(fs::read(path("moved/second")).unwrap(), b"second");
        assert_eq!(mode("moved/first") & !0o640, 0);
        own.remove_file(b"first").unwrap();
        assert!(!path("moved/first").exists());
        assert_eq!(fs::read(path("many/own/first")).unwrap(), b"not ours");
        // The name now belongs to a directory that holds something.
        assert!(own.remove().is_err());
        fs::remove_dir_all(path("many/own")).unwrap();
        fs::rename(path("moved"), path("many/own")).unwrap();
        assert!(own.remove().is_err());
        own.remove_file(b"second").unwrap();
        own.remove().unwrap();
        assert!(!path("many/own").exists());
    }

    #[test]
    fn only_a_directory_that_is_ours_alone_is_used() {
        let tree = crate::test_support::tempdir().unwrap();
        let root = Root::open(tree.path()).unwrap();
        for (mode, usable) in [
            (0o700, true),
            (0o2700, true),
            (0o710, false),
            (0o701, false),
        ] {
            let path = tree.path().join("own");
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let parent = root.resolve_parent(&relative("own")).unwrap();
            let adopted = PrivateDirectory::adopt(&parent);
            assert_eq!(
                (adopted.is_ok(), path.exists()),
                (usable, usable),
                "{mode:o}"
            );
            let _ = fs::remove_dir(&path);
        }
        // Nor one that was there before.
        fs::create_dir(tree.path().join("own")).unwrap();
        assert!(root.create_private_directory(&relative("own")).is_err());
        assert!(tree.path().join("own").exists());
    }

    #[test]
    fn a_link_names_exactly_its_file_and_replaces_nothing() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = |name: &str| tree.path().join(name);
        fs::create_dir(path("many")).unwrap();
        fs::write(path("staged"), b"new").unwrap();
        // The handle does not need the file to be open.
        let handle = path_handle(&File::open(path("staged")).unwrap()).unwrap();
        fs::rename(path("staged"), path("kept")).unwrap();
        fs::write(path("staged"), b"other").unwrap();
        fs::write(path("many/taken"), b"taken").unwrap();
        let root = Root::open(tree.path()).unwrap();
        let first = relative("many/first");
        let siblings = root.sibling_directory(&first).unwrap();
        siblings.link(b"first", &handle).unwrap();
        let taken = siblings.link(b"taken", &handle).unwrap_err();
        assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(path("many/first")).unwrap(), b"new");
        assert_eq!(fs::read(path("many/taken")).unwrap(), b"taken");
    }
}
