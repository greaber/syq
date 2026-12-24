//! A new directory for this account alone, held open.
//!
//! What is done in it goes through its handle. So it happens in the directory
//! that was created here, whatever its name leads to by then. The directory
//! is removed when it is dropped, by when it has to be empty.
use super::{
    component_cstring, open_directory_at, own_uid, unlink_at, RelativePath, Root, SiblingDirectory,
};
use crate::sys::{open_at, proc_fd_path, retry_zero};
use anyhow::{bail, ensure, Result};
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub struct PrivateDirectory {
    directory: File,
    /// The owner that it shows.
    owner: u32,
    /// Whether that is known to be us. Whoever can write to the parent can
    /// have put another directory in the place of the new one before it was
    /// opened. But a mount can show another owner than this account for
    /// everything that is ours, as a new file tells.
    ours: AtomicBool,
    entry: Entry,
}

/// Its name, which goes when this is dropped.
struct Entry {
    parent: File,
    name: CString,
    label: String,
}

impl Root {
    /// Create the missing directory `path` for this account alone. This fails
    /// on a filesystem whose permissions do not keep others out. None if new
    /// entries beside it get something of an access list, since what is
    /// created in this directory may not get the same.
    pub fn create_private_directory(
        &self,
        path: &RelativePath,
    ) -> Result<Option<PrivateDirectory>> {
        let found = self.resolve_parent(path)?;
        if crate::inode_metadata::passes_on_acl(found.directory())? {
            return Ok(None);
        }
        let parent = found.directory().try_clone()?;
        found.create_directory(0o700)?;
        let entry = Entry {
            parent,
            name: found.leaf.clone(),
            label: path.label(),
        };
        PrivateDirectory::open(entry, own_uid()).map(Some)
    }
}

impl PrivateDirectory {
    fn open(entry: Entry, account: u32) -> Result<Self> {
        let directory = open_directory_at(&entry.parent, entry.name.as_bytes())?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.mode() & 0o077 == 0,
            "a new directory is open to others"
        );
        let owner = metadata.uid();
        Ok(Self {
            directory,
            owner,
            ours: AtomicBool::new(owner == account),
            entry,
        })
    }

    /// Create the file `name` for writing. This fails in somebody else's
    /// directory. In ours nobody else creates any, so that there it does not
    /// insist on a new one, which costs an NFS client a further request.
    pub fn create_file(&self, name: &[u8], mode: u32) -> Result<(File, Metadata)> {
        let ours = self.ours.load(Ordering::Relaxed);
        let flags = libc::O_WRONLY
            | libc::O_CREAT
            | if ours { 0 } else { libc::O_EXCL }
            | libc::O_NOFOLLOW
            | libc::O_NOCTTY
            | libc::O_CLOEXEC;
        let name = component_cstring(name);
        let file = open_at(self.directory.as_raw_fd(), &name, flags, mode & 0o777)?;
        let as_asked = |created: &Metadata| {
            created.is_file()
                && (created.nlink(), created.len()) == (1, 0)
                && created.uid() == self.owner
                && created.mode() & 0o7777 & !mode == 0
        };
        let Some(created) = file.metadata().ok().filter(as_asked) else {
            drop(file);
            let _ = unlink_at(self.directory.as_raw_fd(), &name, 0);
            bail!("a new file is not as it was asked for");
        };
        self.ours.store(true, Ordering::Relaxed);
        Ok((file, created))
    }

    /// Give `file`, which was created here, the new name `leaf` in `directory`
    /// by a hard link from its descriptor. That links exactly this file and
    /// replaces nothing. It has to be the directory that this one lies in: in
    /// another one the file could have got another group.
    pub fn link(&self, file: &File, directory: &SiblingDirectory, leaf: &[u8]) -> io::Result<()> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(error) = super::publication::LINK_ERROR.get() {
            return Err(io::Error::from_raw_os_error(error));
        }
        let lies_in = crate::cached_identity(&self.entry.parent);
        if lies_in.is_none() || lies_in != crate::cached_identity(&directory.directory) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        let from = CString::new(proc_fd_path(file))?;
        let leaf = component_cstring(leaf);
        // SAFETY: both paths are NUL-terminated strings that outlive the call.
        retry_zero(|| unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                from.as_ptr(),
                directory.directory.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        })
    }

    pub fn remove_file(&self, name: &[u8]) -> io::Result<()> {
        unlink_at(self.directory.as_raw_fd(), &component_cstring(name), 0)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        // A FUSE filesystem can still be closing a file. Otherwise somebody
        // else has put something there, or has one of the files open.
        for wait in [0, 10, 50, 200, 1000] {
            std::thread::sleep(Duration::from_millis(wait));
            match unlink_at(self.parent.as_raw_fd(), &self.name, libc::AT_REMOVEDIR) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {}
                _ => return,
            }
        }
        crate::output::diagnostic!(
            "syq: could not remove the temporary directory {:?} in the destination; remove it with syq clean-partials",
            self.label
        );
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

    /// The directory `own` in `tree`.
    fn entry(tree: &std::path::Path) -> Entry {
        Entry {
            parent: File::open(tree).unwrap(),
            name: c"own".into(),
            label: "own".into(),
        }
    }

    #[test]
    fn everything_happens_in_the_directory_that_was_created() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = |name: &str| tree.path().join(name);
        fs::create_dir(path("many")).unwrap();
        let root = Root::open(tree.path()).unwrap();
        let own = root
            .create_private_directory(&relative("many/own"))
            .unwrap()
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
        own.remove_file(b"second").unwrap();
        fs::remove_dir_all(path("many/own")).unwrap();
        fs::rename(path("moved"), path("many/own")).unwrap();
        drop(own);
        assert!(!path("many/own").exists());
    }

    #[test]
    fn only_a_directory_that_is_ours_alone_is_used() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = tree.path().join("own");
        for (mode, usable) in [
            (0o700, true),
            (0o2700, true),
            (0o710, false),
            (0o701, false),
        ] {
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let opened = PrivateDirectory::open(entry(tree.path()), own_uid());
            assert_eq!(
                (opened.is_ok(), path.exists()),
                (usable, usable),
                "{mode:o}"
            );
            drop(opened);
            assert!(!path.exists());
        }
        // Nor is one that was there before.
        fs::create_dir(&path).unwrap();
        let root = Root::open(tree.path()).unwrap();
        assert!(root.create_private_directory(&relative("own")).is_err());
        assert!(path.exists());
    }

    #[test]
    fn a_directory_of_another_owner_than_the_files_in_it_is_not_used() {
        let tree = crate::test_support::tempdir().unwrap();
        fs::create_dir(tree.path().join("own")).unwrap();
        let private = fs::Permissions::from_mode(0o700);
        fs::set_permissions(tree.path().join("own"), private).unwrap();
        // It shows another owner than this account.
        let mut own = PrivateDirectory::open(entry(tree.path()), own_uid() + 1).unwrap();
        let names = || fs::read_dir(tree.path().join("own")).unwrap().count();
        // As if it were somebody else's.
        own.owner += 1;
        assert!(own.create_file(b"file", 0o600).is_err());
        assert_eq!(names(), 0);
        // A file that was there before tells nothing, and is not used.
        own.owner -= 1;
        fs::write(tree.path().join("own/file"), b"").unwrap();
        assert!(own.create_file(b"file", 0o600).is_err());
        assert_eq!(names(), 1);
        own.remove_file(b"file").unwrap();
        // A new one shows that a mount shows this owner for what is ours.
        assert!(own.create_file(b"file", 0o600).is_ok());
        assert!(own.ours.load(Ordering::Relaxed));
        own.remove_file(b"file").unwrap();
    }

    #[test]
    fn a_directory_that_is_not_empty_yet_goes_a_little_later() {
        let tree = crate::test_support::tempdir().unwrap();
        let root = Root::open(tree.path()).unwrap();
        let own = root.create_private_directory(&relative("own"));
        let own = own.unwrap().unwrap();
        // As if a file that was removed there were still open.
        let hidden = tree.path().join("own/.fuse_hidden");
        fs::write(&hidden, b"").unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                fs::remove_file(&hidden).unwrap();
            });
            drop(own);
        });
        assert!(!tree.path().join("own").exists());
    }

    #[test]
    fn a_link_names_exactly_its_file_beside_the_directory_and_replaces_nothing() {
        let tree = crate::test_support::tempdir().unwrap();
        let path = |name: &str| tree.path().join(name);
        fs::create_dir(path("many")).unwrap();
        let root = Root::open(tree.path()).unwrap();
        let own = root
            .create_private_directory(&relative("many/own"))
            .unwrap()
            .unwrap();
        let (mut file, _) = own.create_file(b"staged", 0o600).unwrap();
        file.write_all(b"new").unwrap();
        // The handle does not need the file to be open.
        let handle = path_handle(&file).unwrap();
        drop(file);
        fs::rename(path("many/own/staged"), path("kept")).unwrap();
        fs::write(path("many/own/staged"), b"other").unwrap();
        fs::write(path("many/taken"), b"taken").unwrap();
        let first = relative("many/first");
        let link = |leaf: &[u8]| {
            let directory = root.sibling_directory(&first).unwrap();
            own.link(&handle, &directory, leaf)
        };
        link(b"first").unwrap();
        assert_eq!(fs::read(path("many/first")).unwrap(), b"new");
        let taken = link(b"taken").unwrap_err();
        assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(path("many/taken")).unwrap(), b"taken");
        // Somebody puts another directory in the place of the one it is in.
        fs::rename(path("many"), path("moved")).unwrap();
        fs::create_dir(path("many")).unwrap();
        assert!(link(b"second").is_err());
        assert_eq!(fs::read_dir(path("many")).unwrap().count(), 0);
        own.remove_file(b"staged").unwrap();
    }
}
