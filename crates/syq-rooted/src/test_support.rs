//! Self-contained unit-test helpers for `syq-rooted` (no paths outside this crate).
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus};

pub(crate) fn temp_dir() -> PathBuf {
    let path = std::env::temp_dir();
    std::fs::canonicalize(&path).unwrap_or_else(|error| {
        panic!("resolve temporary fixture root {}: {error}", path.display())
    })
}

pub(crate) fn tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(temp_dir())
}

#[allow(dead_code)]
pub(crate) struct SharedDirectoryLink(pub(crate) PathBuf);

#[allow(dead_code)]
impl SharedDirectoryLink {
    pub(crate) fn new(target: &std::path::Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let own = unsafe { libc::geteuid() };
        let directory = ["/tmp", "/var/tmp"]
            .into_iter()
            .filter_map(|path| std::fs::canonicalize(path).ok())
            .find(|path| {
                std::fs::metadata(path).is_ok_and(|metadata| {
                    metadata.is_dir() && metadata.mode() & 0o1002 == 0o1002 && metadata.uid() != own
                })
            })?;
        for attempt in 0.. {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let link = directory.join(format!(
                "syq-test-link-{}-{unique}-{attempt}",
                std::process::id()
            ));
            match std::os::unix::fs::symlink(target, &link) {
                Ok(()) => return Some(Self(link)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("make a symlink in {}: {error}", directory.display()),
            }
        }
        unreachable!()
    }
}

impl Drop for SharedDirectoryLink {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) fn filesystem_accepts_non_utf8_names() -> bool {
    use std::os::unix::ffi::OsStringExt;
    let mut name =
        std::ffi::OsString::from_vec(format!("syq-probe-{}-", std::process::id()).into_bytes());
    name.push(std::ffi::OsString::from_vec(vec![0xff]));
    let path = temp_dir().join(name);
    match std::fs::File::create(&path) {
        Ok(_) => {
            let _ = std::fs::remove_file(&path);
            true
        }
        Err(_) => false,
    }
}

fn with_inheritance_guard<T>(operation: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "macos")]
    let _guard = {
        static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        SPAWN.lock().unwrap_or_else(|error| error.into_inner())
    };
    operation()
}

pub(crate) trait CommandExt {
    fn spawn_guarded(&mut self) -> std::io::Result<Child>;
    fn status_guarded(&mut self) -> std::io::Result<ExitStatus>;
    #[cfg(target_os = "macos")]
    fn capture_output(&mut self) -> std::io::Result<std::process::Output>;
}

impl CommandExt for Command {
    fn spawn_guarded(&mut self) -> std::io::Result<Child> {
        with_inheritance_guard(|| self.spawn())
    }

    fn status_guarded(&mut self) -> std::io::Result<ExitStatus> {
        self.spawn_guarded()?.wait()
    }

    #[cfg(target_os = "macos")]
    fn capture_output(&mut self) -> std::io::Result<std::process::Output> {
        use std::process::Stdio;
        self.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()?
            .wait_with_output()
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod macos_clone {
    use std::os::fd::AsRawFd;

    pub(crate) fn available() -> bool {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            let dir = super::tempdir().unwrap();
            let source = std::fs::File::create(dir.path().join("source")).unwrap();
            source.set_len(4096).unwrap();
            let source = std::fs::File::open(dir.path().join("source")).unwrap();
            let parent = std::fs::File::open(dir.path()).unwrap();
            let result = unsafe {
                libc::fclonefileat(source.as_raw_fd(), parent.as_raw_fd(), c"clone".as_ptr(), 2)
            };
            if result == 0 {
                return true;
            }
            let error = std::io::Error::last_os_error();
            assert!(
                matches!(
                    error.raw_os_error(),
                    Some(libc::EXDEV | libc::ENOTSUP | libc::ENOSYS)
                ),
                "test filesystem clone probe failed: {error}"
            );
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "macOS CI requires an APFS TMPDIR: {error}"
            );
            eprintln!("skipping clone-specific test: TMPDIR does not support cloning ({error})");
            false
        })
    }

    pub(crate) fn assert_xattr(
        file: &std::fs::File,
        name: &std::ffi::CStr,
        expected: Option<&[u8]>,
    ) {
        let mut buffer = vec![0; expected.map_or(0, <[u8]>::len)];
        let size = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                0,
            )
        };
        if let Some(expected) = expected {
            assert_eq!(size, expected.len() as isize, "{name:?}");
            assert_eq!(buffer, expected, "{name:?}");
        } else {
            assert_eq!(size, -1, "unexpected attribute {name:?}");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOATTR),
                "{name:?}"
            );
        }
    }
}
