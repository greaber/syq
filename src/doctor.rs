//! `syq doctor`: what this machine offers syq, and what may slow it down or
//! stop it, read without changing anything. It makes no network
//! connections and writes no files: writability comes from `access`, the
//! TCP check opens an unconnected socket, and the SSH agent check only
//! connects to the agent's socket. Of the environment, it prints only the
//! paths it checks (directories from `HOME`, `TMPDIR`, the XDG variables,
//! and `SYQ_TUNING_*`, and the `ssh` found on `PATH`): never the agent's
//! socket path, keys, or credentials.

use anyhow::{Context, Result};
use clap::{Arg, ArgAction, Command};
use serde::Serialize;
use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub(crate) fn command_for_help() -> Command {
    crate::help::configure(
        Command::new("syq doctor")
            .about("Check how this machine is set up for syq: limits, SSH, caches, and filesystems")
            .long_about("Check how this machine is set up for syq: limits, SSH, caches, and filesystems. The check only reads: it makes no network connections and changes nothing. Problems it finds are advice, so it succeeds unless the command line is invalid or --path cannot be inspected.")
            .before_help("Examples:\n  syq doctor\n  syq doctor --path /backup\n  syq doctor --json")
            .arg(
                Arg::new("path")
                    .long("path")
                    .value_name("DIR")
                    .value_parser(clap::value_parser!(OsString))
                    .help("Also describe the filesystem DIR is on: its type, free space, and what copies there can expect"),
            )
            .arg(
                Arg::new("json")
                    .long("json")
                    .action(ArgAction::SetTrue)
                    .help("Write the report as one JSON object"),
            ),
    )
}

pub(crate) fn run(args: &[OsString]) -> Result<i32> {
    let matches = match command_for_help().try_get_matches_from(
        std::iter::once(OsString::from("syq doctor")).chain(args.iter().cloned()),
    ) {
        Ok(matches) => matches,
        Err(error) => crate::output::exit_with(error),
    };
    let path = match matches.get_one::<OsString>("path") {
        Some(path) => Some(
            inspect_path(Path::new(path))
                .with_context(|| format!("cannot inspect {}", Path::new(path).display()))?,
        ),
        None => None,
    };
    let report = Report::gather(path);
    if matches.get_flag("json") {
        let mut out = crate::output::command_stdout();
        serde_json::to_writer(&mut out, &report)?;
        out.write_all(b"\n")?;
    } else {
        for line in report.lines() {
            crate::output::command_human_stdout!("{line}");
        }
    }
    Ok(0)
}

/// The JSON report; `lines` shows the same for people.
#[derive(Serialize)]
struct Report {
    schema: &'static str,
    schema_version: u32,
    syq: Build,
    system: System,
    open_files: OpenFiles,
    tcp: Tcp,
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel: Option<Kernel>,
    ssh: Ssh,
    directories: Vec<Directory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<PathReport>,
    notes: Vec<Note>,
}

#[derive(Serialize)]
struct Build {
    version: &'static str,
    build: &'static str,
    target: String,
    release: bool,
}

#[derive(Serialize)]
struct System {
    os: &'static str,
    arch: &'static str,
    kernel: Option<String>,
    os_version: Option<String>,
    cpus: Option<usize>,
}

#[derive(Serialize)]
struct OpenFiles {
    soft: Limit,
    hard: Limit,
}

/// A resource limit: a number, or `"unlimited"`.
#[derive(Clone, Copy, Serialize)]
#[serde(untagged)]
enum Limit {
    Count(u64),
    Unlimited(&'static str),
}

impl Limit {
    fn new(value: libc::rlim_t) -> Self {
        if value == libc::RLIM_INFINITY {
            Limit::Unlimited("unlimited")
        } else {
            Limit::Count(value)
        }
    }

    fn show(self) -> String {
        match self {
            Limit::Count(count) => count.to_string(),
            Limit::Unlimited(text) => text.to_owned(),
        }
    }
}

#[derive(Serialize)]
struct Tcp {
    /// Whether a TCP socket reports its connection statistics
    /// (`TCP_INFO`, `TCP_CONNECTION_INFO` on macOS).
    info: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    congestion_control: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_congestion_control: Option<Vec<String>>,
}

/// The Linux kernel features syq's receivers confine themselves with
/// (`crate::sandbox`).
#[derive(Serialize)]
struct Kernel {
    landlock: Feature,
    seccomp: Feature,
}

#[derive(Serialize)]
struct Feature {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u64>,
}

#[derive(Serialize)]
struct Ssh {
    path: Option<serde_json::Value>,
    /// `unset`, `reachable` when something accepts connections on the
    /// agent's socket, or `unreachable`. The check sends the agent nothing.
    agent: &'static str,
    #[serde(skip)]
    shown: Option<PathBuf>,
}

#[derive(Serialize)]
struct Directory {
    role: &'static str,
    path: Option<serde_json::Value>,
    /// `writable`, `creatable`, `not-writable`, `not-a-directory`,
    /// `not-a-file`, `unavailable`, `disabled`, or `unset`.
    status: &'static str,
    #[serde(skip)]
    shown: Option<PathBuf>,
}

#[derive(Serialize)]
struct PathReport {
    path: serde_json::Value,
    filesystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<bool>,
    read_only: bool,
    free_bytes: u64,
    total_bytes: u64,
    // What copies here can expect, judged from the filesystem's type as
    // copies judge it, not tried on the path.
    /// `yes`, `possible`, `no`, or `unknown`.
    clones: &'static str,
    /// `yes`, `no`, or `unknown`.
    sparse_files: &'static str,
    /// `yes`, `no`, or `unknown`.
    hard_links: &'static str,
    /// `yes` when copies first try to replace a file in one step (an atomic
    /// exchange), otherwise `no`.
    atomic_replace: &'static str,
    #[serde(skip)]
    shown: PathBuf,
    /// A kernel-provided virtual filesystem, such as `/proc`.
    #[serde(skip)]
    is_virtual: bool,
}

#[derive(Serialize)]
struct Note {
    /// `warning` for something syq needs, `advice` for something that
    /// makes it slower or less convenient, `info` for context.
    level: &'static str,
    message: String,
}

impl Report {
    fn gather(path: Option<PathReport>) -> Self {
        let limits = crate::fsops::nofile_limits().ok();
        let mut report = Report {
            schema: "syq.doctor",
            schema_version: 1,
            syq: Build {
                version: crate::identity::version(),
                build: crate::identity::build(),
                target: crate::identity::platform(),
                release: crate::identity::is_release_build(),
            },
            system: system(),
            open_files: OpenFiles {
                soft: limits.map_or(Limit::Unlimited("unknown"), |l| Limit::new(l.rlim_cur)),
                hard: limits.map_or(Limit::Unlimited("unknown"), |l| Limit::new(l.rlim_max)),
            },
            tcp: tcp(),
            kernel: kernel(),
            ssh: ssh(),
            directories: directories(),
            path,
            notes: Vec::new(),
        };
        report.notes = report.notes();
        report
    }

    fn directory(&self, role: &str) -> &Directory {
        self.directories
            .iter()
            .find(|directory| directory.role == role)
            .unwrap()
    }

    fn notes(&self) -> Vec<Note> {
        let mut notes = Vec::new();
        let mut note = |level, message: String| notes.push(Note { level, message });
        if self.ssh.path.is_none() {
            note("advice", "ssh is not on PATH: syq needs it for SSH servers and receiving, though local and S3 copies work without it".into());
        }
        if self.ssh.agent == "unreachable" {
            note("advice", "Nothing accepts connections on the SSH agent socket SSH_AUTH_SOCK names. Inside tmux, syq uses the session's current agent; to fix the shell, run eval \"$(tmux show-environment -s SSH_AUTH_SOCK)\"".into());
        }
        if let Limit::Count(count) = self.open_files.soft {
            if count < crate::open_files::PLENTY {
                let more = match self.open_files.hard {
                    #[cfg(target_os = "linux")]
                    Limit::Count(hard) if hard <= count => format!("This is the hard limit, which syq can't raise itself. {}", crate::open_files::how_to_raise()),
                    #[cfg(not(target_os = "linux"))]
                    Limit::Count(hard) if hard <= count => "syq already raises its limit to the hard limit, which only an administrator can raise".to_owned(),
                    hard => format!("The system caps it below the hard limit ({}). An administrator can raise the cap (kern.maxfilesperproc on macOS)", hard.show()),
                };
                if count < 4096 {
                    note("advice", format!("syq can open only {count} files at once, so copies use fewer workers and some can fail. {more}"));
                } else {
                    note(
                        "info",
                        format!(
                            "syq can open {count} files at once, enough for most copies. {more}"
                        ),
                    );
                }
            }
        }
        #[cfg(target_os = "linux")]
        if let Some((open, most)) = crate::open_files::of_all_programs() {
            if most < crate::open_files::PLENTY || open > most / 2 {
                note("advice", format!("All programs on this machine together can have {most} files open, and have {open}. As root, raise fs.file-max with sysctl, and in /etc/sysctl.d to keep it"));
            }
        }
        let temp = self.directory("temp");
        if temp.status != "writable" {
            note("warning", "The temporary directory is not writable: syq keeps a few small files and sockets there. Set TMPDIR to a directory of your own".into());
        }
        let runtime = self.directory("runtime");
        if !matches!(runtime.status, "writable" | "unset") {
            note(
                "advice",
                "XDG_RUNTIME_DIR is not writable: syq keeps sockets for persistent connections and running copies there".into(),
            );
        }
        if self.directories.iter().any(|directory| {
            matches!(directory.role, "cache" | "tuning-history")
                && !matches!(directory.status, "writable" | "creatable" | "disabled")
        }) {
            note("advice", "Caches are optional: copies and removals still work, but syq cannot remember worker counts or completion hosts".into());
        }
        if cfg!(target_os = "macos") {
            note("info", "On APFS, local copies clone files where they can, sharing data instead of copying it".into());
        }
        if !self.tcp.info {
            note("info", "TCP connection statistics are unavailable, so TCP copies cannot report retransmissions or round-trip times".into());
        }
        if let Some(path) = &self.path {
            if path.read_only {
                note("info", format!("{} is on a read-only filesystem: it can be a copy's source but not its destination", path.shown.display()));
            }
            if path.network == Some(true) {
                note("info", format!("{} is on a network filesystem: each file operation waits for its server, so more workers can help", path.shown.display()));
            }
            if path.is_virtual {
                note(
                    "info",
                    format!(
                        "{} is on {}. The kernel controls which entries can be read or written",
                        path.shown.display(),
                        path.filesystem
                    ),
                );
            }
        }
        notes
    }

    /// The report as aligned lines for a terminal.
    fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "syq {} ({}, {})",
            self.syq.version,
            self.syq.target,
            if self.syq.release {
                "release build"
            } else {
                "development build"
            }
        )];
        let mut row = |label: &str, value: String| lines.push(format!("{label:<15} {value}"));
        let system = &self.system;
        let mut platform = system
            .kernel
            .clone()
            .unwrap_or_else(|| system.os.to_owned());
        if let Some(version) = &system.os_version {
            platform = format!("macOS {version} ({platform})");
        }
        row(
            "System",
            format!(
                "{platform}, {}, {} CPUs",
                system.arch,
                system
                    .cpus
                    .map_or_else(|| "unknown".to_owned(), |cpus| cpus.to_string())
            ),
        );
        row(
            "Open files",
            format!(
                "{} (hard limit {})",
                self.open_files.soft.show(),
                self.open_files.hard.show()
            ),
        );
        let mut tcp = if self.tcp.info {
            "connection statistics available".to_owned()
        } else {
            "connection statistics unavailable".to_owned()
        };
        if let Some(congestion) = &self.tcp.congestion_control {
            tcp.push_str(&format!("; congestion control {congestion}"));
            if let Some(available) = &self.tcp.available_congestion_control {
                tcp.push_str(&format!(" (available: {})", available.join(" ")));
            }
        }
        row("TCP", tcp);
        if let Some(kernel) = &self.kernel {
            let landlock = match kernel.landlock.version {
                Some(version) => format!("Landlock ABI {version}"),
                None => format!("Landlock {}", kernel.landlock.status),
            };
            row(
                "Kernel",
                format!(
                    "{landlock}, seccomp {} (syq confines receivers with these)",
                    kernel.seccomp.status
                ),
            );
        }
        let ssh = match &self.ssh.shown {
            Some(path) => path.display().to_string(),
            None => "not found on PATH".to_owned(),
        };
        row("SSH", ssh);
        row(
            "SSH agent",
            match self.ssh.agent {
                "unset" => "SSH_AUTH_SOCK is not set",
                "reachable" => "its socket accepts connections",
                _ => "nothing accepts connections on its socket",
            }
            .to_owned(),
        );
        for directory in &self.directories {
            let label = match directory.role {
                "temp" => "Temporary dir",
                "runtime" => "Runtime dir",
                "cache" => "Cache dir",
                _ => "Tuning history",
            };
            let status = directory.status.replace('-', " ");
            row(
                label,
                match &directory.shown {
                    Some(path) => format!("{}: {status}", path.display()),
                    None => status,
                },
            );
        }
        if let Some(path) = &self.path {
            row("Path", path.shown.display().to_string());
            let mut filesystem = path.filesystem.clone();
            if let Some(network) = path.network {
                filesystem.push_str(if network { ", network" } else { ", local" });
            }
            filesystem.push_str(if path.read_only {
                ", read-only"
            } else {
                ", writable mount"
            });
            row("Filesystem", filesystem);
            row(
                "Space",
                format!(
                    "{} free of {}",
                    crate::progress::human(path.free_bytes),
                    crate::progress::human(path.total_bytes)
                ),
            );
            row(
                "Copy features",
                format!(
                    "clones {}, sparse files {}, hard links {}, atomic replace {} (expected from the filesystem type)",
                    path.clones, path.sparse_files, path.hard_links, path.atomic_replace
                ),
            );
        }
        for note in &self.notes {
            lines.push(format!("{}: {}", note.level, note.message));
        }
        lines
    }
}

fn c_text(text: &[libc::c_char]) -> String {
    // SAFETY: uname NUL-terminates each field within its array.
    unsafe { CStr::from_ptr(text.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn system() -> System {
    let mut name = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: uname writes only into the local structure.
    let kernel = (unsafe { libc::uname(name.as_mut_ptr()) } == 0).then(|| {
        let name = unsafe { name.assume_init() };
        format!("{} {}", c_text(&name.sysname), c_text(&name.release))
    });
    System {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        kernel,
        os_version: os_version(),
        cpus: std::thread::available_parallelism().ok().map(usize::from),
    }
}

#[cfg(target_os = "macos")]
fn os_version() -> Option<String> {
    let mut value = [0u8; 64];
    let mut length = value.len();
    // SAFETY: sysctlbyname writes at most `length` bytes into `value` and
    // stores the length back; no new value is set.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            value.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then(|| {
        let value = &value[..length.min(value.len())];
        let end = value
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(value.len());
        String::from_utf8_lossy(&value[..end]).into_owned()
    })
}

#[cfg(not(target_os = "macos"))]
fn os_version() -> Option<String> {
    None
}

/// A short setting from `/proc/sys`, without its newline.
#[cfg(target_os = "linux")]
fn setting(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_owned())
}

fn tcp() -> Tcp {
    #[cfg(target_os = "linux")]
    let (option, congestion_control, available_congestion_control) = (
        libc::TCP_INFO,
        setting("/proc/sys/net/ipv4/tcp_congestion_control"),
        setting("/proc/sys/net/ipv4/tcp_available_congestion_control")
            .map(|list| list.split_whitespace().map(str::to_owned).collect()),
    );
    #[cfg(target_os = "macos")]
    let (option, congestion_control, available_congestion_control) =
        (libc::TCP_CONNECTION_INFO, None, None);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let info = [libc::AF_INET, libc::AF_INET6].into_iter().any(|family| {
        // An unconnected socket answers without sending anything.
        let Ok(socket) = socket2::Socket::new(
            socket2::Domain::from(family),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) else {
            return false;
        };
        let mut buffer = [0u8; 512];
        let mut length = buffer.len() as libc::socklen_t;
        // SAFETY: getsockopt writes at most `length` bytes into `buffer`.
        unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                option,
                buffer.as_mut_ptr().cast(),
                &mut length,
            ) == 0
        }
    });
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (info, congestion_control, available_congestion_control) = (false, None, None);
    Tcp {
        info,
        congestion_control,
        available_congestion_control,
    }
}

#[cfg(target_os = "linux")]
fn kernel() -> Option<Kernel> {
    let landlock = match crate::sandbox::landlock_abi() {
        Ok(abi) if abi > 0 => Feature {
            status: "available",
            version: Some(u64::from(abi)),
        },
        result => Feature {
            status: match result.err().and_then(|error| error.raw_os_error()) {
                Some(libc::EOPNOTSUPP) => "disabled",
                Some(libc::ENOSYS) => "unsupported",
                _ => "unknown",
            },
            version: None,
        },
    };
    // SAFETY: PR_GET_SECCOMP reads this process's mode and takes no pointers.
    let mode = unsafe { libc::prctl(libc::PR_GET_SECCOMP) };
    let seccomp = Feature {
        status: match mode {
            0 if Path::new("/proc/sys/kernel/seccomp/actions_avail").exists() => "available",
            0 => "unknown",
            2 => "filtering this process",
            _ => "unsupported",
        },
        version: None,
    };
    Some(Kernel { landlock, seccomp })
}

#[cfg(not(target_os = "linux"))]
fn kernel() -> Option<Kernel> {
    None
}

/// Whether this process may do `mode` (`W_OK`, `X_OK`) to `path`. `access`
/// also refuses writes on a read-only mount.
fn allowed(path: &Path, mode: libc::c_int) -> bool {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: access reads the NUL-terminated path.
    unsafe { libc::access(path.as_ptr(), mode) == 0 }
}

/// Whether syq could write `path`, or create it in its nearest existing
/// ancestor directory. A directory may be reached through a symlink; a file
/// must be regular, and SQLite refuses symlinks anywhere in its path.
fn status(path: &Path, directory: bool) -> &'static str {
    if !directory && path.ancestors().skip(1).any(Path::is_symlink) {
        return "not-writable";
    }
    let metadata = if directory {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    };
    match metadata {
        Ok(metadata) if directory && !metadata.is_dir() => "not-a-directory",
        Ok(metadata) if !directory && !metadata.is_file() => "not-a-file",
        Ok(_) => {
            if directory {
                if allowed(path, libc::W_OK | libc::X_OK) {
                    "writable"
                } else {
                    "not-writable"
                }
            } else {
                // SQLite opens the tuning history in WAL mode, which needs
                // write and search access on the parent directory for sidecars.
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                if allowed(path, libc::R_OK | libc::W_OK)
                    && allowed(parent, libc::W_OK | libc::X_OK)
                {
                    "writable"
                } else {
                    "not-writable"
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for ancestor in path.ancestors().skip(1) {
                // A bare relative name's parent is the current directory.
                let ancestor = if ancestor.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    ancestor
                };
                match std::fs::metadata(ancestor) {
                    Ok(metadata) => {
                        return if metadata.is_dir() && allowed(ancestor, libc::W_OK | libc::X_OK) {
                            "creatable"
                        } else {
                            "not-writable"
                        };
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => break,
                }
            }
            "not-writable"
        }
        Err(_) => "not-writable",
    }
}

fn directory(role: &'static str, path: Option<PathBuf>, is_directory: bool) -> Directory {
    Directory {
        role,
        path: path
            .as_ref()
            .map(|path| crate::results::tagged(path.as_os_str().as_bytes())),
        status: path
            .as_deref()
            .map_or("unavailable", |path| status(path, is_directory)),
        shown: path,
    }
}

fn directories() -> Vec<Directory> {
    let runtime = match crate::user_dirs::runtime_dir() {
        Some(path) => directory("runtime", Some(path), true),
        None => Directory {
            role: "runtime",
            path: None,
            status: "unset",
            shown: None,
        },
    };
    let tuning_disabled =
        std::env::var_os("SYQ_TUNING_CACHE").is_some_and(|value| value.is_empty());
    let tuning = |role, path: Option<PathBuf>, disabled: bool| {
        if disabled {
            Directory {
                role,
                path: None,
                status: "disabled",
                shown: None,
            }
        } else {
            directory(role, path, false)
        }
    };
    vec![
        directory("temp", Some(std::env::temp_dir()), true),
        runtime,
        directory(
            "cache",
            crate::user_dirs::cache_dir().map(|cache| cache.join("syq")),
            true,
        ),
        tuning(
            "tuning-history",
            crate::tune::history::path(),
            tuning_disabled
                || std::env::var_os("SYQ_TUNING_HISTORY").is_some_and(|value| value.is_empty()),
        ),
    ]
}

/// The `ssh` that syq would run, found on `PATH` as `execvp` finds it: a
/// relative entry is relative to the current directory, and an empty one
/// is the current directory.
fn ssh() -> Ssh {
    let paths = std::env::var_os("PATH").unwrap_or_else(|| {
        // execvp uses its libc's default search path when PATH is absent.
        if cfg!(target_env = "musl") {
            "/usr/local/bin:/bin:/usr/bin"
        } else if cfg!(target_os = "macos") {
            "/usr/bin:/bin"
        } else {
            "/bin:/usr/bin"
        }
        .into()
    });
    let shown = std::env::split_paths(&paths)
        .map(|directory| {
            if directory.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                directory
            }
            .join("ssh")
        })
        .find(|candidate| candidate.is_file() && allowed(candidate, libc::X_OK));
    let agent = match std::env::var_os(crate::agent_socket::VARIABLE) {
        Some(socket) if !socket.is_empty() => {
            if crate::agent_socket::accepts_connections(Path::new(&socket)) {
                "reachable"
            } else {
                "unreachable"
            }
        }
        _ => "unset",
    };
    Ssh {
        path: shown
            .as_ref()
            .map(|path| crate::results::tagged(path.as_os_str().as_bytes())),
        agent,
        shown,
    }
}

/// Describe the filesystem a directory is on.
fn inspect_path(path: &Path) -> Result<PathReport> {
    let c_path = CString::new(path.as_os_str().as_bytes()).context("path holds a NUL byte")?;
    let directory = crate::sys::open_at(
        libc::AT_FDCWD,
        &c_path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK,
        0,
    )?;
    let space = space(&directory)?;
    let profile = syq_rooted::fs_caps::profile(&directory);
    let (filesystem, network, is_virtual) = filesystem(&directory)?;
    let (clones, sparse_files) = shortcuts(&filesystem);
    let hard_links = hard_link_support(&filesystem, is_virtual, profile);
    let atomic_replace = if !is_virtual && profile.exchange {
        "yes"
    } else {
        "no"
    };
    Ok(PathReport {
        path: crate::results::tagged(path.as_os_str().as_bytes()),
        filesystem,
        network,
        read_only: space.read_only,
        free_bytes: space.free,
        total_bytes: space.total,
        clones: if is_virtual { "no" } else { clones },
        sparse_files: if is_virtual { "no" } else { sparse_files },
        hard_links,
        atomic_replace,
        shown: path.to_owned(),
        is_virtual,
    })
}

fn hard_link_support(kind: &str, is_virtual: bool, profile: crate::fsops::Profile) -> &'static str {
    match kind {
        "bpf" => "yes", // bpffs can give a pinned object another name.
        "proc" | "sysfs" => "no",
        "hfs" if cfg!(target_os = "linux") => "no", // Classic HFS, not HFS+.
        _ if is_virtual => "unknown",
        _ if !profile.hard_links => "no",
        // On Linux an audited rename handler alone says nothing about links.
        // On macOS the volume advertises its hard-link capability directly.
        _ if profile.link_counts_trusted || (cfg!(target_os = "macos") && profile.audited) => "yes",
        _ => "unknown",
    }
}

struct Space {
    free: u64,
    total: u64,
    read_only: bool,
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)] // Narrower on 32-bit targets.
fn space(directory: &File) -> std::io::Result<Space> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: fstatvfs writes only into the local structure.
    crate::sys::retry_zero(|| unsafe {
        libc::fstatvfs(directory.as_raw_fd(), stats.as_mut_ptr())
    })?;
    let stats = unsafe { stats.assume_init() };
    let unit = if stats.f_frsize > 0 {
        stats.f_frsize
    } else {
        stats.f_bsize
    } as u64;
    Ok(Space {
        free: (stats.f_bavail as u64).saturating_mul(unit),
        total: (stats.f_blocks as u64).saturating_mul(unit),
        read_only: stats.f_flag & libc::ST_RDONLY != 0,
    })
}

/// macOS `statvfs` counts blocks in 32 bits, too few for large volumes, so
/// read `statfs`.
#[cfg(target_os = "macos")]
fn space(directory: &File) -> std::io::Result<Space> {
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: fstatfs writes only into the local structure.
    crate::sys::retry_zero(|| unsafe { libc::fstatfs(directory.as_raw_fd(), stats.as_mut_ptr()) })?;
    let stats = unsafe { stats.assume_init() };
    let unit = u64::from(stats.f_bsize);
    Ok(Space {
        free: stats.f_bavail.saturating_mul(unit),
        total: stats.f_blocks.saturating_mul(unit),
        read_only: stats.f_flags & libc::MNT_RDONLY as u32 != 0,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn space(_directory: &File) -> std::io::Result<Space> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Linux filesystems the kernel provides for its own information, by type
/// number (`linux/magic.h`).
#[cfg(target_os = "linux")]
const VIRTUAL_FILESYSTEMS: [(u32, &str); 16] = [
    (0x9fa0, "proc"),
    (0x6265_6572, "sysfs"),
    (0x1cd1, "devpts"),
    (0x0027_e0eb, "cgroup"),
    (0x6367_7270, "cgroup2"),
    (0x6462_6720, "debugfs"),
    (0x7472_6163, "tracefs"),
    (0x7363_6673, "securityfs"),
    (0xcafe_4a11, "bpf"),
    (0x6165_676c, "pstore"),
    (0x6265_6570, "configfs"),
    (0xde5e_81e4, "efivarfs"),
    (0x1980_0202, "mqueue"),
    (0x4249_4e4d, "binfmt_misc"),
    (0x6e73_6673, "nsfs"),
    (0xf97c_ff8c, "selinuxfs"),
];

/// The filesystem's type name, whether it is a network filesystem when
/// syq knows, and whether the kernel provides it for its own information.
#[cfg(target_os = "linux")]
fn filesystem(directory: &File) -> std::io::Result<(String, Option<bool>, bool)> {
    Ok(linux_filesystem(
        crate::fsops::file_system_of(directory)?.magic(),
    ))
}

#[cfg(target_os = "linux")]
fn linux_filesystem(magic: u32) -> (String, Option<bool>, bool) {
    if let Some((_, name)) = VIRTUAL_FILESYSTEMS
        .iter()
        .find(|(known, _)| *known == magic)
    {
        return ((*name).to_owned(), Some(false), true);
    }
    let facts = syq_rooted::fs_caps::type_facts(magic);
    let name = if magic == 0x4244 {
        "hfs".to_owned()
    } else if facts.kind == syq_rooted::fs_caps::UNKNOWN_TYPE.kind {
        format!("type {magic:#x}")
    } else {
        facts.kind.to_owned()
    };
    let network = match magic {
        // FUSE (including fuseblk like ntfs-3g and virtiofs), 9p, overlayfs,
        // and vboxsf can sit over either local or remote storage, so omit
        // `network` rather than guessing from the tuning heuristic.
        x if x == syq_rooted::fs_caps::FUSE_SUPER_MAGIC
            || x == libc::OVERLAYFS_SUPER_MAGIC as u32
            || x == 0x0102_1997
            || x == 0x786f_4256 =>
        {
            None
        }
        // Known network/clustered filesystems whose tuning table entry leaves
        // `network: false`: AFS (both magics), Coda, OCFS2, and GFS2.
        0x6b41_4653 | 0x5346_414f | 0x7375_7245 | 0x7461_636f | 0x0116_1970 => Some(true),
        _ if facts.magic != 0 => Some(facts.network),
        _ => None,
    };
    (name, network, false)
}

#[cfg(target_os = "macos")]
fn filesystem(directory: &File) -> std::io::Result<(String, Option<bool>, bool)> {
    let filesystem = crate::fsops::file_system_of(directory)?;
    let kind = String::from_utf8_lossy(filesystem.kind()).into_owned();
    let is_virtual = kind == "devfs";
    Ok((kind, Some(filesystem.is_network()), is_virtual))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn filesystem(_directory: &File) -> std::io::Result<(String, Option<bool>, bool)> {
    Ok(("unknown".to_owned(), None, false))
}

/// Whether copies on a filesystem of this kind can share data between files
/// (clones, or reflinks) and keep holes in sparse files. XFS and ZFS clone
/// only when formatted or configured to.
fn shortcuts(kind: &str) -> (&'static str, &'static str) {
    let clones = match kind {
        "btrfs" | "apfs" => "yes",
        "xfs" | "zfs" => "possible",
        "ext" | "tmpfs" | "fat" | "exfat" | "msdos" | "hfs" | "ntfs3" | "f2fs" => "no",
        _ => "unknown",
    };
    let sparse_files = match kind {
        "ext" | "xfs" | "btrfs" | "zfs" | "tmpfs" | "f2fs" | "ntfs3" | "apfs" => "yes",
        "fat" | "exfat" | "msdos" | "hfs" => "no",
        _ => "unknown",
    };
    (clones, sparse_files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_distinguish_writable_creatable_and_blocked_paths() {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        assert_eq!(status(root, true), "writable");
        assert_eq!(status(&root.join("missing/deeper"), true), "creatable");
        std::fs::write(root.join("file"), b"").unwrap();
        assert_eq!(status(&root.join("file"), true), "not-a-directory");
        assert_eq!(status(&root.join("file"), false), "writable");
        assert_eq!(status(&root.join("file/below"), false), "not-writable");
        // The tuning history must be a regular file, never followed through
        // a symlink.
        assert_eq!(status(root, false), "not-a-file");
        std::os::unix::fs::symlink(root.join("file"), root.join("link")).unwrap();
        assert_eq!(status(&root.join("link"), false), "not-a-file");
        assert_eq!(status(&root.join("link"), true), "not-a-directory");
        std::os::unix::fs::symlink(root, root.join("directory-link")).unwrap();
        assert_eq!(status(&root.join("directory-link"), true), "writable");
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let locked = root.join("locked");
            std::fs::create_dir(&locked).unwrap();
            let db = locked.join("tuning.db");
            std::fs::write(&db, b"").unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
            assert_eq!(status(&locked, true), "not-writable");
            assert_eq!(status(&locked.join("cache/syq"), true), "not-writable");
            // A writable SQLite file in a read-only directory cannot create
            // WAL sidecar files, so report it as not-writable.
            assert_eq!(status(&db, false), "not-writable");
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(status(&db, false), "writable");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_filesystem_omits_ambiguous_network_and_marks_afs_network() {
        assert_eq!(
            linux_filesystem(syq_rooted::fs_caps::FUSE_SUPER_MAGIC).1,
            None
        );
        assert_eq!(linux_filesystem(libc::OVERLAYFS_SUPER_MAGIC as u32).1, None);
        assert_eq!(linux_filesystem(0x6b41_4653).1, Some(true));
        assert_eq!(linux_filesystem(0x5346_414f).1, Some(true));
        assert_eq!(
            linux_filesystem(syq_rooted::fs_caps::NFS_SUPER_MAGIC).1,
            Some(true)
        );
        assert_eq!(
            linux_filesystem(syq_rooted::fs_caps::XFS_SUPER_MAGIC).1,
            Some(false)
        );
    }

    #[test]
    fn report_serializes_every_section() {
        let temp = crate::test_support::tempdir().unwrap();
        let report = Report::gather(Some(inspect_path(temp.path()).unwrap()));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema"], "syq.doctor");
        assert_eq!(json["schema_version"], 1);
        assert!(json["system"]["cpus"].as_u64().unwrap() >= 1);
        assert!(json["path"]["total_bytes"].as_u64().unwrap() > 0);
        assert_eq!(json["directories"].as_array().unwrap().len(), 4);
        assert_eq!(cfg!(target_os = "linux"), json.get("kernel").is_some());
        let lines = report.lines();
        assert!(lines[0].starts_with("syq "), "{lines:?}");
        assert!(lines.iter().any(|line| line.starts_with("Filesystem ")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_filesystems_describe_their_special_entries() {
        let proc = inspect_path(Path::new("/proc")).unwrap();
        assert_eq!(proc.filesystem, "proc");
        assert!(proc.is_virtual);
        for feature in [
            proc.clones,
            proc.sparse_files,
            proc.hard_links,
            proc.atomic_replace,
        ] {
            assert_eq!(feature, "no");
        }
        let report = Report::gather(Some(proc));
        assert!(report.notes.iter().any(|note| note
            .message
            .contains("which entries can be read or written")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hard_links_follow_link_support_independently_of_rename_support() {
        let audited = crate::fsops::Profile {
            audited: true,
            ..crate::fsops::Profile::CONSERVATIVE
        };
        for (magic, kind, expected) in [
            (0x6265_6572, "sysfs", "no"),
            (0xcafe_4a11, "bpf", "yes"),
            (0x4244, "hfs", "no"),
            (0x482b, "type 0x482b", "unknown"),
        ] {
            let (filesystem, _, is_virtual) = linux_filesystem(magic);
            assert_eq!(filesystem, kind);
            assert_eq!(
                hard_link_support(&filesystem, is_virtual, audited),
                expected
            );
        }
    }

    #[test]
    fn shortcuts_follow_the_filesystem_kind() {
        assert_eq!(shortcuts("btrfs"), ("yes", "yes"));
        assert_eq!(shortcuts("xfs"), ("possible", "yes"));
        assert_eq!(shortcuts("exfat"), ("no", "no"));
        assert_eq!(shortcuts("type 0x1234"), ("unknown", "unknown"));
    }
}
