//! One measured copy: prepare the trees, run the program, check the result.

use crate::far::Far;
use crate::fuse::{now, Load, Mounted};
use crate::model::{Change, Spec, KINDS};
use crate::tree::{pattern, FileSet, Tree};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn number(value: &Value, default: f64) -> f64 {
    value.as_f64().unwrap_or(default)
}

/// A volume's timing from its JSON description; times there are in
/// milliseconds, rates per second.
fn spec(volume: &Value, seed: u64) -> Spec {
    let millisecond = 1e6;
    let mut latency = [number(&volume["latency_ms"], 0.0) * millisecond; KINDS.len()];
    for (kind, name) in KINDS {
        if let Some(time) = volume["latency_ms_for"][name].as_f64() {
            latency[kind as usize] = time * millisecond;
        }
    }
    let channels = |value: &Value| value.as_u64().map_or(usize::MAX, |n| n as usize);
    let per = |rate: &Value, scale: f64| rate.as_f64().map_or(0.0, |rate| 1e9 / (rate * scale));
    let normal = channels(&volume["channels"]);
    Spec {
        latency,
        jitter: number(&volume["jitter"], 0.0),
        slow_share: number(&volume["slow_share"], 0.0),
        slow_factor: number(&volume["slow_factor"], 1.0),
        channels: normal,
        shared_request: per(&volume["requests_per_second"], 1.0),
        shared_byte: per(&volume["megabytes_per_second"], 1e6),
        crowd_from: number(&volume["crowd_from"], f64::INFINITY),
        crowd_loss: number(&volume["crowd_loss"], 0.0),
        schedule: volume["schedule"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|change| Change {
                at: (number(&change["at_s"], 0.0) * 1e9) as u64,
                speed: number(&change["speed"], 1.0),
                shared_speed: number(&change["shared_speed"], 1.0),
                channels: match &change["channels"] {
                    Value::Null => normal,
                    count => channels(count),
                },
            })
            .collect(),
        seed,
    }
}

/// Where a copy reads or writes: storage this program serves, the far
/// machine, or plain memory.
struct Place {
    path: PathBuf,
    mount: Option<(Mounted, Spec)>,
    nfs: bool,
}

impl Place {
    /// `version` fills it with that version of the files; without one the
    /// place is a directory that does not exist yet.
    fn new(
        path: PathBuf,
        volume: &Value,
        files: &FileSet,
        version: Option<u64>,
    ) -> io::Result<Self> {
        if volume.is_null() || volume["far"].is_string() {
            if let Some(version) = version {
                write_files(&path, files, version)?;
            }
            return Ok(Self {
                path,
                mount: None,
                nfs: volume["far"] == "nfs",
            });
        }
        let mut tree = Tree::new();
        if let Some(version) = version {
            tree.fill(files, version);
        }
        let seed = volume["seed"].as_u64().unwrap_or(1);
        let mount = Mounted::new(&path, tree, volume["disk"].as_u64())?;
        Ok(Self {
            path,
            mount: Some((mount, spec(volume, seed))),
            nfs: false,
        })
    }

    fn start(&self, at: u64) {
        if let Some((mount, spec)) = &self.mount {
            mount.start(spec.clone(), at);
        }
    }

    fn stop(&self, elapsed: u64) -> Value {
        self.mount
            .as_ref()
            .map_or(Value::Null, |(mount, _)| load(&mount.stop(), elapsed))
    }
}

fn load(load: &Load, elapsed: u64) -> Value {
    let requests: serde_json::Map<String, Value> = KINDS
        .iter()
        .map(|&(kind, name)| (name.to_owned(), json!(load.requests[kind as usize])))
        .collect();
    json!({
        "requests": requests,
        "bytes_read": load.read,
        "bytes_written": load.written,
        "most_outstanding": load.most_outstanding,
        "mean_outstanding": load.request_nanoseconds as f64 / elapsed.max(1) as f64,
    })
}

fn write_files(path: &Path, files: &FileSet, version: u64) -> io::Result<()> {
    let mut buffer = vec![0; 1 << 20];
    let mut directory = String::new();
    for index in 0..files.count() {
        let file = files.file(index, version);
        if file.directory != directory {
            fs::create_dir_all(path.join(&file.directory))?;
            directory.clone_from(&file.directory);
        }
        let mut out = fs::File::create(path.join(&file.directory).join(&file.name))?;
        let mut at = 0;
        while at < file.size {
            let part = (file.size - at).min(buffer.len() as u64) as usize;
            pattern(file.seed, at, &mut buffer[..part]);
            out.write_all(&buffer[..part])?;
            at += part as u64;
        }
        let modified = std::time::UNIX_EPOCH
            + Duration::from_secs(file.modified.0)
            + Duration::from_nanos(u64::from(file.modified.1));
        out.set_modified(modified)?;
    }
    Ok(())
}

/// Files whose contents or modification time are not the copied version's,
/// and entries that should not be there.
fn verify(path: &Path, files: &FileSet, version: u64) -> io::Result<(u64, u64)> {
    let (mut wrong, mut found) = (0, 0);
    let (mut expected, mut bytes) = (Vec::new(), Vec::new());
    for index in 0..files.count() {
        let file = files.file(index, version);
        let mut right = || -> io::Result<bool> {
            let mut copied = fs::File::open(path.join(&file.directory).join(&file.name))?;
            let metadata = copied.metadata()?;
            expected.resize(file.size as usize, 0);
            pattern(file.seed, 0, &mut expected);
            bytes.resize(metadata.len() as usize, 0);
            copied.read_exact(&mut bytes)?;
            Ok(bytes == expected && metadata.mtime() as u64 == file.modified.0)
        };
        wrong += u64::from(!right().unwrap_or(false));
    }
    // A failed copy may not have created the destination.
    for directory in fs::read_dir(path).into_iter().flatten() {
        let directory = directory?.path();
        found += if directory.is_dir() {
            fs::read_dir(directory)?.count() as u64
        } else {
            1
        };
    }
    Ok((wrong, found.saturating_sub(files.count())))
}

/// Notes when each file reaches its final name, as a user would see it.
struct Arrivals {
    times: Arc<Mutex<(Vec<Option<u64>>, bool)>>,
    /// Closing the pipe's other end stops the thread.
    running: io::PipeWriter,
    thread: std::thread::JoinHandle<()>,
}

impl Arrivals {
    fn watch(root: &Path, files: &FileSet) -> io::Result<Self> {
        // SAFETY: a new descriptor, owned from here.
        let inotify = unsafe {
            let fd = libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        let names: HashMap<Vec<u8>, usize> = (0..files.count())
            .map(|index| (files.file(index, 0).name.into_bytes(), index as usize))
            .collect();
        let times = Arc::new(Mutex::new((vec![None; names.len()], true)));
        let (stopped, running) = io::pipe()?;
        let mut watcher = Watcher {
            inotify,
            directories: HashMap::new(),
            names,
            times: times.clone(),
        };
        // The destination may not exist yet, so its parent is watched too.
        watcher.add(root.parent().unwrap(), false);
        watcher.add(root, true);
        let thread = std::thread::spawn(move || while watcher.wait(&stopped) {});
        Ok(Self {
            times,
            running,
            thread,
        })
    }

    /// Nanoseconds from `start` until each percent of the files had arrived.
    fn finish(self, start: u64) -> Value {
        drop(self.running);
        let _ = self.thread.join();
        let (times, complete) = &*self.times.lock().unwrap();
        let mut arrived: Vec<u64> = times
            .iter()
            .flatten()
            .map(|at| at.saturating_sub(start))
            .collect();
        arrived.sort_unstable();
        if !complete || arrived.is_empty() {
            return Value::Null;
        }
        let last = arrived.len() - 1;
        (0..=100)
            .map(|percent| json!(arrived[(last * percent).div_ceil(100)] as f64 / 1e9))
            .collect()
    }
}

struct Watcher {
    inotify: OwnedFd,
    directories: HashMap<i32, PathBuf>,
    names: HashMap<Vec<u8>, usize>,
    times: Arc<Mutex<(Vec<Option<u64>>, bool)>>,
}

impl Watcher {
    fn add(&mut self, directory: &Path, inside: bool) {
        let path = std::ffi::CString::new(directory.as_os_str().as_bytes()).unwrap();
        let mask = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE | libc::IN_ONLYDIR;
        // SAFETY: a NUL-terminated path that outlives the call.
        let watch =
            unsafe { libc::inotify_add_watch(self.inotify.as_raw_fd(), path.as_ptr(), mask) };
        if watch < 0 {
            return;
        }
        self.directories.insert(watch, directory.to_owned());
        if !inside {
            return;
        }
        // Whatever was created before the watch raises no event.
        for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                self.add(&entry.path(), true);
            }
        }
    }

    /// Note what arrives next. False once `stopped` has closed.
    fn wait(&mut self, stopped: &io::PipeReader) -> bool {
        let mut ready = [self.inotify.as_raw_fd(), stopped.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: two valid descriptor entries.
        unsafe { libc::poll(ready.as_mut_ptr(), 2, -1) };
        self.read();
        ready[1].revents == 0
    }

    fn read(&mut self) {
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            // SAFETY: the buffer is writable for its length.
            let count = unsafe {
                libc::read(
                    self.inotify.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if count <= 0 {
                return;
            }
            let at = now();
            let mut events = &buffer[..count as usize];
            while events.len() >= 16 {
                let field = |at: usize| u32::from_ne_bytes(events[at..at + 4].try_into().unwrap());
                let (watch, mask, length) = (field(0) as i32, field(4), field(12) as usize);
                let name = events[16..16 + length].split(|&b| b == 0).next().unwrap();
                let name = name.to_vec();
                events = &events[16 + length..];
                self.note(watch, mask, &name, at);
            }
        }
    }

    fn note(&mut self, watch: i32, mask: u32, name: &[u8], at: u64) {
        if mask & libc::IN_Q_OVERFLOW != 0 {
            self.times.lock().unwrap().1 = false;
        } else if mask & libc::IN_ISDIR != 0 {
            if let Some(parent) = self.directories.get(&watch) {
                let path = parent.join(std::ffi::OsStr::from_bytes(name));
                self.add(&path, true);
            }
        } else if let Some(&index) = self.names.get(name) {
            self.times.lock().unwrap().0[index] = Some(at);
        }
    }
}

/// The most resident memory and the CPU time of the program and of the
/// processes it started, which each reported as it ended.
fn costs(file: &Path) -> Value {
    let harness = std::process::id().to_string();
    let mut costs: HashMap<&str, (u64, f64)> = HashMap::new();
    for line in fs::read_to_string(file).unwrap_or_default().lines() {
        let mut fields = line.split(' ');
        let role = if fields.next() == Some(&harness) {
            "coordinator"
        } else {
            "receiver"
        };
        let mut next = || fields.next().and_then(|field| field.parse::<f64>().ok());
        let cost = costs.entry(role).or_default();
        cost.0 = cost.0.max(next().unwrap_or(0.0) as u64);
        cost.1 += next().unwrap_or(0.0);
    }
    costs
        .into_iter()
        .map(|(role, (peak, cpu))| (role.to_owned(), json!({"peak_kb": peak, "cpu_s": cpu})))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn wait(child: &std::process::Child, limit: Duration) -> io::Result<bool> {
    // SAFETY: plain system calls; the descriptor is owned from here.
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32;
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedFd::from_raw_fd(fd);
        let mut ready = libc::pollfd {
            fd: process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        Ok(libc::poll(&mut ready, 1, limit.as_millis() as i32) > 0)
    }
}

/// Connections this machine's listeners have refused because their queue of
/// unaccepted ones was full. TCP retries each after a second.
fn refused_connections() -> u64 {
    let counters = fs::read_to_string("/proc/net/netstat").unwrap_or_default();
    let mut lines = counters
        .lines()
        .filter_map(|line| line.strip_prefix("TcpExt: "))
        .map(str::split_whitespace);
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return 0;
    };
    names
        .zip(values)
        .find(|(name, _)| *name == "ListenOverflows")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0)
}

/// Show programs a machine with this much free memory. syq limits its
/// workers by it, and the virtual machine really has far less.
fn show_memory(work: &Path, gigabytes: f64) -> io::Result<()> {
    let _ = crate::unmount(Path::new("/proc/meminfo"));
    let kilobytes = (gigabytes * 1024.0 * 1024.0) as u64;
    let shown: String = fs::read_to_string("/proc/meminfo")?
        .lines()
        .map(|line| match line.split_once(':') {
            Some((name @ ("MemTotal" | "MemFree" | "MemAvailable"), _)) => {
                format!("{name}: {kilobytes} kB\n")
            }
            _ => format!("{line}\n"),
        })
        .collect();
    let file = work.join("meminfo");
    fs::write(&file, shown)?;
    crate::bind(&file, Path::new("/proc/meminfo"))
}

/// Run one case under `work`, a directory only this harness uses.
pub fn measure(case: &Value, work: &Path, traces: &Path) -> io::Result<Value> {
    let groups: Vec<(u64, u64)> = case["files"]["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|group| {
            (
                group[0].as_u64().unwrap_or(0),
                group[1].as_u64().unwrap_or(0),
            )
        })
        .collect();
    let files = FileSet::new(
        &groups,
        case["files"]["per_directory"].as_u64().unwrap_or(64),
        case["files"]["seed"].as_u64().unwrap_or(1),
    );
    let version = case["version"].as_u64().unwrap_or(1);
    let place = work.join("case");
    fs::create_dir_all(place.join("target"))?;
    let source = Place::new(place.join("source"), &case["source"], &files, Some(version))?;
    let update = case["update"] == true;
    let destination = Place::new(
        place.join("target/destination"),
        &case["destination"],
        &files,
        update.then(|| version - 1),
    )?;
    let far = match &case["link"] {
        Value::Null => None,
        link => {
            // NFS serves the directory above, so that a copy can create its
            // destination there.
            let export = [&source, &destination]
                .into_iter()
                .find(|place| place.nfs)
                .map(|place| place.path.parent().unwrap());
            let ssh = [&case["source"], &case["destination"]]
                .iter()
                .any(|place| place["far"] == "ssh");
            let far = Far::new(link, export, ssh, work)?;
            if export.is_some() {
                far.mount_nfs(&work.join("nfs"))?;
            }
            Some(far)
        }
    };
    let home = work.join("home");
    fs::create_dir_all(&home)?;
    let history = work.join(format!(
        "history-{}.sqlite",
        case["history"].as_str().unwrap_or("none")
    ));
    if case["history"].is_null() {
        for end in ["", "-wal", "-shm"] {
            let _ = fs::remove_file(format!("{}{end}", history.display()));
        }
    }
    let program = case["program"].as_str().unwrap_or_default();
    let seen = |place: &Place| match (place.nfs, place.path.file_name()) {
        (true, Some(name)) => work.join("nfs").join(name),
        _ => place.path.clone(),
    };
    let place_name = |argument: &str| {
        argument
            .replace("{source}", &seen(&source).display().to_string())
            .replace("{destination}", &seen(&destination).display().to_string())
            .replace("{program}", program)
    };
    let environment = |command: &mut Command| {
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &home)
            .env("TMPDIR", work)
            .env("SYQ_TUNING_HISTORY", &history);
        for (name, value) in case["environment"].as_object().into_iter().flatten() {
            command.env(name, value.as_str().unwrap_or_default());
        }
        if let Some(preload) = case["preload"].as_str() {
            command.env("LD_PRELOAD", preload).env(
                "WIND_TUNNEL_CPUS",
                case["cpus"].as_u64().unwrap_or(16).to_string(),
            );
        }
    };
    let cost_file = work.join("costs");
    fs::write(&cost_file, "")?;
    let mut command = Command::new(program);
    environment(&mut command);
    command
        .env("WIND_TUNNEL_COSTS", &cost_file)
        .args(
            case["arguments"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|argument| argument.as_str().map(place_name)),
        )
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(fs::File::create(work.join("stdout"))?)
        .stderr(fs::File::create(work.join("stderr"))?);
    show_memory(work, number(&case["memory_gb"], 64.0))?;
    let arrivals = Arrivals::watch(&destination.path, &files)?;
    let refused = refused_connections();
    let started = now();
    source.start(started);
    destination.start(started);
    if let Some(far) = &far {
        far.start_schedule(started);
    }
    let mut child = command.spawn()?;
    let limit = Duration::from_secs_f64(number(&case["limit_s"], 600.0));
    let ended = wait(&child, limit)?;
    let elapsed = now() - started;
    if !ended {
        // SAFETY: the group this harness created for its own child.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    }
    let status = child.wait()?;
    let (source_load, destination_load) = (source.stop(elapsed), destination.stop(elapsed));
    let arrived = arrivals.finish(started);
    let (wrong, extra) = verify(&destination.path, &files, version)?;
    let correct = ended && status.success() && wrong == 0 && extra == 0;
    let text = |name: &str| {
        let bytes = fs::read(work.join(name)).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let skip = text.chars().count().saturating_sub(2000);
        text.chars().skip(skip).collect::<String>()
    };
    if let Some(trace) = case["trace"].as_str() {
        let mut export = Command::new(program);
        environment(&mut export);
        let output = export
            .args(["tuning-cache", "export"])
            .stdin(Stdio::null())
            .output()?;
        fs::write(traces.join(trace), output.stdout)?;
    }
    let mut result = json!({
        "id": case["id"],
        "elapsed_s": elapsed as f64 / 1e9,
        "correct": correct,
        "files": files.count(),
        "bytes": files.bytes(),
        "arrived_s": arrived,
        "costs": costs(&cost_file),
        "refused_connections": refused_connections() - refused,
        "source": source_load,
        "destination": destination_load,
    });
    if !correct {
        result["failure"] = json!({
            "status": status.to_string(),
            "timed_out": !ended,
            "wrong_files": wrong,
            "extra_entries": extra,
        });
    }
    if !correct || case["keep_output"] == true {
        result["output"] = json!({"stdout": text("stdout"), "stderr": text("stderr")});
    }
    if far.is_some() {
        let _ = crate::unmount(&work.join("nfs"));
    }
    drop((far, source, destination));
    fs::remove_dir_all(&place)?;
    Ok(result)
}
