//! One measured copy: prepare the trees, run the program, check the result.

use crate::far::Far;
use crate::fuse::{now, Load, Mounted, Timing};
use crate::model::{Change, Spec, KINDS};
use crate::tree::{pattern, FileSet, Tree};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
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

/// A volume's timing from its JSON description.
fn timing(volume: &Value) -> Timing {
    let seed = volume["seed"].as_u64().unwrap_or(1);
    match &volume["rules"] {
        Value::Null => Timing::Model(spec(volume, seed)),
        rules => Timing::Rules(rules.clone(), seed),
    }
}

fn spec(volume: &Value, seed: u64) -> Spec {
    let channels = |value: &Value| value.as_u64().map_or(usize::MAX, |n| n as usize);
    let per = |rate: &Value, scale: f64| rate.as_f64().map_or(0.0, |rate| 1e9 / (rate * scale));
    let normal = channels(&volume["channels"]);
    Spec {
        latency: number(&volume["latency_ms"], 0.0) * 1e6,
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
    mount: Option<(Mounted, Timing)>,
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
        virtual_time: bool,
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
        let mount = Mounted::new(&path, tree, volume["disk"].as_u64(), virtual_time)?;
        Ok(Self {
            path,
            mount: Some((mount, timing(volume))),
            nfs: false,
        })
    }

    fn start(&self, at: u64) {
        if let Some((mount, timing)) = &self.mount {
            mount.start(timing, at);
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

/// Files that are not the copied version's regular file with its contents and
/// modification time, and entries that should not be there.
fn verify(path: &Path, files: &FileSet, version: u64) -> io::Result<(u64, u64)> {
    let (mut wrong, mut extra) = (0, 0);
    let (mut directories, mut names) = (HashSet::new(), HashSet::new());
    let (mut expected, mut bytes) = (vec![0; 1 << 20], vec![0; 1 << 20]);
    if !fs::symlink_metadata(path).is_ok_and(|root| root.is_dir()) {
        return Ok((files.count(), 0));
    }
    for index in 0..files.count() {
        let file = files.file(index, version);
        let name = Path::new(&file.directory).join(&file.name);
        let mut right = || -> io::Result<bool> {
            // Look before opening: that would follow a link and wait for a pipe.
            let metadata = fs::symlink_metadata(path.join(&name))?;
            let modified = (metadata.mtime() as u64, metadata.mtime_nsec() as u32);
            if !metadata.is_file() || metadata.len() != file.size || modified != file.modified {
                return Ok(false);
            }
            let mut copied = fs::File::open(path.join(&name))?;
            let mut at = 0;
            while at < file.size {
                let part = (file.size - at).min(bytes.len() as u64) as usize;
                pattern(file.seed, at, &mut expected[..part]);
                copied.read_exact(&mut bytes[..part])?;
                if bytes[..part] != expected[..part] {
                    return Ok(false);
                }
                at += part as u64;
            }
            Ok(true)
        };
        wrong += u64::from(!right().unwrap_or(false));
        directories.insert(PathBuf::from(file.directory));
        names.insert(name);
    }
    let mut unread = vec![PathBuf::new()];
    while let Some(directory) = unread.pop() {
        for entry in fs::read_dir(path.join(&directory)).into_iter().flatten() {
            let entry = entry?;
            let name = directory.join(entry.file_name());
            let kind = entry.file_type()?;
            extra += u64::from(
                !(kind.is_dir() && directories.contains(&name)
                    || kind.is_file() && names.contains(&name)),
            );
            if kind.is_dir() {
                unread.push(name);
            }
        }
    }
    Ok((wrong, extra))
}

/// Seconds from `start` until each percent of the files had arrived, or
/// nothing if some never did.
fn arrival_curve(times: Vec<Option<u64>>, start: u64) -> Value {
    let mut arrived: Vec<u64> = match times.into_iter().collect() {
        Some(arrived) => arrived,
        None => return Value::Null,
    };
    arrived.sort_unstable();
    let last = arrived.len() - 1;
    (0..=100)
        .map(|percent| {
            let at = arrived[(last * percent).div_ceil(100)];
            json!(at.saturating_sub(start) as f64 / 1e9)
        })
        .collect()
}

/// Notes when each file reaches its final name in a directory of this
/// machine's own, where watching costs the copy nothing.
struct Arrivals {
    times: Arc<Mutex<(Vec<Option<u64>>, bool)>>,
    /// Closing the pipe's other end stops the thread.
    running: io::PipeWriter,
    thread: std::thread::JoinHandle<()>,
}

impl Arrivals {
    fn watch(root: &Path, files: &FileSet) -> io::Result<Self> {
        let mut watcher = Watcher::new(files)?;
        let times = watcher.times.clone();
        let (stopped, running) = io::pipe()?;
        // The destination may not exist yet, so its parent is watched too.
        watcher.watch(root.parent().unwrap());
        watcher.add(root, false);
        let thread = std::thread::spawn(move || while watcher.wait(&stopped) {});
        Ok(Self {
            times,
            running,
            thread,
        })
    }

    /// When each file arrived. None of them count if events were lost.
    fn finish(self) -> Vec<Option<u64>> {
        drop(self.running);
        let _ = self.thread.join();
        let (times, complete) = std::mem::take(&mut *self.times.lock().unwrap());
        if complete {
            times
        } else {
            vec![None; times.len()]
        }
    }
}

struct Watcher {
    inotify: OwnedFd,
    directories: HashMap<i32, PathBuf>,
    names: HashMap<Vec<u8>, usize>,
    times: Arc<Mutex<(Vec<Option<u64>>, bool)>>,
}

impl Watcher {
    fn new(files: &FileSet) -> io::Result<Self> {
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
        Ok(Self {
            inotify,
            directories: HashMap::new(),
            names,
            times,
        })
    }

    fn watch(&mut self, directory: &Path) -> bool {
        let path = std::ffi::CString::new(directory.as_os_str().as_bytes()).unwrap();
        let mask = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE | libc::IN_ONLYDIR;
        // SAFETY: a NUL-terminated path that outlives the call.
        let watch =
            unsafe { libc::inotify_add_watch(self.inotify.as_raw_fd(), path.as_ptr(), mask) };
        if watch >= 0 {
            self.directories.insert(watch, directory.to_owned());
        }
        watch >= 0
    }

    /// Watch a directory and those in it. What a `new` one already holds
    /// arrived just now, before there was a watch to say so.
    fn add(&mut self, directory: &Path, new: bool) {
        if !self.watch(directory) {
            return;
        }
        for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                self.add(&entry.path(), new);
            } else if new {
                if let Some(&index) = self.names.get(entry.file_name().as_bytes()) {
                    self.times.lock().unwrap().0[index].get_or_insert_with(now);
                }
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

/// The trees of one copy, and the far machine if one of them is there.
struct Trees {
    source: Place,
    destination: Place,
    far: Option<Far>,
    /// Where this machine sees what the far one serves over NFS.
    nfs: PathBuf,
}

impl Trees {
    fn new(case: &Value, files: &FileSet, version: u64, work: &Path) -> io::Result<Self> {
        let root = work.join("case");
        fs::create_dir_all(&root)?;
        let update = case["update"] == true;
        let virtual_time = case["virtual"] == true;
        let mut trees = Self {
            source: Place::new(
                root.join("source"),
                &case["source"],
                files,
                Some(version),
                virtual_time,
            )?,
            destination: Place::new(
                root.join("destination"),
                &case["destination"],
                files,
                update.then(|| version - 1),
                virtual_time,
            )?,
            far: None,
            nfs: work.join("nfs"),
        };
        if !case["link"].is_null() {
            let ssh = [&case["source"], &case["destination"]]
                .iter()
                .any(|place| place["far"] == "ssh");
            let nfs = trees.source.nfs || trees.destination.nfs;
            let environment = disguise(case, work);
            let far = Far::new(
                &case["link"],
                nfs.then_some(&root),
                ssh.then_some(&environment),
                work,
            )?;
            if nfs {
                far.mount_nfs(&trees.nfs)?;
            }
            trees.far = Some(far);
        }
        Ok(trees)
    }

    /// Where the program finds a tree.
    fn seen(&self, place: &Place) -> String {
        let path = if place.nfs {
            self.nfs.join(place.path.file_name().unwrap())
        } else {
            place.path.clone()
        };
        path.display().to_string()
    }

    fn start(&mut self, at: u64) {
        self.source.start(at);
        self.destination.start(at);
        if let Some(far) = &mut self.far {
            far.start_schedule(at);
        }
    }
}

impl Drop for Trees {
    fn drop(&mut self) {
        let _ = crate::unmount(&self.nfs);
    }
}

fn file_set(description: &Value) -> FileSet {
    let number = |value: &Value| value.as_u64().unwrap_or(0);
    if let Some(sizes) = description["in_turn"].as_array() {
        let sizes: Vec<u64> = sizes.iter().map(number).collect();
        return FileSet::in_turn(
            number(&description["count"]),
            &sizes,
            number(&description["seed"]),
        );
    }
    let groups: Vec<(u64, u64)> = (description["groups"].as_array().into_iter().flatten())
        .map(|group| (number(&group[0]), number(&group[1])))
        .collect();
    FileSet::new(
        &groups,
        number(&description["per_directory"]),
        number(&description["seed"]),
    )
}

/// What `preload` needs, in every process of the program on either machine.
fn disguise(case: &Value, work: &Path) -> [(&'static str, String); 4] {
    [
        (
            "LD_PRELOAD",
            case["preload"].as_str().unwrap_or_default().to_owned(),
        ),
        ("WIND_TUNNEL_CPUS", case["cpus"].to_string()),
        ("WIND_TUNNEL_VIRTUAL", case["virtual"].to_string()),
        (
            "WIND_TUNNEL_COSTS",
            work.join("costs").display().to_string(),
        ),
    ]
}

/// The program under test in a clean environment that several copies share.
fn program(case: &Value, work: &Path) -> Command {
    let mut command = Command::new(case["program"].as_str().unwrap_or_default());
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", work.join("home"))
        .env("TMPDIR", work)
        .env("SYQ_TUNING_HISTORY", work.join("history.sqlite"))
        .envs(disguise(case, work))
        .stdin(Stdio::null());
    command
}

/// Run one case under `work`, a directory only this harness uses. When
/// `cleanup` is false, the caller is about to power off the virtual machine
/// and discard the tmpfs anyway.
pub fn measure(case: &Value, work: &Path, traces: &Path, cleanup: bool) -> io::Result<Value> {
    let files = file_set(&case["files"]);
    let version = case["version"].as_u64().unwrap_or(1);
    let mut trees = Trees::new(case, &files, version, work)?;
    fs::create_dir_all(work.join("home"))?;
    show_memory(work, number(&case["memory_gb"], 64.0))?;
    fs::write(work.join("costs"), "")?;
    let arguments = (case["arguments"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .map(|argument| match argument {
            "{source}" => trees.seen(&trees.source),
            "{destination}" => trees.seen(&trees.destination),
            "{program}" => case["program"].as_str().unwrap_or_default().to_owned(),
            _ => argument.to_owned(),
        });
    let mut command = program(case, work);
    command
        .args(arguments)
        .process_group(0)
        .stdout(fs::File::create(work.join("stdout"))?)
        .stderr(fs::File::create(work.join("stderr"))?);

    // Storage this program serves can say itself what arrived and when.
    let watched = match trees.destination.mount {
        None => Some(Arrivals::watch(&trees.destination.path, &files)?),
        Some(_) => None,
    };
    if case["virtual"] == true {
        // Set out on a full second. How long everything before took differs by
        // some hundred nanoseconds, depending on when the host reports that a
        // process ended. The ticks of the kernel's clock would then fall
        // elsewhere in the copy.
        let second = 1_000_000_000;
        std::thread::sleep(Duration::from_nanos(second - now() % second));
    }
    let started = now();
    trees.start(started);
    let destination = &trees.destination;
    let mut child = command.spawn()?;
    let ended = wait(
        &child,
        Duration::from_secs_f64(number(&case["limit_s"], 600.0)),
    )?;
    let elapsed = now() - started;
    if !ended {
        // SAFETY: the group this harness created for its own child.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    }
    let status = child.wait()?;
    let costs = costs(&work.join("costs"));
    let (source_load, destination_load) = (trees.source.stop(elapsed), destination.stop(elapsed));
    let arrived = match (&destination.mount, watched) {
        (Some((mount, _)), _) => mount.arrivals(&files),
        (None, Some(watched)) => watched.finish(),
        (None, None) => unreachable!("a plain destination is watched"),
    };
    let (wrong, extra) = match &destination.mount {
        Some((mount, _)) => mount.verify(&files, version),
        None => verify(&destination.path, &files, version)?,
    };
    if let Some(trace) = case["trace"].as_str() {
        let export = program(case, work)
            .args(["tuning-cache", "export"])
            .output()?;
        fs::write(traces.join(trace), export.stdout)?;
    }
    let correct = ended && status.success() && wrong == 0 && extra == 0;
    if correct && costs["coordinator"].is_null() {
        return Err(io::Error::other(
            "the program ignored the library that shows it the machine described; \
             a static executable does",
        ));
    }
    let mut result = json!({
        "elapsed_s": elapsed as f64 / 1e9,
        "correct": correct,
        "arrived_s": arrival_curve(arrived, started),
        "costs": costs,
        "source": source_load,
        "destination": destination_load,
    });
    if !correct {
        let last = |name: &str| {
            let bytes = fs::read(work.join(name)).unwrap_or_default();
            String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(2000)..]).into_owned()
        };
        result["failure"] = json!({
            "status": status.to_string(),
            "timed_out": !ended,
            "wrong_files": wrong,
            "extra_entries": extra,
            "stdout": last("stdout"),
            "stderr": last("stderr"),
        });
    }
    drop(trees);
    if cleanup {
        fs::remove_dir_all(work.join("case"))?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_beat_the_watch_on_its_new_directory_has_arrived() {
        let program = std::env::current_exe().unwrap();
        let root = program.with_file_name(format!("wind-tunnel-test-{}", std::process::id()));
        let files = FileSet::new(&[(2, 1)], 1, 1);
        write_files(&root, &files, 0).unwrap();
        let mut watcher = Watcher::new(&files).unwrap();
        // This one was there before the copy, and has yet to be replaced.
        watcher.add(&root.join("d0000"), false);
        watcher.add(&root.join("d0001"), true);
        let times = watcher.times.lock().unwrap().0.clone();
        let right = verify(&root, &files, 0).unwrap();
        let other = verify(&root, &files, 1).unwrap();
        std::os::unix::fs::symlink("f0000000", root.join("d0000/extra")).unwrap();
        let more = verify(&root, &files, 0).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let elsewhere = verify(&link, &files, 0).unwrap().0;
        // Opening a pipe would wait for someone to write to it.
        let pipe = root.join("d0001/f0000001");
        fs::remove_file(&pipe).unwrap();
        let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let piped = verify(&root, &files, 0).unwrap().0;
        fs::remove_dir_all(&root).unwrap();
        assert!(times[0].is_none() && times[1].is_some());
        assert_eq!((right, other, more), ((0, 0), (2, 0), (0, 1)));
        assert_eq!((elsewhere, piped), (2, 1));
    }
}
