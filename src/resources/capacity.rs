//! Automatic transfer limits, estimated once before opening data connections.
//! A control helper sends worker counts and can suggest how many bytes to
//! assign per SSH login. Only the smaller endpoint estimates apply.

use serde::{Deserialize, Serialize};

const UNLIMITED: u16 = crate::server::MAX_WORKER_CONNECTIONS as u16;
const COMPACT_MIB: usize = 56;
const FULL_MIB: usize = 128;
const CONTROL_MIB: u64 = 16;
#[cfg(any(target_os = "linux", test))]
const ONE_COMPACT_WORKER: u64 = (COMPACT_MIB as u64 + CONTROL_MIB) << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Capacity {
    /// Zero means there isn't room even for one compact worker. We
    /// still try with one worker, using smaller download buffers.
    memory: u16,
    tasks: u16,
    /// How many workers can keep the usual read and write windows.
    full_windows: u16,
    /// Suggested MiB per additional login on an ordinary SSH control session.
    ssh_step: Option<u8>,
    /// The SSH receiver negotiated a TCP window ceiling of at most 2 MiB.
    /// This is independent of host buffer limits and only applies to uploads.
    pub narrow_ssh_window: bool,
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            memory: UNLIMITED,
            tasks: UNLIMITED,
            full_windows: UNLIMITED,
            ssh_step: None,
            narrow_ssh_window: false,
        }
    }
}

/// Process-local glibc settings. Only the worker estimates above travel
/// to the other end of the copy.
#[cfg(any(all(target_os = "linux", target_env = "gnu"), test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HeapSettings {
    pub map: i32,
    pub trim: i32,
    pub pad: i32,
    pub arenas: Option<i32>,
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), test))]
impl HeapSettings {
    // At high throughput, allocating each block through mmap costs page
    // faults and TLB shootdowns across all the worker threads.
    const NORMAL: Self = Self {
        map: 32 << 20,
        trim: 1 << 30,
        pad: 64 << 20,
        arenas: None,
    };

    fn for_memory(bytes: u64) -> Self {
        let full = Capacity::budget(bytes) / ((FULL_MIB as u64) << 20);
        if bytes < ONE_COMPACT_WORKER {
            // Even giving this process the whole limit would not cover
            // one compact worker. Return ordinary 4 MiB blocks as well.
            Self {
                map: 4 << 20,
                trim: 1 << 20,
                pad: 128 << 10,
                arenas: None,
            }
        } else if full < 2 {
            // There's too little room for both a coordinator and a local
            // helper to retain full-size buffers. Keep 4 MiB blocks.
            Self {
                map: 8 << 20,
                trim: 16 << 20,
                pad: 2 << 20,
                arenas: None,
            }
        } else if full < u64::from(UNLIMITED) {
            // Separate heaps for every thread can retain a copy of each
            // large buffer. Share the space between the two processes.
            Self {
                arenas: Some((full / 2) as i32),
                ..Self::NORMAL
            }
        } else {
            Self::NORMAL
        }
    }
}

impl Capacity {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub(crate) fn heap_settings(copy: bool) -> HeapSettings {
        if copy {
            HeapSettings::for_memory(Self::initial_memory())
        } else {
            HeapSettings::NORMAL
        }
    }

    // Share the process startup sample with the allocator on glibc.
    // The per-copy admission estimate below must stay independent.
    #[cfg(target_os = "linux")]
    pub(crate) fn initial_memory() -> u64 {
        static BYTES: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *BYTES.get_or_init(linux::memory)
    }

    /// All the memory available now, if known. The startup sample stops at
    /// what the estimates below can use, and does not see the limits of the
    /// first version of cgroups.
    #[cfg(target_os = "linux")]
    pub(crate) fn available_memory() -> Option<u64> {
        linux::available_memory()
    }

    #[cfg(target_os = "linux")]
    pub(crate) const COMPACT_BYTES: u64 = (COMPACT_MIB as u64) << 20;

    /// Remaining space, and the dirty backlog when space is running low.
    /// Keep a reserve before Linux has to reclaim cache just to accept a write.
    #[cfg(target_os = "linux")]
    pub(crate) fn write_memory(max_cache: u64, initial: u64) -> (Option<u64>, Option<u64>) {
        linux::write_memory(max_cache, initial)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn can_defer_write_sample(initial: u64) -> bool {
        linux::can_defer_write_sample(initial)
    }

    pub fn current() -> Self {
        Self::local().0
    }

    /// Keep a byte estimate on this machine only. Remote helpers continue
    /// reporting only the worker and window ceilings.
    pub fn local() -> (Self, u64) {
        #[cfg(target_os = "linux")]
        {
            linux::current()
        }
        #[cfg(not(target_os = "linux"))]
        {
            (Self::default(), 0)
        }
    }

    /// A direct local copy avoids the coordinator's range buffers.
    /// Allow 16 MiB per worker for control, small files and local I/O.
    /// Keep a reserve and never exceed the process and thread limit.
    pub fn direct_workers(self, bytes: u64) -> usize {
        let lanes = Self::budget(bytes) / (16 << 20);
        self.workers()
            .max(lanes.min(8).min(u64::from(self.tasks)) as usize)
    }

    pub fn combine(self, other: Self) -> Self {
        Self {
            memory: self.memory.min(other.memory),
            tasks: self.tasks.min(other.tasks).max(1),
            full_windows: self.full_windows.min(other.full_windows),
            ssh_step: self.ssh_step.into_iter().chain(other.ssh_step).min(),
            narrow_ssh_window: self.narrow_ssh_window || other.narrow_ssh_window,
        }
    }

    pub fn recommend_ssh_step(mut self) -> Self {
        self.ssh_step = local_ssh_step();
        #[cfg(target_os = "linux")]
        {
            self.narrow_ssh_window = super::ssh_window::narrow();
        }
        self
    }

    pub fn ssh_login_step(self) -> u64 {
        ssh_step_bytes(local_ssh_step(), self.ssh_step)
    }

    fn budget(bytes: u64) -> u64 {
        // A coordinator and local receiver can share a limit. Two independent
        // copies can also sample the same headroom before either starts. Leave
        // half unused and allow for the control connections and scanner.
        (bytes / 2).saturating_sub(CONTROL_MIB << 20)
    }

    pub fn minimum_buffers(self) -> bool {
        self.memory == 0
    }

    pub fn compact_scan(self) -> bool {
        self.memory <= 1
    }

    // A remote copy pays for a round trip every time its queue drains.
    // Recheck the coordinator's own memory before waiting for a group.
    // Neither the remote receiver's ceiling nor the worker count changes.
    pub fn extra_remote_jobs() -> usize {
        #[cfg(target_os = "linux")]
        let available = linux::memory();
        #[cfg(not(target_os = "linux"))]
        let available = 0;
        Self::remote_job_space(available)
    }

    fn remote_job_space(available: u64) -> usize {
        // Keep the ordinary half-memory reserve, the scan allowance and
        // one compact worker. Charge 1 KiB per extra job. Long paths
        // and the receiver's writes also count against the next sample.
        let spare = Self::budget(available).saturating_sub((COMPACT_MIB as u64) << 20);
        usize::try_from(spare / 1024).unwrap_or(usize::MAX)
    }

    pub fn job_limit(self, tmpfs: bool, available: u64) -> usize {
        let limit = crate::scan::BATCH * usize::from(self.memory).max(1);
        if !tmpfs {
            return limit;
        }
        // On tmpfs the output itself needs the same memory as the job
        // records. Keep one small batch on a tight host. Add another per
        // 32 MiB beyond 128 MiB, up to the ordinary scan window.
        let extra = available.saturating_sub(128 << 20) / (32 << 20);
        (crate::scan::SMALL_BATCH * (extra.min(limit as u64) as usize + 1)).min(limit)
    }

    pub fn workers(self) -> usize {
        usize::from(self.memory.min(self.tasks).max(1))
    }

    /// Budget compact windows for everyone first. Give lower numbered
    /// workers the remaining room, so crossing a full-window threshold
    /// does not switch the entire transfer to smaller buffers at once.
    pub fn compact(self, active: usize, id: usize) -> bool {
        let full = usize::from(self.full_windows);
        if active <= full {
            return false;
        }
        let budget = (usize::from(self.memory) * COMPACT_MIB).max(full * FULL_MIB);
        let spare = budget.saturating_sub(active.saturating_mul(COMPACT_MIB));
        id >= spare / (FULL_MIB - COMPACT_MIB)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn estimate(bytes: u64, tasks: u64) -> Self {
        const MIB: u64 = 1 << 20;
        // Include both directions of data, codec buffers and socket queues.
        // These are estimates for automatic settings, not reservations.
        let available = Self::budget(bytes);
        let workers = |n: u64| n.min(u64::from(UNLIMITED)) as u16;
        Self {
            // Even if the usual shared budget is too small, one compact
            // worker may fit when it has the headroom to itself.
            memory: workers(available / (COMPACT_MIB as u64 * MIB))
                .max(u16::from(bytes >= ONE_COMPACT_WORKER)),
            // Leave room for setup, then count worker and reader threads.
            tasks: workers((tasks / 2).saturating_sub(8) / 4).max(1),
            full_windows: workers(available / (FULL_MIB as u64 * MIB)),
            ssh_step: None,
            narrow_ssh_window: false,
        }
    }
}

const MIN_SSH_STEP: u8 = 4;
const MAX_SSH_STEP: u8 = 128;

fn ssh_step_bytes(local: Option<u8>, remote: Option<u8>) -> u64 {
    // When either endpoint cannot estimate, plan for a modest TCP buffer.
    // A peer's hint never increases the local estimate.
    let step = local.unwrap_or(8).min(remote.unwrap_or(8));
    u64::from(step.clamp(MIN_SSH_STEP, MAX_SSH_STEP)) << 20
}

#[cfg(any(target_os = "linux", test))]
fn ssh_step_hint(send: u64, receive: u64) -> u8 {
    // One encrypted stream shares a TCP window across all its channels.
    // Use two windows for the initial step. The scheduler spaces out
    // additional logins when both endpoints have large buffers.
    (send.min(receive) / (512 << 10)).clamp(MIN_SSH_STEP.into(), MAX_SSH_STEP.into()) as u8
}

#[cfg(target_os = "linux")]
fn local_ssh_step() -> Option<u8> {
    let ceiling = |name| {
        std::fs::read_to_string(name)
            .ok()?
            .split_whitespace()
            .nth(2)?
            .parse::<u64>()
            .ok()
    };
    let send = ceiling("/proc/sys/net/ipv4/tcp_wmem")?;
    let receive = ceiling("/proc/sys/net/ipv4/tcp_rmem")?;
    Some(ssh_step_hint(send, receive))
}

#[cfg(not(target_os = "linux"))]
fn local_ssh_step() -> Option<u8> {
    None
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::path::{Component, Path, PathBuf};

    fn field(text: &str, name: &str) -> Option<u64> {
        text.lines().find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            if fields.next()? == name {
                fields.next()?.parse().ok()
            } else {
                None
            }
        })
    }

    // Only count inactive, clean file cache. Shared memory is already
    // excluded from inactive_file. The worker estimate halves the
    // resulting headroom, including the reclaimable portion, once.
    fn reclaimable(stat: &str) -> u64 {
        let count = |key| field(stat, key).unwrap_or(0);
        count("inactive_file")
            .saturating_sub(count("file_dirty"))
            .saturating_sub(count("file_writeback"))
    }

    fn absolute(path: &Path) -> bool {
        path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    }

    fn mount_path(field: &str) -> PathBuf {
        field
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
            .into()
    }

    // Mounts of a subtree have a non-root fourth field. Prefer the view
    // with the most visible ancestors. A cgroup namespace can also report
    // a path containing ".." for a process outside its root. Ignore that.
    fn cgroup(membership: &str, mounts: impl BufRead) -> Option<(PathBuf, PathBuf)> {
        let member = Path::new(
            membership
                .lines()
                .find_map(|line| line.strip_prefix("0::"))?,
        );
        if !absolute(member) {
            return None;
        }
        let candidates = mounts
            .split(b'\n')
            .map_while(Result::ok)
            .filter_map(|line| {
                let (before, after) = std::str::from_utf8(&line).ok()?.split_once(" - ")?;
                if !after.starts_with("cgroup2 ") {
                    return None;
                }
                let mut fields = before.split_ascii_whitespace().skip(3);
                let root = mount_path(fields.next()?);
                let mount = mount_path(fields.next()?);
                if !absolute(&mount) || !absolute(&root) {
                    return None;
                }
                let suffix = member.strip_prefix(&root).ok()?;
                Some((root, mount.join(suffix), mount))
            });
        let mut best = None;
        let mut depth = usize::MAX;
        for (root, leaf, mount) in candidates {
            // No later view can expose more ancestors than the root.
            if root == Path::new("/") {
                return Some((leaf, mount));
            }
            let n = root.components().count();
            if n <= depth {
                depth = n;
                best = Some((leaf, mount));
            }
        }
        best
    }

    #[cfg(test)]
    fn headroom(host_bytes: Option<u64>, hierarchy: Option<(PathBuf, PathBuf)>) -> Capacity {
        let (bytes, tasks) = limits(host_bytes, hierarchy, MAXIMUM, true);
        Capacity::estimate(bytes, tasks)
    }

    fn number(path: &Path) -> Option<u64> {
        fs::read_to_string(path).ok()?.trim().parse().ok()
    }

    fn memory_ceiling(dir: &Path) -> Option<u64> {
        ["memory.high", "memory.max"]
            .into_iter()
            .filter_map(|name| number(&dir.join(name)))
            .min()
    }

    // Beyond the full-window ceiling extra memory no longer changes any
    // of our estimates.
    const MAXIMUM: u64 = 2 * ((UNLIMITED as u64 * FULL_MIB as u64 + CONTROL_MIB) << 20);

    fn limits(
        host_bytes: Option<u64>,
        hierarchy: Option<(PathBuf, PathBuf)>,
        maximum: u64,
        count_tasks: bool,
    ) -> (u64, u64) {
        let mut bytes = host_bytes.unwrap_or(u64::MAX).min(maximum);
        let mut tasks = u64::MAX;
        if let Some((leaf, mount)) = hierarchy {
            for dir in leaf.ancestors() {
                // Missing files, inaccessible controllers and "max" give
                // no estimate. A tighter known ancestor still counts.
                if let Some(limit) = memory_ceiling(dir) {
                    if let Some(current) = number(&dir.join("memory.current")) {
                        if limit.saturating_sub(current) < bytes {
                            let stat =
                                fs::read_to_string(dir.join("memory.stat")).unwrap_or_default();
                            let used = current.saturating_sub(reclaimable(&stat));
                            bytes = bytes.min(limit.saturating_sub(used));
                        }
                    }
                }
                if count_tasks {
                    if let Some(limit) = number(&dir.join("pids.max")) {
                        if let Some(current) = number(&dir.join("pids.current")) {
                            tasks = tasks.min(limit.saturating_sub(current));
                        }
                    }
                }
                if dir == mount {
                    break;
                }
            }
        }
        (bytes, tasks)
    }

    #[test]
    fn membership_uses_the_most_visible_unified_hierarchy() {
        let mounts = b"1 0 0:27 / /old rw - cgroup memory rw\n\
                       2 0 0:28 / /all\\040groups rw - cgroup2 cgroup rw\n\
                       3 0 0:28 /user /private rw - cgroup2 cgroup rw\n";
        let membership = "2:memory:/ignored\n0::/user/child\n";
        assert_eq!(
            cgroup(membership, &mounts[..]),
            Some(("/all groups/user/child".into(), "/all groups".into()))
        );
        let subtree = b"3 0 0:28 /user /private rw - cgroup2 cgroup rw\n";
        assert_eq!(
            cgroup(membership, &subtree[..]),
            Some(("/private/child".into(), "/private".into()))
        );
        for missing in [
            "0::/users",
            "0::/user/../../other",
            "0::relative",
            "1:cpu:/user",
        ] {
            assert_eq!(cgroup(missing, &subtree[..]), None);
        }
    }

    #[test]
    fn a_later_mount_can_reveal_more_ancestors() {
        let mounts = b"1 0 0:28 /user/a /leaf rw - cgroup2 cgroup rw\n\
                       2 0 0:28 /user /slice rw - cgroup2 cgroup rw\n";
        let membership = "0::/user/a/copy\n";
        assert_eq!(
            cgroup(membership, &mounts[..]),
            Some(("/slice/a/copy".into(), "/slice".into()))
        );
        let mut all = mounts.to_vec();
        all.extend_from_slice(b"3 0 0:28 / /all rw - cgroup2 cgroup rw\n");
        assert_eq!(
            cgroup(membership, &all[..]),
            Some(("/all/user/a/copy".into(), "/all".into()))
        );
    }

    #[test]
    fn headroom_crosses_unlimited_and_missing_controllers_but_stops_at_mount() {
        let tmp = crate::test_support::tempdir().unwrap();
        let mount = tmp.path().join("unified");
        let parent = mount.join("slice");
        let leaf = parent.join("unit");
        fs::create_dir_all(&leaf).unwrap();
        let sample = |host| headroom(host, Some((leaf.clone(), mount.clone())));
        let mib = 1u64 << 20;
        fs::write(tmp.path().join("memory.max"), "0").unwrap();
        fs::write(tmp.path().join("memory.current"), "100").unwrap();
        fs::write(mount.join("memory.high"), "max\n").unwrap();
        fs::write(leaf.join("memory.max"), "unreadable").unwrap();
        assert_eq!(sample(None), Capacity::default());
        fs::write(parent.join("memory.max"), (1024 * mib).to_string()).unwrap();
        fs::write(parent.join("memory.high"), (768 * mib).to_string()).unwrap();
        fs::write(parent.join("memory.current"), (512 * mib).to_string()).unwrap();
        let stat = format!(
            "inactive_file {}\nshmem {}\nfile_dirty {}\nfile_writeback {}\n",
            400 * mib,
            80 * mib,
            48 * mib,
            16 * mib
        );
        fs::write(parent.join("memory.stat"), stat).unwrap();
        fs::write(leaf.join("pids.max"), "104\n").unwrap();
        fs::write(leaf.join("pids.current"), "8\n").unwrap();
        assert_eq!(sample(None), Capacity::estimate(592 * mib, 96));
        assert_eq!(sample(Some(200 * mib)), Capacity::estimate(200 * mib, 96));
        fs::write(leaf.join("memory.max"), (128 * mib).to_string()).unwrap();
        fs::write(leaf.join("memory.current"), (160 * mib).to_string()).unwrap();
        fs::write(leaf.join("memory.stat"), "inactive_file 90\nshmem 100").unwrap();
        fs::write(mount.join("pids.max"), "4").unwrap();
        fs::write(mount.join("pids.current"), "7").unwrap();
        assert_eq!(sample(None), Capacity::estimate(0, 0));
        assert_eq!(headroom(None, None), Capacity::default());
    }

    pub(super) fn current() -> (Capacity, u64) {
        let (bytes, hierarchy) = resources();
        let (bytes, tasks) = limits(bytes, hierarchy, MAXIMUM, true);
        (Capacity::estimate(bytes, tasks), bytes)
    }

    pub(super) fn memory() -> u64 {
        let (bytes, hierarchy) = resources();
        limits(bytes, hierarchy, MAXIMUM, false).0
    }

    pub(super) fn available_memory() -> Option<u64> {
        let membership = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        if in_old_memory_cgroup(&membership) {
            return None;
        }
        let (bytes, hierarchy) = resources();
        available_within(bytes, hierarchy)
    }

    /// Whether a memory controller of cgroup v1 can limit this process. Its
    /// path does not tell: a container can see its own limit as the root.
    fn in_old_memory_cgroup(membership: &str) -> bool {
        let controllers = |line: &str| line.split(':').nth(1).map(str::to_owned);
        membership
            .lines()
            .filter_map(controllers)
            .any(|names| names.split(',').any(|name| name == "memory"))
    }

    fn available_within(
        host_bytes: Option<u64>,
        hierarchy: Option<(PathBuf, PathBuf)>,
    ) -> Option<u64> {
        Some(limits(host_bytes, hierarchy, u64::MAX, false).0).filter(|&bytes| bytes != u64::MAX)
    }

    fn available(meminfo: &str) -> Option<u64> {
        field(meminfo, "MemAvailable:")?.checked_mul(1024)
    }

    fn resources() -> (Option<u64>, Option<(PathBuf, PathBuf)>) {
        let hierarchy = fs::read_to_string("/proc/self/cgroup").ok().and_then(|s| {
            cgroup(
                &s,
                BufReader::with_capacity(2048, fs::File::open("/proc/self/mountinfo").ok()?),
            )
        });
        let host = fs::read_to_string("/proc/meminfo").ok();
        (host.as_deref().and_then(available), hierarchy)
    }

    // Reuse the paths, but read the limits again. A container's allowance
    // can change while a receiver is running. Keep no open descriptors.
    fn controllers(hierarchy: Option<(PathBuf, PathBuf)>) -> Vec<PathBuf> {
        let mut files = Vec::new();
        if let Some((leaf, mount)) = hierarchy {
            for dir in leaf.ancestors() {
                files.push(dir.to_owned());
                if dir == mount {
                    break;
                }
            }
        }
        files
    }

    fn write_sample(
        files: &[PathBuf],
        meminfo: &str,
        max_cache: u64,
        initial: u64,
    ) -> (Option<u64>, Option<u64>) {
        // A parent or the host can have less room than a narrower limit.
        // Use the backlog from the same counter set as the free space.
        let groups = files.iter().filter_map(|dir| {
            let limit = memory_ceiling(dir)?;
            let used = number(&dir.join("memory.current"))?;
            let raw = limit.saturating_sub(used);
            // Reading memory.stat can make the kernel refresh its own
            // writeback counters. Usually wait until the last quarter.
            // A writer that joined a busy group may have started with
            // very little room. Check sooner if the backlog could already
            // exceed the space left, even after the limit was raised.
            let check_at = if initial < limit / 2 {
                limit / 2
            } else {
                limit / 4
            };
            if raw > check_at {
                return Some((raw, None));
            }
            let stat = fs::read_to_string(dir.join("memory.stat")).unwrap_or_default();
            let pending = field(&stat, "file_dirty")
                .zip(field(&stat, "file_writeback"))
                .and_then(|(dirty, writing)| dirty.checked_add(writing));
            let clean = if pending.is_some() {
                reclaimable(&stat).min(max_cache)
            } else {
                0
            };
            let free = limit.saturating_sub(used.saturating_sub(clean));
            Some((free, pending))
        });
        let host = available(meminfo).map(|free| {
            let pending = field(meminfo, "Dirty:")
                .zip(field(meminfo, "Writeback:"))
                .and_then(|(dirty, writing)| dirty.checked_add(writing))
                .and_then(|kb| kb.checked_mul(1024));
            (free, pending)
        });
        match groups.chain(host).min_by_key(|&(free, _)| free) {
            Some((free, pending)) => (Some(free), pending),
            None => (None, None),
        }
    }

    fn write_controllers() -> &'static [PathBuf] {
        static DIRS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
        DIRS.get_or_init(|| controllers(resources().1))
    }

    fn can_defer(files: &[PathBuf], host: Option<u64>, initial: u64) -> bool {
        // The first local writes use at most half the initial allowance.
        // A limit can still exceed that allowance while other jobs
        // occupy most of it. Check current usage before postponing a
        // full sample, without reading memory.stat on the fast path.
        host.is_none_or(|free| free >= initial / 2)
            && files.iter().all(|dir| {
                memory_ceiling(dir).is_none_or(|limit| {
                    limit >= initial
                        && number(&dir.join("memory.current"))
                            .is_none_or(|used| limit.saturating_sub(used) >= initial / 2)
                })
            })
    }

    pub(super) fn can_defer_write_sample(initial: u64) -> bool {
        let host = fs::read_to_string("/proc/meminfo").ok();
        can_defer(
            write_controllers(),
            host.as_deref().and_then(available),
            initial,
        )
    }

    pub(super) fn write_memory(max_cache: u64, initial: u64) -> (Option<u64>, Option<u64>) {
        let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        write_sample(write_controllers(), &meminfo, max_cache, initial)
    }

    #[cfg(test)]
    fn sample(files: &[PathBuf], meminfo: &str, max_cache: u64) -> (Option<u64>, Option<u64>) {
        write_sample(files, meminfo, max_cache, u64::MAX)
    }

    #[test]
    fn available_memory_is_what_the_host_and_every_limit_leave_without_a_ceiling() {
        let tree = crate::test_support::tempdir().unwrap();
        let child = tree.path().join("child");
        fs::create_dir(&child).unwrap();
        let hierarchy = || Some((child.clone(), tree.path().to_owned()));
        let host = Some(2 * MAXIMUM);
        assert_eq!(available_within(None, None), None);
        assert_eq!(available_within(host, None), host);
        assert_eq!(available_within(host, hierarchy()), host);
        fs::write(tree.path().join("memory.max"), "8192").unwrap();
        fs::write(tree.path().join("memory.current"), "2048").unwrap();
        assert_eq!(available_within(host, hierarchy()), Some(6144));
        fs::write(child.join("memory.max"), "4096").unwrap();
        fs::write(child.join("memory.current"), "3072").unwrap();
        fs::write(
            child.join("memory.stat"),
            "inactive_file 1024\nfile_dirty 512",
        )
        .unwrap();
        assert_eq!(available_within(host, hierarchy()), Some(1536));
        assert_eq!(available_within(Some(1000), hierarchy()), Some(1000));
        for (membership, limited) in [
            ("0::/user.slice", false),
            ("4:memory:/\n0::/user.slice", true),
            ("5:cpu,cpuacct:/a\n4:memory:/docker/1f\n0::/", true),
            ("3:hugetlb,memory:/a:b", true),
            ("3:name=memory:/a", false),
        ] {
            assert_eq!(in_old_memory_cgroup(membership), limited, "{membership}");
        }
    }

    #[test]
    fn local_writes_recheck_host_and_parent_limits_before_the_first_sample() {
        let tree = crate::test_support::tempdir().unwrap();
        let parent = tree.path();
        let child = parent.join("child");
        fs::create_dir(&child).unwrap();
        let files = controllers(Some((child.clone(), parent.to_owned())));
        fs::write(child.join("memory.max"), "4096").unwrap();
        assert!(can_defer(&files, None, 4096));
        assert!(can_defer(&files, Some(2048), 4096));
        assert!(!can_defer(&files, Some(2047), 4096));
        fs::write(parent.join("memory.high"), "128").unwrap();
        assert!(!can_defer(&files, Some(4096), 4096));
        fs::write(parent.join("memory.high"), "max").unwrap();
        assert!(can_defer(&files, Some(4096), 4096));

        // A sibling can consume space without changing either limit.
        fs::write(parent.join("memory.max"), "8192").unwrap();
        fs::write(parent.join("memory.current"), "6144").unwrap();
        assert!(can_defer(&files, Some(4096), 4096));
        fs::write(parent.join("memory.current"), "6145").unwrap();
        assert!(!can_defer(&files, Some(4096), 4096));

        // A lowered ceiling can still exceed the initial free space.
        fs::write(parent.join("memory.current"), "6144").unwrap();
        fs::write(parent.join("memory.high"), "8191").unwrap();
        assert!(!can_defer(&files, Some(4096), 4096));
        fs::write(parent.join("memory.high"), "max").unwrap();
        fs::write(child.join("memory.current"), "4097").unwrap();
        assert!(!can_defer(&files, Some(4096), 4096));
    }

    #[test]
    fn a_late_writer_sees_a_backlog_larger_than_its_starting_space() {
        let tree = crate::test_support::tempdir().unwrap();
        let dir = tree.path();
        fs::write(dir.join("memory.max"), "320").unwrap();
        fs::write(dir.join("memory.current"), "224").unwrap();
        fs::write(dir.join("memory.stat"), "file_dirty 192\nfile_writeback 32").unwrap();
        let files = [dir.to_owned()];
        assert_eq!(write_sample(&files, "", 30, 64), (Some(96), Some(224)));
        fs::write(dir.join("memory.current"), "159").unwrap();
        assert_eq!(write_sample(&files, "", 30, 64), (Some(161), None));
    }

    #[test]
    fn write_samples_count_only_clean_inactive_pages_within_the_allowance() {
        let temp = crate::test_support::tempdir().unwrap();
        let base = temp.path();
        let current = base.join("memory.current");
        let stat = base.join("memory.stat");
        fs::write(&current, "480").unwrap();
        fs::write(base.join("memory.max"), "512").unwrap();
        let files = [base.to_owned()];
        fs::write(&stat, "inactive_file 200\nfile_dirty 51\nfile_writeback 49").unwrap();
        // 32 unused and another 100 reclaimable. Never count the pending 100.
        assert_eq!(sample(&files, "", 200), (Some(132), Some(100)));
        assert_eq!(sample(&files, "", 64), (Some(96), Some(100)));

        // The extra 38 in use must come out of the allowance first.
        fs::write(&current, "550").unwrap();
        assert_eq!(sample(&files, "", 64), (Some(26), Some(100)));
        fs::write(&stat, "inactive_file 200\nfile_dirty 51").unwrap();
        assert_eq!(sample(&files, "", 64), (Some(0), None));
        fs::remove_file(&stat).unwrap();
        assert_eq!(sample(&files, "", 64), (Some(0), None));
    }

    #[test]
    fn write_samples_follow_limits_changed_during_a_copy() {
        let temp = crate::test_support::tempdir().unwrap();
        let dir = temp.path();
        let dirs = controllers(Some((dir.to_owned(), dir.to_owned())));
        fs::write(dir.join("memory.current"), "128").unwrap();
        fs::write(dir.join("memory.stat"), "file_dirty 25\nfile_writeback 23").unwrap();
        let read = || sample(&dirs, "", 0);
        assert_eq!(read(), (None, None));
        fs::write(dir.join("memory.max"), "1536").unwrap();
        assert_eq!(read(), (Some(1408), None));
        fs::write(dir.join("memory.high"), "192").unwrap();
        assert_eq!(read(), (Some(64), None));
        fs::write(dir.join("memory.current"), "143").unwrap();
        assert_eq!(read(), (Some(49), None));
        fs::write(dir.join("memory.current"), "144").unwrap();
        assert_eq!(read(), (Some(48), Some(48)));
        fs::write(dir.join("memory.current"), "145").unwrap();
        assert_eq!(read(), (Some(47), Some(48)));
        fs::write(dir.join("memory.max"), "128").unwrap();
        assert_eq!(read(), (Some(0), Some(48)));
        fs::write(dir.join("memory.max"), "max").unwrap();
        assert_eq!(read(), (Some(47), Some(48)));
    }

    #[test]
    fn write_samples_respect_the_host_and_every_visible_controller() {
        let temp = crate::test_support::tempdir().unwrap();
        let mount = temp.path();
        let leaf = mount.join("child");
        fs::create_dir(&leaf).unwrap();
        fs::write(mount.join("memory.high"), "900").unwrap();
        fs::write(mount.join("memory.max"), "1100").unwrap();
        fs::write(mount.join("memory.current"), "720").unwrap();
        fs::write(leaf.join("memory.high"), "max").unwrap();
        fs::write(leaf.join("memory.max"), "450").unwrap();
        fs::write(leaf.join("memory.current"), "100").unwrap();
        let files = controllers(Some((leaf.clone(), mount.to_owned())));
        let host = "MemAvailable: 4 kB\nDirty: 1 kB\nWriteback: 2 kB";
        fs::write(
            mount.join("memory.stat"),
            "file_dirty 25\nfile_writeback 20",
        )
        .unwrap();
        fs::write(leaf.join("memory.stat"), "file_dirty 2\nfile_writeback 10").unwrap();
        assert_eq!(sample(&files, host, 0), (Some(180), Some(45)));
        assert_eq!(sample(&files, "MemAvailable: 0 kB", 0), (Some(0), None));
        fs::write(leaf.join("memory.current"), "449").unwrap();
        assert_eq!(sample(&files, "", 0), (Some(1), Some(12)));
        fs::write(leaf.join("memory.current"), "530").unwrap();
        assert_eq!(sample(&files, "", 0), (Some(0), Some(12)));
        fs::remove_file(leaf.join("memory.current")).unwrap();
        assert_eq!(sample(&files, "", 0), (Some(180), Some(45)));
        fs::write(mount.join("memory.stat"), "file_dirty 2").unwrap();
        assert_eq!(sample(&files, "", 0), (Some(180), None));
        assert_eq!(sample(&controllers(None), "", 0), (None, None));
        assert_eq!(sample(&[], host, 0), (Some(4096), Some(3072)));
        fs::write(mount.join("memory.high"), "max").unwrap();
        fs::write(mount.join("memory.max"), "5000").unwrap();
        let roomier = [mount.to_owned()];
        assert_eq!(sample(&roomier, host, 0), (Some(4096), Some(3072)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MIB: u64 = 1 << 20;

    #[test]
    fn extra_scan_jobs_keep_the_memory_reserve() {
        let minimum = 144 * MIB;
        let space = Capacity::remote_job_space;
        assert_eq!(space(0), 0);
        assert_eq!(space(minimum - 1), 0);
        assert_eq!(space(minimum), 0);
        assert_eq!(space(minimum + 2047), 0);
        assert_eq!(space(minimum + 2048), 1);
        assert_eq!(space(minimum + 8 * MIB), 4096);
        assert!(space(u64::MAX) >= space(1024 * MIB));
    }

    #[test]
    fn remote_scan_batches_depend_on_memory_even_when_processes_are_limited() {
        for tasks in [1, u64::MAX] {
            for (bytes, compact) in [
                (0, true),
                (256 * MIB - 1, true),
                (256 * MIB, false),
                (256 * MIB + 1, false),
            ] {
                assert_eq!(Capacity::estimate(bytes, tasks).compact_scan(), compact);
            }
        }
        assert!(!Capacity::default().compact_scan());
    }

    #[test]
    fn local_queues_fit_the_available_memory() {
        let cap = |bytes| Capacity::estimate(bytes, u64::MAX);
        for (bytes, windows) in [
            (0, 1),
            (256 * MIB - 1, 1),
            (256 * MIB, 2),
            (u64::MAX, usize::from(UNLIMITED)),
        ] {
            assert_eq!(
                cap(bytes).job_limit(false, bytes),
                windows * crate::scan::BATCH
            );
        }
        let tiny = crate::scan::SMALL_BATCH;
        for (extra, count) in [
            (0, 1),
            (32 * MIB - 1, 1),
            (32 * MIB, 2),
            (32 * MIB + 1, 2),
            (992 * MIB - 1, 31),
            (992 * MIB, 32),
            (992 * MIB + 1, 32),
            (416 * MIB, 14),
            (2016 * MIB - 1, 63),
            (2016 * MIB, 64),
            (2016 * MIB + 1, 64),
        ] {
            let bytes = 128 * MIB + extra;
            assert_eq!(cap(bytes).job_limit(true, bytes), count * tiny);
        }
        assert_eq!(
            cap(u64::MAX).job_limit(true, u64::MAX),
            crate::scan::BATCH * usize::from(UNLIMITED)
        );
    }

    #[test]
    fn local_direct_copies_stay_within_memory_and_task_limits() {
        for workers in 2..=8 {
            let at = (workers + 1) * 32 * MIB;
            for (bytes, expected) in [(at - 1, workers - 1), (at, workers), (at + 1, workers)] {
                let cap = Capacity::estimate(bytes, u64::MAX);
                assert_eq!(cap.direct_workers(bytes), expected as usize);
                assert_eq!(Capacity::estimate(bytes, 24).direct_workers(bytes), 1);
            }
        }
        let room = Capacity::estimate(4096 * MIB, u64::MAX);
        assert_eq!(room.direct_workers(4096 * MIB), room.workers());
        assert_eq!(
            Capacity::default().direct_workers(u64::MAX),
            usize::from(UNLIMITED)
        );
    }

    #[test]
    fn one_worker_can_use_smaller_buffers_on_either_end() {
        let room = Capacity::estimate(512 * MIB, u64::MAX);
        for (bytes, minimal) in [
            (0, true),
            (72 * MIB - 1, true),
            (72 * MIB, false),
            (72 * MIB + 1, false),
        ] {
            let small = Capacity::estimate(bytes, u64::MAX);
            for cap in [small, room.combine(small), small.combine(room)] {
                assert_eq!(cap.workers(), 1);
                assert!(cap.compact(1, 0));
                assert_eq!(cap.minimum_buffers(), minimal);
            }
        }
        let few_tasks = Capacity::estimate(512 * MIB, 0);
        assert_eq!(few_tasks.workers(), 1);
        assert!(!few_tasks.minimum_buffers());
    }

    #[test]
    fn heap_retention_tracks_the_memory_for_compact_and_full_workers() {
        let first = (56 + 16) * MIB;
        let two = (2 * 128 + 16) * 2 * MIB;
        let all = (u64::from(UNLIMITED) * 128 + 16) * 2 * MIB;
        let tiny = HeapSettings {
            map: 4 << 20,
            trim: 1 << 20,
            pad: 128 << 10,
            arenas: None,
        };
        let compact = HeapSettings {
            map: 8 << 20,
            trim: 16 << 20,
            pad: 2 << 20,
            arenas: None,
        };
        let shared = |n| HeapSettings {
            arenas: Some(n),
            ..HeapSettings::NORMAL
        };
        for (limit, expected) in [
            (0, tiny),
            (first - 1, tiny),
            (first, compact),
            (first + 1, compact),
            (two - 1, compact),
            (two, shared(1)),
            (two + 1, shared(1)),
            (1056 * MIB - 1, shared(1)),
            (1056 * MIB, shared(2)),
            (1056 * MIB + 1, shared(2)),
            (all - 1, shared(127)),
            (all, HeapSettings::NORMAL),
            (all + 1, HeapSettings::NORMAL),
            (u64::MAX, HeapSettings::NORMAL),
        ] {
            assert_eq!(HeapSettings::for_memory(limit), expected);
        }
    }

    #[test]
    fn automatic_limits_saturate_and_never_admit_zero() {
        let max = u64::from(UNLIMITED);
        for n in 1..=max + 1 {
            for delta in 0..=2 {
                let whole = n - u64::from(delta == 0);
                let count = whole.clamp(1, max) as usize;
                let memory = Capacity::estimate((16 + 56 * n) * 2 * MIB - 1 + delta, u64::MAX);
                assert_eq!(memory.workers(), count);
                let slots = Capacity::estimate(u64::MAX, (8 + 4 * n) * 2 - 1 + delta);
                assert_eq!(slots.workers(), count);
                let windows = Capacity::estimate((16 + 128 * n) * 2 * MIB - 1 + delta, u64::MAX);
                assert_eq!(
                    windows.compact(n as usize, n as usize - 1),
                    whole < n || n > max
                );
            }
        }
        assert_eq!(Capacity::estimate(u64::MAX, u64::MAX), Capacity::default());
        assert_eq!(Capacity::estimate(0, 0).workers(), 1);
    }

    #[test]
    fn memory_growth_adds_full_windows_gradually() {
        for active in [8, 16, 32, 64, 128, 256] {
            let full = |bytes| {
                let budget = Capacity::estimate(bytes, u64::MAX);
                (0..active)
                    .filter(|&id| !budget.compact(active, id))
                    .count()
            };
            let edge = (16 + active as u64 * 128) * 2 * MIB;
            assert_eq!(full(edge), active);
            // The compact worker count saturates at the protocol cap.
            // Above that, the coarser full-window count may cost two slots.
            assert!((active - 2..active).contains(&full(edge - 1)));
            assert_eq!(full((16 + active as u64 * 56) * 2 * MIB), 0);
        }
    }

    #[test]
    fn ssh_login_steps_use_the_smaller_buffer_at_either_end() {
        let step = 512 << 10;
        for n in 5u8..=128 {
            let at = u64::from(n) * step;
            assert_eq!(ssh_step_hint(at - 1, u64::MAX), n - 1);
            assert_eq!(ssh_step_hint(at, u64::MAX), n);
            assert_eq!(ssh_step_hint(u64::MAX, at + 1), n);
        }
        assert_eq!(ssh_step_hint(0, 0), 4);
        assert_eq!(ssh_step_hint(u64::MAX, u64::MAX), 128);
        assert_eq!(ssh_step_hint(4 * MIB, 6 * MIB), 8);
        assert_eq!(ssh_step_bytes(None, None), 8 * MIB);
        assert_eq!(ssh_step_bytes(Some(u8::MAX), Some(u8::MAX)), 128 * MIB);
        assert_eq!(ssh_step_bytes(None, Some(8)), 8 * MIB);
        assert_eq!(ssh_step_bytes(Some(160), None), 8 * MIB);
        assert_eq!(ssh_step_bytes(Some(20), Some(160)), 20 * MIB);
        assert_eq!(ssh_step_bytes(Some(160), Some(20)), 20 * MIB);
        assert_eq!(ssh_step_bytes(Some(160), Some(0)), 4 * MIB);
        let remote = Capacity {
            ssh_step: Some(33),
            ..Capacity::default()
        };
        assert_eq!(remote.combine(Capacity::default()), remote);
        assert_eq!(Capacity::default().combine(remote), remote);
    }

    #[test]
    fn different_endpoints_can_constrain_workers_and_bytes() {
        let client = Capacity::estimate(1024 * MIB, u64::MAX);
        let source = Capacity::estimate(384 * MIB, u64::MAX);
        let receiver = Capacity::estimate(u64::MAX, 32);
        let limits = client.combine(source).combine(receiver);
        assert_eq!(limits.tasks, 2);
        assert_eq!(limits.workers(), 2);
        assert!(!limits.compact(1, 0));
        assert!(limits.compact(2, 0));
        assert_eq!(limits, receiver.combine(source.combine(client)));
        assert_eq!(limits, limits.combine(Capacity::default()));
        let invalid = Capacity {
            memory: 0,
            tasks: u16::MAX,
            full_windows: u16::MAX,
            ssh_step: None,
            narrow_ssh_window: false,
        };
        assert_eq!(limits.combine(invalid).workers(), 1);
        assert!(limits.combine(invalid).compact(2, 0));
    }
}
