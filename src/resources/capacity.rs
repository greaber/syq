//! Automatic transfer limits, estimated once before opening data connections.
//! A control helper sends worker counts and can suggest how many bytes to
//! assign per SSH login. Only the smaller endpoint estimates apply.

use serde::{Deserialize, Serialize};

const UNLIMITED: u16 = crate::server::MAX_WORKER_CONNECTIONS as u16;
const COMPACT_MIB: usize = 56;
const FULL_MIB: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Capacity {
    memory: u16,
    tasks: u16,
    /// How many workers can keep the usual read and write windows.
    full_windows: u16,
    /// Suggested MiB per additional login on an ordinary SSH control session.
    ssh_step: Option<u8>,
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            memory: UNLIMITED,
            tasks: UNLIMITED,
            full_windows: UNLIMITED,
            ssh_step: None,
        }
    }
}

impl Capacity {
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            linux::current()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::default()
        }
    }

    pub fn combine(self, other: Self) -> Self {
        Self {
            memory: self.memory.min(other.memory).max(1),
            tasks: self.tasks.min(other.tasks).max(1),
            full_windows: self.full_windows.min(other.full_windows),
            ssh_step: self.ssh_step.into_iter().chain(other.ssh_step).min(),
        }
    }

    pub fn recommend_ssh_step(mut self) -> Self {
        self.ssh_step = local_ssh_step();
        self
    }

    pub fn ssh_login_step(self) -> u64 {
        ssh_step_bytes(local_ssh_step(), self.ssh_step)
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
        // A coordinator and local receiver can share a limit. Two independent
        // copies can also sample the same headroom before either starts. Leave
        // half unused and allow for the control connections and scanner.
        // Include both directions of data, codec buffers and socket queues.
        // These are estimates for automatic settings, not reservations.
        let available = (bytes / 2).saturating_sub(16 * MIB);
        let workers = |n: u64| n.min(u64::from(UNLIMITED)) as u16;
        Self {
            memory: workers(available / (COMPACT_MIB as u64 * MIB)).max(1),
            // Leave room for setup, then count worker and reader threads.
            tasks: workers((tasks / 2).saturating_sub(8) / 4).max(1),
            full_windows: workers(available / (FULL_MIB as u64 * MIB)),
            ssh_step: None,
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
    // Delayed SSH trials with 4 to 64 MiB buffers favoured another login
    // per 8 to 128 MiB. These ceilings are hints, not measured throughput.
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
        mounts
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
                let suffix = member.strip_prefix(root).ok()?;
                Some((suffix.components().count(), mount.join(suffix), mount))
            })
            .max_by_key(|(depth, _, _)| *depth)
            .map(|(_, leaf, mount)| (leaf, mount))
    }

    fn headroom(host_bytes: Option<u64>, hierarchy: Option<(PathBuf, PathBuf)>) -> Capacity {
        let mut bytes = host_bytes.unwrap_or(u64::MAX);
        let mut tasks = u64::MAX;
        if let Some((leaf, mount)) = hierarchy {
            for dir in leaf.ancestors() {
                // Missing files, inaccessible controllers and "max" give
                // no estimate. A tighter known ancestor still counts.
                let value = |name| {
                    fs::read_to_string(dir.join(name))
                        .ok()?
                        .trim()
                        .parse::<u64>()
                        .ok()
                };
                let cap = [value("memory.high"), value("memory.max")]
                    .into_iter()
                    .flatten()
                    .min();
                if let Some(limit) = cap {
                    if let Some(current) = value("memory.current") {
                        let stat = fs::read_to_string(dir.join("memory.stat")).unwrap_or_default();
                        let used = current.saturating_sub(reclaimable(&stat));
                        bytes = bytes.min(limit.saturating_sub(used));
                    }
                }
                if let Some(limit) = value("pids.max") {
                    if let Some(current) = value("pids.current") {
                        tasks = tasks.min(limit.saturating_sub(current));
                    }
                }
                if dir == mount {
                    break;
                }
            }
        }
        Capacity::estimate(bytes, tasks)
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

    pub(super) fn current() -> Capacity {
        let bytes = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| field(&text, "MemAvailable:"))
            .and_then(|kib| kib.checked_mul(1024));
        let hierarchy = fs::read_to_string("/proc/self/cgroup").ok().and_then(|s| {
            cgroup(
                &s,
                BufReader::new(fs::File::open("/proc/self/mountinfo").ok()?),
            )
        });
        headroom(bytes, hierarchy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MIB: u64 = 1 << 20;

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
        };
        assert_eq!(limits.combine(invalid).workers(), 1);
        assert!(limits.combine(invalid).compact(2, 0));
    }
}
