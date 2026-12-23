//! Park excess contenders before entering directory mutation syscalls.
//!
//! Admission is process-local. Linux combines the open root's identity with
//! the validated parent spelling, so separate roots for the same inode share
//! admission but different descendant aliases may miss that optimization.
//! APFS batches share admission across directories on the same volume.
//! Path resolution and publication checks remain with the caller. Copying
//! permits must not span data writes or metadata inspection. Deletion batches
//! may validate each entry while holding their turn.
//!
//! On Linux a single operation takes a permit for its one syscall. A batch
//! takes a turn and changes many entries before the next contender wakes.
#[cfg(any(target_os = "linux", test))]
use super::RootIdentity;
use std::cell::Cell;
use std::collections::HashMap;
use std::marker::PhantomData;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

// Linux changes a directory's entries under one lock, so only one
// mutation proceeds at a time however many threads ask. A second contender
// keeps that lock busy while the first does the unlocked part of its call;
// any further one only spins. Independent directories have independent
// capacity.
const MUTATORS: usize = 2;

// On a network filesystem a change waits for its request with the lock held,
// and the second contender only fills what the first leaves of the time. While
// many directories are changed, those requests crowd the storage more than
// they help, so then only one enters each.
#[cfg(any(target_os = "linux", test))]
const FEW_DIRECTORIES: usize = 4;

// Replacing a file frees its inode. On ext4 the throughput of that falls
// once more than about eight threads replace files at once, whichever
// directories they work in, with or without the orphan_file feature; btrfs
// gains a little from the same bound, and tmpfs and ZFS are unmoved by it.
// XFS roots do not take this permit: they free inodes per allocation group
// and replaced files faster with every worker. Nor do those on network
// filesystems, where each replacement waits a round trip.
#[cfg(any(target_os = "linux", test))]
const REPLACERS: usize = 8;

thread_local! {
    // Turns this thread holds. Its operations inside a turn already own the
    // directory's capacity and must not wait for it again.
    static TURNS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(target_os = "linux", test))]
#[derive(Eq, Hash, PartialEq)]
struct Directory {
    root: RootIdentity,
    parents: Vec<u8>,
}

struct State {
    active: usize,
    waiting: usize,
    limit: usize,
}

pub struct Gate {
    state: Mutex<State>,
    available: Condvar,
    /// The runs of changes under way (`Visit`), in a turn or between two.
    #[cfg(any(target_os = "linux", test))]
    visits: AtomicUsize,
}

impl Gate {
    pub fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(State {
                active: 0,
                waiting: 0,
                limit,
            }),
            available: Condvar::new(),
            #[cfg(any(target_os = "linux", test))]
            visits: AtomicUsize::new(0),
        }
    }

    pub fn acquire(self: &Arc<Self>) -> Permit {
        self.acquire_among(None)
    }

    /// `acquire`, with another limit from now on. It holds for those who wait
    /// as well, so that whoever is woken is one who can go. A limit of two
    /// instead of one leaves room for the caller, not for anyone who waits.
    fn acquire_among(self: &Arc<Self>, limit: Option<usize>) -> Permit {
        let mut state = self.state.lock().unwrap();
        state.limit = limit.unwrap_or(state.limit);
        while state.active >= state.limit {
            state.waiting += 1;
            state = self.available.wait(state).unwrap();
            state.waiting -= 1;
        }
        state.active += 1;
        drop(state);
        Permit(Some(self.clone()))
    }
}

pub struct Permit(Option<Arc<Gate>>);

impl Drop for Permit {
    fn drop(&mut self) {
        let Some(gate) = &self.0 else {
            return;
        };
        let mut state = gate.state.lock().unwrap();
        state.active -= 1;
        let waiting = state.waiting != 0;
        drop(state);
        // Condvar notification can enter the kernel even without a waiter.
        // Uncontended directories need only the userspace mutex fast path.
        if waiting {
            gate.available.notify_one();
        }
    }
}

/// A permit held across several changes by the thread that took it. The
/// turn stays on that thread: its scope is what exempts nested operations.
pub struct Turn {
    _permit: Permit,
    _thread: PhantomData<*const ()>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        TURNS.with(|turns| turns.set(turns.get() - 1));
    }
}

struct Registry<K> {
    gates: HashMap<K, Weak<Gate>>,
    sweep_at: usize,
    limit: usize,
}

impl<K: Eq + std::hash::Hash> Registry<K> {
    fn new() -> Self {
        Self {
            gates: HashMap::new(),
            sweep_at: 1024,
            limit: MUTATORS,
        }
    }

    /// How many may enter one gate, by how many are in use.
    #[cfg(any(target_os = "linux", test))]
    fn limit(&self) -> usize {
        let mut in_use = (self.gates.values()).filter(|gate| {
            let gate = gate.upgrade();
            gate.is_some_and(|gate| Arc::strong_count(&gate) - 1 > gate.visits.load(Relaxed))
        });
        if in_use.nth(FEW_DIRECTORIES).is_some() {
            1
        } else {
            self.limit
        }
    }

    fn gate(&mut self, key: K) -> Arc<Gate> {
        if self.gates.len() > self.sweep_at {
            self.gates.retain(|_, gate| gate.strong_count() != 0);
            self.sweep_at = self.gates.len().saturating_mul(2).max(1024);
        }
        self.gates
            .get(&key)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let gate = Arc::new(Gate::new(self.limit));
                self.gates.insert(key, Arc::downgrade(&gate));
                gate
            })
    }
}

/// Admit one more thread to replacing files on this filesystem. Callers take
/// it before any directory turn, so that a thread waiting here keeps no
/// directory from its other contender.
#[cfg(any(target_os = "linux", test))]
pub(super) fn replacement(device: u64) -> Permit {
    static FILESYSTEMS: OnceLock<Mutex<HashMap<u64, Arc<Gate>>>> = OnceLock::new();
    let gate = FILESYSTEMS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap()
        .entry(device)
        .or_insert_with(|| Arc::new(Gate::new(REPLACERS)))
        .clone();
    gate.acquire()
}

// APFS creates and renames contend even between unrelated directories.
// Share four slots between the two kinds of burst on each volume.
#[cfg(any(target_os = "macos", test))]
pub(super) fn apfs_gate(device: u64) -> Arc<Gate> {
    static VOLUMES: OnceLock<Mutex<Registry<u64>>> = OnceLock::new();
    VOLUMES
        .get_or_init(|| {
            Mutex::new(Registry {
                limit: 4,
                ..Registry::new()
            })
        })
        .lock()
        .unwrap()
        .gate(device)
}

#[cfg(any(target_os = "macos", test))]
pub fn apfs_turn(gate: &Arc<Gate>) -> Turn {
    enter(if TURNS.with(Cell::get) == 0 {
        gate.acquire()
    } else {
        Permit(None)
    })
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn turn(root: RootIdentity, parents: &[u8], network: bool) -> Turn {
    // A nested turn waits for nothing either: waiting for a second directory
    // while holding the first could deadlock two batches.
    enter(acquire_on(root, parents, network))
}

/// A turn that waits for nothing, and in which this thread does not either.
#[cfg(any(target_os = "linux", test))]
pub(super) fn turn_alone() -> Turn {
    enter(Permit(None))
}

fn enter(permit: Permit) -> Turn {
    TURNS.with(|turns| turns.set(turns.get() + 1));
    Turn {
        _permit: permit,
        _thread: PhantomData,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn acquire(root: RootIdentity, parents: &[u8]) -> Permit {
    acquire_on(root, parents, false)
}

#[cfg(any(target_os = "linux", test))]
static DIRECTORIES: OnceLock<Mutex<Registry<Directory>>> = OnceLock::new();

/// A run of changes to a directory, from before the first until after the
/// last of them. It takes no turn.
#[cfg(any(target_os = "linux", test))]
pub(super) struct Visit(Arc<Gate>);

#[cfg(any(target_os = "linux", test))]
impl Visit {
    /// How many other runs are under way.
    pub(super) fn others(&self) -> usize {
        self.0.visits.load(Relaxed) - 1
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for Visit {
    fn drop(&mut self) {
        self.0.visits.fetch_sub(1, Relaxed);
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn visit(root: RootIdentity, parents: &[u8]) -> Visit {
    let key = Directory {
        root,
        parents: parents.to_vec(),
    };
    let registry = DIRECTORIES.get_or_init(|| Mutex::new(Registry::new()));
    let gate = registry.lock().unwrap().gate(key);
    gate.visits.fetch_add(1, Relaxed);
    Visit(gate)
}

#[cfg(any(target_os = "linux", test))]
fn acquire_on(root: RootIdentity, parents: &[u8], network: bool) -> Permit {
    if TURNS.with(Cell::get) != 0 {
        return Permit(None);
    }
    let key = Directory {
        root,
        parents: parents.to_vec(),
    };
    let registry = DIRECTORIES.get_or_init(|| Mutex::new(Registry::new()));
    let mut registry = registry.lock().unwrap();
    let gate = registry.gate(key);
    let limit = network.then(|| registry.limit());
    drop(registry);
    // The caller keeps its root descriptor alive throughout the operation,
    // preventing root inode reuse while a permit or its waiter is live.
    // Never hold the registry lock while waiting or performing filesystem I/O.
    gate.acquire_among(limit)
}

/// Small-file deletion keeps a few syscalls active while other callers park.
/// Its callers retain the root and release a turn before taking another one.
#[cfg(target_os = "linux")]
pub fn deletion(root: RootIdentity, parents: &[u8]) -> Permit {
    static REGISTRY: OnceLock<Mutex<Registry<Directory>>> = OnceLock::new();
    let gate = REGISTRY
        .get_or_init(|| {
            Mutex::new(Registry {
                limit: 4,
                ..Registry::new()
            })
        })
        .lock()
        .unwrap()
        .gate(Directory {
            root,
            parents: parents.to_vec(),
        });
    gate.acquire()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    fn key(ino: u64, parent: &[u8]) -> Directory {
        Directory {
            root: RootIdentity { dev: 1, ino },
            parents: parent.to_vec(),
        }
    }

    #[test]
    fn all_permits_are_usable_and_concurrent_mutations_stay_bounded() {
        let gate = Arc::new(Gate::new(MUTATORS));
        let entered = Barrier::new(MUTATORS);
        std::thread::scope(|scope| {
            for _ in 0..MUTATORS {
                let gate = &gate;
                let entered = &entered;
                scope.spawn(move || {
                    let _permit = gate.acquire();
                    entered.wait();
                });
            }
        });
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..32 {
                let gate = &gate;
                let active = &active;
                scope.spawn(move || {
                    for _ in 0..100 {
                        let _permit = gate.acquire();
                        assert!(active.fetch_add(1, Ordering::SeqCst) < MUTATORS);
                        std::thread::yield_now();
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                });
            }
        });
        let state = gate.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert_eq!(state.waiting, 0);
    }

    #[test]
    fn independent_roots_and_parents_do_not_wait_on_a_busy_directory() {
        let mut registry = Registry::new();
        let gate = registry.gate(key(1, b"a"));
        assert!(Arc::ptr_eq(&gate, &registry.gate(key(1, b"a"))));
        let busy: Vec<_> = (0..MUTATORS).map(|_| gate.acquire()).collect();
        let other_parent = registry.gate(key(1, b"b"));
        let other_root = registry.gate(key(2, b"a"));
        assert!(!Arc::ptr_eq(&gate, &other_parent));
        assert!(!Arc::ptr_eq(&gate, &other_root));
        let _parent_permit = other_parent.acquire();
        let _root_permit = other_root.acquire();
        drop(busy);
    }

    #[test]
    fn one_worker_enters_each_of_many_directories_on_a_network_filesystem() {
        let mut registry = Registry::new();
        let mut directories: Vec<_> = (0..=FEW_DIRECTORIES as u64)
            .map(|directory| registry.gate(key(directory, b"")).acquire())
            .collect();
        assert_eq!(registry.limit(), 1);
        // Another waits until the first is done, and then enters.
        let gate = registry.gate(key(0, b""));
        let (entered, waited) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let permit = gate.acquire_among(Some(1));
                entered.send(()).unwrap();
                drop(permit);
            });
            while gate.state.lock().unwrap().waiting == 0 {
                std::thread::yield_now();
            }
            assert!(waited.try_recv().is_err());
            drop(directories.remove(0));
            waited.recv().unwrap();
        });
        drop(gate);
        // With one directory less they are few.
        assert_eq!(registry.limit(), MUTATORS);
    }

    #[test]
    fn a_limit_that_changes_leaves_nobody_waiting_who_can_go() {
        for limits in [[1, 2], [2, 1]] {
            let gate = Arc::new(Gate::new(MUTATORS));
            let mut held = vec![gate.acquire(), gate.acquire()];
            let (entered, waited) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                for (before, limit) in limits.into_iter().enumerate() {
                    let (gate, entered) = (&gate, entered.clone());
                    scope.spawn(move || {
                        let permit = gate.acquire_among(Some(limit));
                        entered.send(()).unwrap();
                        drop(permit);
                    });
                    while gate.state.lock().unwrap().waiting == before {
                        std::thread::yield_now();
                    }
                }
                // The last to come knows best how many may enter.
                drop(held.pop());
                if limits[1] == 2 {
                    waited.recv().unwrap();
                    waited.recv().unwrap();
                }
                assert!(waited.try_recv().is_err());
                drop(held.pop());
            });
        }
    }

    #[test]
    fn visits_count_each_other_and_take_no_turns() {
        let root = RootIdentity { dev: 6, ino: 6 };
        let first = visit(root, b"visited");
        assert_eq!(first.others(), 0);
        let (second, _elsewhere) = (visit(root, b"visited"), visit(root, b"elsewhere"));
        assert_eq!((first.others(), second.others()), (1, 1));
        // All turns are free, and a turn is no visit.
        let turns: Vec<_> = (0..MUTATORS).map(|_| acquire(root, b"visited")).collect();
        assert!(turns.iter().all(|turn| turn.0.is_some()));
        assert_eq!(first.others(), 1);
        drop(second);
        assert_eq!(first.others(), 0);
        // Nor does a visit alone count as changing a directory.
        let mut registry = Registry::new();
        let gates =
            (0..=FEW_DIRECTORIES as u64).map(|directory| registry.gate(key(directory, b"")));
        let mut visited: Vec<_> = gates.collect();
        for gate in &visited {
            gate.visits.fetch_add(1, Relaxed);
        }
        assert_eq!(registry.limit(), MUTATORS);
        let _turns: Vec<_> = visited.iter_mut().map(|gate| gate.acquire()).collect();
        assert_eq!(registry.limit(), 1);
    }

    #[test]
    fn a_turn_alone_waits_for_nobody() {
        let root = RootIdentity { dev: 5, ino: 5 };
        let _held: Vec<_> = (0..MUTATORS).map(|_| acquire(root, b"busy")).collect();
        let _alone = turn_alone();
        assert!(acquire(root, b"busy").0.is_none());
    }

    #[test]
    fn a_turn_covers_its_own_threads_operations_until_it_ends() {
        let root = RootIdentity { dev: 7, ino: 7 };
        let parent = b"burst".to_vec();
        let other = b"elsewhere".to_vec();
        let held = turn(root, &parent, false);
        // Operations inside the turn, a nested turn, and a panic that unwinds
        // through a nested turn all leave the outer turn in place.
        assert!(acquire(root, &parent).0.is_none());
        assert!(acquire(root, &other).0.is_none());
        assert!(std::panic::catch_unwind(|| {
            let _nested = turn(root, &other, false);
            assert!(acquire(root, &other).0.is_none());
            panic!("mutation failed");
        })
        .is_err());
        assert!(acquire(root, &parent).0.is_none());
        // Another thread competes for the capacity the turn occupies.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let permits: Vec<_> = (1..MUTATORS).map(|_| acquire(root, &parent)).collect();
                assert!(permits.iter().all(|permit| permit.0.is_some()));
            });
        });
        drop(held);
        let all: Vec<_> = (0..MUTATORS).map(|_| acquire(root, &parent)).collect();
        assert!(all.iter().all(|permit| permit.0.is_some()));
    }

    #[test]
    fn replacements_are_bounded_for_each_filesystem_separately() {
        let held: Vec<_> = (0..REPLACERS).map(|_| replacement(u64::MAX)).collect();
        // Another filesystem has its own capacity while this one is full.
        drop(replacement(u64::MAX - 1));
        let (entered, waited) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _permit = replacement(u64::MAX);
                entered.send(()).unwrap();
            });
            let pause = std::time::Duration::from_millis(50);
            assert!(waited.recv_timeout(pause).is_err());
            drop(held);
            waited.recv().unwrap();
        });
    }

    #[test]
    fn apfs_turns_share_four_slots_per_volume_and_never_wait_on_themselves() {
        let device = u64::MAX - 2;
        let gate = apfs_gate(device);
        assert_eq!(gate.state.lock().unwrap().limit, 4);
        let other = apfs_gate(device - 1);
        let full = Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let _turn = apfs_turn(&apfs_gate(device));
                    full.wait();
                    // Even with every slot occupied, a nested turn can
                    // proceed without acquiring this or another volume.
                    let _nested = apfs_turn(&apfs_gate(device));
                    let _elsewhere = apfs_turn(&other);
                    let active = gate.state.lock().unwrap().active;
                    let elsewhere = other.state.lock().unwrap().active;
                    full.wait();
                    assert_eq!((active, elsewhere), (4, 0));
                });
            }
        });
        assert_eq!(gate.state.lock().unwrap().active, 0);
        let _publication = apfs_turn(&gate);
        assert_eq!(gate.state.lock().unwrap().active, 1);
    }

    #[test]
    fn errors_and_panics_release_permits() {
        let gate = Arc::new(Gate::new(MUTATORS));
        let fail = || -> Result<(), ()> {
            let _permit = gate.acquire();
            Err(())
        };
        assert!(fail().is_err());
        assert!(std::panic::catch_unwind(|| {
            let _permit = gate.acquire();
            panic!("operation failed");
        })
        .is_err());
        let all: Vec<_> = (0..MUTATORS).map(|_| gate.acquire()).collect();
        drop(all);
        assert_eq!(gate.state.lock().unwrap().active, 0);
    }

    #[test]
    fn registry_reclaims_idle_entries_without_repeatedly_scanning_live_gates() {
        let mut registry = Registry::new();
        let live: Vec<_> = (0..1025).map(|i| registry.gate(key(i, b"a"))).collect();
        registry.gate(key(1025, b"a"));
        assert_eq!(registry.sweep_at, 2050);
        registry.gate(key(1026, b"a"));
        assert!(registry.gates.contains_key(&key(1025, b"a")));
        assert!(Arc::ptr_eq(&live[0], &registry.gate(key(0, b"a"))));
        drop(live);
        for i in 1027..2052 {
            registry.gate(key(i, b"a"));
        }
        assert_eq!(registry.sweep_at, 1024);
        assert_eq!(registry.gates.len(), 1);
    }
}
