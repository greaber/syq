//! Seeded differential equivalence tests across local copy paths
//! (`auto`, `ranges`, `streaming`, `auto-streaming`) and `syq find --json`.
//!
//! Override reproducibility knobs via environment variables:
//! - `SYQ_DIFF_SEED=<u64>` (decimal or `0x`-prefixed hex): start at this seed
//!   (defaults to `DEFAULT_BASE_SEED`, and defaults `SYQ_DIFF_SEEDS` to 1 when set).
//! - `SYQ_DIFF_SEEDS=<usize>`: number of consecutive seeds to run per test.

use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;

const DEFAULT_BASE_SEED: u64 = 0x51A0_D1FF_0000_0001;
const DEFAULT_SEED_COUNT: usize = 2;
const COPY_PATHS: [&str; 4] = ["auto", "ranges", "streaming", "auto-streaming"];
const BASE_MTIME: i64 = 1_700_000_000;

/// Deterministic SplitMix64 generator for synthetic trees and mutations.
#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        assert!(upper > 0, "gen_range upper bound must be positive");
        (self.next_u64() % upper as u64) as usize
    }

    fn gen_bool(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.gen_range(slice.len())]
    }
}

fn parse_seed(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .unwrap_or_else(|e| panic!("invalid hex SYQ_DIFF_SEED {raw:?}: {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid SYQ_DIFF_SEED {raw:?}: {e}"))
    }
}

fn configured_seeds(default_count: usize, salt: u64) -> Vec<u64> {
    let env_seed = std::env::var("SYQ_DIFF_SEED").ok();
    let env_count = std::env::var("SYQ_DIFF_SEEDS").ok();
    let count = match env_count {
        Some(raw) => {
            let n = raw
                .trim()
                .parse::<usize>()
                .unwrap_or_else(|e| panic!("invalid SYQ_DIFF_SEEDS {raw:?}: {e}"));
            assert!(n >= 1, "SYQ_DIFF_SEEDS must be >= 1");
            n
        }
        None if env_seed.is_some() => 1,
        None => default_count,
    };
    let base = match env_seed {
        Some(raw) => parse_seed(&raw),
        None => DEFAULT_BASE_SEED.wrapping_add(salt),
    };
    (0..count).map(|i| base.wrapping_add(i as u64)).collect()
}

/// Restores owner read/write/exec permissions across a subtree on drop so
/// read-only generated files and directories are always cleanly removable,
/// even when a test panics mid-run.
struct PermissionGuard(PathBuf);

impl PermissionGuard {
    fn new(root: PathBuf) -> Self {
        Self(root)
    }
}

impl Drop for PermissionGuard {
    fn drop(&mut self) {
        make_tree_writable(&self.0);
    }
}

fn make_tree_writable(path: &Path) {
    let Ok(md) = fs::symlink_metadata(path) else {
        return;
    };
    if md.file_type().is_symlink() {
        return;
    }
    if md.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_tree_writable(&entry.path());
            }
        }
    } else if md.is_file() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
}

fn path_from_bytes(bytes: &[u8]) -> OsString {
    OsString::from_vec(bytes.to_vec())
}

fn join_rel(root: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(OsStr::from_bytes(rel))
    }
}

fn format_rel(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => format!("{s:?}"),
        Err(_) => format!("b{:?}", String::from_utf8_lossy(bytes)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EntrySnapshot {
    Dir {
        mode: u32,
        mtime: i64,
    },
    File {
        size: u64,
        blake3: [u8; 32],
        mode: u32,
        mtime: i64,
    },
    Symlink {
        target: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
struct TreeSnapshot {
    /// Relative path bytes -> entry snapshot (only descendants strictly under root).
    entries: BTreeMap<Vec<u8>, EntrySnapshot>,
    /// Full inode equivalence-class partition over all regular files.
    /// Every class is sorted by path bytes; the list of classes is sorted by its first member.
    hardlink_classes: Vec<Vec<Vec<u8>>>,
    /// Raw `(dev, ino)` identities of all regular files (for src/dst disjointness checks).
    file_inodes: BTreeSet<(u64, u64)>,
    /// Any encountered entry whose filename contains `.syq-tmp.`.
    stray_temps: Vec<Vec<u8>>,
    /// Raw DFS pre-order listing (children sorted by byte order), matching `syq find`.
    dfs_order: Vec<Vec<u8>>,
}

fn hash_file_blake3(path: &Path) -> [u8; 32] {
    let mut file = File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    *hasher.finalize().as_bytes()
}

fn snapshot_tree(root: &Path) -> TreeSnapshot {
    fn walk(
        dir: &Path,
        prefix: &[u8],
        entries: &mut BTreeMap<Vec<u8>, EntrySnapshot>,
        inode_map: &mut BTreeMap<(u64, u64), Vec<Vec<u8>>>,
        stray_temps: &mut Vec<Vec<u8>>,
        dfs_order: &mut Vec<Vec<u8>>,
    ) {
        let mut names: Vec<Vec<u8>> = fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
            .map(|entry| {
                entry
                    .unwrap_or_else(|e| panic!("read_dir entry in {}: {e}", dir.display()))
                    .file_name()
                    .as_bytes()
                    .to_vec()
            })
            .collect();
        names.sort();
        for name in names {
            let mut rel = Vec::with_capacity(prefix.len() + 1 + name.len());
            if !prefix.is_empty() {
                rel.extend_from_slice(prefix);
                rel.push(b'/');
            }
            rel.extend_from_slice(&name);
            if name.windows(b".syq-tmp.".len()).any(|w| w == b".syq-tmp.") {
                stray_temps.push(rel.clone());
            }
            let full = dir.join(OsStr::from_bytes(&name));
            let md = fs::symlink_metadata(&full)
                .unwrap_or_else(|e| panic!("symlink_metadata {}: {e}", full.display()));
            dfs_order.push(rel.clone());
            if md.file_type().is_symlink() {
                let target = fs::read_link(&full)
                    .unwrap_or_else(|e| panic!("read_link {}: {e}", full.display()))
                    .as_os_str()
                    .as_bytes()
                    .to_vec();
                entries.insert(rel, EntrySnapshot::Symlink { target });
            } else if md.is_dir() {
                entries.insert(
                    rel.clone(),
                    EntrySnapshot::Dir {
                        mode: md.mode() & 0o777,
                        mtime: md.mtime(),
                    },
                );
                walk(&full, &rel, entries, inode_map, stray_temps, dfs_order);
            } else if md.is_file() {
                let digest = hash_file_blake3(&full);
                let id = (md.dev(), md.ino());
                inode_map.entry(id).or_default().push(rel.clone());
                entries.insert(
                    rel,
                    EntrySnapshot::File {
                        size: md.len(),
                        blake3: digest,
                        mode: md.mode() & 0o777,
                        mtime: md.mtime(),
                    },
                );
            } else {
                panic!(
                    "unexpected file type in differential tree: {}",
                    full.display()
                );
            }
        }
    }

    let mut entries = BTreeMap::new();
    let mut inode_map: BTreeMap<(u64, u64), Vec<Vec<u8>>> = BTreeMap::new();
    let mut stray_temps = Vec::new();
    let mut dfs_order = Vec::new();
    walk(
        root,
        b"",
        &mut entries,
        &mut inode_map,
        &mut stray_temps,
        &mut dfs_order,
    );
    let file_inodes: BTreeSet<(u64, u64)> = inode_map.keys().copied().collect();
    let mut hardlink_classes: Vec<Vec<Vec<u8>>> = inode_map
        .into_values()
        .map(|mut paths| {
            paths.sort();
            paths
        })
        .collect();
    hardlink_classes.sort();
    TreeSnapshot {
        entries,
        hardlink_classes,
        file_inodes,
        stray_temps,
        dfs_order,
    }
}

fn assert_snapshot_eq(expected: &TreeSnapshot, actual: &TreeSnapshot, ctx: &str) {
    assert!(
        actual.stray_temps.is_empty(),
        "{ctx}: stray .syq-tmp.* entries left behind: {:?}",
        actual
            .stray_temps
            .iter()
            .map(|p| format_rel(p))
            .collect::<Vec<_>>()
    );
    let expected_keys: BTreeSet<&[u8]> = expected.entries.keys().map(Vec::as_slice).collect();
    let actual_keys: BTreeSet<&[u8]> = actual.entries.keys().map(Vec::as_slice).collect();
    if expected_keys != actual_keys {
        let missing: Vec<String> = expected_keys
            .difference(&actual_keys)
            .take(12)
            .map(|p| format_rel(p))
            .collect();
        let extra: Vec<String> = actual_keys
            .difference(&expected_keys)
            .take(12)
            .map(|p| format_rel(p))
            .collect();
        panic!(
            "{ctx}: tree path set differs (expected {}, got {})\n  missing: {missing:?}\n  extra: {extra:?}",
            expected_keys.len(),
            actual_keys.len()
        );
    }
    for (path, exp) in &expected.entries {
        let act = &actual.entries[path];
        if exp != act {
            panic!(
                "{ctx}: entry differs at {}\n  expected: {exp:?}\n  actual:   {act:?}",
                format_rel(path)
            );
        }
    }
    if expected.hardlink_classes != actual.hardlink_classes {
        let exp_multi: Vec<Vec<String>> = expected
            .hardlink_classes
            .iter()
            .filter(|g| g.len() > 1)
            .map(|g| g.iter().map(|p| format_rel(p)).collect())
            .collect();
        let act_multi: Vec<Vec<String>> = actual
            .hardlink_classes
            .iter()
            .filter(|g| g.len() > 1)
            .map(|g| g.iter().map(|p| format_rel(p)).collect())
            .collect();
        panic!(
            "{ctx}: hardlink inode equivalence classes differ\n  expected groups: {exp_multi:?}\n  actual groups:   {act_multi:?}"
        );
    }
}

/// Write a file containing genuine zero holes (via `seek` + `set_len`) alongside
/// seeded non-zero islands at start, middle, and/or end.
fn write_sparse_file(path: &Path, total_len: u64, rng: &mut SplitMix64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .unwrap_or_else(|e| panic!("create sparse {}: {e}", path.display()));
    file.set_len(total_len).unwrap();
    let islands = 1 + rng.gen_range(4);
    for idx in 0..islands {
        let offset = match idx {
            0 if rng.gen_bool(2, 3) => 0,
            1 if total_len > 4096 => {
                let tail = 128 + rng.gen_range(2048) as u64;
                total_len.saturating_sub(tail)
            }
            _ => {
                if total_len <= 1 {
                    0
                } else {
                    rng.next_u64() % total_len
                }
            }
        };
        let max_len = (total_len - offset).min(12 * 1024) as usize;
        if max_len == 0 {
            continue;
        }
        let chunk_len = 1 + rng.gen_range(max_len);
        let data = rng.bytes(chunk_len);
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&data).unwrap();
    }
}

/// Apply an atomic-ish overwrite to an existing file WITHOUT breaking hardlinks
/// (opens existing inode with write+truncate).
fn rewrite_inode(path: &Path, data: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap_or_else(|e| panic!("rewrite_inode {}: {e}", path.display()));
    file.write_all(data).unwrap();
}

const FILE_MODES: &[u32] = &[0o644, 0o640, 0o600, 0o755, 0o750, 0o444, 0o400, 0o555];
const DIR_MODES: &[u32] = &[0o755, 0o750, 0o700, 0o555, 0o500];

const UNUSUAL_UTF8_NAMES: &[&str] = &[
    "with spaces.txt",
    " leading space",
    "trailing ",
    "-dash.txt",
    "--double-dash",
    ".hidden",
    "..two-dots",
    "a..b.c",
    "trailing.",
    "café-naïve.txt",
    "日本語-ファイル",
    "über_αβγ",
    "a+b=c,d@e",
    "[bracket]",
    "(paren)",
    "quote'mark",
];

const EDGE_SMALL_SIZES: &[usize] = &[
    0, 1, 17, 511, 512, 513, 4095, 4096, 4097, 32768, 65535, 65536,
];

struct GeneratedMeta {
    dir_modes: BTreeMap<Vec<u8>, (u32, i64)>,
    /// Tracks deterministic mode & mtime per regular-file inode group (by current representative paths).
    file_modes: BTreeMap<Vec<u8>, (u32, i64)>,
    next_mtime: i64,
    /// Relative paths guaranteed to exist as regular files in gen-1 for targeted mutations.
    swap_candidates: Vec<Vec<u8>>,
    dir_swap_candidates: Vec<Vec<u8>>,
    link_swap_candidates: Vec<Vec<u8>>,
    hardlink_groups: Vec<Vec<Vec<u8>>>,
    medium_files: Vec<Vec<u8>>,
    small_files: Vec<Vec<u8>>,
}

impl GeneratedMeta {
    fn alloc_mtime(&mut self) -> i64 {
        let t = self.next_mtime;
        self.next_mtime += 7;
        t
    }

    fn apply_all(&self, root: &Path) {
        // Apply file permissions and mtimes first (while parent dirs are still writable).
        for (rel, &(mode, mtime)) in &self.file_modes {
            let full = join_rel(root, rel);
            if let Ok(md) = fs::symlink_metadata(&full) {
                if md.is_file() {
                    fs::set_permissions(&full, fs::Permissions::from_mode(mode))
                        .unwrap_or_else(|e| panic!("chmod file {}: {e}", full.display()));
                    set_mtime(&full, mtime);
                }
            }
        }
        // Apply directory mtimes and modes strictly bottom-up (deepest paths first)
        // so setting read-only modes never blocks visiting children, and child updates
        // never clobber parent mtimes.
        let mut dirs: Vec<(&Vec<u8>, &(u32, i64))> = self.dir_modes.iter().collect();
        dirs.sort_by(|(a, _), (b, _)| {
            let da = a.iter().filter(|&&c| c == b'/').count();
            let db = b.iter().filter(|&&c| c == b'/').count();
            db.cmp(&da).then_with(|| b.cmp(a))
        });
        for (rel, &(mode, mtime)) in dirs {
            let full = join_rel(root, rel);
            if let Ok(md) = fs::symlink_metadata(&full) {
                if md.is_dir() {
                    set_mtime(&full, mtime);
                    fs::set_permissions(&full, fs::Permissions::from_mode(mode))
                        .unwrap_or_else(|e| panic!("chmod dir {}: {e}", full.display()));
                }
            }
        }
    }
}

fn generate_gen1_tree(root: &Path, rng: &mut SplitMix64, include_non_utf8: bool) -> GeneratedMeta {
    fs::create_dir_all(root).unwrap();
    let mut meta = GeneratedMeta {
        dir_modes: BTreeMap::new(),
        file_modes: BTreeMap::new(),
        next_mtime: BASE_MTIME + (rng.next_u64() % 10_000) as i64,
        swap_candidates: Vec::new(),
        dir_swap_candidates: Vec::new(),
        link_swap_candidates: Vec::new(),
        hardlink_groups: Vec::new(),
        medium_files: Vec::new(),
        small_files: Vec::new(),
    };

    let mut dirs: Vec<Vec<u8>> = vec![Vec::new()];

    let add_dir = |rel: Vec<u8>, mode: u32, m: &mut GeneratedMeta, all_dirs: &mut Vec<Vec<u8>>| {
        let full = join_rel(root, &rel);
        fs::create_dir_all(&full).unwrap();
        let mtime = m.alloc_mtime();
        m.dir_modes.insert(rel.clone(), (mode, mtime));
        all_dirs.push(rel);
    };

    // 1. Guaranteed depth-6 nested branch (with a read-only ancestor dir).
    let mut deep = Vec::new();
    for level in 1..=6 {
        if !deep.is_empty() {
            deep.push(b'/');
        }
        deep.extend_from_slice(format!("d{level}").as_bytes());
        let mode = if level == 3 {
            0o555
        } else if level == 5 {
            0o500
        } else {
            *rng.pick(DIR_MODES)
        };
        add_dir(deep.clone(), mode, &mut meta, &mut dirs);
    }

    // 2. Additional randomized directories (up to depth 6) plus guaranteed empty dirs.
    for i in 0..8 {
        let parent = rng.pick(&dirs).clone();
        let parent_depth = if parent.is_empty() {
            0
        } else {
            parent.iter().filter(|&&c| c == b'/').count() + 1
        };
        if parent_depth >= 6 {
            continue;
        }
        let mut rel = parent;
        if !rel.is_empty() {
            rel.push(b'/');
        }
        rel.extend_from_slice(format!("sub_{i}").as_bytes());
        if !meta.dir_modes.contains_key(&rel) {
            let mode = *rng.pick(DIR_MODES);
            add_dir(rel, mode, &mut meta, &mut dirs);
        }
    }

    // Guaranteed empty dirs (writable and read-only, shallow and nested).
    for (name, mode) in [
        ("empty_rw", 0o755),
        ("empty_ro", 0o555),
        ("d1/d2/empty_nested", 0o500),
    ] {
        let rel = name.as_bytes().to_vec();
        fs::create_dir_all(join_rel(root, &rel)).unwrap();
        let mtime = meta.alloc_mtime();
        meta.dir_modes.insert(rel, (mode, mtime));
    }

    // Dedicated directories for gen-2 type swaps (both empty and non-empty).
    for (idx, populate) in [(0, false), (1, true), (2, false), (3, true)] {
        let rel = format!("swap_dir_{idx}").into_bytes();
        let full = join_rel(root, &rel);
        fs::create_dir_all(&full).unwrap();
        let mtime = meta.alloc_mtime();
        let mode = if idx % 2 == 0 { 0o755 } else { 0o555 };
        meta.dir_modes.insert(rel.clone(), (mode, mtime));
        if populate {
            let child = format!("swap_dir_{idx}/nested_child.txt").into_bytes();
            let payload_len = 100 + rng.gen_range(500);
            let payload = rng.bytes(payload_len);
            write(&join_rel(root, &child), &payload);
            let cm = meta.alloc_mtime();
            meta.file_modes.insert(child, (0o444, cm));
        }
        meta.dir_swap_candidates.push(rel);
    }

    let mut used_paths: BTreeSet<Vec<u8>> = meta.dir_modes.keys().cloned().collect();
    used_paths.extend(meta.file_modes.keys().cloned());

    let make_rel = |parent: &[u8], name: &[u8]| -> Vec<u8> {
        let mut rel = Vec::with_capacity(parent.len() + 1 + name.len());
        if !parent.is_empty() {
            rel.extend_from_slice(parent);
            rel.push(b'/');
        }
        rel.extend_from_slice(name);
        rel
    };

    // 3. Unusual UTF-8 filenames distributed across directories (including empty + read-only files).
    for (i, &uname) in UNUSUAL_UTF8_NAMES.iter().enumerate() {
        let parent = if i < 4 { &dirs[0] } else { rng.pick(&dirs) };
        let rel = make_rel(parent, uname.as_bytes());
        if !used_paths.insert(rel.clone()) {
            continue;
        }
        let size = EDGE_SMALL_SIZES[i % EDGE_SMALL_SIZES.len()];
        let data = rng.bytes(size);
        write(&join_rel(root, &rel), &data);
        let mode = FILE_MODES[i % FILE_MODES.len()];
        let mtime = meta.alloc_mtime();
        meta.file_modes.insert(rel.clone(), (mode, mtime));
        meta.small_files.push(rel);
    }

    // 4. Optional raw non-UTF-8 entries (non-macOS only when FS accepts raw bytes).
    if include_non_utf8 {
        let raw_dir = b"raw_dir_\xfe\x80".to_vec();
        if used_paths.insert(raw_dir.clone()) {
            fs::create_dir_all(join_rel(root, &raw_dir)).unwrap();
            let mtime = meta.alloc_mtime();
            meta.dir_modes.insert(raw_dir.clone(), (0o755, mtime));
        }
        let raw_file = b"raw_file_\xff\xfe.bin".to_vec();
        if used_paths.insert(raw_file.clone()) {
            let data = rng.bytes(1337);
            write(&join_rel(root, &raw_file), &data);
            let mtime = meta.alloc_mtime();
            meta.file_modes.insert(raw_file.clone(), (0o640, mtime));
            meta.small_files.push(raw_file.clone());
        }
        let raw_link_alias = b"raw_dir_\xfe\x80/hl_\x81\xff".to_vec();
        if used_paths.insert(raw_link_alias.clone()) {
            fs::hard_link(join_rel(root, &raw_file), join_rel(root, &raw_link_alias)).unwrap();
            meta.hardlink_groups.push(vec![raw_file, raw_link_alias]);
        }
        let raw_symlink = b"raw_dir_\xfe\x80/sym_\xc0\xaf".to_vec();
        if used_paths.insert(raw_symlink.clone()) {
            std::os::unix::fs::symlink(
                path_from_bytes(b"../raw_file_\xff\xfe.bin"),
                join_rel(root, &raw_symlink),
            )
            .unwrap();
        }
    }

    // 5. Additional random small files (0 B ..= 64 KiB), including inside depth-6 leaf.
    for i in 0..14 {
        let parent = if i == 0 { &deep } else { rng.pick(&dirs) };
        let rel = make_rel(parent, format!("small_{i}.bin").as_bytes());
        if !used_paths.insert(rel.clone()) {
            continue;
        }
        let size = if i == 1 {
            0
        } else if rng.gen_bool(1, 2) {
            *rng.pick(EDGE_SMALL_SIZES)
        } else {
            1 + rng.gen_range(64 * 1024)
        };
        let data = rng.bytes(size);
        write(&join_rel(root, &rel), &data);
        let mode = *rng.pick(FILE_MODES);
        let mtime = meta.alloc_mtime();
        meta.file_modes.insert(rel.clone(), (mode, mtime));
        if i < 5 {
            meta.swap_candidates.push(rel.clone());
        }
        meta.small_files.push(rel);
    }

    // 6. Medium sparse files (96 KiB ..= 512 KiB) spanning multiple 64 KiB hash blocks.
    let sparse_sizes: [u64; 3] = [
        128 * 1024 + 37,
        256 * 1024 + (rng.next_u64() % 4096),
        384 * 1024 + (rng.next_u64() % (128 * 1024)),
    ];
    for (i, &size) in sparse_sizes.iter().enumerate() {
        let parent = if i == 0 { &dirs[0] } else { rng.pick(&dirs) };
        let rel = make_rel(parent, format!("sparse_{i}.bin").as_bytes());
        if !used_paths.insert(rel.clone()) {
            continue;
        }
        write_sparse_file(&join_rel(root, &rel), size, rng);
        let mode = if i == 1 { 0o444 } else { *rng.pick(FILE_MODES) };
        let mtime = meta.alloc_mtime();
        meta.file_modes.insert(rel.clone(), (mode, mtime));
        meta.medium_files.push(rel);
    }

    // 7. Hardlink groups (2..=4 names sharing an inode, both intra-dir and cross-dir).
    for g in 0..3 {
        let member_count = 2 + (g % 3); // 2, 3, 4 members across the 3 groups
        let first_dir = rng.pick(&dirs).clone();
        let first = make_rel(&first_dir, format!("hl_g{g}_0.bin").as_bytes());
        if !used_paths.insert(first.clone()) {
            continue;
        }
        if g == 2 {
            // Medium sparse hardlink group!
            write_sparse_file(&join_rel(root, &first), 140 * 1024 + 13, rng);
        } else {
            let sz = if g == 0 { 0 } else { 300 + rng.gen_range(8192) };
            write(&join_rel(root, &first), &rng.bytes(sz));
        }
        let mode = if g == 1 { 0o440 } else { *rng.pick(FILE_MODES) };
        let mtime = meta.alloc_mtime();
        // Store mode/mtime on the first member (all aliases share the same inode).
        meta.file_modes.insert(first.clone(), (mode, mtime));
        let mut group = vec![first.clone()];
        for k in 1..member_count {
            let dir = if k == 1 && g == 0 {
                first_dir.clone() // intra-directory hardlink
            } else {
                rng.pick(&dirs).clone() // cross-directory hardlink
            };
            let alias = make_rel(&dir, format!("hl_g{g}_{k}.bin").as_bytes());
            if used_paths.insert(alias.clone()) {
                fs::hard_link(join_rel(root, &first), join_rel(root, &alias)).unwrap();
                group.push(alias);
            }
        }
        meta.hardlink_groups.push(group);
    }

    // 8. Relative and dangling symlinks (pointing to files, dirs, parents, and nonexistent targets).
    let link_specs: &[(&str, &str)] = &[
        ("sym_rel_file", "sparse_0.bin"),
        ("sym_rel_dir", "d1/d2"),
        ("sym_dangling", "does/not/exist"),
        ("d1/sym_up", "../sparse_0.bin"),
        ("d1/d2/sym_dangling_up", "../../missing-target"),
        ("sym_unicode_target", "café-naïve.txt"),
    ];
    for &(rel_str, target_str) in link_specs {
        let rel = rel_str.as_bytes().to_vec();
        if used_paths.insert(rel.clone()) {
            std::os::unix::fs::symlink(target_str, join_rel(root, &rel)).unwrap();
            meta.link_swap_candidates.push(rel);
        }
    }

    meta.apply_all(root);
    meta
}

/// Apply diverse gen-2 mutations to `root`.
/// - When `same_mtime_hash_edits` is true, also mutate bytes in-place inside small,
///   medium-sparse, and hardlinked files WITHOUT changing their size or mtime so
///   `--hash` is strictly required to notice those differences.
/// - When `include_dir_type_swaps` is true, also swap `dir <-> file/symlink` at the
///   same path; syq intentionally refuses directory/non-directory type replacements
///   with exit status 23 (`conflict`) and skips `--prune` deletions.
fn mutate_to_gen2(
    root: &Path,
    meta: &mut GeneratedMeta,
    rng: &mut SplitMix64,
    same_mtime_hash_edits: bool,
    include_dir_type_swaps: bool,
) {
    make_tree_writable(root);

    // 1. Small-file edits: start/middle/end byte flips, truncations (incl. to 0), extensions.
    for (idx, rel) in meta.small_files.clone().into_iter().enumerate() {
        let full = join_rel(root, &rel);
        if !full.symlink_metadata().is_ok_and(|m| m.is_file()) {
            continue;
        }
        if meta.swap_candidates.contains(&rel) {
            continue;
        }
        if meta.hardlink_groups.iter().any(|g| g.contains(&rel)) {
            continue;
        }
        let mut data = read(&full);
        let old_mtime = meta.file_modes.get(&rel).map_or(BASE_MTIME, |v| v.1);
        match idx % 6 {
            0 if !data.is_empty() => {
                // Same-size edit at start, middle, and end.
                data[0] ^= 0x5a;
                let mid = data.len() / 2;
                data[mid] ^= 0xa5;
                let last = data.len() - 1;
                data[last] ^= 0xff;
                rewrite_inode(&full, &data);
                let new_mtime = if same_mtime_hash_edits {
                    old_mtime
                } else {
                    meta.alloc_mtime()
                };
                let mode = *rng.pick(FILE_MODES);
                meta.file_modes.insert(rel, (mode, new_mtime));
            }
            1 => {
                // Truncate (to 0 if small, or half length).
                let new_len = if data.len() <= 32 { 0 } else { data.len() / 2 };
                data.truncate(new_len);
                rewrite_inode(&full, &data);
                let new_mtime = meta.alloc_mtime();
                meta.file_modes.insert(rel, (0o644, new_mtime));
            }
            2 => {
                // Extend with fresh random tail.
                let extra_len = 137 + rng.gen_range(4096);
                let extra = rng.bytes(extra_len);
                data.extend_from_slice(&extra);
                rewrite_inode(&full, &data);
                let new_mtime = meta.alloc_mtime();
                meta.file_modes.insert(rel, (0o444, new_mtime));
            }
            3 => {
                // Permission-only flip (content & mtime unchanged).
                let (cur_mode, cur_mtime) = meta.file_modes[&rel];
                let next_mode = if cur_mode == 0o444 { 0o755 } else { 0o444 };
                meta.file_modes.insert(rel, (next_mode, cur_mtime));
            }
            4 if idx > 6 => {
                // Delete file.
                fs::remove_file(&full).unwrap();
                meta.file_modes.remove(&rel);
            }
            _ => {
                // Keep unchanged to exercise skip/noop path alongside mutations.
            }
        }
    }

    // 2. Medium sparse file mutations (cross-64KiB-block edits, truncation, sparse extension).
    for (idx, rel) in meta.medium_files.clone().into_iter().enumerate() {
        let full = join_rel(root, &rel);
        let old_mtime = meta.file_modes[&rel].1;
        match idx {
            0 => {
                // Edit single byte at start, middle block, and near end (same size).
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&full)
                    .unwrap();
                let len = f.metadata().unwrap().len();
                for pos in [0, 64 * 1024 + 19, len - 1] {
                    let mut b = [0u8; 1];
                    f.seek(SeekFrom::Start(pos)).unwrap();
                    f.read_exact(&mut b).unwrap();
                    b[0] ^= 0x3c;
                    f.seek(SeekFrom::Start(pos)).unwrap();
                    f.write_all(&b).unwrap();
                }
                let mtime = if same_mtime_hash_edits {
                    old_mtime
                } else {
                    meta.alloc_mtime()
                };
                meta.file_modes.insert(rel, (0o640, mtime));
            }
            1 => {
                // Truncate across a 64 KiB block boundary.
                let f = OpenOptions::new().write(true).open(&full).unwrap();
                f.set_len(96 * 1024 + 5).unwrap();
                let mtime = meta.alloc_mtime();
                meta.file_modes.insert(rel, (0o400, mtime));
            }
            _ => {
                // Extend with a sparse zero hole followed by non-zero trailing bytes.
                let mut f = OpenOptions::new().write(true).open(&full).unwrap();
                let cur = f.metadata().unwrap().len();
                let new_len = (cur + 96 * 1024).min(512 * 1024);
                f.set_len(new_len).unwrap();
                let tail = rng.bytes(257);
                f.seek(SeekFrom::Start(new_len - tail.len() as u64))
                    .unwrap();
                f.write_all(&tail).unwrap();
                let mtime = meta.alloc_mtime();
                meta.file_modes.insert(rel, (0o644, mtime));
            }
        }
    }

    // 3. Hardlink group mutations.
    for (g, group) in meta.hardlink_groups.clone().into_iter().enumerate() {
        if group.len() < 2 {
            continue;
        }
        let rep = &group[0];
        let rep_full = join_rel(root, rep);
        if !rep_full.exists() {
            continue;
        }
        let (cur_mode, cur_mtime) = meta
            .file_modes
            .get(rep)
            .copied()
            .unwrap_or((0o644, BASE_MTIME));
        match g % 3 {
            0 => {
                // Update content via alias 0 and add a fresh hardlink alias in root.
                let new_len = 2048 + rng.gen_range(1024);
                let new_data = rng.bytes(new_len);
                rewrite_inode(&rep_full, &new_data);
                let extra = format!("hl_added_{g}.bin").into_bytes();
                let extra_full = join_rel(root, &extra);
                if !extra_full.exists() {
                    fs::hard_link(&rep_full, &extra_full).unwrap();
                }
                let mtime = meta.alloc_mtime();
                meta.file_modes.insert(rep.clone(), (0o644, mtime));
            }
            1 => {
                // Break one alias out into an independent file; flip remaining group in-place.
                let broken = &group[1];
                let broken_full = join_rel(root, broken);
                fs::remove_file(&broken_full).unwrap();
                write(&broken_full, &rng.bytes(777));
                let broken_mtime = meta.alloc_mtime();
                meta.file_modes
                    .insert(broken.clone(), (0o600, broken_mtime));

                let mut existing = read(&rep_full);
                if !existing.is_empty() {
                    existing[0] ^= 0x77;
                    rewrite_inode(&rep_full, &existing);
                }
                let mtime = if same_mtime_hash_edits {
                    cur_mtime
                } else {
                    meta.alloc_mtime()
                };
                meta.file_modes.insert(rep.clone(), (cur_mode, mtime));
            }
            _ => {
                // Delete one alias, keeping the rest hardlinked.
                let removed = group.last().unwrap();
                let _ = fs::remove_file(join_rel(root, removed));
                meta.file_modes.remove(removed);
            }
        }
    }

    // 4. File type swaps and renames.
    for (i, rel) in meta.swap_candidates.clone().into_iter().enumerate() {
        let full = join_rel(root, &rel);
        if !full.symlink_metadata().is_ok_and(|m| m.is_file()) {
            continue;
        }
        fs::remove_file(&full).unwrap();
        meta.file_modes.remove(&rel);
        match i {
            0 if include_dir_type_swaps => {
                fs::create_dir(&full).unwrap();
                let mtime = meta.alloc_mtime();
                meta.dir_modes.insert(rel, (0o755, mtime));
            }
            1 if include_dir_type_swaps => {
                fs::create_dir(&full).unwrap();
                let mtime = meta.alloc_mtime();
                meta.dir_modes.insert(rel.clone(), (0o555, mtime));
                let mut child = rel;
                child.extend_from_slice(b"/inside.bin");
                write(&join_rel(root, &child), &rng.bytes(321));
                let cm = meta.alloc_mtime();
                meta.file_modes.insert(child, (0o444, cm));
            }
            0 | 2 => {
                std::os::unix::fs::symlink("sparse_0.bin", &full).unwrap();
            }
            1 | 3 => {
                std::os::unix::fs::symlink("nowhere/swapped", &full).unwrap();
            }
            _ => {
                // Rename target: move to a brand new file name.
                let renamed = format!("renamed_from_swap_{i}.bin").into_bytes();
                write(&join_rel(root, &renamed), &rng.bytes(612));
                let rm = meta.alloc_mtime();
                meta.file_modes.insert(renamed, (0o755, rm));
            }
        }
    }

    // 5. Directory mutations: empty/non-empty dir -> {file, symlink} when testing
    //    conflict parity, or deletion/subtree-rename for clean convergence.
    for (i, rel) in meta.dir_swap_candidates.clone().into_iter().enumerate() {
        let full = join_rel(root, &rel);
        let prefix = [rel.as_slice(), b"/"].concat();
        if include_dir_type_swaps {
            fs::remove_dir_all(&full).unwrap();
            meta.dir_modes
                .retain(|k, _| k != &rel && !k.starts_with(&prefix));
            meta.file_modes.retain(|k, _| !k.starts_with(&prefix));
            if i % 2 == 0 {
                write(&full, &rng.bytes(222 + i * 100));
                let mtime = meta.alloc_mtime();
                meta.file_modes.insert(rel, (0o640, mtime));
            } else {
                std::os::unix::fs::symlink(format!("target_from_dir_{i}"), &full).unwrap();
            }
        } else if i < 2 {
            // Delete one empty dir (i=0) and one non-empty read-only dir subtree (i=1).
            fs::remove_dir_all(&full).unwrap();
            meta.dir_modes
                .retain(|k, _| k != &rel && !k.starts_with(&prefix));
            meta.file_modes.retain(|k, _| !k.starts_with(&prefix));
        } else {
            // Rename dir (empty or non-empty) so `--prune` removes the old subtree.
            let renamed = format!("renamed_dir_{i}").into_bytes();
            let renamed_full = join_rel(root, &renamed);
            fs::rename(&full, &renamed_full).unwrap();
            let old_dir_meta = meta.dir_modes.remove(&rel).unwrap();
            let new_mtime = meta.alloc_mtime();
            meta.dir_modes
                .insert(renamed.clone(), (old_dir_meta.0, new_mtime));
            let moved_files: Vec<(Vec<u8>, (u32, i64))> = meta
                .file_modes
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            for (old_key, val) in moved_files {
                meta.file_modes.remove(&old_key);
                let suffix = &old_key[prefix.len()..];
                let mut new_key = renamed.clone();
                new_key.push(b'/');
                new_key.extend_from_slice(suffix);
                meta.file_modes.insert(new_key, val);
            }
        }
    }

    // 6. Symlink -> {regular file, non-empty dir (if conflict test), different symlink, deleted}.
    for (i, rel) in meta.link_swap_candidates.clone().into_iter().enumerate() {
        let full = join_rel(root, &rel);
        if !full
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            continue;
        }
        fs::remove_file(&full).unwrap();
        match i % 4 {
            0 => {
                write(&full, &rng.bytes(512));
                let mtime = meta.alloc_mtime();
                meta.file_modes.insert(rel, (0o444, mtime));
            }
            1 if include_dir_type_swaps => {
                fs::create_dir(&full).unwrap();
                let mtime = meta.alloc_mtime();
                meta.dir_modes.insert(rel.clone(), (0o750, mtime));
                let mut child = rel;
                child.extend_from_slice(b"/from_link.txt");
                write(&join_rel(root, &child), b"replaced symlink with dir");
                let cm = meta.alloc_mtime();
                meta.file_modes.insert(child, (0o644, cm));
            }
            1 | 2 => {
                std::os::unix::fs::symlink(format!("changed/relative/target_{i}"), &full).unwrap();
            }
            _ => {
                // Leave deleted so `--prune` removes it.
            }
        }
    }

    // 7. Rename an empty dir, add a new subtree with a fresh hardlink pair, and flip dir modes.
    let old_empty = b"empty_rw".to_vec();
    let new_empty = b"empty_renamed".to_vec();
    if join_rel(root, &old_empty).is_dir() {
        fs::rename(join_rel(root, &old_empty), join_rel(root, &new_empty)).unwrap();
        meta.dir_modes.remove(&old_empty);
        let mtime = meta.alloc_mtime();
        meta.dir_modes.insert(new_empty, (0o555, mtime));
    }
    let fresh_dir = b"gen2_new/nested".to_vec();
    fs::create_dir_all(join_rel(root, &fresh_dir)).unwrap();
    let m1 = meta.alloc_mtime();
    let m2 = meta.alloc_mtime();
    meta.dir_modes.insert(b"gen2_new".to_vec(), (0o755, m1));
    meta.dir_modes.insert(fresh_dir, (0o500, m2));
    let fresh_a = b"gen2_new/a - fresh.bin".to_vec();
    let fresh_b = b"gen2_new/nested/b - link.bin".to_vec();
    write(&join_rel(root, &fresh_a), &rng.bytes(4099));
    fs::hard_link(join_rel(root, &fresh_a), join_rel(root, &fresh_b)).unwrap();
    let fm = meta.alloc_mtime();
    meta.file_modes.insert(fresh_a, (0o555, fm));

    // Flip a few surviving directory permissions (read-only <-> writable).
    for (dir_rel, entry) in meta.dir_modes.iter_mut() {
        if dir_rel == b"d1/d2/d3" {
            entry.0 = 0o755;
        } else if dir_rel == b"d1/d2" {
            entry.0 = 0o555;
        }
    }

    meta.apply_all(root);
}

fn tuning_arg(copy_path: &str) -> String {
    format!(
        "--performance-tuning=copy-path={copy_path},comparison-block-size=64K,request-size=64K,split-min-size=128K,workers=2"
    )
}

fn spawn_native_diff_cp(
    t: &Tmp,
    src: &Path,
    dst: &Path,
    copy_path: &str,
    extra_args: &[&str],
    ctx: &str,
) -> Output {
    let tuning = tuning_arg(copy_path);
    Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--no-progress",
            "-q",
            "--prune",
            "--copy-metadata=permissions,mtime,hardlinks",
            "--widen-dirs=rsync",
            &tuning,
        ])
        .args(extra_args)
        .arg("--srcs-in")
        .arg(src)
        .arg("--into")
        .arg(dst)
        .env("SYQ_TUNING_CACHE", "")
        .env("SYQ_TUNING_HISTORY", "")
        .env("XDG_CONFIG_HOME", t.path("xdg-config"))
        .env("XDG_CACHE_HOME", t.path("xdg-cache"))
        .run()
        .unwrap_or_else(|e| panic!("{ctx}: spawn syq cp: {e}"))
}

fn run_native_diff_cp(
    t: &Tmp,
    src: &Path,
    dst: &Path,
    copy_path: &str,
    extra_args: &[&str],
    ctx: &str,
) {
    let out = spawn_native_diff_cp(t, src, dst, copy_path, extra_args, ctx);
    assert!(
        out.status.success(),
        "{ctx}: syq cp failed ({})\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_rsync_diff_cp(
    t: &Tmp,
    src: &Path,
    dst: &Path,
    copy_path: &str,
    extra_args: &[&str],
    ctx: &str,
) {
    let tuning = tuning_arg(copy_path);
    let mut src_arg = src.as_os_str().to_os_string();
    src_arg.push("/");
    let mut dst_arg = dst.as_os_str().to_os_string();
    dst_arg.push("/");
    let out = compat_command()
        .args(["-aH", "--delete", "--no-progress", &tuning])
        .args(extra_args)
        .arg(&src_arg)
        .arg(&dst_arg)
        .env("SYQ_TUNING_CACHE", "")
        .env("SYQ_TUNING_HISTORY", "")
        .env("XDG_CONFIG_HOME", t.path("xdg-config"))
        .env("XDG_CACHE_HOME", t.path("xdg-cache"))
        .run()
        .unwrap_or_else(|e| panic!("{ctx}: spawn syq rsync: {e}"));
    assert!(
        out.status.success(),
        "{ctx}: syq rsync failed ({})\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_find_json_parity(root: &Path, expected: &TreeSnapshot, ctx: &str) {
    // 1. Default `syq find --json` fields (path, kind, size [files only], mtime).
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["find", "--json"])
        .current_dir(root)
        .run()
        .unwrap_or_else(|e| panic!("{ctx}: spawn syq find --json: {e}"));
    assert!(
        out.status.success(),
        "{ctx}: syq find --json failed ({})\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)
        .unwrap_or_else(|e| panic!("{ctx}: syq find --json non-UTF-8 stdout: {e}"));
    let records: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{ctx}: invalid JSON line {line:?}: {e}"))
        })
        .collect();
    let expected_order: Vec<&str> = expected
        .dfs_order
        .iter()
        .map(|b| std::str::from_utf8(b).expect("UTF-8 expected path"))
        .collect();
    let actual_order: Vec<&str> = records
        .iter()
        .map(|r| r["path"].as_str().expect("string path field"))
        .collect();
    assert_eq!(
        actual_order, expected_order,
        "{ctx}: syq find --json path order differs"
    );

    for (rel_bytes, record) in expected.dfs_order.iter().zip(&records) {
        let obj = record.as_object().expect("JSON object");
        match &expected.entries[rel_bytes] {
            EntrySnapshot::Dir { mtime, .. } => {
                assert_eq!(
                    obj.get("kind").and_then(|v| v.as_str()),
                    Some("dir"),
                    "{ctx}: {record}"
                );
                assert!(
                    !obj.contains_key("size"),
                    "{ctx}: dir must not carry size: {record}"
                );
                assert_eq!(
                    obj.get("mtime").and_then(|v| v.as_i64()),
                    Some(*mtime),
                    "{ctx}: {record}"
                );
            }
            EntrySnapshot::File { size, mtime, .. } => {
                assert_eq!(
                    obj.get("kind").and_then(|v| v.as_str()),
                    Some("file"),
                    "{ctx}: {record}"
                );
                assert_eq!(
                    obj.get("size").and_then(|v| v.as_u64()),
                    Some(*size),
                    "{ctx}: {record}"
                );
                assert_eq!(
                    obj.get("mtime").and_then(|v| v.as_i64()),
                    Some(*mtime),
                    "{ctx}: {record}"
                );
            }
            EntrySnapshot::Symlink { .. } => {
                assert_eq!(
                    obj.get("kind").and_then(|v| v.as_str()),
                    Some("symlink"),
                    "{ctx}: {record}"
                );
                assert!(
                    !obj.contains_key("size"),
                    "{ctx}: symlink must not carry size: {record}"
                );
                assert!(
                    obj.get("mtime").and_then(|v| v.as_i64()).is_some(),
                    "{ctx}: {record}"
                );
            }
        }
    }

    // 2. Extended `--include=kind,size,mtime,mode,link_target`.
    let out_ext = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "find",
            "--json",
            "--include=kind,size,mtime,mode,link_target",
        ])
        .current_dir(root)
        .run()
        .unwrap_or_else(|e| panic!("{ctx}: spawn syq find --json --include: {e}"));
    assert!(
        out_ext.status.success(),
        "{ctx}: syq find --json --include failed ({})\nstderr:\n{}",
        out_ext.status,
        String::from_utf8_lossy(&out_ext.stderr)
    );
    let ext_stdout = String::from_utf8(out_ext.stdout).unwrap();
    let ext_records: Vec<serde_json::Value> = ext_stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        ext_records.len(),
        expected.dfs_order.len(),
        "{ctx}: extended count mismatch"
    );
    for (rel_bytes, record) in expected.dfs_order.iter().zip(&ext_records) {
        assert_eq!(
            record["path"].as_str(),
            Some(std::str::from_utf8(rel_bytes).unwrap()),
            "{ctx}"
        );
        match &expected.entries[rel_bytes] {
            EntrySnapshot::Dir { mode, mtime } => {
                assert_eq!(record["kind"], "dir", "{ctx}: {record}");
                assert_eq!(record["mtime"], *mtime, "{ctx}: {record}");
                assert_eq!(
                    record["mode"].as_u64().map(|m| m as u32 & 0o777),
                    Some(*mode),
                    "{ctx}: {record}"
                );
                assert!(record.get("link_target").is_none(), "{ctx}: {record}");
            }
            EntrySnapshot::File {
                size, mode, mtime, ..
            } => {
                assert_eq!(record["kind"], "file", "{ctx}: {record}");
                assert_eq!(record["size"], *size, "{ctx}: {record}");
                assert_eq!(record["mtime"], *mtime, "{ctx}: {record}");
                assert_eq!(
                    record["mode"].as_u64().map(|m| m as u32 & 0o777),
                    Some(*mode),
                    "{ctx}: {record}"
                );
                assert!(record.get("link_target").is_none(), "{ctx}: {record}");
            }
            EntrySnapshot::Symlink { target } => {
                assert_eq!(record["kind"], "symlink", "{ctx}: {record}");
                assert_eq!(
                    record["link_target"].as_str(),
                    Some(std::str::from_utf8(target).unwrap()),
                    "{ctx}: {record}"
                );
            }
        }
    }
}

fn verify_all_copy_paths(
    seed: u64,
    profile_name: &str,
    extra_args: &[&str],
    use_rsync_cli: bool,
    same_mtime_hash_edits: bool,
    check_find_json: bool,
    include_non_utf8: bool,
) {
    let t = Tmp::new();
    let _guard = PermissionGuard::new(t.0.clone());
    let src = t.path("src");
    let mut rng = SplitMix64::new(seed);
    let mut meta = generate_gen1_tree(&src, &mut rng, include_non_utf8);
    let gen1_expected = snapshot_tree(&src);

    let dsts: Vec<(&str, PathBuf)> = COPY_PATHS
        .iter()
        .map(|&cp| (cp, t.path(&format!("dst-{cp}"))))
        .collect();

    // Generation 1: fresh copy across all 4 copy paths.
    let mut gen1_snapshots = Vec::with_capacity(COPY_PATHS.len());
    for (cp, dst) in &dsts {
        let ctx =
            format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=1 copy-path={cp}");
        if use_rsync_cli {
            run_rsync_diff_cp(&t, &src, dst, cp, extra_args, &ctx);
        } else {
            run_native_diff_cp(&t, &src, dst, cp, extra_args, &ctx);
        }
        let snap = snapshot_tree(dst);
        assert_snapshot_eq(&gen1_expected, &snap, &ctx);
        assert!(
            gen1_expected.file_inodes.is_disjoint(&snap.file_inodes),
            "{ctx}: destination unexpectedly shares an inode with source"
        );
        gen1_snapshots.push((cp, snap));
    }
    // Pairwise parity across all 4 copy paths.
    for (cp, snap) in &gen1_snapshots[1..] {
        let ctx =
            format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=1 parity auto vs {cp}");
        assert_snapshot_eq(&gen1_snapshots[0].1, snap, &ctx);
    }
    // Source remained completely untouched.
    assert_snapshot_eq(
        &gen1_expected,
        &snapshot_tree(&src),
        &format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=1 source intact"),
    );
    if check_find_json {
        assert_find_json_parity(
            &src,
            &gen1_expected,
            &format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=1 find src"),
        );
        assert_find_json_parity(
            &dsts[0].1,
            &gen1_expected,
            &format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=1 find dst-auto"),
        );
    }

    // Generation 2: mutate source tree, then update every copy-path destination in place.
    mutate_to_gen2(&src, &mut meta, &mut rng, same_mtime_hash_edits, false);
    let gen2_expected = snapshot_tree(&src);

    let mut gen2_snapshots = Vec::with_capacity(COPY_PATHS.len());
    for (cp, dst) in &dsts {
        let ctx =
            format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=2 copy-path={cp}");
        if use_rsync_cli {
            run_rsync_diff_cp(&t, &src, dst, cp, extra_args, &ctx);
        } else {
            run_native_diff_cp(&t, &src, dst, cp, extra_args, &ctx);
        }
        let snap = snapshot_tree(dst);
        assert_snapshot_eq(&gen2_expected, &snap, &ctx);
        assert!(
            gen2_expected.file_inodes.is_disjoint(&snap.file_inodes),
            "{ctx}: destination unexpectedly shares an inode with source after gen-2"
        );
        gen2_snapshots.push((cp, snap));
    }
    for (cp, snap) in &gen2_snapshots[1..] {
        let ctx =
            format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=2 parity auto vs {cp}");
        assert_snapshot_eq(&gen2_snapshots[0].1, snap, &ctx);
    }
    assert_snapshot_eq(
        &gen2_expected,
        &snapshot_tree(&src),
        &format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=2 source intact"),
    );
    if check_find_json {
        for (cp, dst) in &dsts {
            assert_find_json_parity(
                dst,
                &gen2_expected,
                &format!("SYQ_DIFF_SEED=0x{seed:016x} profile={profile_name} gen=2 find dst-{cp}"),
            );
        }
    }
}

#[test]
fn differential_native_default_copy_paths_and_find_json() {
    for seed in configured_seeds(DEFAULT_SEED_COUNT, 0) {
        verify_all_copy_paths(seed, "native-default", &[], false, false, true, false);
    }
}

#[test]
fn differential_native_in_place_update_strategies() {
    for seed in configured_seeds(1, 0x100) {
        verify_all_copy_paths(
            seed,
            "in-place-aligned-block",
            &["--in-place=update", "--transfer-strategy=aligned-block"],
            false,
            false,
            false,
            false,
        );
        verify_all_copy_paths(
            seed.wrapping_add(0x50),
            "in-place-whole-file",
            &["--in-place=update", "--transfer-strategy=whole-file"],
            false,
            false,
            false,
            false,
        );
    }
}

#[test]
fn differential_native_hash_same_size_same_mtime_strategies() {
    for seed in configured_seeds(1, 0x200) {
        verify_all_copy_paths(
            seed,
            "hash-aligned-block",
            &["--hash", "--transfer-strategy=aligned-block"],
            false,
            true,
            false,
            false,
        );
        verify_all_copy_paths(
            seed.wrapping_add(0x50),
            "hash-whole-file",
            &["--hash", "--transfer-strategy=whole-file"],
            false,
            true,
            false,
            false,
        );
    }
}

#[test]
fn differential_native_sparse_and_aligned_block() {
    for seed in configured_seeds(1, 0x300) {
        verify_all_copy_paths(
            seed,
            "sparse-aligned-block",
            &["--sparse", "--transfer-strategy=aligned-block"],
            false,
            false,
            false,
            false,
        );
    }
}

#[test]
fn differential_rsync_compat_hardlinks_and_delete() {
    for seed in configured_seeds(1, 0x400) {
        verify_all_copy_paths(seed, "rsync-aH-delete", &[], true, false, true, false);
    }
}

#[test]
fn differential_dir_type_swap_conflict_parity() {
    for seed in configured_seeds(1, 0x480) {
        let t = Tmp::new();
        let _guard = PermissionGuard::new(t.0.clone());
        let src = t.path("src");
        let mut rng = SplitMix64::new(seed);
        let mut meta = generate_gen1_tree(&src, &mut rng, false);
        let gen1_expected = snapshot_tree(&src);

        let dsts: Vec<(&str, PathBuf)> = COPY_PATHS
            .iter()
            .map(|&cp| (cp, t.path(&format!("dst-{cp}"))))
            .collect();
        for (cp, dst) in &dsts {
            let ctx = format!("SYQ_DIFF_SEED=0x{seed:016x} dir-conflict gen=1 copy-path={cp}");
            run_native_diff_cp(&t, &src, dst, cp, &[], &ctx);
        }

        // Introduce file<->dir and symlink<->dir type swaps at existing paths.
        mutate_to_gen2(&src, &mut meta, &mut rng, false, true);

        let mut snapshots = Vec::with_capacity(COPY_PATHS.len());
        for (cp, dst) in &dsts {
            let ctx = format!("SYQ_DIFF_SEED=0x{seed:016x} dir-conflict gen=2 copy-path={cp}");
            let out = spawn_native_diff_cp(&t, &src, dst, cp, &[], &ctx);
            assert_eq!(
                out.status.code(),
                Some(23),
                "{ctx}: expected partial-transfer conflict exit 23, got {}\nstderr:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("cannot replace directory"),
                "{ctx}: missing dir->non-dir conflict diagnostic:\n{err}"
            );
            assert!(
                err.contains("cannot replace non-directory"),
                "{ctx}: missing non-dir->dir conflict diagnostic:\n{err}"
            );
            assert!(
                err.contains("skipping deletions"),
                "{ctx}: expected deletions to be skipped on conflict:\n{err}"
            );
            let snap = snapshot_tree(dst);
            assert!(
                snap.stray_temps.is_empty(),
                "{ctx}: stray .syq-tmp.* entries left behind after conflict: {:?}",
                snap.stray_temps
            );
            // Existing conflicting directories stay intact.
            for dir_rel in &meta.dir_swap_candidates {
                assert!(
                    matches!(snap.entries.get(dir_rel), Some(EntrySnapshot::Dir { .. })),
                    "{ctx}: conflicting dir {} was unexpectedly altered",
                    format_rel(dir_rel)
                );
            }
            // Non-empty swap_dir_1 child stayed intact.
            let kept_child = b"swap_dir_1/nested_child.txt".to_vec();
            assert_eq!(
                snap.entries.get(&kept_child),
                gen1_expected.entries.get(&kept_child),
                "{ctx}: child inside conflicting dir changed"
            );
            snapshots.push((cp, snap));
        }
        // All four copy paths leave identical destination trees even under conflicts.
        for (cp, snap) in &snapshots[1..] {
            assert_snapshot_eq(
                &snapshots[0].1,
                snap,
                &format!("SYQ_DIFF_SEED=0x{seed:016x} dir-conflict gen=2 parity auto vs {cp}"),
            );
        }
    }
}

#[test]
fn differential_find_json_filters_and_depth_parity() {
    for seed in configured_seeds(DEFAULT_SEED_COUNT, 0x500) {
        let t = Tmp::new();
        let _guard = PermissionGuard::new(t.0.clone());
        let src = t.path("src");
        let mut rng = SplitMix64::new(seed);
        let mut meta = generate_gen1_tree(&src, &mut rng, false);

        for gen in [1u8, 2u8] {
            if gen == 2 {
                mutate_to_gen2(&src, &mut meta, &mut rng, false, true);
            }
            let snap = snapshot_tree(&src);
            let ctx = format!("SYQ_DIFF_SEED=0x{seed:016x} find-filters gen={gen}");
            assert_find_json_parity(&src, &snap, &ctx);

            // Non-empty regular files via `--where`.
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["find", "--json", "--where", "kind = 'file' and size > 0B"])
                .current_dir(&src)
                .run()
                .unwrap();
            assert_output_ok(&out);
            let actual: Vec<String> = String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line).unwrap()["path"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            let expected: Vec<String> = snap
                .dfs_order
                .iter()
                .filter(|rel| {
                    matches!(snap.entries[*rel], EntrySnapshot::File { size, .. } if size > 0)
                })
                .map(|rel| std::str::from_utf8(rel).unwrap().to_owned())
                .collect();
            assert_eq!(actual, expected, "{ctx}: --where non-empty files mismatch");

            // Depth limit `--depth 3` (direct children have depth 1 => <= 2 slashes).
            let out_depth = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["find", "--json", "--depth", "3"])
                .current_dir(&src)
                .run()
                .unwrap();
            assert_output_ok(&out_depth);
            let actual_depth: Vec<String> = String::from_utf8(out_depth.stdout)
                .unwrap()
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line).unwrap()["path"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            let expected_depth: Vec<String> = snap
                .dfs_order
                .iter()
                .filter(|rel| rel.iter().filter(|&&b| b == b'/').count() < 3)
                .map(|rel| std::str::from_utf8(rel).unwrap().to_owned())
                .collect();
            assert_eq!(actual_depth, expected_depth, "{ctx}: --depth 3 mismatch");
        }
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn differential_non_utf8_names_copy_paths_and_find_null() {
    if !filesystem_accepts_non_utf8_names() {
        eprintln!("skipping differential_non_utf8_names: temporary filesystem rejects non-UTF-8");
        return;
    }
    for seed in configured_seeds(1, 0x600) {
        verify_all_copy_paths(seed, "non-utf8-native", &[], false, false, false, true);

        let t = Tmp::new();
        let _guard = PermissionGuard::new(t.0.clone());
        let src = t.path("src");
        let mut rng = SplitMix64::new(seed);
        let _meta = generate_gen1_tree(&src, &mut rng, true);
        let snap = snapshot_tree(&src);

        // `syq find --json` refuses raw non-UTF-8 paths with guidance to use `--null`.
        let json_out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["find", "--json"])
            .current_dir(&src)
            .run()
            .unwrap();
        assert!(!json_out.status.success());
        assert!(
            String::from_utf8_lossy(&json_out.stderr).contains("--null"),
            "expected --null hint, got: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );

        // `syq find --null` emits exact raw byte paths in DFS sorted order.
        let null_out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["find", "--null"])
            .current_dir(&src)
            .run()
            .unwrap();
        assert_output_ok(&null_out);
        let listed: Vec<Vec<u8>> = null_out
            .stdout
            .split(|&b| b == 0)
            .filter(|entry| !entry.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(
            listed, snap.dfs_order,
            "SYQ_DIFF_SEED=0x{seed:016x}: find --null mismatch"
        );
    }
}
