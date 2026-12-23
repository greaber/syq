//! A mounted volume: an in-memory tree served over the kernel's FUSE protocol
//! (`include/uapi/linux/fuse.h`), each request answered when `model` says.

use crate::model::{mix, Kind, Model, Spec, KINDS};
use crate::rules::Rules;
use crate::tree::{changed_at, Body, Children, Content, FileSet, Node, Tree};
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

mod op {
    pub const LOOKUP: u32 = 1;
    pub const FORGET: u32 = 2;
    pub const GETATTR: u32 = 3;
    pub const SETATTR: u32 = 4;
    pub const READLINK: u32 = 5;
    pub const SYMLINK: u32 = 6;
    pub const MKDIR: u32 = 9;
    pub const UNLINK: u32 = 10;
    pub const RMDIR: u32 = 11;
    pub const RENAME: u32 = 12;
    pub const LINK: u32 = 13;
    pub const OPEN: u32 = 14;
    pub const READ: u32 = 15;
    pub const WRITE: u32 = 16;
    pub const STATFS: u32 = 17;
    pub const RELEASE: u32 = 18;
    pub const FSYNC: u32 = 20;
    pub const INIT: u32 = 26;
    pub const OPENDIR: u32 = 27;
    pub const READDIR: u32 = 28;
    pub const RELEASEDIR: u32 = 29;
    pub const FSYNCDIR: u32 = 30;
    pub const CREATE: u32 = 35;
    pub const INTERRUPT: u32 = 36;
    pub const DESTROY: u32 = 38;
    pub const BATCH_FORGET: u32 = 42;
    pub const READDIRPLUS: u32 = 44;
    pub const RENAME2: u32 = 45;
}

/// The largest read or write the kernel sends in one request.
const PAYLOAD: usize = 1 << 20;
const HEADER: usize = 40;
/// Names and attributes stay cached this long, as a network client's do
/// while a copy runs: only this mount changes the tree.
const CACHED: u64 = 3600;

/// Nanoseconds of the clock that `Instant` reads.
pub fn now() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is writable for the call.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

fn wall_clock() -> (u64, u32) {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (time.as_secs(), time.subsec_nanos())
}

impl Node {
    /// Note a change made by a request that finishes now.
    fn change(&mut self, wall: (u64, u32), monotonic: u64) {
        self.changed = wall;
        self.touched = monotonic;
    }
}

struct Request {
    opcode: u32,
    node: u64,
    body: Vec<u8>,
}

impl Request {
    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.body[at..at + 4].try_into().unwrap())
    }
    fn u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.body[at..at + 8].try_into().unwrap())
    }
    /// The NUL-terminated names after a fixed part of `skip` bytes.
    fn names(&self, skip: usize) -> impl Iterator<Item = &[u8]> {
        self.body[skip..].split(|&byte| byte == 0)
    }
    fn name(&self, skip: usize) -> &[u8] {
        self.names(skip).next().unwrap_or_default()
    }
}

/// What the storage saw during one copy.
#[derive(Clone, Debug, Default)]
pub struct Load {
    pub requests: [u64; KINDS.len()],
    pub read: u64,
    pub written: u64,
    pub most_outstanding: usize,
    /// Outstanding requests, summed over time.
    pub request_nanoseconds: u64,
}

/// What decides when requests are answered.
pub enum Timing {
    Model(Spec),
    Rules(serde_json::Value, u64),
}

enum Clock {
    Model(Model),
    Rules(Rules),
}

impl Clock {
    fn outstanding(&self) -> usize {
        match self {
            Self::Model(model) => model.outstanding(),
            Self::Rules(rules) => rules.outstanding(),
        }
    }

    fn next(&self, now: u64) -> Option<u64> {
        match self {
            Self::Model(model) => model.next(now),
            Self::Rules(rules) => rules.next(),
        }
    }

    fn advance(&mut self, from: u64, now: u64, finished: impl FnMut(u64, u64)) {
        match self {
            Self::Model(model) => model.advance(from, now, finished),
            Self::Rules(rules) => rules.advance(now, finished),
        }
    }

    fn submit(&mut self, now: u64, id: u64, (kind, file, part, bytes): Work) {
        match self {
            Self::Model(model) => model.submit(now, id, kind, file, part, bytes),
            Self::Rules(rules) if part == 0 => rules.serve(now, id, file, bytes),
            Self::Rules(rules) => rules.send(now, id, bytes),
        }
    }
}

/// What a request asks for, the file it is about, which part of the file, and
/// its payload in bytes.
type Work = (Kind, u64, u64, u64);

struct Volume {
    device: OwnedFd,
    tree: Tree,
    /// The local disk this volume plays, if it does (`preload::DISKS`).
    disk: Option<u64>,
    /// Requests cost no time until the copy starts.
    model: Option<Clock>,
    started: u64,
    clock: u64,
    /// In virtual time no clock ticks during a FUSE wakeup batch, so timestamps
    /// and relative deadlines can reuse one `clock_gettime` sample per wakeup.
    /// In real time (`native`), fresh clocks preserve accurate deadlines.
    virtual_time: bool,
    monotonic: u64,
    wall: Option<(u64, u32)>,
    pending: HashMap<u64, Request>,
    /// Requests so far that may be about a new name, to tell them apart.
    named: u64,
    load: Load,
}

type Reply = Result<Vec<u8>, i32>;

impl Volume {
    fn new(device: OwnedFd, tree: Tree, disk: Option<u64>, virtual_time: bool) -> Self {
        Self {
            device,
            tree,
            disk,
            model: None,
            started: 0,
            clock: 0,
            virtual_time,
            monotonic: 0,
            wall: None,
            pending: HashMap::new(),
            named: 0,
            load: Load::default(),
        }
    }

    fn timestamps(&mut self) -> ((u64, u32), u64) {
        if !self.virtual_time {
            return (wall_clock(), now());
        }
        let wall = *self.wall.get_or_insert_with(wall_clock);
        if self.monotonic == 0 {
            self.monotonic = now();
        }
        (wall, self.monotonic)
    }

    fn attributes(&self, id: u64) -> Result<Vec<u8>, i32> {
        let node = self.tree.nodes.get(&id).ok_or(libc::ENOENT)?;
        let size = match &node.body {
            Body::Directory(_) => 4096,
            Body::File(content) => content.len(),
            Body::Link(target) => target.len() as u64,
        };
        let mut out = Vec::with_capacity(88);
        for value in [
            id,
            size,
            size.div_ceil(512),
            node.modified.0,
            node.modified.0,
            node.changed.0,
        ] {
            out.extend(value.to_le_bytes());
        }
        for value in [
            node.modified.1,
            node.modified.1,
            node.changed.1,
            node.mode,
            node.links,
            node.uid,
            node.gid,
            0,
            4096,
            0,
        ] {
            out.extend(value.to_le_bytes());
        }
        Ok(out)
    }

    fn attribute_reply(&self, id: u64) -> Reply {
        let mut out = CACHED.to_le_bytes().to_vec();
        out.extend([0; 8]);
        out.extend(self.attributes(id)?);
        Ok(out)
    }

    fn entry(&self, id: u64) -> Reply {
        let mut out = Vec::with_capacity(128);
        for value in [id, 0, CACHED, CACHED, 0] {
            out.extend(value.to_le_bytes());
        }
        out.extend(self.attributes(id)?);
        Ok(out)
    }

    fn child(&mut self, parent: u64, name: &[u8]) -> Result<u64, i32> {
        let children = self.tree.children(parent).ok_or(libc::ENOTDIR)?;
        children.get(name).ok_or(libc::ENOENT)
    }

    /// What a request costs by the simulator's rules, where files count from
    /// zero. Part zero is what a file takes its own time for: its first read,
    /// and setting the time of its last change, which is when a network mount
    /// sends what was written. Renaming would not do. The kernel makes renames
    /// in one directory wait for each other, whatever the storage allows.
    fn ruled(&mut self, request: &Request) -> Option<Work> {
        match request.opcode {
            op::READ => {
                let (_, _, offset, bytes) = self.classify(request)?;
                Some((Kind::Read, request.node - Tree::FIRST, offset, bytes))
            }
            // To a time that was given, not to the present.
            op::SETATTR if request.u32(0) & (1 << 5 | 1 << 8) == 1 << 5 => {
                let file = changed_at(request.u32(60))?;
                let bytes = match &self.tree.nodes.get(&request.node)?.body {
                    Body::File(content) => content.len(),
                    _ => return None,
                };
                Some((Kind::Change, file, 0, bytes))
            }
            _ => None,
        }
    }

    /// What a request costs, or nothing for one that is answered at once: no
    /// remote storage would be asked it.
    fn classify(&mut self, request: &Request) -> Option<Work> {
        let node = request.node;
        // The file that a name in this directory stands for. A program may
        // make up new names at random, so times must not depend on them.
        let mut file = |name: &[u8]| {
            self.named += 1;
            self.child(node, name).unwrap_or(mix(self.named))
        };
        Some(match request.opcode {
            op::LOOKUP => (Kind::Look, file(request.name(0)), 0, 0),
            op::GETATTR | op::READLINK => (Kind::Look, node, 1, 0),
            op::READDIR | op::READDIRPLUS => {
                let from = request.u64(8);
                let children = self.tree.children(node)?;
                // The kernel asks once more after the last entry.
                children.after(from.saturating_sub(2)).next()?;
                (Kind::List, node, from, 0)
            }
            op::OPEN => (Kind::Open, node, 0, 0),
            op::READ => {
                let offset = request.u64(8);
                let size = match &self.tree.nodes.get(&node)?.body {
                    Body::File(content) => content.len().saturating_sub(offset),
                    _ => 0,
                };
                let bytes = size.min(u64::from(request.u32(16)));
                (Kind::Read, node, offset, bytes)
            }
            op::WRITE => (
                Kind::Write,
                node,
                request.u64(8),
                u64::from(request.u32(16)),
            ),
            op::SETATTR | op::FSYNC | op::FSYNCDIR => {
                (Kind::Change, node, request.opcode.into(), 0)
            }
            op::CREATE | op::MKDIR | op::SYMLINK | op::LINK => {
                (Kind::Change, file(b""), request.opcode.into(), 0)
            }
            op::UNLINK | op::RMDIR | op::RENAME | op::RENAME2 => {
                let name = request.name(match request.opcode {
                    op::RENAME => 8,
                    op::RENAME2 => 16,
                    _ => 0,
                });
                (Kind::Change, file(name), request.opcode.into(), 0)
            }
            _ => return None,
        })
    }

    fn touch(&mut self, directory: u64) {
        let (wall, monotonic) = self.timestamps();
        if let Some(node) = self.tree.nodes.get_mut(&directory) {
            node.change(wall, monotonic);
            node.modified = node.changed;
        }
    }

    fn create(&mut self, parent: u64, name: &[u8], body: Body, mode: u32) -> Result<u64, i32> {
        let children = self.tree.children(parent).ok_or(libc::ENOTDIR)?;
        if children.get(name).is_some() {
            return Err(libc::EEXIST);
        }
        let (wall, monotonic) = self.timestamps();
        let mut node = Node::new(body, mode, wall);
        node.change(wall, monotonic);
        let id = self.tree.put(parent, name, node);
        self.touch(parent);
        Ok(id)
    }

    /// Drop one name of a file. Its contents stay until nothing uses them;
    /// a volume lives for one copy, so nothing is reclaimed before that.
    fn unlink(&mut self, parent: u64, name: &[u8], directory: bool) -> Result<(), i32> {
        let id = self.child(parent, name)?;
        match &self.tree.nodes[&id].body {
            Body::Directory(_) if !directory => return Err(libc::EISDIR),
            Body::Directory(children) if !children.is_empty() => return Err(libc::ENOTEMPTY),
            Body::Directory(_) => {}
            _ if directory => return Err(libc::ENOTDIR),
            _ => {}
        }
        self.tree.children(parent).unwrap().remove(name);
        let (wall, monotonic) = self.timestamps();
        let node = self.tree.nodes.get_mut(&id).unwrap();
        node.links = node.links.saturating_sub(1);
        node.change(wall, monotonic);
        self.touch(parent);
        Ok(())
    }

    fn rename(&mut self, from: u64, names: (&[u8], &[u8]), to: u64, flags: u32) -> Reply {
        let moved = self.child(from, names.0)?;
        let existing = self.child(to, names.1).ok();
        if flags & libc::RENAME_EXCHANGE != 0 {
            let other = existing.ok_or(libc::ENOENT)?;
            self.tree.children(from).unwrap().remove(names.0);
            self.tree.children(to).unwrap().remove(names.1);
            self.tree.children(from).unwrap().insert(names.0, other);
        } else if existing.is_some() {
            if flags & libc::RENAME_NOREPLACE != 0 {
                return Err(libc::EEXIST);
            }
            let directory = matches!(self.tree.nodes[&moved].body, Body::Directory(_));
            self.unlink(to, names.1, directory)?;
            self.tree.children(from).unwrap().remove(names.0);
        } else {
            self.tree.children(from).unwrap().remove(names.0);
        }
        (self.tree.children(to).ok_or(libc::ENOTDIR)?).insert(names.1, moved);
        let (wall, monotonic) = self.timestamps();
        self.tree
            .nodes
            .get_mut(&moved)
            .unwrap()
            .change(wall, monotonic);
        self.touch(from);
        self.touch(to);
        Ok(Vec::new())
    }

    fn set_attributes(&mut self, request: &Request) -> Reply {
        let valid = request.u32(0);
        let set = |bit: u32| valid & (1 << bit) != 0;
        let (wall, monotonic) = self.timestamps();
        let node = (self.tree.nodes.get_mut(&request.node)).ok_or(libc::ENOENT)?;
        if set(0) {
            node.mode = (node.mode & libc::S_IFMT) | (request.u32(68) & 0o7777);
        }
        if set(1) {
            node.uid = request.u32(76);
        }
        if set(2) {
            node.gid = request.u32(80);
        }
        if set(3) {
            let Body::File(content) = &mut node.body else {
                return Err(libc::EISDIR);
            };
            content.bytes().resize(request.u64(16) as usize, 0);
            node.modified = wall;
        }
        if set(8) {
            node.modified = wall;
        } else if set(5) {
            node.modified = (request.u64(40), request.u32(60));
        }
        node.change(wall, monotonic);
        self.attribute_reply(request.node)
    }

    fn list(&mut self, request: &Request, plus: bool) -> Reply {
        let (from, size) = (request.u64(8), request.u32(16) as usize);
        let mut out = Vec::new();
        let mut entries = Vec::new();
        for (position, name) in [(1, &b"."[..]), (2, &b".."[..])] {
            if from < position {
                entries.push((position, name.to_vec(), request.node, true));
            }
        }
        let children = self.tree.children(request.node).ok_or(libc::ENOTDIR)?;
        for (position, name, id) in children.after(from.saturating_sub(2)) {
            // Enough for the smallest entries that could fill the reply.
            if entries.len() * 32 > size {
                break;
            }
            entries.push((position + 2, name.to_vec(), id, false));
        }
        for (position, name, id, dot) in entries {
            let entry = if !plus {
                Vec::new()
            } else if dot {
                // A zero node tells the kernel to keep no entry for it.
                vec![0; 128]
            } else {
                self.entry(id)?
            };
            let length = entry.len() + (24 + name.len()).next_multiple_of(8);
            if out.len() + length > size {
                break;
            }
            let end = out.len() + length;
            let kind = (self.tree.nodes[&id].mode & libc::S_IFMT) >> 12;
            out.extend(entry);
            out.extend(id.to_le_bytes());
            out.extend(position.to_le_bytes());
            out.extend((name.len() as u32).to_le_bytes());
            out.extend(kind.to_le_bytes());
            out.extend(name);
            out.resize(end, 0);
        }
        Ok(out)
    }

    fn execute(&mut self, request: &Request) -> Reply {
        let node = request.node;
        match request.opcode {
            op::INIT => {
                let flags = request.u32(12)
                    & ((1 << 0) // asynchronous reads
                        | (1 << 3) // truncation as part of open
                        | (1 << 5) // writes larger than a page
                        | (1 << 13) // attributes with directory entries
                        | (1 << 18) // parallel directory operations
                        | (1 << 22)); // requests of more than 32 pages
                let mut out = Vec::with_capacity(64);
                for value in [7u32, 31, PAYLOAD as u32, flags] {
                    out.extend(value.to_le_bytes());
                }
                // Background requests, and when to call that congested. The
                // model limits concurrency, so the client must not.
                out.extend(1024u16.to_le_bytes());
                out.extend(1024u16.to_le_bytes());
                out.extend((PAYLOAD as u32).to_le_bytes());
                out.extend(1u32.to_le_bytes()); // timestamps to the nanosecond
                out.extend(((PAYLOAD / 4096) as u16).to_le_bytes());
                out.resize(64, 0);
                Ok(out)
            }
            op::LOOKUP => {
                let id = self.child(node, request.name(0))?;
                self.entry(id)
            }
            op::GETATTR => self.attribute_reply(node),
            op::SETATTR => self.set_attributes(request),
            op::READLINK => match &self.tree.nodes[&node].body {
                Body::Link(target) => Ok(target.clone()),
                _ => Err(libc::EINVAL),
            },
            op::SYMLINK => {
                let mut names = request.names(0);
                let name = names.next().unwrap_or_default();
                let target = names.next().unwrap_or_default().to_vec();
                let id = self.create(node, name, Body::Link(target), 0o777)?;
                self.entry(id)
            }
            op::MKDIR => {
                let body = Body::Directory(Children::default());
                let id = self.create(node, request.name(8), body, request.u32(0))?;
                self.entry(id)
            }
            op::UNLINK | op::RMDIR => {
                self.unlink(node, request.name(0), request.opcode == op::RMDIR)?;
                Ok(Vec::new())
            }
            op::RENAME | op::RENAME2 => {
                let (skip, flags) = if request.opcode == op::RENAME {
                    (8, 0)
                } else {
                    (16, request.u32(8))
                };
                let mut names = request.names(skip);
                let from = names.next().unwrap_or_default();
                let to = names.next().unwrap_or_default();
                self.rename(node, (from, to), request.u64(0), flags)
            }
            op::LINK => {
                let (target, name) = (request.u64(0), request.name(8));
                if self.child(node, name).is_ok() {
                    return Err(libc::EEXIST);
                }
                let (wall, monotonic) = self.timestamps();
                let linked = self.tree.nodes.get_mut(&target).ok_or(libc::ENOENT)?;
                linked.links += 1;
                linked.change(wall, monotonic);
                self.tree.children(node).unwrap().insert(name, target);
                self.touch(node);
                self.entry(target)
            }
            op::CREATE => {
                let body = Body::File(Content::Bytes(Vec::new()));
                let id = self.create(node, request.name(16), body, request.u32(4))?;
                let mut out = self.entry(id)?;
                out.extend([0; 16]);
                Ok(out)
            }
            op::OPEN => {
                if request.u32(0) & libc::O_TRUNC as u32 != 0 {
                    if let Some(Node {
                        body: Body::File(content),
                        ..
                    }) = self.tree.nodes.get_mut(&node)
                    {
                        *content = Content::Bytes(Vec::new());
                    }
                }
                Ok(vec![0; 16])
            }
            op::OPENDIR => Ok(vec![0; 16]),
            op::READ => match &self.tree.nodes[&node].body {
                Body::File(content) => Ok(content.read(request.u64(8), request.u32(16) as usize)),
                _ => Err(libc::EISDIR),
            },
            op::WRITE => {
                let (offset, data) = (request.u64(8) as usize, &request.body[40..]);
                let (wall, monotonic) = self.timestamps();
                let file = self.tree.nodes.get_mut(&node).ok_or(libc::ENOENT)?;
                let Body::File(content) = &mut file.body else {
                    return Err(libc::EISDIR);
                };
                let bytes = content.bytes();
                if bytes.len() < offset + data.len() {
                    bytes.resize(offset + data.len(), 0);
                }
                bytes[offset..offset + data.len()].copy_from_slice(data);
                file.change(wall, monotonic);
                file.modified = file.changed;
                let mut out = (data.len() as u32).to_le_bytes().to_vec();
                out.extend([0; 4]);
                Ok(out)
            }
            op::STATFS => {
                let mut out = Vec::with_capacity(80);
                let files = self.disk.map_or(1 << 30, |disk| (1 << 40) + disk);
                for value in [1u64 << 30, 1 << 29, 1 << 29, files, files] {
                    out.extend(value.to_le_bytes());
                }
                for value in [4096u32, 255, 4096] {
                    out.extend(value.to_le_bytes());
                }
                out.resize(80, 0);
                Ok(out)
            }
            op::READDIR => self.list(request, false),
            op::READDIRPLUS => self.list(request, true),
            op::RELEASE | op::RELEASEDIR | op::FSYNC | op::FSYNCDIR | op::DESTROY => Ok(Vec::new()),
            // The kernel stops asking for what a volume does not support.
            _ => Err(libc::ENOSYS),
        }
    }

    fn reply(&mut self, unique: u64, request: &Request) {
        let (error, body) = match self.execute(request) {
            Ok(body) => (0, body),
            Err(error) => (-error, Vec::new()),
        };
        let mut out = Vec::with_capacity(16 + body.len());
        out.extend((16 + body.len() as u32).to_le_bytes());
        out.extend(error.to_le_bytes());
        out.extend(unique.to_le_bytes());
        out.extend(body);
        // SAFETY: the buffer is valid for its length. The kernel takes a
        // whole reply or none; it refuses one only for an interrupted request.
        unsafe { libc::write(self.device.as_raw_fd(), out.as_ptr().cast(), out.len()) };
    }

    /// Answer what is due and return when something next is (absolute monotonic
    /// nanoseconds).
    fn settle(&mut self) -> Option<u64> {
        self.model.as_ref()?;
        let current = now();
        self.monotonic = current;
        self.wall = None;
        let at = current.saturating_sub(self.started);
        let model = self.model.as_mut()?;
        let mut finished = Vec::new();
        self.load.request_nanoseconds += (at - self.clock) * model.outstanding() as u64;
        model.advance(self.clock, at, |_, id| finished.push(id));
        self.clock = at;
        let next = model.next(at);
        for unique in finished {
            let request = self.pending.remove(&unique).expect("a pending request");
            self.reply(unique, &request);
        }
        next.map(|next| next + self.started)
    }

    /// Virtual-time helper: settle and return relative nanoseconds until the
    /// next event without taking a second `clock_gettime` sample.
    fn settle_wait(&mut self) -> Option<u64> {
        let next = self.settle()?;
        Some(next.saturating_sub(self.monotonic))
    }

    fn begin_batch(&mut self) {
        if self.model.is_some() {
            self.settle();
        } else if self.virtual_time {
            self.monotonic = now();
            self.wall = None;
        }
    }

    /// Answer anything due immediately at `self.clock` after accepting a batch,
    /// and return how many nanoseconds until the next scheduled completion.
    fn next_wait(&mut self) -> Option<u64> {
        loop {
            let model = self.model.as_mut()?;
            let next = model.next(self.clock)?;
            if next > self.clock {
                return Some(next - self.clock);
            }
            let mut finished = Vec::new();
            model.advance(self.clock, self.clock, |_, id| finished.push(id));
            if finished.is_empty() {
                return Some(0);
            }
            for unique in finished {
                let request = self.pending.remove(&unique).expect("a pending request");
                self.reply(unique, &request);
            }
        }
    }

    fn accept(&mut self, message: &[u8]) {
        let field = |at: usize| u32::from_le_bytes(message[at..at + 4].try_into().unwrap());
        let long = |at: usize| u64::from_le_bytes(message[at..at + 8].try_into().unwrap());
        let unique = long(8);
        let request = Request {
            opcode: field(4),
            node: long(16),
            body: message[HEADER..].to_vec(),
        };
        if matches!(
            request.opcode,
            op::FORGET | op::BATCH_FORGET | op::INTERRUPT
        ) {
            return;
        }
        let work = match self.model {
            Some(Clock::Model(_)) => self.classify(&request),
            Some(Clock::Rules(_)) => self.ruled(&request),
            None => None,
        };
        let (Some(work), Some(model)) = (work, self.model.as_mut()) else {
            self.reply(unique, &request);
            return;
        };
        let (kind, _, _, bytes) = work;
        self.load.requests[kind as usize] += 1;
        match kind {
            Kind::Read => self.load.read += bytes,
            Kind::Write => self.load.written += bytes,
            _ => {}
        }
        self.pending.insert(unique, request);
        model.submit(self.clock, unique, work);
        self.load.most_outstanding = self.load.most_outstanding.max(model.outstanding());
    }
}

/// A served mount. Dropping it unmounts and joins the server.
pub struct Mounted {
    path: PathBuf,
    volume: Arc<Mutex<Volume>>,
    wake: Arc<OwnedFd>,
    server: Option<JoinHandle<()>>,
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

impl Mounted {
    pub fn new(path: &Path, tree: Tree, disk: Option<u64>, virtual_time: bool) -> io::Result<Self> {
        std::fs::create_dir_all(path)?;
        // SAFETY: plain system calls on valid strings; the new descriptors
        // are owned from here.
        let (device, wake) = unsafe {
            let device = check(libc::open(
                c"/dev/fuse".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            ))?;
            let device = OwnedFd::from_raw_fd(device);
            let wake = check(libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK))?;
            (device, OwnedFd::from_raw_fd(wake))
        };
        let target = CString::new(path.as_os_str().as_encoded_bytes())?;
        let options = CString::new(format!(
            "fd={},rootmode=40755,user_id=0,group_id=0,default_permissions,max_read={PAYLOAD}",
            device.as_raw_fd()
        ))?;
        // SAFETY: every pointer is a NUL-terminated string that outlives the call.
        check(unsafe {
            libc::mount(
                c"wind-tunnel".as_ptr(),
                target.as_ptr(),
                c"fuse".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                options.as_ptr().cast(),
            )
        })?;
        let volume = Arc::new(Mutex::new(Volume::new(device, tree, disk, virtual_time)));
        let wake = Arc::new(wake);
        let server = {
            let (volume, wake) = (volume.clone(), wake.clone());
            std::thread::spawn(move || serve(&volume, &wake, virtual_time))
        };
        Ok(Self {
            path: path.to_owned(),
            volume,
            wake,
            server: Some(server),
        })
    }

    fn wake(&self) {
        // SAFETY: an eventfd takes eight bytes.
        unsafe { libc::write(self.wake.as_raw_fd(), 1u64.to_ne_bytes().as_ptr().cast(), 8) };
    }

    /// Requests take time from now on, on a schedule that starts now.
    pub fn start(&self, timing: &Timing, at: u64) {
        let mut volume = self.volume.lock().unwrap();
        volume.model = Some(match timing {
            Timing::Model(spec) => Clock::Model(Model::new(spec.clone())),
            Timing::Rules(rules, seed) => Clock::Rules(Rules::new(rules, *seed)),
        });
        volume.started = at;
        volume.clock = 0;
        volume.load = Load::default();
        drop(volume);
        self.wake();
    }

    /// Requests cost nothing again. Returns what the storage saw meanwhile.
    pub fn stop(&self) -> Load {
        let mut volume = self.volume.lock().unwrap();
        volume.settle();
        for (unique, request) in std::mem::take(&mut volume.pending) {
            volume.reply(unique, &request);
        }
        volume.model = None;
        std::mem::take(&mut volume.load)
    }
}

impl Mounted {
    /// When each file of the set was last changed at its final name, if a
    /// request ever did. Asking the server leaves its clients' caches alone,
    /// which watching the mount would not.
    pub fn arrivals(&self, files: &FileSet) -> Vec<Option<u64>> {
        let mut volume = self.volume.lock().unwrap();
        (0..files.count())
            .map(|index| {
                let file = files.file(index, 0);
                let node = volume.tree.find(&file.directory, &file.name)?;
                (node.touched > 0).then_some(node.touched)
            })
            .collect()
    }

    pub fn verify(&self, files: &FileSet, version: u64) -> (u64, u64) {
        self.volume.lock().unwrap().tree.verify(files, version)
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = crate::unmount(&self.path);
        self.wake();
        let _ = self.server.take().unwrap().join();
    }
}

fn serve(volume: &Mutex<Volume>, wake: &OwnedFd, virtual_time: bool) {
    let device = volume.lock().unwrap().device.as_raw_fd();
    let mut buffer = vec![0u8; PAYLOAD + 64 * 1024];
    let mut wait = if virtual_time {
        volume.lock().unwrap().settle_wait()
    } else {
        None
    };
    loop {
        if !virtual_time {
            let next = volume.lock().unwrap().settle();
            wait = next.map(|at| at.saturating_sub(now()));
        }
        let time = wait.map(|wait| libc::timespec {
            tv_sec: (wait / 1_000_000_000) as libc::time_t,
            tv_nsec: (wait % 1_000_000_000) as libc::c_long,
        });
        let mut ready = [device, wake.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: the array and the optional time are valid for the call.
        unsafe {
            libc::ppoll(
                ready.as_mut_ptr(),
                2,
                time.as_ref().map_or(std::ptr::null(), |time| time),
                std::ptr::null(),
            );
            if ready[1].revents != 0 {
                libc::read(wake.as_raw_fd(), buffer.as_mut_ptr().cast(), 8);
            }
        }
        if ready[0].revents == 0 {
            if virtual_time {
                wait = volume.lock().unwrap().settle_wait();
            }
            continue;
        }
        let mut volume = volume.lock().unwrap();
        volume.begin_batch();
        loop {
            // SAFETY: the buffer is writable for its length.
            let count = unsafe { libc::read(device, buffer.as_mut_ptr().cast(), buffer.len()) };
            if count < 0 {
                match io::Error::last_os_error().raw_os_error() {
                    // Unmounted.
                    Some(libc::ENODEV) => return,
                    Some(libc::ENOENT | libc::EINTR) => continue,
                    _ => break,
                }
            }
            volume.accept(&buffer[..count as usize]);
        }
        if virtual_time {
            wait = volume.next_wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_in_one_directory_are_about_different_files() {
        let mut tree = Tree::new();
        tree.fill(&FileSet::new(&[(2, 1)], 64, 1), 0);
        let device = std::fs::File::open("/dev/null").unwrap().into();
        let mut volume = Volume::new(device, tree, None, true);
        let mut file = |opcode, body: &[u8]| {
            let body = body.to_vec();
            let request = Request {
                opcode,
                node: 2,
                body,
            };
            volume.classify(&request).unwrap().1
        };
        // Or a slow file would slow down everything created beside it.
        let new = file(op::CREATE, &[0; 24]);
        assert_ne!(new, file(op::CREATE, &[0; 24]));
        assert_ne!(new, 2);
        let known = file(op::LOOKUP, b"f0000001\0");
        assert_ne!(known, file(op::LOOKUP, b"f0000000\0"));
        assert_eq!(known, file(op::UNLINK, b"f0000001\0"));
        assert_eq!(
            known,
            file(op::RENAME, b"\x02\0\0\0\0\0\0\0f0000001\0new\0")
        );
    }

    #[test]
    fn by_the_simulators_rules_a_file_costs_its_time_once_read_and_once_written() {
        let files = FileSet::in_turn(3, &[10, 3 << 20], 1);
        let mut tree = Tree::new();
        tree.fill(&files, 1);
        let device = std::fs::File::open("/dev/null").unwrap().into();
        let mut volume = Volume::new(device, tree, None, true);
        let mut cost = |opcode, node, body: &[u8]| {
            let body = body.to_vec();
            (volume.ruled(&Request { opcode, node, body }))
                .map(|(_, file, part, bytes)| (file, part, bytes))
        };
        let read = |offset: u64| {
            let mut body = vec![0; 24];
            body[8..16].copy_from_slice(&offset.to_le_bytes());
            body[16..20].copy_from_slice(&(1u32 << 20).to_le_bytes());
            body
        };
        assert_eq!(cost(op::READ, Tree::FIRST, &read(0)), Some((0, 0, 10)));
        assert_eq!(
            cost(op::READ, Tree::FIRST + 1, &read(0)),
            Some((1, 0, 1 << 20))
        );
        assert_eq!(
            cost(op::READ, Tree::FIRST + 1, &read(2 << 20)),
            Some((1, 2 << 20, 1 << 20))
        );
        let set = |valid: u32, nanosecond: u32| {
            let mut body = vec![0; 88];
            body[..4].copy_from_slice(&valid.to_le_bytes());
            body[60..64].copy_from_slice(&nanosecond.to_le_bytes());
            body
        };
        // The third file, while a copy still has it under another name.
        let time = files.file(2, 1).modified.1;
        assert_eq!(
            cost(op::SETATTR, Tree::FIRST, &set(1 << 5, time)),
            Some((2, 0, 10))
        );
        assert_eq!(cost(op::SETATTR, Tree::FIRST, &set(1, time)), None);
        assert_eq!(
            cost(op::SETATTR, Tree::FIRST, &set(1 << 5 | 1 << 8, time)),
            None
        );
        assert_eq!(cost(op::SETATTR, Tree::FIRST - 1, &set(1 << 5, 0)), None);
        assert_eq!(cost(op::OPEN, Tree::FIRST, &[0; 8]), None);
        assert_eq!(cost(op::CREATE, Tree::FIRST - 1, &[0; 24]), None);
    }
}
