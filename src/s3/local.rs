use super::client::{Metadata, ObjectKind};
use crate::{
    cli::{Args, Existence, Placement, SourceSelection},
    native_rm::{source_key, source_lookalike_key},
    proto::OperatorSymlinkPolicy,
    rooted::{
        root_metadata_from_std, OperatorFinalComponent, OperatorResolver, PinnedPath, RelativePath,
        Root, RootMetadata,
    },
    scan::ahead::{Order, Reader, Reading},
};
use anyhow::{bail, Context, Result};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    fs::File,
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};
use syq_rooted::{fs_caps::renumbers_files, HeldParent};

/// The file at a source's path is no longer the one selected for the copy.
#[derive(Debug)]
pub(super) struct SourceChanged(String);
impl std::fmt::Display for SourceChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "source changed during S3 copy: {}", self.0)
    }
}
impl std::error::Error for SourceChanged {}

/// A source that the command or its mapping names.
pub(super) struct Selected {
    /// What it is beneath, or the directory that it is.
    root: Arc<Root>,
    /// Its name in `root`, unless it is a directory.
    leaf: Option<Vec<u8>>,
    /// As it was named.
    label: Vec<u8>,
    /// How much of the key of what is in this directory comes before its path there.
    above: usize,
    mapped: bool,
    open_noatime: bool,
    pub metadata: Option<crate::mapping::Metadata>,
    pub expected_hash: Option<crate::hashing::Digest>,
    // Keep a selected leaf alive so an unlink cannot recycle its inode.
    _pin: Option<File>,
}
/// Something to upload: what was selected, or an entry of that directory. A plan can hold
/// millions of these, so each has only what it does not share with the others.
#[derive(Clone)]
pub(super) struct Source {
    pub selected: Arc<Selected>,
    pub meta: RootMetadata,
    /// That of the object. It ends with the path in a selected directory, and with a slash
    /// if this is one itself.
    pub key: String,
}
impl Source {
    fn path(&self) -> &[u8] {
        let within = || {
            // The key of the directory itself can end before that.
            let path = self.key.get(self.selected.above..).unwrap_or("");
            path.strip_suffix('/').unwrap_or(path).as_bytes()
        };
        self.selected.leaf.as_deref().unwrap_or_else(within)
    }
    /// Where it is, beginning with the source as it was named.
    pub fn label(&self) -> Vec<u8> {
        match self.selected.leaf {
            Some(_) => self.selected.label.clone(),
            None => crate::fsops::join(&self.selected.label, self.path()),
        }
    }
    fn root(&self) -> &Arc<Root> {
        &self.selected.root
    }
    pub fn expression_path(&self) -> &[u8] {
        if self.selected.mapped {
            &self.selected.label
        } else {
            crate::expression::source_path(&self.selected.label, self.path())
        }
    }
    pub fn expression_file(&self) -> Result<crate::expression::File<'static>> {
        let mut file = crate::expression::file_from_root(self.meta);
        if self.meta.is_symlink() {
            file.link_target = Some(self.link_target()?.into());
        }
        Ok(file)
    }
    pub fn kind(&self) -> ObjectKind {
        if self.meta.is_dir() {
            ObjectKind::Dir
        } else if self.meta.is_symlink() {
            ObjectKind::Symlink
        } else {
            ObjectKind::File
        }
    }
    /// The size of the object this becomes.
    pub fn object_size(&self) -> u64 {
        match self.kind() {
            ObjectKind::Dir => 0,
            // No target is empty, but links in /proc and /sys say that theirs is.
            ObjectKind::Symlink if self.meta.len == 0 => {
                self.link_target().map_or(0, |target| target.len() as u64)
            }
            _ => self.meta.len,
        }
    }
    fn link_target(&self) -> Result<Vec<u8>> {
        self.root().read_link(&RelativePath::new(self.path())?)
    }
    pub fn open(&self) -> Result<File> {
        let path = RelativePath::new(self.path())?;
        self.prepare(self.root().open_regular_read_known(&path)?)
    }
    /// The same, with `held` keeping its directory open for the next one there.
    fn open_held(&self, held: &mut Option<HeldParent>) -> Result<File> {
        let path = RelativePath::new(self.path())?;
        self.prepare(self.root().open_regular_read_held(&path, held)?)
    }
    fn prepare(&self, (file, metadata): (File, std::fs::Metadata)) -> Result<File> {
        self.check_metadata(&metadata, &file)?;
        crate::inode_metadata::prepare_read(&file, self.selected.open_noatime);
        if self.meta.len == 0 && self.root().may_understate_sizes_on(self.meta.dev) {
            crate::fsops::refuse_understated_size(&file)
                .with_context(|| String::from_utf8_lossy(&self.label()).into_owned())?;
        }
        Ok(file)
    }
    /// Read all of it to the end of `out`, with `held` as for [`Self::open_held`]. What is
    /// there afterwards is no use if this fails.
    pub fn read_held(&self, held: &mut Option<HeldParent>, out: &mut Vec<u8>) -> Result<()> {
        let file = self.open_held(held)?;
        let start = out.len();
        out.resize(start + self.meta.len as usize, 0);
        file.read_exact_at(&mut out[start..], 0)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::UnexpectedEof => self.changed(),
                _ => error.into(),
            })?;
        self.check(&file)
    }
    pub fn check(&self, file: &File) -> Result<()> {
        self.check_metadata(&file.metadata()?, file)
    }
    fn check_metadata(&self, m: &std::fs::Metadata, file: &File) -> Result<()> {
        if self.is_renumbered(root_metadata_from_std(m)?, || renumbers_files(file)) {
            return Ok(());
        }
        if (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ) != (
            self.meta.dev,
            self.meta.ino,
            self.meta.len,
            self.meta.mtime,
            self.meta.mtime_nsec as i64,
            self.meta.ctime,
            self.meta.ctime_nsec as i64,
        ) || (m.nlink() == 0 && self.meta.nlink > 0)
        {
            // Some filesystems, such as ZFS, keep the change time when the
            // last name of a file is removed.
            return Err(self.changed());
        }
        Ok(())
    }
    /// Check that the selected file is still there, as it was. [`Self::open`] tells the same.
    pub fn is_still_there(&self, held: &mut Option<HeldParent>) -> Result<()> {
        let path = RelativePath::new(self.path())?;
        // Opening it says what is wrong, if anything is.
        let now = self.root().metadata_held(&path, held).ok();
        let same = |now: RootMetadata| {
            let renumbers = || {
                let directory = self.root().parent_directory(&path);
                directory.is_ok_and(|it| renumbers_files(&it))
            };
            now.same_except_access_time(self.meta) || self.is_renumbered(now, renumbers)
        };
        match now.is_some_and(same) {
            true => Ok(()),
            // That says what is wrong, if it is not simply another file.
            false => self.open().map(drop).and(Err(self.changed())),
        }
    }
    /// Whether what is there `now` is the selected file or symlink with another
    /// inode number, on a filesystem that `renumbers` what nobody has open, as that
    /// of a memory card does. exFAT keeps no change time either, and then gives it
    /// its modification time instead.
    fn is_renumbered(&self, now: RootMetadata, renumbers: impl FnOnce() -> bool) -> bool {
        let before = self.meta;
        let changed_at = |file: RootMetadata| (file.ctime, file.ctime_nsec);
        let modified_at = |file: RootMetadata| (file.mtime, file.mtime_nsec);
        let looks = |file: RootMetadata| (file.dev, file.file_type(), file.len, modified_at(file));
        now.ino != before.ino
            && now.nlink > 0
            && looks(now) == looks(before)
            && [changed_at(before), modified_at(now)].contains(&changed_at(now))
            && renumbers()
    }
    /// The error for a source that no longer matches its selected file.
    pub fn changed(&self) -> anyhow::Error {
        SourceChanged(String::from_utf8_lossy(&self.label()).into_owned()).into()
    }
    pub fn metadata(&self, hash: Option<String>) -> Metadata {
        let mut metadata = Metadata {
            kind: self.kind(),
            mode: self.meta.mode & 0o7777,
            uid: self.meta.uid,
            gid: self.meta.gid,
            mtime: self.meta.mtime,
            nsec: self.meta.mtime_nsec,
            hash,
            hash_algorithm: crate::hashing::HashAlgorithm::Blake3,
        };
        if let Some(attributes) = self.selected.metadata {
            metadata.override_with(&attributes);
        }
        metadata
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        if self.kind() == ObjectKind::Dir {
            return Ok(Vec::new());
        }
        let path = RelativePath::new(self.path())?;
        let renumbers = || {
            let directory = self.root().parent_directory(&path);
            directory.is_ok_and(|it| renumbers_files(&it))
        };
        let unchanged = || -> Result<bool> {
            let now = self.root().metadata(&path)?;
            Ok(now.same_except_access_time(self.meta) || self.is_renumbered(now, renumbers))
        };
        if !unchanged()? {
            bail!("symlink changed during S3 copy");
        }
        let target = self.root().read_link(&path)?;
        if !unchanged()? {
            bail!("symlink changed during S3 copy");
        }
        // With such a size, a changed target could pass for the one that was copied.
        if self.meta.len != 0 && self.meta.len != target.len() as u64 {
            bail!("the filesystem reports a wrong size for this symlink");
        }
        Ok(target)
    }
}

pub(super) fn hash_file_as(
    mut file: File,
    algorithm: super::checksum::ComparisonAlgorithm,
) -> Result<String> {
    let mut hasher = algorithm.hasher();
    let mut buffer = super::file_body::scratch();
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        total += n as u64;
    }
    #[cfg(debug_assertions)]
    crate::fsops::record_test_event("SYQ_TEST_LOCAL_HASHES", format_args!("hash {total}"))?;
    let _ = total;
    Ok(hasher.finish())
}

pub(super) fn key_path(bytes: &[u8]) -> Result<String> {
    let path = std::str::from_utf8(bytes).with_context(|| {
        format!(
            "S3 keys require UTF-8 filenames: {:?}",
            OsStr::from_bytes(bytes)
        )
    })?;
    let path = if path == "." { "" } else { path };
    if !path.is_empty() {
        RelativePath::new(path.as_bytes()).with_context(|| {
            format!("S3 key {path:?} must have relative, nonempty components without . or ..")
        })?;
    }
    if path.len() > 1024 {
        bail!("S3 key exceeds 1024 bytes: {path:?}");
    }
    Ok(path.to_owned())
}
pub(super) fn join(a: &str, b: &str) -> String {
    if a.is_empty() {
        b.to_owned()
    } else if b.is_empty() {
        a.to_owned()
    } else {
        // Of its exact length, since a plan can keep millions of these.
        [a, "/", b].concat()
    }
}

/// The key an upload gives the named source `location` under the destination
/// `target`: the destination itself for `--as` and for a source whose
/// contents are copied, and otherwise the source's own name inside it.
pub(super) fn upload_destination(
    args: &Args,
    target: &str,
    location: &crate::cli::Location,
) -> Result<String> {
    if args.native.placement == Placement::As || location.copies_contents() {
        return Ok(target.to_owned());
    }
    let name = crate::cli::native_basename(&location.path).with_context(|| {
        format!(
            "source has no basename: {:?}",
            OsStr::from_bytes(&location.path)
        )
    })?;
    Ok(join(
        target,
        &key_path(name)
            .with_context(|| format!("source {:?}", OsStr::from_bytes(&location.path)))?,
    ))
}

pub(super) fn filter_directory_markers<T>(
    items: &mut Vec<T>,
    mode: super::DirectoryMarkers,
    extra_paths: &[String],
    selected_paths: &[String],
    is_dir: impl Fn(&T) -> bool,
    normalized_path: impl Fn(&T) -> &str,
) {
    match mode {
        super::DirectoryMarkers::All => {}
        super::DirectoryMarkers::None => items.retain(|item| !is_dir(item)),
        super::DirectoryMarkers::Empty => {
            let mut empty_dirs: std::collections::HashSet<String> = items
                .iter()
                .filter(|item| is_dir(item))
                .map(|item| normalized_path(item).trim_end_matches('/'))
                .filter(|path| !path.is_empty())
                .map(str::to_owned)
                .collect();
            if !empty_dirs.is_empty() {
                for raw in items
                    .iter()
                    .map(&normalized_path)
                    .chain(selected_paths.iter().map(String::as_str))
                    .chain(extra_paths.iter().map(String::as_str))
                {
                    let path = raw.trim_end_matches('/');
                    for (slash, _) in path.match_indices('/') {
                        empty_dirs.remove(&path[..slash]);
                    }
                    if empty_dirs.is_empty() {
                        break;
                    }
                }
            }
            items.retain(|item| {
                !is_dir(item) || empty_dirs.contains(normalized_path(item).trim_end_matches('/'))
            });
        }
    }
}

pub(super) struct UploadPlan {
    pub sources: Vec<Source>,
    /// What a move's copy tells of all that it found, also what it needs no
    /// object for (`ResultsWriter::emit_sources`). It then uploads nothing else
    /// in the place of any of them (`Source::check`).
    pub found: Vec<crate::native_rm::EntryKey>,
    pub prune: super::prune::Plan,
    pub ignored: u64,
    pub excluded: u64,
    pub single_object: Option<bool>,
}

#[cfg(test)]
pub(super) fn upload_plan(args: &Args) -> Result<UploadPlan> {
    upload_plan_shown(args, |_| {})
}

/// The same, which shows the sources that it has found so far now and then. Those that are
/// taken away meanwhile are not in the plan.
pub(super) fn upload_plan_shown(
    args: &Args,
    mut found_some: impl FnMut(&mut Vec<Source>),
) -> Result<UploadPlan> {
    /// So many others have to be found before the next time.
    const SOME: usize = 512;
    let mut next = SOME;
    let mut ignored_count = 0;
    let mut excluded = 0;
    let mut prune = super::prune::Plan::default();
    let count = args.native.locations.len() - 1;
    let target = key_path(&args.native.locations[count].path)?;
    let base_name = args
        .native
        .source_root
        .as_deref()
        .or(args.native.source_cwd.as_deref());
    let base_path = crate::fsops::resolve(base_name.unwrap_or(b"."));
    let context = || crate::transfer::source_context(&args.native.locations[0], args);
    let policy = if args.follows_native_source_paths() {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    let base = match OperatorResolver::resolve_process(
        base_path.as_os_str().as_bytes(),
        policy,
        OperatorFinalComponent::Directory,
        false,
        &mut Vec::new(),
    )
    .map_err(crate::fsops::path_lookup_error)
    .with_context(|| {
        format!(
            "{}: {}",
            context(),
            crate::fsops::source_base_label(base_name, args.native.source_root.is_some())
        )
    })? {
        PinnedPath::Directory(d) => d.into_parts().0,
        _ => bail!("source base is not a directory"),
    };
    let matcher = crate::scan::build_ignore(&args.selection.ignore_lines)?.map(Arc::new);
    let mut selectors = Vec::new();
    if args.mapping.input.is_some() {
        let manifest = crate::mapping::load(args)?;
        for (_, entry) in &manifest.entries {
            selectors.push((
                entry.src.clone(),
                join(&target, &key_path(&entry.dst)?),
                SourceSelection::Named,
                entry.kind,
                entry.expected_hash.clone(),
                entry.metadata,
            ));
        }
    } else {
        for location in &args.native.locations[..count] {
            let destination = upload_destination(args, &target, location)?;
            selectors.push((
                location.path.clone(),
                destination,
                location.selection,
                None,
                None,
                None,
            ));
        }
    }
    let mut out = Vec::new();
    let mut found = Vec::new();
    let tells = crate::results::tells_sources(args);
    let mut find = |label: &[u8], identity, looks| {
        if tells {
            found.push(source_key(label, b"", identity, looks));
            // Whether inode numbers last here is not worth asking for this.
            found.extend(source_lookalike_key(label, b"", identity, looks));
        }
    };
    // Resolve and check every selector before walking any tree, so a bad
    // selector fails at once. Named symlinks are reported together.
    let mut links = Vec::new();
    let named_sources = selectors.len();
    let mut selected = Vec::with_capacity(selectors.len());
    for (path, destination, selection, declared_kind, expected_hash, metadata) in selectors {
        let resolved = crate::fsops::resolve(&path);
        let pinned = if resolved.is_absolute() {
            if args.native.source_root.is_some() {
                bail!("absolute source beneath --root");
            }
            OperatorResolver::resolve_process(
                resolved.as_os_str().as_bytes(),
                policy,
                OperatorFinalComponent::Entry {
                    follow_symlink: args.follows_native_source_paths(),
                },
                false,
                &mut Vec::new(),
            )
        } else {
            OperatorResolver::beneath(&base, args.native.source_root.is_some(), policy)?.resolve(
                resolved.as_os_str().as_bytes(),
                OperatorFinalComponent::Entry {
                    follow_symlink: args.follows_native_source_paths(),
                },
                false,
                &mut Vec::new(),
            )
        }
        .map_err(crate::fsops::path_lookup_error)
        .with_context(|| {
            let shown = crate::fsops::source_path_label(base_name, &path, &resolved);
            format!("{}: {shown}", context())
        })?;
        if let Some(link) = pinned.followed_link() {
            let identity = (link.dev, link.ino, crate::sys::MODE_SYMLINK);
            find(&path, identity, Default::default());
        }
        let (directory, leaf, meta, pin) = match pinned {
            PinnedPath::Directory(d) => {
                let meta = d.metadata();
                (d.into_parts().0, None, meta, None)
            }
            PinnedPath::Leaf(l) => {
                let (parent, name, meta, pin) = l.into_parts();
                (parent, Some(name.as_bytes().to_vec()), meta, pin)
            }
            _ => bail!("source cannot be selected for S3 upload"),
        };
        let source = Source {
            selected: Arc::new(Selected {
                root: Arc::new(Root::from_directory(directory)?),
                leaf,
                label: path,
                above: match destination.len() {
                    0 => 0,
                    length => length + "/".len(),
                },
                mapped: args.mapping.input.is_some(),
                open_noatime: args.open_noatime,
                expected_hash,
                metadata,
                _pin: pin,
            }),
            meta,
            key: destination,
        };
        let label = &source.selected.label;
        if source.kind() == ObjectKind::Symlink {
            if crate::transfer::refuses_named_symlink(selection, crate::proto::Kind::Symlink) {
                links.push(label.clone());
                continue;
            }
            crate::transfer::validate_native_source_type(
                label,
                selection,
                crate::proto::Kind::Symlink,
            )?;
        }
        if (selection == SourceSelection::File && source.kind() == ObjectKind::Dir)
            || (matches!(
                selection,
                SourceSelection::Directory | SourceSelection::Contents
            ) && source.kind() != ObjectKind::Dir)
        {
            bail!("source type does not match selector");
        }
        if let Some(kind) = declared_kind {
            if kind.label().parse::<ObjectKind>()? != source.kind() {
                bail!("source type does not match mapping");
            }
        }
        if let Some(metadata) = metadata {
            metadata.validate_kind(match source.kind() {
                ObjectKind::File => crate::proto::Kind::File,
                ObjectKind::Dir => crate::proto::Kind::Dir,
                ObjectKind::Symlink => crate::proto::Kind::Symlink,
            })?;
        }
        if source.selected.expected_hash.is_some() && source.kind() != ObjectKind::File {
            bail!("an expected digest requires a regular file");
        }
        selected.push((source, selection));
    }
    if !links.is_empty() {
        let links: Vec<&[u8]> = links.iter().map(Vec::as_slice).collect();
        return Err(crate::transfer::named_symlink_sources_error(
            &links,
            named_sources,
        ));
    }
    let single_object = if selected.is_empty() {
        None
    } else if selected.len() == 1
        && selected[0].0.kind() != ObjectKind::Dir
        && selected[0].1 != SourceSelection::Contents
    {
        Some(true)
    } else {
        Some(false)
    };
    // What is in one directory has keys of its own. A plan can hold millions of files, so
    // they are only noted where those of two sources can meet.
    let keys: Vec<_> = selected.iter().map(|(it, _)| it.key.as_str()).collect();
    let mut claims = related(&keys).then(BTreeMap::new);
    // A mapping names each entry of a directory that it wants.
    let walks = |source: &Source| source.kind() == ObjectKind::Dir && args.mapping.input.is_none();
    let walked = selected.iter().filter(|(source, _)| walks(source));
    let mut reader = Reader::new(Reading {
        bases: walked
            .map(|(source, _)| (source.root().clone(), Vec::new(), Some(source.meta.dev)))
            .collect(),
        ignore: matcher.clone(),
        report_ignored: false,
        link_targets: false,
        depth: None,
        selects: None,
        order: Order::Nested,
        hold: Some(true),
    });
    // The reader gets to know all of them first, to read small ones together.
    let starts: Vec<_> = selected
        .iter()
        .map(|(source, _)| walks(source).then(|| reader.start(b"", source.meta)))
        .collect();
    for ((source, selection), start) in selected.into_iter().zip(starts) {
        if source.kind() == ObjectKind::Dir {
            if args.delete {
                prune.scope(source.key.as_bytes());
            }
        } else if crate::scan::selected_file_is_ignored(matcher.as_deref(), &source.selected.label)
        {
            // Directories restart anchoring; explicit leaves match their
            // source basename, independently of destination placement.
            ignored_count += 1;
            // Descendants are protected by the destination matcher, which
            // restarts anchoring at the most specific selected root. An
            // explicit leaf can be renamed, so protect its target directly.
            prune.protect(source.key.as_bytes());
            continue;
        }
        let root = source.selected.clone();
        let mut stack = vec![(source, start, selection == SourceSelection::Contents)];
        while let Some((mut source, directory, contents)) = stack.pop() {
            // As in `Planner::scan_source`.
            if !contents && tells {
                let meta = &source.meta;
                let looks = (meta.len, (meta.mtime, meta.mtime_nsec));
                find(&source.label(), (meta.dev, meta.ino, meta.mode), looks);
            }
            if source.kind() == ObjectKind::File && !source.meta.is_file() {
                bail!(
                    "special files cannot be uploaded to S3: {:?}",
                    OsStr::from_bytes(&source.label())
                );
            }
            if args.delete {
                if source.kind() == ObjectKind::Dir {
                    prune.claim(source.key.as_bytes());
                } else if args.existing
                    || args.ignore_existing
                    || args.selection.expressions.active()
                {
                    prune.protect(source.key.as_bytes());
                } else {
                    prune.claim_file(source.key.as_bytes());
                }
            }
            if source.kind() == ObjectKind::Dir {
                if let Some(directory) = directory {
                    let first = stack.len();
                    ignored_count += reader.take_whole(&directory, |found| {
                        let label = |path: &[u8]| crate::fsops::join(&root.label, path);
                        let shown =
                            |path: &[u8]| format!("source {:?}", OsStr::from_bytes(&label(path)));
                        let (entry, below, _, len) =
                            found.map_err(|(path, error)| error.context(shown(&path)))?;
                        let path = &entry.path;
                        let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
                        let name = key_path(name).with_context(|| shown(path))?;
                        let child = Source {
                            selected: root.clone(),
                            meta: crate::fsops::root_metadata_of(&entry, len),
                            key: join(&source.key, &name),
                        };
                        stack.push((child, below, false));
                        Ok(())
                    })?;
                    // The reader expects the walk to go on with the first of them.
                    stack[first..].reverse();
                }
                if contents {
                    continue;
                }
                if source.key.is_empty() {
                    continue;
                }
                source.key.push('/');
            }
            if args.selection.expressions.selection.is_some()
                && !args
                    .selection
                    .expressions
                    .selects(&source.expression_file()?, source.expression_path())
                    .with_context(|| {
                        format!("source {}", String::from_utf8_lossy(&source.label()))
                    })?
            {
                excluded += 1;
                prune.protect(source.key.as_bytes());
                continue;
            }
            if let Some(claims) = &mut claims {
                let directory = source.kind() == ObjectKind::Dir;
                claim(claims, source.key.trim_end_matches('/'), directory)?;
            }
            if source.key.len() > 1024 {
                bail!(
                    "S3 key exceeds 1024 bytes: {:?} (source {:?})",
                    source.key,
                    OsStr::from_bytes(&source.label())
                );
            }
            out.push(source);
            if out.len() >= next {
                found_some(&mut out);
                next = out.len() + SOME;
            }
        }
    }
    let (mode, extra_paths) = args
        .storage
        .options
        .as_ref()
        .map_or((super::DirectoryMarkers::All, &[][..]), |s3| {
            (s3.directory_markers, s3.extra_destination_paths.as_slice())
        });
    filter_directory_markers(
        &mut out,
        mode,
        extra_paths,
        &[],
        |source| source.kind() == ObjectKind::Dir,
        |source| source.key.as_str(),
    );
    Ok(UploadPlan {
        sources: out,
        found,
        prune,
        ignored: ignored_count,
        excluded,
        single_object,
    })
}

/// Whether two of `paths` are the same or lie one beneath the other.
pub(super) fn related(paths: &[impl AsRef<str>]) -> bool {
    let unique: HashSet<&str> = paths.iter().map(AsRef::as_ref).collect();
    unique.len() != paths.len()
        || (paths.len() > 1 && unique.contains(""))
        || unique.iter().any(|path| {
            path.match_indices('/')
                .any(|(slash, _)| unique.contains(&path[..slash]))
        })
}

pub(super) fn claim(
    claims: &mut BTreeMap<String, bool>,
    path: &str,
    directory: bool,
) -> Result<()> {
    if claims.insert(path.to_owned(), directory).is_some() {
        bail!("multiple sources map to {path:?}");
    }
    let mut parent = path;
    while let Some((next, _)) = parent.rsplit_once('/') {
        if claims.get(next) == Some(&false) {
            bail!("file/directory collision at {next:?}");
        }
        parent = next;
    }
    if !directory {
        let prefix = format!("{path}/");
        if claims
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(key, _)| key.starts_with(&prefix))
        {
            bail!("file/directory collision at {path:?}");
        }
    }
    Ok(())
}

pub(super) struct Destination {
    pub root: Arc<Root>,
    pub prefix: String,
}
impl Destination {
    pub fn symlink_policy(args: &Args) -> OperatorSymlinkPolicy {
        if args.follows_native_destination_paths() {
            OperatorSymlinkPolicy::FollowAll
        } else {
            OperatorSymlinkPolicy::Refuse
        }
    }

    pub fn open(args: &Args) -> Result<Self> {
        let path = crate::fsops::resolve(&args.native.locations.last().unwrap().path);
        let policy = Self::symlink_policy(args);
        let final_component = if args.native.placement == Placement::Into {
            OperatorFinalComponent::Directory
        } else {
            OperatorFinalComponent::UnpinnedEntry {
                follow_symlink: false,
            }
        };
        let pinned = OperatorResolver::resolve_process(
            path.as_os_str().as_bytes(),
            policy,
            final_component,
            true,
            &mut Vec::new(),
        )?;
        let exists = !matches!(&pinned, PinnedPath::Missing(_));
        if (args.native.target_existence == Existence::New && exists)
            || (args.native.target_existence == Existence::Existing && !exists)
        {
            bail!("destination existence condition failed");
        }
        match pinned {
            PinnedPath::Directory(d) => Ok(Self {
                root: Arc::new(Root::from_directory(d.into_parts().0)?),
                prefix: String::new(),
            }),
            PinnedPath::Leaf(l) => {
                let (p, n, m, _) = l.into_parts();
                if m.is_dir() {
                    bail!("unexpected directory destination");
                }
                Ok(Self {
                    root: Arc::new(Root::from_directory(p)?),
                    prefix: std::str::from_utf8(n.as_bytes())
                        .context("S3 download placement requires UTF-8")?
                        .into(),
                })
            }
            PinnedPath::Missing(m) => {
                let (p, parts) = m.into_parts();
                let path = parts
                    .into_iter()
                    .map(|p| String::from_utf8(p).context("S3 download placement requires UTF-8"))
                    .collect::<Result<Vec<_>>>()?
                    .join("/");
                let root = Root::from_nearest_directory(
                    p,
                    &RelativePath::new(path.as_bytes())?,
                    args.native.target_existence == Existence::New,
                )?;
                Ok(Self {
                    root: Arc::new(root),
                    prefix: path,
                })
            }
            _ => bail!("unsupported S3 download destination"),
        }
    }
}

/// The permission bits creating an entry allows, read once per parent
/// directory: the parent's default ACL, which a new directory also
/// inherits, or else the umask. Siblings share it, so one lookup serves
/// them all; on a network filesystem that lookup is a request.
#[derive(Default)]
pub(super) struct CreationPermissions(HashMap<PathBuf, u32>);

/// Parent directories whose permissions a download remembers before it
/// starts over.
const CREATION_PERMISSION_DIRECTORIES: usize = 4096;

impl CreationPermissions {
    fn remember(&mut self, parent: PathBuf, permitted: u32) {
        if self.0.len() >= CREATION_PERMISSION_DIRECTORIES {
            self.0.clear();
        }
        self.0.insert(parent, permitted);
    }

    /// For the directory `path` that this download created, open as
    /// `directory`, which inherited its parent's default ACL.
    fn permitted(&mut self, path: &RelativePath, directory: &File) -> Result<u32> {
        let parent = path.to_path_buf().parent().map(Path::to_path_buf);
        if let Some(permitted) = parent.as_ref().and_then(|parent| self.0.get(parent)) {
            return Ok(*permitted);
        }
        let permitted = crate::inode_metadata::default_permissions(directory)?;
        if let Some(parent) = parent {
            self.remember(parent, permitted);
        }
        Ok(permitted)
    }

    fn file_parent(path: &RelativePath) -> PathBuf {
        path.to_path_buf()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    }

    /// For a new file at `path` beneath `root`, through a cache that
    /// concurrent downloads share. Reading a parent's default ACL opens the
    /// parent, a round trip or two on a network filesystem, so that happens
    /// outside the lock; the lock only covers the lookup and the store.
    pub(super) fn shared_for_file(
        cache: &std::sync::Mutex<Self>,
        root: &Root,
        path: &RelativePath,
    ) -> Result<u32> {
        let parent = Self::file_parent(path);
        if let Some(permitted) = cache.lock().unwrap().0.get(&parent) {
            return Ok(*permitted);
        }
        let permitted = root.creation_permissions(path)?;
        cache.lock().unwrap().remember(parent, permitted);
        Ok(permitted)
    }
}

/// What a download changes on an existing entry. An unprivileged
/// receiver leaves a different owner alone and can keep the old group
/// after a denied chown. A mapping's explicit requests must succeed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MetadataChange {
    None,
    Updated,
    ConditionalGroup,
    OwnershipKept,
}

pub(super) fn metadata_change(
    metadata: &Metadata,
    selected: u8,
    mode: u32,
    time: (i64, u32),
    owner: (u32, u32),
    applied: Option<&File>,
) -> MetadataChange {
    use crate::proto::flags;
    if (selected & flags::MODE != 0 && mode & 0o7777 != metadata.mode & 0o7777)
        || (selected & flags::TIMES != 0 && time != (metadata.mtime, metadata.nsec))
    {
        return MetadataChange::Updated;
    }
    let uid = selected & flags::OWNER != 0 && owner.0 != metadata.uid;
    let gid = selected & flags::GROUP != 0 && owner.1 != metadata.gid;
    if !uid && !gid {
        return MetadataChange::None;
    }
    // Only a best-effort group change needs confirmation. For a symlink
    // even root can check the staged group before replacing the link.
    // For in-place changes use the same handle, and never turn a display
    // check into a transfer failure.
    let superuser = unsafe { libc::geteuid() } == 0;
    if (uid && (superuser || selected & flags::REQUIRE_OWNER != 0))
        || (gid && superuser && applied.is_none() && metadata.kind != ObjectKind::Symlink)
        || (gid && selected & flags::REQUIRE_GROUP != 0)
        || (gid && applied.is_some_and(|f| f.metadata().is_ok_and(|m| m.gid() == metadata.gid)))
    {
        MetadataChange::Updated
    } else if gid && applied.is_none() {
        MetadataChange::ConditionalGroup
    } else {
        MetadataChange::OwnershipKept
    }
}

/// Keep the existing file at `path`, whose contents match the object
/// whose `metadata` it gets, and give it the metadata a download applies to
/// an unchanged file. Returns None, having changed nothing, when the
/// receiver cannot vouch for changing its metadata in place
/// (`fsops::vouch`): the object is then downloaded to replace it. A
/// `preview` only says which. A kept file is kept through the receiver's
/// routine (`fsops::keep`).
pub(super) fn keep_unchanged_file(
    root: &Root,
    path: &RelativePath,
    metadata: &Metadata,
    args: &Args,
    explicit: crate::mapping::Metadata,
    preview: bool,
) -> Result<Option<MetadataChange>> {
    let flags = args.matching_meta_flags() | explicit.apply_flags();
    if flags == 0 {
        return Ok(Some(MetadataChange::None));
    }
    let meta = crate::proto::Meta {
        inode_metadata: None,
        mode: metadata.mode,
        uid: metadata.uid,
        gid: metadata.gid,
        mtime: metadata.mtime,
        mtime_nsec: metadata.nsec,
    };
    let file = root.open_regular_read(path)?;
    let current = file.metadata()?;
    let label = path.to_path_buf();
    let place = crate::fsops::vouch::Place {
        root,
        relative: path,
        label: &label,
        preview,
    };
    let change = || {
        metadata_change(
            metadata,
            flags,
            current.mode(),
            (current.mtime(), current.mtime_nsec() as u32),
            (current.uid(), current.gid()),
            (!preview).then_some(&file),
        )
    };
    if preview {
        return Ok(crate::fsops::vouch::allows(place, &file, &current, &meta, flags)?.then(change));
    }
    use crate::fsops::keep;
    let keeping = keep::Keeping {
        handle: keep::Handle::Open,
        // The S3 keep does not look the name up again after setting the
        // metadata: that would cost each kept file a lookup on the rerun path.
        recheck_any: false,
        setting: None,
    };
    Ok(matches!(
        keep::keep_existing(
            place,
            &file,
            &current,
            (&meta, flags),
            crate::proto::TargetCondition::Any,
            keeping,
        )?,
        keep::Keep::Kept(_)
    )
    .then(change))
}

/// The directory as first inspected. Writing children can change its
/// modification time before the marker is applied.
#[derive(Clone, Copy)]
pub(super) struct OriginalDirectory {
    pub mode: u32,
    pub mtime: (i64, u32),
}

/// Give the directory at `path` its marker's `metadata` through a handle
/// of it, never its name, under the rules the ordinary engine applies to a
/// directory (`fsops::set_handle_metadata`): unchanged values are left
/// alone, and without privilege a different owner is left as it is and a
/// group the user cannot give it is too, unless the copy names them.
pub(super) fn apply_directory_metadata(
    root: &Root,
    path: &RelativePath,
    metadata: &Metadata,
    args: &Args,
    explicit: crate::mapping::Metadata,
    original: Option<OriginalDirectory>,
    creation: &mut CreationPermissions,
) -> Result<MetadataChange> {
    use crate::proto::flags;
    let copied = original.is_none();
    let file = root.open_directory(path)?;
    let mut selected = (args.meta_flags() & (flags::OWNER | flags::GROUP)) | explicit.apply_flags();
    if copied || args.perms {
        selected |= flags::MODE;
    }
    if (copied && args.times) || args.copy_policy.copy_mtime_metadata {
        selected |= flags::TIMES;
    }
    if selected == 0 {
        return Ok(MetadataChange::None);
    }
    let current = file.metadata()?;
    // Without -p, a directory this download created gets its marker's
    // permission bits and, as a native copy gives every new directory,
    // owner access, so that a later download can update it. Creating it
    // limits them by the default ACL it inherited, or else by the umask,
    // and it keeps the setgid bit it inherited.
    let mode = if selected & flags::MODE == 0 || args.perms || explicit.mode.is_some() {
        metadata.mode
    } else {
        crate::fsops::created_directory_mode_permitted(
            creation.permitted(path, &file)?,
            metadata.mode | 0o700,
            current.mode(),
        )
    };
    let meta = crate::proto::Meta {
        inode_metadata: None,
        mode,
        uid: metadata.uid,
        gid: metadata.gid,
        mtime: metadata.mtime,
        mtime_nsec: metadata.nsec,
    };
    crate::fsops::set_handle_metadata(&file, &meta, selected, &current, None)?;
    Ok(match original {
        None => MetadataChange::None,
        Some(original) => metadata_change(
            metadata,
            selected,
            original.mode,
            original.mtime,
            (current.uid(), current.gid()),
            Some(&file),
        ),
    })
}

/// Compare only times that can be set on the link itself. A best-effort
/// group change needs confirmation from the staged symlink.
pub(super) fn symlink_metadata_change(
    root: &Root,
    current: RootMetadata,
    metadata: &Metadata,
    mut selected: u8,
) -> MetadataChange {
    use crate::proto::flags;
    if selected & flags::TIMES != 0
        && root
            .known_profile(current.dev)
            .is_some_and(|profile| !profile.symlink_times)
    {
        selected &= !flags::TIMES;
    }
    metadata_change(
        metadata,
        selected,
        current.mode,
        (current.mtime, current.mtime_nsec),
        (current.uid, current.gid),
        None,
    )
}

/// The metadata a downloaded symlink gets, as it is created
/// (`Root::publish_symlink`), and the flags selecting it. A symlink's times
/// are set only where the filesystem sets the link's own.
pub(super) fn symlink_metadata(
    metadata: &Metadata,
    args: &Args,
    explicit: crate::mapping::Metadata,
    copied: bool,
) -> (crate::proto::Meta, u8) {
    use crate::proto::flags;
    let mut selected = 0;
    if args.owner || explicit.uid.is_some() {
        selected |= flags::OWNER;
    }
    if explicit.uid.is_some() {
        selected |= flags::REQUIRE_OWNER;
    }
    if args.group || explicit.gid.is_some() {
        selected |= flags::GROUP;
    }
    if explicit.gid.is_some() {
        selected |= flags::REQUIRE_GROUP;
    }
    if (copied && args.times) || args.copy_policy.copy_mtime_metadata || explicit.mtime.is_some() {
        selected |= flags::TIMES;
    }
    (
        crate::proto::Meta {
            inode_metadata: None,
            mode: metadata.mode,
            uid: metadata.uid,
            gid: metadata.gid,
            mtime: metadata.mtime,
            mtime_nsec: metadata.nsec,
        },
        selected,
    )
}

// Use the file we wrote, so replacement of a temporary pathname cannot redirect
// chmod, chown or timestamp restoration to a different inode. Without -p, a
// file that replaces `replaced` takes its mode, keeping a set-ID bit only
// with its owner or group (`fsops::with_kept_set_id`), and a new file
// gets its object's permission bits limited as creating it would limit them,
// by the bits `permitted` returns: its directory's default ACL, or else the
// umask.
pub(super) fn apply_file_metadata(
    file: &File,
    metadata: &Metadata,
    args: &Args,
    replaced: Option<crate::fsops::Replaced>,
    explicit: crate::mapping::Metadata,
    permitted: impl FnOnce() -> Result<u32>,
) -> Result<()> {
    use crate::proto::{flags, Meta};
    let flags = flags::MODE
        | if args.times { flags::TIMES } else { 0 }
        | explicit.apply_flags()
        | if args.owner || explicit.uid.is_some() {
            flags::OWNER
        } else {
            0
        }
        | if args.group || explicit.gid.is_some() {
            flags::GROUP
        } else {
            0
        };
    let mut meta = Meta {
        inode_metadata: None,
        mode: metadata.mode,
        uid: metadata.uid,
        gid: metadata.gid,
        mtime: metadata.mtime,
        mtime_nsec: metadata.nsec,
    };
    let inherits = !args.perms && explicit.mode.is_none();
    if inherits {
        meta.mode = match replaced {
            Some(replaced) => replaced.mode & 0o7777,
            None => metadata.mode & 0o777 & permitted()?,
        };
    }
    crate::fsops::set_replacement_meta_file(file, &meta, flags, replaced.filter(|_| inherits))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symlink_source(meta_change: impl FnOnce(&mut RootMetadata)) -> Result<Vec<u8>> {
        let dir = crate::test_support::tempdir().unwrap();
        std::os::unix::fs::symlink("target", dir.path().join("link")).unwrap();
        let root = Root::open(dir.path()).unwrap();
        let mut meta = root.metadata(&RelativePath::new(b"link").unwrap()).unwrap();
        meta_change(&mut meta);
        Source {
            selected: Arc::new(Selected {
                root: Arc::new(root),
                leaf: Some(b"link".to_vec()),
                label: b"link".to_vec(),
                above: 0,
                mapped: false,
                open_noatime: false,
                metadata: None,
                expected_hash: None,
                _pin: None,
            }),
            meta,
            key: "link".into(),
        }
        .bytes()
    }

    /// A file on a memory card can get another inode number between the plan and
    /// its upload. It is still the same file if it is as large and as old.
    #[test]
    fn a_file_is_known_without_its_inode_number_where_that_does_not_last() {
        use crate::process::CommandExt as _;
        const TEST: &str =
            "s3::local::tests::a_file_is_known_without_its_inode_number_where_that_does_not_last";
        const CARD: &str = "SYQ_TEST_RENUMBERED_FILES";
        let on_card = std::env::var_os(CARD).is_some();
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("file"), b"photo").unwrap();
        std::os::unix::fs::symlink("file", temp.path().join("link")).unwrap();
        let tree = temp.path().to_str().unwrap();
        let words = ["cp", "--srcs-in", tree, "--to", "s3://b", "--into", "x"];
        let args = Args::parse_args(&words.map(std::ffi::OsString::from));
        let sources = upload_plan(&args.unwrap()).unwrap().sources;
        assert_eq!(sources.len(), 2);
        for source in sources {
            let mut planned = source.clone();
            planned.meta.mtime -= 10;
            // Whether what is there now can be the same file with another number.
            type Change = fn(&mut RootMetadata);
            let changes: [(Change, bool); 8] = [
                (|_| {}, false),
                (|now| now.ino += 1, true),
                // As exFAT does it, which keeps no change time.
                (
                    |now| {
                        now.ino += 1;
                        (now.ctime, now.ctime_nsec) = (now.mtime, now.mtime_nsec);
                    },
                    true,
                ),
                (
                    |now| (now.ctime, now.ctime_nsec) = (now.mtime, now.mtime_nsec),
                    false,
                ),
                (|now| now.ctime += 1, false),
                (
                    |now| (now.ino, now.ctime) = (now.ino + 1, now.ctime + 1),
                    false,
                ),
                (|now| (now.ino, now.len) = (now.ino + 1, now.len + 1), false),
                (
                    |now| (now.ino, now.mtime) = (now.ino + 1, now.mtime + 1),
                    false,
                ),
            ];
            for (index, (change, same)) in changes.into_iter().enumerate() {
                let mut now = planned.meta;
                change(&mut now);
                assert_eq!(planned.is_renumbered(now, || true), same, "{index}");
                assert!(!planned.is_renumbered(now, || false), "{index}");
            }
            // Both ways to look at one ask about the place where it is.
            let mut planned = source;
            planned.meta.ino += 1;
            let looked = match planned.kind() {
                ObjectKind::Symlink => planned.bytes().map(drop),
                _ => planned.open().map(drop),
            };
            assert_eq!(looked.is_ok(), on_card, "{looked:?}");
        }
        if cfg!(debug_assertions) && !on_card {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CARD, "1")
                .status_guarded()
                .unwrap();
            assert!(status.success(), "with {CARD}");
        }
    }

    fn planned(words: &[&str]) -> Result<UploadPlan> {
        let words = [&["cp"], words, &["--to", "s3://bucket"]].concat();
        let words: Vec<_> = words.iter().map(std::ffi::OsString::from).collect();
        let mut args = Args::parse_args(&words)?;
        args.read_copy_inputs()?;
        upload_plan(&args)
    }

    /// Everything comes as it is, after the directory that it is in and by name,
    /// also from a directory that is read in parts. What is ignored is not looked
    /// at, so its name need not be fit for a key.
    #[test]
    fn a_plan_holds_every_tree_in_order() {
        fn expect(directory: &Path, key: &str, keys: &mut Vec<String>) {
            let names = std::fs::read_dir(directory).unwrap();
            let mut names: Vec<_> = names.map(|entry| entry.unwrap().file_name()).collect();
            names.sort();
            for name in names
                .iter()
                .filter(|name| !name.as_bytes().ends_with(b".tmp"))
            {
                let (path, key) = (directory.join(name), join(key, name.to_str().unwrap()));
                if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                    keys.push(format!("{key}/"));
                    expect(&path, &key, keys);
                } else {
                    keys.push(key);
                }
            }
        }
        let temp = crate::test_support::tempdir().unwrap();
        let write = |path: &str| {
            let path = temp.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, path.as_os_str().as_bytes()).unwrap();
        };
        // The walk reads the directory that it starts from itself, and takes one with
        // so many names in parts. Threads take larger ones whole.
        for index in 0..2500 {
            let within = if index % 100 == 0 { "/in/file" } else { "" };
            write(&format!("first/{index}{within}"));
        }
        for name in ["a/b/c", "a-/b", "a.tmp/b", "b.tmp", "b"] {
            write(&format!("first/{name}"));
            write(&format!("second/{name}"));
        }
        std::os::unix::fs::symlink("a/b", temp.path().join("first/link")).unwrap();
        // macOS has no such names.
        #[cfg(target_os = "linux")]
        std::fs::write(
            temp.path()
                .join("second")
                .join(OsStr::from_bytes(b"\xff.tmp")),
            b"",
        )
        .unwrap();
        let mut expected = vec!["to/first/".to_owned()];
        expect(&temp.path().join("first"), "to/first", &mut expected);
        expected.push("to/second/".into());
        expect(&temp.path().join("second"), "to/second", &mut expected);

        let base = temp.path().to_str().unwrap();
        let words = [
            "-C", base, "--ignore", "*.tmp", "--srcs", "first", "second", "--into", "to",
        ];
        let plan = planned(&words).unwrap();
        let keys: Vec<_> = plan.sources.iter().map(|source| &source.key[..]).collect();
        assert_eq!(keys, expected);
        assert_eq!(plan.ignored, if cfg!(target_os = "linux") { 5 } else { 4 });
        for source in plan.sources {
            let label = source.key.strip_prefix("to/").unwrap();
            assert_eq!(source.label(), label.trim_end_matches('/').as_bytes());
            let now = source
                .root()
                .metadata(&RelativePath::new(source.path()).unwrap())
                .unwrap();
            assert!(now.same_except_access_time(source.meta), "{label}");
        }
    }

    /// A source knows its path from its key, whatever that begins with.
    #[test]
    fn a_source_is_found_by_its_key() {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("tree/in")).unwrap();
        std::fs::write(temp.path().join("tree/in/file"), b"x").unwrap();
        let mapping = temp.path().join("mapping");
        let text = |value: &str| serde_json::json!({"encoding": "utf-8", "value": value});
        let entry = |src, dst| serde_json::json!({"src": text(src), "dst": text(dst)});
        let entries = [entry("tree/in/file", "a/b"), entry("tree/in", "c")];
        std::fs::write(&mapping, entries.map(|it| format!("{it}\n")).concat()).unwrap();
        std::os::unix::fs::symlink("tree", temp.path().join("link")).unwrap();
        let base = temp.path().to_str().unwrap();
        // Of each source its key after `to`, where it was named and is, and its path in
        // expressions.
        let check = |words: &[&str], to: &str, expected: &[[&str; 4]]| {
            let plan = planned(&[&["-C", base], words].concat()).unwrap();
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            let found = plan.sources.iter().map(|source| {
                if source.kind() == ObjectKind::File {
                    source.open().unwrap();
                }
                let expression_path = text(source.expression_path());
                let (label, path) = (text(&source.label()), text(source.path()));
                let key = source.key.strip_prefix(to).unwrap().to_owned();
                [key, label, path, expression_path]
            });
            assert_eq!(found.collect::<Vec<_>>(), expected, "{words:?}");
        };
        let within = ["in/", "tree/in", "in", "in"];
        let file = ["in/file", "tree/in/file", "in/file", "in/file"];
        let tree = [["", "tree", "", "tree"], within, file];
        check(&["tree", "--into", "to"], "to/tree/", &tree);
        check(&["tree", "--into", "."], "tree/", &tree);
        check(&["tree", "--as", "a/b"], "a/b/", &tree);
        check(
            &["--srcs-in", "tree", "--into", "to"],
            "to/",
            &[within, file],
        );
        check(&["--srcs-in", "tree", "--into", "."], "", &[within, file]);
        let named = ["", "tree/in/file", "file", "file"];
        check(&["tree/in/file", "--as", "a/b"], "a/b", &[named]);
        let words = ["--src-non-dir", "link", "--into", "to"];
        check(&words, "to/", &[["link", "link", "link", "link"]]);
        let mapped = ["a/b", "tree/in/file", "file", "tree/in/file"];
        let directory = ["c/", "tree/in", "", "tree/in"];
        let words = ["--mapping", mapping.to_str().unwrap(), "--into", "to"];
        check(&words, "to/", &[mapped, directory]);
    }

    /// Two sources cannot fill one key, whichever of them has a directory for it.
    #[test]
    fn sources_that_meet_in_one_key_are_refused() {
        let temp = crate::test_support::tempdir().unwrap();
        for file in [
            "one/name/file",
            "two/name",
            "two/other",
            "three/other",
            "four/last",
        ] {
            let file = temp.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"x").unwrap();
        }
        let base = temp.path().to_str().unwrap();
        let twice = |key: &str| Some(format!("multiple sources map to {key:?}"));
        for into in ["to", "."] {
            let key = |name: &str| match into {
                "." => name.to_owned(),
                _ => format!("{into}/{name}"),
            };
            let cases: [(&[&str], Option<String>); 8] = [
                (&["--srcs", "one", "two", "three"], None),
                (
                    &["--srcs", "two/other", "three/other"],
                    twice(&key("other")),
                ),
                (&["--srcs", "one", "one"], twice(&key("one"))),
                (&["--srcs-in", "one", "--srcs-in", "three"], None),
                (
                    &["--srcs-in", "two", "--srcs-in", "three"],
                    twice(&key("other")),
                ),
                (
                    &["--srcs-in", "one", "--srcs-in", "two"],
                    twice(&key("name")),
                ),
                (
                    &["--srcs-in", "two", "--src", "three/other"],
                    twice(&key("other")),
                ),
                (&["--srcs-in", "two", "--src", "four"], None),
            ];
            for (words, refused) in cases {
                let words = [&["-C", base], words, &["--into", into]].concat();
                let error = planned(&words).map(|_| ()).err();
                assert_eq!(error.map(|error| error.to_string()), refused, "{words:?}");
            }
        }
    }

    /// One entry that cannot be copied fails the plan, which says where it is.
    #[test]
    fn a_plan_names_what_it_cannot_take() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = crate::test_support::tempdir().unwrap();
        let closed = temp.path().join("tree/in/closed");
        std::fs::create_dir_all(&closed).unwrap();
        let base = temp.path().to_str().unwrap();
        let words = ["-C", base, "tree", "--into", "to"];
        let fails_at = |path: &str, why: &str| {
            let error = format!("{:#}", planned(&words).map(|_| ()).unwrap_err());
            let source = format!("source \"{path}\": ");
            assert!(error.starts_with(&source) && error.contains(why), "{error}");
        };
        #[cfg(target_os = "linux")]
        {
            let name = temp.path().join("tree/in").join(OsStr::from_bytes(b"\xff"));
            std::fs::write(&name, b"").unwrap();
            fails_at("tree/in/\\xFF", "S3 keys require UTF-8 filenames");
            std::fs::remove_file(name).unwrap();
        }
        // The superuser can read everything.
        if unsafe { libc::geteuid() } != 0 {
            let allow =
                |mode| std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode));
            allow(0).unwrap();
            fails_at("tree/in/closed", "Permission denied");
            allow(0o700).unwrap();
        }
        assert_eq!(planned(&words).unwrap().sources.len(), 3);
    }

    /// A directory on a memory card can get another inode number before the scan
    /// gets to it. Elsewhere it is another directory, which nobody has selected.
    #[cfg(debug_assertions)]
    #[test]
    fn a_plan_enters_a_directory_that_got_another_inode_number() {
        use crate::process::CommandExt as _;
        const TEST: &str =
            "s3::local::tests::a_plan_enters_a_directory_that_got_another_inode_number";
        const TREE: &str = "SYQ_TEST_PLANNED_TREE";
        const CARD: &str = "SYQ_TEST_RENUMBERED_FILES";
        if let Some(tree) = std::env::var_os(TREE) {
            let plan = planned(&["--srcs-in", tree.to_str().unwrap(), "--into", "to"]);
            let keys = plan.map(|plan| plan.sources.into_iter().map(|source| source.key));
            match std::env::var_os(CARD) {
                Some(_) => assert!(keys.unwrap().eq(["to/later/", "to/later/file"])),
                None => {
                    let error = format!("{:#}", keys.map(|_| ()).unwrap_err());
                    assert!(error.contains("changed identity"), "{error}");
                }
            }
            return;
        }
        for card in [true, false] {
            let temp = crate::test_support::tempdir().unwrap();
            let path = |name: &str| temp.path().join(name);
            std::fs::create_dir_all(path("tree/later")).unwrap();
            std::fs::write(path("tree/later/file"), b"file").unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", TEST, "--nocapture"]);
            command
                .env(TREE, path("tree"))
                .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later");
            command.env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", path("ready"));
            command.env(
                "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                path("continue"),
            );
            if card {
                command.env(CARD, "1");
            }
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let started = std::time::Instant::now();
                    while !path("ready").exists() {
                        assert!(
                            started.elapsed().as_secs() < 60,
                            "the scan did not get there"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    std::fs::rename(path("tree/later"), path("old")).unwrap();
                    std::fs::create_dir(path("tree/later")).unwrap();
                    std::fs::rename(path("old/file"), path("tree/later/file")).unwrap();
                    std::fs::write(path("continue"), b"").unwrap();
                });
                assert!(command.status_guarded().unwrap().success(), "card: {card}");
            });
        }
    }

    /// The copy of a move tells of all that it uploads, and of a directory only
    /// if that is among it: not if just its contents are.
    #[test]
    fn a_move_hears_of_what_is_uploaded() {
        let temp = crate::test_support::tempdir().unwrap();
        let tree = temp.path().join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub/file"), b"x").unwrap();
        std::os::unix::fs::symlink("sub", tree.join("link")).unwrap();
        let tree = tree.to_str().unwrap();
        let plan = |options: &[&str]| {
            let words = [
                &["cp"],
                options,
                &["--to", "s3://bucket", "--into", "there"],
            ]
            .concat();
            let args = Args::parse_args(
                &words
                    .iter()
                    .map(std::ffi::OsString::from)
                    .collect::<Vec<_>>(),
            );
            upload_plan(&args.unwrap()).unwrap().found
        };
        let keys = |relative: &str| {
            let path = Path::new(tree).join(relative);
            let label = if relative.is_empty() {
                tree
            } else {
                path.to_str().unwrap()
            };
            let meta = std::fs::symlink_metadata(label).unwrap();
            let identity = (meta.dev(), meta.ino(), meta.mode());
            let looks = (meta.len(), (meta.mtime(), meta.mtime_nsec() as u32));
            let key = source_key(label.as_bytes(), b"", identity, looks);
            // Only a file and a directory have the other one.
            let other = source_lookalike_key(label.as_bytes(), b"", identity, looks);
            assert_eq!(other.is_some(), relative != "link");
            std::iter::once(key).chain(other)
        };
        let within: Vec<_> = ["sub", "sub/file", "link"]
            .into_iter()
            .flat_map(keys)
            .collect();
        for (selector, with_root) in [("--src-dir", true), ("--srcs-in", false)] {
            let mut found = plan(&["--compare-contents", selector, tree]);
            let mut expected = within.clone();
            expected.extend(with_root.then(|| keys("")).into_iter().flatten());
            found.sort();
            expected.sort();
            assert_eq!(found, expected, "{selector}");
            assert!(plan(&[selector, tree]).is_empty(), "not a move: {selector}");
        }
    }

    #[test]
    fn symlink_upload_tolerates_access_time_updates() {
        // Filesystems such as ext4 and tmpfs update a new symlink's access
        // time on its first readlink, so the scanned snapshot can differ only
        // in atime from what the upload observes.
        assert_eq!(
            symlink_source(|meta| meta.atime.seconds -= 1).unwrap(),
            b"target"
        );
        let error = symlink_source(|meta| meta.ctime -= 1).unwrap_err();
        assert!(error.to_string().contains("symlink changed during S3 copy"));
    }

    #[test]
    fn shared_creation_permissions_are_read_once_per_parent() {
        let dir = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("parent")).unwrap();
        let root = Root::open(dir.path()).unwrap();
        let cache = std::sync::Mutex::new(CreationPermissions::default());
        let path = |name: &[u8]| RelativePath::new(name).unwrap();
        let expected = root.creation_permissions(&path(b"parent/first")).unwrap();
        assert_eq!(
            CreationPermissions::shared_for_file(&cache, &root, &path(b"parent/first")).unwrap(),
            expected
        );
        // A sibling uses the stored answer: with the parent gone, reading it
        // again would fail.
        std::fs::remove_dir(dir.path().join("parent")).unwrap();
        assert_eq!(
            CreationPermissions::shared_for_file(&cache, &root, &path(b"parent/second")).unwrap(),
            expected
        );
        assert!(CreationPermissions::shared_for_file(&cache, &root, &path(b"other/file")).is_err());
        assert!(!cache.is_poisoned());
    }

    #[test]
    fn filter_directory_markers_handles_nested_siblings_and_extra_paths() {
        #[derive(Debug, PartialEq, Eq)]
        struct Entry(&'static str, bool);

        let sample = || {
            vec![
                Entry("a/", true),
                Entry("a-file", false),
                Entry("a/b/", true),
                Entry("a/b/c/", true),
                Entry("empty/", true),
                Entry("with_file/", true),
                Entry("with_file/f", false),
                Entry("with_selected/", true),
                Entry("with_callback/", true),
            ]
        };

        let mut all = sample();
        filter_directory_markers(
            &mut all,
            crate::s3::DirectoryMarkers::All,
            &[],
            &[],
            |e| e.1,
            |e| e.0,
        );
        assert_eq!(all.len(), sample().len());

        let mut none = sample();
        filter_directory_markers(
            &mut none,
            crate::s3::DirectoryMarkers::None,
            &[],
            &[],
            |e| e.1,
            |e| e.0,
        );
        assert_eq!(
            none,
            vec![Entry("a-file", false), Entry("with_file/f", false)]
        );

        let mut empty = sample();
        filter_directory_markers(
            &mut empty,
            crate::s3::DirectoryMarkers::Empty,
            &["with_callback/child".to_owned()],
            &["with_selected/child".to_owned()],
            |e| e.1,
            |e| e.0,
        );
        assert_eq!(
            empty,
            vec![
                Entry("a-file", false),
                Entry("a/b/c/", true),
                Entry("empty/", true),
                Entry("with_file/f", false),
            ]
        );
    }
}
