use super::*;

/// Whether resolution needs to traverse the last component as a directory or
/// select it as a named entry. Selecting an entry may independently request
/// that a last-component symlink be followed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorFinalComponent {
    Directory,
    Entry {
        follow_symlink: bool,
    },
    /// A named entry whose retained parent directory, leaf name, and `fstatat`
    /// metadata suffice: the resolver does not open the final non-directory
    /// entry itself, so `PinnedLeaf` carries no retained object descriptor.
    /// Used for destinations and parent-relative checks where an existing
    /// entry need not be readable (for example, a write-only or mode-000 file
    /// on macOS where `O_EVTONLY` still checks read permission).
    UnpinnedEntry {
        follow_symlink: bool,
    },
    /// A byte-stream source. Like other selections, FIFO classification does
    /// not open a reader; the caller opens it when ready to consume bytes.
    StreamSource {
        follow_symlink: bool,
    },
    /// An input file whose final procfs magic link may be opened relative to
    /// its retained procfs parent instead of interpreting its synthetic target
    /// bytes as an ordinary symlink path.
    ReadableEntry {
        follow_symlink: bool,
    },
}

/// One symlink hop taken while resolving an operator path. Callers use this
/// only for diagnostics; authority is carried by the returned descriptors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorSymlinkHop {
    pub component: Vec<u8>,
    pub target: Vec<u8>,
}

/// An existing named entry selected relative to its retained parent. `object`
/// pins a non-directory object where the platform can open it without
/// following or connecting a FIFO, unless the caller chose `UnpinnedEntry`.
/// Unpinned entries, FIFOs outside Linux, and some symlinks have only their
/// parent, name, and observed identity. Directories are pinned separately by
/// `PinnedDirectory`.
pub struct PinnedLeaf {
    pub(super) parent: File,
    pub(super) name: CString,
    pub(super) metadata: RootMetadata,
    pub(super) object: Option<File>,
    pub(super) resolved_relative: Option<Vec<u8>>,
    pub(super) followed_link: Option<RootIdentity>,
}

impl PinnedLeaf {
    pub fn metadata(&self) -> RootMetadata {
        self.metadata
    }

    /// The selected object's retained descriptor, when one was opened.
    #[cfg(target_os = "linux")]
    pub fn object(&self) -> Option<&File> {
        self.object.as_ref()
    }

    pub fn into_parts(self) -> (File, CString, RootMetadata, Option<File>) {
        (self.parent, self.name, self.metadata, self.object)
    }

    fn open_descriptors(&self) -> usize {
        1 + usize::from(self.object.is_some())
    }

    /// Canonical components from the resolver's initial directory to this
    /// selection, or `None` while an unconfined walk is outside that base.
    pub fn resolved_relative(&self) -> Option<&[u8]> {
        self.resolved_relative.as_deref()
    }

    /// Open the selected identity for input without resolving its
    /// pathname again. The metadata handle retained by the resolver prevents
    /// inode reuse until the newly opened descriptor has been checked.
    pub fn open_read(self) -> Result<File> {
        if self.metadata.is_dir() || self.metadata.is_symlink() {
            bail!("the path does not name a readable file");
        }
        if self.metadata.is_fifo() {
            #[cfg(target_os = "linux")]
            if let Some(object) = &self.object {
                if let Some(file) = reopen_pinned_object_for_read(object)? {
                    let actual = root_metadata_from_std(&file.metadata()?)?;
                    require_operator_identity(self.metadata, actual, "operator FIFO")?;
                    return Ok(file);
                }
            }
            bail!(
                "selected FIFO control input cannot be reopened through an exact descriptor on this platform; use a regular file, --mapping-fd 0 or --ignore-from-fd 0, or use --files-from - with syq rsync"
            );
        }
        anyhow::ensure!(
            self.object.is_some(),
            "cannot open an unpinned operator file for reading"
        );
        // Reject an already-visible replacement before opening it: even a
        // nonblocking open of a replacement FIFO would connect its producer.
        // The descriptor check below still covers changes after this stat.
        require_operator_identity(
            self.metadata,
            metadata_at(self.parent.as_raw_fd(), &self.name)?,
            "operator file",
        )?;
        // A pathname replacement must not make the candidate open block before
        // its identity is checked. The selected object is not a FIFO here, but
        // its replacement may be one. Restore ordinary blocking I/O only after
        // the opened object has been validated.
        let flags =
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK;
        let file = open_at(self.parent.as_raw_fd(), &self.name, flags, 0)
            .context("open selected operator file")?;
        let actual = root_metadata_from_std(&file.metadata()?)?;
        require_operator_identity(self.metadata, actual, "operator file")?;
        clear_nonblocking_after_open(&file, libc::O_RDONLY, self.name.to_bytes())
            .context("normalize selected operator file flags")?;
        Ok(file)
    }
}

/// An existing selected directory. `entry` retains the parent/name used to
/// select it when the directory itself may later need to be renamed or
/// removed; it is absent when resolution ends at the resolver's base.
pub struct PinnedDirectory {
    pub(super) directory: File,
    pub(super) entry: Option<PinnedLeaf>,
    pub(super) metadata: RootMetadata,
    pub(super) resolved_relative: Option<Vec<u8>>,
    pub(super) followed_link: Option<RootIdentity>,
}

impl PinnedDirectory {
    pub fn metadata(&self) -> RootMetadata {
        self.metadata
    }

    #[cfg(target_os = "linux")]
    pub fn directory(&self) -> &File {
        &self.directory
    }

    pub fn into_parts(self) -> (File, Option<PinnedLeaf>) {
        (self.directory, self.entry)
    }

    /// Canonical components from the resolver's initial directory to this
    /// selection. See `PinnedLeaf::resolved_relative` for unconfined walks.
    pub fn resolved_relative(&self) -> Option<&[u8]> {
        self.resolved_relative.as_deref()
    }
}

/// The nearest retained existing directory and the unresolved suffix beneath
/// it. Creation remains a caller policy; this type supplies only authority.
pub struct PinnedMissing {
    pub(super) directory: File,
    pub(super) components: VecDeque<Vec<u8>>,
}

impl PinnedMissing {
    pub fn into_parts(self) -> (File, VecDeque<Vec<u8>>) {
        (self.directory, self.components)
    }

    /// Create a single missing regular-file leaf relative to the retained
    /// parent. Missing parents are deliberately not created for control paths.
    pub fn create_regular(self, mode: u32) -> Result<File> {
        let mut components = self.components;
        if components.len() != 1 {
            return Err(io::Error::from_raw_os_error(libc::ENOENT).into());
        }
        let name = operator_component_cstring(
            &components
                .pop_front()
                .expect("one missing operator component was checked"),
        )?;
        let file = open_at(
            self.directory.as_raw_fd(),
            &name,
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_NOFOLLOW
                | libc::O_NOCTTY
                | libc::O_CLOEXEC,
            mode & 0o777,
        )
        .context("create selected operator file")?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            bail!("the created path is not a regular file");
        }
        Ok(file)
    }
}

pub enum PinnedPath {
    Missing(PinnedMissing),
    Leaf(PinnedLeaf),
    Directory(PinnedDirectory),
    /// A readable object opened directly through a retained procfs magic-link
    /// parent. This is used only for final control-file inputs.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    OpenFile(File),
}

impl PinnedPath {
    /// The symlink that the path itself named, if that was followed to get here.
    pub fn followed_link(&self) -> Option<RootIdentity> {
        match self {
            Self::Leaf(leaf) => leaf.followed_link,
            Self::Directory(directory) => directory.followed_link,
            Self::Missing(_) | Self::OpenFile(_) => None,
        }
    }

    /// The descriptors this pinned path holds open.
    pub fn open_descriptors(&self) -> usize {
        match self {
            Self::Missing(_) | Self::OpenFile(_) => 1,
            Self::Leaf(leaf) => leaf.open_descriptors(),
            Self::Directory(directory) => {
                1 + directory
                    .entry
                    .as_ref()
                    .map_or(0, PinnedLeaf::open_descriptors)
            }
        }
    }
}

pub(super) struct OperatorCursor {
    pub(super) directory: File,
    pub(super) entry: Option<OperatorEntry>,
    /// Canonical components beneath the resolver's original base. `None`
    /// means an unconfined walk is currently outside that base.
    pub(super) resolved_relative: Option<Vec<u8>>,
}

/// How the cursor's directory was selected. Intermediate cursors deliberately
/// omit a parent descriptor; only the final capability retains one.
pub(super) struct OperatorEntry {
    pub(super) name: CString,
    pub(super) metadata: RootMetadata,
}

/// Descriptor-retaining component resolver for paths supplied directly by an
/// operator. Descendant transfer paths use `RelativePath` and `Root` instead.
pub struct OperatorResolver {
    pub(super) base: File,
    pub(super) base_identity: OperatorDirectoryIdentity,
    pub(super) base_is_process_root: bool,
    pub(super) confined: bool,
    pub(super) relative_input: bool,
    pub(super) symlink_policy: OperatorSymlinkPolicy,
}

impl OperatorResolver {
    /// Begin at the process root or cwd. Absolute symlink targets may restart
    /// at `/` because this form is not confined beneath a caller-provided base.
    pub fn resolve_process(
        path: &[u8],
        symlink_policy: OperatorSymlinkPolicy,
        final_component: OperatorFinalComponent,
        allow_missing: bool,
        hops: &mut Vec<OperatorSymlinkHop>,
    ) -> Result<PinnedPath> {
        Self::process(path, symlink_policy)?.resolve(path, final_component, allow_missing, hops)
    }

    /// A resolver at the process root for an absolute `path`, or at the cwd.
    fn process(path: &[u8], symlink_policy: OperatorSymlinkPolicy) -> Result<Self> {
        let base = open_operator_start(path.starts_with(b"/"))?;
        let base_identity = operator_directory_identity(&base)?;
        let base_is_process_root = operator_base_is_process_root(base_identity)?;
        Ok(Self {
            base,
            base_identity,
            base_is_process_root,
            confined: false,
            relative_input: false,
            symlink_policy,
        })
    }

    /// Like `resolve_process`, but when looking up a component is denied,
    /// `search` may give its directory search permission, reporting whether
    /// it did, and the lookup is tried once more.
    pub fn resolve_process_with_search(
        path: &[u8],
        symlink_policy: OperatorSymlinkPolicy,
        final_component: OperatorFinalComponent,
        allow_missing: bool,
        hops: &mut Vec<OperatorSymlinkHop>,
        search: &mut dyn FnMut(&File) -> Result<bool>,
    ) -> Result<PinnedPath> {
        Self::process(path, symlink_policy)?.resolve_searching(
            path,
            final_component,
            allow_missing,
            hops,
            search,
        )
    }

    /// Begin at an already-open directory. The supplied path must be relative;
    /// a confined resolver also refuses `..` and symlink targets that would
    /// escape that directory.
    pub fn beneath(
        base: &File,
        confined: bool,
        symlink_policy: OperatorSymlinkPolicy,
    ) -> Result<Self> {
        let base = base.try_clone().context("duplicate the base directory")?;
        let base_identity = operator_directory_identity(&base)?;
        let base_is_process_root = operator_base_is_process_root(base_identity)?;
        Ok(Self {
            base,
            base_identity,
            base_is_process_root,
            confined,
            relative_input: true,
            symlink_policy,
        })
    }

    pub fn resolve(
        &self,
        path: &[u8],
        final_component: OperatorFinalComponent,
        allow_missing: bool,
        hops: &mut Vec<OperatorSymlinkHop>,
    ) -> Result<PinnedPath> {
        self.resolve_searching(path, final_component, allow_missing, hops, &mut |_| {
            Ok(false)
        })
    }

    /// Like `resolve`, but when looking up a component is denied, `search`
    /// may give its directory search permission, reporting whether it did,
    /// and the lookup is tried once more.
    pub fn resolve_with_search(
        &self,
        path: &[u8],
        final_component: OperatorFinalComponent,
        allow_missing: bool,
        hops: &mut Vec<OperatorSymlinkHop>,
        search: &mut dyn FnMut(&File) -> Result<bool>,
    ) -> Result<PinnedPath> {
        self.resolve_searching(path, final_component, allow_missing, hops, search)
    }

    fn resolve_searching(
        &self,
        path: &[u8],
        final_component: OperatorFinalComponent,
        allow_missing: bool,
        hops: &mut Vec<OperatorSymlinkHop>,
        search: &mut dyn FnMut(&File) -> Result<bool>,
    ) -> Result<PinnedPath> {
        if path.contains(&0) {
            bail!("path contains NUL");
        }
        if self.relative_input && path.starts_with(b"/") {
            bail!("path beneath an opened operator base must be relative");
        }
        let mut components = operator_components(path);
        let mut stack = vec![OperatorCursor {
            directory: self
                .base
                .try_clone()
                .context("duplicate the base directory")?,
            entry: None,
            resolved_relative: Some(Vec::new()),
        }];
        let mut symlink_count = 0usize;
        let mut followed_link = None;

        loop {
            let Some(component) = components.pop_front() else {
                let current = stack.last().expect("operator resolver stack is nonempty");
                let metadata = root_metadata_from_std(&current.directory.metadata()?)?;
                let resolved_relative = current.resolved_relative.clone();
                let entry = if let Some(entry) = &current.entry {
                    let parent = &stack
                        .iter()
                        .rev()
                        .nth(1)
                        .expect("a selected entry has a parent cursor")
                        .directory;
                    Some(PinnedLeaf {
                        parent: parent
                            .try_clone()
                            .context("pin selected directory parent")?,
                        name: entry.name.clone(),
                        metadata: entry.metadata,
                        object: None,
                        resolved_relative: resolved_relative.clone(),
                        followed_link,
                    })
                } else {
                    None
                };
                return Ok(PinnedPath::Directory(PinnedDirectory {
                    directory: current
                        .directory
                        .try_clone()
                        .context("pin selected directory")?,
                    entry,
                    metadata,
                    resolved_relative,
                    followed_link,
                }));
            };

            if component == b"." {
                continue;
            }
            if component == b".." {
                if stack.len() > 1 {
                    stack.pop();
                } else if self.confined {
                    if !self.base_is_process_root {
                        bail!("the path leads outside its --root directory");
                    }
                } else {
                    let directory = open_operator_directory_at(&stack[0].directory, b"..")
                        .context("resolve the path's parent directory")?;
                    stack[0] = OperatorCursor {
                        resolved_relative: self.relative_if_base(&directory)?,
                        directory,
                        entry: None,
                    };
                }
                continue;
            }

            let current = stack.last().expect("operator resolver stack is nonempty");
            let name = operator_component_cstring(&component)?;
            let metadata = match metadata_at(current.directory.as_raw_fd(), &name) {
                Err(error)
                    if error.kind() == io::ErrorKind::PermissionDenied
                        && search(&current.directory)? =>
                {
                    metadata_at(current.directory.as_raw_fd(), &name)
                }
                result => result,
            };
            let metadata = match metadata {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound && allow_missing => {
                    components.push_front(component);
                    return Ok(PinnedPath::Missing(PinnedMissing {
                        directory: current
                            .directory
                            .try_clone()
                            .context("pin nearest existing directory")?,
                        components,
                    }));
                }
                Err(error) => return Err(error).context("inspect a path component"),
            };
            let final_name = components.is_empty();
            let pin_leaf = !matches!(
                final_component,
                OperatorFinalComponent::UnpinnedEntry { .. }
            );
            let follow_symlink = !final_name
                || matches!(final_component, OperatorFinalComponent::Directory)
                || matches!(
                    final_component,
                    OperatorFinalComponent::Entry {
                        follow_symlink: true
                    } | OperatorFinalComponent::UnpinnedEntry {
                        follow_symlink: true
                    } | OperatorFinalComponent::ReadableEntry {
                        follow_symlink: true
                    } | OperatorFinalComponent::StreamSource {
                        follow_symlink: true
                    }
                );

            if metadata.is_symlink() {
                if !follow_symlink {
                    let resolved_relative =
                        append_operator_component(current.resolved_relative.as_deref(), &component);
                    let object = if pin_leaf {
                        let object =
                            open_operator_symlink_at(current.directory.as_raw_fd(), &name)?;
                        if let Some(object) = &object {
                            require_operator_identity(
                                metadata,
                                root_metadata_from_std(&object.metadata()?)?,
                                "operator symlink",
                            )?;
                        }
                        object
                    } else {
                        None
                    };
                    return Ok(PinnedPath::Leaf(PinnedLeaf {
                        parent: current
                            .directory
                            .try_clone()
                            .context("pin selected symlink parent")?,
                        name,
                        metadata,
                        object,
                        resolved_relative,
                        followed_link,
                    }));
                }
                // Refusal needs no second observation. Policies that follow
                // the link pin it first so ownership and target bytes come
                // from the same symlink object.
                if self.symlink_policy == OperatorSymlinkPolicy::Refuse {
                    self.authorize_symlink(metadata, &current.directory, &component)?;
                    unreachable!("the refusing policy always returns an error for a symlink");
                }
                symlink_count += 1;
                if symlink_count > 40 {
                    bail!("too many symlink levels in a path you gave");
                }
                if final_name {
                    // Later ones are where this one led.
                    let RootMetadata { dev, ino, .. } = metadata;
                    followed_link.get_or_insert(RootIdentity { dev, ino });
                }
                let object = open_operator_symlink_at(current.directory.as_raw_fd(), &name)?;
                let target = if let Some(object) = object {
                    let opened_metadata = root_metadata_from_std(&object.metadata()?)?;
                    require_operator_identity(metadata, opened_metadata, "operator symlink")?;
                    self.authorize_symlink(opened_metadata, &current.directory, &component)?;
                    hold_open_operator_symlink_for_test(&component)?;
                    match operator_read_open_link(&object)? {
                        Some(target) => {
                            #[cfg(target_os = "linux")]
                            if final_name
                                && matches!(
                                    final_component,
                                    OperatorFinalComponent::ReadableEntry { .. }
                                )
                                && operator_descriptor_is_procfs(&object)?
                            {
                                let file = open_at(
                                    current.directory.as_raw_fd(),
                                    &name,
                                    libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
                                    0,
                                )
                                .context("open selected procfs magic-link input")?;
                                let after = operator_read_open_link(&object)?
                                    .context("procfs magic link lost descriptor-bound access")?;
                                if after != target {
                                    bail!("procfs magic-link target changed during selection");
                                }
                                let metadata = root_metadata_from_std(&file.metadata()?)?;
                                if metadata.is_dir() || metadata.is_symlink() {
                                    bail!("the path does not name a readable file");
                                }
                                hops.push(OperatorSymlinkHop { component, target });
                                return Ok(PinnedPath::OpenFile(file));
                            }
                            target
                        }
                        None => {
                            require_operator_link_fallback_allowed(self.symlink_policy)?;
                            operator_read_link_at(current.directory.as_raw_fd(), &name)?
                        }
                    }
                } else {
                    self.authorize_symlink(metadata, &current.directory, &component)?;
                    require_operator_link_fallback_allowed(self.symlink_policy)?;
                    operator_read_link_at(current.directory.as_raw_fd(), &name)?
                };
                hops.push(OperatorSymlinkHop {
                    component,
                    target: target.clone(),
                });
                if target.starts_with(b"/") {
                    if self.confined {
                        bail!("the path goes through a symlink to an absolute target outside its --root directory");
                    }
                    let directory = open_operator_start(true)?;
                    stack = vec![OperatorCursor {
                        resolved_relative: self.relative_if_base(&directory)?,
                        directory,
                        entry: None,
                    }];
                }
                let mut target_components = operator_components(&target);
                target_components.append(&mut components);
                components = target_components;
                continue;
            }

            if metadata.is_dir() {
                let directory = open_operator_directory_at(&current.directory, &component)
                    .context("open operator directory component")?;
                require_operator_identity(
                    metadata,
                    root_metadata_from_std(&directory.metadata()?)?,
                    "operator directory",
                )?;
                let resolved_relative = if let Some(path) = current.resolved_relative.as_deref() {
                    Some(join_operator_component(path, &component))
                } else if self.directory_is_base(&directory)? {
                    Some(Vec::new())
                } else {
                    None
                };
                if final_name {
                    return Ok(PinnedPath::Directory(PinnedDirectory {
                        directory,
                        entry: Some(PinnedLeaf {
                            parent: current
                                .directory
                                .try_clone()
                                .context("pin selected directory parent")?,
                            name,
                            metadata,
                            object: None,
                            resolved_relative: resolved_relative.clone(),
                            followed_link,
                        }),
                        metadata,
                        resolved_relative,
                        followed_link,
                    }));
                }
                stack.push(OperatorCursor {
                    directory,
                    entry: Some(OperatorEntry { name, metadata }),
                    resolved_relative,
                });
                continue;
            }

            if !final_name || matches!(final_component, OperatorFinalComponent::Directory) {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR).into());
            }
            // Only Linux O_PATH pins a FIFO without joining it as a reader.
            // macOS O_EVTONLY can release a producer and discard its bytes even
            // when the caller only inspects a name. Elsewhere, or when the
            // caller requested `UnpinnedEntry`, retain only the parent and
            // observed identity. Callers recheck it but cannot prevent leaf
            // inode reuse.
            let object = if !pin_leaf || (metadata.is_fifo() && !cfg!(target_os = "linux")) {
                None
            } else {
                let object = open_operator_metadata_at(current.directory.as_raw_fd(), &name)
                    .context("open the path's last component")?;
                require_operator_identity(
                    metadata,
                    root_metadata_from_std(&object.metadata()?)?,
                    "operator leaf",
                )?;
                Some(object)
            };
            return Ok(PinnedPath::Leaf(PinnedLeaf {
                parent: current
                    .directory
                    .try_clone()
                    .context("pin selected object parent")?,
                name,
                metadata,
                object,
                resolved_relative: append_operator_component(
                    current.resolved_relative.as_deref(),
                    &component,
                ),
                followed_link,
            }));
        }
    }

    pub(super) fn relative_if_base(&self, directory: &File) -> Result<Option<Vec<u8>>> {
        Ok(self.directory_is_base(directory)?.then(Vec::new))
    }

    pub(super) fn directory_is_base(&self, directory: &File) -> Result<bool> {
        let identity = operator_directory_identity(directory)?;
        Ok(operator_directory_identities_match(
            identity,
            self.base_identity,
        ))
    }

    /// Whether the symlink `component`, with `metadata`, in `directory`, may
    /// be followed.
    pub(super) fn authorize_symlink(
        &self,
        metadata: RootMetadata,
        directory: &File,
        component: &[u8],
    ) -> Result<()> {
        let euid = unsafe { libc::geteuid() };
        match self.symlink_policy {
            OperatorSymlinkPolicy::Refuse => bail!(
                "refusing to follow symlink {:?} in a path you gave; {OPERATOR_SYMLINK_FOLLOW_ADVICE}",
                String::from_utf8_lossy(component),
            ),
            OperatorSymlinkPolicy::TrustedOwner
                if !operator_symlink_owner_is_trusted(metadata.uid, euid) =>
            {
                bail!(
                    "refusing symlink component {:?} owned by uid {}; expected uid 0 or receiver uid {}",
                    String::from_utf8_lossy(component),
                    metadata.uid,
                    euid
                )
            }
            OperatorSymlinkPolicy::TrustedOwner => Ok(()),
            OperatorSymlinkPolicy::FollowAll => {
                let follower = symlink_follower();
                if metadata.uid == follower {
                    return Ok(());
                }
                let parent = directory
                    .metadata()
                    .context("inspect the directory a symlink is in")?;
                if !may_follow_symlink(metadata.uid, (parent.mode(), parent.uid()), follower) {
                    return Err(shared_directory_symlink(
                        &String::from_utf8_lossy(component),
                        metadata.uid,
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Linux's `fs.protected_symlinks` rule: a symlink in a sticky directory
/// anyone can write to, such as /tmp, is followed only when `follower`, or
/// the directory's owner, owns it. Syq applies it wherever it follows a
/// symlink itself, which the kernel's own check never sees, and on systems
/// without it: another user's link there could lead anywhere the follower
/// can write. `directory` is the directory's mode and owner.
pub fn may_follow_symlink(link_owner: u32, directory: (u32, u32), follower: u32) -> bool {
    // Sticky, and writable by others.
    let shared = 0o1002;
    let (mode, owner) = directory;
    link_owner == follower || mode & shared != shared || owner == link_owner
}

/// The account symlinks are followed for: this process's (`own_uid`).
pub fn symlink_follower() -> u32 {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(uid) = FOLLOWER_FOR_TEST.with(std::cell::Cell::get) {
        return uid;
    }
    own_uid()
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Another account for this thread to follow symlinks as, standing in
    /// for an account that does not own a test's links.
    pub static FOLLOWER_FOR_TEST: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

/// The refusal for a symlink `may_follow_symlink` does not follow.
pub fn shared_directory_symlink(link: &str, owner: u32) -> anyhow::Error {
    anyhow::anyhow!(
        "refusing to follow symlink {link:?}: it is in a sticky directory anyone can write to, such as /tmp, and another user (uid {owner}) owns it"
    )
}

/// `path`, absolute, with every symlink in it resolved, as `realpath` finds
/// it, except that a symlink `may_follow_symlink` refuses fails with
/// `PermissionDenied`. A missing name fails with `NotFound`.
pub fn canonicalize_following_protected(path: &Path) -> io::Result<PathBuf> {
    let follower = symlink_follower();
    let mut resolved = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        std::env::current_dir()?
    };
    let mut pending: VecDeque<std::ffi::OsString> = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_owned()),
            std::path::Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut links = 0;
    while let Some(name) = pending.pop_front() {
        if name == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&name);
        let metadata = std::fs::symlink_metadata(&candidate)?;
        if !metadata.file_type().is_symlink() {
            if !pending.is_empty() && !metadata.is_dir() {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            resolved = candidate;
            continue;
        }
        links += 1;
        if links > 40 {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        if metadata.uid() != follower {
            let directory = std::fs::metadata(&resolved)?;
            if !may_follow_symlink(
                metadata.uid(),
                (directory.mode(), directory.uid()),
                follower,
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{:#}",
                        shared_directory_symlink(&candidate.to_string_lossy(), metadata.uid())
                    ),
                ));
            }
        }
        let target = std::fs::read_link(&candidate)?;
        if target.is_absolute() {
            resolved = PathBuf::from("/");
        }
        for component in target.components().rev() {
            match component {
                std::path::Component::Normal(name) => pending.push_front(name.to_owned()),
                std::path::Component::ParentDir => pending.push_front("..".into()),
                _ => {}
            }
        }
    }
    Ok(resolved)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct OperatorDirectoryIdentity {
    pub(super) dev: u64,
    pub(super) ino: u64,
    #[cfg(target_os = "linux")]
    pub(super) mount_id: Option<u64>,
}

/// Identifies a directory and the mount through which it was opened,
/// for as long as that directory stays open.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct OpenDirectoryKey(OperatorDirectoryIdentity);

impl OpenDirectoryKey {
    /// Only share an open handle when the resolver can establish equality.
    /// An older Linux kernel can omit the mount ID even for a bind mount.
    pub fn of(directory: &File) -> Result<Option<Self>> {
        Ok(Self::from_identity(operator_directory_identity(directory)?))
    }

    fn from_identity(identity: OperatorDirectoryIdentity) -> Option<Self> {
        #[cfg(target_os = "linux")]
        identity.mount_id?;
        Some(Self(identity))
    }
}

pub(super) fn operator_directory_identity(directory: &File) -> Result<OperatorDirectoryIdentity> {
    let metadata = root_metadata_from_std(&directory.metadata()?)?;
    Ok(OperatorDirectoryIdentity {
        dev: metadata.dev,
        ino: metadata.ino,
        #[cfg(target_os = "linux")]
        mount_id: operator_mount_id(directory)?,
    })
}

pub(super) fn operator_directory_identities_match(
    left: OperatorDirectoryIdentity,
    right: OperatorDirectoryIdentity,
) -> bool {
    OpenDirectoryKey::from_identity(left)
        .is_some_and(|key| Some(key) == OpenDirectoryKey::from_identity(right))
}

#[cfg(target_os = "linux")]
pub(super) fn operator_mount_id(directory: &File) -> Result<Option<u64>> {
    let mut status = std::mem::MaybeUninit::<libc::statx>::zeroed();
    let result = unsafe {
        libc::statx(
            directory.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_MNT_ID,
            status.as_mut_ptr(),
        )
    };
    if result == 0 {
        let status = unsafe { status.assume_init() };
        return Ok(((status.stx_mask & libc::STATX_MNT_ID) != 0).then_some(status.stx_mnt_id));
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)
    ) {
        return Ok(None);
    }
    Err(error).context("identify operator directory mount")
}

pub(super) fn operator_base_is_process_root(identity: OperatorDirectoryIdentity) -> Result<bool> {
    let root = open_operator_start(true)?;
    Ok(operator_directory_identities_match(
        operator_directory_identity(&root)?,
        identity,
    ))
}

pub(super) fn append_operator_component(path: Option<&[u8]>, component: &[u8]) -> Option<Vec<u8>> {
    path.map(|path| join_operator_component(path, component))
}

pub(super) fn join_operator_component(path: &[u8], component: &[u8]) -> Vec<u8> {
    let mut joined = path.to_vec();
    if !joined.is_empty() {
        joined.push(b'/');
    }
    joined.extend_from_slice(component);
    joined
}

pub(super) fn operator_components(path: &[u8]) -> VecDeque<Vec<u8>> {
    path.split(|byte| *byte == b'/')
        .filter(|component| !component.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

pub(super) fn operator_component_cstring(component: &[u8]) -> Result<CString> {
    CString::new(component).context("path component contains NUL")
}

pub(super) fn operator_directory_flags() -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    }
    #[cfg(target_os = "macos")]
    {
        libc::O_SEARCH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    }
}

pub(super) fn open_operator_start(absolute: bool) -> Result<File> {
    let name = CString::new(if absolute { "/" } else { "." })
        .expect("fixed operator start contains no NUL");
    open_operator_directory_fd(libc::AT_FDCWD, &name)
}

pub fn open_operator_directory_at(parent: &File, component: &[u8]) -> Result<File> {
    #[cfg(debug_assertions)]
    OPERATOR_DIRECTORY_LOOKUPS.set(OPERATOR_DIRECTORY_LOOKUPS.get() + 1);
    let component = operator_component_cstring(component)?;
    open_operator_directory_fd(parent.as_raw_fd(), &component)
}

#[cfg(debug_assertions)]
thread_local! {
    static OPERATOR_DIRECTORY_LOOKUPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many directories this thread has opened by name beneath another.
#[cfg(debug_assertions)]
pub fn operator_directory_lookups_for_test() -> u64 {
    OPERATOR_DIRECTORY_LOOKUPS.get()
}

pub(super) fn open_operator_directory_fd(parent: RawFd, component: &CString) -> Result<File> {
    // O_DIRECTORY is the kernel-enforced type check. Repeating it with
    // fstat costs another metadata operation on network filesystems.
    #[cfg(target_os = "macos")]
    let directory = open_directory_metadata_fd(parent, component)?;
    #[cfg(not(target_os = "macos"))]
    let directory = open_at(parent, component, operator_directory_flags(), 0)?;
    Ok(directory)
}

pub(super) fn open_operator_metadata_at(parent: RawFd, name: &CString) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    let flags =
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags =
        libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let flags =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    open_at(parent, name, flags, 0)
}

pub(super) fn open_operator_symlink_at(parent: RawFd, name: &CString) -> Result<Option<File>> {
    #[cfg(target_os = "linux")]
    {
        open_at(
            parent,
            name,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC,
            0,
        )
        .map(Some)
        .context("pin operator symlink")
    }
    #[cfg(target_os = "macos")]
    {
        open_at(
            parent,
            name,
            libc::O_SYMLINK | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
            0,
        )
        .map(Some)
        .context("pin operator symlink")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (parent, name);
        Ok(None)
    }
}

#[cfg(debug_assertions)]
pub(super) fn hold_open_operator_symlink_for_test(component: &[u8]) -> Result<()> {
    let Some(expected) = std::env::var_os("SYQ_TEST_OPERATOR_SYMLINK_COMPONENT") else {
        return Ok(());
    };
    if expected.as_encoded_bytes() != component {
        return Ok(());
    }
    if let Some(ready) = std::env::var_os("SYQ_TEST_OPERATOR_SYMLINK_READY_FILE") {
        std::fs::write(&ready, b"ready").with_context(|| {
            format!(
                "write operator-symlink-ready signal {}",
                Path::new(&ready).display()
            )
        })?;
    }
    let Some(release) = std::env::var_os("SYQ_TEST_OPERATOR_SYMLINK_RELEASE_FILE") else {
        return Ok(());
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !Path::new(&release).exists() {
        if std::time::Instant::now() >= deadline {
            bail!(
                "timed out waiting for operator-symlink release signal {}",
                Path::new(&release).display()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(())
}

#[cfg(not(debug_assertions))]
pub(super) fn hold_open_operator_symlink_for_test(_component: &[u8]) -> Result<()> {
    Ok(())
}

/// Read target bytes through an already-open symlink when the platform has a
/// descriptor-bound API. `None` means that only the insecure pathname API is
/// available; callers enforcing trusted-owner traversal must fail closed.
pub(super) fn operator_read_open_link(object: &File) -> Result<Option<Vec<u8>>> {
    read_open_symlink(object)
}

pub(super) fn operator_read_link_at(parent: RawFd, name: &CString) -> Result<Vec<u8>> {
    read_link_bytes(|target, capacity| unsafe {
        libc::readlinkat(parent, name.as_ptr(), target, capacity)
    })
}

/// Read raw target bytes through an already-open symlink object. `None` means
/// the running platform lacks a descriptor-bound API; security-sensitive
/// callers must fail closed instead of reopening the symlink by name.
pub fn read_open_symlink(object: &File) -> Result<Option<Vec<u8>>> {
    #[cfg(target_os = "linux")]
    {
        let empty = c"";
        read_link_bytes(|target, capacity| unsafe {
            libc::readlinkat(object.as_raw_fd(), empty.as_ptr(), target, capacity)
        })
        .map(Some)
    }
    #[cfg(target_os = "macos")]
    {
        // `freadlink` was added in macOS 13. Resolve it dynamically so a binary
        // that otherwise runs on an older release does not gain a hard loader
        // dependency. Callers reject `None` rather than re-address by name.
        type Freadlink =
            unsafe extern "C" fn(libc::c_int, *mut libc::c_char, libc::size_t) -> libc::ssize_t;
        let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"freadlink".as_ptr()) };
        if symbol.is_null() {
            return Ok(None);
        }
        let freadlink: Freadlink = unsafe { std::mem::transmute(symbol) };
        read_link_bytes(|target, capacity| unsafe {
            freadlink(object.as_raw_fd(), target, capacity)
        })
        .map(Some)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = object;
        Ok(None)
    }
}

pub(super) fn read_link_bytes(
    mut read: impl FnMut(*mut libc::c_char, usize) -> isize,
) -> Result<Vec<u8>> {
    let mut capacity = 256usize;
    loop {
        let mut target = Vec::<u8>::with_capacity(capacity);
        let length = read(target.as_mut_ptr().cast(), capacity);
        if length < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("read operator symlink");
        }
        let length = length as usize;
        if length < capacity {
            unsafe { target.set_len(length) };
            return Ok(target);
        }
        capacity = capacity
            .checked_mul(2)
            .filter(|next| *next <= libc::PATH_MAX as usize * 2)
            .context("operator symlink target is too long")?;
    }
}

fn same_identity(expected: RootMetadata, actual: RootMetadata) -> bool {
    (actual.dev, actual.ino, actual.file_type())
        == (expected.dev, expected.ino, expected.file_type())
}

pub(super) fn require_operator_identity(
    expected: RootMetadata,
    actual: RootMetadata,
    label: &str,
) -> Result<()> {
    anyhow::ensure!(
        same_identity(expected, actual),
        "{label} changed identity during resolution"
    );
    Ok(())
}

pub(super) fn require_metadata_identity(
    expected: RootMetadata,
    actual: RootMetadata,
    label: &str,
) -> Result<()> {
    anyhow::ensure!(same_identity(expected, actual), "{label} changed identity");
    Ok(())
}

pub(super) fn operator_symlink_owner_is_trusted(owner: u32, euid: u32) -> bool {
    owner == 0 || owner == euid
}

pub(super) fn require_operator_link_fallback_allowed(policy: OperatorSymlinkPolicy) -> Result<()> {
    if policy == OperatorSymlinkPolicy::TrustedOwner {
        bail!(
            "trusted-owner symlink traversal requires descriptor-bound link reads on this platform"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn operator_descriptor_is_procfs(file: &File) -> Result<bool> {
    let file_system =
        crate::fs_caps::file_system_of(file).context("identify operator descriptor filesystem")?;
    Ok(file_system.magic() == crate::fs_caps::PROC_SUPER_MAGIC)
}

/// Upgrade a retained Linux `O_PATH` object to a readable descriptor without
/// consulting its former pathname. A verified procfs directory makes the
/// decimal entry an exact reference to `object`, even after namespace rename.
#[cfg(target_os = "linux")]
pub(super) fn reopen_pinned_object_for_read(object: &File) -> Result<Option<File>> {
    let proc_path =
        CString::new(crate::sys::PROC_FD_DIRECTORY).expect("fixed procfs path contains no NUL");
    let proc_fd = match open_at(
        libc::AT_FDCWD,
        &proc_path,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    ) {
        Ok(proc_fd) => proc_fd,
        Err(_) => return Ok(None),
    };
    if !operator_descriptor_is_procfs(&proc_fd)? {
        return Ok(None);
    }
    let name = CString::new(object.as_raw_fd().to_string())
        .expect("decimal file descriptor contains no NUL");
    open_at(
        proc_fd.as_raw_fd(),
        &name,
        libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
        0,
    )
    .map(Some)
    .context("reopen selected FIFO through its retained descriptor")
}
