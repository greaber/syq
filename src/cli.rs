use crate::proto::OperatorSymlinkPolicy;
use anyhow::{bail, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Interface {
    #[default]
    Rsync,
    NativeCp,
    NativeRm,
    NativeMap,
    NativeFind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Placement {
    #[default]
    Rsync,
    Into,
    As,
}

/// How a filesystem copy transfers the contents of selected files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum TransferStrategy {
    /// Copy selected files without comparing blocks in the final destination.
    WholeFile,
    /// Reuse matching blocks at the same offsets in the corresponding destination file.
    AlignedBlock,
    /// Whole-file when source and destination are on the same machine, aligned-block when they are on different machines.
    #[default]
    Locality,
}

impl TransferStrategy {
    pub(crate) fn reuse_destination_blocks(self, same_host: bool) -> bool {
        match self {
            Self::WholeFile => false,
            Self::AlignedBlock => true,
            Self::Locality => !same_host,
        }
    }

    pub(crate) fn history_suffix(self, same_host: bool) -> String {
        if self.reuse_destination_blocks(same_host)
            == Self::default().reuse_destination_blocks(same_host)
        {
            String::new()
        } else {
            format!(";transfer-strategy={}", self.as_str())
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::WholeFile => "whole-file",
            Self::AlignedBlock => "aligned-block",
            Self::Locality => "locality",
        }
    }
}

const TRANSFER_STRATEGY_HELP: &str = "Choose whether filesystem copies reuse matching blocks of the destination file they replace (default: locality; mounted network filesystems count as local).";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Existence {
    #[default]
    Any,
    New,
    Existing,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum SourceSelection {
    #[default]
    Rsync,
    Named,
    Contents,
    NamedNoFollow,
    File,
    Directory,
}

/// Policy for a selected destination entry that already exists. Directories
/// remain containers; comparison is independent of permission to replace bytes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, serde::Serialize, serde::Deserialize,
)]
pub enum IfExists {
    /// Reject detected content differences; trusts matching size and mtime unless --hash is set.
    ErrorIfDifferent,
    /// Report an error for every existing destination file.
    Error,
    /// Leave existing entries and their metadata alone.
    Keep,
    /// Update contents when they differ and apply requested metadata.
    #[default]
    Update,
    /// Keep newer destinations; otherwise update differing contents.
    UpdateIfOlder,
}

/// Which files `--in-place` writes directly at their final names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InPlace {
    /// Only files the copy creates; an existing file is still replaced through a staging file
    New,
    /// Also existing files that syq can update where they are, writing only what changed; others are replaced. Anyone who has such a file open can read its new contents, and an interruption leaves it partly updated
    Update,
}

impl IfExists {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ErrorIfDifferent => "error-if-different",
            Self::Error => "error",
            Self::Keep => "keep",
            Self::Update => "update",
            Self::UpdateIfOlder => "update-if-older",
        }
    }
}

/// Which existing directories you own a copy may temporarily give the owner
/// permission it needs. Each is restored to its exact mode afterwards. Each
/// mode widens everything the one before it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum WidenDirs {
    /// Never change directory permissions
    None,
    /// Directories the copy includes, as rsync does, but not the directory it copies into
    Rsync,
    /// Also the directory the copy goes into and the directories above it
    All,
}

impl WidenDirs {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Rsync => "rsync",
            Self::All => "all",
        }
    }
}

/// What `syq cp` widens without `--widen-dirs`.
pub const NATIVE_WIDEN_DIRS: WidenDirs = WidenDirs::None;

/// Endpoint that owns the transfer coordinator for a native copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum CoordinateAt {
    /// This machine, unless both endpoints are remote; then the source.
    #[default]
    Auto,
    /// The source endpoint.
    Src,
    /// The destination endpoint.
    Dst,
    /// This machine, relaying the data through it.
    Local,
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "syq rsync",
    version,
    about = "Copy using rsync-compatible syntax.\n\nA trailing source slash copies directory contents; without it, copy the named\ndirectory. Source and destination cannot both be remote; use syq cp for that.\n-h means human-readable sizes, as in rsync. Use --help for help.",
    before_help = "Examples:\n  syq rsync -a photos/ backup/\n  syq rsync -av photos/ nas:/backup/photos/\n  syq rsync -av nas:photos/ backup/",
    disable_help_flag = true,
    override_usage = "syq rsync [OPTIONS] SRC... DEST\n       syq rsync [OPTIONS] [USER@]HOST:SRC... DEST\n       syq rsync [OPTIONS] SRC... [USER@]HOST:DEST"
)]
pub struct Args {
    #[arg(skip)]
    pub(crate) http_source: Option<crate::http_source::Plan>,
    #[arg(skip)]
    pub(crate) descriptor_copy: Option<crate::descriptor_copy::Plan>,
    #[arg(skip)]
    pub(crate) stream_mapping_fd: Option<i32>,
    #[arg(skip)]
    pub(crate) stream_concurrency: usize,
    #[arg(skip)]
    pub(crate) stream_preserve_times: bool,
    /// Whether native copies explicitly reconcile mtime on unchanged entries.
    #[arg(skip)]
    pub(crate) copy_mtime_metadata: bool,
    #[arg(skip)]
    pub(crate) s3_metadata: crate::s3::metadata_fields::Selection,
    #[arg(skip)]
    pub(crate) if_exists: Option<IfExists>,
    #[arg(skip)]
    pub(crate) results_override: Option<std::sync::Arc<crate::results::ResultsWriter>>,
    #[arg(skip)]
    pub(crate) parsed_mapping: Option<std::sync::Arc<crate::mapping::ParsedManifest>>,
    /// Process-local S3 transfer settings; never serialized into helper requests.
    #[arg(skip)]
    pub(crate) s3: Option<crate::s3::Options>,
    /// Shared only within one invoking process, including mixed stream mappings.
    #[arg(skip)]
    pub(crate) storage_authorization:
        Option<std::sync::Arc<crate::s3::authorization::Authorization>>,
    #[arg(skip)]
    pub(crate) s3_remove: crate::s3::RemoveFlags,
    #[arg(skip)]
    pub(crate) return_selection: Option<Option<crate::destination::handoff::Selection>>,
    /// A copy between two servers that a receiving machine approved, which
    /// the source's receiver runs.
    #[arg(skip)]
    pub(crate) coordinated_copy: Option<std::sync::Arc<crate::remote_to_remote::CoordinatedCopy>>,
    /// Destination SSH connection opened while choosing automatic authorization.
    #[arg(skip)]
    pub(crate) direct_destination: Option<Box<crate::conn::RemoteSpec>>,
    /// Source SSH connection opened while choosing automatic authorization.
    #[arg(skip)]
    pub(crate) direct_source: Option<Box<crate::conn::RemoteSpec>>,
    /// The signed directive for the enrolled receiver of this copy's
    /// sources, which a receiving machine approved this copy for.
    #[arg(skip)]
    pub(crate) source_directive: Option<String>,
    /// The route to a receiving machine that approved sending this copy's
    /// sources (`destination::send`).
    #[arg(skip)]
    pub(crate) named_source: Option<String>,
    /// Local source work overlapped with the automatic authorization SSH attempt.
    #[arg(skip)]
    pub(crate) prepared_source: Option<std::sync::Arc<crate::transfer::PreparedSource>>,
    /// The entry key and host keys of the enrolled receiver a receiving
    /// machine approved this copy for, kept for the copy's connections.
    #[arg(skip)]
    pub(crate) receiver_keys: Option<std::sync::Arc<crate::private_broker::SignalCleanedDir>>,
    /// The enrolled receiver's host as this copy dials it, and what
    /// preparing its host-key checking found.
    #[arg(skip)]
    pub(crate) receiver_host: Option<(String, crate::conn::ReceiverHost)>,
    #[arg(skip)]
    pub(crate) auth_from_explicit: bool,
    /// Which public command produced this execution request.
    #[arg(skip)]
    pub interface: Interface,
    /// Explicit native placement; rsync mode derives placement from its operands.
    #[arg(skip)]
    pub placement: Placement,
    /// Lightweight native placement-root existence condition.
    #[arg(skip)]
    pub target_existence: Existence,
    /// Native parsing keeps endpoints separate from raw Unix path bytes.
    #[arg(skip)]
    pub locations: Vec<Location>,
    /// Endpoint-side base for native removal. Unlike copy's `--cwd`, this is
    /// not joined into selector strings by the coordinator.
    #[arg(skip)]
    pub native_rm_cwd: Option<Vec<u8>>,
    /// Endpoint-side containment boundary for native removal.
    #[arg(skip)]
    pub native_rm_root: Option<Vec<u8>>,
    #[arg(skip)]
    pub clean_partials: bool,
    /// Internal, for `syq mv` (`rm --move-fd`): list the selected entries,
    /// say so on this descriptor, and wait there for the move's copy; then
    /// remove only the listed entries.
    #[arg(skip)]
    pub move_fd: Option<i32>,
    /// Endpoint-side base for native copy source selectors. Unlike `--root`,
    /// this is not a containment boundary.
    #[arg(skip)]
    pub native_source_cwd: Option<Vec<u8>>,
    /// Endpoint-side containment boundary for native copy source selectors.
    #[arg(skip)]
    pub native_source_root: Option<Vec<u8>>,
    /// Permit symlinks that must be traversed in directly supplied native paths.
    #[arg(skip)]
    pub native_follow: bool,
    /// Permit symlinks that must be traversed in directly supplied source paths.
    #[arg(skip)]
    pub native_follow_src: bool,
    /// Permit symlinks that must be traversed in directly supplied destination paths.
    #[arg(skip)]
    pub native_follow_dst: bool,
    /// Source-side base for `syq map` selectors, joined at walk time so the
    /// emitted `src` values stay relative to it.
    #[arg(skip)]
    pub native_map_cwd: Option<Vec<u8>>,
    /// Confined source-side base for `syq map` selectors.
    #[arg(skip)]
    pub native_map_root: Option<Vec<u8>>,
    /// The placement target for `syq map`, kept only for `--as` renaming;
    /// `syq map` never contacts a destination.
    #[arg(skip)]
    pub native_map_target: Option<Vec<u8>>,
    #[arg(skip)]
    pub native_map_include: Vec<crate::native_map::Field>,
    /// What `syq find` or `syq ls` lists, and how it prints it.
    #[arg(skip)]
    pub native_find: Option<Box<crate::native_find::Options>>,
    /// NDJSON mapping manifest consumed by native cp instead of selectors;
    /// `-` reads stdin and the complete input is acquired before mutation.
    #[arg(skip)]
    pub native_mapping: Option<Vec<u8>>,
    /// Frozen local manifest input shared with signing and remote coordination.
    #[arg(skip)]
    pub mapping_contents: Option<std::sync::Arc<crate::mapping::Input>>,
    /// `--results` NDJSON outcome stream for native cp or rm.
    #[arg(skip)]
    pub native_results: Option<Vec<u8>>,
    /// `--results-fd`: an inherited descriptor the caller opened for the
    /// stream; validated and wrapped at startup.
    #[arg(skip)]
    pub native_results_fd: Option<i32>,
    /// Internal delegated-run marker: skip the final human summary (the
    /// invoking machine renders it from the results it settles).
    #[arg(skip)]
    pub suppress_summary: bool,
    /// Internal: a remote coordinator writes its results as marked lines on
    /// standard output for the syq that started it.
    #[arg(skip)]
    pub relay_results: bool,
    /// Internal: this copy belongs to a `syq mv`, which removes the sources
    /// once it succeeds (`--compare-contents`).
    #[arg(skip)]
    pub moving: bool,
    /// Internal: the token marking results lines a remote coordinator relays,
    /// its own and a restricted destination's.
    #[arg(skip)]
    pub(crate) results_token: Option<String>,
    /// Internal: this run is a remote-to-remote coordinator, whose `--rsh`
    /// was chosen by the invoking machine.
    #[arg(skip)]
    pub delegated: bool,
    /// Native coordinator placement.
    #[arg(skip)]
    pub coordinate_at: CoordinateAt,
    /// Native local-relay selection derived from `--coordinate-at local`.
    #[arg(skip)]
    pub relay: bool,
    /// Native detached remote coordinator.
    #[arg(skip)]
    pub detach: bool,
    /// How a native remote coordinator authenticates to the peer.
    #[arg(skip)]
    pub peer_auth: PeerAuth,

    /// Print help
    #[arg(long, action = clap::ArgAction::Help)]
    pub help: Option<bool>,

    /// Install the newest signed release (standalone installer builds only)
    #[arg(long, hide = true, exclusive = true)]
    pub self_update: bool,
    /// Record an installation made by the official standalone installer
    #[arg(long, hide = true, exclusive = true)]
    pub register_standalone_install: bool,

    /// Archive mode; same as -rlptgoD
    #[arg(short = 'a', long)]
    pub archive: bool,
    /// Recurse into directories
    #[arg(short = 'r', long)]
    pub recursive: bool,
    /// Copy symlinks as symlinks
    #[arg(short = 'l', long)]
    pub links: bool,
    /// Follow symlinks in the local paths you give, whoever owns them (as in rsync)
    #[arg(long)]
    pub insecure_links: bool,
    /// Preserve hard links between selected regular files
    #[arg(short = 'H', long = "hard-links")]
    pub hardlinks: bool,
    #[arg(skip)]
    pub(crate) snapshots: crate::fsops::snapshots::Options,
    /// Preserve native Linux or macOS ACLs; implies permissions
    #[arg(short = 'A', long)]
    pub acls: bool,
    /// Preserve extended attributes
    #[arg(short = 'X', long)]
    pub xattrs: bool,
    /// Preserve permissions
    #[arg(short = 'p', long)]
    pub perms: bool,
    /// Preserve modification times
    #[arg(short = 't', long)]
    pub times: bool,
    /// Preserve access times; give it twice to also apply --open-noatime
    #[arg(short = 'U', long, action = clap::ArgAction::Count)]
    pub atimes: u8,
    /// Preserve birth (creation) times; requires a macOS destination
    #[arg(short = 'N', long)]
    pub crtimes: bool,
    /// Request reads without access-time updates; warn and continue if unavailable
    #[arg(long)]
    pub open_noatime: bool,
    /// Turn written zero ranges into sparse holes
    #[arg(short = 'S', long)]
    pub sparse: bool,
    /// Preserve group
    #[arg(short = 'g', long)]
    pub group: bool,
    /// Preserve owner (root only)
    #[arg(short = 'o', long)]
    pub owner: bool,
    /// Preserve device and special files
    #[arg(short = 'D')]
    pub devices: bool,

    /// Increase verbosity (-v lists files; -vv also shows connection details)
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// Suppress non-error messages
    #[arg(short = 'q', long)]
    pub quiet: bool,
    /// Compress remote data in transit automatically (default)
    #[arg(
        short = 'z',
        long,
        default_value_t = true,
        overrides_with = "no_compress"
    )]
    pub compress: bool,
    /// Disable transport compression
    #[arg(long, overrides_with = "compress")]
    pub no_compress: bool,
    /// Show what would be transferred, skipped, and deleted without changing source or
    /// destination files (remote setup may still install syq)
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// No-op accepted for rsync compatibility (sizes are always human-readable)
    #[arg(short = 'h', long)]
    pub human_readable: bool,
    /// No-op accepted for rsync compatibility (syq always uses numeric uid/gid)
    #[arg(long)]
    pub numeric_ids: bool,

    /// Normalized fixed parallelism override; omitted means automatic tuning.
    #[arg(skip)]
    pub connections_opt: Option<usize>,
    #[arg(skip)]
    pub connections: usize,
    #[arg(skip)]
    pub connections_default: bool,
    /// Block size for comparing files and reusing matching blocks (64K through 64M)
    #[arg(short = 'B', long, default_value = "4M", value_name = "SIZE", value_parser = parse_rsync_block_size)]
    pub block_size: u64,
    #[arg(skip)]
    pub block_size_explicit: bool,
    /// Normalized strategy, shared with native copies.
    #[arg(skip)]
    pub transfer_strategy: Option<TransferStrategy>,
    /// Copy selected files whole; the default for local copies
    #[arg(short = 'W', long, overrides_with_all = ["whole_file", "no_whole_file"])]
    pub whole_file: bool,
    /// Reuse matching blocks at the same offsets in the destination file; the default for remote copies
    #[arg(long, visible_alias = "no-W", overrides_with_all = ["whole_file", "no_whole_file"])]
    pub no_whole_file: bool,
    /// Override transfer internals for performance troubleshooting (normally automatic)
    #[arg(long = "performance-tuning", value_name = "KEY=VALUE,...", long_help = crate::transfer_tuning::help(true), help_heading = "Advanced controls")]
    pub performance_tuning: Vec<String>,
    #[arg(skip)]
    pub tuning_options: Option<crate::transfer_tuning::TransferTuning>,
    /// Limit bandwidth and automatically chosen copy concurrency
    #[arg(
        long = "resource-limits",
        long_help = crate::advanced::RSYNC_RESOURCE_HELP,
        value_name = "KEY=VALUE,...",
        help_heading = "Advanced controls"
    )]
    pub resource_limits_arg: Vec<String>,
    #[arg(skip)]
    pub resource_limits: Option<crate::advanced::ResourceLimits>,
    /// Extra payload checks: transfer=off|blake3|sha256|md5|xxh3-128
    #[arg(
        long = "integrity-checking",
        long_help = crate::advanced::INTEGRITY_HELP,
        value_name = "KEY=VALUE,...",
        help_heading = "Advanced controls"
    )]
    pub integrity_checking_arg: Vec<String>,
    #[arg(skip)]
    pub integrity_checking: Option<crate::advanced::IntegrityChecking>,
    /// Limit the total transfer rate, the same limit as the bandwidth resource limit; SSH and TCP copies count compressed bytes (default unit: KiB/s; 0 disables)
    #[arg(long, value_name = "RATE")]
    pub bwlimit: Option<String>,
    #[arg(skip)]
    pub bwlimit_bytes: u64,

    /// Show progress (default when stderr is a terminal)
    #[arg(long, overrides_with = "no_progress")]
    pub progress: bool,
    /// Never show progress
    #[arg(long)]
    pub no_progress: bool,
    /// Same as --progress --partial
    #[arg(short = 'P')]
    pub p_flag: bool,
    /// No-op accepted for rsync compatibility (syq keeps partial files a later copy can resume from)
    #[arg(long)]
    pub partial: bool,
    /// Print transfer statistics at the end
    #[arg(long)]
    pub stats: bool,

    /// Skip quick check; compare file contents block by block and repair differences
    #[arg(short = 'c', long)]
    pub checksum: bool,
    /// Don't skip files whose size and modification time match: compare them where blocks are reused (by default, between different machines) and copy the rest whole
    #[arg(short = 'I', long = "ignore-times")]
    pub hash_or_copy: bool,
    /// Algorithm for file content comparisons and optional transfer checks
    #[arg(skip)]
    pub hash_algorithm: crate::hashing::HashAlgorithm,
    /// Add payload checksums independently of transport encryption
    #[arg(skip)]
    pub transfer_integrity: bool,
    #[arg(skip)]
    pub transfer_hash_type: Option<crate::hashing::HashAlgorithm>,
    /// Update existing files in place, writing only what changed, as syq cp --in-place=update
    /// does. Cannot be combined with -u or --ignore-existing, which would skip a file that an
    /// interrupted update left incomplete
    #[arg(long, conflicts_with_all = ["update", "ignore_existing"])]
    pub inplace: bool,
    /// Existing files are updated in place too (`--in-place=update`, and
    /// `syq rsync --inplace`), where the receiver can vouch for them.
    #[arg(skip)]
    pub in_place_update: bool,
    /// Remote shell command (default: ssh); when set, it controls SSH options and agent forwarding
    #[arg(short = 'e', long = "rsh", value_name = "COMMAND")]
    pub rsh: Option<String>,
    /// Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST). When omitted, use SYQ_AUTH_FROM, then the saved choice, then auto
    #[arg(long = "syq-auth-from", value_name = "auto|ssh|@NAME|HOST", value_parser = parse_auth_from, default_value = "auto", hide_default_value = true)]
    pub(crate) auth_from: AuthFrom,
    /// Run the remote syq at PATH instead of syq's automatically installed copy
    #[arg(long = "rsync-path", value_name = "PATH")]
    pub syq_path: Option<String>,
    /// Syq extension: run the syq found in the remote $PATH instead of syq's automatically installed copy
    #[arg(long = "syq-no-bootstrap")]
    pub no_bootstrap: bool,
    /// Syq extension: send TCP data without encryption or authentication; use only on trusted networks
    #[arg(long = "syq-no-tcp-encryption")]
    pub no_tcp_encryption: bool,
    /// Syq extension: send all data over ssh instead of separate TCP data connections
    #[arg(long = "syq-no-tcp")]
    pub no_tcp: bool,
    /// Syq extension: port range the remote listens on for TCP data connections
    #[arg(
        long = "syq-tcp-ports",
        default_value = "47600-47699",
        value_name = "LO-HI"
    )]
    pub tcp_ports: String,
    /// Syq extension: use this congestion-control algorithm for TCP data sockets (Linux only)
    #[arg(
        long = "syq-tcp-congestion",
        value_name = "ALGO",
        value_parser = parse_tcp_congestion,
        conflicts_with = "no_tcp"
    )]
    pub tcp_congestion: Option<String>,
    /// Syq extension: use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings; requires the default ssh or an -e ssh command
    #[arg(long = "syq-pscope", value_name = "PATH")]
    pub pscope: Option<PathBuf>,
    /// Whether --syq-pscope was supplied rather than selected by the user-level policy
    #[arg(skip)]
    pub pscope_explicit: bool,
    /// An enrolled receiver's signed directive (base64url), or the marker
    /// of a route through a receiving machine
    #[arg(skip)]
    pub restricted_grant: Option<String>,
    /// Laptop-trusted destination keys for the restricted coordinator's SSH connections
    #[arg(skip)]
    pub(crate) receiver_known_hosts: Option<String>,
    /// A native remote coordinator's standard input starts with this many
    /// bytes of the enrollment's entry key, for its SSH connections to the
    /// restricted receiver.
    #[arg(skip)]
    pub(crate) entry_key_stdin: Option<usize>,
    /// The signed directive's length, which follows the entry key on the
    /// coordinator's input.
    #[arg(skip)]
    pub(crate) directive_stdin: Option<usize>,
    /// Terminal width for a native remote coordinator's progress display
    #[arg(skip)]
    pub width: Option<usize>,
    /// Original source endpoint for a native remote coordinator's dry-run summary
    #[arg(skip)]
    pub plan_source_host: Option<String>,
    /// A native remote coordinator's standard input comes from the attached
    /// syq that started it: this many mapping manifest bytes, then a marker,
    /// then end of input when that syq ends.
    #[arg(skip)]
    pub(crate) requester_stdin: Option<u64>,
    /// On a server: the machine that started this copy signs its storage
    /// requests, and runs the build with this identity.
    #[arg(skip)]
    pub(crate) storage_signing: Option<String>,
    /// Syq extension: skip paths matching a gitignore-style PATTERN (repeatable). Skipping a
    /// directory skips its whole subtree, so to copy only *.jpg use: --syq-ignore '*'
    /// --syq-ignore '!*/' --syq-ignore '!*.jpg'
    #[arg(
        long = "syq-ignore",
        value_name = "PATTERN",
        allow_hyphen_values = true
    )]
    pub ignore: Vec<String>,
    /// Syq extension: read gitignore-style patterns from FILE (repeatable)
    #[arg(long = "syq-ignore-from", value_name = "FILE")]
    pub ignore_from: Vec<OsString>,
    /// Skip paths matching PATTERN, an rsync filter rule; the first matching rule decides
    /// (repeatable)
    #[arg(
        long,
        value_name = "PATTERN",
        allow_hyphen_values = true,
        conflicts_with_all = RSYNC_FILTER_CONFLICTS
    )]
    pub exclude: Vec<String>,
    /// Copy paths matching PATTERN even if a later rule excludes them (repeatable)
    #[arg(
        long,
        value_name = "PATTERN",
        allow_hyphen_values = true,
        conflicts_with_all = RSYNC_FILTER_CONFLICTS
    )]
    pub include: Vec<String>,
    /// Read exclude patterns from FILE, one per line; `-` reads stdin (repeatable)
    #[arg(long, value_name = "FILE", conflicts_with_all = RSYNC_FILTER_CONFLICTS)]
    pub exclude_from: Vec<OsString>,
    /// Read include patterns from FILE, one per line; `-` reads stdin (repeatable)
    #[arg(long, value_name = "FILE", conflicts_with_all = RSYNC_FILTER_CONFLICTS)]
    pub include_from: Vec<OsString>,
    /// Add an rsync filter rule: `- PATTERN`, `+ PATTERN`, `merge FILE`, or `!` to clear
    /// earlier rules (repeatable)
    #[arg(
        short = 'f',
        long = "filter",
        value_name = "RULE",
        allow_hyphen_values = true,
        conflicts_with_all = RSYNC_FILTER_CONFLICTS
    )]
    pub filter: Vec<String>,
    /// Rsync filter options in command-line order, read with the other copy
    /// inputs.
    #[arg(skip)]
    pending_filter_inputs: Vec<crate::rsync_filter::Input>,
    /// The parsed rsync filter rules, which decide whether a source given
    /// without a trailing slash is itself excluded. `ignore_lines` holds
    /// their translation for everything below it.
    #[arg(skip)]
    pub(crate) rsync_filter: Option<std::sync::Arc<crate::rsync_filter::Rules>>,
    /// Keep each source's path below the current directory (or below `/./` in it) at the
    /// destination, creating the directories it names
    #[arg(short = 'R', long)]
    pub relative: bool,
    /// The `-R` paths given with a trailing slash, which must be
    /// directories.
    #[arg(skip)]
    pub(crate) relative_directories: Vec<Vec<u8>>,
    /// After each regular file is copied or found already up to date, remove it from the
    /// source (local sources only)
    #[arg(long)]
    pub remove_source_files: bool,
    /// List each change as an rsync-style itemized line (YXcstpoguax PATH)
    #[arg(short = 'i', long = "itemize-changes", action = clap::ArgAction::Count)]
    pub itemize_changes: u8,
    /// Syq extension: which directories you own may briefly get the owner permission the copy needs; each is restored afterwards
    #[arg(
        long = "syq-widen-dirs",
        value_enum,
        value_name = "MODE",
        default_value_t = WidenDirs::Rsync
    )]
    pub widen_dirs: WidenDirs,
    /// All ignore patterns, loaded before authorization or opening results.
    #[arg(skip)]
    pub ignore_lines: Vec<String>,
    #[arg(skip)]
    pub where_expression: Option<String>,
    #[arg(skip)]
    pub copy_if: Option<String>,
    #[arg(skip)]
    pub expressions: crate::expression::Policy,
    /// Copy inputs are read only after selecting the executing build.
    #[arg(skip)]
    pending_ignore_inputs: Vec<IgnoreInput>,
    #[arg(skip)]
    pending_files_from: bool,

    /// After copying, delete destination files the source does not have; skipped if scanning
    /// reported errors, and ignored paths are kept. Also accepted as --delete-after or
    /// --delete-delay. Cannot be combined with --files-from
    #[arg(
        long,
        aliases = ["delete-after", "delete-delay"],
        conflicts_with = "files_from"
    )]
    pub delete: bool,
    #[arg(skip)]
    pub prune_before: bool,
    /// With --delete, also remove destination paths that the filter rules or --syq-ignore
    /// patterns exclude
    #[arg(long, requires = "delete")]
    pub delete_excluded: bool,
    /// With --delete, refuse all deletions if more than N are planned (exit 25).
    /// Unlike positive rsync limits, this is atomic; 0 and -1 both prohibit deletion
    #[arg(
        long,
        value_name = "N",
        value_parser = parse_max_delete,
        allow_hyphen_values = true
    )]
    pub max_delete: Option<u64>,
    /// The approving machine's own --max-delete set `max_delete`, lower
    /// than any the command gave.
    #[arg(skip)]
    pub max_delete_from_approver: bool,
    /// Native-only command-restricted receiver ceilings, signed into the grant.
    #[arg(skip)]
    pub receiver_max_entries: Option<u64>,
    #[arg(skip)]
    pub receiver_max_bytes: Option<u64>,
    /// Skip regular files that are newer on the destination (directories,
    /// symlinks and specials are unaffected)
    #[arg(short = 'u', long)]
    pub update: bool,
    /// Skip updating files that already exist on the destination
    #[arg(long)]
    pub ignore_existing: bool,
    /// Never create anything that doesn't exist yet on the destination — files, symlinks,
    /// specials, directories, or the destination root itself; existing files are still updated
    #[arg(long)]
    pub existing: bool,
    /// Don't transfer regular files larger than SIZE (e.g. 100M). With --delete the
    /// destination copy of such a file is left alone
    #[arg(long, value_name = "SIZE")]
    pub max_size: Option<String>,
    /// Don't transfer regular files smaller than SIZE
    #[arg(long, value_name = "SIZE")]
    pub min_size: Option<String>,
    /// Copy only the paths listed in FILE, one per line, relative to the single source
    /// directory (`-` reads stdin). Listed directories are copied without their contents
    /// unless -r is given explicitly
    #[arg(long, value_name = "FILE", conflicts_with_all = ["ignore", "ignore_from"])]
    pub files_from: Option<OsString>,
    /// --files-from entries are NUL-separated instead of one per line
    #[arg(long, requires = "files_from")]
    pub from0: bool,
    /// Paths read from --files-from (filled by parse_args)
    #[arg(skip)]
    pub files_from_lines: Vec<Vec<u8>>,
    /// -r given on the command line itself (not via -a); decides whether --files-from
    /// directories are copied with their contents
    #[arg(skip)]
    pub recursive_explicit: bool,

    /// Native `syq rm` dispatch marker
    #[arg(skip)]
    pub rm: bool,

    /// Source(s) and destination
    #[arg(
        required_unless_present_any = ["self_update", "register_standalone_install"],
        num_args = 1..,
        value_name = "PATH"
    )]
    pub paths: Vec<String>,
}

/// Options an rsync filter option can't be combined with: syq's own
/// gitignore patterns, whose order relative to rsync's first-match rules would
/// be ambiguous, and the explicit path lists of `--files-from` and `-R`.
const RSYNC_FILTER_CONFLICTS: [&str; 4] = ["ignore", "ignore_from", "files_from", "relative"];

/// Extra command-line arguments taken from the environment, for adjusting a
/// `syq cp`, `syq rsync`, or `syq rm` invocation inside a script
/// or program that does not expose its own settings. Each variable holds one shell-style
/// word list that is inserted right after the command name, so the caller's
/// own arguments come later.
pub struct EnvironmentOptions(Vec<(&'static str, OsString)>);

impl EnvironmentOptions {
    pub const VARIABLES: [(&'static str, &'static str); 3] = [
        ("cp", "SYQ_CP_OPTIONS"),
        ("rsync", "SYQ_RSYNC_OPTIONS"),
        ("rm", "SYQ_RM_OPTIONS"),
    ];

    /// Read the variables and remove them from the process environment. The
    /// removal keeps them from every child, including ssh, custom `--rsh`
    /// commands, and syq's own local helper processes, which would otherwise
    /// apply them a second time or forward them to another machine. Call
    /// this before any thread starts.
    pub fn take_from_environment() -> Self {
        Self(
            Self::VARIABLES
                .iter()
                .filter_map(|(command, name)| {
                    let value = std::env::var_os(name)?;
                    std::env::remove_var(name);
                    Some((*command, value))
                })
                .collect(),
        )
    }

    /// Insert the arguments for `argv[1]`'s command, if any were set.
    pub fn insert(&self, argv: &mut Vec<OsString>) -> Result<()> {
        let Some(command) = argv.get(1).and_then(|arg| arg.to_str()) else {
            return Ok(());
        };
        let Some((_, value)) = self.0.iter().find(|(name, _)| *name == command) else {
            return Ok(());
        };
        let variable = Self::VARIABLES
            .iter()
            .find(|(name, _)| *name == command)
            .map(|(_, variable)| *variable)
            .expect("every captured command has a variable");
        let text = value
            .to_str()
            .with_context(|| format!("{variable} is not valid UTF-8"))?;
        let words = shell_words::split(text).map_err(|error| {
            anyhow::anyhow!("{variable} is not a valid shell word list: {error}")
        })?;
        argv.splice(2..2, words.into_iter().map(OsString::from));
        Ok(())
    }
}

impl Args {
    pub(crate) fn only_new_native_entries(&self) -> bool {
        self.interface == Interface::NativeCp && self.ignore_existing
    }

    pub(crate) fn follows_native_source_paths(&self) -> bool {
        self.native_follow || self.native_follow_src
    }

    pub(crate) fn follows_native_destination_paths(&self) -> bool {
        self.native_follow || self.native_follow_dst
    }

    /// Parse another machine's `cp` or `rm` command without inspecting this
    /// machine's filesystem. Whether a pathname source is a pipe depends on the
    /// requesting machine, so `sources` states the assumption.
    pub(crate) fn parse_requesting_command(
        argv: &[OsString],
        sources: SourceProbe,
    ) -> Result<Args> {
        match argv.first().and_then(|arg| arg.to_str()) {
            Some("cp") => {
                reject_detached_dash_native_values(&argv[1..])?;
                parse_native_copy_with(&argv[1..], sources)
            }
            Some("rm") => parse_native(&argv[1..], Interface::NativeRm),
            _ => bail!("requests must come from syq cp or syq rm"),
        }
    }

    /// Parse the command line. Native copy defers reading ignore sources until
    /// after return handoff, retaining their order among inline patterns.
    pub fn parse_args(argv: &[OsString]) -> Result<Args> {
        let Some(command) = argv.first().and_then(|arg| arg.to_str()) else {
            if argv.is_empty() {
                print_root_help(false);
                crate::output::exit(0);
            }
            bail!("command name is not valid UTF-8");
        };
        let args = match command {
            "rsync" => Self::parse_rsync(&argv[1..]),
            "cp" => parse_native(&argv[1..], Interface::NativeCp),
            "rm" => parse_native(&argv[1..], Interface::NativeRm),
            "clean-partials" => parse_clean_partials(&argv[1..]),
            "map" => parse_native(&argv[1..], Interface::NativeMap),
            "find" => parse_native_find(&argv[1..], false),
            "ls" => parse_native_find(&argv[1..], true),
            "--help" | "-h" | "--help-all" => {
                print_root_help(command == "--help-all");
                crate::output::exit(0);
            }
            "--version" | "-V" => {
                crate::output::command_println!("syq {}", crate::identity::version());
                crate::output::exit(0);
            }
            // Installation lifecycle switches remain top-level. Internal
            // helper switches are handled in main.
            "--self-update" | "--register-standalone-install" => {
                let matches = crate::help::lifecycle().try_get_matches_from(
                    std::iter::once(OsString::from("syq")).chain(argv.iter().cloned())
                ).unwrap_or_else(|error| crate::output::exit_with(error));
                let mut args = native_engine_defaults();
                args.self_update = matches.get_flag("self_update");
                args.register_standalone_install = matches.get_flag("register_standalone_install");
                Ok(args)
            },
            _ => bail!(
                "unrecognized command or option {command:?}; run `syq --help` for commands and standalone options such as `--self-update`"
            ),
        }?;
        reject_receiving_names(command, &args)?;
        Ok(args)
    }

    fn parse_rsync(argv: &[OsString]) -> Result<Args> {
        if argv
            .iter()
            .filter_map(|argument| argument.to_str())
            .any(|argument| matches!(argument, "--self-update" | "--register-standalone-install"))
        {
            bail!("installation lifecycle options are top-level syq options, not rsync options");
        }
        reject_unsupported_rsync_flags(argv)?;
        let mut full_argv = vec![OsString::from("syq rsync")];
        full_argv.extend(argv.iter().cloned());
        let matches = crate::help::filesystem(Args::command())
            .try_get_matches_from(full_argv)
            .unwrap_or_else(|error| crate::output::exit_with(error));
        let mut args = Args::from_arg_matches(&matches)?;
        // rsync updates existing files in place.
        args.in_place_update = args.inplace;
        reject_rsync_receiving_names(&args.paths)?;
        reject_remote_to_remote(&args)?;
        let mut args = finish_parse(args, &matches)?;
        args.pending_filter_inputs = ordered_filter_inputs(&args, &matches);
        finish_rsync_options(&mut args)?;
        Ok(args)
    }

    pub(crate) fn has_pending_ignore_inputs(&self) -> bool {
        !self.pending_ignore_inputs.is_empty() || !self.pending_filter_inputs.is_empty()
    }

    pub(crate) fn read_copy_inputs(&mut self) -> Result<()> {
        let (policy, option) = if self.interface == Interface::Rsync {
            (
                rsync_operator_symlink_policy(self.insecure_links),
                "--syq-ignore-from",
            )
        } else {
            (
                if self.native_follow {
                    OperatorSymlinkPolicy::FollowAll
                } else {
                    OperatorSymlinkPolicy::Refuse
                },
                "--ignore-from",
            )
        };
        if !self.pending_ignore_inputs.is_empty() {
            self.ignore_lines = read_ignore_inputs(
                std::mem::take(&mut self.pending_ignore_inputs),
                policy,
                option,
            )?;
        }
        if !self.pending_filter_inputs.is_empty() {
            let inputs = std::mem::take(&mut self.pending_filter_inputs);
            let rules = crate::rsync_filter::Rules::parse(
                &inputs,
                &mut crate::rsync_filter::Reader::new(policy),
            )?;
            self.ignore_lines = rsync_filter_lines(&rules, &self.paths)?;
            self.rsync_filter = Some(std::sync::Arc::new(rules));
        }
        if self.pending_files_from {
            self.files_from_lines =
                read_files_from(self.files_from.as_ref().unwrap(), self.from0, policy)?;
            self.pending_files_from = false;
        }
        Ok(())
    }

    pub fn normalize(&mut self) {
        if self.no_compress {
            self.compress = false;
        }
        if self.acls {
            self.perms = true;
        }
        self.recursive_explicit = self.recursive;
        if self.archive {
            self.recursive = true;
            self.links = true;
            self.perms = true;
            self.times = true;
            self.group = true;
            self.owner = true;
            self.devices = true;
        }
        if self.p_flag {
            self.progress = true;
            self.partial = true;
        }
        self.connections_default = self.connections_opt.is_none();
        self.connections = self.connections_opt.unwrap_or(8);
    }

    fn apply_advanced(&mut self) -> Result<()> {
        if self.whole_file {
            self.transfer_strategy = Some(TransferStrategy::WholeFile);
        } else if self.no_whole_file {
            self.transfer_strategy = Some(TransferStrategy::AlignedBlock);
        }
        if !self.performance_tuning.is_empty() {
            self.tuning_options = Some(
                self.performance_tuning
                    .join(",")
                    .parse()
                    .context("invalid --performance-tuning")?,
            );
        }
        if !self.resource_limits_arg.is_empty() {
            self.resource_limits = Some(
                self.resource_limits_arg
                    .join(",")
                    .parse()
                    .context("invalid --resource-limits")?,
            );
        }
        if !self.integrity_checking_arg.is_empty() {
            self.integrity_checking = Some(
                self.integrity_checking_arg
                    .join(",")
                    .parse()
                    .context("invalid --integrity-checking")?,
            );
        }

        if self.transfer_strategy.is_some() {
            anyhow::ensure!(
                !self.rm && self.s3.is_none() && self.descriptor_copy.is_none(),
                "--transfer-strategy requires a filesystem copy"
            );
        }

        if let Some(tuning) = self.tuning_options {
            // Streams narrow the filesystem keys further once the copy
            // knows it copies streams (`descriptor_copy::validate_controls`).
            use crate::transfer_tuning::TuningRoute;
            tuning.check_route(match (self.rm, self.s3.is_some()) {
                (false, false) => TuningRoute::Copy,
                (false, true) => TuningRoute::S3Copy,
                (true, false) => TuningRoute::Removal,
                (true, true) => TuningRoute::S3Removal,
            })?;
            if let Some(block) = tuning.comparison_block_size {
                self.block_size = block;
            }
            self.connections_opt = tuning.workers;
        }
        if let Some(limits) = &self.resource_limits {
            limits.validate(
                self.tuning_options.unwrap_or_default(),
                self.s3.is_some(),
                self.rm,
            )?;
            if limits.bandwidth.is_some() && self.bwlimit.is_some() {
                bail!("--bwlimit conflicts with --resource-limits bandwidth");
            }
            self.bwlimit = limits.bandwidth.clone().or(self.bwlimit.clone());
            self.bwlimit_bytes = self
                .bwlimit
                .as_deref()
                .map(crate::bwlimit::parse_rate)
                .transpose()?
                .unwrap_or(0);
        }
        if let Some(checks) = self.integrity_checking {
            if let Some(compare) = checks.compare {
                if self.checksum && compare != Some(crate::hashing::HashAlgorithm::Blake3) {
                    bail!("--hash/--checksum conflicts with integrity-checking compare");
                }
                self.checksum = compare.is_some();
                self.hash_algorithm = compare.unwrap_or_default();
            }
            if let Some(transfer) = checks.transfer {
                self.transfer_integrity = transfer.is_some();
                self.transfer_hash_type = transfer;
            }
        }
        self.check_unencrypted_tcp();
        self.connections_default = self.connections_opt.is_none();
        self.connections = self.connections_opt.unwrap_or(8);
        Ok(())
    }

    /// Without encryption, TCP data has only TCP's 16-bit checksum. A fast
    /// payload check catches corruption unless `transfer` was chosen, including
    /// `transfer=off`; it cannot stop tampering on an untrusted network.
    fn check_unencrypted_tcp(&mut self) {
        if self.no_tcp_encryption
            && self
                .integrity_checking
                .is_none_or(|checks| checks.transfer.is_none())
        {
            self.transfer_integrity = true;
            self.transfer_hash_type = Some(crate::hashing::HashAlgorithm::Xxh3);
        }
    }

    pub(crate) fn warn_unsupported_options(&self) {
        let mut options = Vec::new();
        if self.interface == Interface::NativeCp && self.existing {
            options.push("--only-existing");
        }
        if self
            .integrity_checking
            .is_some_and(|checks| checks.compare.is_some())
        {
            options.push("--integrity-checking compare");
        }
        if !options.is_empty() {
            crate::output::diagnostic!(
                "syq: warning: {}: unsupported and may be removed without notice",
                options.join(", ")
            );
        }
    }

    pub fn automatic_worker_limit(&self) -> usize {
        let requested = self
            .resource_limits
            .as_ref()
            .and_then(|limits| limits.workers)
            .unwrap_or(usize::MAX);
        // Removing the tuner's default ceiling does not expand signed
        // receiver or approved source authority. Each endpoint still enforces
        // its particular grant; cached full-account SSH has no such ceiling.
        if self.signs_connection_limits() {
            requested.min(usize::from(crate::delegation::MAX_CONNECTIONS))
        } else {
            requested
        }
    }

    /// Whether an endpoint of this copy enforces a signed grant, which
    /// counts each worker connection against the copy's worker allowance.
    pub fn signs_connection_limits(&self) -> bool {
        self.restricted_grant.is_some()
            || self.source_directive.is_some()
            || self.named_source.is_some()
    }

    pub(crate) fn protects_existing_contents(&self) -> bool {
        matches!(
            self.if_exists,
            Some(IfExists::ErrorIfDifferent | IfExists::Error)
        )
    }

    /// Whether an ordinary receiver may rename the files this copy keeps
    /// existing files around (`--if-exists=keep`) into place unchecked,
    /// where no-replace takes more than a rename
    /// (`Request::ConfigurePreservation::unchecked_keep`). Not for a copy
    /// with `--as-new` or `--into-new`, nor on a restricted receiver.
    pub(crate) fn keeps_unchecked(&self) -> bool {
        self.restricted_grant.is_none()
            && self.ignore_existing
            && !self.protects_existing_contents()
            && self.target_existence != Existence::New
    }

    pub(crate) fn matching_meta_flags(&self) -> u8 {
        let flags = self.meta_flags();
        if self.interface == Interface::NativeCp && !self.copy_mtime_metadata {
            flags & !crate::proto::flags::TIMES
        } else {
            flags
        }
    }

    pub fn meta_flags(&self) -> u8 {
        use crate::proto::flags::*;
        let mut f = 0;
        if self.perms {
            f |= MODE;
        }
        if self.owner {
            f |= OWNER;
        }
        if self.group {
            f |= GROUP;
        }
        if self.times {
            f |= TIMES;
        }
        f
    }
}

fn finish_parse(mut args: Args, matches: &clap::ArgMatches) -> Result<Args> {
    args.auth_from_explicit =
        matches.value_source("auth_from") == Some(clap::parser::ValueSource::CommandLine);
    args.apply_advanced()?;
    args.block_size_explicit =
        matches.value_source("block_size") == Some(clap::parser::ValueSource::CommandLine);
    if matches.value_source("block_size") == Some(clap::parser::ValueSource::CommandLine)
        && args
            .tuning_options
            .is_some_and(|t| t.comparison_block_size.is_some())
    {
        bail!("--block-size/-B conflicts with performance-tuning comparison-block-size");
    }
    args.bwlimit_bytes = args
        .bwlimit
        .as_deref()
        .map(crate::bwlimit::parse_rate)
        .transpose()?
        .unwrap_or(0);
    args.pending_ignore_inputs = ordered_ignore_inputs(&args.ignore, &args.ignore_from, matches);
    args.pending_files_from = args.files_from.is_some();
    Ok(args)
}

pub(crate) fn rsync_operator_symlink_policy(insecure_links: bool) -> OperatorSymlinkPolicy {
    if insecure_links {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::TrustedOwner
    }
}

/// A leading `@NAME` is a receiving name, never an SSH login with an empty
/// user name. Only a native copy can use one, as its destination or as the
/// machine its sources are on; refuse every other use here, before anything
/// can hand it to ssh.
fn reject_receiving_names(command: &str, args: &Args) -> Result<()> {
    use crate::destination::notices;
    for location in &args.locations {
        let Some(name) = location.host.as_deref().and_then(|h| h.strip_prefix('@')) else {
            continue;
        };
        if args.interface != Interface::NativeCp {
            bail!(notices::unsupported(&format!("syq {command}"), name));
        }
    }
    if crate::route::classify(args) == crate::route::Route::FromNamed {
        crate::destination::send::check_endpoints(args)?;
    }
    Ok(())
}

/// `syq rsync` never uses receiving machines. Explain an `@NAME:PATH`
/// operand instead of reading it as an SSH login with an empty user name.
fn reject_rsync_receiving_names(paths: &[String]) -> Result<()> {
    for (index, path) in paths.iter().enumerate() {
        let Some(name) = path
            .strip_prefix('@')
            .and_then(|operand| operand.split_once(':'))
            .map(|(name, _)| name)
            .filter(|name| crate::destination::validate_name(name).is_ok())
        else {
            continue;
        };
        if index > 0 && index == paths.len() - 1 {
            bail!("receiving machine @{name} cannot be used with syq rsync; to copy to it, use `syq cp SOURCE --to @{name}`, adding --into DIR or --as PATH to choose where");
        }
        bail!("receiving machine @{name} cannot be used with syq rsync; to copy from it, use `syq cp --from @{name} PATH`, adding --into DIR or --as PATH to choose where");
    }
    Ok(())
}

fn reject_remote_to_remote(args: &Args) -> Result<()> {
    let Some((destination, sources)) = args.paths.split_last() else {
        return Ok(());
    };
    if sources.is_empty() || !Location::parse(destination)?.is_remote() {
        return Ok(());
    }
    if sources
        .iter()
        .map(|source| Location::parse(source))
        .collect::<Result<Vec<_>>>()?
        .iter()
        .any(Location::is_remote)
    {
        bail!("The source and destination cannot both be remote.");
    }
    Ok(())
}

/// The rsync filter options in command-line order, which decides which rule
/// matches first.
fn ordered_filter_inputs(
    args: &Args,
    matches: &clap::ArgMatches,
) -> Vec<crate::rsync_filter::Input> {
    use crate::rsync_filter::Input;
    let mut items: Vec<(usize, Input)> = Vec::new();
    let mut add = |id: &str, values: Vec<Input>| {
        if let Some(indices) = matches.indices_of(id) {
            items.extend(indices.zip(values));
        }
    };
    add(
        "exclude",
        args.exclude.iter().cloned().map(Input::Exclude).collect(),
    );
    add(
        "include",
        args.include.iter().cloned().map(Input::Include).collect(),
    );
    add(
        "exclude_from",
        args.exclude_from
            .iter()
            .cloned()
            .map(Input::ExcludeFrom)
            .collect(),
    );
    add(
        "include_from",
        args.include_from
            .iter()
            .cloned()
            .map(Input::IncludeFrom)
            .collect(),
    );
    add(
        "filter",
        args.filter.iter().cloned().map(Input::Filter).collect(),
    );
    items.sort_by_key(|(index, _)| *index);
    items.into_iter().map(|(_, item)| item).collect()
}

/// Translate rsync filter rules into the gitignore lines every scanner and
/// the deletion pass apply below each selected source. A source given without
/// a trailing slash keeps its own name in rsync's paths, so rules can name it;
/// all sources must get the same lines, as syq applies one list to every
/// source.
fn rsync_filter_lines(rules: &crate::rsync_filter::Rules, paths: &[String]) -> Result<Vec<String>> {
    let sources = paths
        .split_last()
        .map(|(_, sources)| sources)
        .unwrap_or_default();
    let mut chosen: Option<(&str, Vec<String>)> = None;
    for source in sources {
        let location = Location::parse(source)?;
        let name = (!location.copies_contents()).then(|| location.basename());
        let lines = rules.gitignore_lines(name.as_deref());
        match &chosen {
            None => chosen = Some((source, lines)),
            Some((first, first_lines)) if *first_lines != lines => bail!(
                "the filter rules mean different things below {first} and {source}, because they name a source directory; give each source with a trailing slash and leave its name out of the patterns, or copy the sources separately"
            ),
            Some(_) => {}
        }
    }
    Ok(chosen.map(|(_, lines)| lines).unwrap_or_default())
}

/// Checks and rewrites for the rsync options whose meaning depends on the
/// sources: `-i`, `--remove-source-files`, and `-R`.
fn finish_rsync_options(args: &mut Args) -> Result<()> {
    if args.itemize_changes > 1 {
        bail!("-ii (also listing unchanged files) is not supported; use -i");
    }
    let sources: Vec<Location> = match args.paths.split_last() {
        Some((_, sources)) => sources
            .iter()
            .map(|source| Location::parse(source))
            .collect::<Result<_>>()?,
        None => Vec::new(),
    };
    if args.remove_source_files {
        if sources.iter().any(Location::is_remote) {
            bail!("--remove-source-files supports only local sources; syq does not remove files on a remote source");
        }
        if args.hardlinks {
            bail!("--remove-source-files cannot be combined with -H/--hard-links");
        }
    }
    if args.relative {
        if args.files_from.is_some() {
            bail!("-R/--relative cannot be combined with --files-from, which already keeps the listed paths");
        }
        if args.delete {
            bail!("-R/--relative cannot be combined with --delete");
        }
        // The kept paths are selected explicitly, so syq's own patterns
        // would not apply to them.
        if !args.ignore.is_empty() || !args.ignore_from.is_empty() {
            bail!("-R/--relative cannot be combined with --syq-ignore or --syq-ignore-from");
        }
        let (base, lines, directories) = relative_sources(&args.paths)?;
        let destination = args.paths.pop().expect("a destination operand");
        args.paths = vec![base, destination];
        // The kept paths are selected as a --files-from list relative to
        // their shared base directory, which recreates the directories
        // leading to each one with their source metadata.
        args.files_from = Some(OsString::from("-R"));
        args.files_from_lines = lines;
        args.relative_directories = directories;
        args.pending_files_from = false;
    }
    Ok(())
}

/// For `-R`: the base directory operand the sources share, the path each
/// keeps below it, and those given with a trailing slash. The kept part
/// starts after `/./` when a source has one, otherwise after the current
/// directory (or `/` for an absolute path).
type RelativeSources = (String, Vec<Vec<u8>>, Vec<Vec<u8>>);

fn relative_sources(paths: &[String]) -> Result<RelativeSources> {
    let Some((_, sources)) = paths.split_last() else {
        bail!("-R needs at least one source");
    };
    let mut shared: Option<(String, Vec<u8>, String)> = None;
    let mut lines = Vec::new();
    let mut directories = Vec::new();
    for source in sources {
        let location = Location::parse(source)?;
        let path = location.path.as_slice();
        let (base, kept): (&[u8], &[u8]) = match path.windows(3).position(|w| w == b"/./") {
            Some(0) => (b"/", &path[3..]),
            Some(index) => (&path[..index], &path[index + 3..]),
            None if path.starts_with(b"./") => (b".", &path[2..]),
            None if path.starts_with(b"/") => (b"/", path),
            None => (b".", path),
        };
        let mut normalized = Vec::new();
        for component in kept.split(|byte| *byte == b'/') {
            if component == b".." {
                bail!("-R: {source} keeps a `..` component at the destination; mark where the kept path starts with /./, as in DIR/./PATH");
            }
            if component.is_empty() || component == b"." {
                continue;
            }
            if !normalized.is_empty() {
                normalized.push(b'/');
            }
            normalized.extend_from_slice(component);
        }
        if normalized.is_empty() {
            bail!("-R: {source} keeps no path at the destination; to copy a directory's contents, leave out -R");
        }
        // `dir/` and `dir/.` name a directory, as they do for rsync.
        if kept.ends_with(b"/") || kept.ends_with(b"/.") {
            directories.push(normalized.clone());
        }
        lines.push(normalized);
        // The operand that names the base directory, on the same machine.
        let prefix = match &location.host {
            Some(_) => &source[..=source.find(':').expect("a remote operand has a colon")],
            None => "",
        };
        let base = String::from_utf8(base.to_vec()).expect("operands are UTF-8");
        let operand = if base.ends_with('/') {
            format!("{prefix}{base}")
        } else {
            format!("{prefix}{base}/")
        };
        let endpoint = format!("{:?}@{:?}", location.user, location.host);
        match &shared {
            None => shared = Some((operand, base.into_bytes(), endpoint)),
            Some((_, shared_base, shared_endpoint))
                if *shared_base != base.as_bytes() || *shared_endpoint != endpoint =>
            {
                bail!(
                    "-R: every source must keep its path below the same directory on the same machine; {source} uses {}",
                    if base == "." { "the current directory".to_string() } else { base.clone() }
                );
            }
            Some(_) => {}
        }
    }
    let (operand, ..) = shared.expect("at least one source");
    Ok((operand, lines, directories))
}

#[derive(Clone, Debug)]
enum IgnoreInput {
    Pattern(String),
    File(OsString),
}

fn ordered_ignore_inputs(
    ignore: &[String],
    ignore_from: &[OsString],
    matches: &clap::ArgMatches,
) -> Vec<IgnoreInput> {
    let mut items = Vec::new();
    if let Some(indices) = matches.indices_of("ignore") {
        items.extend(
            indices
                .zip(ignore)
                .map(|(index, value)| (index, IgnoreInput::Pattern(value.clone()))),
        );
    }
    if let Some(indices) = matches.indices_of("ignore_from") {
        items.extend(
            indices
                .zip(ignore_from)
                .map(|(index, value)| (index, IgnoreInput::File(value.clone()))),
        );
    }
    items.sort_by_key(|(index, _)| *index);
    items.into_iter().map(|(_, item)| item).collect()
}

fn read_ignore_inputs(
    items: Vec<IgnoreInput>,
    symlink_policy: OperatorSymlinkPolicy,
    ignore_from_name: &str,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for item in items {
        match item {
            IgnoreInput::Pattern(value) => lines.push(value),
            IgnoreInput::File(value) => {
                use std::io::Read;
                let shown = std::path::Path::new(&value).display();
                let mut file =
                    crate::fsops::open_operator_file_read(value.as_bytes(), symlink_policy)
                        .map_err(|error| anyhow::anyhow!("{ignore_from_name} {shown}: {error}"))?;
                let mut text = String::new();
                file.read_to_string(&mut text)
                    .map_err(|error| anyhow::anyhow!("{ignore_from_name} {shown}: {error}"))?;
                let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
                lines.extend(
                    text.lines()
                        .map(|line| line.trim_end_matches('\r').to_string()),
                );
            }
        }
    }
    Ok(lines)
}

fn print_root_help(full: bool) {
    let mut command = crate::help::root_for_help(full);
    let result = if full {
        command.print_long_help()
    } else {
        command.print_help()
    };
    // As other command output: quiet for a closed stdout, and otherwise
    // reported once, failing the command when it exits.
    if let Err(error) = result {
        crate::output::command_stdout_failed(&error);
    }
}

/// Clap metadata for the public filesystem command surfaces. The dynamic
/// completion engine uses the same declarations as the parser, keeping option
/// spelling and hidden flags in one place.
pub(crate) fn command_for_completion(name: &str) -> Option<clap::Command> {
    match name {
        "rsync" => Some(crate::help::filesystem(Args::command())),
        "cp" => Some(crate::help::filesystem(NativeCopyCommand::command())),
        "rm" => Some(crate::help::filesystem(NativeRmCommand::command())),
        "clean-partials" => Some(crate::help::filesystem(CleanPartialsCommand::command())),
        "map" => Some(crate::help::filesystem(NativeMapCommand::command())),
        "find" => Some(find_command(false)),
        "ls" => Some(find_command(true)),
        "mv" => Some(mv::command()),
        _ => None,
    }
}

/// Spell the options in `matches` that the command line gave, each as
/// `--LONG=VALUE` (or a bare `--LONG` for a switch), for another syq command
/// whose spelling of the option is LONG. Attached values keep a value that
/// begins with `-` from reading as an option.
pub(crate) fn forward_options(
    command: &clap::Command,
    matches: &clap::ArgMatches,
    ids: &[(&str, &str)],
) -> Vec<OsString> {
    let mut forwarded = Vec::new();
    for (id, long) in ids {
        if matches.value_source(id) != Some(clap::parser::ValueSource::CommandLine) {
            continue;
        }
        let Some(arg) = command.get_arguments().find(|arg| arg.get_id() == *id) else {
            continue;
        };
        match arg.get_action() {
            clap::ArgAction::SetTrue => {
                if matches.get_flag(id) {
                    forwarded.push(OsString::from(format!("--{long}")));
                }
            }
            clap::ArgAction::Count => {
                for _ in 0..matches.get_count(id) {
                    forwarded.push(OsString::from(format!("--{long}")));
                }
            }
            _ => {
                for value in matches.get_raw(id).into_iter().flatten() {
                    let mut argument = OsString::from(format!("--{long}="));
                    argument.push(value);
                    forwarded.push(argument);
                }
            }
        }
    }
    forwarded
}

/// A source selector of `cp`, `map`, and `rm`. The parser checks, shell
/// completion, and help read this table instead of listing the options.
/// A new selector also needs `NativeSourceArgs::selectors`, the
/// `--src-fd` conflict list, `rm`'s wording in `help::filesystem`, and, if
/// it names non-directories, the pipe and descriptor source lists in
/// `selected_stream_source` and `parse_descriptor_copy`;
/// `selector_and_placement_tables_match_the_parser` checks all but the last.
pub(crate) struct SourceSelector {
    /// The clap argument id.
    pub(crate) id: &'static str,
    /// The option spelling; `None` for the positional sources.
    pub(crate) option: Option<&'static str>,
    /// Whether one occurrence takes several values.
    pub(crate) variadic: bool,
    /// What the selector selects; `None` for a named object, whose meaning
    /// depends on the command (`NamedNoFollow` for copies, `File` for removal).
    selection: Option<SourceSelection>,
}

impl SourceSelector {
    /// Whether the value must name a directory.
    pub(crate) fn directories_only(&self) -> bool {
        matches!(
            self.selection,
            Some(SourceSelection::Contents | SourceSelection::Directory)
        )
    }

    /// Whether a byte stream can be read through this selector.
    fn names_non_directory(&self) -> bool {
        matches!(self.selection, None | Some(SourceSelection::File))
    }
}

/// In the order `NativeSourceArgs::selectors` returns their values; the
/// argument-order check reports the first listed selector that is misplaced.
pub(crate) const SOURCE_SELECTORS: [SourceSelector; 8] = {
    use SourceSelection::{Contents, Directory, File};
    const fn selector(
        id: &'static str,
        option: Option<&'static str>,
        variadic: bool,
        selection: Option<SourceSelection>,
    ) -> SourceSelector {
        SourceSelector {
            id,
            option,
            variadic,
            selection,
        }
    }
    [
        selector("src", Some("--src"), false, None),
        selector("srcs_in", Some("--srcs-in"), false, Some(Contents)),
        selector("src_non_dir", Some("--src-non-dir"), false, Some(File)),
        selector("src_dir", Some("--src-dir"), false, Some(Directory)),
        selector("src_non_dirs", Some("--src-non-dirs"), true, Some(File)),
        selector("src_dirs", Some("--src-dirs"), true, Some(Directory)),
        selector("srcs", Some("--srcs"), true, None),
        selector("sources", None, false, None),
    ]
};

pub(crate) fn source_selector(id: &str) -> Option<&'static SourceSelector> {
    SOURCE_SELECTORS.iter().find(|selector| selector.id == id)
}

/// Whether `option` spells a source selector option.
pub(crate) fn source_selector_option(option: &[u8]) -> bool {
    SOURCE_SELECTORS.iter().any(|selector| {
        selector
            .option
            .is_some_and(|name| name.as_bytes() == option)
    })
}

/// A copy placement option, in the order `NativeCopyFields::placements`
/// returns their values. A new one also needs the `placement` group and the
/// `--as-fd` conflict list.
pub(crate) struct PlacementOption {
    /// The clap argument id.
    pub(crate) id: &'static str,
    pub(crate) option: &'static str,
    placement: Placement,
    existence: Existence,
}

impl PlacementOption {
    /// Whether the value must name a directory.
    pub(crate) fn directories_only(&self) -> bool {
        self.placement == Placement::Into
    }
}

pub(crate) const PLACEMENT_OPTIONS: [PlacementOption; 6] = {
    use Existence::{Any, Existing, New};
    use Placement::{As, Into};
    const fn placement(
        id: &'static str,
        option: &'static str,
        placement: Placement,
        existence: Existence,
    ) -> PlacementOption {
        PlacementOption {
            id,
            option,
            placement,
            existence,
        }
    }
    [
        placement("into", "--into", Into, Any),
        placement("into_new", "--into-new", Into, New),
        placement("into_existing", "--into-existing", Into, Existing),
        placement("as", "--as", As, Any),
        placement("as_new", "--as-new", As, New),
        placement("as_existing", "--as-existing", As, Existing),
    ]
};

pub(crate) fn placement_option(id: &str) -> Option<&'static PlacementOption> {
    PLACEMENT_OPTIONS
        .iter()
        .find(|placement| placement.id == id)
}

/// Whether `option` spells a placement option.
pub(crate) fn placement_option_name(option: &[u8]) -> bool {
    PLACEMENT_OPTIONS
        .iter()
        .any(|placement| placement.option.as_bytes() == option)
}

/// Clap argument ids that start a copy destination.
pub(crate) fn destination_id(id: &str) -> bool {
    matches!(id, "as_fd" | "to") || placement_option(id).is_some()
}

#[derive(clap::Args, Debug)]
struct NativeSourceArgs {
    /// Resolve relative source paths from DIR
    #[arg(short = 'C', long, value_name = "DIR", conflicts_with = "root")]
    cwd: Option<OsString>,
    /// Resolve source paths inside DIR and refuse any that lead outside it
    #[arg(long, value_name = "DIR")]
    root: Option<OsString>,
    /// Follow symlinks in all the paths you give
    #[arg(long)]
    follow: bool,
    /// Follow symlinks in the source paths you give
    #[arg(long)]
    follow_src: bool,
    /// Select a named source object (repeatable)
    #[arg(long, value_name = "PATH")]
    src: Vec<OsString>,
    /// Select a directory's contents (repeatable)
    #[arg(long, value_name = "DIR")]
    srcs_in: Vec<OsString>,
    /// Select a named non-directory source object, such as a symlink itself (repeatable)
    #[arg(long, value_name = "PATH")]
    src_non_dir: Vec<OsString>,
    /// Select a named source directory (repeatable)
    #[arg(long, value_name = "DIR")]
    src_dir: Vec<OsString>,
    /// Select several named non-directory source objects
    #[arg(long, value_name = "PATH", num_args = 1..)]
    src_non_dirs: Vec<OsString>,
    /// Select several named source directories
    #[arg(long, value_name = "DIR", num_args = 1..)]
    src_dirs: Vec<OsString>,
    /// Select several named source objects
    #[arg(long, value_name = "PATH", num_args = 1..)]
    srcs: Vec<OsString>,
    /// Named source objects (shorthand for --src)
    #[arg(value_name = "PATH")]
    sources: Vec<OsString>,
}

impl NativeSourceArgs {
    /// The selector values, in `SOURCE_SELECTORS` order.
    fn selectors(&self) -> [&Vec<OsString>; SOURCE_SELECTORS.len()] {
        [
            &self.src,
            &self.srcs_in,
            &self.src_non_dir,
            &self.src_dir,
            &self.src_non_dirs,
            &self.src_dirs,
            &self.srcs,
            &self.sources,
        ]
    }

    fn selectors_mut(&mut self) -> [&mut Vec<OsString>; SOURCE_SELECTORS.len()] {
        [
            &mut self.src,
            &mut self.srcs_in,
            &mut self.src_non_dir,
            &mut self.src_dir,
            &mut self.src_non_dirs,
            &mut self.src_dirs,
            &mut self.srcs,
            &mut self.sources,
        ]
    }
}

#[derive(clap::Args, Debug)]
struct NativeSelectionArgs {
    /// Source endpoint ([USER@]HOST[:PORT], receiving name (@NAME), s3://BUCKET, or an http(s):// URL to download); omitted means local
    #[arg(long, value_name = "ENDPOINT")]
    from: Option<String>,
    #[command(flatten)]
    source: NativeSourceArgs,
}

/// The removal selection shares the copy selectors under `--on`; `syq rm`
/// replaces their help text in `help::filesystem`.
#[derive(clap::Args, Debug)]
struct NativeRmSelectionArgs {
    /// Removal endpoint ([USER@]HOST[:PORT] or s3://BUCKET); omitted means local
    #[arg(long = "on", value_name = "ENDPOINT")]
    from: Option<String>,
    #[command(flatten)]
    source: NativeSourceArgs,
}

#[derive(clap::Args, Debug)]
struct NativeOperationalArgs {
    /// Preview without changing files; remote setup may still install syq, and requested results files are still written
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Increase verbosity
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Suppress non-error messages
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Override performance settings (normally automatic)
    #[arg(long = "performance-tuning", value_name = "KEY=VALUE,...", long_help = crate::transfer_tuning::help(false), help_heading = "Advanced controls")]
    performance_tuning: Vec<String>,
    /// Show progress even when stderr is not a terminal
    #[arg(long, overrides_with = "no_progress")]
    progress: bool,
    /// Never show the human progress display
    #[arg(long)]
    no_progress: bool,
}

#[derive(clap::Args, Debug, Default)]
struct NativeResultsArgs {
    /// Write the machine-readable NDJSON result stream to FILE (created
    /// fresh; an existing file is refused)
    #[arg(long, value_name = "FILE")]
    results: Option<OsString>,
    /// Write the result stream to an inherited file descriptor the caller
    /// opened (e.g. `--results-fd 3 3>run.ndjson`); must be above 2
    #[arg(long, value_name = "FD", conflicts_with = "results")]
    results_fd: Option<i32>,
}

#[derive(clap::Args, Debug)]
struct NativeCopyOperationalArgs {
    #[command(flatten)]
    common: NativeOperationalArgs,
    /// Hash existing source and destination files instead of trusting size and modification time
    #[arg(long)]
    hash: bool,
    #[command(flatten)]
    snapshots: crate::fsops::snapshots::Options,
    /// Like --hash, but compare only where the transfer strategy reuses blocks (by default, between different machines) and copy other files whole, even if identical
    #[arg(long, conflicts_with = "hash")]
    hash_or_copy: bool,
    /// Choose a file transfer strategy (default: locality)
    #[arg(long, value_enum, value_name = "STRATEGY", long_help = TRANSFER_STRATEGY_HELP)]
    transfer_strategy: Option<TransferStrategy>,
    /// How to handle existing destination files
    #[arg(long, value_enum, value_name = "POLICY", default_value_t = IfExists::Update)]
    if_exists: IfExists,
    /// Update only entries already present; create no missing entries or directories
    #[arg(long = "only-existing", hide = true, conflicts_with_all = ["into_new", "as_new"])]
    existing: bool,
    /// Copy only the non-directory entries that match a source expression; directories are not filtered
    #[arg(long = "where", value_name = "EXPR")]
    where_expression: Option<String>,
    /// Update only entries satisfying a source/destination expression
    #[arg(long, value_name = "EXPR", conflicts_with = "in_place")]
    copy_if: Option<String>,
    /// Disable transport compression
    #[arg(long)]
    no_compress: bool,
    /// Limit bandwidth and automatically chosen copy concurrency
    #[arg(
        long = "resource-limits",
        long_help = crate::advanced::RESOURCE_HELP,
        value_name = "KEY=VALUE,...",
        help_heading = "Advanced controls"
    )]
    resource_limits_arg: Vec<String>,
    /// Extra payload checks: transfer=off|blake3|sha256|md5|xxh3-128
    #[arg(
        long = "integrity-checking",
        long_help = crate::advanced::INTEGRITY_HELP,
        value_name = "KEY=VALUE,...",
        help_heading = "Advanced controls"
    )]
    integrity_checking_arg: Vec<String>,
    /// Print transfer statistics at the end
    #[arg(long)]
    stats: bool,
    /// Skip paths matching a gitignore-style pattern (repeatable)
    #[arg(long = "ignore", value_name = "PATTERN")]
    ignore: Vec<String>,
    /// Read gitignore-style patterns from FILE (repeatable; applied in command-line order with --ignore)
    #[arg(long, value_name = "FILE")]
    ignore_from: Vec<OsString>,
    /// Match selected source metadata, including on unchanged files (repeatable/comma-separated)
    #[arg(long, value_name = "FEATURE", value_delimiter = ',')]
    copy_metadata: Vec<NativeCopyMetadata>,
    /// Which directories you own may briefly get the owner permission the copy needs; each is restored afterwards
    #[arg(long, value_enum, value_name = "MODE", default_value_t = NATIVE_WIDEN_DIRS)]
    widen_dirs: WidenDirs,
    /// Request reads without access-time updates; warn and continue if unavailable
    #[arg(long)]
    open_noatime: bool,
    /// Turn written zero ranges into sparse holes
    #[arg(long)]
    sparse: bool,
    /// Write files directly at their final names, with no staging file; interruption can leave them incomplete
    #[arg(
        long = "in-place",
        value_enum,
        value_name = "MODE",
        conflicts_with = "link_dest"
    )]
    in_place: Option<InPlace>,
    /// Replaced by --in-place=new
    #[arg(long, hide = true)]
    inplace: bool,
    /// Between two servers, refuse a restricted copy that would change more than N destination entries
    #[arg(long, value_name = "N", help_heading = REMOTE_TO_REMOTE_HEADING)]
    receiver_max_entries: Option<u64>,
    /// Between two servers, refuse a restricted copy that would write more than SIZE bytes of file data
    #[arg(long, value_name = "SIZE", help_heading = REMOTE_TO_REMOTE_HEADING)]
    receiver_max_bytes: Option<String>,
}

/// How a remote coordinator authenticates to the peer of a direct
/// remote-to-remote copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum PeerAuth {
    /// Let the other server accept only this copy, through restricted copying (see syq receiver); forwards no agent
    #[default]
    Restricted,
    /// Let it use your agent for that host and user, with full access to that account
    Broker,
    /// Forward nothing; it must have its own credentials for the other server
    OwnCredentials,
    /// Forward your whole SSH agent, as ssh -A does
    FullAgent,
}

const REMOTE_TO_REMOTE_HEADING: &str = "Remote-to-remote transfers";

#[derive(clap::Args, Debug, Default)]
struct NativeRemoteHelperArgs {
    /// Run the remote syq at PATH instead of syq's automatically installed copy
    #[arg(long, value_name = "PATH", conflicts_with = "no_bootstrap")]
    syq_path: Option<String>,
    /// Run the syq found in the remote $PATH instead of syq's automatically installed copy
    #[arg(long)]
    no_bootstrap: bool,
}

/// A choice of authority; it contains no credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum AuthFrom {
    #[default]
    Auto,
    Ssh,
    Provider(crate::auth_from::Provider),
}

pub(crate) fn parse_auth_from(value: &str) -> Result<AuthFrom> {
    match value {
        "auto" => Ok(AuthFrom::Auto),
        "ssh" => Ok(AuthFrom::Ssh),
        _ => crate::auth_from::Provider::parse(value).map(AuthFrom::Provider),
    }
}

const AUTH_FROM_COPY_HELP: &str = "Whose SSH access to use for servers (default: SYQ_AUTH_FROM, then the saved choice, then auto):\n- auto: this machine's own, else a receiving machine's approval for a copy with one server\n- ssh: only this machine's own\n- @NAME: access approved by that receiving machine; also authorizes S3 copies\n- HOST: access approved by an SSH authorization provider, a server holding your SSH keys";

#[derive(clap::Args, Debug, Default)]
struct NativeRemoteArgs {
    /// Whose SSH access to use for servers
    #[arg(long, value_name = "auto|ssh|@NAME|HOST", value_parser = parse_auth_from, long_help = AUTH_FROM_COPY_HELP)]
    auth_from: Option<AuthFrom>,
    /// Choose which machine runs the copy
    #[arg(long, value_enum, value_name = "WHERE", default_value_t = CoordinateAt::Auto, help_heading = REMOTE_TO_REMOTE_HEADING)]
    coordinate_at: CoordinateAt,
    /// Remote shell command (default: ssh); when set, it controls SSH options and agent forwarding
    #[arg(long = "rsh", value_name = "COMMAND")]
    rsh: Option<String>,
    #[command(flatten)]
    helper: NativeRemoteHelperArgs,
    /// Send TCP data without encryption or authentication; use only on trusted networks
    #[arg(long)]
    no_tcp_encryption: bool,
    /// Send file data through SSH rather than separate TCP data connections
    #[arg(long)]
    no_tcp: bool,
    /// Port range that remote machines listen on for TCP data connections
    #[arg(long, default_value = "47600-47699", value_name = "LO-HI")]
    tcp_ports: String,
    /// Use this congestion-control algorithm for TCP data sockets (Linux only)
    #[arg(
        long,
        value_name = "ALGO",
        value_parser = parse_tcp_congestion,
        conflicts_with = "no_tcp"
    )]
    tcp_congestion: Option<String>,
    /// Return as soon as the copy starts on the server that runs it
    #[arg(long, help_heading = REMOTE_TO_REMOTE_HEADING)]
    detach: bool,
    /// How the server running the copy logs in to the other server; --rsh takes over this choice
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        default_value_t = PeerAuth::Restricted,
        help_heading = REMOTE_TO_REMOTE_HEADING
    )]
    peer_auth: PeerAuth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum NativeCopyMetadata {
    /// Match source modification times
    #[value(alias = "times")]
    Mtime,
    /// Preserve permission bits
    Permissions,
    /// Preserve owner and group IDs
    Ownership,
    /// Copy device nodes and special files
    Specials,
    /// Preserve hard links between selected regular files
    Hardlinks,
    /// Preserve native Linux or macOS ACLs and permission bits
    Acls,
    /// Preserve Linux or macOS extended attributes
    Xattrs,
    /// Preserve access times captured before reading
    Atimes,
    /// Preserve birth times; requires a macOS destination
    Crtimes,
    /// Content-Type (S3-to-S3 only)
    ContentType,
    /// Content-Encoding (S3-to-S3 only)
    ContentEncoding,
    /// Content-Language (S3-to-S3 only)
    ContentLanguage,
    /// Content-Disposition (S3-to-S3 only)
    ContentDisposition,
    /// Cache-Control (S3-to-S3 only)
    CacheControl,
    /// Expires (S3-to-S3 only)
    Expires,
    /// Website redirect (S3-to-S3 only)
    WebsiteRedirect,
    /// User metadata, except syq-* keys (S3-to-S3 only)
    UserMetadata,
    /// The complete tag set (S3-to-S3 only)
    Tags,
    /// Storage class (S3-to-S3 only)
    StorageClass,
}

#[derive(clap::Args, Debug)]
struct NativeCopyFields {
    /// Read raw bytes from an inherited local descriptor (0 for stdin), instead of a source path
    #[arg(long, value_name="FD", value_parser=clap::value_parser!(i32).range(0..),
        conflicts_with_all = ["sources", "src", "srcs", "src_non_dir", "src_non_dirs", "src_dir", "src_dirs", "srcs_in", "from", "mapping"])]
    src_fd: Option<i32>,
    /// Write raw bytes to an inherited local descriptor (1 for stdout), instead of a destination path
    #[arg(long, value_name="FD", value_parser=clap::value_parser!(i32).range(0..),
        conflicts_with_all = ["to", "into", "into_new", "into_existing", "as", "as_new", "as_existing"])]
    as_fd: Option<i32>,
    /// Internal SDK completion channel: EOF alone must not publish an upload.
    #[arg(long, hide = true, requires = "src_fd", conflicts_with = "as_fd",
        value_parser = clap::value_parser!(i32).range(3..))]
    stream_commit_fd: Option<i32>,
    /// Internal: this argv was delegated by a remote-to-remote coordinator,
    /// and every path-valued operand is standard unpadded base64 of its raw
    /// bytes, so any filename survives the remote shell.
    #[arg(long, hide = true)]
    delegated_operands_b64: bool,
    /// Internal: skip the final human summary — the invoking machine
    /// renders it from the results it settles instead.
    #[arg(long, hide = true)]
    suppress_summary: bool,
    /// Internal: relay this coordinator's results to the syq that started
    /// it, as lines marked with its internal token.
    #[arg(long, hide = true)]
    relay_results: bool,
    /// Internal, for `syq mv`: like --hash unless --hash-or-copy is given,
    /// never count an existing destination file as unchanged from its size
    /// and time alone. A copy between S3 locations, which never reads
    /// objects, then counts only syq's stored hashes or the provider's
    /// whole-object checksums, and copies the object again otherwise.
    #[arg(long, hide = true)]
    compare_contents: bool,
    #[command(flatten)]
    selection: NativeSelectionArgs,
    /// Destination SSH endpoint, receiving name (@NAME), or s3://BUCKET; without a placement option, copy into its starting directory (--into .)
    #[arg(long, value_name = "ENDPOINT")]
    to: Option<String>,
    /// Follow symlinks in the destination paths you give
    #[arg(long)]
    follow_dst: bool,
    /// Put selected names inside DIR, creating it if necessary
    #[arg(long, value_name = "DIR", group = "placement")]
    into: Option<OsString>,
    /// Put selected names inside DIR, which must not exist
    #[arg(long, value_name = "DIR", group = "placement")]
    into_new: Option<OsString>,
    /// Put selected names inside an existing directory
    #[arg(long, value_name = "DIR", group = "placement")]
    into_existing: Option<OsString>,
    /// Copy one named source to exactly PATH; a symlink at PATH is not followed
    #[arg(long, value_name = "PATH", group = "placement")]
    r#as: Option<OsString>,
    /// Like --as, but PATH must not exist
    #[arg(long, value_name = "PATH", group = "placement")]
    as_new: Option<OsString>,
    /// Like --as, but PATH must already exist
    #[arg(long, value_name = "PATH", group = "placement")]
    as_existing: Option<OsString>,
    /// Copy the entries of a local NDJSON mapping file (`-` reads stdin) instead of selecting
    /// sources; src paths are relative to -C and dst paths to the --into directory. Cannot be
    /// combined with --ignore or --ignore-from
    #[arg(long, value_name = "FILE", conflicts_with_all = ["ignore", "ignore_from"])]
    mapping: Option<OsString>,
    /// Programmatic stream-mapping control socket (protocol in docs/stream-mappings.md).
    #[arg(long, hide = true, requires = "mapping", conflicts_with_all = ["src_fd", "as_fd"])]
    stream_mapping_fd: Option<i32>,
    #[arg(long, hide = true, requires = "stream_mapping_fd", value_parser = clap::value_parser!(u16).range(1..=256))]
    stream_concurrency: Option<u16>,
    #[command(flatten)]
    results_output: NativeResultsArgs,
    #[command(flatten)]
    operational: NativeCopyOperationalArgs,
}

impl NativeCopyFields {
    /// The placement values, in `PLACEMENT_OPTIONS` order.
    fn placements(&self) -> [&Option<OsString>; PLACEMENT_OPTIONS.len()] {
        [
            &self.into,
            &self.into_new,
            &self.into_existing,
            &self.r#as,
            &self.as_new,
            &self.as_existing,
        ]
    }

    fn placements_mut(&mut self) -> [&mut Option<OsString>; PLACEMENT_OPTIONS.len()] {
        [
            &mut self.into,
            &mut self.into_new,
            &mut self.into_existing,
            &mut self.r#as,
            &mut self.as_new,
            &mut self.as_existing,
        ]
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "syq cp",
    version,
    about = "Copy files and directories locally, over SSH, or to, from, and between S3 buckets.\n\nPlacement chooses where names go: --into DIR gives DIR/name; --as PATH\nuses that exact path. Without placement, --to copies into the remote home\nand --from into the local current directory. Local copies and --prune need\nplacement. Existing files are updated when their contents differ; --if-exists\nselects another policy. Destination-only files remain unless you add --prune.\nPut sources before the destination.",
    before_help = "Examples:\n  syq cp foo --to j5\n  syq cp foo --from j5\n  syq cp photos --into backup\n  syq cp --copy-metadata=permissions project --into backup\n  syq cp --srcs-in photos --to nas --into /backup/photos\n  syq cp report.txt --as report-backup.txt\n  syq cp data --to s3://bucket --into backup",
    long_about = "Copy files and directories locally, over SSH, or to, from, and between S3 buckets.\n\nPlacement chooses the destination: --into DIR puts selected names inside DIR (foo becomes DIR/foo); --as PATH copies one named object to that exact path. The -new and -existing variants also require the destination to be absent or present. With --to and no placement, syq copies into the remote home directory; with --from and no --to, into the local current directory. Local copies and --prune require a placement option.\n\nDirectories are copied recursively, with the symlinks in them copied as symlinks. A symlink named as a source needs --follow-src to copy what it points to, or --src-non-dir to copy the link itself. Creating or updating a file sets its modification time to the source's; --copy-metadata copies other metadata. Existing files are updated when their contents differ; --if-exists selects another policy. Destination-only entries remain unless you add --prune. Put source options (--from, -C, --root, the sources, and --mapping) before --to or a placement option. Attach option values that begin with `-` with `=`, for example --src-dir=-.\n\n--src-fd and --as-fd copy raw bytes from or to an inherited descriptor, and a named pipe or process-substitution path given as a source is read as a byte stream. Each stream copy takes one source. End of input does not show that the producer succeeded, and an output descriptor can hold partial bytes after a failure.",
    override_usage = "syq cp [OPTIONS] SOURCE... [PLACEMENT]\n       syq cp [OPTIONS] --src-fd FD --as PATH\n       syq cp [OPTIONS] SOURCE --as-fd FD"
)]
#[command(group(clap::ArgGroup::new("pruning").args(["prune", "prune_before"]).multiple(true)))]
struct NativeCopyCommand {
    #[command(flatten)]
    s3: crate::s3::Flags,
    #[command(flatten)]
    s3_write: crate::s3::WriteFlags,
    #[command(flatten)]
    copy: NativeCopyFields,
    #[command(flatten)]
    remote: NativeRemoteArgs,
    /// Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings
    #[arg(long, value_name = "PATH")]
    pscope: Option<PathBuf>,
    /// After copying, remove destination entries the source does not have, within the copied
    /// directories; ignored paths are kept
    #[arg(long, conflicts_with = "mapping")]
    prune: bool,
    /// Like --prune, but remove the extra entries before copying to free space; a later copy
    /// failure does not restore them
    #[arg(long, conflicts_with = "mapping")]
    prune_before: bool,
    /// With --prune or --prune-before, refuse all removals if more than N are planned
    #[arg(long, value_name = "N", requires = "pruning")]
    max_delete: Option<u64>,
}

fn validate_native_copy_argument_order(matches: &clap::ArgMatches) -> Result<()> {
    let destination_arguments = [("as_fd", "--as-fd"), ("to", "--to")].into_iter().chain(
        PLACEMENT_OPTIONS
            .iter()
            .map(|placement| (placement.id, placement.option)),
    );
    let source_arguments = [
        ("src_fd", "--src-fd"),
        ("from", "--from"),
        ("cwd", "--cwd"),
        ("root", "--root"),
    ]
    .into_iter()
    .chain(SOURCE_SELECTORS.iter().map(|selector| {
        (
            selector.id,
            selector.option.unwrap_or("a positional source"),
        )
    }))
    .chain([("mapping", "--mapping")]);

    let first_destination = destination_arguments
        .filter_map(|(id, option)| {
            matches
                .indices_of(id)
                .and_then(|mut indices| indices.next())
                .map(|index| (index, option))
        })
        .min_by_key(|(index, _)| *index);
    let Some((destination_index, destination_option)) = first_destination else {
        return Ok(());
    };

    for (id, source_option) in source_arguments {
        let follows_destination = matches
            .indices_of(id)
            .is_some_and(|mut indices| indices.any(|index| index > destination_index));
        if follows_destination {
            bail!(
                "{source_option} must appear before destination arguments; move it before {destination_option}"
            );
        }
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "syq map",
    version,
    about = "Print source-to-destination mappings as NDJSON.\n\nScan local, SSH, or S3 sources and write one JSON object per line for later cp --mapping.\n--as changes placement relative to that copy's destination directory.\nNamed sources must be relative paths (-C sets where they start).\n--srcs-in must be the only selector; --as requires one named object.\nNames must be valid UTF-8. No destination is contacted.",
    before_help = "Examples:\n  syq map --srcs-in photos\n  syq map photos --as archive/photos > mapping.ndjson\n  syq cp --mapping mapping.ndjson --into backup",
    long_about = "Print source-to-destination mappings as NDJSON.\n\nScan local, SSH, or S3 sources for a later cp --mapping, without contacting a destination. Named sources must be relative paths; -C or --root sets where they start. --srcs-in must be the only selector; --as requires one named object and sets its destination path.\n\nEach line has src and dst paths, plus the optional fields that --include selects. kind adds a type check when the mapping is copied; size and timestamps are informational. Names must be valid UTF-8. Attach option values that begin with `-` with `=`, for example --src-dir=-.",
    override_usage = "syq map [OPTIONS] PATH...\n       syq map [OPTIONS] --srcs-in DIR"
)]
struct NativeMapCommand {
    /// Source endpoint ([USER@]HOST[:PORT] or s3://BUCKET); omitted means local
    #[arg(long, value_name = "ENDPOINT")]
    from: Option<String>,
    /// Include optional output fields (comma-separated or repeatable)
    #[arg(long, value_enum, value_delimiter = ',', value_name = "FIELD")]
    include: Vec<crate::native_map::Field>,
    /// Emit only the non-directory entries that match a source expression; directories are always emitted
    #[arg(long = "where", value_name = "EXPR")]
    where_expression: Option<String>,
    /// Remote shell command (default: ssh)
    #[arg(long, value_name = "COMMAND")]
    rsh: Option<String>,
    #[command(flatten)]
    helper: NativeRemoteHelperArgs,
    /// Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST)
    #[arg(long, value_name = "auto|ssh|@NAME|HOST", value_parser = parse_auth_from)]
    auth_from: Option<AuthFrom>,
    /// Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings
    #[arg(long, value_name = "PATH")]
    pscope: Option<PathBuf>,
    #[command(flatten)]
    s3: crate::s3::Flags,
    #[command(flatten)]
    source: NativeSourceArgs,
    /// Emit the selected object at PATH, relative to the directory it is later copied into; PATH may be nested
    #[arg(long, value_name = "PATH")]
    r#as: Option<OsString>,
}

#[derive(Parser, Debug)]
#[command(
    name = "syq rm",
    version,
    about = "Remove selected files, directory trees, or S3 objects and prefixes.\n\nNamed paths must be non-directories. --src-dir recursively removes a tree; --srcs-in recursively removes its contents, keeping the directory.\nSelected symlinks are always removed as links. --src-dir, --src-dirs, and --srcs-in refuse a path that is itself a symlink.",
    before_help = "Examples:\n  syq rm --dry-run --src-dir old-backup\n  syq rm --src-dir old-backup\n  syq rm --on nas --srcs-in /backup/old\n  syq rm --on s3://bucket --src-dir old --s3-all-versions --dry-run",
    long_about = "Remove selected files, directory trees, or S3 objects and prefixes. Use --on s3://BUCKET for S3; in a versioned bucket, removal keeps earlier versions unless you add --s3-all-versions or --s3-version-id. Named paths must be non-directories. --src-dir recursively removes a tree; --srcs-in recursively removes its contents, keeping the directory. Selected symlinks are always removed as links. --src-dir, --src-dirs, and --srcs-in refuse a path that is itself a symlink.\n\nAttach path option values beginning with `-` by using `=`, for example --src-dir=-.",
    override_usage = "syq rm [OPTIONS] PATH...\n       syq rm [OPTIONS] --srcs-in DIR"
)]
struct NativeRmCommand {
    /// Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST); @NAME also authorizes S3 removal
    #[arg(long, value_name = "auto|ssh|@NAME|HOST", value_parser = parse_auth_from)]
    auth_from: Option<AuthFrom>,
    #[command(flatten)]
    s3: crate::s3::Flags,
    #[command(flatten)]
    s3_remove: crate::s3::RemoveFlags,
    #[command(flatten)]
    selection: NativeRmSelectionArgs,
    #[command(flatten)]
    operational: NativeOperationalArgs,
    #[command(flatten)]
    helper: NativeRemoteHelperArgs,
    #[command(flatten)]
    results_output: NativeResultsArgs,
    /// Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings
    #[arg(long, value_name = "PATH")]
    pscope: Option<PathBuf>,
    /// Internal, for `syq mv`: a named path selects whatever it names, as a
    /// copy's named source does, rather than only a non-directory.
    #[arg(long, hide = true)]
    any_kind: bool,
    /// Internal, for `syq mv`: list the selected entries first, write `L` to
    /// this inherited socket, and wait there for `R` once the copy has taken
    /// them; then remove only the listed entries, keeping what was added
    /// meanwhile. Anything else ends the removal without removing.
    #[arg(long, hide = true, value_name = "FD", conflicts_with_all = ["dry_run", "results", "results_fd"])]
    move_fd: Option<i32>,
}

#[derive(Parser, Debug)]
#[command(
    name = "syq clean-partials",
    version,
    about = "Delete syq partial files below the selected directories.",
    long_about = "Delete syq partial files below the given trees, including those S3 downloads leave; other files and directories are left alone. Stop copies writing into these trees first. Symlinks are not followed.",
    before_help = "Examples:\n  syq clean-partials --dry-run backup\n  syq clean-partials --on nas /backup"
)]
struct CleanPartialsCommand {
    /// Directory trees to search
    #[arg(value_name = "TREE", required = true)]
    trees: Vec<OsString>,
    /// Removal endpoint ([USER@]HOST[:PORT]); omitted means local
    #[arg(long, value_name = "ENDPOINT")]
    on: Option<String>,
    /// Resolve relative trees from DIR at the removal endpoint
    #[arg(short = 'C', long, value_name = "DIR", conflicts_with = "root")]
    cwd: Option<OsString>,
    /// Confine traversal beneath DIR
    #[arg(long, value_name = "DIR")]
    root: Option<OsString>,
    #[command(flatten)]
    operational: NativeOperationalArgs,
    #[command(flatten)]
    helper: NativeRemoteHelperArgs,
    /// Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST)
    #[arg(long, value_name = "auto|ssh|@NAME|HOST", value_parser = parse_auth_from)]
    auth_from: Option<AuthFrom>,
    /// Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings
    #[arg(long, value_name = "PATH")]
    pscope: Option<PathBuf>,
    #[command(flatten)]
    results_output: NativeResultsArgs,
}

fn parse_clean_partials(argv: &[OsString]) -> Result<Args> {
    reject_detached_dash_native_values(argv)?;
    let mut full = vec![OsString::from("syq clean-partials")];
    full.extend_from_slice(argv);
    let matches = crate::help::filesystem(CleanPartialsCommand::command())
        .try_get_matches_from(full)
        .unwrap_or_else(|error| crate::output::exit_with(error));
    let parsed = CleanPartialsCommand::from_arg_matches(&matches)?;
    let endpoint = parse_native_endpoint(parsed.on.as_deref())?;
    if endpoint.is_none() && parsed.auth_from.is_some() {
        bail!("--auth-from requires an SSH removal endpoint");
    }
    if endpoint.is_none() && (parsed.helper.syq_path.is_some() || parsed.helper.no_bootstrap) {
        bail!("--syq-path and --no-bootstrap apply only to a remote removal endpoint");
    }
    validate_native_results_fd(parsed.results_output.results_fd)?;
    let confined = parsed.root.is_some();
    let mut args = native_removal_args(
        parsed.cwd,
        parsed.root,
        parsed.operational,
        parsed.helper,
        parsed.results_output,
        None,
    )?;
    args.clean_partials = true;
    args.pscope = parsed.pscope;
    args.auth_from_explicit = parsed.auth_from.is_some();
    args.auth_from = parsed.auth_from.unwrap_or_default();
    args.locations = parsed
        .trees
        .into_iter()
        .map(|tree| {
            let path = trim_native_trailing_slashes(tree.into_vec());
            validate_native_source_selector(&path, confined)?;
            Ok(Location::native(
                endpoint.clone(),
                path,
                SourceSelection::Directory,
            ))
        })
        .collect::<Result<_>>()?;
    Ok(args)
}

fn parse_native(argv: &[OsString], interface: Interface) -> Result<Args> {
    reject_detached_dash_native_values(argv)?;
    match interface {
        Interface::NativeCp => parse_native_copy(argv),
        Interface::NativeMap => parse_native_map(argv),
        Interface::NativeRm => parse_native_rm(argv),
        Interface::NativeFind | Interface::Rsync => unreachable!(),
    }
}

/// Clap normally treats option-looking tokens as new options, but deliberately
/// treats a lone `-` as an ordinary detached value. Keep native path and
/// pattern arguments consistent: a hyphen-prefixed value uses the attached
/// `--option=value` spelling. `--mapping -` remains the conventional stdin
/// spelling and is intentionally not in this list.
fn reject_detached_dash_native_values(argv: &[OsString]) -> Result<()> {
    const ATTACHED_VALUE_OPTIONS: &[&[u8]] = &[
        b"-C",
        b"--cwd",
        b"--root",
        b"--results",
        b"--ignore",
        b"--ignore-from",
        b"--pscope",
        b"--syq-path",
    ];
    let attached_value_option = |option: &[u8]| {
        ATTACHED_VALUE_OPTIONS.contains(&option)
            || source_selector_option(option)
            || placement_option_name(option)
    };
    let variadic_value_options = || {
        SOURCE_SELECTORS
            .iter()
            .filter(|selector| selector.variadic)
            .filter_map(|selector| selector.option.map(str::as_bytes))
    };

    let arguments = argv
        .split(|argument| argument.as_bytes() == b"--")
        .next()
        .unwrap_or_default();

    for pair in arguments.windows(2) {
        let option = pair[0].as_bytes();
        if attached_value_option(option) && pair[1].as_bytes() == b"-" {
            reject_detached_dash(option)?;
        }
    }

    // A variadic option takes the words after it until the next option, but
    // only when its first value is detached: an attached value
    // (`--srcs=foo`) ends it, as in clap, so a `-` after it is positional.
    let mut variadic_option = None;
    for argument in arguments {
        let argument = argument.as_bytes();
        if argument == b"-" {
            if let Some(option) = variadic_option {
                reject_detached_dash(option)?;
            }
        } else if argument.starts_with(b"-") {
            variadic_option = variadic_value_options().find(|option| argument == *option);
        }
    }
    Ok(())
}

fn reject_detached_dash(option: &[u8]) -> Result<()> {
    let option = String::from_utf8_lossy(option);
    let attached = if option == "-C" {
        "--cwd=-".to_string()
    } else {
        format!("{option}=-")
    };
    bail!(
        "a native path or pattern value beginning with `-` must be attached with `=`; use {attached}"
    )
}

/// Decode the base64 path operands of a delegated remote-to-remote argv
/// back into raw bytes (see --delegated-operands-b64).
fn decode_delegated_operands(copy: &mut NativeCopyFields) -> Result<()> {
    fn decode_one(value: &mut OsString) -> Result<()> {
        use anyhow::Context as _;
        use base64::Engine as _;
        let encoded = value.to_str().context("delegated operand is not base64")?;
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(encoded)
            .context("decode delegated operand")?;
        *value = OsString::from_vec(bytes);
        Ok(())
    }
    let source = &mut copy.selection.source;
    for list in source.selectors_mut() {
        for value in list.iter_mut() {
            decode_one(value)?;
        }
    }
    for value in [source.cwd.as_mut(), source.root.as_mut()]
        .into_iter()
        .flatten()
    {
        decode_one(value)?;
    }
    for value in copy.placements_mut().into_iter().flatten() {
        decode_one(value)?;
    }
    Ok(())
}

// Descriptor paths are process-local handles even when they name a regular
// file. Resolve them here, before a helper can reinterpret /dev/fd/N.
fn descriptor_path(path: &std::path::Path) -> Option<i32> {
    let bytes = path.as_os_str().as_bytes();
    match bytes {
        b"/dev/stdin" => return Some(0),
        b"/dev/stdout" => return Some(1),
        b"/dev/stderr" => return Some(2),
        _ => {}
    }
    let number = bytes
        .strip_prefix(b"/dev/fd/")
        .or_else(|| bytes.strip_prefix(b"/proc/self/fd/"))?;
    if number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(number).ok()?.parse().ok()
}

/// How parsing decides whether a pathname source is a pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceProbe {
    /// Inspect this machine's filesystem.
    Filesystem,
    /// Assume regular files, directories, or symlinks.
    AssumeFiles,
    /// Assume a pipe.
    AssumePipes,
}

fn selected_stream_source(
    copy: &NativeCopyFields,
    probe: SourceProbe,
) -> Result<Option<(crate::descriptor_copy::fd::Source, Option<OsString>)>> {
    use crate::descriptor_copy::fd::Source;
    use std::os::unix::fs::FileTypeExt;
    if copy.selection.from.is_some()
        || copy.delegated_operands_b64
        || copy
            .operational
            .copy_metadata
            .contains(&NativeCopyMetadata::Specials)
    {
        return Ok(None);
    }
    let source = &copy.selection.source;
    let paths = source
        .sources
        .iter()
        .chain(&source.src)
        .chain(&source.srcs)
        .chain(&source.src_non_dir)
        .chain(&source.src_non_dirs)
        .collect::<Vec<_>>();
    let count = paths.len() + source.src_dir.len() + source.src_dirs.len() + source.srcs_in.len();
    let base = source
        .cwd
        .as_ref()
        .map(|base| crate::fsops::resolve(base.as_bytes()));
    for supplied in paths {
        let path = crate::fsops::resolve(supplied.as_bytes());
        let path = base
            .as_ref()
            .map_or_else(|| path.clone(), |base| base.join(&path));
        let follow = source.follow || source.follow_src;
        let root = source.root.as_ref().map(|root| root.as_bytes().to_vec());
        let candidate = if let Some(fd) = descriptor_path(&path).filter(|_| root.is_none()) {
            Some((Source::Descriptor(fd), None))
        } else {
            let is_fifo = if probe != SourceProbe::Filesystem {
                probe == SourceProbe::AssumePipes
            } else if root.is_some() {
                matches!(crate::descriptor_copy::resolve_source(path.as_os_str().as_bytes(), root.as_deref(), follow),
                    Ok(crate::rooted::PinnedPath::Leaf(leaf)) if leaf.metadata().is_fifo())
            } else {
                let metadata = if follow {
                    std::fs::metadata(&path)
                } else {
                    std::fs::symlink_metadata(&path)
                };
                metadata.is_ok_and(|m| m.file_type().is_fifo())
            };
            is_fifo.then(|| {
                let name = path.file_name().map(OsStr::to_os_string);
                (Source::Pipe { path, follow, root }, name)
            })
        };
        if candidate.is_some() {
            anyhow::ensure!(
                count == 1,
                "pipe or descriptor source {supplied:?} must be the only source"
            );
            return Ok(candidate);
        }
    }
    Ok(None)
}

fn parse_descriptor_copy(
    parsed: NativeCopyCommand,
    matches: &clap::ArgMatches,
    selected: Option<(crate::descriptor_copy::fd::Source, Option<OsString>)>,
) -> Result<Args> {
    // Fail before opening descriptors, contacting endpoints, or reading auxiliary
    // inputs. File-copy policies must not be silently ignored for a byte stream.
    for argument in NativeCopyCommand::command().get_arguments() {
        let id = argument.get_id();
        if matches.value_source(id.as_str()) != Some(clap::parser::ValueSource::CommandLine) {
            continue;
        }
        if !matches!(
            id.as_str(),
            "src_fd"
                | "if_exists"
                | "copy_metadata"
                | "dry_run"
                | "existing"
                | "results"
                | "results_fd"
                | "stream_commit_fd"
                | "as_fd"
                | "cwd"
                | "root"
                | "follow"
                | "from"
                | "to"
                | "s3_endpoint"
                | "s3_region"
                | "s3_profile"
                | "s3_header"
                | "s3_write_header"
                | "s3_version_id"
                | "s3_retries"
                | "auth_from"
                | "performance_tuning"
                | "rsh"
                | "syq_path"
                | "no_bootstrap"
                | "no_tcp"
                | "no_tcp_encryption"
                | "tcp_ports"
                | "tcp_congestion"
                | "pscope"
                | "no_compress"
                | "integrity_checking_arg"
                | "resource_limits_arg"
                | "stats"
                | "verbose"
                | "progress"
                | "quiet"
                | "no_progress"
                | "follow_src"
                | "follow_dst"
        ) && !source_selector(id.as_str()).is_some_and(SourceSelector::names_non_directory)
            && placement_option(id.as_str()).is_none()
        {
            // Name the option as typed: some IDs differ from their spelling.
            let option = argument
                .get_long()
                .map_or_else(|| id.as_str().replace('_', "-"), str::to_owned);
            bail!("--{option} is not supported with descriptor copies");
        }
    }
    let copy = parsed.copy;
    anyhow::ensure!(
        copy.as_fd.is_none() || copy.operational.if_exists != IfExists::UpdateIfOlder,
        "--if-exists=update-if-older cannot be used with --as-fd; use --as PATH so syq can check the destination before opening it (shell redirection may already have truncated it)"
    );
    validate_native_results_fd(copy.results_output.results_fd)?;
    for payload in [copy.as_fd, copy.stream_commit_fd].into_iter().flatten() {
        anyhow::ensure!(
            copy.results_output.results_fd != Some(payload),
            "results and stream payload/completion descriptors must differ"
        );
    }
    let source_paths = copy
        .selection
        .source
        .sources
        .iter()
        .chain(&copy.selection.source.src)
        .chain(&copy.selection.source.srcs)
        .chain(&copy.selection.source.src_non_dir)
        .chain(&copy.selection.source.src_non_dirs)
        .collect::<Vec<_>>();
    if copy.src_fd.is_some() && (!source_paths.is_empty() || copy.selection.from.is_some()) {
        bail!("--src-fd replaces source paths and --from");
    }
    let (source, name) = match selected {
        Some((source, name)) => (Some(source), name),
        None => (
            copy.src_fd
                .map(crate::descriptor_copy::fd::Source::Descriptor),
            None,
        ),
    };
    let src_fd = match &source {
        Some(crate::descriptor_copy::fd::Source::Descriptor(fd)) => Some(*fd),
        _ => None,
    };
    anyhow::ensure!(
        src_fd.is_none() || src_fd != copy.results_output.results_fd,
        "results and stream payload descriptors must differ"
    );
    let upload = source.is_some();
    let as_fd = copy.as_fd;
    anyhow::ensure!(
        copy.stream_commit_fd.is_none() || copy.stream_commit_fd != src_fd,
        "stream completion and payload descriptors must differ"
    );
    if src_fd.is_some() && src_fd == as_fd {
        bail!("source and destination descriptors must differ");
    }
    for fd in [src_fd, as_fd].into_iter().flatten() {
        if fd == 2 {
            bail!("descriptor 2 is reserved for diagnostics");
        }
    }
    let root = copy
        .selection
        .source
        .root
        .as_ref()
        .map(|root| root.as_bytes().to_vec());
    for base in [&copy.selection.source.cwd, &copy.selection.source.root]
        .into_iter()
        .flatten()
    {
        anyhow::ensure!(
            !base.is_empty() && !base.as_bytes().contains(&0),
            "source base must be nonempty and contain no NUL bytes"
        );
    }
    if root.is_some() {
        anyhow::ensure!(
            src_fd.is_none(),
            "--root cannot confine an inherited descriptor; use a pathname source"
        );
        for path in &source_paths {
            validate_native_source_selector(path.as_bytes(), true)?;
        }
    }
    let mut placement = crate::descriptor_copy::StreamPlacement::default();
    let (endpoint, path) = if as_fd.is_none() {
        let (destination, into, existence) = PLACEMENT_OPTIONS
            .iter()
            .zip(copy.placements())
            .find_map(|(option, path)| {
                path.clone()
                    .map(|path| (path, option.placement == Placement::Into, option.existence))
            })
            .or_else(|| {
                copy.to
                    .as_ref()
                    .map(|_| (OsString::from("."), true, Existence::Any))
            })
            .context("pipe input requires --as PATH, --into DIR, or --as-fd")?;
        if into {
            placement.name = Some(name.context("anonymous input requires --as PATH (or its -new/-existing variant) or --as-fd; --into needs a source name")?.into_vec());
        }
        placement.existence = existence;
        (copy.to.as_deref(), Some(destination))
    } else if !upload {
        if source_paths.len() != 1 {
            bail!("--as-fd requires exactly one source file or --src-fd");
        }
        let path = if let Some(base) = &copy.selection.source.cwd {
            PathBuf::from(base).join(source_paths[0]).into_os_string()
        } else {
            source_paths[0].clone()
        };
        (copy.selection.from.as_deref(), Some(path))
    } else {
        (None, None)
    };
    if endpoint.is_some_and(|e| e.starts_with('@')) {
        bail!("descriptor copies require a local path, SSH host, or S3 bucket; receiving machines (@NAME) are not supported");
    }
    let s3_endpoint = endpoint.filter(|s| s.starts_with("s3://"));
    let mut s3 = crate::s3::Options::parse(
        parsed.s3,
        if as_fd.is_some() { s3_endpoint } else { None },
        if upload { s3_endpoint } else { None },
        matches,
    )?;
    if let Some(options) = &mut s3 {
        if options.automatic_concurrency {
            options.concurrency = 4;
        }
    }
    let path = path.map(OsStringExt::into_vec);
    if path
        .as_ref()
        .is_some_and(|p| p.is_empty() || p.contains(&0))
    {
        bail!("path must be nonempty and contain no NUL bytes");
    }
    if s3.is_some() {
        std::str::from_utf8(path.as_ref().unwrap()).context("S3 keys must be UTF-8")?;
        let filesystem_source = matches!(
            source,
            Some(crate::descriptor_copy::fd::Source::Pipe { .. })
        );
        if copy.follow_dst
            || (!filesystem_source
                && (copy.selection.source.follow || copy.selection.source.follow_src))
        {
            bail!("symlink options require a pathname filesystem endpoint");
        }
    }
    let key = if s3.is_some() {
        let key = String::from_utf8(path.clone().unwrap()).context("S3 key must be UTF-8")?;
        Some(if !upload {
            crate::s3::stream::source_key(
                source_paths[0].as_bytes(),
                copy.selection
                    .source
                    .root
                    .as_ref()
                    .or(copy.selection.source.cwd.as_ref())
                    .map(|base| base.as_bytes()),
            )?
        } else if placement.name.is_some() && key == "." {
            String::new()
        } else {
            key
        })
    } else {
        None
    };
    let location = if s3.is_none() {
        path.map(|path| {
            Ok::<_, anyhow::Error>(Location::native(
                parse_native_endpoint(endpoint)?,
                path,
                SourceSelection::File,
            ))
        })
        .transpose()?
    } else {
        None
    };
    let mut args = native_engine_defaults();
    args.interface = Interface::NativeCp;
    // Output descriptors belong to their opener. Named stream destinations
    // preserve source timestamps separately when publishing the file.
    args.times = false;
    args.descriptor_copy = Some(crate::descriptor_copy::Plan {
        source,
        as_fd,
        commit_fd: copy.stream_commit_fd,
        key,
        location,
        root: if upload || s3.is_some() { None } else { root },
        placement,
        follow: copy.selection.source.follow
            || if upload {
                copy.follow_dst
            } else {
                copy.selection.source.follow_src
            },
    });
    args.s3 = s3;
    args.native_results = copy.results_output.results.map(OsStringExt::into_vec);
    args.native_results_fd = copy.results_output.results_fd;
    args.native_follow = copy.selection.source.follow;
    args.pscope = parsed.pscope;
    apply_native_copy_operational(&mut args, copy.operational, matches)?;
    crate::descriptor_copy::validate_controls(&mut args)?;
    apply_native_remote(&mut args, parsed.remote)?;
    if args.s3.is_none()
        && !args
            .descriptor_copy
            .as_ref()
            .and_then(|plan| plan.location.as_ref())
            .is_some_and(Location::is_remote)
        && matches.value_source("auth_from") == Some(clap::parser::ValueSource::CommandLine)
    {
        bail!("--auth-from with descriptor copies requires an SSH or S3 endpoint");
    }
    Ok(args)
}

fn http_url(path: &OsStr) -> bool {
    [b"http://".as_slice(), b"https://"].iter().any(|prefix| {
        path.as_bytes()
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    })
}

fn http_source_url(copy: &NativeCopyFields) -> Result<Option<url::Url>> {
    if copy.to.as_ref().is_some_and(|s| http_url(s.as_ref()))
        || (copy.to.is_none() && copy.placements().into_iter().flatten().any(|p| http_url(p)))
    {
        bail!("HTTP(S) URLs are read-only sources; choose a filesystem destination");
    }
    let selectors = copy.selection.source.selectors();
    let count: usize = selectors.iter().map(|paths| paths.len()).sum();
    let raw = if let Some(from) = &copy.selection.from {
        if !http_url(from.as_ref()) {
            return Ok(None);
        }
        anyhow::ensure!(
            count == 0,
            "an HTTP(S) URL selects one resource; omit additional source paths"
        );
        OsStr::new(from)
    } else {
        let Some((kind, raw)) = SOURCE_SELECTORS
            .iter()
            .zip(selectors)
            .find_map(|(kind, paths)| paths.iter().find(|p| http_url(p)).map(|raw| (kind, raw)))
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            count == 1 && kind.names_non_directory(),
            "an HTTP(S) URL must be the only source and cannot select a directory"
        );
        raw.as_os_str()
    };
    let url = url::Url::parse(raw.to_str().context("HTTP source URL must be UTF-8")?)
        .context("invalid HTTP source URL")?;
    crate::http_source::validate(&url)?;
    Ok(Some(url))
}

fn parse_http_copy(
    parsed: NativeCopyCommand,
    matches: &clap::ArgMatches,
    url: url::Url,
) -> Result<Args> {
    for argument in NativeCopyCommand::command().get_arguments() {
        let id = argument.get_id().as_str();
        if matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine)
            && !matches!(
                id,
                "from"
                    | "dry_run"
                    | "quiet"
                    | "no_progress"
                    | "verbose"
                    | "if_exists"
                    | "existing"
                    | "follow_dst"
            )
            && placement_option(id).is_none()
            && source_selector(id).is_none()
        {
            bail!(
                "--{} is unsupported for an HTTP(S) source; use one URL and a local destination",
                argument.get_long().unwrap_or(id)
            );
        }
    }
    let copy = parsed.copy;
    let (option, path) = PLACEMENT_OPTIONS
        .iter()
        .zip(copy.placements())
        .find_map(|(option, path)| path.as_ref().map(|p| (option, p)))
        .context("HTTP download requires --as FILE or --into DIR")?;
    let name = if option.placement == Placement::Into {
        let segment = url
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .filter(|s| !s.is_empty())
            .context("HTTP source URL has no filename; use --as FILE")?;
        let name: Vec<_> = percent_encoding::percent_decode_str(segment).collect();
        anyhow::ensure!(
            name != b"." && name != b".." && !name.contains(&b'/') && !name.contains(&0),
            "HTTP source URL has no safe filename; use --as FILE"
        );
        Some(name)
    } else {
        None
    };
    anyhow::ensure!(
        !path.is_empty() && !path.as_bytes().contains(&0),
        "invalid HTTP download destination"
    );
    let mut args = native_engine_defaults();
    args.http_source = Some(crate::http_source::Plan {
        url,
        destination: path.as_bytes().to_vec(),
        placement: crate::descriptor_copy::StreamPlacement {
            name,
            existence: option.existence,
        },
    });
    args.interface = Interface::NativeCp;
    args.native_follow_dst = copy.follow_dst;
    apply_native_copy_operational(&mut args, copy.operational, matches)?;
    args.times = false; // Last-Modified is optional.
    Ok(args)
}

fn parse_native_copy(argv: &[OsString]) -> Result<Args> {
    parse_native_copy_with(argv, SourceProbe::Filesystem)
}

fn parse_native_copy_with(argv: &[OsString], sources: SourceProbe) -> Result<Args> {
    parse_native_copy_with_env(argv, sources, &|name| std::env::var_os(name))
}

fn parse_native_copy_with_env(
    argv: &[OsString],
    sources: SourceProbe,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Args> {
    let mut full_argv = vec![OsString::from("syq cp")];
    full_argv.extend_from_slice(argv);
    let mut command = crate::help::filesystem(NativeCopyCommand::command());
    // Usage errors return clap errors instead of exiting: the receiving machine
    // parses a server's copy command to check an approval request. The
    // command-line entry point exits with clap's formatting and status.
    let matches = command.try_get_matches_from_mut(full_argv).map_err(|error| {
        // Use the parser's classification, so a filename or an option value
        // that happens to spell an unsupported flag remains an ordinary operand.
        if error.kind() == clap::error::ErrorKind::UnknownArgument {
            if let Some(clap::error::ContextValue::String(argument)) =
                error.get(clap::error::ContextKind::InvalidArg)
            {
                let message = match argument.as_str() {
                    "--only-new" => Some("--only-new is not a syq cp option; use --if-exists=keep to leave existing files unchanged"),
                    "--skip-newer" => Some("--skip-newer is not a syq cp option; use --if-exists=update-if-older to keep newer destination files"),
                    "--preserve" if argv.iter().any(|arg| arg == "--preserve=-mtime")
                        || argv.windows(2).any(|args| args[0] == "--preserve" && args[1] == "-mtime") =>
                        Some("--preserve=-mtime is not a syq cp option; creating or updating file contents sets the source timestamp and cannot be disabled"),
                    "--preserve" => Some("--preserve is not a syq cp option; use --copy-metadata to select source metadata to apply, including on unchanged files"),
                    "--tcp-plain" => Some("--tcp-plain is not a syq cp option; use --no-tcp-encryption for unencrypted TCP data connections on trusted networks"),
                    "--receiver-receipt" => Some("--receiver-receipt is not a syq cp option; per-file hashes are no longer reported. Copies through an enrolled receiver always check the destination's own reports, and --results FILE saves them"),
                    _ => None,
                };
                if let Some(message) = message {
                    return command.error(error.kind(), message);
                }
            }
        }
        error
    })?;
    validate_native_copy_argument_order(&matches)?;
    let mut parsed = NativeCopyCommand::from_arg_matches(&matches)?;
    if let Some(url) = http_source_url(&parsed.copy)? {
        return parse_http_copy(parsed, &matches, url);
    }
    if parsed.copy.delegated_operands_b64 {
        decode_delegated_operands(&mut parsed.copy)?;
    }
    // Copy selectors drop a trailing slash, which would turn the marker key
    // `reports/` into the object `reports` under the pinned version.
    if matches.value_source("s3_version_id") == Some(clap::parser::ValueSource::CommandLine) {
        if let Some(path) = parsed
            .copy
            .selection
            .source
            .selectors()
            .into_iter()
            .flatten()
            .find(|path| path.as_bytes().ends_with(b"/"))
        {
            bail!(
                "--s3-version-id selects one object key; remove the trailing / from {:?}",
                path
            );
        }
    }
    let stream = selected_stream_source(&parsed.copy, sources)?;
    if parsed.copy.src_fd.is_some() || parsed.copy.as_fd.is_some() || stream.is_some() {
        return parse_descriptor_copy(parsed, &matches, stream);
    }
    let NativeCopyCommand {
        s3,
        // Options::parse reads the object-writing headers from the matches.
        s3_write: _,
        mut copy,
        remote,
        pscope,
        prune,
        prune_before,
        max_delete,
    } = parsed;
    let s3_from = copy
        .selection
        .from
        .as_deref()
        .filter(|s| s.starts_with("s3://"))
        .map(str::to_owned);
    let s3_to = copy
        .to
        .as_deref()
        .filter(|s| s.starts_with("s3://"))
        .map(str::to_owned);
    // The other endpoint of a copy with one S3 endpoint: an SSH server, which
    // then runs the copy while this machine signs its storage requests.
    let s3_server = [
        (s3_from.is_none(), copy.selection.from.as_deref()),
        (s3_to.is_none(), copy.to.as_deref()),
    ]
    .into_iter()
    .find_map(|(other, endpoint)| endpoint.filter(|_| other))
    .filter(|_| s3_from.is_some() || s3_to.is_some());
    if let Some(name) = s3_server.and_then(|endpoint| endpoint.strip_prefix('@')) {
        bail!("S3 copies cannot use receiving machine @{name}; run syq on that machine to copy between it and the bucket");
    }
    let s3_options = crate::s3::Options::parse_between_with_env(
        s3,
        s3_from.as_deref(),
        s3_to.as_deref(),
        &matches,
        s3_server.is_some(),
        env,
    )?;
    if s3_options.is_some() {
        if s3_server.is_some() && (copy.mapping.is_some() || copy.stream_mapping_fd.is_some()) {
            bail!("--mapping and --stream-mapping-fd are not supported for copies between an SSH server and S3; run syq on the server for those");
        }
        if s3_from.is_some() {
            copy.selection.from = None;
        }
        if s3_to.is_some() {
            copy.to = None;
        }
    }
    let mapping = copy.mapping.take();
    let results = copy.results_output.results.take();
    let results_fd = copy.results_output.results_fd.take();
    validate_native_results_fd(results_fd)?;
    let mut locations = if mapping.is_some() {
        let has_selectors = copy
            .selection
            .source
            .selectors()
            .iter()
            .any(|values| !values.is_empty());
        if has_selectors {
            bail!("--mapping replaces source selectors; do not combine them");
        }
        let endpoint = parse_native_endpoint(copy.selection.from.as_deref())?;
        // The manifest is the selection; its entries resolve against this root.
        vec![Location::native(
            endpoint,
            b".".to_vec(),
            SourceSelection::Contents,
        )]
    } else {
        lower_native_selection(&copy.selection, &matches)?
    };

    if s3_options
        .as_ref()
        .is_some_and(|s| s.source_version.is_some())
    {
        anyhow::ensure!(
            mapping.is_none() && copy.stream_mapping_fd.is_none() && locations.len() == 1
                && !matches!(locations[0].selection, SourceSelection::Contents | SourceSelection::Directory),
            "--s3-version-id requires one exact S3 source object; prefixes, multiple keys and mappings are unsupported"
        );
    }

    let chosen = PLACEMENT_OPTIONS
        .iter()
        .zip(copy.placements_mut())
        .find_map(|(option, path)| {
            path.take()
                .map(|path| (path, option.placement, option.existence))
        });
    let (target, placement, existence) = match chosen {
        Some((path, placement, existence)) => (Some(path), placement, existence),
        None if prune || prune_before => bail!(
            "{} requires an explicit placement, such as --into DIR",
            if prune_before { "--prune-before" } else { "--prune" }
        ),
        None if copy.to.is_some() || copy.selection.from.is_some() || s3_options.is_some() => {
            (Some(OsString::from(".")), Placement::Into, Existence::Any)
        }
        None => bail!(
            "local-only syq cp requires one of --into, --into-new, --into-existing, --as, --as-new, or --as-existing"
        ),
    };
    if placement == Placement::As && mapping.is_some() {
        bail!("--as conflicts with --mapping: each entry's dst is its own --as");
    }
    if placement == Placement::As && (locations.len() != 1 || locations[0].copies_contents()) {
        bail!("--as, --as-new, and --as-existing require exactly one ordinary source object");
    }
    if placement == Placement::Into {
        for source in locations.iter().filter(|source| !source.copies_contents()) {
            if native_basename(&source.path).is_none() {
                bail!(
                    "named source {:?} has no target basename; use --srcs-in to select directory contents",
                    String::from_utf8_lossy(&source.path)
                );
            }
        }
    }
    let target = match target {
        Some(target) => {
            let target = trim_native_trailing_slashes(target.into_vec());
            if target.is_empty() {
                bail!("target paths may not be empty");
            }
            Some(target)
        }
        None => None,
    };
    let target = target.expect("copy placement parsed with a target");
    let target_endpoint = parse_native_endpoint(copy.to.as_deref())?;
    locations.push(Location::native(
        target_endpoint,
        target,
        SourceSelection::Named,
    ));

    let mut args = native_engine_defaults();
    args.s3 = s3_options;
    args.interface = Interface::NativeCp;
    args.placement = placement;
    args.target_existence = existence;
    args.locations = locations;
    args.delete = prune || prune_before;
    args.prune_before = prune_before;
    args.max_delete = max_delete;
    args.native_mapping = mapping.map(OsStringExt::into_vec);
    args.stream_mapping_fd = copy.stream_mapping_fd;
    args.stream_concurrency = usize::from(copy.stream_concurrency.unwrap_or(4));
    args.stream_preserve_times = copy
        .operational
        .copy_metadata
        .iter()
        .rev()
        .find_map(|p| match p {
            NativeCopyMetadata::Mtime => Some(true),
            _ => None,
        })
        .unwrap_or(false);
    if let Some(fd) = args.stream_mapping_fd {
        anyhow::ensure!(
            fd > 2 && Some(fd) != results_fd,
            "stream mapping control requires a distinct descriptor greater than 2"
        );
    }
    args.native_results = results.map(OsStringExt::into_vec);
    args.native_results_fd = results_fd;
    args.suppress_summary = copy.suppress_summary;
    args.relay_results = copy.relay_results;
    let compare_contents = copy.compare_contents;
    args.delegated = copy.delegated_operands_b64;
    args.pscope = pscope;
    args.native_source_cwd = copy.selection.source.cwd.clone().map(OsStringExt::into_vec);
    args.native_source_root = copy
        .selection
        .source
        .root
        .clone()
        .map(OsStringExt::into_vec);
    args.native_follow = copy.selection.source.follow;
    args.native_follow_src = copy.selection.source.follow_src;
    args.native_follow_dst = copy.follow_dst;
    apply_native_copy_operational(&mut args, copy.operational, &matches)?;
    apply_native_remote(&mut args, remote)?;
    if args.receiver_max_entries.is_some() || args.receiver_max_bytes.is_some() {
        // These are assertions for hostB's enrolled receiver to enforce; with
        // no such receiver in the topology, nothing would enforce them, so
        // refuse rather than let them read as local limits.
        let src_remote = args.locations.first().is_some_and(|l| l.host.is_some());
        let dst_remote = args.locations.last().is_some_and(|l| l.host.is_some());
        if !(src_remote && dst_remote) {
            bail!(
                "--receiver-max-entries and --receiver-max-bytes limit a restricted copy between two servers; they do not apply to this copy"
            );
        }
    }
    apply_internal_native_direct(&mut args, env)?;
    if args.native_results.is_some() || args.native_results_fd.is_some() {
        // Usage-lane refusals (exit 2, no stream): the contract promises a
        // terminal record for every run that gets past argument parsing, so
        // combinations that could never settle a stream stop here.
        if args.detach {
            bail!(
                "--results cannot be used with --detach because the result stream would not remain attached"
            );
        }
    }
    if args.relay_results {
        anyhow::ensure!(
            args.delegated && args.results_token.is_some(),
            "--relay-results is internal to a copy between two servers"
        );
    }
    if let Some(options) = &args.s3 {
        if args.devices {
            bail!("--copy-metadata=specials is not supported for S3 copies");
        }
        if options.route.is_server_copy()
            && (args.checksum || args.hash_or_copy || args.transfer_integrity)
        {
            bail!("S3-to-S3 copies stay server-side; content hash and verification options require reading object contents and are not supported");
        }
    }
    // After the check above: a server-side copy compares only the evidence
    // the provider stores, and reads nothing. --hash-or-copy already never
    // trusts size and time.
    args.moving = compare_contents;
    args.checksum |= compare_contents && !args.hash_or_copy;
    if let Some(options) = &args.s3 {
        let (destination, sources) = args.locations.split_last_mut().unwrap();
        match &options.route {
            crate::s3::Route::Upload => {
                destination.host = Some(format!("s3://{}", options.bucket));
            }
            crate::s3::Route::Download => {
                for source in sources {
                    source.host = Some(format!("s3://{}", options.bucket));
                }
            }
            crate::s3::Route::ServerCopy { source_bucket } => {
                destination.host = Some(format!("s3://{}", options.bucket));
                for source in sources {
                    source.host = Some(format!("s3://{source_bucket}"));
                }
            }
        }
    }
    Ok(args)
}

fn parse_native_map(argv: &[OsString]) -> Result<Args> {
    let mut full_argv = vec![OsString::from("syq map")];
    full_argv.extend_from_slice(argv);
    let matches = crate::help::filesystem(NativeMapCommand::command())
        .try_get_matches_from(full_argv)
        .unwrap_or_else(|error| crate::output::exit_with(error));
    let mut parsed = NativeMapCommand::from_arg_matches(&matches)?;

    // Keep `-C` out of selector paths so emitted `src` values stay relative
    // to it; the walk joins it back.
    let map_cwd = parsed.source.cwd.take().map(OsStringExt::into_vec);
    let map_root = parsed.source.root.take().map(OsStringExt::into_vec);
    let s3 = crate::s3::Options::parse(
        parsed.s3,
        parsed.from.as_deref().filter(|s| s.starts_with("s3://")),
        None,
        &matches,
    )?;
    let endpoint = if s3.is_some() {
        None
    } else {
        parse_native_endpoint(parsed.from.as_deref())?
    };
    if endpoint.is_none() && parsed.auth_from.is_some() {
        bail!("--auth-from requires an SSH source for map");
    }
    if endpoint.is_none()
        && (parsed.rsh.is_some() || parsed.helper.syq_path.is_some() || parsed.helper.no_bootstrap)
    {
        bail!("--rsh, --syq-path and --no-bootstrap require an SSH source");
    }
    if s3.is_some() && (parsed.source.follow || parsed.source.follow_src) {
        bail!("follow options require filesystem sources");
    }
    if s3.is_none()
        && parsed
            .include
            .contains(&crate::native_map::Field::S3LastModified)
    {
        bail!("s3_last_modified requires an S3 source");
    }
    let mut locations = lower_native_sources(&parsed.source, &matches, endpoint)?;
    for source in &mut locations {
        if source.selection != SourceSelection::Contents
            && (source.path.starts_with(b"/")
                || (s3.is_none() && source.path == b"~")
                || (s3.is_none() && source.path.starts_with(b"~/")))
        {
            bail!(
                "named syq map selector {:?} is absolute and cannot be emitted relative to its mapping source base; use -C with a relative selector",
                String::from_utf8_lossy(&source.path)
            );
        }
        validate_native_source_selector(&source.path, map_root.is_some())?;
    }
    if locations
        .iter()
        .any(|location| location.selection == SourceSelection::Contents)
        && locations.len() > 1
    {
        bail!("syq map takes --srcs-in DIR as the only selector, or any number of named selectors");
    }

    let (placement, target) = match parsed.r#as {
        Some(target) => {
            if locations.len() != 1 || locations[0].copies_contents() {
                bail!("--as requires exactly one ordinary source object");
            }
            let target = trim_native_trailing_slashes(target.into_vec());
            if target.is_empty() {
                bail!("--as target may not be empty");
            }
            crate::mapping::validate_manifest_path(&target, "--as")?;
            (Placement::As, Some(target))
        }
        None => {
            for source in locations.iter().filter(|source| !source.copies_contents()) {
                if native_basename(&source.path).is_none() {
                    bail!(
                        "named source {:?} has no target basename; use --srcs-in to select directory contents",
                        String::from_utf8_lossy(&source.path)
                    );
                }
            }
            (Placement::Into, None)
        }
    };

    let mut args = native_engine_defaults();
    args.interface = Interface::NativeMap;
    args.pscope = parsed.pscope;
    args.auth_from_explicit = parsed.auth_from.is_some();
    args.auth_from = parsed.auth_from.unwrap_or_default();
    args.placement = placement;
    args.locations = locations;
    args.native_map_cwd = map_cwd;
    args.native_map_root = map_root;
    args.native_map_target = target;
    args.native_map_include = parsed.include;
    args.expressions =
        crate::expression::Policy::compile(parsed.where_expression.as_deref(), None)?;
    args.where_expression = parsed.where_expression;
    args.rsh = parsed.rsh;
    args.syq_path = parsed.helper.syq_path;
    args.no_bootstrap = parsed.helper.no_bootstrap;
    args.s3 = s3;
    args.native_follow = parsed.source.follow;
    args.native_follow_src = parsed.source.follow_src;
    Ok(args)
}

const FIND_ABOUT: &str = "List files and directories, locally, over SSH, or in S3.\n\nWithout PATH, list everything beneath the current directory (-C sets another),\nor beneath the bucket's root on S3. A directory PATH lists what it holds; any\nother PATH lists itself. Paths print relative to the base, starting with PATH.";
const FIND_LONG_ABOUT: &str = "List files and directories, locally, over SSH, or in S3.\n\nWithout PATH, list everything beneath the current directory (-C or --root sets another), or beneath the bucket's root on S3 (-C sets a key prefix there). A directory PATH lists what it holds, not the directory itself; any other PATH lists only itself. Each path prints relative to the base, starting with PATH as given, and directories print without a trailing slash. Symlinks inside directories are listed, never followed.\n\n--where filters every entry, directories included; fields can be named without src., as in size > 1MiB. On S3, a path glob condition joined to the rest with and narrows the listing requests; path, name, extension, size, s3_last_modified, etag and storage_class come from the listing. Stored metadata and tags are read only as needed.\n\nWithout --sort, output streams as entries are found, in no particular order between directories on S3. A nonzero exit status means the listing is incomplete. Attach option values that begin with `-` with `=`, for example --ignore=-x.";
const LS_ABOUT: &str = "List the entries directly in a directory: syq find --depth 1.\n\nWithout PATH, list the current directory (-C sets another), or the bucket's\nroot on S3. A directory PATH lists what it holds; any other PATH lists itself.";
const LS_LONG_ABOUT: &str = "List the entries directly in a directory, locally, over SSH, or in S3. syq ls is syq find with --depth 1; --depth N lists N levels instead, and every other option works as in syq find.\n\nWithout PATH, list the current directory (-C or --root sets another), or the bucket's root on S3 (-C sets a key prefix there). A directory PATH lists what it holds; any other PATH lists only itself. Directories print without a trailing slash.\n\nAttach option values that begin with `-` with `=`, for example --ignore=-x.";

#[derive(Parser, Debug)]
#[command(
    name = "syq find",
    version,
    about = FIND_ABOUT,
    long_about = FIND_LONG_ABOUT,
    before_help = "Examples:\n  syq find src --where 'extension = \"rs\" and size > 10KiB'\n  syq find --on nas /backup --depth 2 --long\n  syq find --on s3://bucket logs --where 'path glob \"logs/2026-*/*.json\"'",
    override_usage = "syq find [OPTIONS] [PATH]..."
)]
struct NativeFindCommand {
    /// Paths to list beneath, taken literally (default: the base directory)
    #[arg(value_name = "PATH")]
    paths: Vec<OsString>,
    /// Endpoint to list ([USER@]HOST[:PORT] or s3://BUCKET); omitted means local
    #[arg(long, value_name = "ENDPOINT")]
    on: Option<String>,
    /// Resolve relative paths from DIR; on S3, a key prefix
    #[arg(short = 'C', long, value_name = "DIR", conflicts_with = "root")]
    cwd: Option<OsString>,
    /// Resolve paths inside DIR and refuse any that lead outside it
    #[arg(long, value_name = "DIR")]
    root: Option<OsString>,
    /// Follow symlinks in the paths you give, never inside directories
    #[arg(long)]
    follow: bool,
    /// Follow symlinks in the paths you give (same as --follow)
    #[arg(long)]
    follow_src: bool,
    /// List at most N levels beneath each path; direct children are level 1
    #[arg(short = 'd', long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    depth: Option<u32>,
    /// Skip paths matching a gitignore-style pattern, with everything beneath them (repeatable)
    #[arg(long = "ignore", value_name = "PATTERN")]
    ignore: Vec<String>,
    /// Read gitignore-style patterns from FILE (repeatable; applied in command-line order with --ignore)
    #[arg(long, value_name = "FILE")]
    ignore_from: Vec<OsString>,
    /// List only entries, directories included, that match an expression
    #[arg(long = "where", value_name = "EXPR")]
    where_expression: Option<String>,
    /// Sort matches by path, name, size, mtime or depth (default direction: asc)
    #[arg(long, value_name = "FIELD[:asc|desc]")]
    sort: Option<crate::native_find::Sort>,
    /// Print at most N matches across all paths
    #[arg(long, value_name = "N")]
    limit: Option<usize>,
    /// Print kind, size, modification time (UTC) and path
    #[arg(short = 'l', long, conflicts_with_all = ["json", "null"])]
    long: bool,
    /// Print one JSON object per line
    #[arg(long, conflicts_with = "null")]
    json: bool,
    /// End each path with NUL instead of a newline, keeping names exactly
    #[arg(short = '0', long, alias = "print0")]
    null: bool,
    /// JSON fields to print after path, instead of the default ones (comma-separated or repeatable)
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        value_name = "FIELD",
        requires = "json"
    )]
    include: Vec<crate::native_find::Field>,
    /// Override performance settings (normally automatic)
    #[arg(
        long = "performance-tuning",
        value_name = "KEY=VALUE,...",
        long_help = "Fix the number of simultaneous S3 listing requests, normally 32: s3-requests=N, 1..256 (larger values count as 256). s3-requests=1 lists a prefix with one request at a time, which a policy that allows listing only the prefix itself needs. Leave it unset unless you are investigating a performance problem."
    )]
    performance_tuning: Vec<String>,
    /// Remote shell command (default: ssh)
    #[arg(long, value_name = "COMMAND")]
    rsh: Option<String>,
    #[command(flatten)]
    helper: NativeRemoteHelperArgs,
    /// Whose SSH access to use: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST)
    #[arg(long, value_name = "auto|ssh|@NAME|HOST", value_parser = parse_auth_from)]
    auth_from: Option<AuthFrom>,
    /// Use the scope that `syq persist on --ephemeral` created at PATH, with its own connections and settings
    #[arg(long, value_name = "PATH")]
    pscope: Option<PathBuf>,
    #[command(flatten)]
    s3: crate::s3::Flags,
}

/// `syq find`, or `syq ls`, which is `syq find --depth 1`.
fn find_command(ls: bool) -> clap::Command {
    let command = NativeFindCommand::command().mut_arg("s3_header", |arg| {
        arg.help("Add a header before signing every S3 request (repeatable)")
    });
    let command = if ls {
        command
            .name("syq ls")
            .about(LS_ABOUT)
            .long_about(LS_LONG_ABOUT)
            .before_help(
                "Examples:\n  syq ls\n  syq ls --long photos\n  syq ls --on s3://bucket logs/2026",
            )
            .override_usage("syq ls [OPTIONS] [PATH]...")
            .mut_arg("depth", |arg| {
                arg.help("List N levels beneath each path instead of 1")
            })
    } else {
        command
    };
    crate::help::filesystem(command)
}

fn parse_native_find(argv: &[OsString], ls: bool) -> Result<Args> {
    reject_detached_dash_native_values(argv)?;
    let name = if ls { "syq ls" } else { "syq find" };
    let matches = find_command(ls)
        .try_get_matches_from(std::iter::once(OsString::from(name)).chain(argv.iter().cloned()))
        .unwrap_or_else(|error| crate::output::exit_with(error));
    let parsed = NativeFindCommand::from_arg_matches(&matches)?;
    let s3_endpoint = parsed.on.as_deref().filter(|on| on.starts_with("s3://"));
    let explicit =
        |id: &str| matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    let endpoint = if s3_endpoint.is_some() {
        None
    } else {
        parse_native_endpoint(parsed.on.as_deref())?
    };
    if endpoint.is_none()
        && (parsed.auth_from.is_some()
            || parsed.rsh.is_some()
            || parsed.helper.syq_path.is_some()
            || parsed.helper.no_bootstrap
            || parsed.pscope.is_some())
    {
        bail!("--auth-from, --rsh, --syq-path, --no-bootstrap and --pscope require an SSH endpoint (--on HOST)");
    }
    if s3_endpoint.is_none()
        && [
            "s3_endpoint",
            "s3_region",
            "s3_profile",
            "s3_header",
            "s3_retries",
        ]
        .iter()
        .any(|id| explicit(id))
    {
        bail!("S3 options require --on s3://BUCKET");
    }
    if s3_endpoint.is_some() && (parsed.follow || parsed.follow_src) {
        bail!("--follow and --follow-src require a filesystem endpoint: S3 keys have no symlinks to follow");
    }
    let tuning = if parsed.performance_tuning.is_empty() {
        None
    } else {
        if s3_endpoint.is_none() {
            bail!("--performance-tuning applies only to S3 listings (--on s3://BUCKET)");
        }
        let tuning: crate::transfer_tuning::TransferTuning = parsed
            .performance_tuning
            .join(",")
            .parse()
            .context("invalid --performance-tuning")?;
        tuning.check_route(crate::transfer_tuning::TuningRoute::S3Listing)?;
        Some(tuning)
    };
    let s3 = crate::s3::Options::parse(parsed.s3, s3_endpoint, None, &matches)?;
    let format = if parsed.long {
        crate::native_find::Format::Long
    } else if parsed.json {
        crate::native_find::Format::Json
    } else if parsed.null {
        crate::native_find::Format::Null
    } else {
        crate::native_find::Format::Plain
    };
    let follow = parsed.follow || parsed.follow_src;
    let ignore = read_ignore_inputs(
        ordered_ignore_inputs(&parsed.ignore, &parsed.ignore_from, &matches),
        if follow {
            OperatorSymlinkPolicy::FollowAll
        } else {
            OperatorSymlinkPolicy::Refuse
        },
        "--ignore-from",
    )?;
    crate::scan::build_ignore(&ignore)?;
    // Compile now to report a mistake before any listing; the walk, on
    // whichever machine runs it, compiles it again.
    let expressions =
        crate::expression::Policy::compile_listing(parsed.where_expression.as_deref())?;
    // S3 keys are always relative to the bucket or the -C prefix.
    let confined = parsed.root.is_some() && s3.is_none();
    let paths: Vec<Vec<u8>> = parsed
        .paths
        .into_iter()
        .map(OsStringExt::into_vec)
        .collect();
    for path in &paths {
        validate_native_source_selector(path, confined)?;
    }
    let options = crate::native_find::Options {
        cwd: parsed.cwd.map(OsStringExt::into_vec),
        root: parsed.root.map(OsStringExt::into_vec),
        paths,
        follow,
        depth: parsed.depth.or(ls.then_some(1)),
        sort: parsed.sort,
        limit: parsed.limit,
        ignore,
        where_expression: parsed.where_expression,
        expression_now: expressions.now,
        format,
        include: (!parsed.include.is_empty()).then_some(parsed.include),
    };
    options.check_fields(s3.is_some())?;
    let mut args = native_engine_defaults();
    args.interface = Interface::NativeFind;
    args.pscope = parsed.pscope;
    args.auth_from_explicit = parsed.auth_from.is_some();
    args.auth_from = parsed.auth_from.unwrap_or_default();
    args.locations = vec![Location::native(
        endpoint,
        b".".to_vec(),
        SourceSelection::Contents,
    )];
    if let Some(options) = &s3 {
        args.locations[0].host = Some(format!("s3://{}", options.bucket));
    }
    args.rsh = parsed.rsh;
    args.syq_path = parsed.helper.syq_path;
    args.no_bootstrap = parsed.helper.no_bootstrap;
    args.s3 = s3;
    args.tuning_options = tuning;
    args.native_follow = follow;
    args.native_find = Some(Box::new(options));
    Ok(args)
}

fn parse_native_rm(argv: &[OsString]) -> Result<Args> {
    let mut full_argv = vec![OsString::from("syq rm")];
    full_argv.extend_from_slice(argv);
    let matches =
        crate::help::filesystem(NativeRmCommand::command()).try_get_matches_from(full_argv)?;
    let parsed = NativeRmCommand::from_arg_matches(&matches)?;
    validate_native_results_fd(parsed.results_output.results_fd)?;
    let named = if parsed.any_kind {
        SourceSelection::NamedNoFollow
    } else {
        SourceSelection::File
    };
    let ordered = ordered_native_selectors(&parsed.selection.source, &matches, named);
    if ordered.is_empty() {
        bail!("syq rm needs at least one source selector");
    }
    let s3_endpoint = parsed
        .selection
        .from
        .as_deref()
        .filter(|s| s.starts_with("s3://"));
    let s3 = crate::s3::Options::parse(parsed.s3, s3_endpoint, None, &matches)?;
    if s3.is_some() && parsed.selection.source.follow_src {
        bail!("--follow-src is not supported for S3 removal; object keys have no parent symlinks");
    }
    parsed.s3_remove.validate(
        s3.is_some(),
        ordered.len(),
        &ordered.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
    )?;
    let endpoint = if s3.is_some() {
        None
    } else {
        parse_native_endpoint(parsed.selection.from.as_deref())?
    };
    if endpoint.is_none() && s3.is_none() && parsed.auth_from.is_some() {
        bail!("--auth-from requires an SSH or S3 removal endpoint");
    }
    if endpoint.is_none() && (parsed.helper.syq_path.is_some() || parsed.helper.no_bootstrap) {
        bail!("--syq-path and --no-bootstrap apply only to a remote removal endpoint");
    }
    let locations = lower_native_selectors(
        ordered,
        endpoint,
        parsed.selection.source.root.is_some(),
        s3.is_some(),
    )?;
    let mut args = native_removal_args(
        parsed.selection.source.cwd,
        parsed.selection.source.root,
        parsed.operational,
        parsed.helper,
        parsed.results_output,
        s3.clone(),
    )?;
    args.locations = locations;
    if let Some(options) = &s3 {
        for location in &mut args.locations {
            location.host = Some(format!("s3://{}", options.bucket));
        }
    }
    args.s3 = s3;
    args.s3_remove = parsed.s3_remove;
    args.auth_from_explicit = parsed.auth_from.is_some();
    args.auth_from = parsed.auth_from.unwrap_or_default();
    args.native_follow = parsed.selection.source.follow;
    args.native_follow_src = parsed.selection.source.follow_src;
    args.pscope = parsed.pscope;
    if let Some(fd) = parsed.move_fd {
        if fd <= 2 {
            bail!("--move-fd must be above 2");
        }
        if args.s3_remove.s3_all_versions || args.s3_remove.s3_version_id.is_some() {
            bail!("--move-fd removes current objects only");
        }
    }
    args.move_fd = parsed.move_fd;
    Ok(args)
}

// Keep common engine settings shared while each command retains its own
// selection syntax and validation order.
fn native_removal_args(
    cwd: Option<OsString>,
    root: Option<OsString>,
    operational: NativeOperationalArgs,
    helper: NativeRemoteHelperArgs,
    results: NativeResultsArgs,
    s3: Option<crate::s3::Options>,
) -> Result<Args> {
    let mut args = native_engine_defaults();
    args.s3 = s3;
    args.interface = Interface::NativeRm;
    args.rm = true;
    args.native_rm_cwd = cwd.map(OsStringExt::into_vec);
    args.native_rm_root = root.map(OsStringExt::into_vec);
    args.native_results = results.results.map(OsStringExt::into_vec);
    args.native_results_fd = results.results_fd;
    args.syq_path = helper.syq_path;
    args.no_bootstrap = helper.no_bootstrap;
    apply_native_operational(&mut args, operational);
    args.apply_advanced()?;
    Ok(args)
}

fn validate_native_results_fd(results_fd: Option<i32>) -> Result<()> {
    if results_fd.is_some_and(|fd| fd <= 2) {
        bail!(
            "--results-fd needs a descriptor above 2 (0-2 are stdin, stdout, and stderr); open one in the caller, e.g. --results-fd 3 3>run.ndjson"
        );
    }
    Ok(())
}

fn lower_native_selection(
    parsed: &NativeSelectionArgs,
    matches: &clap::ArgMatches,
) -> Result<Vec<Location>> {
    let endpoint = parse_native_endpoint(parsed.from.as_deref())?;
    lower_native_sources(&parsed.source, matches, endpoint)
}

fn lower_native_sources(
    parsed: &NativeSourceArgs,
    matches: &clap::ArgMatches,
    endpoint: Option<NativeEndpoint>,
) -> Result<Vec<Location>> {
    let ordered = ordered_native_selectors(parsed, matches, SourceSelection::NamedNoFollow);
    if ordered.is_empty() {
        bail!("native operations need at least one source selector");
    }
    lower_native_selectors(ordered, endpoint, parsed.root.is_some(), false)
}

/// The selected paths in command-line order, with what each selects; a
/// named object selects `named`.
fn ordered_native_selectors(
    parsed: &NativeSourceArgs,
    matches: &clap::ArgMatches,
    named: SourceSelection,
) -> Vec<(SourceSelection, OsString)> {
    let mut ordered: Vec<(usize, SourceSelection, OsString)> = Vec::new();
    for (selector, paths) in SOURCE_SELECTORS.iter().zip(parsed.selectors()) {
        if let Some(indices) = matches.indices_of(selector.id) {
            let selection = selector.selection.unwrap_or(named);
            ordered.extend(
                indices
                    .zip(paths.iter().cloned())
                    .map(|(index, path)| (index, selection, path)),
            );
        }
    }
    ordered.sort_by_key(|(index, _, _)| *index);
    ordered
        .into_iter()
        .map(|(_, selection, path)| (selection, path))
        .collect()
}

/// Validate selected paths and make them locations. `s3_keys` keeps a
/// trailing slash: an S3 marker key ends in one, and its identity matters
/// for explicit version deletion and non-directory validation.
fn lower_native_selectors(
    ordered: Vec<(SourceSelection, OsString)>,
    endpoint: Option<NativeEndpoint>,
    confined: bool,
    s3_keys: bool,
) -> Result<Vec<Location>> {
    ordered
        .into_iter()
        .map(|(selection, path)| {
            let path = if s3_keys {
                path.into_vec()
            } else {
                trim_native_trailing_slashes(path.into_vec())
            };
            validate_native_source_selector(&path, confined)?;
            Ok(if s3_keys {
                let mut location = Location::native(endpoint.clone(), path.clone(), selection);
                location.path = path;
                location
            } else {
                Location::native(endpoint.clone(), path, selection)
            })
        })
        .collect()
}

fn native_engine_defaults() -> Args {
    let mut args = Args::try_parse_from(["syq rsync", "source", "destination"])
        .expect("internal rsync defaults must parse");
    args.paths.clear();
    // The initial native copy policy is intentionally the equivalent of -rlt.
    args.recursive = true;
    args.links = true;
    args.times = true;
    args
}

fn apply_native_operational(args: &mut Args, operational: NativeOperationalArgs) {
    args.dry_run = operational.dry_run;
    args.verbose = operational.verbose;
    args.quiet = operational.quiet;
    args.performance_tuning = operational.performance_tuning;
    args.progress = operational.progress;
    args.no_progress = operational.no_progress;
}

#[cfg(test)]
mod native_sdk_inventory_tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(serde::Deserialize)]
    struct Inventory {
        schema: u64,
        commands: BTreeMap<String, CommandInventory>,
    }

    #[derive(serde::Deserialize)]
    struct CommandInventory {
        sdk: String,
        python: Vec<String>,
        internal: Vec<String>,
        aliases: BTreeMap<String, String>,
        raw_only: Vec<String>,
        follow_up: Vec<String>,
    }

    fn long_options(command: clap::Command) -> BTreeSet<String> {
        command
            .get_arguments()
            .filter_map(|argument| argument.get_long().map(str::to_owned))
            .collect()
    }

    #[test]
    fn every_native_option_has_an_sdk_disposition() {
        let inventory: Inventory =
            serde_json::from_str(include_str!("../sdk/python/native-api.json"))
                .expect("Python native API inventory is valid JSON");
        assert_eq!(inventory.schema, 1);
        let commands = [
            ("cp", NativeCopyCommand::command()),
            ("rm", NativeRmCommand::command()),
            ("clean-partials", CleanPartialsCommand::command()),
            ("map", NativeMapCommand::command()),
            ("find", NativeFindCommand::command()),
            ("ls", NativeFindCommand::command()),
        ];
        assert_eq!(
            inventory.commands.keys().cloned().collect::<BTreeSet<_>>(),
            commands
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .collect(),
            "classify every native command in sdk/python/native-api.json"
        );
        for (name, command) in commands {
            let classified = inventory.commands.get(name).unwrap();
            assert!(
                matches!(classified.sdk.as_str(), "python" | "raw_only" | "follow_up"),
                "{name} has an invalid SDK disposition"
            );
            let mut declared = BTreeSet::new();
            for option in classified
                .python
                .iter()
                .chain(&classified.internal)
                .chain(classified.aliases.keys())
                .chain(&classified.raw_only)
                .chain(&classified.follow_up)
            {
                assert!(
                    declared.insert(option.clone()),
                    "{name} option --{option} has more than one SDK disposition"
                );
            }
            assert_eq!(
                declared,
                long_options(command),
                "update sdk/python/native-api.json whenever the native CLI changes"
            );
        }
    }
}

fn apply_native_copy_operational(
    args: &mut Args,
    operational: NativeCopyOperationalArgs,
    matches: &clap::ArgMatches,
) -> Result<()> {
    let NativeCopyOperationalArgs {
        common,
        hash,
        snapshots,
        hash_or_copy,
        transfer_strategy,
        where_expression,
        copy_if,
        if_exists,
        existing,
        no_compress,
        integrity_checking_arg,
        resource_limits_arg,
        stats,
        ignore,
        ignore_from,
        copy_metadata,
        widen_dirs,
        open_noatime,
        sparse,
        in_place,
        inplace,
        receiver_max_entries,
        receiver_max_bytes,
    } = operational;
    anyhow::ensure!(
        !inplace,
        "--inplace is no longer supported: use --in-place=new, which writes only new files in place and replaces existing files through a staging file, or --in-place=update, which also updates existing files in place, as --inplace did, where syq can vouch for them"
    );
    let inplace = in_place.is_some();
    args.in_place_update = in_place == Some(InPlace::Update);
    args.expressions =
        crate::expression::Policy::compile(where_expression.as_deref(), copy_if.as_deref())?;
    args.where_expression = where_expression;
    args.copy_if = copy_if;
    args.receiver_max_entries = receiver_max_entries;
    args.receiver_max_bytes = receiver_max_bytes.as_deref().map(parse_size).transpose()?;
    args.snapshots = snapshots;
    if args.snapshots.enabled() {
        anyhow::ensure!(
            args.snapshots.link_dest.len() <= 20,
            "--link-dest accepts at most 20 directories"
        );
        anyhow::ensure!(
            !args.snapshots.dedupe || cfg!(target_os = "linux"),
            "--dedupe requires Linux"
        );
        anyhow::ensure!(
            args.s3.is_none() && args.descriptor_copy.is_none() && args.stream_mapping_fd.is_none()
                && args.locations.last().is_some_and(|location| !location.is_remote()),
            "--link-dest and --dedupe require a named filesystem source and a local filesystem destination"
        );
    }
    args.checksum = hash;
    args.hash_or_copy = hash_or_copy;
    args.transfer_strategy = transfer_strategy;
    args.if_exists = Some(if_exists);
    args.ignore_existing = if_exists == IfExists::Keep;
    anyhow::ensure!(
        !(existing && if_exists == IfExists::Keep),
        "--only-existing cannot combine with --if-exists=keep"
    );
    args.existing = existing;
    args.update = if_exists == IfExists::UpdateIfOlder;
    args.no_compress = no_compress;
    if no_compress {
        args.compress = false;
    }
    args.integrity_checking_arg = integrity_checking_arg;
    args.resource_limits_arg = resource_limits_arg;
    args.stats = stats;
    args.pending_ignore_inputs = ordered_ignore_inputs(&ignore, &ignore_from, matches);
    args.ignore = ignore;
    args.ignore_from = ignore_from;
    anyhow::ensure!(
        !inplace || !matches!(if_exists, IfExists::Keep | IfExists::UpdateIfOlder),
        "--in-place cannot combine with --if-exists=keep or --if-exists=update-if-older"
    );
    args.inplace = inplace;
    args.widen_dirs = widen_dirs;
    args.open_noatime = open_noatime;
    args.sparse = sparse;
    for attribute in copy_metadata {
        match attribute {
            NativeCopyMetadata::Mtime => {
                args.times = true;
                args.copy_mtime_metadata = true;
            }
            NativeCopyMetadata::Permissions => args.perms = true,
            NativeCopyMetadata::Ownership => {
                args.owner = true;
                args.group = true;
            }
            NativeCopyMetadata::Specials => args.devices = true,
            NativeCopyMetadata::Hardlinks => args.hardlinks = true,
            NativeCopyMetadata::Acls => {
                args.acls = true;
                args.perms = true;
            }
            NativeCopyMetadata::Xattrs => args.xattrs = true,
            NativeCopyMetadata::Atimes => args.atimes = 1,
            NativeCopyMetadata::Crtimes => args.crtimes = true,
            NativeCopyMetadata::ContentType => args.s3_metadata.content_type = true,
            NativeCopyMetadata::ContentEncoding => args.s3_metadata.content_encoding = true,
            NativeCopyMetadata::ContentLanguage => args.s3_metadata.content_language = true,
            NativeCopyMetadata::ContentDisposition => args.s3_metadata.content_disposition = true,
            NativeCopyMetadata::CacheControl => args.s3_metadata.cache_control = true,
            NativeCopyMetadata::Expires => args.s3_metadata.expires = true,
            NativeCopyMetadata::WebsiteRedirect => args.s3_metadata.website_redirect = true,
            NativeCopyMetadata::UserMetadata => args.s3_metadata.user_metadata = true,
            NativeCopyMetadata::Tags => args.s3_metadata.tags = true,
            NativeCopyMetadata::StorageClass => args.s3_metadata.storage_class = true,
        }
    }
    if args.s3_metadata.active()
        && (!args.s3.as_ref().is_some_and(|s3| s3.route.is_server_copy())
            || args.descriptor_copy.is_some()
            || args.stream_mapping_fd.is_some())
    {
        bail!("S3 content headers, user-metadata, tags and storage-class selections require named S3-to-S3 copies");
    }
    if (args.hardlinks
        || args.acls
        || args.xattrs
        || args.atimes > 0
        || args.crtimes
        || args.open_noatime
        || args.sparse)
        && (args.descriptor_copy.is_some() || args.stream_mapping_fd.is_some() || args.s3.is_some())
    {
        bail!("hardlink, ACL, xattr, access-time and birth-time preservation, no-atime reads and sparse allocation require named filesystem sources and destinations; descriptors, streams, and S3 are unsupported");
    }
    apply_native_operational(args, common);
    args.apply_advanced()?;
    Ok(())
}

fn apply_native_remote(args: &mut Args, remote: NativeRemoteArgs) -> Result<()> {
    if remote.rsh.is_some() && remote.peer_auth != PeerAuth::Restricted {
        bail!("--peer-auth cannot be combined with --rsh; the remote shell command owns SSH and agent policy");
    }
    if remote.detach && matches!(remote.peer_auth, PeerAuth::Broker | PeerAuth::FullAgent) {
        bail!(
            "--detach cannot be combined with --peer-auth broker or full-agent; a brokered or forwarded agent exists only while syq stays attached"
        );
    }
    args.auth_from_explicit = remote.auth_from.is_some();
    args.auth_from = remote.auth_from.unwrap_or_default();
    args.coordinate_at = remote.coordinate_at;
    args.rsh = remote.rsh;
    args.syq_path = remote.helper.syq_path;
    args.no_bootstrap = remote.helper.no_bootstrap;
    args.no_tcp_encryption = remote.no_tcp_encryption;
    args.check_unencrypted_tcp();
    args.no_tcp = remote.no_tcp;
    crate::conn::parse_ports(&remote.tcp_ports)?;
    args.tcp_ports = remote.tcp_ports;
    args.tcp_congestion = remote.tcp_congestion;
    args.detach = remote.detach;
    args.peer_auth = remote.peer_auth;
    Ok(())
}

/// Direct remote-to-remote execution needs a few automatically derived engine
/// controls on the source host. Keep them out of the native command grammar:
/// they are carried by the internal launcher environment, so public native
/// parsing remains the strict allowlist above.
fn apply_internal_native_direct(
    args: &mut Args,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<()> {
    let utf8 = |name: &str| -> Result<Option<String>> {
        env(name)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("{name} is not valid UTF-8"))
            })
            .transpose()
    };
    args.results_token = utf8(crate::destination_results::relay::TOKEN_ENV)?;
    if let Some(token) = &args.results_token {
        anyhow::ensure!(
            crate::destination_results::relay::valid_token(token),
            "invalid internal results token"
        );
    }
    args.receiver_known_hosts = utf8(crate::remote_to_remote::RECEIVER_KNOWN_HOSTS)?;
    args.entry_key_stdin = utf8(crate::remote_to_remote::ENTRY_KEY_STDIN)?
        .map(|bytes| {
            bytes
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid internal entry key length"))
        })
        .transpose()?;
    args.directive_stdin = utf8(crate::remote_to_remote::DIRECTIVE_STDIN)?
        .map(|bytes| {
            bytes
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid internal directive length"))
        })
        .transpose()?;
    args.plan_source_host = utf8("SYQ_INTERNAL_NATIVE_PLAN_SOURCE_HOST")?;
    if args.delegated {
        args.max_delete_from_approver |=
            utf8(crate::remote_to_remote::MAX_DELETE_FROM_APPROVER)?.as_deref() == Some("1");
    }
    if args.delegated {
        args.storage_signing = utf8(crate::s3::authorization::started::SIGNING_ENV)?;
    }
    args.requester_stdin = utf8(crate::remote_to_remote::REQUESTER_STDIN)?
        .map(|bytes| {
            bytes
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid internal requester input length"))
        })
        .transpose()?;
    if let Some(width) = utf8("SYQ_INTERNAL_NATIVE_PROGRESS_WIDTH")? {
        args.width = Some(
            width
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid internal native progress width"))?,
        );
        args.progress = true;
    }
    Ok(())
}

fn trim_native_trailing_slashes(mut path: Vec<u8>) -> Vec<u8> {
    while path.len() > 1 && path.ends_with(b"/") {
        path.pop();
    }
    path
}

pub(crate) fn validate_native_source_selector(path: &[u8], confined: bool) -> Result<()> {
    if path.is_empty() {
        bail!("source selectors may not be empty");
    }
    if confined && (path.starts_with(b"/") || path == b"~" || path.starts_with(b"~/")) {
        bail!(
            "source selector {:?} beneath --root must be relative",
            String::from_utf8_lossy(path)
        );
    }
    if path.contains(&0) {
        bail!("source selector contains NUL");
    }
    Ok(())
}

pub(crate) fn native_basename(path: &[u8]) -> Option<&[u8]> {
    let name = path.rsplit(|byte| *byte == b'/').next()?;
    (!name.is_empty() && name != b"." && name != b"..").then_some(name)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NativeEndpoint {
    pub(crate) user: Option<String>,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
}

impl NativeEndpoint {
    /// `[user@]host[:port]`, as [`endpoint_label`] spells it.
    pub(crate) fn label(&self) -> String {
        endpoint_label(self.user.as_deref(), &self.host, self.port)
    }
}

/// `[user@]host[:port]`, with a host that contains `:` (an IPv6 address) in
/// brackets: the spelling `parse_native_endpoint` reads back.
pub(crate) fn endpoint_label(user: Option<&str>, host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let endpoint = match user {
        Some(user) => format!("{user}@{host}"),
        None => host,
    };
    match port {
        Some(port) => format!("{endpoint}:{port}"),
        None => endpoint,
    }
}

pub(crate) fn parse_native_endpoint(spec: Option<&str>) -> Result<Option<NativeEndpoint>> {
    let Some(spec) = spec else {
        return Ok(None);
    };
    if let Some(name) = spec.strip_prefix('@') {
        crate::destination::validate_name(name)?;
        return Ok(Some(NativeEndpoint {
            user: None,
            host: spec.to_owned(),
            port: None,
        }));
    }
    let (user, authority) = match spec.rsplit_once('@') {
        Some((user, authority)) if !user.is_empty() => (Some(user.to_string()), authority),
        Some(_) => bail!("empty user in endpoint {spec:?}"),
        None => (None, spec),
    };
    if user.as_deref().is_some_and(|user| {
        user.bytes()
            .any(|byte| byte == 0 || byte.is_ascii_whitespace() || matches!(byte, b'/' | b'@'))
    }) {
        bail!("invalid user in endpoint {spec:?}");
    }
    let parse_port = |value: &str| -> Result<u16> {
        let port = value
            .parse::<u16>()
            .map_err(|_| {
                anyhow::anyhow!(
                    "invalid SSH port in endpoint {spec:?}; pass paths separately with --cwd and source/placement arguments"
                )
            })?;
        if port == 0 {
            bail!("SSH port in endpoint {spec:?} must be between 1 and 65535");
        }
        Ok(port)
    };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("mismatched brackets in endpoint {spec:?}"))?;
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else if let Some(value) = suffix.strip_prefix(':') {
            Some(parse_port(value)?)
        } else {
            bail!("unexpected text after bracketed host in endpoint {spec:?}");
        };
        (host, port)
    } else if let Some((host, value)) = authority.rsplit_once(':') {
        if host.contains(':') {
            bail!("IPv6 host in endpoint {spec:?} must be enclosed in brackets");
        }
        (host, Some(parse_port(value)?))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        bail!("empty host in endpoint {spec:?}");
    }
    if host.starts_with('-') {
        bail!("host in endpoint {spec:?} must not start with a dash");
    }
    if host
        .bytes()
        .any(|byte| byte == 0 || byte.is_ascii_whitespace() || matches!(byte, b'/' | b'[' | b']'))
    {
        bail!("invalid host in endpoint {spec:?}; pass paths separately with --cwd and source/placement arguments");
    }
    Ok(Some(NativeEndpoint {
        user,
        host: host.to_string(),
        port,
    }))
}

/// Read a --files-from list: one path per line (or NUL-separated with --from0),
/// relative to the source root. Blank entries and entries starting with `#` or
/// `;` are dropped; `.` and empty components (so leading `/`, `./`, trailing
/// `/`, `a//b`) are removed; `..` components and entries naming the root itself
/// are rejected.
fn read_files_from(
    file: &OsStr,
    nul: bool,
    symlink_policy: OperatorSymlinkPolicy,
) -> Result<Vec<Vec<u8>>> {
    use std::io::BufReader;
    if file.as_bytes() == b"-" {
        read_files_from_reader(BufReader::new(std::io::stdin()), nul)
    } else {
        let input = crate::fsops::open_operator_file_read(file.as_bytes(), symlink_policy)
            .map_err(|error| {
                anyhow::anyhow!(
                    "--files-from {}: {error}",
                    std::path::Path::new(file).display()
                )
            })?;
        read_files_from_reader_named(BufReader::new(input), nul, Some(std::path::Path::new(file)))
    }
}

fn read_files_from_reader(input: impl std::io::BufRead, nul: bool) -> Result<Vec<Vec<u8>>> {
    read_files_from_reader_named(input, nul, None)
}

fn read_files_from_reader_named(
    mut input: impl std::io::BufRead,
    nul: bool,
    file: Option<&std::path::Path>,
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut item = Vec::new();
    let separator = if nul { 0 } else { b'\n' };
    loop {
        item.clear();
        let read = input
            .read_until(separator, &mut item)
            .map_err(|error| match file {
                Some(file) => anyhow::anyhow!("--files-from {}: {error}", file.display()),
                None => anyhow::anyhow!(error),
            })?;
        if read == 0 {
            break;
        }
        if item.last() == Some(&separator) {
            item.pop();
        }
        if !nul && item.last() == Some(&b'\r') {
            item.pop();
        }
        // rsync treats these prefixes as comments in both line and NUL modes.
        // A literal name remains selectable by spelling it as `./#name` or
        // `./;name`.
        if item.is_empty() || matches!(item.first(), Some(b'#' | b';')) {
            continue;
        }
        if item.contains(&0) {
            bail!(
                "--files-from: {:?} contains a NUL byte (is this a --from0 list?)",
                String::from_utf8_lossy(&item)
            );
        }
        // Drop `.` and empty components (`a/./b`, `a//b` -> `a/b`) so one path
        // has one spelling and the planner never schedules a file twice.
        let mut normalized = Vec::with_capacity(item.len());
        for component in item.split(|&byte| byte == b'/') {
            if component == b".." {
                bail!(
                    "--files-from: {:?} contains a `..` component",
                    String::from_utf8_lossy(&item)
                );
            }
            if component.is_empty() || component == b"." {
                continue;
            }
            if !normalized.is_empty() {
                normalized.push(b'/');
            }
            normalized.extend_from_slice(component);
        }
        if normalized.is_empty() {
            bail!(
                "--files-from: {:?} names the source root itself",
                String::from_utf8_lossy(&item)
            );
        }
        out.push(normalized);
    }
    Ok(out)
}

/// Common rsync flags syq deliberately doesn't implement get a one-line
/// explanation instead of clap's generic "unexpected argument", so pasting an
/// rsync command tells you exactly what to change. Flags syq *does* accept
/// (including the compatibility no-ops) are not listed here; genuinely unknown
/// flags fall through to clap. No translation is performed.
fn reject_unsupported_rsync_flags(argv: &[OsString]) -> Result<()> {
    // Options that consume a following, separate token as their value — skip
    // that token so a value like `-e 'ssh ...'` is never mistaken for a flag.
    let value_long = [
        "--rsh",
        "--syq-ignore",
        "--syq-ignore-from",
        "--resource-limits",
        "--block-size",
        "--performance-tuning",
        "--integrity-checking",
        "--max-size",
        "--min-size",
        "--files-from",
        "--max-delete",
        "--syq-tcp-ports",
        "--syq-tcp-congestion",
        "--rsync-path",
        "--exclude",
        "--include",
        "--exclude-from",
        "--include-from",
        "--filter",
    ];
    let mut skip_next = false;
    for raw in argv {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(tok) = raw.to_str() else {
            // Raw-byte values for local control-file options are accepted;
            // clap still rejects a non-UTF-8 value for every String field.
            continue;
        };
        if tok == "--" {
            break; // end of options; the rest are paths
        }
        if value_long.contains(&tok) || matches!(tok, "-e" | "-B" | "-f") {
            skip_next = true;
            continue;
        }
        if let Some(msg) = unsupported_message(tok) {
            bail!("{msg}");
        }
    }
    Ok(())
}

pub(crate) fn parse_tcp_congestion(value: &str) -> std::result::Result<String, String> {
    // Linux's TCP_CA_NAME_MAX is 16 including the terminating NUL. Keep this
    // validation platform-independent so a forwarded command fails the same
    // way on every coordinator. The kernel otherwise looks up the registered
    // name exactly, without imposing a character whitelist.
    if value.is_empty() {
        return Err("congestion-control algorithm cannot be empty".into());
    }
    if value.len() >= 16 {
        return Err("congestion-control algorithm must be at most 15 bytes".into());
    }
    Ok(value.to_string())
}

fn unsupported_message(tok: &str) -> Option<String> {
    if let Some(long) = tok.strip_prefix("--") {
        return message_for_long(long.split('=').next().unwrap_or(long)).map(str::to_string);
    }
    if let Some(cluster) = tok.strip_prefix('-') {
        // Bundled short flags (e.g. `-auHz`): stop at the first value-taking
        // short, since everything after it is that option's value.
        for c in cluster.chars() {
            if matches!(c, 'e' | 'B' | 'f') {
                break;
            }
            if let Some(m) = message_for_short(c) {
                return Some(m.to_string());
            }
        }
    }
    None
}

const PER_DIRECTORY_FILTER_MSG: &str = "syq does not implement per-directory filter files (-F, -C/--cvs-exclude); use --exclude-from FILE or --filter 'merge FILE' for one rules file.";
const DELETE_MSG: &str = "syq deletes only after the transfer (--delete; --delete-after and --delete-delay are synonyms); --delete-before, --delete-during and --force are not supported.";
const SOURCE_LINK_TRAVERSAL_MSG: &str = "syq does not implement rsync's source descendant-link traversal (-L/--copy-links, --copy-unsafe-links, or -k/--copy-dirlinks); -l copies symlinks as symlinks, and --insecure-links does not enable these modes.";
const DESTINATION_LINK_TRAVERSAL_MSG: &str = "syq does not implement -K/--keep-dirlinks because it follows existing destination directory symlinks; syq refuses to copy a directory onto an in-tree symlink.";

fn message_for_long(base: &str) -> Option<&'static str> {
    Some(match base {
        "cvs-exclude" => PER_DIRECTORY_FILTER_MSG,
        "no-implied-dirs" => {
            "syq does not implement --no-implied-dirs; -R always creates the directories leading to each kept path."
        }
        "force" => DELETE_MSG,
        _ if base.starts_with("delete-")
            && !matches!(base, "delete-after" | "delete-delay" | "delete-excluded") =>
        {
            DELETE_MSG
        }
        "one-file-system" => "syq does not implement -x/--one-file-system.",
        "copy-links" | "copy-unsafe-links" | "copy-dirlinks" => SOURCE_LINK_TRAVERSAL_MSG,
        "keep-dirlinks" => DESTINATION_LINK_TRAVERSAL_MSG,
        "safe-links" => {
            "syq does not implement --safe-links; selected symlinks are preserved without classifying whether their targets leave the transfer tree."
        }
        "munge-links" => {
            "syq does not implement --munge-links; selected symlink target bytes are preserved unchanged."
        }
        "link-dest" | "compare-dest" | "copy-dest" => {
            "syq does not implement --link-dest/--compare-dest/--copy-dest."
        }
        "syq-tcp-plain" => {
            "--syq-tcp-plain is not a syq rsync option; use --syq-no-tcp-encryption for unencrypted TCP data connections on trusted networks."
        }
        _ => return None,
    })
}

fn message_for_short(c: char) -> Option<&'static str> {
    message_for_long(match c {
        'H' => "hard-links",
        'x' => "one-file-system",
        'L' => "copy-links",
        'k' => "copy-dirlinks",
        'K' => "keep-dirlinks",
        'C' | 'F' => "cvs-exclude",
        _ => return None,
    })
}

fn parse_rsync_block_size(value: &str) -> std::result::Result<u64, String> {
    crate::transfer_tuning::parse_comparison_block_size(value, None)
        .map_err(|error| format!("{error:#}"))
}

/// Parse a whole-number duration with an optional `s`, `m`, or `h` suffix
fn parse_max_delete(value: &str) -> std::result::Result<u64, String> {
    if value == "-1" {
        // Rsync documents -1 as the backward-compatible spelling of its
        // no-deletion max-delete mode. Internally that is the same budget as 0.
        return Ok(0);
    }
    value
        .parse()
        .map_err(|_| "must be a non-negative integer or -1".to_string())
}

pub use syq_tune::parse_size;

pub(crate) mod mv;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
pub struct Location {
    pub user: Option<String>,
    pub host: Option<String>,
    /// Explicit native endpoint SSH port. Rsync-shaped operands leave this to
    /// ssh_config and therefore store no override here.
    pub port: Option<u16>,
    /// Path as given (may be relative to the remote home).
    pub path: Vec<u8>,
    pub selection: SourceSelection,
}

impl Location {
    pub fn parse(s: &str) -> Result<Location> {
        // rsync rules: a colon before the first slash means remote,
        // unless the path starts with "/" or "./".
        let remote_split = if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") {
            None
        } else {
            let colon = s.find(':');
            let slash = s.find('/');
            match (colon, slash) {
                (Some(c), Some(sl)) if sl < c => None,
                (Some(c), _) => Some(c),
                (None, _) => None,
            }
        };
        let Some(c) = remote_split else {
            return Ok(Location {
                user: None,
                host: None,
                port: None,
                path: s.as_bytes().to_vec(),
                selection: SourceSelection::Rsync,
            });
        };
        let (hostpart, path) = (&s[..c], &s[c + 1..]);
        if path.starts_with(':') {
            bail!("rsync daemon syntax ({s}) is not supported");
        }
        let (user, host) = match hostpart.rsplit_once('@') {
            Some(("", _)) => bail!("empty user in {s:?}"),
            Some((u, h)) => (Some(u.to_string()), h),
            None => (None, hostpart),
        };
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if host.is_empty() {
            bail!("empty host in {s:?}");
        }
        if host.starts_with('-') {
            bail!("host in {s:?} must not start with a dash");
        }
        let path = if path.is_empty() {
            b".".to_vec()
        } else {
            path.as_bytes().to_vec()
        };
        Ok(Location {
            user,
            host: Some(host),
            port: None,
            path,
            selection: SourceSelection::Rsync,
        })
    }

    fn native(
        endpoint: Option<NativeEndpoint>,
        mut path: Vec<u8>,
        selection: SourceSelection,
    ) -> Location {
        while path.len() > 1 && path.ends_with(b"/") {
            path.pop();
        }
        let (user, host, port) = endpoint
            .map(|endpoint| (endpoint.user, Some(endpoint.host), endpoint.port))
            .unwrap_or((None, None, None));
        Location {
            user,
            host,
            port,
            path,
            selection,
        }
    }

    pub fn is_remote(&self) -> bool {
        self.host.is_some()
    }

    /// Whether this names a host reached over SSH, rather than a receiving
    /// machine (`@NAME`) or a bucket.
    pub(crate) fn is_ssh_server(&self) -> bool {
        self.host
            .as_deref()
            .is_some_and(|host| !host.starts_with('@') && !host.starts_with("s3://"))
    }

    /// rsync trailing-slash semantics: "copy the contents" rather than the dir.
    pub fn copies_contents(&self) -> bool {
        match self.selection {
            SourceSelection::Contents => true,
            SourceSelection::Named
            | SourceSelection::NamedNoFollow
            | SourceSelection::File
            | SourceSelection::Directory => false,
            SourceSelection::Rsync => {
                let p = self.path.as_slice();
                p.ends_with(b"/")
                    || p == b"."
                    || p == b".."
                    || p.ends_with(b"/.")
                    || p.ends_with(b"/..")
            }
        }
    }

    pub fn follows_root(&self, native_follow: bool) -> bool {
        match self.selection {
            SourceSelection::Named
            | SourceSelection::Contents
            | SourceSelection::NamedNoFollow
            | SourceSelection::File
            | SourceSelection::Directory => native_follow,
            SourceSelection::Rsync => self.copies_contents(),
        }
    }

    pub fn basename(&self) -> Vec<u8> {
        let mut p = self.path.as_slice();
        while p.ends_with(b"/") {
            p = &p[..p.len() - 1];
        }
        match p.rsplit(|byte| *byte == b'/').next() {
            Some(name) if !name.is_empty() => name.to_vec(),
            _ => p.to_vec(),
        }
    }

    pub fn same_host(&self, other: &Location) -> bool {
        self.user == other.user && self.host == other.host && self.port == other.port
    }
}

pub fn parse_rsh(rsh: &Option<String>) -> Result<Vec<String>> {
    match rsh {
        None => Ok(vec!["ssh".to_string()]),
        Some(s) => {
            let words = shell_words::split(s)?;
            if words.is_empty() {
                bail!("empty -e command");
            }
            Ok(words)
        }
    }
}
