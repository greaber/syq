//! Execution state shared by the rsync and native command parsers.

use super::{
    CoordinateAt, Existence, IfExists, IgnoreInput, Interface, Location, PeerAuth, Placement,
    TransferStrategy,
};
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub(crate) struct NativeOperands {
    /// Which public command produced this execution request.
    pub(crate) interface: Interface,
    /// Explicit native placement; rsync mode derives placement from its operands.
    pub(crate) placement: Placement,
    /// Lightweight native placement-root existence condition.
    pub(crate) target_existence: Existence,
    /// Native parsing keeps endpoints separate from raw Unix path bytes.
    pub(crate) locations: Vec<Location>,
    /// Native `syq rm` dispatch marker
    pub(crate) rm: bool,
    pub(crate) clean_partials: bool,
    /// Internal, for `syq mv` (`rm --move-fd`): list the selected entries,
    /// say so on this descriptor, and wait there for the move's copy; then
    /// remove only the listed entries.
    pub(crate) move_fd: Option<i32>,
    /// Endpoint-side base for native copy source selectors. Unlike `--root`,
    /// this is not a containment boundary.
    pub(crate) source_cwd: Option<Vec<u8>>,
    /// Endpoint-side containment boundary for native copy source selectors.
    pub(crate) source_root: Option<Vec<u8>>,
    /// Endpoint-side base for native removal. Unlike copy's `--cwd`, this is
    /// not joined into selector strings by the coordinator.
    pub(crate) rm_cwd: Option<Vec<u8>>,
    /// Endpoint-side containment boundary for native removal.
    pub(crate) rm_root: Option<Vec<u8>>,
    /// Permit symlinks that must be traversed in directly supplied native paths.
    pub(crate) follow: bool,
    /// Permit symlinks that must be traversed in directly supplied source paths.
    pub(crate) follow_src: bool,
    /// Permit symlinks that must be traversed in directly supplied destination paths.
    pub(crate) follow_dst: bool,
    /// Source-side base for `syq map` selectors, joined at walk time so the
    /// emitted `src` values stay relative to it.
    pub(crate) map_cwd: Option<Vec<u8>>,
    /// Confined source-side base for `syq map` selectors.
    pub(crate) map_root: Option<Vec<u8>>,
    /// The placement target for `syq map`, kept only for `--as` renaming;
    /// `syq map` never contacts a destination.
    pub(crate) map_target: Option<Vec<u8>>,
    pub(crate) map_include: Vec<crate::native_map::Field>,
    /// What `syq find` or `syq ls` lists, and how it prints it.
    pub(crate) find: Option<Box<crate::native_find::Options>>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SelectionInputs {
    /// All ignore patterns, loaded before authorization or opening results.
    pub(crate) ignore_lines: Vec<String>,
    /// Copy inputs are read only after selecting the executing build.
    pub(super) pending_ignore_inputs: Vec<IgnoreInput>,
    /// Rsync filter options in command-line order, read with the other copy
    /// inputs.
    pub(super) pending_filter_inputs: Vec<crate::rsync_filter::Input>,
    /// The parsed rsync filter rules, which decide whether a source given
    /// without a trailing slash is itself excluded. `ignore_lines` holds
    /// their translation for everything below it.
    pub(crate) rsync_filter: Option<Arc<crate::rsync_filter::Rules>>,
    pub(super) pending_files_from: bool,
    /// Paths read from --files-from (filled by parse_args)
    pub(crate) files_from_lines: Vec<Vec<u8>>,
    /// The `-R` paths given with a trailing slash, which must be
    /// directories.
    pub(crate) relative_directories: Vec<Vec<u8>>,
    /// -r given on the command line itself (not via -a); decides whether --files-from
    /// directories are copied with their contents
    pub(crate) recursive_explicit: bool,
    pub(crate) where_expression: Option<String>,
    pub(crate) copy_if: Option<String>,
    pub(crate) expressions: crate::expression::Policy,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CopyPolicy {
    pub(crate) compare: super::CopyCompare,
    pub(crate) if_exists: Option<IfExists>,
    /// Existing files are updated in place too (`--in-place=update`, and
    /// `syq rsync --inplace`), where the receiver can vouch for them.
    pub(crate) in_place_update: bool,
    /// Whether native copies explicitly reconcile mtime on unchanged entries.
    pub(crate) copy_mtime_metadata: bool,
    pub(crate) prune_before: bool,
    /// Internal: this copy belongs to a `syq mv`, which removes the sources
    /// once it succeeds (`--compare-contents`).
    pub(crate) moving: bool,
    /// Internal: it may have the service rename sources (`--rename-sources`).
    pub(crate) renames: bool,
    pub(crate) snapshots: crate::fsops::snapshots::Options,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TransferSettings {
    /// Normalized fixed parallelism override; omitted means automatic tuning.
    pub(crate) connections_opt: Option<usize>,
    pub(crate) connections: usize,
    pub(crate) connections_default: bool,
    pub(crate) block_size_explicit: bool,
    /// Normalized strategy, shared with native copies.
    pub(crate) strategy: Option<TransferStrategy>,
    pub(crate) tuning_options: Option<crate::transfer_tuning::TransferTuning>,
    pub(crate) resource_limits: Option<crate::advanced::ResourceLimits>,
    pub(crate) bwlimit_bytes: u64,
    pub(crate) integrity_checking: Option<crate::advanced::IntegrityChecking>,
}

impl TransferSettings {
    /// How nice the copy is to be, if it is (`crate::nice`).
    pub(crate) fn nice(&self) -> Option<u8> {
        let nice = self.resource_limits.as_ref()?.nice;
        nice.filter(|nice| *nice > 0)
    }

    /// `what` cannot be nice.
    pub(crate) fn refuse_nice(&self, what: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.nice().is_none(),
            "--resource-limits nice is not available for {what}"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MappingManifest {
    /// The local NDJSON manifest selected instead of source operands.
    pub(crate) input: Option<crate::mapping::MappingInput>,
    /// Frozen local manifest input shared with signing and remote coordination.
    pub(crate) contents: Option<Arc<crate::mapping::Input>>,
    pub(crate) parsed: Option<Arc<crate::mapping::ParsedManifest>>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StreamCopy {
    pub(crate) plan: Option<crate::descriptor_copy::Plan>,
    pub(crate) http_source: Option<crate::http_source::Plan>,
    pub(crate) mapping_fd: Option<i32>,
    /// The directory the pathname phase of a mixed mapping actually used.
    pub(crate) pathname_directory: Option<Arc<std::sync::OnceLock<(u64, u64)>>>,
    pub(crate) concurrency: Option<usize>,
    pub(crate) preserve_times: bool,
}
impl StreamCopy {
    /// Also used by clients that predate automatic callback admission.
    pub(crate) fn concurrency(&self) -> usize {
        self.concurrency.unwrap_or(4)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct S3State {
    /// Process-local S3 transfer settings; never serialized into helper requests.
    pub(crate) options: Option<crate::s3::Options>,
    pub(crate) metadata: crate::s3::metadata_fields::Selection,
    pub(crate) remove: crate::s3::RemoveFlags,
    /// Shared only within one invoking process, including mixed stream mappings.
    pub(crate) authorization: Option<Arc<crate::s3::authorization::Authorization>>,
    pub(crate) source_authorization: Option<Arc<crate::s3::authorization::Authorization>>,
    /// On a server: the machine that started this copy signs its storage
    /// requests, and runs the build with this identity.
    pub(crate) signing: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RunOutput {
    /// Where this command writes its NDJSON outcome stream.
    pub(crate) results: Option<super::ResultsTarget>,
    pub(crate) results_override: Option<Arc<crate::results::ResultsWriter>>,
    /// Internal: a remote coordinator writes its results as marked lines on
    /// standard output for the syq that started it.
    pub(crate) relay_results: bool,
    /// Include the copy's per-entry records in a move's results.
    pub(crate) move_results: bool,
    /// Internal: the token marking results lines a remote coordinator relays,
    /// its own and a restricted destination's.
    pub(crate) results_token: Option<String>,
    /// Internal delegated-run marker: skip the final human summary (the
    /// invoking machine renders it from the results it settles).
    pub(crate) suppress_summary: bool,
    /// Terminal width for a native remote coordinator's progress display
    pub(crate) width: Option<usize>,
    /// Display name of the coordinator for paths local to that server.
    pub(crate) plan_source_host: Option<String>,
    /// Explain --to BUCKET/PREFIX only when no explicit --into was given.
    pub(crate) implicit_storage_prefix: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CopyRoute {
    pub(crate) path: Option<crate::data_path::DataPath>,
    pub(crate) file_paths: Vec<(super::NativeEndpoint, crate::data_path::FileClient)>,
    /// Native coordinator placement.
    pub(crate) coordinate_at: CoordinateAt,
    /// Native local-relay selection derived from `--coordinate-at local`.
    pub(crate) relay: bool,
    /// Native detached remote coordinator.
    pub(crate) detach: bool,
    /// Internal: this run is a remote-to-remote coordinator, whose `--rsh`
    /// was chosen by the invoking machine.
    pub(crate) delegated: bool,
    /// How a native remote coordinator authenticates to the peer.
    pub(crate) peer_auth: PeerAuth,
    pub(crate) auth_from_explicit: bool,
    /// Whether --syq-pscope was supplied rather than selected by the user-level policy
    pub(crate) pscope_explicit: bool,
    pub(crate) return_selection: Option<Option<crate::destination::handoff::Selection>>,
    /// A copy between two servers that a receiving machine approved, which
    /// the source's receiver runs.
    pub(crate) coordinated_copy: Option<Arc<crate::remote_to_remote::CoordinatedCopy>>,
    /// Destination SSH connection opened while choosing automatic authorization.
    pub(crate) direct_destination: Option<Box<crate::conn::RemoteSpec>>,
    /// Source SSH connection opened while choosing automatic authorization.
    pub(crate) direct_source: Option<Box<crate::conn::RemoteSpec>>,
    /// A native remote coordinator's standard input comes from the attached
    /// syq that started it: this many mapping manifest bytes, then a marker,
    /// then end of input when that syq ends.
    pub(crate) requester_stdin: Option<u64>,
    /// See `remote_to_remote::RESTRICTED_REQUESTER`.
    pub(crate) for_restricted_requester: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ReceiverState {
    /// The signed directive for the enrolled receiver of this copy's
    /// sources, which a receiving machine approved this copy for.
    pub(crate) source_directive: Option<String>,
    /// The route to a receiving machine that approved sending this copy's
    /// sources (`destination::send`).
    pub(crate) named_source: Option<String>,
    /// The entry key and host keys of the enrolled receiver a receiving
    /// machine approved this copy for, kept for the copy's connections.
    pub(crate) keys: Option<Arc<crate::private_broker::SignalCleanedDir>>,
    /// The enrolled receiver's host as this copy dials it, and what
    /// preparing its host-key checking found.
    pub(crate) host: Option<(String, crate::conn::ReceiverHost)>,
    /// An enrolled receiver's signed directive (base64url), or the marker
    /// of a route through a receiving machine
    pub(crate) restricted_grant: Option<String>,
    /// Laptop-trusted destination keys for the restricted coordinator's SSH connections
    pub(crate) known_hosts: Option<String>,
    /// A native remote coordinator's standard input starts with this many
    /// bytes of the enrollment's entry key, for its SSH connections to the
    /// restricted receiver.
    pub(crate) entry_key_stdin: Option<usize>,
    /// The signed directive's length, which follows the entry key on the
    /// coordinator's input.
    pub(crate) directive_stdin: Option<usize>,
    /// The approving machine's own --max-delete set `max_delete`, lower
    /// than any the command gave.
    pub(crate) max_delete_from_approver: bool,
    /// Native-only command-restricted receiver ceilings, signed into the grant.
    pub(crate) max_entries: Option<u64>,
    pub(crate) max_bytes: Option<u64>,
}
