use super::*;
use crate::diff::{Comparison, Mode, Operand, Operation};
use crate::hashing::HashAlgorithm;
use clap::{CommandFactory, FromArgMatches, Parser};

#[derive(clap::Args)]
struct Common {
    /// Resolve tree paths relative to this directory or S3 prefix
    #[arg(short = 'C', long)]
    cwd: Option<OsString>,
    /// Select the contents of this directory
    #[arg(long, value_name = "DIR")]
    srcs_in: Option<OsString>,
    /// Follow symlinks in the filesystem paths you give
    #[arg(long)]
    follow: bool,
    /// Select files matching a copy selection expression
    #[arg(long = "where", value_name = "EXPR")]
    where_expression: Option<String>,
    /// Exclude matching paths (repeatable)
    #[arg(long)]
    ignore: Vec<String>,
    /// Read ignore patterns from FILE (repeatable)
    #[arg(long, value_name = "FILE")]
    ignore_from: Vec<OsString>,
    #[arg(long, value_name = "FD", help = IGNORE_FROM_FD_HELP)]
    ignore_from_fd: Vec<InputFd>,
    /// Remote shell command
    #[arg(long)]
    rsh: Option<String>,
    #[command(flatten)]
    helper: NativeRemoteHelperArgs,
    /// Whose SSH access to use
    #[arg(long, value_parser=parse_auth_from)]
    auth_from: Option<AuthFrom>,
    /// Use SSH for every helper connection
    #[arg(long)]
    no_tcp: bool,
    #[command(flatten)]
    s3: crate::s3::Flags,
}

#[derive(Parser)]
#[command(
    name = "syq diff",
    bin_name = "syq diff",
    about = "Compare files or trees locally, over SSH, or in S3.\n\nMatching paths produce no output. For a single file, '.' means the file itself.\nExit status: 0 match, 1 different, 2 error.",
    before_help = "Examples:\n  syq diff project --into backup --compare hash\n  syq diff report.txt final.txt\n  syq diff --mapping pairs.ndjson -C photos --into archive --compare hash\n  syq diff project --to s3://bucket --into backup --compare hash,rehash"
)]
struct Diff {
    /// Source endpoint ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH])
    #[arg(long)]
    from: Option<String>,
    /// Resolve source paths inside DIR and refuse any that lead outside it
    #[arg(long, value_name = "DIR", conflicts_with = "cwd")]
    root: Option<OsString>,
    /// Compare only the pairs in a local NDJSON mapping. Resolve src under -C or
    /// --root and dst under --into. Use --mapping-fd 0 for stdin.
    #[arg(long, value_name = "FILE", group = "mapping_input", conflicts_with_all = ["paths", "srcs_in", "as_path", "ignore", "ignore_from", "ignore_from_fd"])]
    mapping: Option<OsString>,
    /// Like --mapping, reading once from an open local descriptor at its current position
    /// (0 for stdin or 3 and above)
    #[arg(long, value_name = "FD", group = "mapping_input", conflicts_with_all = ["paths", "srcs_in", "as_path", "ignore", "ignore_from", "ignore_from_fd"])]
    mapping_fd: Option<InputFd>,
    /// Destination endpoint ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH])
    #[arg(long)]
    to: Option<String>,
    /// Compare the source with its name inside DIR, or compare --srcs-in with DIR itself
    #[arg(long, conflicts_with = "as_path")]
    into: Option<OsString>,
    /// Compare with this exact destination path
    #[arg(long = "as", value_name = "PATH")]
    as_path: Option<OsString>,
    /// Compare metadata, size or content. Add ,rehash to a digest to read current S3 bytes
    #[arg(long, default_value="metadata", value_parser=["metadata","size","hash","blake3","sha256","hash,rehash","blake3,rehash","sha256,rehash"])]
    compare: String,
    /// Write one JSON object per difference, with src and dst for a mapping or path otherwise
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    common: Common,
    /// Paths on the selected endpoints
    #[arg(value_name="PATH",num_args=0..=2)]
    paths: Vec<OsString>,
}

const MANIFEST_EXAMPLES: &str = "Examples:
  syq manifest create photos.ndjson photos
  syq manifest verify photos.ndjson photos

Write a new manifest outside the tree. Verification is silent on a match.";

#[derive(Parser)]
#[command(
    name = "syq manifest",
    bin_name = "syq manifest",
    before_help = MANIFEST_EXAMPLES,
    about = "Create or verify a portable file manifest"
)]
struct Manifest {
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Write a new local manifest of a file or directory tree
    #[command(before_help = MANIFEST_EXAMPLES)]
    Create {
        /// Digest to record. Add ,rehash to read current S3 bytes
        #[arg(long, default_value="blake3", value_parser=["blake3","sha256","hash","hash,rehash","blake3,rehash","sha256,rehash"])]
        compare: String,
        #[command(flatten)]
        tree: Tree,
    },
    /// Compare a file or directory tree with a local manifest
    #[command(before_help = MANIFEST_EXAMPLES)]
    Verify {
        /// Read current S3 bytes using the manifest's digest algorithm
        #[arg(long, value_parser=["rehash","hash,rehash","blake3,rehash","sha256,rehash"])]
        compare: Option<String>,
        /// Write one JSON object per difference
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        tree: Tree,
    },
}

#[derive(clap::Args)]
struct Tree {
    /// Local manifest file
    file: PathBuf,
    /// File or tree on the selected endpoint (default .)
    #[arg(value_name = "PATH", conflicts_with = "srcs_in")]
    path: Option<OsString>,
    /// Endpoint holding the tree ([USER@]HOST[:PORT] or PREFIX://BUCKET[/PATH])
    #[arg(long)]
    on: Option<String>,
    #[command(flatten)]
    common: Common,
}

pub(crate) fn command(name: &str) -> clap::Command {
    crate::help::configure(if name == "diff" {
        Diff::command()
    } else {
        Manifest::command()
    })
}

struct PathSpec {
    endpoint: Option<String>,
    path: OsString,
    directory: bool,
}

impl PathSpec {
    fn operand(
        self,
        args: &Args,
        cwd: Option<&OsStr>,
        root: Option<Vec<u8>>,
        storage: Option<crate::s3::Options>,
    ) -> Result<Operand> {
        let path = self.path.into_vec();
        validate_native_source_selector(&path, root.is_some())?;
        let directory = self.directory || path.ends_with(b"/");
        let mut args = args.clone();
        let endpoint = if storage.is_some() {
            None
        } else {
            parse_native_endpoint(self.endpoint.as_deref())?
        };
        args.native.source_cwd = cwd.map(|c| c.as_bytes().to_vec());
        args.native.source_root = root;
        args.storage.options = storage;
        let mut location = Location::native(endpoint, path, SourceSelection::NamedNoFollow);
        if args.storage.options.is_some() && directory && !location.path.ends_with(b"/") {
            location.path.push(b'/');
        }
        args.native.locations = vec![location];
        Ok(Operand { args, directory })
    }
}

impl Diff {
    fn paths(&mut self) -> Result<(PathSpec, PathSpec)> {
        let to_prefix = take_storage_path(&mut self.to)?;
        if let Some(prefix) = to_prefix {
            anyhow::ensure!(self.into.is_none() && self.as_path.is_none(), "the path in --to already selects a destination; give --into or --as with the bucket alone");
            self.into = Some(prefix.into());
        }
        if self.mapping.is_some() || self.mapping_fd.is_some() {
            apply_base_storage_path(
                &mut self.from,
                &mut self.common.cwd,
                self.root.is_some(),
                "--from",
            )?;
            // As for cp, a mapping selects individual names under two directories.
            self.common.srcs_in = Some(".".into());
            if self.into.is_none() {
                anyhow::ensure!(
                    self.from.is_some() || self.to.is_some(),
                    "--mapping needs --into DIR for a local comparison"
                );
                self.into = Some(".".into());
            }
        } else if let Some(prefix) = take_storage_path(&mut self.from)? {
            anyhow::ensure!(self.common.cwd.is_none() && self.root.is_none() && self.common.srcs_in.is_none(), "the path in --from already selects a source prefix; give -C, --root or --srcs-in with the bucket alone");
            let destination_operands = usize::from(self.into.is_none() && self.as_path.is_none());
            if self.paths.len() > destination_operands {
                self.common.cwd = Some(prefix.into());
            } else {
                self.common.srcs_in = Some(prefix.into());
            }
        }
        let directory = self.common.srcs_in.is_some();
        let into = self.into.is_some();
        let mut paths = std::mem::take(&mut self.paths).into_iter();
        let src = self
            .common
            .srcs_in
            .take()
            .or_else(|| paths.next())
            .context("missing source path. Try syq diff project --into backup --compare hash")?;
        let mut dst = self
            .as_path
            .take()
            .or_else(|| self.into.take())
            .or_else(|| paths.next())
            .context(
                "missing destination path. Give a second path or use --into DIR or --as PATH",
            )?;
        anyhow::ensure!(paths.next().is_none(), "unexpected extra path");
        if into && !directory {
            let name = native_basename(src.as_bytes())
                .context("--into needs a named source or --srcs-in")?;
            dst = OsString::from_vec(crate::fsops::join(dst.as_bytes(), name));
        }
        Ok((
            PathSpec {
                endpoint: self.from.take(),
                path: src,
                directory,
            },
            PathSpec {
                endpoint: self.to.take(),
                path: dst,
                directory,
            },
        ))
    }
}

pub(crate) fn parse(name: &str, argv: &[OsString]) -> Result<Comparison> {
    let matches = command(name)
        .try_get_matches_from(std::iter::once(OsString::from(name)).chain(argv.iter().cloned()))?;
    let mut root = None;
    let mut mapping = None;
    let (c, left, operation, compare, json, matches) = if name == "diff" {
        let mut d = Diff::from_arg_matches(&matches)?;
        let (left, right) = d.paths()?;
        root = d.root.map(OsStringExt::into_vec);
        mapping = d
            .mapping
            .map(|p| MappingInput::Path(p.into_vec()))
            .or_else(|| d.mapping_fd.map(MappingInput::Descriptor));
        (
            d.common,
            left,
            Operation::Pair(right),
            Some(d.compare),
            d.json,
            &matches,
        )
    } else {
        let (mut tree, checking, compare, json) = match Manifest::from_arg_matches(&matches)?.action
        {
            Action::Create { tree, compare } => (tree, false, Some(compare), false),
            Action::Verify {
                tree,
                compare,
                json,
            } => (tree, true, compare, json),
        };
        apply_base_storage_path(&mut tree.on, &mut tree.common.cwd, false, "--on")?;
        let directory = tree.common.srcs_in.is_some();
        let path = tree
            .common
            .srcs_in
            .take()
            .or(tree.path)
            .unwrap_or_else(|| ".".into());
        let op = if checking {
            Operation::Check(tree.file)
        } else {
            Operation::Write(tree.file)
        };
        (
            tree.common,
            PathSpec {
                endpoint: tree.on,
                path,
                directory,
            },
            op,
            compare,
            json,
            matches.subcommand().unwrap().1,
        )
    };

    let (method, rehash) = match compare.as_deref().unwrap_or("hash") {
        "rehash" => ("hash", true),
        value => value
            .strip_suffix(",rehash")
            .map_or((value, false), |digest| (digest, true)),
    };
    let mut mode = match method {
        "metadata" => Mode::Metadata,
        "size" => Mode::Size,
        _ => Mode::Content,
    };
    let algorithm = match method {
        "blake3" => Some(HashAlgorithm::Blake3),
        "sha256" => Some(HashAlgorithm::Sha256),
        // For verification the manifest chooses the digest. For diff and create
        // the default digest is BLAKE3.
        _ => None,
    };
    let mut args = native_engine_defaults();
    args.native.interface = Interface::NativeFind;
    args.rsh = c.rsh;
    args.syq_path = c.helper.syq_path;
    args.no_bootstrap = c.helper.no_bootstrap;
    args.native.follow = c.follow;
    args.no_tcp = c.no_tcp;
    args.route.auth_from_explicit = c.auth_from.is_some();
    args.auth_from = c.auth_from.unwrap_or_default();
    args.selection.expressions =
        crate::expression::Policy::compile(c.where_expression.as_deref(), None)?;
    args.selection.where_expression = c.where_expression;
    let [left_storage, right_storage] = c.s3.comparison_options([
        left.endpoint.as_deref(),
        operation.other_tree().and_then(|r| r.endpoint.as_deref()),
    ])?;
    if mode == Mode::Metadata && left_storage.is_some() && right_storage.is_some() {
        mode = Mode::Listing;
    }
    let mut left = left.operand(&args, c.cwd.as_deref(), root, left_storage)?;
    left.args.mapping.input = mapping;
    let mut operation = match operation {
        Operation::Pair(r) => {
            Operation::Pair(Box::new(r.operand(&args, None, None, right_storage)?))
        }
        Operation::Check(file) => Operation::Check(file),
        Operation::Write(file) => Operation::Write(file),
    };
    let ssh = std::iter::once(&left)
        .chain(operation.other_tree().map(Box::as_ref))
        .any(|s| s.args.native.locations[0].is_remote());
    anyhow::ensure!(
        ssh || (args.rsh.is_none()
            && args.syq_path.is_none()
            && !args.no_bootstrap
            && !args.no_tcp
            && !args.route.auth_from_explicit),
        "SSH connection options require an SSH endpoint"
    );
    let native = &left.args.native;
    validate_listing_endpoint(
        name,
        &left.args,
        native
            .source_root
            .as_deref()
            .or(native.source_cwd.as_deref()),
    )?;
    if let Operation::Pair(right) = &operation {
        validate_listing_endpoint(name, &right.args, None)?;
        if left.args.mapping.input.is_some() {
            for operand in [&left, right.as_ref()] {
                if operand.args.storage.options.is_some() {
                    crate::s3::compare::Mapped::prefix(operand)?;
                }
            }
        }
    }
    if let Some(MappingInput::Descriptor(fd)) = left.args.mapping.input {
        fd.protect()
            .with_context(|| format!("--mapping-fd {}", fd.0))?;
    }
    left.args.selection.ignore_lines = native_ignore_lines(
        &c.ignore,
        &c.ignore_from,
        &c.ignore_from_fd,
        matches,
        c.follow,
    )?;
    if let Operation::Pair(right) = &mut operation {
        right
            .args
            .selection
            .ignore_lines
            .clone_from(&left.args.selection.ignore_lines);
    }
    Ok(Comparison {
        left,
        operation,
        mode,
        algorithm,
        json,
        rehash,
    })
}
