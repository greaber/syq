use super::*;
use crate::diff::{Comparison, Mode, Operand, Operation};
use crate::hashing::HashAlgorithm;
use clap::{Args as _, CommandFactory, FromArgMatches, Parser};

#[derive(clap::Args)]
struct Common {
    /// Source endpoint ([USER@]HOST[:PORT] or s3://BUCKET)
    #[arg(long)]
    from: Option<String>,
    /// Destination endpoint ([USER@]HOST[:PORT] or s3://BUCKET)
    #[arg(long)]
    to: Option<String>,
    /// Resolve the source relative to this directory or S3 prefix
    #[arg(short = 'C', long)]
    cwd: Option<OsString>,
    /// Compare the contents of this source directory
    #[arg(long, value_name = "DIR")]
    srcs_in: Option<OsString>,
    /// Compare the source with its name inside DIR, or compare --srcs-in with DIR itself
    #[arg(long, conflicts_with = "as_path")]
    into: Option<OsString>,
    /// Compare with this exact destination path
    #[arg(long = "as", value_name = "PATH")]
    as_path: Option<OsString>,
    /// Follow symlinks in the filesystem paths you give
    #[arg(long)]
    follow: bool,
    /// Digest for content comparisons and manifests
    #[arg(long, value_parser=["blake3","sha256"])]
    hash_algorithm: Option<String>,
    /// Read and digest every selected object's current bytes
    #[arg(long)]
    strict: bool,
    /// Select files matching a copy selection expression on each endpoint
    #[arg(long = "where", value_name = "EXPR")]
    where_expression: Option<String>,
    /// Exclude matching paths on both sides (repeatable)
    #[arg(long)]
    ignore: Vec<String>,
    /// Read ignore patterns from FILE (repeatable)
    #[arg(long, value_name = "FILE")]
    ignore_from: Vec<OsString>,
    /// Write one JSON object per difference
    #[arg(long)]
    json: bool,
    /// Print only the number of differences
    #[arg(long)]
    summary: bool,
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
    /// Paths on the selected endpoints
    #[arg(value_name="PATH",num_args=0..=2)]
    paths: Vec<OsString>,
}

#[derive(Parser)]
#[command(
    name = "syq diff",
    about = "Compare files or trees locally, over SSH, or in S3"
)]
struct Diff {
    #[command(flatten)]
    common: Common,
    /// Compare file contents by cryptographic digest
    #[arg(long, conflicts_with = "size_only")]
    hash: bool,
    /// Compare file sizes and ignore modification times
    #[arg(long, conflicts_with_all=["strict","hash_algorithm"])]
    size_only: bool,
}

#[derive(Parser)]
#[command(
    name = "syq verify",
    about = "Verify two trees by content or create and check a portable manifest"
)]
struct Verify {
    #[command(flatten)]
    common: Common,
    /// Endpoint holding the tree described by a manifest
    #[arg(long,conflicts_with_all=["from","to"])]
    on: Option<String>,
    /// Write a new manifest to a local file
    #[arg(long, value_name = "FILE", conflicts_with = "manifest")]
    write_manifest: Option<PathBuf>,
    /// Verify a tree against this local manifest
    #[arg(long, value_name = "FILE")]
    manifest: Option<PathBuf>,
}

pub(crate) fn command(name: &str) -> clap::Command {
    let c = if name == "diff" {
        Diff::command()
    } else {
        Verify::command()
    };
    crate::help::configure(c)
}

pub(crate) fn parse(name: &str, argv: &[OsString]) -> Result<Comparison> {
    let matches = command(name)
        .try_get_matches_from(std::iter::once(OsString::from(name)).chain(argv.iter().cloned()))?;
    let (mut c, on, manifest, mode) = if name == "diff" {
        let d = Diff::from_arg_matches(&matches)?;
        let mode = if d.hash || d.common.strict || d.common.hash_algorithm.is_some() {
            Mode::Content
        } else if d.size_only {
            Mode::Size
        } else {
            Mode::Metadata
        };
        (d.common, None, None, mode)
    } else {
        let v = Verify::from_arg_matches(&matches)?;
        (
            v.common,
            v.on,
            v.write_manifest
                .map(Operation::Write)
                .or_else(|| v.manifest.map(Operation::Check)),
            Mode::Content,
        )
    };
    let algorithm = c
        .hash_algorithm
        .as_deref()
        .map(str::parse::<HashAlgorithm>)
        .transpose()?;
    let mut args = native_engine_defaults();
    args.native.interface = Interface::NativeFind;
    args.rsh = c.rsh;
    args.syq_path = c.helper.syq_path;
    args.no_bootstrap = c.helper.no_bootstrap;
    args.native.follow = c.follow;
    args.no_tcp = c.no_tcp;
    args.route.auth_from_explicit = c.auth_from.is_some();
    args.auth_from = c.auth_from.unwrap_or_default();
    args.selection.ignore_lines = read_ignore_inputs(
        ordered_ignore_inputs(&c.ignore, &c.ignore_from, &matches),
        if c.follow {
            OperatorSymlinkPolicy::FollowAll
        } else {
            OperatorSymlinkPolicy::Refuse
        },
        "--ignore-from",
    )?;
    crate::scan::build_ignore(&args.selection.ignore_lines)?;
    args.selection.expressions =
        crate::expression::Policy::compile(c.where_expression.as_deref(), None)?;
    args.selection.where_expression = c.where_expression;
    let s3_matches =
        crate::s3::Flags::augment_args(clap::Command::new("storage")).get_matches_from(["storage"]);
    let operand =
        |ep: Option<&str>, path: OsString, cwd: Option<&OsStr>, directory| -> Result<Operand> {
            let s3 = ep.filter(|s| s.starts_with("s3://"));
            let mut a = args.clone();
            a.native.source_cwd = cwd.map(|c| c.as_bytes().to_vec());
            a.storage.options = if s3.is_some() {
                crate::s3::Options::parse(c.s3.clone(), s3, None, &s3_matches)?
            } else {
                None
            };
            let endpoint = if s3.is_none() {
                parse_native_endpoint(ep)?
            } else {
                None
            };
            let path = path.into_vec();
            validate_native_source_selector(&path, false)?;
            let as_directory = directory || path.ends_with(b"/");
            a.native.locations = vec![Location::native(
                endpoint,
                path,
                SourceSelection::NamedNoFollow,
            )];
            if s3.is_some() && as_directory && !a.native.locations[0].path.ends_with(b"/") {
                a.native.locations[0].path.push(b'/');
            }
            Ok(Operand {
                args: a,
                directory: as_directory,
            })
        };
    let left;
    let operation;
    let selected_dir = c.srcs_in.is_some();
    if let Some(m) = manifest {
        anyhow::ensure!(
            c.from.is_none() && c.to.is_none() && c.as_path.is_none() && c.into.is_none(),
            "manifest operations take one tree and --on"
        );
        anyhow::ensure!(
            c.paths.len() + usize::from(selected_dir) <= 1,
            "manifest operations take one tree"
        );
        left = operand(
            on.as_deref(),
            c.srcs_in.or(c.paths.pop()).unwrap_or_else(|| ".".into()),
            c.cwd.as_deref(),
            selected_dir,
        )?;
        operation = m;
    } else {
        anyhow::ensure!(on.is_none(), "--on requires --manifest or --write-manifest");
        let into = c.into.is_some();
        let target = c.as_path.or(c.into);
        let mut paths = c.paths.into_iter();
        let src = c
            .srcs_in
            .or_else(|| paths.next())
            .context("missing source path")?;
        let mut dst = target
            .or_else(|| paths.next())
            .context("missing destination path")?;
        anyhow::ensure!(paths.next().is_none(), "unexpected extra path");
        if into && !selected_dir {
            let name = native_basename(src.as_bytes())
                .context("--into needs a named source or --srcs-in")?;
            dst = OsString::from_vec(crate::fsops::join(dst.as_bytes(), name));
        }
        left = operand(c.from.as_deref(), src, c.cwd.as_deref(), selected_dir)?;
        operation = Operation::Pair(Box::new(operand(c.to.as_deref(), dst, None, selected_dir)?));
    }
    let right = if let Operation::Pair(other) = &operation {
        Some(other.as_ref())
    } else {
        None
    };
    let sides = std::iter::once(&left).chain(right);
    let mode = if mode == Mode::Metadata
        && sides
            .clone()
            .all(|side| side.args.storage.options.is_some())
    {
        Mode::Listing
    } else {
        mode
    };
    let s3 = sides
        .clone()
        .any(|side| side.args.storage.options.is_some());
    if !s3 {
        crate::s3::Options::parse(c.s3, None, None, &matches)?;
    }
    let ssh = sides
        .clone()
        .any(|side| side.args.native.locations[0].is_remote());
    anyhow::ensure!(
        ssh || (args.rsh.is_none()
            && args.syq_path.is_none()
            && !args.no_bootstrap
            && !args.no_tcp
            && !args.route.auth_from_explicit),
        "SSH connection options require an SSH endpoint"
    );
    Ok(Comparison {
        left,
        operation,
        mode,
        algorithm,
        json: c.json,
        summary: c.summary,
        strict: c.strict,
    })
}
