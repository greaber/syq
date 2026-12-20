use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Repository paths that affect the compiled `syq` binary (plus `schemas`,
/// currently `include_str!`-ed only under `#[cfg(test)]`). Keep this in sync
/// with non-test compile-time inputs (`#[path]`, `include_str!`,
/// `include_bytes!`, `cc::Build`, and any path dependencies or workspace
/// crates) in `src/` and `build.rs` so edits to docs, scripts, workflows, or
/// `tests/` neither rerun `build.rs` nor dirty `SYQ_BUILD_IDENTITY`.
const BINARY_INPUTS: &[&str] = &[
    "src",
    "crates",
    "schemas",
    "build.rs",
    "Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    "rust-toolchain.toml",
];

pub(crate) fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/server/interfaces/link_speed.m")
            .flag("-fobjc-arc")
            .warnings_into_errors(true)
            .compile("syq_macos_link_speed");
        println!("cargo::rustc-link-lib=framework=Foundation");
        println!("cargo::rustc-link-lib=framework=CoreWLAN");
        println!("cargo::rerun-if-changed=src/server/interfaces/link_speed.m");
    }
    // Link Linux debug and test executables without PIE. A PIE build rewrites
    // about 600 pages of pointers every time it starts, which dominates the
    // cost of the many short processes tests start: one per test under
    // nextest, plus every syq a test runs. Release builds stay PIE.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
        && env::var("PROFILE").as_deref() == Ok("debug")
    {
        // Not `-tests`: Cargo rejects it when the package has no test target,
        // as in the real-SSH image's dependency stage.
        println!("cargo::rustc-link-arg=-no-pie");
    }
    println!("cargo::rerun-if-env-changed=SYQ_RELEASE_BUILD");
    println!("cargo::rerun-if-env-changed=SYQ_HELPER_RELEASE");
    println!("cargo::rerun-if-env-changed=SYQ_NIX_REVISION");
    let packaged = packaged_revision();
    register_inputs(packaged.is_some());

    let version = env::var("CARGO_PKG_VERSION").expect("Cargo sets CARGO_PKG_VERSION");
    let release_identity = format!("v{version}");
    let release_build = env::var("SYQ_RELEASE_BUILD").as_deref() == Ok("1");
    let helper_release = env::var("SYQ_HELPER_RELEASE").ok();
    if let Some(tag) = &helper_release {
        assert_eq!(tag, &release_identity,
            "SYQ_HELPER_RELEASE must match the source package version ({release_identity}); choosing it asserts compatibility with that release");
    }
    let release_helpers = release_build || helper_release.is_some();
    // Cargo still names the previous release between a wire change and
    // release preparation. Neither packaging switch may claim that tag.
    if release_helpers {
        let incompatible = fs::read_to_string("src/incompatible-release.txt")
            .expect("read the release that requires its original sources");
        let incompatible = incompatible.trim();
        assert!(
            incompatible.strip_prefix('v').is_some_and(|tag| {
                tag.split('.').count() == 3
                    && tag
                        .split('.')
                        .all(|part| part.parse::<u64>().is_ok_and(|n| n.to_string() == part))
            }),
            "expected one vX.Y.Z tag in src/incompatible-release.txt"
        );
        assert!(
            release_identity != incompatible,
            "these sources cannot use {release_identity} helpers. Build the same source on both machines with SYQ_HELPER_RELEASE and SYQ_RELEASE_BUILD unset, or use the published release on both."
        );
    }
    println!(
        "cargo::rustc-env=SYQ_RELEASE_HELPERS={}",
        if release_helpers { "1" } else { "0" }
    );
    let build_identity = if release_helpers {
        release_identity
    } else {
        development_identity(&release_identity, packaged)
    };

    println!("cargo::rustc-env=SYQ_BUILD_IDENTITY={build_identity}");
    println!(
        "cargo::rustc-env=SYQ_IS_RELEASE_BUILD={}",
        if release_build { "1" } else { "0" }
    );
}

fn register_inputs(packaged: bool) {
    // Cargo treats a watched path that does not exist as always changed.
    if packaged {
        // Track the extracted source, but never consult an enclosing checkout.
        println!("cargo::rerun-if-changed=.cargo_vcs_info.json");
        println!("cargo::rerun-if-changed=src");
        println!("cargo::rerun-if-changed=build.rs");
        println!("cargo::rerun-if-changed=Cargo.toml");
        println!("cargo::rerun-if-changed=Cargo.lock");
        return;
    }
    if git_revision().is_none() {
        // Without packaged provenance or a commit, the identity contains a
        // per-build nonce. Watching the absent provenance file reruns this
        // script for every build, so changed sources never keep an earlier
        // build's identity.
        println!("cargo::rerun-if-changed=.cargo_vcs_info.json");
        return;
    }
    if fs::metadata(".cargo_vcs_info.json").is_ok() {
        println!("cargo::rerun-if-changed=.cargo_vcs_info.json");
    }
    // Watch only binary-affecting paths that exist. Cargo walks watched
    // directories recursively, so edits, additions, and deletions under `src`,
    // `crates`, or `schemas` rerun this script without listing every file or
    // watching unrelated trees such as `docs/`, `scripts/`, `.github/`, or
    // `tests/`.
    for path in BINARY_INPUTS {
        if fs::metadata(path).is_ok() {
            println!("cargo::rerun-if-changed={path}");
        }
    }
    // HEAD changes on checkout and detached commits. A commit on a branch
    // updates the branch's loose ref, or its reflog (and HEAD's reflog) when
    // the ref is packed; repositories using the reftable format keep every ref
    // in the reftable directory. Omit `index`: `working_tree_hash` hashes
    // working-tree binary inputs independently of staging, so `git status`
    // stat-cache refreshes and staging unrelated files do not rerun `build.rs`.
    let branch = git(&["symbolic-ref", "-q", "HEAD"]);
    let log = branch.as_ref().map(|name| format!("logs/{name}"));
    for git_path in ["HEAD", "logs/HEAD", "packed-refs", "reftable"]
        .into_iter()
        .map(str::to_owned)
        .chain(branch)
        .chain(log)
        .filter_map(|name| git(&["rev-parse", "--git-path", &name]))
        .filter(|path| fs::metadata(path).is_ok())
    {
        println!("cargo::rerun-if-changed={git_path}");
    }
}

fn git_revision() -> Option<String> {
    git(&["rev-parse", "--short=12", "HEAD"])
        .filter(|value| value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn development_identity(release_identity: &str, packaged: Option<String>) -> String {
    let is_packaged = packaged.is_some();
    let revision = packaged
        .or_else(git_revision)
        .or_else(nix_revision)
        .unwrap_or_else(|| format!("source.{}", build_nonce()));
    let dirty = (!is_packaged)
        .then(working_tree_hash)
        .flatten()
        .map(|hash| format!(".dirty.{hash}"))
        .unwrap_or_default();
    format!("{release_identity}+dev.{revision}{dirty}")
}

/// Nix builds a filtered source tree without Git metadata. Only accept
/// a short revision or a fingerprint of a tree without a clean commit.
/// This supplies the suffix of a development identity, never a release.
fn nix_revision() -> Option<String> {
    let revision = env::var("SYQ_NIX_REVISION").ok()?;
    let hex = revision.strip_prefix("source.").unwrap_or(&revision);
    assert!(
        hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid Nix source revision"
    );
    Some(revision.to_ascii_lowercase())
}

/// Cargo puts the source commit in every registry package. Prefer that value
/// over a surrounding checkout so an extracted package has the same identity
/// wherever it is compiled.
fn packaged_revision() -> Option<String> {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")?);
    let bytes = fs::read(manifest_dir.join(".cargo_vcs_info.json")).ok()?;
    let metadata: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let revision = metadata.get("git")?.get("sha1")?.as_str()?;
    if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(revision[..12].to_ascii_lowercase())
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Hash modified, deleted, added, or untracked binary inputs against `HEAD`.
/// Two independently built dirty trees match only when their binary-input
/// contents match, regardless of unrelated files or whether new files are
/// staged.
fn working_tree_hash() -> Option<String> {
    let tracked = Command::new("git")
        .args([
            "diff",
            "--binary",
            "--no-ext-diff",
            "--no-renames",
            "--relative",
            "--diff-filter=a",
            "HEAD",
            "--",
        ])
        .args(BINARY_INPUTS)
        .output()
        .ok()?;
    let added = Command::new("git")
        .args([
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--relative",
            "--diff-filter=A",
            "HEAD",
            "--",
        ])
        .args(BINARY_INPUTS)
        .output()
        .ok()?;
    let untracked = Command::new("git")
        .args(["ls-files", "-z", "--others", "--exclude-standard", "--"])
        .args(BINARY_INPUTS)
        .output()
        .ok()?;
    if !tracked.status.success() || !added.status.success() || !untracked.status.success() {
        return None;
    }

    let mut new_files = BTreeSet::new();
    for raw in [&added.stdout, &untracked.stdout] {
        for name in raw.split(|byte| *byte == 0).filter(|name| !name.is_empty()) {
            new_files.insert(name);
        }
    }
    if tracked.stdout.is_empty() && new_files.is_empty() {
        return None;
    }

    let mut content = tracked.stdout;
    content.push(0);
    for name in new_files {
        content.extend_from_slice(name);
        content.push(0);
        let path = String::from_utf8_lossy(name);
        // Follow symlinks via `fs::read` so editing an untracked/newly-staged
        // symlink's target file changes the hash (matching Cargo's symlink-
        // following directory watch and rustc's compiled bytes).
        if let Ok(bytes) = fs::read(path.as_ref()) {
            content.push(b'f');
            content.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            content.extend_from_slice(&bytes);
        }
        content.push(0);
    }

    let mut child = Command::new("git")
        .args(["hash-object", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(&content).ok()?;
    let output = child.wait_with_output().ok()?;
    let hash = output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .chars()
            .take(12)
            .collect::<String>()
    })?;
    (hash.len() == 12 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hash)
}

fn build_nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}
