//! Exercise the actual Cargo build script in isolated source directories.
#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use crate::process::CommandExt as _;
#[path = "support/temp.rs"]
mod test_support;

#[allow(dead_code)]
#[path = "../build.rs"]
mod build_script;

/// Keep the developer's and the system's Git configuration (for example
/// commit signing or a reftable default) out of these repositories.
fn isolated_git_config(command: &mut std::process::Command) -> &mut std::process::Command {
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
}

#[test]
fn emit_build_script() {
    if std::env::var_os("SYQ_BUILD_SCRIPT_TEST").is_some() {
        build_script::main();
    }
}

#[test]
fn packaged_provenance_and_helper_selection() {
    use std::{fs, process::Command};
    let root = crate::test_support::tempdir().unwrap();
    let package = root.path().join("package");
    fs::create_dir(&package).unwrap();
    fs::write(
        package.join(".cargo_vcs_info.json"),
        r#"{"git":{"sha1":"4555debc2350354450596cdeeb156bf01936b94f"}}"#,
    )
    .unwrap();
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("src/incompatible-release.txt"),
        include_str!("../src/incompatible-release.txt"),
    )
    .unwrap();
    let run = |version: &str, release: Option<&str>, official: bool| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        isolated_git_config(&mut command)
            .args(["--exact", "emit_build_script", "--nocapture"])
            .current_dir(&package)
            .env("SYQ_BUILD_SCRIPT_TEST", "1")
            .env("CARGO_MANIFEST_DIR", &package)
            .env("CARGO_PKG_VERSION", version)
            .env_remove("SYQ_HELPER_RELEASE")
            .env("SYQ_RELEASE_BUILD", if official { "1" } else { "0" });
        if let Some(release) = release {
            command.env("SYQ_HELPER_RELEASE", release);
        }
        command.capture_output().unwrap()
    };
    for enclosing_git in [false, true] {
        if enclosing_git {
            assert!(isolated_git_config(&mut Command::new("git"))
                .args(["init", "-q"])
                .current_dir(root.path())
                .status_guarded()
                .unwrap()
                .success());
            assert!(isolated_git_config(&mut Command::new("git"))
                .args([
                    "-c",
                    "user.name=SDK test",
                    "-c",
                    "user.email=sdk-test@example.invalid",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "enclosing checkout"
                ])
                .current_dir(root.path())
                .status_guarded()
                .unwrap()
                .success());
            fs::write(root.path().join("unrelated"), "unrelated edits").unwrap();
        }
        let output = run("0.6.0", None, false);
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains("SYQ_BUILD_IDENTITY=v0.6.0+dev.4555debc2350\n"),
            "{text}"
        );
        assert!(!text.contains(".dirty."), "{text}");
        assert!(text.contains("SYQ_RELEASE_HELPERS=0\n"));
    }
    let output = run("0.6.0", Some("v0.6.0"), false);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("SYQ_BUILD_IDENTITY=v0.6.0\n"), "{text}");
    assert!(text.contains("SYQ_RELEASE_HELPERS=1\n"));
    assert!(text.contains("SYQ_IS_RELEASE_BUILD=0\n"));
    let output = run("0.6.0", None, true);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("SYQ_BUILD_IDENTITY=v0.6.0\n"));
    assert!(text.contains("SYQ_IS_RELEASE_BUILD=1\n"));
    let previous = include_str!("../src/incompatible-release.txt").trim();
    assert_eq!(previous, "v0.12.0");
    let version = previous.strip_prefix('v').unwrap();
    let source = run(version, None, false);
    assert!(source.status.success());
    let text = String::from_utf8(source.stdout).unwrap();
    assert!(text.contains(&format!("SYQ_BUILD_IDENTITY={previous}+dev.4555debc2350\n")));
    assert!(text.contains("SYQ_RELEASE_HELPERS=0\n"));
    assert!(text.contains("SYQ_IS_RELEASE_BUILD=0\n"));
    for (release, official) in [
        (Some(previous), false),
        (None, true),
        (Some(previous), true),
    ] {
        let output = run(version, release, official);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains(&format!("these sources cannot use {previous} helpers")));
    }
    let next = run("99.0.0", None, true);
    assert!(next.status.success());
    let text = String::from_utf8(next.stdout).unwrap();
    assert!(text.contains("SYQ_BUILD_IDENTITY=v99.0.0\n"));
    assert!(text.contains("SYQ_IS_RELEASE_BUILD=1\n"));
    let output = run("0.6.0", Some("v0.5.2"), false);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must match the source package version")
    );
    for bad_tag in [version, "v", "v0.12.0 extra", "v0.12.00"] {
        fs::write(package.join("src/incompatible-release.txt"), bad_tag).unwrap();
        let output = run(version, None, true);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("expected one vX.Y.Z tag"));
    }
}

#[test]
fn optimized_source_builds_keep_their_own_helper_identity() {
    let source = test_support::tempdir().unwrap();
    let run = |revision: &str| {
        isolated_git_config(&mut std::process::Command::new(
            std::env::current_exe().unwrap(),
        ))
        .args(["--exact", "emit_build_script", "--nocapture"])
        .current_dir(source.path())
        .env("SYQ_BUILD_SCRIPT_TEST", "1")
        .env("CARGO_MANIFEST_DIR", source.path())
        .env("CARGO_PKG_VERSION", "0.12.0")
        .env("GIT_CEILING_DIRECTORIES", source.path().parent().unwrap())
        .env_remove("SYQ_HELPER_RELEASE")
        .env_remove("SYQ_RELEASE_BUILD")
        .env("SYQ_NIX_REVISION", revision)
        .capture_output()
        .unwrap()
    };
    for revision in ["8f63efabc456", "8F63EFABC456", "source.1289ed012345"] {
        let output = run(revision);
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&format!(
            "SYQ_BUILD_IDENTITY=v0.12.0+dev.{}\n",
            revision.to_ascii_lowercase()
        )));
        assert!(text.contains("SYQ_RELEASE_HELPERS=0\n"));
        assert!(text.contains("SYQ_IS_RELEASE_BUILD=0\n"));
    }
    assert!(!run("v0.12.0").status.success());
}

#[test]
fn watched_inputs_exist_outside_packages_and_nonce_builds() {
    use std::{fs, path::Path, process::Command};
    let root = crate::test_support::tempdir().unwrap();
    let package = root.path().join("package");
    fs::create_dir_all(package.join("src")).unwrap();
    fs::write(package.join("src/lib.rs"), "").unwrap();
    let run = || {
        let output = isolated_git_config(&mut Command::new(std::env::current_exe().unwrap()))
            .args(["--exact", "emit_build_script", "--nocapture"])
            .current_dir(&package)
            .env("SYQ_BUILD_SCRIPT_TEST", "1")
            .env("CARGO_MANIFEST_DIR", &package)
            .env("CARGO_PKG_VERSION", "0.6.0")
            .env("GIT_CEILING_DIRECTORIES", root.path())
            .env_remove("SYQ_NIX_REVISION")
            .env_remove("SYQ_HELPER_RELEASE")
            .env_remove("SYQ_RELEASE_BUILD")
            .capture_output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let watched = |text: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix("cargo::rerun-if-changed="))
            .map(str::to_owned)
            .collect()
    };

    // Without Git or provenance each build gets a nonce, so the script must
    // rerun every time: the absent provenance file stays watched.
    let text = run();
    assert!(
        text.contains("SYQ_BUILD_IDENTITY=v0.6.0+dev.source."),
        "{text}"
    );
    assert!(
        watched(&text).contains(&".cargo_vcs_info.json".to_owned()),
        "{text}"
    );

    // In a checkout, every watched path exists, so an unchanged tree does
    // not rerun the script and recompile.
    let git = |args: &[&str]| {
        assert!(isolated_git_config(&mut Command::new("git"))
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid"
            ])
            .args(args)
            .current_dir(&package)
            .status_guarded()
            .unwrap()
            .success());
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "checkout"]);
    // A packed branch ref has no loose file; its reflog still records commits.
    for packed in [false, true] {
        if packed {
            git(&["pack-refs", "--all"]);
        }
        let text = run();
        assert!(text.contains("SYQ_BUILD_IDENTITY=v0.6.0+dev."), "{text}");
        assert!(!text.contains("+dev.source."), "{text}");
        let paths = watched(&text);
        assert!(paths.contains(&"src".to_owned()), "{text}");
        assert!(paths.iter().any(|path| path.ends_with("HEAD")), "{text}");
        assert!(
            paths.iter().any(|path| path.contains("logs/refs/heads/")),
            "{text}"
        );
        for path in &paths {
            let path = Path::new(path);
            let path = if path.is_absolute() {
                path.to_owned()
            } else {
                package.join(path)
            };
            assert!(
                path.exists(),
                "watched path {} is missing:\n{text}",
                path.display()
            );
        }
    }
}

#[test]
fn binary_inputs_are_watched_and_hashed_while_non_binary_edits_are_ignored() {
    use std::{fs, path::Path, process::Command};

    let root = crate::test_support::tempdir().unwrap();
    let package = root.path().join("package");
    let write = |rel: &str, content: &str| {
        let path = package.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    };

    let binary_files = [
        ("src/main.rs", "fn main() {}\n"),
        ("crates/syq-tune/src/lib.rs", "pub fn tune() {}\n"),
        ("schemas/automation.schema.json", "{}\n"),
        ("build.rs", "fn main() {}\n"),
        (
            "Cargo.toml",
            "[package]\nname = \"syq\"\nversion = \"0.6.0\"\n",
        ),
        ("Cargo.lock", "version = 4\n"),
        (".cargo/config.toml", "[env]\n"),
        ("rust-toolchain.toml", "[toolchain]\nchannel = \"1.94.1\"\n"),
    ];
    let non_binary_files = [
        ("docs/guide.md", "# guide\n"),
        ("scripts/tool.py", "print('ok')\n"),
        (".github/workflows/ci.yml", "name: ci\n"),
        ("tests/integration.rs", "#[test] fn ok() {}\n"),
        ("README.md", "# syq\n"),
        // Verify pathspec `src` is anchored at the package root, not nested dirs.
        ("infra/app/src/index.js", "export default 1;\n"),
    ];
    for (rel, content) in binary_files.into_iter().chain(non_binary_files) {
        write(rel, content);
    }

    let git = |args: &[&str]| {
        let output = isolated_git_config(&mut Command::new("git"))
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .current_dir(&package)
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "initial"]);
    let head = git(&["rev-parse", "--short=12", "HEAD"]);

    let run = || {
        let output = isolated_git_config(&mut Command::new(std::env::current_exe().unwrap()))
            .args(["--exact", "emit_build_script", "--nocapture"])
            .current_dir(&package)
            .env("SYQ_BUILD_SCRIPT_TEST", "1")
            .env("CARGO_MANIFEST_DIR", &package)
            .env("CARGO_PKG_VERSION", "0.6.0")
            .env("GIT_CEILING_DIRECTORIES", root.path())
            .env_remove("SYQ_NIX_REVISION")
            .env_remove("SYQ_HELPER_RELEASE")
            .env_remove("SYQ_RELEASE_BUILD")
            .capture_output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let watched = |text: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix("cargo::rerun-if-changed="))
            .map(str::to_owned)
            .collect()
    };
    let identity = |text: &str| -> String {
        text.lines()
            .find_map(|line| line.strip_prefix("cargo::rustc-env=SYQ_BUILD_IDENTITY="))
            .unwrap_or_else(|| panic!("missing SYQ_BUILD_IDENTITY:\n{text}"))
            .to_owned()
    };
    let assert_dirty = |id: &str, expected_head: &str| {
        let prefix = format!("v0.6.0+dev.{expected_head}.dirty.");
        let hash = id
            .strip_prefix(&prefix)
            .unwrap_or_else(|| panic!("expected dirty identity starting with {prefix}, got {id}"));
        assert_eq!(hash.len(), 12, "{id}");
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
    };

    let clean_expected = format!("v0.6.0+dev.{head}");
    let clean_text = run();
    assert_eq!(identity(&clean_text), clean_expected);
    let paths = watched(&clean_text);
    for expected in [
        "src",
        "crates",
        "schemas",
        "build.rs",
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/config.toml",
        "rust-toolchain.toml",
    ] {
        assert!(
            paths.contains(&expected.to_owned()),
            "missing watched input {expected}:\n{clean_text}"
        );
    }
    for forbidden in ["docs", "scripts", ".github", "tests", "README.md", "infra"] {
        assert!(
            !paths
                .iter()
                .any(|p| p == forbidden || p.starts_with(&format!("{forbidden}/"))),
            "unexpectedly watched non-binary path for {forbidden}:\n{clean_text}"
        );
    }
    assert!(
        !paths
            .iter()
            .any(|p| Path::new(p).file_name() == Some("index".as_ref())),
        "index must not be watched:\n{clean_text}"
    );
    for path in &paths {
        let resolved = if Path::new(path).is_absolute() {
            path.into()
        } else {
            package.join(path)
        };
        assert!(
            resolved.exists(),
            "watched path {} is missing:\n{clean_text}",
            resolved.display()
        );
    }

    // Tracked, untracked, and staged non-binary changes neither dirty the
    // identity nor enter the watched path list.
    for (rel, original) in non_binary_files {
        write(rel, &format!("{original}edited\n"));
    }
    for rel in [
        "docs/new.md",
        "scripts/new.py",
        ".github/workflows/new.yml",
        "tests/new.rs",
        "infra/app/src/new.js",
    ] {
        write(rel, "untracked\n");
    }
    let after_non_binary = run();
    assert_eq!(identity(&after_non_binary), clean_expected);
    assert_eq!(watched(&after_non_binary), paths);

    git(&[
        "add",
        "docs",
        "scripts",
        ".github",
        "tests",
        "README.md",
        "infra",
    ]);
    assert_eq!(identity(&run()), clean_expected);

    // Every tracked binary input dirties the identity when edited and changes
    // the hash on a further edit.
    for (rel, original) in binary_files {
        write(rel, &format!("{original}# edit 1\n"));
        let first = identity(&run());
        assert_dirty(&first, &head);

        write(rel, &format!("{original}# edit 2\n"));
        let second = identity(&run());
        assert_dirty(&second, &head);
        assert_ne!(first, second, "second edit to {rel} kept the same hash");

        write(rel, original);
        assert_eq!(identity(&run()), clean_expected, "reverted {rel}");
    }

    // New files under `src/` and `schemas/` dirty the identity identically
    // whether untracked or staged, so omitting `.git/index` stays consistent.
    write("src/new.rs", "pub fn added() {}\n");
    let untracked_src = identity(&run());
    assert_dirty(&untracked_src, &head);
    git(&["add", "src/new.rs"]);
    assert_eq!(identity(&run()), untracked_src);
    write("src/new.rs", "pub fn added_v2() {}\n");
    let edited_staged_src = identity(&run());
    assert_dirty(&edited_staged_src, &head);
    assert_ne!(edited_staged_src, untracked_src);
    fs::remove_file(package.join("src/new.rs")).unwrap();
    assert_eq!(identity(&run()), clean_expected);
    git(&["reset", "-q", "--", "src/new.rs"]);

    // Untracked/newly-staged symlinks hash the target file's content so edits
    // to the target produce a distinct build identity.
    #[cfg(unix)]
    {
        write("docs/linked.rs", "pub fn linked() -> u32 { 1 }\n");
        std::os::unix::fs::symlink("../docs/linked.rs", package.join("src/linked.rs")).unwrap();
        let link_v1 = identity(&run());
        assert_dirty(&link_v1, &head);
        git(&["add", "src/linked.rs"]);
        assert_eq!(identity(&run()), link_v1);
        write("docs/linked.rs", "pub fn linked() -> u32 { 2 }\n");
        let link_v2 = identity(&run());
        assert_dirty(&link_v2, &head);
        assert_ne!(link_v1, link_v2);
        fs::remove_file(package.join("src/linked.rs")).unwrap();
        fs::remove_file(package.join("docs/linked.rs")).unwrap();
        git(&["reset", "-q", "--", "src/linked.rs"]);
        assert_eq!(identity(&run()), clean_expected);
    }

    // Unstaged `mv` and staged `git mv` also produce the same dirty identity.
    fs::rename(package.join("src/main.rs"), package.join("src/moved.rs")).unwrap();
    let unstaged_mv = identity(&run());
    assert_dirty(&unstaged_mv, &head);
    fs::rename(package.join("src/moved.rs"), package.join("src/main.rs")).unwrap();
    git(&["mv", "src/main.rs", "src/moved.rs"]);
    assert_eq!(identity(&run()), unstaged_mv);
    git(&["mv", "src/moved.rs", "src/main.rs"]);
    assert_eq!(identity(&run()), clean_expected);

    write("schemas/extra.json", "{}\n");
    let untracked_schema = identity(&run());
    assert_dirty(&untracked_schema, &head);
    fs::remove_file(package.join("schemas/extra.json")).unwrap();
    assert_eq!(identity(&run()), clean_expected);

    write("crates/syq-tune/src/extra.rs", "pub fn extra() {}\n");
    let untracked_crate = identity(&run());
    assert_dirty(&untracked_crate, &head);
    fs::remove_file(package.join("crates/syq-tune/src/extra.rs")).unwrap();
    assert_eq!(identity(&run()), clean_expected);

    // Committing the staged non-binary changes updates HEAD, so the clean
    // identity advances to the new commit revision.
    git(&["commit", "-qm", "non-binary edits"]);
    let new_head = git(&["rev-parse", "--short=12", "HEAD"]);
    assert_ne!(new_head, head);
    assert_eq!(identity(&run()), format!("v0.6.0+dev.{new_head}"));
}
