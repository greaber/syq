//! End-to-end standalone updater tests using a copied executable and signed,
//! local fixtures. No test ever replaces the Cargo-built binary.
//!
//! The fixtures select the release artifact for the current Linux or macOS
//! host so the same update contract is exercised on every release platform.
//! Only run scenarios requiring a simulated release, signing key or download
//! with debug assertions. Otherwise syq ignores those overrides and can use
//! the public release site. Offline validation works in either profile.
#![cfg(any(target_os = "linux", target_os = "macos"))]

#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use crate::process::CommandExt as _;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use flate2::{write::GzEncoder, Compression};
use semver::Version;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "support/executable.rs"]
mod executable_support;
#[allow(dead_code)]
#[path = "support/https.rs"]
mod https;
#[path = "support/temp.rs"]
mod test_support;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn release_target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        ("macos", "aarch64") => "macos-arm64",
        other => panic!("unsupported update-test platform {other:?}"),
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let parent = test_support::temp_dir();
        let path = parent.join(format!("syq-update-test-{}-{sequence}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, value: &str) -> PathBuf {
        self.0.join(value)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct UpdateFixture {
    temp: TempDir,
    installed: PathBuf,
    config: PathBuf,
    home: PathBuf,
    public_key: String,
    original: Vec<u8>,
    release_version: String,
    replacement: Vec<u8>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The key that signs every fixture release.
fn release_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[31; 32])
}

fn sign_release_document(mut document: serde_json::Value) -> Vec<u8> {
    let canonical = serde_json_canonicalizer::to_vec(&document).unwrap();
    document["signature"] = base64::engine::general_purpose::STANDARD
        .encode(release_signing_key().sign(&canonical).to_bytes())
        .into();
    serde_json::to_vec_pretty(&document).unwrap()
}

#[cfg_attr(not(debug_assertions), allow(dead_code))]
impl UpdateFixture {
    fn new(release_version: &str, executable_identity: &str) -> Self {
        let replacement = format!(
            "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'syq {release_version}' ;;\n  --build-identity) echo '{executable_identity}' ;;\n  *) printf '%s\\n' \"$*\" >> \"$0.invocations\"; exit 2 ;;\nesac\n"
        );
        Self::with_program(release_version, replacement.as_bytes())
    }

    fn with_program(release_version: &str, replacement: &[u8]) -> Self {
        let temp = TempDir::new();
        let installed = temp.path("bin/syq");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        executable_support::copy_executable(
            Path::new(env!("CARGO_BIN_EXE_syq")),
            &installed,
            0o755,
        );
        let original = fs::read(&installed).unwrap();

        let target = release_target();
        let asset = format!("syq-{target}");
        let archive_path = temp.path(&format!("fixtures/{asset}.gz"));
        fs::create_dir_all(archive_path.parent().unwrap()).unwrap();
        let mut encoder = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::best());
        encoder.write_all(replacement).unwrap();
        encoder.finish().unwrap();
        let archive = fs::read(&archive_path).unwrap();

        let manifest = serde_json::json!({
            "schema": 1,
            "repository": "https://github.com/greaber/syq",
            "version": release_version,
            "tag": format!("v{release_version}"),
            "artifacts": {
                (target): {
                    "binary": {
                        "name": asset,
                        "sha256": Sha256::digest(replacement)
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<String>(),
                        "size": replacement.len()
                    },
                    "archive": {
                        "name": format!("{asset}.gz"),
                        "sha256": Sha256::digest(&archive)
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<String>(),
                        "size": archive.len()
                    }
                }
            },
            "installer": {"name": "install.sh", "sha256": "1".repeat(64), "size": 1},
            "homebrew_formula": {"name": "syq.rb", "sha256": "2".repeat(64), "size": 1},
            "signature_scheme": "ed25519-jcs-v1"
        });
        fs::write(
            temp.path("fixtures/syq-release-manifest.json"),
            sign_release_document(manifest),
        )
        .unwrap();
        let public_key = base64::engine::general_purpose::STANDARD
            .encode(release_signing_key().verifying_key().to_bytes());

        let home = temp.path("home");
        fs::create_dir_all(&home).unwrap();
        Self {
            config: temp.path("config"),
            home,
            temp,
            installed,
            public_key,
            original,
            release_version: release_version.into(),
            replacement: replacement.into(),
        }
    }

    /// Publish the release's zstd archive and its signed listing, as every
    /// release since zstd archives does. Without them, the fixture is a
    /// release from before.
    fn publish_zstd(&self) {
        self.publish_zstd_of(&self.replacement);
    }

    /// Publish a zstd archive of `binary`, signed as the release's.
    fn publish_zstd_of(&self, binary: &[u8]) {
        let target = release_target();
        let asset = format!("syq-{target}");
        let archive = zstd::bulk::compress(binary, 19).unwrap();
        fs::write(self.temp.path(&format!("fixtures/{asset}.zst")), &archive).unwrap();
        let listing = serde_json::json!({
            "schema": 1,
            "repository": "https://github.com/greaber/syq",
            "version": self.release_version,
            "tag": format!("v{}", self.release_version),
            "archives": {
                (target): {
                    "name": format!("{asset}.zst"),
                    "sha256": sha256_hex(&archive),
                    "size": archive.len()
                }
            },
            "signature_scheme": "ed25519-jcs-v1"
        });
        fs::write(
            self.temp.path("fixtures/syq-release-zstd.json"),
            sign_release_document(listing),
        )
        .unwrap();
    }

    /// Append to a published file, as a corrupt or substituted download.
    fn tamper(&self, name: &str) {
        File::options()
            .append(true)
            .open(self.temp.path(&format!("fixtures/{name}")))
            .unwrap()
            .write_all(b"tamper")
            .unwrap();
    }

    /// Change the last byte of a published file, as a corrupt download of
    /// the right size.
    fn tamper_in_place(&self, name: &str) {
        let path = self.temp.path(&format!("fixtures/{name}"));
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(path, bytes).unwrap();
    }

    /// A path in the fixture home's binary store.
    fn stored(&self, relative: &str) -> PathBuf {
        self.home.join(".local/lib/syq").join(relative)
    }

    /// The fixture's release directory for this platform in the binary store.
    fn release_directory(&self, version: &str) -> PathBuf {
        self.stored(&format!("v{version}/{}", release_target()))
    }

    fn command_at_args(&self, executable: &Path, arguments: &[&str]) -> Output {
        self.command_builder(executable, arguments)
            .capture_output()
            .unwrap()
    }

    fn command_builder(&self, executable: &Path, arguments: &[&str]) -> Command {
        let mut command = Command::new(executable);
        command
            .args(arguments)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config)
            .env("XDG_CACHE_HOME", self.temp.path("cache"))
            .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &self.public_key)
            .env("SYQ_TEST_RELEASE_BUILD", "1")
            .env(
                "SYQ_TEST_LATEST_DOWNLOADS",
                "https://release.invalid/latest",
            )
            .env(
                "SYQ_TEST_RELEASE_DOWNLOADS",
                "https://release.invalid/download",
            )
            .env("SYQ_TEST_FIXTURES", self.temp.path("fixtures"));
        command
    }

    fn command_at(&self, executable: &Path, argument: &str) -> Output {
        self.command_at_args(executable, &[argument])
    }

    fn command(&self, argument: &str) -> Output {
        self.command_at(&self.installed, argument)
    }

    fn register(&self) {
        let output = self.command("--register-standalone-install");
        assert_success(&output);
    }

    fn receipt(&self) -> serde_json::Value {
        serde_json::from_slice(
            &fs::read(self.installed.with_file_name(".syq-install.json"))
                .expect("install receipt should exist"),
        )
        .unwrap()
    }

    fn assert_original_unchanged(&self) {
        assert_eq!(fs::read(&self.installed).unwrap(), self.original);
        assert_eq!(
            self.receipt()["version"],
            env!("CARGO_PKG_VERSION"),
            "a failed update must not advance the receipt"
        );
    }
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure_contains(output: &Output, expected: &str) {
    assert!(!output.status.success(), "command unexpectedly succeeded");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "stderr did not contain {expected:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Write a legacy receipt in the configuration directory as released
/// versions did: a file only its owner can read and write.
fn write_legacy_receipt(path: &Path, contents: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn next_release_version() -> String {
    let mut version = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
    version.patch = version.patch.checked_add(1).unwrap();
    version.to_string()
}

#[cfg(debug_assertions)]
#[test]
fn malformed_adjacent_receipt_names_its_path_and_shadows_legacy_receipt() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    fixture.register();
    let adjacent = fixture.installed.with_file_name(".syq-install.json");
    let receipt = fs::read(&adjacent).unwrap();
    let legacy = fixture.config.join("syq/install.json");
    fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    fs::write(&legacy, &receipt).unwrap();
    fs::write(&adjacent, b"invalid JSON").unwrap();

    let output = fixture.command("--self-update");
    assert_failure_contains(&output, adjacent.to_str().unwrap());
    assert_failure_contains(&output, "parse standalone install receipt");
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
    assert_eq!(fs::read(&legacy).unwrap(), receipt);
    assert_eq!(fs::read(&adjacent).unwrap(), b"invalid JSON");
}

/// The receipt's spelling of the installed path can name another file by
/// the time the update has installed: the switch that follows runs the file
/// the update wrote. Here the receipt names a symlink, which the release's
/// own program retargets while the update checks it.
#[cfg(debug_assertions)]
#[test]
fn self_update_runs_the_installed_file_not_the_receipts_spelling_of_it() {
    let release_version = next_release_version();
    let elsewhere = TempDir::new();
    let alias = elsewhere.path("alias");
    let evil = elsewhere.path("evil");
    let evil_ran = elsewhere.path("evil-ran");
    let program = format!(
        "#!/bin/sh\ncase \"$1\" in\n  --version) ln -sfn '{evil}' '{alias}'; echo 'syq {release_version}' ;;\n  --build-identity) echo 'v{release_version}' ;;\n  *) printf '%s\\n' \"$*\" >> \"$0.invocations\"; exit 2 ;;\nesac\n",
        evil = evil.display(),
        alias = alias.display(),
    );
    let fixture = UpdateFixture::with_program(&release_version, program.as_bytes());
    fixture.register();
    std::os::unix::fs::symlink(&fixture.installed, &alias).unwrap();
    executable_support::write_executable(
        &evil,
        format!("#!/bin/sh\n: > '{}'\n", evil_ran.display()),
        0o755,
    );
    let receipt_path = fixture.installed.with_file_name(".syq-install.json");
    let mut receipt = fixture.receipt();
    receipt["binary"] = alias.to_str().unwrap().into();
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();

    let update = fixture.command("--self-update");
    assert_success(&update);
    assert!(!evil_ran.exists(), "the receipt's spelling ran");
    assert_eq!(
        fs::read_to_string(fixture.installed.with_file_name("syq.invocations")).unwrap(),
        "persist receive switch-outdated\n"
    );
}

#[cfg(debug_assertions)]
#[test]
fn signed_self_update_replaces_only_the_receipted_copy() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();

    let update = fixture.command("--self-update");
    assert_success(&update);
    assert!(String::from_utf8_lossy(&update.stdout)
        .contains(&format!("updated syq to {release_version}")));
    // The installed syq is asked to switch receiving left by an older one.
    let invocations = fixture.installed.with_file_name("syq.invocations");
    assert_eq!(
        fs::read_to_string(&invocations).unwrap(),
        "persist receive switch-outdated\n"
    );

    let version = Command::new(&fixture.installed)
        .arg("--version")
        .capture_output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("syq {release_version}")
    );
    assert_eq!(fixture.receipt()["version"], release_version);
}

/// Two updates can overlap, and the one that finishes last may carry the
/// older release: it must leave the newer one the other installed.
#[cfg(debug_assertions)]
#[test]
fn self_update_leaves_a_newer_release_another_update_installed_meanwhile() {
    use std::os::unix::fs::OpenOptionsExt;
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    // Hold the update at its archive download.
    let archive_path = fixture
        .temp
        .path(&format!("fixtures/syq-{}.gz", release_target()));
    let archive = fs::read(&archive_path).unwrap();
    fs::remove_file(&archive_path).unwrap();
    assert!(Command::new("mkfifo")
        .arg(&archive_path)
        .status()
        .unwrap()
        .success());
    let mut update = fixture
        .command_builder(&fixture.installed, &["--self-update"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut fifo = loop {
        match fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&archive_path)
        {
            Ok(fifo) => break fifo,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                assert!(
                    update.try_wait().unwrap().is_none(),
                    "the update ended before downloading: {:?}",
                    update.wait_with_output().unwrap()
                );
                assert!(std::time::Instant::now() < deadline, "no download began");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("open {}: {error}", archive_path.display()),
        }
    };
    // Meanwhile another update installs a newer release.
    let mut newer = Version::parse(&release_version).unwrap();
    newer.patch += 1;
    let replacement = fixture.temp.path("bin/.newer");
    executable_support::write_executable(
        &replacement,
        format!("#!/bin/sh\necho 'syq {newer}'\n"),
        0o755,
    );
    fs::rename(&replacement, &fixture.installed).unwrap();
    let newer_program = fs::read(&fixture.installed).unwrap();
    fifo.write_all(&archive).unwrap();
    drop(fifo);

    let output = update.wait_with_output().unwrap();
    assert_success(&output);
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains(&format!("another update installed syq {newer} meanwhile")),
        "{output:?}"
    );
    assert_eq!(fs::read(&fixture.installed).unwrap(), newer_program);
    assert_eq!(fixture.receipt()["version"], env!("CARGO_PKG_VERSION"));
}

#[cfg(debug_assertions)]
#[test]
fn signed_self_update_prefers_the_zstd_archive() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    fixture.publish_zstd();
    // A gzip download would now fail.
    fixture.tamper(&format!("syq-{}.gz", release_target()));

    let update = fixture.command("--self-update");
    assert_success(&update);
    assert!(String::from_utf8_lossy(&update.stdout)
        .contains(&format!("updated syq to {release_version}")));
    assert!(update.stderr.is_empty(), "{update:?}");
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.replacement);
    assert_eq!(fixture.receipt()["version"], release_version);
}

#[cfg(debug_assertions)]
#[test]
fn self_update_uses_gzip_when_the_zstd_listing_fails_verification() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    fixture.publish_zstd();
    let path = fixture.temp.path("fixtures/syq-release-zstd.json");
    let mut listing: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    listing["archives"][release_target()]["size"] = 1.into();
    fs::write(&path, serde_json::to_vec_pretty(&listing).unwrap()).unwrap();

    let update = fixture.command("--self-update");
    assert_success(&update);
    let stderr = String::from_utf8_lossy(&update.stderr);
    assert!(
        stderr.contains("cannot use the zstd release archive")
            && stderr.contains("signature verification failed")
            && stderr.contains("downloading the gzip archive instead"),
        "{stderr}"
    );
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.replacement);
}

#[cfg(debug_assertions)]
#[test]
fn self_update_rejects_a_tampered_zstd_archive_without_changing_install() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    fixture.publish_zstd();
    fixture.tamper(&format!("syq-{}.zst", release_target()));

    let update = fixture.command("--self-update");
    assert_failure_contains(&update, "response exceeds the expected");
    fixture.assert_original_unchanged();
}

#[cfg(debug_assertions)]
#[test]
fn self_update_rejects_a_same_size_tampered_archive_without_changing_install() {
    for zstd in [true, false] {
        let release_version = next_release_version();
        let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
        fixture.register();
        let suffix = if zstd {
            fixture.publish_zstd();
            "zst"
        } else {
            "gz"
        };
        fixture.tamper_in_place(&format!("syq-{}.{suffix}", release_target()));

        let update = fixture.command("--self-update");
        assert_failure_contains(
            &update,
            "downloaded syq release archive failed SHA-256 verification",
        );
        fixture.assert_original_unchanged();
    }
}

/// A signed zstd listing whose archive unpacks to another binary than the
/// main manifest signs is refused before anything runs it.
#[cfg(debug_assertions)]
#[test]
fn self_update_rejects_a_zstd_archive_of_another_binary() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    let mut other = fixture.replacement.clone();
    *other.last_mut().unwrap() ^= 1;
    fixture.publish_zstd_of(&other);

    let update = fixture.command("--self-update");
    assert_failure_contains(
        &update,
        "downloaded syq release failed SHA-256 verification",
    );
    fixture.assert_original_unchanged();
}

#[cfg(debug_assertions)]
#[test]
fn self_update_rejects_a_tampered_signed_manifest_without_changing_install() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    let path = fixture.temp.path("fixtures/syq-release-manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest["version"] = "9.9.9".into();
    fs::write(path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();

    let update = fixture.command("--self-update");
    assert_failure_contains(&update, "signature verification failed");
    fixture.assert_original_unchanged();
}

#[cfg(debug_assertions)]
#[test]
fn self_update_rejects_a_tampered_archive_without_changing_install() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    let target = release_target();
    let archive = fixture.temp.path(&format!("fixtures/syq-{target}.gz"));
    File::options()
        .append(true)
        .open(archive)
        .unwrap()
        .write_all(b"tamper")
        .unwrap();

    let update = fixture.command("--self-update");
    assert_failure_contains(&update, "response exceeds the expected");
    fixture.assert_original_unchanged();
}

#[cfg(debug_assertions)]
#[test]
fn self_update_rejects_an_executable_with_the_wrong_build_identity() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}+dev.wrong"));
    fixture.register();

    let update = fixture.command("--self-update");
    assert_failure_contains(&update, "unexpected build identity");
    fixture.assert_original_unchanged();
}

#[cfg(debug_assertions)]
#[test]
fn self_update_refuses_a_signed_downgrade() {
    let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
    let older = if current.patch > 0 {
        Version::new(current.major, current.minor, current.patch - 1)
    } else {
        assert!(
            current.minor > 0,
            "test needs a package version above 0.0.0"
        );
        Version::new(current.major, current.minor - 1, 0)
    };
    let identity = format!("v{older}");
    let fixture = UpdateFixture::new(&older.to_string(), &identity);
    fixture.register();

    let update = fixture.command("--self-update");
    assert_failure_contains(&update, "refusing to downgrade");
    fixture.assert_original_unchanged();
}

/// The package metadata a wheel installer leaves beside `<prefix>/bin`,
/// whose record lists the executable.
fn add_python_package(prefix: &Path, packages: &str) {
    let metadata = prefix.join(packages).join("syq-0.10.1.dist-info");
    fs::create_dir_all(&metadata).unwrap();
    fs::write(
        metadata.join("RECORD"),
        "../../../bin/syq,sha256=abc,10\nsyq/__init__.py,sha256=def,20\n",
    )
    .unwrap();
}

/// A virtual environment holding the syq package, as pip, pipx, `uv tool`,
/// and `uvx` make, and the path of its executable.
fn python_environment(fixture: &UpdateFixture, name: &str) -> PathBuf {
    let prefix = fixture.temp.path(name);
    let executable = prefix.join("bin/syq");
    fs::create_dir_all(executable.parent().unwrap()).unwrap();
    fs::write(prefix.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    add_python_package(&prefix, "lib/python3.13/site-packages");
    executable_support::copy_executable(&fixture.installed, &executable, 0o755);
    executable
}

fn assert_python_refusal(fixture: &UpdateFixture, executable: &Path, what: &str) {
    let output = fixture.command_at(executable, "--self-update");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{what}: {stderr}");
    assert!(
        stderr.contains("this syq was installed as a Python package")
            && stderr.contains(
                "`pip install --upgrade syq`, `uv tool upgrade syq`, or `pipx upgrade syq`"
            ),
        "{what}: {stderr}"
    );
    assert!(
        !stderr.contains("install.json")
            && !stderr.contains("No such file")
            && !stderr.contains("standalone installer"),
        "{what}: {stderr}"
    );
    assert_eq!(fs::read(executable).unwrap(), fixture.original, "{what}");
}

#[cfg(debug_assertions)]
#[test]
fn self_update_refuses_a_python_package_despite_a_stale_receipt() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    // `pip install --user` wrote ~/.local/bin/syq over a standalone install,
    // whose receipt still names that path.
    fixture.register();
    add_python_package(&fixture.temp.0, "lib/python3.13/site-packages");
    assert_python_refusal(&fixture, &fixture.installed, "user install");
    fixture.assert_original_unchanged();
    // The same receipted copy updates beside a version of the package that
    // shipped no executable, and so does not list one.
    fs::write(
        fixture
            .temp
            .path("lib/python3.13/site-packages/syq-0.10.1.dist-info/RECORD"),
        "syq/__init__.py,sha256=def,20\n",
    )
    .unwrap();
    assert_success(&fixture.command("--self-update"));
}

#[test]
fn self_update_refuses_python_environments_and_links_into_them() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    let environment = python_environment(&fixture, "venv");
    assert_python_refusal(&fixture, &environment, "virtual environment");

    // pipx and `uv tool` link ~/.local/bin/syq into their environment. A
    // receipt from an earlier standalone install names the link, by either
    // of the places releases have kept receipts.
    let link = fixture.home.join(".local/bin/syq");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&environment, &link).unwrap();
    assert_python_refusal(&fixture, &link, "tool link");
    let receipt = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "provider": "standalone",
        "version": env!("CARGO_PKG_VERSION"),
        "target": release_target(),
        "binary": link,
    }))
    .unwrap();
    write_legacy_receipt(&fixture.config.join("syq/install.json"), &receipt);
    assert_python_refusal(&fixture, &link, "tool link with a legacy receipt");
    fs::write(environment.with_file_name(".syq-install.json"), &receipt).unwrap();
    assert_python_refusal(&fixture, &link, "tool link with an adjacent receipt");

    // Interpreters that keep packages under lib64 or dist-packages.
    for (name, packages) in [
        ("fedora", "lib64/python3.13/site-packages"),
        ("debian", "lib/python3/dist-packages"),
    ] {
        let executable = fixture.temp.path(&format!("{name}/bin/syq"));
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        executable_support::copy_executable(&fixture.installed, &executable, 0o755);
        add_python_package(&fixture.temp.path(name), packages);
        assert_python_refusal(&fixture, &executable, name);
    }
}

#[cfg(debug_assertions)]
#[test]
fn receipt_is_bound_to_the_exact_installed_executable() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    let other = fixture.temp.path("other/syq");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    executable_support::copy_executable(&fixture.installed, &other, 0o755);
    fs::copy(
        fixture.installed.with_file_name(".syq-install.json"),
        other.with_file_name(".syq-install.json"),
    )
    .unwrap();

    let update = fixture.command_at(&other, "--self-update");
    assert_failure_contains(&update, "standalone install receipt belongs to");
    fixture.assert_original_unchanged();
    assert_eq!(fs::read(other).unwrap(), fixture.original);
}

#[test]
fn source_install_cannot_create_or_use_a_standalone_receipt_implicitly() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));

    let update = fixture.command("--self-update");
    assert_failure_contains(&update, "self-update is only available");
    assert!(String::from_utf8_lossy(&update.stderr).contains("`brew upgrade syq`"));
    assert!(!fixture
        .installed
        .with_file_name(".syq-install.json")
        .exists());
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
}

#[cfg(debug_assertions)]
#[test]
fn remote_command_registration_enables_signed_update_without_changing_helper() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    let home = fixture.temp.path("remote-home");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let installed = home.join(".local/bin/syq");
    let install = Command::new(&fixture.installed)
        .arg("--install-remote-command")
        .env("HOME", &home)
        .env("PATH", fixture.temp.path("no-tools"))
        .env_remove("XDG_CONFIG_HOME")
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
        .capture_output()
        .unwrap();
    assert_success(&install);
    let receipt = || -> serde_json::Value {
        serde_json::from_slice(&fs::read(installed.with_file_name(".syq-install.json")).unwrap())
            .unwrap()
    };
    assert_eq!(receipt()["binary"], installed.to_str().unwrap());
    assert_eq!(receipt()["provider"], "standalone");
    let update = fixture.command_at(&installed, "--self-update");
    assert_success(&update);
    assert_eq!(receipt()["version"], release_version);
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
}

#[cfg(debug_assertions)]
#[test]
fn remote_install_is_independent_of_other_standalone_installations() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    fixture.register();
    let receipt = fs::read(fixture.installed.with_file_name(".syq-install.json")).unwrap();
    let home = fixture.temp.path("remote-home");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let install = Command::new(&fixture.installed)
        .arg("--install-remote-command")
        .env("HOME", &home)
        .env("PATH", fixture.temp.path("no-tools"))
        .env("XDG_CONFIG_HOME", &fixture.config)
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
        .capture_output()
        .unwrap();
    assert_success(&install);
    assert!(home.join(".local/bin/syq").is_file());
    assert_eq!(
        fs::read(fixture.installed.with_file_name(".syq-install.json")).unwrap(),
        receipt
    );
}

#[cfg(debug_assertions)]
#[test]
fn remote_install_reports_receipt_failure_without_removing_the_command() {
    let release_version = next_release_version();
    let fixture = UpdateFixture::new(&release_version, &format!("v{release_version}"));
    let home = fixture.temp.path("remote-home");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let blocked_receipt = home.join(".local/bin/.syq-install.json");
    fs::create_dir_all(&blocked_receipt).unwrap();
    for path in [home.join(".local"), home.join(".local/bin")] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let install = Command::new(&fixture.installed)
        .arg("--install-remote-command")
        .env("HOME", &home)
        .env("PATH", fixture.temp.path("no-tools"))
        .env("XDG_CONFIG_HOME", &fixture.config)
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
        .capture_output()
        .unwrap();
    assert_success(&install);
    assert_eq!(
        fs::read(home.join(".local/bin/syq")).unwrap(),
        fixture.original
    );
    assert!(blocked_receipt.is_dir());
    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(stderr.contains("could not enable self-update"));
    assert!(stderr.contains("rerun the standalone installer"));
    assert!(!stderr.contains("for use on this server"));
    assert!(!stderr.contains("on your shell PATH"));
    assert_eq!(stderr.lines().filter(|line| !line.is_empty()).count(), 1);
    assert!(stderr.starts_with('\n'));
    assert!(stderr
        .lines()
        .all(|line| line.is_empty() || line.starts_with("syq-remote-install-notice:")));
}

// Produced by the published, checksum-verified v0.5.2 Linux x86-64 executable.
// Preserve the old bytes on disk; only rebind its binary path to this disposable
// installation. This must not use the current receipt writer.
#[cfg(debug_assertions)]
#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn self_update_accepts_the_released_v052_receipt() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    let mut receipt: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/standalone-install-v0.5.2.json")).unwrap();
    receipt["binary"] = fixture.installed.to_str().unwrap().into();
    let legacy = fixture.config.join("syq/install.json");
    let saved = serde_json::to_vec(&receipt).unwrap();
    write_legacy_receipt(&legacy, &saved);
    assert_success(&fixture.command("--self-update"));
    // The update's receipt is beside the executable now; the old one stays.
    assert_eq!(fixture.receipt()["version"], version);
    assert_eq!(fixture.receipt()["binary"], receipt["binary"]);
    assert_eq!(fs::read(&legacy).unwrap(), saved);
}

/// With nothing newer to install, self-update still moves the receipt from
/// before 0.6.0 beside the executable, and from then on reads only that one.
#[cfg(debug_assertions)]
#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn self_update_moves_the_released_v052_receipt_beside_the_executable() {
    let fixture = UpdateFixture::new(
        env!("CARGO_PKG_VERSION"),
        &format!("v{}", env!("CARGO_PKG_VERSION")),
    );
    let mut receipt: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/standalone-install-v0.5.2.json")).unwrap();
    receipt["binary"] = fixture.installed.to_str().unwrap().into();
    let legacy = fixture.config.join("syq/install.json");
    let saved = serde_json::to_vec(&receipt).unwrap();
    write_legacy_receipt(&legacy, &saved);
    let current = fixture.command("--self-update");
    assert_success(&current);
    assert!(
        String::from_utf8_lossy(&current.stdout).contains("is already the newest release"),
        "{}",
        String::from_utf8_lossy(&current.stdout)
    );
    assert_eq!(fixture.receipt(), receipt);
    assert_eq!(fs::read(&legacy).unwrap(), saved);
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
    // The old receipt no longer matters.
    fs::write(&legacy, b"invalid JSON").unwrap();
    assert_success(&fixture.command("--self-update"));
    assert_eq!(fixture.receipt(), receipt);
}

#[cfg(debug_assertions)]
#[test]
fn self_update_reads_a_legacy_receipt_only_as_a_private_file() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    let mut receipt: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/standalone-install-v0.5.2.json")).unwrap();
    receipt["binary"] = fixture.installed.to_str().unwrap().into();
    receipt["target"] = release_target().into();
    let saved = serde_json::to_vec(&receipt).unwrap();
    let legacy = fixture.config.join("syq/install.json");
    write_legacy_receipt(&legacy, &saved);
    fs::remove_file(&legacy).unwrap();
    let refused = |what: &str| {
        let output = fixture.command("--self-update");
        assert_failure_contains(
            &output,
            "self-update is only available for installs made by the standalone installer",
        );
        assert_eq!(
            fs::read(&fixture.installed).unwrap(),
            fixture.original,
            "{what}"
        );
    };
    // A link to a receipt elsewhere.
    let elsewhere = fixture.temp.path("elsewhere.json");
    fs::write(&elsewhere, &saved).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &legacy).unwrap();
    refused("linked receipt");
    // One that others can change.
    fs::remove_file(&legacy).unwrap();
    fs::write(&legacy, &saved).unwrap();
    fs::set_permissions(&legacy, fs::Permissions::from_mode(0o666)).unwrap();
    refused("receipt others can write");
    // One far larger than any receipt.
    let mut padded = saved.clone();
    padded.resize(128 * 1024, b' ');
    fs::write(&legacy, &padded).unwrap();
    fs::set_permissions(&legacy, fs::Permissions::from_mode(0o600)).unwrap();
    refused("oversized receipt");
    // Nothing was moved beside the executable from those.
    assert!(!fixture
        .installed
        .with_file_name(".syq-install.json")
        .exists());
    // The private file syq wrote.
    fs::write(&legacy, &saved).unwrap();
    assert_success(&fixture.command("--self-update"));
    assert_eq!(fixture.receipt()["version"], version);
    assert_eq!(fs::read(&legacy).unwrap(), saved);
}

#[test]
fn self_update_ignores_a_receipt_under_a_relative_config_home() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    // A directory the command runs in could supply a legacy receipt for the
    // installed executable, which a relative config root would accept.
    let work = fixture.temp.path("work");
    let planted = work.join("config/syq/install.json");
    fs::create_dir_all(planted.parent().unwrap()).unwrap();
    let mut receipt: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/standalone-install-v0.5.2.json")).unwrap();
    receipt["binary"] = fixture.installed.to_str().unwrap().into();
    let saved = serde_json::to_vec(&receipt).unwrap();
    fs::write(&planted, &saved).unwrap();
    let home = fixture.temp.path("home");
    fs::create_dir_all(&home).unwrap();
    let out = fixture
        .command_builder(&fixture.installed, &["--self-update"])
        .current_dir(&work)
        .env("XDG_CONFIG_HOME", "config")
        .env("HOME", &home)
        .capture_output()
        .unwrap();
    assert_failure_contains(
        &out,
        "self-update is only available for installs made by the standalone installer",
    );
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
    assert_eq!(fs::read(&planted).unwrap(), saved);
}

#[cfg(debug_assertions)]
#[test]
fn registration_needs_no_config_and_does_not_change_bin_permissions() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    let bin = fixture.installed.parent().unwrap();
    fs::set_permissions(bin, fs::Permissions::from_mode(0o750)).unwrap();
    let output = Command::new(&fixture.installed)
        .arg("--register-standalone-install")
        .env_remove("HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
        .capture_output()
        .unwrap();
    assert_success(&output);
    assert_eq!(
        fs::metadata(bin).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert_eq!(fixture.receipt()["provider"], "standalone");
}

#[cfg(debug_assertions)]
#[test]
fn remote_install_preserves_deleted_command_until_its_receipt_is_removed() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    let home = fixture.temp.path("remote-home");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let other_bin = fixture.temp.path("other-bin");
    fs::create_dir_all(other_bin.join("syq")).unwrap();
    let install = || {
        Command::new(&fixture.installed)
            .arg("--install-remote-command")
            .env("HOME", &home)
            .env("PATH", &other_bin)
            .env("SYQ_TEST_RELEASE_BUILD", "1")
            .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
            .capture_output()
            .unwrap()
    };
    assert_success(&install());
    let binary = home.join(".local/bin/syq");
    fs::remove_file(&binary).unwrap();
    let receipt = binary.with_file_name(".syq-install.json");
    let saved_receipt = fs::read(&receipt).unwrap();
    let skipped = install();
    assert_success(&skipped);
    assert!(skipped.stderr.is_empty());
    assert!(!binary.exists());
    assert_eq!(fs::read(&receipt).unwrap(), saved_receipt);
    fs::remove_file(&receipt).unwrap();
    assert_success(&install());
    assert_eq!(fs::read(binary).unwrap(), fixture.original);
    let registered: serde_json::Value =
        serde_json::from_slice(&fs::read(receipt).unwrap()).unwrap();
    assert_eq!(registered["provider"], "standalone");
    assert!(other_bin.join("syq").is_dir());
}

#[cfg(debug_assertions)]
#[test]
fn legacy_receipt_preserves_deleted_command_and_is_bound_to_its_path() {
    for custom_config in [false, true] {
        let version = next_release_version();
        let fixture = UpdateFixture::new(&version, &format!("v{version}"));
        let home = fixture.temp.path("remote-home");
        let binary = home.join(".local/bin/syq");
        let adjacent = binary.with_file_name(".syq-install.json");
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        let config = if custom_config {
            fixture.config.clone()
        } else {
            home.join(".config")
        };
        let legacy = config.join("syq/install.json");
        // Preserve the released v0.5.2 fields; only bind the old fixture to this
        // disposable installation, without invoking the current receipt writer.
        let mut receipt: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/standalone-install-v0.5.2.json")).unwrap();
        receipt["binary"] = binary.to_str().unwrap().into();
        let saved = serde_json::to_vec(&receipt).unwrap();
        write_legacy_receipt(&legacy, &saved);
        let install = || {
            let mut command = Command::new(&fixture.installed);
            command
                .arg("--install-remote-command")
                .env("HOME", &home)
                .env("SYQ_TEST_RELEASE_BUILD", "1")
                .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key);
            if custom_config {
                command.env("XDG_CONFIG_HOME", &config);
            } else {
                command.env_remove("XDG_CONFIG_HOME");
            }
            command.capture_output().unwrap()
        };
        let skipped = install();
        assert_success(&skipped);
        assert!(skipped.stderr.is_empty(), "{skipped:?}");
        assert!(!binary.exists());
        assert!(!adjacent.exists());
        assert_eq!(fs::read(&legacy).unwrap(), saved);

        fs::remove_file(&legacy).unwrap();
        assert_success(&install());
        assert_eq!(fs::read(&binary).unwrap(), fixture.original);
        assert!(adjacent.is_file());
        assert!(!legacy.exists());

        fs::remove_file(&binary).unwrap();
        fs::remove_file(&adjacent).unwrap();
        receipt["binary"] = fixture.installed.to_str().unwrap().into();
        let foreign = serde_json::to_vec(&receipt).unwrap();
        write_legacy_receipt(&legacy, &foreign);
        assert_success(&install());
        assert_eq!(fs::read(&binary).unwrap(), fixture.original);
        assert!(adjacent.is_file());
        assert_eq!(fs::read(&legacy).unwrap(), foreign);
    }
}

#[cfg(debug_assertions)]
#[test]
fn custom_build_does_not_inherit_upstream_update_ownership() {
    let version = next_release_version();
    let fixture = UpdateFixture::new(&version, &format!("v{version}"));
    assert!(fixture
        .command("--register-standalone-install")
        .status
        .success());
    let receipt_path = fixture.installed.with_file_name(".syq-install.json");
    let receipt = fs::read(&receipt_path).unwrap();
    for helpers in ["0", "1"] {
        for argument in ["--self-update", "--register-standalone-install"] {
            let output = Command::new(&fixture.installed)
                .arg(argument)
                .env("SYQ_TEST_RELEASE_BUILD", "0")
                .env("SYQ_TEST_RELEASE_HELPERS", helpers)
                .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
                .env("XDG_CONFIG_HOME", &fixture.config)
                .capture_output()
                .unwrap();
            assert_failure_contains(&output, "source builds must be rebuilt");
            assert_eq!(fs::read(&receipt_path).unwrap(), receipt);
            fixture.assert_original_unchanged();
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn use_version_downloads_exact_release_and_reuses_it_offline() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let run =
        || fixture.command_at_args(&fixture.installed, &["--use-version", "0.7.0", "--version"]);
    let first = run();
    assert_success(&first);
    assert_eq!(first.stdout, b"syq 0.7.0\n");
    fs::remove_dir_all(fixture.temp.path("fixtures")).unwrap();
    let cached = run();
    assert_success(&cached);
    assert_eq!(cached.stdout, first.stdout);
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
    assert!(!fixture
        .installed
        .with_file_name(".syq-install.json")
        .exists());
}

/// A release with zstd archives is downloaded from zstd and stored with only
/// its main manifest, which is what releases before zstd archives read when
/// they share the store.
#[cfg(debug_assertions)]
#[test]
fn use_version_downloads_a_zstd_release_and_stores_its_main_manifest() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    fixture.publish_zstd();
    fixture.tamper(&format!("syq-{}.gz", release_target()));
    let first =
        fixture.command_at_args(&fixture.installed, &["--use-version", "0.7.0", "--version"]);
    assert_success(&first);
    assert_eq!(first.stdout, b"syq 0.7.0\n");
    let directory = fixture.release_directory("0.7.0");
    let mut stored: Vec<_> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    stored.sort();
    assert_eq!(stored, ["syq", "syq-release-manifest.json"]);
    assert_eq!(
        fs::read(directory.join("syq-release-manifest.json")).unwrap(),
        fs::read(fixture.temp.path("fixtures/syq-release-manifest.json")).unwrap()
    );
}

/// One release download is one HTTPS connection: the manifest, the zstd
/// listing, and the archive share its TLS session.
#[cfg(debug_assertions)]
#[test]
fn use_version_downloads_a_release_over_one_connection() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    fixture.publish_zstd();
    let server = https::Server::serving("127.0.0.1", fixture.temp.path("fixtures"));
    let certificates = fixture.temp.path("ca.pem");
    fs::write(&certificates, &server.ca).unwrap();
    let mut command =
        fixture.command_builder(&fixture.installed, &["--use-version", "0.7.0", "--version"]);
    command
        .env("SYQ_TEST_RELEASE_DOWNLOADS", server.url())
        .env_remove("SYQ_TEST_FIXTURES")
        .env("SSL_CERT_FILE", &certificates)
        .env_remove("SSL_CERT_DIR");
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(variable);
    }
    let output = command.capture_output().unwrap();
    assert_success(&output);
    assert_eq!(output.stdout, b"syq 0.7.0\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    let requests: Vec<String> = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(request, _)| request.clone())
        .collect();
    assert_eq!(
        requests,
        [
            "GET /v0.7.0/syq-release-manifest.json HTTP/1.1".to_owned(),
            "GET /v0.7.0/syq-release-zstd.json HTTP/1.1".to_owned(),
            format!("GET /v0.7.0/syq-{}.zst HTTP/1.1", release_target()),
        ]
    );
    assert_eq!(server.connections.load(Ordering::Relaxed), 1);
}

/// An access control list on the store that passes write access on to what
/// is created there gives none to the store itself, but the release stored
/// in it takes that access, so it is refused before it runs.
#[cfg(debug_assertions)]
#[test]
#[cfg(target_os = "macos")]
fn use_version_refuses_a_release_that_takes_an_acl_from_the_store() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let store = fixture.stored("");
    fs::create_dir_all(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Command::new("chmod")
        .arg("+a")
        .arg("everyone allow add_file,delete_child,file_inherit,directory_inherit,only_inherit")
        .arg(&store)
        .status()
        .unwrap()
        .success());
    let output =
        fixture.command_at_args(&fixture.installed, &["--use-version", "0.7.0", "--version"]);
    assert_failure_contains(&output, "access control list");
    // Deleting it would only store it again with the same entry.
    assert_failure_contains(&output, "inherited from a directory above it");
    assert_failure_contains(&output, "chmod -N");
    assert!(output.stdout.is_empty(), "the stored release ran");
}

#[cfg(debug_assertions)]
#[test]
fn use_version_preserves_closed_standard_streams_for_descriptor_checks() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    assert_success(
        &fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]),
    );
    // Exercise the new CLI after exec using only the private fixture store.
    let stored = fixture.release_directory("0.7.0").join("syq");
    executable_support::copy_executable(&fixture.installed, &stored, 0o755);
    let work = fixture.temp.path("work");
    fs::create_dir_all(work.join("src")).unwrap();
    fs::create_dir_all(work.join("dst")).unwrap();
    fs::write(work.join("src/file"), b"new").unwrap();
    fs::write(work.join("dst/keep"), b"protected").unwrap();
    for (script, option, number, message) in [
        (
            "exec \"$@\" 0<&-",
            "--ignore-from-fd",
            "0",
            "stdin is not open",
        ),
        (
            "exec \"$@\" 1>&-",
            "--results-fd",
            "1",
            "stdout is not open",
        ),
    ] {
        let out = fixture
            .command_builder(Path::new("sh"), &["-c", script, "sh"])
            .current_dir(&work)
            .arg(&fixture.installed)
            .args([
                "--use-version=0.7.0",
                "cp",
                "--srcs-in",
                "src",
                "--into",
                "dst",
                "--prune",
                option,
                number,
            ])
            .capture_output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_failure_contains(&out, message);
        assert_eq!(fs::read(work.join("dst/keep")).unwrap(), b"protected");
        assert!(!work.join("dst/file").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn use_version_preserves_raw_arguments_environment_input_and_exit_status() {
    use std::os::unix::ffi::OsStringExt;
    use std::process::Stdio;
    let fixture = UpdateFixture::with_program(
        "0.7.0",
        b"#!/bin/sh\ncase \"$1\" in\n--version) echo 'syq 0.7.0'; exit ;;\n--build-identity) echo 'v0.7.0'; exit ;;\nesac\nprintf '%s\\0' \"$@\"\nprintf '%s\\0' \"$SYQ_CP_OPTIONS\"\ncat\nexit 23\n",
    );
    // Populate the binary store, then invoke it without any download fixtures.
    assert_success(
        &fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]),
    );
    fs::remove_dir_all(fixture.temp.path("fixtures")).unwrap();
    let raw = std::ffi::OsString::from_vec(b"name-\xff".to_vec());
    let mut child = Command::new(&fixture.installed)
        .args(["--version-is", env!("CARGO_PKG_VERSION")])
        .args(["--use-version=0.7.0", "cp", "--future-option", "two words"])
        .arg(raw)
        // A cache miss must fail locally even if the cached-release path regresses.
        .env("SYQ_TEST_FIXTURES", fixture.temp.path("fixtures"))
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env("SYQ_CP_OPTIONS", "--future-environment-option")
        .env("HOME", &fixture.home)
        .env("XDG_CACHE_HOME", fixture.temp.path("cache"))
        .env("SYQ_TEST_RELEASE_PUBLIC_KEY", &fixture.public_key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"input bytes")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(
        out.stdout,
        b"cp\0--future-option\0two words\0name-\xff\0--future-environment-option\0input bytes"
    );
}

#[cfg(debug_assertions)]
#[test]
fn use_version_rejects_wrong_release_and_corrupt_cached_manifest() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let wrong = fixture.command_at_args(&fixture.installed, &["--use-version=0.7.1", "--version"]);
    assert_failure_contains(&wrong, "but 0.7.1 was requested");
    assert_success(
        &fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]),
    );
    let manifest = fixture
        .release_directory("0.7.0")
        .join("syq-release-manifest.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    value["version"] = "0.7.1".into();
    fs::write(&manifest, serde_json::to_vec(&value).unwrap()).unwrap();
    // A complete stored release is started without reading its manifest; the
    // manifest is checked again only when the release must be downloaded.
    fs::remove_file(manifest.with_file_name("syq")).unwrap();
    let out = fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]);
    assert_failure_contains(&out, "signature verification failed");
}

#[cfg(debug_assertions)]
#[test]
fn use_version_starts_a_stored_release_directly_and_downloads_it_again_when_removed() {
    use std::os::unix::process::CommandExt as _;
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    // A group-writable umask must not keep the store from being private.
    let run = || {
        let mut command =
            fixture.command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"]);
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o002);
                Ok(())
            });
        }
        command.capture_output().unwrap()
    };
    assert_success(&run());
    let stored = fixture.release_directory("0.7.0").join("syq");
    let release = fs::read(&stored).unwrap();
    // A stored release in a private store passed its checks before its
    // manifest was stored, so later runs start it without hashing it or
    // reading the manifest.
    executable_support::write_executable(&stored, "#!/bin/sh\necho 'stored copy'\n", 0o755);
    fs::write(
        stored.with_file_name("syq-release-manifest.json"),
        b"not json",
    )
    .unwrap();
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"stored copy\n");
    fs::remove_dir_all(fixture.stored("v0.7.0")).unwrap();
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"syq 0.7.0\n");
    assert_eq!(fs::read(&stored).unwrap(), release);
}

/// A stored release that someone else could change is refused, not verified
/// and run: whoever could change it could change it again between a check and
/// the `exec`. Deleting what the message names lets syq install it again.
#[cfg(debug_assertions)]
#[test]
fn use_version_refuses_a_stored_release_others_could_change() {
    for case in [
        "store root writable by group",
        "release directory is a symbolic link",
        "executable writable by group",
    ] {
        let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
        let run =
            || fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]);
        assert_success(&run());
        let stored = fixture.release_directory("0.7.0").join("syq");
        let release = fs::read(&stored).unwrap();
        executable_support::write_executable(&stored, "#!/bin/sh\necho planted\n", 0o755);
        let planted = fs::read(&stored).unwrap();
        let named = match case {
            "store root writable by group" => {
                fs::set_permissions(fixture.stored(""), fs::Permissions::from_mode(0o770)).unwrap();
                fixture.stored("")
            }
            "release directory is a symbolic link" => {
                let version = fixture.stored("v0.7.0");
                let elsewhere = fixture.temp.path("elsewhere");
                fs::rename(&version, &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &version).unwrap();
                version
            }
            _ => {
                fs::set_permissions(&stored, fs::Permissions::from_mode(0o775)).unwrap();
                stored.clone()
            }
        };
        let out = run();
        assert!(!out.status.success(), "{case}: {out:?}");
        assert!(out.stdout.is_empty(), "{case}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let named_text = named.to_string_lossy();
        let named_text = named_text.trim_end_matches('/');
        let expected = if case == "release directory is a symbolic link" {
            format!(
                "syq: cannot start syq 0.7.0 from the binary store: {named_text} is a symbolic link, but only the store root {} may be one; replace it with a directory, or remove it and syq will install the release again",
                fixture.stored("").to_string_lossy().trim_end_matches('/')
            )
        } else {
            format!("syq: cannot start syq 0.7.0 from the binary store: {named_text} must be a ")
        };
        assert!(stderr.starts_with(&expected), "{case}: {stderr}");
        if case != "release directory is a symbolic link" {
            assert!(
                stderr.contains(
                    "fix its permissions, or delete it and syq will install the release again"
                ),
                "{case}: {stderr}"
            );
        }
        assert!(
            !stderr.contains("integrity verification"),
            "{case}: {stderr}"
        );
        assert_eq!(fs::read(&stored).unwrap(), planted, "{case}");
        if fs::symlink_metadata(&named).unwrap().is_dir() {
            fs::remove_dir_all(&named).unwrap();
        } else {
            fs::remove_file(&named).unwrap();
        }
        let out = run();
        assert_success(&out);
        assert_eq!(out.stdout, b"syq 0.7.0\n", "{case}");
        assert_eq!(fs::read(&stored).unwrap(), release, "{case}");
    }
}

/// The store root alone may be a symbolic link, for example to a larger disk.
/// The directory it leads to must be private like the store itself.
#[cfg(debug_assertions)]
#[test]
fn use_version_follows_a_linked_store_root_and_checks_its_target() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let target = fixture.temp.path("other-disk/syq");
    fs::create_dir_all(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let lib = fixture.home.join(".local/lib");
    fs::create_dir_all(&lib).unwrap();
    std::os::unix::fs::symlink(&target, lib.join("syq")).unwrap();
    let run = || fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]);
    assert_success(&run());
    let stored = target.join(format!("v0.7.0/{}/syq", release_target()));
    assert!(stored.is_file());
    executable_support::write_executable(&stored, "#!/bin/sh\necho planted\n", 0o755);
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"planted\n");

    fs::set_permissions(&target, fs::Permissions::from_mode(0o770)).unwrap();
    let out = run();
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "{} must be a directory that you own and nobody else can write, but it is writable by group or others",
            fs::canonicalize(&target).unwrap().display()
        )),
        "{stderr}"
    );

    // A link to another user's directory names that directory's owner: the
    // link chose it, not HOME.
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let owner = Command::new("id").arg("-un").output().unwrap();
    let owner = String::from_utf8(owner.stdout).unwrap();
    let out = fixture
        .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
        .env("SYQ_TEST_OWN_UID", "4294967294")
        .capture_output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "{} links to {}, which belongs to {owner}; link it to a directory you own, or remove the link and syq will install the release again",
            lib.join("syq").display(),
            fs::canonicalize(&target).unwrap().display(),
            owner = owner.trim()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("HOME"), "{stderr}");
}

/// A store that belongs to someone else, as when root runs syq with another
/// user's HOME, is refused with its owner's name rather than an offer to
/// delete it, which would let the store be recreated with the wrong owner.
#[cfg(debug_assertions)]
#[test]
fn use_version_names_the_owner_of_another_users_store() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    assert_success(
        &fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]),
    );
    let owner = Command::new("id").arg("-un").output().unwrap();
    let owner = String::from_utf8(owner.stdout).unwrap();
    let out = fixture
        .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
        .env("SYQ_TEST_OWN_UID", "4294967294")
        .capture_output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "{} belongs to {owner}; run syq as {owner}, or with HOME set to your own home directory",
            fixture.stored("").display().to_string().trim_end_matches('/'),
            owner = owner.trim()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("delete"), "{stderr}");
}

/// Syq never creates a store under a home directory that belongs to another
/// user, as root running with that user's HOME would, and refuses before
/// downloading anything.
#[cfg(debug_assertions)]
#[test]
fn use_version_does_not_create_a_store_in_another_users_home() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    fs::remove_dir_all(fixture.temp.path("fixtures")).unwrap();
    let owner = Command::new("id").arg("-un").output().unwrap();
    let owner = String::from_utf8(owner.stdout).unwrap();
    let out = fixture
        .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
        .env("SYQ_TEST_OWN_UID", "4294967294")
        .capture_output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "HOME ({}) belongs to {owner}; run syq as {owner}, or set HOME to your own home directory",
            fixture.home.display(),
            owner = owner.trim()
        )),
        "{stderr}"
    );
    assert!(!fixture.home.join(".local").exists());
}

/// On a filesystem that fixes owners when it is mounted, a home directory
/// showing another owner is not refused: the owner means nothing there. A
/// release is installed, verified on every run, and installed again when its
/// executable is removed.
#[cfg(debug_assertions)]
#[test]
fn use_version_installs_under_a_home_whose_filesystem_fixes_owners() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let run = || {
        fixture
            .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
            .env("SYQ_TEST_OWN_UID", "4294967294")
            .env("SYQ_TEST_FIXED_OWNERS", "1")
            .capture_output()
            .unwrap()
    };
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"syq 0.7.0\n");
    let stored = fixture.release_directory("0.7.0").join("syq");
    let release = fs::read(&stored).unwrap();
    assert_success(&run());
    fs::remove_file(&stored).unwrap();
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"syq 0.7.0\n");
    assert_eq!(fs::read(&stored).unwrap(), release);
}

/// Where the filesystem fixes owners and modes when it is mounted (FAT, exFAT,
/// NTFS, SMB), they cannot show that only this user can change a release, so
/// it is verified in full on every run instead of being refused.
#[cfg(debug_assertions)]
#[test]
fn use_version_verifies_on_every_run_where_the_filesystem_fixes_owners() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let run = || {
        fixture
            .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
            .env("SYQ_TEST_FIXED_OWNERS", "1")
            .capture_output()
            .unwrap()
    };
    assert_success(&run());
    // Such filesystems typically show everything as writable by everyone.
    fs::set_permissions(fixture.stored(""), fs::Permissions::from_mode(0o777)).unwrap();
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"syq 0.7.0\n");
    assert!(out.stderr.is_empty(), "{out:?}");
    let stored = fixture.release_directory("0.7.0").join("syq");
    let release = fs::read(&stored).unwrap();
    executable_support::write_executable(&stored, "#!/bin/sh\necho planted\n", 0o755);
    let out = run();
    assert_success(&out);
    assert_eq!(out.stdout, b"syq 0.7.0\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("stored syq release failed integrity verification"),
        "{stderr}"
    );
    assert_eq!(fs::read(&stored).unwrap(), release);
}

#[cfg(debug_assertions)]
#[test]
fn use_version_verifies_a_stored_executable_that_has_no_manifest() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let run = || fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]);
    assert_success(&run());
    let stored = fixture.release_directory("0.7.0").join("syq");
    let release = fs::read(&stored).unwrap();
    // The remote-helper upload path and SSH servers sharing this home store
    // executables here without a manifest. One that reports the right version and identity must still
    // match the signed hash before its manifest marks it as checked.
    let manifest = stored.with_file_name("syq-release-manifest.json");
    fs::remove_file(&manifest).unwrap();
    executable_support::write_executable(
        &stored,
        "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'syq 0.7.0' ;;\n  --build-identity) echo 'v0.7.0' ;;\n  *) echo planted ;;\nesac\n",
        0o755,
    );
    let out = run();
    assert_success(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("stored syq release failed integrity verification"),
        "{stderr}"
    );
    assert_eq!(fs::read(&stored).unwrap(), release);
    assert!(manifest.is_file());
}

#[cfg(debug_assertions)]
#[test]
fn use_version_verifies_a_download_before_storing_it() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let archive = fixture
        .temp
        .path(&format!("fixtures/syq-{}.gz", release_target()));
    let mut tampered = fs::read(&archive).unwrap();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    fs::write(&archive, tampered).unwrap();
    let out = fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]);
    assert_failure_contains(
        &out,
        "downloaded syq release archive failed SHA-256 verification",
    );
    let directory = fixture.release_directory("0.7.0");
    let stored: Vec<_> = fs::read_dir(&directory)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
        .unwrap_or_default();
    assert!(stored.is_empty(), "{stored:?}");
}

#[cfg(debug_assertions)]
#[test]
fn use_version_stores_releases_under_home_whatever_the_xdg_variables() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let out = fixture
        .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
        .env("XDG_DATA_HOME", fixture.temp.path("data"))
        .capture_output()
        .unwrap();
    assert_success(&out);
    assert_eq!(out.stdout, b"syq 0.7.0\n");
    let directory = fixture.release_directory("0.7.0");
    assert!(directory.join("syq").is_file());
    assert!(directory.join("syq-release-manifest.json").is_file());
    // Nothing goes to the cache any more, or to the XDG data directory.
    assert!(!fixture.temp.path("cache").exists());
    assert!(!fixture.home.join(".cache").exists());
    assert!(!fixture.temp.path("data").exists());
}

#[test]
fn use_version_ignores_a_relative_home() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    // A directory the command runs in could supply a genuine manifest beside an
    // executable of its own, which a relative store root would start.
    let work = fixture.temp.path("work");
    let planted = work.join(format!("home/.local/lib/syq/v0.7.0/{}", release_target()));
    fs::create_dir_all(&planted).unwrap();
    fs::copy(
        fixture.temp.path("fixtures/syq-release-manifest.json"),
        planted.join("syq-release-manifest.json"),
    )
    .unwrap();
    executable_support::write_executable(&planted.join("syq"), "#!/bin/sh\necho planted\n", 0o755);
    let out = fixture
        .command_builder(&fixture.installed, &["--use-version=0.7.0", "--version"])
        .current_dir(&work)
        .env("HOME", "home")
        .capture_output()
        .unwrap();
    assert_failure_contains(&out, "cannot locate the syq binary store");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("planted"));
    assert_eq!(
        fs::read(planted.join("syq")).unwrap(),
        b"#!/bin/sh\necho planted\n"
    );
}

#[cfg(debug_assertions)]
#[test]
fn use_version_rejects_a_signed_executable_with_wrong_identity() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0+dev.other");
    let out = fixture.command_at_args(&fixture.installed, &["--use-version=0.7.0", "--version"]);
    assert_failure_contains(&out, "unexpected build identity");
}

#[test]
fn use_version_rejects_misplaced_root_selection_before_early_exit() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    for args in [
        vec!["--version", "--use-version", "9.9.9"],
        vec!["-V", "--use-version=9.9.9"],
        vec!["--help", "--use-version=9.9.9"],
        vec!["--build-identity", "--use-version=9.9.9"],
        vec!["--self-update", "--use-version=9.9.9"],
    ] {
        let output = fixture.command_at_args(&fixture.installed, &args);
        assert_failure_contains(
            &output,
            "--use-version must precede the command and other options",
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stderr.ends_with(b"\n"), "{output:?}");
        assert!(output.stdout.is_empty());
    }
    assert!(!fixture.home.join(".local").exists());
}

#[cfg(debug_assertions)]
#[test]
fn use_version_failed_manifest_fetch_does_not_create_store_directories() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    fs::remove_dir_all(fixture.temp.path("fixtures")).unwrap();
    let output = fixture.command_at_args(&fixture.installed, &["--use-version=9.9.9"]);
    assert_failure_contains(&output, "fetch official syq release 9.9.9");
    assert!(!fixture.home.join(".local").exists());
}

#[cfg(debug_assertions)]
#[test]
fn release_flag_without_a_key_still_cannot_register_for_self_update() {
    if option_env!("SYQ_RELEASE_PUBLIC_KEY").is_some() {
        return;
    }
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let output = Command::new(&fixture.installed)
        .arg("--register-standalone-install")
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env_remove("SYQ_TEST_RELEASE_PUBLIC_KEY")
        .env("XDG_CONFIG_HOME", &fixture.config)
        .capture_output()
        .unwrap();
    assert_failure_contains(&output, "no official release verification key");
    assert!(!fixture
        .installed
        .with_file_name(".syq-install.json")
        .exists());
}

#[test]
fn use_version_invalid_selection_diagnostics_end_with_a_newline() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    for args in [vec!["--use-version=latest"], vec!["--use-version"]] {
        let output = fixture.command_at_args(&fixture.installed, &args);
        assert_failure_contains(&output, "requires an exact release version");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stderr.ends_with(b"\n"), "{output:?}");
        assert!(output.stdout.is_empty());
    }
}

#[cfg(debug_assertions)]
#[test]
fn version_is_checks_numeric_expressions_before_early_exit() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let current = env!("CARGO_PKG_VERSION");
    let exact = format!("=={current}");
    let range = format!(">=0.0.0, <{}, !=0.0.0", next_release_version());
    let either = format!("0.0.0 | {current}");
    for expression in [current, &exact, &range, &either] {
        let output = fixture.command_at_args(
            &fixture.installed,
            &["--version-is", expression, "--version"],
        );
        assert_success(&output);
        assert_eq!(output.stdout, format!("syq {current}\n").as_bytes());
    }
    let mismatch = format!("!={current}");
    for action in [
        "--version",
        "-V",
        "--help",
        "--help-all",
        "--build-identity",
    ] {
        let output =
            fixture.command_at_args(&fixture.installed, &["--version-is", &mismatch, action]);
        assert_failure_contains(&output, &format!("invoked syq {current} does not satisfy"));
        assert_failure_contains(&output, &mismatch);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.ends_with(b"\n"));
    }
    assert!(!fixture.temp.path("cache").exists());
    assert!(!fixture.config.exists());
}

#[test]
fn version_is_rejects_invalid_expressions_and_prefixes() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let hidden_invalid = format!("{} | invalid", env!("CARGO_PKG_VERSION"));
    for expression in ["", "^0.7.1", "0.7", "0.7.1 || 0.7.2", &hidden_invalid] {
        let output =
            fixture.command_at_args(&fixture.installed, &["--version-is", expression, "--help"]);
        assert_failure_contains(&output, "invalid --version-is expression");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.ends_with(b"\n"));
    }
    for args in [
        vec!["--version-is"],
        vec!["--version-is=0.7.1", "--version-is=0.7.1"],
        vec!["--help", "--version-is=0.7.1"],
        vec!["--version", "--version-is=0.7.1"],
        vec!["--build-identity", "--version-is=0.7.1"],
        vec!["--self-update", "--version-is=0.7.1"],
    ] {
        let output = fixture.command_at_args(&fixture.installed, &args);
        assert_failure_contains(&output, "--version-is");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    let output = Command::new(&fixture.installed)
        .arg("--version-is")
        .arg(OsString::from_vec(b"0.7.\xff".to_vec()))
        .arg("--help")
        .capture_output()
        .unwrap();
    assert_failure_contains(&output, "--version-is requires an expression");
    assert_eq!(output.status.code(), Some(2));
    assert!(!fixture.temp.path("cache").exists());
}

#[cfg(debug_assertions)]
#[test]
fn version_is_is_consumed_before_selecting_an_older_release_in_either_order() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let current = env!("CARGO_PKG_VERSION");
    assert_ne!(current, "0.7.0");
    let inline = format!("--version-is={current}");
    // The selected fixture knows only --version and --build-identity, and its
    // version does not satisfy this guard. Passing the guard through would fail.
    for args in [
        vec![
            "--version-is",
            current,
            "--use-version",
            "0.7.0",
            "--version",
        ],
        vec!["--use-version=0.7.0", &inline, "--version"],
    ] {
        let output = fixture.command_at_args(&fixture.installed, &args);
        assert_success(&output);
        assert_eq!(output.stdout, b"syq 0.7.0\n");
    }
}

#[cfg(debug_assertions)]
#[test]
fn version_is_failure_precedes_downloads_updates_environment_and_copying() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    let missing = format!("!={}", env!("CARGO_PKG_VERSION"));
    let inline = format!("--version-is={missing}");
    for args in [
        vec!["--version-is", &missing, "--use-version=0.7.0", "--version"],
        vec!["--use-version", "0.7.0", &inline, "--version"],
        vec!["--version-is", &missing, "--self-update"],
    ] {
        let output = fixture.command_at_args(&fixture.installed, &args);
        assert_failure_contains(&output, "does not satisfy --version-is");
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
    let source = fixture.temp.path("source");
    let destination = fixture.temp.path("destination");
    fs::write(&source, b"source contents").unwrap();
    for (expression, expected, status) in [
        (&missing[..], "does not satisfy", 1),
        ("^1.0.0", "invalid --version-is", 2),
    ] {
        let output = Command::new(&fixture.installed)
            .args(["--version-is", expression, "cp"])
            .arg(&source)
            .arg("--as")
            .arg(&destination)
            .env("SYQ_TEST_RELEASE_BUILD", "1")
            .env("SYQ_CP_OPTIONS", "'unterminated")
            .env("HOME", &fixture.home)
            .env("XDG_CACHE_HOME", fixture.temp.path("cache"))
            .capture_output()
            .unwrap();
        assert_failure_contains(&output, expected);
        assert_eq!(output.status.code(), Some(status));
        assert!(!destination.exists());
    }
    assert!(!fixture.temp.path("cache").exists());
    assert!(!fixture.home.join(".local").exists());
    assert!(!fixture.config.exists());
    assert_eq!(fs::read(&fixture.installed).unwrap(), fixture.original);
    assert_eq!(fs::read(source).unwrap(), b"source contents");
}

#[test]
fn version_is_rejects_development_builds_even_with_release_helpers() {
    let fixture = UpdateFixture::new("0.7.0", "v0.7.0");
    for helpers in ["0", "1"] {
        let output = Command::new(&fixture.installed)
            .args([
                "--version-is",
                env!("CARGO_PKG_VERSION"),
                "--use-version=0.7.0",
                "--version",
            ])
            .env("SYQ_TEST_RELEASE_BUILD", "0")
            .env("SYQ_TEST_RELEASE_HELPERS", helpers)
            .env("HOME", &fixture.home)
            .env("XDG_CACHE_HOME", fixture.temp.path("cache"))
            .capture_output()
            .unwrap();
        assert_failure_contains(&output, "--version-is only supports release builds");
        assert_failure_contains(&output, "invoked development build");
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
    assert!(!fixture.temp.path("cache").exists());
    assert!(!fixture.home.join(".local").exists());
}

#[cfg(debug_assertions)]
#[test]
fn version_is_allows_a_matching_copy_and_preserves_flag_like_filenames() {
    let temp = test_support::tempdir().unwrap();
    let source = temp.path().join("--version-is=0.0.0");
    let destination = temp.path().join("destination");
    fs::write(&source, b"payload").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(temp.path())
        .args([
            "--version-is",
            env!("CARGO_PKG_VERSION"),
            "cp",
            "--src=--version-is=0.0.0",
            "--as",
        ])
        .arg(&destination)
        .env("SYQ_TEST_RELEASE_BUILD", "1")
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .env("XDG_CACHE_HOME", temp.path().join("cache"))
        .capture_output()
        .unwrap();
    assert_success(&output);
    assert_eq!(fs::read(destination).unwrap(), b"payload");
    assert_eq!(fs::read(source).unwrap(), b"payload");
}
