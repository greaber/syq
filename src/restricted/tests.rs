use super::*;
use crate::cli::{Args, Existence, Location, Placement};
use crate::delegation::{CopyLimits, CopyOptions, CopyPolicy, FilterPolicy, PublicationPolicy};
use crate::directive::{
    copy_operation, filter_destination_roots, normalize_absolute, validate_restricted_args,
    DEFAULT_MAX_BYTES, DEFAULT_MAX_ENTRIES,
};
use crate::process::CommandExt as _;
use clap::Parser;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn enrollment_upload_selects_and_verifies_the_remote_platform() {
    use ed25519_dalek::{Signer, SigningKey};
    use flate2::{write::GzEncoder, Compression};
    use sha2::{Digest, Sha256};
    if let Ok(case) = std::env::var("SYQ_ENROLLMENT_TEST_CHILD") {
        let request = RevokeRequest {
            version: CONFIG_VERSION,
            id: EnrollmentId::test_v4(1),
            target_login: "receiver".into(),
            entry_public_key: String::new(),
        };
        let result = revoke_over_route(
            &endpoint("receiver", "fixture", None).unwrap(),
            EnrollmentRoute::Configured,
            EnrollmentId::test_v4(1),
            &request,
        );
        assert_eq!(
            result.is_ok(),
            matches!(
                case.as_str(),
                "valid" | "local-release" | "source-helpers" | "local-source-helpers"
            ),
            "{result:?}"
        );
        // SSH failing after the greeting still lets the revocation go
        // through `--via`.
        if case == "dropped" {
            assert!(is_enrollment_transport_failure(&result.unwrap_err()));
        }
        return;
    }
    let (os, arch, target) = if crate::remote_helper::Target::local().unwrap().key == "macos-arm64"
    {
        ("Linux", "x86_64", "linux-x86_64")
    } else {
        ("Darwin", "arm64", "macos-arm64")
    };
    let binary = b"receiver executable for the destination platform";
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(binary).unwrap();
    let archive = encoder.finish().unwrap();
    let digest = |bytes: &[u8]| {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let signing = SigningKey::from_bytes(&[19; 32]);
    for case in [
        "valid",
        "local-release",
        "manifest-tampered",
        "archive-tampered",
        "source-build",
        "source-helpers",
        "local-source-helpers",
        "dropped",
    ] {
        let (os, arch) = if matches!(case, "local-release" | "local-source-helpers") {
            (
                if cfg!(target_os = "linux") {
                    "Linux"
                } else {
                    "Darwin"
                },
                std::env::consts::ARCH,
            )
        } else {
            (os, arch)
        };
        let target = if case == "local-source-helpers" {
            crate::remote_helper::Target::local().unwrap().key
        } else {
            target
        };
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        crate::test_support::write_executable(
            &root.join("bin/ssh"),
            br#"#!/bin/sh
for argument do command=$argument; done
case "$command" in
    *'--restricted-revoke'*) ;;
    *) exit 91 ;;
esac
printf 'login\n' >> "$SYQ_TEST_LOGINS"
# The session's greeting, for a store without this build.
printf '%s\n' "$SYQ_TEST_REMOTE_OS" "$SYQ_TEST_REMOTE_ARCH" "$HOME" 1000 receiver '' '' '' '' 0
IFS= read -r request; IFS= read -r target; IFS= read -r expected
[ -z "$target" ] || exit 92
# A login that drops after the greeting.
[ "$SYQ_ENROLLMENT_TEST_CHILD" != dropped ] || exit 255
echo upload
cat > "$SYQ_TEST_UPLOAD"
"#,
            0o700,
        );
        let mut manifest = serde_json::json!({
            "schema": 1, "repository": "https://github.com/greaber/syq",
            "version": env!("CARGO_PKG_VERSION"), "tag": format!("v{}", env!("CARGO_PKG_VERSION")),
            "artifacts": {(target): {
                "binary": {"name": format!("syq-{target}"), "sha256": digest(binary), "size": binary.len()},
                "archive": {"name": format!("syq-{target}.gz"), "sha256": digest(&archive), "size": archive.len()}
            }},
            "installer": {"name":"install.sh", "sha256":"1".repeat(64), "size":1},
            "homebrew_formula": {"name":"syq.rb", "sha256":"2".repeat(64), "size":1},
            "signature_scheme":"ed25519-jcs-v1"
        });
        let canonical = serde_json_canonicalizer::to_vec(&manifest).unwrap();
        manifest["signature"] = base64::engine::general_purpose::STANDARD
            .encode(signing.sign(&canonical).to_bytes())
            .into();
        if case == "manifest-tampered" {
            manifest["installer"]["size"] = 2.into();
        }
        fs::write(
            root.join("syq-release-manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let mut bytes = archive.clone();
        if case == "archive-tampered" {
            bytes[0] ^= 1;
        }
        fs::write(root.join(format!("syq-{target}.gz")), bytes).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "restricted::tests::enrollment_upload_selects_and_verifies_the_remote_platform",
                "--nocapture",
            ])
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            )
            .env("HOME", root)
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("SYQ_ENROLLMENT_TEST_CHILD", case)
            .env(
                "SYQ_TEST_RELEASE_BUILD",
                if matches!(
                    case,
                    "source-build" | "source-helpers" | "local-source-helpers"
                ) {
                    "0"
                } else {
                    "1"
                },
            )
            .env(
                "SYQ_TEST_RELEASE_HELPERS",
                if case.ends_with("source-helpers") {
                    "1"
                } else {
                    "0"
                },
            )
            .env(
                "SYQ_TEST_RELEASE_PUBLIC_KEY",
                base64::engine::general_purpose::STANDARD
                    .encode(signing.verifying_key().to_bytes()),
            )
            .env(
                "SYQ_TEST_RELEASE_DOWNLOADS",
                "https://release.invalid/download",
            )
            .env("SYQ_TEST_FIXTURES", root)
            .env("SYQ_TEST_UPLOAD", root.join("uploaded"))
            .env("SYQ_TEST_LOGINS", root.join("logins"))
            .env("SYQ_TEST_REMOTE_OS", os)
            .env("SYQ_TEST_REMOTE_ARCH", arch)
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{case}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // One login revokes, whatever it uploads.
        assert_eq!(
            fs::read_to_string(root.join("logins")).unwrap(),
            "login\n",
            "{case}"
        );
        if matches!(case, "valid" | "source-helpers" | "local-source-helpers") {
            assert_eq!(fs::read(root.join("uploaded")).unwrap(), binary);
        } else if case == "local-release" {
            assert_eq!(
                fs::read(root.join("uploaded")).unwrap(),
                fs::read(std::env::current_exe().unwrap()).unwrap()
            );
        } else {
            // Nothing is sent when the build cannot be had.
            assert!(
                fs::read(root.join("uploaded"))
                    .unwrap_or_default()
                    .is_empty(),
                "{case}"
            );
        }
    }
}

#[test]
fn signed_tcp_congestion_requires_the_exact_approved_algorithm() {
    let temporary = crate::test_support::tempdir().unwrap();
    let mut authority = tcp_test_authority(temporary.path());
    let listener = |algorithm: Option<&str>| Request::TcpListen {
        send_rate: None,
        key: Some(vec![0; crate::tcp_records::KEY_LEN]),
        token: vec![0; 16],
        port_lo: 47_600,
        port_hi: 47_699,
        congestion_control: algorithm.map(str::to_owned),
    };
    assert!(authority
        .authorize(&mut listener(Some("cubic")), true)
        .is_err());
    authority.rules.tcp_congestion = Some("cubic".into());
    assert!(authority.authorize(&mut listener(None), true).is_err());
    assert!(authority
        .authorize(&mut listener(Some("bbr")), true)
        .is_err());
    assert!(authority
        .authorize(&mut listener(Some("cubic")), false)
        .is_err());
    authority
        .authorize(&mut listener(Some("cubic")), true)
        .unwrap();
    assert!(authority
        .authorize(
            &mut Request::CreateSendBudget {
                rate: 1024,
                gently: false
            },
            true
        )
        .is_err());
    let mut paced = listener(Some("cubic"));
    if let Request::TcpListen { send_rate, .. } = &mut paced {
        *send_rate = Some(1024);
    }
    assert!(authority.authorize(&mut paced, true).is_err());
}

/// Each request these merged variants replaced stays refused on a
/// restricted destination with its old message, whatever its flags.
#[test]
fn completion_and_operator_directory_requests_stay_refused_for_every_flag() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = tcp_test_authority(temporary.path());
    let path = temporary.path().as_os_str().as_bytes().to_vec();
    // Former ListDir, ListDirDetails and ListDirNoFollowFinal (both details).
    for (detailed, follow_final_symlinks) in
        [(false, true), (true, true), (false, false), (true, false)]
    {
        let error = authority
            .authorize(
                &mut Request::ListDir {
                    directory: path.clone(),
                    confined_root: None,
                    prefix: Vec::new(),
                    limit: 1000,
                    symlink_policy: crate::proto::OperatorSymlinkPolicy::Refuse,
                    detailed,
                    follow_final_symlinks,
                },
                true,
            )
            .unwrap_err()
            .to_string();
        assert_eq!(
            error, "directory completion is not valid on a restricted destination",
            "detailed {detailed}, follow {follow_final_symlinks}"
        );
    }
    let anchor_refusal = "destination-anchor management is not valid on a root-confined receiver";
    // Former CheckOperatorDirectory and CheckSearchableOperatorDirectory.
    for require_search in [false, true] {
        let error = authority
            .authorize(
                &mut Request::CheckOperatorDirectory {
                    path: path.clone(),
                    allow_missing: true,
                    symlink_policy: crate::proto::OperatorSymlinkPolicy::FollowAll,
                    require_search,
                },
                true,
            )
            .unwrap_err()
            .to_string();
        assert_eq!(error, anchor_refusal, "require_search {require_search}");
    }
    // Former CheckOperatorDirectoryAncestry and ...WithAccess.
    for access in [None, Some(false), Some(true)] {
        let error = authority
            .authorize(
                &mut Request::CheckOperatorDirectoryAncestry {
                    checks: Vec::new(),
                    shared_suffixes: vec![path.clone()],
                    access,
                },
                true,
            )
            .unwrap_err()
            .to_string();
        assert_eq!(error, anchor_refusal, "access {access:?}");
    }
}

#[test]
fn released_enrollment_state_is_never_read_or_touched() {
    // Unmodified output from checksum-verified v0.7.1 in the disposable SSH lab.
    let receiver = include_bytes!("../../tests/fixtures/restricted-enrollment-v0.7.1.json");
    let local = include_bytes!("../../tests/fixtures/restricted-local-enrollment-v0.7.1.json");
    let released = "8ae0ca10655849f7823a0bc50a8c83c2";
    let (account, account_home) = current_account().unwrap();
    let temporary = tempfile::Builder::new()
        .prefix("syq-released-")
        .tempdir_in(account_home)
        .unwrap();
    let home = temporary.path();
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    let private = |path: &Path| {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    let write = |path: &Path, contents: &[u8], mode: u32| {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    // The released layout on both sides, as v0.7.1 wrote it.
    let old_state = home.join(".local/share/syq/restricted").join(released);
    let old_local = home.join(".local/state/syq/restricted").join(released);
    private(&old_state);
    private(&old_local);
    write(&old_state.join("config.json"), receiver, 0o600);
    write(&old_local.join("metadata.json"), local, 0o600);
    private(&home.join(".local/libexec"));
    let old_receiver = home.join(".local/libexec/syq-receiver");
    write(&old_receiver, b"released receiver", 0o700);
    private(&home.join(".ssh"));
    let old_key = generate_test_key("released").unwrap();
    let old_line = format!(
        "restrict,command=\"{}/.local/libexec/syq-receiver --restricted-receiver --enrollment={released}\" {} syq-enrollment:{released}\n",
        home.display(),
        old_key.public_key().to_openssh().unwrap()
    );
    let original = format!("# unrelated\n{old_line}");
    let authorized_keys = home.join(".ssh/authorized_keys");
    write(&authorized_keys, original.as_bytes(), 0o600);

    // A new enrollment for the same account goes beside it.
    let login = generate_test_key("login").unwrap();
    let entry = generate_test_key("entry").unwrap();
    let id = EnrollmentId::random();
    let request = InstallRequest {
        version: CONFIG_VERSION,
        id,
        target_login: account.clone(),
        entry_public_key: entry.public_key().to_openssh().unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        refresh: false,
        replaces: None,
    };
    let InstallResponse::Installed { generation, .. } =
        install_for_account(&request, &account, home).unwrap()
    else {
        panic!("install did not install");
    };
    assert_eq!(generation, 1);
    let updated = fs::read_to_string(&authorized_keys).unwrap();
    assert!(updated.starts_with(&original), "{updated}");
    assert_eq!(updated.lines().count(), 3);
    assert_eq!(fs::read(old_state.join("config.json")).unwrap(), receiver);
    assert_eq!(fs::read(old_local.join("metadata.json")).unwrap(), local);
    assert_eq!(fs::read(&old_receiver).unwrap(), b"released receiver");
    assert!(enrollment_state(home, id).join("config.json").is_file());

    // The new receiver has no state for the released ID, and refuses
    // released state wherever it finds it.
    let released_id = EnrollmentId::parse(released).unwrap();
    assert!(read_receiver_config(&enrollment_state(home, released_id))
        .unwrap()
        .is_none());
    let misplaced = enrollment_state(home, released_id);
    private(&misplaced);
    write(&misplaced.join("config.json"), receiver, 0o600);
    assert!(read_receiver_config(&misplaced).is_err());

    // `syq receiver list` says how to remove them, and changes nothing.
    let notice = released_enrollment_notice(home).unwrap();
    assert!(notice.contains("syq 0.7.1 and earlier"), "{notice}");
    for step in [
        "~/.ssh/authorized_keys",
        "~/.local/libexec/syq-receiver",
        "~/.local/share/syq/restricted",
        "~/.local/state/syq/restricted",
    ] {
        assert!(notice.contains(step), "{notice}");
    }
    assert!(!notice.contains("https://"), "{notice}");
    assert!(released_enrollment_notice(&home.join("missing")).is_none());

    // The enrolling machine uses only current enrollments. A released
    // record where they live is reported, with the account it names.
    let base = home.join(".local/state/syq/enrollments");
    private(&base.join(released));
    write(&base.join(released).join(ENROLLMENT_FILE), local, 0o600);
    let records = load_enrollment_records_in(&base).unwrap();
    assert!(records.active.is_empty() && records.pending.is_empty());
    let [unusable] = &records.unusable[..] else {
        panic!("{:?}", records.unusable);
    };
    assert_eq!(
        unusable.account,
        Some(("destination".into(), None, "syq".into()))
    );

    // Revoking the new enrollment removes only its own line and state.
    revoke_for_account(
        &RevokeRequest {
            version: CONFIG_VERSION,
            id,
            target_login: account.clone(),
            entry_public_key: entry.public_key().to_openssh().unwrap(),
        },
        &account,
        home,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&authorized_keys).unwrap(), original);
    assert!(!enrollment_state(home, id).exists());
    assert_eq!(fs::read(old_state.join("config.json")).unwrap(), receiver);
    assert_eq!(fs::read(old_local.join("metadata.json")).unwrap(), local);
    assert_eq!(fs::read(&old_receiver).unwrap(), b"released receiver");
}
/// A temporary home in the real account's home, with a private `.ssh`.
fn enrollment_home() -> (String, tempfile::TempDir) {
    let (account, account_home) = current_account().unwrap();
    let temporary = tempfile::Builder::new()
        .prefix("syq-enroll-")
        .tempdir_in(account_home)
        .unwrap();
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let ssh = temporary.path().join(".ssh");
    fs::create_dir(&ssh).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    (account, temporary)
}

fn install_request(
    account: &str,
    id: EnrollmentId,
    entry: &PrivateKey,
    login: &PrivateKey,
    refresh: bool,
) -> InstallRequest {
    InstallRequest {
        version: CONFIG_VERSION,
        id,
        target_login: account.to_owned(),
        entry_public_key: entry.public_key().to_openssh().unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        refresh,
        replaces: None,
    }
}

fn installed(response: InstallResponse) -> (u64, bool) {
    match response {
        InstallResponse::Installed {
            generation,
            changed,
            release,
            ..
        } => {
            assert_eq!(release, crate::identity::build());
            (generation, changed)
        }
        InstallResponse::StateMissing { .. } => panic!("install reported missing state"),
        InstallResponse::Refused { reason, .. } => panic!("install refused: {reason}"),
    }
}

/// `install_for_account`, with a refusal as the error it reports.
fn install_or_refusal(
    request: &InstallRequest,
    account: &str,
    home: &Path,
) -> Result<InstallResponse> {
    match install_for_account(request, account, home)? {
        InstallResponse::Refused { reason, .. } => Err(anyhow::anyhow!(reason)),
        response => Ok(response),
    }
}

/// Why an install was refused before it wrote anything.
fn refused(response: InstallResponse) -> String {
    match response {
        InstallResponse::Refused { reason, .. } => reason,
        other => panic!("install was not refused: {other:?}"),
    }
}

/// An install that fails before it writes anything of the enrollment, here
/// for an `authorized_keys` it could not write, says that it was refused:
/// no state names the enrolling machine's entry key, nor does any line.
#[test]
fn an_install_that_fails_before_writing_is_refused() {
    if unsafe { libc::geteuid() } == 0 {
        // Root writes whatever the modes say.
        return;
    }
    let (account, home) = enrollment_home();
    let home = home.path();
    let ssh = home.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o500)).unwrap();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    let request = install_request(&account, id, &entry, &login, false);
    let reason = refused(install_for_account(&request, &account, home).unwrap());
    assert!(
        reason.contains("restricted copying needs a writable"),
        "{reason}"
    );
    assert!(!enrollment_state(home, id).exists());
    assert!(!ssh.join("authorized_keys").exists());
    // Once it can, the same enrollment installs.
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        installed(install_for_account(&request, &account, home).unwrap()),
        (1, true)
    );
}

/// The entry key only starts the receiver, so it must be a key hostA can
/// use alone, and never the login key: a refused request installs nothing.
#[test]
fn the_entry_key_is_a_software_key_other_than_the_login_key() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let login = generate_test_key("login").unwrap();
    let same = install_request(&account, EnrollmentId::random(), &login, &login, false);
    let error = install_or_refusal(&same, &account, home).err().unwrap();
    assert!(error.to_string().contains("must differ"), "{error:#}");
    let entry = generate_test_key("entry").unwrap();
    let mut fido = install_request(&account, EnrollmentId::random(), &entry, &login, false);
    let ssh_key::public::KeyData::Ed25519(public) = entry.public_key().key_data().clone() else {
        unreachable!("test keys are Ed25519");
    };
    fido.entry_public_key = ssh_key::PublicKey::new(
        ssh_key::public::KeyData::SkEd25519(ssh_key::public::SkEd25519::new(public, "ssh:")),
        "",
    )
    .to_openssh()
    .unwrap();
    let error = install_or_refusal(&fido, &account, home).err().unwrap();
    assert!(error.to_string().contains("software"), "{error:#}");
    assert!(!home.join(".ssh/authorized_keys").exists());
    assert!(!home.join(".local/share/syq").exists());
    assert!(!home.join(crate::user_dirs::BINARY_STORE_IN_HOME).exists());
}

/// The receiver lives in the binary store and follows its rules: a stored
/// build runs as it is only when its directories and file are the
/// account's own and nobody else can change them, and the store's root
/// alone may be a link to another directory of the account's.
#[test]
fn the_receiver_install_follows_the_binary_store_rules() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let login = generate_test_key("login").unwrap();
    let install = |home: &Path| {
        let entry = generate_test_key("entry").unwrap();
        let request = install_request(&account, EnrollmentId::random(), &entry, &login, false);
        install_or_refusal(&request, &account, home).map(installed)
    };
    install(home).unwrap();
    let receiver = store_receiver_path(home);
    let build = receiver.parent().unwrap().to_path_buf();
    assert_eq!(fs::metadata(&build).unwrap().mode() & 0o777, 0o700);
    // Another syq sharing the home, such as an SSH helper of this build, is
    // the receiver as it stands.
    let stored = fs::read(&receiver).unwrap();
    install(home).unwrap();
    assert_eq!(fs::read(&receiver).unwrap(), stored);
    // A private stored build that is not exactly this one is replaced.
    crate::test_support::write_executable(&home.join("other-build"), "#!/bin/sh\nexit 1\n", 0o700);
    fs::rename(home.join("other-build"), &receiver).unwrap();
    install(home).unwrap();
    assert_eq!(fs::read(&receiver).unwrap(), stored);
    // A stored build others could change is refused, not replaced.
    fs::set_permissions(&receiver, fs::Permissions::from_mode(0o770)).unwrap();
    let error = format!("{:#}", install(home).unwrap_err());
    assert!(error.contains("writable by group or others"), "{error}");
    fs::set_permissions(&receiver, fs::Permissions::from_mode(0o700)).unwrap();
    // So is a build directory that is a link.
    let moved = home.join("moved-build");
    fs::rename(&build, &moved).unwrap();
    symlink(&moved, &build).unwrap();
    let error = format!("{:#}", install(home).unwrap_err());
    assert!(error.contains("is a symbolic link"), "{error}");
    fs::remove_file(&build).unwrap();
    fs::rename(&moved, &build).unwrap();
    // The store's root may lead to another directory of the account's.
    let (_, other) = enrollment_home();
    let other = other.path();
    let elsewhere = other.join("store-elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    // Not left to the umask: the store refuses a group-writable directory.
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(other.join(".local/lib")).unwrap();
    symlink(
        &elsewhere,
        other.join(crate::user_dirs::BINARY_STORE_IN_HOME),
    )
    .unwrap();
    install(other).unwrap();
    assert!(store_receiver_path(other).is_file());
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_some());
}

/// The installer compares a stored build with the running one a block at
/// a time, and the same file needs no reading at all.
#[test]
fn a_stored_build_is_compared_without_holding_either_whole() {
    let temporary = crate::test_support::tempdir().unwrap();
    let block = 1 << 16;
    let contents: Vec<u8> = (0..3 * block + 17).map(|byte| (byte % 251) as u8).collect();
    let running = temporary.path().join("running");
    fs::write(&running, &contents).unwrap();
    assert!(same_executable(&running, &running).unwrap());
    let copy = temporary.path().join("copy");
    fs::write(&copy, &contents).unwrap();
    assert!(same_executable(&running, &copy).unwrap());
    let mut changed = contents.clone();
    changed[2 * block + 5] ^= 1;
    fs::write(&copy, &changed).unwrap();
    assert!(!same_executable(&running, &copy).unwrap());
    fs::write(&copy, &contents[..contents.len() - 1]).unwrap();
    assert!(!same_executable(&running, &copy).unwrap());
    assert!(!same_executable(&running, &temporary.path().join("missing")).unwrap());
}

/// A refresh recreates a deleted or unusable record of used grants, under a new
/// generation: grants signed before it name the old one and are refused,
/// so none can be redeemed again against the empty record.
#[test]
fn an_unusable_record_of_used_grants_is_recreated_under_a_new_generation() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    let request = install_request(&account, id, &entry, &login, false);
    assert_eq!(
        installed(install_for_account(&request, &account, home).unwrap()),
        (1, true)
    );
    let config = |home: &Path| {
        read_receiver_config(&enrollment_state(home, id))
            .unwrap()
            .unwrap()
    };
    // A new enrollment's record has no directive issued before it.
    assert_eq!(config(home).record_since, None);
    let replay = enrollment_state(home, id).join("replay");
    fs::remove_dir(&replay).unwrap();
    let refresh = install_request(&account, id, &entry, &login, true);
    let before = crate::directive::now().unwrap();
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (2, true)
    );
    assert!(replay.is_dir());
    // Receivers refuse directives issued before the record was recreated.
    let since = config(home).record_since.unwrap();
    assert!((before..=crate::directive::now().unwrap()).contains(&since));
    assert_eq!(fs::metadata(&replay).unwrap().mode() & 0o777, 0o700);
    let line = fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap();
    assert!(line.contains("--generation=2\""), "{line}");
    // With the record in place, a refresh changes nothing.
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (2, false)
    );
    assert_eq!(config(home).record_since, Some(since));
    // A record the receiver refuses, as after a restore from a backup with
    // another mode, or something else in its place, is recreated the same
    // way.
    fs::set_permissions(&replay, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(delegation::ReplayStore::open(&replay).is_err());
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (3, true)
    );
    delegation::ReplayStore::open(&replay).unwrap();
    fs::remove_dir(&replay).unwrap();
    fs::write(&replay, b"not a record").unwrap();
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (4, true)
    );
    delegation::ReplayStore::open(&replay).unwrap();

    // Interrupted right after the record is recreated: the new generation
    // is already the receiver's, so the old line, still in authorized_keys,
    // admits no grant against the empty record.
    fs::remove_dir(&replay).unwrap();
    INTERRUPT_AFTER_RECORD.with(|interrupt| interrupt.set(true));
    let interrupted = install_for_account(&refresh, &account, home);
    INTERRUPT_AFTER_RECORD.with(|interrupt| interrupt.set(false));
    assert!(interrupted.is_err());
    assert!(replay.is_dir());
    let config = read_receiver_config(&enrollment_state(home, id))
        .unwrap()
        .unwrap();
    assert_eq!(config.generation, 5);
    let line = fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap();
    assert!(line.contains("--generation=4\""), "{line}");
    let error = require_current_receiver(&config, 4, &config.release).unwrap_err();
    assert!(error.to_string().contains("outdated receiver"), "{error}");
    // The retry writes a line for a generation after it.
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (6, true)
    );
}

/// A copy that ran, whose record of used copies was then lost and
/// recreated, is refused when it is signed again as the same copy, even
/// within the second the record was recreated. A copy approved after that
/// runs.
#[test]
fn a_copy_signed_again_after_its_record_was_recreated_is_refused() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    let install = |refresh| {
        installed(
            install_for_account(
                &install_request(&account, id, &entry, &login, refresh),
                &account,
                home,
            )
            .unwrap(),
        )
    };
    let state = enrollment_state(home, id);
    let config = || read_receiver_config(&state).unwrap().unwrap();
    let build = crate::identity::build();
    let sign = |directive: &crate::directive::Directive| {
        sign_test_directive(directive, &login, crate::directive::NAMESPACE)
    };
    assert_eq!(install(false), (1, true));
    let mut directive = test_directive(id, 1, &account);
    verify(&state, &config(), (1, build), &sign(&directive), home).unwrap();
    // The record is lost, and an ordinary refresh recreates it.
    fs::remove_dir_all(state.join("replay")).unwrap();
    assert_eq!(install(true), (2, true));
    // The copy signed again for the new generation, as it first was.
    directive.binding.generation = 2;
    let error = verify(&state, &config(), (2, build), &sign(&directive), home)
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("run the copy again"),
        "{error:#}"
    );
    // A copy approved after the record was recreated runs.
    let mut fresh = test_directive(id, 2, &account);
    fresh.issued_at = config().record_since.unwrap() + 1;
    verify(&state, &config(), (2, build), &sign(&fresh), home).unwrap();
}

/// A session reads its enrollment's state when it starts, and its first
/// frame can come up to `ADMISSION_TIMEOUT` later. If a refresh recreates a
/// lost record of used copies in between, a copy that already ran, shown
/// in that frame, is refused: the state read after recording it shows the
/// refresh, though the session's own does not, nor its `record_since`.
#[test]
fn a_session_started_before_its_record_was_recreated_cannot_run_a_used_copy() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    let install = |refresh| {
        installed(
            install_for_account(
                &install_request(&account, id, &entry, &login, refresh),
                &account,
                home,
            )
            .unwrap(),
        )
    };
    let state = enrollment_state(home, id);
    let config = || read_receiver_config(&state).unwrap().unwrap();
    let build = crate::identity::build();
    let sign = |directive: &crate::directive::Directive| {
        sign_test_directive(directive, &login, crate::directive::NAMESPACE)
    };
    assert_eq!(install(false), (1, true));
    let used = sign(&test_directive(id, 1, &account));
    verify(&state, &config(), (1, build), &used, home).unwrap();
    // A session of generation 1's line starts, reads the state, and waits
    // for its first frame.
    let started = config();
    // Meanwhile the record is lost, and an ordinary refresh recreates it.
    fs::remove_dir_all(state.join("replay")).unwrap();
    assert_eq!(install(true), (2, true));
    // The first frame shows the copy that already ran.
    let error = verify(&state, &started, (1, build), &used, home)
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("outdated receiver"),
        "{error:#}"
    );
    // A session that starts now runs the copies of the new generation
    // approved after the record was recreated.
    let mut fresh = test_directive(id, 2, &account);
    fresh.issued_at = config().record_since.unwrap() + 1;
    verify(&state, &config(), (2, build), &sign(&fresh), home).unwrap();
}

#[test]
fn rotation_rewrites_only_the_signer_and_raises_the_generation() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let first_login = generate_test_key("first login").unwrap();
    let request = install_request(&account, id, &entry, &first_login, false);
    assert_eq!(
        installed(install_for_account(&request, &account, home).unwrap()),
        (1, true)
    );
    let authorized_keys = home.join(".ssh/authorized_keys");
    let line = fs::read_to_string(&authorized_keys).unwrap();
    assert!(line.contains("--generation=1\""), "{line}");
    let receiver = store_receiver_path(home);
    assert!(line.starts_with(&format!("restrict,command=\"{}", receiver.display())));
    assert!(receiver.is_file());
    // The comment names the trusted login key.
    let words: Vec<_> = first_login
        .public_key()
        .to_openssh()
        .unwrap()
        .split_whitespace()
        .take(2)
        .map(str::to_owned)
        .collect();
    assert!(line
        .trim_end()
        .ends_with(&format!("signer {} {}", words[0], words[1])));

    // The same request again changes nothing.
    let mut refresh = install_request(&account, id, &entry, &first_login, true);
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (1, false)
    );
    assert_eq!(fs::read_to_string(&authorized_keys).unwrap(), line);

    // A new certificate for the same key, or a new touch or PIN policy,
    // changes only the recorded signer. The line, and so the generation and
    // the connections it admits, stay.
    let original_signer = refresh.signer.clone();
    refresh.signer =
        delegation::TrustedSigner::new(first_login.public_key(), None, Some(4_000_000_000))
            .unwrap();
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (1, true)
    );
    assert_eq!(fs::read_to_string(&authorized_keys).unwrap(), line);
    let config = read_receiver_config(&enrollment_state(home, id))
        .unwrap()
        .unwrap();
    assert_eq!((config.generation, &config.signer), (1, &refresh.signer));
    refresh.signer = original_signer;
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (1, true)
    );

    // A new login key replaces only the trusted signer: the entry key, and
    // so connections it admits, stay.
    let second_login = generate_test_key("second login").unwrap();
    refresh.signer = delegation::TrustedSigner::new(second_login.public_key(), None, None).unwrap();
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (2, true)
    );
    let rotated = fs::read_to_string(&authorized_keys).unwrap();
    assert_eq!(rotated.lines().count(), 1);
    assert!(rotated.contains("--generation=2\""));
    assert!(rotated.contains(
        entry
            .public_key()
            .to_openssh()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
    ));
    assert!(!rotated.contains(&words[1]));
    let config = read_receiver_config(&enrollment_state(home, id))
        .unwrap()
        .unwrap();
    assert_eq!(config.generation, 2);
    assert_eq!(config.signer, refresh.signer);
    assert_eq!(config.entry_public_key, request.entry_public_key);

    // A receiver recorded for another build is refreshed too.
    let mut stale = config.clone();
    stale.release = "v0.0.0-old".into();
    atomic_write(
        &enrollment_state(home, id),
        "config.json",
        &serde_json::to_vec(&stale).unwrap(),
        0o600,
    )
    .unwrap();
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (3, true)
    );

    // Another entry key for the same enrollment is refused.
    let other_entry = generate_test_key("other entry").unwrap();
    let error = install_or_refusal(
        &install_request(&account, id, &other_entry, &second_login, true),
        &account,
        home,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("different entry key"),
        "{error:#}"
    );
}

#[test]
fn lost_server_state_means_a_new_enrollment_that_replaces_the_old_line() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    install_for_account(
        &install_request(&account, id, &entry, &login, false),
        &account,
        home,
    )
    .unwrap();
    let authorized_keys = home.join(".ssh/authorized_keys");
    let before = fs::read(&authorized_keys).unwrap();
    fs::remove_dir_all(enrollment_state(home, id)).unwrap();

    // A refresh finds no state and changes nothing: re-creating it would
    // start an empty record of used grants.
    let response = install_for_account(
        &install_request(&account, id, &entry, &login, true),
        &account,
        home,
    )
    .unwrap();
    assert!(matches!(response, InstallResponse::StateMissing { id: missing, .. } if missing == id));
    assert_eq!(fs::read(&authorized_keys).unwrap(), before);
    assert!(!enrollment_state(home, id).exists());

    // The new enrollment removes the old one's line.
    let new_id = EnrollmentId::random();
    let new_entry = generate_test_key("new entry").unwrap();
    let mut request = install_request(&account, new_id, &new_entry, &login, false);
    request.replaces = Some(ReplacedEnrollment {
        id,
        entry_public_key: entry.public_key().to_openssh().unwrap(),
    });
    assert_eq!(
        installed(install_for_account(&request, &account, home).unwrap()),
        (1, true)
    );
    let after = fs::read_to_string(&authorized_keys).unwrap();
    assert_eq!(after.lines().count(), 1);
    assert!(after.contains(&format!("syq-enrollment:{new_id}")));
    assert!(!after.contains(&format!("syq-enrollment:{id}")));

    // A directive for the lost enrollment, or for an older generation, is
    // refused.
    let config = read_receiver_config(&enrollment_state(home, new_id))
        .unwrap()
        .unwrap();
    let replay_path = enrollment_state(home, new_id).join("replay");
    let replay = delegation::ReplayStore::open(&replay_path).unwrap();
    for (directive_id, generation, accepted) in
        [(id, 1, false), (new_id, 2, false), (new_id, 1, true)]
    {
        let directive = test_directive(directive_id, generation, &account);
        let encoded = sign_test_directive(&directive, &login, crate::directive::NAMESPACE);
        assert_eq!(
            delegation::verify_and_redeem(
                &encoded,
                &receiver_context(&config),
                &config.signer,
                &replay,
                |_| Ok(())
            )
            .is_ok(),
            accepted,
            "{directive_id} {generation}"
        );
    }
}

/// Write `config` as the enrollment's state in `state`, as an install does:
/// a receiver reads it again once it has recorded a directive.
fn write_receiver_state(state: &Path, config: &ReceiverEnrollment) {
    let path = state.join("config.json");
    fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A directive for a route-5 copy to `account`'s `/backup`.
pub(super) fn test_directive(
    enrollment: EnrollmentId,
    generation: u64,
    account: &str,
) -> crate::directive::Directive {
    crate::directive::issue(
        crate::directive::Binding {
            enrollment,
            generation,
            account: account.into(),
            role: crate::directive::Role::Destination,
        },
        [
            "cp", "--from", "host-a", "--src", "source", "--to", "host-b", "--into", "/backup",
        ]
        .map(|arg| arg.as_bytes().to_vec())
        .to_vec(),
        String::new(),
        Default::default(),
        [7; 32],
    )
    .unwrap()
}

pub(super) fn sign_test_directive(
    directive: &crate::directive::Directive,
    key: &PrivateKey,
    namespace: &str,
) -> Vec<u8> {
    crate::directive::sign(directive, |payload| {
        keys::LoginSigner::File(Box::new(key.clone())).sign(namespace, payload)
    })
    .unwrap()
}

/// What the receiver of `config` expects of a directive now.
fn receiver_context(config: &ReceiverEnrollment) -> delegation::ReceiverContext<'_> {
    delegation::ReceiverContext {
        enrollment_id: config.id,
        generation: config.generation,
        target_login: &config.target_login,
        build: &config.release,
        clock: delegation::ClockObservation {
            unix_seconds: crate::directive::now().unwrap(),
            monotonic: Instant::now(),
        },
        clock_skew_seconds: CLOCK_SKEW_SECONDS,
    }
}

#[test]
fn a_lost_reply_to_a_replacement_enrollment_is_retried_not_duplicated() {
    let (_, home) = current_account().unwrap();
    let temporary = tempfile::tempdir_in(home).unwrap();
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let replaced = || ReplacedEnrollment {
        id: EnrollmentId::random(),
        entry_public_key: generate_test_key("old")
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
    };
    // No earlier attempt: a new enrollment.
    let fresh = replacement_plan(temporary.path(), None, replaced()).unwrap();
    assert!(fresh.entry_key.is_none() && !fresh.refresh && fresh.replaces.is_some());
    // An earlier attempt whose reply was lost: the same ID and entry key.
    let id = EnrollmentId::random();
    let directory = temporary.path().join(id.to_string());
    ensure_directory(&directory, 0o700).unwrap();
    let entry = generate_test_key("entry").unwrap();
    store_entry_key(&directory, &entry).unwrap();
    let pending = PendingEnrollment {
        version: CONFIG_VERSION,
        id,
        host: "host-b".into(),
        port: None,
        target_login: "backup".into(),
    };
    let retried = replacement_plan(
        temporary.path(),
        Some((pending, directory.clone())),
        replaced(),
    )
    .unwrap();
    assert_eq!(retried.id, id);
    assert_eq!(retried.directory, directory);
    assert_eq!(retried.entry_key.unwrap().public_key(), entry.public_key());
    assert!(!retried.refresh && retried.replaces.is_some());
}

#[test]
fn a_receiver_from_an_older_line_refuses_new_copies() {
    let login = generate_test_key("login").unwrap();
    let config = ReceiverEnrollment {
        version: CONFIG_VERSION,
        id: EnrollmentId::random(),
        target_login: "backup".into(),
        generation: 4,
        release: "v0.8.0".into(),
        receiver_path: "/home/backup/.local/lib/syq/v0.8.0/linux-x86_64/syq".into(),
        entry_public_key: generate_test_key("entry")
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        record_since: None,
        unknown: Default::default(),
    };
    require_current_receiver(&config, 4, "v0.8.0").unwrap();
    for (generation, build) in [(3, "v0.8.0"), (4, "v0.7.9"), (5, "v0.8.0")] {
        let error = require_current_receiver(&config, generation, build).unwrap_err();
        assert!(error.to_string().contains("outdated receiver"), "{error}");
    }
    // The state names no device or inode.
    let encoded = serde_json::to_string(&config).unwrap();
    for field in ["dev", "ino", "root"] {
        assert!(!encoded.contains(&format!("\"{field}")), "{encoded}");
    }
    // Without a recreated record, the state is as earlier builds wrote it,
    // and theirs reads with no limit on when directives were issued.
    assert!(!encoded.contains("record_since"), "{encoded}");
    let read: ReceiverEnrollment = serde_json::from_str(V0_9_0_RECEIVER_STATE).unwrap();
    assert_eq!((read.generation, read.record_since), (3, None));
    require_issued_since_record(&read, &test_directive(read.id, 3, "backup")).unwrap();
}

/// An enrollment's state as syq 0.9.0 writes it, unchanged.
const V0_9_0_RECEIVER_STATE: &str = r#"{"version":7,"id":[18,52,86,120,154,188,64,222,128,17,34,51,68,85,102,119],"target_login":"backup","generation":3,"release":"v0.9.0","receiver_path":"/home/backup/.local/lib/syq/v0.9.0/linux-x86_64/syq","entry_public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINmbsXWDzN2/SKqZ1ON1+wirDyIMO8NcP1vkfz+523lJ","signer":{"public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ46aGzAwqyVP9ooubUyd8JlH8JGgPjFXvFi/in/g/fc"}}"#;

/// A coordinating source's receiver verifies its own directive as a
/// destination's does, and records it only with the destination's directive
/// approved with it, for the same command. Neither directive passes as the
/// other's role.
#[test]
fn a_coordinating_source_is_admitted_only_with_its_own_destination_directive() {
    use crate::directive::{Binding, Peer, Role};
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state.join("replay"))
        .unwrap();
    let login = generate_test_key("login").unwrap();
    let build = crate::identity::build();
    let config = ReceiverEnrollment {
        version: CONFIG_VERSION,
        id: EnrollmentId::random(),
        target_login: "reader".into(),
        generation: 2,
        release: build.into(),
        receiver_path: "/home/reader/.local/lib/syq/v0.8.0/linux-x86_64/syq".into(),
        entry_public_key: generate_test_key("entry")
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        record_since: None,
        unknown: Default::default(),
    };
    write_receiver_state(&state, &config);
    let command = [
        "cp",
        "--from",
        "host-b",
        "--srcs-in",
        "data",
        "--to",
        "host-c",
        "--into",
        "/archive",
    ]
    .map(|arg| arg.as_bytes().to_vec())
    .to_vec();
    let inputs = crate::directive::Inputs {
        ignore: vec!["*.tmp".into()],
        mapping: None,
    };
    let destination_enrollment = EnrollmentId::random();
    let issue = |binding| {
        crate::directive::issue(
            binding,
            command.clone(),
            "~".into(),
            (inputs.clone(), None),
            [7; 32],
        )
        .unwrap()
    };
    let destination_binding = || Binding {
        enrollment: destination_enrollment,
        generation: 1,
        account: "backup".into(),
        role: Role::Destination,
    };
    let destination = issue(destination_binding());
    let source = issue(Binding {
        enrollment: config.id,
        generation: 2,
        account: "reader".into(),
        role: Role::CoordinatingSource(Peer {
            enrollment: destination_enrollment,
            generation: 1,
            account: "backup".into(),
            request: destination.request_id,
            destination: b"/home/backup/archive".to_vec(),
            known_hosts: String::new(),
        }),
    });
    // The destination's own login key signs its directive; this receiver
    // does not check that signature.
    let other = generate_test_key("other").unwrap();
    let signed_destination = |directive: &crate::directive::Directive| {
        sign_test_directive(directive, &other, crate::directive::NAMESPACE)
    };
    let entry_key = generate_test_key("destination entry")
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .as_bytes()
        .to_vec();
    let frame = |source: Vec<u8>, destination: Vec<u8>| Coordinate {
        source,
        destination,
        entry_key: entry_key.clone(),
        results_token: "0".repeat(32),
        progress_width: None,
    };
    let recorded = || fs::read_dir(state.join("replay")).unwrap().count();
    let receiver = (2, build);
    let valid_source = sign_test_directive(&source, &login, crate::directive::NAMESPACE);
    // Another approval of the same command to the same destination.
    let refused = [
        (
            frame(
                valid_source.clone(),
                signed_destination(&issue(destination_binding())),
            ),
            "not the one approved",
        ),
        // A destination directive presented as the source's.
        (
            frame(
                sign_test_directive(
                    &issue(Binding {
                        enrollment: config.id,
                        generation: 2,
                        account: "reader".into(),
                        role: Role::Destination,
                    }),
                    &login,
                    crate::directive::NAMESPACE,
                ),
                signed_destination(&destination),
            ),
            "not for a source",
        ),
        // A source directive this receiver's login key did not sign is
        // refused for that, before anything else in the frame is read.
        (
            Coordinate {
                source: signed_destination(&source),
                destination: b"not a directive".to_vec(),
                entry_key: b"not a key".to_vec(),
                results_token: "token".into(),
                progress_width: None,
            },
            "does not trust",
        ),
        // A frame whose token or entry key is not one.
        (
            {
                let mut frame = frame(valid_source.clone(), signed_destination(&destination));
                frame.results_token = "token".into();
                frame
            },
            "results token",
        ),
        (
            {
                let mut frame = frame(valid_source.clone(), signed_destination(&destination));
                frame.entry_key = b"not a key".to_vec();
                frame
            },
            "entry key",
        ),
    ];
    for (frame, expected) in refused {
        let Err(error) = verify_coordination(&state, &config, receiver, &frame) else {
            panic!("a coordinating source was admitted: {expected}");
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(recorded(), 0);
    }
    // The source's directive does not pass as a destination's copy.
    let error = verify(&state, &config, receiver, &valid_source, temporary.path())
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("not for a copy's destination"),
        "{error:#}"
    );
    assert_eq!(recorded(), 0);

    let valid = frame(valid_source.clone(), signed_destination(&destination));
    let ((args, peer, caps), _) = verify_coordination(&state, &config, receiver, &valid).unwrap();
    assert_eq!(args.selection.ignore_lines, ["*.tmp"]);
    assert_eq!(peer.destination, b"/home/backup/archive");
    assert!(caps.is_none());
    assert_ne!(recorded(), 0);
    let error = verify_coordination(&state, &config, receiver, &valid)
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("already"), "{error:#}");
}

/// A source's directive is admitted as reads only: it derives what its
/// command reads there, within the approving machine's limits, with paths
/// that are not absolute read from the account's home, and is recorded once.
/// It never passes as a destination's copy or a coordinating source's, and
/// neither of those passes as a source's.
#[test]
fn a_source_directive_is_admitted_only_for_what_its_command_reads() {
    use crate::directive::{Binding, Caps, Peer, Role};
    use std::os::unix::ffi::OsStrExt as _;
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state.join("replay"))
        .unwrap();
    let home = temporary.path().join("home");
    let login = generate_test_key("login").unwrap();
    let build = crate::identity::build();
    let config = ReceiverEnrollment {
        version: CONFIG_VERSION,
        id: EnrollmentId::random(),
        target_login: "reader".into(),
        generation: 2,
        release: build.into(),
        receiver_path: "/home/reader/.local/lib/syq/v0.8.0/linux-x86_64/syq".into(),
        entry_public_key: generate_test_key("entry")
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        record_since: None,
        unknown: Default::default(),
    };
    write_receiver_state(&state, &config);
    let command = |extra: &[&str]| {
        ["cp", "--from", "host-b"]
            .iter()
            .chain(extra)
            .chain(&["--srcs-in", "data", "--into", "/archive"])
            .map(|arg| arg.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    let caps = Caps {
        max_bytes: 4096,
        max_entries: 10,
        max_delete: 0,
    };
    let issue = |role: Role, command: Vec<Vec<u8>>| {
        let directive = crate::directive::issue(
            Binding {
                enrollment: config.id,
                generation: 2,
                account: "reader".into(),
                role,
            },
            command,
            "~".into(),
            (Default::default(), Some(caps)),
            [7; 32],
        )
        .unwrap();
        sign_test_directive(&directive, &login, crate::directive::NAMESPACE)
    };
    let recorded = || fs::read_dir(state.join("replay")).unwrap().count();
    let receiver = (2, build);
    let refused = [
        // A destination's directive is not a source's, nor the reverse.
        (
            issue(Role::Destination, command(&[])),
            &home,
            "copies to this machine",
        ),
        (
            issue(
                Role::CoordinatingSource(Peer {
                    enrollment: EnrollmentId::random(),
                    generation: 1,
                    account: "backup".into(),
                    request: crate::delegation::RequestId::fresh(1).unwrap(),
                    destination: b"/home/backup/archive".to_vec(),
                    known_hosts: String::new(),
                }),
                command(&[]),
            ),
            &home,
            "comes with its destination's",
        ),
        // A source's command must read from one server to the requester.
        (
            issue(
                Role::Source,
                [
                    "cp",
                    "--from",
                    "host-b",
                    "--srcs-in",
                    "data",
                    "--to",
                    "host-c",
                    "--into",
                    "/x",
                ]
                .map(|arg| arg.as_bytes().to_vec())
                .to_vec(),
            ),
            &home,
            "from one SSH server to this machine",
        ),
        (
            issue(Role::Source, command(&["--rsh", "ssh"])),
            &home,
            "cannot be combined",
        ),
    ];
    for (directive, home, expected) in refused {
        let Err(error) = verify_rules(&state, &config, receiver, &directive, (home, home)) else {
            panic!("a directive was admitted: {expected}");
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(recorded(), 0);
    }
    let source = issue(Role::Source, command(&["-C", "projects"]));
    // A source's directive does not pass as a destination's copy.
    let error = verify(&state, &config, receiver, &source, &home)
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("not for a copy's destination"),
        "{error:#}"
    );
    assert_eq!(recorded(), 0);
    // Relative paths start where the home really is, not where its name
    // leads through links.
    let resolved_home = temporary.path().join("resolved-home");
    let (Rules::Source(reads), _) =
        verify_rules(&state, &config, receiver, &source, (&home, &resolved_home)).unwrap()
    else {
        panic!("a source's directive derived a destination's rules");
    };
    assert_eq!(reads.base.path.as_deref(), Some(&b"projects"[..]));
    assert_eq!(
        reads.resolved_base.as_deref(),
        Some(resolved_home.join("projects").as_os_str().as_bytes())
    );
    assert_eq!(reads.selections[0].path, b"data");
    assert_eq!(reads.limits.max_total_bytes, 4096);
    assert_eq!(reads.limits.max_entries, 10);
    assert_eq!(reads.limits.max_deletions, 0);
    assert!(!reads.preview);
    assert_ne!(recorded(), 0);
    let error = verify_rules(&state, &config, receiver, &source, (&home, &home))
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("already"), "{error:#}");
    // A dry run's source may list and compare its files, not read them.
    let preview = issue(Role::Source, command(&["--dry-run"]));
    let (Rules::Source(reads), _) =
        verify_rules(&state, &config, receiver, &preview, (&home, &home)).unwrap()
    else {
        panic!("a source's directive derived a destination's rules");
    };
    assert!(reads.preview);
}

/// An enrolled receiver admits a copy's data listeners only when the command
/// it verified allows them, at either end of every route that
/// reaches it: the destination of an upload (route 3), of a copy between
/// two servers from this machine (route 5) or from a third (route 6), and
/// the source of a download (route 4).
#[test]
fn an_enrolled_receiver_admits_data_listeners_only_as_its_verified_command_allows() {
    use crate::directive::{Binding, Role};
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state.join("replay"))
        .unwrap();
    let home = temporary.path().join("home");
    for directory in ["backup", "archive", "data"] {
        fs::create_dir_all(home.join(directory)).unwrap();
    }
    let login = generate_test_key("login").unwrap();
    let build = crate::identity::build();
    let config = ReceiverEnrollment {
        version: CONFIG_VERSION,
        id: EnrollmentId::random(),
        target_login: "backup".into(),
        generation: 2,
        release: build.into(),
        receiver_path: "/home/backup/.local/lib/syq/v0.8.0/linux-x86_64/syq".into(),
        entry_public_key: generate_test_key("entry")
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        record_since: None,
        unknown: Default::default(),
    };
    write_receiver_state(&state, &config);
    ensure_results_key(&state, config.id).unwrap();
    let routes: [(&str, Role, &[&str]); 4] = [
        (
            "route 3",
            Role::Destination,
            &["cp", "--src", "data", "--to", "host-b", "--into", "backup"],
        ),
        (
            "route 4",
            Role::Source,
            &["cp", "--from", "host-b", "--src", "data", "--into", "/copy"],
        ),
        (
            "route 5",
            Role::Destination,
            &[
                "cp", "--from", "host-a", "--src", "data", "--to", "host-b", "--into", "backup",
            ],
        ),
        (
            "route 6",
            Role::Destination,
            &[
                "cp",
                "--from",
                "host-b",
                "--srcs-in",
                "data",
                "--to",
                "host-c",
                "--into",
                "archive",
                "--auth-from",
                "@laptop",
            ],
        ),
    ];
    for (route, role, command) in routes {
        for option in [
            None,
            Some("--no-tcp"),
            Some("--no-udp"),
            Some("--no-tcp-encryption"),
            Some("--tcp-congestion=cubic"),
        ] {
            let command: Vec<Vec<u8>> = command
                .iter()
                .chain(&["--tcp-ports", "47600-47699"])
                .chain(option.as_ref())
                .map(|arg| arg.as_bytes().to_vec())
                .collect();
            let directive = crate::directive::issue(
                Binding {
                    enrollment: config.id,
                    generation: 2,
                    account: "backup".into(),
                    role: role.clone(),
                },
                command,
                "~".into(),
                (Default::default(), None),
                [7; 32],
            )
            .unwrap();
            let compressed = crate::approval_command::parse(&directive.command)
                .unwrap()
                .compress;
            let signed = sign_test_directive(&directive, &login, crate::directive::NAMESPACE);
            let (rules, verified) =
                verify_rules(&state, &config, (2, build), &signed, (&home, &home)).unwrap();
            let listener = Request::TcpListen {
                key: Some(vec![7; crate::tcp_records::KEY_LEN]),
                token: vec![8; 16],
                port_lo: 47_600,
                port_hi: 47_699,
                congestion_control: (option == Some("--tcp-congestion=cubic"))
                    .then(|| "cubic".into()),
                send_rate: None,
            };
            let udp = Request::UdpListen {
                secret: vec![7; syq_proto::udp::SECRET_LEN],
                token: vec![8; 16],
                port_lo: 47_600,
                port_hi: 47_699,
                client_port: Some(50_000),
                send_rate: None,
            };
            let checker = checker_for(rules, &verified, &state, (&home, &home), &[]).unwrap();
            let control = checker.source_authority().map(|authority| {
                authority
                    .acquire(&proto::ConnectionRole::Control, compressed)
                    .unwrap()
            });
            let admit = |mut request| match &checker {
                Checker::Destination(authority) => {
                    authority.authorize(&mut request, true).map(drop)
                }
                Checker::Source { .. } => control.as_ref().unwrap().authorize(&request),
            };
            let admitted = admit(listener);
            if option == Some("--no-tcp") {
                let error = admitted.expect_err(route);
                assert!(
                    format!("{error:#}").contains("passes --no-tcp,"),
                    "{route}: {error:#}"
                );
            } else {
                admitted.unwrap_or_else(|error| panic!("{route}: {error:#}"));
            }
            assert_eq!(
                admit(udp.clone()).is_ok(),
                option.is_none(),
                "{route} {option:?}"
            );
            assert!(admit(udp).is_err(), "{route} repeated UDP listener");
        }
    }
}

#[test]
fn signed_udp_listener_requires_control_and_the_approved_settings() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = tcp_test_authority(temporary.path());
    let listen = |secret_len, token_len, lo, send_rate| Request::UdpListen {
        secret: vec![1; secret_len],
        token: vec![2; token_len],
        port_lo: lo,
        port_hi: 47_699,
        send_rate,
        client_port: None,
    };
    let len = syq_proto::udp::SECRET_LEN;
    let mut valid = listen(len, 16, 47_600, None);
    assert!(authority.authorize(&mut valid, false).is_err());
    let mut invalid_port = valid.clone();
    if let Request::UdpListen { client_port, .. } = &mut invalid_port {
        *client_port = Some(0);
    }
    for mut bad in [
        invalid_port,
        listen(len - 1, 16, 47_600, None),
        listen(len, 15, 47_600, None),
        listen(len, 16, 47_599, None),
        listen(len, 16, 47_600, Some(1)),
    ] {
        assert!(authority.authorize(&mut bad, true).is_err());
    }
    authority.authorize(&mut valid, true).unwrap();
    assert!(authority.authorize(&mut valid, true).is_err());
}

/// A receiver records a directive as used only after the build, the
/// generation, the binding, the signature and the derivation of its rules
/// are checked: a refused directive leaves the record of used directives as
/// it was.
#[test]
fn a_directive_is_recorded_only_after_every_check_passes() {
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state.join("replay"))
        .unwrap();
    let login = generate_test_key("login").unwrap();
    let build = crate::identity::build();
    let mut config = ReceiverEnrollment {
        version: CONFIG_VERSION,
        id: EnrollmentId::random(),
        target_login: "backup".into(),
        generation: 2,
        release: build.into(),
        receiver_path: "/home/backup/.local/lib/syq/v0.8.0/linux-x86_64/syq".into(),
        entry_public_key: generate_test_key("entry")
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        record_since: None,
        unknown: Default::default(),
    };
    write_receiver_state(&state, &config);
    let home = temporary.path();
    let directive = |change: &dyn Fn(&mut crate::directive::Directive)| {
        let mut directive = test_directive(config.id, 2, "backup");
        change(&mut directive);
        directive
    };
    let signed = |change: &dyn Fn(&mut crate::directive::Directive)| {
        sign_test_directive(&directive(change), &login, crate::directive::NAMESPACE)
    };
    let recorded = || fs::read_dir(state.join("replay")).unwrap().count();
    let current = (2, build);
    let valid = signed(&|_| {});
    let refused = [
        // A connection from an older line, or a receiver of another build.
        (valid.clone(), (1, build), "outdated receiver"),
        (valid.clone(), (2, "v0.7.9"), "outdated receiver"),
        // A directive from before a refresh, for another build or account.
        (
            signed(&|directive| directive.binding.generation = 1),
            current,
            "now at generation",
        ),
        (
            signed(&|directive| directive.build = "v0.7.9".into()),
            current,
            "approved for a receiver of syq v0.7.9",
        ),
        (
            signed(&|directive| directive.binding.account = "root".into()),
            current,
            "different account",
        ),
        // Another key, and the login key in another namespace: the probe's,
        // and that of the typed grants of earlier builds.
        (
            sign_test_directive(
                &directive(&|_| {}),
                &generate_test_key("other").unwrap(),
                crate::directive::NAMESPACE,
            ),
            current,
            "does not trust",
        ),
        (
            sign_test_directive(&directive(&|_| {}), &login, keys::PROBE_NAMESPACE),
            current,
            "another purpose",
        ),
        (
            sign_test_directive(&directive(&|_| {}), &login, "syq-grant@greaber.github"),
            current,
            "another purpose",
        ),
        // A signed command whose rules cannot be derived: a copy to this
        // machine.
        (
            signed(&|directive| {
                directive.command = ["cp", "--from", "host-a", "--src", "x", "--into", "/b"]
                    .map(|arg| arg.as_bytes().to_vec())
                    .to_vec()
            }),
            current,
            "copies to this machine",
        ),
    ];
    for (encoded, receiver, expected) in refused {
        let Err(error) = verify(&state, &config, receiver, &encoded, home) else {
            panic!("a directive was admitted: {expected}");
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(recorded(), 0);
    }
    // A certificate that has expired.
    config.signer =
        delegation::TrustedSigner::new(login.public_key(), None, Some(1_000_000)).unwrap();
    let error = verify(&state, &config, current, &valid, home)
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("expired"), "{error:#}");
    assert_eq!(recorded(), 0);

    config.signer = delegation::TrustedSigner::new(login.public_key(), None, None).unwrap();
    // A copy approved before this server recreated its record of the
    // directives that ran may have run against the record that was lost.
    let issued = crate::directive::Signed::decode(&valid)
        .unwrap()
        .directive
        .issued_at;
    // Issued in the second the record was recreated, it may be from before.
    for since in [issued + 1, issued] {
        config.record_since = Some(since);
        let error = verify(&state, &config, current, &valid, home)
            .err()
            .unwrap();
        assert!(
            format!("{error:#}")
                .contains("may have run already and is not run again; run the copy again"),
            "{error:#}"
        );
        assert_eq!(recorded(), 0);
    }

    config.record_since = Some(issued - 1);
    let (grant, _) = verify(&state, &config, current, &valid, home).unwrap();
    assert_eq!(grant.copy.destination, b"/backup");
    assert_ne!(recorded(), 0);
    let error = verify(&state, &config, current, &valid, home)
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("already"), "{error:#}");
    // Without the record, nothing is admitted, and the error names the fix.
    fs::remove_dir_all(state.join("replay")).unwrap();
    let fresh = signed(&|_| {});
    let error = verify(&state, &config, current, &fresh, home)
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("syq receiver enroll backup@HOST"),
        "{error:#}"
    );
}

/// Every key of a JSON document, at any depth.
fn json_keys(value: &serde_json::Value, keys: &mut std::collections::BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                keys.insert(key.clone());
                json_keys(value, keys);
            }
        }
        serde_json::Value::Array(values) => values.iter().for_each(|value| json_keys(value, keys)),
        _ => {}
    }
}

fn file_keys(path: &Path) -> std::collections::BTreeSet<String> {
    let mut keys = Default::default();
    json_keys(
        &serde_json::from_slice(&fs::read(path).unwrap()).unwrap(),
        &mut keys,
    );
    keys
}

#[test]
fn enrollment_state_names_no_device_or_inode_and_sessions_compare_none() {
    let expected = |names: &[&str]| -> std::collections::BTreeSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    };
    // The server's state, as an install writes it.
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    install_for_account(
        &install_request(&account, id, &entry, &login, false),
        &account,
        home,
    )
    .unwrap();
    let state = enrollment_state(home, id);
    assert_eq!(
        file_keys(&state.join("config.json")),
        expected(&[
            "version",
            "id",
            "target_login",
            "generation",
            "release",
            "receiver_path",
            "entry_public_key",
            "signer",
            "public_key",
        ])
    );

    // The enrolling machine's records, pending and complete.
    let directory = home.join("local").join(id.to_string());
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    store_entry_key(&directory, &entry).unwrap();
    atomic_write(
        &directory,
        PENDING_FILE,
        &serde_json::to_vec(&PendingEnrollment {
            version: CONFIG_VERSION,
            id,
            host: "host-b".into(),
            port: Some(2222),
            target_login: account.clone(),
        })
        .unwrap(),
        0o600,
    )
    .unwrap();
    assert_eq!(
        file_keys(&directory.join(PENDING_FILE)),
        expected(&["version", "id", "host", "port", "target_login"])
    );
    complete_local_enrollment(
        &directory,
        &LocalEnrollment {
            version: CONFIG_VERSION,
            id,
            host: "host-b".into(),
            port: Some(2222),
            target_login: account.clone(),
            remote_home: home.to_string_lossy().into_owned(),
            generation: 1,
            release: crate::identity::build().into(),
            receiver_path: store_receiver_path(home).to_string_lossy().into_owned(),
            results_public_key: generate_results_key(id)
                .unwrap()
                .public_key()
                .to_openssh()
                .unwrap(),
            signer: delegation::TrustedSigner::new(login.public_key(), None, Some(1_900_000_000))
                .unwrap(),
            identity_file: Some(home.join("id_ed25519")),
            receiving_state: Vec::new(),
            unknown: Default::default(),
        },
    )
    .unwrap();
    assert_eq!(
        file_keys(&directory.join(ENROLLMENT_FILE)),
        expected(&[
            "version",
            "id",
            "host",
            "port",
            "target_login",
            "remote_home",
            "generation",
            "release",
            "receiver_path",
            "results_public_key",
            "signer",
            "public_key",
            "valid_before",
            "identity_file",
        ])
    );

    // A receiver session uses its state and the filesystem as it finds
    // them: what an earlier session opened is nowhere to compare against.
    let parent = home.join("mounted");
    fs::create_dir(&parent).unwrap();
    let destination = parent.join("archive");
    let session = || {
        let config = read_receiver_config(&state).unwrap().unwrap();
        require_current_receiver(&config, 1, crate::identity::build()).unwrap();
        ConfinedRoot::resolve(destination.as_os_str().as_bytes(), &[], false, None).unwrap()
    };
    let first = session().identity();
    fs::rename(&parent, home.join("unmounted")).unwrap();
    fs::create_dir(&parent).unwrap();
    let second = session().identity();
    assert_ne!(first, second);
}

#[test]
fn protected_destinations_are_refused_from_their_names_before_enrolling() {
    let home = Path::new("/home/backup");
    // What the server's login reported: no XDG variables, no TMPDIR.
    let receiving = server_receiving_state(home, "1000", "Linux", ("", "", ""));
    let refused = |placement: &str, destination: &str| {
        let mut directive = test_directive(EnrollmentId::random(), 1, "backup");
        let source: &[&str] = match placement {
            "contents" => &["--srcs-in", "data"],
            _ => &["--src", "data"],
        };
        let placement = if placement == "as" { "--as" } else { "--into" };
        directive.command = ["cp", "--from", "host-a"]
            .iter()
            .chain(source)
            .chain(&["--to", "host-b", placement, destination])
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        checked_destination(&directive, (home, &receiving))
            .err()
            .map(|error| format!("{error:#}"))
    };
    for (placement, destination, label) in [
        ("into", "~/.ssh", "SSH configuration directory"),
        ("as", ".ssh/authorized_keys", "SSH configuration directory"),
        (
            "as",
            "/home/backup/.ssh/authorized_keys",
            "SSH configuration directory",
        ),
        (
            "into",
            "/home/backup/.local/lib/syq",
            "store of syq executables",
        ),
        (
            "into",
            "~/.local/share/syq/enrollments",
            "enrollment state directory",
        ),
        (
            "into",
            ".local/state/syq/enrollments/x",
            "enrollment state directory",
        ),
        (
            "into",
            "~/.local/libexec",
            "released receiver executable directory",
        ),
        (
            "into",
            "~/.syq-destinations-v3",
            "named destination authority state",
        ),
        ("into", "~/.config/syq", "receiving configuration directory"),
        (
            "into",
            "~/.syq-receiver-identity",
            "receiver identity directory",
        ),
        (
            "into",
            "/tmp/syq-persist-1000",
            "persistence runtime directory",
        ),
        (
            "as",
            "/tmp/syq-persist-1000/global",
            "persistence runtime directory",
        ),
        (
            "into",
            "/tmp/syq-1000",
            "socket directory of running copies",
        ),
        (
            "as",
            "/tmp/syq-1000/fd-1-x",
            "socket directory of running copies",
        ),
        // Contents copied into a directory reach everything beneath it.
        ("contents", "~", "SSH configuration directory"),
        ("contents", "~/.config", "receiving configuration directory"),
        ("contents", "/tmp", "persistence runtime directory"),
    ] {
        let error =
            refused(placement, destination).unwrap_or_else(|| panic!("{destination} was accepted"));
        assert!(
            error.contains(&format!("protected {label}")),
            "{destination}: {error}"
        );
    }
    // A destination inside a protected path is refused as such; one that
    // holds a protected path says why and what to do instead.
    let inside = refused("into", "~/.ssh").unwrap();
    assert!(
        inside.contains("is the receiver's protected SSH configuration directory /home/backup/.ssh or lies inside it"),
        "{inside}"
    );
    let holds = refused("contents", "/tmp").unwrap();
    assert!(
        holds.contains("/tmp holds the receiver's protected persistence runtime directory /tmp/syq-persist-1000, which this copy could change; copy into a subdirectory of /tmp instead"),
        "{holds}"
    );
    // Named sources copied into a directory change only that directory and
    // the sources' own names in it, so a directory above a protected one is
    // fine.
    for (placement, destination) in [
        ("into", "~/archive"),
        ("into", "/srv/archive"),
        ("as", ".ssh-backup"),
        ("into", "~/.config/other"),
        ("into", "~"),
        ("into", "/tmp"),
        ("into", "~/.config"),
        ("into", "~/.local/state"),
        ("into", "~/.local/lib"),
        ("contents", "/tmp/other"),
    ] {
        assert_eq!(refused(placement, destination), None, "{destination}");
    }
    // Where the server's environment moves its receiving state.
    let moved = server_receiving_state(
        home,
        "1000",
        "Linux",
        ("/srv/config", "/run/user/1000", "/var/tmp"),
    );
    assert_eq!(
        moved,
        [
            home.join(".syq-receiver-identity"),
            PathBuf::from("/srv/config/syq"),
            PathBuf::from("/run/user/1000/syq-persist-1000"),
            PathBuf::from("/var/tmp/syq-1000"),
            PathBuf::from("/var/tmp/syq-persist-1000"),
            PathBuf::from("/run/user/1000/syq-1000"),
        ]
    );
    // SSH connection sockets use /tmp on macOS; the other ones of running
    // copies use the temporary directory.
    assert_eq!(
        server_receiving_state(home, "501", "Darwin", ("", "", "/var/folders/x"))[2..],
        [
            PathBuf::from("/tmp/syq-persist-501"),
            PathBuf::from("/var/folders/x/syq-501"),
            PathBuf::from("/tmp/syq-persist-501")
        ]
    );
    assert_eq!(
        server_receiving_state(home, "7", "Linux", ("relative", "relative", "/var/tmp"))[1..],
        [
            home.join(".config/syq"),
            PathBuf::from("/var/tmp/syq-persist-7"),
            PathBuf::from("/var/tmp/syq-7"),
            PathBuf::from("/var/tmp/syq-persist-7")
        ]
    );
}

#[test]
fn receivers_refuse_protected_paths_beneath_a_recursive_destination_only() {
    let temporary = crate::test_support::tempdir().unwrap();
    let parent = temporary.path().join("parent");
    let target = parent.join("target");
    fs::create_dir_all(target.join("inner")).unwrap();
    let protected = vec![ReceiverControlPath {
        path: target.join("inner").as_os_str().as_bytes().to_vec(),
        label: "test control directory",
    }];
    let authority = |source: &str, placement: Placement, destination: &Path| {
        let mut args = Args::try_parse_from(["syq rsync", "-r", source, "host-b:/unused"]).unwrap();
        args.normalize();
        args.native.placement = placement;
        let location = Location::parse(source).unwrap();
        let named = destination.as_os_str().as_bytes();
        let grant = copy_operation(&args, std::slice::from_ref(&location), named).unwrap();
        ConfinedRoot::resolve(named, &protected, false, None).and_then(|confined| {
            RestrictedAuthority::new(
                confined,
                DestinationRules::for_test(grant),
                [0; 32],
                generate_results_key(EnrollmentId::random()).unwrap(),
                Instant::now() + std::time::Duration::from_secs(60),
                &protected,
            )
        })
    };
    // Named sources into the directory above the protected one.
    authority("host-a:data", Placement::Into, &target).unwrap();
    // Its contents could reach the protected directory.
    let error = authority("host-a:data/", Placement::Into, &target)
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("test control directory"),
        "{error:#}"
    );
    // At or beneath it, whatever the placement.
    for (source, placement, destination) in [
        ("host-a:data", Placement::Into, target.join("inner")),
        ("host-a:file", Placement::As, target.join("inner/file")),
    ] {
        let error = authority(source, placement, &destination).err().unwrap();
        assert!(
            error.to_string().contains("test control directory"),
            "{error:#}"
        );
    }
}

/// Every path a copy may change is judged where it really is: through a
/// symlink above the destination, which a grant that follows links reaches,
/// and by the identity of a named entry that already exists, whatever name
/// reaches it.
#[test]
fn named_entries_are_checked_where_they_really_are() {
    let temporary = crate::test_support::tempdir().unwrap();
    let real = temporary.path().join("real");
    let alias = temporary.path().join("alias");
    let spelled = temporary.path().join("spelled");
    fs::create_dir_all(real.join("home/.ssh")).unwrap();
    fs::create_dir_all(real.join("home/.config")).unwrap();
    fs::create_dir_all(real.join("home/backup")).unwrap();
    symlink(&real, &alias).unwrap();
    symlink(&real, &spelled).unwrap();
    let control = |path: PathBuf, label| ReceiverControlPath {
        path: path.as_os_str().as_bytes().to_vec(),
        label,
    };
    let authority = |protected: &[ReceiverControlPath], source: &str, destination: &Path| {
        let mut args = Args::try_parse_from(["syq rsync", "-r", source, "host-b:/unused"]).unwrap();
        args.normalize();
        args.native.placement = Placement::Into;
        let location = Location::parse(source).unwrap();
        let named = destination.as_os_str().as_bytes();
        let grant = copy_operation(&args, std::slice::from_ref(&location), named).unwrap();
        ConfinedRoot::resolve(named, protected, true, None).and_then(|confined| {
            RestrictedAuthority::new(
                confined,
                DestinationRules::for_test(grant),
                [0; 32],
                generate_results_key(EnrollmentId::random()).unwrap(),
                Instant::now() + std::time::Duration::from_secs(60),
                protected,
            )
        })
    };
    let refused = |protected: &[ReceiverControlPath], source: &str, destination: &Path| {
        authority(protected, source, destination)
            .err()
            .map(|error| format!("{error:#}"))
            .unwrap_or_else(|| panic!("{source} into {} was accepted", destination.display()))
    };
    let ssh = [control(
        real.join("home/.ssh"),
        "SSH configuration directory",
    )];
    // A named `.ssh` into a destination reached through a symlink above it.
    let error = refused(&ssh, "host-a:.ssh", &alias.join("home"));
    assert!(
        error.contains("protected SSH configuration directory"),
        "{error}"
    );
    // A named directory that holds the protected one, through the symlink.
    fs::create_dir_all(real.join("srv/home/.ssh")).unwrap();
    let deeper = [control(
        real.join("srv/home/.ssh"),
        "SSH configuration directory",
    )];
    let error = refused(&deeper, "host-a:home", &alias.join("srv"));
    assert!(error.contains("holds the receiver's protected"), "{error}");
    // The protected path spelled through a symlink, as /tmp is on macOS,
    // and the named entry reached by its real name: the same directory.
    let spelled_ssh = [control(
        spelled.join("home/.ssh"),
        "SSH configuration directory",
    )];
    let error = refused(&spelled_ssh, "host-a:.ssh", &real.join("home"));
    assert!(
        error.contains("protected SSH configuration directory"),
        "{error}"
    );
    // A protected path that does not exist yet, reached through the symlink.
    let config = [control(
        real.join("home/.config/syq"),
        "receiving configuration directory",
    )];
    let error = refused(&config, "host-a:syq", &alias.join("home/.config"));
    assert!(
        error.contains("protected receiving configuration directory"),
        "{error}"
    );
    // Other named entries beside the protected ones are fine.
    authority(&ssh, "host-a:backup", &alias.join("home")).unwrap();
    authority(&ssh, "host-a:notes", &alias.join("home")).unwrap();
    authority(&config, "host-a:other", &alias.join("home/.config")).unwrap();
}

/// The authority looks up the named entries of many named sources
/// together, and the copy's own lookups take over what that settled, so a
/// directory on NFS is listed once for the copy, not once for each.
#[cfg(target_os = "linux")]
#[test]
fn the_copys_lookups_reuse_the_authoritys_directory_listings() {
    let temporary = crate::test_support::tempdir().unwrap();
    let destination = temporary.path().join("destination");
    fs::create_dir_all(&destination).unwrap();
    let mut argv = vec!["syq rsync".to_owned(), "-r".to_owned()];
    let mut sources = Vec::new();
    for index in 0..40 {
        fs::write(destination.join(format!("f{index}")), b"x").unwrap();
        argv.push(format!("host-a:f{index}"));
        sources.push(Location::parse(&format!("host-a:f{index}")).unwrap());
    }
    argv.push("host-b:/unused".into());
    let mut args = Args::try_parse_from(&argv).unwrap();
    args.normalize();
    args.native.placement = Placement::Into;
    let named = destination.as_os_str().as_bytes();
    let grant = copy_operation(&args, &sources, named).unwrap();
    let protected = Vec::new();
    let confined = ConfinedRoot::resolve(named, &protected, false, None).unwrap();
    // Exercise the NFS listing path on the fixture's own device.
    confined.assume_nfs_for_test();
    let pooled = crate::fsops::pooled_batches_for_test();
    let authority = RestrictedAuthority::new(
        confined,
        DestinationRules::for_test(grant),
        [0; 32],
        generate_results_key(EnrollmentId::random()).unwrap(),
        Instant::now() + std::time::Duration::from_secs(60),
        &protected,
    )
    .unwrap();
    // The receiver confines itself only after admission, and Linux Landlock
    // does not reach threads already running, so admission's lookups must
    // not start the metadata pool its copy reuses.
    assert_eq!(crate::fsops::pooled_batches_for_test(), pooled);
    assert_eq!(authority.settled_listings, vec![b"destination".to_vec()]);
    assert_eq!(
        authority.test_ops().settled_listings(),
        vec![b"destination".to_vec()]
    );
}

#[test]
fn a_missing_destination_parent_is_named_plainly() {
    let temporary = crate::test_support::tempdir().unwrap();
    let destination = temporary.path().join("missing/archive");
    let error = ConfinedRoot::resolve(destination.as_os_str().as_bytes(), &[], false, None)
        .err()
        .unwrap();
    assert_eq!(
        format!("{error:#}"),
        format!(
            "{} does not exist; a restricted copy creates its destination but not the directories above it",
            temporary.path().join("missing").display()
        )
    );
}

#[test]
fn a_destination_is_resolved_afresh_by_every_copy() {
    // The directory a destination goes in is opened when each copy starts,
    // so replacing it, as a remount does, changes nothing for the
    // enrollment.
    let temporary = crate::test_support::tempdir().unwrap();
    let parent = temporary.path().join("mounted");
    fs::create_dir(&parent).unwrap();
    let destination = parent.join("archive");
    let named = destination.as_os_str().as_bytes();
    let first = ConfinedRoot::resolve(named, &[], false, None).unwrap();
    let first_identity = first.identity();
    drop(first);
    fs::rename(&parent, temporary.path().join("unmounted")).unwrap();
    fs::create_dir(&parent).unwrap();
    let second = ConfinedRoot::resolve(named, &[], false, None).unwrap();
    assert_ne!(second.identity(), first_identity);
    assert_eq!(second.identity(), Root::open(&parent).unwrap().identity());

    // As in a destination path an ordinary copy is given, a link above the
    // destination stops the copy unless the grant follows links.
    let protected_directory = temporary.path().join("protected");
    fs::create_dir_all(protected_directory.join("inside")).unwrap();
    let protected = vec![ReceiverControlPath {
        path: protected_directory.as_os_str().as_bytes().to_vec(),
        label: "test control directory",
    }];
    symlink(
        protected_directory.join("inside"),
        temporary.path().join("link"),
    )
    .unwrap();
    let through_link = temporary.path().join("link/archive");
    let error = ConfinedRoot::resolve(through_link.as_os_str().as_bytes(), &[], false, None)
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("refusing to follow symlink \"link\" in a path you gave; "),
        "{error:#}"
    );
    // Following, the directory is where the link leads, and a protected
    // directory is refused by identity whatever the names say.
    let error = ConfinedRoot::resolve(through_link.as_os_str().as_bytes(), &protected, true, None)
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("test control directory"),
        "{error:#}"
    );
    ConfinedRoot::resolve(named, &protected, false, None).unwrap();
    // A directory above a protected one is fine: the copy writes only
    // beneath its destination.
    ConfinedRoot::resolve(
        protected_directory.join("sibling").as_os_str().as_bytes(),
        &[ReceiverControlPath {
            path: protected_directory
                .join("inside")
                .as_os_str()
                .as_bytes()
                .to_vec(),
            label: "test control directory",
        }],
        false,
        None,
    )
    .unwrap();
    let error = ConfinedRoot::resolve(
        protected_directory
            .join("inside/archive")
            .as_os_str()
            .as_bytes(),
        &protected,
        false,
        None,
    )
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("test control directory"),
        "{error:#}"
    );
}

/// The account's home is where an SSH login starts, so a destination in it
/// resolves from where the home really is, even when the home's own path
/// leads through a link; a link inside the home still stops the copy.
#[test]
fn a_destination_in_the_home_resolves_from_where_the_home_is() {
    let temporary = crate::test_support::tempdir().unwrap();
    let real_home = temporary.path().join("var/home/user");
    fs::create_dir_all(real_home.join("backup")).unwrap();
    symlink(
        temporary.path().join("var/home"),
        temporary.path().join("home"),
    )
    .unwrap();
    let home = temporary.path().join("home/user");
    let destination = home.join("backup/archive");
    let confined = ConfinedRoot::resolve(
        destination.as_os_str().as_bytes(),
        &[],
        false,
        Some((&home, &real_home)),
    )
    .unwrap();
    assert_eq!(
        confined.identity(),
        Root::open(&real_home.join("backup")).unwrap().identity()
    );
    // So does the home itself, as `--into ~` names it: its directory is
    // where the home's parent really is, though a link leads there.
    let home_itself = ConfinedRoot::resolve(
        home.as_os_str().as_bytes(),
        &[],
        false,
        Some((&home, &real_home)),
    )
    .unwrap();
    assert_eq!(
        home_itself.identity(),
        Root::open(real_home.parent().unwrap()).unwrap().identity()
    );
    // A home that is itself a link to another name cannot be named as the
    // destination: the copy would name a directory beside the home.
    fs::create_dir_all(temporary.path().join("data/u-home/backup")).unwrap();
    symlink(
        temporary.path().join("data/u-home"),
        temporary.path().join("var/home/u"),
    )
    .unwrap();
    let linked_home = temporary.path().join("home/u");
    let renamed = temporary.path().join("data/u-home");
    let error = ConfinedRoot::resolve(
        linked_home.as_os_str().as_bytes(),
        &[],
        false,
        Some((&linked_home, &renamed)),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(
        error.contains(&format!("name {} as the destination", renamed.display())),
        "{error}"
    );
    assert!(!temporary.path().join("data/u").exists());
    // Inside it, paths keep their names.
    let inside = ConfinedRoot::resolve(
        linked_home.join("backup/archive").as_os_str().as_bytes(),
        &[],
        false,
        Some((&linked_home, &renamed)),
    )
    .unwrap();
    assert_eq!(
        inside.identity(),
        Root::open(&renamed.join("backup")).unwrap().identity()
    );
    // And a destination directly in the home.
    let directly = ConfinedRoot::resolve(
        home.join("archive").as_os_str().as_bytes(),
        &[],
        false,
        Some((&home, &real_home)),
    )
    .unwrap();
    assert_eq!(
        directly.identity(),
        Root::open(&real_home).unwrap().identity()
    );
    // Without the home, the same path leads through a link.
    let error = ConfinedRoot::resolve(destination.as_os_str().as_bytes(), &[], false, None)
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("refusing to follow symlink \"home\""),
        "{error:#}"
    );
    symlink(real_home.join("backup"), real_home.join("linked")).unwrap();
    let error = ConfinedRoot::resolve(
        home.join("linked/archive").as_os_str().as_bytes(),
        &[],
        false,
        Some((&home, &real_home)),
    )
    .err()
    .unwrap();
    assert!(
        error
            .to_string()
            .starts_with("refusing to follow symlink \"linked\""),
        "{error:#}"
    );
}

/// What syq's questions about ssh's configuration and an ssh without a
/// connection write to the trace is not why the login failed.
#[cfg(debug_assertions)]
#[test]
fn a_management_login_gets_its_connection_from_syq_or_starts_again() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    crate::test_support::write_executable(
        &root.join("ssh"),
        r#"#!/bin/sh
query= offered= trace= next=
for argument do
    [ -z "$next" ] || trace=$argument
    next=
    case "$argument" in
        -G) query=yes ;;
        -E) next=yes ;;
        ProxyCommand=*--ssh-connect*) offered=yes ;;
    esac
done
if [ "$query" ]; then
    echo 'a question' >> "$trace"
    [ -z "$offered" ] || printf 'proxycommand syq --ssh-connect\nproxyusefdpass yes\n'
    echo 'hostname 127.0.0.1
port 9
addressfamily any
canonicalizehostname false
checkhostip no
nohostauthenticationforlocalhost no
permitlocalcommand no
stricthostkeychecking accept-new
tcpkeepalive true
connectionattempts 1
connecttimeout none'
    exit
fi
echo "${offered:-no}" >> "$SYQ_TEST_LOGINS"
if [ "$offered" ]; then
    echo 'no connection' >> "$trace"
    exit "${SYQ_TEST_STATUS:-255}"
fi
echo 'ssh: the fixture is no server' >> "$trace"
exit 255
"#,
        0o700,
    );
    std::env::set_var("SYQ_TEST_SSH_SCRIPT", "1");
    std::env::set_var("SYQ_TEST_LOGINS", root.join("logins"));
    std::env::set_var("PATH", format!("{}:/usr/bin:/bin", root.display()));
    let id = EnrollmentId::test_v4(1);
    let request = RevokeRequest {
        version: CONFIG_VERSION,
        id,
        target_login: "receiver".into(),
        entry_public_key: String::new(),
    };
    let target = endpoint("receiver", "fixture", None).unwrap();
    let error = revoke_over_route(&target, EnrollmentRoute::Configured, id, &request).unwrap_err();
    assert!(is_enrollment_transport_failure(&error));
    let error = format!("{error:#}");
    assert!(error.contains("(ssh: the fixture is no server)"), "{error}");
    let logins = fs::read_to_string(root.join("logins")).unwrap();
    assert_eq!(logins, "yes\nno\n");

    // With another status than ssh's own, it does not start again.
    std::env::set_var("SYQ_TEST_STATUS", "1");
    let error = revoke_over_route(&target, EnrollmentRoute::Configured, id, &request).unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("(no connection)"), "{error}");
}

#[test]
fn enrollment_ssh_failures_distinguish_transport_from_remote_rejection() {
    let target = SshEndpoint::from_parts("backup", "host-b", Some(2222)).unwrap();
    let transport = enrollment_ssh_error(&target, true, "connection refused");
    assert!(is_enrollment_transport_failure(&transport));
    assert!(transport.to_string().contains("backup@host-b:2222"));

    let rejection = enrollment_ssh_error(&target, false, "remote exit status: 1");
    assert!(!is_enrollment_transport_failure(&rejection));
    assert!(rejection.to_string().contains("backup@host-b:2222"));
}

#[test]
fn receiver_publication_is_atomic_private_and_executable() {
    let temporary = crate::test_support::tempdir().unwrap();
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = open_directory(temporary.path()).unwrap();
    atomic_replace_executable_locked(&directory, "syq-receiver", b"receiver-binary").unwrap();
    atomic_replace_executable_locked(&directory, "syq-receiver", b"replacement-receiver").unwrap();

    let path = temporary.path().join("syq-receiver");
    assert_eq!(fs::read(&path).unwrap(), b"replacement-receiver");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 1);
}

#[test]
fn revoke_validates_all_state_before_rewriting_authorized_keys() {
    for unsafe_enrollment in [false, true] {
        let (account, account_home) = current_account().unwrap();
        let temporary = tempfile::Builder::new()
            .prefix("syq-revoke-order-")
            .tempdir_in(account_home)
            .unwrap();
        let home = temporary.path();
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();

        let id = EnrollmentId::test_v4(41);
        let state_base = home.join(".local/share/syq/enrollments");
        fs::create_dir_all(&state_base).unwrap();
        fs::set_permissions(
            &state_base,
            fs::Permissions::from_mode(if unsafe_enrollment { 0o700 } else { 0o755 }),
        )
        .unwrap();
        if unsafe_enrollment {
            let state = state_base.join(id.to_string());
            fs::create_dir(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ssh = home.join(".ssh");
        fs::create_dir(&ssh).unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();

        let entry_key = generate_test_key("entry").unwrap();
        let login = generate_test_key("login").unwrap();
        let entry_public = entry_key.public_key().to_openssh().unwrap();
        let line = AuthorizedKeyEntry::enrollment(
            id,
            &store_receiver_path(home),
            1,
            &EnrollmentPublicKey::parse(&entry_public).unwrap(),
            &EnrollmentPublicKey::login(&login.public_key().to_openssh().unwrap()).unwrap(),
        )
        .unwrap();
        let original = format!("{}\n", line.line()).into_bytes();
        let authorized_keys = ssh.join("authorized_keys");
        fs::write(&authorized_keys, &original).unwrap();
        fs::set_permissions(&authorized_keys, fs::Permissions::from_mode(0o600)).unwrap();

        let request = RevokeRequest {
            version: CONFIG_VERSION,
            id,
            target_login: account.clone(),
            entry_public_key: entry_public,
        };
        let error = revoke_for_account(&request, &account, home).unwrap_err();
        assert!(
            error.to_string().contains("must have mode 0700"),
            "{error:#}"
        );
        assert_eq!(fs::read(authorized_keys).unwrap(), original);
    }
}
#[test]
fn local_management_executable_check_is_scoped_to_the_open_file() {
    let temporary = crate::test_support::tempdir().unwrap();
    let executable = temporary.path().join("syq");
    fs::write(&executable, b"test executable").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        read_local_management_executable(&executable).unwrap(),
        b"test executable"
    );

    fs::set_permissions(&executable, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        read_local_management_executable(&executable).unwrap(),
        b"test executable"
    );

    let error = read_local_management_executable(temporary.path()).unwrap_err();
    assert!(error.to_string().contains("must be a regular file"));
}

/// The enrolling machine hashes its own build a block at a time to offer a
/// stored copy, and reads it whole only for an upload.
#[test]
fn the_local_build_is_hashed_without_reading_it_whole() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("syq");
    let contents: Vec<u8> = (0..200_000).map(|byte| (byte % 253) as u8).collect();
    fs::write(&path, &contents).unwrap();
    let build = ManagementBuild::Local(open_local_management_executable(&path).unwrap());
    assert_eq!(build.sha256().unwrap(), sha256_hex(&contents));
    assert_eq!(build.sha256().unwrap(), sha256_hex(&contents));
    assert_eq!(build.bytes().unwrap(), contents);
}

/// An uploaded build is staged for its one session: removed when it
/// exits, whether it succeeds or fails, with the request passed intact.
#[test]
fn management_stage_is_scoped_to_one_shell_session() {
    fn invoke(home: &Path, script: &[u8], request: &[u8]) -> std::process::Output {
        let remote = install_remote_command(".syq-stage-test", ManagementAction::Revoke);
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(remote)
            .env("HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(request).unwrap();
        input.write_all(b"\n\n\n").unwrap();
        input.write_all(script).unwrap();
        drop(input);
        child.wait_with_output().unwrap()
    }

    let temporary = crate::test_support::tempdir().unwrap();
    let request = br#"{"value":"' ; exit 91; #"}"#;
    let output = invoke(temporary.path(), b"#!/bin/sh\ncat\n", request);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output
        .stdout
        .ends_with(b"upload\n{\"value\":\"' ; exit 91; #\"}"));
    let store = temporary.path().join(".local/lib/syq");
    assert!(!store.join(".syq-stage-test").exists());
    assert!(store.is_dir());
    // The store's own directory is private; the ones above it are not
    // syq's to restrict.
    assert_eq!(fs::metadata(&store).unwrap().mode() & 0o777, 0o700);

    let output = invoke(
        temporary.path(),
        b"#!/bin/sh\nexit 23\n",
        b"failure request",
    );
    assert_eq!(output.status.code(), Some(23));
    assert!(!store.join(".syq-stage-test").exists());

    // An empty upload, as when the enrolling machine could not get the
    // build, is refused rather than run as an empty script.
    let output = invoke(temporary.path(), b"", b"empty request");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("syq: the uploaded syq is empty"), "{error}");
    assert!(output.stdout.ends_with(b"upload\n"), "{:?}", output.stdout);
    assert!(!store.join(".syq-stage-test").exists());
}

/// The greeting's `authorized_keys` byte count and the bytes after it come
/// from one read of the file: one that changes in between, as when another
/// enrollment or a revocation rewrites it, cannot leave the enrolling
/// machine waiting for bytes that never come, or reading keys as the
/// session's answer.
#[test]
fn the_greetings_authorized_keys_count_matches_the_keys_sent() {
    let real_wc = std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path)
                .map(|directory| directory.join("wc"))
                .find(|wc| wc.is_file())
        })
        .expect("wc on PATH");
    let keys = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOriginalKeyLine original\n";
    for (case, changed) in [
        ("shrinks", "ssh-ed25519 short\n".to_owned()),
        (
            "grows",
            format!("{keys}ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherKey added\n"),
        ),
    ] {
        let temporary = crate::test_support::tempdir().unwrap();
        let home = temporary.path().join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/authorized_keys"), keys).unwrap();
        // A `wc` that, once it has counted, rewrites the file, as another
        // command could at that moment.
        let tools = temporary.path().join("tools");
        crate::test_support::write_executable(
            &tools.join("wc"),
            format!(
                "#!/bin/sh\n{wc} \"$@\"; status=$?\nprintf '%s' '{changed}' > \"$HOME/.ssh/authorized_keys\"\nexit $status\n",
                wc = real_wc.display(),
            ),
            0o700,
        );
        let path = std::env::join_paths(
            std::iter::once(tools).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(install_remote_command(
                ".syq-stage-test",
                ManagementAction::Install,
            ))
            .env("HOME", &home)
            .env("PATH", path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        // A request with no stored build: the session answers `upload`.
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"{\"request\":1}\n\n\n#!/bin/sh\ncat >/dev/null\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let mut rest = &output.stdout[..];
        for _ in 0..9 {
            let end = rest.iter().position(|&byte| byte == b'\n').unwrap();
            rest = &rest[end + 1..];
        }
        let end = rest.iter().position(|&byte| byte == b'\n').unwrap();
        let count: usize = std::str::from_utf8(&rest[..end])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        rest = &rest[end + 1..];
        assert!(
            rest.len() >= count && rest[count..].starts_with(b"upload\n"),
            "{case}: {count} bytes declared, then {:?}",
            String::from_utf8_lossy(rest)
        );
    }
}

#[test]
fn the_enrollment_session_installs_with_a_stored_build_instead_of_an_upload() {
    let temporary = crate::test_support::tempdir().unwrap();
    let home = temporary.path();
    // The session as the account's login shell runs it: `shell -c COMMAND`.
    let session_as = |action: ManagementAction,
                      shell: &str,
                      home: &Path,
                      input: &[u8]|
     -> std::process::Output {
        let mut child = Command::new(shell)
            .arg("-c")
            .arg(in_sh(&install_remote_command(".syq-stage-test", action)))
            .env("HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    };
    let lines = |output: std::process::Output| -> Vec<String> {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let session_in = |shell: &str, home: &Path, input: &[u8]| {
        session_as(ManagementAction::Install, shell, home, input)
    };
    let session = |input: &[u8]| session_in("/bin/sh", home, input);
    let run = |input: &[u8]| lines(session(input));
    // Lines 0 to 7 are the platform, the account's user ID and name, and
    // state locations; line 8 lists the platforms the store has this build
    // for, and line 9 starts authorized_keys. The session then reads the
    // request and an offered stored build's platform and hash, answers on
    // line 10 whether it starts that build or needs the syq that follows,
    // and line 11 is what runs.
    let sent = b"#!/bin/sh\nprintf 'sent %s ' \"$*\"; cat\n";
    let mut upload = b"{\"request\":1}\n\n\n".to_vec();
    upload.extend_from_slice(sent);
    let greeting = run(&upload);
    assert_eq!(greeting[3], unsafe { libc::geteuid() }.to_string());
    assert_eq!(
        Some(greeting[4].as_str()),
        crate::restricted::current_account_name().as_deref()
    );
    assert_eq!(greeting[8].trim(), "");
    assert_eq!(greeting[9], "0");
    assert_eq!(greeting[10], "upload");
    assert_eq!(greeting[11], r#"sent --restricted-install {"request":1}"#);
    // A login shell that stops at a glob matching nothing, as zsh does,
    // runs the session through `sh` all the same.
    if Path::new("/bin/zsh").exists() {
        let empty = crate::test_support::tempdir().unwrap();
        let greeting = lines(session_in("/bin/zsh", empty.path(), &upload));
        assert_eq!(greeting[8].trim(), "");
        assert_eq!(greeting[11], r#"sent --restricted-install {"request":1}"#);
    }

    let store = home.join(crate::user_dirs::BINARY_STORE_IN_HOME);
    let build = store.join(crate::identity::build());
    let private = |path: &Path| {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    let stored_program = "#!/bin/sh\nprintf 'stored %s ' \"$*\"; cat\n";
    crate::test_support::write_executable(&build.join("linux-x86_64/syq"), stored_program, 0o700);
    let stored_hash = sha256_hex(stored_program.as_bytes());
    // Another build, and a file that is not executable, are not offered.
    crate::test_support::write_executable(
        &store.join("v0.0.0-old/linux-aarch64/syq"),
        "#!/bin/sh\nexit 1\n",
        0o700,
    );
    fs::create_dir_all(build.join("macos-aarch64")).unwrap();
    fs::write(build.join("macos-aarch64/syq"), "not a program").unwrap();
    // A stored build others could change, or one reached through a link
    // below the store's root, is neither offered nor started.
    let started = home.join("started");
    let marker = format!("#!/bin/sh\ntouch '{}'\n", started.display());
    crate::test_support::write_executable(&build.join("linux-aarch64/syq"), &marker, 0o770);
    crate::test_support::write_executable(&home.join("elsewhere/syq"), &marker, 0o700);
    private(&home.join("elsewhere"));
    symlink(home.join("elsewhere"), build.join("macos-x86_64")).unwrap();
    for directory in [
        store.clone(),
        build.clone(),
        build.join("linux-x86_64"),
        build.join("linux-aarch64"),
        build.join("macos-aarch64"),
    ] {
        private(&directory);
    }
    let greeting = run(format!("{{\"request\":2}}\nlinux-x86_64\n{stored_hash}\n").as_bytes());
    assert_eq!(greeting[8].trim(), "linux-x86_64");
    assert_eq!(greeting[10], "stored");
    assert_eq!(greeting[11], r#"stored --restricted-install {"request":2}"#);
    // Revoking starts the same stored build, or the upload, as the revoker.
    // It sends no authorized_keys: the revoker reads them under its lock.
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".ssh/authorized_keys"), "ssh-ed25519 AAAA key\n").unwrap();
    let revoke = |input: &[u8]| lines(session_as(ManagementAction::Revoke, "/bin/sh", home, input));
    let greeting = revoke(format!("{{\"request\":5}}\nlinux-x86_64\n{stored_hash}\n").as_bytes());
    assert_eq!(greeting[10], "stored");
    assert_eq!(greeting[9], "0");
    assert_eq!(greeting[11], r#"stored --restricted-revoke {"request":5}"#);
    let mut input = format!("{{\"request\":6}}\nlinux-x86_64\n{}\n", "0".repeat(64)).into_bytes();
    input.extend_from_slice(sent);
    let greeting = revoke(&input);
    assert_eq!(greeting[10], "upload");
    assert_eq!(greeting[11], r#"sent --restricted-revoke {"request":6}"#);
    fs::remove_file(home.join(".ssh/authorized_keys")).unwrap();
    // Anything else offered is not started: the session asks for this
    // machine's build and runs that.
    let refused = |target: &str, hash: &str| {
        let mut input = format!("{{\"request\":3}}\n{target}\n{hash}\n").into_bytes();
        input.extend_from_slice(sent);
        let greeting = run(&input);
        assert_eq!(greeting[10], "upload", "{target}");
        assert_eq!(greeting[11], r#"sent --restricted-install {"request":3}"#);
        assert!(!started.exists(), "{target} was started");
    };
    for target in ["linux-aarch64", "macos-x86_64"] {
        refused(target, &sha256_hex(marker.as_bytes()));
    }
    // A build that passes the owner and mode checks, as every build does on
    // a filesystem that fixes them, runs only when it is the exact build.
    crate::test_support::write_executable(&build.join("macos-arm64/syq"), &marker, 0o700);
    private(&build.join("macos-arm64"));
    refused("macos-arm64", &stored_hash);
    // The store's root alone may lead elsewhere, to the account's own
    // directory.
    let moved = home.join("moved-store");
    fs::rename(&store, &moved).unwrap();
    symlink(&moved, &store).unwrap();
    let greeting = run(format!("{{\"request\":4}}\nlinux-x86_64\n{stored_hash}\n").as_bytes());
    assert!(greeting[8]
        .split_whitespace()
        .any(|target| target == "linux-x86_64"));
    assert_eq!(greeting[11], r#"stored --restricted-install {"request":4}"#);
    assert!(fs::read_dir(&moved).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".syq-stage")));
    assert!(!started.exists());
}
/// Execute authorized Apply operations as a connection of `authority`'s
/// copy executes them.
fn execute_ops(authority: &RestrictedAuthority, ops: &[Op]) -> Vec<proto::ApplyResult> {
    match authority
        .test_ops()
        .handle(&Request::Apply { ops: ops.to_vec() })
    {
        proto::Response::Applied(results) => results,
        other => panic!("unexpected response {other:?}"),
    }
}

fn test_authority(
    root: &Path,
    deletion: DeletionPolicy,
    maximum_bytes: u64,
) -> RestrictedAuthority {
    test_authority_with_policy(
        root,
        deletion,
        maximum_bytes,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
    )
}

/// Maximum authenticated worker connections granted by the test
/// authorities above.
pub(crate) const TEST_AUTHORITY_MAX_CONNECTIONS: u16 = 2;

/// A signed-grant authority for exercising the TCP data listener from
/// other modules' tests.
pub(crate) fn tcp_test_authority(root: &Path) -> RestrictedAuthority {
    test_authority(root, DeletionPolicy::Forbid, 1024)
}

/// A signed-grant authority over `root/target` that preserves times,
/// manages modes on the receiver, and admits files of up to 1 MiB, for
/// other modules' tests.
pub(crate) fn time_preserving_test_authority(root: &Path) -> RestrictedAuthority {
    time_preserving_test_authority_of(root, 1 << 20)
}

/// The same, admitting files of up to `maximum_bytes`.
pub(crate) fn time_preserving_test_authority_of(
    root: &Path,
    maximum_bytes: u64,
) -> RestrictedAuthority {
    let mut authority = test_authority(root, DeletionPolicy::Forbid, maximum_bytes);
    authority.rules.copy.options.preserve_times = true;
    authority
}

/// A client that is gone, or a signal, can stop a batch of removals halfway.
/// What the receiver signs is what became of each entry.
#[test]
fn a_batch_stopped_halfway_is_recorded_entry_by_entry() {
    use std::sync::atomic::AtomicUsize;
    const COUNT: usize = 1_000;
    let temporary = crate::test_support::tempdir().unwrap();
    let target = temporary.path().join("target");
    fs::create_dir(&target).unwrap();
    let names: Vec<String> = (0..COUNT).map(|i| format!("{i:04}")).collect();
    for name in &names {
        fs::write(target.join(name), b"").unwrap();
    }
    let (secret, recipient) = results_recipient();
    let mut authority = deleting_test_authority(temporary.path(), COUNT as u64);
    authority.rules.copy.limits.max_entries = COUNT as u64;
    authority.rules.results_recipient = recipient;
    let mut reader = start_results(&authority, secret);
    let unlink = |name: &String| Op::Unlink {
        path: path_bytes(&target.join(name)),
    };
    let mut request = Request::Apply {
        ops: names.iter().map(unlink).collect(),
    };
    let settlement = authority.authorize(&mut request, false).unwrap();
    let mut ops = authority.test_ops();
    let asked = AtomicUsize::new(0);
    ops.stop_removals_when(move || asked.fetch_add(1, Ordering::Relaxed) >= COUNT / 4);
    let response = ops.handle(&request);
    authority.settle(settlement, &response);
    let results = finish_results(&authority, &mut reader);
    let mut recorded = results.changes();
    recorded.sort_by(|a, b| a.1.cmp(&b.1));
    let expected: Vec<_> = names
        .iter()
        .map(|name| {
            let left = target.join(name).exists();
            let outcome = if left { "failed" } else { "succeeded" };
            ("delete".into(), name.clone().into_bytes(), outcome.into())
        })
        .collect();
    assert_eq!(recorded, expected);
    let gone = expected
        .iter()
        .filter(|change: &&(String, _, String)| change.2 == "succeeded");
    assert_eq!(gone.count(), COUNT / 4);
}

/// An authority that admits so many deletions, for other modules' tests.
pub(crate) fn deleting_test_authority(root: &Path, deletions: u64) -> RestrictedAuthority {
    let mut authority = test_authority(root, DeletionPolicy::DeleteDestinationOnly, 1 << 20);
    authority.rules.copy.limits.max_deletions = deletions;
    authority
}

/// The same, for up to `entries` paths, preserving the sources' permissions
/// when `permissions` is set.
pub(crate) fn time_preserving_test_authority_for(
    root: &Path,
    maximum_bytes: u64,
    entries: u64,
    permissions: bool,
) -> RestrictedAuthority {
    let mut authority = time_preserving_test_authority_of(root, maximum_bytes);
    authority.rules.copy.limits.max_entries = entries;
    authority.rules.copy.options.preserve_permissions = permissions;
    authority
}

/// A signed-grant authority over `root/target` that keeps existing objects
/// (`--if-exists=keep`) and approves the widening `approved`, for other
/// modules' tests.
pub(crate) fn keep_test_authority_widening(
    root: &Path,
    approved: DirectoryWidening,
) -> RestrictedAuthority {
    let mut authority = existence_authority(
        root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.options.widen_dirs = approved;
    authority
}

/// Have the signed copy compare in blocks of `block` bytes.
pub(crate) fn set_hash_block(authority: &mut RestrictedAuthority, block: u64) {
    authority.rules.copy.limits.hash_block_bytes = block;
}

/// A signed-grant authority over `root/target` that lets the copy update
/// existing files in place (`--in-place=update`), preserving times, for up
/// to `entries` paths, for other modules' tests.
pub(crate) fn in_place_update_test_authority_for(root: &Path, entries: u64) -> RestrictedAuthority {
    let mut authority = test_authority_with_policy(
        root,
        DeletionPolicy::Forbid,
        64 << 20,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceUpdate,
    );
    authority.rules.copy.options.preserve_times = true;
    authority.rules.copy.limits.max_entries = entries;
    authority
}

fn test_authority_with_policy(
    root: &Path,
    deletion: DeletionPolicy,
    maximum_bytes: u64,
    filters: FilterPolicy,
    publication: PublicationPolicy,
) -> RestrictedAuthority {
    test_authority_with_existence(
        root,
        deletion,
        maximum_bytes,
        filters,
        publication,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap()
}

/// A fresh recipient key for a grant's results, and the recipient's
/// secret.
fn results_recipient() -> (crate::destination_results::RecipientSecret, [u8; 32]) {
    let (secret, public) = crate::destination_results::generate_recipient().unwrap();
    (secret, public)
}

/// Start an authority's results, as a coordinator between two servers does
/// before anything else, and read them as the invoking machine does.
fn start_results(
    authority: &RestrictedAuthority,
    secret: crate::destination_results::RecipientSecret,
) -> crate::destination_results::Reader {
    authority.start_results(true).unwrap();
    crate::destination_results::Reader::new(crate::destination_results::Expectation {
        public_key: authority.results_key.public_key().to_openssh().unwrap(),
        binding: crate::destination_results::Binding {
            enrollment_id: authority.rules.enrollment_id,
            request_id: authority.rules.request_id,
            grant_digest: authority.grant_digest,
        },
        secret,
        records: true,
    })
}

pub(crate) struct ReadResults {
    records: Vec<serde_json::Value>,
    pub(crate) totals: crate::destination_results::Totals,
}

impl ReadResults {
    /// Each listed change as (action, destination path, disposition).
    pub(crate) fn changes(&self) -> Vec<(String, Vec<u8>, String)> {
        self.records
            .iter()
            .filter(|record| record["type"] == "operation_result")
            .map(|record| {
                let dst = &record["dst"];
                let path = match dst["encoding"].as_str() {
                    Some("base64") => {
                        use base64::Engine as _;
                        base64::engine::general_purpose::STANDARD
                            .decode(dst["value"].as_str().unwrap())
                            .unwrap()
                    }
                    _ => dst["value"].as_str().unwrap().as_bytes().to_vec(),
                };
                (
                    record["action"].as_str().unwrap().to_owned(),
                    path,
                    record["disposition"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    fn has(&self, action: &str, path: &[u8], disposition: &str) -> bool {
        self.changes()
            .iter()
            .any(|(a, p, d)| a == action && p == path && d == disposition)
    }
}

/// A signed-grant authority over `root/target` that preserves times and admits
/// `entries` changes with `maximum_bytes` in all, and the reader of its results,
/// which it has started, for other modules' tests.
pub(crate) fn recorded_test_authority(
    root: &Path,
    maximum_bytes: u64,
    entries: u64,
) -> (RestrictedAuthority, crate::destination_results::Reader) {
    let (secret, recipient) = results_recipient();
    let mut authority = time_preserving_test_authority_for(root, maximum_bytes, entries, false);
    authority.rules.results_recipient = recipient;
    let reader = start_results(&authority, secret);
    (authority, reader)
}

/// End an authority's results and verify everything it sent.
fn finish_results(
    authority: &RestrictedAuthority,
    reader: &mut crate::destination_results::Reader,
) -> ReadResults {
    finish_results_after(authority, reader, Vec::new())
}

/// The same, where a connection has already sent the frames `sent`.
pub(crate) fn finish_results_after(
    authority: &RestrictedAuthority,
    reader: &mut crate::destination_results::Reader,
    sent: Vec<Vec<u8>>,
) -> ReadResults {
    authority.finish_results().unwrap();
    let mut records = Vec::new();
    for frame in sent.into_iter().chain(authority.take_results_frames()) {
        reader
            .accept(&frame, |record| {
                records.push(record);
                Ok(())
            })
            .unwrap();
    }
    ReadResults {
        records,
        totals: reader.finish().unwrap(),
    }
}

#[allow(clippy::too_many_arguments)]
fn test_authority_with_existence(
    root: &Path,
    deletion: DeletionPolicy,
    maximum_bytes: u64,
    filters: FilterPolicy,
    publication: PublicationPolicy,
    existing: ExistingDestinationPolicy,
    placement: DestinationPlacement,
    root_existence: RootExistence,
) -> Result<RestrictedAuthority> {
    test_authority_with_results(
        root,
        deletion,
        maximum_bytes,
        filters,
        publication,
        existing,
        placement,
        root_existence,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn test_authority_with_results(
    root: &Path,
    deletion: DeletionPolicy,
    maximum_bytes: u64,
    filters: FilterPolicy,
    publication: PublicationPolicy,
    existing: ExistingDestinationPolicy,
    placement: DestinationPlacement,
    root_existence: RootExistence,
    results: Option<(PrivateKey, [u8; 32])>,
) -> Result<RestrictedAuthority> {
    test_authority_with_options(
        root,
        deletion,
        maximum_bytes,
        filters,
        publication,
        existing,
        placement,
        root_existence,
        results,
        (|_| {}, &[]),
    )
}

/// Copy options that follow a destination symlink when `follow` is set.
fn follow_destination(follow: bool) -> fn(&mut CopyOptions) {
    if follow {
        |options| options.follow_dst = true
    } else {
        |_| {}
    }
}

/// `test_authority_with_results` with its copy options changed by
/// `options`, and the receiver's protected paths.
#[allow(clippy::too_many_arguments)]
fn test_authority_with_options(
    root: &Path,
    deletion: DeletionPolicy,
    maximum_bytes: u64,
    mut filters: FilterPolicy,
    publication: PublicationPolicy,
    existing: ExistingDestinationPolicy,
    placement: DestinationPlacement,
    root_existence: RootExistence,
    results: Option<(PrivateKey, [u8; 32])>,
    (options, protected): (fn(&mut CopyOptions), &[ReceiverControlPath]),
) -> Result<RestrictedAuthority> {
    let id = EnrollmentId::random();
    let confined = ConfinedRoot::held(root, fs::File::open(root)?)?;
    let destination = root.join("target");
    if !filters.ignore.is_empty() && filters.destination_roots.is_empty() {
        filters.destination_roots = vec![destination.as_os_str().as_bytes().to_vec()];
    }
    let mut copy = CopyOperation {
        destination: destination.as_os_str().as_bytes().to_vec(),
        mutation_scopes: vec![MutationScope {
            path: destination.as_os_str().as_bytes().to_vec(),
            descendants: true,
        }],
        policy: CopyPolicy {
            placement,
            existing,
            deletion,
            publication,
        },
        options: CopyOptions {
            recursive: true,
            preserve_symlinks: true,
            preserve_permissions: false,
            receiver_managed_modes: true,
            preserve_times: false,
            preserve_owner: false,
            preserve_group: false,
            preserve_devices: false,
            dry_run: false,
            compressed_transport: true,
            tcp_port_lo: 47_600,
            tcp_port_hi: 47_699,
            hardlinks: false,
            acls: false,
            xattrs: false,
            atimes: false,
            crtimes: false,
            sparse: false,
            open_noatime: false,
            widen_dirs: DirectoryWidening::None,
            follow_dst: false,
        },
        limits: CopyLimits {
            max_entries: 8,
            max_total_bytes: maximum_bytes,
            max_file_bytes: maximum_bytes,
            hash_block_bytes: 4 << 20,
            max_connections: TEST_AUTHORITY_MAX_CONNECTIONS,
            max_deletions: u64::from(deletion != DeletionPolicy::Forbid) * 2,
        },
    };
    options(&mut copy.options);
    let (results_key, results_recipient) = match results {
        Some((key, recipient)) => (key, recipient),
        None => (generate_results_key(id)?, results_recipient().1),
    };
    RestrictedAuthority::new(
        confined,
        DestinationRules {
            enrollment_id: id,
            filters,
            root_existence,
            results_recipient,
            ..DestinationRules::for_test(copy)
        },
        [0; 32],
        results_key,
        Instant::now() + std::time::Duration::from_secs(60),
        protected,
    )
}

#[test]
fn restricted_destinations_cannot_overlap_receiver_control_paths() {
    let protected = receiver_control_paths(
        Path::new("/home/receiver"),
        None,
        ControlPaths::Elsewhere(&[]),
    )
    .unwrap();

    reject_control_plane_path(b"/home/receiver/archive", &protected)
        .expect("an unrelated destination remains available");
    reject_control_plane_path(b"/home/receiver/.ssh-backup", &protected)
        .expect("component boundaries distinguish similar names");

    for path in [
        b"/home/receiver".as_slice(),
        b"/home/receiver/.ssh".as_slice(),
        b"/home/receiver/.ssh/incoming".as_slice(),
    ] {
        let error = reject_control_plane_path(path, &protected).unwrap_err();
        assert!(error.to_string().contains("protected SSH configuration"));
    }

    for (path, label) in [
        (
            b"/home/receiver/.local/lib/syq/v1.0.0/linux-x86_64/syq".as_slice(),
            "store of syq executables",
        ),
        (
            b"/home/receiver/.local/share/syq/enrollments/enrollment".as_slice(),
            "enrollment state directory",
        ),
        (
            b"/home/receiver/.local/state/syq/enrollments/enrollment".as_slice(),
            "enrollment state directory",
        ),
        (
            b"/home/receiver/.local/share/syq/restricted/enrollment".as_slice(),
            "released enrollment state directory",
        ),
        (
            b"/home/receiver/.local/libexec/syq-receiver".as_slice(),
            "released receiver executable directory",
        ),
        (
            b"/home/receiver/.syq-destinations-v3/x".as_slice(),
            "named destination authority state",
        ),
    ] {
        let error = reject_control_plane_path(path, &protected).unwrap_err();
        assert!(error.to_string().contains(label), "{error}");
    }
}
/// A receiving service runs the syq it follows by itself after an update,
/// so the copies it receives cannot change that file, or the files a link
/// there leads to, as with Homebrew's `bin/syq`.
#[test]
fn receivers_protect_the_syq_a_receiving_service_follows() {
    let temporary = crate::test_support::tempdir().unwrap();
    let bin = temporary.path().join("bin");
    let installed = temporary.path().join("Cellar/syq/1.0.0/bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&installed).unwrap();
    fs::write(installed.join("syq"), b"").unwrap();
    symlink("../Cellar/syq/1.0.0/bin/syq", bin.join("syq")).unwrap();
    assert_eq!(
        program_directories(&bin.join("syq")),
        [
            bin.clone(),
            bin.join("../Cellar/syq/1.0.0/bin"),
            installed.clone()
        ]
    );
    let home = temporary.path().join("home");
    let before = receiver_control_paths(&home, None, ControlPaths::Here).unwrap();
    reject_control_plane_path(bin.join("syq").as_os_str().as_bytes(), &before).unwrap();
    protect_followed_program(&bin.join("syq"));
    let protected = receiver_control_paths(&home, None, ControlPaths::Here).unwrap();
    for path in [bin.join("syq"), installed.join("syq"), bin.clone()] {
        let error = reject_control_plane_path(path.as_os_str().as_bytes(), &protected)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("protected directory of the syq receiving runs"),
            "{error}"
        );
    }
    // Another server's paths do not include this machine's program.
    let elsewhere = receiver_control_paths(&home, None, ControlPaths::Elsewhere(&[])).unwrap();
    reject_control_plane_path(bin.join("syq").as_os_str().as_bytes(), &elsewhere).unwrap();
    // An approved copy into that directory is refused by identity too,
    // whatever name reaches it.
    symlink(&bin, temporary.path().join("alias")).unwrap();
    let error = test_authority_with_options(
        &temporary.path().join("alias"),
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        None,
        (follow_destination(false), &protected),
    )
    .err()
    .map(|error| format!("{error:#}"));
    assert!(
        error
            .as_deref()
            .is_some_and(|error| error.contains("directory of the syq receiving runs")),
        "{error:?}"
    );
}

/// The account's ordinary copies keep their sockets in its `syq-UID`, in the
/// runtime or the temporary directory. A copy cannot write there, by its
/// name or through a link that `--follow-dst` follows, nor replace or prune
/// a directory that holds it.
#[test]
fn receivers_protect_the_sockets_of_running_copies() {
    use crate::private_broker::{BrokerBase, BrokerDirectory, PrivateBroker, PrivateBrokerConfig};
    let broker = PrivateBroker::start_managed(
        PrivateBrokerConfig {
            directory: BrokerDirectory::Ticketed {
                prefix: "t-",
                base: BrokerBase::Account,
            },
            listener_thread: "syq-protect-test-listener",
            client_thread: "syq-protect-test-client",
            inline_on_thread_failure: false,
            max_connections: 1,
            io_timeout: std::time::Duration::from_secs(1),
        },
        |_, _| {},
    )
    .unwrap();
    let sockets = broker.socket_path().parent().unwrap();
    let account = sockets.parent().unwrap();
    assert!(account.is_absolute(), "{}", account.display());
    let temporary = crate::test_support::tempdir().unwrap();
    let protected =
        receiver_control_paths(&temporary.path().join("home"), None, ControlPaths::Here).unwrap();
    let label = "protected socket directory of running copies";
    for path in [account, sockets, broker.socket_path()] {
        let error = reject_control_plane_path(path.as_os_str().as_bytes(), &protected)
            .unwrap_err()
            .to_string();
        assert!(error.contains(label), "{error}");
    }
    let parent = account.parent().unwrap();
    let error = reject_control_plane_path(parent.as_os_str().as_bytes(), &protected)
        .unwrap_err()
        .to_string();
    assert!(error.contains("holds the receiver's protected"), "{error}");
    // A link to it, followed as `--follow-dst` follows one.
    let link = temporary.path().join("link");
    symlink(account, &link).unwrap();
    let followed = ConfinedRoot::resolve(
        link.join("copy").as_os_str().as_bytes(),
        &protected,
        true,
        None,
    )
    .err()
    .map(|error| format!("{error:#}"));
    assert!(
        followed
            .as_deref()
            .is_some_and(|error| error.contains(label)),
        "{followed:?}"
    );
    // Whatever name reaches it, a copy into it is refused by identity.
    let error = test_authority_with_options(
        &link,
        DeletionPolicy::DeleteDestinationOnly,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        None,
        (follow_destination(false), &protected),
    )
    .err()
    .map(|error| format!("{error:#}"));
    assert!(
        error.as_deref().is_some_and(|error| error.contains(label)),
        "{error:?}"
    );
}

/// A link where syq's runtime state could be, as another user can make in a
/// shared `/tmp`, holds none of it, so it protects nothing: a copy into a
/// directory it leads to, or below one, is not refused. That is so where
/// the account's copies could keep their sockets, and where persistent
/// connections keep theirs.
#[test]
fn a_link_where_runtime_state_could_be_protects_nothing() {
    const CHILD: &str = "SYQ_TEST_STATE_LINK_FIXTURE";
    let uid = unsafe { libc::geteuid() };
    if let Some(fixture) = std::env::var_os(CHILD) {
        let fixture = PathBuf::from(fixture);
        let protected =
            receiver_control_paths(&fixture.join("home"), None, ControlPaths::Here).unwrap();
        let inbox = fixture.join("inbox");
        ConfinedRoot::resolve(
            inbox.join("copy").as_os_str().as_bytes(),
            &protected,
            false,
            None,
        )
        .unwrap();
        test_authority_with_options(
            &inbox,
            DeletionPolicy::DeleteDestinationOnly,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
            None,
            (follow_destination(false), &protected),
        )
        .unwrap();
        // A place nothing occupies yet stays protected.
        let runtime = fixture.join(format!("run/syq-{uid}/x"));
        reject_control_plane_path(runtime.as_os_str().as_bytes(), &protected).unwrap_err();
        return;
    }
    for link in [
        format!("tmp/syq-{uid}"),
        format!("tmp/syq-persist-{uid}"),
        format!("run/syq-persist-{uid}"),
    ] {
        let temporary = crate::test_support::tempdir().unwrap();
        let fixture = temporary.path();
        for directory in ["run", "tmp", "inbox"] {
            fs::create_dir(fixture.join(directory)).unwrap();
        }
        fs::set_permissions(fixture.join("run"), fs::Permissions::from_mode(0o700)).unwrap();
        // It leads to a directory above the copy's destination.
        symlink(fixture, fixture.join(&link)).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "restricted::tests::a_link_where_runtime_state_could_be_protects_nothing",
                "--nocapture",
            ])
            .env(CHILD, fixture)
            .env("TMPDIR", fixture.join("tmp"))
            .env("XDG_RUNTIME_DIR", fixture.join("run"))
            .capture_output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{link}: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn enrolled_destinations_accept_any_bytes() {
    use std::os::unix::ffi::OsStrExt as _;
    // A destination whose name is not UTF-8 is named in the grant as it is.
    let mut requested = b"archive/leaf-".to_vec();
    requested.push(0xff);
    let normalized = normalize_absolute(
        std::ffi::OsStr::from_bytes(&requested),
        Path::new("/home/backup"),
    )
    .unwrap();
    let mut expected = b"/home/backup/archive/leaf-".to_vec();
    expected.push(0xff);
    assert_eq!(normalized.as_os_str().as_bytes(), expected);
    for (requested, expected) in [
        ("~", "/home/backup"),
        ("~/a", "/home/backup/a"),
        ("/srv/a/./b", "/srv/a/b"),
    ] {
        assert_eq!(
            normalize_absolute(std::ffi::OsStr::new(requested), Path::new("/home/backup")).unwrap(),
            Path::new(expected)
        );
    }
}
#[test]
fn relative_destination_resolution_rejects_parent_components() {
    assert_eq!(
        normalize_absolute(
            std::ffi::OsStr::new("archive/file"),
            Path::new("/home/backup")
        )
        .unwrap(),
        Path::new("/home/backup/archive/file")
    );
    assert!(normalize_absolute(
        std::ffi::OsStr::new("archive/../escape"),
        Path::new("/home/backup")
    )
    .is_err());
}

#[test]
fn a_session_reads_exactly_one_bounded_first_frame() {
    use std::io::Write as _;
    let deadline = || Instant::now() + std::time::Duration::from_secs(5);
    let coordinate = |progress_width| {
        Admission::Coordinate(Box::new(Coordinate {
            source: b"source directive".to_vec(),
            destination: b"destination directive".to_vec(),
            entry_key: b"entry key".to_vec(),
            results_token: "0".repeat(32),
            progress_width,
        }))
    };
    for admission in [
        Admission::Copy(b"signed directive".to_vec()),
        Admission::Worker("w-ticket:secret".into()),
        coordinate(None),
        coordinate(Some(0)),
        coordinate(Some(u16::MAX)),
    ] {
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.write_all(&admission.frame().unwrap()).unwrap();
        writer.write_all(b"SYQ preamble").unwrap();
        assert_eq!(Admission::read(&mut reader, deadline()).unwrap(), admission);
        // What follows the frame stays for the session.
        let mut rest = [0; 12];
        reader.read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b"SYQ preamble");
    }
    let refused = |bytes: &[u8], within: std::time::Duration| {
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.write_all(bytes).unwrap();
        Admission::read(&mut reader, Instant::now() + within)
            .unwrap_err()
            .to_string()
    };
    let long = std::time::Duration::from_secs(5);
    // The start of a frame from this build, with `rest` after it.
    let build = crate::identity::build().as_bytes();
    let framed = |length: u32, rest: &[u8]| {
        [
            &length.to_be_bytes()[..],
            FRAME_MAGIC,
            &[build.len() as u8],
            build,
            rest,
        ]
        .concat()
    };
    let prefix = (FRAME_MAGIC.len() + 1 + build.len()) as u32;
    // Lengths beyond the bounds are refused once the build is known.
    assert!(refused(&framed(u32::MAX, &[]), long).contains("unsupported length"));
    let largest = MAX_ADMISSION_BYTES as u32 + 1;
    assert!(refused(&framed(largest, &[]), long).contains("unsupported length"));
    // An unknown kind; a field longer than the frame or than its kind
    // allows; a field that is not text where text belongs; and trailing
    // bytes inside the frame.
    assert!(refused(&framed(prefix + 1, &[9]), long).contains("malformed"));
    let short_field = framed(prefix + 6, &[COPY_FRAME, 0, 0, 0, 2, 0]);
    assert!(refused(&short_field, long).contains("malformed"));
    let ticket = Admission::Worker("w".repeat(MAX_TICKET_BYTES + 1));
    assert!(refused(&ticket.frame().unwrap(), long).contains("malformed"));
    let mut width = coordinate(None).frame().unwrap();
    width.extend_from_slice(&[9]);
    let at = width.len() - 5;
    width[at..at + 4].copy_from_slice(&1u32.to_be_bytes());
    width[3] += 1;
    assert!(refused(&width, long).contains("malformed"));
    let mut binary = Admission::Worker("w".into()).frame().unwrap();
    *binary.last_mut().unwrap() = 0xff;
    assert!(refused(&binary, long).contains("malformed"));
    let mut trailing = Admission::Worker("w".into()).frame().unwrap();
    trailing.push(0);
    trailing[3] += 1;
    assert!(refused(&trailing, long).contains("trailing"));
    // The largest frame holds a coordinating source's two largest
    // directives and the largest entry key, and no more.
    let signed = crate::directive::MAX_SIGNED_BYTES;
    let largest = Admission::Coordinate(Box::new(Coordinate {
        source: vec![1; signed],
        destination: vec![2; signed],
        entry_key: vec![3; crate::remote_to_remote::MAX_ENTRY_KEY_BYTES],
        results_token: "0".repeat(MAX_TOKEN_BYTES),
        progress_width: Some(80),
    }));
    assert_eq!(
        largest.frame().unwrap().len() + MAX_FRAME_BUILD_BYTES - build.len(),
        4 + MAX_ADMISSION_BYTES
    );
    // A field longer than its kind allows is refused from its length, before
    // its bytes are read.
    let long_copy = Admission::Copy(vec![0; signed + 1]).frame().unwrap();
    let header = 4 + prefix as usize + 1 + 4;
    assert!(refused(&long_copy[..header], long).contains("malformed"));
    // A session that sends nothing, or only part of its frame, is dropped at
    // the deadline.
    let short = std::time::Duration::from_millis(200);
    let started = Instant::now();
    refused(&[], short);
    refused(&[0, 0, 0, 9, COPY_FRAME, 0, 0], short);
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}

/// A session from another syq build is refused for that before anything
/// else in its frame is read: frames from builds before this frame format,
/// kept as those builds wrote them, and frames in this format from another
/// build, whatever their length, except a worker joining a running copy.
#[test]
fn a_session_from_another_build_is_refused_for_that_first() {
    use std::io::Write as _;
    let refused = |bytes: &[u8]| {
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.write_all(bytes).unwrap();
        drop(writer);
        Admission::read(
            &mut reader,
            Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap_err()
    };
    let ours = crate::identity::build();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for name in ["copy", "worker", "coordinate"] {
        let frame =
            fs::read(fixtures.join(format!("admission-frame-before-0.9-{name}.bin"))).unwrap();
        let error = refused(&frame);
        assert!(is_other_build(&error), "{name}: {error:#}");
        let message = error.to_string();
        assert!(
            message.contains(&format!("this receiver runs syq {ours}")),
            "{message}"
        );
        assert!(message.contains("is another build"), "{message}");
    }
    // A frame too short to hold the magic is no frame of this build.
    assert!(is_other_build(&refused(&[0, 0, 0, 0])));
    assert!(is_other_build(&refused(&[0, 0, 0, 2, 1, 0])));
    let copy = Admission::Copy(b"directive".to_vec());
    let error = refused(&copy.frame_from("v0.0.0-other").unwrap());
    assert!(is_other_build(&error), "{error:#}");
    assert!(error.to_string().contains("is v0.0.0-other;"), "{error:#}");
    // A build that cannot be shown as it is is named as another build.
    let error = refused(&copy.frame_from("v0.0.0\nother").unwrap());
    assert!(error.to_string().contains("is another build"), "{error:#}");
    // Another build's frame may be longer than this build's limit.
    let mut long = copy.frame_from("v0.0.0-other").unwrap();
    long[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(is_other_build(&refused(&long)));
    // This build's own frame passes, and so does a worker joining a running
    // copy from another build: that copy's own receiver serves it.
    let worker = Admission::Worker("w-0123456789abcdef:ticket".into());
    for (frame, expected) in [
        (copy.frame().unwrap(), &copy),
        (worker.frame_from("v0.0.0-other").unwrap(), &worker),
    ] {
        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.write_all(&frame).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        assert_eq!(&Admission::read(&mut reader, deadline).unwrap(), expected);
    }
    // Another build's frame that ends at its build has no kind to pass.
    let mut bare = copy.frame_from("v0.0.0-other").unwrap();
    let ends = 4 + FRAME_MAGIC.len() + 1 + "v0.0.0-other".len();
    bare.truncate(ends);
    bare[..4].copy_from_slice(&((ends - 4) as u32).to_be_bytes());
    assert!(is_other_build(&refused(&bare)));
}

#[test]
fn a_failed_login_reports_what_ssh_said_in_its_trace() {
    let trace = "debug1: Reading configuration data /etc/ssh/ssh_config\n\
                 debug3: resolve_host: lookup backup:22\n\
                 ssh: Could not resolve hostname backup: Name or service not known\n";
    assert_eq!(
        ssh_reason(trace, true).unwrap(),
        "ssh: Could not resolve hostname backup: Name or service not known"
    );
    let refused = "debug1: Authentications that can continue: publickey\n\
                   debug1: No more authentication methods to try.\n\
                   syq@backup: Permission denied (publickey).\n";
    assert_eq!(
        ssh_reason(refused, true).unwrap(),
        "syq@backup: Permission denied (publickey)."
    );
    assert!(ssh_reason("debug1: only debug output\n", true).is_none());
    let long = format!("{}\n", "x".repeat(1000));
    assert_eq!(ssh_reason(&long, true).unwrap().len(), 300);

    // After the login, what SSH writes without a prefix is its progress, and
    // the open channels it lists, indented, when the session closes. When
    // the remote command failed, SSH said nothing about it...
    let worked = "debug1: Server accepts key: /home/syq/.ssh/id_ed25519 ED25519 SHA256:x\n\
                  Authenticated to backup ([192.0.2.7]:22) using \"publickey\".\n\
                  debug1: client_input_channel_req: channel 0 rtype exit-status reply 0\n\
                  debug3: channel 0: status: The following connections are open:\n  \
                  #0 client-session (t4 [session] r0 i3/0 o3/0 e[write]/0 fd -1/-1/7 sock -1 cc -1 io 0x00/0x00)\n\
                  \n\
                  Transferred: sent 41500000, received 2000 bytes, in 3.1 seconds\n\
                  Bytes per second: sent 13387096.8, received 645.2\n\
                  debug1: Exit status 1\n";
    assert!(ssh_reason(worked, false).is_none());
    assert!(ssh_reason(worked, true).is_none());
    // ...and when the connection broke after it, SSH says why on its
    // stderr, not in the trace: the trace gives no reason.
    let dropped = "Authenticated to backup ([192.0.2.7]:22) using \"publickey\".\n\
                   debug3: channel 0: status: The following connections are open:\n  \
                   #0 client-session (t4 [session] r0 i0/0 o0/0 e[write]/0 fd 4/5/6 sock -1 cc -1 io 0x01/0x00)\n\
                   \n\
                   Transferred: sent 4100, received 2000 bytes, in 3.1 seconds\n\
                   Bytes per second: sent 1322.6, received 645.2\n";
    assert!(ssh_reason(dropped, true).is_none());
}

#[test]
fn unverified_sessions_beyond_the_slots_are_refused_at_once() {
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let take = |source: &str| UnverifiedSlot::take(&state, (3, 2), source);
    let first = take("192.0.2.7").unwrap();
    let second = take("192.0.2.7").unwrap();
    // One source holds at most its share of the slots...
    let error = take("192.0.2.7").err().unwrap();
    assert!(is_sessions_full(&error), "{error:#}");
    assert!(
        error
            .to_string()
            .contains("2 other connections from 192.0.2.7"),
        "{error:#}"
    );
    // ...and the rest stay for other sources, up to all of them.
    let other = take("198.51.100.1").unwrap();
    let error = take("203.0.113.9").err().unwrap();
    assert!(is_sessions_full(&error), "{error:#}");
    assert!(
        error.to_string().contains("3 other connections are"),
        "{error:#}"
    );
    // A slot frees when its session is verified or ends, and a source's
    // slot file goes with it.
    let source_files = || {
        fs::read_dir(&state)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("session-source-")
            })
            .count()
    };
    assert_eq!(source_files(), 3);
    drop(first);
    assert_eq!(source_files(), 2);
    let third = take("192.0.2.7").unwrap();
    assert!(take("192.0.2.7").is_err());
    drop((second, third, other));
    assert_eq!(source_files(), 0);
    for _ in 0..2 {
        drop(take(UNKNOWN_SOURCE).unwrap());
    }
    let unknown = [take(UNKNOWN_SOURCE).unwrap(), take(UNKNOWN_SOURCE).unwrap()];
    let error = take(UNKNOWN_SOURCE).err().unwrap();
    assert!(
        error.to_string().contains("from an unknown address"),
        "{error:#}"
    );
    drop(unknown);
    // A source's file that a session left behind when it was killed is
    // free, and taken again.
    let stale = state.join(format!(
        "session-source-{}-0",
        "192.0.2.7"
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stale)
        .unwrap();
    let reused = take("192.0.2.7").unwrap();
    assert_eq!(source_files(), 1);
    drop(reused);
    assert!(!stale.exists());
    // A slot file that is not private, or has another name, is refused.
    let path = state.join("session-slot-0");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(take("192.0.2.7").is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&path, state.join("linked")).unwrap();
    assert!(take("192.0.2.7").is_err());
    fs::remove_file(state.join("linked")).unwrap();
    drop(take("192.0.2.7").unwrap());
    assert_eq!(source_files(), 0);
}

/// Sessions from one source taking and releasing slots at once never hold
/// more than its share, though a released slot's file is removed and made
/// again while others are taking it.
#[test]
fn a_sources_share_holds_while_its_slots_change_hands() {
    use std::sync::atomic::AtomicUsize;
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let held = AtomicUsize::new(0);
    let most = AtomicUsize::new(0);
    let taken = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..300 {
                    let Ok(slot) = UnverifiedSlot::take(&state, (32, 3), "192.0.2.7") else {
                        continue;
                    };
                    let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    taken.fetch_add(1, Ordering::SeqCst);
                    std::thread::yield_now();
                    held.fetch_sub(1, Ordering::SeqCst);
                    drop(slot);
                }
            });
        }
    });
    assert!(most.load(Ordering::SeqCst) <= 3, "{most:?}");
    // Each session tries every lock once and gives up, so how many attempts
    // win depends on scheduling; a busy runner saw 244 of 2,400. The share is
    // what this checks, so only require that sessions got slots at all.
    assert!(taken.load(Ordering::SeqCst) > 0, "{taken:?}");

    // A session that opened a slot's file just before its holder released
    // it, and so locks the removed file, does not hold the slot: the next
    // session makes the file again and takes it.
    let path = state.join("session-source-00-0");
    let holder = UnverifiedSlot::take(&state, (32, 1), "\0").unwrap();
    let (late, metadata) = open_slot_file(&path).unwrap();
    drop(holder);
    assert!(!path.exists());
    assert!(matches!(
        lock_source_file(&path, late, &metadata).unwrap(),
        SourceLock::Moved
    ));
    let next = UnverifiedSlot::take(&state, (32, 1), "\0").unwrap();
    assert!(path.exists());
    let (other, metadata) = open_slot_file(&path).unwrap();
    assert!(matches!(
        lock_source_file(&path, other, &metadata).unwrap(),
        SourceLock::Held
    ));
    drop(next);
}

#[test]
fn a_sessions_source_is_its_address_or_its_ipv6_network() {
    for (connection, source) in [
        (Some("192.0.2.7 51234 198.51.100.1 22"), "192.0.2.7"),
        (
            Some("2001:db8:1:2:3:4:5:6 51234 2001:db8::1 22"),
            "2001:db8:1:2::/64",
        ),
        (
            Some("2001:db8:1:2:ffff::9 1 2001:db8::1 22"),
            "2001:db8:1:2::/64",
        ),
        (
            Some("::ffff:192.0.2.7 51234 ::ffff:198.51.100.1 22"),
            "192.0.2.7",
        ),
        (Some("fe80::1%eth0 51234 fe80::2%eth0 22"), "fe80::/64"),
        (Some(""), UNKNOWN_SOURCE),
        (Some("backup.example 1 2 3"), UNKNOWN_SOURCE),
        (None, UNKNOWN_SOURCE),
    ] {
        assert_eq!(session_source(connection), source, "{connection:?}");
    }
}

#[test]
fn a_revoked_enrollments_state_goes_while_a_session_still_writes_in_it() {
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    for name in 0..64 {
        fs::write(state.join(format!("record-{name}")), b"").unwrap();
    }
    // A session that started before the revocation keeps creating files
    // until the directory is gone, or for a second from the start of the
    // removal, which waits longer.
    let (began, begin) = std::sync::mpsc::channel();
    let writer = {
        let state = state.clone();
        std::thread::spawn(move || {
            let mut end = None;
            for name in 0.. {
                let is_gone = fs::write(state.join(format!("late-{name}")), b"").is_err();
                if is_gone || end.is_some_and(|end| std::time::Instant::now() >= end) {
                    return;
                }
                end = end.or_else(|| {
                    began.send(()).unwrap();
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(1))
                });
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        })
    };
    begin.recv().unwrap();
    install::remove_revoked_state(&state).unwrap();
    writer.join().unwrap();
    assert!(!state.exists());
}

#[test]
fn results_keys_are_distinct_and_persist_for_an_enrollment() {
    let id = EnrollmentId::random();
    let key = generate_results_key(id).unwrap();
    let public = key.public_key().to_openssh().unwrap();
    assert!(public.starts_with("ssh-ed25519 "));
    assert!(public.ends_with(&format!("syq-results:{id}")));
    let again = generate_results_key(id).unwrap();
    assert_ne!(again.public_key().to_openssh().unwrap(), public);
    ssh_key::PublicKey::from_openssh(&public).unwrap();

    // An install keeps the key it finds, so a refresh or a retried
    // install reports the same public key the local side already has.
    let (_, home) = current_account().unwrap();
    let temporary = tempfile::tempdir_in(home).unwrap();
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = temporary.path().join("state");
    ensure_directory(&state, 0o700).unwrap();
    let first = ensure_results_key(&state, id).unwrap();
    let second = ensure_results_key(&state, id).unwrap();
    assert_eq!(
        first.public_key().to_openssh().unwrap(),
        second.public_key().to_openssh().unwrap()
    );
    assert!(state.join(RESULTS_KEY_FILE).is_file());
}
#[test]
fn local_records_track_pending_enrollments_and_unconfirmed_refreshes() {
    let (_, home) = current_account().unwrap();
    let temporary = tempfile::tempdir_in(home).unwrap();
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let id = EnrollmentId::random();
    let directory = temporary.path().join(id.to_string());
    ensure_directory(&directory, 0o700).unwrap();
    let pending = PendingEnrollment {
        version: CONFIG_VERSION,
        id,
        host: "host-b".into(),
        port: None,
        target_login: "backup".into(),
    };
    let entry_key = generate_test_key("entry").unwrap();
    store_entry_key(&directory, &entry_key).unwrap();
    atomic_write(
        &directory,
        PENDING_FILE,
        &serde_json::to_vec(&pending).unwrap(),
        0o600,
    )
    .unwrap();
    assert!(directory.join(PENDING_FILE).is_file());
    assert_eq!(
        fs::metadata(directory.join("entry-key")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        load_entry_key(&directory).unwrap().public_key(),
        entry_key.public_key()
    );
    assert!(load_local_enrollments_in(temporary.path())
        .unwrap()
        .is_empty());

    let login = generate_test_key("login").unwrap();
    let metadata = LocalEnrollment {
        version: CONFIG_VERSION,
        id,
        host: pending.host,
        port: pending.port,
        target_login: pending.target_login,
        remote_home: "/home/backup".into(),
        generation: 1,
        release: crate::identity::build().into(),
        receiver_path: "/home/backup/.local/lib/syq/v1/linux-x86_64/syq".into(),
        results_public_key: generate_results_key(id)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        identity_file: None,
        receiving_state: Vec::new(),
        unknown: Default::default(),
    };
    complete_local_enrollment(&directory, &metadata).unwrap();
    assert!(!directory.join(PENDING_FILE).exists());
    assert!(directory.join(ENROLLMENT_FILE).is_file());
    assert!(directory.join("entry-key").is_file());
    let listed = load_local_enrollments_in(temporary.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0.id, id);

    // A refresh whose reply never arrived, as when a rotation's reply is
    // lost: the server may already trust the new key, so the next copy
    // logs in to finish it even though the recorded key still signs.
    assert!(!needs_refresh(&metadata, &directory));
    let state = || {
        state_of(
            load_local_enrollments_in(temporary.path()).unwrap(),
            &metadata.host,
            metadata.port,
            &metadata.target_login,
        )
    };
    assert_eq!(state(), EnrollmentState::Ready);
    assert_eq!(
        state_of(
            load_local_enrollments_in(temporary.path()).unwrap(),
            "elsewhere",
            metadata.port,
            &metadata.target_login,
        ),
        EnrollmentState::Missing
    );
    atomic_write(&directory, REFRESH_FILE, b"", 0o600).unwrap();
    assert!(needs_refresh(&metadata, &directory));
    // Approving the next copy updates syq there: the prompt says so, and a
    // dry run is refused before it.
    assert_eq!(state(), EnrollmentState::Outdated);
    complete_local_enrollment(&directory, &metadata).unwrap();
    assert!(!needs_refresh(&metadata, &directory));
    let mut other_build = metadata.clone();
    other_build.release = "v0.0.0-other".into();
    assert!(needs_refresh(&other_build, &directory));
}

/// A copy refused for a receiver of another build, while this machine's
/// record says it runs this one, marks the record out of date: the next copy
/// logs in to refresh it, as it does for another build or a lost reply.
#[test]
fn a_record_marked_for_refresh_is_refreshed_by_the_next_copy() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
    let id = EnrollmentId::random();
    let directory = base.join(id.to_string());
    ensure_directory(&directory, 0o700).unwrap();
    store_entry_key(&directory, &generate_test_key("entry").unwrap()).unwrap();
    let metadata = local_record(id, "host", None);
    complete_local_enrollment(&directory, &metadata).unwrap();
    let plan = || plan_enrollment(base, ("host", None, "backup"), Refresh::IfOutdated).unwrap();
    assert!(matches!(plan(), Planned::Current(..)));
    // Another enrollment's mark changes nothing.
    mark_for_refresh_in(base, EnrollmentId::random()).unwrap();
    assert!(!needs_refresh(&metadata, &directory));
    mark_for_refresh_in(base, id).unwrap();
    assert!(needs_refresh(&metadata, &directory));
    let Planned::Session(plan) = plan() else {
        panic!("a marked record was used as it is");
    };
    assert_eq!(
        (plan.id, plan.refresh, plan.replaces.is_none()),
        (id, true, true)
    );
}

/// A complete local record for enrollment `id` of `backup@host:port`.
fn local_record(id: EnrollmentId, host: &str, port: Option<u16>) -> LocalEnrollment {
    let login = generate_test_key("login").unwrap();
    LocalEnrollment {
        version: CONFIG_VERSION,
        id,
        host: host.into(),
        port,
        target_login: "backup".into(),
        remote_home: "/home/backup".into(),
        generation: 1,
        release: crate::identity::build().into(),
        receiver_path: "/home/backup/.local/lib/syq/v1/linux-x86_64/syq".into(),
        results_public_key: generate_results_key(id)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
        signer: delegation::TrustedSigner::new(login.public_key(), None, None).unwrap(),
        identity_file: None,
        receiving_state: Vec::new(),
        unknown: Default::default(),
    }
}

/// A JSON file's contents, to change it as another build would write it.
fn json_object(path: &Path) -> serde_json::Map<String, serde_json::Value> {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn write_json_object(path: &Path, object: &serde_json::Map<String, serde_json::Value>) {
    atomic_write(
        path.parent().unwrap(),
        &path.file_name().unwrap().to_string_lossy(),
        &serde_json::to_vec(object).unwrap(),
        0o600,
    )
    .unwrap();
}

/// A record this build cannot use, as another build's, may still have a
/// working line on the server. Enrolling its account again would leave
/// that line where `syq receiver list` and `revoke` cannot see it, so syq
/// lists the record and refuses, saying how to clear it.
#[test]
fn an_enrollment_record_this_build_cannot_use_is_reported_and_not_enrolled_beside() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
    let make = |id: EnrollmentId| {
        let directory = base.join(id.to_string());
        ensure_directory(&directory, 0o700).unwrap();
        store_entry_key(&directory, &generate_test_key("entry").unwrap()).unwrap();
        directory
    };

    // A newer build's record for backup@host-b:2222: another version.
    let newer = EnrollmentId::random();
    let newer_directory = make(newer);
    complete_local_enrollment(&newer_directory, &local_record(newer, "host-b", Some(2222)))
        .unwrap();
    let path = newer_directory.join(ENROLLMENT_FILE);
    let mut record = json_object(&path);
    record.insert("version".into(), (CONFIG_VERSION + 1).into());
    write_json_object(&path, &record);
    let records = load_enrollment_records_in(base).unwrap();
    assert!(records.active.is_empty() && records.pending.is_empty());
    let [unusable] = &records.unusable[..] else {
        panic!("{:?}", records.unusable);
    };
    assert_eq!(unusable.name(), newer.to_string());
    assert_eq!(
        unusable.account,
        Some(("host-b".into(), Some(2222), "backup".into()))
    );
    assert!(
        unusable
            .reason
            .contains(&format!("version {}", CONFIG_VERSION + 1)),
        "{}",
        unusable.reason
    );
    // A pending record left beside it does not make it pending.
    atomic_write(
        &newer_directory,
        PENDING_FILE,
        &serde_json::to_vec(&PendingEnrollment {
            version: CONFIG_VERSION,
            id: newer,
            host: "host-b".into(),
            port: Some(2222),
            target_login: "backup".into(),
        })
        .unwrap(),
        0o600,
    )
    .unwrap();
    let records = load_enrollment_records_in(base).unwrap();
    assert!(records.pending.is_empty() && records.unusable.len() == 1);

    // Its account is not enrolled again, nor is a pending enrollment for it
    // completed; the message says how to clear it.
    let refused = |host: &str, port: Option<u16>| {
        let Err(error) = plan_enrollment(base, (host, port, "backup"), Refresh::IfOutdated) else {
            panic!("enrolled beside a record this build cannot use");
        };
        format!("{error:#}")
    };
    let error = refused("host-b", Some(2222));
    for part in [
        "backup@host-b".to_owned(),
        format!("enrollment {newer}"),
        format!("`syq receiver revoke {newer}`"),
        format!("syq-enrollment:{newer}"),
        newer_directory.display().to_string(),
    ] {
        assert!(error.contains(&part), "{part}: {error}");
    }
    let pending = EnrollmentId::random();
    atomic_write(
        &make(pending),
        PENDING_FILE,
        &serde_json::to_vec(&PendingEnrollment {
            version: CONFIG_VERSION,
            id: pending,
            host: "host-b".into(),
            port: Some(2222),
            target_login: "backup".into(),
        })
        .unwrap(),
        0o600,
    )
    .unwrap();
    assert_eq!(load_enrollment_records_in(base).unwrap().pending.len(), 1);
    refused("host-b", Some(2222));

    // Another account enrolls as before.
    let Planned::Session(plan) =
        plan_enrollment(base, ("host-c", None, "backup"), Refresh::IfOutdated).unwrap()
    else {
        panic!("no enrollment to use");
    };
    assert!(!plan.refresh && plan.entry_key.is_none());

    // An account's active enrollment is still refreshed beside it: that
    // makes no other line.
    let active = EnrollmentId::random();
    complete_local_enrollment(&make(active), &local_record(active, "host-b", Some(2222))).unwrap();
    let Planned::Session(plan) =
        plan_enrollment(base, ("host-b", Some(2222), "backup"), Refresh::Always).unwrap()
    else {
        panic!("no refresh");
    };
    assert!(plan.refresh && plan.id == active);

    // A record that names no account it can be read for may be any
    // account's: a damaged one, one whose account no server could have,
    // or one in a directory that is not private.
    let unusable_at = |directory: &Path| {
        let records = load_enrollment_records_in(base).unwrap();
        records
            .unusable
            .into_iter()
            .find(|record| record.directory == directory)
    };
    for damage in [
        &b"{\"version\":"[..],
        br#"{"version":99,"host":"bad host","target_login":"backup"}"#,
    ] {
        let damaged = make(EnrollmentId::random());
        fs::write(damaged.join(ENROLLMENT_FILE), damage).unwrap();
        fs::set_permissions(
            damaged.join(ENROLLMENT_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let record = unusable_at(&damaged).unwrap();
        assert!(record.account.is_none() && record.account_label().is_none());
        let error = refused("host-c", None);
        assert!(
            error.contains("if it has one, still works in ~/.ssh/authorized_keys on the server account it was made for"),
            "{error}"
        );
        remove_local_enrollment(&damaged).unwrap();
        plan_enrollment(base, ("host-c", None, "backup"), Refresh::IfOutdated).unwrap();
    }
    // A directory that is not private holds nothing with a line on a server
    // until it holds a record; then the message says how to repair it.
    let exposed = make(EnrollmentId::random());
    fs::set_permissions(&exposed, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(unusable_at(&exposed).is_none());
    plan_enrollment(base, ("host-c", None, "backup"), Refresh::IfOutdated).unwrap();
    fs::write(exposed.join(PENDING_FILE), b"{}").unwrap();
    let record = unusable_at(&exposed).unwrap();
    assert!(record.account.is_none() && record.unread);
    let error = refused("host-c", None);
    assert!(error.contains("mode 0700"), "{error}");
    fs::remove_dir_all(&exposed).unwrap();

    // A record in another enrollment's directory, as after a rename, of
    // this version or another: which line on the server is its own is not
    // known, so syq names none.
    for record_version in [CONFIG_VERSION, CONFIG_VERSION + 1] {
        let (directory_id, record_id) = (EnrollmentId::random(), EnrollmentId::random());
        let moved = make(directory_id);
        complete_local_enrollment(&moved, &local_record(record_id, "host-d", None)).unwrap();
        let path = moved.join(ENROLLMENT_FILE);
        let mut record = json_object(&path);
        record.insert("version".into(), record_version.into());
        write_json_object(&path, &record);
        let record = unusable_at(&moved).unwrap();
        assert_eq!(record.record_id, Some(record_id));
        let explanation = record.explain();
        assert!(
            explanation.contains(&format!("rename it back to {record_id}")),
            "{explanation}"
        );
        assert!(!explanation.contains("syq-enrollment:"), "{explanation}");
        refused("host-d", None);
        remove_local_enrollment(&moved).unwrap();
    }
}

/// A newer build's fields in an enrollment's records survive this build
/// rewriting them, as when two builds take turns refreshing it.
#[test]
fn rewriting_enrollment_records_keeps_fields_a_newer_build_wrote() {
    let newer_field = || serde_json::json!({"kept": [1, 2]});
    let add_newer_field = |path: &Path| {
        let mut record = json_object(path);
        record.insert("newer_field".into(), newer_field());
        write_json_object(path, &record);
    };

    // The server's state, rewritten in place for a new certificate expiry,
    // and under a new generation for another login key.
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    installed(
        install_for_account(
            &install_request(&account, id, &entry, &login, false),
            &account,
            home,
        )
        .unwrap(),
    );
    let state = enrollment_state(home, id).join("config.json");
    add_newer_field(&state);
    let mut expiry = install_request(&account, id, &entry, &login, true);
    expiry.signer =
        delegation::TrustedSigner::new(login.public_key(), None, Some(1_900_000_000)).unwrap();
    assert_eq!(
        installed(install_for_account(&expiry, &account, home).unwrap()),
        (1, true)
    );
    assert_eq!(json_object(&state)["newer_field"], newer_field());
    let other_login = generate_test_key("other login").unwrap();
    assert_eq!(
        installed(
            install_for_account(
                &install_request(&account, id, &entry, &other_login, true),
                &account,
                home
            )
            .unwrap()
        ),
        (2, true)
    );
    let rewritten = json_object(&state);
    assert_eq!(rewritten["newer_field"], newer_field());
    assert_eq!(rewritten["generation"], 2);

    // The enrolling machine's record, rewritten after a refresh.
    let base = home.join("local");
    ensure_directory(&base, 0o700).unwrap();
    let directory = base.join(id.to_string());
    ensure_directory(&directory, 0o700).unwrap();
    let mut metadata = local_record(id, "host-b", None);
    complete_local_enrollment(&directory, &metadata).unwrap();
    add_newer_field(&directory.join(ENROLLMENT_FILE));
    let [(read, _)] = &load_local_enrollments_in(&base).unwrap()[..] else {
        panic!("a record with a newer field is not usable");
    };
    assert_eq!(read.unknown["newer_field"], newer_field());
    metadata.generation = 2;
    complete_local_enrollment(&directory, &metadata).unwrap();
    let rewritten = json_object(&directory.join(ENROLLMENT_FILE));
    assert_eq!(rewritten["newer_field"], newer_field());
    assert_eq!(rewritten["generation"], 2);
    // Another enrollment's record starts without them.
    let other = EnrollmentId::random();
    let other_directory = base.join(other.to_string());
    ensure_directory(&other_directory, 0o700).unwrap();
    complete_local_enrollment(&other_directory, &local_record(other, "host-b", None)).unwrap();
    assert!(!json_object(&other_directory.join(ENROLLMENT_FILE)).contains_key("newer_field"));
}
#[test]
fn prune_lookup_is_confined_to_authorized_observation_paths() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 4);
    let target = root.join("target");
    fs::write(&target, b"data").unwrap();
    let mut request = Request::PruneLookup {
        paths: vec![target.as_os_str().as_bytes().to_vec()],
    };
    authority.authorize(&mut request, false).unwrap();
    let response = authority.test_ops().handle(&request);
    let proto::Response::Stats(stats) = response else {
        panic!("prune lookup failed: {response:?}")
    };
    assert_eq!(stats[0].as_ref().unwrap().size, 4);
    let mut outside = Request::PruneLookup {
        paths: vec![temporary
            .path()
            .join("outside")
            .as_os_str()
            .as_bytes()
            .to_vec()],
    };
    assert!(authority.authorize(&mut outside, false).is_err());
}

// Two names that differ in case are one entry on most Macs.
#[cfg(target_os = "linux")]
#[test]
fn names_are_only_judged_where_the_authority_allows() {
    // Numbers would tell the first two apart, whatever else is there.
    let _profiles = crate::fsops::override_profiles_for_test(|_, profile| crate::fsops::Profile {
        link_counts_trusted: false,
        ..profile
    });
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 4);
    let file = target.join("File");
    fs::write(&file, b"data").unwrap();
    let names = |paths: [&Path; 2]| Request::JudgeNames {
        paths: paths
            .map(|path| path.as_os_str().as_bytes().to_vec())
            .into(),
        groups: vec![2],
    };
    let judged = |mut request: Request| {
        authority.authorize(&mut request, false).unwrap();
        match authority.test_ops().handle(&request) {
            proto::Response::NamesJudged(verdicts) => verdicts,
            response => panic!("names not judged: {response:?}"),
        }
    };
    let missing = judged(names([&file, &target.join("missing")]));
    assert_eq!(missing, [proto::NameVerdict::Missing(1)]);
    // The answer does not tell whether there is a third one like them.
    let other = target.join("file");
    fs::write(&other, b"other").unwrap();
    for _ in 0..2 {
        assert_eq!(judged(names([&file, &other])), [proto::NameVerdict::Alone]);
        fs::write(target.join("FilE"), b"").unwrap();
    }
    for outside in [&root.join("other"), &target] {
        let mut outside = names([&file, outside]);
        assert!(authority.authorize(&mut outside, false).is_err());
    }
}

#[test]
fn authority_rejects_scope_and_option_escalation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 4);
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let outside = temporary
        .path()
        .join("outside")
        .as_os_str()
        .as_bytes()
        .to_vec();

    let mut stat = Request::StatMany {
        paths: vec![target.clone()],
        sources: None,
        follow: false,
    };
    authority.authorize(&mut stat, false).unwrap();

    let mut plan = Request::PlanBatch {
        directories: vec![target.clone()],
        others: vec![target.clone()],
        strict_metadata: false,
    };
    authority.authorize(&mut plan, false).unwrap();

    let mut outside_stat = Request::StatMany {
        paths: vec![outside.clone()],
        sources: None,
        follow: false,
    };
    assert!(authority.authorize(&mut outside_stat, false).is_err());

    let mut mkdir = Request::Apply {
        ops: vec![Op::Mkdir {
            path: target.clone(),
            mode: 0o7777,
            condition: proto::TargetCondition::Absent,
        }],
    };
    authority.authorize(&mut mkdir, false).unwrap();
    let Request::Apply { ops, .. } = mkdir else {
        unreachable!()
    };
    // Without -p the sender proposes no special bits.
    assert!(matches!(ops[0], Op::Mkdir { mode: 0o777, .. }));

    let mut small = Request::PutSmallBatch(vec![proto::SmallPut {
        path: target.clone(),
        copy_id: [1; 16],
        data: vec![0; 4],
        hash: [0; 32],
        meta: proto::Meta {
            inode_metadata: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: proto::flags::RECEIVER_MODE,
        inplace: false,
        condition: proto::TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    }]);
    authority.authorize(&mut small, false).unwrap();

    let mut write = Request::WriteRange {
        path: target,
        inplace: false,
        copy_id: [0; 16],
        attempt: 0,
        off: 0,
        hash: [0; 32],
        data: vec![0; 5].into(),
    };
    assert!(authority.authorize(&mut write, false).is_err());
}

#[test]
fn exact_destination_observation_scope_excludes_its_parent() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 4);
    let destination = root.join("target").as_os_str().as_bytes().to_vec();
    let parent = root.as_os_str().as_bytes().to_vec();

    let mut exact = Request::StatMany {
        paths: vec![destination],
        sources: None,
        follow: false,
    };
    authority.authorize(&mut exact, false).unwrap();

    let mut parent = Request::Canonicalize { path: parent };
    let error = authority.authorize(&mut parent, false).unwrap_err();
    assert!(error
        .to_string()
        .contains("observation is outside the signed destination scopes"));
}

#[test]
fn an_exact_file_preview_gets_link_count_trust_without_access_to_the_parent() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let target = root.join("target");
    fs::write(&target, b"old").unwrap();
    let mut authority = existence_authority(
        root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.options.dry_run = true;
    let mut parent = Request::NewFileOwner {
        path: path_bytes(root),
        probe: false,
        check_link_counts: true,
    };
    assert!(authority.authorize(&mut parent, false).is_err());

    let _profiles = crate::fsops::override_profiles_for_test(|_, profile| crate::fsops::Profile {
        link_counts_trusted: false,
        ..profile
    });
    let mut request = Request::DestinationFilesystemInfo {
        check_empty: false,
        target: None,
    };
    let settlement = authority.authorize(&mut request, false).unwrap();
    let response = authority.test_ops().handle(&request);
    authority.settle(settlement, &response);
    let proto::Response::DestinationFilesystemInfo(info) = response else {
        panic!("unexpected response {response:?}");
    };
    assert_eq!(info.device, fs::metadata(target).unwrap().dev());
    assert!(!info.link_counts_trusted);
    assert_eq!(info.empty, None);
}

#[test]
fn signed_filters_bind_scans_mutations_and_prune_protection() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let policy = FilterPolicy {
        ignore: vec!["ignored/".into(), "!ignored/file".into()],
        destination_roots: Vec::new(),
        delete_excluded: false,
    };
    let authority = test_authority_with_policy(
        &root,
        DeletionPolicy::DeleteDestinationOnly,
        16,
        policy.clone(),
        PublicationPolicy::AtomicStaged,
    );
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let ignored = root
        .join("target/ignored/file")
        .as_os_str()
        .as_bytes()
        .to_vec();
    let included = root.join("target/included").as_os_str().as_bytes().to_vec();

    let scan = |ignore: Vec<String>| Request::Scan {
        root: target.clone(),
        source: None,
        follow_root: false,
        ignore,
        report_ignored: true,
    };
    let mut matching_scan = scan(policy.ignore.clone());
    authority.authorize(&mut matching_scan, false).unwrap();
    let mut altered_scan = scan(Vec::new());
    assert!(authority.authorize(&mut altered_scan, false).is_err());

    let prepare = |path| Request::Prepare {
        path,
        size: 4,
        inplace: false,
        copy_id: [1; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    };
    let mut included_prepare = prepare(included);
    authority.authorize(&mut included_prepare, false).unwrap();
    let mut ignored_prepare = prepare(ignored.clone());
    assert!(authority.authorize(&mut ignored_prepare, false).is_err());
    let mut protected_delete = Request::Apply {
        ops: vec![Op::Unlink {
            path: ignored.clone(),
        }],
    };
    assert!(authority.authorize(&mut protected_delete, false).is_err());

    let delete_excluded = test_authority_with_policy(
        &root,
        DeletionPolicy::DeleteDestinationOnly,
        16,
        FilterPolicy {
            ignore: policy.ignore,
            destination_roots: Vec::new(),
            delete_excluded: true,
        },
        PublicationPolicy::AtomicStaged,
    );
    let mut permitted_delete = Request::Apply {
        ops: vec![Op::Unlink { path: ignored }],
    };
    delete_excluded
        .authorize(&mut permitted_delete, false)
        .unwrap();
}

#[test]
fn mixed_filter_mappings_keep_an_explicit_named_source_root() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let destination = root.join("target").as_os_str().as_bytes().to_vec();
    let mut args = Args::try_parse_from([
        "syq rsync",
        "-r",
        "host-a:tree/",
        "host-a:cache",
        "host-b:/target",
    ])
    .unwrap();
    args.normalize();
    args.native.placement = Placement::Into;
    let sources = [
        Location::parse("host-a:tree/").unwrap(),
        Location::parse("host-a:cache").unwrap(),
    ];
    let destination_roots = filter_destination_roots(&args, &sources, &destination).unwrap();
    let cache = root.join("target/cache").as_os_str().as_bytes().to_vec();
    assert_eq!(destination_roots, vec![destination, cache.clone()]);

    let authority = test_authority_with_policy(
        &root,
        DeletionPolicy::Forbid,
        16,
        FilterPolicy {
            ignore: vec!["cache/".into()],
            destination_roots,
            delete_excluded: false,
        },
        PublicationPolicy::AtomicStaged,
    );
    let prepare = |path| Request::Prepare {
        path,
        size: 4,
        inplace: false,
        copy_id: [2; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    };
    let mut cache_root = prepare(cache.clone());
    authority.authorize(&mut cache_root, false).unwrap();
    let mut cache_child = prepare(crate::fsops::join(&cache, b"file"));
    authority.authorize(&mut cache_child, false).unwrap();
}

#[test]
fn signed_in_place_policies_admit_in_place_and_staged_file_mutations() {
    // Under an in-place policy the receiver writes in place only a file it
    // creates, and replaces anything else through a stage, so staged
    // requests are admitted too. The policy of earlier releases is read
    // as the narrower one. A staged policy admits no in-place request.
    for (policy, admits_in_place) in [
        (PublicationPolicy::InPlaceNew, true),
        (PublicationPolicy::InPlaceNew, true),
        (PublicationPolicy::AtomicStaged, false),
    ] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        fs::create_dir(&root).unwrap();
        let authority = test_authority_with_policy(
            &root,
            DeletionPolicy::Forbid,
            16,
            FilterPolicy::default(),
            policy,
        );
        let target = root.join("target/file").as_os_str().as_bytes().to_vec();
        let prepare = |inplace| Request::Prepare {
            path: target.clone(),
            size: 4,
            inplace,
            copy_id: [1; 16],
            mode: 0o600,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        };
        let mut inplace = prepare(true);
        assert_eq!(
            authority.authorize(&mut inplace, false).is_ok(),
            admits_in_place,
            "{policy:?}"
        );
        let mut staged = prepare(false);
        authority.authorize(&mut staged, false).unwrap();
    }
}

fn existence_authority(
    root: &Path,
    existing: ExistingDestinationPolicy,
    placement: DestinationPlacement,
    root_existence: RootExistence,
) -> Result<RestrictedAuthority> {
    test_authority_with_existence(
        root,
        DeletionPolicy::DeleteDestinationOnly,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        existing,
        placement,
        root_existence,
    )
}

/// The signed grant bounds what the receiver widens: nothing unless approved;
/// under `rsync`, directories the copy includes, to change their entries but
/// never to enter one it could not read; under `all`, also the directory the
/// copy goes into, here the confinement root, whose identity the receiver pins.
/// Never a directory above the root, nor one beside the copy.
#[test]
fn restricted_widening_follows_the_approved_mode() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(target.join("sub")).unwrap();
    fs::create_dir_all(root.join("other")).unwrap();
    let identity = |path: &Path| {
        let metadata = fs::metadata(path).unwrap();
        proto::TargetCondition::Matches {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    };
    let widen = |path: &Path, access: u32, condition| Request::WidenDirectories {
        access,
        remember: true,
        directories: vec![(path_bytes(path), condition)],
    };
    for mode in [
        DirectoryWidening::None,
        DirectoryWidening::Rsync,
        DirectoryWidening::All,
    ] {
        let mut authority = existence_authority(
            &root,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
        )
        .unwrap();
        authority.rules.copy.options.widen_dirs = mode;
        let sub = target.join("sub");
        let allowed = |request: &mut Request| authority.authorize(request, false).is_ok();
        assert_eq!(
            allowed(&mut widen(&sub, 0o300, identity(&sub))),
            mode != DirectoryWidening::None,
            "{mode:?}"
        );
        assert_eq!(
            allowed(&mut widen(&sub, 0o500, identity(&sub))),
            mode == DirectoryWidening::All,
            "{mode:?}"
        );
        for path in [temp.path(), &root.join("other")] {
            assert!(
                !allowed(&mut widen(path, 0o300, identity(path))),
                "{mode:?}: {}",
                path.display()
            );
        }
        let mut outer = widen(&root, 0o300, proto::TargetCondition::Any);
        let authorized = authority.authorize(&mut outer, false);
        assert_eq!(
            authorized.is_ok(),
            mode == DirectoryWidening::All,
            "{mode:?}"
        );
        let Ok(settlement) = authorized else {
            continue;
        };
        let Request::WidenDirectories { directories, .. } = &outer else {
            unreachable!()
        };
        assert_eq!(directories[0].1, identity(&root));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        let mut ops = authority.test_ops();
        let response = ops.handle(&outer);
        authority.settle(settlement, &response);
        let widened = fs::metadata(&root).unwrap().mode() & 0o777;
        assert!(
            matches!(response, proto::Response::WidenedDirectories(ref outcomes)
                if outcomes.len() == 1 && outcomes[0].is_ok()),
            "{response:?}"
        );
        assert_eq!(widened, 0o700);
        // Its metadata can only be restored: whatever mode the sender asks
        // for, it gets back the one it had.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let restore = Request::Apply {
            ops: vec![Op::SetMeta {
                path: path_bytes(&root),
                meta: proto::Meta {
                    mode: 0o777,
                    ..plain_meta()
                },
                flags: proto::flags::MODE,
                condition: identity(&root),
                directory: false,
            }],
        };
        let response = execute_authorized(&authority, &mut ops, restore);
        assert!(
            matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
            "{response:?}"
        );
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o500);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// A grant that keeps existing objects (`--if-exists=keep`) widens none of
/// the copy's existing directories, whatever mode was approved: a request
/// naming one is refused whole and changes nothing. A directory the grant
/// created is its own to widen, and under `all` so is the directory the copy
/// goes into, which the grant does not keep. A copy asks for none of the
/// refused ones (`transfer::Opts::keep_bars_widening`). The grant's other
/// protections are as before: nothing replaces an existing directory or
/// file, or changes its metadata.
#[test]
fn a_keep_grant_widens_no_existing_directory_of_the_copy() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let identity = |path: &Path| {
        let metadata = fs::metadata(path).unwrap();
        proto::TargetCondition::Matches {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    };
    let fingerprint = |path: &Path| {
        let metadata = fs::metadata(path).unwrap();
        proto::TargetCondition::MatchesFingerprint {
            dev: metadata.dev(),
            ino: metadata.ino(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec() as u32,
        }
    };
    let widen = |directories: Vec<(&Path, proto::TargetCondition)>| Request::WidenDirectories {
        access: 0o300,
        remember: true,
        directories: directories
            .into_iter()
            .map(|(path, condition)| (path_bytes(path), condition))
            .collect(),
    };
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o7777;
    let read_only = |path: &Path| {
        fs::set_permissions(path, fs::Permissions::from_mode(0o555)).unwrap();
    };
    for approved in [DirectoryWidening::Rsync, DirectoryWidening::All] {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path().join("root");
        let target = root.join("target");
        let sub = target.join("sub");
        let old = sub.join("old");
        fs::create_dir_all(&sub).unwrap();
        fs::write(&old, b"existing").unwrap();
        let mut authority = existence_authority(
            &root,
            ExistingDestinationPolicy::Skip,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
        )
        .unwrap();
        authority.rules.copy.options.widen_dirs = approved;
        let mut ops = authority.test_ops();
        let refused = |request: &mut Request| {
            let error = authority.authorize(request, false).unwrap_err();
            assert!(
                format!("{error:#}").contains("contradicts the signed existing-object policy"),
                "{approved:?}: {error:#}"
            );
        };

        // A directory the copy made is the grant's own.
        let made = target.join("made");
        let response = execute_authorized(&authority, &mut ops, apply(mkdir(&made)));
        assert!(
            matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
            "{response:?}"
        );
        read_only(&made);
        let response =
            execute_authorized(&authority, &mut ops, widen(vec![(&made, identity(&made))]));
        assert!(
            matches!(response, proto::Response::WidenedDirectories(ref outcomes)
                if matches!(outcomes[..], [Ok(Some(_))])),
            "{response:?}"
        );
        assert_eq!(mode(&made), 0o755, "{approved:?}");

        // An existing one, the destination itself included, is not, however
        // the request names it, and one in a request refuses all of it.
        read_only(&made);
        read_only(&sub);
        for existing in [&sub, &target] {
            refused(&mut widen(vec![(existing, identity(existing))]));
            refused(&mut widen(vec![(existing, fingerprint(existing))]));
        }
        refused(&mut widen(vec![
            (&made, identity(&made)),
            (&sub, identity(&sub)),
        ]));
        assert_eq!((mode(&made), mode(&sub)), (0o555, 0o555), "{approved:?}");

        // Only `all` widens the directory the copy goes into.
        assert_eq!(
            authority
                .authorize(
                    &mut widen(vec![(&root, proto::TargetCondition::Any)]),
                    false
                )
                .is_ok(),
            approved == DirectoryWidening::All,
            "{approved:?}"
        );

        // Nothing replaces what exists, or changes its metadata.
        refused(&mut apply(Op::Mkdir {
            path: path_bytes(&sub),
            mode: 0o755,
            condition: identity(&sub),
        }));
        let mut replace = small_put(&old);
        let Request::PutSmallBatch(puts) = &mut replace else {
            unreachable!()
        };
        puts[0].condition = identity(&old);
        puts[0].replaces = true;
        refused(&mut replace);
        for existing in [&sub, &old] {
            let error = authority
                .authorize(&mut apply(set_meta(existing)), false)
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("may not be modified"),
                "{approved:?}: {error:#}"
            );
        }
        // A put that names no object leaves the existing file as it was.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        let mut put = small_put(&old);
        if let Ok(mut settlement) = authority.authorize(&mut put, false) {
            let response = settlement.execute(&mut ops, |ops| ops.handle(&put));
            authority.settle(settlement, &response);
        }
        assert_eq!(fs::read(&old).unwrap(), b"existing", "{approved:?}");
        assert_eq!(mode(&sub), 0o755, "{approved:?}");
    }
}

/// Under an approved `all`, a restricted receiver gives the owned directories
/// from its confinement root down to the destination, the root included, the
/// search permission reaching it needs, as an ordinary receiver does, and
/// restores them when asked. It never walks above the root, and refuses a
/// destination named outside it.
#[test]
fn restricted_all_widens_ancestors_beneath_the_confinement_root() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path().join("root");
    let middle = root.join("middle");
    let destination = middle.join("target");
    fs::create_dir_all(&destination).unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o777;
    let above = mode(temp.path());
    let prepare = |path: &Path| Request::PrepareDestinationPath {
        path: path_bytes(path),
        symlink_policy: proto::OperatorSymlinkPolicy::FollowAll,
        create_missing: true,
    };
    for widen in [
        DirectoryWidening::None,
        DirectoryWidening::Rsync,
        DirectoryWidening::All,
    ] {
        let mut authority = existence_authority(
            &root,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
        )
        .unwrap();
        // A destination deeper than its root, as a download's can be.
        authority.destination = path_bytes(&destination);
        authority.rules.copy.options.widen_dirs = widen;
        let mut request = prepare(&destination);
        let authorized = authority.authorize(&mut request, false);
        assert_eq!(
            authorized.is_ok(),
            widen == DirectoryWidening::All,
            "{widen:?}"
        );
        let Ok(settlement) = authorized else {
            continue;
        };
        assert!(authority
            .authorize(&mut prepare(temp.path()), false)
            .is_err());
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o600)).unwrap();
        let mut ops = authority.test_ops();
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        assert!(matches!(response, proto::Response::Ok), "{response:?}");
        assert_eq!([mode(&root), mode(&middle)], [0o700, 0o700]);
        assert_eq!(mode(temp.path()), above);
        let response = execute_authorized(&authority, &mut ops, Request::RestoreDestinationPath);
        assert!(matches!(response, proto::Response::Ok), "{response:?}");
        assert_eq!(mode(&root), 0o600);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(mode(&middle), 0o600);
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn plain_meta() -> proto::Meta {
    proto::Meta {
        inode_metadata: None,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    }
}

fn prepare_request(path: &Path) -> Request {
    Request::Prepare {
        path: path_bytes(path),
        size: 4,
        inplace: false,
        copy_id: [1; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    }
}

fn finalize_request(path: &Path, condition: proto::TargetCondition) -> Request {
    Request::Finalize {
        earlier_partials: false,
        expected_hash: None,
        path: path_bytes(path),
        inplace: false,
        copy_id: [1; 16],
        meta: plain_meta(),
        flags: 0,
        scanned: crate::proto::ScannedDestination::Unknown,
        condition,
    }
}

fn finalize_condition(request: &Request) -> proto::TargetCondition {
    let Request::Finalize { condition, .. } = request else {
        unreachable!()
    };
    *condition
}

fn small_put(path: &Path) -> Request {
    Request::PutSmallBatch(vec![proto::SmallPut {
        path: path_bytes(path),
        copy_id: [1; 16],
        data: b"new".to_vec(),
        hash: crate::fsops::content_digest(b"new"),
        meta: plain_meta(),
        flags: 0,
        inplace: false,
        condition: proto::TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    }])
}

fn small_put_condition(request: &Request) -> proto::TargetCondition {
    let Request::PutSmallBatch(puts) = request else {
        unreachable!()
    };
    puts[0].condition
}

fn apply(op: Op) -> Request {
    Request::Apply { ops: vec![op] }
}

fn op_condition(request: &Request) -> proto::TargetCondition {
    let Request::Apply { ops, .. } = request else {
        unreachable!()
    };
    match &ops[0] {
        Op::Mkdir { condition, .. }
        | Op::Symlink { condition, .. }
        | Op::Mknod { condition, .. }
        | Op::SetMeta { condition, .. }
        | Op::SetFileMetaIfSame { condition, .. } => *condition,
        Op::Hardlink { .. } | Op::Remove { .. } | Op::Rmdir { .. } | Op::Unlink { .. } => {
            unreachable!()
        }
    }
}

fn mkdir(path: &Path) -> Op {
    Op::Mkdir {
        path: path_bytes(path),
        mode: 0o755,
        condition: proto::TargetCondition::Any,
    }
}

fn symlink_op(path: &Path) -> Op {
    Op::Symlink {
        path: path_bytes(path),
        target: b"elsewhere".to_vec(),
        condition: proto::TargetCondition::Any,
        meta: Default::default(),
        flags: 0,
    }
}

fn set_meta(path: &Path) -> Op {
    Op::SetMeta {
        path: path_bytes(path),
        meta: plain_meta(),
        flags: 0,
        condition: proto::TargetCondition::Any,
        directory: false,
    }
}

#[test]
fn signed_only_new_rejects_existing_directory_mutation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let dir = root.join("target/dir");
    let new_dir = root.join("target/new-dir");
    fs::create_dir_all(&dir).unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let mut existing = apply(mkdir(&dir));
    authority.authorize(&mut existing, false).unwrap();
    assert_eq!(op_condition(&existing), proto::TargetCondition::Absent);
    assert!(authority
        .authorize(&mut apply(set_meta(&dir)), false)
        .is_err());
    let mut create = apply(mkdir(&new_dir));
    let settlement = authority.authorize(&mut create, false).unwrap();
    assert_eq!(op_condition(&create), proto::TargetCondition::Absent);
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    authority
        .authorize(&mut apply(set_meta(&new_dir)), false)
        .unwrap();
}

#[test]
fn signed_skip_records_directory_created_after_foreign_directory_disappears() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let dir = root.join("target/dir");
    fs::create_dir_all(&dir).unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let mut create = apply(mkdir(&dir));
    let settlement = authority.authorize(&mut create, false).unwrap();
    fs::remove_dir(&dir).unwrap();
    let Request::Apply { ops } = &create else {
        unreachable!()
    };
    let results = execute_ops(&authority, ops);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    authority.settle(settlement, &proto::Response::Applied(results));
    assert!(dir.is_dir());
    authority
        .authorize(&mut apply(set_meta(&dir)), false)
        .unwrap();
}

#[test]
fn signed_skip_directory_race_preserves_metadata_and_allows_siblings() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for before_authorization in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        let raced = target.join("raced");
        let sibling = target.join("sibling");
        let authority = existence_authority(
            &root,
            ExistingDestinationPolicy::Skip,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
        )
        .unwrap();
        let create_foreign = || {
            fs::create_dir(&raced).unwrap();
            fs::set_permissions(&raced, fs::Permissions::from_mode(0o555)).unwrap();
        };
        if before_authorization {
            create_foreign();
        }
        let mut batch = Request::Apply {
            ops: vec![mkdir(&raced), mkdir(&sibling)],
        };
        let settlement = authority.authorize(&mut batch, false).unwrap();
        if !before_authorization {
            create_foreign();
        }
        let before = fs::metadata(&raced).unwrap();
        let Request::Apply { ops } = &batch else {
            unreachable!()
        };
        let results = execute_ops(&authority, ops);
        assert!(results[0].is_err());
        assert!(results[1].is_ok(), "{results:?}");
        authority.settle(settlement, &proto::Response::Applied(results));
        assert!(sibling.is_dir());
        let after = fs::metadata(&raced).unwrap();
        assert_eq!(after.mode(), before.mode());
        assert_eq!(
            (after.mtime(), after.mtime_nsec()),
            (before.mtime(), before.mtime_nsec())
        );
        assert!(authority
            .authorize(&mut apply(set_meta(&raced)), false)
            .is_err());
        authority
            .authorize(&mut apply(set_meta(&sibling)), false)
            .unwrap();
        fs::set_permissions(&raced, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn admit_test_mapping(authority: &mut RestrictedAuthority, destination: &str) {
    let manifest = format!(r#"{{"src":{{"encoding":"utf-8","value":"source"}},"dst":{{"encoding":"utf-8","value":"{destination}"}}}}
"#).into_bytes();
    authority.mapping = Some(Mutex::new(crate::mapping::Admission::new(
        crate::mapping::Authorization::from_contents(&manifest),
        authority.rules.copy.limits.max_entries,
    )));
    let settlement = authority
        .authorize(
            &mut Request::MappingChunk {
                offset: 0,
                data: manifest,
                finish: true,
            },
            true,
        )
        .unwrap();
    authority.settle(settlement, &proto::Response::Ok);
}

#[test]
fn mapping_parents_cannot_be_recreated_under_only_existing() {
    for nested in [false, true] {
        let root = crate::test_support::tempdir().unwrap();
        let target = root.path().join("target");
        let parent = if nested {
            target.join("parent")
        } else {
            target
        };
        fs::create_dir_all(&parent).unwrap();
        let mut authority = existence_authority(
            root.path(),
            ExistingDestinationPolicy::MustExist,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
        )
        .unwrap();
        admit_test_mapping(&mut authority, if nested { "parent/item" } else { "item" });
        let mut request = apply(mkdir(&parent));
        let admitted = authority.authorize(&mut request, false);
        // The independent remover acts after authorization. The request
        // may be refused up front, but an admitted request cannot create.
        fs::remove_dir(&parent).unwrap();
        if let Ok(settlement) = admitted {
            let response = authority.test_ops().handle(&request);
            authority.settle(settlement, &response);
            assert!(
                matches!(response, proto::Response::Applied(ref errors)
                    if errors.iter().all(Result::is_err)),
                "{response:?}"
            );
        }
        assert!(!parent.exists(), "only-existing recreated a mapping parent");
        assert!(!authority.created_by_this_grant(&path_bytes(&parent)));
    }
}

#[test]
fn mapping_parent_reopening_keeps_requested_identity() {
    for fingerprint in [false, true] {
        let root = crate::test_support::tempdir().unwrap();
        let parent = root.path().join("target/parent");
        fs::create_dir_all(&parent).unwrap();
        let metadata = fs::metadata(&parent).unwrap();
        let mut authority = test_authority(root.path(), DeletionPolicy::Forbid, 1024);
        admit_test_mapping(&mut authority, "parent/item");
        let condition = if fingerprint {
            proto::TargetCondition::MatchesFingerprint {
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec() as u32,
            }
        } else {
            proto::TargetCondition::Matches {
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        };
        let mut request = apply(Op::Mkdir {
            path: path_bytes(&parent),
            mode: 0o755,
            condition,
        });
        let settlement = authority.authorize(&mut request, false).unwrap();
        let Request::Apply { ops, .. } = &request else {
            unreachable!()
        };
        assert!(matches!(&ops[0], Op::Mkdir { condition: actual, .. } if *actual == condition));
        fs::remove_dir(&parent).unwrap();
        let response = authority.test_ops().handle(&request);
        authority.settle(settlement, &response);
        assert!(
            matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_err)),
            "{response:?}"
        );
        assert!(!parent.exists());
    }
}

#[test]
fn mapping_parents_reopen_and_restore_receiver_permissions() {
    use std::os::unix::fs::PermissionsExt;
    for preserve in [false, true] {
        for policy in [
            ExistingDestinationPolicy::Replace,
            ExistingDestinationPolicy::MustExist,
            ExistingDestinationPolicy::Skip,
        ] {
            let root = crate::test_support::tempdir().unwrap();
            let parent = root.path().join("target/parent");
            fs::create_dir_all(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o2550)).unwrap();
            let original = fs::metadata(&parent).unwrap();
            let mut authority = existence_authority(
                root.path(),
                policy,
                DestinationPlacement::ExactPath,
                RootExistence::Any,
            )
            .unwrap();
            authority.rules.copy.options.preserve_permissions = preserve;
            authority.rules.copy.options.receiver_managed_modes = !preserve;
            authority.rules.copy.options.widen_dirs = DirectoryWidening::Rsync;
            admit_test_mapping(&mut authority, "parent/item");
            // The connection that widens a directory restores it.
            let mut ops = authority.test_ops();
            let mut request = apply(mkdir(&parent));
            let settlement = authority.authorize(&mut request, false).unwrap();
            let response = ops.handle(&request);
            authority.settle(settlement, &response);
            if policy == ExistingDestinationPolicy::Skip {
                assert!(
                    matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_err))
                );
                assert_eq!(fs::metadata(&parent).unwrap().mode(), original.mode());
                assert!(authority
                    .authorize(&mut apply(set_meta(&parent)), false)
                    .is_err());
            } else {
                assert!(
                    matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
                    "{response:?}"
                );
                assert_eq!(fs::metadata(&parent).unwrap().mode(), original.mode());
                let mut access = Request::WidenDirectories {
                    access: 0o300,
                    remember: true,
                    directories: vec![(
                        path_bytes(&parent),
                        proto::TargetCondition::Matches {
                            dev: original.dev(),
                            ino: original.ino(),
                        },
                    )],
                };
                let settlement = authority.authorize(&mut access, false).unwrap();
                let response = ops.handle(&access);
                authority.settle(settlement, &response);
                assert!(
                    matches!(response, proto::Response::WidenedDirectories(ref outcomes)
                        if outcomes.len() == 1 && outcomes[0].is_ok()),
                    "{response:?}"
                );
                assert_eq!(
                    fs::metadata(&parent).unwrap().mode() & 0o7777,
                    if unsafe { libc::geteuid() } == 0 {
                        0o2550
                    } else {
                        0o2750
                    }
                );
                let mut restore = apply(Op::SetMeta {
                    path: path_bytes(&parent),
                    meta: proto::Meta {
                        inode_metadata: None,
                        mode: 0o7777,
                        ..plain_meta()
                    },
                    flags: if preserve {
                        proto::flags::MODE
                    } else {
                        proto::flags::RECEIVER_MODE
                    },
                    condition: proto::TargetCondition::Any,
                    directory: false,
                });
                let settlement = authority.authorize(&mut restore, false).unwrap();
                let response = ops.handle(&restore);
                authority.settle(settlement, &response);
                assert!(
                    matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
                    "{response:?}"
                );
                let restored = fs::metadata(&parent).unwrap();
                assert_eq!(restored.mode(), original.mode());
                assert_eq!(
                    (restored.mtime(), restored.mtime_nsec()),
                    (original.mtime(), original.mtime_nsec())
                );
                assert_eq!(restored.gid(), original.gid());
            }
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}

#[test]
fn mapping_new_parents_have_final_modes_without_metadata_updates() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    for preserve in [false, true] {
        let root = crate::test_support::tempdir().unwrap();
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o2755)).unwrap();
        // A sibling made with the same mkdir mode observes the process
        // umask and kernel setgid inheritance without changing global state.
        let expected = target.join("expected");
        std::fs::DirBuilder::new()
            .mode(0o777)
            .create(&expected)
            .unwrap();
        let parent = target.join("parent");
        let mut authority = test_authority(root.path(), DeletionPolicy::Forbid, 1024);
        authority.rules.copy.options.preserve_permissions = preserve;
        authority.rules.copy.options.receiver_managed_modes = !preserve;
        admit_test_mapping(&mut authority, "parent/item");
        let mut request = apply(Op::Mkdir {
            path: path_bytes(&parent),
            mode: 0o7777,
            condition: proto::TargetCondition::Any,
        });
        let settlement = authority.authorize(&mut request, false).unwrap();
        let response = authority.test_ops().handle(&request);
        authority.settle(settlement, &response);
        assert!(
            matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
            "{response:?}"
        );
        assert_eq!(
            fs::metadata(&parent).unwrap().mode(),
            fs::metadata(&expected).unwrap().mode()
        );
        assert!(authority.created_by_this_grant(&path_bytes(&parent)));
    }
}

#[test]
fn mapping_pending_parent_creation_cannot_authorize_foreign_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::test_support::tempdir().unwrap();
    let parent = root.path().join("target/parent");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o550)).unwrap();
    let mut authority = test_authority(root.path(), DeletionPolicy::Forbid, 1024);
    admit_test_mapping(&mut authority, "parent/item");
    let mut request = Request::Apply {
        ops: vec![
            Op::Mkdir {
                path: path_bytes(&parent),
                mode: 0o755,
                condition: proto::TargetCondition::Absent,
            },
            Op::SetMeta {
                path: path_bytes(&parent),
                meta: plain_meta(),
                flags: proto::flags::RECEIVER_MODE,
                condition: proto::TargetCondition::Any,
                directory: false,
            },
        ],
    };
    // The metadata asks only for a mode the receiver chooses, which keeps
    // the mode of a directory it did not create.
    let settlement = authority.authorize(&mut request, false).unwrap();
    let response = authority.test_ops().handle(&request);
    authority.settle(settlement, &response);
    assert!(!authority.created_by_this_grant(&path_bytes(&parent)));
    assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o550);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn mapping_failed_parent_creation_cannot_authorize_foreign_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::test_support::tempdir().unwrap();
    let parent = root.path().join("target/parent");
    fs::create_dir_all(parent.parent().unwrap()).unwrap();
    let mut authority = test_authority(root.path(), DeletionPolicy::Forbid, 1024);
    admit_test_mapping(&mut authority, "parent/item");
    let mut create = apply(Op::Mkdir {
        path: path_bytes(&parent),
        mode: 0o755,
        condition: proto::TargetCondition::Absent,
    });
    let settlement = authority.authorize(&mut create, false).unwrap();
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o550)).unwrap();
    let response = authority.test_ops().handle(&create);
    authority.settle(settlement, &response);
    assert!(
        matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_err)),
        "{response:?}"
    );
    let mut restore = apply(Op::SetMeta {
        path: path_bytes(&parent),
        meta: plain_meta(),
        flags: proto::flags::RECEIVER_MODE,
        condition: proto::TargetCondition::Any,
        directory: false,
    });
    let settlement = authority.authorize(&mut restore, false).unwrap();
    let response = authority.test_ops().handle(&restore);
    authority.settle(settlement, &response);
    assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o550);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn mapping_receiver_confines_entries_and_protects_existing_parents() {
    let root = crate::test_support::tempdir().unwrap();
    let target = root.path().join("target");
    fs::create_dir_all(target.join("existing")).unwrap();
    let outside = crate::test_support::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), target.join("escape")).unwrap();
    let manifest = ["fresh/item", "existing/item", "escape/item"].map(|dst| {
            format!(r#"{{"src":{{"encoding":"utf-8","value":"source"}},"dst":{{"encoding":"utf-8","value":"{dst}"}}}}
"#)
        }).concat().into_bytes();
    let mut authority = tcp_test_authority(root.path());
    authority.rules.copy.limits.max_entries = 100;
    authority.mapping = Some(Mutex::new(crate::mapping::Admission::new(
        crate::mapping::Authorization::from_contents(&manifest),
        authority.rules.copy.limits.max_entries,
    )));
    assert!(authority
        .authorize(&mut prepare_request(&target.join("existing/item")), false)
        .is_err());
    let mut admission = Request::MappingChunk {
        offset: 0,
        data: manifest,
        finish: true,
    };
    assert!(authority.authorize(&mut admission, false).is_err());
    let settlement = authority.authorize(&mut admission, true).unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    assert!(authority
        .authorize(
            &mut Request::Scan {
                root: target.as_os_str().as_bytes().to_vec(),
                source: None,
                follow_root: false,
                ignore: vec![],
                report_ignored: false,
            },
            true
        )
        .is_err());
    assert!(authority
        .authorize(&mut prepare_request(&target.join("unlisted")), false)
        .is_err());
    assert!(authority
        .authorize(&mut prepare_request(&target.join("existing")), false)
        .is_err());
    assert!(authority
        .authorize(
            &mut apply(Op::SetMeta {
                path: path_bytes(&target.join("existing")),
                meta: plain_meta(),
                flags: proto::flags::TIMES,
                condition: proto::TargetCondition::Any,
                directory: false,
            }),
            false
        )
        .is_err());
    assert!(authority
        .authorize(
            &mut prepare_request(&target.join("existing/item/child")),
            false
        )
        .is_err());
    let run = |mut request| {
        let settlement = authority.authorize(&mut request, false)?;
        let response = authority.test_ops().handle(&request);
        authority.settle(settlement, &response);
        Ok::<_, anyhow::Error>(response)
    };
    let created = run(apply(mkdir(&target.join("fresh")))).unwrap();
    assert!(
        matches!(created, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
        "{created:?}"
    );
    assert!(run(apply(set_meta(&target.join("fresh")))).is_ok());
    // Only the sender's own data is written, never a file read here.
    let mut clone = small_put(&target.join("fresh/item"));
    let proto::Request::PutSmallBatch(puts) = &mut clone else {
        unreachable!()
    };
    puts[0].clone_of = Some(Box::new(proto::CloneOf {
        source: postcard::from_bytes(&postcard::to_stdvec(&(1u64, &b"secret"[..])).unwrap())
            .unwrap(),
        scanned: proto::FileFingerprint {
            dev: 0,
            ino: 0,
            len: 6,
            ctime: 0,
            ctime_nsec: 0,
        },
        mtime: (0, 0),
    }));
    let refusal = run(clone).unwrap_err();
    assert!(refusal.to_string().contains("reads no source files"));
    let written = run(small_put(&target.join("fresh/item"))).unwrap();
    assert!(
        matches!(written, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
        "{written:?}"
    );
    assert_eq!(fs::read(target.join("fresh/item")).unwrap(), b"new");
    let escaped = run(small_put(&target.join("escape/item")));
    assert!(
        !matches!(escaped, Ok(proto::Response::Applied(ref errors)) if errors.iter().all(Result::is_ok))
    );
    assert!(!outside.path().join("item").exists());
}

#[test]
fn timestamp_selection_preserves_independent_existing_authority() {
    use clap::Parser;
    let mut args = Args::parse_from(["syq", "--update", "source", "destination"]);
    let sources = [Location::parse("hostA:source").unwrap()];
    for (existing, policy) in [
        (false, ExistingDestinationPolicy::Replace),
        (true, ExistingDestinationPolicy::MustExist),
    ] {
        args.existing = existing;
        let grant = copy_operation(&args, &sources, b"/destination").unwrap();
        let copy = grant;
        assert_eq!(copy.policy.existing, policy);
        assert!(args.update);
    }
}

#[test]
fn special_file_creation_checks_kind_and_masks_mode() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    fs::create_dir(root.join("target")).unwrap();
    for preserve_permissions in [false, true] {
        for kind in [
            libc::S_IFREG,
            libc::S_IFDIR,
            libc::S_IFLNK,
            0,
            libc::S_IFIFO,
            libc::S_IFSOCK,
            libc::S_IFCHR,
            libc::S_IFBLK,
        ] {
            let mut authority = test_authority(root, DeletionPolicy::Forbid, 1024);
            authority.rules.copy.options.preserve_devices = true;
            authority.rules.copy.options.preserve_permissions = preserve_permissions;
            #[allow(clippy::unnecessary_cast)]
            let kind = kind as u32;
            let mut request = apply(Op::Mknod {
                path: path_bytes(&root.join("target/node")),
                mode: kind | 0x8000_0000 | 0o6754,
                rdev: 0,
                condition: proto::TargetCondition::Any,
                meta: Default::default(),
                flags: 0,
            });
            let allowed = matches!(
                kind_from_mode(kind),
                proto::Kind::Fifo
                    | proto::Kind::Socket
                    | proto::Kind::CharDev
                    | proto::Kind::BlockDev
            );
            let result = authority.authorize(&mut request, false);
            if !allowed {
                assert!(result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("special-file creation requires"));
                continue;
            }
            result.unwrap();
            let Request::Apply { ops, .. } = request else {
                unreachable!()
            };
            let Op::Mknod { mode, .. } = ops[0] else {
                unreachable!()
            };
            assert_eq!(
                mode,
                kind | if preserve_permissions { 0o6754 } else { 0o754 }
            );
        }
    }
    assert!(!root.join("target/node").exists());
}

#[test]
fn signed_skip_allows_seeding_and_retrying_a_new_file() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let fresh = target.join("fresh");
    let candidate = target.join(".fresh.syq-tmp.abcdefghijklmnop");
    fs::write(&candidate, b"new").unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let mut ops = authority.test_ops();
    let mut prepare = prepare_request(&fresh);
    let settlement = authority.authorize(&mut prepare, false).unwrap();
    let response = ops.handle(&prepare);
    assert!(matches!(&response, proto::Response::Prepared(prepared) if prepared.has_candidates));
    authority.settle(settlement, &response);
    assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
    for attempt in 0..2 {
        let mut seed = Request::SeedBasis {
            final_ranges: None,
            path: path_bytes(&fresh),
            copy_id: [1; 16],
            len: 3,
            block: authority.rules.copy.limits.hash_block_bytes,
            attempt,
            clone_final: false,
        };
        let settlement = authority.authorize(&mut seed, false).unwrap();
        let response = ops.handle(&seed);
        assert!(matches!(&response, proto::Response::SeededBasis(seed)
                if seed.hashes == vec![crate::fsops::content_digest(b"new")]));
        authority.settle(settlement, &response);
        assert!(!fresh.exists());
    }
    let mut publish = finalize_request(&fresh, proto::TargetCondition::Any);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    assert_eq!(finalize_condition(&publish), proto::TargetCondition::Absent);
    let response = ops.handle(&publish);
    assert!(matches!(response, proto::Response::Ok), "{response:?}");
    authority.settle(settlement, &response);
    assert_eq!(fs::read(&fresh).unwrap(), b"new");
    assert_eq!(fs::read(&candidate).unwrap(), b"new");
}

/// A Finalize sent again on another of the copy's connections, after the
/// first published the file and its reply was lost, is answered as the
/// first was. The receiver lists the file as copied once, and nothing as
/// unfinished.
#[test]
fn a_finalize_sent_again_on_another_connection_is_answered_as_published() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let file = target.join("fresh");
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    let mut first = authority.test_ops();
    let prepared = execute_authorized(&authority, &mut first, prepare_request(&file));
    assert!(
        matches!(prepared, proto::Response::Prepared(_)),
        "{prepared:?}"
    );
    let write = Request::WriteRange {
        path: path_bytes(&file),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(b"data"),
        data: b"data".to_vec().into(),
    };
    let written = execute_authorized(&authority, &mut first, write);
    assert!(matches!(written, proto::Response::Ok), "{written:?}");
    // The file is tracked as unfinished until it is published.
    assert_eq!(authority.state.lock().unwrap().file_lifecycles.len(), 1);
    let publish = || finalize_request(&file, proto::TargetCondition::Any);
    let published = execute_authorized(&authority, &mut first, publish());
    assert!(
        !matches!(published, proto::Response::EndpointError(_)),
        "{published:?}"
    );
    assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
    let mut second = authority.test_ops();
    let again = execute_authorized(&authority, &mut second, publish());
    assert_eq!(format!("{again:?}"), format!("{published:?}"));
    assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
    assert_eq!(fs::read(&file).unwrap(), b"data");
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.failed, 0);
    assert_eq!(
        results.changes(),
        [(
            "transfer_file".to_owned(),
            b"fresh".to_vec(),
            "succeeded".to_owned()
        )]
    );
}

/// At the entry limit, a file held without a reservation, as no copy that
/// prepares its files through the grant holds one, is not published: the
/// Finalize the limit has no room for is refused, and the file stays held.
#[test]
fn at_the_entry_limit_a_file_held_without_a_count_is_not_published() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let (first, held) = (target.join("first"), target.join("held"));
    let mut authority = existence_authority_with_results(&root, &results_recipient().1, 60_000);
    authority.rules.copy.limits.max_entries = 1;
    let mut ops = authority.test_ops();
    publish_written(&authority, &mut ops, &first, b"data");
    // Held by requests the grant never saw.
    let prepared = ops.handle(&prepare_request(&held));
    assert!(
        matches!(prepared, proto::Response::Prepared(_)),
        "{prepared:?}"
    );
    let write = Request::WriteRange {
        path: path_bytes(&held),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(b"more"),
        data: b"more".to_vec().into(),
    };
    assert!(matches!(ops.handle(&write), proto::Response::Ok));
    let publish = || finalize_request(&held, proto::TargetCondition::Any);
    let refused = authority.authorize(&mut publish(), false).unwrap_err();
    assert!(
        format!("{refused:#}").contains("signed grant entry limit exceeded"),
        "{refused:#}"
    );
    assert!(!held.exists());
    assert_eq!(entries_counted(&authority), 1);
    // It is still held: published without the grant, it is the file written.
    let published = ops.handle(&publish());
    assert!(
        !matches!(
            published,
            proto::Response::EndpointError(_) | proto::Response::Err(_)
        ),
        "{published:?}"
    );
    assert_eq!(fs::read(&held).unwrap(), b"more");
}

/// A preparation that runs after its copy ended, admitted just before,
/// fails, and leaves no file held for the ended copy.
#[test]
fn a_preparation_after_its_copy_ended_holds_nothing() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let file = target.join("late");
    let authority = existence_authority_with_results(&root, &results_recipient().1, 60_000);
    let mut ops = authority.test_ops();
    let mut request = prepare_request(&file);
    let mut settlement = authority.authorize(&mut request, false).unwrap();
    crate::fsops::release_stages(authority.stage_scope());
    let response = settlement.execute(&mut ops, |ops| ops.handle(&request));
    authority.settle(settlement, &response);
    assert!(
        format!("{response:?}").contains("the copy has ended"),
        "{response:?}"
    );
    let write = Request::WriteRange {
        path: path_bytes(&file),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(b"data"),
        data: b"data".to_vec().into(),
    };
    let written = execute_authorized(&authority, &mut ops, write);
    assert!(
        format!("{written:?}").contains("is not open in this receiver"),
        "{written:?}"
    );
}

/// Prepare and write `file` with `data` on `ops`, then publish it, and
/// return the publication's answer.
fn publish_written(
    authority: &RestrictedAuthority,
    ops: &mut crate::fsops::FsOps,
    file: &Path,
    data: &[u8],
) -> proto::Response {
    let prepared = execute_authorized(authority, ops, prepare_request(file));
    assert!(
        matches!(prepared, proto::Response::Prepared(_)),
        "{prepared:?}"
    );
    let write = Request::WriteRange {
        path: path_bytes(file),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(data),
        data: data.to_vec().into(),
    };
    let written = execute_authorized(authority, ops, write);
    assert!(matches!(written, proto::Response::Ok), "{written:?}");
    let published = execute_authorized(
        authority,
        ops,
        finalize_request(file, proto::TargetCondition::Any),
    );
    assert!(
        !matches!(
            published,
            proto::Response::EndpointError(_) | proto::Response::Err(_)
        ),
        "{published:?}"
    );
    published
}

fn entries_counted(authority: &RestrictedAuthority) -> u64 {
    authority.changes.load(std::sync::atomic::Ordering::Relaxed)
}

/// A Finalize sent again for a file already published, as after its reply
/// was lost, is answered as the first was, and counts again: the entry
/// limit counts authorized requests.
#[test]
fn a_finalize_sent_again_counts_again() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let (first, second) = (target.join("first"), target.join("second"));
    let mut authority = existence_authority_with_results(&root, &results_recipient().1, 60_000);
    authority.rules.copy.limits.max_entries = 2;
    let mut ops = authority.test_ops();
    let published = publish_written(&authority, &mut ops, &first, b"data");
    assert_eq!(entries_counted(&authority), 1);
    let mut other = authority.test_ops();
    let again = execute_authorized(
        &authority,
        &mut other,
        finalize_request(&first, proto::TargetCondition::Any),
    );
    assert_eq!(format!("{again:?}"), format!("{published:?}"));
    assert_eq!(entries_counted(&authority), 2);
    let refused = authority
        .authorize(&mut prepare_request(&second), false)
        .unwrap_err();
    assert!(
        format!("{refused:#}").contains("signed grant entry limit exceeded"),
        "{refused:#}"
    );
    assert!(!second.exists());
    assert_eq!(fs::read(&first).unwrap(), b"data");
}

/// At the entry limit, a Finalize sent again for a file already published
/// is refused before it runs, as any request the limit has no room for,
/// and the results list it as refused; the file stays as published.
#[test]
fn a_finalize_sent_again_at_the_entry_limit_is_refused() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let file = target.join("fresh");
    let (secret, policy) = results_recipient();
    let mut authority = existence_authority_with_results(&root, &policy, 60_000);
    authority.rules.copy.limits.max_entries = 1;
    let mut reader = start_results(&authority, secret);
    let mut first = authority.test_ops();
    publish_written(&authority, &mut first, &file, b"data");
    let refused = authority
        .authorize(
            &mut finalize_request(&file, proto::TargetCondition::Any),
            false,
        )
        .unwrap_err();
    assert!(
        format!("{refused:#}").contains("signed grant entry limit exceeded"),
        "{refused:#}"
    );
    assert_eq!(entries_counted(&authority), 1);
    assert_eq!(fs::read(&file).unwrap(), b"data");
    let results = finish_results(&authority, &mut reader);
    assert_eq!((results.totals.failed, results.totals.refused), (0, 1));
}

/// Whether a Finalize changed nothing is what the receiver says when it runs
/// it, not whether the file had a reservation when it was authorized: a
/// newer preparation of the same file on another connection can come
/// between the two. A Finalize that publishes the newer file is listed as
/// published, and one answered from the record of an earlier publication
/// leaves the newer file's reservation alone.
#[test]
fn a_finalize_racing_a_newer_preparation_settles_by_what_it_did() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let file = target.join("fresh");
    let key = (path_bytes(&file), [1; 16]);
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    let write = |data: &[u8]| Request::WriteRange {
        path: path_bytes(&file),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(data),
        data: data.to_vec().into(),
    };
    let publish = || finalize_request(&file, proto::TargetCondition::Any);
    let (mut first, mut second) = (authority.test_ops(), authority.test_ops());
    execute_authorized(&authority, &mut first, prepare_request(&file));
    execute_authorized(&authority, &mut first, write(b"data"));
    // The first Finalize runs; a newer preparation of the file is
    // authorized before the Finalize settles and runs after it.
    let mut request = publish();
    let mut finalized = authority.authorize(&mut request, false).unwrap();
    let response = finalized.execute(&mut first, |ops| ops.handle(&request));
    let mut request = prepare_request(&file);
    let mut prepared = authority.authorize(&mut request, false).unwrap();
    authority.settle(finalized, &response);
    let response = prepared.execute(&mut second, |ops| ops.handle(&request));
    assert!(
        matches!(response, proto::Response::Prepared(_)),
        "{response:?}"
    );
    authority.settle(prepared, &response);
    let written = execute_authorized(&authority, &mut second, write(b"next"));
    assert!(matches!(written, proto::Response::Ok), "{written:?}");
    // With no reservation left, this Finalize publishes the newer file.
    let published = execute_authorized(&authority, &mut second, publish());
    assert!(
        !matches!(
            published,
            proto::Response::EndpointError(_) | proto::Response::Err(_)
        ),
        "{published:?}"
    );
    assert_eq!(fs::read(&file).unwrap(), b"next");
    assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
    // A Finalize sent again runs while a still newer preparation holds a
    // reservation: it is answered from the record and leaves it alone.
    let mut request = prepare_request(&file);
    let mut prepared = authority.authorize(&mut request, false).unwrap();
    let again = execute_authorized(&authority, &mut first, publish());
    assert_eq!(format!("{again:?}"), format!("{published:?}"));
    assert!(authority.state.lock().unwrap().reserved.contains_key(&key));
    let response = prepared.execute(&mut second, |ops| ops.handle(&request));
    authority.settle(prepared, &response);
    execute_authorized(&authority, &mut second, write(b"last"));
    execute_authorized(&authority, &mut second, publish());
    assert_eq!(fs::read(&file).unwrap(), b"last");
    assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.failed, 0, "{:?}", results.records);
    let changes = results.changes();
    assert!(!changes.is_empty(), "{:?}", results.records);
    for change in changes {
        assert_eq!(
            change,
            (
                "transfer_file".to_owned(),
                b"fresh".to_vec(),
                "succeeded".to_owned()
            )
        );
    }
}

/// An ordinary copy of N files whose worker connection drops in the middle
/// completes under an entry limit of N plus what was in flight on that
/// connection: here one Finalize whose reply was lost, which the sender
/// sends again, and one file a new connection prepares and writes again,
/// which shares the count the file already took. At a limit of N the copy
/// is refused at its last file, and never makes more changes than allowed.
#[test]
fn a_copy_with_a_dropped_connection_fits_its_files_plus_what_was_in_flight() {
    const FILES: usize = 6;
    for (limit, completes) in [(FILES as u64 + 1, true), (FILES as u64, false)] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        let files: Vec<_> = (0..FILES)
            .map(|index| target.join(format!("file-{index}")))
            .collect();
        let mut authority = existence_authority_with_results(&root, &results_recipient().1, 60_000);
        authority.rules.copy.limits.max_entries = limit;
        let send = |ops: &mut crate::fsops::FsOps, mut request: Request| {
            let settlement = authority
                .authorize(&mut request, false)
                .map_err(|error| format!("{error:#}"))?;
            let response = ops.handle(&request);
            authority.settle(settlement, &response);
            assert!(
                !matches!(
                    response,
                    proto::Response::EndpointError(_) | proto::Response::Err(_)
                ),
                "{response:?}"
            );
            Ok::<_, String>(response)
        };
        let write = |file: &Path| Request::WriteRange {
            path: path_bytes(file),
            inplace: false,
            copy_id: [1; 16],
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(b"data"),
            data: b"data".to_vec().into(),
        };
        let copy = |ops: &mut crate::fsops::FsOps, file: &Path| {
            send(ops, prepare_request(file))?;
            send(ops, write(file))?;
            send(ops, finalize_request(file, proto::TargetCondition::Any))
        };
        let outcome = (|| {
            let mut first = authority.test_ops();
            // The third file's Finalize runs, and its reply is lost with
            // the connection, which drops while the fourth is written.
            for file in &files[..3] {
                copy(&mut first, file)?;
            }
            send(&mut first, prepare_request(&files[3]))?;
            send(&mut first, write(&files[3]))?;
            drop(first);
            let mut second = authority.test_ops();
            send(
                &mut second,
                finalize_request(&files[2], proto::TargetCondition::Any),
            )?;
            for file in &files[3..] {
                copy(&mut second, file)?;
            }
            Ok::<_, String>(())
        })();
        let counted = entries_counted(&authority);
        if completes {
            outcome.unwrap();
            assert_eq!(counted, limit);
            for file in &files {
                assert_eq!(fs::read(file).unwrap(), b"data");
            }
        } else {
            let error = outcome.unwrap_err();
            assert!(error.contains("entry limit exceeded"), "{error}");
            assert_eq!(counted, limit);
            assert!(!files[FILES - 1].exists());
        }
    }
}

/// A publication the source says found earlier partials removes only the
/// partials of the file it published that nothing writes: no other name,
/// whatever the source claims, and nothing for a publication that fails.
#[test]
fn restricted_publication_removes_only_its_own_earlier_partials() {
    // Whether or not the grant lets the copy delete: the cleanup is the
    // ordinary copy's, not a deletion the grant controls.
    for deletion in [
        DeletionPolicy::Forbid,
        DeletionPolicy::DeleteDestinationOnly,
    ] {
        publication_removes_only_its_own_earlier_partials(deletion);
    }
}

fn publication_removes_only_its_own_earlier_partials(deletion: DeletionPolicy) {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(target.join("sub")).unwrap();
    let fresh = target.join("fresh");
    let kept = target.join("kept");
    let candidate = target.join(".fresh.syq-tmp.abcdefghijklmnop");
    let linked = target.join(".fresh.syq-tmp.bcdefghijklmnopq");
    let kept_candidate = target.join(".kept.syq-tmp.abcdefghijklmnop");
    let untouched = [
        target.join("other"),
        target.join(".other.syq-tmp.abcdefghijklmnop"),
        target.join("sub/.fresh.syq-tmp.abcdefghijklmnop"),
        target.join("link-of-partial"),
        linked.clone(),
        kept.clone(),
        kept_candidate.clone(),
    ];
    for path in [
        &candidate,
        &kept_candidate,
        &kept,
        &untouched[0],
        &untouched[1],
        &untouched[2],
    ] {
        fs::write(path, b"old").unwrap();
    }
    fs::write(&linked, b"old").unwrap();
    fs::hard_link(&linked, &untouched[3]).unwrap();
    let mut authority = test_authority_with_existence(
        &root,
        deletion,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    let mut ops = authority.test_ops();
    let finalize = |path: &Path, inplace: bool| {
        let mut request = finalize_request(path, proto::TargetCondition::Any);
        if let Request::Finalize {
            earlier_partials,
            inplace: requested,
            ..
        } = &mut request
        {
            *earlier_partials = true;
            *requested = inplace;
        }
        request
    };

    // A file the existing-object policy keeps is not published, and
    // nothing beside it goes.
    for path in [&kept, &fresh] {
        let mut prepare = prepare_request(path);
        let settlement = authority.authorize(&mut prepare, false).unwrap();
        let response = ops.handle(&prepare);
        authority.settle(settlement, &response);
    }
    let mut publish_kept = finalize(&kept, false);
    let settlement = authority.authorize(&mut publish_kept, false).unwrap();
    let response = ops.handle(&publish_kept);
    assert!(
        matches!(response, proto::Response::EndpointError(_)),
        "{response:?}"
    );
    authority.settle(settlement, &response);
    assert_eq!(fs::read(&kept_candidate).unwrap(), b"old");

    // This grant writes no file in place, so the request is refused.
    let mut in_place = finalize(&fresh, true);
    assert!(authority.authorize(&mut in_place, false).is_err());
    assert!(candidate.exists());

    let mut seed = Request::SeedBasis {
        final_ranges: None,
        path: path_bytes(&fresh),
        copy_id: [1; 16],
        len: 3,
        block: authority.rules.copy.limits.hash_block_bytes,
        attempt: 0,
        clone_final: false,
    };
    let settlement = authority.authorize(&mut seed, false).unwrap();
    let response = ops.handle(&seed);
    authority.settle(settlement, &response);
    let mut publish = finalize(&fresh, false);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    let response = ops.handle(&publish);
    authority.settle(settlement, &response);
    assert_eq!(fs::read(&fresh).unwrap(), b"old");
    #[cfg(target_os = "linux")]
    let removable = crate::fsops::leases_trusted_on(&fs::File::open(&target).unwrap());
    #[cfg(not(target_os = "linux"))]
    let removable = false;
    assert_eq!(candidate.exists(), !removable);
    // The hard-linked name stays, so some remain either way.
    assert!(
        matches!(
            response,
            proto::Response::PublishedBesideEarlierPartials(None)
        ),
        "{response:?}"
    );
    for path in &untouched {
        assert_eq!(fs::read(path).unwrap(), b"old", "{}", path.display());
    }
}

/// A partial whose name may have been shortened to fit can be a longer
/// file's: publishing the file its name starts with leaves it.
#[test]
fn restricted_publication_leaves_a_partial_whose_name_may_be_shortened() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let short = "n".repeat(229);
    let fresh = target.join(&short);
    let candidate = target.join(format!(".{short}.syq-tmp.abcdefghijklmnop"));
    assert_eq!(candidate.file_name().unwrap().len(), 255);
    fs::write(&candidate, b"old").unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let mut ops = authority.test_ops();
    let mut prepare = prepare_request(&fresh);
    let settlement = authority.authorize(&mut prepare, false).unwrap();
    let response = ops.handle(&prepare);
    assert!(matches!(&response, proto::Response::Prepared(prepared) if prepared.has_candidates));
    authority.settle(settlement, &response);
    let mut seed = Request::SeedBasis {
        final_ranges: None,
        path: path_bytes(&fresh),
        copy_id: [1; 16],
        len: 3,
        block: authority.rules.copy.limits.hash_block_bytes,
        attempt: 0,
        clone_final: false,
    };
    let settlement = authority.authorize(&mut seed, false).unwrap();
    let response = ops.handle(&seed);
    authority.settle(settlement, &response);
    let mut publish = finalize_request(&fresh, proto::TargetCondition::Any);
    if let Request::Finalize {
        earlier_partials, ..
    } = &mut publish
    {
        *earlier_partials = true;
    }
    let settlement = authority.authorize(&mut publish, false).unwrap();
    let response = ops.handle(&publish);
    authority.settle(settlement, &response);
    assert!(
        matches!(
            response,
            proto::Response::PublishedBesideEarlierPartials(None)
        ),
        "{response:?}"
    );
    assert_eq!(fs::read(&candidate).unwrap(), b"old");
}

#[test]
fn signed_skip_policy_retains_preexisting_objects() {
    use proto::TargetCondition::{Absent, Any, Matches};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let dir = target.join("dir");
    let kept = target.join("kept");
    let fresh = target.join("fresh");
    let small = target.join("small");
    let new_dir = target.join("new-dir");
    let link = target.join("link");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&kept, b"old").unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    // Requests the executor refuses still count until they settle.
    authority.rules.copy.limits.max_entries = 64;

    // New files are staged and published without replacing anything,
    // which the executor refuses where a name exists: a pre-existing
    // object needs no look here.
    let mut prepare_fresh = prepare_request(&fresh);
    authority.authorize(&mut prepare_fresh, false).unwrap();
    let mut prepare_kept = prepare_request(&kept);
    authority.authorize(&mut prepare_kept, false).unwrap();
    let mut publish_fresh = finalize_request(&fresh, Any);
    let settlement = authority.authorize(&mut publish_fresh, false).unwrap();
    assert_eq!(finalize_condition(&publish_fresh), Absent);
    authority.settle(settlement, &proto::Response::Ok);
    let mut publish_kept = finalize_request(&kept, Any);
    authority.authorize(&mut publish_kept, false).unwrap();
    assert_eq!(finalize_condition(&publish_kept), Absent);
    let mut replace_kept = finalize_request(&kept, Matches { dev: 1, ino: 1 });
    assert!(authority.authorize(&mut replace_kept, false).is_err());
    // What this grant created, and the executor confirmed, is its own to
    // republish.
    let mut republish_fresh = finalize_request(&fresh, Matches { dev: 1, ino: 1 });
    authority.authorize(&mut republish_fresh, false).unwrap();
    assert_eq!(
        finalize_condition(&republish_fresh),
        Matches { dev: 1, ino: 1 }
    );
    let mut small_kept = small_put(&kept);
    authority.authorize(&mut small_kept, false).unwrap();
    assert_eq!(small_put_condition(&small_kept), Absent);
    let mut small_new = small_put(&small);
    authority.authorize(&mut small_new, false).unwrap();
    assert_eq!(small_put_condition(&small_new), Absent);

    // Existing directories cannot be reopened: the individual creation
    // is no-replace. New directories are created without replacement too.
    let mut reuse_dir = apply(mkdir(&dir));
    authority.authorize(&mut reuse_dir, false).unwrap();
    assert_eq!(op_condition(&reuse_dir), Absent);
    let mut dir_over_file = apply(mkdir(&kept));
    assert!(authority.authorize(&mut dir_over_file, false).is_err());
    let mut create_dir = apply(mkdir(&new_dir));
    authority.authorize(&mut create_dir, false).unwrap();
    assert_eq!(op_condition(&create_dir), Absent);

    // Symlinks follow the same rule, and metadata may follow only this
    // grant's own creations.
    let mut link_over_file = apply(symlink_op(&kept));
    authority.authorize(&mut link_over_file, false).unwrap();
    assert_eq!(op_condition(&link_over_file), Absent);
    let mut create_link = apply(symlink_op(&link));
    let settlement = authority.authorize(&mut create_link, false).unwrap();
    assert_eq!(op_condition(&create_link), Absent);
    // As executing the creation leaves it.
    symlink("target", &link).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    let mut meta_link = apply(set_meta(&link));
    authority.authorize(&mut meta_link, false).unwrap();
    let mut meta_dir = apply(set_meta(&dir));
    assert!(authority.authorize(&mut meta_dir, false).is_err());
    let mut meta_kept = apply(set_meta(&kept));
    assert!(authority.authorize(&mut meta_kept, false).is_err());
    let mut same_kept = apply(Op::SetFileMetaIfSame {
        path: path_bytes(&kept),
        condition: Any,
        meta: plain_meta(),
        flags: 0,
    });
    assert!(authority.authorize(&mut same_kept, false).is_err());

    // Content repair of a pre-existing file is refused; deletion remains
    // governed by the separately signed deletion policy.
    let mut finish = Request::FinishBasis {
        expected_hash: None,
        path: path_bytes(&kept),
        copy_id: [1; 16],
        meta: plain_meta(),
        flags: 0,
        condition: Any,
    };
    assert!(authority.authorize(&mut finish, false).is_err());
    let mut seed = Request::SeedBasis {
        final_ranges: None,
        path: path_bytes(&kept),
        copy_id: [1; 16],
        len: 3,
        block: proto::MIN_HASH_BLOCK_BYTES,
        attempt: 0,
        clone_final: false,
    };
    assert!(authority.authorize(&mut seed, false).is_err());
    let mut delete = apply(Op::Unlink {
        path: path_bytes(&kept),
    });
    authority.authorize(&mut delete, false).unwrap();
}

#[test]
fn signed_must_exist_policy_creates_nothing() {
    use proto::TargetCondition::{Absent, Any, Matches};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let dir = target.join("dir");
    let present = target.join("present");
    let link = target.join("link");
    let missing = target.join("missing");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&present, b"old").unwrap();
    std::os::unix::fs::symlink("present", &link).unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();

    let mut prepare_present = prepare_request(&present);
    authority.authorize(&mut prepare_present, false).unwrap();
    let mut prepare_missing = prepare_request(&missing);
    assert!(authority.authorize(&mut prepare_missing, false).is_err());
    let mut update_present = finalize_request(&present, Any);
    authority.authorize(&mut update_present, false).unwrap();
    let present_identity = fs::symlink_metadata(&present).unwrap();
    assert_eq!(
        finalize_condition(&update_present),
        Matches {
            dev: present_identity.dev(),
            ino: present_identity.ino(),
        }
    );
    let mut create_present = finalize_request(&present, Absent);
    assert!(authority.authorize(&mut create_present, false).is_err());
    let mut publish_missing = finalize_request(&missing, Any);
    assert!(authority.authorize(&mut publish_missing, false).is_err());
    let mut small_missing = small_put(&missing);
    assert!(authority.authorize(&mut small_missing, false).is_err());
    let mut small_present = small_put(&present);
    authority.authorize(&mut small_present, false).unwrap();

    let mut reuse_dir = apply(mkdir(&dir));
    authority.authorize(&mut reuse_dir, false).unwrap();
    let mut create_dir = apply(mkdir(&missing));
    assert!(authority.authorize(&mut create_dir, false).is_err());
    let mut dir_over_file = apply(mkdir(&present));
    assert!(authority.authorize(&mut dir_over_file, false).is_err());
    let mut replace_link = apply(symlink_op(&link));
    authority.authorize(&mut replace_link, false).unwrap();
    let link_identity = fs::symlink_metadata(&link).unwrap();
    assert_eq!(
        op_condition(&replace_link),
        Matches {
            dev: link_identity.dev(),
            ino: link_identity.ino(),
        }
    );
    let mut create_link = apply(symlink_op(&missing));
    assert!(authority.authorize(&mut create_link, false).is_err());

    let mut finish = Request::FinishBasis {
        expected_hash: None,
        path: path_bytes(&present),
        copy_id: [1; 16],
        meta: plain_meta(),
        flags: 0,
        condition: Any,
    };
    authority.authorize(&mut finish, false).unwrap();
    let mut meta_present = apply(set_meta(&present));
    authority.authorize(&mut meta_present, false).unwrap();
}

#[test]
fn provisional_creations_are_forgotten_when_execution_fails() {
    use proto::TargetCondition::{Absent, Any, Matches};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let fresh = target.join("fresh");
    let kept = target.join("kept");
    let dir_a = target.join("dir-a");
    let dir_b = target.join("dir-b");

    // A failed no-replace publication leaves nothing behind, so a foreign
    // object that appears afterwards is retained like any other.
    authority
        .authorize(&mut prepare_request(&fresh), false)
        .unwrap();
    let mut publish = finalize_request(&fresh, Any);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    authority.settle(settlement, &proto::Response::Err("raced".into()));
    fs::write(&fresh, b"foreign").unwrap();
    let mut republish = finalize_request(&fresh, Any);
    authority.authorize(&mut republish, false).unwrap();
    assert_eq!(finalize_condition(&republish), Absent);

    // A successful one stays this grant's own.
    let mut publish = small_put(&kept);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    authority
        .authorize(&mut prepare_request(&kept), false)
        .unwrap();
    let mut republish = finalize_request(&kept, Matches { dev: 1, ino: 1 });
    authority.authorize(&mut republish, false).unwrap();

    // Per-operation results settle a batch operation by operation.
    let mut batch = Request::Apply {
        ops: vec![mkdir(&dir_a), mkdir(&dir_b)],
    };
    let settlement = authority.authorize(&mut batch, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done), Err("raced".into())]),
    );
    let mut again_a = apply(mkdir(&dir_a));
    authority.authorize(&mut again_a, false).unwrap();
    assert_eq!(op_condition(&again_a), Any);
    let mut again_b = apply(mkdir(&dir_b));
    authority.authorize(&mut again_b, false).unwrap();
    assert_eq!(op_condition(&again_b), Absent);
}

#[test]
fn a_refused_request_leaves_no_provisional_creations_behind() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let kept = target.join("kept");
    let fresh = target.join("fresh");
    let link = target.join("link");
    fs::create_dir_all(&target).unwrap();
    fs::write(&kept, b"old").unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();

    // The first entry is authorized before the second is refused; nothing
    // of the batch runs, so the first must not count as created.
    let mut batch = Request::Apply {
        ops: vec![mkdir(&fresh), mkdir(&kept)],
    };
    assert!(authority.authorize(&mut batch, false).is_err());
    let mut again = apply(mkdir(&fresh));
    authority.authorize(&mut again, false).unwrap();
    assert_eq!(op_condition(&again), Absent);

    // Until the executor confirms a creation, a second creation of the
    // same path is not this grant's own either: it races at the kernel.
    let mut concurrent = apply(mkdir(&fresh));
    authority.authorize(&mut concurrent, false).unwrap();
    assert_eq!(op_condition(&concurrent), Absent);

    // Metadata may follow a creation within the same request.
    let mut create_and_touch = Request::Apply {
        ops: vec![symlink_op(&link), set_meta(&link)],
    };
    authority.authorize(&mut create_and_touch, false).unwrap();
    let Request::Apply { ops, .. } = &create_and_touch else {
        unreachable!()
    };
    assert!(matches!(ops[1], Op::SetMeta { condition: Any, .. }));
}

#[test]
fn must_exist_accepts_only_the_observed_identity() {
    use proto::TargetCondition::{Matches, MatchesFingerprint};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let present = target.join("present");
    fs::create_dir_all(&target).unwrap();
    fs::write(&present, b"old").unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let identity = fs::symlink_metadata(&present).unwrap();
    let mut bogus = finalize_request(&present, Matches { dev: 1, ino: 1 });
    assert!(authority.authorize(&mut bogus, false).is_err());
    let mut stale = finalize_request(
        &present,
        MatchesFingerprint {
            dev: identity.dev(),
            ino: identity.ino(),
            ctime: identity.ctime() + 1,
            ctime_nsec: identity.ctime_nsec() as u32,
        },
    );
    assert!(authority.authorize(&mut stale, false).is_err());
    authority
        .authorize(&mut prepare_request(&present), false)
        .unwrap();
    let mut exact = finalize_request(
        &present,
        Matches {
            dev: identity.dev(),
            ino: identity.ino(),
        },
    );
    authority.authorize(&mut exact, false).unwrap();
}

#[test]
fn must_exist_pins_update_only_operations() {
    use proto::TargetCondition::{Any, Matches};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let present = target.join("present");
    let missing = target.join("missing");
    fs::create_dir_all(&target).unwrap();
    fs::write(&present, b"old").unwrap();
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let identity = fs::symlink_metadata(&present).unwrap();
    let expected = Matches {
        dev: identity.dev(),
        ino: identity.ino(),
    };

    let mut meta = apply(set_meta(&present));
    authority.authorize(&mut meta, false).unwrap();
    assert_eq!(op_condition(&meta), expected);
    let mut same = apply(Op::SetFileMetaIfSame {
        path: path_bytes(&present),
        condition: Any,
        meta: plain_meta(),
        flags: 0,
    });
    authority.authorize(&mut same, false).unwrap();
    assert_eq!(op_condition(&same), expected);
    let mut finish = Request::FinishBasis {
        expected_hash: None,
        path: path_bytes(&present),
        copy_id: [1; 16],
        meta: plain_meta(),
        flags: 0,
        condition: Any,
    };
    authority.authorize(&mut finish, false).unwrap();
    let Request::FinishBasis { condition, .. } = &finish else {
        unreachable!()
    };
    assert_eq!(*condition, expected);

    let mut bogus = apply(Op::SetMeta {
        path: path_bytes(&present),
        meta: plain_meta(),
        flags: 0,
        condition: Matches { dev: 1, ino: 1 },
        directory: false,
    });
    assert!(authority.authorize(&mut bogus, false).is_err());
    let mut absent = apply(set_meta(&missing));
    assert!(authority.authorize(&mut absent, false).is_err());
}

#[test]
fn must_exist_replacement_and_metadata_execute_as_one_batch() {
    use proto::TargetCondition::{Any, Matches};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let link = target.join("link");
    fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink("old-target", &link).unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.options.preserve_times = true;
    let before = fs::symlink_metadata(&link).unwrap();

    // A changed symlink is replaced, given its metadata as it is created.
    // The replacement is pinned to the old inode; the metadata lands on the
    // new one.
    let mut with_metadata = symlink_op(&link);
    if let Op::Symlink { meta, flags, .. } = &mut with_metadata {
        meta.mtime = 1_600_000_000;
        *flags = proto::flags::TIMES;
    }
    let mut batch = Request::Apply {
        ops: vec![with_metadata],
    };
    let settlement = authority.authorize(&mut batch, false).unwrap();
    let Request::Apply { ops } = &batch else {
        unreachable!()
    };
    assert!(matches!(
        ops[0],
        Op::Symlink { condition: Matches { dev, ino }, .. }
            if (dev, ino) == (before.dev(), before.ino())
    ));
    assert_eq!(ops.len(), 1);
    let results = execute_ops(&authority, ops);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    authority.settle(settlement, &proto::Response::Applied(results));
    assert_eq!(
        fs::read_link(&link).unwrap().as_os_str().as_bytes(),
        b"elsewhere"
    );
    let after = fs::symlink_metadata(&link).unwrap();
    assert_ne!(after.ino(), before.ino());
    assert_eq!(after.mtime(), 1_600_000_000);

    // A later request must observe and pin the replacement afresh; it
    // is not a creation the grant may now treat as its own, so neither a
    // type change nor an unpinned publication is possible.
    let mut touch = apply(set_meta(&link));
    authority.authorize(&mut touch, false).unwrap();
    assert_eq!(
        op_condition(&touch),
        Matches {
            dev: after.dev(),
            ino: after.ino(),
        }
    );
    let mut as_directory = apply(mkdir(&link));
    assert!(authority.authorize(&mut as_directory, false).is_err());
    authority
        .authorize(&mut prepare_request(&link), false)
        .unwrap();
    let mut publish = finalize_request(&link, Any);
    authority.authorize(&mut publish, false).unwrap();
    assert_eq!(
        finalize_condition(&publish),
        Matches {
            dev: after.dev(),
            ino: after.ino(),
        }
    );
}

fn existence_authority_with_results(
    root: &Path,
    policy: &[u8; 32],
    deadline_ms: u64,
) -> RestrictedAuthority {
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let mut authority = test_authority_with_results(
        root,
        DeletionPolicy::DeleteDestinationOnly,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((key, *policy)),
    )
    .unwrap();
    // Waiting for in-flight requests is bounded by the grant deadline;
    // keep tests from sitting out the full minute.
    authority.deadline = Instant::now() + std::time::Duration::from_millis(deadline_ms);
    authority
}

#[test]
fn restricted_results_count_only_published_symlinks() {
    use proto::flags;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let link = target.join("kept");
    std::os::unix::fs::symlink("elsewhere", &link).unwrap();
    let before = link.symlink_metadata().unwrap();
    let (secret, policy) = results_recipient();
    let mut authority = existence_authority_with_results(&root, &policy, 60_000);
    authority.rules.copy.options.atimes = true;
    authority.rules.copy.options.preserve_owner = true;
    authority.rules.copy.options.preserve_group = true;
    let mut reader = start_results(&authority, secret);
    let mut ownership = 0;
    if !crate::fsops::is_superuser() {
        ownership |= flags::OWNER;
        if std::os::unix::fs::lchown(&link, None, Some(0))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        {
            ownership |= flags::GROUP;
        }
    }
    let keep = Op::Symlink {
        path: path_bytes(&link),
        target: b"elsewhere".to_vec(),
        condition: proto::TargetCondition::Matches {
            dev: before.dev(),
            ino: before.ino(),
        },
        meta: proto::Meta {
            inode_metadata: Some(Box::new(crate::inode_metadata::InodeMetadata {
                atime: Some(crate::inode_metadata::Timestamp {
                    seconds: 1_600_000_000,
                    nanoseconds: 0,
                }),
                ..Default::default()
            })),
            ..Default::default()
        },
        flags: ownership,
    };
    let response = execute(
        &authority,
        Request::Apply {
            ops: vec![keep, symlink_op(&target.join("fresh"))],
        },
    )
    .unwrap();
    assert!(all_applied(&response), "{response:?}");
    let after = link.symlink_metadata().unwrap();
    assert_eq!(after.ino(), before.ino());
    assert_eq!(after.atime(), 1_600_000_000);
    assert_eq!(after.mtime(), before.mtime());
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.symlinks_created, 1);
    assert_eq!(results.changes().len(), 1);
    assert!(results.has("create_symlink", b"fresh", "succeeded"));
}

#[test]
fn results_report_confirmed_changes_and_end_the_grant() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let kept = target.join("kept");
    let fresh = target.join("fresh");
    let gone = target.join("gone");
    fs::create_dir_all(&target).unwrap();
    fs::write(&kept, b"old").unwrap();
    fs::write(&gone, b"bye").unwrap();
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);

    // An observation changes nothing and is not listed.
    let mut hash = Request::FileHash {
        path: path_bytes(&kept),
        source: None,
    };
    let settlement = authority.authorize(&mut hash, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::FileHash {
            size: 3,
            hash: [9; 32],
        },
    );

    // A confirmed staged publication, a confirmed deletion, and a
    // refused request.
    let settlement = authority
        .authorize(&mut prepare_request(&fresh), false)
        .unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    let mut publish = finalize_request(&fresh, proto::TargetCondition::Any);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    fs::write(&fresh, b"data").unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    let mut delete = apply(Op::Unlink {
        path: path_bytes(&gone),
    });
    let settlement = authority.authorize(&mut delete, false).unwrap();
    fs::remove_file(&gone).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    let mut outside = prepare_request(&root.join("elsewhere"));
    assert!(authority.authorize(&mut outside, false).is_err());

    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.refused, 1);
    assert_eq!(results.totals.files_transferred, 1);
    assert_eq!(results.totals.deletions_completed, 1);
    assert_eq!(results.totals.failed, 0);
    assert_eq!(
        results.changes(),
        [
            (
                "transfer_file".to_owned(),
                b"fresh".to_vec(),
                "succeeded".to_owned()
            ),
            (
                "delete".to_owned(),
                b"gone".to_vec(),
                "succeeded".to_owned()
            ),
        ]
    );
    assert_eq!(results.records[0]["bytes"], 4);

    // The end closes the grant: no change, no second end, no further
    // observation.
    assert!(authority
        .authorize(&mut prepare_request(&target.join("late")), false)
        .is_err());
    assert!(authority.finish_results().is_err());
    let mut observe = Request::StatMany {
        paths: vec![path_bytes(&kept)],
        sources: None,
        follow: false,
    };
    assert!(authority.authorize(&mut observe, false).is_err());

    // A request still in flight holds the end back.
    let (secret, policy) = results_recipient();
    let waiting = existence_authority_with_results(&root, &policy, 200);
    let _reader = start_results(&waiting, secret);
    let settlement = waiting
        .authorize(&mut prepare_request(&target.join("inflight")), false)
        .unwrap();
    assert!(waiting.finish_results().is_err());
    waiting.settle(settlement, &proto::Response::Ok);

    // The results list changes in the order they settled: a file published
    // then deleted appears twice.
    let (secret, policy) = results_recipient();
    let racing = existence_authority_with_results(&root, &policy, 5_000);
    let mut reader = start_results(&racing, secret);
    let vanished = target.join("vanished");
    let settlement = racing
        .authorize(&mut prepare_request(&vanished), false)
        .unwrap();
    racing.settle(settlement, &proto::Response::Ok);
    let mut publish = finalize_request(&vanished, proto::TargetCondition::Any);
    let settlement = racing.authorize(&mut publish, false).unwrap();
    racing.settle(settlement, &proto::Response::Ok);
    let mut delete = apply(Op::Unlink {
        path: path_bytes(&vanished),
    });
    let settlement = racing.authorize(&mut delete, false).unwrap();
    racing.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    let results = finish_results(&racing, &mut reader);
    assert!(results.has("transfer_file", b"vanished", "succeeded"));
    assert!(results.has("delete", b"vanished", "succeeded"));
}

#[test]
fn results_start_before_any_change_or_not_at_all() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    // A coordinator that changed something first cannot start results that
    // would leave the change out.
    let (_, policy) = results_recipient();
    let late = existence_authority_with_results(&root, &policy, 5_000);
    let mut mkdir = apply(Op::Mkdir {
        path: path_bytes(&target.join("early")),
        mode: 0o755,
        condition: proto::TargetCondition::Any,
    });
    let settlement = late.authorize(&mut mkdir, false).unwrap();
    late.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    assert!(late.start_results(true).is_err());
    // Nor after a refusal.
    let refused = existence_authority_with_results(&root, &policy, 5_000);
    assert!(refused
        .authorize(&mut prepare_request(&root.join("elsewhere")), false)
        .is_err());
    assert!(refused.start_results(true).is_err());
    // Results run only on the signed control connection, start once, and
    // never record anything for a copy that did not ask for them.
    let quiet = existence_authority_with_results(&root, &policy, 5_000);
    let mut start = Request::DestinationResults { records: true };
    assert!(quiet.authorize(&mut start, false).is_err());
    let settlement = quiet
        .authorize(&mut prepare_request(&target.join("plain")), false)
        .unwrap();
    quiet.settle(settlement, &proto::Response::Ok);
    assert!(quiet.state.lock().unwrap().file_lifecycles.is_empty());
    assert!(quiet.take_results_frames().is_empty());
    assert!(quiet.finish_results().is_err());
    let (_, policy) = results_recipient();
    let twice = existence_authority_with_results(&root, &policy, 5_000);
    twice.start_results(false).unwrap();
    assert!(twice.start_results(false).is_err());
}

#[test]
fn observation_only_prepare_releases_absent_reservation_and_skips_lifecycle() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        4,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((
            generate_results_key(EnrollmentId::random()).unwrap(),
            results_recipient().1,
        )),
    )
    .unwrap();
    // Files are tracked until published only for results a coordinator
    // started.
    authority.start_results(false).unwrap();
    let prepare = |path: &Path| {
        let mut request = prepare_request(path);
        let Request::Prepare {
            create_if_missing, ..
        } = &mut request
        else {
            unreachable!()
        };
        *create_if_missing = false;
        request
    };

    let mut absent = prepare(&target.join("absent"));
    let first = authority.authorize(&mut absent, false).unwrap();
    let mut same_absent = prepare(&target.join("absent"));
    let second = authority.authorize(&mut same_absent, false).unwrap();
    authority.settle(
        first,
        &proto::Response::Prepared(proto::Preparation::default()),
    );
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 4);
    authority.settle(
        second,
        &proto::Response::Prepared(proto::Preparation::default()),
    );
    {
        let state = authority.state.lock().unwrap();
        assert!(state.file_lifecycles.is_empty());
        assert!(state.reserved.is_empty());
        assert_eq!(state.reserved_bytes, 0);
    }

    let present_path = target.join("present");
    let mut present = prepare(&present_path);
    let settlement = authority.authorize(&mut present, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Prepared(proto::Preparation {
            partial_size: Some(0),
            has_candidates: false,
        }),
    );
    let state = authority.state.lock().unwrap();
    assert!(state
        .file_lifecycles
        .contains_key(&(path_bytes(&present_path), [1; 16])));
    assert_eq!(state.reserved_bytes, 4);
}

#[test]
fn older_observation_does_not_release_newer_real_reservation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        4,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((
            generate_results_key(EnrollmentId::random()).unwrap(),
            results_recipient().1,
        )),
    )
    .unwrap();
    let path = target.join("shared");
    let mut observation = prepare_request(&path);
    let Request::Prepare {
        create_if_missing, ..
    } = &mut observation
    else {
        unreachable!()
    };
    *create_if_missing = false;

    let older = authority.authorize(&mut observation, false).unwrap();
    let mut real = prepare_request(&path);
    let newer = authority.authorize(&mut real, false).unwrap();
    authority.settle(
        older,
        &proto::Response::Prepared(proto::Preparation::default()),
    );

    {
        let state = authority.state.lock().unwrap();
        let reservation = state.reserved.get(&(path_bytes(&path), [1; 16])).unwrap();
        assert_eq!(reservation.retained, Some(4));
        assert!(reservation.observations.is_empty());
        assert_eq!(state.reserved_bytes, 4);
    }
    let mut another = prepare_request(&target.join("another"));
    let error = authority.authorize(&mut another, false).unwrap_err();
    assert!(error
        .to_string()
        .contains("signed grant total-byte limit exceeded"));
    authority.settle(
        newer,
        &proto::Response::Prepared(proto::Preparation::default()),
    );
}

#[test]
fn results_count_directories_as_an_ordinary_copy_does() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(&root).unwrap();
    for (placement, root_counted) in [
        (DestinationPlacement::DirectoryContents, false),
        (DestinationPlacement::ExactPath, true),
    ] {
        let _ = fs::remove_dir_all(root.join("target"));
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let authority = test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            placement,
            RootExistence::Any,
            Some((key, policy)),
        )
        .unwrap();
        let mut reader = start_results(&authority, secret);
        for path in [root.join("target"), root.join("target/sub")] {
            let mut mkdir = apply(Op::Mkdir {
                path: path_bytes(&path),
                mode: 0o755,
                condition: proto::TargetCondition::Any,
            });
            let settlement = authority.authorize(&mut mkdir, false).unwrap();
            fs::create_dir(&path).unwrap();
            authority.settle(
                settlement,
                &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
            );
        }
        let results = finish_results(&authority, &mut reader);
        // The directory a copy goes into is neither counted nor listed; a
        // copied directory at an exact path is both counted and listed.
        assert_eq!(
            results.totals.directories_created,
            1 + u64::from(root_counted),
            "{placement:?}"
        );
        let created = |path: &[u8]| {
            (
                "create_directory".to_owned(),
                path.to_vec(),
                "succeeded".to_owned(),
            )
        };
        let mut expected = vec![created(b"sub")];
        if root_counted {
            expected.insert(0, created(b""));
        }
        assert_eq!(results.changes(), expected, "{placement:?}");
    }
}

#[test]
fn a_small_file_batch_with_links_reports_each_failed_write() {
    // Files with more than one link are published with their identities;
    // a file that failed is neither written nor this copy's own.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let written = target.join("written");
    let failed = target.join("failed");
    fs::create_dir_all(&target).unwrap();
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    let mut reader = start_results(&authority, secret);
    let put = |path: &Path| proto::SmallPut {
        path: path_bytes(path),
        copy_id: [7; 16],
        data: b"new".to_vec(),
        hash: crate::fsops::content_digest(b"new"),
        meta: plain_meta(),
        flags: 0,
        inplace: false,
        condition: proto::TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    };
    let mut batch = Request::PutSmallBatch(vec![put(&written), put(&failed)]);
    let settlement = authority.authorize(&mut batch, false).unwrap();
    fs::write(&written, b"new").unwrap();
    authority.settle(
        settlement,
        &proto::Response::PublishedBatch(vec![
            Ok(Some((1, 2))),
            Err(proto::WireError {
                message: "No space left on device".into(),
                io_kind: Some(proto::WireIoKind::NoSpace),
                raw_os_error: Some(28),
                condition_not_met: false,
            }),
        ]),
    );
    assert!(authority.created_by_this_grant(&path_bytes(&written)));
    // Another process may create it now; keeping existing files must not
    // let a later write replace that one.
    assert!(!authority.created_by_this_grant(&path_bytes(&failed)));
    let results = finish_results(&authority, &mut reader);
    assert_eq!(
        (results.totals.files_transferred, results.totals.failed),
        (1, 1)
    );
    assert!(results.has("transfer_file", b"written", "succeeded"));
    assert!(results.has("transfer_file", b"failed", "failed"));
}

#[test]
fn results_list_each_settled_change_in_ordinary_form() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    // Exercise a raw byte name where the filesystem allows one.
    let copied_name = if crate::test_support::filesystem_accepts_non_utf8_names() {
        vec![b'c', b'o', b'p', 0xff]
    } else {
        b"copied".to_vec()
    };
    let copied = target.join(OsString::from_vec(copied_name.clone()));
    let failed = target.join("failed");
    let removed = target.join("removed");
    fs::create_dir_all(&target).unwrap();
    fs::write(&removed, b"old").unwrap();

    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    let put = |path: &Path| proto::SmallPut {
        path: path_bytes(path),
        copy_id: [7; 16],
        data: b"new".to_vec(),
        hash: crate::fsops::content_digest(b"new"),
        meta: plain_meta(),
        flags: 0,
        inplace: false,
        condition: proto::TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    };
    let mut batch = Request::PutSmallBatch(vec![put(&copied), put(&failed)]);
    let settlement = authority.authorize(&mut batch, false).unwrap();
    fs::write(&copied, b"new").unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![
            Ok(proto::Applied::Done),
            Err("executor rejected it".into()),
        ]),
    );
    let mut delete = apply(Op::Unlink {
        path: path_bytes(&removed),
    });
    let settlement = authority.authorize(&mut delete, false).unwrap();
    fs::remove_file(&removed).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    assert!(authority
        .authorize(&mut prepare_request(&root.join("outside")), false)
        .is_err());

    let results = finish_results(&authority, &mut reader);
    let mut late = prepare_request(&target.join("late"));
    assert!(authority.authorize(&mut late, false).is_err());
    assert_eq!(results.totals.refused, 1);
    assert_eq!(results.totals.failed, 1);
    assert_eq!(results.totals.files_transferred, 1);
    assert_eq!(results.totals.deletions_completed, 1);
    assert!(results.has("transfer_file", &copied_name, "succeeded"));
    assert!(results.has("delete", b"removed", "succeeded"));
    // The receiver does not look up what kind of name it removed.
    let deletion = results
        .records
        .iter()
        .find(|record| record["action"] == "delete")
        .unwrap();
    assert!(deletion.get("kind").is_none(), "{deletion}");
    let failure = results
        .records
        .iter()
        .find(|record| record["dst"]["value"] == "failed")
        .unwrap();
    assert_eq!(failure["disposition"], "failed");
    assert_eq!(failure["class"], "io");
    assert_eq!(failure["message"], "executor rejected it");
}

/// A metadata change the receiver declines to make in place is not a
/// failure: the copy replaces the file, and the results report that
/// replacement as the file's transfer, and nothing as failed.
#[test]
fn results_report_a_declined_metadata_change_as_the_replacement() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let linked = target.join("linked");
    let small = target.join("small");
    fs::create_dir_all(&target).unwrap();
    fs::write(&linked, b"same").unwrap();
    fs::write(&small, b"new").unwrap();
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    let declined = || proto::WireError {
        message: "must be replaced to change its metadata".into(),
        io_kind: Some(proto::WireIoKind::ReplaceRequired(
            proto::ReplaceReason::OtherNames,
        )),
        raw_os_error: None,
        condition_not_met: false,
    };

    // A metadata repair the receiver declines, then the replacement.
    let identity = fs::metadata(&linked).unwrap();
    let mut repair = apply(Op::SetFileMetaIfSame {
        path: path_bytes(&linked),
        meta: plain_meta(),
        flags: proto::flags::RECEIVER_MODE,
        condition: proto::TargetCondition::Matches {
            dev: identity.dev(),
            ino: identity.ino(),
        },
    });
    let settlement = authority.authorize(&mut repair, false).unwrap();
    authority.settle(settlement, &proto::Response::Applied(vec![Err(declined())]));
    let mut prepare = prepare_request(&linked);
    let settlement = authority.authorize(&mut prepare, false).unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    let mut finalize = finalize_request(&linked, proto::TargetCondition::Any);
    let settlement = authority.authorize(&mut finalize, false).unwrap();
    authority.settle(settlement, &proto::Response::Ok);

    // A small file that matched but whose metadata the receiver would not
    // change in place, then its replacement.
    let block = authority.rules.copy.limits.hash_block_bytes;
    let mut hash = Request::HashExistingBatch {
        block,
        files: vec![existing_read(&small, 3)],
        batch: 0,
        check_only: false,
    };
    let settlement = authority.authorize(&mut hash, false).unwrap();
    let response = authority.test_ops().handle(&hash);
    authority.settle(settlement, &response);
    let proto::Response::ExistingHashes(mut existing) = response else {
        panic!("unexpected hash response {response:?}")
    };
    let existing = existing.remove(0).unwrap();
    let mut matched = small_patch(&small, 3, block, vec![], b"new");
    matched.basis = existing.fingerprint;
    let mut patch = Request::PatchSmallBatch(vec![matched]);
    let settlement = authority.authorize(&mut patch, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::PatchedBatch(vec![Err(proto::SmallPatchError {
            error: declined(),
            matched: true,
            stale_condition: false,
            written: false,
        })]),
    );
    let mut put = small_put(&small);
    let settlement = authority.authorize(&mut put, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );

    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.failed, 0, "{:?}", results.records);
    assert_eq!(results.totals.files_transferred, 2, "{:?}", results.records);
    assert!(results.has("transfer_file", b"linked", "succeeded"));
    assert!(results.has("transfer_file", b"small", "succeeded"));
    assert!(
        !results.changes().iter().any(|(_, _, d)| d == "failed"),
        "{:?}",
        results.records
    );
    assert!(
        !results
            .records
            .iter()
            .any(|record| record["type"] == "error"),
        "{:?}",
        results.records
    );
}

/// A patch that may only keep its file holds no room for a new one, and when
/// it fails the results list nothing: nothing was to be written, and the
/// sender compares the file again and reports what it finds.
#[test]
fn a_patch_that_may_only_keep_its_file_reserves_and_reports_no_publication() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    for name in ["same", "changed"] {
        fs::write(target.join(name), b"old").unwrap();
    }
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    let mut ops = authority.test_ops();
    let block = authority.rules.copy.limits.hash_block_bytes;
    let files = ["same", "changed"].map(|name| existing_read(&target.join(name), 3));
    let hash = Request::HashExistingBatch {
        block,
        files: files.to_vec(),
        batch: 1,
        check_only: true,
    };
    let response = execute_authorized(&authority, &mut ops, hash);
    let proto::Response::ExistingHashes(existing) = response else {
        panic!("unexpected hash response {response:?}")
    };
    fs::write(target.join("changed"), b"new, and longer").unwrap();
    let patches = ["same", "changed"]
        .into_iter()
        .zip(existing)
        .map(|(name, existing)| {
            let existing = existing.unwrap();
            let reuse = existing.hashes.iter().copied().map(Some).collect();
            let mut patch = small_patch(&target.join(name), 3, block, reuse, b"");
            patch.basis = existing.fingerprint;
            patch.keep_only = true;
            patch
        })
        .collect();
    let mut request = Request::PatchSmallBatch(patches);
    let settlement = authority.authorize(&mut request, false).unwrap();
    assert!(authority.state.lock().unwrap().reserved.is_empty());
    let response = ops.handle(&request);
    let proto::Response::PatchedBatch(outcomes) = &response else {
        panic!("unexpected patch response {response:?}")
    };
    assert!(outcomes[0].as_ref().unwrap().kept.is_some());
    assert!(outcomes[1].as_ref().unwrap_err().retried());
    authority.settle(settlement, &response);
    assert!(authority.state.lock().unwrap().reserved.is_empty());
    assert_eq!(
        fs::read(target.join("changed")).unwrap(),
        b"new, and longer"
    );

    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.failed, 0, "{:?}", results.records);
    assert_eq!(results.totals.files_transferred, 0, "{:?}", results.records);
    assert!(
        !results.changes().iter().any(|(_, _, d)| d == "failed"),
        "{:?}",
        results.records
    );
}

/// A patch marked to only keep its file but not describing it whole is
/// refused and listed, whether it carries a change, in one piece or several,
/// or leaves blocks out.
#[test]
fn a_patch_that_may_only_keep_its_file_is_refused_with_a_change() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("file"), b"old").unwrap();
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    let block = authority.rules.copy.limits.hash_block_bytes;
    let mut changes = small_patch(&target.join("file"), 3, block, vec![None], b"new");
    changes.keep_only = true;
    let batch = Request::PatchSmallBatch(vec![changes.clone()]);
    changes.data.clear();
    let mut short = changes.clone();
    short.reuse.clear();
    short.basis = Some(proto::FileFingerprint {
        dev: 1,
        ino: 1,
        len: 3,
        ctime: 0,
        ctime_nsec: 0,
    });
    let short = Request::PatchSmallBatch(vec![short]);
    let begin = Request::PatchBegin {
        patch: Box::new(changes),
        data_len: 3,
        compared_in: 1,
    };
    for mut request in [batch, short, begin] {
        assert!(authority.authorize(&mut request, false).is_err());
    }
    assert_eq!(fs::read(target.join("file")).unwrap(), b"old");
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.refused, 3, "{:?}", results.records);
}

/// Only a grant says which hash a restricted receiver checks a file for, and
/// it does so when it finalizes the file. A sender's own is refused on every
/// form of a small file, and so is a batch of hashes to check.
#[test]
fn a_sender_chooses_no_expected_hash_at_a_restricted_receiver() {
    use crate::hashing::{Digest, ExpectedHashes, HashAlgorithm};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let file = target.join("file");
    fs::write(&file, b"old").unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let block = authority.rules.copy.limits.hash_block_bytes;
    let algorithm = HashAlgorithm::Sha256;
    let digest = Digest::from_hash(algorithm, &algorithm.hash(b"new"));
    let expected = ExpectedHashes::Single(digest);

    let Request::PutSmallBatch(mut puts) = small_put(&file) else {
        unreachable!()
    };
    authority
        .authorize(&mut Request::PutSmallBatch(puts.clone()), false)
        .unwrap();
    puts[0].expected_hash = Some(expected.clone());
    let mut patch = small_patch(&file, 3, block, vec![None], b"new");
    patch.expected_hash = Some(expected.clone());
    let batch = Request::PatchSmallBatch(vec![patch.clone()]);
    patch.data.clear();
    let begin = Request::PatchBegin {
        patch: Box::new(patch),
        data_len: 3,
        compared_in: 1,
    };
    let check = Request::ValidateDigestBatch(vec![(path_bytes(&file), expected)]);
    for mut request in [Request::PutSmallBatch(puts), batch, begin, check] {
        assert!(
            authority.authorize(&mut request, false).is_err(),
            "{request:?}"
        );
    }
}

#[test]
fn unfinished_in_place_files_are_reported_failed() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let image = target.join("image");
    fs::create_dir_all(&target).unwrap();
    let in_place = |finished: bool| {
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let authority = test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::InPlaceNew,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
            Some((key, policy)),
        )
        .unwrap();
        let mut reader = start_results(&authority, secret);
        let mut prepare = Request::Prepare {
            path: path_bytes(&image),
            size: 4,
            inplace: true,
            copy_id: [1; 16],
            mode: 0o600,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        };
        let settlement = authority.authorize(&mut prepare, false).unwrap();
        fs::write(&image, b"half").unwrap();
        authority.settle(settlement, &proto::Response::Ok);
        let mut write = Request::WriteRange {
            path: path_bytes(&image),
            inplace: true,
            copy_id: [1; 16],
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(b"ha"),
            data: b"ha".to_vec().into(),
        };
        let settlement = authority.authorize(&mut write, false).unwrap();
        authority.settle(settlement, &proto::Response::Ok);
        if finished {
            let mut finalize = Request::Finalize {
                earlier_partials: false,
                expected_hash: None,
                path: path_bytes(&image),
                inplace: true,
                copy_id: [1; 16],
                meta: plain_meta(),
                flags: 0,
                scanned: crate::proto::ScannedDestination::Unknown,
                condition: proto::TargetCondition::Any,
            };
            let settlement = authority.authorize(&mut finalize, false).unwrap();
            authority.settle(settlement, &proto::Response::Ok);
            // A published file is no longer tracked.
            assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
        }
        finish_results(&authority, &mut reader)
    };

    // Without a final step the file is reported unfinished.
    let results = in_place(false);
    assert_eq!(results.totals.failed, 1);
    assert_eq!(results.totals.files_transferred, 0);
    assert_eq!(
        results.records[0]["message"], "syq: image: the file was not finished",
        "{:?}",
        results.records
    );
    assert_eq!(results.records[1]["message"], "the file was not finished");
    assert!(results.has("transfer_file", b"image", "failed"));

    // With it, the same file is published once.
    let results = in_place(true);
    assert_eq!(results.totals.failed, 0);
    assert_eq!(results.totals.files_transferred, 1);
    assert_eq!(
        results.changes(),
        [(
            "transfer_file".to_owned(),
            b"image".to_vec(),
            "succeeded".to_owned()
        )]
    );
}

#[test]
fn refused_preparations_leave_nothing_behind() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let (secret, policy) = results_recipient();
    let authority = existence_authority_with_results(&root, &policy, 60_000);
    let mut reader = start_results(&authority, secret);
    // A coordinator can ask for any number of files the grant refuses.
    for index in 0..100 {
        let mut prepare = Request::Prepare {
            path: path_bytes(&target.join(format!("large-{index}"))),
            size: 1 << 20,
            inplace: false,
            copy_id: [1; 16],
            mode: 0o600,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        };
        let error = authority.authorize(&mut prepare, false).unwrap_err();
        assert!(
            format!("{error:#}").contains("per-file byte limit"),
            "{error:#}"
        );
    }
    assert!(authority.state.lock().unwrap().file_lifecycles.is_empty());
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.refused, 100);
    assert_eq!(results.changes().len(), 100);
}

#[test]
fn a_refused_write_to_an_unfinished_file_lists_it_once() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let image = target.join("image");
    fs::create_dir_all(&target).unwrap();
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceNew,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    let mut reader = start_results(&authority, secret);
    let mut prepare = Request::Prepare {
        path: path_bytes(&image),
        size: 4,
        inplace: true,
        copy_id: [1; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    };
    let settlement = authority.authorize(&mut prepare, false).unwrap();
    fs::write(&image, b"half").unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    // A write past the grant's per-file limit is refused.
    let mut write = Request::WriteRange {
        path: path_bytes(&image),
        inplace: true,
        copy_id: [1; 16],
        attempt: 0,
        off: 1023,
        hash: crate::fsops::content_digest(b"ha"),
        data: b"ha".to_vec().into(),
    };
    let error = authority.authorize(&mut write, false).unwrap_err();
    assert!(format!("{error:#}").contains("per-file"), "{error:#}");
    let results = finish_results(&authority, &mut reader);
    assert_eq!((results.totals.refused, results.totals.failed), (1, 0));
    // Once, as refused, and not again as unfinished.
    assert_eq!(
        results.changes(),
        [(
            "transfer_file".to_owned(),
            b"image".to_vec(),
            "failed".to_owned()
        )],
        "{:?}",
        results.records
    );
    let errors: Vec<_> = results
        .records
        .iter()
        .filter(|record| record["type"] == "error")
        .collect();
    assert_eq!(errors.len(), 1, "{:?}", results.records);
    assert_eq!(errors[0]["class"], "safety_limit");
}

#[test]
fn in_place_final_step_honors_the_fingerprint_the_receiver_takes_after_the_writes() {
    // Without -p the final step carries RECEIVER_MODE: the authority chooses
    // the mode and binds its approval to the file's identity and ctime as
    // they are then, after the data was written. The receiver must check
    // that against the file as it is now, not as it was when it opened it
    // before the writes. Both a new and an existing destination, which is
    // replaced through a stage.
    for existing in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        let image = target.join("image");
        fs::create_dir_all(&target).unwrap();
        if existing {
            fs::write(&image, b"an older and longer version").unwrap();
        }
        let authority = test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::InPlaceNew,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
            None,
        )
        .unwrap();
        // The receiver works beneath the root the authority holds.
        let mut receiver = authority.test_ops();
        let copy_id = [7; 16];
        let mut run = |mut request: Request| {
            let settlement = authority.authorize(&mut request, false).unwrap();
            let response = receiver.handle_in_place(&mut request);
            authority.settle(settlement, &response);
            response
        };
        let prepared = run(Request::Prepare {
            path: path_bytes(&image),
            size: 8,
            inplace: true,
            copy_id,
            mode: 0o644,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        });
        assert!(
            matches!(prepared, proto::Response::Prepared(_)),
            "{existing}: {prepared:?}"
        );
        let written = run(Request::WriteRange {
            path: path_bytes(&image),
            inplace: true,
            copy_id,
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(b"contents"),
            data: b"contents".to_vec().into(),
        });
        assert!(
            matches!(written, proto::Response::Ok),
            "{existing}: {written:?}"
        );
        let finalized = run(Request::Finalize {
            earlier_partials: false,
            expected_hash: None,
            path: path_bytes(&image),
            inplace: true,
            copy_id,
            meta: plain_meta(),
            flags: proto::flags::RECEIVER_MODE,
            scanned: crate::proto::ScannedDestination::Unknown,
            condition: proto::TargetCondition::Any,
        });
        assert!(
            matches!(
                finalized,
                proto::Response::Ok | proto::Response::Published { .. }
            ),
            "{existing}: {finalized:?}"
        );
        assert_eq!(fs::read(&image).unwrap(), b"contents", "{existing}");
    }
}

#[test]
fn restricted_executor_honors_creation_conditions() {
    use proto::TargetCondition::{Absent, Any, Matches};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let file = target.join("file");
    let dir = target.join("dir");
    let link = target.join("link");
    let fresh = target.join("fresh");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&file, b"keep").unwrap();
    std::os::unix::fs::symlink("file", &link).unwrap();
    let mut receiver = crate::fsops::FsOps::test_restricted(&root);
    let identity = |path: &Path| {
        let metadata = fs::symlink_metadata(path).unwrap();
        Matches {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    };
    let mut run = |op: Op| match receiver.handle(&Request::Apply { ops: vec![op] }) {
        proto::Response::Applied(mut results) => results.remove(0).err(),
        other => panic!("unexpected response {other:?}"),
    };
    let with = |op: Op, condition| match op {
        Op::Mkdir { path, mode, .. } => Op::Mkdir {
            path,
            mode,
            condition,
        },
        Op::Symlink { path, target, .. } => Op::Symlink {
            path,
            target,
            condition,
            meta: Default::default(),
            flags: 0,
        },
        other => other,
    };

    // No-replace creation never removes what is there.
    assert!(run(with(mkdir(&file), Absent)).is_some());
    assert!(run(with(symlink_op(&file), Absent)).is_some());
    assert!(run(with(mkdir(&dir), Absent)).is_some());
    assert_eq!(fs::read(&file).unwrap(), b"keep");
    assert!(run(with(mkdir(&fresh), Absent)).is_none());
    assert!(fresh.is_dir());

    // Matched replacement requires the observed object and its type.
    assert!(run(with(symlink_op(&link), Matches { dev: 1, ino: 1 })).is_some());
    assert!(run(with(symlink_op(&file), identity(&file))).is_some());
    assert_eq!(fs::read(&file).unwrap(), b"keep");
    assert!(run(with(symlink_op(&link), identity(&link))).is_none());
    assert!(run(with(mkdir(&file), identity(&file))).is_some());
    assert!(run(with(mkdir(&dir), identity(&dir))).is_none());

    // The unconditioned form keeps the ordinary replace behavior.
    assert!(run(with(symlink_op(&file), Any)).is_none());
    assert!(file.is_symlink());
}

#[test]
fn new_directory_placement_root_must_be_created_as_a_directory() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let target = root.join("target");
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryAsChild,
        RootExistence::New,
    )
    .unwrap();
    let mut as_file = finalize_request(&target, Any);
    assert!(authority.authorize(&mut as_file, false).is_err());
    let mut as_small_file = small_put(&target);
    assert!(authority.authorize(&mut as_small_file, false).is_err());
    let mut as_link = apply(symlink_op(&target));
    assert!(authority.authorize(&mut as_link, false).is_err());
    let mut as_directory = apply(mkdir(&target));
    authority.authorize(&mut as_directory, false).unwrap();
    assert_eq!(op_condition(&as_directory), Absent);
}

#[test]
fn in_place_publication_honors_every_existing_object_policy() {
    // In place, the receiver writes only a file it creates; anything else
    // at the name is staged and published under the existing-object policy,
    // as without the option. So every policy the receiver enforces combines
    // with it.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let inplace = |existing, placement, root_existence| {
        test_authority_with_existence(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::InPlaceNew,
            existing,
            placement,
            root_existence,
        )
    };
    for existing in [
        ExistingDestinationPolicy::Skip,
        ExistingDestinationPolicy::MustExist,
        ExistingDestinationPolicy::Replace,
    ] {
        inplace(
            existing,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
        )
        .unwrap();
    }
    inplace(
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::New,
    )
    .unwrap();
    inplace(
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::New,
    )
    .unwrap();

    // The coordinator accepts the same combinations before signing. The
    // rsync-shaped parser already makes --inplace and --ignore-existing
    // conflict.
    let mut args = Args::try_parse_from([
        "syq rsync",
        "-r",
        "--inplace",
        "host-a:source",
        "host-b:/backup",
    ])
    .unwrap();
    args.normalize();
    validate_restricted_args(&args).unwrap();
    args.native.placement = Placement::As;
    args.native.target_existence = Existence::New;
    validate_restricted_args(&args).unwrap();
    args.native.target_existence = Existence::Any;
    args.existing = true;
    validate_restricted_args(&args).unwrap();
}

#[test]
fn signed_root_existence_is_checked_at_redemption_and_forced_on_creation() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let target = root.join("target");
    let replace = ExistingDestinationPolicy::Replace;

    // A root that must be new is refused when present, and otherwise may
    // only be created without replacement; afterwards it is this grant's.
    fs::create_dir(&target).unwrap();
    assert!(existence_authority(
        &root,
        replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::New,
    )
    .is_err());
    fs::remove_dir(&target).unwrap();
    let authority = existence_authority(
        &root,
        replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::New,
    )
    .unwrap();
    let mut create_root = apply(mkdir(&target));
    let settlement = authority.authorize(&mut create_root, false).unwrap();
    assert_eq!(op_condition(&create_root), Absent);
    fs::create_dir(&target).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
    );
    let mut revisit_root = apply(mkdir(&target));
    authority.authorize(&mut revisit_root, false).unwrap();
    assert_eq!(op_condition(&revisit_root), Any);
    authority
        .authorize(&mut prepare_request(&target.join("child")), false)
        .unwrap();
    let mut child = finalize_request(&target.join("child"), Any);
    authority.authorize(&mut child, false).unwrap();
    assert_eq!(finalize_condition(&child), Any);

    // A root that must exist needs the object, and a directory whenever
    // the placement puts names inside it.
    fs::remove_dir(&target).unwrap();
    assert!(existence_authority(
        &root,
        replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Existing,
    )
    .is_err());
    fs::write(&target, b"file").unwrap();
    assert!(existence_authority(
        &root,
        replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Existing,
    )
    .is_err());
    existence_authority(
        &root,
        replace,
        DestinationPlacement::ExactPath,
        RootExistence::Existing,
    )
    .unwrap();
    fs::remove_file(&target).unwrap();
    fs::create_dir(&target).unwrap();
    existence_authority(
        &root,
        replace,
        DestinationPlacement::DirectoryAsChild,
        RootExistence::Existing,
    )
    .unwrap();
}

#[test]
fn grant_distinguishes_receiver_modes_from_source_permission_preservation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let metadata = |flags| Request::Apply {
        ops: vec![Op::SetMeta {
            path: target.clone(),
            meta: proto::Meta {
                inode_metadata: None,
                mode: 0o640,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags,
            condition: proto::TargetCondition::Any,
            directory: false,
        }],
    };

    let receiver_modes = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut receiver_mode = metadata(proto::flags::RECEIVER_MODE);
    receiver_modes.authorize(&mut receiver_mode, false).unwrap();
    let mut source_mode = metadata(proto::flags::MODE);
    assert!(receiver_modes.authorize(&mut source_mode, false).is_err());
    let mut mixed = metadata(proto::flags::MODE_MASK);
    assert!(receiver_modes.authorize(&mut mixed, false).is_err());

    let mut source_modes = test_authority(&root, DeletionPolicy::Forbid, 1024);
    source_modes.rules.copy.options.preserve_permissions = true;
    source_modes.rules.copy.options.receiver_managed_modes = false;
    let mut source_mkdir = Request::Apply {
        ops: vec![Op::Mkdir {
            path: target.clone(),
            mode: 0o750,
            condition: proto::TargetCondition::Any,
        }],
    };
    source_modes.authorize(&mut source_mkdir, false).unwrap();
    let Request::Apply { ops, .. } = source_mkdir else {
        unreachable!()
    };
    assert!(matches!(ops[0], Op::Mkdir { mode: 0o750, .. }));
    let mut source_mode = metadata(proto::flags::MODE);
    source_modes.authorize(&mut source_mode, false).unwrap();
    let mut receiver_mode = metadata(proto::flags::RECEIVER_MODE);
    assert!(source_modes.authorize(&mut receiver_mode, false).is_err());
}

#[test]
fn explicit_ownership_flags_require_existing_grant_authority() {
    use proto::flags;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    for (attribute, required) in [
        (flags::OWNER, flags::REQUIRE_OWNER),
        (flags::GROUP, flags::REQUIRE_GROUP),
    ] {
        assert!(authority.check_flags(required, 0).is_err());
        assert!(authority.check_flags(attribute | required, 0).is_err());
    }
    authority.rules.copy.options.preserve_owner = true;
    authority
        .check_flags(flags::OWNER | flags::REQUIRE_OWNER, 0)
        .unwrap();
    assert!(authority
        .check_flags(flags::GROUP | flags::REQUIRE_GROUP, 0)
        .is_err());
    authority.rules.copy.options.preserve_group = true;
    authority
        .check_flags(flags::GROUP | flags::REQUIRE_GROUP, 0)
        .unwrap();
    assert!(authority.check_flags(flags::REQUIRE_GROUP, 0).is_err());
}

/// The mode the kernel gives a new directory or file in `parent` created
/// with `mode`, from a sibling made that way.
fn created_mode(parent: &Path, mode: u32, directory: bool) -> u32 {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let sibling = parent.join(format!("expected-{mode:o}-{directory}"));
    if directory {
        std::fs::DirBuilder::new()
            .mode(mode)
            .create(&sibling)
            .unwrap();
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&sibling)
            .unwrap();
    }
    let created = fs::metadata(&sibling).unwrap().mode() & 0o7777;
    if directory {
        fs::remove_dir(&sibling).unwrap();
    } else {
        fs::remove_file(&sibling).unwrap();
    }
    created
}

#[test]
fn receiver_chosen_modes_keep_existing_objects_and_limit_new_ones() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let existing_directory = target.join("existing-dir");
    let new_directory = target.join("new-dir");
    fs::create_dir_all(&existing_directory).unwrap();
    fs::set_permissions(&existing_directory, fs::Permissions::from_mode(0o500)).unwrap();
    let new_directory_mode = created_mode(&target, 0o777, true);
    let new_file_mode = created_mode(&target, 0o777, false);
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    authority.rules.copy.options.widen_dirs = DirectoryWidening::Rsync;
    let mut ops = authority.test_ops();
    let path = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let applied = |response: proto::Response| matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok));

    // The sender's special bits never reach a directory it creates, and
    // an existing directory is left alone.
    let mkdir = |path: &Path| Op::Mkdir {
        path: path.as_os_str().as_bytes().to_vec(),
        mode: 0o7777,
        condition: proto::TargetCondition::Any,
    };
    assert!(applied(execute_authorized(
        &authority,
        &mut ops,
        Request::Apply {
            ops: vec![mkdir(&existing_directory), mkdir(&new_directory)],
        },
    )));
    assert_eq!(
        fs::metadata(&existing_directory).unwrap().mode() & 0o7777,
        0o500
    );
    assert_eq!(
        fs::metadata(&new_directory).unwrap().mode() & 0o7777,
        new_directory_mode
    );

    // A directory the receiver widened gets back the mode it had; one it
    // did not create private keeps its mode, whatever the proposal.
    let observed = fs::metadata(&existing_directory).unwrap();
    let response = execute_authorized(
        &authority,
        &mut ops,
        Request::WidenDirectories {
            access: 0o300,
            remember: true,
            directories: vec![(
                path(&existing_directory),
                proto::TargetCondition::Matches {
                    dev: observed.dev(),
                    ino: observed.ino(),
                },
            )],
        },
    );
    assert!(
        matches!(response, proto::Response::WidenedDirectories(ref outcomes)
        if outcomes.len() == 1 && outcomes[0].is_ok()),
        "{response:?}"
    );
    let receiver_meta = |path: &Path| Op::SetMeta {
        path: path.as_os_str().as_bytes().to_vec(),
        meta: proto::Meta {
            inode_metadata: None,
            mode: 0o7777,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: proto::flags::RECEIVER_MODE,
        condition: proto::TargetCondition::Any,
        directory: false,
    };
    assert!(applied(execute_authorized(
        &authority,
        &mut ops,
        Request::Apply {
            ops: vec![
                receiver_meta(&existing_directory),
                receiver_meta(&new_directory),
            ],
        },
    )));
    assert_eq!(
        fs::metadata(&existing_directory).unwrap().mode() & 0o7777,
        0o500
    );
    assert_eq!(
        fs::metadata(&new_directory).unwrap().mode() & 0o7777,
        new_directory_mode
    );

    // A file published over a regular file takes its mode, special bits
    // included; a new one takes the proposal's permission bits as
    // creating it limits them.
    let existing_file = target.join("existing-file");
    let setuid_file = target.join("setuid-file");
    let new_file = target.join("new-file");
    fs::write(&existing_file, b"old").unwrap();
    fs::set_permissions(&existing_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&setuid_file, b"old").unwrap();
    fs::set_permissions(&setuid_file, fs::Permissions::from_mode(0o4750)).unwrap();
    let put = |path: &Path| proto::SmallPut {
        path: path.as_os_str().as_bytes().to_vec(),
        copy_id: [1; 16],
        data: b"new".to_vec(),
        hash: crate::fsops::content_digest(b"new"),
        meta: proto::Meta {
            inode_metadata: None,
            mode: 0o7777,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: proto::flags::RECEIVER_MODE,
        inplace: false,
        condition: proto::TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    };
    let mut files =
        Request::PutSmallBatch(vec![put(&existing_file), put(&setuid_file), put(&new_file)]);
    let settlement = authority.authorize(&mut files, false).unwrap();
    let Request::PutSmallBatch(puts) = &files else {
        unreachable!()
    };
    // The authority leaves the choice to the receiver.
    assert!(puts.iter().all(|put| {
        (put.meta.mode, put.flags, put.condition)
            == (
                0o7777,
                proto::flags::RECEIVER_MODE,
                proto::TargetCondition::Any,
            )
    }));
    let response = ops.handle(&files);
    authority.settle(settlement, &response);
    assert!(applied(response));
    for (file, mode) in [
        (&existing_file, 0o600),
        (&setuid_file, 0o4750),
        (&new_file, new_file_mode),
    ] {
        assert_eq!(fs::read(file).unwrap(), b"new");
        assert_eq!(
            fs::metadata(file).unwrap().mode() & 0o7777,
            mode,
            "{file:?}"
        );
    }
}

#[test]
fn receiver_chosen_mode_opens_a_private_directory_with_its_inherited_setgid() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o2755)).unwrap();
    // Linux propagates a parent's setgid bit to new directories; BSD-derived
    // kernels (macOS) inherit the group without the bit.
    let inherited_setgid = if cfg!(target_os = "linux") { 0o2000 } else { 0 };
    let opened = created_mode(&root, 0o777, true);
    assert_eq!(opened & 0o2000, inherited_setgid);
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut ops = authority.test_ops();
    let response = execute_authorized(
        &authority,
        &mut ops,
        apply(Op::Mkdir {
            path: path_bytes(&target),
            mode: 0o700,
            condition: proto::TargetCondition::Any,
        }),
    );
    assert!(
        matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
        "{response:?}"
    );
    assert_eq!(
        fs::metadata(&target).unwrap().mode() & 0o7777,
        0o700 | inherited_setgid
    );
    let receiver_meta = || {
        apply(Op::SetMeta {
            path: path_bytes(&target),
            meta: proto::Meta {
                inode_metadata: None,
                // None of these source-proposed special bits are trusted.
                mode: 0o7777,
                ..plain_meta()
            },
            flags: proto::flags::RECEIVER_MODE,
            condition: proto::TargetCondition::Any,
            directory: false,
        })
    };
    // Another connection did not create it, so its mode stays.
    let response = execute_authorized(&authority, &mut authority.test_ops(), receiver_meta());
    assert!(
        matches!(response, proto::Response::Applied(_)),
        "{response:?}"
    );
    assert_eq!(
        fs::metadata(&target).unwrap().mode() & 0o7777,
        0o700 | inherited_setgid
    );
    // The connection that created it private gives it its creation mode.
    let response = execute_authorized(&authority, &mut ops, receiver_meta());
    assert!(
        matches!(response, proto::Response::Applied(ref errors) if errors.iter().all(Result::is_ok)),
        "{response:?}"
    );
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, opened);
}

#[test]
fn signed_hash_block_and_response_bounds_are_enforced() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, DEFAULT_MAX_BYTES);
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let request = |block, len| Request::HashBlocks {
        off: 0,
        path: target.clone(),
        source: None,
        which: proto::Which::Final,
        copy_id: [0; 16],
        block,
        len,
        attempt: 0,
    };

    let mut valid = request(4 << 20, 8 << 20);
    authority.authorize(&mut valid, false).unwrap();
    for block in [0, 1, 8 << 20] {
        let mut altered = request(block, 8 << 20);
        assert!(authority.authorize(&mut altered, false).is_err());
    }

    authority.rules.copy.limits.hash_block_bytes = proto::MIN_HASH_BLOCK_BYTES;
    let excessive_entries = proto::MAX_FRAME as u64 / 32 + 1;
    let mut excessive = request(
        proto::MIN_HASH_BLOCK_BYTES,
        excessive_entries * proto::MIN_HASH_BLOCK_BYTES,
    );
    assert_eq!(
        authority
            .authorize(&mut excessive, false)
            .unwrap_err()
            .to_string(),
        "hash response would exceed protocol limits"
    );
}

#[test]
fn command_restricted_validation_accepts_a_bandwidth_limit() {
    let mut args = Args::try_parse_from(["syq", "source", "destination"]).unwrap();
    args.normalize();
    args.transfer.bwlimit_bytes = 1024;
    validate_restricted_args(&args).unwrap();
}

#[test]
fn ordinary_helper_selection_does_not_change_the_restricted_grant() {
    let mut args = Args::try_parse_from(["syq", "source", "destination"]).unwrap();
    args.normalize();
    args.syq_path = Some("/tmp/development-syq".to_owned());
    validate_restricted_args(&args).unwrap();
    args.syq_path = None;
    args.no_bootstrap = true;
    validate_restricted_args(&args).unwrap();
}

/// The receiver accepts an unencrypted listener only when the signed
/// command asks for one.
#[test]
fn authority_accepts_an_unencrypted_listener_only_when_signed() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let listener = || Request::TcpListen {
        send_rate: None,
        key: None,
        token: vec![8; 16],
        port_lo: 47_600,
        port_hi: 47_699,
        congestion_control: None,
    };
    let encrypted = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let error = encrypted.authorize(&mut listener(), true).unwrap_err();
    assert!(
        format!("{error:#}").contains("unless the approved command passes --no-tcp-encryption"),
        "{error:#}"
    );
    let mut plain = test_authority(&root, DeletionPolicy::Forbid, 1024);
    plain.rules.transport = crate::delegation::DataPermission::Unencrypted;
    plain.authorize(&mut listener(), true).unwrap();
    // An encrypted listener is still fine, and the token is still checked.
    let mut plain = test_authority(&root, DeletionPolicy::Forbid, 1024);
    plain.rules.transport = crate::delegation::DataPermission::Unencrypted;
    let mut short_token = listener();
    if let Request::TcpListen { token, .. } = &mut short_token {
        token.pop();
    }
    assert!(plain.authorize(&mut short_token, true).is_err());
}

#[test]
fn authority_binds_one_encrypted_listener_and_known_metadata_flags() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut listener = Request::TcpListen {
        send_rate: None,
        key: Some(vec![7; crate::tcp_records::KEY_LEN]),
        token: vec![8; 16],
        port_lo: 47_600,
        port_hi: 47_699,
        congestion_control: None,
    };
    authority.authorize(&mut listener, true).unwrap();
    assert!(authority.authorize(&mut listener, true).is_err());
    assert!(authority.control_is_open());
    authority.close_control();
    assert!(!authority.control_is_open());

    let wrong_range = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut listener = Request::TcpListen {
        send_rate: None,
        key: Some(vec![7; crate::tcp_records::KEY_LEN]),
        token: vec![8; 16],
        port_lo: 1,
        port_hi: 2,
        congestion_control: None,
    };
    assert!(wrong_range.authorize(&mut listener, true).is_err());

    let congestion_override = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut listener = Request::TcpListen {
        send_rate: None,
        key: Some(vec![7; crate::tcp_records::KEY_LEN]),
        token: vec![8; 16],
        port_lo: 47_600,
        port_hi: 47_699,
        congestion_control: Some("reno".into()),
    };
    assert!(congestion_override.authorize(&mut listener, true).is_err());

    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let mut metadata = Request::Apply {
        ops: vec![Op::SetMeta {
            path: target,
            meta: proto::Meta {
                inode_metadata: None,
                mode: 0,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags: 0x80,
            condition: proto::TargetCondition::Any,
            directory: false,
        }],
    };
    assert!(wrong_range.authorize(&mut metadata, false).is_err());
}

#[test]
fn receiver_rejects_descriptor_copy_operations() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    for operation in [
        crate::descriptor_copy::Operation::Open {
            entry: 1,
            dry_run: false,
            only_new: false,
            only_existing: false,
            path: path_bytes(&root.join("file")),
            write: true,
            follow: false,
            root: None,
            placement: Default::default(),
            metadata: Default::default(),
            source_meta: None,
            settings: Default::default(),
        },
        crate::descriptor_copy::Operation::Finish { entry: 1, size: 0 },
        crate::descriptor_copy::Operation::Abort(vec![1]),
        crate::descriptor_copy::Operation::Batch {
            abort: vec![1],
            items: Vec::new(),
        },
    ] {
        let mut request = Request::DescriptorCopy(operation);
        assert!(authority.authorize(&mut request, true).is_err());
        assert!(!request.allowed_on_source_worker());
    }
    let mut rebind = Request::BindStream(None);
    assert!(authority.authorize(&mut rebind, true).is_err());
    assert!(!rebind.allowed_on_source_worker());
}

#[test]
fn receiver_enforces_authorized_hashing_and_supplies_omitted_expectation() {
    use crate::hashing::{CopyHashing, Digest, HashAlgorithm, HashPolicy};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let target = root.join("target");
    fs::write(&target, b"data").unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let policy = HashPolicy {
        algorithm: HashAlgorithm::Xxh3,
        transfer_integrity: false,
        transfer_hash_type: None,
    };
    let expected = Digest::hash_bytes(HashAlgorithm::Sha256, b"data");
    authority.rules.hashing = CopyHashing {
        policy,
        expected_hash: Some(expected.clone()),
    };
    let mut accepted = Request::ConfigureHashing(policy);
    authority.authorize(&mut accepted, false).unwrap();
    let mut changed = Request::ConfigureHashing(HashPolicy {
        transfer_integrity: true,
        transfer_hash_type: None,
        ..policy
    });
    assert!(authority.authorize(&mut changed, false).is_err());
    let mut finish = Request::FinishBasis {
        expected_hash: None,
        path: path_bytes(&target),
        copy_id: [1; 16],
        meta: plain_meta(),
        flags: 0,
        condition: proto::TargetCondition::Any,
    };
    authority.authorize(&mut finish, false).unwrap();
    assert!(
        matches!(finish, Request::FinishBasis { expected_hash: Some(ref value), .. } if *value == crate::hashing::ExpectedHashes::Single(expected))
    );
    assert!(authority.authorize(&mut small_put(&target), false).is_err());
}

/// A grant that allows no changes, a preview, never lets
/// the receiver create a file to learn whom its files show. Once the
/// destination's results have ended, the request is refused.
#[test]
fn grants_that_allow_no_changes_create_no_owner_probe() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    for case in ["preview", "after results ended", "copy"] {
        let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
        match case {
            "preview" => authority.rules.copy.options.dry_run = true,
            "after results ended" => authority.state.lock().unwrap().results_closing = true,
            _ => {}
        }
        let mut request = Request::NewFileOwner {
            path: path_bytes(&target),
            probe: true,
            check_link_counts: true,
        };
        let authorized = authority.authorize(&mut request, false);
        if case == "after results ended" {
            assert!(authorized.is_err());
            continue;
        }
        authorized.unwrap();
        let Request::NewFileOwner { probe, .. } = request else {
            unreachable!()
        };
        assert_eq!(probe, case == "copy", "{case}");
        let _distrusted = crate::fsops::distrust_owners_for_test();
        let before = crate::rooted::probes_for_test();
        let response = authority.test_ops().handle(&request);
        assert!(
            matches!(response, proto::Response::NewFileOwner(_)),
            "{case}: {response:?}"
        );
        if case != "copy" {
            assert_eq!(crate::rooted::probes_for_test(), before, "{case}");
        }
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0, "{case}");
    }
}

#[test]
fn signed_read_only_modes_reject_every_destination_mutation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    authority.rules.copy.options.dry_run = true;
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let mut mutation = Request::Apply {
        ops: vec![Op::Mkdir {
            path: target.clone(),
            mode: 0o700,
            condition: proto::TargetCondition::Absent,
        }],
    };
    assert!(authority.authorize(&mut mutation, false).is_err());

    let mut small = Request::PutSmallBatch(vec![proto::SmallPut {
        path: target.clone(),
        copy_id: [1; 16],
        data: vec![0],
        hash: [0; 32],
        meta: proto::Meta {
            inode_metadata: None,
            mode: 0o600,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: 0,
        inplace: false,
        condition: proto::TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    }]);
    assert!(authority.authorize(&mut small, false).is_err());

    // Previews never widen, so a read-only grant needs no authority for it.
    let existing = fs::metadata(&root).unwrap();
    let mut widen = Request::WidenDirectories {
        access: 0o700,
        directories: vec![(
            path_bytes(&root),
            proto::TargetCondition::Matches {
                dev: existing.dev(),
                ino: existing.ino(),
            },
        )],
        remember: true,
    };
    assert!(authority.authorize(&mut widen, false).is_err());

    let mut observation = Request::StatMany {
        paths: vec![target],
        sources: None,
        follow: false,
    };
    authority.authorize(&mut observation, false).unwrap();
}

#[test]
fn directory_as_child_scope_does_not_authorize_unrelated_siblings() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let allowed = root.join("target/source").as_os_str().as_bytes().to_vec();
    authority.rules.copy.mutation_scopes = vec![
        MutationScope {
            path: target.clone(),
            descendants: false,
        },
        MutationScope {
            path: allowed,
            descendants: true,
        },
    ];
    let mut request = Request::Apply {
        ops: vec![Op::Mkdir {
            path: root
                .join("target/unrelated")
                .as_os_str()
                .as_bytes()
                .to_vec(),
            mode: 0o700,
            condition: proto::TargetCondition::Absent,
        }],
    };
    assert!(authority.authorize(&mut request, false).is_err());

    let mut observe_container = Request::StatMany {
        paths: vec![target],
        sources: None,
        follow: false,
    };
    authority.authorize(&mut observe_container, false).unwrap();
}

#[test]
fn forbidden_deletion_keeps_the_unfiltered_scan_but_refuses_removals() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority_with_policy(
        &root,
        DeletionPolicy::Forbid,
        16,
        FilterPolicy {
            ignore: vec!["ignored/".into()],
            destination_roots: Vec::new(),
            delete_excluded: true,
        },
        PublicationPolicy::AtomicStaged,
    );
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let mut unfiltered_scan = Request::Scan {
        root: target,
        source: None,
        follow_root: false,
        ignore: Vec::new(),
        report_ignored: true,
    };
    authority.authorize(&mut unfiltered_scan, false).unwrap();
    let ignored = root
        .join("target/ignored/file")
        .as_os_str()
        .as_bytes()
        .to_vec();
    let mut delete = Request::Apply {
        ops: vec![Op::Unlink { path: ignored }],
    };
    assert!(authority.authorize(&mut delete, false).is_err());
}

#[test]
fn preparation_and_seeding_are_charged_against_the_byte_ceiling() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    // The helper grant allows 16 bytes in total and per file.
    let authority = test_authority(&root, DeletionPolicy::Forbid, 16);
    let prepare = |name: &str, size| Request::Prepare {
        path: root
            .join("target")
            .join(name)
            .as_os_str()
            .as_bytes()
            .to_vec(),
        size,
        inplace: false,
        copy_id: [1; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    };
    authority.authorize(&mut prepare("a", 10), false).unwrap();
    // A second file would take the aggregate past the ceiling.
    assert!(authority.authorize(&mut prepare("b", 10), false).is_err());
    // Re-preparing the same file at the same or a larger size charges only
    // the difference; a retry never double counts.
    authority.authorize(&mut prepare("a", 10), false).unwrap();
    authority.authorize(&mut prepare("a", 14), false).unwrap();
    assert!(authority.authorize(&mut prepare("b", 3), false).is_err());
    authority.authorize(&mut prepare("b", 2), false).unwrap();
    let mut seed = Request::SeedBasis {
        final_ranges: None,
        path: root.join("target/b").as_os_str().as_bytes().to_vec(),
        copy_id: [1; 16],
        len: 3,
        block: proto::MIN_HASH_BLOCK_BYTES,
        attempt: 0,
        clone_final: false,
    };
    assert!(authority.authorize(&mut seed, false).is_err());

    // An empty file is declared at zero length and can be published.
    authority
        .authorize(&mut prepare("empty", 0), false)
        .unwrap();
    let mut publish_empty = Request::Finalize {
        earlier_partials: false,
        expected_hash: None,
        path: root.join("target/empty").as_os_str().as_bytes().to_vec(),
        inplace: false,
        copy_id: [1; 16],
        meta: proto::Meta {
            inode_metadata: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: 0,
        scanned: crate::proto::ScannedDestination::Unknown,
        condition: proto::TargetCondition::Any,
    };
    authority.authorize(&mut publish_empty, false).unwrap();
    // A file this receiver does not hold for the grant cannot be published.
    let mut publish_foreign = Request::Finalize {
        earlier_partials: false,
        expected_hash: None,
        path: root.join("target/foreign").as_os_str().as_bytes().to_vec(),
        inplace: false,
        copy_id: [9; 16],
        meta: proto::Meta {
            inode_metadata: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: 0,
        scanned: crate::proto::ScannedDestination::Unknown,
        condition: proto::TargetCondition::Any,
    };
    let settlement = authority.authorize(&mut publish_foreign, false).unwrap();
    let response = authority.test_ops().handle(&publish_foreign);
    authority.settle(settlement, &response);
    assert!(
        matches!(response, proto::Response::EndpointError(ref error)
            if error.as_str().contains("is not open in this receiver")),
        "{response:?}"
    );
    assert!(!root.join("target/foreign").exists());
}

/// The entry limit counts the changes a copy makes, each time it makes
/// one, and nothing it only looks at: scans and lookups of the destination
/// count nothing, and a refused request counts nothing either.
#[test]
fn changes_count_against_the_entry_ceiling_and_lookups_do_not() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    // The helper grant allows eight entries.
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let target = root.join("target");
    let path = |name: &str| target.join(name).as_os_str().as_bytes().to_vec();
    for _ in 0..20 {
        let mut scan = Request::Scan {
            root: target.as_os_str().as_bytes().to_vec(),
            source: None,
            follow_root: false,
            ignore: Vec::new(),
            report_ignored: false,
        };
        authority.authorize(&mut scan, false).unwrap();
        let mut stat = Request::StatMany {
            paths: (0..10)
                .map(|index| path(&format!("look-{index}")))
                .collect(),
            sources: None,
            follow: false,
        };
        authority.authorize(&mut stat, false).unwrap();
    }
    let mkdirs = |names: &[&str]| Request::Apply {
        ops: names
            .iter()
            .map(|name| Op::Mkdir {
                path: path(name),
                mode: 0o755,
                condition: proto::TargetCondition::Any,
            })
            .collect(),
    };
    authority
        .authorize(&mut mkdirs(&["a", "b", "c", "d", "e", "f"]), false)
        .unwrap();
    // A request that would go past the limit is refused whole, and counts
    // nothing; the same directory made again counts again.
    assert!(authority
        .authorize(&mut mkdirs(&["g", "h", "i"]), false)
        .is_err());
    authority
        .authorize(&mut mkdirs(&["a", "g"]), false)
        .unwrap();
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        8
    );
    assert!(authority.authorize(&mut mkdirs(&["h"]), false).is_err());
}

#[test]
fn worker_authorizations_use_128_or_a_smaller_resource_limit() {
    let source = Location::parse("host-a:source").unwrap();
    // A worker count fixed for a benchmark leaves the approval's ceiling
    // alone.
    for (setting, expected) in [
        (None, 128),
        (Some("--resource-limits=workers=3"), 3),
        (Some("--resource-limits=workers=1000"), 128),
        (Some("--performance-tuning=workers=32"), 128),
        (Some("--performance-tuning=workers=128"), 128),
    ] {
        let mut argv: Vec<_> = [
            "cp", "--from", "host-a", "source", "--to", "host-b", "--as", "/backup",
        ]
        .map(std::ffi::OsString::from)
        .into();
        argv.extend(setting.map(std::ffi::OsString::from));
        let args = Args::parse_args(&argv).unwrap();
        validate_restricted_args(&args).unwrap();
        let grant = copy_operation(&args, std::slice::from_ref(&source), b"/backup").unwrap();
        let copy = grant;
        assert_eq!(copy.limits.max_connections, expected);
    }
    let args = Args::parse_args(
        &[
            "cp",
            "--from",
            "host-a",
            "source",
            "--to",
            "host-b",
            "--as",
            "/backup",
            "--performance-tuning=workers=129",
        ]
        .map(std::ffi::OsString::from),
    )
    .unwrap();
    assert!(validate_restricted_args(&args).is_err());
}

#[test]
fn receiver_admission_keeps_each_authorizations_worker_allowance() {
    let temporary = crate::test_support::tempdir().unwrap();
    for workers in [2, 32, 64, 128] {
        let mut authority = test_authority(temporary.path(), DeletionPolicy::Forbid, 1024);
        authority.rules.copy.limits.max_connections = workers;
        for _ in 0..workers {
            authority.acquire_connection().unwrap();
        }
        assert!(authority.acquire_connection().is_err());
        authority.release_connection();
        authority.acquire_connection().unwrap();
        assert!(authority.acquire_connection().is_err());
    }
}

#[test]
fn ceiling_ranges_are_checked_before_any_enrollment_side_effect() {
    let parse = |options: &[&str]| {
        let mut argv = vec!["syq rsync", "-r"];
        argv.extend_from_slice(options);
        argv.extend_from_slice(&["host-a:source", "host-b:/backup"]);
        let mut args = Args::try_parse_from(argv).unwrap();
        args.normalize();
        args
    };
    // validate_restricted_args runs first in prepare_transfer, before
    // the enrollment lookup or installation.
    let mut args = parse(&[]);
    validate_restricted_args(&args).unwrap();
    args.receiver.max_entries = Some(0);
    assert!(validate_restricted_args(&args).is_err());
    args.receiver.max_entries = Some(delegation::MAX_ENTRIES + 1);
    assert!(validate_restricted_args(&args).is_err());
    let mut args = parse(&[]);
    args.receiver.max_bytes = Some(0);
    assert!(validate_restricted_args(&args).is_err());
    validate_restricted_args(&parse(&["--delete"])).unwrap();
    validate_restricted_args(&parse(&["--delete", "--max-delete", "0"])).unwrap();
    // Selection options and size limits act as for an ordinary copy.
    for options in [
        &["--min-size", "1"][..],
        &["--delete", "--max-size", "3M"],
        &["--files-from", "list"],
    ] {
        validate_restricted_args(&parse(options)).unwrap();
    }

    // A zero deletion budget signs a grant that forbids deletion outright.
    let source = Location::parse("host-a:source").unwrap();
    let grant = copy_operation(
        &parse(&["--delete", "--max-delete", "0"]),
        std::slice::from_ref(&source),
        b"/backup",
    )
    .unwrap();
    let copy = &grant;
    assert_eq!(copy.policy.deletion, DeletionPolicy::Forbid);
    assert_eq!(copy.limits.max_deletions, 0);
}

/// Options that work on ordinary routes work on restricted ones too:
/// `--pscope` selects which local connections are kept, and `--max-size 0`
/// copies only empty files, so its grant admits no file data at all.
#[test]
fn restricted_routes_accept_a_persistence_scope_and_a_zero_size_limit() {
    let parse = |options: &[&str]| {
        let mut argv = vec!["syq", "-r"];
        argv.extend_from_slice(options);
        argv.extend_from_slice(&["host-a:source", "host-b:/backup"]);
        let mut args = Args::try_parse_from(argv).unwrap();
        args.normalize();
        args
    };
    let mut scoped = parse(&[]);
    scoped.pscope = Some(PathBuf::from("/tmp/scope"));
    scoped.route.pscope_explicit = true;
    validate_restricted_args(&scoped).unwrap();
    let empty_only = parse(&["--max-size", "0"]);
    validate_restricted_args(&empty_only).unwrap();
    let copy = copy_operation(
        &empty_only,
        &[Location::parse("host-a:source").unwrap()],
        b"/backup",
    )
    .unwrap();
    assert_eq!(copy.limits.max_file_bytes, 0);
    delegation::validate_rules(&mut DestinationRules::for_test(copy)).unwrap();
}

#[test]
fn receivers_refuse_root_and_effective_capabilities() {
    assert!(privilege::privileged(0, 0));
    // CAP_DAC_OVERRIDE alone lets a process write any file.
    assert!(privilege::privileged(1000, 1 << 1));
    assert!(!privilege::privileged(1000, 0));
    let status = "Name:\tsyq\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n";
    assert_eq!(
        privilege::parse_effective_capabilities(status),
        Some(0x1ff_ffff_ffff)
    );
    let ordinary = "Name:\tsyq\nCapEff:\t0000000000000000\n";
    assert_eq!(privilege::parse_effective_capabilities(ordinary), Some(0));
    assert_eq!(
        privilege::parse_effective_capabilities("Name:\tsyq\n"),
        None
    );
    // The refusal points to the alternatives, and to removing a root
    // enrollment only when there is one.
    let fresh = privilege::privileged_receiver_message(None);
    assert!(fresh.contains("--coordinate-at local"), "{fresh}");
    assert!(fresh.contains("--peer-auth broker"), "{fresh}");
    assert!(!fresh.contains("revoke"), "{fresh}");
    let existing = privilege::privileged_receiver_message(Some("0123abcd"));
    assert!(
        existing.ends_with("serves only downloads, and `syq receiver revoke 0123abcd` removes it"),
        "{existing}"
    );
}

#[test]
fn preview_explains_the_restricted_key_before_offering_enrollment_or_broader_access() {
    let account = "alice@nas:2222";
    let direct = preview_setup_error(account, false).to_string();
    let setup = "syq receiver enroll alice@nas:2222";
    let (explanation, alternative) = direct.split_once(setup).unwrap();
    assert!(explanation.contains("Restricted copying is not set up for alice@nas:2222"));
    assert!(explanation.contains("SSH key that can only start syq's receiver"));
    assert!(!explanation.contains("--peer-auth"));
    assert!(alternative.contains("--peer-auth broker"));
    assert!(alternative.contains("full SSH access to the destination account"));

    let delegated = preview_setup_error(account, true).to_string();
    assert!(delegated.contains(setup));
    assert!(delegated.contains("on the machine approving this copy"));
    assert!(!delegated.contains("--peer-auth"));
}

/// Only a receiver that reads may run as root: a destination's and a
/// coordinating source's are refused, as admission applies it to the rules a
/// directive yields.
#[test]
fn only_reading_receivers_may_run_privileged() {
    use crate::directive::Role;
    assert!(!privilege::refuses_privileged(&Role::Source));
    assert!(privilege::refuses_privileged(&Role::Destination));
    let peer = crate::directive::Peer {
        enrollment: EnrollmentId::random(),
        generation: 1,
        account: "backup".into(),
        request: delegation::RequestId::test(1),
        destination: b"/archive".to_vec(),
        known_hosts: String::new(),
    };
    assert!(privilege::refuses_privileged(&Role::CoordinatingSource(
        peer
    )));
}

/// A copy that would write as root, or run a copy as root, is refused
/// before anything is set up: no login, no enrollment, no signature.
#[test]
fn a_root_writer_is_refused_before_enrolling() {
    use crate::directive::Role;
    for role in [
        Role::Destination,
        Role::CoordinatingSource(crate::directive::Peer {
            enrollment: EnrollmentId::random(),
            generation: 1,
            account: "backup".into(),
            request: delegation::RequestId::test(1),
            destination: b"/archive".to_vec(),
            known_hosts: String::new(),
        }),
    ] {
        let error = prepare_transfer(Issue {
            command: vec![b"cp".to_vec()],
            cwd: "/".into(),
            inputs: Default::default(),
            caps: None,
            // Nothing may resolve or dial this.
            host: "root-writer.invalid",
            port: None,
            login: "root",
            jump: None,
            agent: None,
            allow_enrollment: true,
            batch: true,
            results_key: None,
            role,
        })
        .err()
        .expect("root writer refused");
        assert!(
            format!("{error:#}").contains("do not write or run copies as root"),
            "{error:#}"
        );
    }
}

#[test]
fn native_comparison_block_size_sets_the_signed_receiver_limit() {
    let args = Args::parse_args(
        &[
            "cp",
            "--from",
            "host-a",
            "source",
            "--to",
            "host-b",
            "--as",
            "/backup",
            "--performance-tuning=comparison-block-size=64K,request-size=4M",
        ]
        .map(std::ffi::OsString::from),
    )
    .unwrap();
    let source = Location::parse("host-a:source").unwrap();
    let grant = copy_operation(&args, &[source], b"/backup").unwrap();
    let copy = grant;
    assert_eq!(copy.limits.hash_block_bytes, 64 << 10);
}

#[test]
fn explicit_ceilings_are_signed_and_deletion_defaults_to_the_entry_ceiling() {
    let source = Location::parse("host-a:source").unwrap();
    let parse = |options: &[&str]| {
        let mut argv = vec!["syq rsync", "-r"];
        argv.extend_from_slice(options);
        argv.extend_from_slice(&["host-a:source", "host-b:/backup"]);
        let mut args = Args::try_parse_from(argv).unwrap();
        args.normalize();
        args
    };

    // Defaults are the wide built-in ceilings, and a directive's 24-hour
    // validity and 7-day finish window.
    let default_args = parse(&[]);
    let default_copy =
        copy_operation(&default_args, std::slice::from_ref(&source), b"/backup").unwrap();
    assert_eq!(default_copy.limits.max_entries, DEFAULT_MAX_ENTRIES);
    assert_eq!(default_copy.limits.max_total_bytes, DEFAULT_MAX_BYTES);
    assert_eq!(default_copy.limits.max_file_bytes, DEFAULT_MAX_BYTES);
    let directive = test_directive(EnrollmentId::random(), 1, "backup");
    assert_eq!(
        directive.start_by - directive.not_before,
        crate::directive::VALIDITY_SECONDS
    );
    assert_eq!(
        directive.finish_by - directive.issued_at,
        FINISH_WINDOW_SECONDS
    );

    // Explicit ceilings land in the signed limits; the per-file bound
    // never exceeds the total, and the validity shrinks to the runtime.
    let mut ceilings = parse(&["--max-size", "3M"]);
    ceilings.receiver.max_entries = Some(12);
    ceilings.receiver.max_bytes = Some(2 << 20);
    let grant = copy_operation(&ceilings, std::slice::from_ref(&source), b"/backup").unwrap();
    let copy = &grant;
    assert_eq!(copy.limits.max_entries, 12);
    assert_eq!(copy.limits.max_total_bytes, 2 << 20);
    assert_eq!(copy.limits.max_file_bytes, 2 << 20);
    assert_eq!(
        directive.issued_at - directive.not_before,
        CLOCK_SKEW_SECONDS
    );

    // Without --max-delete, pruning may remove as many entries as the copy
    // may touch; a stated budget is capped by the entry ceiling so the
    // grant stays self-consistent.
    let mut unbounded = parse(&["--delete"]);
    unbounded.receiver.max_entries = Some(30);
    let grant = copy_operation(&unbounded, std::slice::from_ref(&source), b"/backup").unwrap();
    let copy = &grant;
    assert_eq!(copy.policy.deletion, DeletionPolicy::DeleteDestinationOnly);
    assert_eq!(copy.limits.max_deletions, 30);
    let mut bounded = parse(&["--delete", "--max-delete", "40"]);
    bounded.receiver.max_entries = Some(30);
    let grant = copy_operation(&bounded, std::slice::from_ref(&source), b"/backup").unwrap();
    let copy = &grant;
    assert_eq!(copy.policy.deletion, DeletionPolicy::DeleteDestinationOnly);
    assert_eq!(copy.limits.max_deletions, 30);
    // A read-only run plans no deletion, so it needs no budget.
    let preview = parse(&["--delete", "--dry-run"]);
    let grant = copy_operation(&preview, &[source], b"/backup").unwrap();
    let copy = &grant;
    assert_eq!(copy.policy.deletion, DeletionPolicy::Forbid);
}

#[test]
fn signed_scopes_distinguish_named_children_from_directory_contents() {
    let mut named_args =
        Args::try_parse_from(["syq rsync", "-r", "host-a:source", "host-b:/backup"]).unwrap();
    named_args.normalize();
    let named_source = Location::parse("host-a:source").unwrap();
    let named = copy_operation(&named_args, &[named_source], b"/backup").unwrap();
    assert_eq!(
        named.mutation_scopes,
        vec![
            MutationScope {
                path: b"/backup".to_vec(),
                descendants: false,
            },
            MutationScope {
                path: b"/backup/source".to_vec(),
                descendants: true,
            },
        ]
    );

    let mut contents_args =
        Args::try_parse_from(["syq rsync", "-r", "host-a:source/", "host-b:/backup"]).unwrap();
    contents_args.normalize();
    let contents_source = Location::parse("host-a:source/").unwrap();
    let contents = copy_operation(&contents_args, &[contents_source], b"/backup").unwrap();
    assert_eq!(
        contents.mutation_scopes,
        vec![MutationScope {
            path: b"/backup".to_vec(),
            descendants: true,
        }]
    );

    let mut nonrecursive_args =
        Args::try_parse_from(["syq rsync", "host-a:file", "host-b:/backup"]).unwrap();
    nonrecursive_args.normalize();
    let file = Location::parse("host-a:file").unwrap();
    let nonrecursive = copy_operation(&nonrecursive_args, &[file], b"/backup").unwrap();
    assert!(nonrecursive
        .mutation_scopes
        .iter()
        .all(|scope| !scope.descendants));
}

#[test]
fn rooted_scan_and_hash_never_follow_a_payload_symlink() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let outside = temporary.path().join("outside");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(target.join("inside"), b"inside").unwrap();
    fs::write(outside.join("secret"), b"secret").unwrap();
    symlink(&outside, target.join("escape")).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);

    let mut scan = Request::Scan {
        root: target.as_os_str().as_bytes().to_vec(),
        source: None,
        follow_root: false,
        ignore: Vec::new(),
        report_ignored: false,
    };
    authority.authorize(&mut scan, true).unwrap();
    // The receiver scans beneath the root the authority holds.
    let ops = authority.test_ops();
    let (scan_root, relative) = ops
        .destination_scan_root(target.as_os_str().as_bytes())
        .unwrap()
        .unwrap();
    let mut entries = Vec::new();
    crate::scan::scan_descriptor(
        scan_root,
        &relative,
        None,
        false,
        false,
        &[],
        false,
        &mut |batch| {
            entries.extend(batch);
            Ok(())
        },
        &mut |_| Ok(()),
        &mut |_| {},
    )
    .unwrap();
    assert!(entries.iter().any(|entry| entry.path == b"inside"));
    assert!(entries
        .iter()
        .any(|entry| { entry.path == b"escape" && entry.kind == proto::Kind::Symlink }));
    assert!(!entries.iter().any(|entry| entry.path == b"escape/secret"));

    let response = authority.test_ops().handle(&Request::HashBlocks {
        off: 0,
        path: target.join("escape").as_os_str().as_bytes().to_vec(),
        source: None,
        which: proto::Which::Final,
        copy_id: [0; 16],
        block: 4096,
        len: 1,
        attempt: 0,
    });
    assert!(matches!(response, proto::Response::EndpointError(_)));
    assert_eq!(fs::metadata(outside.join("secret")).unwrap().len(), 6);
}

#[test]
fn restricted_destinations_never_register_snapshot_directories() {
    let args = Args::parse_args(
        &[
            "cp",
            "--from",
            "first",
            "src",
            "--to",
            "second",
            "--into",
            "today",
            "--link-dest=yesterday",
        ]
        .map(std::ffi::OsString::from),
    )
    .unwrap();
    assert!(validate_restricted_args(&args)
        .unwrap_err()
        .to_string()
        .contains("--link-dest"));

    // The receiver checks the request independently of command validation.
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = test_authority(temporary.path(), DeletionPolicy::Forbid, 1024);
    let mut request = Request::RegisterSnapshots(proto::SnapshotRegistration {
        directories: vec![b"yesterday".to_vec()],
        expand_home: true,
        follow: false,
        dedupe: false,
        prune: false,
    });
    assert!(request.control_only());
    assert!(authority.authorize(&mut request, true).is_err());
}

#[test]
fn restricted_authority_rejects_caller_source_registration() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut request = Request::RegisterSourceRoots {
        base: proto::SourceRootBase::default(),
        selections: vec![proto::SourceRootSelection {
            path: root.as_os_str().as_bytes().to_vec(),
            follow_root: false,
        }],
        symlink_policy: proto::OperatorSymlinkPolicy::Refuse,
        shared_workers: 0,
        independent_handoff_workers: 0,
    };
    let error = authority.authorize(&mut request, true).unwrap_err();
    assert!(error
        .to_string()
        .contains("not valid on a root-confined receiver"));

    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session.register(fs::File::open(&root).unwrap()).unwrap();
    let source = proto::RegisteredPath::new(ticket.root_id(), Vec::new()).unwrap();
    let mut scan = Request::Scan {
        root: root.as_os_str().as_bytes().to_vec(),
        source: Some(source.clone()),
        follow_root: false,
        ignore: Vec::new(),
        report_ignored: false,
    };
    let error = authority.authorize(&mut scan, true).unwrap_err();
    assert!(error
        .to_string()
        .contains("source references are not valid"));

    for mut request in [
        Request::FileHash {
            path: root.join("file").as_os_str().as_bytes().to_vec(),
            source: Some(source.clone()),
        },
        Request::HashBlocks {
            off: 0,
            path: root.join("file").as_os_str().as_bytes().to_vec(),
            source: Some(source),
            which: proto::Which::Final,
            copy_id: [0; 16],
            block: proto::MIN_HASH_BLOCK_BYTES,
            len: 1,
            attempt: 0,
        },
    ] {
        let error = authority.authorize(&mut request, true).unwrap_err();
        assert!(error
            .to_string()
            .contains("source references are not valid"));
    }
}

/// A batch of file hashes names only files a single request could: one path
/// outside the grant, or one source reference, refuses it whole.
#[test]
fn a_batch_of_file_hashes_stays_within_the_grants_paths() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("file"), b"contents").unwrap();
    fs::write(root.join("outside"), b"secret").unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session.register(fs::File::open(&root).unwrap()).unwrap();
    let reference = proto::RegisteredPath::new(ticket.root_id(), Vec::new()).unwrap();
    let file = |path: &Path, source| proto::HashedFile {
        path: path_bytes(path),
        source,
    };
    let inside = || file(&target.join("file"), None);

    let mut allowed = Request::FileHashBatch(vec![inside(), inside()]);
    authority.authorize(&mut allowed, false).unwrap();
    let response = authority.test_ops().handle(&allowed);
    assert!(
        matches!(&response, proto::Response::FileHashBatch(hashes)
            if hashes.len() == 2 && hashes.iter().all(|hash| matches!(hash, Ok((8, _))))),
        "{response:?}"
    );
    for refused in [
        file(&root.join("outside"), None),
        file(&target.join("file"), Some(reference)),
    ] {
        let mut batch = Request::FileHashBatch(vec![inside(), refused]);
        assert!(authority.authorize(&mut batch, false).is_err(), "{batch:?}");
    }
    let long = vec![inside(); proto::MAX_HASHED_FILES + 1];
    let response = authority.test_ops().handle(&Request::FileHashBatch(long));
    assert!(
        matches!(response, proto::Response::EndpointError(_)),
        "{response:?}"
    );
}

#[test]
fn hardlinks_need_the_signed_option_and_keep_to_the_existing_object_policy() {
    use std::os::unix::fs::MetadataExt;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/source"), b"payload").unwrap();
    fs::write(root.join("target/existing"), b"existing").unwrap();
    fs::write(root.join("outside"), b"outside").unwrap();
    let link = |path: &str, source: &str| Request::Apply {
        ops: vec![Op::Hardlink {
            path: path_bytes(&root.join(path)),
            source: path_bytes(&root.join(source)),
            dev: 1,
            ino: 2,
            condition: proto::TargetCondition::Any,
        }],
    };
    let condition = |request: &Request| match request {
        Request::Apply { ops, .. } => match &ops[0] {
            Op::Hardlink { condition, .. } => *condition,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    let with_policy = |existing| {
        let mut authority = test_authority_with_existence(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            existing,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
        )
        .unwrap();
        authority.rules.copy.options.hardlinks = true;
        authority
    };

    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let error = authority
        .authorize(&mut link("target/new", "target/source"), false)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("hardlink creation is not authorized"),
        "{error:#}"
    );
    assert!(authority
        .check_flags(proto::flags::REPORT_IDENTITY, 0)
        .is_err());
    authority.rules.copy.options.hardlinks = true;
    authority
        .check_flags(proto::flags::REPORT_IDENTITY, 0)
        .unwrap();

    // Either name outside the signed scopes is refused.
    let replace = with_policy(ExistingDestinationPolicy::Replace);
    assert!(replace
        .authorize(&mut link("target/new", "outside"), false)
        .is_err());
    assert!(replace
        .authorize(&mut link("outside-link", "target/source"), false)
        .is_err());
    let mut request = link("target/existing", "target/source");
    replace.authorize(&mut request, false).unwrap();
    assert_eq!(condition(&request), proto::TargetCondition::Any);

    // Keeping existing entries: a new name only, never a replacement,
    // which the link itself refuses where the name exists.
    let keep = with_policy(ExistingDestinationPolicy::Skip);
    let mut request = link("target/existing", "target/source");
    keep.authorize(&mut request, false).unwrap();
    assert_eq!(condition(&request), proto::TargetCondition::Absent);
    let mut request = link("target/new", "target/source");
    keep.authorize(&mut request, false).unwrap();
    assert_eq!(condition(&request), proto::TargetCondition::Absent);

    // Changing existing entries only: the name observed, and nothing else.
    let update = with_policy(ExistingDestinationPolicy::MustExist);
    assert!(update
        .authorize(&mut link("target/new", "target/source"), false)
        .is_err());
    let mut request = link("target/existing", "target/source");
    update.authorize(&mut request, false).unwrap();
    let observed = fs::metadata(root.join("target/existing")).unwrap();
    assert_eq!(
        condition(&request),
        proto::TargetCondition::Matches {
            dev: observed.dev(),
            ino: observed.ino(),
        }
    );
}

/// A name already linked to its file changes nothing, so the results report
/// no change for it, as an ordinary copy reports it unchanged. The link is
/// held to that file: if the name changes before it runs, it fails, and the
/// results report that, rather than linking it again.
#[test]
fn a_name_already_linked_records_no_operation_unless_it_changes() {
    use std::os::unix::fs::MetadataExt;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/a"), b"shared").unwrap();
    fs::hard_link(root.join("target/a"), root.join("target/b")).unwrap();
    fs::write(root.join("target/c"), b"other").unwrap();
    let file = fs::metadata(root.join("target/a")).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    authority.rules.copy.options.hardlinks = true;
    authority.start_results(false).unwrap();
    let link = |name: &str, before: &dyn Fn()| {
        let mut request = Request::Apply {
            ops: vec![Op::Hardlink {
                path: path_bytes(&root.join("target").join(name)),
                source: path_bytes(&root.join("target/a")),
                dev: file.dev(),
                ino: file.ino(),
                condition: proto::TargetCondition::Any,
            }],
        };
        let settlement = authority.authorize(&mut request, false).unwrap();
        before();
        let Request::Apply { ops } = &request else {
            unreachable!()
        };
        let results = execute_ops(&authority, ops);
        authority.settle(settlement, &proto::Response::Applied(results));
        let totals = authority.results.lock().unwrap().as_ref().unwrap().totals();
        (totals.files_transferred, totals.failed)
    };
    assert_eq!(link("b", &|| ()), (0, 0));
    // The name is replaced by another file between the check and the link.
    let replace_b = || {
        fs::remove_file(root.join("target/b")).unwrap();
        fs::write(root.join("target/b"), b"someone else's").unwrap();
    };
    assert_eq!(link("b", &replace_b), (0, 1));
    assert_eq!(fs::read(root.join("target/b")).unwrap(), b"someone else's");
    assert_eq!(link("c", &|| ()), (1, 1));
    assert_eq!(
        fs::metadata(root.join("target/c")).unwrap().ino(),
        file.ino()
    );
}

#[test]
fn signed_grants_authorize_only_their_inode_metadata() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let everything = crate::inode_metadata::Selection {
        acls: true,
        xattrs: true,
        atimes: true,
        crtimes: true,
        open_noatime: true,
    };
    let configuration = |selection, sparse| Request::ConfigurePreservation {
        follows_rsync: false,
        own_links: false,
        skips_unmet_conditions: false,
        unchecked_keep: false,
        sparse,
        selection,
        destination: true,
    };
    let acl_meta = || {
        let mut meta = plain_meta();
        meta.inode_metadata = Some(Box::new(crate::inode_metadata::InodeMetadata {
            acls: Some(crate::inode_metadata::PosixAcls {
                access: None,
                default: None,
            }),
            ..Default::default()
        }));
        meta
    };
    let time_meta = || {
        let mut meta = plain_meta();
        meta.inode_metadata = Some(Box::new(crate::inode_metadata::InodeMetadata {
            atime: Some(crate::inode_metadata::Timestamp {
                seconds: 1,
                nanoseconds: 0,
            }),
            ..Default::default()
        }));
        meta
    };
    assert!(authority
        .authorize(&mut configuration(everything, true), true)
        .is_err());
    let error = authority
        .check_metadata(b"/unmapped", &acl_meta(), 0)
        .unwrap_err();
    assert!(
        error.to_string().contains("inode metadata not authorized"),
        "{error:#}"
    );
    assert!(authority
        .check_metadata(b"/unmapped", &time_meta(), 0)
        .is_err());

    authority.rules.copy.options.acls = true;
    authority.rules.copy.options.sparse = true;
    let acls_only = crate::inode_metadata::Selection {
        acls: true,
        ..Default::default()
    };
    authority
        .authorize(&mut configuration(acls_only, true), true)
        .unwrap();
    assert!(authority
        .authorize(&mut configuration(everything, true), true)
        .is_err());
    authority
        .check_metadata(b"/unmapped", &acl_meta(), 0)
        .unwrap();
    assert!(authority
        .check_metadata(b"/unmapped", &time_meta(), 0)
        .is_err());
    // The receiver's own creation rules are not the sender's to choose.
    let mut rsync_directories = Request::ConfigurePreservation {
        follows_rsync: true,
        own_links: false,
        skips_unmet_conditions: false,
        unchecked_keep: false,
        sparse: false,
        selection: acls_only,
        destination: true,
    };
    assert!(authority.authorize(&mut rsync_directories, true).is_err());
}

#[test]
fn signed_comparison_requests_enforce_scope_identity_and_bounds() {
    let tree = crate::test_support::tempdir().unwrap();
    let root = tree.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 16 << 20);
    let target = root.join("target").as_os_str().as_bytes().to_vec();
    let outside = tree.path().join("outside").as_os_str().as_bytes().to_vec();
    let id = [104; 16];
    let stage = |path, len| Request::StageBasis {
        path,
        copy_id: id,
        len,
        block: 4 << 20,
        allow_final: true,
        attempt: 0,
    };
    let hash = |path, off, len| Request::HashWindow {
        final_basis: true,
        path,
        copy_id: id,
        off,
        len,
        block: 4 << 20,
        attempt: 0,
    };
    let reuse = |path, copy_id, off, len| Request::ReuseComparedRange {
        path,
        copy_id,
        attempt: 0,
        off,
        len,
    };
    // Blocks reused past what the file declared, or into a file this
    // receiver does not hold, are refused as it writes them
    // (`fsops::stages`).
    assert!(authority
        .authorize(&mut stage(outside.clone(), 8 << 20), false)
        .is_err());
    assert!(authority
        .authorize(&mut stage(target.clone(), 17 << 20), false)
        .is_err());
    let mut allowed = stage(target.clone(), 8 << 20);
    authority.authorize(&mut allowed, false).unwrap();
    let mut allowed = hash(target.clone(), 0, 4 << 20);
    authority.authorize(&mut allowed, false).unwrap();
    for mut request in [
        hash(outside.clone(), 0, 4 << 20),
        hash(target.clone(), u64::MAX, 4 << 20),
        hash(target.clone(), 0, (64 << 20) + 1),
        reuse(outside, id, 0, 4 << 20),
        reuse(target.clone(), id, u64::MAX, 1),
        reuse(target.clone(), id, 0, 0),
    ] {
        assert!(
            authority.authorize(&mut request, false).is_err(),
            "{request:?}"
        );
    }
    let mut allowed = reuse(target.clone(), id, 0, 4 << 20);
    authority.authorize(&mut allowed, false).unwrap();
    // An in-place grant stages an existing file too, so it compares and
    // reuses blocks as a staged grant does.
    authority.rules.copy.policy.publication = PublicationPolicy::InPlaceNew;
    authority
        .authorize(&mut stage(target.clone(), 8 << 20), false)
        .unwrap();
    authority
        .authorize(&mut reuse(target, id, 0, 4 << 20), false)
        .unwrap();
}

fn existing_read(path: &Path, len: u64) -> proto::ExistingRead {
    proto::ExistingRead {
        path: path_bytes(path),
        len,
        condition: proto::TargetCondition::Any,
    }
}

fn small_patch(
    path: &Path,
    len: u64,
    block: u64,
    reuse: Vec<Option<proto::ContentDigest>>,
    data: &[u8],
) -> proto::SmallPatch {
    proto::SmallPatch {
        path: path_bytes(path),
        copy_id: [1; 16],
        len,
        block,
        reuse,
        data: data.to_vec(),
        hash: crate::fsops::content_digest(data),
        basis: None,
        meta: plain_meta(),
        flags: 0,
        unchanged_flags: 0,
        condition: proto::TargetCondition::Any,
        update_in_place: false,
        keep_only: false,
        expected_hash: None,
        replace: false,
    }
}

#[test]
fn grouped_comparison_keeps_and_patches_files_within_the_grant() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let same = target.join("same");
    let edited = target.join("edited");
    fs::create_dir_all(&target).unwrap();
    fs::write(&same, b"same").unwrap();
    fs::write(&edited, b"old!").unwrap();
    for path in [&same, &edited] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let same_inode = fs::metadata(&same).unwrap().ino();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let block = authority.rules.copy.limits.hash_block_bytes;

    let mut hash = Request::HashExistingBatch {
        block,
        files: vec![existing_read(&same, 4), existing_read(&edited, 4)],
        batch: 0,
        check_only: false,
    };
    let settlement = authority.authorize(&mut hash, false).unwrap();
    let response = authority.test_ops().handle(&hash);
    authority.settle(settlement, &response);
    let proto::Response::ExistingHashes(existing) = response else {
        panic!("unexpected hash response {response:?}")
    };
    let existing: Vec<_> = existing.into_iter().map(Result::unwrap).collect();

    // Unrestricted modes are proposed; the receiver keeps the existing ones.
    let receiver_mode = |mut patch: proto::SmallPatch, basis: &proto::ExistingHashes| {
        patch.basis = basis.fingerprint;
        patch.meta.mode = 0o7777;
        patch.flags = proto::flags::RECEIVER_MODE;
        patch.unchanged_flags = proto::flags::RECEIVER_MODE;
        patch
    };
    let mut patch = Request::PatchSmallBatch(vec![
        receiver_mode(
            small_patch(&same, 4, block, vec![Some(existing[0].hashes[0])], b""),
            &existing[0],
        ),
        receiver_mode(
            small_patch(&edited, 4, block, vec![None], b"new!"),
            &existing[1],
        ),
    ]);
    let settlement = authority.authorize(&mut patch, false).unwrap();
    let Request::PatchSmallBatch(patches) = &patch else {
        unreachable!()
    };
    for patch in patches {
        // The authority leaves the choice of mode to the receiver.
        assert_eq!(
            (patch.meta.mode, patch.flags, patch.unchanged_flags),
            (
                0o7777,
                proto::flags::RECEIVER_MODE,
                proto::flags::RECEIVER_MODE
            )
        );
        assert_eq!(patch.condition, proto::TargetCondition::Any);
    }
    {
        let state = authority.state.lock().unwrap();
        // Only the new data crossed the transport; both publications are
        // held until the reply says which file was kept.
        assert_eq!(
            authority
                .transferred_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            4
        );
        assert_eq!(state.reserved_bytes, 8);
    }
    let response = authority.test_ops().handle(&patch);
    authority.settle(settlement, &response);
    let proto::Response::PatchedBatch(patched) = response else {
        panic!("unexpected patch response {response:?}")
    };
    assert_eq!(
        patched,
        vec![
            Ok(proto::SmallPatched {
                kept: Some(Default::default()),
                identity: None,
                replaced: None
            }),
            Ok(proto::SmallPatched {
                kept: None,
                identity: None,
                replaced: None
            }),
        ]
    );
    assert_eq!(fs::metadata(&same).unwrap().ino(), same_inode);
    assert_eq!(fs::read(&edited).unwrap(), b"new!");
    for path in [&same, &edited] {
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, 0o640);
    }
    // The kept file released its hold; the published one keeps its size.
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 4);
}

/// Authorize, execute and settle `request` as the receiver's server does.
fn execute_authorized(
    authority: &RestrictedAuthority,
    ops: &mut crate::fsops::FsOps,
    mut request: Request,
) -> proto::Response {
    let mut settlement = authority.authorize(&mut request, false).unwrap();
    let response = settlement.execute(ops, |ops| ops.handle(&request));
    authority.settle(settlement, &response);
    response
}

/// Hash `paths` and patch each from every block it holds, with
/// receiver-managed modes and new times.
fn compare_and_keep(
    authority: &RestrictedAuthority,
    ops: &mut crate::fsops::FsOps,
    paths: &[&Path],
) -> Vec<std::result::Result<proto::SmallPatched, proto::SmallPatchError>> {
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let hash = Request::HashExistingBatch {
        block,
        files: paths.iter().map(|path| existing_read(path, 4)).collect(),
        batch: 0,
        check_only: false,
    };
    let proto::Response::ExistingHashes(existing) = execute_authorized(authority, ops, hash) else {
        panic!("unexpected hash response")
    };
    let patches = paths
        .iter()
        .zip(existing)
        .map(|(path, hashed)| {
            let hashed = hashed.unwrap();
            let mut patch = small_patch(path, 4, block, vec![Some(hashed.hashes[0])], b"");
            patch.basis = hashed.fingerprint;
            patch.meta.mtime = 1_600_000_000;
            patch.flags = proto::flags::RECEIVER_MODE | proto::flags::TIMES;
            patch.unchanged_flags = patch.flags;
            patch
        })
        .collect();
    match execute_authorized(authority, ops, Request::PatchSmallBatch(patches)) {
        proto::Response::PatchedBatch(results) => results,
        other => panic!("unexpected patch response {other:?}"),
    }
}

#[test]
fn a_linked_file_whose_times_change_is_replaced_name_by_name() {
    // A file with other names is never changed in place: each name whose
    // contents match gets a new file built from those contents, with the
    // times the copy sets, and the old file keeps its own. The receiver
    // says why it replaced each.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let (a, b) = (target.join("a"), target.join("b"));
    fs::create_dir_all(&target).unwrap();
    fs::write(&a, b"same").unwrap();
    fs::hard_link(&a, &b).unwrap();
    let before = fs::metadata(&a).unwrap();
    let authority = time_preserving_test_authority(&root);
    let mut ops = authority.test_ops();
    let replaced = || {
        Ok(proto::SmallPatched {
            kept: None,
            identity: None,
            replaced: Some(proto::ReplaceReason::OtherNames),
        })
    };
    let results = compare_and_keep(&authority, &mut ops, &[&a, &b]);
    assert_eq!(results, vec![replaced(), replaced()]);
    let inodes: Vec<_> = [&a, &b]
        .into_iter()
        .map(|path| {
            let metadata = fs::metadata(path).unwrap();
            assert_ne!(metadata.ino(), before.ino());
            assert_eq!(metadata.mtime(), 1_600_000_000);
            assert_eq!(fs::read(path).unwrap(), b"same");
            metadata.ino()
        })
        .collect();
    assert_ne!(inodes[0], inodes[1]);

    // Contents changed after they were hashed, under a condition that still
    // holds, fail as before: the file is neither kept nor stale.
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let hash = Request::HashExistingBatch {
        block,
        files: vec![existing_read(&a, 4)],
        batch: 0,
        check_only: false,
    };
    let proto::Response::ExistingHashes(mut existing) =
        execute_authorized(&authority, &mut ops, hash)
    else {
        panic!("unexpected hash response")
    };
    let hashed = existing.remove(0).unwrap();
    // A new change time shows that the file changed, as a fingerprint
    // would.
    std::thread::sleep(std::time::Duration::from_millis(50));
    fs::write(&a, b"SAME").unwrap();
    let mut patch = small_patch(&a, 4, block, vec![Some(hashed.hashes[0])], b"");
    patch.basis = hashed.fingerprint;
    patch.flags = proto::flags::RECEIVER_MODE;
    patch.unchanged_flags = patch.flags;
    let response = execute_authorized(&authority, &mut ops, Request::PatchSmallBatch(vec![patch]));
    assert!(
        matches!(
            &response,
            proto::Response::PatchedBatch(results) if matches!(
                results.as_slice(),
                [Err(proto::SmallPatchError {
                    matched: false,
                    stale_condition: false,
                    ..
                })]
            )
        ),
        "{response:?}"
    );
    assert_eq!(fs::read(&a).unwrap(), b"SAME");
}

#[test]
fn a_stale_patch_holds_no_bytes_and_leaves_its_record_to_the_retry() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let (a, b) = (target.join("a"), target.join("b"));
    fs::create_dir_all(&target).unwrap();
    fs::write(&a, b"same").unwrap();
    fs::hard_link(&a, &b).unwrap();
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let mut authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        8,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    authority.rules.copy.options.preserve_times = true;
    let mut reader = start_results(&authority, secret);
    let mut ops = authority.test_ops();
    let kept = Ok(proto::SmallPatched {
        kept: Some(proto::MetadataOutcome {
            changed: proto::flags::TIMES,
            kept: 0,
        }),
        identity: None,
        replaced: None,
    });
    // Both names are hashed, and the second is then replaced by another
    // file. A patch pinned to the file it hashed, as an exact destination
    // or an update-only grant pins it, is refused as stale for that name.
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let hash = Request::HashExistingBatch {
        block,
        files: vec![existing_read(&a, 4), existing_read(&b, 4)],
        batch: 0,
        check_only: false,
    };
    let proto::Response::ExistingHashes(existing) = execute_authorized(&authority, &mut ops, hash)
    else {
        panic!("unexpected hash response")
    };
    let replacement = target.join("replacement");
    fs::write(&replacement, b"same").unwrap();
    fs::rename(&replacement, &b).unwrap();
    let patches = [&a, &b]
        .into_iter()
        .zip(existing)
        .map(|(path, hashed)| {
            let hashed = hashed.unwrap();
            let fingerprint = hashed.fingerprint.unwrap();
            let mut patch = small_patch(path, 4, block, vec![Some(hashed.hashes[0])], b"");
            patch.basis = Some(fingerprint);
            patch.meta.mtime = 1_600_000_000;
            patch.flags = proto::flags::RECEIVER_MODE | proto::flags::TIMES;
            patch.unchanged_flags = patch.flags;
            patch.condition = proto::TargetCondition::Matches {
                dev: fingerprint.dev,
                ino: fingerprint.ino,
            };
            patch
        })
        .collect();
    let proto::Response::PatchedBatch(results) =
        execute_authorized(&authority, &mut ops, Request::PatchSmallBatch(patches))
    else {
        panic!("unexpected patch response")
    };
    assert_eq!(results[0], kept);
    assert!(
        matches!(
            &results[1],
            Err(proto::SmallPatchError {
                stale_condition: true,
                ..
            })
        ),
        "{:?}",
        results[1]
    );
    // Nothing was written for it, so it holds none of the grant's bytes.
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 0);
    assert_eq!(compare_and_keep(&authority, &mut ops, &[&b]), vec![kept]);
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 0);

    // Both names were kept, which lists no change, and nothing failed:
    // the stale attempt left its outcome to the retry.
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.failed, 0);
    assert_eq!(results.totals.files_transferred, 0);
    assert!(results.records.is_empty(), "{:?}", results.records);
}

#[test]
fn grouped_comparison_refuses_what_the_grant_does_not_authorize() {
    use crate::hashing::{CopyHashing, Digest, HashAlgorithm, HashPolicy};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let file = target.join("file");
    let outside = root.join("outside");
    fs::create_dir_all(&target).unwrap();
    fs::write(&file, b"data").unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let block = authority.rules.copy.limits.hash_block_bytes;
    let hash = |files| Request::HashExistingBatch {
        block,
        files,
        batch: 0,
        check_only: false,
    };
    let patch = |patch| Request::PatchSmallBatch(vec![patch]);
    let reused = |path: &Path| small_patch(path, 4, block, vec![Some([0; 32])], b"");

    let mut allowed = hash(vec![existing_read(&file, 4)]);
    authority.authorize(&mut allowed, false).unwrap();
    let mut allowed = patch(reused(&file));
    authority.authorize(&mut allowed, false).unwrap();
    // The grouped comparison is not bound to the grant's block, which the
    // per-file comparison uses.
    assert_ne!(block, proto::MIN_HASH_BLOCK_BYTES);
    let small = proto::MIN_HASH_BLOCK_BYTES;
    let mut allowed = Request::HashExistingBatch {
        block: small,
        files: vec![existing_read(&file, 4)],
        batch: 0,
        check_only: false,
    };
    authority.authorize(&mut allowed, false).unwrap();
    let mut allowed = patch(small_patch(&file, 4, small, vec![Some([0; 32])], b""));
    authority.authorize(&mut allowed, false).unwrap();

    let mut altered = small_patch(&file, 4, block, vec![None], b"data");
    altered.flags = proto::flags::RECEIVER_MODE;
    let mut flags_differ = small_patch(&file, 4, block, vec![None], b"data");
    flags_differ.unchanged_flags = proto::flags::OWNER;
    for (mut request, error) in [
        (
            hash(vec![existing_read(&file, 4), existing_read(&outside, 4)]),
            "receiver observation is outside the signed destination scopes",
        ),
        (
            Request::HashExistingBatch {
                block: 4096,
                files: vec![existing_read(&file, 4)],
                batch: 0,
                check_only: false,
            },
            "comparison block size is outside protocol limits",
        ),
        (
            hash(vec![existing_read(&file, 1025)]),
            "signed grant per-file byte limit exceeded",
        ),
        (
            patch(reused(&outside)),
            "receiver mutation is outside the signed destination scopes",
        ),
        (
            patch(small_patch(&file, 4, 4096, vec![Some([0; 32])], b"")),
            "comparison block size is outside protocol limits",
        ),
        (
            patch(small_patch(&file, 1025, block, vec![Some([0; 32])], b"")),
            "signed grant per-file byte limit exceeded",
        ),
        (
            patch(altered),
            "kept and published metadata flags differ beyond times",
        ),
        (
            patch(flags_differ),
            "kept and published metadata flags differ beyond times",
        ),
    ] {
        assert_eq!(
            authority
                .authorize(&mut request, false)
                .unwrap_err()
                .to_string(),
            error,
            "{request:?}"
        );
    }

    // Each file's hashes may fit a response while the batch's do not.
    authority.rules.copy.limits.max_file_bytes = u64::MAX;
    let half = (proto::MAX_FRAME as u64 / 33 / 2 + 1) * proto::MIN_HASH_BLOCK_BYTES;
    let mut excessive = Request::HashExistingBatch {
        block: proto::MIN_HASH_BLOCK_BYTES,
        files: vec![existing_read(&file, half), existing_read(&file, half)],
        batch: 0,
        check_only: false,
    };
    assert_eq!(
        authority
            .authorize(&mut excessive, false)
            .unwrap_err()
            .to_string(),
        "hash response would exceed protocol limits"
    );
    authority.rules.copy.limits.max_file_bytes = 1024;

    // Files with an expected hash keep checked finalization.
    authority.rules.hashing = CopyHashing {
        policy: HashPolicy {
            algorithm: HashAlgorithm::Blake3,
            transfer_integrity: true,
            transfer_hash_type: None,
        },
        expected_hash: Some(Digest::hash_bytes(HashAlgorithm::Sha256, b"data")),
    };
    assert_eq!(
        authority
            .authorize(&mut patch(reused(&target)), false)
            .unwrap_err()
            .to_string(),
        "expected-hash files require checked finalization"
    );
    authority.rules.hashing.expected_hash = None;

    authority.rules.copy.options.dry_run = true;
    assert!(authority
        .authorize(&mut patch(reused(&file)), false)
        .is_err());
    authority.rules.copy.options.dry_run = false;
    // An in-place grant stages an existing file as a staged grant does.
    authority.rules.copy.policy.publication = PublicationPolicy::InPlaceNew;
    authority
        .authorize(&mut patch(reused(&file)), false)
        .unwrap();
    authority.rules.copy.policy.publication = PublicationPolicy::AtomicStaged;

    // A grant that retains existing files lets a patch neither keep nor
    // replace one.
    let retaining = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryAsChild,
        RootExistence::Any,
    )
    .unwrap();
    assert!(retaining
        .authorize(&mut patch(reused(&file)), false)
        .is_err());
}

#[test]
fn grouped_patches_charge_their_new_data_and_hold_their_published_size() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 200_000);
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let len = block + 100;
    let patch = |name: &str, data: &[u8]| {
        small_patch(
            &target.join(name),
            len,
            block,
            vec![Some([0; 32]), None],
            data,
        )
    };

    // Reused blocks are not charged as written data; new data is.
    let mut within = Request::PatchSmallBatch(vec![patch("a", &[0; 100])]);
    let settlement = authority.authorize(&mut within, false).unwrap();
    {
        let state = authority.state.lock().unwrap();
        assert_eq!(
            authority
                .transferred_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            100
        );
        assert_eq!(state.reserved_bytes, len);
    }
    authority.settle(
        settlement,
        &proto::Response::PatchedBatch(vec![Ok(proto::SmallPatched {
            kept: None,
            identity: None,
            replaced: None,
        })]),
    );
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, len);

    // Publishing the same partial again declares nothing new, while a
    // batch whose sizes would exceed the signed total holds none of them.
    let mut again = Request::PatchSmallBatch(vec![patch("a", &[0; 100])]);
    let settlement = authority.authorize(&mut again, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::PatchedBatch(vec![Ok(proto::SmallPatched {
            kept: Some(Default::default()),
            identity: None,
            replaced: None,
        })]),
    );
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, len);
    let mut excessive = Request::PatchSmallBatch(vec![
        patch("b", &[0; 100]),
        patch("c", &[0; 100]),
        patch("d", &[0; 100]),
    ]);
    assert_eq!(
        authority
            .authorize(&mut excessive, false)
            .unwrap_err()
            .to_string(),
        "signed grant total-byte limit exceeded by file preparation"
    );
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, len);
}

#[test]
fn grouped_patch_batches_are_bounded_by_the_file_bytes_they_describe() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 128 << 20);
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let len = 40 << 20;
    // Each patch reuses every block, so it carries no data, and repeating
    // the same path and copy ID declares its size only once.
    let patch = || {
        small_patch(
            &target.join("file"),
            len,
            block,
            vec![Some([0; 32]); (len / block) as usize],
            b"",
        )
    };
    let mut repeated = Request::PatchSmallBatch(vec![patch(), patch()]);
    assert_eq!(
        authority
            .authorize(&mut repeated, false)
            .unwrap_err()
            .to_string(),
        "small-file patch batch describes more file bytes than the protocol allows"
    );
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 0);
    // A batch of one file may describe a whole group file.
    let mut single = Request::PatchSmallBatch(vec![patch()]);
    let settlement = authority.authorize(&mut single, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Err("no file to reuse blocks from".into()),
    );
}

#[test]
fn grouped_patch_results_list_published_and_failed_files() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let kept = target.join("kept");
    let published = target.join("published");
    let failed = target.join("failed");
    let unkept = target.join("unkept");
    fs::create_dir_all(&target).unwrap();
    for path in [&kept, &published, &failed, &unkept] {
        fs::write(path, b"old").unwrap();
    }
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    let mut reader = start_results(&authority, secret);
    let block = authority.rules.copy.limits.hash_block_bytes;
    let mut batch = Request::PatchSmallBatch(vec![
        small_patch(&kept, 3, block, vec![Some([0; 32])], b""),
        small_patch(&published, 3, block, vec![None], b"new"),
        small_patch(&failed, 3, block, vec![None], b"new"),
        small_patch(&unkept, 3, block, vec![Some([0; 32])], b""),
    ]);
    let settlement = authority.authorize(&mut batch, false).unwrap();
    fs::write(&published, b"new").unwrap();
    authority.settle(
        settlement,
        &proto::Response::PatchedBatch(vec![
            Ok(proto::SmallPatched {
                kept: Some(Default::default()),
                identity: None,
                replaced: None,
            }),
            Ok(proto::SmallPatched {
                kept: None,
                identity: None,
                replaced: None,
            }),
            // Writing it in place began and failed, so it is not copied
            // again.
            Err(proto::SmallPatchError {
                error: "writing it in place failed".into(),
                matched: false,
                stale_condition: false,
                written: true,
            }),
            Err(proto::SmallPatchError {
                error: "keeping it failed".into(),
                matched: true,
                stale_condition: false,
                written: false,
            }),
        ]),
    );

    // A file that matched holds nothing new, whether or not it was kept.
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 6);

    // Kept files list no change; a file that failed to be kept counts.
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.files_transferred, 1);
    assert_eq!(results.totals.failed, 2);
    let mut changes = results.changes();
    changes.sort();
    assert_eq!(
        changes,
        [
            (
                "transfer_file".to_owned(),
                b"failed".to_vec(),
                "failed".to_owned()
            ),
            (
                "transfer_file".to_owned(),
                b"published".to_vec(),
                "succeeded".to_owned()
            ),
            // Its metadata could not be applied when keeping it.
            (
                "transfer_file".to_owned(),
                b"unkept".to_vec(),
                "failed".to_owned()
            ),
        ]
    );
}

#[test]
fn a_failed_patch_is_listed_unless_the_senders_retry_settles_it() {
    // A patch that fails with nothing written, and a batch that fails
    // whole, are files the sender copies again. The retry's outcome is the
    // file's; without one, the failure is listed when the results end.
    for (whole_batch, retry) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("whole_batch={whole_batch} retry={retry}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        let file = target.join("file");
        fs::create_dir_all(&target).unwrap();
        fs::write(&file, b"old").unwrap();
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let authority = test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
            Some((key, policy)),
        )
        .unwrap();
        let mut reader = start_results(&authority, secret);
        let mut ops = authority.test_ops();
        let block = proto::MIN_HASH_BLOCK_BYTES;
        if whole_batch {
            // The receiver's executor failed the batch as a whole.
            let mut batch =
                Request::PatchSmallBatch(vec![small_patch(&file, 3, block, vec![None], b"new")]);
            let settlement = authority.authorize(&mut batch, false).unwrap();
            authority.settle(
                settlement,
                &proto::Response::EndpointError("the batch failed".into()),
            );
        } else {
            // The patch reuses a block the file does not hold, so it fails
            // with nothing written (`small_compare`'s `Compared::Differs`).
            let patch = small_patch(&file, 3, block, vec![Some([0; 32])], b"");
            let proto::Response::PatchedBatch(patched) =
                execute_authorized(&authority, &mut ops, Request::PatchSmallBatch(vec![patch]))
            else {
                panic!("{case}: unexpected patch response")
            };
            assert!(
                matches!(
                    &patched[..],
                    [Err(error @ proto::SmallPatchError { stale_condition: false, .. })]
                        if error.retried()
                ),
                "{case}: {patched:?}"
            );
        }
        assert_eq!(fs::read(&file).unwrap(), b"old", "{case}");
        if retry {
            let proto::Response::Applied(errors) =
                execute_authorized(&authority, &mut ops, small_put(&file))
            else {
                panic!("{case}: unexpected put response")
            };
            assert_eq!(errors, [Ok(proto::Applied::Done)], "{case}");
            assert_eq!(fs::read(&file).unwrap(), b"new", "{case}");
        }

        let results = finish_results(&authority, &mut reader);
        let disposition = if retry { "succeeded" } else { "failed" };
        assert_eq!(
            results.changes(),
            [(
                "transfer_file".to_owned(),
                b"file".to_vec(),
                disposition.to_owned()
            )],
            "{case}"
        );
        assert_eq!(results.totals.failed, u64::from(!retry), "{case}");
        assert_eq!(results.totals.files_transferred, u64::from(retry), "{case}");
    }
}

#[test]
fn a_metadata_change_does_not_settle_a_failed_patch() {
    // After a patch fails with nothing written, a metadata change to the
    // same file, whatever the sender claims, says nothing of its contents:
    // the file is still listed failed when the results end.
    let metadata_changes = |path: &Path| {
        let mut meta = plain_meta();
        meta.mtime = 1_600_000_000;
        [
            Op::SetMeta {
                path: path_bytes(path),
                meta: meta.clone(),
                flags: proto::flags::TIMES,
                condition: proto::TargetCondition::Any,
                directory: false,
            },
            Op::SetFileMetaIfSame {
                path: path_bytes(path),
                condition: proto::TargetCondition::Any,
                meta,
                flags: proto::flags::TIMES,
            },
        ]
    };
    for (case, op) in metadata_changes(Path::new("")).into_iter().enumerate() {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        let file = target.join("file");
        fs::create_dir_all(&target).unwrap();
        fs::write(&file, b"old").unwrap();
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let mut authority = test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
            Some((key, policy)),
        )
        .unwrap();
        authority.rules.copy.options.preserve_times = true;
        let mut reader = start_results(&authority, secret);
        let mut ops = authority.test_ops();
        let block = proto::MIN_HASH_BLOCK_BYTES;
        let patch = small_patch(&file, 3, block, vec![Some([0; 32])], b"");
        let proto::Response::PatchedBatch(patched) =
            execute_authorized(&authority, &mut ops, Request::PatchSmallBatch(vec![patch]))
        else {
            panic!("{case}: unexpected patch response")
        };
        assert!(
            matches!(&patched[..], [Err(error)] if error.retried()),
            "{case}: {patched:?}"
        );
        // The executor reports the metadata change done.
        let op = match op {
            Op::SetMeta {
                meta,
                flags,
                condition,
                directory,
                ..
            } => Op::SetMeta {
                path: path_bytes(&file),
                meta,
                flags,
                condition,
                directory,
            },
            Op::SetFileMetaIfSame {
                meta,
                flags,
                condition,
                ..
            } => Op::SetFileMetaIfSame {
                path: path_bytes(&file),
                condition,
                meta,
                flags,
            },
            _ => unreachable!(),
        };
        let mut request = apply(op);
        let settlement = authority.authorize(&mut request, false).unwrap();
        authority.settle(
            settlement,
            &proto::Response::Applied(vec![Ok(proto::Applied::Done)]),
        );
        assert_eq!(fs::read(&file).unwrap(), b"old", "{case}");

        let results = finish_results(&authority, &mut reader);
        assert_eq!(results.totals.failed, 1, "{case}: {:?}", results.records);
        assert_eq!(results.totals.files_transferred, 0, "{case}");
        assert_eq!(
            results.changes(),
            [(
                "transfer_file".to_owned(),
                b"file".to_vec(),
                "failed".to_owned()
            )],
            "{case}"
        );
    }
}

#[test]
fn data_corrupted_in_transit_is_listed_as_an_integrity_failure() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    let mut reader = start_results(&authority, secret);
    let mut ops = authority.test_ops();
    ops.set_hash_policy(authority.hash_policy());
    // A file whose data does not match the payload hash the source sent:
    // it changed on the way. Another file in the batch fails otherwise.
    let mut corrupted = small_put(&target.join("corrupted"));
    let Request::PutSmallBatch(puts) = &mut corrupted else {
        unreachable!()
    };
    puts[0].hash = [0; 32];
    let mut missing = small_put(&target.join("missing/file"));
    let Request::PutSmallBatch(missing) = &mut missing else {
        unreachable!()
    };
    puts.append(missing);
    let proto::Response::Applied(errors) = execute_authorized(&authority, &mut ops, corrupted)
    else {
        panic!("unexpected put response")
    };
    assert_eq!(
        errors[0].as_ref().err().and_then(|error| error.io_kind),
        Some(proto::WireIoKind::CorruptedInTransit),
        "{errors:?}"
    );
    assert!(errors[1].is_err(), "{errors:?}");
    // A range of a file copied per file fails the same way. The file is
    // listed unfinished when the results end, with that failure.
    let image = target.join("image");
    let mut prepare = Request::Prepare {
        path: path_bytes(&image),
        size: 4,
        inplace: false,
        copy_id: [2; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    };
    let settlement = authority.authorize(&mut prepare, false).unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    let mut write = Request::WriteRange {
        path: path_bytes(&image),
        inplace: false,
        copy_id: [2; 16],
        attempt: 0,
        off: 0,
        hash: [0; 32],
        data: b"data".to_vec().into(),
    };
    let settlement = authority.authorize(&mut write, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::EndpointError(crate::fsops::wire_error(&anyhow::Error::new(
            crate::fsops::CorruptedInTransit,
        ))),
    );

    // The receiver lists each as an ordinary copy reports it: an integrity
    // failure, with the message saying to rerun the command.
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.failed, 3);
    let failed = |name: &str| {
        results
            .records
            .iter()
            .find(|record| record["type"] == "operation_result" && record["dst"]["value"] == name)
            .unwrap_or_else(|| panic!("{name}: {:?}", results.records))
            .clone()
    };
    for name in ["corrupted", "image"] {
        let corrupted = failed(name);
        assert_eq!(corrupted["disposition"], "failed", "{name}");
        assert_eq!(corrupted["class"], "integrity", "{name}");
        assert_eq!(
            corrupted["message"], "data corrupted in transit; rerun the command to retry",
            "{name}"
        );
    }
    assert_eq!(failed("missing/file")["class"], "io");
    let mut errors: Vec<_> = results
        .records
        .iter()
        .filter(|record| record["type"] == "error")
        .map(|record| record["class"].as_str().unwrap())
        .collect();
    errors.sort();
    assert_eq!(errors, ["integrity", "integrity", "io"]);
}

/// Authorize, execute and settle a request on the connection whose
/// streamed patch `gate` holds, as the receiver's server does, failing the
/// open patch when one of its pieces is refused. Returns the refusal, if any.
fn execute_on_connection(
    gate: &mut PatchStreamGate,
    ops: &mut crate::fsops::FsOps,
    mut request: Request,
) -> std::result::Result<proto::Response, String> {
    let settlement = match gate.authorize(&mut request, false) {
        Ok(settlement) => settlement,
        Err(error) => {
            let error = format!("{error:#}");
            match request {
                Request::PatchData { .. } => ops.fail_patch_stream(&error),
                Request::PatchEnd { .. } => {
                    ops.abandon_patch_stream();
                    gate.abandon(&error);
                }
                _ => {}
            }
            return Err(error);
        }
    };
    let response = ops.handle(&request);
    gate.settle(settlement, &response, ops.patch_stream_open());
    Ok(response)
}

#[test]
fn streamed_patches_keep_to_the_grant_from_their_begin_to_their_end() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let len = 64 * block;
    let old: Vec<u8> = (0..len).map(|i| (i % 233) as u8).collect();
    let mut new = old.clone();
    new[..20 * block as usize].fill(1);
    new[40 * block as usize] ^= 1;
    for name in ["refused", "published", "dropped", "outside-begin"] {
        fs::write(target.join(name), &old).unwrap();
    }
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let authority = std::sync::Arc::new(
        test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            64 << 20,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::Any,
            Some((key, policy)),
        )
        .unwrap(),
    );
    let mut reader = start_results(&authority, secret);
    let mut ops = authority.test_ops();
    let paths: Vec<_> = ["refused", "published", "dropped"]
        .iter()
        .map(|name| target.join(name))
        .collect();
    let hash = Request::HashExistingBatch {
        block,
        files: paths.iter().map(|path| existing_read(path, len)).collect(),
        batch: 0,
        check_only: false,
    };
    let proto::Response::ExistingHashes(existing) = execute_authorized(&authority, &mut ops, hash)
    else {
        panic!("unexpected hash response")
    };
    let algorithm = crate::hashing::HashPolicy::default().algorithm;
    let payload = crate::hashing::HashPolicy::default().payload_algorithm();
    let patch = |path: &Path, hashed: &proto::ExistingHashes| {
        let reuse: Vec<_> = new
            .chunks(block as usize)
            .zip(&hashed.hashes)
            .map(|(chunk, old)| (algorithm.hash(chunk) == *old).then_some(*old))
            .collect();
        let mut patch = small_patch(path, len, block, reuse, b"");
        patch.basis = hashed.fingerprint;
        patch
    };
    let begin = |patch: &proto::SmallPatch| Request::PatchBegin {
        patch: Box::new(patch.clone()),
        data_len: patch.new_bytes(),
        compared_in: 0,
    };
    let piece = |data: &[u8]| Request::PatchData {
        data: data.to_vec().into(),
        hash: payload.hash(data),
    };
    let new_data = |patch: &proto::SmallPatch| -> Vec<u8> {
        new.chunks(block as usize)
            .zip(&patch.reuse)
            .filter(|(_, reuse)| reuse.is_none())
            .flat_map(|(chunk, _)| chunk.to_vec())
            .collect()
    };
    let in_flight = || authority.state.lock().unwrap().in_flight;
    let sidecars = || {
        fs::read_dir(&target)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".syq-tmp.")
            })
            .count()
    };
    let hashed: Vec<_> = existing.into_iter().map(Result::unwrap).collect();
    let mut gate = PatchStreamGate::new(authority.clone());

    // Pieces and ends need an open patch; a begin must carry no data,
    // declare what its blocks hold, and pass every rule of a batch patch.
    let refused_patch = patch(&paths[0], &hashed[0]);
    let data = new_data(&refused_patch);
    for request in [
        piece(&data[..block as usize]),
        Request::PatchEnd { commit: true },
    ] {
        let error = execute_on_connection(&mut gate, &mut ops, request).unwrap_err();
        assert!(error.contains("no streamed patch is open"), "{error}");
    }
    let mut carrying = refused_patch.clone();
    carrying.data = data.clone();
    let mut short = begin(&refused_patch);
    if let Request::PatchBegin { data_len, .. } = &mut short {
        *data_len -= 1;
    }
    for (request, refusal) in [
        (
            Request::PatchBegin {
                patch: Box::new(carrying),
                data_len: data.len() as u64,
                compared_in: 0,
            },
            "a streamed patch carries its data in pieces",
        ),
        (short, "streamed patch declares"),
        (
            begin(&patch(&root.join("outside-begin"), &hashed[0])),
            "outside the signed destination scopes",
        ),
    ] {
        let error = execute_on_connection(&mut gate, &mut ops, request).unwrap_err();
        assert!(error.contains(refusal), "{error}");
    }
    assert!(!gate.is_open() && !ops.patch_stream_open());
    assert_eq!(in_flight(), 0);

    // A begin holds its file's size and counts as in flight until its end;
    // a second begin on its connection is refused.
    let reserved = authority.state.lock().unwrap().reserved_bytes;
    assert!(matches!(
        execute_on_connection(&mut gate, &mut ops, begin(&refused_patch)),
        Ok(proto::Response::Ok)
    ));
    assert!(gate.is_open());
    assert_eq!(in_flight(), 1);
    assert_eq!(
        authority.state.lock().unwrap().reserved_bytes,
        reserved + len
    );
    let error = execute_on_connection(&mut gate, &mut ops, begin(&refused_patch)).unwrap_err();
    assert!(error.contains("already open"), "{error}");
    let second = begin(&patch(&paths[1], &hashed[1]));
    let error = gate.authorize(&mut second.clone(), true).unwrap_err();
    assert!(format!("{error:#}").contains("already open"), "{error:#}");
    // A refused begin holds none of its file's size.
    assert_eq!(
        authority.state.lock().unwrap().reserved_bytes,
        reserved + len
    );
    // A piece is charged as written data; a refused piece fails its patch,
    // which then publishes nothing.
    let transferred = authority
        .transferred_bytes
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        execute_on_connection(&mut gate, &mut ops, piece(&data[..block as usize])),
        Ok(proto::Response::Ok)
    ));
    assert_eq!(
        authority
            .transferred_bytes
            .load(std::sync::atomic::Ordering::Relaxed),
        transferred + block
    );
    let error = execute_on_connection(&mut gate, &mut ops, piece(&data)).unwrap_err();
    assert!(
        error.contains("runs past the length its begin declared"),
        "{error}"
    );
    assert_eq!(sidecars(), 0);
    let ended = execute_on_connection(&mut gate, &mut ops, Request::PatchEnd { commit: true });
    assert!(
        matches!(&ended, Ok(proto::Response::PatchedBatch(outcome)) if outcome[0].is_err()),
        "{ended:?}"
    );
    assert!(!gate.is_open());
    assert_eq!(in_flight(), 0);
    assert_eq!(fs::read(&paths[0]).unwrap(), old);

    // A patch whose pieces stay within its begin is published at its end.
    let published = patch(&paths[1], &hashed[1]);
    let data = new_data(&published);
    assert!(matches!(
        execute_on_connection(&mut gate, &mut ops, begin(&published)),
        Ok(proto::Response::Ok)
    ));
    for chunk in data.chunks(2 * block as usize) {
        assert!(matches!(
            execute_on_connection(&mut gate, &mut ops, piece(chunk)),
            Ok(proto::Response::Ok)
        ));
    }
    let ended = execute_on_connection(&mut gate, &mut ops, Request::PatchEnd { commit: true });
    assert!(
        matches!(&ended, Ok(proto::Response::PatchedBatch(outcome)) if outcome[0].is_ok()),
        "{ended:?}"
    );
    assert_eq!(fs::read(&paths[1]).unwrap(), new);

    // A connection that closes with a patch open removes its stage, and
    // its patch is settled as failed, with nothing published.
    {
        let mut gate = PatchStreamGate::new(authority.clone());
        let mut ops = authority.test_ops();
        let dropped = patch(&paths[2], &hashed[2]);
        assert!(matches!(
            execute_on_connection(&mut gate, &mut ops, begin(&dropped)),
            Ok(proto::Response::Ok)
        ));
        assert_eq!(sidecars(), 1);
        assert_eq!(in_flight(), 1);
    }
    assert_eq!(sidecars(), 0);
    assert_eq!(in_flight(), 0);
    assert_eq!(fs::read(&paths[2]).unwrap(), old);

    // The results list each publication, as for batch patches, and each
    // refused begin by its path: three for `refused` (data in the begin, a
    // short declaration, a second begin) and one for `published` (a begin
    // while another was open). The begin outside the destination is not
    // listed by path. A patch that failed with nothing published, here
    // `refused` once its piece was refused and `dropped`, is held for the
    // sender to copy again; as no copy follows, each is listed failed when
    // the results end.
    let results = finish_results(&authority, &mut reader);
    let mut changes = results.changes();
    changes.sort();
    let publish = |path: &[u8], disposition: &str| {
        (
            "transfer_file".to_owned(),
            path.to_vec(),
            disposition.to_owned(),
        )
    };
    assert_eq!(
        changes,
        [
            publish(b"dropped", "failed"),
            publish(b"published", "failed"),
            publish(b"published", "succeeded"),
            publish(b"refused", "failed"),
            publish(b"refused", "failed"),
            publish(b"refused", "failed"),
            publish(b"refused", "failed"),
        ]
    );
    let refusals = results
        .records
        .iter()
        .filter(|record| record["type"] == "error" && record["class"] == "safety_limit")
        .count();
    assert_eq!(refusals as u64, results.totals.refused);
}

#[test]
fn a_streamed_patch_is_refused_wherever_a_batch_patch_is() {
    use crate::hashing::{CopyHashing, Digest, HashAlgorithm, HashPolicy};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let file = target.join("file");
    fs::create_dir_all(&target).unwrap();
    fs::write(&file, vec![1; 4 << 16]).unwrap();
    let block = proto::MIN_HASH_BLOCK_BYTES;
    let begin = |patch: proto::SmallPatch| Request::PatchBegin {
        data_len: patch.new_bytes(),
        patch: Box::new(patch),
        compared_in: 0,
    };
    let streamed_at = |path: &Path, len: u64, block: u64| {
        let mut reuse = vec![Some([0; 32]); len.div_ceil(block) as usize];
        reuse[0] = None;
        small_patch(path, len, block, reuse, b"")
    };
    let streamed = |len: u64, block: u64| streamed_at(&file, len, block);
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1 << 20);
    authority
        .authorize(&mut begin(streamed(4 * block, block)), false)
        .unwrap();
    let mut flags_differ = streamed(4 * block, block);
    flags_differ.unchanged_flags = proto::flags::OWNER;
    for (request, error) in [
        (
            begin(streamed(4 * block, 4096)),
            "comparison block size is outside protocol limits",
        ),
        (
            begin(streamed((1 << 20) + 1, block)),
            "signed grant per-file byte limit exceeded",
        ),
        (
            begin(flags_differ),
            "kept and published metadata flags differ beyond times",
        ),
        (
            begin(small_patch(
                &root.join("outside"),
                block,
                block,
                vec![None],
                b"",
            )),
            "receiver mutation is outside the signed destination scopes",
        ),
    ] {
        let mut request = request;
        assert_eq!(
            authority
                .authorize(&mut request, false)
                .unwrap_err()
                .to_string(),
            error
        );
    }
    authority.rules.hashing = CopyHashing {
        policy: HashPolicy {
            algorithm: HashAlgorithm::Blake3,
            transfer_integrity: true,
            transfer_hash_type: None,
        },
        expected_hash: Some(Digest::hash_bytes(HashAlgorithm::Sha256, b"data")),
    };
    // The expected hash is the destination's own, a single file.
    assert_eq!(
        authority
            .authorize(&mut begin(streamed_at(&target, 4 * block, block)), false)
            .unwrap_err()
            .to_string(),
        "expected-hash files require checked finalization"
    );
    authority.rules.hashing.expected_hash = None;
    // An in-place grant stages an existing file as a staged grant does.
    authority.rules.copy.policy.publication = PublicationPolicy::InPlaceNew;
    authority
        .authorize(&mut begin(streamed(4 * block, block)), false)
        .unwrap();
    authority.rules.copy.policy.publication = PublicationPolicy::AtomicStaged;
    // A grant that retains existing files lets a patch neither keep nor
    // replace one, streamed or not.
    let retaining = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryAsChild,
        RootExistence::Any,
    )
    .unwrap();
    assert!(retaining
        .authorize(&mut begin(streamed(4 * block, block)), false)
        .is_err());
    // A refused begin holds none of the grant's bytes; the one admitted
    // above, never settled, still holds its file's.
    assert_eq!(authority.state.lock().unwrap().reserved_bytes, 4 * block);
}

/// One receiver of a parity check: ordinary, with the destination registered
/// as its coordinator registers it, or command-restricted, authorizing each
/// request against a grant before carrying it out.
struct ParityReceiver {
    authority: Option<RestrictedAuthority>,
    ops: crate::fsops::FsOps,
}

impl ParityReceiver {
    fn new(root: &Path, restricted: bool, preserve: bool, publication: PublicationPolicy) -> Self {
        let target = root.join("target");
        let authority = restricted.then(|| {
            let mut authority = test_authority_with_policy(
                root,
                DeletionPolicy::Forbid,
                1 << 20,
                FilterPolicy::default(),
                publication,
            );
            authority.rules.copy.options.preserve_permissions = preserve;
            authority.rules.copy.options.receiver_managed_modes = !preserve;
            authority.rules.copy.options.preserve_devices = true;
            authority.rules.copy.limits.max_entries = 1000;
            authority.rules.copy.options.widen_dirs = DirectoryWidening::Rsync;
            authority
        });
        let ops = match &authority {
            Some(authority) => authority.test_ops(),
            None => crate::fsops::FsOps::test_destination(&target),
        };
        Self { authority, ops }
    }

    fn send(&mut self, mut request: Request) -> proto::Response {
        let response = match &self.authority {
            Some(authority) => {
                let settlement = authority.authorize(&mut request, false).unwrap();
                let response = self.ops.handle(&request);
                authority.settle(settlement, &response);
                response
            }
            None => self.ops.handle(&request),
        };
        assert!(
            match &response {
                proto::Response::Applied(errors) => errors.iter().all(Result::is_ok),
                proto::Response::WidenedDirectories(outcomes) => outcomes.iter().all(Result::is_ok),
                proto::Response::Err(_) | proto::Response::EndpointError(_) => false,
                _ => true,
            },
            "{response:?}"
        );
        response
    }
}

/// The same requests, as a coordinator sends them without and with -p,
/// through an ordinary receiver and a command-restricted one, in two copies
/// of one tree. Returns each entry's mode after each.
fn parity_modes(preserve: bool, inplace: bool) -> [Vec<(String, u32)>; 2] {
    let mode_flag = if preserve {
        proto::flags::MODE
    } else {
        proto::flags::RECEIVER_MODE
    };
    [false, true].map(|restricted| {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(target.join("setgid")).unwrap();
        fs::set_permissions(target.join("setgid"), fs::Permissions::from_mode(0o2775)).unwrap();
        fs::create_dir(target.join("existing-dir")).unwrap();
        fs::set_permissions(
            target.join("existing-dir"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        fs::create_dir(target.join("read-only-dir")).unwrap();
        fs::set_permissions(
            target.join("read-only-dir"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        for (name, mode) in [
            ("existing-file", 0o600),
            ("existing-setuid", 0o4750),
            ("existing-large", 0o604),
        ] {
            fs::write(target.join(name), b"old").unwrap();
            fs::set_permissions(target.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
        let publication = if inplace {
            PublicationPolicy::InPlaceNew
        } else {
            PublicationPolicy::AtomicStaged
        };
        let mut receiver = ParityReceiver::new(&root, restricted, preserve, publication);
        let path = |name: &str| path_bytes(&target.join(name));
        let meta = |mode| proto::Meta {
            mode,
            ..plain_meta()
        };
        // Directories, as the planner creates them: without -p a proposal of
        // the source's permission bits.
        let mkdir = |name: &str, mode: u32| Op::Mkdir {
            path: path(name),
            mode: if preserve { mode } else { mode & 0o777 },
            condition: proto::TargetCondition::Any,
        };
        #[allow(clippy::unnecessary_cast)] // macOS mode constants are narrower.
        let fifo = libc::S_IFIFO as u32;
        receiver.send(Request::Apply {
            ops: vec![
                mkdir("new-dir", 0o1755),
                mkdir("new-read-only-dir", 0o555),
                mkdir("setgid/child", 0o750),
                mkdir("existing-dir", 0o777),
                mkdir("private-dir", 0o700),
                Op::Mknod {
                    path: path("fifo"),
                    mode: fifo | 0o644,
                    rdev: 0,
                    condition: proto::TargetCondition::Any,
                    meta: Default::default(),
                    flags: 0,
                },
            ],
        });
        // A directory widened for writing, and one created private, take
        // their final modes at the end.
        let observed = fs::metadata(target.join("read-only-dir")).unwrap();
        let widened = receiver.send(Request::WidenDirectories {
            access: 0o300,
            remember: !preserve,
            directories: vec![(
                path("read-only-dir"),
                proto::TargetCondition::Matches {
                    dev: observed.dev(),
                    ino: observed.ino(),
                },
            )],
        });
        let proto::Response::WidenedDirectories(outcomes) = widened else {
            unreachable!()
        };
        let saved = outcomes[0].clone().unwrap();
        let restore_mode = saved.map_or(0o555, |saved| saved.mode);
        receiver.send(Request::Apply {
            ops: vec![
                Op::SetMeta {
                    path: path("read-only-dir"),
                    meta: meta(restore_mode),
                    flags: mode_flag,
                    condition: proto::TargetCondition::Matches {
                        dev: observed.dev(),
                        ino: observed.ino(),
                    },
                    directory: false,
                },
                Op::SetMeta {
                    path: path("private-dir"),
                    meta: meta(0o755),
                    flags: mode_flag,
                    condition: proto::TargetCondition::Any,
                    directory: false,
                },
                // A native receiver does not narrow a new directory to a
                // source without owner access; only `syq rsync` does.
                Op::SetMeta {
                    path: path("new-read-only-dir"),
                    meta: meta(0o555),
                    flags: mode_flag,
                    condition: proto::TargetCondition::Any,
                    directory: false,
                },
            ],
        });
        // Files published whole, as small ones are, unless written in place.
        if !inplace {
            let put = |name: &str, mode| proto::SmallPut {
                path: path(name),
                copy_id: [1; 16],
                data: b"new".to_vec(),
                hash: crate::fsops::content_digest(b"new"),
                meta: meta(mode),
                flags: mode_flag,
                inplace: false,
                condition: proto::TargetCondition::Any,
                replaces: false,
                scanned: crate::proto::ScannedDestination::Unknown,
                clone_of: None,
                expected_hash: None,
            };
            receiver.send(Request::PutSmallBatch(vec![
                put("new-file", 0o755),
                put("existing-file", 0o644),
                put("existing-setuid", 0o755),
                put("setgid/new-file", 0o4640),
            ]));
        }
        // Files written by ranges into a sidecar, or in place.
        for (name, proposed) in [
            ("new-large", 0o640),
            ("new-read-only", 0o444),
            ("existing-large", 0o644),
        ] {
            let data = b"contents".to_vec();
            receiver.send(Request::Prepare {
                path: path(name),
                size: data.len() as u64,
                inplace,
                copy_id: [2; 16],
                mode: proposed,
                flags: mode_flag,
                acl: false,
                scanned: crate::proto::ScannedDestination::Unknown,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            });
            receiver.send(Request::WriteRange {
                path: path(name),
                inplace,
                copy_id: [2; 16],
                attempt: 0,
                off: 0,
                hash: crate::fsops::content_digest(&data),
                data: data.into(),
            });
            receiver.send(Request::Finalize {
                earlier_partials: false,
                expected_hash: None,
                path: path(name),
                inplace,
                copy_id: [2; 16],
                meta: meta(proposed),
                flags: mode_flag,
                scanned: crate::proto::ScannedDestination::Unknown,
                condition: proto::TargetCondition::Any,
            });
        }
        let mut modes = Vec::new();
        for entry in walkdir_entries(&target) {
            let metadata = fs::symlink_metadata(&entry).unwrap();
            let name = entry.strip_prefix(&target).unwrap().display().to_string();
            modes.push((name, metadata.mode() & 0o7777));
        }
        modes.sort();
        modes
    })
}

/// Every entry beneath `directory`.
fn walkdir_entries(directory: &Path) -> Vec<PathBuf> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            entries.extend(walkdir_entries(&path));
        }
        entries.push(path);
    }
    entries
}

#[test]
fn ordinary_and_restricted_receivers_choose_the_same_modes() {
    let umask = crate::fsops::process_umask();
    for preserve in [false, true] {
        for inplace in [false, true] {
            let case = format!("preserve={preserve} inplace={inplace}");
            let [ordinary, restricted] = parity_modes(preserve, inplace);
            assert_eq!(ordinary, restricted, "{case}");
            let mode = |name: &str| {
                ordinary
                    .iter()
                    .find(|(entry, _)| entry == name)
                    .unwrap_or_else(|| panic!("{case}: {name} missing"))
                    .1
            };
            if preserve {
                continue;
            }
            // Without -p, existing entries keep their modes, special bits
            // included, and new ones get the proposal's permission bits
            // through the receiver's umask, never its special bits.
            let created = |proposed: u32| proposed & 0o777 & !umask;
            assert_eq!(mode("existing-dir"), 0o750, "{case}");
            assert_eq!(mode("read-only-dir"), 0o555, "{case}");
            assert_eq!(mode("existing-large"), 0o604, "{case}");
            assert_eq!(mode("new-large"), created(0o640), "{case}");
            assert_eq!(mode("new-read-only"), created(0o444), "{case}");
            assert_eq!(mode("fifo"), created(0o644), "{case}");
            assert_eq!(mode("private-dir"), created(0o755), "{case}");
            // A new directory keeps owner access, as native cp has always
            // created it, and inherits a parent's setgid bit.
            assert_eq!(mode("new-dir"), created(0o755), "{case}");
            assert_eq!(mode("new-read-only-dir"), created(0o755), "{case}");
            let inherited_setgid = if cfg!(target_os = "linux") { 0o2000 } else { 0 };
            assert_eq!(
                mode("setgid/child"),
                created(0o750) | inherited_setgid,
                "{case}"
            );
            if !inplace {
                assert_eq!(mode("existing-file"), 0o600, "{case}");
                assert_eq!(mode("existing-setuid"), 0o4750, "{case}");
                assert_eq!(mode("new-file"), created(0o755), "{case}");
                assert_eq!(mode("setgid/new-file"), created(0o640), "{case}");
            }
        }
    }
}

#[test]
fn only_an_ordinary_receiver_takes_a_senders_word_for_what_a_file_replaces() {
    // A sender misreports files already there: as absent, or as files of
    // another mode. An ordinary receiver takes its word, sparing a lookup,
    // and gives them the mode creating them would give, or the reported
    // one; a command-restricted receiver looks and keeps their modes.
    let umask = crate::fsops::process_umask();
    let claims = [
        (proto::ScannedDestination::Absent, 0o755 & !umask),
        (proto::ScannedDestination::File(0o640), 0o640),
    ];
    for (scanned, ordinary_mode) in claims {
        for restricted in [false, true] {
            let temporary = crate::test_support::tempdir().unwrap();
            let root = temporary.path().join("root");
            let target = root.join("target");
            fs::create_dir_all(&target).unwrap();
            for name in ["small", "large"] {
                fs::write(target.join(name), b"old").unwrap();
                fs::set_permissions(target.join(name), fs::Permissions::from_mode(0o600)).unwrap();
            }
            let mut receiver =
                ParityReceiver::new(&root, restricted, false, PublicationPolicy::AtomicStaged);
            let path = |name: &str| path_bytes(&target.join(name));
            let meta = proto::Meta {
                mode: 0o755,
                ..plain_meta()
            };
            receiver.send(Request::PutSmallBatch(vec![proto::SmallPut {
                path: path("small"),
                copy_id: [1; 16],
                data: b"new".to_vec(),
                hash: crate::fsops::content_digest(b"new"),
                meta: meta.clone(),
                flags: proto::flags::RECEIVER_MODE,
                inplace: false,
                condition: proto::TargetCondition::Any,
                replaces: false,
                scanned,
                clone_of: None,
                expected_hash: None,
            }]));
            let data = b"contents".to_vec();
            receiver.send(Request::Prepare {
                path: path("large"),
                size: data.len() as u64,
                inplace: false,
                copy_id: [2; 16],
                mode: 0o755,
                flags: proto::flags::RECEIVER_MODE,
                acl: false,
                scanned,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            });
            receiver.send(Request::WriteRange {
                path: path("large"),
                inplace: false,
                copy_id: [2; 16],
                attempt: 0,
                off: 0,
                hash: crate::fsops::content_digest(&data),
                data: data.into(),
            });
            receiver.send(Request::Finalize {
                earlier_partials: false,
                expected_hash: None,
                path: path("large"),
                inplace: false,
                copy_id: [2; 16],
                meta: meta.clone(),
                flags: proto::flags::RECEIVER_MODE,
                scanned,
                condition: proto::TargetCondition::Any,
            });
            let expected = if restricted { 0o600 } else { ordinary_mode };
            for name in ["small", "large"] {
                let mode = fs::metadata(target.join(name)).unwrap().mode() & 0o7777;
                assert_eq!(mode, expected, "{scanned:?} restricted={restricted} {name}");
            }
        }
    }
}

/// Ordinary and command-restricted receivers write only files they created,
/// alike: neither changes a linked file's metadata in place, both answer
/// that it must be replaced; an in-place request for an existing file
/// writes a stage that replaces it; and a symlink whose metadata changes is
/// created again.
#[test]
fn both_receivers_write_only_files_they_created() {
    use proto::TargetCondition::{Any, Matches};
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("linked"), b"same").unwrap();
        fs::hard_link(target.join("linked"), root.join("outside")).unwrap();
        fs::set_permissions(target.join("linked"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(target.join("existing"), b"old contents").unwrap();
        fs::hard_link(target.join("existing"), root.join("existing-outside")).unwrap();
        std::os::unix::fs::symlink("elsewhere", target.join("link")).unwrap();
        let mut receiver =
            ParityReceiver::new(&root, restricted, true, PublicationPolicy::InPlaceNew);
        if let Some(authority) = receiver.authority.as_mut() {
            authority.rules.copy.options.preserve_times = true;
        }
        let case = format!("restricted={restricted}");

        // A metadata-only change to a file with another name.
        let linked = fs::metadata(target.join("linked")).unwrap();
        let mut request = Request::Apply {
            ops: vec![Op::SetFileMetaIfSame {
                path: path_bytes(&target.join("linked")),
                condition: Matches {
                    dev: linked.dev(),
                    ino: linked.ino(),
                },
                meta: proto::Meta {
                    mode: 0o600,
                    ..plain_meta()
                },
                flags: proto::flags::MODE,
            }],
        };
        let response = match &receiver.authority {
            Some(authority) => {
                let settlement = authority.authorize(&mut request, false).unwrap();
                let response = receiver.ops.handle(&request);
                authority.settle(settlement, &response);
                response
            }
            None => receiver.ops.handle(&request),
        };
        assert!(
            matches!(
                &response,
                proto::Response::Applied(errors)
                    if matches!(errors.as_slice(), [Err(error)]
                        if crate::fsops::vouch::is_replace_required_wire(error))
            ),
            "{case}: {response:?}"
        );
        assert_eq!(
            fs::metadata(root.join("outside")).unwrap().mode() & 0o7777,
            0o644,
            "{case}"
        );

        // An in-place request for an existing file.
        let path = path_bytes(&target.join("existing"));
        let data = b"new contents".to_vec();
        receiver.send(Request::Prepare {
            path: path.clone(),
            size: data.len() as u64,
            inplace: true,
            copy_id: [5; 16],
            mode: 0o644,
            flags: proto::flags::MODE,
            acl: false,
            scanned: proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        });
        receiver.send(Request::WriteRange {
            path: path.clone(),
            inplace: true,
            copy_id: [5; 16],
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(&data),
            data: data.clone().into(),
        });
        assert_eq!(fs::read(target.join("existing")).unwrap(), b"old contents");
        receiver.send(Request::Finalize {
            earlier_partials: false,
            expected_hash: None,
            path,
            inplace: true,
            copy_id: [5; 16],
            meta: proto::Meta {
                mode: 0o644,
                ..plain_meta()
            },
            flags: proto::flags::MODE,
            scanned: proto::ScannedDestination::Unknown,
            condition: Any,
        });
        assert_eq!(fs::read(target.join("existing")).unwrap(), data, "{case}");
        assert_eq!(
            fs::read(root.join("existing-outside")).unwrap(),
            b"old contents",
            "{case}"
        );

        // A symlink whose time changes is created again with it.
        let before = fs::symlink_metadata(target.join("link")).unwrap();
        receiver.send(Request::Apply {
            ops: vec![Op::Symlink {
                path: path_bytes(&target.join("link")),
                target: b"elsewhere".to_vec(),
                condition: Matches {
                    dev: before.dev(),
                    ino: before.ino(),
                },
                meta: proto::Meta {
                    mtime: 1_600_000_000,
                    ..plain_meta()
                },
                flags: proto::flags::TIMES,
            }],
        });
        let after = fs::symlink_metadata(target.join("link")).unwrap();
        assert_ne!(after.ino(), before.ino(), "{case}");
        assert_eq!(after.mtime(), 1_600_000_000, "{case}");
    }
}

/// Under `--in-place=update`, ordinary and command-restricted receivers
/// alike write a file of their own with one name where it is, and refuse to
/// write one with another name in place, so that the sender replaces it,
/// which it then does through a stage. The restricted receiver's receipt
/// records the replacement, and nothing of the refused preparation.
#[test]
fn both_receivers_update_in_place_only_files_they_vouch_for() {
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        for name in ["mine", "linked"] {
            fs::write(target.join(name), b"old contents").unwrap();
            fs::set_permissions(target.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::hard_link(target.join("linked"), root.join("outside")).unwrap();
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let mut receiver =
            ParityReceiver::new(&root, restricted, true, PublicationPolicy::InPlaceUpdate);
        let mut reader = None;
        if restricted {
            let mut authority = test_authority_with_results(
                &root,
                DeletionPolicy::Forbid,
                1 << 20,
                FilterPolicy::default(),
                PublicationPolicy::InPlaceUpdate,
                ExistingDestinationPolicy::Replace,
                DestinationPlacement::ExactPath,
                RootExistence::Any,
                Some((key, policy)),
            )
            .unwrap();
            authority.rules.copy.options.preserve_permissions = true;
            authority.rules.copy.options.preserve_times = true;
            authority.rules.copy.limits.max_entries = 1000;
            reader = Some(start_results(&authority, secret));
            // A connection serves the copy of the authority it was set up
            // for, whose files are let go when it is dropped.
            receiver.ops = authority.test_ops();
            receiver.authority = Some(authority);
        }
        let case = format!("restricted={restricted}");
        let meta = proto::Meta {
            mode: 0o644,
            mtime: 1_600_000_000,
            ..plain_meta()
        };
        let flags = proto::flags::MODE | proto::flags::TIMES;
        let data = b"new contents".to_vec();
        let path = |name: &str| path_bytes(&target.join(name));
        let prepare = |name: &str, update: bool| Request::Prepare {
            path: path(name),
            size: data.len() as u64,
            inplace: update,
            copy_id: [8; 16],
            mode: 0o644,
            flags,
            acl: false,
            scanned: proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: update.then(|| {
                Box::new(proto::InPlaceUpdate {
                    meta: meta.clone(),
                    flags,
                    only: None,
                })
            }),
        };
        let write = |name: &str, inplace: bool| Request::WriteRange {
            path: path(name),
            inplace,
            copy_id: [8; 16],
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(&data),
            data: data.clone().into(),
        };
        let finalize = |name: &str, inplace: bool| Request::Finalize {
            earlier_partials: false,
            expected_hash: None,
            path: path(name),
            inplace,
            copy_id: [8; 16],
            meta: meta.clone(),
            flags,
            scanned: proto::ScannedDestination::Unknown,
            condition: proto::TargetCondition::Any,
        };

        let mine = fs::metadata(target.join("mine")).unwrap().ino();
        receiver.send(prepare("mine", true));
        receiver.send(write("mine", true));
        receiver.send(finalize("mine", true));
        let status = fs::metadata(target.join("mine")).unwrap();
        assert_eq!(fs::read(target.join("mine")).unwrap(), data, "{case}");
        assert_eq!(
            (status.ino(), status.mtime()),
            (mine, 1_600_000_000),
            "{case}"
        );

        let mut request = prepare("linked", true);
        let response = match &receiver.authority {
            Some(authority) => {
                let settlement = authority.authorize(&mut request, false).unwrap();
                let response = receiver.ops.handle(&request);
                authority.settle(settlement, &response);
                response
            }
            None => receiver.ops.handle(&request),
        };
        let proto::Response::EndpointError(error) = &response else {
            panic!("{case}: {response:?}");
        };
        assert_eq!(
            crate::fsops::vouch::replace_reason_wire(error),
            Some(proto::ReplaceReason::OtherNames),
            "{case}: {error:?}"
        );
        assert_eq!(
            fs::read(target.join("linked")).unwrap(),
            b"old contents",
            "{case}"
        );
        receiver.send(prepare("linked", false));
        receiver.send(write("linked", false));
        receiver.send(finalize("linked", false));
        assert_eq!(fs::read(target.join("linked")).unwrap(), data, "{case}");
        assert_eq!(
            fs::read(root.join("outside")).unwrap(),
            b"old contents",
            "{case}"
        );

        // The receiver's results report both files published, and nothing
        // of the refused preparation.
        if let (Some(authority), Some(reader)) = (&receiver.authority, reader.as_mut()) {
            let results = finish_results(authority, reader);
            let mut changes = results.changes();
            changes.sort();
            assert_eq!(
                changes,
                [
                    (
                        "transfer_file".to_owned(),
                        b"linked".to_vec(),
                        "succeeded".to_owned()
                    ),
                    (
                        "transfer_file".to_owned(),
                        b"mine".to_vec(),
                        "succeeded".to_owned()
                    ),
                ],
                "{case}: {:?}",
                results.records
            );
        }
    }
}

/// Under `--in-place=update`, ordinary and command-restricted receivers
/// settle each file of a patch batch alike: a file of their own is updated
/// in place, with only its new block written; one with another name is
/// replaced through a stage, and the reason returned; an unchanged one is
/// kept; and one changed since its comparison, in a block the patch
/// reuses, fails with nothing written. The rest of the batch is done
/// either way, and the restricted receiver's results list each.
#[test]
fn both_receivers_settle_each_file_of_an_in_place_batch_alike() {
    let block = proto::MIN_HASH_BLOCK_BYTES as usize;
    let old: Vec<u8> = (0..3 * block).map(|index| (index % 251) as u8).collect();
    let mut new = old.clone();
    new[block + 5] ^= 1;
    let names = ["mine", "linked", "unchanged", "changed"];
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        for name in names {
            fs::write(target.join(name), &old).unwrap();
            fs::set_permissions(target.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::hard_link(target.join("linked"), root.join("outside")).unwrap();
        let inodes: Vec<u64> = names
            .iter()
            .map(|name| fs::metadata(target.join(name)).unwrap().ino())
            .collect();
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let mut receiver =
            ParityReceiver::new(&root, restricted, true, PublicationPolicy::InPlaceUpdate);
        let mut reader = None;
        if restricted {
            let mut authority = test_authority_with_results(
                &root,
                DeletionPolicy::Forbid,
                4 << 20,
                FilterPolicy::default(),
                PublicationPolicy::InPlaceUpdate,
                ExistingDestinationPolicy::Replace,
                DestinationPlacement::ExactPath,
                RootExistence::Any,
                Some((key, policy)),
            )
            .unwrap();
            authority.rules.copy.options.preserve_permissions = true;
            authority.rules.copy.options.preserve_times = true;
            authority.rules.copy.limits.max_entries = 1000;
            reader = Some(start_results(&authority, secret));
            // A connection serves the copy of the authority it was set up
            // for, whose files are let go when it is dropped.
            receiver.ops = authority.test_ops();
            receiver.authority = Some(authority);
        }
        let case = format!("restricted={restricted}");
        let proto::Response::ExistingHashes(hashed) = receiver.send(Request::HashExistingBatch {
            block: block as u64,
            files: names
                .iter()
                .map(|name| existing_read(&target.join(name), new.len() as u64))
                .collect(),
            batch: 0,
            check_only: false,
        }) else {
            panic!("{case}: unexpected hash response");
        };
        // After its comparison, "changed" changes in a block the patch
        // reuses, and grows, so that its fingerprint shows the change
        // however coarse its change time.
        let planted = [&old[..10], b"planted", &old[17..], b"!"].concat();
        fs::write(target.join("changed"), &planted).unwrap();
        let flags = proto::flags::MODE | proto::flags::TIMES;
        let patches = names
            .iter()
            .zip(hashed)
            .map(|(name, hashed)| {
                let hashed = hashed.unwrap();
                let (reuse, data) = if *name == "unchanged" {
                    (hashed.hashes.iter().copied().map(Some).collect(), &[][..])
                } else {
                    (
                        vec![Some(hashed.hashes[0]), None, Some(hashed.hashes[2])],
                        &new[block..2 * block],
                    )
                };
                let mut patch = small_patch(
                    &target.join(name),
                    new.len() as u64,
                    block as u64,
                    reuse,
                    data,
                );
                patch.basis = hashed.fingerprint;
                patch.meta.mtime = 1_600_000_000;
                patch.flags = flags;
                patch.unchanged_flags = flags;
                patch.update_in_place = true;
                patch
            })
            .collect();
        let proto::Response::PatchedBatch(patched) =
            receiver.send(Request::PatchSmallBatch(patches))
        else {
            panic!("{case}: unexpected patch response");
        };
        let settled = |replaced, kept| {
            Ok(proto::SmallPatched {
                kept,
                identity: None,
                replaced,
            })
        };
        assert_eq!(
            patched[..3],
            [
                settled(None, None),
                settled(Some(proto::ReplaceReason::OtherNames), None),
                settled(
                    None,
                    Some(proto::MetadataOutcome {
                        changed: proto::flags::TIMES,
                        kept: 0
                    })
                ),
            ],
            "{case}"
        );
        let Err(failed) = &patched[3] else {
            panic!("{case}: {:?}", patched[3]);
        };
        assert!(
            !failed.written && !failed.matched && !failed.stale_condition,
            "{case}: {failed:?}"
        );
        for ((name, before), contents) in
            names.iter().zip(&inodes).zip([&new, &new, &old, &planted])
        {
            let status = fs::metadata(target.join(name)).unwrap();
            assert!(
                fs::read(target.join(name)).unwrap() == *contents,
                "{case}: {name}"
            );
            assert_eq!(status.ino() == *before, *name != "linked", "{case}: {name}");
            if *name != "changed" {
                assert_eq!(status.mtime(), 1_600_000_000, "{case}: {name}");
            }
        }
        assert!(fs::read(root.join("outside")).unwrap() == old, "{case}");

        if let (Some(authority), Some(reader)) = (&receiver.authority, reader.as_mut()) {
            let results = finish_results(authority, reader);
            // One whose patch failed with nothing written is held for the
            // sender to copy again; as no copy follows, it is listed failed.
            for (name, disposition) in [
                ("mine", "succeeded"),
                ("linked", "succeeded"),
                ("changed", "failed"),
            ] {
                assert!(
                    results.has("transfer_file", name.as_bytes(), disposition),
                    "{case}: {name}: {:?}",
                    results.records
                );
            }
            assert!(
                !results
                    .changes()
                    .iter()
                    .any(|(action, path, _)| action == "transfer_file" && path == b"unchanged"),
                "{case}: {:?}",
                results.records
            );
        }
    }
}

/// How many of `files` this process holds a read lease on, as the
/// `/proc/self/fdinfo` entries of its open files list them. Each entry lists
/// its file's lease consistently; `/proc/locks` is read a page at a time
/// from a list every process on the host changes, so under load it can list
/// a lease twice or skip it.
#[cfg(target_os = "linux")]
fn leases_held_on(files: &[&Path]) -> usize {
    let descriptors = Path::new("/proc/self/fd");
    let leased: std::collections::HashSet<(u64, u64)> = fs::read_dir(descriptors)
        .unwrap()
        .filter_map(|entry| {
            let descriptor = entry.ok()?.file_name();
            let info = fs::read_to_string(Path::new("/proc/self/fdinfo").join(&descriptor)).ok()?;
            let lease = info.lines().any(|line| {
                line.starts_with("lock:") && line.split_whitespace().nth(2) == Some("LEASE")
            });
            let status = fs::metadata(descriptors.join(&descriptor)).ok()?;
            lease.then(|| (status.dev(), status.ino()))
        })
        .collect();
    files
        .iter()
        .filter(|file| {
            fs::metadata(file).is_ok_and(|status| leased.contains(&(status.dev(), status.ino())))
        })
        .count()
}

/// Both receivers lease a file the copy may replace from its blocks before
/// hashing it, on a filesystem where a lease shows every writer, and hold
/// the lease for the file's patch. A writer that opens the file after its
/// comparison waits only until the receiver lets the lease go; the patch's
/// stage is then read back, and fails for the block the writer changed,
/// although with coarse change times the file's fingerprint is as it was.
/// A patch whose lease held keeps its stage unread. The lease of a kept
/// file goes with its patch, and that of a file no patch comes for when the
/// next batch begins or the connection ends.
#[cfg(target_os = "linux")]
#[test]
fn both_receivers_hold_leases_on_the_files_they_compared() {
    use std::os::unix::fs::FileExt as _;
    let block = proto::MIN_HASH_BLOCK_BYTES as usize;
    // Large enough to lease, while three patches fit one batch.
    let old: Vec<u8> = (0..272 * block)
        .map(|index| (index % 253) as u8 | 1)
        .collect();
    let mut new = old.clone();
    new[20 * block] ^= 0xff;
    let names = ["changed", "trusted", "kept", "unpatched"];
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        for name in names {
            let contents = if name == "kept" { &new } else { &old };
            fs::write(target.join(name), contents).unwrap();
        }
        let trusted = crate::fsops::leases_trusted_on(&File::open(target.join("kept")).unwrap());
        if !trusted {
            eprintln!("note: the test filesystem's leases are not trusted");
        }
        let key = generate_results_key(EnrollmentId::random()).unwrap();
        let (secret, policy) = results_recipient();
        let mut receiver =
            ParityReceiver::new(&root, restricted, true, PublicationPolicy::AtomicStaged);
        let mut reader = None;
        if restricted {
            let mut authority = test_authority_with_results(
                &root,
                DeletionPolicy::Forbid,
                64 << 20,
                FilterPolicy::default(),
                PublicationPolicy::AtomicStaged,
                ExistingDestinationPolicy::Replace,
                DestinationPlacement::ExactPath,
                RootExistence::Any,
                Some((key, policy)),
            )
            .unwrap();
            authority.rules.copy.options.preserve_times = true;
            authority.rules.copy.limits.max_entries = 1000;
            reader = Some(start_results(&authority, secret));
            // A connection serves the copy of the authority it was set up
            // for, whose files are let go when it is dropped.
            receiver.ops = authority.test_ops();
            receiver.authority = Some(authority);
        }
        let case = format!("restricted={restricted} trusted={trusted}");
        let held = |names: &[&str]| {
            let paths: Vec<PathBuf> = names.iter().map(|name| target.join(name)).collect();
            leases_held_on(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>())
        };
        let hash = |names: &[&str], batch| Request::HashExistingBatch {
            block: block as u64,
            files: names
                .iter()
                .map(|name| existing_read(&target.join(name), new.len() as u64))
                .collect(),
            batch,
            check_only: false,
        };
        crate::fsops::with_coarse_change_times(|| {
            let proto::Response::ExistingHashes(hashed) = receiver.send(hash(&names, 1)) else {
                panic!("{case}: unexpected hash response");
            };
            assert_eq!(held(&names), if trusted { 4 } else { 0 }, "{case}");
            // A block the patch reuses changes after the comparison, the
            // file keeping its length.
            let started = std::time::Instant::now();
            let writer = File::options()
                .write(true)
                .open(target.join("changed"))
                .unwrap();
            let waited = started.elapsed();
            assert!(
                waited < std::time::Duration::from_secs(5),
                "{case}: the writer waited {waited:?}"
            );
            writer
                .write_all_at(b"planted", 3 * block as u64 + 1)
                .unwrap();
            drop(writer);
            let planted = fs::read(target.join("changed")).unwrap();
            let hashed: Vec<_> = hashed.into_iter().map(Result::unwrap).collect();
            let patch = |name: &str, hashed: &proto::ExistingHashes, changed: bool| {
                let mut reuse: Vec<_> = hashed.hashes.iter().copied().map(Some).collect();
                let data = if changed {
                    reuse[20] = None;
                    &new[20 * block..21 * block]
                } else {
                    &[][..]
                };
                let mut patch = small_patch(
                    &target.join(name),
                    new.len() as u64,
                    block as u64,
                    reuse,
                    data,
                );
                patch.basis = hashed.fingerprint;
                patch.meta.mtime = 1_600_000_000;
                patch.flags = proto::flags::TIMES;
                patch.unchanged_flags = patch.flags;
                patch
            };
            let patches = vec![
                patch("changed", &hashed[0], true),
                patch("trusted", &hashed[1], true),
                patch("kept", &hashed[2], false),
            ];
            let proto::Response::PatchedBatch(patched) =
                receiver.send(Request::PatchSmallBatch(patches))
            else {
                panic!("{case}: unexpected patch response");
            };
            if trusted {
                assert!(patched[0].is_err(), "{case}: {:?}", patched[0]);
                assert!(
                    fs::read(target.join("changed")).unwrap() == planted,
                    "{case}"
                );
            }
            assert!(patched[1].is_ok(), "{case}: {:?}", patched[1]);
            assert!(fs::read(target.join("trusted")).unwrap() == new, "{case}");
            assert!(
                matches!(patched[2], Ok(proto::SmallPatched { kept: Some(_), .. })),
                "{case}: {:?}",
                patched[2]
            );
        });
        // The unpatched file's lease waits for its patch, until the next
        // batch begins.
        assert_eq!(held(&names), usize::from(trusted), "{case}");
        receiver.send(hash(&[], 2));
        assert_eq!(held(&names), 0, "{case}");
        receiver.send(hash(&["unpatched"], 3));
        assert_eq!(held(&["unpatched"]), usize::from(trusted), "{case}");
        if let (Some(authority), Some(reader)) = (&receiver.authority, reader.as_mut()) {
            let results = finish_results(authority, reader);
            assert!(
                results.has("transfer_file", b"trusted", "succeeded"),
                "{case}: {:?}",
                results.records
            );
            if trusted {
                assert!(
                    results.has("transfer_file", b"changed", "failed"),
                    "{case}: {:?}",
                    results.records
                );
            }
        }
        drop(receiver);
        assert_eq!(held(&names), 0, "{case}: a lease outlived its connection");
    }
}

/// Only a grant for `--in-place=update` lets a receiver update an existing
/// file in place, and only with metadata the grant allows.
#[test]
fn in_place_updates_need_a_grant_for_them() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("existing"), b"old").unwrap();
    let prepare = |flags| Request::Prepare {
        path: path_bytes(&target.join("existing")),
        size: 3,
        inplace: true,
        copy_id: [9; 16],
        mode: 0o644,
        flags: proto::flags::RECEIVER_MODE,
        acl: false,
        scanned: proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: Some(Box::new(proto::InPlaceUpdate {
            meta: plain_meta(),
            flags,
            only: None,
        })),
    };
    for (publication, allowed) in [
        (PublicationPolicy::AtomicStaged, false),
        (PublicationPolicy::InPlaceNew, false),
        (PublicationPolicy::InPlaceNew, false),
        (PublicationPolicy::InPlaceUpdate, true),
    ] {
        let authority = test_authority_with_policy(
            &root,
            DeletionPolicy::Forbid,
            1 << 20,
            FilterPolicy::default(),
            publication,
        );
        let result = authority.authorize(&mut prepare(proto::flags::RECEIVER_MODE), false);
        assert_eq!(result.is_ok(), allowed, "{publication:?}");
        if let Err(error) = result {
            assert!(
                error.to_string().contains("signed publication policy"),
                "{publication:?}: {error:#}"
            );
        }
        if allowed {
            let error = authority
                .authorize(&mut prepare(proto::flags::OWNER), false)
                .unwrap_err();
            assert!(error.to_string().contains("ownership"), "{error:#}");
        }
        // So too for a batch's patch, and never for a streamed one.
        let mut patch = small_patch(
            &target.join("existing"),
            3,
            proto::MIN_HASH_BLOCK_BYTES,
            vec![None],
            b"new",
        );
        patch.flags = proto::flags::RECEIVER_MODE;
        patch.unchanged_flags = patch.flags;
        patch.update_in_place = true;
        let result = authority.authorize(&mut Request::PatchSmallBatch(vec![patch.clone()]), false);
        assert_eq!(result.is_ok(), allowed, "{publication:?}");
        if let Err(error) = result {
            assert!(
                error.to_string().contains("signed publication policy"),
                "{publication:?}: {error:#}"
            );
        }
        patch.data.clear();
        let error = authority
            .authorize(
                &mut Request::PatchBegin {
                    patch: Box::new(patch),
                    data_len: 3,
                    compared_in: 0,
                },
                false,
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("not written in place"),
            "{publication:?}: {error:#}"
        );
    }
}

/// Both receivers put a new small file in place at its name, the restricted
/// one under its guard, and replace an existing one through a stage.
#[test]
fn both_receivers_put_small_files_in_place_only_when_new() {
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("existing"), b"old").unwrap();
        fs::hard_link(target.join("existing"), root.join("outside")).unwrap();
        let mut receiver =
            ParityReceiver::new(&root, restricted, true, PublicationPolicy::InPlaceNew);
        let put = |name: &str| {
            let Request::PutSmallBatch(mut puts) = small_put(&target.join(name)) else {
                unreachable!()
            };
            puts[0].inplace = true;
            puts[0].meta.mode = 0o644;
            puts[0].flags = proto::flags::MODE;
            puts.remove(0)
        };
        receiver.send(Request::PutSmallBatch(vec![put("new"), put("existing")]));
        let case = format!("restricted={restricted}");
        assert_eq!(fs::read(target.join("new")).unwrap(), b"new", "{case}");
        assert_eq!(fs::read(target.join("existing")).unwrap(), b"new", "{case}");
        assert_eq!(fs::read(root.join("outside")).unwrap(), b"old", "{case}");
    }
}

/// In place, the receiver creates a file whose name is free, and a name can
/// become free after any check: a grant that does not let the copy both
/// replace and create refuses in-place work, here one that changes only
/// existing files.
#[test]
fn in_place_work_needs_a_grant_that_replaces_and_creates() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("existing"), b"old").unwrap();
    let authority = test_authority_with_existence(
        &root,
        DeletionPolicy::Forbid,
        1 << 20,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceNew,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::ExactPath,
        RootExistence::Any,
    )
    .unwrap();
    let path = path_bytes(&target.join("existing"));
    let mut prepare = Request::Prepare {
        path: path.clone(),
        size: 3,
        inplace: true,
        copy_id: [6; 16],
        mode: 0o644,
        flags: 0,
        acl: false,
        scanned: proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: None,
    };
    let error = authority.authorize(&mut prepare, false).unwrap_err();
    assert!(
        error.to_string().contains("not written in place"),
        "{error:#}"
    );
    let Request::PutSmallBatch(mut puts) = small_put(&target.join("existing")) else {
        unreachable!()
    };
    puts[0].inplace = true;
    let error = authority
        .authorize(&mut Request::PutSmallBatch(puts), false)
        .unwrap_err();
    assert!(
        error.to_string().contains("not written in place"),
        "{error:#}"
    );
}

#[test]
fn both_receivers_restore_set_id_bits_after_writing_in_place() {
    // Writes clear an existing file's set-ID bits. Without word from the
    // sender, each receiver restores the mode it found the file with.
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("program"), b"old program").unwrap();
        fs::set_permissions(target.join("program"), fs::Permissions::from_mode(0o4755)).unwrap();
        let mut receiver =
            ParityReceiver::new(&root, restricted, false, PublicationPolicy::InPlaceNew);
        let path = path_bytes(&target.join("program"));
        let data = b"new program".to_vec();
        receiver.send(Request::Prepare {
            path: path.clone(),
            size: data.len() as u64,
            inplace: true,
            copy_id: [3; 16],
            mode: 0o755,
            flags: proto::flags::RECEIVER_MODE,
            acl: false,
            scanned: proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        });
        receiver.send(Request::WriteRange {
            path: path.clone(),
            inplace: true,
            copy_id: [3; 16],
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(&data),
            data: data.clone().into(),
        });
        receiver.send(Request::Finalize {
            earlier_partials: false,
            expected_hash: None,
            path,
            inplace: true,
            copy_id: [3; 16],
            meta: proto::Meta {
                mode: 0o755,
                ..plain_meta()
            },
            flags: proto::flags::RECEIVER_MODE,
            scanned: proto::ScannedDestination::Unknown,
            condition: proto::TargetCondition::Any,
        });
        assert_eq!(fs::read(target.join("program")).unwrap(), data);
        let mode = fs::metadata(target.join("program")).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o4755, "restricted={restricted}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn both_receivers_limit_a_new_in_place_file_by_a_narrower_default_acl() {
    use std::os::unix::ffi::OsStrExt;
    // The directory's default ACL grants only the owner. A new file gets the
    // proposal limited by it, as creating the file would, whether or not the
    // receiver takes its sender's word that the file is new.
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        // version 2; USER_OBJ rwx, GROUP_OBJ and OTHER nothing.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions) in [(1u16, 7u16), (4, 0), (32, 0)] {
            acl.extend(tag.to_le_bytes());
            acl.extend(permissions.to_le_bytes());
            acl.extend(u32::MAX.to_le_bytes());
        }
        let directory = std::ffi::CString::new(target.as_os_str().as_bytes()).unwrap();
        if unsafe {
            libc::setxattr(
                directory.as_ptr(),
                c"system.posix_acl_default".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        } != 0
        {
            eprintln!(
                "skipped: this filesystem rejected a default ACL: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
        let mut receiver =
            ParityReceiver::new(&root, restricted, false, PublicationPolicy::InPlaceNew);
        let path = path_bytes(&target.join("new"));
        let data = b"new contents".to_vec();
        let scanned = proto::ScannedDestination::Absent;
        receiver.send(Request::Prepare {
            path: path.clone(),
            size: data.len() as u64,
            inplace: true,
            copy_id: [4; 16],
            mode: 0o644,
            flags: proto::flags::RECEIVER_MODE,
            acl: false,
            scanned,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        });
        receiver.send(Request::WriteRange {
            path: path.clone(),
            inplace: true,
            copy_id: [4; 16],
            attempt: 0,
            off: 0,
            hash: crate::fsops::content_digest(&data),
            data: data.clone().into(),
        });
        receiver.send(Request::Finalize {
            earlier_partials: false,
            expected_hash: None,
            path,
            inplace: true,
            copy_id: [4; 16],
            meta: proto::Meta {
                mode: 0o644,
                ..plain_meta()
            },
            flags: proto::flags::RECEIVER_MODE,
            scanned,
            condition: proto::TargetCondition::Any,
        });
        assert_eq!(fs::read(target.join("new")).unwrap(), data);
        let mode = fs::metadata(target.join("new")).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o600, "restricted={restricted}");
    }
}

/// A group this process belongs to other than its own, if any.
fn supplementary_group() -> Option<u32> {
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let mut groups = vec![0; count.max(0) as usize];
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    groups.truncate(count.max(0) as usize);
    let own = unsafe { libc::getegid() };
    groups.into_iter().find(|&group| group != own)
}

#[test]
fn ordinary_and_restricted_receivers_give_directories_their_groups_first() {
    let Some(group) = supplementary_group() else {
        eprintln!("skipping: this process has no supplementary group");
        return;
    };
    let umask = crate::fsops::process_umask();
    let [ordinary, restricted] = [false, true].map(|restricted| {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(target.join("existing-dir")).unwrap();
        fs::set_permissions(
            target.join("existing-dir"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        let mut receiver =
            ParityReceiver::new(&root, restricted, false, PublicationPolicy::AtomicStaged);
        if let Some(authority) = receiver.authority.as_mut() {
            authority.rules.copy.options.preserve_group = true;
        }
        let path = |name: &str| path_bytes(&target.join(name));
        let grouped = proto::Meta {
            mode: 0,
            gid: group,
            ..plain_meta()
        };
        let flags = proto::flags::GROUP | proto::flags::REQUIRE_GROUP;
        // As the planner sends them before filling either directory: an
        // existing one changes group first, and a new one takes its group in
        // the request that creates it.
        let existing = fs::metadata(target.join("existing-dir")).unwrap();
        receiver.send(Request::Apply {
            ops: vec![Op::SetMeta {
                path: path("existing-dir"),
                meta: grouped.clone(),
                flags,
                condition: proto::TargetCondition::Matches {
                    dev: existing.dev(),
                    ino: existing.ino(),
                },
                directory: false,
            }],
        });
        receiver.send(Request::Apply {
            ops: vec![
                Op::Mkdir {
                    path: path("new-dir"),
                    mode: 0o755,
                    condition: proto::TargetCondition::Any,
                },
                Op::SetMeta {
                    path: path("new-dir"),
                    meta: grouped.clone(),
                    flags,
                    condition: proto::TargetCondition::Any,
                    directory: false,
                },
            ],
        });
        ["existing-dir", "new-dir"].map(|name| {
            let metadata = fs::metadata(target.join(name)).unwrap();
            (metadata.mode() & 0o7777, metadata.gid())
        })
    });
    assert_eq!(ordinary, restricted);
    assert_eq!(ordinary, [(0o750, group), (0o755 & !umask, group)]);
}

/// Authorize `request` and carry it out as the restricted receiver does,
/// with the authority's record of the files it created.
fn execute(authority: &RestrictedAuthority, mut request: Request) -> Result<proto::Response> {
    let settlement = authority.authorize(&mut request, false)?;
    let mut ops = authority.test_ops();
    ops.set_owned_objects(authority.owned_objects());
    let response = ops.handle(&request);
    authority.settle(settlement, &response);
    Ok(response)
}

/// The result of each operation of an executed `Apply`.
fn applied(response: &proto::Response) -> &[proto::ApplyResult] {
    let proto::Response::Applied(results) = response else {
        panic!("{response:?}")
    };
    results
}

/// Whether every operation of an executed `Apply` succeeded.
fn all_applied(response: &proto::Response) -> bool {
    applied(response).iter().all(Result::is_ok)
}

/// Whether `result` is the refusal of a hard link to a file this copy did
/// not create.
fn refused_link(result: &proto::ApplyResult) -> bool {
    result
        .as_ref()
        .is_err_and(|error| error.as_str().contains("a file this copy did not create"))
}

/// A grant under `existing` that copies hard links and permissions and may
/// delete, over a directory holding `kept`, a file that existed before the
/// copy with mode 0600.
fn link_authority(root: &Path, existing: ExistingDestinationPolicy) -> RestrictedAuthority {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/kept"), b"kept").unwrap();
    fs::set_permissions(root.join("target/kept"), fs::Permissions::from_mode(0o600)).unwrap();
    let mut authority = test_authority_with_existence(
        root,
        DeletionPolicy::DeleteDestinationOnly,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        existing,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.options.hardlinks = true;
    authority.rules.copy.options.preserve_permissions = true;
    authority.rules.copy.options.receiver_managed_modes = false;
    authority.rules.copy.limits.max_deletions = 10;
    authority
}

fn keeping_link_authority(root: &Path) -> RestrictedAuthority {
    link_authority(root, ExistingDestinationPolicy::Skip)
}

/// A hard link at `name` to the file at `source`, both in the target.
fn link_to(root: &Path, name: &str, source: &str) -> Op {
    use std::os::unix::fs::MetadataExt;
    let file = fs::metadata(root.join("target").join(source)).unwrap();
    Op::Hardlink {
        path: path_bytes(&root.join("target").join(name)),
        source: path_bytes(&root.join("target").join(source)),
        dev: file.dev(),
        ino: file.ino(),
        condition: proto::TargetCondition::Any,
    }
}

fn link_to_kept(root: &Path, name: &str) -> Op {
    link_to(root, name, "kept")
}

fn make_world_writable(root: &Path, name: &str) -> Op {
    Op::SetMeta {
        path: path_bytes(&root.join("target").join(name)),
        meta: proto::Meta {
            mode: 0o100666,
            ..plain_meta()
        },
        flags: proto::flags::MODE,
        condition: proto::TargetCondition::Any,
        directory: false,
    }
}

/// The kept file's mode and link count.
fn kept_state(root: &Path) -> (u32, u64) {
    use std::os::unix::fs::MetadataExt;
    let kept = fs::metadata(root.join("target/kept")).unwrap();
    (kept.mode() & 0o7777, kept.nlink())
}

/// A symlink at `name` that the grant creates.
fn create_symlink(authority: &RestrictedAuthority, root: &Path, name: &str) {
    let response = execute(
        authority,
        apply(Op::Symlink {
            path: path_bytes(&root.join("target").join(name)),
            target: b"kept".to_vec(),
            condition: proto::TargetCondition::Absent,
            meta: Default::default(),
            flags: 0,
        }),
    )
    .unwrap();
    assert!(all_applied(&response), "{response:?}");
}

/// Keeping existing files, a hard link gives a new name only to a file the
/// copy created: one to an existing file is refused as it is made, while a
/// group's new names can share a file the copy wrote.
#[test]
fn keeping_existing_files_links_only_to_files_the_copy_created() {
    use std::os::unix::fs::MetadataExt;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let authority = keeping_link_authority(&root);
    let response = execute(&authority, apply(link_to_kept(&root, "new"))).unwrap();
    assert!(refused_link(&applied(&response)[0]), "{response:?}");
    assert!(fs::symlink_metadata(root.join("target/new")).is_err());
    assert_eq!(kept_state(&root), (0o600, 1));

    let mine = root.join("target/mine");
    let mut ops = authority.test_ops();
    ops.set_owned_objects(authority.owned_objects());
    let mut put = small_put(&mine);
    let settlement = authority.authorize(&mut put, false).unwrap();
    let response = ops.handle(&put);
    authority.settle(settlement, &response);
    assert_eq!(fs::read(&mine).unwrap(), b"new", "{response:?}");
    let response = execute(&authority, apply(link_to(&root, "also", "mine"))).unwrap();
    assert!(all_applied(&response), "{response:?}");
    assert_eq!(
        fs::metadata(root.join("target/also")).unwrap().ino(),
        fs::metadata(&mine).unwrap().ino()
    );
}

/// Where inode numbers cannot tie a name to a file (SSHFS, rclone, unknown
/// filesystems), a grant that keeps existing files cannot check which file
/// a hard link names, so it refuses the link: a sender could supply a
/// created file's identity while naming an existing file.
#[test]
fn keeping_existing_files_refuses_links_it_cannot_tie_to_a_created_file() {
    use std::os::unix::fs::MetadataExt;
    let _untrusted = crate::fsops::override_profiles_for_test(|_, profile| crate::fsops::Profile {
        link_counts_trusted: false,
        ..profile
    });
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let authority = keeping_link_authority(&root);
    let mine = root.join("target/mine");
    let mut ops = authority.test_ops();
    ops.set_owned_objects(authority.owned_objects());
    let mut put = small_put(&mine);
    let settlement = authority.authorize(&mut put, false).unwrap();
    let response = ops.handle(&put);
    authority.settle(settlement, &response);
    assert_eq!(fs::read(&mine).unwrap(), b"new", "{response:?}");

    // The created file's identity, but the existing file's name.
    let created = fs::metadata(&mine).unwrap();
    let Op::Hardlink { path, source, .. } = link_to_kept(&root, "stolen") else {
        unreachable!()
    };
    let response = execute(
        &authority,
        apply(Op::Hardlink {
            path,
            source,
            dev: created.dev(),
            ino: created.ino(),
            condition: proto::TargetCondition::Any,
        }),
    )
    .unwrap();
    // Refused because the link cannot be tied to the file, not because a
    // trusted inode number showed another file.
    assert!(
        applied(&response)[0]
            .as_ref()
            .is_err_and(|error| error.as_str().contains("cannot be tied")),
        "{response:?}"
    );
    assert!(fs::symlink_metadata(root.join("target/stolen")).is_err());
    assert_eq!(kept_state(&root), (0o600, 1));
}

/// Only a grant that keeps existing files and copies hard links records the
/// files it creates: the record serves only to check links.
#[test]
fn only_keeping_grants_with_hard_links_record_created_files() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let mut keep = keeping_link_authority(&root);
    assert!(keep.owned_objects().is_some());
    keep.rules.copy.options.hardlinks = false;
    assert!(keep.owned_objects().is_none());
    let mut replace = link_authority(&root, ExistingDestinationPolicy::Replace);
    assert!(replace.owned_objects().is_none());
    replace.rules.copy.options.hardlinks = false;
    assert!(replace.owned_objects().is_none());
}

/// A link onto an existing file is an ordinary copy's step under a grant
/// that may replace existing files, and refused only under one that keeps
/// them.
#[test]
fn a_link_to_an_existing_file_is_refused_only_when_keeping_existing_files() {
    use std::os::unix::fs::MetadataExt;
    for existing in [
        ExistingDestinationPolicy::Skip,
        ExistingDestinationPolicy::Replace,
    ] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let authority = link_authority(&root, existing);
        let response = execute(&authority, apply(link_to_kept(&root, "new"))).unwrap();
        if existing == ExistingDestinationPolicy::Skip {
            assert!(refused_link(&applied(&response)[0]), "{response:?}");
            assert_eq!(kept_state(&root), (0o600, 1));
        } else {
            assert!(all_applied(&response), "{response:?}");
            assert_eq!(kept_state(&root), (0o600, 2));
            assert_eq!(
                fs::metadata(root.join("target/new")).unwrap().ino(),
                fs::metadata(root.join("target/kept")).unwrap().ino()
            );
        }
    }
}

/// Keeping existing files, a request on one connection approved to change a
/// name this grant created cannot be turned onto an existing file by another
/// connection linking the name to it, whether or not it deletes the name
/// first: the link is refused.
#[test]
fn another_connections_relink_does_not_redirect_an_approved_change() {
    for delete_first in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let authority = keeping_link_authority(&root);
        create_symlink(&authority, &root, "mine");
        // Connection 2 is approved to change `mine` and has not run.
        let mut change = apply(make_world_writable(&root, "mine"));
        let pending = authority.authorize(&mut change, false).unwrap();
        // Connection 1 links `mine` to the kept file, deleting it first.
        if delete_first {
            let unlink = Op::Unlink {
                path: path_bytes(&root.join("target/mine")),
            };
            assert!(all_applied(&execute(&authority, apply(unlink)).unwrap()));
        }
        let response = execute(&authority, apply(link_to_kept(&root, "mine"))).unwrap();
        assert!(refused_link(&applied(&response)[0]), "{response:?}");
        // Connection 2's change then runs.
        let mut ops = authority.test_ops();
        ops.set_owned_objects(authority.owned_objects());
        let response = ops.handle(&change);
        authority.settle(pending, &response);
        assert_eq!(kept_state(&root), (0o600, 1), "delete_first={delete_first}");
    }
}

/// Keeping existing files, one request that creates a name, changes it, and
/// deletes and links it to an existing file does not change that file,
/// although the executor makes the link before the change: the link is
/// refused.
#[test]
fn a_relink_in_the_same_request_does_not_redirect_its_change() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let authority = keeping_link_authority(&root);
    let mine = path_bytes(&root.join("target/mine"));
    let response = execute(
        &authority,
        Request::Apply {
            ops: vec![
                Op::Symlink {
                    path: mine.clone(),
                    target: b"kept".to_vec(),
                    condition: proto::TargetCondition::Absent,
                    meta: Default::default(),
                    flags: 0,
                },
                make_world_writable(&root, "mine"),
                Op::Unlink { path: mine },
                link_to_kept(&root, "mine"),
            ],
        },
    )
    .unwrap();
    assert!(refused_link(&applied(&response)[3]), "{response:?}");
    assert_eq!(kept_state(&root), (0o600, 1));
}

/// Keeping existing files, no content reaches an existing file: a staged
/// file is published without replacing anything, even when the file
/// appears after the publication was approved.
#[test]
fn kept_files_take_no_content() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let authority = keeping_link_authority(&root);
    let late = root.join("target/late");
    let mut ops = authority.test_ops();
    ops.set_owned_objects(authority.owned_objects());
    let mut run = |mut request: Request| {
        let settlement = authority.authorize(&mut request, false);
        settlement.map(|settlement| {
            let response = ops.handle(&request);
            authority.settle(settlement, &response);
            response
        })
    };
    // Over a file there now, publication is refused, and the file kept.
    run(prepare_request(&root.join("target/kept"))).unwrap();
    let response = run(small_put(&root.join("target/kept"))).unwrap();
    assert!(
        matches!(&response, proto::Response::Applied(errors) if errors[0].as_ref().is_err_and(|error| error.condition_not_met)),
        "{response:?}"
    );
    // A file that appears after its approval keeps its contents.
    run(prepare_request(&late)).unwrap();
    let data = b"data".to_vec();
    run(Request::WriteRange {
        path: path_bytes(&late),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(&data),
        data: data.into(),
    })
    .unwrap();
    let mut publish = finalize_request(&late, proto::TargetCondition::Any);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    fs::write(&late, b"theirs").unwrap();
    let response = ops.handle(&publish);
    authority.settle(settlement, &response);
    assert!(
        matches!(
            response,
            proto::Response::Err(_) | proto::Response::EndpointError(_)
        ),
        "{response:?}"
    );
    assert_eq!(fs::read(&late).unwrap(), b"theirs");
    assert_eq!(fs::read(root.join("target/kept")).unwrap(), b"kept");
}

/// Under a grant that publishes in place, a file that must be new (here an
/// `--as-new` root) is staged and published without replacing anything,
/// never written in place, so a retry after an interrupted attempt simply
/// stages it again.
#[test]
fn a_new_file_under_an_in_place_grant_is_staged_and_published_without_replacing() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let authority = test_authority_with_existence(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceNew,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::New,
    )
    .unwrap();
    let target = root.join("target");
    let mut ops = authority.test_ops();
    let mut run = |mut request: Request| -> Result<(Request, proto::Response)> {
        let settlement = authority.authorize(&mut request, false)?;
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        Ok((request, response))
    };
    let prepare = |inplace, attempt| Request::Prepare {
        path: path_bytes(&target),
        size: 5,
        inplace,
        copy_id: [1; 16],
        mode: 0o644,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        group: None,
        attempt,
        create_if_missing: true,
        update: None,
    };
    let write = |inplace, attempt| {
        let data = b"hello".to_vec();
        Request::WriteRange {
            path: path_bytes(&target),
            inplace,
            copy_id: [1; 16],
            attempt,
            off: 0,
            hash: crate::fsops::content_digest(&data),
            data: data.into(),
        }
    };
    let error = run(prepare(true, 0)).unwrap_err().to_string();
    assert!(error.contains("only creates"), "{error}");
    // Staged, an interrupted attempt is retried.
    for attempt in [0, 1] {
        let (_, response) = run(prepare(false, attempt)).unwrap();
        assert!(
            matches!(response, proto::Response::Prepared(_)),
            "{response:?}"
        );
        let (_, response) = run(write(false, attempt)).unwrap();
        assert!(
            !matches!(
                response,
                proto::Response::Err(_) | proto::Response::EndpointError(_)
            ),
            "{response:?}"
        );
        assert!(!target.exists());
    }
    let mut finalize = finalize_request(&target, Any);
    if let Request::Finalize { meta, .. } = &mut finalize {
        meta.mode = 0o100644;
    }
    let (finalize, response) = run(finalize).unwrap();
    assert!(
        matches!(
            finalize,
            Request::Finalize {
                condition: Absent,
                ..
            }
        ),
        "{finalize:?}"
    );
    assert!(
        !matches!(
            response,
            proto::Response::Err(_) | proto::Response::EndpointError(_)
        ),
        "{response:?}"
    );
    assert_eq!(fs::read(&target).unwrap(), b"hello");
}

/// A refused in-place preparation leaves a new file staged: under a grant
/// that only creates it (an `--as-new` root), a file that appears at its
/// name meanwhile takes no in-place write. (The reviewer's reproducer.)
#[test]
fn a_refused_in_place_preparation_keeps_a_new_file_staged() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let target = root.join("target");
    let authority = test_authority_with_existence(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceNew,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::ExactPath,
        RootExistence::New,
    )
    .unwrap();
    let mut ops = authority.test_ops();
    let mut run = |mut request: Request| -> Result<proto::Response> {
        let settlement = authority.authorize(&mut request, false)?;
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        Ok(response)
    };
    let prepare = |inplace| Request::Prepare {
        path: path_bytes(&target),
        size: 5,
        inplace,
        copy_id: [1; 16],
        mode: 0o644,
        flags: 0,
        acl: false,
        scanned: proto::ScannedDestination::Unknown,
        group: None,
        attempt: 0,
        create_if_missing: true,
        update: None,
    };
    let response = run(prepare(false)).unwrap();
    assert!(
        matches!(response, proto::Response::Prepared(_)),
        "{response:?}"
    );
    // An unrelated file arrives before the new file is published.
    fs::write(&target, b"theirs").unwrap();
    let error = run(prepare(true)).unwrap_err();
    assert!(error.to_string().contains("only creates"), "{error}");
    // The receiver holds no in-place file to write.
    let data = b"HELLO".to_vec();
    let write = run(Request::WriteRange {
        path: path_bytes(&target),
        inplace: true,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(&data),
        data: data.into(),
    });
    assert!(
        write.as_ref().is_ok_and(|response| matches!(
            response,
            proto::Response::Err(_) | proto::Response::EndpointError(_)
        )),
        "{write:?}"
    );
    assert_eq!(fs::read(&target).unwrap(), b"theirs");
}

/// Under an in-place grant that may replace files, a new file inside the
/// destination (not its root), as `--inplace --if-exists=error` sends it, is
/// staged and published without replacing anything: one put at its name
/// before publication keeps its contents.
#[test]
fn a_new_file_inside_an_in_place_grant_is_staged_and_replaces_nothing() {
    use proto::TargetCondition::Absent;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    let authority = test_authority_with_existence(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceNew,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    let mut ops = authority.test_ops();
    let mut run = |mut request: Request| -> Result<(Request, proto::Response)> {
        let settlement = authority.authorize(&mut request, false)?;
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        Ok((request, response))
    };
    let failed = |response: &proto::Response| {
        matches!(
            response,
            proto::Response::Err(_) | proto::Response::EndpointError(_)
        )
    };
    let staged = |file: &Path, copy_id: proto::CopyId| {
        vec![
            Request::Prepare {
                path: path_bytes(file),
                size: 5,
                inplace: false,
                copy_id,
                mode: 0o644,
                flags: 0,
                acl: false,
                scanned: crate::proto::ScannedDestination::Unknown,
                group: None,
                attempt: 0,
                create_if_missing: true,
                update: None,
            },
            Request::WriteRange {
                path: path_bytes(file),
                inplace: false,
                copy_id,
                attempt: 0,
                off: 0,
                hash: crate::fsops::content_digest(b"hello"),
                data: b"hello".to_vec().into(),
            },
        ]
    };
    let finalize = |file: &Path, copy_id: proto::CopyId| {
        let mut request = finalize_request(file, Absent);
        if let Request::Finalize {
            copy_id: id, meta, ..
        } = &mut request
        {
            *id = copy_id;
            meta.mode = 0o100644;
        }
        request
    };
    // Staged, it is published at its name.
    let new = root.join("target/new");
    for request in staged(&new, [1; 16]) {
        let (_, response) = run(request).unwrap();
        assert!(!failed(&response), "{response:?}");
    }
    let (finalize_new, response) = run(finalize(&new, [1; 16])).unwrap();
    assert!(
        matches!(
            finalize_new,
            Request::Finalize {
                condition: Absent,
                ..
            }
        ),
        "{finalize_new:?}"
    );
    assert!(!failed(&response), "{response:?}");
    assert_eq!(fs::read(&new).unwrap(), b"hello");
    // A file put at the name before publication keeps its contents.
    let raced = root.join("target/raced");
    for request in staged(&raced, [2; 16]) {
        run(request).unwrap();
    }
    fs::write(&raced, b"theirs").unwrap();
    let (_, response) = run(finalize(&raced, [2; 16])).unwrap();
    assert!(failed(&response), "{response:?}");
    assert_eq!(fs::read(&raced).unwrap(), b"theirs");
}

/// `--in-place=new --as-new` on the command-restricted path never reaches
/// an existing file: a grant whose new root exists is refused when it is
/// redeemed, and a root that appears after that is neither staged over nor
/// written in place.
#[test]
fn an_in_place_as_new_root_that_exists_is_refused_and_unchanged() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let target = root.join("target");
    let grant = || {
        test_authority_with_existence(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::InPlaceNew,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::ExactPath,
            RootExistence::New,
        )
    };
    fs::write(&target, b"theirs").unwrap();
    assert!(grant().is_err());
    fs::remove_file(&target).unwrap();
    let authority = grant().unwrap();
    fs::write(&target, b"theirs").unwrap();
    let mut ops = authority.test_ops();
    let mut run = |mut request: Request| -> Result<proto::Response> {
        let settlement = authority.authorize(&mut request, false)?;
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        Ok(response)
    };
    let prepare = |inplace| Request::Prepare {
        path: path_bytes(&target),
        size: 5,
        inplace,
        copy_id: [1; 16],
        mode: 0o644,
        flags: 0,
        acl: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        group: None,
        attempt: 0,
        create_if_missing: true,
        update: None,
    };
    assert!(run(prepare(true)).is_err());
    // A stage, as without the option, is never published over it.
    run(prepare(false)).unwrap();
    run(Request::WriteRange {
        path: path_bytes(&target),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash: crate::fsops::content_digest(b"hello"),
        data: b"hello".to_vec().into(),
    })
    .unwrap();
    let mut finalize = finalize_request(&target, proto::TargetCondition::Any);
    if let Request::Finalize { meta, .. } = &mut finalize {
        meta.mode = 0o100644;
    }
    if let Ok(response) = run(finalize) {
        assert!(
            matches!(
                response,
                proto::Response::Err(_) | proto::Response::EndpointError(_)
            ),
            "{response:?}"
        );
    }
    assert_eq!(fs::read(&target).unwrap(), b"theirs");
}

#[test]
fn a_refusal_racing_the_results_end_is_still_counted() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let (secret, policy) = results_recipient();
    let authority = std::sync::Arc::new(existence_authority_with_results(&root, &policy, 30_000));
    let mut reader = start_results(&authority, secret);
    let mut ops = vec![Op::Mkdir {
        path: path_bytes(&root.join("outside")),
        mode: 0o755,
        condition: proto::TargetCondition::Any,
    }];
    // The first operation refuses the batch. Classifying its other requested
    // changes takes long enough for the control connection to end results.
    for _ in 0..20_000 {
        ops.push(Op::SetMeta {
            path: path_bytes(&target),
            meta: proto::Meta {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
                inode_metadata: None,
            },
            flags: 0,
            condition: proto::TargetCondition::Any,
            directory: true,
        });
    }
    let other = authority.clone();
    let worker = std::thread::spawn(move || {
        let mut request = Request::Apply { ops };
        assert!(other.authorize(&mut request, false).is_err());
    });
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let state = authority.state.lock().unwrap();
        if state.recorded_any {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "refusal did not arrive; in_flight={}",
            state.in_flight
        );
        drop(state);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let results = finish_results(&authority, &mut reader);
    worker.join().unwrap();
    assert_eq!(
        results.totals.refused, 1,
        "authenticated end omitted a refused request"
    );
}

/// A restricted receiver reports its destination's filesystem as an
/// ordinary one does, about the directory it approved: the destination
/// itself, checked for emptiness, or, while it is missing, the directory it
/// goes into, never checked for emptiness. The sender cannot choose another.
#[test]
fn filesystem_information_describes_the_approved_destination() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir(root.join("other")).unwrap();
    fs::write(root.join("other/file"), b"x").unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut ops = authority.test_ops();
    let mut inspect = |check_empty: bool, target: Option<proto::DestinationFilesystemTarget>| {
        let mut request = Request::DestinationFilesystemInfo {
            check_empty,
            target,
        };
        let settlement = authority.authorize(&mut request, false).unwrap();
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        let proto::Response::DestinationFilesystemInfo(info) = response else {
            panic!("unexpected response {response:?}")
        };
        (request, info)
    };
    let other = fs::metadata(root.join("other")).unwrap();
    let elsewhere = proto::DestinationFilesystemTarget {
        relative_path: b"other".to_vec(),
        dev: other.dev(),
        ino: other.ino(),
    };
    let (request, info) = inspect(true, Some(elsewhere.clone()));
    let Request::DestinationFilesystemInfo {
        check_empty: true,
        target: Some(chosen),
    } = request
    else {
        panic!("the authority chose no target: {request:?}")
    };
    assert_eq!(chosen.relative_path, b"target");
    assert_eq!(info.empty, Some(true));
    assert_eq!(info.device, fs::metadata(&target).unwrap().dev());

    fs::remove_dir(&target).unwrap();
    let (request, info) = inspect(true, Some(elsewhere));
    assert!(
        matches!(
            request,
            Request::DestinationFilesystemInfo {
                check_empty: false,
                target: None,
            }
        ),
        "{request:?}"
    );
    assert_eq!(info.empty, None);
}

/// Without filters or a mapping, a metadata change is authorized without
/// looking up what it changes: the kind matters only to a failure's record,
/// which looks it up then.
#[test]
fn metadata_changes_need_no_lookup_without_filters() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let closed = root.join("target/closed");
    fs::create_dir_all(&closed).unwrap();
    fs::write(closed.join("file"), b"x").unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut change = Request::Apply {
        ops: vec![Op::SetMeta {
            path: closed.join("file").as_os_str().as_bytes().to_vec(),
            meta: plain_meta(),
            flags: proto::flags::RECEIVER_MODE,
            condition: proto::TargetCondition::Any,
            directory: false,
        }],
    };
    let authorized = authority.authorize(&mut change, false);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
    authorized.unwrap();
}

/// What a signed mapping entry sets explicitly, the receiver applies
/// without the matching copy option, and only with exactly the entry's
/// values: other values, and other entries, still need the option.
#[test]
fn signed_mapping_metadata_is_applied_without_its_copy_options() {
    let root = crate::test_support::tempdir().unwrap();
    let target = root.path().join("target");
    fs::create_dir_all(&target).unwrap();
    let uid = unsafe { libc::getuid() };
    let manifest = format!(
        concat!(
            r#"{{"src":{{"encoding":"utf-8","value":"source"}},"dst":{{"encoding":"utf-8","value":"set"}},"metadata":{{"mode":416,"mtime":123,"mtime_nsec":456,"uid":{uid}}}}}"#,
            "\n",
            r#"{{"src":{{"encoding":"utf-8","value":"source"}},"dst":{{"encoding":"utf-8","value":"plain"}}}}"#,
            "\n"
        ),
        uid = uid
    )
    .into_bytes();
    let mut authority = test_authority(root.path(), DeletionPolicy::Forbid, 1024);
    authority.rules.copy.limits.max_entries = 100;
    authority.mapping = Some(Mutex::new(crate::mapping::Admission::new(
        crate::mapping::Authorization::from_contents(&manifest),
        authority.rules.copy.limits.max_entries,
    )));
    let settlement = authority
        .authorize(
            &mut Request::MappingChunk {
                offset: 0,
                data: manifest,
                finish: true,
            },
            true,
        )
        .unwrap();
    authority.settle(settlement, &proto::Response::Ok);
    let meta = |mode, mtime, uid| proto::Meta {
        inode_metadata: None,
        mode,
        uid,
        gid: 0,
        mtime,
        mtime_nsec: 456,
    };
    let flags = proto::flags::MODE | proto::flags::TIMES | proto::flags::OWNER;
    let set = path_bytes(&target.join("set"));
    let plain = path_bytes(&target.join("plain"));
    authority
        .check_metadata(&set, &meta(0o100640, 123, uid), flags)
        .unwrap();
    for (path, meta) in [
        (&set, meta(0o100644, 123, uid)),
        (&set, meta(0o100640, 124, uid)),
        (&set, meta(0o100640, 123, uid.wrapping_add(1))),
        (&plain, meta(0o100640, 123, uid)),
    ] {
        assert!(
            authority.check_metadata(path, &meta, flags).is_err(),
            "{meta:?}"
        );
    }
    // A preparation names the entry's mode for the file to come.
    authority
        .check_preparation_flags(&set, 0o640, proto::flags::MODE | proto::flags::TIMES)
        .unwrap();
    assert!(authority
        .check_preparation_flags(&set, 0o644, proto::flags::MODE)
        .is_err());
}

/// A grant that keeps existing objects keeps a file another program puts
/// at a new file's name while the copy runs, whether the receiver finds it
/// when it authorizes the file or when it publishes it. That is no refusal
/// or failure: nothing changed, as the grant asks, and the results list
/// nothing for it.
#[test]
fn files_the_keep_policy_keeps_are_neither_refused_nor_failed() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    let mut reader = start_results(&authority, secret);
    // There when the receiver authorizes it: the publication finds it.
    fs::write(target.join("early"), b"theirs").unwrap();
    let mut early = small_put(&target.join("early"));
    let settlement = authority.authorize(&mut early, false).unwrap();
    let response = authority.test_ops().handle(&early);
    authority.settle(settlement, &response);
    // Appears after the receiver authorizes it.
    let mut late = small_put(&target.join("late"));
    let settlement = authority.authorize(&mut late, false).unwrap();
    fs::write(target.join("late"), b"theirs").unwrap();
    let response = authority.test_ops().handle(&late);
    authority.settle(settlement, &response);
    assert!(
        matches!(&response, proto::Response::Applied(errors) if errors[0].is_err())
            || matches!(&response, proto::Response::PublishedBatch(results) if results[0].is_err()),
        "{response:?}"
    );
    for name in ["early", "late"] {
        assert_eq!(fs::read(target.join(name)).unwrap(), b"theirs", "{name}");
    }
    let results = finish_results(&authority, &mut reader);
    assert_eq!((results.totals.refused, results.totals.failed), (0, 0));
    assert!(results.changes().is_empty(), "{:?}", results.records);
    // Each authorized change counts against the entry limit, kept or not.
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

/// The small-copy shortcut works on a restricted receiver: the receiver
/// opens the directory beneath the root its authority holds, each file
/// passes the grant's rules, payloads are held to what the preparation
/// asked for, and the results list what it published.
#[test]
fn small_copies_publish_through_a_restricted_receiver() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("old"), b"stale contents").unwrap();
    let key = generate_results_key(EnrollmentId::random()).unwrap();
    let (secret, policy) = results_recipient();
    let mut authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        Some((key, policy)),
    )
    .unwrap();
    // Each of the copy's three preparations counts its three files.
    authority.rules.copy.limits.max_entries = 9;
    let authority = std::sync::Arc::new(authority);
    let mut reader = start_results(&authority, secret);
    let mut ops = authority.test_ops();
    let mut gate = PatchStreamGate::new(authority.clone());
    let in_flight = || authority.state.lock().unwrap().in_flight;
    let names = ["one", "two", "old"];
    let contents: Vec<Vec<u8>> = names
        .iter()
        .map(|name| name.repeat(3).into_bytes())
        .collect();
    let offer = |directory: &Path| proto::SmallCopyRequest {
        reuse_block_size: None,
        if_exists: crate::cli::IfExists::Update,
        matching_flags: 0,
        hash_policy: authority.hash_policy(),
        copy_if: None,
        directory: path_bytes(directory),
        create_directory: None,
        symlink_policy: proto::OperatorSymlinkPolicy::Refuse,
        request_prefix: path_bytes(directory),
        identity: proto::SmallCopyIdentity {
            copy_id: [8; 16],
            dst_leaf: None,
        },
        flags: 0,
        files: names
            .iter()
            .zip(&contents)
            .map(|(name, data)| proto::SmallCopyFile {
                path: path_bytes(&directory.join(name)),
                expression_source: None,
                size: data.len() as u64,
                meta: plain_meta(),
            })
            .collect(),
        payloads: Vec::new(),
    };
    let payloads = |sizes_off_by: usize| -> Vec<proto::SmallCopyPayload> {
        contents
            .iter()
            .enumerate()
            .map(|(index, data)| {
                let data = data[..data.len() - sizes_off_by].to_vec();
                proto::SmallCopyPayload {
                    index: index as u32,
                    hash: crate::fsops::content_digest(&data),
                    data,
                }
            })
            .collect()
    };

    // Only into the signed destination.
    let error = execute_on_connection(
        &mut gate,
        &mut ops,
        Request::PrepareSmallFiles(offer(&root)),
    )
    .unwrap_err();
    assert!(
        error.contains("other than the signed destination"),
        "{error}"
    );

    // Nor with contents that nothing has asked for yet.
    let error = execute_on_connection(
        &mut gate,
        &mut ops,
        Request::PrepareSmallFiles(proto::SmallCopyRequest {
            payloads: payloads(0),
            ..offer(&target)
        }),
    )
    .unwrap_err();
    assert!(error.contains("only once they are requested"), "{error}");
    assert_eq!(in_flight(), 0);
    assert!(!target.join("one").exists());

    // Nor may it create the directory.
    let error = execute_on_connection(
        &mut gate,
        &mut ops,
        Request::PrepareSmallFiles(proto::SmallCopyRequest {
            create_directory: Some(0o777),
            ..offer(&target)
        }),
    )
    .unwrap_err();
    assert!(error.contains("into an existing directory"), "{error}");
    assert_eq!(in_flight(), 0);

    // A preparation waits for its payloads, which must be the ones it
    // asked for; refused payloads end it with nothing changed.
    let prepare = || Request::PrepareSmallFiles(offer(&target));
    assert!(matches!(
        execute_on_connection(&mut gate, &mut ops, prepare()),
        Ok(proto::Response::SmallFilesPrepared { needed, .. }) if needed == [true; 3]
    ));
    assert_eq!(in_flight(), 1);
    let error = execute_on_connection(&mut gate, &mut ops, Request::CopySmallFiles(payloads(1)))
        .unwrap_err();
    assert!(
        error.contains("differ from what its preparation asked"),
        "{error}"
    );
    assert_eq!(in_flight(), 0);
    assert!(!target.join("one").exists());

    // So does the connection's next request.
    assert!(matches!(
        execute_on_connection(&mut gate, &mut ops, prepare()),
        Ok(proto::Response::SmallFilesPrepared { .. })
    ));
    execute_on_connection(
        &mut gate,
        &mut ops,
        Request::ConfigureHashing(authority.hash_policy()),
    )
    .unwrap();
    assert_eq!(in_flight(), 0);
    // Both preparations count their three files, though neither ran.
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        6
    );

    // A telemetry sample in between does not.
    assert!(matches!(
        execute_on_connection(&mut gate, &mut ops, prepare()),
        Ok(proto::Response::SmallFilesPrepared { .. })
    ));
    let sample = gate.authorize(&mut Request::TransportStats, false).unwrap();
    gate.settle(sample, &proto::Response::Ok, false);
    let response =
        execute_on_connection(&mut gate, &mut ops, Request::CopySmallFiles(payloads(0))).unwrap();
    assert!(
        matches!(
            &response,
            proto::Response::SmallFilesCopied(proto::SmallCopyResponse {
                outcome: proto::SmallCopyOutcome::Published(results),
                ..
            }) if results.iter().all(|result| result.error.is_none()
                && result.disposition == proto::SmallCopyDisposition::Copied)
        ),
        "{response:?}"
    );
    assert_eq!(in_flight(), 0);
    for (name, data) in names.iter().zip(&contents) {
        assert_eq!(&fs::read(target.join(name)).unwrap(), data, "{name}");
    }
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        9
    );
    let results = finish_results(&authority, &mut reader);
    assert_eq!(results.totals.files_transferred, 3);
    assert_eq!((results.totals.refused, results.totals.failed), (4, 0));
    for name in names {
        assert!(
            results.has("transfer_file", name.as_bytes(), "succeeded"),
            "{name}"
        );
    }
}

/// A destination named through a link to its directory, whose own link
/// names where it leads by an absolute path: the receiver compares that
/// path with where the directory really is, not the name the grant uses.
#[test]
fn follow_dst_compares_absolute_link_targets_with_the_real_directory() {
    let temporary = crate::test_support::tempdir().unwrap();
    let parent = temporary.path().join("parent");
    let real = parent.join("data/real");
    fs::create_dir_all(&real).unwrap();
    symlink(&parent, temporary.path().join("alias")).unwrap();
    symlink(&real, parent.join("target")).unwrap();
    let named = temporary.path().join("alias/target");
    let mut args =
        Args::try_parse_from(["syq rsync", "-r", "host-a:data/", "host-b:/unused"]).unwrap();
    args.normalize();
    let source = Location::parse("host-a:data/").unwrap();
    let grant = copy_operation(
        &args,
        std::slice::from_ref(&source),
        named.as_os_str().as_bytes(),
    )
    .unwrap();
    let authority = RestrictedAuthority::new(
        ConfinedRoot::resolve(named.as_os_str().as_bytes(), &[], true, None).unwrap(),
        {
            let mut rules = DestinationRules::for_test(grant);
            rules.copy.options.follow_dst = true;
            rules
        },
        [0; 32],
        generate_results_key(EnrollmentId::random()).unwrap(),
        Instant::now() + std::time::Duration::from_secs(60),
        &[],
    )
    .unwrap();
    let mut put = small_put(&named.join("file"));
    let settlement = authority.authorize(&mut put, false).unwrap();
    let response = authority.test_ops().handle(&put);
    authority.settle(settlement, &response);
    assert_eq!(fs::read(real.join("file")).unwrap(), b"new", "{response:?}");
}

/// With `--follow-dst`, a destination reached through symlinks is the
/// directory they lead to, wherever that is: the receiver works beneath it,
/// under the signed destination's name. A link that leads into or above the
/// receiver's control plane, to nothing, or round in a loop is refused when
/// the grant is redeemed.
#[test]
fn follow_dst_copies_into_the_directory_a_destination_link_leads_to() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let real = root.join("data/real");
    fs::create_dir_all(&real).unwrap();
    fs::create_dir_all(temporary.path().join("outside")).unwrap();
    fs::create_dir_all(root.join(".ssh")).unwrap();
    let options = follow_destination(true);
    let protected = [ReceiverControlPath {
        path: path_bytes(&root.join(".ssh")),
        label: "protected SSH configuration directory",
    }];
    let authority = |target: &[u8], options| {
        let link = root.join("target");
        let _ = fs::remove_file(&link);
        symlink(OsStr::from_bytes(target), &link).unwrap();
        test_authority_with_options(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
            None,
            (options, &protected),
        )
    };
    let outside = temporary.path().join("outside");
    for (target, lands) in [
        (b"data/real".to_vec(), &real),
        (b"./data/../data/real/".to_vec(), &real),
        (path_bytes(&real), &real),
        // Outside the directory the destination is in.
        (b"../outside".to_vec(), &outside),
        (path_bytes(&outside), &outside),
        (
            b"../../../../../../../.."
                .iter()
                .chain(&path_bytes(&outside))
                .copied()
                .collect(),
            &outside,
        ),
    ] {
        let authority = authority(&target, options).unwrap();
        let mut put = small_put(&root.join("target/file"));
        let settlement = authority.authorize(&mut put, false).unwrap();
        let response = authority.test_ops().handle(&put);
        authority.settle(settlement, &response);
        assert_eq!(
            fs::read(lands.join("file")).unwrap(),
            b"new",
            "{target:?}: {response:?}"
        );
        fs::remove_file(lands.join("file")).unwrap();
        assert!(fs::symlink_metadata(root.join("target"))
            .unwrap()
            .file_type()
            .is_symlink());
    }
    // Without it, the link is the destination, and nothing follows it.
    let plain = authority(b"data/real", follow_destination(false)).unwrap();
    let mut put = small_put(&root.join("target/file"));
    assert!(
        plain.authorize(&mut put, false).is_err()
            || {
                let response = plain.test_ops().handle(&put);
                !matches!(&response, proto::Response::Applied(errors) if errors[0].is_ok())
                    && !matches!(&response, proto::Response::PublishedBatch(results) if results[0].is_ok())
            }
    );
    assert!(!real.join("file").exists());

    symlink("loop-b", root.join("loop-a")).unwrap();
    symlink("loop-a", root.join("loop-b")).unwrap();
    for (target, refusal) in [
        (b".ssh".to_vec(), "protected SSH configuration"),
        (
            path_bytes(&root.join(".ssh")),
            "protected SSH configuration",
        ),
        // Directories that hold a protected one.
        (b".".to_vec(), "holds the receiver's protected"),
        (b"..".to_vec(), "holds the receiver's protected"),
        (
            b"missing".to_vec(),
            "leads to missing, which does not exist",
        ),
        (b"loop-a".to_vec(), "too many symlinks"),
        (b"/".to_vec(), "resolves to /"),
    ] {
        let error = format!("{:#}", authority(&target, options).err().unwrap());
        assert!(error.contains(refusal), "{target:?}: {error}");
    }
}

/// `--follow-dst` (or `--follow`) is signed for the receiver to resolve;
/// with `--into` it cannot be combined with `--widen-dirs all`, whose
/// directories on the way to the destination a link would make ambiguous.
#[test]
fn follow_dst_is_signed_for_the_receiver() {
    for (options, follow) in [
        (&["--into", "/backup"][..], false),
        (&["--into", "/backup", "--follow-dst"][..], true),
        (&["--into", "/backup", "--follow"][..], true),
        (&["--as", "/backup", "--follow-dst"][..], true),
        (&["--as", "/backup"][..], false),
    ] {
        let mut argv: Vec<_> = ["cp", "--from", "host-a", "source", "--to", "host-b"]
            .map(std::ffi::OsString::from)
            .into();
        argv.extend(options.iter().map(std::ffi::OsString::from));
        let args = Args::parse_args(&argv).unwrap();
        validate_restricted_args(&args).unwrap();
        let copy = copy_operation(&args, &args.native.locations[..1], b"/backup").unwrap();
        assert_eq!(copy.options.follow_dst, follow, "{options:?}");
    }
    let args = Args::parse_args(
        &[
            "cp",
            "--from",
            "host-a",
            "source",
            "--to",
            "host-b",
            "--into",
            "/backup",
            "--follow-dst",
            "--widen-dirs=all",
        ]
        .map(std::ffi::OsString::from),
    )
    .unwrap();
    let error = validate_restricted_args(&args).unwrap_err().to_string();
    assert!(error.contains("--widen-dirs all"), "{error}");
}

/// With `--follow-dst`, a destination that does not exist yet, with no
/// symlink on the way, is created as any destination is; one whose missing
/// part lies past a symlink is created inside the directory the link leads
/// to.
#[test]
fn follow_dst_creates_a_destination_that_does_not_exist_yet() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("real")).unwrap();
    let options = follow_destination(true);
    // No symlink: the destination is the confinement root's missing child.
    let authority = test_authority_with_options(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        None,
        (options, &[]),
    )
    .unwrap();
    assert!(
        authority.root_path == path_bytes(&root),
        "{:?}",
        authority.root_path
    );
    // Missing components past a link resolve inside its target.
    let resolved = resolve_destination_links(
        &Root::open(&root).unwrap(),
        &path_bytes(&root),
        b"link/new/deeper",
    );
    symlink("real", root.join("link")).unwrap();
    assert!(
        resolved.unwrap().is_none(),
        "nothing to follow before the link exists"
    );
    let found = resolve_destination_links(
        &Root::open(&root).unwrap(),
        &path_bytes(&root),
        b"link/new/deeper",
    )
    .unwrap()
    .unwrap();
    assert_eq!(found.existing, vec![b"real".to_vec()]);
    assert_eq!(found.signed_components, 1);
}

/// A confinement root of `/` names everything beneath it, so restricted
/// lookups work there, and an absolute destination symlink resolves inside
/// it.
#[test]
fn a_confinement_root_of_slash_names_paths_beneath_it() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/file"), b"there").unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    authority.root = std::sync::Arc::new(Root::open(Path::new("/")).unwrap());
    authority.root_path = b"/".to_vec();
    assert!(authority
        .rooted_metadata(&path_bytes(&root.join("target/file")))
        .unwrap()
        .is_some_and(|metadata| metadata.is_file()));
    let mut ops = authority.test_ops();
    assert!(matches!(
        ops.handle(&Request::StatMany {
            paths: vec![path_bytes(&root.join("target/file"))],
            sources: None,
            follow: false,
        }),
        proto::Response::Stats(entries) if entries[0].is_some()
    ));
    symlink(root.join("target"), root.join("absolute-link")).unwrap();
    let relative = path_bytes(&root.join("absolute-link"));
    let found =
        resolve_destination_links(&Root::open(Path::new("/")).unwrap(), b"/", &relative[1..])
            .unwrap()
            .unwrap();
    assert_eq!(
        found.existing.join(&b'/'),
        path_bytes(&root.join("target"))[1..].to_vec()
    );
}

/// With `--follow-dst`, the receiver follows a link another account made in
/// a sticky directory anyone can write to, such as /tmp, only as the kernel
/// would: not at all, whether the link is at the destination or above it.
#[test]
fn follow_dst_does_not_follow_another_accounts_link_in_tmp() {
    let temporary = crate::test_support::tempdir().unwrap();
    let target = temporary.path().join("target");
    fs::create_dir(&target).unwrap();
    let Some(shared) = crate::test_support::SharedDirectoryLink::new(&target) else {
        eprintln!("skipped: no sticky directory another account owns");
        return;
    };
    let slash = Root::open(Path::new("/")).unwrap();
    let link = path_bytes(&shared.0);
    let resolve = || resolve_destination_links(&slash, b"/", &link[1..]);
    let confine = || ConfinedRoot::resolve(&path_bytes(&shared.0.join("copy")), &[], true, None);
    // The account's own link is followed.
    assert_eq!(
        resolve().unwrap().unwrap().existing.join(&b'/'),
        path_bytes(&target)[1..].to_vec()
    );
    confine().unwrap();
    // Another account's is not.
    let other = crate::rooted::own_uid().wrapping_add(1);
    crate::rooted::FOLLOWER_FOR_TEST.with(|cell| cell.set(Some(other)));
    let at = resolve().err().map(|error| format!("{error:#}"));
    let above = confine().err().map(|error| format!("{error:#}"));
    crate::rooted::FOLLOWER_FOR_TEST.with(|cell| cell.set(None));
    for error in [at, above] {
        let error = error.expect("another account's link was followed");
        assert!(error.contains("anyone can write to"), "{error}");
    }
}

/// A followed destination that reaches the receiver's control files is
/// refused by identity, however the protected path or the destination is
/// spelled.
#[test]
fn followed_destinations_reaching_control_files_are_refused_by_identity() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("home/.ssh")).unwrap();
    symlink("home/.ssh", root.join("target")).unwrap();
    // The protected path, spelled through another name for the root.
    symlink(&root, temporary.path().join("alias")).unwrap();
    let protected = [ReceiverControlPath {
        path: path_bytes(&temporary.path().join("alias/home/.ssh")),
        label: "protected SSH configuration directory",
    }];
    let error = test_authority_with_options(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        None,
        (follow_destination(true), &protected),
    )
    .err()
    .unwrap();
    assert!(
        format!("{error:#}").contains("protected SSH configuration"),
        "{error:#}"
    );
}

/// Under `KeepFiles` (rsync `--ignore-existing`) an existing file keeps
/// its metadata as well as its contents; an existing directory still takes
/// the copy's metadata.
#[test]
fn keep_files_leaves_existing_files_metadata_alone() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(target.join("dir")).unwrap();
    fs::write(target.join("file"), b"theirs").unwrap();
    fs::set_permissions(target.join("file"), fs::Permissions::from_mode(0o600)).unwrap();
    let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    authority.rules.copy.policy.existing = ExistingDestinationPolicy::KeepFiles;
    authority.rules.copy.options.preserve_permissions = true;
    authority.rules.copy.options.receiver_managed_modes = false;
    let file = path_bytes(&target.join("file"));
    let mut mode = plain_meta();
    mode.mode = 0o644;
    for mut request in [
        Request::Apply {
            ops: vec![Op::SetFileMetaIfSame {
                path: file.clone(),
                meta: mode.clone(),
                flags: proto::flags::MODE,
                condition: proto::TargetCondition::Any,
            }],
        },
        Request::Apply {
            ops: vec![Op::SetMeta {
                path: file.clone(),
                meta: mode.clone(),
                flags: proto::flags::MODE,
                condition: proto::TargetCondition::Any,
                directory: false,
            }],
        },
        Request::FinishBasis {
            expected_hash: None,
            path: file.clone(),
            copy_id: [3; 16],
            meta: mode.clone(),
            flags: proto::flags::MODE,
            condition: proto::TargetCondition::Any,
        },
    ] {
        let error = authority.authorize(&mut request, false).unwrap_err();
        assert!(
            format!("{error:#}").contains("may not be modified"),
            "{error:#}"
        );
    }
    assert_eq!(
        fs::metadata(target.join("file"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let mut directory = Request::Apply {
        ops: vec![Op::SetMeta {
            path: path_bytes(&target.join("dir")),
            meta: mode,
            flags: proto::flags::MODE,
            condition: proto::TargetCondition::Any,
            directory: true,
        }],
    };
    authority.authorize(&mut directory, false).unwrap();
}

/// A file counts against the entry limit before its first change: an
/// in-place preparation, or a stage, even an empty one. Its publication
/// then counts nothing more.
#[test]
fn files_count_against_the_entry_limit_from_their_first_change() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let changes = |authority: &RestrictedAuthority| {
        authority.changes.load(std::sync::atomic::Ordering::Relaxed)
    };
    for (inplace, size) in [(true, 4), (false, 0)] {
        let mut authority = test_authority_with_results(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            if inplace {
                PublicationPolicy::InPlaceNew
            } else {
                PublicationPolicy::AtomicStaged
            },
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
            None,
        )
        .unwrap();
        authority.rules.copy.limits.max_entries = 2;
        let prepare = |index: u8| {
            let mut request = prepare_request(&target.join(format!("file-{index}")));
            if let Request::Prepare {
                inplace: request_inplace,
                size: request_size,
                copy_id,
                ..
            } = &mut request
            {
                *request_inplace = inplace;
                *request_size = size;
                *copy_id = [index; 16];
            }
            request
        };
        // A retried preparation of the same file counts once.
        for index in [1, 1, 2] {
            authority.authorize(&mut prepare(index), false).unwrap();
        }
        assert_eq!(changes(&authority), 2, "in place: {inplace}");
        let error = authority.authorize(&mut prepare(3), false).unwrap_err();
        assert!(
            format!("{error:#}").contains("entry limit exceeded"),
            "{error:#}"
        );
        // Publishing a file counted at preparation counts nothing more.
        let mut finalize = finalize_request(&target.join("file-1"), proto::TargetCondition::Any);
        if let Request::Finalize {
            inplace: finalize_inplace,
            copy_id,
            ..
        } = &mut finalize
        {
            *finalize_inplace = inplace;
            *copy_id = [1; 16];
        }
        authority.authorize(&mut finalize, false).unwrap();
        assert_eq!(changes(&authority), 2, "in place: {inplace}");
    }
}

/// A change counts once its request is authorized and is never given
/// back, even one the receiver reports it did not make.
#[test]
fn changes_that_made_nothing_stay_counted() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(target.join("taken")).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut request = Request::Apply {
        ops: ["taken", "partly", "fine"]
            .iter()
            .map(|name| Op::Mkdir {
                path: path_bytes(&target.join(name)),
                mode: 0o755,
                condition: proto::TargetCondition::Any,
            })
            .collect(),
    };
    let settlement = authority.authorize(&mut request, false).unwrap();
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        3
    );
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![
            Err(proto::WireError {
                condition_not_met: true,
                ..proto::WireError::from("the name was taken")
            }),
            Err(proto::WireError::from(
                "set metadata: failed after creating it",
            )),
            Ok(proto::Applied::Done),
        ]),
    );
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        3
    );
}

/// Where inode numbers cannot show which file a name leads to, the
/// receiver holds a change to whatever it observes at the name, not to the
/// sender's numbers; elsewhere it refuses numbers that name another file.
#[test]
fn changes_check_existence_only_where_numbers_mislead() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("file"), b"there").unwrap();
    let observed = fs::metadata(target.join("file")).unwrap();
    for trusted in [true, false] {
        let authority = existence_authority(
            &root,
            ExistingDestinationPolicy::MustExist,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
        )
        .unwrap();
        if !trusted {
            let mut profile = authority.root.profile();
            profile.link_counts_trusted = false;
            authority.root.assume_profile_for_test(profile);
        }
        let mut request = Request::Apply {
            ops: vec![Op::SetMeta {
                path: path_bytes(&target.join("file")),
                meta: plain_meta(),
                flags: 0,
                // Numbers the file there does not have.
                condition: proto::TargetCondition::Matches { dev: 1, ino: 1 },
                directory: false,
            }],
        };
        let authorized = authority.authorize(&mut request, false);
        if trusted {
            let Err(error) = authorized else {
                panic!("other numbers are refused")
            };
            assert!(
                format!("{error:#}").contains("does not match the object"),
                "{error:#}"
            );
            continue;
        }
        authorized.unwrap();
        let Request::Apply { ops } = &request else {
            unreachable!()
        };
        let Op::SetMeta { condition, .. } = &ops[0] else {
            unreachable!()
        };
        assert_eq!(
            *condition,
            proto::TargetCondition::Matches {
                dev: observed.dev(),
                ino: observed.ino(),
            }
        );
    }
}

/// A small copy counts its files against the entry limit when it is
/// prepared, and keeps the count when its staging fails.
#[test]
fn a_small_copy_counts_its_files_when_prepared() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let mut authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        None,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 1;
    authority.rules.copy.options.preserve_times = true;
    let authority = std::sync::Arc::new(authority);
    let mut ops = authority.test_ops();
    let mut gate = PatchStreamGate::new(authority.clone());
    let changes = || authority.changes.load(std::sync::atomic::Ordering::Relaxed);
    let offer = |file: &Path, if_exists| proto::SmallCopyRequest {
        reuse_block_size: None,
        if_exists,
        matching_flags: 0,
        hash_policy: authority.hash_policy(),
        copy_if: None,
        directory: path_bytes(&target),
        create_directory: None,
        symlink_policy: proto::OperatorSymlinkPolicy::Refuse,
        request_prefix: path_bytes(&target),
        identity: proto::SmallCopyIdentity {
            copy_id: [8; 16],
            dst_leaf: None,
        },
        flags: proto::flags::TIMES,
        files: vec![proto::SmallCopyFile {
            path: path_bytes(file),
            expression_source: None,
            size: 1,
            meta: plain_meta(),
        }],
        payloads: Vec::new(),
    };
    let payload = || {
        Request::CopySmallFiles(vec![proto::SmallCopyPayload {
            index: 0,
            data: b"x".to_vec(),
            hash: crate::fsops::content_digest(b"x"),
        }])
    };

    fs::write(target.join("other"), b"y").unwrap();
    let prepare = |gate: &mut PatchStreamGate, ops: &mut crate::fsops::FsOps| {
        let response = execute_on_connection(
            gate,
            ops,
            Request::PrepareSmallFiles(offer(
                &target.join("other"),
                crate::cli::IfExists::ErrorIfDifferent,
            )),
        )
        .unwrap();
        assert!(
            matches!(response, proto::Response::SmallFilesPrepared { .. }),
            "{response:?}"
        );
    };
    // Different contents under `error-if-different`: nothing is staged,
    // and the file still counts.
    prepare(&mut gate, &mut ops);
    assert_eq!(changes(), 1);
    let response = execute_on_connection(&mut gate, &mut ops, payload()).unwrap();
    assert!(
        matches!(
            response,
            proto::Response::SmallFilesCopied(proto::SmallCopyResponse {
                outcome: proto::SmallCopyOutcome::StagingFailed(_),
                ..
            })
        ),
        "{response:?}"
    );
    assert_eq!(changes(), 1);
    let refused = execute_on_connection(
        &mut gate,
        &mut ops,
        Request::PrepareSmallFiles(offer(
            &target.join("other"),
            crate::cli::IfExists::ErrorIfDifferent,
        )),
    )
    .unwrap_err();
    assert!(refused.contains("entry limit"), "{refused}");
    assert_eq!(changes(), 1);
    assert_eq!(fs::read(target.join("other")).unwrap(), b"y");
}

/// A small copy whose files all pass the receiver's quick check finishes in
/// its preparation's turn, with no payloads, and may change their metadata
/// there: it counts against the entry limit, and is refused past it.
#[test]
fn a_small_copy_without_payloads_counts_its_metadata_changes() {
    use std::os::unix::fs::PermissionsExt;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let kept = target.join("kept");
    fs::write(&kept, b"x").unwrap();
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o600)).unwrap();
    fs::File::options()
        .write(true)
        .open(&kept)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    let mut authority = test_authority_with_results(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        None,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 2;
    authority.rules.copy.options.preserve_times = true;
    authority.rules.copy.options.preserve_permissions = true;
    let authority = std::sync::Arc::new(authority);
    let mut ops = authority.test_ops();
    let mut gate = PatchStreamGate::new(authority.clone());
    let changes = || authority.changes.load(std::sync::atomic::Ordering::Relaxed);
    let mode = || fs::metadata(&kept).unwrap().permissions().mode() & 0o7777;
    let offer = |mode: u32| {
        Request::PrepareSmallFiles(proto::SmallCopyRequest {
            reuse_block_size: None,
            if_exists: crate::cli::IfExists::Update,
            matching_flags: 0,
            hash_policy: authority.hash_policy(),
            copy_if: None,
            directory: path_bytes(&target),
            create_directory: None,
            symlink_policy: proto::OperatorSymlinkPolicy::Refuse,
            request_prefix: path_bytes(&target),
            identity: proto::SmallCopyIdentity {
                copy_id: [8; 16],
                dst_leaf: None,
            },
            flags: proto::flags::TIMES | proto::flags::MODE,
            files: vec![proto::SmallCopyFile {
                path: path_bytes(&kept),
                expression_source: None,
                size: 1,
                meta: proto::Meta {
                    mode,
                    ..plain_meta()
                },
            }],
            payloads: Vec::new(),
        })
    };
    for (count, wanted) in [(1, 0o644), (2, 0o600)] {
        let response = execute_on_connection(&mut gate, &mut ops, offer(wanted)).unwrap();
        assert!(
            matches!(
                &response,
                proto::Response::SmallFilesCopied(proto::SmallCopyResponse {
                    outcome: proto::SmallCopyOutcome::Published(results),
                    ..
                }) if results[0].repair.is_some()
            ),
            "{response:?}"
        );
        assert_eq!((changes(), mode()), (count, wanted));
    }
    let refused = execute_on_connection(&mut gate, &mut ops, offer(0o644)).unwrap_err();
    assert!(refused.contains("entry limit"), "{refused}");
    assert_eq!((changes(), mode()), (2, 0o600));
}

/// A preparation that may neither create nor update its file only looks,
/// and so counts nothing against the entry limit: in place too, it creates
/// no file and resizes none this copy holds.
#[test]
fn an_in_place_preparation_that_only_looks_changes_nothing() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let authority = test_authority_with_policy(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceNew,
    );
    let mut ops = authority.test_ops();
    let changes = || authority.changes.load(std::sync::atomic::Ordering::Relaxed);
    let look = |path: &Path, size: u64| {
        let mut request = prepare_request(path);
        if let Request::Prepare {
            inplace,
            create_if_missing,
            size: declared,
            ..
        } = &mut request
        {
            *inplace = true;
            *create_if_missing = false;
            *declared = size;
        }
        request
    };
    let mut carry_out = |request: &mut Request| {
        let settlement = authority.authorize(request, false).unwrap();
        let response = ops.handle(request);
        authority.settle(settlement, &response);
        response
    };

    let response = carry_out(&mut look(&target.join("new"), 512));
    assert!(
        fs::symlink_metadata(target.join("new")).is_err(),
        "a look created a file: {response:?}"
    );
    assert_eq!(changes(), 0);

    // A file this copy holds keeps the size its creation declared.
    let mut create = prepare_request(&target.join("held"));
    if let Request::Prepare { inplace, .. } = &mut create {
        *inplace = true;
    }
    carry_out(&mut create);
    assert_eq!(fs::metadata(target.join("held")).unwrap().len(), 4);
    assert_eq!(changes(), 1);
    carry_out(&mut look(&target.join("held"), 512));
    assert_eq!(fs::metadata(target.join("held")).unwrap().len(), 4);
    assert_eq!(changes(), 1);
}

/// Two requests that may create the same file share its count against the
/// entry limit: one that finds its condition unmet keeps the count, and
/// the other still creates the file under it.
#[test]
fn a_refused_preparation_keeps_the_count_another_still_shares() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let mut authority = test_authority_with_policy(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceUpdate,
    );
    authority.rules.copy.limits.max_entries = 1;
    let mut ops = authority.test_ops();
    for index in 0..2 {
        let path = target.join(format!("file-{index}"));
        // In place, held to a file that is not there, and so refused.
        let mut stale = prepare_request(&path);
        if let Request::Prepare {
            inplace,
            size,
            update,
            ..
        } = &mut stale
        {
            *inplace = true;
            *size = 0;
            *update = Some(Box::new(proto::InPlaceUpdate {
                meta: plain_meta(),
                flags: 0,
                only: Some((0, 0)),
            }));
        }
        let mut create = stale.clone();
        if let Request::Prepare { update, .. } = &mut create {
            *update = None;
        }
        // The second file is past the limit.
        if index == 1 {
            let Err(error) = authority.authorize(&mut stale, false) else {
                panic!("a second file was authorized past the limit")
            };
            assert!(format!("{error:#}").contains("entry limit"), "{error:#}");
            continue;
        }
        let stale_settlement = authority.authorize(&mut stale, false).unwrap();
        let create_settlement = authority.authorize(&mut create, false);
        let stale_response = ops.handle(&stale);
        assert!(
            matches!(&stale_response, proto::Response::EndpointError(error) if error.condition_not_met),
            "{stale_response:?}"
        );
        authority.settle(stale_settlement, &stale_response);
        let create_settlement = create_settlement.unwrap();
        let create_response = ops.handle(&create);
        assert!(
            matches!(&create_response, proto::Response::Prepared(_)),
            "{create_response:?}"
        );
        authority.settle(create_settlement, &create_response);
        assert!(path.exists());
    }
    assert_eq!(
        authority.changes.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert!(!target.join("file-1").exists());
}

/// A destination reached through a symlink may not contain where a control
/// directory that does not exist yet would be: the copy would create it.
#[test]
fn followed_destinations_may_not_create_a_missing_control_directory() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("home")).unwrap();
    symlink("home", root.join("target")).unwrap();
    let protected = [ReceiverControlPath {
        path: path_bytes(&root.join("home/.ssh")),
        label: "protected SSH configuration directory",
    }];
    let error = test_authority_with_options(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::AtomicStaged,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
        None,
        (follow_destination(true), &protected),
    )
    .err()
    .expect("a destination that would hold the missing control directory");
    assert!(
        format!("{error:#}").contains("protected SSH configuration"),
        "{error:#}"
    );
}

/// A control path that is a symlink is protected where it really is: a
/// destination containing its target is refused, followed or not.
#[test]
fn a_symlinked_control_path_is_protected_where_it_leads() {
    for follow_dst in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        fs::create_dir_all(root.join("target/keys")).unwrap();
        fs::create_dir_all(temporary.path().join("home")).unwrap();
        symlink(root.join("target/keys"), temporary.path().join("home/.ssh")).unwrap();
        let protected = [ReceiverControlPath {
            path: path_bytes(&temporary.path().join("home/.ssh")),
            label: "protected SSH configuration directory",
        }];
        let error = test_authority_with_options(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Replace,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
            None,
            (follow_destination(follow_dst), &protected),
        )
        .err()
        .expect("a destination containing the control directory's target");
        assert!(
            format!("{error:#}").contains("protected SSH configuration"),
            "follow {follow_dst}: {error:#}"
        );
    }
}

/// Look `paths` up for the planner on `ops`, a connection of `authority`,
/// as a receiver does for every name it plans (`Request::StatMany`).
fn look_up_for_planner(
    authority: &RestrictedAuthority,
    ops: &mut crate::fsops::FsOps,
    paths: &[PathBuf],
) {
    let mut request = Request::StatMany {
        paths: paths.iter().map(|path| path_bytes(path)).collect(),
        sources: None,
        follow: false,
    };
    authority.authorize(&mut request, false).unwrap();
    let response = ops.handle(&request);
    assert!(
        matches!(&response, proto::Response::Stats(stats) if stats.len() == paths.len()),
        "{response:?}"
    );
}

/// Make `authority`'s root look like a filesystem without a no-replace
/// rename (`no_replace_rename`) or an exchange (`exchange`), as NFS is.
fn assume_lacking(authority: &RestrictedAuthority, no_replace_rename: bool, exchange: bool) {
    let mut profile = authority.root.profile();
    profile.atomic_no_replace_rename &= !no_replace_rename;
    profile.exchange &= !exchange;
    profile.hard_links = true;
    authority.root.assume_profile_for_test(profile);
}

fn small_put_with(path: &Path, condition: proto::TargetCondition) -> Request {
    let mut request = small_put(path);
    if let Request::PutSmallBatch(puts) = &mut request {
        puts[0].condition = condition;
    }
    request
}

/// The same with other contents. The very same request would only get the first answer
/// again.
fn other_contents(mut request: Request) -> Request {
    if let Request::PutSmallBatch(puts) = &mut request {
        puts[0].data = b"other".to_vec();
        puts[0].hash = crate::fsops::content_digest(b"other");
    }
    request
}

/// A new file whose answer was lost is sent again over another connection. A
/// restricted receiver gives the first answer again, too, whether the grant, the copy
/// or both keep it from replacing files, and tells of the file once. Another file at
/// such a name stays refused.
#[test]
fn a_new_file_sent_again_under_a_grant_gets_the_first_answer() {
    use proto::TargetCondition::{Absent, Any};
    for (policy, condition) in [
        (ExistingDestinationPolicy::Replace, Absent),
        (ExistingDestinationPolicy::Skip, Absent),
        (ExistingDestinationPolicy::Skip, Any),
    ] {
        // Without a no-replace rename the receiver relies on its own lookups.
        for lacking in [false, true] {
            let case = format!("{policy:?} {condition:?} {lacking}");
            let temporary = crate::test_support::tempdir().unwrap();
            let root = temporary.path().join("root");
            let target = root.join("target");
            fs::create_dir_all(&target).unwrap();
            let (secret, recipient) = results_recipient();
            let key = generate_results_key(EnrollmentId::random()).unwrap();
            let mut authority = test_authority_with_results(
                &root,
                DeletionPolicy::Forbid,
                1024,
                FilterPolicy::default(),
                PublicationPolicy::AtomicStaged,
                policy,
                DestinationPlacement::DirectoryContents,
                RootExistence::Any,
                Some((key, recipient)),
            )
            .unwrap();
            authority.rules.copy.limits.max_entries = 64;
            authority.rules.copy.options.preserve_times = true;
            if lacking {
                assume_lacking(&authority, true, false);
            }
            let path = |name: &str| target.join(name);
            let names = ["one", "foreign", "two"];
            let mut look = Request::StatMany {
                paths: vec![path_bytes(&path("one")), path_bytes(&path("two"))],
                sources: None,
                follow: false,
            };
            let mut ops = authority.test_ops();
            let mut settlement = authority.authorize(&mut look, false).unwrap();
            let response = settlement.execute(&mut ops, |ops| ops.handle(&look));
            authority.settle(settlement, &response);
            let mut reader = start_results(&authority, secret);
            fs::write(path("foreign"), b"new").unwrap();
            // A batch with a file of each kind, over a connection of its own.
            let send = |names: &[&str]| -> Vec<bool> {
                let puts = names.iter().flat_map(|name| {
                    let Request::PutSmallBatch(mut puts) = small_put_with(&path(name), condition)
                    else {
                        unreachable!()
                    };
                    puts[0].flags = proto::flags::TIMES;
                    puts[0].meta.mtime = 1_600_000_000;
                    puts
                });
                let mut request = Request::PutSmallBatch(puts.collect());
                let mut ops = authority.test_ops();
                let mut settlement = authority.authorize(&mut request, false).unwrap();
                let response = settlement.execute(&mut ops, |ops| ops.handle(&request));
                authority.settle(settlement, &response);
                match response {
                    proto::Response::Applied(results)
                    | proto::Response::AppliedInTurns(results, _) => {
                        results.iter().map(Result::is_ok).collect()
                    }
                    other => panic!("{case}: {other:?}"),
                }
            };
            assert_eq!(send(&names[..2]), [true, false], "{case}");
            let published = fs::metadata(path("one")).unwrap().ino();
            assert_eq!(send(&names), [true, false, true], "{case}");
            assert_eq!(send(&names), [true, false, true], "{case}");
            // It was not published again.
            assert_eq!(
                fs::metadata(path("one")).unwrap().ino(),
                published,
                "{case}"
            );
            assert_eq!(fs::read_dir(&target).unwrap().count(), 3, "{case}");
            let results = finish_results(&authority, &mut reader);
            assert_eq!(results.totals.files_transferred, 2, "{case}");
            let mut copied: Vec<_> = results
                .changes()
                .into_iter()
                .filter(|(_, _, disposition)| disposition == "succeeded")
                .map(|(action, path, _)| (action, path))
                .collect();
            copied.sort();
            let copy = |name: &[u8]| ("transfer_file".to_string(), name.to_vec());
            assert_eq!(copied, [copy(b"one"), copy(b"two")], "{case}");
        }
    }
}

/// A grant that keeps files lets the copy replace those that it made. A hard link made
/// at such a name ends that, and the put of the file before, sent again, does not
/// bring it back.
#[test]
fn a_repeated_answer_makes_no_file_the_grants_own_again() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    authority.rules.copy.options.hardlinks = true;
    let send = |mut request: Request| {
        let mut ops = authority.test_ops();
        let mut settlement = authority.authorize(&mut request, false).unwrap();
        let response = settlement.execute(&mut ops, |ops| ops.handle(&request));
        authority.settle(settlement, &response);
        response
    };
    let (name, source) = (target.join("name"), target.join("source"));
    let is_own = || authority.created_by_this_grant(&path_bytes(&name));
    let put = |path: &Path| small_put_with(path, proto::TargetCondition::Absent);
    for path in [&source, &name] {
        assert!(all_applied(&send(put(path))));
    }
    assert!(is_own());
    let linked = fs::metadata(&source).unwrap();
    fs::remove_file(&name).unwrap();
    let link = send(apply(Op::Hardlink {
        path: path_bytes(&name),
        source: path_bytes(&source),
        dev: linked.dev(),
        ino: linked.ino(),
        condition: proto::TargetCondition::Absent,
    }));
    assert!(all_applied(&link), "{link:?}");
    assert!(!is_own());
    assert!(all_applied(&send(put(&name))));
    assert!(!is_own());
    assert_eq!(fs::metadata(&name).unwrap().ino(), linked.ino());
}

/// Under a grant that creates nothing (`MustExist`), on a filesystem
/// without an exchange, a file the receiver's own lookup for the planner
/// found is replaced with no look of its own; one it did not look up is
/// looked at, and refused unless it exists; one the grant deleted counts as
/// found no more.
#[test]
fn must_exist_takes_the_receivers_own_lookups_for_existence() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    for name in ["found", "unlooked"] {
        fs::write(target.join(name), b"old").unwrap();
    }
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    assume_lacking(&authority, false, true);
    let mut ops = authority.test_ops();
    look_up_for_planner(
        &authority,
        &mut ops,
        &[target.join("found"), target.join("missing")],
    );
    // Only the file it found: a name found absent is of no use here.
    assert_eq!(authority.lookups.as_ref().unwrap().len(), 1);
    // Gone since the lookup: no look tells the authority so.
    fs::remove_file(target.join("found")).unwrap();
    authority
        .authorize(&mut small_put(&target.join("found")), false)
        .unwrap();
    // Not looked up: looked at.
    authority
        .authorize(&mut small_put(&target.join("unlooked")), false)
        .unwrap();
    let Err(error) = authority.authorize(&mut small_put(&target.join("missing")), false) else {
        panic!("a file was created under a grant that creates nothing")
    };
    assert!(KeptExisting::is(&error), "{error:#}");
    // Deleted by the grant: found no more.
    authority
        .authorize(
            &mut apply(Op::Unlink {
                path: path_bytes(&target.join("found")),
            }),
            false,
        )
        .unwrap();
    let Err(error) = authority.authorize(&mut small_put(&target.join("found")), false) else {
        panic!("a deleted file was created again")
    };
    assert!(KeptExisting::is(&error), "{error:#}");
}

/// The receiver records its lookups only where a publication needs them:
/// on a filesystem with a no-replace rename, keeping files, or an
/// exchange, replacing only existing ones, it records nothing and holds
/// every publication as it always has.
#[test]
fn lookups_are_recorded_only_where_publication_needs_them() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("there"), b"old").unwrap();
    for policy in [
        ExistingDestinationPolicy::Skip,
        ExistingDestinationPolicy::MustExist,
    ] {
        let authority = existence_authority(
            &root,
            policy,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
        )
        .unwrap();
        let mut profile = authority.root.profile();
        profile.atomic_no_replace_rename = true;
        profile.exchange = true;
        authority.root.assume_profile_for_test(profile);
        let mut ops = authority.test_ops();
        look_up_for_planner(
            &authority,
            &mut ops,
            &[target.join("there"), target.join("new")],
        );
        assert_eq!(authority.lookups.as_ref().unwrap().len(), 0, "{policy:?}");
        if policy == ExistingDestinationPolicy::Skip {
            // Nor a directory this receiver creates.
            carry_out(
                &authority,
                &mut ops,
                &mut apply(mkdir(&target.join("made"))),
            )
            .unwrap();
            assert_eq!(authority.lookups.as_ref().unwrap().len(), 0);
            let mut request = small_put(&target.join("new"));
            authority.authorize(&mut request, false).unwrap();
            assert_eq!(
                small_put_condition(&request),
                proto::TargetCondition::Absent
            );
        }
    }
    // A grant that replaces records nothing anywhere.
    let authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Replace,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    assert!(authority.lookups.is_none());
}

/// Carry out `request` on `ops`, a connection of `authority`, as a receiver
/// does, and give what it did to the one request it carries.
fn carry_out(
    authority: &RestrictedAuthority,
    ops: &mut crate::fsops::FsOps,
    request: &mut Request,
) -> Result<()> {
    let settlement = authority.authorize(request, false)?;
    let response = ops.handle(request);
    authority.settle(settlement, &response);
    match response {
        proto::Response::Applied(results) if results.len() == 1 => match &results[0] {
            Ok(_) => Ok(()),
            Err(error) => Err(anyhow::anyhow!("{error:?}")),
        },
        proto::Response::DestinationFilesystemInfo(_) => Ok(()),
        other => Err(anyhow::anyhow!("{other:?}")),
    }
}

/// Keeping existing files on a filesystem without a no-replace rename,
/// nothing was beneath a directory the receiver found empty, found missing
/// or created itself: a file published there is renamed into place
/// unchecked, once, as at a name its own lookup found absent. Beneath a
/// directory it found present, a name it never looked up is held to the
/// strict publication, which refuses one that exists.
///
/// Another program creating a name beneath such a directory, after the
/// receiver looked and before the rename, is the race every copy accepts:
/// that file is replaced, as an ordinary copy would replace it.
#[test]
fn keeping_files_renames_unchecked_beneath_directories_found_empty_or_made() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    assume_lacking(&authority, true, false);
    let mut ops = authority.test_ops();

    // The destination, found empty when the copy asked about it.
    carry_out(
        &authority,
        &mut ops,
        &mut Request::DestinationFilesystemInfo {
            check_empty: true,
            target: None,
        },
    )
    .unwrap();
    // Two publications of one name there: once only, so the second is
    // held to the strict publication, which refuses the name the first
    // took.
    let mut first = small_put_with(&target.join("new"), Absent);
    let mut second = other_contents(small_put_with(&target.join("new"), Any));
    let first_settlement = authority.authorize(&mut first, false).unwrap();
    let second_settlement = authority.authorize(&mut second, false).unwrap();
    assert_eq!(small_put_condition(&first), Any);
    assert_eq!(small_put_condition(&second), Absent);
    let response = ops.handle(&first);
    authority.settle(first_settlement, &response);
    assert_eq!(fs::read(target.join("new")).unwrap(), b"new");
    let response = ops.handle(&second);
    assert!(
        matches!(&response, proto::Response::Applied(results)
            if matches!(&results[0], Err(error) if error.condition_not_met)),
        "{response:?}"
    );
    authority.settle(second_settlement, &response);
    assert_eq!(fs::read(target.join("new")).unwrap(), b"new");

    // A directory this receiver created.
    carry_out(
        &authority,
        &mut ops,
        &mut apply(mkdir(&target.join("made"))),
    )
    .unwrap();
    let mut request = small_put_with(&target.join("made/file"), Absent);
    carry_out(&authority, &mut ops, &mut request).unwrap();
    assert_eq!(small_put_condition(&request), Any);

    // A directory found missing. Another program makes it, and a file in
    // it, after the lookup: the accepted race.
    look_up_for_planner(&authority, &mut ops, &[target.join("missing")]);
    fs::create_dir(target.join("missing")).unwrap();
    fs::write(target.join("missing/theirs"), b"theirs").unwrap();
    let mut request = small_put_with(&target.join("missing/theirs"), Absent);
    carry_out(&authority, &mut ops, &mut request).unwrap();
    assert_eq!(small_put_condition(&request), Any);
    assert_eq!(fs::read(target.join("missing/theirs")).unwrap(), b"new");

    // A directory found present says nothing of the names in it.
    fs::create_dir(target.join("old")).unwrap();
    fs::write(target.join("old/kept"), b"old").unwrap();
    look_up_for_planner(&authority, &mut ops, &[target.join("old")]);
    for name in ["kept", "unlooked"] {
        let mut request = small_put_with(&target.join("old").join(name), Any);
        let result = carry_out(&authority, &mut ops, &mut request);
        assert_eq!(small_put_condition(&request), Absent, "{name}");
        if name == "kept" {
            let error = result.unwrap_err();
            assert!(
                format!("{error:#}").contains("condition_not_met: true"),
                "{error:#}"
            );
        } else {
            result.unwrap();
        }
    }
    assert_eq!(fs::read(target.join("old/kept")).unwrap(), b"old");
}

/// Look a batch up for the planner on `ops`, a connection of `authority`,
/// as one `Request::PlanBatch` does.
fn look_up_batch(
    authority: &RestrictedAuthority,
    ops: &mut crate::fsops::FsOps,
    directories: &[PathBuf],
    others: &[PathBuf],
) -> (Vec<Option<proto::Entry>>, Option<Vec<Option<proto::Entry>>>) {
    let paths = |paths: &[PathBuf]| paths.iter().map(|path| path_bytes(path)).collect();
    let mut request = Request::PlanBatch {
        directories: paths(directories),
        others: paths(others),
        strict_metadata: false,
    };
    authority.authorize(&mut request, false).unwrap();
    match ops.handle(&request) {
        proto::Response::BatchPlan {
            directories,
            others,
        } => (directories, others),
        other => panic!("{other:?}"),
    }
}

/// A planner that keeps several batch lookups in flight asks about a batch
/// before it has applied the batches ahead of it: here, before it created
/// the directory the batch's files go into. It then drops that reply and
/// asks again in the batch's turn.
///
/// Keeping existing files on a filesystem without a no-replace rename, the
/// receiver publishes by what it recorded of its own lookups. The early
/// lookup of a name in a directory that is not there yet records nothing
/// for it; the directory's creation and the lookup in turn record what an
/// ordinary copy's would, and the file is renamed into place unchecked.
#[test]
fn an_early_batch_lookup_records_nothing_beneath_a_directory_not_yet_made() {
    use crate::fsops::lookups::Looked;
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("there"), b"old").unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    assume_lacking(&authority, true, false);
    let mut ops = authority.test_ops();
    let recorded = |name: &str| {
        authority
            .lookups
            .as_ref()
            .unwrap()
            .get(format!("target/{name}").as_bytes())
    };
    let made = target.join("made");
    let files = [made.join("first"), made.join("second")];

    // The early lookup, sent before the batch ahead creates the directory.
    let (_, found) = look_up_batch(&authority, &mut ops, &[], &files);
    assert!(matches!(found.as_deref(), Some([None, None])));
    assert_eq!(recorded("made/first"), None);
    assert_eq!(recorded("made/second"), None);
    assert_eq!(recorded("made"), None);

    // The batch ahead, in its turn, finds the directory missing and
    // creates it.
    let (found, _) = look_up_batch(&authority, &mut ops, std::slice::from_ref(&made), &[]);
    assert!(matches!(found[..], [None]));
    assert_eq!(recorded("made"), Some(Looked::Absent));
    carry_out(&authority, &mut ops, &mut apply(mkdir(&made))).unwrap();
    assert_eq!(recorded("made"), Some(Looked::Empty));

    // The lookup repeated in the batch's turn finds the names absent in a
    // directory that is there, and records that.
    let (_, found) = look_up_batch(&authority, &mut ops, &[], &files);
    assert!(matches!(found.as_deref(), Some([None, None])));
    assert_eq!(recorded("made/first"), Some(Looked::Absent));
    let mut request = small_put_with(&files[0], Absent);
    carry_out(&authority, &mut ops, &mut request).unwrap();
    assert_eq!(small_put_condition(&request), Any);
    assert_eq!(recorded("made/first"), Some(Looked::Claimed));
    assert_eq!(fs::read(&files[0]).unwrap(), b"new");
    // An early lookup that a later one repeats unchanged records the same
    // thing twice: a file found stays kept.
    for _ in 0..2 {
        let (_, found) = look_up_batch(&authority, &mut ops, &[], &[target.join("there")]);
        assert!(matches!(found.as_deref(), Some([Some(_)])));
        assert!(matches!(recorded("there"), Some(Looked::Present { .. })));
    }
    let error = carry_out(
        &authority,
        &mut ops,
        &mut small_put_with(&target.join("there"), Any),
    )
    .unwrap_err();
    assert!(KeptExisting::is(&error), "{error:#}");
    assert_eq!(fs::read(target.join("there")).unwrap(), b"old");
}

/// The same, where the batch ahead widens a directory that hides the
/// batch's files. A copy that keeps existing files widens no directory
/// that exists, so this arises replacing only existing files, on a
/// filesystem without an exchange, where the receiver records the files
/// its lookups find.
///
/// The early lookup cannot see into the directory and records nothing, so
/// a publication on its strength alone is looked at by the receiver. The
/// lookup in turn records the files that are there, and those alone.
#[test]
fn an_early_batch_lookup_records_nothing_in_a_directory_not_yet_widened() {
    use crate::fsops::lookups::Looked;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    let locked = target.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(locked.join("found"), b"old").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    authority.rules.copy.options.widen_dirs = DirectoryWidening::Rsync;
    assume_lacking(&authority, false, true);
    let mut ops = authority.test_ops();
    let lookups = authority.lookups.clone().unwrap();
    let files = [locked.join("found"), locked.join("missing")];

    // The early lookup, before the directory is widened.
    let (_, found) = look_up_batch(&authority, &mut ops, &[], &files);
    assert!(matches!(found.as_deref(), Some([None, None])));
    assert_eq!(lookups.len(), 0);

    // The batch ahead widens the directory.
    let metadata = fs::metadata(&locked).unwrap();
    let mut widen = Request::WidenDirectories {
        access: 0o300,
        remember: true,
        directories: vec![(
            path_bytes(&locked),
            proto::TargetCondition::Matches {
                dev: metadata.dev(),
                ino: metadata.ino(),
            },
        )],
    };
    let settlement = authority.authorize(&mut widen, false).unwrap();
    let response = ops.handle(&widen);
    assert!(
        matches!(&response, proto::Response::WidenedDirectories(outcomes)
            if outcomes.len() == 1 && outcomes[0].is_ok()),
        "{response:?}"
    );
    authority.settle(settlement, &response);

    // On the early reply alone nothing was recorded: the receiver looks
    // for itself, and creates nothing.
    let Err(error) = authority.authorize(&mut small_put(&locked.join("missing")), false) else {
        panic!("a file was created under a grant that creates nothing")
    };
    assert!(KeptExisting::is(&error), "{error:#}");

    // The lookup repeated in the batch's turn records the file it finds.
    let (_, found) = look_up_batch(&authority, &mut ops, &[], &files);
    assert!(matches!(found.as_deref(), Some([Some(_), None])));
    assert_eq!(lookups.len(), 1);
    assert!(matches!(
        lookups.get(b"target/locked/found"),
        Some(Looked::Present { .. })
    ));
    carry_out(&authority, &mut ops, &mut small_put(&locked.join("found"))).unwrap();
    assert_eq!(fs::read(locked.join("found")).unwrap(), b"new");
    let Err(error) = authority.authorize(&mut small_put(&locked.join("missing")), false) else {
        panic!("a file was created under a grant that creates nothing")
    };
    assert!(KeptExisting::is(&error), "{error:#}");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
}

/// A destination reached through links, which the receiver then holds as
/// its root, is known empty as one named directly is: keeping existing
/// files on a filesystem without a no-replace rename, a new file there is
/// renamed into place, not linked.
#[test]
fn an_empty_destination_reached_through_links_is_known_empty() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let real = root.join("data/real");
    fs::create_dir_all(&real).unwrap();
    let protected = [];
    for follow_dst in [false, true] {
        let link = root.join("target");
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&link);
        let published = if follow_dst {
            symlink("data/real", &link).unwrap();
            real.join("new")
        } else {
            fs::create_dir(&link).unwrap();
            link.join("new")
        };
        let _ = fs::remove_file(real.join("new"));
        let mut authority = test_authority_with_options(
            &root,
            DeletionPolicy::Forbid,
            1024,
            FilterPolicy::default(),
            PublicationPolicy::AtomicStaged,
            ExistingDestinationPolicy::Skip,
            DestinationPlacement::DirectoryContents,
            RootExistence::Any,
            None,
            (follow_destination(follow_dst), &protected),
        )
        .unwrap();
        authority.rules.copy.limits.max_entries = 64;
        assume_lacking(&authority, true, false);
        let mut ops = authority.test_ops();
        carry_out(
            &authority,
            &mut ops,
            &mut Request::DestinationFilesystemInfo {
                check_empty: true,
                target: None,
            },
        )
        .unwrap();
        let mut request = small_put_with(&root.join("target/new"), Absent);
        carry_out(&authority, &mut ops, &mut request).unwrap();
        assert_eq!(
            small_put_condition(&request),
            Any,
            "follow_dst {follow_dst}"
        );
        assert_eq!(fs::read(&published).unwrap(), b"new");
    }
}

/// The record holds a bounded number of names. Past it, a name is not
/// recorded and not given to a publication, which is then held to the
/// strict publication as if the receiver had not looked; names already
/// recorded keep being updated.
#[test]
fn a_full_record_holds_further_names_to_the_strict_publication() {
    use crate::fsops::lookups::{Claim, Looked, PlanningLookups, Recording};
    use proto::TargetCondition::Absent;
    let lookups = PlanningLookups::with_limit(Recording::Keep, 2);
    lookups.record(b"d", Looked::Empty);
    lookups.record(b"a", Looked::Absent);
    lookups.record(b"b", Looked::Absent);
    assert_eq!(lookups.len(), 2);
    assert_eq!(lookups.get(b"b"), None);
    lookups.record(b"a", Looked::Present { file_mode: None });
    assert_eq!(lookups.get(b"a"), Some(Looked::Present { file_mode: None }));
    // Beneath a directory found empty, but no room to remember the claim.
    assert_eq!(lookups.claim(b"d/x"), Claim::Unknown);
    assert_eq!(lookups.len(), 2);

    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    authority.lookups = Some(std::sync::Arc::new(PlanningLookups::with_limit(
        Recording::Keep,
        1,
    )));
    assume_lacking(&authority, true, false);
    let mut ops = authority.test_ops();
    look_up_for_planner(
        &authority,
        &mut ops,
        &[target.join("first"), target.join("second")],
    );
    assert_eq!(authority.lookups.as_ref().unwrap().len(), 1);
    let mut conditions = Vec::new();
    for name in ["first", "second"] {
        let mut request = small_put_with(&target.join(name), Absent);
        carry_out(&authority, &mut ops, &mut request).unwrap();
        conditions.push(small_put_condition(&request));
    }
    // One of the two was recorded and is renamed unchecked; the other is
    // held to the strict publication.
    conditions.sort_by_key(|condition| *condition == Absent);
    assert_eq!(conditions, [proto::TargetCondition::Any, Absent]);
}

/// Keeping existing files on a filesystem without a no-replace rename, the
/// receiver renames a file into place unchecked, with no link, only at a
/// name its own lookup for the planner found absent, and only once.
/// Whatever a sender asks: a name the receiver found present is kept; a
/// second publication of a name, and one at a name the receiver never
/// looked up, are held to the strict publication, which refuses a name
/// that exists.
///
/// Another program creating a name after the receiver found it absent, and
/// before the rename, is the race every copy accepts: that file is
/// replaced, as an ordinary copy would replace it.
#[test]
fn keeping_files_renames_unchecked_only_names_the_receiver_found_absent() {
    use proto::TargetCondition::{Absent, Any};
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    for name in ["present", "unlooked"] {
        fs::write(target.join(name), b"old").unwrap();
    }
    let mut authority = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    authority.rules.copy.limits.max_entries = 64;
    assume_lacking(&authority, true, false);
    let mut ops = authority.test_ops();
    let names = ["present", "absent", "twice", "failed", "raced"];
    let paths: Vec<_> = names.iter().map(|name| target.join(name)).collect();
    look_up_for_planner(&authority, &mut ops, &paths);
    assert_eq!(authority.lookups.as_ref().unwrap().len(), names.len());
    let publish = |ops: &mut crate::fsops::FsOps, request: &mut Request| {
        let settlement = authority.authorize(request, false)?;
        let response = ops.handle(request);
        authority.settle(settlement, &response);
        match response {
            proto::Response::Applied(results) if results.len() == 1 => match &results[0] {
                Ok(_) => Ok(()),
                Err(error) => Err(anyhow::anyhow!("{error:?}")),
            },
            other => Err(anyhow::anyhow!("{other:?}")),
        }
    };

    // Found present: kept, whatever the sender asks.
    for condition in [Any, Absent] {
        let Err(error) = publish(
            &mut ops,
            &mut small_put_with(&target.join("present"), condition),
        ) else {
            panic!("a file the receiver found was replaced")
        };
        assert!(KeptExisting::is(&error), "{error:#}");
    }
    assert_eq!(fs::read(target.join("present")).unwrap(), b"old");

    // Found absent: renamed into place unchecked.
    let mut request = small_put_with(&target.join("absent"), Absent);
    publish(&mut ops, &mut request).unwrap();
    assert_eq!(small_put_condition(&request), Any);
    let Request::PutSmallBatch(puts) = &request else {
        unreachable!()
    };
    assert_eq!(puts[0].scanned, proto::ScannedDestination::Absent);
    assert_eq!(fs::read(target.join("absent")).unwrap(), b"new");

    // Two publications of one name: the second is held to the strict
    // publication, which refuses the name the first has taken.
    let mut first = small_put_with(&target.join("twice"), Any);
    let mut second = other_contents(small_put_with(&target.join("twice"), Any));
    let first_settlement = authority.authorize(&mut first, false).unwrap();
    let second_settlement = authority.authorize(&mut second, false).unwrap();
    assert_eq!(small_put_condition(&first), Any);
    assert_eq!(small_put_condition(&second), Absent);
    let response = ops.handle(&first);
    authority.settle(first_settlement, &response);
    let response = ops.handle(&second);
    assert!(
        matches!(&response, proto::Response::Applied(results)
            if matches!(&results[0], Err(error) if error.condition_not_met)),
        "{response:?}"
    );
    authority.settle(second_settlement, &response);
    assert_eq!(fs::read(target.join("twice")).unwrap(), b"new");

    // A publication that failed has used the name up: another program's
    // file there since is kept.
    let mut request = small_put_with(&target.join("failed"), Any);
    let settlement = authority.authorize(&mut request, false).unwrap();
    authority.settle(
        settlement,
        &proto::Response::Applied(vec![Err(proto::WireError::from("failed"))]),
    );
    fs::write(target.join("failed"), b"theirs").unwrap();
    let mut request = small_put_with(&target.join("failed"), Any);
    let Err(error) = publish(&mut ops, &mut request) else {
        panic!("a used-up lookup let a file be replaced")
    };
    assert!(
        format!("{error:#}").contains("condition_not_met: true"),
        "{error:#}"
    );
    assert_eq!(fs::read(target.join("failed")).unwrap(), b"theirs");

    // Never looked up: held to the strict publication, which refuses the
    // name that exists, whatever the sender asks.
    let mut request = small_put_with(&target.join("unlooked"), Any);
    let Err(error) = publish(&mut ops, &mut request) else {
        panic!("a name the receiver never looked up was replaced")
    };
    assert_eq!(small_put_condition(&request), Absent);
    assert!(
        format!("{error:#}").contains("condition_not_met: true"),
        "{error:#}"
    );
    assert_eq!(fs::read(target.join("unlooked")).unwrap(), b"old");

    // The accepted race: another program's file, created after the
    // lookup found the name absent, is replaced.
    fs::write(target.join("raced"), b"theirs").unwrap();
    publish(&mut ops, &mut small_put_with(&target.join("raced"), Absent)).unwrap();
    assert_eq!(fs::read(target.join("raced")).unwrap(), b"new");
}

/// A grant that creates nothing (`--only-existing`) lets a small file that
/// exists be updated in place, as one it replaces would be, but not a file
/// be created in place.
#[test]
fn must_exist_updates_existing_files_in_place_and_creates_none() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("there"), b"old contents").unwrap();
    let authority = test_authority_with_existence(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceUpdate,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    let block = authority.rules.copy.limits.hash_block_bytes;
    let mut patch = small_patch(&target.join("there"), 3, block, vec![None], b"new");
    patch.update_in_place = true;
    authority
        .authorize(&mut Request::PatchSmallBatch(vec![patch]), false)
        .unwrap();
    let mut create = prepare_request(&target.join("new"));
    if let Request::Prepare { inplace, .. } = &mut create {
        *inplace = true;
    }
    assert!(authority.authorize(&mut create, false).is_err());
}

/// A request that shared a file's count settles against the reservation it
/// shared: once that one is published and gone, a newer reservation of the
/// same file and partial keeps its own count.
#[test]
fn a_late_settlement_leaves_a_newer_reservations_count_alone() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let mut authority = test_authority_with_policy(
        &root,
        DeletionPolicy::Forbid,
        1024,
        FilterPolicy::default(),
        PublicationPolicy::InPlaceUpdate,
    );
    authority.rules.copy.limits.max_entries = 8;
    let mut ops = authority.test_ops();
    let changes = |authority: &RestrictedAuthority| {
        authority.changes.load(std::sync::atomic::Ordering::Relaxed)
    };
    let path = target.join("file");
    let mut first = prepare_request(&path);
    if let Request::Prepare { size, .. } = &mut first {
        *size = 0;
    }
    let mut late = first.clone();
    let first_settlement = authority.authorize(&mut first, false).unwrap();
    let late_settlement = authority.authorize(&mut late, false).unwrap();
    let response = ops.handle(&first);
    authority.settle(first_settlement, &response);
    let mut publish = finalize_request(&path, proto::TargetCondition::Any);
    let settlement = authority.authorize(&mut publish, false).unwrap();
    let response = ops.handle(&publish);
    authority.settle(settlement, &response);
    assert!(path.exists());
    assert_eq!(changes(&authority), 1);
    // The same file and partial prepared again: a new change.
    let mut again = first.clone();
    let _again = authority.authorize(&mut again, false).unwrap();
    assert_eq!(changes(&authority), 2);
    // The late request found its condition unmet: its share was of the
    // published file's reservation, which is gone.
    authority.settle(
        late_settlement,
        &proto::Response::EndpointError(proto::WireError {
            condition_not_met: true,
            ..proto::WireError::from("gone")
        }),
    );
    assert_eq!(changes(&authority), 2);
}

/// What a publication replaces, the receiver tells itself without a look
/// where it knows: nothing, for a new name held to replace nothing, or what
/// its own lookup for the planner found. A sender's word is never taken.
#[test]
fn publications_tell_the_receiver_what_they_replace_where_the_authority_knows() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("scanned"), b"old").unwrap();
    fs::set_permissions(target.join("scanned"), fs::Permissions::from_mode(0o640)).unwrap();
    let scanned_of = |request: &Request| match request {
        Request::PutSmallBatch(puts) => puts[0].scanned,
        _ => unreachable!(),
    };
    let claimed = |path: &Path| {
        let mut request = small_put(path);
        if let Request::PutSmallBatch(puts) = &mut request {
            // What a sender might claim, which is never taken.
            puts[0].scanned = proto::ScannedDestination::File(0o4777);
        }
        request
    };
    let keep = existence_authority(
        &root,
        ExistingDestinationPolicy::Skip,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    let mut request = claimed(&target.join("new"));
    keep.authorize(&mut request, false).unwrap();
    assert_eq!(scanned_of(&request), proto::ScannedDestination::Absent);

    let update = existence_authority(
        &root,
        ExistingDestinationPolicy::MustExist,
        DestinationPlacement::DirectoryContents,
        RootExistence::Any,
    )
    .unwrap();
    assume_lacking(&update, false, true);
    look_up_for_planner(&update, &mut update.test_ops(), &[target.join("scanned")]);
    let mut request = claimed(&target.join("scanned"));
    update.authorize(&mut request, false).unwrap();
    assert_eq!(scanned_of(&request), proto::ScannedDestination::File(0o640));
}

/// A restricted receiver keeps existing files atomically: it refuses to be
/// told it may rename kept files into place unchecked.
#[test]
fn restricted_receivers_refuse_unchecked_keeps() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    fs::create_dir_all(root.join("target")).unwrap();
    let authority = test_authority(&root, DeletionPolicy::Forbid, 1024);
    let mut request = Request::ConfigurePreservation {
        selection: Default::default(),
        sparse: false,
        destination: true,
        follows_rsync: false,
        own_links: false,
        skips_unmet_conditions: true,
        unchecked_keep: true,
    };
    let Err(error) = authority.authorize(&mut request, false) else {
        panic!("an unchecked keep was authorized")
    };
    assert!(
        format!("{error:#}").contains("keeps existing files atomically"),
        "{error:#}"
    );
}

/// A path lies beneath a prefix only across a slash; `/` is a prefix of
/// every absolute path only for the protected-path rule.
#[test]
fn paths_lie_beneath_a_prefix_only_across_a_slash() {
    assert_eq!(beneath(b"/a/b/c", b"/a/b"), Some(&b"c"[..]));
    assert_eq!(beneath(b"/a/b", b"/a/b"), None);
    assert_eq!(beneath(b"/a/bc", b"/a/b"), None);
    assert_eq!(beneath(b"/a", b"/"), None);
    assert!(at_or_beneath(b"/a/b", b"/a/b"));
    assert!(at_or_beneath(b"/a/b/c", b"/a/b"));
    assert!(!at_or_beneath(b"/a/bc", b"/a/b"));
    assert!(!at_or_beneath(b"/a", b"/"));
    assert!(path_is_at_or_below(b"/a", b"/"));
    assert!(path_is_at_or_below(b"/", b"/"));
    assert!(!path_is_at_or_below(b"/a/bc", b"/a/b"));
    let scope = |descendants| MutationScope {
        path: b"/a/b".to_vec(),
        descendants,
    };
    assert!(RestrictedAuthority::scope_allows(&scope(false), b"/a/b"));
    assert!(!RestrictedAuthority::scope_allows(&scope(false), b"/a/b/c"));
    assert!(RestrictedAuthority::scope_allows(&scope(true), b"/a/b/c"));
    assert!(!RestrictedAuthority::scope_allows(&scope(true), b"/a/bc"));
}

/// Requests that each find a state directory missing create it at once, as
/// two approvals arriving together do for the enrollments directory: those
/// that lose the race use the directory the winner made.
#[test]
fn requests_creating_a_state_directory_at_once_all_use_it() {
    for _ in 0..20 {
        let root = crate::test_support::tempdir().unwrap();
        let directory = root.path().join("enrollments");
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    ensure_directory(&directory, 0o700).unwrap();
                });
            }
        });
        assert!(directory.is_dir());
    }
}

/// A symlink or a file where a state directory belongs is refused, even a
/// symlink to a real directory.
#[test]
fn a_state_directory_must_be_a_real_directory() {
    let root = crate::test_support::tempdir().unwrap();
    let real = root.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = root.path().join("link");
    symlink(&real, &link).unwrap();
    let file = root.path().join("file");
    fs::write(&file, b"").unwrap();
    for path in [&link, &file] {
        let error = ensure_directory(path, 0o700).unwrap_err();
        assert!(
            format!("{error:#}").ends_with("is not a real directory"),
            "{error:#}"
        );
    }
}

/// What a sender learns about files in the destination of a signed copy: the
/// hashes of whole units (`proto::MIN_HASH_BLOCK_BYTES`), and of what a file
/// holds past its last one. Hashes of less would let it find the contents by
/// trying every value of a byte at a time, whether it asks for them outright
/// or has old bytes mixed with its own.
#[test]
fn a_sender_gets_no_hash_of_part_of_a_unit() {
    const UNIT: usize = proto::MIN_HASH_BLOCK_BYTES as usize;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let secret: Vec<u8> = (0..2 * UNIT + 1000)
        .map(|at| (at % 251 + 1) as u8)
        .collect();
    // One byte into the second unit.
    let cut = UNIT + 1;
    let mut attempts = 0;
    // A new authority for each route, for a file of its own.
    let mut fresh = |in_place: bool| {
        attempts += 1;
        let path = target.join(format!("secret{attempts}"));
        fs::write(&path, &secret).unwrap();
        let mut authority = if in_place {
            in_place_update_test_authority_for(&root, 100)
        } else {
            test_authority(&root, DeletionPolicy::Forbid, 64 << 20)
        };
        authority.rules.copy.limits.hash_block_bytes = UNIT as u64;
        let ops = authority.test_ops();
        (authority, ops, path)
    };
    fn call(
        authority: &RestrictedAuthority,
        ops: &mut crate::fsops::FsOps,
        mut request: Request,
    ) -> Result<proto::Response> {
        let settlement = authority.authorize(&mut request, false)?;
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        match response {
            proto::Response::Err(error) => bail!("{error}"),
            proto::Response::EndpointError(error) => bail!("{}", error.message),
            response => Ok(response),
        }
    }
    let id = [7; 16];
    let window =
        |path: &Path, final_basis, off: usize, len: usize, block: usize| Request::HashWindow {
            final_basis,
            path: path_bytes(path),
            copy_id: id,
            off: off as u64,
            len: len as u32,
            block: block as u64,
            attempt: 0,
        };
    let stage = |path: &Path, len: usize| Request::StageBasis {
        path: path_bytes(path),
        copy_id: id,
        len: len as u64,
        block: UNIT as u64,
        allow_final: true,
        attempt: 0,
    };
    let write = |path: &Path, inplace, off: usize, data: &[u8]| Request::WriteRange {
        path: path_bytes(path),
        inplace,
        copy_id: id,
        attempt: 0,
        off: off as u64,
        hash: crate::fsops::content_digest(data),
        data: data.to_vec().into(),
    };
    let prepare = |path: &Path, size: usize| Request::Prepare {
        path: path_bytes(path),
        size: size as u64,
        inplace: true,
        copy_id: id,
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: Some(Box::new(proto::InPlaceUpdate {
            meta: plain_meta(),
            flags: 0,
            only: None,
        })),
    };
    let hashes = |response: proto::Response| match response {
        proto::Response::Hashes(hashes)
        | proto::Response::HeldHashes { hashes, .. }
        | proto::Response::SeededBasis(proto::SeededBasis { hashes, .. }) => hashes,
        other => panic!("unexpected response {other:?}"),
    };
    let (authority, mut ops, path) = fresh(false);
    let digest = |bytes: &[u8]| authority.hash_policy().algorithm.hash(bytes);
    let first = digest(&secret[..UNIT]);
    let part = digest(&secret[UNIT..cut]);

    // Whole units, and the file's own end, are hashed.
    let whole = window(&path, true, 0, 2 * UNIT, UNIT);
    assert_eq!(
        hashes(call(&authority, &mut ops, whole).unwrap()),
        [first, digest(&secret[UNIT..2 * UNIT])]
    );
    let end = window(&path, true, 2 * UNIT, 1000, UNIT);
    assert_eq!(
        hashes(call(&authority, &mut ops, end).unwrap()),
        [digest(&secret[2 * UNIT..])]
    );
    // Smaller blocks, and blocks that start or end elsewhere, are not.
    for (off, len, block) in [
        (0, 1024, 1),
        (1, UNIT, UNIT),
        (0, 2 * UNIT, UNIT + 1),
        (UNIT - 1, 1, UNIT),
    ] {
        let request = window(&path, true, off, len, block);
        assert!(
            call(&authority, &mut authority.test_ops(), request).is_err(),
            "{off} {len} {block}"
        );
    }
    // A block that the file ends in does not show that end.
    let past = Request::HashBlocks {
        off: 2 * UNIT as u64,
        path: path_bytes(&path),
        source: None,
        which: proto::Which::Final,
        copy_id: id,
        block: UNIT as u64,
        len: UNIT as u64,
        attempt: 0,
    };
    assert_eq!(
        hashes(call(&authority, &mut ops, past).unwrap()),
        [digest(b"")]
    );
    let request = window(&path, true, UNIT, 1, UNIT);
    let mut other = authority.test_ops();
    assert!(!hashes(call(&authority, &mut other, request).unwrap()).contains(&part));

    // Nor are they for a new file that would be shorter.
    let hold = Request::HashAndHold {
        off: 0,
        path: path_bytes(&path),
        copy_id: id,
        block: UNIT as u64,
        len: cut as u64,
        condition: proto::TargetCondition::Any,
        update: None,
    };
    assert_eq!(hashes(call(&authority, &mut ops, hold).unwrap()), [first]);
    let blocks = Request::HashBlocks {
        off: 0,
        path: path_bytes(&path),
        source: None,
        which: proto::Which::Final,
        copy_id: id,
        block: UNIT as u64,
        len: cut as u64,
        attempt: 0,
    };
    assert_eq!(hashes(call(&authority, &mut ops, blocks).unwrap()), [first]);
    let batch = Request::HashExistingBatch {
        block: UNIT as u64,
        files: vec![existing_read(&path, cut as u64)],
        batch: 1,
        check_only: false,
    };
    let proto::Response::ExistingHashes(existing) = call(&authority, &mut ops, batch).unwrap()
    else {
        panic!("no hashes of existing files");
    };
    assert_eq!(existing[0].as_ref().unwrap().hashes, [first]);

    // A staged file that takes over old contents holds none of a unit it cuts.
    let zero = digest(&[0]);
    for seeds in [false, true] {
        let (authority, mut ops, path) = fresh(false);
        let request = if seeds {
            Request::SeedBasis {
                path: path_bytes(&path),
                copy_id: id,
                len: cut as u64,
                final_ranges: None,
                block: UNIT as u64,
                attempt: 0,
                clone_final: true,
            }
        } else {
            stage(&path, cut)
        };
        let response = call(&authority, &mut ops, request).unwrap();
        if seeds {
            assert_eq!(hashes(response), [first]);
        }
        let request = window(&path, false, UNIT, 1, UNIT);
        assert_eq!(hashes(call(&authority, &mut ops, request).unwrap()), [zero]);
        // Nor does one that is staged again, shorter than before.
        let mut longer = stage(&path, 2 * UNIT);
        let mut shorter = stage(&path, cut);
        for (attempt, request) in [(1, &mut longer), (2, &mut shorter)] {
            let Request::StageBasis { attempt: at, .. } = request else {
                unreachable!()
            };
            *at = attempt;
            call(&authority, &mut ops, request.clone()).unwrap();
        }
        let mut request = window(&path, false, UNIT, 1, UNIT);
        if let Request::HashWindow { attempt, .. } = &mut request {
            *attempt = 2;
        }
        assert_eq!(hashes(call(&authority, &mut ops, request).unwrap()), [zero]);
    }

    // Nor does one that goes on past the old file's end hold what the old file
    // had of that unit. A write of a few zeros could leave the last bytes alone
    // among them, and the old file is there to try again with.
    let stage_of = |path: &Path| {
        let partial = format!(".{}.syq-tmp.", path.file_name().unwrap().to_str().unwrap());
        let mut names = fs::read_dir(&target)
            .unwrap()
            .map(|entry| entry.unwrap().path());
        names.find(|path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            name.starts_with(&partial)
        })
    };
    for route in 0..4 {
        let (authority, mut ops, path) = fresh(false);
        let long = 3 * UNIT;
        let prepare = |size: usize, attempt: u32| {
            let mut request = prepare(&path, size);
            if let Request::Prepare {
                inplace,
                update,
                attempt: at,
                create_if_missing,
                ..
            } = &mut request
            {
                (*inplace, *update, *at) = (false, None, attempt);
                *create_if_missing = false;
            }
            request
        };
        let seed = |clone_final| Request::SeedBasis {
            path: path_bytes(&path),
            copy_id: id,
            len: long as u64,
            final_ranges: None,
            block: UNIT as u64,
            attempt: 0,
            clone_final,
        };
        let requests = match route {
            0 => vec![stage(&path, long)],
            1 => vec![seed(false)],
            2 => vec![seed(true)],
            // The stage of the same length has the old end. It is prepared again.
            _ => vec![stage(&path, secret.len()), prepare(long, 1)],
        };
        for request in requests {
            call(&authority, &mut ops, request).unwrap();
        }
        let held = fs::read(stage_of(&path).unwrap()).unwrap();
        assert_eq!(held.len(), long, "{route}");
        // Without a clone, the stage may wait for the comparison to fill it.
        for (new, old) in held.chunks(UNIT).zip(secret.chunks(UNIT)).take(2) {
            assert!(new == old || new.iter().all(|byte| *byte == 0), "{route}");
        }
        assert!(held[2 * UNIT..].iter().all(|byte| *byte == 0), "{route}");
    }

    // The sender writes over whole units of it only.
    let (authority, mut ops, path) = fresh(false);
    call(&authority, &mut ops, stage(&path, secret.len())).unwrap();
    for (off, len) in [(0, 100), (1, UNIT), (UNIT, UNIT - 1), (2 * UNIT, 999)] {
        let request = write(&path, false, off, &vec![0; len]);
        assert!(call(&authority, &mut ops, request).is_err(), "{off} {len}");
    }
    for (off, len) in [(0, UNIT), (UNIT, UNIT + 1000), (2 * UNIT, 1000)] {
        let request = write(&path, false, off, &vec![0; len]);
        call(&authority, &mut ops, request).unwrap();
    }

    // A patch confirms no guess about part of a unit, staged or in place, in a
    // batch or streamed, and keeps nothing of it, whatever hash it gives. That
    // the file compared earlier is no longer the one at the name, which now
    // ends where the patch does, changes nothing.
    let bits = |bit: u8| [bit & 1 != 0, bit & 2 != 0, bit & 4 != 0];
    for (guess, [in_place, streamed, swapped]) in [part, zero]
        .into_iter()
        .flat_map(|guess| (0..8).map(move |bit| (guess, bits(bit))))
    {
        if in_place && streamed {
            // Refused outright.
            continue;
        }
        let case = format!("in_place={in_place} streamed={streamed} swapped={swapped}");
        let (authority, mut ops, path) = fresh(in_place);
        let read = Request::HashExistingBatch {
            block: UNIT as u64,
            files: vec![existing_read(&path, cut as u64)],
            batch: 1,
            check_only: false,
        };
        let proto::Response::ExistingHashes(existing) = call(&authority, &mut ops, read).unwrap()
        else {
            panic!("no hashes of existing files");
        };
        let mut left = secret.clone();
        if swapped {
            left = vec![1; cut];
            let other = path.with_extension("other");
            fs::write(&other, &left).unwrap();
            fs::rename(&other, &path).unwrap();
        }
        let mut patch = small_patch(
            &path,
            cut as u64,
            UNIT as u64,
            vec![None, Some(guess)],
            &vec![0; UNIT],
        );
        patch.basis = existing[0].as_ref().unwrap().fingerprint;
        patch.update_in_place = in_place;
        let request = if streamed {
            patch.data.clear();
            Request::PatchBegin {
                patch: Box::new(patch),
                data_len: UNIT as u64,
                compared_in: 1,
            }
        } else {
            Request::PatchSmallBatch(vec![patch])
        };
        let mut response = call(&authority, &mut ops, request).unwrap();
        if streamed && matches!(response, proto::Response::Ok) {
            let data = vec![0; UNIT];
            let piece = Request::PatchData {
                hash: crate::fsops::content_digest(&data),
                data: data.into(),
            };
            response = call(&authority, &mut ops, piece).unwrap();
            if matches!(response, proto::Response::Ok) {
                let end = Request::PatchEnd { commit: true };
                response = call(&authority, &mut ops, end).unwrap();
            }
        }
        let proto::Response::PatchedBatch(outcome) = response else {
            panic!("{case}: no patch outcome: {response:?}");
        };
        let error = outcome[0].as_ref().unwrap_err();
        assert!(
            error
                .error
                .message
                .contains("changed after it was compared"),
            "{case}: {error:?}"
        );
        assert!(!error.written, "{case}");
        assert_eq!(fs::read(&path).unwrap(), left, "{case}");
    }

    // Nor does the stage of a streamed patch hold a unit of both before the
    // patch ends, or the end of a file of another length. It has a name that
    // other connections can ask about.
    for (old_len, len) in [
        (32 * UNIT, 18 * UNIT - 1),
        (18 * UNIT - 1, 18 * UNIT - 1),
        (17 * UNIT + 4097, 18 * UNIT - 1),
        (17 * UNIT + 4097, 18 * UNIT),
    ] {
        let long: Vec<u8> = (0..old_len).map(|at| (at % 251 + 1) as u8).collect();
        let (authority, mut ops, path) = fresh(false);
        fs::write(&path, &long).unwrap();
        let read = Request::HashExistingBatch {
            block: UNIT as u64,
            files: vec![existing_read(&path, len as u64)],
            batch: 1,
            check_only: false,
        };
        let proto::Response::ExistingHashes(existing) = call(&authority, &mut ops, read).unwrap()
        else {
            panic!("no hashes of existing files");
        };
        let existing = existing[0].as_ref().unwrap();
        let mut reuse: Vec<_> = existing.hashes.iter().copied().map(Some).collect();
        reuse.resize(18, None);
        reuse[17] = None;
        let mut patch = small_patch(&path, len as u64, UNIT as u64, reuse, &[]);
        patch.basis = existing.fingerprint;
        let begin = Request::PatchBegin {
            patch: Box::new(patch),
            data_len: (len - 17 * UNIT) as u64,
            compared_in: 1,
        };
        assert!(matches!(
            call(&authority, &mut ops, begin).unwrap(),
            proto::Response::Ok
        ));
        let check = || {
            let stage = stage_of(&path).expect("the patch has a stage");
            // Pieces can wait in the receiver, so the unit may be missing.
            let held = fs::read(&stage).unwrap();
            assert!(held[..17 * UNIT] == long[..17 * UNIT]);
            let own_end = old_len == len && held[17 * UNIT..] == long[17 * UNIT..];
            assert!(own_end || held[17 * UNIT..].iter().all(|byte| *byte == 0));
        };
        check();
        let data = vec![0; len - 17 * UNIT];
        let piece = Request::PatchData {
            hash: crate::fsops::content_digest(&data),
            data: data.clone().into(),
        };
        assert!(matches!(ops.handle(&piece), proto::Response::Ok));
        check();
    }

    // Connections of one copy can disagree about a staged file's length. One
    // that knows a shorter one writes no end inside a unit that another has
    // since filled with old contents.
    {
        let almost = 2 * UNIT - 1;
        let (authority, mut ops, path) = fresh(false);
        // The first staging takes nothing over, so the file only grows.
        let mut other = authority.test_ops();
        let mut short = stage(&path, almost);
        if let Request::StageBasis { allow_final, .. } = &mut short {
            *allow_final = false;
        }
        call(&authority, &mut other, short).unwrap();
        call(
            &authority,
            &mut other,
            write(&path, false, 0, &vec![0; UNIT]),
        )
        .unwrap();
        call(&authority, &mut ops, stage(&path, secret.len())).unwrap();
        let compare = window(&path, true, UNIT, UNIT, UNIT);
        call(&authority, &mut ops, compare).unwrap();
        let reuse = Request::ReuseComparedRange {
            path: path_bytes(&path),
            copy_id: id,
            attempt: 0,
            off: UNIT as u64,
            len: UNIT as u32,
        };
        call(&authority, &mut ops, reuse).unwrap();
        let end = write(&path, false, UNIT, &vec![0; UNIT - 1]);
        assert!(call(&authority, &mut other, end).is_err());
        let request = window(&path, false, UNIT, UNIT, UNIT);
        assert_eq!(
            hashes(call(&authority, &mut ops, request).unwrap()),
            [digest(&secret[UNIT..2 * UNIT])]
        );
    }

    // One that knows a longer one writes no unit past the new end, which
    // would then be hashed for its first bytes.
    {
        let (authority, mut ops, path) = fresh(false);
        let mut other = authority.test_ops();
        call(&authority, &mut other, stage(&path, 2 * UNIT)).unwrap();
        call(
            &authority,
            &mut other,
            write(&path, false, 0, &vec![0; UNIT]),
        )
        .unwrap();
        let compare = window(&path, true, UNIT, UNIT, UNIT);
        call(&authority, &mut other, compare).unwrap();
        call(&authority, &mut ops, stage(&path, cut)).unwrap();
        let reuse = Request::ReuseComparedRange {
            path: path_bytes(&path),
            copy_id: id,
            attempt: 0,
            off: UNIT as u64,
            len: UNIT as u32,
        };
        assert!(call(&authority, &mut other, reuse).is_err());
        let request = window(&path, false, UNIT, 1, UNIT);
        assert_eq!(hashes(call(&authority, &mut ops, request).unwrap()), [zero]);
    }

    // A file updated in place holds no unit of both either, before it is
    // finished. It keeps its length until then.
    {
        let almost = 2 * UNIT - 1;
        let (authority, mut ops, path) = fresh(true);
        call(&authority, &mut ops, prepare(&path, almost)).unwrap();
        call(
            &authority,
            &mut ops,
            write(&path, true, UNIT, &vec![0; UNIT - 1]),
        )
        .unwrap();
        let held = fs::read(&path).unwrap();
        assert!(held[UNIT..2 * UNIT].iter().all(|byte| *byte == 0));
        assert!(held[2 * UNIT..] == secret[2 * UNIT..]);
    }

    // Nor does it when what it held after the new end was zeros anyway.
    {
        let (authority, mut ops, path) = fresh(true);
        let mut old = secret.clone();
        old[cut..].fill(0);
        fs::write(&path, &old).unwrap();
        call(&authority, &mut ops, prepare(&path, cut)).unwrap();
        let mut finalize = finalize_request(&path, proto::TargetCondition::Any);
        if let Request::Finalize {
            inplace, copy_id, ..
        } = &mut finalize
        {
            *inplace = true;
            *copy_id = id;
        }
        let error = call(&authority, &mut ops, finalize)
            .unwrap_err()
            .to_string();
        assert!(error.contains("was not written"), "{error}");
        assert!(fs::read(&path).unwrap() == old);
    }

    // A file updated in place ends in bytes the sender wrote.
    for wrote_end in [false, true] {
        let (authority, mut ops, path) = fresh(true);
        call(&authority, &mut ops, prepare(&path, cut)).unwrap();
        call(&authority, &mut ops, write(&path, true, 0, &vec![0; UNIT])).unwrap();
        if wrote_end {
            call(&authority, &mut ops, write(&path, true, UNIT, b"x")).unwrap();
        }
        let mut finalize = finalize_request(&path, proto::TargetCondition::Any);
        if let Request::Finalize {
            inplace, copy_id, ..
        } = &mut finalize
        {
            *inplace = true;
            *copy_id = id;
        }
        let finished = call(&authority, &mut ops, finalize);
        if wrote_end {
            finished.unwrap();
            assert_eq!(fs::read(&path).unwrap()[UNIT..], *b"x");
        } else {
            let error = finished.unwrap_err().to_string();
            assert!(error.contains("was not written"), "{error}");
            assert_eq!(fs::metadata(&path).unwrap().len(), secret.len() as u64);
        }
    }
}

/// Where the new end of an existing file updated in place comes, the rest of
/// its unit is cleared first. Once the file has another name, or its own leads
/// elsewhere, those bytes are not the copy's to clear.
#[test]
fn an_in_place_update_clears_nothing_of_a_file_that_has_another_name() {
    const UNIT: usize = proto::MIN_HASH_BLOCK_BYTES as usize;
    for renamed in [false, true] {
        for patched in [false, true] {
            let case = format!("renamed={renamed} patched={patched}");
            let temporary = crate::test_support::tempdir().unwrap();
            let root = temporary.path().join("root");
            let target = root.join("target");
            fs::create_dir_all(&target).unwrap();
            let (path, other) = (target.join("file"), root.join("other"));
            let old = vec![7; 3 * UNIT];
            fs::write(&path, &old).unwrap();
            let mut authority = in_place_update_test_authority_for(&root, 100);
            set_hash_block(&mut authority, UNIT as u64);
            let mut ops = authority.test_ops();
            let mut run = |mut request: Request| {
                let settlement = authority.authorize(&mut request, false).unwrap();
                let response = ops.handle(&request);
                authority.settle(settlement, &response);
                response
            };
            let give_name = || {
                if renamed {
                    fs::rename(&path, &other).unwrap();
                    fs::write(&path, &old).unwrap();
                } else {
                    fs::hard_link(&path, &other).unwrap();
                }
            };
            let end = vec![1; 100];
            let response = if patched {
                give_name();
                let mut patch = small_patch(
                    &path,
                    2 * UNIT as u64 + 100,
                    UNIT as u64,
                    vec![None; 3],
                    &vec![1; 2 * UNIT + 100],
                );
                patch.update_in_place = true;
                run(Request::PatchSmallBatch(vec![patch]))
            } else {
                let prepared = run(Request::Prepare {
                    path: path_bytes(&path),
                    size: 2 * UNIT as u64 + 100,
                    inplace: true,
                    copy_id: [7; 16],
                    mode: 0o600,
                    flags: 0,
                    acl: false,
                    scanned: proto::ScannedDestination::Unknown,
                    attempt: 0,
                    create_if_missing: true,
                    group: None,
                    update: Some(Box::new(proto::InPlaceUpdate {
                        meta: plain_meta(),
                        flags: 0,
                        only: None,
                    })),
                });
                assert!(matches!(prepared, proto::Response::Prepared(_)), "{case}");
                give_name();
                let response = run(Request::WriteRange {
                    path: path_bytes(&path),
                    inplace: true,
                    copy_id: [7; 16],
                    attempt: 0,
                    off: 2 * UNIT as u64,
                    hash: crate::fsops::content_digest(&end),
                    data: end.into(),
                });
                assert!(
                    matches!(
                        response,
                        proto::Response::Err(_) | proto::Response::EndpointError(_)
                    ),
                    "{case}: {response:?}"
                );
                response
            };
            assert!(fs::read(&other).unwrap() == old, "{case}: {response:?}");
        }
    }
}

/// An in-place update that fails after its writes leaves the file as long as
/// it was, also where the new end is inside a unit, so that a later copy does
/// not take it for finished.
#[cfg(debug_assertions)]
#[test]
fn a_failed_in_place_update_keeps_the_old_length_at_a_restricted_receiver() {
    const UNIT: usize = proto::MIN_HASH_BLOCK_BYTES as usize;
    for len in [2 * UNIT, 2 * UNIT + 100] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        let path = target.join("late-error");
        fs::write(&path, vec![7; 5 * UNIT]).unwrap();
        let mut authority = in_place_update_test_authority_for(&root, 100);
        set_hash_block(&mut authority, UNIT as u64);
        let mut ops = authority.test_ops();
        for fails in [true, false] {
            if fails {
                std::env::set_var("SYQ_TEST_FAIL_WRITER_CLOSE", "late-error");
            } else {
                std::env::remove_var("SYQ_TEST_FAIL_WRITER_CLOSE");
            }
            let blocks = len.div_ceil(UNIT);
            let new = vec![1; len];
            let mut patch = small_patch(&path, len as u64, UNIT as u64, vec![None; blocks], &new);
            patch.update_in_place = true;
            let mut request = Request::PatchSmallBatch(vec![patch]);
            let settlement = authority.authorize(&mut request, false).unwrap();
            let response = ops.handle(&request);
            authority.settle(settlement, &response);
            let proto::Response::PatchedBatch(outcome) = response else {
                panic!("no patch outcome: {response:?}");
            };
            assert_eq!(outcome[0].is_err(), fails, "{len}: {outcome:?}");
            let after = fs::read(&path).unwrap();
            assert!(after[..len] == new, "{len}");
            if fails {
                assert_eq!(after.len(), 5 * UNIT, "{len}");
                assert!(after[3 * UNIT..] == vec![7; 2 * UNIT], "{len}");
            } else {
                assert_eq!(after.len(), len);
            }
        }
    }
}

/// Two files can report one inode number, as on CephFS with `ino32`. A stage
/// that would take over the contents of such a file does without them, and
/// waits for nothing.
#[test]
fn a_stage_does_without_a_donor_it_cannot_tell_apart() {
    const UNIT: usize = proto::MIN_HASH_BLOCK_BYTES as usize;
    for seeds in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        let path = target.join("file");
        fs::write(&path, vec![7; 2 * UNIT]).unwrap();
        let mut authority = test_authority(&root, DeletionPolicy::Forbid, 1 << 20);
        set_hash_block(&mut authority, UNIT as u64);
        let mut ops = authority.test_ops();
        let mut request = if seeds {
            Request::SeedBasis {
                path: path_bytes(&path),
                copy_id: [7; 16],
                len: 2 * UNIT as u64,
                final_ranges: None,
                block: UNIT as u64,
                attempt: 0,
                clone_final: true,
            }
        } else {
            Request::StageBasis {
                path: path_bytes(&path),
                copy_id: [7; 16],
                len: 2 * UNIT as u64,
                block: UNIT as u64,
                allow_final: true,
                attempt: 0,
            }
        };
        crate::write_gate::INODES_COLLIDE.set(true);
        let settlement = authority.authorize(&mut request, false).unwrap();
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        crate::write_gate::INODES_COLLIDE.set(false);
        match response {
            proto::Response::SeededBasis(basis) => assert!(seeds && basis.hashes.is_empty()),
            proto::Response::BasisStaged { compare_final } => assert!(!seeds && !compare_final),
            other => panic!("unexpected response {other:?}"),
        }
    }
}

/// Two copies of one session update the same file in place. The one that
/// declared its length first cannot finish it, or take the length back, while
/// the other writes.
#[test]
fn an_older_in_place_update_leaves_a_newer_one_its_length() {
    const UNIT: usize = proto::MIN_HASH_BLOCK_BYTES as usize;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let path = target.join("file");
    fs::write(&path, vec![7; 3 * UNIT]).unwrap();
    let mut authority = in_place_update_test_authority_for(&root, 100);
    set_hash_block(&mut authority, UNIT as u64);
    let mut ops = authority.test_ops();
    let mut run = |mut request: Request| {
        let settlement = authority.authorize(&mut request, false).unwrap();
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        match response {
            proto::Response::Err(error) => Err(error),
            proto::Response::EndpointError(error) => Err(error.message),
            response => Ok(response),
        }
    };
    let prepare = |copy_id: [u8; 16], size: usize| Request::Prepare {
        path: path_bytes(&path),
        size: size as u64,
        inplace: true,
        copy_id,
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: Some(Box::new(proto::InPlaceUpdate {
            meta: plain_meta(),
            flags: 0,
            only: None,
        })),
    };
    let finalize = |id: [u8; 16]| {
        let mut request = finalize_request(&path, proto::TargetCondition::Any);
        if let Request::Finalize {
            inplace, copy_id, ..
        } = &mut request
        {
            *inplace = true;
            *copy_id = id;
        }
        request
    };
    run(prepare([1; 16], UNIT)).unwrap();
    run(prepare([2; 16], 2 * UNIT)).unwrap();
    for _ in 0..2 {
        let error = run(finalize([1; 16])).unwrap_err();
        assert!(error.contains("another copy writes"), "{error}");
    }
    let data = vec![1; UNIT];
    for off in [0, UNIT] {
        run(Request::WriteRange {
            path: path_bytes(&path),
            inplace: true,
            copy_id: [2; 16],
            attempt: 0,
            off: off as u64,
            hash: crate::fsops::content_digest(&data),
            data: data.clone().into(),
        })
        .unwrap();
    }
    run(finalize([2; 16])).unwrap();
    assert!(fs::read(&path).unwrap() == vec![1; 2 * UNIT]);
}

/// A sender updates none of syq's unfinished files in place by its own name,
/// where the stage of another file may be taking over old contents. A file of
/// the sender's with such a name is replaced instead.
#[test]
fn an_unfinished_file_is_not_updated_in_place_by_its_name() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let path = target.join(".file.syq-tmp.abcdefghijklmnop");
    fs::write(&path, b"old!").unwrap();
    let authority = in_place_update_test_authority_for(&root, 100);
    let mut ops = authority.test_ops();
    let mut run = |mut request: Request| {
        let settlement = authority.authorize(&mut request, false).unwrap();
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        response
    };
    let response = run(Request::Prepare {
        path: path_bytes(&path),
        size: 4,
        inplace: true,
        copy_id: [7; 16],
        mode: 0o600,
        flags: 0,
        acl: false,
        scanned: proto::ScannedDestination::Unknown,
        attempt: 0,
        create_if_missing: true,
        group: None,
        update: Some(Box::new(proto::InPlaceUpdate {
            meta: plain_meta(),
            flags: 0,
            only: None,
        })),
    });
    let proto::Response::EndpointError(error) = response else {
        panic!("unexpected response {response:?}");
    };
    assert_eq!(
        error.io_kind,
        Some(proto::WireIoKind::ReplaceRequired(
            proto::ReplaceReason::NotWritable
        ))
    );
    let before = fs::metadata(&path).unwrap().ino();
    let mut patch = small_patch(&path, 4, proto::MIN_HASH_BLOCK_BYTES, vec![None], b"new!");
    patch.update_in_place = true;
    let response = run(Request::PatchSmallBatch(vec![patch]));
    let proto::Response::PatchedBatch(outcome) = response else {
        panic!("no patch outcome: {response:?}");
    };
    let patched = outcome[0].as_ref().unwrap();
    assert_eq!(patched.replaced, Some(proto::ReplaceReason::NotWritable));
    assert_eq!(fs::read(&path).unwrap(), b"new!");
    assert_ne!(fs::metadata(&path).unwrap().ino(), before);
}

/// A write sent again after its reply was lost can still be at work when the
/// file is finished, or fail with no one to hear of it. At no point does it take
/// back what the first one wrote. Nor does any write leave old bytes in a unit
/// beside new ones.
#[test]
fn a_write_sent_again_takes_nothing_back() {
    use crate::sparse::BEFORE_REQUEST;
    const UNIT: usize = proto::MIN_HASH_BLOCK_BYTES as usize;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    let run = |authority: &RestrictedAuthority,
               ops: &mut crate::fsops::FsOps,
               mut request: Request| {
        let settlement = authority.authorize(&mut request, false).unwrap();
        let response = ops.handle(&request);
        authority.settle(settlement, &response);
        match response {
            proto::Response::Err(error) => panic!("{error}"),
            proto::Response::EndpointError(error) => panic!("{}", error.message),
            proto::Response::PatchedBatch(outcomes) => assert!(outcomes[0].is_ok(), "{outcomes:?}"),
            _ => {}
        }
    };
    let lengths = [
        (2 * UNIT + 9000, UNIT + 20_000),
        (UNIT + 20_000, UNIT + 20_000),
        (UNIT + 100, 2 * UNIT + 20_000),
        (UNIT + 100, 2 * UNIT),
    ];
    let mut requests = 0;
    for (case, ((in_place, sparse), (old_len, len))) in [false, true]
        .into_iter()
        .flat_map(|in_place| [(in_place, false), (in_place, true)])
        .flat_map(|how| lengths.map(|lengths| (how, lengths)))
        .enumerate()
    {
        // Data, a hole and data again in each unit.
        let new: Vec<u8> = (0..len)
            .map(|at| u8::from(!(4096..16_384).contains(&(at % UNIT))))
            .collect();
        for route in 0..3 {
            let label = format!("in_place={in_place} sparse={sparse} {old_len} {len} {route}");
            if route == 2 && !in_place {
                // Such a patch has a stage of its own each time.
                continue;
            }
            let path = target.join(format!("file{case}-{route}"));
            fs::write(&path, vec![9; old_len]).unwrap();
            let mut authority = if in_place {
                in_place_update_test_authority_for(&root, 100)
            } else {
                test_authority(&root, DeletionPolicy::Forbid, 64 << 20)
            };
            set_hash_block(&mut authority, UNIT as u64);
            authority.rules.copy.options.sparse = sparse;
            let [mut lost, mut ops] = [(); 2].map(|()| {
                let mut ops = authority.test_ops();
                let configure = Request::ConfigurePreservation {
                    selection: Default::default(),
                    sparse,
                    destination: true,
                    follows_rsync: false,
                    own_links: false,
                    skips_unmet_conditions: false,
                    unchecked_keep: false,
                };
                assert!(matches!(ops.handle(&configure), proto::Response::Ok));
                ops
            });
            let write = match route {
                0 => Request::WriteRange {
                    path: path_bytes(&path),
                    inplace: in_place,
                    copy_id: [1; 16],
                    attempt: 0,
                    off: 0,
                    hash: crate::fsops::content_digest(&new),
                    data: new.clone().into(),
                },
                1 => {
                    let extents: Vec<_> = (0..len)
                        .step_by(UNIT)
                        .flat_map(|unit| [(unit, unit + 4096), (unit + 16_384, unit + UNIT)])
                        .map(|(start, end)| proto::SparseExtent {
                            off: start as u32,
                            data: new[start..end.min(len)].to_vec(),
                        })
                        .collect();
                    Request::WriteSparseRange {
                        path: path_bytes(&path),
                        inplace: in_place,
                        copy_id: [1; 16],
                        attempt: 0,
                        off: 0,
                        len: len as u32,
                        hash: authority
                            .hash_policy()
                            .payload_algorithm()
                            .hash_sparse(len as u64, &extents),
                        extents,
                    }
                }
                _ => {
                    let blocks = len.div_ceil(UNIT);
                    let mut patch =
                        small_patch(&path, len as u64, UNIT as u64, vec![None; blocks], &new);
                    patch.update_in_place = true;
                    Request::PatchSmallBatch(vec![patch])
                }
            };
            if route < 2 {
                let prepare = if in_place {
                    Request::Prepare {
                        path: path_bytes(&path),
                        size: len as u64,
                        inplace: true,
                        copy_id: [1; 16],
                        mode: 0o600,
                        flags: 0,
                        acl: false,
                        scanned: proto::ScannedDestination::Unknown,
                        attempt: 0,
                        create_if_missing: true,
                        group: None,
                        update: Some(Box::new(proto::InPlaceUpdate {
                            meta: plain_meta(),
                            flags: 0,
                            only: None,
                        })),
                    }
                } else {
                    Request::StageBasis {
                        path: path_bytes(&path),
                        copy_id: [1; 16],
                        len: len as u64,
                        block: UNIT as u64,
                        allow_final: true,
                        attempt: 0,
                    }
                };
                run(&authority, &mut lost, prepare);
            }
            let written = if in_place {
                path.clone()
            } else {
                fs::read_dir(&target)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|path| path.to_str().unwrap().contains(".syq-tmp."))
                    .unwrap()
            };
            let count = std::rc::Rc::new(std::cell::Cell::new(0));
            let (counted, read) = (count.clone(), written.clone());
            BEFORE_REQUEST.set(Some(Box::new(move || {
                counted.set(counted.get() + 1);
                let mixes = fs::read(&read)
                    .unwrap()
                    .chunks(UNIT)
                    .any(|unit| unit.contains(&9) && unit.iter().any(|byte| *byte != 9));
                // A sparse copy writes holes and data one by one.
                assert!(!mixes || sparse);
            })));
            run(&authority, &mut lost, write.clone());
            // Again, before the file is finished and after.
            for finished in [false, true] {
                let (counted, right) = (count.clone(), new.clone());
                let read = if finished { &path } else { &written }.clone();
                BEFORE_REQUEST.set(Some(Box::new(move || {
                    counted.set(counted.get() + 1);
                    assert!(fs::read(&read).unwrap()[..right.len()] == right);
                })));
                run(&authority, &mut lost, write.clone());
                if !finished && route < 2 {
                    let mut finalize = finalize_request(&path, proto::TargetCondition::Any);
                    if let Request::Finalize { inplace, .. } = &mut finalize {
                        *inplace = in_place;
                    }
                    run(&authority, &mut ops, finalize);
                }
                if finished || route == 2 {
                    assert!(fs::read(&path).unwrap() == new, "{label}");
                }
            }
            BEFORE_REQUEST.set(None);
            requests += count.get();
        }
    }
    assert!(requests > 200, "{requests}");
}
