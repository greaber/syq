use super::{
    native_engine_defaults, parse_native_copy, parse_native_endpoint, parse_native_rm, parse_size,
    read_files_from_reader, rsync_operator_symlink_policy, Args, EnvironmentOptions,
    NativeCopyCommand, Placement, SourceSelection, WidenDirs,
};
use crate::proto::OperatorSymlinkPolicy;
use anyhow::{bail, Result};
use clap::Parser;
use std::ffi::OsString;

fn argv(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn environment_options_follow_the_command_name_and_precede_argv() {
    let options = EnvironmentOptions(vec![
        (
            "cp",
            OsString::from("--performance-tuning workers=4 --quiet"),
        ),
        ("rm", OsString::from("")),
    ]);
    let mut cp = argv(&["syq", "cp", "src", "--into", "dst"]);
    options.insert(&mut cp).unwrap();
    assert_eq!(
        cp,
        argv(&[
            "syq",
            "cp",
            "--performance-tuning",
            "workers=4",
            "--quiet",
            "src",
            "--into",
            "dst"
        ])
    );
    for untouched in [
        argv(&["syq", "rm", "old"]),
        argv(&["syq", "rsync", "a", "b"]),
        argv(&["syq", "persist", "status"]),
        argv(&["syq", "--server"]),
        argv(&["syq"]),
    ] {
        let mut copy = untouched.clone();
        options.insert(&mut copy).unwrap();
        assert_eq!(copy, untouched);
    }
}

#[test]
fn coordinator_keeps_snapshot_directories_from_its_environment_literal() {
    let options = EnvironmentOptions(vec![(
        "cp",
        "--link-dest=c3Jj --link-dest='old files'".into(),
    )]);
    let mut cp = argv(&[
        "syq",
        "cp",
        "--delegated-operands-b64",
        "--src=c3Jj",
        "--into=ZHN0",
        "--delegated-link-dest=b2xk",
    ]);
    options.insert(&mut cp).unwrap();
    let parsed = parse_native_copy(&cp[2..]).unwrap();
    assert_eq!(
        parsed.copy_policy.snapshots.link_dest,
        ["c3Jj", "old files", "old"].map(std::path::PathBuf::from)
    );
}

#[test]
fn environment_options_keep_quoting_and_reject_unbalanced_quotes() {
    let options = EnvironmentOptions(vec![("rm", OsString::from("--cwd 'my dir'"))]);
    let mut rm = argv(&["syq", "rm", "old"]);
    options.insert(&mut rm).unwrap();
    assert_eq!(rm, argv(&["syq", "rm", "--cwd", "my dir", "old"]));

    let options = EnvironmentOptions(vec![("rsync", OsString::from("--syq-no-tcp 'oops"))]);
    let error = options
        .insert(&mut argv(&["syq", "rsync", "a", "b"]))
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("SYQ_RSYNC_OPTIONS is not a valid shell word list"),
        "{error}"
    );
}

fn read_files_from_buffered_reference(raw: &[u8], nul: bool) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let items: Vec<&[u8]> = if nul {
        raw.split(|&byte| byte == 0).collect()
    } else {
        raw.split(|&byte| byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect()
    };
    for item in items {
        if item.is_empty() || matches!(item.first(), Some(b'#' | b';')) {
            continue;
        }
        if item.contains(&0) {
            bail!("entry contains a NUL byte");
        }
        if item.split(|&byte| byte == b'/').any(|part| part == b"..") {
            bail!("entry contains a `..` component");
        }
        let parts: Vec<&[u8]> = item
            .split(|&byte| byte == b'/')
            .filter(|part| *part != b"." && !part.is_empty())
            .collect();
        if parts.is_empty() {
            bail!("entry names the source root itself");
        }
        out.push(parts.join(&b'/'));
    }
    Ok(out)
}

#[test]
fn files_from_is_parsed_record_by_record() {
    let lines = b"a//b\r\ncomment\0inside\n./#literal\n; ignored\n";
    assert!(read_files_from_reader(&lines[..], false).is_err());
    assert_eq!(
        read_files_from_reader(&b"a//b\r\n./#literal\n; ignored\n"[..], false).unwrap(),
        [b"a/b".to_vec(), b"#literal".to_vec()]
    );
    assert_eq!(
        read_files_from_reader(&b"a/./b\0./;literal\0"[..], true).unwrap(),
        [b"a/b".to_vec(), b";literal".to_vec()]
    );
}

#[test]
fn insecure_links_is_the_rsync_operator_path_opt_out() {
    assert_eq!(
        rsync_operator_symlink_policy(false),
        OperatorSymlinkPolicy::TrustedOwner
    );
    assert_eq!(
        rsync_operator_symlink_policy(true),
        OperatorSymlinkPolicy::FollowAll
    );
}

#[test]
fn incremental_files_from_keeps_buffered_parser_validation() {
    const ALPHABET: &[u8] = b"a./\r\n\0#;";
    for nul in [false, true] {
        for length in 0usize..=5 {
            let cases = ALPHABET.len().pow(length as u32);
            for mut encoded in 0..cases {
                let mut raw = vec![0; length];
                for byte in &mut raw {
                    *byte = ALPHABET[encoded % ALPHABET.len()];
                    encoded /= ALPHABET.len();
                }
                let expected = read_files_from_buffered_reference(&raw, nul);
                let actual = read_files_from_reader(&raw[..], nul);
                assert_eq!(
                    actual.as_ref().ok(),
                    expected.as_ref().ok(),
                    "input {raw:?}, nul={nul}; actual={actual:?}, expected={expected:?}"
                );
                assert_eq!(
                    actual.is_err(),
                    expected.is_err(),
                    "input {raw:?}, nul={nul}; actual={actual:?}, expected={expected:?}"
                );
            }
        }
    }
}

fn args(options: &[&str]) -> Args {
    let mut argv = vec!["syq"];
    argv.extend_from_slice(options);
    argv.extend_from_slice(&["src", "dst"]);
    let mut args = Args::try_parse_from(argv).unwrap();
    args.normalize();
    args
}

#[test]
fn rsync_files_from_only_walks_listed_directories_with_explicit_recursion() {
    assert!(
        !args(&["-a", "--files-from=list"])
            .selection
            .recursive_explicit
    );
    assert!(
        args(&["-ar", "--files-from=list"])
            .selection
            .recursive_explicit
    );
    for delete in ["--delete", "--delete-after", "--delete-delay"] {
        let error =
            Args::try_parse_from(["syq", "--files-from=list", delete, "src", "dst"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}

#[test]
fn compression_defaults_on_and_can_be_disabled() {
    assert!(args(&[]).compress);
    assert!(args(&["-z"]).compress);
    assert!(!args(&["--no-compress"]).compress);

    // As with other clap overrides, the last spelling wins.
    assert!(!args(&["-z", "--no-compress"]).compress);
    assert!(args(&["--no-compress", "-z"]).compress);
}

#[test]
fn tcp_congestion_names_are_validated() {
    assert_eq!(
        args(&["--syq-tcp-congestion", "bbr"])
            .tcp_congestion
            .as_deref(),
        Some("bbr")
    );
    assert_eq!(
        args(&["--syq-tcp-congestion", "foo-bar"])
            .tcp_congestion
            .as_deref(),
        Some("foo-bar")
    );
    for value in ["", "1234567890123456"] {
        let parsed = Args::try_parse_from(["syq", "--syq-tcp-congestion", value, "src", "dst"]);
        assert!(parsed.is_err(), "accepted {value:?}");
    }
    assert!(Args::try_parse_from([
        "syq",
        "--syq-tcp-congestion",
        "bbr",
        "--syq-no-tcp",
        "src",
        "dst",
    ])
    .is_err());
}

#[test]
fn size_parser_checks_sign_and_range() {
    assert_eq!(parse_size("1.5K").unwrap(), 1536);
    assert_eq!(parse_size("18446744073709551615").unwrap(), u64::MAX);
    for value in ["-1", "18446744073709551616", "16777216T", "1e999"] {
        assert!(parse_size(value).is_err(), "accepted {value:?}");
    }
}

#[test]
fn native_copy_policy_is_rsync_rlt() {
    let args = native_engine_defaults();
    assert!(args.recursive);
    assert!(args.links);
    assert!(args.times);
    assert!(!args.perms);
    assert!(!args.owner);
    assert!(!args.group);
    assert!(!args.devices);
}

#[test]
fn comparison_block_size_is_a_native_advanced_control() {
    let args = parse_native_copy(
        &[
            "source",
            "--as",
            "destination",
            "--performance-tuning=comparison-block-size=64K,request-size=4M",
        ]
        .map(OsString::from),
    )
    .unwrap();
    assert_eq!(args.block_size, 64 << 10);
    assert!(!args.transfer.block_size_explicit);
    assert_eq!(
        args.transfer.tuning_options.unwrap().request_size,
        Some(4 << 20)
    );
    let error = parse_native_copy(
        &[
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--performance-tuning=comparison-block-size=64K",
        ]
        .map(OsString::from),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("filesystem performance tuning"),
        "{error}"
    );
    for spelling in ["-B", "--block-size"] {
        let args =
            Args::parse_rsync(&["source", "destination", spelling, "128K"].map(OsString::from))
                .unwrap();
        assert_eq!(args.block_size, 128 << 10);
        assert!(args.transfer.block_size_explicit);
        let error = Args::parse_rsync(
            &[
                "source",
                "destination",
                spelling,
                "128K",
                "--performance-tuning=comparison-block-size=64K",
            ]
            .map(OsString::from),
        )
        .unwrap_err();
        assert!(error.to_string().contains("conflicts"), "{error}");
    }
    let args = Args::parse_rsync(
        &[
            "source",
            "destination",
            "--performance-tuning=comparison-block-size=128K",
        ]
        .map(OsString::from),
    )
    .unwrap();
    assert_eq!(args.block_size, 128 << 10);
}

#[test]
fn rsync_comparison_block_size_validates_during_argument_parsing() {
    for spelling in ["-B", "--block-size"] {
        for (raw, expected) in [("64K", 64 << 10), ("4M", 4 << 20), ("64M", 64 << 20)] {
            let args = Args::try_parse_from(["syq rsync", spelling, raw, "src", "dst"]).unwrap();
            assert_eq!(args.block_size, expected);
        }
        for raw in ["0", "32K", "65M", "invalid"] {
            let error =
                Args::try_parse_from(["syq rsync", spelling, raw, "src", "dst"]).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            let message = error.to_string();
            assert_eq!(message.matches("--block-size").count(), 1, "{message}");
            assert!(!message.contains("comparison-block-size"), "{message}");
            let reason = if raw == "invalid" {
                "bad size suffix"
            } else {
                "must be between 65536 and 67108864 bytes"
            };
            assert!(message.contains(reason), "{message}");
        }
    }
}

#[test]
fn automatic_workers_have_only_the_requested_ceiling() {
    for (extra, expected) in [
        (None, usize::MAX),
        (Some("--resource-limits=workers=1000"), 1000),
        (Some("--resource-limits=workers=65536"), 65536),
    ] {
        let mut argv: Vec<_> = ["source", "--as", "target"].map(OsString::from).into();
        argv.extend(extra.map(OsString::from));
        let args = parse_native_copy(&argv).unwrap();
        assert!(args.transfer.connections_default);
        assert_eq!(args.automatic_worker_limit(), expected);
    }
}

#[test]
fn automatic_workers_still_respect_restricted_receiver_authority() {
    let mut args = native_engine_defaults();
    args.receiver.restricted_grant = Some("signed grant".into());
    assert_eq!(args.automatic_worker_limit(), 128);
    args.transfer.resource_limits = Some(crate::advanced::ResourceLimits {
        workers: Some(3),
        ..Default::default()
    });
    assert_eq!(args.automatic_worker_limit(), 3);
}

#[test]
fn automatic_workers_respect_source_scope_but_not_full_account_ssh() {
    let mut args = native_engine_defaults();
    args.receiver.source_directive = Some("signed source directive".into());
    assert_eq!(args.automatic_worker_limit(), 128);
    args.transfer.resource_limits = Some(crate::advanced::ResourceLimits {
        workers: Some(3),
        ..Default::default()
    });
    assert_eq!(args.automatic_worker_limit(), 3);
    args.transfer.resource_limits.as_mut().unwrap().workers = Some(1000);
    assert_eq!(args.automatic_worker_limit(), 128);
    // Account-authorized copies use a primed ordinary RemoteSpec instead of
    // the source's enrolled receiver.
    args.receiver.source_directive = None;
    args.auth_from =
        crate::cli::AuthFrom::Provider(crate::auth_from::Provider::Return("laptop".into()));
    args.route.direct_source = Some(Box::new(crate::conn::RemoteSpec::local_receiver(true)));
    assert_eq!(args.automatic_worker_limit(), 1000);
    args.transfer.resource_limits = None;
    assert_eq!(args.automatic_worker_limit(), usize::MAX);
}

#[test]
fn resource_limits_keep_automatic_workers_and_reject_conflicts() {
    let args = parse_native_copy(
        &["source", "--as", "target", "--resource-limits=workers=3"].map(OsString::from),
    )
    .unwrap();
    assert!(args.transfer.connections_default);
    assert_eq!(args.automatic_worker_limit(), 3);
    for extra in [
        "--performance-tuning=workers=3",
        "--resource-limits=workers=2",
        "--resource-limits=s3-objects=2",
    ] {
        assert!(parse_native_copy(
            &[
                "source",
                "--as",
                "target",
                "--resource-limits=workers=3",
                extra
            ]
            .map(OsString::from)
        )
        .is_err());
    }
    for key in ["s3-requests", "s3-objects", "s3-parts-per-object"] {
        let limit = format!("--resource-limits={key}=3");
        let fixed = format!("--performance-tuning={key}=3");
        let mut flags = vec!["source", "--to", "s3://bucket", "--as", "object", &limit];
        assert!(parse_native_copy(&flags.iter().map(OsString::from).collect::<Vec<_>>()).is_ok());
        flags.push(&fixed);
        assert!(parse_native_copy(&flags.iter().map(OsString::from).collect::<Vec<_>>()).is_err());
    }
    assert!(parse_native_copy(
        &[
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--resource-limits=workers=3"
        ]
        .map(OsString::from)
    )
    .is_err());
}

#[test]
fn advanced_groups_separate_limits_tuning_and_integrity() {
    let args = parse_native_copy(
        &[
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--resource-limits=bandwidth=1M",
            "--performance-tuning=s3-objects=3,s3-requests=4,s3-parts-per-object=2,s3-part-size=8M",
            "--compare=blake3",
            "--integrity-checking=transfer=sha256",
        ]
        .map(OsString::from),
    )
    .unwrap();
    let tuning = args.transfer.tuning_options.unwrap();
    assert_eq!(tuning.s3_requests, Some(4));
    assert_eq!(tuning.s3_object_workers, Some(3));
    assert_eq!(
        tuning
            .to_string()
            .parse::<crate::transfer_tuning::TransferTuning>()
            .unwrap(),
        tuning
    );
    assert_eq!(args.transfer.bwlimit_bytes, 1 << 20);
    assert!(args.checksum);
    assert!(args.hashing.transfer_integrity);
    assert_eq!(
        args.hashing.transfer_hash_type,
        Some(crate::hashing::HashAlgorithm::Sha256)
    );
    let options = args.storage.options.unwrap();
    assert_eq!(options.concurrency, 2);
    assert_eq!(options.part_size, 8 << 20);
    for flags in [
        vec!["--resource-limits=connections=2"],
        vec!["--hash"],
        vec!["--integrity-checking=compare=sha256"],
        vec!["--integrity-checking=transfer=md5,compare=sha256"],
        vec!["--hash-or-copy", "--compare=size"],
        vec![
            "--performance-tuning=workers=2",
            "--performance-tuning=workers=3",
        ],
    ] {
        let mut argv = vec!["source", "--as", "target"];
        argv.extend(flags);
        assert!(
            parse_native_copy(&argv.into_iter().map(OsString::from).collect::<Vec<_>>()).is_err()
        );
    }
    for old in [
        "--connections=2",
        "--bwlimit=1M",
        "--tuning-options=workers=2",
        "--s3-concurrency=2",
        "--s3-part-size=8",
        "--s3-integrity=none",
        "--hash-algorithm=sha256",
        "--transfer-integrity",
    ] {
        assert!(
            NativeCopyCommand::try_parse_from(["cp", "source", "--as", "target", old]).is_err()
        );
    }
}

#[test]
fn rsync_hash_controls_use_syq_prefix() {
    let mut parsed = Args::try_parse_from([
        "syq",
        "--checksum",
        "--integrity-checking=transfer=blake3",
        "source",
        "destination",
    ])
    .unwrap();
    parsed.apply_advanced().unwrap();
    assert_eq!(
        parsed.hashing.algorithm,
        crate::hashing::HashAlgorithm::Blake3
    );
    assert!(parsed.checksum);
    assert!(parsed.hashing.transfer_integrity);
    for option in [
        "--hash-algorithm=md5",
        "--transfer-integrity",
        "--expected-hash=md5:900150983cd24fb0d6963f7d28e17f72",
    ] {
        assert!(Args::try_parse_from(["syq", option, "source", "destination"]).is_err());
    }
}

#[test]
fn native_hash_selects_content_comparison() {
    let argv = ["--compare=hash", "source", "--into", "destination"].map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert!(args.checksum);
}

#[test]
fn unencrypted_tcp_checks_payloads_unless_transfer_is_chosen() {
    use crate::hashing::HashAlgorithm::{Blake3, Xxh3};
    let os = |argv: &[&str]| argv.iter().map(OsString::from).collect::<Vec<_>>();
    for (encrypted, transfer, expected) in [
        (true, None, None),
        (false, None, Some(Xxh3)),
        (false, Some("off"), None),
        (false, Some("blake3"), Some(Blake3)),
        (true, Some("blake3"), Some(Blake3)),
    ] {
        let mut native = vec!["source", "--into", "destination"];
        let mut rsync = vec!["source", "destination"];
        if !encrypted {
            native.push("--no-tcp-encryption");
            rsync.push("--syq-no-tcp-encryption");
        }
        let option = transfer.map(|value| format!("--integrity-checking=transfer={value}"));
        if let Some(option) = &option {
            native.push(option);
            rsync.push(option);
        }
        for args in [
            parse_native_copy(&os(&native)).unwrap(),
            Args::parse_rsync(&os(&rsync)).unwrap(),
        ] {
            assert_eq!(args.no_tcp_encryption, !encrypted);
            assert_eq!(
                args.hashing.transfer_integrity,
                expected.is_some(),
                "{transfer:?}"
            );
            assert_eq!(args.hashing.transfer_hash_type, expected, "{transfer:?}");
        }
    }
    // The comparison algorithm stays independent of transport encryption.
    let args = parse_native_copy(&os(&[
        "source",
        "--into",
        "destination",
        "--no-tcp-encryption",
        "--compare=xxh3-128",
    ]))
    .unwrap();
    assert!(args.checksum);
    assert_eq!(args.hashing.algorithm, Xxh3);
}

#[test]
fn native_copy_policies_lower_to_the_shared_engine() {
    let argv = [
        "--follow",
        "--ignore",
        "*.tmp",
        "--ignore",
        "!keep.tmp",
        "--copy-metadata=permissions,ownership,specials",
        "--in-place=new",
        "source",
        "--into",
        "destination",
    ]
    .map(std::ffi::OsString::from);
    let mut args = parse_native_copy(&argv).unwrap();
    args.read_copy_inputs().unwrap();
    assert!(args.native.follow);
    assert_eq!(args.selection.ignore_lines, ["*.tmp", "!keep.tmp"]);
    assert!(args.perms);
    assert!(args.owner);
    assert!(args.group);
    assert!(args.devices);
    assert!(args.inplace);
    assert!(args.min_size.is_none());
    assert!(args.max_size.is_none());
}

#[test]
fn native_inplace_is_refused_naming_in_place_new_and_rsync_inplace_updates_in_place() {
    let argv = ["--inplace", "source", "--into", "destination"].map(std::ffi::OsString::from);
    let error = parse_native_copy(&argv).unwrap_err().to_string();
    assert!(error.contains("--in-place=new"), "{error}");
    assert!(error.contains("--in-place=update"), "{error}");
    for (mode, update) in [("new", false), ("update", true)] {
        let argv = [
            &format!("--in-place={mode}"),
            "source",
            "--into",
            "destination",
        ]
        .map(std::ffi::OsString::from);
        let args = parse_native_copy(&argv).unwrap();
        assert!(args.inplace, "{mode}");
        assert_eq!(args.copy_policy.in_place_update, update, "{mode}");
    }
    let args = Args::parse_args(
        &["rsync", "--inplace", "source", "destination"].map(std::ffi::OsString::from),
    )
    .unwrap();
    assert!(args.inplace && args.copy_policy.in_place_update);
}

#[test]
fn native_directional_follow_is_distinct_from_the_umbrella() {
    let argv = [
        "--follow-src",
        "source",
        "--follow-dst",
        "--into",
        "destination",
    ]
    .map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert!(!args.native.follow);
    assert!(args.native.follow_src);
    assert!(args.native.follow_dst);
    assert!(args.follows_native_source_paths());
    assert!(args.follows_native_destination_paths());

    let argv = ["--follow", "source", "--into", "destination"].map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert!(args.native.follow);
    assert!(!args.native.follow_src);
    assert!(!args.native.follow_dst);
    assert!(args.follows_native_source_paths());
    assert!(args.follows_native_destination_paths());
}

#[test]
fn native_prune_lowers_to_shared_deletion_policy() {
    let argv = [
        "--prune",
        "--max-delete=3",
        "source",
        "--into",
        "destination",
    ]
    .map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert!(args.delete);
    assert_eq!(args.max_delete, Some(3));
}

#[test]
fn native_remote_controls_lower_to_the_shared_engine() {
    let argv = [
        "--coordinate-at=dst",
        "--rsh=ssh -J jump",
        "--syq-path=/opt/syq",
        "--no-tcp",
        "--tcp-ports=49000-49010",
        "--detach",
        "source",
        "--into",
        "destination",
    ]
    .map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert_eq!(args.route.coordinate_at, super::CoordinateAt::Dst);
    assert_eq!(args.rsh.as_deref(), Some("ssh -J jump"));
    assert_eq!(args.syq_path.as_deref(), Some("/opt/syq"));
    assert!(!args.no_bootstrap);
    assert!(args.no_tcp);
    assert_eq!(args.tcp_ports, "49000-49010");
    assert!(args.route.detach);
}

#[test]
fn native_rm_named_paths_use_existing_file_selector_and_preserve_s3_marker_keys() {
    let argv = ["one", "--src=two", "--srcs", "three", "four"].map(std::ffi::OsString::from);
    let args = parse_native_rm(&argv).unwrap();
    assert_eq!(args.native.locations.len(), 4);
    assert!(args
        .native
        .locations
        .iter()
        .all(|l| l.selection == SourceSelection::File));
    let argv =
        ["--on=s3://bucket", "foo/", "--s3-version-id=version"].map(std::ffi::OsString::from);
    let args = parse_native_rm(&argv).unwrap();
    assert_eq!(args.native.locations[0].path, b"foo/");
}

#[test]
fn pinned_s3_copy_source_keeps_its_exact_key() {
    // Copy selectors drop a trailing slash; a pinned marker key must not
    // silently become another object's key.
    for placement in [["--as", "out"], ["--as-fd", "1"]] {
        let mut argv = vec!["--from=s3://bucket", "reports/", "--s3-version-id=v"];
        argv.extend(placement);
        let error = parse_native_copy(
            &argv
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("trailing /"), "{error}");
    }
    let argv = [
        "--from=s3://bucket",
        "reports",
        "--s3-version-id=v",
        "--as",
        "out",
    ]
    .map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert_eq!(args.native.locations[0].path, b"reports");
}

#[test]
fn pinned_s3_copy_checks_decoded_delegated_keys() {
    // "ab?" encodes to "YWI/", while "ab/" encodes to "YWIv".
    let parse = |encoded: &str| {
        let args = argv(&[
            "--delegated-operands-b64",
            "--from=s3://bucket",
            "--s3-version-id=v",
            encoded,
            "--as=b3V0",
        ]);
        super::parse_native_copy_with_env("cp", &args, super::SourceProbe::AssumeFiles, &|name| {
            (name == crate::s3::authorization::started::SIGNING_ENV)
                .then(|| OsString::from("0123456789abcdef"))
        })
    };
    assert_eq!(parse("YWI/").unwrap().native.locations[0].path, b"ab?");
    let error = parse("YWIv").unwrap_err().to_string();
    assert!(error.contains("trailing /"), "{error}");
}

/// A receiver parses the command it approves before it confines itself, and
/// `main` changes the environment after parsing. Threads that are left would
/// escape the one and could read what the other changes.
#[cfg(target_os = "linux")]
#[test]
fn parsing_many_sources_leaves_no_threads() {
    use crate::process::CommandExt as _;
    const CHILD: &str = "SYQ_TEST_PARSING_THREADS_CHILD";
    const NAME: &str = "cli::tests::parsing_many_sources_leaves_no_threads";
    // Other tests of this process may start some.
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .status_guarded()
            .unwrap();
        assert!(status.success(), "the parsing subprocess failed");
        return;
    }
    let mut args: Vec<_> = (0..20_000)
        .map(|index| format!("missing/{index}").into())
        .collect();
    args.push("--into=dst".into());
    for probe in [
        super::SourceProbe::AssumeFiles,
        super::SourceProbe::Filesystem,
    ] {
        let parsed = super::parse_native_copy_with_env("cp", &args, probe, &|_| None).unwrap();
        assert_eq!(parsed.native.locations.len(), 20_001);
        assert!(!crate::fsops::metadata_pool_started_for_test());
        // One that has been joined can be listed for a moment.
        let left = || {
            let tasks = std::fs::read_dir("/proc/self/task").unwrap().flatten();
            let names = tasks.flat_map(|task| std::fs::read(task.path().join("comm")));
            names
                .filter(|name| name.starts_with(b"syq-metadata"))
                .count()
        };
        let since = std::time::Instant::now();
        while left() > 0 {
            assert!(
                since.elapsed().as_secs() < 10,
                "{} threads are left",
                left()
            );
            std::thread::yield_now();
        }
    }
}

#[test]
fn native_rm_lowers_remote_helper_selection() {
    let argv = ["--on=backup", "--syq-path=/opt/syq", "old"].map(std::ffi::OsString::from);
    let args = parse_native_rm(&argv).unwrap();
    assert_eq!(args.syq_path.as_deref(), Some("/opt/syq"));
    assert!(!args.no_bootstrap);

    let argv = ["--on=backup", "--no-bootstrap", "old"].map(std::ffi::OsString::from);
    let args = parse_native_rm(&argv).unwrap();
    assert!(args.syq_path.is_none());
    assert!(args.no_bootstrap);
}

#[test]
fn native_rm_rejects_remote_helper_selection_for_local_removal() {
    let argv = ["--syq-path=/opt/syq", "old"].map(std::ffi::OsString::from);
    let error = parse_native_rm(&argv).unwrap_err();
    assert!(error
        .to_string()
        .contains("apply only to a remote removal endpoint"));
}

#[test]
fn native_persistence_scope_requires_a_shareable_remote_shell() {
    let parse = |rsh: &str| {
        let argv = [
            "--pscope=/tmp/scope".to_string(),
            format!("--rsh={rsh}"),
            "source".into(),
            "--into".into(),
            "destination".into(),
        ]
        .map(std::ffi::OsString::from);
        let mut args = parse_native_copy(&argv).unwrap();
        crate::persistence::mark_explicit_scope(&mut args)
    };
    parse("ssh -J jump").unwrap();
    for own in ["ssh -S /tmp/socket", "tsh ssh"] {
        assert!(parse(own)
            .unwrap_err()
            .to_string()
            .contains("--pscope requires the default ssh"));
    }
}

#[test]
fn native_endpoints_are_separate_from_paths() {
    assert_eq!(
        parse_native_endpoint(Some("alice@example.test")).unwrap(),
        Some(super::NativeEndpoint {
            user: Some("alice".into()),
            host: "example.test".into(),
            port: None,
        })
    );
    assert_eq!(
        parse_native_endpoint(Some("[2001:db8::1]")).unwrap(),
        Some(super::NativeEndpoint {
            user: None,
            host: "2001:db8::1".into(),
            port: None,
        })
    );
    assert_eq!(
        parse_native_endpoint(Some("alice@example.test:2222")).unwrap(),
        Some(super::NativeEndpoint {
            user: Some("alice".into()),
            host: "example.test".into(),
            port: Some(2222),
        })
    );
    assert_eq!(
        parse_native_endpoint(Some("alice@[2001:db8::1]:2200")).unwrap(),
        Some(super::NativeEndpoint {
            user: Some("alice".into()),
            host: "2001:db8::1".into(),
            port: Some(2200),
        })
    );
    for host in ["-oProxyCommand=evil", "user@-oProxyCommand=evil", "[-evil]"] {
        assert!(parse_native_endpoint(Some(host)).is_err(), "{host}");
        assert!(
            super::Location::parse(&format!("{host}:path")).is_err(),
            "{host}"
        );
    }
    assert!(parse_native_endpoint(Some("host:path")).is_err());
    assert!(parse_native_endpoint(Some("2001:db8::1")).is_err());
    assert!(parse_native_endpoint(Some("host:0")).is_err());
    assert!(parse_native_endpoint(Some("host]:2222")).is_err());
    assert!(parse_native_endpoint(Some("bad user@host")).is_err());
    assert!(parse_native_endpoint(Some("host/path")).is_err());
}

#[test]
fn ordinary_ssh_endpoints_keep_shell_syntax_out_of_host_and_login_only() {
    for endpoint in [
        "two words",
        "user\tname@nas",
        "-user@nas",
        "alias\n",
        "a'b",
        "a\"b",
        "a$b",
        "a;b",
        "user|name@host",
        "a&b",
        "a(b)",
        "a\\b",
        "a@b@host",
        "a\u{202e}b",
        "user{name}@host",
    ] {
        assert!(
            parse_native_endpoint(Some(endpoint)).is_err(),
            "{endpoint:?}"
        );
        assert!(
            super::Location::parse(&format!("{endpoint}:file")).is_err(),
            "{endpoint:?}"
        );
    }
    let path = "notes (final) $1; draft\n";
    let endpoint = "a.b+c_d@café-2";
    assert_eq!(
        parse_native_endpoint(Some(endpoint))
            .unwrap()
            .unwrap()
            .label(),
        endpoint
    );
    let remote = super::Location::parse(&format!("{endpoint}:{path}")).unwrap();
    assert_eq!(remote.path, path.as_bytes());
    assert_eq!(remote.user.as_deref(), Some("a.b+c_d"));
    assert_eq!(remote.host.as_deref(), Some("café-2"));
    assert!(!super::Location::parse("./local:name with spaces")
        .unwrap()
        .is_remote());
}

/// An endpoint's label is the spelling that parses back to it, which the
/// completion cache relies on.
#[test]
fn endpoint_labels_parse_back_to_their_endpoint() {
    for host in [
        "example.test",
        "alias",
        "192.0.2.7",
        "2001:db8::1",
        "::1",
        "fe80::1%eth0",
    ] {
        for user in [None, Some("alice"), Some("a.b-c_d")] {
            for port in [None, Some(1), Some(22), Some(2222), Some(65535)] {
                let endpoint = super::NativeEndpoint {
                    user: user.map(str::to_owned),
                    host: host.to_owned(),
                    port,
                };
                let label = endpoint.label();
                assert_eq!(
                    label,
                    super::endpoint_label(user, host, port),
                    "{endpoint:?}"
                );
                assert_eq!(
                    parse_native_endpoint(Some(&label)).unwrap(),
                    Some(endpoint),
                    "{label}"
                );
            }
        }
    }
    assert_eq!(
        super::endpoint_label(Some("alice"), "2001:db8::1", Some(2200)),
        "alice@[2001:db8::1]:2200"
    );
    assert_eq!(super::endpoint_label(None, "host", None), "host");
}

#[test]
fn native_source_arguments_must_precede_destination_arguments() {
    for (argv, source_argument) in [
        (
            vec![
                "source",
                "--to",
                "target.test",
                "--from",
                "source.test",
                "--into",
                "dest",
            ],
            "--from",
        ),
        (vec!["--into", "dest", "source"], "a positional source"),
        (vec!["source", "--into", "dest", "--src", "extra"], "--src"),
        (vec!["--into", "dest", "--mapping", "manifest"], "--mapping"),
        (
            vec!["source", "--to=target.test", "extra", "--into", "dest"],
            "a positional source",
        ),
        (
            vec![
                "source",
                "--to",
                "target.test",
                "--cwd",
                "base",
                "--into",
                "dest",
            ],
            "--cwd",
        ),
    ] {
        let argv = argv
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        let error = parse_native_copy(&argv).unwrap_err().to_string();
        assert!(error.contains(source_argument), "{error}");
        assert!(
            error.contains("must appear before destination arguments"),
            "{error}"
        );
    }
}

#[test]
fn native_remote_copy_default_placement_and_prune_guard() {
    use super::Existence;
    use std::ffi::OsString;
    for argv in [
        vec!["foo", "--to", "j5"],
        vec!["foo", "--from", "j5"],
        vec!["--from", "j5", "foo"],
        vec!["--from", "j5", "foo", "--to", "j6"],
        vec!["--from", "j5", "--mapping", "manifest"],
    ] {
        let argv = argv.into_iter().map(OsString::from).collect::<Vec<_>>();
        let args = parse_native_copy(&argv).unwrap();
        assert_eq!(args.native.placement, Placement::Into);
        assert_eq!(args.native.target_existence, Existence::Any);
        assert_eq!(args.native.locations.last().unwrap().path, b".");
        let pruning = argv;
        // Mapping has a separate clap-level conflict with --prune.
        if pruning.iter().any(|arg| arg == "--mapping") {
            continue;
        }
        for flag in ["--prune", "--prune-before"] {
            let mut pruning = pruning.clone();
            pruning.push(OsString::from(flag));
            let error = parse_native_copy(&pruning).unwrap_err().to_string();
            assert!(
                error.contains(&format!("{flag} requires an explicit placement")),
                "{error}"
            );
            pruning.extend(["--into", "."].map(OsString::from));
            assert!(parse_native_copy(&pruning).unwrap().delete);
        }
    }
    assert!(parse_native_copy(&[OsString::from("foo")]).is_err());
}

#[test]
fn native_operational_options_may_follow_destination_arguments() {
    let argv = [
        "one",
        "--cwd",
        "base",
        "--from",
        "source.test",
        "--to",
        "target.test",
        "--into",
        "dest",
        "--dry-run",
        "--follow-src",
    ]
    .map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert_eq!(args.native.placement, Placement::Into);
    assert_eq!(args.native.locations.len(), 2);
    assert_eq!(
        args.native.locations[0].host.as_deref(),
        Some("source.test")
    );
    assert_eq!(args.native.locations[0].path, b"one");
    assert_eq!(
        args.native.locations[0].selection,
        SourceSelection::NamedNoFollow
    );
    assert_eq!(args.native.source_cwd.as_deref(), Some(&b"base"[..]));
    assert!(args.native.source_root.is_none());
    assert_eq!(
        args.native.locations[1].host.as_deref(),
        Some("target.test")
    );
    assert_eq!(args.native.locations[1].path, b"dest");
    assert!(args.dry_run);
    assert!(args.native.follow_src);
}

#[test]
fn removed_native_options_fail_before_reading_sources() {
    for option in [
        "--via=@laptop",
        "--min-size=1",
        "--max-size=1",
        "--expected-hash=md5:900150983cd24fb0d6963f7d28e17f72",
    ] {
        let error =
            NativeCopyCommand::try_parse_from(["cp", option, "missing", "--into", "destination"])
                .unwrap_err()
                .to_string();
        assert!(error.contains("unexpected argument"), "{option}: {error}");
    }
    assert!(Args::try_parse_from([
        "syq",
        "--syq-expected-hash=md5:900150983cd24fb0d6963f7d28e17f72",
        "a",
        "b"
    ])
    .is_err());
    let args = Args::try_parse_from(["syq", "--min-size=1", "--max-size=2", "a", "b"]).unwrap();
    assert_eq!(args.min_size.as_deref(), Some("1"));
    assert_eq!(args.max_size.as_deref(), Some("2"));
}

#[test]
fn storage_authorization_is_explicit_and_preserves_provider_options() {
    for source in [vec!["source"], vec!["--src-fd", "0"]] {
        let mut command = source;
        command.extend([
            "--to",
            "s3://bucket",
            "--as",
            "key",
            "--auth-from",
            "@laptop",
            "--s3-profile",
            "storage",
        ]);
        let args = parse_native_copy(&argv(&command)).unwrap();
        assert!(
            matches!(args.auth_from, super::AuthFrom::Provider(crate::auth_from::Provider::Return(ref name)) if name == "laptop")
        );
        assert_eq!(
            args.storage.options.unwrap().profile.as_deref(),
            Some("storage")
        );
    }
    for mode in ["auto", "ssh", "alice@provider:2222"] {
        let error = parse_native_copy(&argv(&[
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "key",
            "--auth-from",
            mode,
        ]))
        .unwrap_err();
        assert!(
            error.to_string().contains("requires --auth-from @NAME"),
            "{error}"
        );
    }
}

#[test]
fn storage_callbacks_preserve_an_explicit_authorizer() {
    let args = parse_native_copy(&argv(&[
        "--mapping",
        "manifest",
        "--stream-mapping-fd",
        "4",
        "--results-fd",
        "5",
        "--to",
        "s3://bucket",
        "--into",
        "keys",
        "--auth-from",
        "@laptop",
    ]))
    .unwrap();
    assert_eq!(args.streams.mapping_fd, Some(4));
    assert!(
        matches!(args.auth_from, super::AuthFrom::Provider(crate::auth_from::Provider::Return(ref name)) if name == "laptop")
    );
}

#[test]
fn inode_preservation_is_explicit_and_rejects_nonfilesystem_routes() {
    let mut archive = Args::try_parse_from(["syq", "-a", "source", "destination"]).unwrap();
    archive.normalize();
    assert!(
        !archive.hardlinks
            && !archive.acls
            && !archive.xattrs
            && archive.atimes == 0
            && !archive.crtimes
            && !archive.open_noatime
            && !archive.sparse
    );
    let mut acls = Args::try_parse_from(["syq", "-A", "source", "destination"]).unwrap();
    acls.normalize();
    assert!(acls.acls && acls.perms);
    let native = parse_native_copy(&argv(&[
        "--copy-metadata=hardlinks,acls,xattrs,atimes,crtimes",
        "--open-noatime",
        "--sparse",
        "source",
        "--into",
        "destination",
    ]))
    .unwrap();
    assert!(
        native.hardlinks
            && native.acls
            && native.xattrs
            && native.perms
            && native.atimes == 1
            && native.crtimes
            && native.open_noatime
            && native.sparse
    );
    for option in [
        "--copy-metadata=hardlinks",
        "--copy-metadata=acls",
        "--copy-metadata=xattrs",
        "--copy-metadata=atimes",
        "--copy-metadata=crtimes",
    ] {
        for route in [
            vec![option, "--src-fd=0", "--as", "destination"],
            vec![option, "source", "--to", "s3://bucket", "--into", "prefix"],
        ] {
            let error = parse_native_copy(&argv(&route)).expect_err("route must be refused");
            assert!(error.to_string().contains("named filesystem"), "{error:#}");
        }
    }
}

#[test]
fn noatime_and_sparse_require_the_corresponding_named_file_endpoint() {
    for (route, source, destination) in [
        (&["file", "--as", "copy"][..], true, true),
        (&["file", "--to", "s3://bucket", "--as", "key"], true, false),
        (
            &["--from", "s3://bucket", "key", "--as", "file"],
            false,
            true,
        ),
        (&["file", "--as-fd=1"], true, false),
        (&["--src-fd=0", "--as", "file"], false, true),
        (&["--src-fd=0", "--as-fd=1"], false, false),
        (
            &["--src-fd=0", "--to", "s3://bucket", "--as", "key"],
            false,
            false,
        ),
        (&["--from", "s3://bucket", "key", "--as-fd=1"], false, false),
        (
            &[
                "--from",
                "s3://a-bucket",
                "key",
                "--to",
                "s3://b-bucket",
                "--as",
                "other",
            ],
            false,
            false,
        ),
        (
            &[
                "--mapping=entries",
                "--stream-mapping-fd=4",
                "--into",
                "out",
            ],
            false,
            false,
        ),
    ] {
        for (flag, valid, endpoint) in [
            ("--open-noatime", source, "source"),
            ("--sparse", destination, "destination"),
        ] {
            let args = [&[flag][..], route].concat();
            let parsed = parse_native_copy(&argv(&args));
            if valid {
                let parsed = parsed.unwrap_or_else(|e| panic!("{args:?}: {e:#}"));
                assert_eq!(
                    (parsed.open_noatime, parsed.sparse),
                    (flag == "--open-noatime", flag == "--sparse")
                );
            } else {
                assert_eq!(
                    parsed.unwrap_err().to_string(),
                    format!("{flag} requires a named filesystem {endpoint}"),
                    "{args:?}"
                );
            }
        }
    }
}

#[test]
fn native_mtime_matching_is_explicit_and_has_no_opt_out() {
    for (options, explicit) in [
        (vec![], false),
        (vec!["--copy-metadata=mtime"], true),
        (vec!["--copy-metadata=times"], true),
    ] {
        let mut command = options.clone();
        command.extend(["source", "--as", "destination"]);
        let args = parse_native_copy(&argv(&command)).unwrap();
        assert!(args.times);
        assert_eq!(args.copy_policy.copy_mtime_metadata, explicit);
        assert_eq!(args.streams.preserve_times, explicit);
        assert_eq!(
            args.matching_meta_flags() & crate::proto::flags::TIMES != 0,
            explicit
        );
    }
    for option in [
        "--copy-metadata=-mtime",
        "--preserve=mtime",
        "--only-new",
        "--skip-newer",
    ] {
        assert!(NativeCopyCommand::try_parse_from([
            "syq cp",
            option,
            "source",
            "--as",
            "destination"
        ])
        .is_err());
    }
}

#[test]
fn transfer_strategy_preserves_automatic_tuning_and_existing_defaults() {
    for strategy in [
        None,
        Some("whole-file"),
        Some("aligned-block"),
        Some("locality"),
    ] {
        for native in [false, true] {
            let mut command = if native {
                argv(&["source", "--as", "destination"])
            } else {
                argv(&["source", "destination"])
            };
            if let Some(strategy) = strategy {
                if native {
                    command.extend(argv(&["--transfer-strategy", strategy]));
                } else {
                    match strategy {
                        "whole-file" => command.extend(argv(&["--whole-file"])),
                        "aligned-block" => command.extend(argv(&["--no-whole-file"])),
                        // The placement rule is implicit in the rsync interface.
                        "locality" => continue,
                        _ => unreachable!(),
                    }
                }
            }
            let args = if native {
                parse_native_copy(&command)
            } else {
                Args::parse_rsync(&command)
            }
            .unwrap();
            assert!(args.transfer.tuning_options.is_none());
            assert!(args.transfer.connections_default);
            for local in [false, true] {
                let reuse = match strategy {
                    Some("whole-file") => false,
                    Some("aligned-block") => true,
                    _ => !local,
                };
                assert_eq!(
                    args.transfer
                        .strategy
                        .unwrap_or_default()
                        .reuse_destination_blocks(local),
                    reuse,
                    "{strategy:?} native={native} local={local}"
                );
            }
        }
    }
}

#[test]
fn descriptor_copy_refusals_name_the_option_as_typed() {
    // `--where` is stored under another internal name.
    let error = parse_native_copy(&argv(&[
        "--src-fd",
        "0",
        "--as",
        "destination",
        "--where",
        "src.size > 0",
    ]))
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "--where is not supported with descriptor copies"
    );
}

#[test]
fn removed_remote_options_name_their_replacements() {
    for (option, replacement) in [
        ("--tcp-plain", "--no-tcp-encryption"),
        ("--receiver-receipt=hashes", "--results"),
        ("--receiver-receipt", "--results"),
    ] {
        let error = parse_native_copy(&argv(&[
            "--from", "hostA", "source", "--to", "hostB", "--as", "copy", option,
        ]))
        .unwrap_err()
        .to_string();
        let name = option.split('=').next().unwrap();
        assert!(
            error.contains(&format!("{name} is not a syq cp option"))
                && error.contains(replacement),
            "{option}: {error}"
        );
        assert!(!error.contains("similar argument"), "{option}: {error}");
        assert_eq!(
            error.contains("per-file hashes are no longer reported"),
            name == "--receiver-receipt",
            "{option}: {error}"
        );
    }
    let error = Args::parse_rsync(&argv(&["--syq-tcp-plain", "source", "host:destination"]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("--syq-no-tcp-encryption"), "{error}");
}

#[test]
fn transfer_strategy_rejects_removed_tuning_key_and_nonfilesystem_controls() {
    for legacy in ["auto", "on", "off"] {
        let error = parse_native_copy(&argv(&[
            "source",
            "--as",
            "destination",
            "--transfer-strategy=whole-file",
            &format!("--performance-tuning=block-reuse={legacy}"),
        ]))
        .unwrap_err();
        assert!(
            error.to_string().contains("invalid --performance-tuning"),
            "{error}"
        );
    }
    for extra in [
        vec!["source", "--to", "s3://bucket", "--as", "object"],
        vec!["--src-fd", "0", "--as", "destination"],
    ] {
        let mut command = extra;
        command.push("--transfer-strategy=aligned-block");
        let error = parse_native_copy(&argv(&command)).unwrap_err();
        assert!(error.to_string().contains("--transfer-strategy"), "{error}");
    }
}

#[test]
fn rsync_whole_file_spellings_follow_last_option_and_keep_native_defaults_separate() {
    use super::TransferStrategy::{AlignedBlock, WholeFile};
    for (flags, expected) in [
        (vec!["-W"], WholeFile),
        (vec!["--whole-file"], WholeFile),
        (vec!["--no-W"], AlignedBlock),
        (vec!["--no-whole-file"], AlignedBlock),
        (vec!["-aW", "--no-W"], AlignedBlock),
        (vec!["--no-whole-file", "-aW"], WholeFile),
        (vec!["-W", "--whole-file"], WholeFile),
        (vec!["--no-W", "--no-whole-file"], AlignedBlock),
    ] {
        let mut command = argv(&flags);
        command.extend(argv(&["source", "destination"]));
        let args = Args::parse_rsync(&command).unwrap();
        assert_eq!(args.transfer.strategy, Some(expected), "{flags:?}");
        assert!(args.transfer.tuning_options.is_none());
        assert!(args.transfer.connections_default);
    }
    for flag in [
        "--transfer-strategy=whole-file",
        "--syq-transfer-strategy=whole-file",
    ] {
        assert!(Args::try_parse_from(["syq rsync", flag, "source", "destination"]).is_err());
    }
    assert!(
        NativeCopyCommand::try_parse_from(["cp", "-W", "source", "--as", "destination"]).is_err()
    );
}

#[test]
fn account_auth_selection_is_explicit_for_each_ssh_operation() {
    for words in [
        vec![
            "cp",
            "--src-fd",
            "0",
            "--to",
            "server",
            "--as",
            "file",
            "--auth-from",
            "@laptop",
        ],
        vec![
            "cp",
            "--from",
            "server",
            "file",
            "--as-fd",
            "1",
            "--auth-from",
            "@laptop",
        ],
        vec!["map", "--from", "server", "file", "--auth-from", "@laptop"],
        vec!["rm", "--on", "server", "file", "--auth-from", "@laptop"],
        vec![
            "clean-partials",
            "--on",
            "server",
            "tree",
            "--auth-from",
            "@laptop",
        ],
        vec![
            "rsync",
            "server:file",
            "local",
            "--syq-auth-from",
            "@laptop",
        ],
    ] {
        for provider in ["@laptop", "alice@provider:2222"] {
            let words: Vec<_> = words
                .iter()
                .map(|word| if *word == "@laptop" { provider } else { *word })
                .collect();
            let args = Args::parse_args(&argv(&words)).unwrap();
            assert!(args.route.auth_from_explicit, "{words:?}");
            assert_eq!(args.auth_from, super::parse_auth_from(provider).unwrap());
        }
    }
    for words in [
        vec!["map", "file"],
        vec!["rm", "file"],
        vec!["clean-partials", "tree"],
    ] {
        let mut words = words;
        words.extend(["--auth-from", "@laptop"]);
        assert!(Args::parse_args(&argv(&words)).is_err(), "{words:?}");
    }
}

#[test]
fn rsync_defers_file_lists_and_ignore_inputs_until_after_account_handoff() {
    let root = crate::test_support::tempdir().unwrap();
    let files = root.path().join("files");
    let ignore = root.path().join("ignore");
    let mut file_args = Args::parse_rsync(&[
        OsString::from("source/"),
        OsString::from("host:destination"),
        OsString::from("--files-from"),
        files.clone().into_os_string(),
    ])
    .unwrap();
    let mut ignore_args = Args::parse_rsync(&[
        OsString::from("source/"),
        OsString::from("host:destination"),
        OsString::from("--syq-ignore"),
        OsString::from("first"),
        OsString::from("--syq-ignore-from"),
        ignore.clone().into_os_string(),
        OsString::from("--syq-ignore"),
        OsString::from("last"),
    ])
    .unwrap();
    assert!(file_args.selection.files_from_lines.is_empty());
    assert!(ignore_args.selection.ignore_lines.is_empty());
    std::fs::write(&files, b"file-one\nfile-two\n").unwrap();
    std::fs::write(&ignore, b"middle\n").unwrap();
    file_args.read_copy_inputs().unwrap();
    ignore_args.read_copy_inputs().unwrap();
    assert_eq!(
        file_args.selection.files_from_lines,
        [b"file-one".to_vec(), b"file-two".to_vec()]
    );
    assert_eq!(
        ignore_args.selection.ignore_lines,
        ["first", "middle", "last"]
    );
    std::fs::remove_file(files).unwrap();
    std::fs::remove_file(ignore).unwrap();
    file_args.read_copy_inputs().unwrap();
    ignore_args.read_copy_inputs().unwrap();
}

#[test]
fn rsync_filter_options_keep_command_line_order_and_defer_rule_files() {
    let root = crate::test_support::tempdir().unwrap();
    let rules = root.path().join("rules");
    let mut args = Args::parse_rsync(&[
        OsString::from("--include=keep.o"),
        OsString::from("--exclude-from"),
        rules.clone().into_os_string(),
        OsString::from("-f"),
        OsString::from("- /build"),
        OsString::from("-af+ *.c"),
        OsString::from("--exclude"),
        OsString::from("--delete"),
        OsString::from("source/"),
        OsString::from("destination"),
    ])
    .unwrap();
    // `-af+ *.c` bundles -a with a filter rule; `--exclude --delete` excludes
    // a name and does not enable deletion.
    assert!(args.archive && !args.delete);
    assert!(args.selection.ignore_lines.is_empty() && args.selection.rsync_filter.is_none());
    std::fs::write(&rules, b"*.o\n").unwrap();
    args.read_copy_inputs().unwrap();
    assert_eq!(
        args.selection.ignore_lines,
        ["\\-\\-delete", "!*\\.c", "/build", "*\\.o", "!keep\\.o"]
    );
    assert!(args.selection.rsync_filter.is_some());
}

#[test]
fn rsync_filters_are_rewritten_for_a_named_source() {
    let mut args = Args::parse_rsync(&[
        OsString::from("--exclude=/src/build"),
        OsString::from("--exclude=*.o"),
        OsString::from("dir/src"),
        OsString::from("destination/"),
    ])
    .unwrap();
    args.read_copy_inputs().unwrap();
    assert_eq!(args.selection.ignore_lines, ["*\\.o", "/build"]);
    let rules = args.selection.rsync_filter.unwrap();
    assert!(!rules.excludes_top_level(b"src", true));
    assert!(rules.excludes_top_level(b"x.o", false));
}

#[test]
fn rsync_relative_sources_become_a_kept_path_list() {
    let parse =
        |words: &[&str]| Args::parse_rsync(&words.iter().map(OsString::from).collect::<Vec<_>>());
    let args = parse(&["-R", "a/b/", "./c//d", "dst/"]).unwrap();
    assert_eq!(args.paths, ["./", "dst/"]);
    assert_eq!(
        args.selection.files_from_lines,
        [b"a/b".to_vec(), b"c/d".to_vec()]
    );
    // `a/b/` must name a directory, not a symlink -R would copy as a link.
    assert_eq!(args.selection.relative_directories, [b"a/b".to_vec()]);
    assert!(args.files_from.is_some() && args.relative);
    // So must `a/b/.`, although the `.` is dropped from the kept path.
    let args = parse(&["-R", "a/b/.", "c", "dst/"]).unwrap();
    assert_eq!(
        args.selection.files_from_lines,
        [b"a/b".to_vec(), b"c".to_vec()]
    );
    assert_eq!(args.selection.relative_directories, [b"a/b".to_vec()]);
    let args = parse(&["-R", "/usr/./lib/x", "/usr/./share", "dst/"]).unwrap();
    assert_eq!(args.paths, ["/usr/", "dst/"]);
    assert_eq!(
        args.selection.files_from_lines,
        [b"lib/x".to_vec(), b"share".to_vec()]
    );
    let args = parse(&["-R", "/etc/hosts", "dst/"]).unwrap();
    assert_eq!(args.paths, ["/", "dst/"]);
    assert_eq!(args.selection.files_from_lines, [b"etc/hosts".to_vec()]);
    let args = parse(&["-R", "user@host:base/./x/y", "dst/"]).unwrap();
    assert_eq!(args.paths, ["user@host:base/", "dst/"]);
    assert_eq!(args.selection.files_from_lines, [b"x/y".to_vec()]);
    for (words, message) in [
        (vec!["-R", "../x", "dst/"], "`..`"),
        (vec!["-R", "a/./b/../../c", "dst/"], "`..`"),
        (vec!["-R", "a/./", "dst/"], "keeps no path"),
        (vec!["-R", "a", "/b", "dst/"], "same directory"),
        (vec!["-R", "host:a", "b", "dst/"], "same directory"),
        // The kept paths are selected explicitly, so syq's own patterns
        // would never apply to them.
        (
            vec!["-R", "--syq-ignore", "*.o", "a", "dst/"],
            "--syq-ignore",
        ),
        (
            vec!["-R", "--syq-ignore-from", "list", "a", "dst/"],
            "--syq-ignore",
        ),
    ] {
        let error = format!("{:#}", parse(&words).unwrap_err());
        assert!(error.contains(message), "{words:?}: {error}");
    }
}

#[test]
fn rsync_remove_source_files_and_itemize_need_supported_shapes() {
    let parse =
        |words: &[&str]| Args::parse_rsync(&words.iter().map(OsString::from).collect::<Vec<_>>());
    assert!(parse(&["--remove-source-files", "src/", "host:dst/"]).is_ok());
    assert!(parse(&["--remove-source-files", "host:src/", "dst/"]).is_err());
    assert!(parse(&["--remove-source-files", "-H", "src/", "dst/"]).is_err());
    assert_eq!(parse(&["-i", "src/", "dst/"]).unwrap().itemize_changes, 1);
    assert!(parse(&["-ii", "src/", "dst/"]).is_err());
}

#[test]
fn removal_tuning_accepts_only_the_matching_endpoint_control() {
    let parse =
        |words: &[&str]| Args::parse_args(&words.iter().map(OsString::from).collect::<Vec<_>>());
    let filesystem = parse(&["rm", "file", "--performance-tuning=workers=3"]).unwrap();
    assert_eq!(filesystem.transfer.connections_opt, Some(3));
    let s3 = parse(&[
        "rm",
        "--on=s3://bucket",
        "key",
        "--performance-tuning=s3-requests=4",
    ])
    .unwrap();
    assert_eq!(s3.transfer.tuning_options.unwrap().s3_requests, Some(4));
    for words in [
        vec!["rm", "file", "--performance-tuning=s3-requests=4"],
        vec![
            "rm",
            "--on=s3://bucket",
            "key",
            "--performance-tuning=workers=3",
        ],
        vec![
            "rm",
            "--on=s3://bucket",
            "key",
            "--performance-tuning=s3-objects=4",
        ],
    ] {
        assert!(parse(&words).is_err(), "{words:?}");
    }
}

#[test]
fn prune_before_enables_pruning_and_requires_placement() {
    let argv = [
        "--prune-before",
        "--max-delete=3",
        "source",
        "--into",
        "destination",
    ]
    .map(std::ffi::OsString::from);
    let args = parse_native_copy(&argv).unwrap();
    assert!(args.delete && args.copy_policy.prune_before);
    assert_eq!(args.max_delete, Some(3));
    let argv = ["--prune-before", "source", "--to", "host"].map(std::ffi::OsString::from);
    assert!(parse_native_copy(&argv)
        .unwrap_err()
        .to_string()
        .contains("explicit placement"));
}

/// `syq cp` widens nothing unless asked; `syq rsync` widens what rsync does.
#[test]
fn directory_widening_defaults_and_modes() {
    let argv = ["source", "--into", "destination"].map(std::ffi::OsString::from);
    assert_eq!(
        parse_native_copy(&argv).unwrap().widen_dirs,
        WidenDirs::None
    );
    for (value, mode) in [
        ("none", WidenDirs::None),
        ("rsync", WidenDirs::Rsync),
        ("all", WidenDirs::All),
    ] {
        let option = format!("--widen-dirs={value}");
        let argv = ["source", "--into", "destination", &option].map(std::ffi::OsString::from);
        assert_eq!(parse_native_copy(&argv).unwrap().widen_dirs, mode);
        let rsync = Args::try_parse_from([
            "syq rsync",
            "-r",
            "a/",
            "b",
            &format!("--syq-widen-dirs={value}"),
        ])
        .unwrap();
        assert_eq!(rsync.widen_dirs, mode);
    }
    let rsync = Args::try_parse_from(["syq rsync", "-r", "a/", "b"]).unwrap();
    assert_eq!(rsync.widen_dirs, WidenDirs::Rsync);
    let argv =
        ["source", "--into", "destination", "--widen-dirs=some"].map(std::ffi::OsString::from);
    assert!(parse_native_copy(&argv).is_err());
}

/// Only an ordinary copy that keeps existing files may have them renamed
/// into place unchecked; `--if-exists=error`, `--as-new`, `--into-new`
/// and restricted receivers keep new names atomically.
#[test]
fn only_ordinary_keep_copies_rename_unchecked() {
    assert!(args(&["--ignore-existing"]).keeps_unchecked());
    assert!(!args(&["--existing"]).keeps_unchecked());
    assert!(!args(&[]).keeps_unchecked());
    for policy in [super::IfExists::Error, super::IfExists::ErrorIfDifferent] {
        let mut protected = args(&["--ignore-existing"]);
        protected.copy_policy.if_exists = Some(policy);
        assert!(!protected.keeps_unchecked());
    }
    let mut new_root = args(&["--ignore-existing"]);
    new_root.native.target_existence = super::Existence::New;
    assert!(!new_root.keeps_unchecked());
    let mut restricted = args(&["--ignore-existing"]);
    restricted.receiver.restricted_grant = Some(Default::default());
    assert!(!restricted.keeps_unchecked());
}

#[test]
fn copies_with_conditions_for_their_files_are_known() {
    let conditional = |options: &[&str]| {
        let argv = [&["source"], options].concat();
        let argv: Vec<_> = argv.into_iter().map(std::ffi::OsString::from).collect();
        let args = parse_native_copy(&argv).unwrap();
        args.publishes_conditionally()
    };
    assert!(!conditional(&["--into", "there"]));
    // Its files go into a directory that the copy has made.
    assert!(!conditional(&["--into-new", "there"]));
    assert!(!conditional(&["--as", "there"]));
    assert!(!conditional(&["--into", "there", "--if-exists=update"]));
    assert!(conditional(&["--as-new", "there"]));
    assert!(conditional(&["--into", "there", "--only-existing"]));
    for policy in ["keep", "error", "error-if-different"] {
        assert!(conditional(&["--into", "there", "--if-exists", policy]));
    }
    assert!(args(&["--ignore-existing"]).publishes_conditionally());
    assert!(args(&["--existing"]).publishes_conditionally());
    assert!(!args(&[]).publishes_conditionally());
}

/// A leading `@NAME` is a receiving name wherever it appears, never an SSH
/// login with an empty user name: only a native copy's destination may use
/// one, and every other position is refused while parsing.
#[test]
fn receiving_names_are_refused_where_no_receiving_machine_can_serve() {
    let parse = |words: &[&str]| Args::parse_args(&argv(words));
    let error = |words: &[&str]| format!("{:#}", parse(words).unwrap_err());
    let destination = parse(&["cp", "file", "--to", "@laptop"]).unwrap();
    let target = destination.native.locations.last().unwrap();
    assert_eq!(
        (target.user.as_deref(), target.host.as_deref()),
        (None, Some("@laptop"))
    );
    // A copy from a receiving machine comes to this machine.
    for words in [
        &["cp", ".kube", "--from", "@laptop"][..],
        &["cp", ".kube", "--from", "@laptop", "--into", "copy"],
        &[
            "cp",
            "--from",
            "@laptop",
            "--mapping-fd",
            "0",
            "--into",
            "copy",
        ],
    ] {
        let args = parse(words).unwrap();
        assert_eq!(
            args.native.locations[0].host.as_deref(),
            Some("@laptop"),
            "{words:?}"
        );
    }
    for words in [
        &["cp", ".kube", "--from", "@laptop", "--to", "server"][..],
        &["cp", ".kube", "--from", "@laptop", "--to", "@desk"],
    ] {
        let message = error(words);
        assert!(
            message.starts_with("a copy from receiving machine @laptop goes to this machine"),
            "{words:?}: {message}"
        );
    }
    for words in [
        &["rsync", "@laptop:.kube", "copy/"][..],
        &["rsync", "-a", "@laptop:", "copy/"],
    ] {
        let message = error(words);
        assert!(
            message.starts_with("receiving machine @laptop cannot be used with syq rsync; to copy from it, use `syq cp --from @laptop PATH`"),
            "{words:?}: {message}"
        );
    }
    assert!(error(&["rsync", "file", "@laptop:copy"])
        .starts_with("receiving machine @laptop cannot be used with syq rsync; to copy to it, use `syq cp SOURCE --to @laptop`"));
    for (words, command) in [
        (&["rm", "--on", "@laptop", "file"][..], "syq rm"),
        (&["map", "--from", "@laptop", "file"], "syq map"),
        (
            &["clean-partials", "--on", "@laptop", "dir"],
            "syq clean-partials",
        ),
    ] {
        assert!(
            error(words).starts_with(&format!(
                "receiving machine @laptop cannot be used with {command};"
            )),
            "{words:?}: {}",
            error(words)
        );
    }
    // Rsync operands that are not valid names still never mean an empty user.
    for operand in ["@:path", "@host.example:path"] {
        assert!(
            super::Location::parse(operand).is_err(),
            "{operand} parsed as an SSH location"
        );
    }
    // A path containing `@` after a slash or a leading `./` stays local.
    for operand in ["./@laptop:x", "dir/@laptop:x"] {
        assert!(!super::Location::parse(operand).unwrap().is_remote());
    }
}

#[test]
fn selector_and_placement_tables_match_the_parser() {
    use super::{
        NativeCopyCommand, NativeMapCommand, NativeRmCommand, PLACEMENT_OPTIONS, SOURCE_SELECTORS,
    };
    use clap::{CommandFactory, FromArgMatches};

    // Every selector field of the shared struct is in the table.
    let shared = <super::NativeSourceArgs as clap::Args>::augment_args(clap::Command::new("t"));
    let mut source_ids: Vec<_> = shared
        .get_arguments()
        .map(|arg| arg.get_id().to_string())
        .filter(|id| !matches!(id.as_str(), "cwd" | "root" | "follow" | "follow_src"))
        .collect();
    let mut table_ids: Vec<_> = SOURCE_SELECTORS.iter().map(|s| s.id.to_owned()).collect();
    source_ids.sort();
    table_ids.sort();
    assert_eq!(
        source_ids, table_ids,
        "SOURCE_SELECTORS lists every selector"
    );
    // `syq rm` words every shared option for removal.
    for arg in shared.get_arguments() {
        let id = arg.get_id().as_str();
        assert!(
            crate::help::REMOVAL_SELECTION_HELP
                .iter()
                .any(|(name, _)| *name == id),
            "REMOVAL_SELECTION_HELP has {id}"
        );
    }

    for command in [
        NativeCopyCommand::command(),
        NativeMapCommand::command(),
        NativeRmCommand::command(),
    ] {
        let name = command.get_name().to_owned();
        for selector in &SOURCE_SELECTORS {
            let arg = command
                .get_arguments()
                .find(|arg| arg.get_id() == selector.id)
                .unwrap_or_else(|| panic!("{name} has {}", selector.id));
            assert_eq!(
                arg.get_long().map(|long| format!("--{long}")).as_deref(),
                selector.option,
                "{name} {}",
                selector.id
            );
            assert_eq!(arg.is_positional(), selector.option.is_none());
            let max = arg.get_num_args().map_or(1, |range| range.max_values());
            if !arg.is_positional() {
                assert_eq!(max > 1, selector.variadic, "{name} {}", selector.id);
            }
            let value_name = if selector.directories_only() {
                "DIR"
            } else {
                "PATH"
            };
            assert_eq!(
                arg.get_value_names().unwrap(),
                [value_name],
                "{name} {}",
                selector.id
            );
        }
    }

    // The value accessors return the fields in table order.
    let mut words = vec!["syq cp".to_owned()];
    for selector in &SOURCE_SELECTORS {
        if let Some(option) = selector.option {
            words.push(format!("{option}={}", selector.id));
        } else {
            words.push(selector.id.to_owned());
        }
    }
    words.extend(["--into".to_owned(), "x".to_owned()]);
    let matches = NativeCopyCommand::command()
        .try_get_matches_from(&words)
        .unwrap();
    let mut parsed = NativeCopyCommand::from_arg_matches(&matches).unwrap();
    let selectors = parsed.copy.selection.source.selectors();
    for (selector, values) in SOURCE_SELECTORS.iter().zip(selectors) {
        assert_eq!(values, &[OsString::from(selector.id)]);
    }
    let selectors_mut = parsed.copy.selection.source.selectors_mut();
    for (selector, values) in SOURCE_SELECTORS.iter().zip(selectors_mut) {
        assert_eq!(values, &[OsString::from(selector.id)]);
    }

    let mut copy = NativeCopyCommand::command();
    copy.build();
    for (index, placement) in PLACEMENT_OPTIONS.iter().enumerate() {
        let arg = copy
            .get_arguments()
            .find(|arg| arg.get_id() == placement.id)
            .unwrap();
        assert_eq!(format!("--{}", arg.get_long().unwrap()), placement.option);
        let value_name = if placement.directories_only() {
            "DIR"
        } else {
            "PATH"
        };
        assert_eq!(arg.get_value_names().unwrap(), [value_name]);
        let matches = NativeCopyCommand::command()
            .try_get_matches_from(["syq cp", "a", placement.option, "v"])
            .unwrap();
        let mut parsed = NativeCopyCommand::from_arg_matches(&matches).unwrap();
        for (other, value) in parsed.copy.placements().into_iter().enumerate() {
            assert_eq!(value.is_some(), other == index, "{}", placement.id);
        }
        for (other, value) in parsed.copy.placements_mut().into_iter().enumerate() {
            assert_eq!(value.is_some(), other == index, "{}", placement.id);
        }
    }
    let mut group: Vec<_> = copy
        .get_groups()
        .find(|group| group.get_id() == "placement")
        .unwrap()
        .get_args()
        .map(|id| id.to_string())
        .collect();
    let mut table: Vec<_> = PLACEMENT_OPTIONS.iter().map(|p| p.id.to_owned()).collect();
    group.sort();
    table.sort();
    assert_eq!(
        group, table,
        "PLACEMENT_OPTIONS lists every placement option"
    );

    // Clap attributes cannot read the tables; keep their conflict lists complete.
    let conflicts = |id: &str| -> Vec<String> {
        let arg = copy.get_arguments().find(|arg| arg.get_id() == id).unwrap();
        copy.get_arg_conflicts_with(arg)
            .into_iter()
            .map(|arg| arg.get_id().to_string())
            .collect()
    };
    let src_fd = conflicts("src_fd");
    for selector in &SOURCE_SELECTORS {
        assert!(
            src_fd.iter().any(|id| id == selector.id),
            "--src-fd conflicts with {}",
            selector.id
        );
    }
    let as_fd = conflicts("as_fd");
    for placement in &PLACEMENT_OPTIONS {
        assert!(
            as_fd.iter().any(|id| id == placement.id),
            "--as-fd conflicts with {}",
            placement.id
        );
    }
}

#[test]
fn mapping_dash_is_a_filename_and_descriptors_are_explicit() {
    use crate::mapping::MappingInput;
    for spelling in [&["--mapping", "-"][..], &["--mapping=-"]] {
        let args =
            Args::parse_args(&argv(&[&["cp"], spelling, &["--into", "out"]].concat())).unwrap();
        assert_eq!(args.mapping.input, Some(MappingInput::Path(b"-".to_vec())));
    }
    for spelling in [&["--mapping-fd", "0"][..], &["--mapping-fd=0"]] {
        let args =
            Args::parse_args(&argv(&[&["cp"], spelling, &["--into", "out"]].concat())).unwrap();
        assert_eq!(
            args.mapping.input,
            Some(MappingInput::Descriptor(super::InputFd(0)))
        );
    }
}

#[test]
fn native_descriptor_inputs_reject_invalid_numbers_and_conflicting_uses() {
    for number in ["-3", "-0", "1", "2", "3x", "2147483648"] {
        for option in ["--mapping-fd", "--ignore-from-fd"] {
            let argument = format!("{option}={number}");
            let words = if option == "--mapping-fd" {
                vec![argument.as_str(), "--into", "out"]
            } else {
                vec!["tree", argument.as_str(), "--into", "out"]
            };
            assert!(parse_native_copy(&argv(&words)).is_err(), "{words:?}");
        }
    }
    for words in [
        &["--mapping-fd=4", "--mapping=-", "--into", "out"][..],
        &["--mapping-fd=4", "--ignore", "tmp", "--into", "out"],
        &["--mapping-fd=4", "--ignore-from=rules", "--into", "out"],
        &["--mapping-fd=4", "--ignore-from-fd=5", "--into", "out"],
        &["--mapping=map", "--ignore-from-fd=5", "--into", "out"],
        &["--mapping-fd=4", "--stream-mapping-fd=4", "--into", "out"],
        &["--mapping-fd=4", "--results-fd=4", "--into", "out"],
        &["--mapping-fd=4", "--into", "out", "--prune-before"],
        &["--mapping-fd=4", "--src-fd=4", "--as", "out"],
        &["--mapping-fd=4", "--as-fd=4"],
        &["--into", "out", "--mapping-fd=4"],
        &[
            "tree",
            "--ignore-from-fd=4",
            "--results-fd=4",
            "--into",
            "out",
        ],
        &[
            "tree",
            "--ignore-from-fd=4",
            "--ignore-from-fd=4",
            "--into",
            "out",
        ],
        &["--src-fd=4", "--ignore-from-fd=4", "--as", "out"],
        &["tree", "--ignore-from-fd=4", "--as-fd=4"],
        &["--delegated-operands-b64", "--mapping=-", "--into", "b3V0"],
        &[
            "--delegated-operands-b64",
            "--ignore-from=file",
            "c3Jj",
            "--into",
            "b3V0",
        ],
    ] {
        assert!(parse_native_copy(&argv(words)).is_err(), "{words:?}");
    }
}

#[test]
fn copy_reads_descriptor_ignore_lines_once_in_option_order() {
    use std::{fs::File, io::Read, os::fd::AsRawFd};
    let temp = crate::test_support::tempdir().unwrap();
    let rules = temp.path().join("rules");
    std::fs::write(&rules, "from-file\n").unwrap();
    let first = temp.path().join("first");
    std::fs::write(&first, "skip\n\u{feff}from-fd\r\n!keep\n").unwrap();
    let mut first = File::open(first).unwrap();
    first.read_exact(&mut [0; 5]).unwrap();
    let second = File::open(&rules).unwrap();
    let mut args = Args::parse_args(&argv(&[
        "cp",
        "tree",
        "--ignore=first",
        "--ignore-from-fd",
        &first.as_raw_fd().to_string(),
        "--ignore-from",
        rules.to_str().unwrap(),
        "--ignore=second",
        &format!("--ignore-from-fd={}", second.as_raw_fd()),
        "--into",
        "out",
    ]))
    .unwrap();
    assert!(args.selection.ignore_lines.is_empty());
    args.read_copy_inputs().unwrap();
    assert_eq!(
        args.selection.ignore_lines,
        [
            "first",
            "from-fd",
            "!keep",
            "from-file",
            "second",
            "from-file"
        ]
    );
    assert_eq!(first.read(&mut [0]).unwrap(), 0);
}

/// An attached value ends a variadic option, as in clap, so a `-` after it
/// is the next positional argument, a path named `-`; after a detached
/// value it would be another value, and is refused as before.
#[test]
fn a_dash_after_an_attached_variadic_value_is_positional() {
    let argv = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
    for option in ["--src-non-dirs", "--src-dirs", "--srcs"] {
        let attached = format!("{option}=d");
        super::reject_detached_dash_native_values(&argv(&[&attached, "-", "out"])).unwrap();
        super::reject_detached_dash_native_values(&argv(&[&attached, "e", "-"])).unwrap();
        for detached in [&[option, "d", "-", "out"][..], &[option, "d", "e", "-"]] {
            let error = super::reject_detached_dash_native_values(&argv(detached)).unwrap_err();
            assert!(
                error.to_string().contains(&format!("use {option}=-")),
                "{detached:?}: {error:#}"
            );
        }
    }
}

/// Round-trip coverage for `remote_to_remote::coordinator_arguments`:
/// every `NativeCopyCommand` long option must be either emitted and exercised
/// in a round trip or explicitly classified as handled outside coordinator
/// argv, and every field of `Args` is exhaustively destructured (no `..`) so
/// adding a new field fails to compile until its coordinator behavior is
/// accounted for.
mod coordinator_argv_roundtrip {
    use super::super::{
        parse_native_copy_with_env, reject_detached_dash_native_values, state, Args, AuthFrom,
        CoordinateAt, Location, NativeCopyCommand, PeerAuth, SourceProbe,
    };
    use crate::remote_to_remote::{coordinator_arguments, CoordinatorCommand};
    use clap::CommandFactory;
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    const TEST_RESULTS_TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const TEST_STORAGE_SIGNING: &str = "0123456789abcdef";

    #[derive(Default)]
    struct CaseOptions<'a> {
        coordinator_at_dst: bool,
        same_host: bool,
        remote_shell: Option<&'a str>,
        peer_login_user: Option<&'a str>,
        peer_connection_host: Option<&'a str>,
        destination_path: Option<&'a [u8]>,
        mapping: bool,
        relay_results: bool,
        destination_results: bool,
    }

    struct ExpectedTopology<'a> {
        coordinator_at_dst: bool,
        same_host: bool,
        remote_shell: Option<String>,
        peer_login_user: Option<&'a str>,
        peer_connection_host: Option<&'a str>,
        destination_path: Option<&'a [u8]>,
        storage: bool,
        mapping: bool,
        relay_results: bool,
        suppress_summary: bool,
    }

    fn parse_and_load(words: &[OsString]) -> Args {
        let mut args = Args::parse_args(words).unwrap();
        args.read_copy_inputs().unwrap();
        args
    }

    fn round_trip_case(words: &[OsString], options: CaseOptions<'_>) -> Vec<String> {
        let original = parse_and_load(words);
        let (dst, srcs) = original.native.locations.split_last().unwrap();
        let peer = if options.coordinator_at_dst {
            &srcs[0]
        } else {
            dst
        };
        let storage = original.storage.options.as_ref();
        let remote = coordinator_arguments(
            &original,
            (srcs, dst, peer),
            (options.coordinator_at_dst, options.same_host),
            CoordinatorCommand {
                relay_results: options.relay_results,
                destination_results: options.destination_results,
                remote_shell: options.remote_shell.map(str::to_owned),
                peer_login_user: options.peer_login_user,
                peer_connection_host: options.peer_connection_host,
                destination_path: options.destination_path,
                mapping: options.mapping,
                sources_on_input: None,
                storage,
            },
        )
        .unwrap();
        assert_eq!(remote.first().map(String::as_str), Some("cp"));
        let remote_os: Vec<OsString> = remote.iter().map(OsString::from).collect();
        let is_storage = storage.is_some();
        let env = |name: &str| -> Option<OsString> {
            if is_storage && name == crate::s3::authorization::started::SIGNING_ENV {
                Some(OsString::from(TEST_STORAGE_SIGNING))
            } else if options.relay_results && name == crate::destination_results::relay::TOKEN_ENV
            {
                Some(OsString::from(TEST_RESULTS_TOKEN))
            } else {
                None
            }
        };
        reject_detached_dash_native_values(&remote_os[1..]).unwrap();
        let mut reparsed =
            parse_native_copy_with_env("cp", &remote_os[1..], SourceProbe::AssumeFiles, &env)
                .unwrap();
        reparsed.read_copy_inputs().unwrap();

        assert_round_trip(
            &original,
            &reparsed,
            &ExpectedTopology {
                coordinator_at_dst: options.coordinator_at_dst,
                same_host: options.same_host,
                remote_shell: options.remote_shell.map(str::to_owned),
                peer_login_user: options.peer_login_user,
                peer_connection_host: options.peer_connection_host,
                destination_path: options.destination_path,
                storage: is_storage,
                mapping: options.mapping,
                relay_results: options.relay_results,
                suppress_summary: options.relay_results
                    && options.destination_results
                    && !original.dry_run,
            },
            &remote,
        );
        remote
    }

    fn assert_round_trip(
        original: &Args,
        reparsed: &Args,
        topology: &ExpectedTopology,
        remote: &[String],
    ) {
        let ctx = || format!("coordinator argv: {remote:?}");
        // Exhaustive destructuring with no `..`: any field added to `Args`
        // must be explicitly checked or classified below.
        let Args {
            // Forwarded transfer & policy semantics (must match original).
            dry_run,
            quiet,
            verbose,
            compress,
            no_compress,
            checksum,
            hash_or_copy,
            bwlimit,
            existing,
            update,
            ignore_existing,
            widen_dirs,
            delete,
            max_delete,
            inplace,
            times,
            acls,
            xattrs,
            sparse,
            open_noatime,
            crtimes,
            atimes,
            hardlinks,
            perms,
            owner,
            group,
            devices,
            stats,
            block_size,
            progress,
            no_progress,

            // Topology-dependent fields (SSH/TCP/helper vs storage vs endpoints).
            syq_path,
            no_bootstrap,
            no_tcp,
            no_udp,
            no_tcp_encryption,
            tcp_congestion,
            tcp_ports,
            rsh,

            // Raw CLI vectors whose normalized forms are asserted above.
            ignore,
            ignore_from,
            performance_tuning: _,
            resource_limits_arg: _,
            integrity_checking_arg: _,

            // Handled outside `coordinator_arguments` (invoking machine,
            // internal launcher env, signed grant, or non-cp commands):
            // assert they stay at their defaults on the reparsed coordinator.
            auth_from,
            help,
            self_update,
            register_standalone_install,
            archive,
            recursive,
            links,
            insecure_links,
            human_readable,
            numeric_ids,
            whole_file,
            no_whole_file,
            p_flag,
            partial,
            pscope,
            // rsync-only options; native copies never set them.
            exclude,
            include,
            exclude_from,
            include_from,
            filter,
            relative,
            remove_source_files,
            itemize_changes,
            delete_excluded,
            max_size,
            min_size,
            files_from,
            from0,
            paths,
            native:
                state::NativeOperands {
                    interface,
                    placement,
                    target_existence,
                    locations,
                    rm,
                    clean_partials,
                    move_fd,
                    source_cwd: native_source_cwd,
                    source_root: native_source_root,
                    rm_cwd: native_rm_cwd,
                    rm_root: native_rm_root,
                    follow: native_follow,
                    follow_src: native_follow_src,
                    follow_dst: native_follow_dst,
                    map_cwd: native_map_cwd,
                    map_root: native_map_root,
                    map_target: native_map_target,
                    map_include: native_map_include,
                    find: native_find,
                },
            selection:
                state::SelectionInputs {
                    ignore_lines,
                    pending_ignore_inputs,
                    pending_filter_inputs,
                    rsync_filter,
                    pending_files_from,
                    files_from_lines,
                    relative_directories,
                    recursive_explicit,
                    where_expression,
                    copy_if,
                    expressions,
                },
            copy_policy:
                state::CopyPolicy {
                    if_exists,
                    in_place_update,
                    compare,
                    copy_mtime_metadata,
                    prune_before,
                    moving,
                    renames,
                    snapshots,
                },
            transfer:
                state::TransferSettings {
                    connections_opt,
                    connections,
                    connections_default,
                    block_size_explicit,
                    strategy: transfer_strategy,
                    tuning_options,
                    resource_limits,
                    bwlimit_bytes,
                    integrity_checking: _,
                },
            hashing:
                crate::hashing::HashPolicy {
                    algorithm: hash_algorithm,
                    transfer_integrity,
                    transfer_hash_type,
                },
            mapping:
                state::MappingManifest {
                    input: native_mapping,
                    contents: mapping_contents,
                    parsed: parsed_mapping,
                },
            streams:
                state::StreamCopy {
                    plan: descriptor_copy,
                    http_source,
                    mapping_fd: stream_mapping_fd,
                    pathname_directory,
                    concurrency: stream_concurrency,
                    preserve_times: stream_preserve_times,
                },
            storage:
                state::S3State {
                    options: s3,
                    metadata: s3_metadata,
                    remove: s3_remove,
                    authorization: storage_authorization,
                    source_authorization,
                    signing: storage_signing,
                },
            output:
                state::RunOutput {
                    results: native_results,
                    results_override,
                    relay_results,
                    move_results,
                    results_token,
                    suppress_summary,
                    width,
                    plan_source_host,
                    implicit_storage_prefix,
                },
            route:
                state::CopyRoute {
                    path: data_path,
                    file_paths,
                    coordinate_at,
                    relay,
                    detach,
                    delegated,
                    peer_auth,
                    auth_from_explicit,
                    pscope_explicit,
                    return_selection,
                    coordinated_copy,
                    direct_source,
                    direct_destination,
                    requester_stdin,
                    for_restricted_requester,
                },
            receiver:
                state::ReceiverState {
                    source_directive,
                    named_source,
                    keys: receiver_keys,
                    host: receiver_host,
                    restricted_grant,
                    known_hosts: receiver_known_hosts,
                    entry_key_stdin,
                    directive_stdin,
                    max_delete_from_approver,
                    max_entries: receiver_max_entries,
                    max_bytes: receiver_max_bytes,
                },
        } = reparsed;

        // 1. Core cp flags & normalized engine settings.
        assert_eq!(*interface, original.native.interface, "{}", ctx());
        assert_eq!(*placement, original.native.placement, "{}", ctx());
        assert_eq!(
            *target_existence,
            original.native.target_existence,
            "{}",
            ctx()
        );
        assert_eq!(*native_source_cwd, original.native.source_cwd, "{}", ctx());
        assert_eq!(
            *native_source_root,
            original.native.source_root,
            "{}",
            ctx()
        );
        assert_eq!(*native_follow, original.native.follow, "{}", ctx());
        assert_eq!(*native_follow_src, original.native.follow_src, "{}", ctx());
        assert_eq!(*native_follow_dst, original.native.follow_dst, "{}", ctx());
        assert_eq!(
            *copy_mtime_metadata,
            original.copy_policy.copy_mtime_metadata,
            "{}",
            ctx()
        );
        assert_eq!(
            *stream_preserve_times,
            original.streams.preserve_times,
            "{}",
            ctx()
        );
        assert_eq!(*if_exists, original.copy_policy.if_exists, "{}", ctx());
        assert_eq!(*dry_run, original.dry_run, "{}", ctx());
        assert_eq!(*quiet, original.quiet, "{}", ctx());
        assert_eq!(*verbose, original.verbose, "{}", ctx());
        assert_eq!(*compress, original.compress, "{}", ctx());
        assert_eq!(*no_compress, original.no_compress, "{}", ctx());
        assert_eq!(*compare, original.copy_policy.compare, "{}", ctx());
        assert_eq!(*checksum, original.checksum, "{}", ctx());
        assert_eq!(
            *hash_or_copy,
            original.hash_or_copy && !original.checksum,
            "{}",
            ctx()
        );
        assert_eq!(*hash_algorithm, original.hashing.algorithm, "{}", ctx());
        assert_eq!(
            *transfer_integrity,
            original.hashing.transfer_integrity,
            "{}",
            ctx()
        );
        assert_eq!(
            *transfer_hash_type,
            original.hashing.transfer_hash_type,
            "{}",
            ctx()
        );
        assert_eq!(
            *resource_limits,
            original.transfer.resource_limits,
            "{}",
            ctx()
        );
        assert_eq!(*bwlimit, original.bwlimit, "{}", ctx());
        assert_eq!(*bwlimit_bytes, original.transfer.bwlimit_bytes, "{}", ctx());
        assert_eq!(*existing, original.existing, "{}", ctx());
        assert_eq!(*update, original.update, "{}", ctx());
        assert_eq!(*ignore_existing, original.ignore_existing, "{}", ctx());
        assert_eq!(
            *where_expression,
            original.selection.where_expression,
            "{}",
            ctx()
        );
        assert_eq!(*copy_if, original.selection.copy_if, "{}", ctx());
        assert_eq!(
            expressions.active(),
            original.selection.expressions.active(),
            "{}",
            ctx()
        );
        assert_eq!(*widen_dirs, original.widen_dirs, "{}", ctx());
        assert_eq!(*delete, original.delete, "{}", ctx());
        assert_eq!(
            *prune_before,
            original.copy_policy.prune_before,
            "{}",
            ctx()
        );
        assert_eq!(*max_delete, original.max_delete, "{}", ctx());
        assert_eq!(*inplace, original.inplace, "{}", ctx());
        assert_eq!(
            *in_place_update,
            original.copy_policy.in_place_update,
            "{}",
            ctx()
        );
        assert_eq!(*ignore_lines, original.selection.ignore_lines, "{}", ctx());
        assert_eq!(*ignore, original.selection.ignore_lines, "{}", ctx());
        assert!(ignore_from.is_empty(), "{}", ctx());
        assert_eq!(*times, original.times, "{}", ctx());
        assert_eq!(*acls, original.acls, "{}", ctx());
        assert_eq!(*xattrs, original.xattrs, "{}", ctx());
        assert_eq!(*sparse, original.sparse, "{}", ctx());
        assert_eq!(
            *open_noatime,
            original.open_noatime || original.atimes > 1,
            "{}",
            ctx()
        );
        assert_eq!(*crtimes, original.crtimes, "{}", ctx());
        assert_eq!(*atimes, u8::from(original.atimes > 0), "{}", ctx());
        assert_eq!(
            snapshots.link_dest,
            original.copy_policy.snapshots.link_dest,
            "{}",
            ctx()
        );
        assert_eq!(
            snapshots.dedupe,
            original.copy_policy.snapshots.dedupe,
            "{}",
            ctx()
        );
        assert_eq!(*hardlinks, original.hardlinks, "{}", ctx());
        assert_eq!(*perms, original.perms, "{}", ctx());
        assert_eq!(*owner, original.owner || original.group, "{}", ctx());
        assert_eq!(*group, original.owner || original.group, "{}", ctx());
        assert_eq!(*devices, original.devices, "{}", ctx());
        assert_eq!(
            *tuning_options,
            original.transfer.tuning_options,
            "{}",
            ctx()
        );
        assert_eq!(*transfer_strategy, original.transfer.strategy, "{}", ctx());
        assert_eq!(*stats, original.stats, "{}", ctx());
        assert_eq!(
            *connections_opt,
            original.transfer.connections_opt,
            "{}",
            ctx()
        );
        assert_eq!(*connections, original.transfer.connections, "{}", ctx());
        assert_eq!(
            *connections_default,
            original.transfer.connections_default,
            "{}",
            ctx()
        );
        assert_eq!(*block_size, original.block_size, "{}", ctx());
        // `-q` suppresses progress by emitting `--no-progress`.
        if original.no_progress || original.quiet {
            assert!(*no_progress && !*progress, "{}", ctx());
        } else {
            assert_eq!(*progress, original.progress, "{}", ctx());
            assert_eq!(*no_progress, original.no_progress, "{}", ctx());
        }

        // 2. Topology-dependent fields.
        assert!(*delegated, "{}", ctx());
        if topology.mapping {
            assert_eq!(
                native_mapping.as_ref(),
                Some(&crate::mapping::MappingInput::Descriptor(
                    crate::cli::InputFd(0)
                )),
                "{}",
                ctx()
            );
        } else {
            assert!(native_mapping.is_none(), "{}", ctx());
            let expected_locations: Vec<Location> = original
                .native
                .locations
                .iter()
                .enumerate()
                .map(|(index, loc)| {
                    let is_dst = index + 1 == original.native.locations.len();
                    let keep_host = !topology.same_host
                        && ((topology.coordinator_at_dst && !is_dst)
                            || (!topology.coordinator_at_dst && is_dst));
                    let mut cloned = loc.clone();
                    if keep_host {
                        if let Some(user) = topology.peer_login_user {
                            cloned.user = Some(user.to_owned());
                        }
                        if let Some(host) = topology.peer_connection_host {
                            cloned.host = Some(host.to_owned());
                        }
                    } else {
                        cloned.host = None;
                        cloned.user = None;
                        cloned.port = None;
                    }
                    if is_dst {
                        if let Some(path) = topology.destination_path {
                            cloned.path = path.to_vec();
                        }
                    }
                    cloned
                })
                .collect();
            fn location_tuple(
                loc: &Location,
            ) -> (
                Option<&str>,
                Option<&str>,
                Option<u16>,
                &[u8],
                super::super::SourceSelection,
            ) {
                (
                    loc.user.as_deref(),
                    loc.host.as_deref(),
                    loc.port,
                    loc.path.as_slice(),
                    loc.selection,
                )
            }
            let actual_locations: Vec<_> = locations.iter().map(location_tuple).collect();
            let expected_tuples: Vec<_> = expected_locations.iter().map(location_tuple).collect();
            assert_eq!(actual_locations, expected_tuples, "{}", ctx());
        }

        if topology.storage {
            let orig_s3 = original.storage.options.as_ref().unwrap();
            let new_s3 = s3.as_ref().expect("storage route must round-trip");
            assert_eq!(new_s3.bucket, orig_s3.bucket, "{}", ctx());
            assert_eq!(new_s3.route, orig_s3.route, "{}", ctx());
            assert_eq!(new_s3.source_version, orig_s3.source_version, "{}", ctx());
            assert_eq!(new_s3.retries, orig_s3.retries, "{}", ctx());
            assert_eq!(
                new_s3.directory_markers,
                orig_s3.directory_markers,
                "{}",
                ctx()
            );
            // Signer-local S3 settings stay on the invoking machine.
            assert!(new_s3.endpoint.is_none(), "{}", ctx());
            assert!(new_s3.region.is_none(), "{}", ctx());
            assert!(new_s3.profile.is_none(), "{}", ctx());
            assert!(new_s3.headers.is_empty(), "{}", ctx());
            assert!(new_s3.write_headers.is_empty(), "{}", ctx());
            // Storage coordinator spawns no SSH/TCP peers.
            assert!(syq_path.is_none(), "{}", ctx());
            assert!(!*no_bootstrap, "{}", ctx());
            assert!(!*no_tcp, "{}", ctx());
            assert!(!*no_udp, "{}", ctx());
            assert!(!*no_tcp_encryption, "{}", ctx());
            assert!(tcp_congestion.is_none(), "{}", ctx());
            assert_eq!(*tcp_ports, "47600-47699", "{}", ctx());
            assert!(rsh.is_none(), "{}", ctx());
        } else {
            assert!(s3.is_none(), "{}", ctx());
            // Enrolled / command-restricted receivers select syq via their
            // forced authorized_keys command, so helper selection is omitted.
            if topology.destination_path.is_some() {
                assert!(syq_path.is_none(), "{}", ctx());
                assert!(!*no_bootstrap, "{}", ctx());
            } else {
                assert_eq!(*syq_path, original.syq_path, "{}", ctx());
                assert_eq!(*no_bootstrap, original.no_bootstrap, "{}", ctx());
            }
            assert_eq!(*no_tcp, original.no_tcp, "{}", ctx());
            assert_eq!(*no_udp, original.no_udp, "{}", ctx());
            assert_eq!(*no_tcp_encryption, original.no_tcp_encryption, "{}", ctx());
            assert_eq!(*tcp_congestion, original.tcp_congestion, "{}", ctx());
            assert_eq!(*tcp_ports, original.tcp_ports, "{}", ctx());
            assert_eq!(*rsh, topology.remote_shell, "{}", ctx());
        }

        // 3. Out-of-band / local-only / non-cp fields stay at defaults.
        assert!(descriptor_copy.is_none());
        assert!(http_source.is_none());
        assert!(stream_mapping_fd.is_none());
        assert!(pathname_directory.is_none());
        assert_eq!(*stream_concurrency, None);
        assert!(!s3_metadata.active());
        assert!(results_override.is_none());
        assert!(parsed_mapping.is_none());
        assert!(storage_authorization.is_none());
        assert!(source_authorization.is_none());
        assert!(!s3_remove.s3_all_versions && s3_remove.s3_version_id.is_none());
        assert!(return_selection.is_none());
        assert!(coordinated_copy.is_none());
        assert!(direct_destination.is_none());
        assert!(direct_source.is_none());
        assert!(source_directive.is_none());
        assert!(named_source.is_none());
        assert!(receiver_keys.is_none());
        assert!(receiver_host.is_none());
        assert!(!*auth_from_explicit);
        assert_eq!(*auth_from, AuthFrom::Auto);
        assert!(native_rm_cwd.is_none());
        assert!(native_rm_root.is_none());
        assert!(!*clean_partials);
        assert!(move_fd.is_none());
        assert!(native_map_cwd.is_none());
        assert!(native_map_root.is_none());
        assert!(native_map_target.is_none());
        assert!(native_map_include.is_empty());
        assert!(native_find.is_none());
        assert!(mapping_contents.is_none());
        assert!(native_results.is_none());
        assert_eq!(*suppress_summary, topology.suppress_summary, "{}", ctx());
        assert_eq!(*relay_results, topology.relay_results, "{}", ctx());
        // The coordinator of a move's copy has to tell what it copies.
        assert_eq!(*moving, original.copy_policy.moving, "{}", ctx());
        // Only within a bucket, and then there is no coordinator.
        assert!(!*renames);
        assert_eq!(*move_results, original.output.move_results, "{}", ctx());
        assert_eq!(
            results_token.as_deref(),
            topology.relay_results.then_some(TEST_RESULTS_TOKEN),
            "{}",
            ctx()
        );
        assert_eq!(*coordinate_at, CoordinateAt::Auto);
        assert!(data_path.is_none());
        assert!(file_paths.is_empty());
        assert!(!*relay);
        assert!(!*detach);
        assert_eq!(*peer_auth, PeerAuth::Restricted);
        assert!(help.is_none());
        assert!(!*self_update);
        assert!(!*register_standalone_install);
        assert!(!*archive);
        assert!(*recursive);
        assert!(*links);
        assert!(!*insecure_links);
        assert!(!*human_readable);
        assert!(!*numeric_ids);
        assert!(!*block_size_explicit);
        assert!(!*whole_file);
        assert!(!*no_whole_file);
        assert!(!*p_flag);
        assert!(!*partial);
        assert!(pscope.is_none());
        assert!(!*pscope_explicit);
        assert!(restricted_grant.is_none());
        assert!(receiver_known_hosts.is_none());
        assert!(entry_key_stdin.is_none());
        assert!(directive_stdin.is_none());
        assert!(width.is_none());
        assert!(plan_source_host.is_none());
        assert!(
            !*implicit_storage_prefix,
            "delegated commands use explicit placement"
        );
        assert!(requester_stdin.is_none() && !for_restricted_requester);
        assert_eq!(
            storage_signing.as_deref(),
            topology.storage.then_some(TEST_STORAGE_SIGNING),
            "{}",
            ctx()
        );
        assert!(pending_ignore_inputs.is_empty());
        assert!(
            exclude.is_empty()
                && include.is_empty()
                && exclude_from.is_empty()
                && include_from.is_empty()
                && filter.is_empty()
                && pending_filter_inputs.is_empty()
                && rsync_filter.is_none()
                && !relative
                && relative_directories.is_empty()
                && !remove_source_files
                && *itemize_changes == 0,
            "{}",
            ctx()
        );
        assert!(!*pending_files_from);
        assert!(!*delete_excluded);
        assert!(!*max_delete_from_approver);
        assert!(receiver_max_entries.is_none());
        assert!(receiver_max_bytes.is_none());
        assert!(max_size.is_none());
        assert!(min_size.is_none());
        assert!(files_from.is_none());
        assert!(!*from0);
        assert!(files_from_lines.is_empty());
        assert!(!*recursive_explicit);
        assert!(!*rm);
        assert!(paths.is_empty());
    }

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn coordinator_arguments_round_trip_every_args_field_and_native_option() {
        use std::os::fd::AsRawFd;
        let mut emitted_longs = BTreeSet::new();
        let mut saw_short_flags = BTreeSet::new();
        let mut record = |remote: Vec<String>| {
            for word in &remote {
                if let Some(long) = word.strip_prefix("--") {
                    let name = long.split('=').next().unwrap();
                    emitted_longs.insert(name.to_owned());
                } else if let Some(short) = word.strip_prefix('-') {
                    for ch in short.chars() {
                        saw_short_flags.insert(ch);
                    }
                }
            }
        };

        // 1. Primary SSH-to-SSH case (coordinator at source) with a full set
        // of non-default options, including non-UTF-8 and leading-dash paths
        // and ignore rules loaded from both a file and an inherited descriptor.
        let temp = crate::test_support::tempdir().unwrap();
        let ignore_file = temp.path().join("ignores.txt");
        std::fs::write(&ignore_file, "*.bak\n!keep.bak\n").unwrap();
        let mut case1 = os(&[
            "cp",
            "-n",
            "-vv",
            "--no-compress",
            "--compare=hash",
            "--integrity-checking=transfer=sha256",
            "--resource-limits=bandwidth=10M,workers=6",
            "--performance-tuning=request-size=2M,pipeline-depth=6,comparison-block-size=1M,copy-path=ranges,batch-files=512,batch-bytes=8M,split-min-size=64M",
            "--if-exists=error",
            "--only-existing",
            "--where=src.size > 1KiB",
            "--copy-if=src.size != dst.size",
            "--follow-src",
            "--follow-dst",
            "--widen-dirs=none",
            "--prune-before",
            "--max-delete=42",
            "--ignore=*.tmp",
            "--ignore=-leading-dash",
            "--ignore-from",
        ]);
        let ignore_input = std::fs::File::open(&ignore_file).unwrap();
        case1.push(ignore_file.into_os_string());
        case1.push(format!("--ignore-from-fd={}", ignore_input.as_raw_fd()).into());
        case1.push(OsString::from_vec(b"--link-dest=-raw-\xff".to_vec()));
        case1.extend(os(&[
            "--link-dest=previous copy",
            "--dedupe",
            "--copy-metadata=mtime,permissions,ownership,specials,hardlinks,acls,xattrs,atimes,crtimes",
            "--sparse",
            "--open-noatime",
            "--transfer-strategy=whole-file",
            "--stats",
            "--syq-path=/opt/syq",
            "--no-tcp-encryption",
            "--tcp-congestion=cubic",
            "--tcp-ports=50000-50050",
            "--progress",
            "--from",
            "alice@hosta:2222",
            "--root",
            "/srv/root with space",
            "--src=-dash-file",
            "--srcs-in",
            "dir with spaces",
            "--src-dir",
            "sub/dir",
            "--src-non-dir",
        ]));
        case1.push(OsString::from_vec(b"raw-\xff-bytes".to_vec()));
        case1.extend(os(&[
            "--to",
            "bob@hostb:2200",
            "--into",
            "/dst/dir with space",
        ]));
        record(round_trip_case(
            &case1,
            CaseOptions {
                remote_shell: Some("ssh -p 2200"),
                ..Default::default()
            },
        ));

        // 2. Mutually-exclusive SSH-to-SSH branches (coordinator at destination).
        record(round_trip_case(
            &os(&[
                "cp",
                "-q",
                "--hash-or-copy",
                "--integrity-checking=transfer=off",
                "--no-tcp",
                "--no-udp",
                "--no-bootstrap",
                "--no-progress",
                "--follow",
                "--prune",
                "--in-place=update",
                "--if-exists=update",
                "--transfer-strategy=aligned-block",
                "--performance-tuning=workers=3",
                "--from",
                "hosta",
                "--cwd",
                "/srv/cwd",
                "--src",
                "a",
                "--to",
                "hostb",
                "--into-existing",
                "/dst/existing",
            ]),
            CaseOptions {
                coordinator_at_dst: true,
                ..Default::default()
            },
        ));

        // 3. Compare algorithm != blake3, update-if-older, same-host, --into-new.
        record(round_trip_case(
            &os(&[
                "cp",
                "--compare=sha256",
                "--integrity-checking=transfer=xxh3-128",
                "--if-exists=update-if-older",
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "hosta",
                "--into-new",
                "/dst/new",
            ]),
            CaseOptions {
                same_host: true,
                ..Default::default()
            },
        ));

        // 4. Size-only comparison and --if-exists=keep with --as.
        record(round_trip_case(
            &os(&[
                "cp",
                "--if-exists=keep",
                "--compare=size",
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "hostb",
                "--as",
                "/dst/single",
            ]),
            CaseOptions::default(),
        ));

        // 5. --in-place=new with --as-new.
        record(round_trip_case(
            &os(&[
                "cp",
                "--in-place=new",
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "hostb",
                "--as-new",
                "/dst/single-new",
            ]),
            CaseOptions::default(),
        ));

        // 6. --as-existing and --no-tcp-encryption with implicit xxh3-128 vs explicit transfer=off.
        record(round_trip_case(
            &os(&[
                "cp",
                "--no-tcp-encryption",
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "hostb",
                "--as-existing",
                "/dst/single-existing",
            ]),
            CaseOptions::default(),
        ));
        record(round_trip_case(
            &os(&[
                "cp",
                "--no-tcp-encryption",
                "--integrity-checking=transfer=off",
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "hostb",
                "--into",
                "/dst/off",
            ]),
            CaseOptions::default(),
        ));

        // 7. Storage upload (server -> S3) and download (S3 -> server).
        // Pass `--syq-path` / `--rsh` (upload) and `--no-bootstrap` (download)
        // on the invoking command to confirm they are stripped on the storage
        // coordinator's argv.
        record(round_trip_case(
            &os(&[
                "cp",
                "--from",
                "server",
                "--src",
                "data",
                "--to",
                "s3://bucket",
                "--into",
                "backup",
                "--s3-retries=3",
                "--s3-profile=work",
                "--s3-endpoint=https://objects.example",
                "--s3-region=auto",
                "--s3-header=x-amz-test: secret",
                "--s3-write-header=cache-control: no-store",
                "--s3-directory-markers=empty",
                "--resource-limits=bandwidth=5M,s3-requests=64,s3-objects=16,s3-parts-per-object=4",
                "--performance-tuning=s3-part-size=8M",
                "--syq-path=/opt/syq",
                "--rsh=ssh -v",
            ]),
            CaseOptions::default(),
        ));
        record(round_trip_case(
            &os(&[
                "cp",
                "--from",
                "s3://bucket",
                "--srcs-in",
                "dataset",
                "--to",
                "server",
                "--into",
                "/data",
                "--s3-retries=2",
                "--no-bootstrap",
            ]),
            CaseOptions {
                coordinator_at_dst: true,
                relay_results: true,
                ..Default::default()
            },
        ));

        record(round_trip_case(
            &os(&[
                "cp",
                "--from",
                "s3://bucket",
                "dataset/object",
                "--s3-version-id=v+1",
                "--to",
                "server",
                "--into",
                "/data",
            ]),
            CaseOptions {
                coordinator_at_dst: true,
                ..Default::default()
            },
        ));

        // 8. Mapping forwarded on coordinator stdin, independent of the local descriptor.
        record(round_trip_case(
            &os(&[
                "cp",
                "--from",
                "hosta",
                "--mapping-fd=37",
                "--to",
                "hostb",
                "--into",
                "/dst/mapped",
            ]),
            CaseOptions {
                mapping: true,
                ..Default::default()
            },
        ));

        // 9. Relay-results + suppress-summary + default restricted-destination
        // shape (`destination_path`, `peer_login_user`, `peer_connection_host`),
        // which strips `--syq-path` and overrides the peer endpoint and path.
        record(round_trip_case(
            &os(&[
                "cp",
                "--syq-path=/opt/syq",
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "bob@hostb:2222",
                "--into",
                "/dst/original",
            ]),
            CaseOptions {
                peer_login_user: Some("syq"),
                peer_connection_host: Some("enrolled.internal"),
                destination_path: Some(b"/enrolled/target"),
                relay_results: true,
                destination_results: true,
                ..Default::default()
            },
        ));

        // 10. The copy of a move, with either comparison.
        for comparison in ["--compare=hash", "--hash-or-copy"] {
            let mut args = os(&[
                "cp",
                "--compare-contents",
                "--rename-sources",
                comparison,
                "--from",
                "hosta",
                "--src",
                "a",
                "--to",
                "hostb",
                "--into",
                "/dst/moved",
            ]);
            record(round_trip_case(&args, CaseOptions::default()));
            args.push("--move-results".into());
            record(round_trip_case(&args, CaseOptions::default()));
        }

        // Verify short flags emitted for dry-run / quiet / verbose.
        assert_eq!(saw_short_flags, BTreeSet::from(['n', 'q', 'v']));

        // Only use the spelling that older coordinators will refuse.
        assert!(emitted_longs.remove("delegated-link-dest"));
        assert!(emitted_longs.insert("link-dest".to_owned()));

        // Verify every long option on `NativeCopyCommand` is accounted for:
        // either emitted by `coordinator_arguments` above, or explicitly
        // classified as handled outside coordinator argv.
        let actual_options: BTreeSet<String> = NativeCopyCommand::command()
            .get_arguments()
            .filter_map(|arg| arg.get_long().map(str::to_owned))
            .collect();

        let emitted_via_short: BTreeSet<String> = ["dry-run", "quiet", "verbose"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let handled_outside: BTreeSet<String> = [
            // Lowered into other forwarded options above.
            "ignore-from",
            "ignore-from-fd",
            "mapping",
            "srcs",
            "src-dirs",
            "src-non-dirs",
            // Deprecated hidden flag refused during parse.
            "inplace",
            // Applied when connecting the data path. A coordinator using
            // its own SSH logins receives the resolved links separately.
            "data-via",
            "link",
            // Consumed on the invoking machine (not forwarded to coordinator).
            "auth-from",
            "coordinate-at",
            "detach",
            "peer-auth",
            "pscope",
            "results",
            "results-fd",
            "receiver-max-entries",
            "receiver-max-bytes",
            // Local descriptor/stream copies never run remote-to-remote.
            "src-fd",
            "as-fd",
            "stream-commit-fd",
            "stream-mapping-fd",
            "stream-concurrency",
            // Only within one bucket, where no other machine takes part.
            "rename-sources",
            // Kept on the invoking machine's S3 signer, never sent to the server.
            "s3-endpoint",
            "s3-region",
            "s3-profile",
            "s3-header",
            "s3-write-header",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let accounted: BTreeSet<String> = emitted_longs
            .union(&emitted_via_short)
            .cloned()
            .collect::<BTreeSet<_>>()
            .union(&handled_outside)
            .cloned()
            .collect();

        let overlap: Vec<_> = emitted_longs
            .intersection(&handled_outside)
            .cloned()
            .collect();
        assert!(
            overlap.is_empty(),
            "options both emitted and listed as outside: {overlap:?}"
        );
        let missing: Vec<_> = actual_options.difference(&accounted).cloned().collect();
        let extra: Vec<_> = accounted.difference(&actual_options).cloned().collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "NativeCopyCommand option inventory drift: missing={missing:?}, extra={extra:?}"
        );
    }
}
