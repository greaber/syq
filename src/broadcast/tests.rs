use super::*;
use std::collections::BTreeSet;

const SIZES: [usize; 9] = [1, 2, 3, 4, 7, 8, 15, 16, 100];

fn hop(round: usize, from: usize, to: usize) -> Hop {
    Hop { round, from, to }
}

#[test]
fn rounds_are_the_ceiling_of_log2_of_the_nodes() {
    for (targets, expected) in [
        (1, 1),
        (2, 2),
        (3, 2),
        (4, 3),
        (7, 3),
        (8, 4),
        (15, 4),
        (16, 5),
        (100, 7),
    ] {
        assert_eq!(rounds(targets), expected, "{targets} targets");
        assert_eq!(
            rounds(targets),
            ((targets + 1) as f64).log2().ceil() as usize,
            "{targets} targets"
        );
    }
}

#[test]
fn the_plan_is_a_binomial_tree_that_reaches_every_target_once() {
    for targets in SIZES {
        let hops = plan(targets);
        assert_eq!(hops, plan(targets), "the plan is deterministic");
        assert_eq!(hops.len(), targets, "one copy per target");
        let mut received = vec![None; targets + 1];
        received[SOURCE] = Some(None);
        for (position, hop) in hops.iter().enumerate() {
            assert!(
                position == 0 || hops[position - 1].round <= hop.round,
                "{targets}: rounds in order: {hops:?}"
            );
            // In round r, node i below 2^r sends to node i + 2^r.
            assert!(hop.from < 1 << hop.round, "{targets}: {hop:?}");
            assert_eq!(hop.to, hop.from + (1 << hop.round), "{targets}: {hop:?}");
            // The sender holds a copy from a strictly earlier round.
            match received[hop.from] {
                Some(None) => assert_eq!(hop.from, SOURCE),
                Some(Some(round)) => assert!(round < hop.round, "{targets}: {hop:?}"),
                None => panic!("{targets}: {hop:?} sends before it received"),
            }
            assert!(
                received[hop.to].is_none(),
                "{targets}: {hop:?} received twice"
            );
            received[hop.to] = Some(Some(hop.round));
        }
        assert!(received.iter().all(Option::is_some), "{targets}: {hops:?}");
        let used: BTreeSet<usize> = hops.iter().map(|hop| hop.round).collect();
        assert_eq!(used, (0..rounds(targets)).collect(), "{targets} targets");
        for round in 0..rounds(targets) {
            let senders: Vec<usize> = hops
                .iter()
                .filter(|hop| hop.round == round)
                .map(|hop| hop.from)
                .collect();
            let distinct: BTreeSet<usize> = senders.iter().copied().collect();
            assert_eq!(distinct.len(), senders.len(), "one copy per sender a round");
        }
    }
}

/// Records each round it is given and fails the copies to `failing`.
struct Fake {
    rounds: Vec<Vec<Hop>>,
    failing: BTreeSet<usize>,
    cancel_after: Option<usize>,
}

impl Fake {
    fn new(failing: &[usize]) -> Self {
        Self {
            rounds: Vec::new(),
            failing: failing.iter().copied().collect(),
            cancel_after: None,
        }
    }
}

impl Runner for Fake {
    fn run(&mut self, hops: &[Hop]) -> Vec<Result<(), String>> {
        self.rounds.push(hops.to_vec());
        hops.iter()
            .map(|hop| {
                if self.failing.contains(&hop.to) {
                    Err("exit status 1".to_owned())
                } else {
                    Ok(())
                }
            })
            .collect()
    }

    fn cancelled(&self) -> bool {
        self.cancel_after
            .is_some_and(|rounds| self.rounds.len() >= rounds)
    }
}

#[test]
fn every_copy_of_a_round_starts_together_and_follows_the_plan() {
    for targets in SIZES {
        let mut runner = Fake::new(&[]);
        let statuses = execute(targets, &mut runner);
        assert_eq!(runner.rounds.len(), rounds(targets));
        assert_eq!(runner.rounds.concat(), plan(targets));
        assert!(statuses
            .iter()
            .all(|status| matches!(status, Status::Succeeded(_))));
    }
    let mut runner = Fake::new(&[]);
    execute(7, &mut runner);
    assert_eq!(
        runner.rounds,
        [
            vec![hop(0, 0, 1)],
            vec![hop(1, 0, 2), hop(1, 1, 3)],
            vec![hop(2, 0, 4), hop(2, 1, 5), hop(2, 2, 6), hop(2, 3, 7)],
        ]
    );
}

#[test]
fn a_failed_target_sends_nothing_and_finished_targets_take_over_its_part() {
    let mut runner = Fake::new(&[2]);
    let statuses = execute(7, &mut runner);
    assert_eq!(
        runner.rounds,
        [
            vec![hop(0, 0, 1)],
            vec![hop(1, 0, 2), hop(1, 1, 3)],
            // 2 failed: 4, 5 and 6 come from the nodes that hold a copy.
            vec![hop(2, 0, 4), hop(2, 1, 5), hop(2, 3, 6)],
            vec![hop(3, 0, 7)],
        ]
    );
    assert!(runner.rounds.concat().iter().all(|hop| hop.from != 2));
    assert_eq!(
        statuses[1],
        Status::Failed(hop(1, 0, 2), "exit status 1".to_owned())
    );
    for (index, status) in statuses.iter().enumerate() {
        if index != 1 {
            assert!(matches!(status, Status::Succeeded(_)), "{status:?}");
        }
    }
}

#[test]
fn one_round_without_a_copy_is_retried_with_the_next_targets() {
    let mut runner = Fake::new(&[1]);
    let statuses = execute(3, &mut runner);
    assert_eq!(
        runner.rounds,
        [vec![hop(0, 0, 1)], vec![hop(1, 0, 2)], vec![hop(2, 0, 3)],]
    );
    assert!(matches!(statuses[0], Status::Failed(..)));
    assert_eq!(statuses[1], Status::Succeeded(hop(1, 0, 2)));
    // 2 holds a copy now, but 3 is the only target left.
    assert_eq!(statuses[2], Status::Succeeded(hop(2, 0, 3)));
}

#[test]
fn two_rounds_in_a_row_without_a_copy_stop_the_rest() {
    let mut runner = Fake::new(&[1, 2, 3, 4]);
    let statuses = execute(4, &mut runner);
    assert_eq!(runner.rounds, [vec![hop(0, 0, 1)], vec![hop(1, 0, 2)]]);
    assert!(matches!(statuses[0], Status::Failed(..)));
    assert!(matches!(statuses[1], Status::Failed(..)));
    let reason = "two rounds in a row ended without a complete copy".to_owned();
    assert_eq!(statuses[2], Status::NotAttempted(reason.clone()));
    assert_eq!(statuses[3], Status::NotAttempted(reason));
}

#[test]
fn the_last_round_failing_leaves_nothing_not_attempted() {
    let mut runner = Fake::new(&[2, 3]);
    let statuses = execute(3, &mut runner);
    assert_eq!(runner.rounds.len(), 2);
    assert!(matches!(statuses[0], Status::Succeeded(_)));
    assert!(matches!(statuses[1], Status::Failed(..)));
    assert!(matches!(statuses[2], Status::Failed(..)));
}

#[test]
fn an_interruption_starts_no_further_round() {
    let mut runner = Fake::new(&[]);
    runner.cancel_after = Some(2);
    let statuses = execute(7, &mut runner);
    assert_eq!(runner.rounds.len(), 2);
    let interrupted = Status::NotAttempted("the copy was interrupted".to_owned());
    assert_eq!(
        statuses[..3].iter().filter(|s| **s == interrupted).count(),
        0
    );
    assert!(statuses[3..].iter().all(|status| *status == interrupted));
}

fn request(argv: &[&str]) -> Result<(Args, Request)> {
    let argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
    let mut args = crate::cli::Args::parse_args(&argv)?;
    let request = *args
        .broadcast
        .take()
        .context("not a copy to several targets")?;
    Ok((args, request))
}

fn words(argv: &[OsString]) -> Vec<String> {
    argv.iter()
        .map(|word| word.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn the_summary_lists_each_target_when_one_did_not_succeed() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let file = file.to_str().unwrap();
    let (_, request) = request(&["cp", file, "--to", "a,b,c,d", "--into", "/data"]).unwrap();
    let mut runner = Fake::new(&[]);
    assert_eq!(
        summary(&request, &execute(4, &mut runner)),
        ["all 4 targets have a complete copy, after 3 rounds"]
    );
    let mut runner = Fake::new(&[2]);
    let statuses = execute(4, &mut runner);
    assert_eq!(
        summary(&request, &statuses),
        [
            "3 of 4 targets have a complete copy; 1 failed, 0 not attempted",
            "  a: succeeded (round 1, from local)",
            "  b: failed (round 2, from local): exit status 1",
            "  c: succeeded (round 2, from a)",
            "  d: succeeded (round 3, from local)",
        ]
    );
    let statuses = vec![
        Status::Failed(hop(0, 0, 1), "exit status 1".to_owned()),
        Status::Failed(hop(1, 0, 2), "exit status 1".to_owned()),
        Status::NotAttempted("two rounds in a row ended without a complete copy".to_owned()),
        Status::NotAttempted("two rounds in a row ended without a complete copy".to_owned()),
    ];
    assert_eq!(
        summary(&request, &statuses)[0],
        "0 of 4 targets have a complete copy; 2 failed, 2 not attempted"
    );
    assert_eq!(
        summary(&request, &statuses)[3],
        "  c: not attempted: two rounds in a row ended without a complete copy"
    );
}

#[test]
fn several_targets_needs_a_comma_before_any_double_dash() {
    let argv = |words: &[&str]| -> Vec<OsString> { words.iter().map(OsString::from).collect() };
    assert_eq!(several_targets(&argv(&["x", "--to", "a"])), None);
    assert_eq!(
        several_targets(&argv(&["x", "--to", "a,b"])),
        Some((
            ToArgument {
                index: 1,
                attached: false
            },
            "a,b".to_owned()
        ))
    );
    assert_eq!(
        several_targets(&argv(&["x", "--to=a,b", "--into", "d"])),
        Some((
            ToArgument {
                index: 1,
                attached: true
            },
            "a,b".to_owned()
        ))
    );
    assert_eq!(several_targets(&argv(&["--", "--to", "a,b"])), None);
    assert_eq!(several_targets(&argv(&["x", "--to"])), None);
    // The parser refuses a repeated --to.
    assert_eq!(
        several_targets(&argv(&["x", "--to", "a,b", "--to", "c"])),
        None
    );
}

#[test]
fn target_lists_refuse_empty_and_repeated_targets() {
    assert_eq!(split_targets("a,b").unwrap(), ["a", "b"]);
    for (value, message) in [
        ("a,,b", "empty target"),
        ("a,", "empty target"),
        (",a", "empty target"),
        ("a,b,a", "names a more than once"),
    ] {
        let error = split_targets(value).unwrap_err().to_string();
        assert!(error.contains(message), "{value}: {error}");
    }
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let file = file.to_str().unwrap();
    for (targets, message) in [
        ("a,b,a", "names a more than once"),
        ("a,,b", "empty target"),
        ("@laptop,b", "receiving machine @laptop"),
        ("s3://bucket,b", "SSH servers only"),
        ("a,bad host", "invalid host"),
        // One login, spelled two ways.
        ("h:22,h:022", "names one server twice, as h:22 and h:022"),
    ] {
        let error = request(&["cp", file, "--to", targets, "--into", "/data"])
            .unwrap_err()
            .to_string();
        assert!(error.contains(message), "{targets}: {error}");
    }
}

#[test]
fn one_target_is_an_ordinary_copy() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let argv: Vec<OsString> = ["cp", file.to_str().unwrap(), "--to", "a", "--into", "/data"]
        .iter()
        .map(OsString::from)
        .collect();
    let args = crate::cli::Args::parse_args(&argv).unwrap();
    assert!(args.broadcast.is_none());
    assert_eq!(args.locations.last().unwrap().host.as_deref(), Some("a"));
}

#[test]
fn other_parses_refuse_a_target_list() {
    let argv: Vec<OsString> = ["cp", "file", "--to", "a,b", "--into", "/data"]
        .iter()
        .map(OsString::from)
        .collect();
    let error =
        crate::cli::Args::parse_requesting_command(&argv, crate::cli::SourceProbe::AssumeFiles)
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("accepted only by syq cp on the command line"),
        "{error}"
    );
}

#[test]
fn copies_that_could_forward_other_entries_or_select_some_are_refused() {
    let directory = crate::test_support::tempdir().unwrap();
    let tree = directory.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let (tree, file) = (tree.to_str().unwrap(), file.to_str().unwrap());
    for (argv, message) in [
        (
            vec!["cp", tree, "--to", "a,b", "--into", "/d"],
            "add --prune, or use --into-new",
        ),
        (
            vec!["cp", "--srcs-in", tree, "--to", "a,b", "--into", "/d"],
            "--into-new",
        ),
        (vec!["cp", tree, "--to", "a,b", "--as", "/d/t"], "--as-new"),
        (
            vec!["cp", "--src-dir", tree, "--to", "a,b", "--into", "/d"],
            "--prune",
        ),
        // Pruning the home directory would remove everything else in it.
        (
            vec!["cp", "--srcs-in", tree, "--to", "a,b"],
            "name a new destination with --into-new DIR",
        ),
        (
            vec![
                "cp",
                "--from",
                "src",
                "--peer-auth",
                "broker",
                "f",
                "--to",
                "a,b",
                "--into",
                "/d",
            ],
            "--peer-auth broker and --peer-auth full-agent",
        ),
        (
            vec![
                "cp",
                "--from",
                "src",
                "--peer-auth=full-agent",
                "f",
                "--to",
                "a,b",
                "--into",
                "/d",
            ],
            "--peer-auth broker and --peer-auth full-agent",
        ),
        (
            vec![
                "cp",
                "--src-non-dir",
                file,
                "--to",
                "a,b",
                "--into",
                "/d",
                "--follow-dst",
            ],
            "--follow-dst with --src-non-dir",
        ),
        // Anchored rules match from each source's own top.
        (
            vec![
                "cp",
                "--srcs-in",
                tree,
                "--src",
                file,
                "--to",
                "a,b",
                "--into-new",
                "/d",
                "--ignore",
                "/x",
            ],
            "when --srcs-in is combined with named sources",
        ),
        // A forwarded copy cannot match a renamed file by its source name.
        (
            vec![
                "cp", "--from", "src", "--src", "r", "--to", "a,b", "--as", "/d/r.tmp", "--ignore",
                "*.tmp",
            ],
            "name a source you rename with --src-non-dir or --src-dir",
        ),
        (
            vec![
                "cp",
                file,
                "--to",
                "a,b",
                "--into-new",
                "/d",
                "--ignore",
                "file",
            ],
            "the ignore rules skip every source",
        ),
        (
            vec!["cp", file, "--to", "a,b", "--into", "/d", "--results", "/r"],
            "--results",
        ),
        (
            vec!["cp", file, "--to", "a,b", "--into", "/d", "--detach"],
            "--detach",
        ),
        (
            vec![
                "cp", file, "--to", "a,b", "--into", "/d", "--where", "size > 1",
            ],
            "--where",
        ),
        (
            vec![
                "cp",
                file,
                "--to",
                "a,b",
                "--into",
                "/d",
                "--if-exists=keep",
            ],
            "--if-exists=keep",
        ),
        (
            vec!["cp", "--mapping", file, "--to", "a,b", "--into", "/d"],
            "--mapping",
        ),
    ] {
        let error = format!("{:#}", request(&argv).unwrap_err());
        assert!(error.contains(message), "{argv:?}: {error}");
    }
    for argv in [
        vec!["cp", file, "--to", "a,b", "--into", "/d"],
        vec!["cp", file, "--to", "a,b", "--as", "/d/f"],
        vec!["cp", tree, "--to", "a,b", "--into", "/d", "--prune"],
        vec!["cp", tree, "--to", "a,b", "--into-new", "/d"],
        vec![
            "cp",
            "--srcs-in",
            tree,
            "--to",
            "a,b",
            "--into",
            "/d",
            "--prune-before",
        ],
        vec!["cp", tree, "--to", "a,b", "--as-new", "/d/t"],
        vec![
            "cp",
            file,
            "--to",
            "a,b",
            "--into",
            "/d",
            "--if-exists=error",
        ],
        vec![
            "cp",
            "--from",
            "src",
            "--peer-auth=own-credentials",
            "f",
            "--to",
            "a,b",
            "--into-new",
            "/d",
        ],
        vec![
            "cp",
            "--src-non-dir",
            file,
            "--to",
            "a,b",
            "--into",
            "/d",
            "--follow",
        ],
        vec![
            "cp",
            "--src-dir",
            tree,
            "--to",
            "a,b",
            "--into-new",
            "/d",
            "--follow-dst",
        ],
        vec![
            "cp",
            "--srcs-in",
            tree,
            "--to",
            "a,b",
            "--into-new",
            "/d",
            "--ignore",
            "/x",
        ],
    ] {
        request(&argv).unwrap_or_else(|error| panic!("{argv:?}: {error:#}"));
    }
}

#[test]
fn copies_from_the_source_change_only_the_destination() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::write(directory.path().join("file"), b"x").unwrap();
    let base = directory.path().to_str().unwrap();
    let (args, request) = request(&[
        "cp",
        "-C",
        base,
        "file",
        "--to=a,b",
        "--progress",
        "--into",
        "/data",
        "-v",
    ])
    .unwrap();
    assert_eq!(args.locations.last().unwrap().host.as_deref(), Some("a"));
    assert_eq!(
        words(&request.hop_arguments(hop(0, SOURCE, 2))),
        [
            "-C",
            base,
            "file",
            "--to=b",
            "--into",
            "/data",
            "-v",
            "--no-progress"
        ]
    );
}

#[test]
fn copies_between_targets_repeat_the_options_and_name_what_the_first_copy_wrote() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("tree")).unwrap();
    std::fs::write(directory.path().join("file"), b"x").unwrap();
    std::os::unix::fs::symlink("file", directory.path().join("link")).unwrap();
    let base = directory.path().to_str().unwrap();
    let (_, request) = request(&[
        "cp",
        "-vv",
        "--copy-metadata=permissions,xattrs",
        "--ignore",
        "*.tmp",
        "-C",
        base,
        "--follow-src",
        "tree",
        "--src",
        "file",
        "--src-non-dir",
        "link",
        "--to",
        "a,b,user@c:2222",
        "--prune",
        "--max-delete",
        "5",
        "--into",
        "dest dir",
        "--rsh",
        "fake --opt",
    ])
    .unwrap();
    let mut expected: Vec<String> = [
        "--verbose",
        "--verbose",
        "--copy-metadata=permissions,xattrs",
    ]
    .map(str::to_owned)
    .into();
    // Pruning keeps partial files and recovery entries, which the rules
    // before the user's leave out.
    expected.extend(left_by_syq().map(|rule| format!("--ignore={rule}")));
    expected.extend(
        [
            "--ignore=*.tmp",
            "--prune",
            "--max-delete=5",
            "--rsh=fake --opt",
            "--from=a",
            "--cwd=dest dir",
            // Each local source is named as the kind it is.
            "--src-dir=tree",
            "--src-non-dir=file",
            "--src-non-dir=link",
            "--to=user@c:2222",
            "--into=dest dir",
            "--no-progress",
        ]
        .map(str::to_owned),
    );
    assert_eq!(words(&request.hop_arguments(hop(1, 1, 3))), expected);
    // Every copy the plan can start parses.
    for hop in plan(3) {
        crate::cli::parse_native_copy_with(
            &request.hop_arguments(hop),
            crate::cli::SourceProbe::Filesystem,
        )
        .unwrap();
    }
}

#[test]
fn copies_between_targets_name_directory_contents_and_exact_paths() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("tree")).unwrap();
    let tree = directory.path().join("tree");
    let tree = tree.to_str().unwrap();
    let (_, contents) = request(&[
        "cp",
        "--srcs-in",
        tree,
        "--to",
        "a,b",
        "--into-existing",
        "/d",
        "--prune",
        "--follow-dst",
    ])
    .unwrap();
    let mut expected = vec!["--prune".to_owned()];
    expected.extend(left_by_syq().map(|rule| format!("--ignore={rule}")));
    expected.extend(
        [
            // Not --follow, which would follow --ignore-from paths too.
            "--follow-src",
            "--follow-dst",
            "--from=a",
            "--srcs-in=/d",
            "--to=b",
            "--into-existing=/d",
            "--no-progress",
        ]
        .map(str::to_owned),
    );
    assert_eq!(words(&contents.hop_arguments(hop(1, 1, 2))), expected);
    let (_, exact) = request(&[
        "cp", "--from", "src", tree, "--to", "a,b", "--as-new", "/d/t",
    ])
    .unwrap();
    assert_eq!(exact.source, "src");
    assert_eq!(
        words(&exact.hop_arguments(hop(1, 1, 2))),
        [
            "--from=a",
            "--src=/d/t",
            "--to=b",
            "--as-new=/d/t",
            "--no-progress"
        ]
    );
}

#[test]
fn a_dry_run_is_noted_for_listing_the_plan() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let (_, request) = request(&[
        "cp",
        "--dry-run",
        file.to_str().unwrap(),
        "--to",
        "a,b,c",
        "--into",
        "/d",
    ])
    .unwrap();
    assert!(request.dry_run);
    assert_eq!(describe(&request, hop(1, 1, 3)), "round 2: a -> c");
    assert_eq!(describe(&request, hop(0, 0, 1)), "round 1: local -> a");
}

/// A request whose copies run `sh -c SCRIPT` with the target's name as `$0`.
fn processes<'a>(request: &'a Request, cancel: &'a Cancel, script: &'a str) -> Processes<'a> {
    Processes {
        request,
        cancel,
        command: Box::new(move |hop: Hop| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script, &request.targets[hop.to - 1]]);
            Ok(command)
        }),
        poll: Duration::from_millis(10),
    }
}

fn file_request(targets: &str) -> (tempfile::TempDir, Request) {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let (_, request) = request(&[
        "cp",
        "-q",
        file.to_str().unwrap(),
        "--to",
        targets,
        "--into",
        "/d",
    ])
    .unwrap();
    (directory, request)
}

#[test]
fn processes_of_a_round_run_at_once_and_report_each_exit() {
    let (_directory, request) = file_request("a,b,c");
    let cancel = Cancel::manual();
    let mut runner = processes(
        &request,
        &cancel,
        "sleep 0.5; echo \"copied to $0\"; [ \"$0\" != b ] || exit 3",
    );
    let started = Instant::now();
    let results = runner.run(&[hop(1, 0, 1), hop(1, 0, 2), hop(1, 0, 3)]);
    assert!(
        started.elapsed() < Duration::from_millis(1400),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(results, [Ok(()), Err("exit status 3".to_owned()), Ok(())]);
    assert!(!runner.cancelled());
}

#[test]
fn an_interruption_stops_the_running_processes() {
    let (_directory, request) = file_request("a,b");
    let cancel = Cancel::manual();
    let mut runner = processes(&request, &cancel, "exec sleep 30");
    let started = Instant::now();
    let results = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.raise(libc::SIGTERM);
        });
        runner.run(&[hop(1, 0, 1), hop(1, 0, 2)])
    });
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let stopped = Err(format!("ended by signal {}", libc::SIGTERM));
    assert_eq!(results, [stopped.clone(), stopped]);
    assert!(runner.cancelled());
    assert_eq!(cancel.signal(), Some(libc::SIGTERM));
}

#[test]
fn a_copy_that_cannot_start_fails_alone() {
    let (_directory, request) = file_request("a,b");
    let cancel = Cancel::manual();
    let mut runner = Processes {
        request: &request,
        cancel: &cancel,
        command: Box::new(|hop: Hop| {
            if hop.to == 1 {
                Ok(Command::new("/nonexistent/syq-test"))
            } else {
                Ok(Command::new("/bin/true"))
            }
        }),
        poll: Duration::from_millis(10),
    };
    let results = runner.run(&[hop(1, 0, 1), hop(1, 0, 2)]);
    assert!(results[0]
        .as_ref()
        .unwrap_err()
        .starts_with("could not start the copy"));
    assert_eq!(results[1], Ok(()));
}

#[test]
fn every_copy_shows_no_progress_once_whatever_the_user_chose() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let file = file.to_str().unwrap();
    for argv in [
        vec!["cp", file, "--no-progress", "--to", "a,b,c", "--into", "/d"],
        vec![
            "cp",
            "--progress",
            file,
            "--to",
            "a,b,c",
            "--no-progress",
            "--into",
            "/d",
        ],
        vec![
            "cp",
            "--no-progress",
            file,
            "--to",
            "a,b,c",
            "--progress",
            "--into",
            "/d",
        ],
    ] {
        let (_, request) = request(&argv).unwrap_or_else(|error| panic!("{argv:?}: {error:#}"));
        for hop in plan(3) {
            let arguments = request.hop_arguments(hop);
            let words = words(&arguments);
            assert_eq!(
                words.iter().filter(|word| *word == "--no-progress").count(),
                1,
                "{words:?}"
            );
            assert!(!words.contains(&"--progress".to_owned()), "{words:?}");
            // The copy each hop starts parses.
            crate::cli::parse_native_copy_with(&arguments, crate::cli::SourceProbe::Filesystem)
                .unwrap_or_else(|error| panic!("{words:?}: {error:#}"));
        }
    }
}

#[test]
fn a_coordinator_started_elsewhere_never_copies_to_several_targets() {
    use base64::Engine as _;
    let encode = |value: &str| base64::engine::general_purpose::STANDARD_NO_PAD.encode(value);
    let argv: Vec<OsString> = [
        "cp".to_owned(),
        "--delegated-operands-b64".to_owned(),
        "--src".to_owned(),
        encode("file"),
        "--to".to_owned(),
        "a,b".to_owned(),
        "--into".to_owned(),
        encode("/d"),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    assert_eq!(several_targets(&argv[1..]), None);
    let error = crate::cli::Args::parse_args(&argv).unwrap_err().to_string();
    assert!(
        error.contains("accepted only by syq cp on the command line"),
        "{error}"
    );
}

#[test]
fn ignore_files_are_read_once_and_passed_on_as_their_patterns() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::write(directory.path().join("file"), b"x").unwrap();
    let rules = directory.path().join("rules");
    std::fs::write(&rules, "*.log\n\n# note\n!keep.log\n").unwrap();
    // A pipe gives its patterns to one reader: a second read would wait
    // for a writer forever.
    let pipe = directory.path().join("pipe");
    let path = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let writer = {
        let pipe = pipe.clone();
        std::thread::spawn(move || std::fs::write(pipe, b"*.tmp\r\n").unwrap())
    };
    let base = directory.path().to_str().unwrap();
    let rules_option = format!("--ignore-from={}", rules.display());
    let (args, request) = request(&[
        "cp",
        "--ignore",
        "first",
        &rules_option,
        "-C",
        base,
        "file",
        "--ignore-from",
        pipe.to_str().unwrap(),
        "--to",
        "a,b,c",
        "--ignore=last",
        "--into-new",
        "/d",
    ])
    .unwrap();
    writer.join().unwrap();
    assert_eq!(
        args.ignore_lines,
        ["first", "*.log", "", "# note", "!keep.log", "*.tmp", "last"]
    );
    // Replacing the files changes no copy. The blank line and the comment
    // match nothing, so no copy carries them.
    std::fs::write(&rules, "other\n").unwrap();
    for hop in plan(3) {
        let arguments = request.hop_arguments(hop);
        let words = words(&arguments);
        assert!(
            words.iter().all(|word| !word.starts_with("--ignore-from")),
            "{words:?}"
        );
        let mut copy =
            crate::cli::parse_native_copy_with(&arguments, crate::cli::SourceProbe::Filesystem)
                .unwrap();
        assert!(copy.read_ignore_files().unwrap().is_empty());
        assert_eq!(
            copy.ignore_lines,
            ["first", "*.log", "!keep.log", "*.tmp", "last"],
            "{words:?}"
        );
    }
}

#[test]
fn only_lines_that_match_nothing_are_left_out() {
    for (line, effect) in [
        ("", false),
        ("   ", false),
        ("# note", false),
        ("#", false),
        ("\\#literal", true),
        (" #x", true),
        ("\t", true),
        ("a ", true),
        ("\\ ", true),
    ] {
        assert_eq!(has_effect(&line), effect, "{line:?}");
        let matcher = crate::scan::build_ignore(&[line.to_owned(), "*.never".to_owned()])
            .unwrap()
            .unwrap();
        // A line that matches nothing adds no rule to the matcher.
        assert_eq!(
            matcher.num_ignores() + matcher.num_whitelists() > 1,
            effect,
            "{line:?}"
        );
    }
}

#[test]
fn ignore_rules_that_no_copy_could_carry_are_refused_before_any_copy_starts() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::write(directory.path().join("file"), b"x").unwrap();
    let base = directory.path().to_str().unwrap();
    let rules = directory.path().join("rules");
    let rules_option = format!("--ignore-from={}", rules.display());
    let run = |targets: &str| {
        request(&[
            "cp",
            "-C",
            base,
            "file",
            &rules_option,
            "--to",
            targets,
            "--into-new",
            "/d",
        ])
    };
    // One rule longer than any program accepts as an argument.
    std::fs::write(
        &rules,
        format!("# {}\nx{}\n", "c".repeat(200 << 10), "y".repeat(129 << 10)),
    )
    .unwrap();
    let error = format!("{:#}", run("a,b").unwrap_err());
    assert!(
        error.contains("one of 130 KiB is more than the 128 KiB a program accepts"),
        "{error}"
    );
    // Rules that fit on this machine's command line, but not on the one
    // of the syq a copy between targets starts on a server; two targets
    // are both served by this machine.
    let rule = |index: usize| format!("rule-{index:04}-{}\n", "z".repeat(60));
    std::fs::write(&rules, (0..2500).map(rule).collect::<String>()).unwrap();
    run("a,b").unwrap();
    let error = format!("{:#}", run("a,b,c").unwrap_err());
    assert!(error.contains("checking the copy to"), "{error}");
    assert!(
        error.contains("more than the 128 KiB a server accepts"),
        "{error}"
    );
    // More than this machine passes to a program.
    let limit = usize::try_from(unsafe { libc::sysconf(libc::_SC_ARG_MAX) }).unwrap();
    std::fs::write(&rules, (0..limit / 60).map(rule).collect::<String>()).unwrap();
    let error = format!("{:#}", run("a,b").unwrap_err());
    assert!(error.contains("this system allows"), "{error}");
}

#[test]
fn a_renamed_file_is_forwarded_without_the_ignore_rules_it_was_checked_by() {
    let directory = crate::test_support::tempdir().unwrap();
    for name in ["report", "file", "debug.log"] {
        std::fs::write(directory.path().join(name), b"x").unwrap();
    }
    let base = directory.path().to_str().unwrap();
    let (_, renamed) = request(&[
        "cp",
        "-C",
        base,
        "report",
        "--to",
        "a,b,c",
        "--as",
        "/d/report.tmp",
        "--ignore=*.tmp",
    ])
    .unwrap();
    assert!(words(&renamed.hop_arguments(hop(0, SOURCE, 1))).contains(&"--ignore=*.tmp".to_owned()));
    assert_eq!(
        words(&renamed.hop_arguments(hop(1, 1, 3))),
        [
            "--from=a",
            "--src-non-dir=/d/report.tmp",
            "--to=c",
            "--as=/d/report.tmp",
            "--no-progress"
        ]
    );
    // A named file the rules skip is not copied, so no target has it to
    // send on.
    let (_, skipped) = request(&[
        "cp",
        "-C",
        base,
        "file",
        "debug.log",
        "--to",
        "a,b,c",
        "--into-new",
        "/d",
        "--ignore=*.log",
    ])
    .unwrap();
    assert_eq!(
        words(&skipped.hop_arguments(hop(1, 1, 3))),
        [
            "--ignore=*.log",
            "--from=a",
            "--cwd=/d",
            "--src-non-dir=file",
            "--to=c",
            "--into-new=/d",
            "--no-progress"
        ]
    );
}

#[test]
fn a_name_starting_with_a_tilde_stays_in_the_destination() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("~")).unwrap();
    let base = directory.path().to_str().unwrap();
    let (_, request) =
        request(&["cp", "-C", base, "./~", "--to", "a,b,c", "--into-new", "/d"]).unwrap();
    assert_eq!(
        words(&request.hop_arguments(hop(1, 1, 3))),
        [
            "--from=a",
            "--cwd=/d",
            "--src-dir=./~",
            "--to=c",
            "--into-new=/d",
            "--no-progress"
        ]
    );
}

#[test]
fn a_copy_that_leaves_a_process_behind_ends_it() {
    let (_directory, request) = file_request("a,b");
    let cancel = Cancel::manual();
    // The process left behind holds the copy's output open.
    let mut runner = processes(&request, &cancel, "sleep 30 & echo started");
    let started = Instant::now();
    let results = runner.run(&[hop(1, 0, 1), hop(1, 0, 2)]);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(results, [Ok(()), Ok(())]);
}

#[test]
fn an_interruption_stops_what_the_copies_started() {
    let (_directory, request) = file_request("a,b");
    let cancel = Cancel::manual();
    let mut runner = processes(&request, &cancel, "sleep 30 & wait");
    let started = Instant::now();
    let results = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.raise(libc::SIGTERM);
        });
        runner.run(&[hop(1, 0, 1), hop(1, 0, 2)])
    });
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let stopped = Err(format!("ended by signal {}", libc::SIGTERM));
    assert_eq!(results, [stopped.clone(), stopped]);
}

/// `setsid(1)` is part of util-linux.
#[cfg(target_os = "linux")]
#[test]
fn output_held_open_from_outside_the_copy_is_not_waited_for() {
    let (_directory, request) = file_request("a,b");
    let cancel = Cancel::manual();
    // A process in a session of its own outlives the copy's group.
    let mut runner = processes(&request, &cancel, "setsid sleep 4 & echo started");
    let started = Instant::now();
    let results = runner.run(&[hop(0, 0, 1)]);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(results, [Ok(())]);
}

/// A `Write` whose bytes a test can read.
#[derive(Clone, Default)]
struct Shared(Arc<std::sync::Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn long_lines_are_forwarded_in_parts() {
    let long = vec![b'x'; 2 * MAX_LINE + 10];
    let mut input = long.clone();
    input.extend_from_slice(b"\nshort\nlast");
    let output = Shared::default();
    let ended = forward_lines(
        std::io::Cursor::new(input),
        b"[t] ".to_vec(),
        output.clone(),
    );
    assert_eq!(
        ended.recv_timeout(Duration::from_secs(10)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    let output = output.0.lock().unwrap().clone();
    let lines: Vec<Vec<u8>> = output
        .split_inclusive(|&byte| byte == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    let part = |bytes: &[u8]| [b"[t] ".as_slice(), bytes, b"\n"].concat();
    assert_eq!(
        lines,
        [
            part(&long[..MAX_LINE]),
            part(&long[MAX_LINE..2 * MAX_LINE]),
            part(&long[2 * MAX_LINE..]),
            part(b"short"),
            part(b"last"),
        ]
    );
}

#[test]
fn relays_leave_out_exactly_what_pruning_keeps_for_syq() {
    let mut lines: Vec<String> = left_by_syq().collect();
    // The user's rules come after, and decide any name both match.
    lines.push(".syq-swap-notes".to_owned());
    let matcher = crate::scan::build_ignore(&lines).unwrap().unwrap();
    let partial = crate::fsops::partial_path(std::path::Path::new("report"), &[7; 16]).unwrap();
    let partial = partial.file_name().unwrap().to_str().unwrap().to_owned();
    let short = format!(".syq-tmp.{}", "a2".repeat(8));
    let s3 = format!(".syq-s3-{}.partial", "0f".repeat(32));
    let recovery = crate::fsops::recovery_name(4242, 17);
    // Pruning keeps files with partial names, and recovery entries of any
    // kind.
    for name in [partial.as_str(), &short, &s3] {
        assert!(matcher.matched(name, false).is_ignore(), "{name}");
        assert!(!matcher.matched(name, true).is_ignore(), "{name}");
    }
    for is_dir in [false, true] {
        assert!(matcher.matched(&recovery, is_dir).is_ignore(), "{recovery}");
    }
    let others = [
        ".syq-tmp.notes".to_owned(),
        format!(".syq-tmp.{}", "a".repeat(15)),
        format!(".syq-tmp.{}", "a".repeat(17)),
        format!(".syq-tmp.{}", "A".repeat(16)),
        format!("x.syq-tmp.{}", "a".repeat(16)),
        format!(".syq-s3-{}.partial", "0F".repeat(32)),
        ".syq-s3-x.partial".to_owned(),
        ".syq-swap-budget".to_owned(),
        ".syq-swap-1".to_owned(),
        ".syq-swap-1-".to_owned(),
        ".syq-swap--2".to_owned(),
        ".syq-swap-1-2-3".to_owned(),
        ".syq-swap-1x-2".to_owned(),
        ".syq-swap-1-2x".to_owned(),
        "syq-swap-1-2".to_owned(),
    ];
    for name in &others {
        assert!(
            !crate::fsops::is_resumable_partial_name(std::ffi::OsStr::new(name))
                && !crate::fsops::is_recovery_name(std::ffi::OsStr::new(name)),
            "{name}"
        );
        for is_dir in [false, true] {
            assert!(!matcher.matched(name, is_dir).is_ignore(), "{name}");
        }
    }
    assert!(matcher.matched(".syq-swap-notes", false).is_ignore());
}

#[test]
fn a_destination_read_from_the_home_directory_is_forwarded_from_there() {
    let directory = crate::test_support::tempdir().unwrap();
    std::fs::write(directory.path().join("report"), b"x").unwrap();
    std::fs::create_dir(directory.path().join("tree")).unwrap();
    let base = directory.path().to_str().unwrap();
    // A destination `./~/PATH` is `~/PATH`, in the home directory, where
    // a source keeps `./~` literal.
    let (_, file) = request(&[
        "cp",
        "-C",
        base,
        "report",
        "--to",
        "a,b,c",
        "--as",
        "./~/report",
    ])
    .unwrap();
    assert_eq!(
        words(&file.hop_arguments(hop(1, 1, 3))),
        [
            "--from=a",
            "--src-non-dir=~/report",
            "--to=c",
            "--as=./~/report",
            "--no-progress"
        ]
    );
    let (_, tree) = request(&[
        "cp",
        "-C",
        base,
        "tree",
        "--to",
        "a,b,c",
        "--into-new",
        ".//~/backup/.",
    ])
    .unwrap();
    assert_eq!(
        words(&tree.hop_arguments(hop(1, 1, 3))),
        [
            "--from=a",
            "--cwd=~/backup",
            "--src-dir=tree",
            "--to=c",
            "--into-new=.//~/backup/.",
            "--no-progress"
        ]
    );
}

#[test]
fn a_bucket_source_is_never_checked_on_this_machine() {
    let directory = crate::test_support::tempdir().unwrap();
    // A file of the same name here says nothing about the bucket's `data`.
    std::fs::write(directory.path().join("data"), b"x").unwrap();
    let base = directory.path().to_str().unwrap();
    let (_, request) = request(&[
        "cp",
        "--from",
        "s3://bucket",
        "-C",
        base,
        "data",
        "--to",
        "a,b,c",
        "--into-new",
        "/d",
    ])
    .unwrap();
    assert_eq!(
        words(&request.hop_arguments(hop(1, 1, 3))),
        [
            "--from=a",
            "--cwd=/d",
            "--src=data",
            "--to=c",
            "--into-new=/d",
            "--no-progress"
        ]
    );
}

#[test]
fn a_source_of_unknown_kind_whose_name_the_rules_match_is_refused() {
    let refused = "name debug.log with --src-non-dir or --src-dir: the ignore rules skip it unless it is a directory";
    for placement in [["--into-new", "/d"], ["--as-new", "/d/debug.log"]] {
        let mut argv = vec!["cp", "--from", "src", "--ignore=*.log"];
        if placement[0] == "--into-new" {
            argv.extend(["--src", "keep"]);
        }
        argv.extend(["--src", "debug.log", "--to", "a,b,c"]);
        argv.extend(placement);
        let error = format!("{:#}", request(&argv).unwrap_err());
        assert!(error.contains(refused), "{error}");
        // Named with its kind, it is forwarded as the first copy wrote it.
        let mut named = argv.clone();
        let at = named.iter().position(|word| *word == "debug.log").unwrap();
        named[at - 1] = "--src-dir";
        request(&named).unwrap();
    }
}

#[test]
fn copies_are_waited_for_when_children_were_to_be_reaped_by_the_system() {
    let (_directory, request) = file_request("a,b");
    let cancel = Cancel::manual();
    // As a program that ignores SIGCHLD leaves it for what it starts.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    let mut runner = processes(&request, &cancel, "[ \"$0\" != b ] || exit 3");
    let results = runner.run(&[hop(0, 0, 1), hop(1, 0, 2)]);
    let disposition = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    assert_eq!(results, [Ok(()), Err("exit status 3".to_owned())]);
    assert_eq!(disposition, libc::SIG_DFL);
}

#[test]
fn a_newline_after_a_full_part_ends_it() {
    let full = vec![b'x'; MAX_LINE];
    for (input, expected) in [
        // Exactly the longest line forwarded whole.
        ([&full[..], b"\nnext\n"].concat(), vec![&full[..], b"next"]),
        // One byte more: a part, then the rest.
        ([&full[..], b"y\n"].concat(), vec![&full[..], b"y"]),
    ] {
        let output = Shared::default();
        let ended = forward_lines(
            std::io::Cursor::new(input),
            b"[t] ".to_vec(),
            output.clone(),
        );
        assert_eq!(
            ended.recv_timeout(Duration::from_secs(10)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        let output = output.0.lock().unwrap().clone();
        let expected: Vec<u8> = expected
            .iter()
            .flat_map(|line| [b"[t] ".as_slice(), line, b"\n"].concat())
            .collect();
        assert!(output == expected, "{} bytes", output.len());
    }
}
