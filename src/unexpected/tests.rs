use super::*;

fn args(line: &[&str]) -> Vec<OsString> {
    std::iter::once("syq")
        .chain(line.iter().copied())
        .map(Into::into)
        .collect()
}

fn outlined(line: &str) -> String {
    outline(&args(&line.split(' ').collect::<Vec<_>>()))
}

#[test]
fn a_command_is_told_with_its_options_and_without_its_names() {
    for (line, told) in [
        ("cp secret --as other", "cp _ --as _"),
        ("cp a b c --into d", "cp _ x3 --into _"),
        (
            "cp a --to nas --into=d --compare hash --max-delete=12 -nv",
            "cp _ --to _ --into _ --compare hash --max-delete 12 -n -v",
        ),
        (
            "cp --from s3://bucket/key --srcs-in https://host/a --into d",
            "cp --from s3 --srcs-in url --into _",
        ),
        (
            "cp a --into d --performance-tuning workers=4,copy-path=ranges",
            "cp _ --into _ --performance-tuning workers=4,copy-path=ranges",
        ),
        (
            "rsync -avessh -f-_secret user@host:dir/ out",
            "rsync -a -v -e _ -f _ ssh _",
        ),
        (
            "persist auth-from @laptop --for nas",
            "persist auth-from _ --for _",
        ),
        ("cp -- -secret --as", "cp -- _ x2"),
        // A name can look like a number.
        ("cp 4111 --as 4111 --ignore=4111", "cp _ --as _ --ignore _"),
        ("cp --secret a", "cp _ x2"),
        ("unknown secret", ""),
    ] {
        assert_eq!(outlined(line), told, "{line}");
    }
    assert_eq!(outline(&args(&[])), "");
    let many: Vec<_> = (0..200).map(|i| ["a", "--src"][i % 2]).collect();
    let told = outline(&args(&[&["cp"][..], &many].concat()));
    assert!(
        told.len() <= COMMAND + 4 && told.ends_with(" ..."),
        "{told}"
    );
}

/// Every option of every command, so that a new one cannot tell what it is given.
#[test]
fn no_option_tells_a_private_value() {
    fn check(path: &[&str], command: &clap::Command) -> usize {
        let mut options = 0;
        for option in command.get_arguments() {
            if option
                .get_long()
                .is_some_and(|name| SETTINGS.contains(&name))
            {
                continue;
            }
            let long = option.get_long().map(|name| format!("--{name}"));
            let short = option.get_short().map(|letter| format!("-{letter}"));
            for name in long.into_iter().chain(short) {
                for value in [
                    "Private",
                    "Private/x:1",
                    "4Private",
                    "host:Private",
                    "s3://Private",
                ] {
                    let attached = match name.starts_with("--") {
                        true => format!("{name}={value}"),
                        false => format!("{name}{value}"),
                    };
                    for words in [&[name.as_str(), value][..], &[attached.as_str()]] {
                        let told = outline(&args(&[path, words, &["--", "Private"]].concat()));
                        assert!(told.starts_with(path[0]), "{words:?}: {told}");
                        // An option without a value is followed by letters, which
                        // can be options of their own, one by one.
                        assert!(!told.contains("rivate"), "{path:?} {words:?}: {told}");
                        options += 1;
                    }
                }
            }
        }
        for child in command.get_subcommands() {
            options += check(&[path, &[child.get_name()]].concat(), child);
        }
        options
    }
    let mut options = 0;
    for command in crate::help::root().get_subcommands() {
        let name = command.get_name();
        if let Some(mut command) = crate::completion::public_command(name) {
            command.build();
            options += check(&[name], &command);
        }
    }
    assert!(options > 1000, "only {options}");
}

#[test]
fn a_place_has_no_directories_of_the_build_machine() {
    for (file, told) in [
        ("src/transfer/worker.rs", "src/transfer/worker.rs"),
        ("crates/syq-tune/src/lib.rs", "crates/syq-tune/src/lib.rs"),
        (
            "/home/me/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.48.0/src/runtime/park.rs",
            "tokio-1.48.0/src/runtime/park.rs",
        ),
        ("/rustc/29ea6fb6a/library/core/src/str/mod.rs", "core/src/str/mod.rs"),
        ("/home/me/x/lib.rs", "lib.rs"),
        ("src/odd name&.rs", "src/odd_name_.rs"),
    ] {
        assert_eq!(place(file), told);
    }
}

/// The form's own test reads the same link. Released versions print such links for
/// years, so what they hold can only grow.
#[test]
fn a_link_is_what_the_form_reads() {
    let facts = Facts {
        version: "0.13.0+dev.0123456789ab.dirty".into(),
        system: "macos-aarch64".into(),
        command: "cp _ x3 --to ssh --performance-tuning workers=4 --compare hash".into(),
        variables: "SYQ_DEBUG,TMPDIR".into(),
    };
    let link = link(
        "crash",
        "tokio-1.48.0/src/runtime/park.rs:12",
        &[],
        &facts,
        "cannot open \"/home/me/a&b;c=1\":\n<b> 50% é",
        "mrxqiB-w1_wCzmB9z4B",
    );
    assert_eq!(link, include_str!("crash-link.txt").trim_end());

    let details = [
        ("service", Detail::Word("google")),
        ("service", Detail::Word("other")),
        ("got-to", Detail::Number(99)),
    ];
    let link = super::link("s3-wrong-range", "src/a.rs:1", &details, &facts, "", "");
    assert_eq!(link, include_str!("surprise-link.txt").trim_end());
}

#[test]
fn a_link_holds_what_there_is_room_for() {
    let link = |text: &str, after: &str| {
        let link = Link::new("crash").with("env", "");
        let link = link.with_start("said", text, after.len() + "&stack=".len());
        link.with("stack", after).0
    };
    assert_eq!(
        link("cannot open \"/a&b\": 50% (x+y)\n", "Ab_-9"),
        "https://report.syq.christmas/#event=crash&said=cannot+open+%22/a%26b%22:+50%25+%28x%2By%29%0A&stack=Ab_-9"
    );
    let stack = "A".repeat(90);
    for text in ["x", "é", "\"", " ", "x é\"…"] {
        let link = link(&text.repeat(1000), &stack);
        assert!((MOST - 12..=MOST).contains(&link.len()), "{}", link.len());
        assert!(link.ends_with(&format!("...&stack={stack}")), "{link}");
    }
}

#[test]
fn a_call_stack_starts_in_the_function_that_reads_it() {
    let text = syq_crash_stack();
    let digit = |ch: char| match ch {
        'A'..='Z' => ch as u32 - 'A' as u32,
        'a'..='z' => ch as u32 - 'a' as u32 + 26,
        '0'..='9' => ch as u32 - '0' as u32 + 52,
        '-' => 62,
        _ => 63,
    };
    let mut first = 0;
    for (at, ch) in text.chars().enumerate() {
        first |= (digit(ch) & 31) << (5 * at);
        if digit(ch) < 32 {
            break;
        }
    }
    // Later in the same function, so not negative.
    assert!(
        first & 1 == 0 && (2..8192).contains(&first),
        "{first} {text}"
    );
    assert!(text.len() > 10, "{text}");
}

#[test]
fn a_lack_of_threads_is_not_reported() {
    assert!(out_of_threads(
        "failed to spawn thread: Os { code: 11, kind: WouldBlock, message: \"Resource temporarily unavailable\" }"
    ));
    assert!(!out_of_threads(
        "called `Option::unwrap()` on a `None` value"
    ));
}
