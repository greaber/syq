use super::*;

const RANDOM: &str = "abcdefghijklm234";

fn options(endpoint: &str) -> Options {
    let service = crate::s3::prefix::Service {
        endpoint: Some(endpoint.into()),
        ..Default::default()
    };
    Options::for_bucket("bucket".into(), service)
}

#[test]
fn only_google_needs_another_name_for_what_must_be_new() {
    for (endpoint, must_be_new, other) in [
        ("https://storage.googleapis.com", true, true),
        ("https://storage.googleapis.com", false, false),
        ("https://s3.example", true, false),
    ] {
        let options = options(endpoint);
        let new = New::of(&options, "dir/file", must_be_new).unwrap();
        let key = new.key.clone();
        assert_eq!(key != "dir/file", other, "{key}");
        let upload = new.id("the.id");
        let place = Place::of("dir/file", &upload);
        assert_eq!((&*place.key, place.id), (key.as_str(), "the.id"));
        assert_eq!(place.is_temporary(), other);
        assert!(fits(&options, &upload, must_be_new));
        assert_eq!(
            fits(&options, &upload, !must_be_new),
            endpoint.contains("s3.")
        );
    }
}

/// Each of these was tried ([`is_there`]). It isn't known how others count.
#[test]
fn services_count_uploads_from_their_beginning_or_their_end() {
    for (endpoint, in_parts, in_one) in [
        ("https://s3.eu-central-1.amazonaws.com", true, false),
        ("https://s3.eu-central-003.backblazeb2.com", true, true),
        ("https://s3.example", true, true),
        ("https://account.r2.cloudflarestorage.com", false, false),
        ("https://storage.googleapis.com", false, false),
        ("https://t3.storage.dev", false, false),
    ] {
        let options = options(endpoint);
        let counts = (
            options.may_count_from_beginning(),
            options.may_count_requests_from_beginning(),
        );
        assert_eq!(counts, (in_parts, in_one), "{endpoint}");
    }
}

/// Like the file of an unfinished copy, whose name syq knows.
#[test]
fn a_temporary_name_is_beside_the_one_it_is_for() {
    for (key, expected) in [
        ("file", format!(".file.syq-tmp.{RANDOM}")),
        ("a/b/file", format!("a/b/.file.syq-tmp.{RANDOM}")),
        ("a//file", format!("a//.file.syq-tmp.{RANDOM}")),
    ] {
        let temporary = temporary_key(key, RANDOM);
        assert_eq!(temporary, expected);
        let name = temporary.rsplit('/').next().unwrap();
        assert!(crate::fsops::is_partial_name(name.as_ref()), "{name}");
    }
    let [first, second] = [(); 2].map(|()| random_suffix().unwrap());
    assert_ne!(first, second);
    assert_eq!(first.len(), super::SUFFIX);
    for (temporary, key, right) in [
        ("a/.file.syq-tmp.", "a/file", true),
        ("a/.file.syq-tmp.", "file", false),
        ("a/.file.syq-tmp.", "a/other", false),
        ("a/file.syq-tmp.", "a/file", false),
    ] {
        let temporary = format!("{temporary}{RANDOM}");
        assert_eq!(is_temporary_of(&temporary, key), right, "{temporary} {key}");
        assert_eq!(is_temporary(&temporary), temporary.contains("/."));
    }
    for parent in ["", "a/", &format!("{}/", "x".repeat(LONGEST_KEY - 27))] {
        assert!(!is_temporary(&format!("{parent}.syq-tmp.{RANDOM}")));
    }
    // That of a long key would be in another directory.
    let deep = format!("{}/file", "x".repeat(LONGEST_KEY - 5));
    assert!(!is_temporary_of(&temporary_key(&deep, RANDOM), &deep));
    // Another service may have such an ID of its own.
    assert!(!Place::of("file", "id.syq-tmp.1").is_temporary());
}

#[test]
fn a_temporary_name_is_never_too_long() {
    let google = options("https://storage.googleapis.com");
    let added = PARTIAL_MARKER.len() + RANDOM.len();
    let limit = LONGEST_KEY - added;
    for (key, fits) in [
        ("x".repeat(LONGEST_KEY), true),
        ("ü".repeat(LONGEST_KEY / 2), true),
        (format!("dir/{}", "🙂".repeat(255)), true),
        (format!("{}/file", "x".repeat(limit - 2)), true),
        // Nothing of the name is left.
        (format!("{}/file", "x".repeat(limit - 1)), true),
        // It would be in another directory.
        (format!("{}/file", "x".repeat(limit)), false),
        (format!("{}/file", "x".repeat(LONGEST_KEY - 5)), false),
    ] {
        assert_eq!(New::of(&google, &key, true).is_ok(), fits, "{key}");
        assert!(New::of(&google, &key, false).is_ok());
        let temporary = temporary_key(&key, RANDOM);
        assert_eq!(is_temporary_of(&temporary, &key), fits, "{key}");
        assert!(temporary.len() <= LONGEST_KEY, "{temporary}");
        let name = &temporary[parent(&temporary).len()..];
        let right = (added..=LONGEST_NAME).contains(&name.len());
        assert!(right || !fits, "{name}");
        assert!(temporary.ends_with(RANDOM));
    }
}
