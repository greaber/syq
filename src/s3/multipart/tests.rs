use super::*;

const SUFFIX: &str = "abcdefghijklm234";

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

/// Like the file of an unfinished copy, whose name syq knows.
#[test]
fn a_temporary_name_is_beside_the_one_it_is_for() {
    for (key, expected) in [
        ("file", format!(".file.syq-tmp.{SUFFIX}")),
        ("a/b/file", format!("a/b/.file.syq-tmp.{SUFFIX}")),
        ("a//file", format!("a//.file.syq-tmp.{SUFFIX}")),
    ] {
        let temporary = temporary_key(key, SUFFIX);
        assert_eq!(temporary, expected);
        let name = temporary.rsplit('/').next().unwrap();
        assert!(crate::fsops::is_partial_name(name.as_ref()), "{name}");
    }
    let [first, second] = [(); 2].map(|()| random_suffix().unwrap());
    assert_ne!(first, second);
    assert_eq!(first.len(), SUFFIX.len());
}

#[test]
fn a_temporary_name_is_never_too_long() {
    let limit = LONGEST_KEY - PARTIAL_MARKER.len() - SUFFIX.len();
    for key in [
        "x".repeat(LONGEST_KEY),
        "ü".repeat(LONGEST_KEY / 2),
        format!("dir/{}", "🙂".repeat(255)),
        format!("{}/file", "x".repeat(LONGEST_KEY - 5)),
    ] {
        let temporary = temporary_key(&key, SUFFIX);
        assert!(
            (limit - 3..=LONGEST_KEY).contains(&temporary.len()),
            "{temporary}"
        );
        assert!(temporary.ends_with(SUFFIX));
    }
}
