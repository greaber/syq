use super::*;

fn written(ranges: &[Range<u64>]) -> Written {
    let mut written = Written::default();
    ranges.iter().for_each(|range| written.add(range.clone()));
    written
}

#[test]
fn a_new_signature_names_the_same_file() {
    let at = |url: &str| named(&Url::parse(url).unwrap());
    let same = |one: &str, other: &str| {
        at(&format!("https://files.example/{one}")) == at(&format!("https://files.example/{other}"))
    };
    // Of S3 and its like, Google, CloudFront, and Azure.
    assert!(same(
        "a?AWSAccessKeyId=0&Expires=1&Signature=2",
        "a?AWSAccessKeyId=0&Expires=3&Signature=4"
    ));
    assert!(same(
        "a?X-Amz-Date=1&X-Amz-Signature=2&versionId=3",
        "a?X-Amz-Date=4&X-Amz-Signature=5&versionId=3"
    ));
    assert!(same(
        "a?X-Goog-Date=1&X-Goog-Signature=2",
        "a?X-Goog-Date=3&X-Goog-Signature=4"
    ));
    assert!(same(
        "a?Expires=1&Policy=2&Signature=3&Key-Pair-Id=4",
        "a?Expires=5&Policy=6&Signature=7&Key-Pair-Id=4"
    ));
    assert!(same(
        "a?sv=0&sp=r&se=1&skt=2&ske=3&sig=4",
        "a?sv=0&sp=r&se=6&skt=7&ske=8&sig=9"
    ));

    assert!(!same("a?sv=0&se=1&sig=1", "b?sv=0&se=1&sig=1"));
    assert!(!same(
        "a?file=1&sv=0&se=1&sig=1",
        "a?file=2&sv=0&se=1&sig=1"
    ));
    assert!(!same(
        "a?X-Amz-Signature=1&versionId=1",
        "a?X-Amz-Signature=1&versionId=2"
    ));
    assert!(!same("a", "a?file=1"));
    // Only what is known to sign.
    assert!(same(
        "a?X-Amz-Signature=1&X-Amz-Credential=1&X-Amz-Security-Token=1&X-Amz-Content-Sha256=1",
        "a?X-Amz-Signature=2&X-Amz-Credential=2&X-Amz-Security-Token=2&X-Amz-Content-Sha256=2"
    ));
    assert!(same(
        "a?X-Amz-Signature=1&X-Amz-S3session-Token=1",
        "a?X-Amz-Signature=2&X-Amz-S3session-Token=2"
    ));
    for field in ["X-Amz-Asset", "X-Goog-Generation", "x-id"] {
        let link = |value| format!("a?X-Amz-Signature=1&X-Goog-Signature=1&{field}={value}");
        assert!(!same(&link(1), &link(2)), "{field}");
    }
    assert!(!same("a?b=1&c=2", "a&b=1?c=2") && !same("a", "a?") && !same("a?b?c", "a?b&c"));
    // These can mean anything elsewhere.
    for other in [
        "se",
        "sig",
        "expires",
        "signature",
        "policy",
        "jwt",
        "x-amz-date",
    ] {
        assert!(
            !same(&format!("a?{other}=1"), &format!("a?{other}=2")),
            "{other}"
        );
    }
    assert!(!same("a?sv=0&se=1&sig=1&jwt=1", "a?sv=0&se=1&sig=1&jwt=2"));
    let github = "https://release-assets.githubusercontent.com/a?sv=0&se=1&sig=1&jwt=";
    assert_eq!(at(&format!("{github}1")), at(&format!("{github}2")));
    // What a server makes of these is not known here.
    for (one, other) in [("A+B", "A%20B"), ("%FD", "%FE"), ("a", "%61"), ("a", "a&")] {
        let signed = |file| format!("a?X-Amz-Signature=1&file={file}");
        assert!(!same(&signed(one), &signed(other)), "{one} {other}");
    }
}

#[test]
fn written_ranges_that_touch_become_one() {
    let all = written(&[10..20, 40..50, 20..30, 0..5, 5..5]);
    assert_eq!(all.0, BTreeMap::from([(0, 5), (10, 30), (40, 50)]));
    assert_eq!(all.bytes(), 35);
    assert_eq!(
        all.missing(60),
        BTreeMap::from([(5, 10), (30, 40), (50, 60)])
    );
    assert!(all.has(&(12..30)) && !all.has(&(12..31)) && !all.has(&(5..6)));
    assert_eq!(written(&[0..5, 10..15, 3..12]).0, BTreeMap::from([(0, 15)]));
    assert_eq!(
        written(&[5..10, 20..25, 0..30]).0,
        BTreeMap::from([(0, 30)])
    );
    assert_eq!(written(&[]).missing(7), BTreeMap::from([(0, 7)]));
    assert!(written(&[0..4, 4..7]).missing(7).is_empty());
}
