use super::*;

fn written(ranges: &[Range<u64>]) -> Written {
    let mut written = Written::default();
    ranges.iter().for_each(|range| written.add(range.clone()));
    written
}

#[test]
fn a_new_signature_names_the_same_file() {
    let same = |one: &str, other: &str| {
        let [one, other] = [one, other]
            .map(|rest| named(&Url::parse(&format!("https://files.example/{rest}")).unwrap()));
        one == other
    };
    // Of S3 and its like, Google, CloudFront, and Azure as GitHub has it.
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
        "a?sp=r&se=1&skt=2&ske=3&sig=4&jwt=5",
        "a?sp=r&se=6&skt=7&ske=8&sig=9&jwt=0"
    ));

    assert!(!same("a?sig=1", "b?sig=1"));
    assert!(!same("a?file=1&sig=1", "a?file=2&sig=1"));
    assert!(!same(
        "a?X-Amz-Signature=1&versionId=1",
        "a?X-Amz-Signature=1&versionId=2"
    ));
    // Without a signature these can be anything.
    assert!(!same("a?se=1", "a?se=2"));
    assert!(!same("a?expires=1", "a?expires=2"));
    assert!(!same("a", "a?file=1"));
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
