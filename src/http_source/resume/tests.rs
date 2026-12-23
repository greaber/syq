use super::*;

fn written(ranges: &[Range<u64>]) -> Written {
    let mut written = Written::default();
    ranges.iter().for_each(|range| written.add(range.clone()));
    written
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
