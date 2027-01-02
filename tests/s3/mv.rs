//! `syq mv` against an in-memory loopback bucket.
use crate::process::CommandExt as _;
use std::process::Command;

fn scenario(name: &str) {
    let output = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/object-storage/mv-fixture.py"
        ))
        .arg(env!("CARGO_BIN_EXE_syq"))
        .arg(name)
        .capture_output()
        .expect("run the S3 mv fixture");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mv_removes_sources_only_after_copying_to_and_from_s3() {
    scenario("mv");
}

#[test]
fn mv_allows_a_linked_results_file_only_between_remote_endpoints() {
    scenario("linked-results");
}

#[test]
fn mv_reports_a_complete_download_and_a_partly_denied_removal() {
    scenario("denied-removal");
}

#[cfg(debug_assertions)]
#[test]
fn mv_keeps_what_was_away_when_the_upload_looked() {
    scenario("away");
}

#[cfg(debug_assertions)]
#[test]
fn mv_keeps_what_was_written_to_after_the_upload() {
    scenario("written");
}

#[test]
fn mv_keeps_objects_that_were_replaced_after_they_were_copied() {
    scenario("replaced");
}

/// Only a debug build takes the bucket for one of Tigris.
#[cfg(debug_assertions)]
#[test]
fn mv_has_the_service_rename_objects_in_their_bucket_once_all_else_succeeded() {
    scenario("renamed");
}

/// Only a debug build takes the bucket for one of a service that checks ETags.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_an_object_that_is_replaced_right_before_it_is_deleted() {
    scenario("replaced-late");
}

/// Not only for moves: every command that copies or removes what it lists.
#[test]
fn a_listing_that_does_not_say_whether_it_goes_on_loses_nothing() {
    scenario("undecided");
}

#[cfg(target_os = "linux")]
#[test]
fn mv_keeps_objects_whose_names_the_destination_takes_for_one() {
    scenario("one-entry");
}

#[test]
fn a_pruning_download_keeps_what_several_sources_put_into_one_directory() {
    scenario("pruned-places");
}

#[cfg(target_os = "linux")]
#[test]
fn a_pruning_download_judges_a_directory_that_is_mounted_twice_only_once() {
    scenario("mounted-places");
}

#[test]
fn a_cancelled_mv_ends_although_nobody_reads_what_it_says() {
    scenario("unread");
}

#[test]
fn mv_still_checks_the_source_after_a_hash_comparison() {
    scenario("changed");
}
