//! Options that apply to just the filesystem side of a storage copy.
use super::*;
use std::os::unix::fs::{FileExt, MetadataExt};

pub(super) fn payload(size: usize) -> Vec<u8> {
    let mut bytes = vec![0; size];
    if size < SIZE {
        return bytes;
    }
    for at in [4096, 128 << 10, 5 << 20] {
        if at < size {
            bytes[at - 3..at + 4].copy_from_slice(b"payload");
        }
    }
    bytes
}

fn check_file(path: &Path, size: usize) {
    let file = std::fs::File::open(path).unwrap();
    file.sync_all().unwrap();
    let m = file.metadata().unwrap();
    assert_eq!(m.len(), size as u64);
    assert_eq!(m.mtime(), 1_700_000_000);
    assert_eq!(m.mode() & 0o777, 0o644);
    assert!(std::fs::read(path).unwrap() == payload(size));
    assert!(m.blocks() * 512 < m.len() / 4, "{} blocks", m.blocks());
}

#[test]
fn sparse_downloads_replace_existing_files_across_buffer_and_part_boundaries() {
    for (fault, size) in [
        ("single-sparse", 65536),
        ("single-sparse-streamed", 256 << 10),
        ("multipart-sparse", SIZE),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("file");
        std::fs::write(&path, vec![1; size]).unwrap();
        std::fs::hard_link(&path, temp.path().join("old")).unwrap();
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args([
                "--s3-endpoint",
                &server.address,
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "file",
                "--sparse",
                "--copy-metadata=permissions",
                "--compare=sha256",
                "--integrity-checking=transfer=blake3",
                "--performance-tuning=s3-part-size=5242881",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        check_file(&path, size);
        assert!(std::fs::read(temp.path().join("old")).unwrap() == vec![1; size]);
    }
}

#[test]
fn sparse_range_retry_clears_the_abandoned_response() {
    let server = Server::start("retry-sparse");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server
        .command_with_retries(temp.path(), 1)
        .args([
            "--s3-endpoint",
            &server.address,
            "--from",
            "s3://bucket",
            "object",
            "--as",
            "file",
            "--sparse",
            "--copy-metadata=permissions",
            "--integrity-checking=transfer=blake3",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Acquire));
    check_file(&temp.path().join("file"), SIZE);
}

#[test]
fn sparse_metadata_replacement_uses_local_bytes_and_keeps_other_links() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start("multipart-sparse");
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("file");
    let other = temp.path().join("other");
    std::fs::write(&path, payload(SIZE)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&path, &other).unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://bucket",
            "object",
            "--as",
            "file",
            "--sparse",
            "--compare=blake3",
            "--copy-metadata=permissions",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(server.requests.load(Ordering::Relaxed), 1, "only HEAD");
    assert_eq!(std::fs::metadata(&other).unwrap().mode() & 0o777, 0o600);
    check_file(&path, SIZE);
}

#[test]
fn sparse_resume_reuses_dense_parts_and_clears_a_rejected_part() {
    let server = Server::start("prefix-recovery-sparse");
    let temp = crate::test_support::tempdir().unwrap();
    let destination = temp.path().join("download/file");
    std::fs::create_dir(destination.parent().unwrap()).unwrap();
    std::fs::write(&destination, b"old").unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--into",
        "download",
        "--integrity-checking=transfer=blake3",
        "--copy-metadata=permissions",
    ];
    first_run_fails(&server, temp.path(), &args);
    assert_eq!(std::fs::read(&destination).unwrap(), b"old");
    let (record, saved) = recovery_record(temp.path());
    assert_eq!(saved["parts"].as_object().unwrap().len(), 2);
    let partial = destination.parent().unwrap().join(
        Path::new(saved["partial"].as_str().unwrap())
            .file_name()
            .unwrap(),
    );
    // The first part is intact but dense. The second fails its recorded hash
    // after seeding. A GET containing zeros must erase the bad bytes.
    let donor = std::fs::File::options()
        .read(true)
        .write(true)
        .open(partial)
        .unwrap();
    let offset = saved["part_size"].as_u64().unwrap() + 65536;
    donor.write_all_at(&[9; 16384], offset).unwrap();
    let retry = server.cp(temp.path(), &[&args[..], &["--sparse"]].concat());
    assert!(retry.status.success(), "{}", output_text(&retry));
    // Discovery HEAD and LIST, identity HEAD, one GET, final HEAD.
    assert_eq!(server.requests.load(Ordering::Relaxed), 5);
    assert!(!record.exists());
    let mut original = [0; 16384];
    donor.read_exact_at(&mut original, offset).unwrap();
    assert!(original == [9; 16384]);
    check_file(&destination, SIZE);
}

#[test]
fn open_noatime_applies_to_upload_comparison_and_retry() {
    for (fault, size) in [
        ("single-upload-nohash", 65536),
        // A streamed single PUT must be read from the file again after a timeout.
        ("upload-timeout-code-once", 9 << 20),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let path = temp.path().join("source");
        std::fs::write(&path, vec![b'x'; size]).unwrap();
        let accessed = std::time::UNIX_EPOCH + Duration::from_secs(900_000_000);
        std::fs::File::open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_accessed(accessed))
            .unwrap();
        let output = server
            .command_with_part_size(temp.path(), 1, false)
            .args([
                "--performance-tuning=s3-part-size=16M",
                "--s3-endpoint",
                &server.address,
                "--open-noatime",
                "--compare=hash",
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        if fault == "single-upload-nohash" {
            assert!(server.gate.1.load(Ordering::Acquire));
            assert!(!server.gate.0.load(Ordering::Acquire));
        } else {
            assert_eq!(server.requests.load(Ordering::Relaxed), 3);
        }
        if cfg!(target_os = "linux") {
            assert_eq!(
                std::fs::metadata(path).unwrap().accessed().unwrap(),
                accessed
            );
        } else {
            assert!(output_text(&output).contains("--open-noatime unavailable"));
        }
    }
}
