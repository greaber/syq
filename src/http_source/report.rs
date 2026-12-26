//! A URL selects one file. Report it with the same events and relative
//! destination names as a named cp, without including the URL as a path.
use super::{Plan, StreamWrite};
use crate::{
    cli::Args,
    progress::Progress,
    results::{self, OperationRecord, RunMode, Status, TraceRecord},
};
use anyhow::Result;
use std::sync::{atomic::Ordering::Relaxed, Arc};

pub(super) fn start(args: &Args) -> Result<Arc<Progress>> {
    let writer = results::start(
        args,
        RunMode::Cp {
            prune: false,
            mapping: false,
        },
    )?;
    let progress = Progress::new(false, false, None);
    progress.files_total.store(1, Relaxed);
    if let Some(writer) = writer {
        progress.set_results(writer);
    }
    Ok(progress)
}

pub(super) fn finish(args: &Args, plan: &Plan, progress: &Progress, outcome: &Result<StreamWrite>) {
    // Stats include data read to compare a protected destination. Copy
    // results count the file as unchanged if the stage was discarded.
    let downloaded = progress.bytes_done.load(Relaxed);
    let reused = progress.bytes_unchanged.load(Relaxed);
    match outcome {
        Ok(StreamWrite::Skipped) => {
            progress.files_excluded.store(1, Relaxed);
            progress.files_total.store(0, Relaxed);
            progress.bytes_total.store(0, Relaxed);
        }
        Ok(StreamWrite::Preview { .. }) => {
            progress
                .bytes_done
                .store(progress.bytes_total.load(Relaxed), Relaxed);
            progress.files_done.store(1, Relaxed);
        }
        Ok(StreamWrite::Unchanged(size)) => {
            progress.files_total.store(0, Relaxed);
            progress.bytes_total.store(0, Relaxed);
            progress.bytes_done.store(0, Relaxed);
            progress.bytes_unchanged.store(*size, Relaxed);
            progress.files_unchanged.store(1, Relaxed);
            progress.scan_done.store(true, Relaxed);
        }
        Ok(StreamWrite::Written(size)) => {
            if !progress.scan_done.load(Relaxed) {
                progress.bytes_total.store(*size, Relaxed);
                progress.scan_done.store(true, Relaxed);
            }
            progress.files_done.store(1, Relaxed);
        }
        Err(_) => progress.errors.store(1, Relaxed),
    }
    let bytes = progress.bytes_done.load(Relaxed);
    let known = progress.scan_done.load(Relaxed);
    let success = outcome.is_ok();
    let writer = progress.results_writer();
    if let Some(writer) = writer {
        let dst = plan.placement.name.as_deref().unwrap_or_default();
        let message = outcome.as_ref().err().map(|error| format!("{error:#}"));
        let (class, os_kind) = outcome
            .as_ref()
            .err()
            .map(|error| match error.downcast_ref::<ureq::Error>() {
                // ureq does not expose socket errors through Error::source.
                Some(ureq::Error::Io(io)) => {
                    (Some("transport"), Some(crate::transfer::io_os_kind(io)))
                }
                Some(_) => (Some("transport"), None),
                None => crate::transfer::copy_error_details(error),
            })
            .unwrap_or_default();
        if let Ok(StreamWrite::Preview { reason }) = outcome {
            writer.emit_trace(&TraceRecord {
                action: "transfer_file",
                dst,
                src: None,
                kind: "file",
                reason,
                bytes: known.then_some(bytes),
                ownership_conditional: false,
            });
        } else if !args.dry_run && matches!(outcome, Ok(StreamWrite::Written(_)) | Err(_)) {
            writer.emit_operation(&OperationRecord {
                action: "transfer_file",
                dst,
                src: None,
                kind: "file",
                disposition: if success { "succeeded" } else { "failed" },
                bytes: Some(match outcome {
                    Ok(StreamWrite::Written(size)) => *size,
                    _ => bytes,
                }),
                attempts: None,
                retryable: (!success).then_some("unknown"),
                class,
                os_kind,
                message: message.as_deref(),
            });
        }
        if let Some(message) = message {
            writer.emit_error_classified(&message, class, os_kind);
        }
    }
    progress.finish(success);
    if let Some(writer) = writer {
        let status = if success {
            Status::Success
        } else {
            Status::Failed
        };
        let mut result =
            progress.result_record(status, i32::from(!success), args.dry_run, false, false);
        result.bytes_total_known = Some(known);
        writer.emit_result(&result);
    }
    if args.stats && !args.quiet && !args.dry_run && !matches!(outcome, Ok(StreamWrite::Skipped)) {
        let seconds = progress.start.elapsed().as_secs_f64();
        crate::output::diagnostic!(
            "HTTP download {}: {} bytes in {:.3}s ({:.0} bytes/s), {} bytes reused",
            if success { "complete" } else { "incomplete" },
            downloaded,
            seconds,
            downloaded as f64 / seconds.max(f64::EPSILON),
            reused
        );
    }
}
