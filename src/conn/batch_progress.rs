//! Credit batch acknowledgments when the existing connection reader receives
//! them, even while the worker is blocked sending later requests.
use crate::progress::Progress;
use crate::proto::{Request, Response};
use anyhow::Result;
use std::collections::VecDeque;
use std::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Default)]
pub(crate) struct BatchReceipts {
    enabled: AtomicBool,
    active: Mutex<Option<Active>>,
}
struct Active {
    progress: Arc<Progress>,
    next_initial: bool,
    /// The request after the last batch has been sent.
    closed: bool,
    pending: VecDeque<(Vec<u64>, bool)>,
    received: VecDeque<(u64, u64, Instant)>,
}

/// The caller enters with no outstanding destination requests, other than
/// ones whose reply is a plain `Ok`, and issues only PutSmallBatch until this
/// scope ends, and one ApplyAfterFiles after the last of these. Dropping it
/// retracts receipts the worker never consumed; consumed receipts keep the
/// usual file retry rules.
/// After a failed drain the connection must be discarded, as for other RPCs.
pub(crate) struct BatchProgress(Arc<BatchReceipts>);
impl BatchReceipts {
    pub(crate) fn begin(self: &Arc<Self>, progress: Arc<Progress>) -> Result<BatchProgress> {
        let mut active = self.active.lock().unwrap();
        anyhow::ensure!(active.is_none(), "batch progress already active");
        *active = Some(Active {
            progress,
            next_initial: false,
            closed: false,
            pending: VecDeque::new(),
            received: VecDeque::new(),
        });
        self.enabled.store(true, Release);
        Ok(BatchProgress(self.clone()))
    }

    pub(crate) fn request(&self, request: &Request) -> Result<()> {
        if !self.enabled.load(Acquire) {
            return Ok(());
        }
        let mut active = self.active.lock().unwrap();
        if let Some(active) = active.as_mut() {
            anyhow::ensure!(!active.closed, "a request follows the last batch write");
            // Its reply comes when none is pending.
            if matches!(request, Request::ApplyAfterFiles { .. }) {
                active.closed = true;
                return Ok(());
            }
            let Request::PutSmallBatch(puts) = request else {
                anyhow::bail!("only batch writes are valid while batch progress is active");
            };
            // Register before writing: a fast helper may reply before send returns.
            let sizes = puts.iter().map(|put| put.size()).collect();
            active
                .pending
                .push_back((sizes, std::mem::take(&mut active.next_initial)));
        }
        Ok(())
    }

    pub(crate) fn response(&self, response: &Response) {
        if !self.enabled.load(Acquire) {
            return;
        }
        let mut active = self.active.lock().unwrap();
        let Some(active) = active.as_mut() else {
            return;
        };
        // A batch is answered with its files' results or an error, never a
        // plain `Ok`: this answers a request sent before the batches whose
        // reply was not waited for (`Conn::send_expecting_ok`).
        if matches!(response, Response::Ok) {
            return;
        }
        let Some((sizes, initial)) = active.pending.pop_front() else {
            return;
        };
        let credit = match response {
            Response::PublishedBatch(results) if results.len() == sizes.len() => {
                totals(&sizes, results.iter().map(Result::is_ok))
            }
            Response::Applied(errors) | Response::AppliedInTurns(errors, _)
                if errors.len() == sizes.len() =>
            {
                totals(&sizes, errors.iter().map(Result::is_ok))
            }
            // Invalid or rejected replies are still consumed by the worker,
            // which reports the error. They do not earn any progress credit.
            _ => (0, 0),
        };
        active
            .progress
            .credit_small_batch(credit.0, credit.1, initial);
        active
            .received
            .push_back((credit.0, credit.1, Instant::now()));
    }
}
fn totals(sizes: &[u64], success: impl Iterator<Item = bool>) -> (u64, u64) {
    sizes
        .iter()
        .zip(success)
        .filter(|(_, ok)| *ok)
        .fold((0, 0), |(bytes, files), (size, _)| {
            (bytes + size, files + 1)
        })
}
impl BatchProgress {
    pub(crate) fn mark_next_initial(&self) {
        let mut active = self.0.active.lock().unwrap();
        active
            .as_mut()
            .expect("batch progress scope active")
            .next_initial = true;
    }

    /// Number of oldest queued writes whose replies have arrived. They still
    /// need normal validation and consumption, but are no longer outstanding.
    pub(crate) fn received_count(&self) -> usize {
        self.0
            .active
            .lock()
            .unwrap()
            .as_ref()
            .expect("batch progress scope active")
            .received
            .len()
    }

    /// Use receipt time for service estimates even if the worker was busy
    /// sending later groups before it consumed this reply.
    pub(crate) fn consume(&self) -> Result<Instant> {
        let mut active = self.0.active.lock().unwrap();
        let active = active.as_mut().expect("batch progress scope active");
        active
            .received
            .pop_front()
            .map(|(_, _, at)| at)
            .ok_or_else(|| anyhow::anyhow!("unregistered batch reply"))
    }
}
impl Drop for BatchProgress {
    fn drop(&mut self) {
        self.0.enabled.store(false, Release);
        if let Some(active) = self.0.active.lock().unwrap().take() {
            let (bytes, files) = active
                .received
                .iter()
                .fold((0, 0), |(b, f), (db, df, _)| (b + db, f + df));
            active.progress.bytes_done.fetch_sub(bytes, Relaxed);
            active.progress.undo_tuning_files(files);
        }
    }
}

#[cfg(test)]
pub(super) fn test_request(sizes: &[usize]) -> Request {
    use crate::proto::{Meta, SmallPut, TargetCondition};
    Request::PutSmallBatch(
        sizes
            .iter()
            .map(|&size| SmallPut {
                path: b"file".to_vec(),
                copy_id: [0; 16],
                data: vec![42; size],
                hash: [0; 32],
                meta: Meta {
                    mode: 0o600,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    inode_metadata: None,
                },
                flags: 0,
                inplace: false,
                condition: TargetCondition::Any,
                replaces: false,
                scanned: crate::proto::ScannedDestination::Unknown,
                clone_of: None,
                expected_hash: None,
            })
            .collect(),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tune::Meter;

    /// Its reply is none of a batch, whichever comes first.
    #[test]
    fn nothing_follows_the_request_after_the_last_batch() {
        let receipts = Arc::new(BatchReceipts::default());
        let scope = receipts.begin(Progress::new(false, false, None)).unwrap();
        receipts.request(&test_request(&[3])).unwrap();
        let last = Request::ApplyAfterFiles { ops: Vec::new() };
        receipts.request(&last).unwrap();
        for request in [test_request(&[1]), last] {
            assert!(receipts.request(&request).is_err());
        }
        receipts.response(&Response::Applied(vec![Ok(crate::proto::Applied::Done)]));
        receipts.response(&Response::Applied(Vec::new()));
        assert_eq!(scope.received_count(), 1);
    }

    #[test]
    fn initial_credit_and_marker_arrive_together_before_consumption() {
        let receipts = Arc::new(BatchReceipts::default());
        let progress = Progress::new(false, false, None);
        let scope = receipts.begin(progress.clone()).unwrap();
        receipts.request(&test_request(&[16])).unwrap();
        scope.mark_next_initial();
        receipts.request(&test_request(&[32])).unwrap();
        receipts.request(&test_request(&[64])).unwrap();
        let success = Response::PublishedBatch(vec![Ok(None)]);
        assert_eq!(progress.take_tuning_sample(), ((0, 0), false));
        receipts.response(&success);
        assert_eq!(progress.take_tuning_sample(), ((16, 1), false));
        receipts.response(&success);
        assert_eq!(progress.take_tuning_sample(), ((48, 2), true));
        receipts.response(&success);
        assert_eq!(progress.take_tuning_sample(), ((112, 3), false));
        for _ in 0..3 {
            scope.consume().unwrap();
        }
        assert_eq!(progress.take_tuning_sample(), ((112, 3), false));
    }

    #[test]
    fn receipts_credit_only_valid_successes_including_empty_files() {
        for response in [
            Response::PublishedBatch(vec![Ok(None), Err("denied".into()), Ok(Some((1, 2)))]),
            Response::Applied(vec![
                Ok(crate::proto::Applied::Done),
                Err("denied".into()),
                Ok(crate::proto::Applied::Done),
            ]),
        ] {
            let receipts = Arc::new(BatchReceipts::default());
            let progress = Progress::new(false, false, None);
            let scope = receipts.begin(progress.clone()).unwrap();
            receipts.request(&test_request(&[16, 32, 0])).unwrap();
            assert_eq!(Meter::bytes(&*progress), 0, "sending is not progress");
            receipts.response(&response);
            assert_eq!(progress.bytes_done.load(Relaxed), 16);
            assert_eq!(Meter::files(&*progress), 2);
            assert_eq!(
                progress.files_done.load(Relaxed),
                0,
                "source validation is still pending"
            );
            scope.consume().unwrap();
            drop(scope);
            assert_eq!(
                progress.bytes_done.load(Relaxed),
                16,
                "no duplicate credit on consumption"
            );
        }
    }

    #[test]
    fn consumption_preserves_the_acknowledgment_arrival_time() {
        let receipts = Arc::new(BatchReceipts::default());
        let scope = receipts.begin(Progress::new(false, false, None)).unwrap();
        receipts.request(&test_request(&[32])).unwrap();
        let before = Instant::now();
        receipts.response(&Response::PublishedBatch(vec![Ok(None)]));
        let after = Instant::now();
        let recorded = receipts.active.lock().unwrap().as_ref().unwrap().received[0].2;
        let consumed = scope.consume().unwrap();
        assert_eq!(consumed, recorded);
        assert!(before <= consumed && consumed <= after);
        assert!(scope.consume().is_err());
    }

    #[test]
    fn received_count_tracks_the_unconsumed_prefix_including_rejections() {
        let receipts = Arc::new(BatchReceipts::default());
        let scope = receipts.begin(Progress::new(false, false, None)).unwrap();
        for _ in 0..3 {
            receipts.request(&test_request(&[32])).unwrap();
        }
        assert_eq!(scope.received_count(), 0);
        receipts.response(&Response::Applied(vec![Ok(crate::proto::Applied::Done)]));
        assert_eq!(scope.received_count(), 1);
        receipts.response(&Response::Err("denied".into()));
        assert_eq!(scope.received_count(), 2);
        scope.consume().unwrap();
        assert_eq!(scope.received_count(), 1);
        scope.consume().unwrap();
        assert_eq!(scope.received_count(), 0, "third write still outstanding");
        receipts.response(&Response::Applied(vec![Ok(crate::proto::Applied::Done)]));
        assert_eq!(scope.received_count(), 1);
        scope.consume().unwrap();
        assert_eq!(scope.received_count(), 0);
    }

    #[test]
    fn rejected_or_malformed_receipts_do_not_count_as_work() {
        for response in [
            Response::Err("denied".into()),
            Response::Applied(vec![]),
            Response::PublishedBatch(vec![Ok(None), Ok(None)]),
            Response::PublishedBatch(vec![Err("denied".into())]),
        ] {
            let receipts = Arc::new(BatchReceipts::default());
            let progress = Progress::new(false, false, None);
            let scope = receipts.begin(progress.clone()).unwrap();
            receipts.request(&test_request(&[32])).unwrap();
            receipts.response(&response);
            scope.consume().unwrap();
            drop(scope);
            assert_eq!(Meter::bytes(&*progress), 0);
            assert_eq!(Meter::files(&*progress), 0);
        }
    }

    #[test]
    fn a_plain_ok_is_not_a_batch_receipt() {
        let receipts = Arc::new(BatchReceipts::default());
        let progress = Progress::new(false, false, None);
        let scope = receipts.begin(progress.clone()).unwrap();
        receipts.request(&test_request(&[32])).unwrap();
        // The reply to a request sent before the batches, not waited for.
        receipts.response(&Response::Ok);
        assert_eq!(scope.received_count(), 0);
        assert!(scope.consume().is_err(), "no batch was answered");
        receipts.response(&Response::PublishedBatch(vec![Ok(None)]));
        assert_eq!(scope.received_count(), 1);
        assert_eq!(Meter::bytes(&*progress), 32);
        scope.consume().unwrap();
    }

    #[test]
    fn interrupted_scope_retracts_unconsumed_receipts_and_retry_does_not_double_count() {
        let receipts = Arc::new(BatchReceipts::default());
        let progress = Progress::new(false, false, None);
        let scope = receipts.begin(progress.clone()).unwrap();
        assert!(receipts.begin(progress.clone()).is_err());
        assert!(receipts.request(&Request::Shutdown).is_err());
        for size in [16, 32, 64] {
            receipts.request(&test_request(&[size])).unwrap();
        }
        let success = Response::PublishedBatch(vec![Ok(None)]);
        receipts.response(&success);
        scope.consume().unwrap();
        receipts.response(&success);
        drop(scope); // Third request was never acknowledged; second was not consumed.
        assert_eq!(progress.bytes_done.load(Relaxed), 16);
        receipts.response(&success); // A late reply cannot add credit after scope teardown.
        assert_eq!(progress.bytes_done.load(Relaxed), 16);
        assert_eq!(Meter::bytes(&*progress), 48);
        assert_eq!(Meter::files(&*progress), 2);
        let retry = receipts.begin(progress.clone()).unwrap();
        receipts.request(&test_request(&[32])).unwrap();
        receipts.response(&success);
        retry.consume().unwrap();
        assert_eq!(progress.bytes_done.load(Relaxed), 48);
        assert_eq!(
            Meter::bytes(&*progress),
            48,
            "retry catches up to the previous high water mark"
        );
        assert_eq!(Meter::files(&*progress), 2);
    }
}
