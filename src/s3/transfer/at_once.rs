//! Uploads that begin while syq still asks what the destination holds.
//!
//! That question takes a round trip and what the service needs to answer it. A
//! few files are sent in the same time. So the first files are sent beside it, on
//! the condition that nothing has their name yet. Where something has, the
//! service refuses them, and they are copied like any others: compared with what
//! is there, kept, or refused as the user asked.
//!
//! That needs a service that keeps to the condition. Some ignore it, and would
//! replace what is there.
//!
//! A file that is there already is sent in vain. So each file goes ahead just
//! once from a machine. The names that did are noted before they are sent, and
//! none goes if that is not possible. A copy that is repeated every minute asks
//! first from the second time on.
use super::*;
use crate::s3::state;
use aws_smithy_types::{body::SdkBody, byte_stream::ByteStream};
use std::{
    collections::HashSet,
    future::Future,
    io::{Read as _, Seek as _, Write as _},
    path::Path,
    pin::Pin,
    sync::Mutex,
    task::{Context as Task, Poll},
    time::{Duration, SystemTime},
};
use tokio::task::JoinHandle;

/// So many files go ahead at the most. Asking about more takes no longer.
const FILES: usize = 64;
/// A larger file is ended if something turns out to be there. A smaller one is
/// refused about as soon.
const SMALL: u64 = 256 << 10;
/// Notes start over once they are this long.
const NOTES: u64 = 128 << 10;
/// How long they are kept if nothing is added.
const KEEP: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// The files that went ahead, by their keys.
#[derive(Default)]
pub(super) struct AtOnce(Mutex<HashMap<String, Sent>>);
/// A file that went ahead.
struct Sent {
    task: JoinHandle<Option<Result<Outcome>>>,
    end: End,
}
impl Drop for Sent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// How much of a file has been sent.
#[derive(Clone, Copy, Default, PartialEq)]
enum State {
    #[default]
    NotAll,
    All,
    Ended,
}
/// Ends an upload, unless the service may have all of it. It could show what it
/// has just stored to a question that was asked before.
#[derive(Clone, Default)]
pub(super) struct End(Arc<Mutex<State>>);
impl End {
    /// Returns whether the service never gets all of it.
    fn end(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        if *state == State::NotAll {
            *state = State::Ended;
        }
        *state == State::Ended
    }
    /// The body of an upload of `size` bytes that this can end.
    pub fn of(&self, body: ByteStream, size: u64) -> ByteStream {
        let end = self.clone();
        ByteStream::new(body.into_inner().map_preserve_contents(move |body| {
            SdkBody::from_body_1_x(Ending {
                body,
                left: size,
                end: end.clone(),
            })
        }))
    }
}
struct Ending {
    body: SdkBody,
    left: u64,
    end: End,
}
impl http_body::Body for Ending {
    type Data = bytes::Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Task<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(piece))) = &frame {
            let taken = piece.data_ref().map_or(0, bytes::Bytes::len);
            self.left = self.left.saturating_sub(taken as u64);
            if self.left == 0 {
                let mut state = self.end.0.lock().unwrap();
                if *state == State::Ended {
                    return Poll::Ready(Some(Err("something is there".into())));
                }
                *state = State::All;
            }
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::Body::size_hint(&self.body)
    }
}

impl Engine {
    /// Whether files may go ahead: where the service keeps to the condition, and
    /// where nothing but their names decides whether new ones are wanted.
    fn sends_at_once(&self) -> bool {
        self.options.keeps_what_is_there()
            && self.authorization.is_none()
            && !self.args.dry_run
            && !self.args.delete
            && discovery::trusts_absence(&self.args)
    }
    /// Send the first files of `plan` beside the question what is there.
    pub(super) fn send_at_once(self: &Arc<Self>, plan: &[Source]) -> AtOnce {
        let at_once = AtOnce::default();
        // The question takes one of the requests that the user allows.
        let most = FILES.min(self.tuning.request_capacity().saturating_sub(1));
        let first: Vec<_> = plan
            .iter()
            .filter(|source| source.kind() == ObjectKind::File)
            .filter(|source| source.object_size() <= self.part_size(source.object_size()))
            .filter(|source| self.remembered_upload(source).is_none())
            .take(most)
            .collect();
        if first.is_empty() || !self.sends_at_once() {
            return at_once;
        }
        let new = self.destination_prefixes().and_then(|prefixes| {
            let directory = crate::user_dirs::cache_dir().context("no cache")?;
            let endpoint = self.options.endpoint.as_deref().unwrap_or("AWS");
            let place = format!("{endpoint}\n{}\n{}", self.options.bucket, prefixes[0]);
            let keys: Vec<_> = first.iter().map(|source| source.key.as_str()).collect();
            note(&directory.join("syq/s3-sent"), &place, &keys)
        });
        // Without notes, each repetition would send them in vain.
        let Ok(new) = new else {
            return at_once;
        };
        for (source, _) in first.into_iter().zip(new).filter(|(_, new)| *new) {
            let (engine, key) = (self.clone(), source.key.clone());
            let end = End::default();
            let task = tokio::spawn(engine.send_if_new(source.clone(), end.clone()));
            at_once.0.lock().unwrap().insert(key, Sent { task, end });
        }
        at_once
    }
    /// Upload `source` if nothing has its key. `None` if something has, or if the
    /// service refuses it for another reason, which may be the condition.
    async fn send_if_new(self: Arc<Self>, source: Source, end: End) -> Option<Result<Outcome>> {
        let large = source.object_size() > SMALL;
        let prepared = self.prepare_upload(source, Listed::Absent, 0, None).await;
        let mut prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return Some(Err(error)),
        };
        if let UploadPreparation::Ready(upload) = &mut prepared {
            upload.must_be_new = true;
            upload.end = large.then_some(end);
        }
        let result = self.execute_upload(prepared).await;
        let refused = |error: &anyhow::Error| {
            let failure = error.downcast_ref::<client::RequestFailure>();
            failure.is_some_and(client::RequestFailure::refused)
        };
        (!result.as_ref().is_err_and(refused)).then_some(result)
    }
    /// What became of the file for `key`, for which the destination's listing
    /// says `listed`. `None` if it is to be copied like any other: it did not go
    /// ahead, or something else has its key.
    pub(super) async fn sent_at_once(
        &self,
        at_once: &AtOnce,
        (key, size): (&str, u64),
        listed: impl Future<Output = Listed>,
    ) -> Option<Result<Outcome>> {
        let mut sent = at_once.0.lock().unwrap().remove(key)?;
        let is_there = async {
            let there = size > SMALL
                && match listed.await {
                    Listed::Present(_) | Listed::Copied(_) => true,
                    Listed::Absent => false,
                    Listed::Unknown => {
                        matches!(self.upload_head(key, false, None).await, Ok(Some(_)))
                    }
                };
            if !there {
                std::future::pending::<()>().await;
            }
        };
        let result = tokio::select! {
            biased;
            result = &mut sent.task => result,
            () = is_there => match sent.end.end() {
                true => return None,
                false => (&mut sent.task).await,
            },
        };
        match result {
            Ok(result) => result,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(_) => None,
        }
    }
}

/// Note that the files for `keys` go ahead to `place`. Returns which of them have not
/// before.
fn note(directory: &Path, place: &str, keys: &[&str]) -> Result<Vec<bool>> {
    let hash = |text: &str| -> [u8; 8] {
        let hash = blake3::hash(text.as_bytes());
        *hash.as_bytes().first_chunk().unwrap()
    };
    let root = state::private_directory(directory)?;
    let name = blake3::hash(place.as_bytes()).to_hex();
    let path = RelativePath::new(name.as_bytes())?;
    let mut file = if root.metadata_optional(&path)?.is_some() {
        root.open_regular_read_write(&path)?
    } else {
        expire(directory);
        root.create_file(&path, 0o600)?
    };
    let mut noted = Vec::new();
    (&file).take(NOTES).read_to_end(&mut noted)?;
    let known: HashSet<[u8; 8]> = noted
        .chunks_exact(8)
        .filter_map(|hash| hash.try_into().ok())
        .collect();
    let new: Vec<_> = keys.iter().map(|key| !known.contains(&hash(key))).collect();
    let add: Vec<u8> = keys
        .iter()
        .zip(&new)
        .filter(|(_, new)| **new)
        .flat_map(|(key, _)| hash(key))
        .collect();
    if !add.is_empty() {
        // Two copies at once can lose some of these. Then those go ahead again.
        if noted.len() as u64 + add.len() as u64 > NOTES {
            file.set_len(0)?;
            file.rewind()?;
        }
        file.write_all(&add)?;
    }
    Ok(new)
}
/// Remove notes to which nothing was added for long.
fn expire(directory: &Path) {
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        let changed = entry.metadata().and_then(|metadata| metadata.modified());
        let age = changed.map(|changed| SystemTime::now().duration_since(changed));
        if matches!(age, Ok(Ok(age)) if age > KEEP) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests;
