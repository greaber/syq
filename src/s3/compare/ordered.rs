//! Prefetch disjoint intervals of an AWS byte-ordered listing. Each worker
//! holds at most a page ahead of the consumer. Ranges exclude their lower
//! bound (S3 StartAfter) and include their upper bound.
use super::*;
use std::collections::VecDeque;
use tokio::{sync::mpsc, task::JoinHandle};
type Batch = (Vec<Object>, bool);
struct Part {
    receiver: mpsc::Receiver<Batch>,
    task: JoinHandle<Result<()>>,
}
impl Drop for Part {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(super) struct Pages {
    first: Option<Batch>,
    parts: VecDeque<Part>,
}

pub(super) async fn pages(store: &listing::S3<'_>, prefix: &str) -> Result<Pages> {
    let mut page = engine::read(store, prefix, false, None).await?;
    // Two-page prefixes need just their continuation, with no shard probes.
    if let Some(token) = page.next.take() {
        let next = engine::read(store, prefix, false, Some(&token)).await?;
        page.entries.extend(next.entries);
        page.next = next.next;
        page.complete = next.complete;
    }
    ensure!(
        page.next.is_some() || page.complete,
        "incomplete S3 listing"
    );
    let Some(token) = page.next else {
        return Ok(Pages {
            first: Some((page.entries, false)),
            parts: VecDeque::new(),
        });
    };
    let last = page
        .entries
        .last()
        .map(|e| e.key.as_str())
        .unwrap_or(prefix);
    let first = page.entries.first().map_or(prefix, |e| &e.key);
    let common = first
        .chars()
        .zip(last.chars())
        .take_while(|(a, b)| a == b)
        .map(|(a, _)| a)
        .collect::<String>();
    // Numeric, hexadecimal and alphabetic object names are common. Include
    // a final interval for keys outside this sample's common prefix.
    let stem = common.trim_end_matches(|c: char| c.is_ascii_digit());
    let mut bounds: BTreeSet<_> = [prefix, stem, &common]
        .into_iter()
        .flat_map(|base| ["4", "8", "C", "Q", "a", "m", "u"].map(|s| format!("{base}{s}")))
        .filter(|s| s.as_str() > last)
        .collect();
    if page.entries.is_empty() {
        bounds.clear();
    }
    let mut lower = None;
    let mut parts = VecDeque::new();
    for upper in bounds.into_iter().map(Some).chain([None]) {
        let start = lower.take();
        lower = upper.clone();
        let initial = start.is_none().then(|| token.clone());
        let client = store.client.clone();
        let bucket = store.bucket.to_owned();
        let prefix = prefix.to_owned();
        let (tx, receiver) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let store = listing::S3 {
                client,
                bucket: &bucket,
                divides: true,
            };
            let mut cursor = initial;
            let mut previous = start.clone();
            loop {
                let page = if cursor.is_some() {
                    engine::read(&store, &prefix, false, cursor.as_deref()).await?
                } else {
                    store.page(&prefix, false, None, start.as_deref()).await?
                };
                ensure!(
                    page.next.is_some() || page.complete,
                    "incomplete S3 listing"
                );
                ensure!(
                    page.entries.len() <= 1000
                        && page
                            .next
                            .as_ref()
                            .is_none_or(|t| !t.is_empty() && Some(t) != cursor.as_ref()),
                    "invalid S3 listing page"
                );
                let mut entries = Vec::new();
                let mut crossed = false;
                for o in page.entries {
                    ensure!(
                        o.key.starts_with(&prefix) && previous.as_ref().is_none_or(|p| p < &o.key),
                        "out-of-order S3 listing in range"
                    );
                    if upper.as_ref().is_some_and(|u| &o.key > u) {
                        crossed = true;
                        break;
                    }
                    previous = Some(o.key.clone());
                    entries.push(o);
                }
                let more = !crossed && page.next.is_some();
                if !entries.is_empty() && tx.send((entries, more || upper.is_some())).await.is_err()
                {
                    break;
                }
                if !more {
                    break;
                }
                cursor = page.next;
            }
            Ok(())
        });
        parts.push_back(Part { task, receiver });
    }
    Ok(Pages {
        first: Some((page.entries, true)),
        parts,
    })
}

impl Pages {
    pub(super) async fn next(&mut self) -> Result<Option<Batch>> {
        if let Some(first) = self.first.take() {
            return Ok(Some(first));
        }
        while let Some(p) = self.parts.front_mut() {
            if let Some(batch) = p.receiver.recv().await {
                return Ok(Some(batch));
            }
            (&mut p.task).await??;
            self.parts.pop_front();
        }
        Ok(None)
    }
}
