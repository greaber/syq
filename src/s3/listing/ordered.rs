//! Listings that hand over keys in UTF-8 byte order as they arrive, for a
//! copy that joins its source and destination listings key by key.
//!
//! Each listing sends one request at a time and keeps a few pages ahead of
//! its reader. Every request after the first starts after the last name it
//! received rather than following a continuation token, so a listing can
//! wait for its reader as long as it takes. A name that arrives out of byte
//! order fails the listing ([`Misordered`]): the join would otherwise take a
//! present key for an absent one.
use super::engine::{Entry, Page, Store};
use anyhow::Result;
use std::collections::VecDeque;
use tokio::sync::mpsc;

/// Pages a listing reads ahead of its reader.
const PAGES_AHEAD: usize = 2;

/// A listing returned a name out of UTF-8 byte order.
#[derive(Debug)]
pub(in crate::s3) struct Misordered {
    pub bucket: String,
    pub before: String,
    pub after: String,
}
impl std::fmt::Display for Misordered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "S3 listing of bucket {:?} returned {:?} after {:?}, out of UTF-8 byte order",
            self.bucket, self.after, self.before
        )
    }
}
impl std::error::Error for Misordered {}

/// A name directly under a listed prefix.
#[derive(Clone, Debug)]
pub(in crate::s3) enum Name {
    Object(Entry),
    /// A subprefix, ending with `/`.
    Prefix(String),
}
impl Name {
    pub fn key(&self) -> &str {
        match self {
            Self::Object(entry) => &entry.key,
            Self::Prefix(prefix) => prefix,
        }
    }
}

/// Where a listing that has returned `last` resumes: after it, or for a
/// subprefix after every key beneath it. A delimiter listing must not start
/// after a key that ends with `/`, which some stores answer with nothing.
fn resume_after(last: &str) -> String {
    if last.ends_with('/') {
        format!("{last}\u{10FFFF}")
    } else {
        last.to_owned()
    }
}

struct Listing<T> {
    receiver: mpsc::Receiver<Result<Vec<T>>>,
    buffer: VecDeque<T>,
    finished: bool,
    /// Whether the first page showed the prefix holding nothing at all.
    empty: Option<bool>,
    task: tokio::task::JoinHandle<()>,
}
impl<T> Drop for Listing<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl<T> Listing<T> {
    async fn fill(&mut self) -> Result<()> {
        while self.buffer.is_empty() && !self.finished {
            match self.receiver.recv().await {
                Some(page) => {
                    let page = page?;
                    self.empty.get_or_insert(page.is_empty());
                    self.buffer.extend(page);
                }
                None => self.finished = true,
            }
        }
        Ok(())
    }
    async fn peek(&mut self) -> Result<Option<&T>> {
        self.fill().await?;
        Ok(self.buffer.front())
    }
    async fn next(&mut self) -> Result<Option<T>> {
        self.fill().await?;
        Ok(self.buffer.pop_front())
    }
}

/// Every key under a prefix, after a key when given.
pub(in crate::s3) struct Keys(Listing<Entry>);

impl Keys {
    pub fn start(
        client: aws_sdk_s3::Client,
        bucket: String,
        prefix: String,
        after: Option<String>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(PAGES_AHEAD);
        let task = tokio::spawn(async move {
            let store = super::S3 {
                client,
                bucket: &bucket,
                divides: false,
            };
            let mut after = after;
            let mut token: Option<String> = None;
            let mut last: Option<String> = None;
            loop {
                let page = flat_page(&store, &prefix, token.as_deref(), after.as_deref()).await;
                let page = page.and_then(|page| {
                    for entry in &page.entries {
                        if let Some(before) = last.as_ref().filter(|before| entry.key <= **before) {
                            return Err(Misordered {
                                bucket: bucket.clone(),
                                before: before.clone(),
                                after: entry.key.clone(),
                            }
                            .into());
                        }
                        last = Some(entry.key.clone());
                    }
                    Ok(page)
                });
                let (entries, next) = match page {
                    Ok(page) => (page.entries, page.next),
                    Err(error) => {
                        let _ = sender.send(Err(error)).await;
                        return;
                    }
                };
                let got = !entries.is_empty();
                if sender.send(Ok(entries)).await.is_err() {
                    return;
                }
                match next {
                    None => return,
                    // A page can come back empty and still go on; only its
                    // token knows where.
                    Some(next) if !got => token = Some(next),
                    Some(_) => {
                        token = None;
                        after = last.clone();
                    }
                }
            }
        });
        Self(Listing {
            receiver,
            buffer: VecDeque::new(),
            finished: false,
            empty: None,
            task,
        })
    }

    pub async fn peek(&mut self) -> Result<Option<&Entry>> {
        self.0.peek().await
    }

    pub async fn next(&mut self) -> Result<Option<Entry>> {
        self.0.next().await
    }

    /// Whether the listing's first page showed nothing under the prefix,
    /// once it arrived.
    pub fn started_empty(&self) -> bool {
        self.0.empty == Some(true)
    }
}

async fn flat_page(
    store: &super::S3<'_>,
    prefix: &str,
    token: Option<&str>,
    after: Option<&str>,
) -> Result<Page> {
    let page = store.page(prefix, false, token, after).await?;
    anyhow::ensure!(
        page.entries.len() <= 1000 && page.prefixes.is_empty(),
        "S3 listing exceeded the requested page size"
    );
    for entry in &page.entries {
        anyhow::ensure!(
            entry.key.starts_with(prefix),
            "S3 listing returned a key outside the requested prefix"
        );
    }
    Ok(page)
}

/// The names directly under a prefix: its objects and its subprefixes, in
/// one order, after a name when given.
pub(in crate::s3) struct Names(Listing<Name>);

impl Names {
    pub fn start(
        client: aws_sdk_s3::Client,
        bucket: String,
        prefix: String,
        after: Option<String>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(PAGES_AHEAD);
        let task = tokio::spawn(async move {
            let store = super::S3 {
                client,
                bucket: &bucket,
                divides: false,
            };
            let mut after = after.map(|after| resume_after(after.trim_end_matches('/')));
            let mut token: Option<String> = None;
            let mut last: Option<String> = None;
            loop {
                let page = names_page(&store, &prefix, token.as_deref(), after.as_deref())
                    .await
                    .and_then(|page| {
                        let mut names =
                            Vec::with_capacity(page.entries.len() + page.prefixes.len());
                        let mut entries = page.entries.into_iter().peekable();
                        let mut prefixes = page.prefixes.into_iter().peekable();
                        loop {
                            let name = match (entries.peek(), prefixes.peek()) {
                                (Some(entry), Some(prefix)) if entry.key < *prefix => {
                                    Name::Object(entries.next().unwrap())
                                }
                                (_, Some(_)) => Name::Prefix(prefixes.next().unwrap()),
                                (Some(_), None) => Name::Object(entries.next().unwrap()),
                                (None, None) => break,
                            };
                            match last.as_deref() {
                                // A subprefix holding a key past where the
                                // listing resumed comes back again.
                                Some(before)
                                    if name.key() == before && matches!(name, Name::Prefix(_)) =>
                                {
                                    continue
                                }
                                Some(before) if name.key() <= before => {
                                    return Err(Misordered {
                                        bucket: bucket.clone(),
                                        before: before.to_owned(),
                                        after: name.key().to_owned(),
                                    }
                                    .into())
                                }
                                _ => {}
                            }
                            last = Some(name.key().to_owned());
                            names.push(name);
                        }
                        Ok((names, page.next))
                    });
                let (names, next) = match page {
                    Ok(page) => page,
                    Err(error) => {
                        let _ = sender.send(Err(error)).await;
                        return;
                    }
                };
                let got = !names.is_empty();
                if sender.send(Ok(names)).await.is_err() {
                    return;
                }
                match next {
                    None => return,
                    Some(next) if !got => token = Some(next),
                    Some(_) => {
                        token = None;
                        after = last.as_deref().map(resume_after);
                    }
                }
            }
        });
        Self(Listing {
            receiver,
            buffer: VecDeque::new(),
            finished: false,
            empty: None,
            task,
        })
    }

    pub async fn peek(&mut self) -> Result<Option<&Name>> {
        self.0.peek().await
    }

    pub async fn next(&mut self) -> Result<Option<Name>> {
        self.0.next().await
    }
}

async fn names_page(
    store: &super::S3<'_>,
    prefix: &str,
    token: Option<&str>,
    after: Option<&str>,
) -> Result<Page> {
    let page = store.page(prefix, true, token, after).await?;
    anyhow::ensure!(
        page.entries.len() + page.prefixes.len() <= 1000,
        "S3 listing exceeded the requested page size"
    );
    for entry in &page.entries {
        anyhow::ensure!(
            entry.key.starts_with(prefix) && !entry.key[prefix.len()..].contains('/'),
            "S3 listing returned a key outside the requested prefix"
        );
    }
    for child in &page.prefixes {
        anyhow::ensure!(
            child.starts_with(prefix)
                && child.len() > prefix.len()
                && child.ends_with('/')
                && !child[prefix.len()..child.len() - 1].contains('/'),
            "S3 listing returned an invalid common prefix"
        );
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delimiter_listings_resume_past_subprefixes() {
        assert_eq!(resume_after("a/"), "a/\u{10FFFF}");
        assert_eq!(resume_after("a"), "a");
        // Every key beneath the subprefix sorts before where it resumes,
        // and the next sibling after it.
        assert!(*"a/\u{10FFFE}zzz" < *resume_after("a/"));
        assert!(*resume_after("a/") < *"a0");
    }
}
