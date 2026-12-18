//! Directory names and their contents have separate sort positions:
//! "a" precedes "a-", which precedes "a/b". Keep the unvisited names of
//! each open directory but fetch metadata only a small batch at a time.
use super::*;
use crate::fsops::SourceScanRoot;
use std::collections::BTreeMap;

struct Directory {
    path: Vec<u8>,
    opened: File,
    names: std::vec::IntoIter<RootDirectoryEntry>,
    ready: VecDeque<(Entry, RootMetadata)>,
    // Sort positions ending in '/' at which to visit a discovered directory.
    descend: BTreeMap<Vec<u8>, RootMetadata>,
}

impl Directory {
    fn open(source: &SourceScanRoot, path: Vec<u8>, metadata: RootMetadata) -> Result<Self> {
        let relative = RelativePath::new(&join(&source.relative, &path))?;
        let opened = source.root.open_directory_verified(&relative, metadata)?;
        let names = sorted_directory_entries(source.root.read_open_directory_entries(&opened)?);
        Ok(Self {
            path,
            opened,
            names: names.into_iter(),
            ready: VecDeque::new(),
            descend: BTreeMap::new(),
        })
    }

    fn fill(
        &mut self,
        source: &SourceScanRoot,
        ignore: Option<&Gitignore>,
        skipped: &mut u64,
    ) -> Result<()> {
        while self.ready.is_empty() && self.names.len() > 0 {
            let names: Vec<_> = self
                .names
                .by_ref()
                .take(128)
                .filter(|child| {
                    let excluded = ignore.zip(child.file_type).is_some_and(|(g, kind)| {
                        path_is_ignored(g, &join(&self.path, &child.name), kind == MODE_DIRECTORY)
                    });
                    *skipped += u64::from(excluded);
                    !excluded
                })
                .collect();
            for (path, result) in inspect_descriptor_entries(
                &source.root,
                &self.opened,
                &self.path,
                &names,
                true,
                true,
            ) {
                let (entry, meta) = result
                    .with_context(|| format!("inspect {}", String::from_utf8_lossy(&path)))?;
                if ignore.is_some_and(|g| {
                    path_is_ignored(g, &path, entry.kind == crate::proto::Kind::Dir)
                }) {
                    *skipped += 1;
                } else {
                    self.ready.push_back((entry, meta));
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn walk(
    source: SourceScanRoot,
    patterns: &[String],
    sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
) -> Result<u64> {
    let (meta, entry) = read_selected_root(
        &source.root,
        &source.relative,
        source.expected_leaf.as_ref(),
    )?;
    let mut stack = Vec::new();
    if entry.kind == crate::proto::Kind::Dir {
        stack.push(Directory::open(&source, Vec::new(), meta)?);
    }
    let mut batch = vec![entry];
    let ignore = build_ignore(patterns)?;
    let mut skipped = 0;
    while let Some(dir) = stack.last_mut() {
        dir.fill(&source, ignore.as_ref(), &mut skipped)?;
        if dir
            .descend
            .first_key_value()
            .is_some_and(|(key, _)| dir.ready.front().is_none_or(|(e, _)| key < &e.path))
        {
            let (mut path, meta) = dir.descend.pop_first().unwrap();
            path.pop();
            stack.push(Directory::open(&source, path, meta)?);
            continue;
        }
        let Some((entry, meta)) = dir.ready.pop_front() else {
            stack.pop();
            continue;
        };
        if entry.kind == crate::proto::Kind::Dir {
            let mut key = entry.path.clone();
            key.push(b'/');
            dir.descend.insert(key, meta);
        }
        batch.push(entry);
        if batch.len() >= FIRST_BATCH {
            sink(std::mem::take(&mut batch))?;
        }
    }
    if !batch.is_empty() {
        sink(batch)?;
    }
    Ok(skipped)
}
