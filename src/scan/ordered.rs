//! Directory names and their contents have separate sort positions:
//! "a" precedes "a-", which precedes "a/b". Entries wait here until their
//! positions come up, those of a very wide directory part by part.
use super::ahead::{with_reader, Contents, Reader, Reading, Wide};
use super::*;
use crate::fsops::SourceScanRoot;
use std::collections::BTreeMap;

struct Directory {
    ready: VecDeque<(Entry, Option<Box<RootMetadata>>)>,
    // What is left of a wide directory.
    rest: Option<Wide>,
    // Sort positions ending in '/' at which to visit a discovered directory.
    descend: BTreeMap<Vec<u8>, Option<Box<RootMetadata>>>,
}

/// A directory's sort position, which its contents follow.
fn place(path: &[u8]) -> Vec<u8> {
    [path, b"/"].concat()
}

impl Directory {
    fn open(
        reader: &mut Reader<'_, '_, '_>,
        path: &[u8],
        metadata: Option<&RootMetadata>,
        skipped: &mut u64,
    ) -> Result<Self> {
        let mut directory = Self {
            ready: VecDeque::new(),
            rest: None,
            descend: BTreeMap::new(),
        };
        directory.add(reader.take(path, metadata, 0), skipped)?;
        Ok(directory)
    }

    fn add(&mut self, contents: Contents, skipped: &mut u64) -> Result<()> {
        match contents {
            Contents::Listed { entries, ignored } => {
                *skipped += ignored;
                self.ready.reserve(entries.iter().map(Vec::len).sum());
                for found in entries.into_iter().flatten() {
                    self.ready.push_back(found.map_err(|(path, error)| {
                        error.context(format!("inspect {}", String::from_utf8_lossy(&path)))
                    })?);
                }
            }
            Contents::Wide(wide) => self.rest = Some(wide),
            Contents::Failed(error) => return Err(error),
        }
        Ok(())
    }

    fn fill(&mut self, reader: &mut Reader<'_, '_, '_>, skipped: &mut u64) -> Result<()> {
        while self.ready.is_empty() {
            let part = self.rest.as_mut().and_then(|wide| reader.take_part(wide));
            let Some(contents) = part else { break };
            self.add(contents, skipped)?;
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
    if entry.kind != crate::proto::Kind::Dir {
        sink(vec![entry])?;
        return Ok(0);
    }
    let ignore = build_ignore(patterns)?;
    let reading = Reading {
        root: &source.root,
        base: &source.relative,
        ignore: ignore.as_ref(),
        metadata: true,
        link_targets: true,
        depth: None,
        place,
    };
    with_reader(reading, |reader| {
        let mut skipped = 0;
        let mut stack = vec![Directory::open(reader, b"", Some(&meta), &mut skipped)?];
        let mut batch = vec![entry];
        while let Some(dir) = stack.last_mut() {
            dir.fill(reader, &mut skipped)?;
            if dir
                .descend
                .first_key_value()
                .is_some_and(|(key, _)| dir.ready.front().is_none_or(|(e, _)| key < &e.path))
            {
                let (mut path, meta) = dir.descend.pop_first().unwrap();
                path.pop();
                stack.push(Directory::open(
                    reader,
                    &path,
                    meta.as_deref(),
                    &mut skipped,
                )?);
                continue;
            }
            let Some((entry, meta)) = dir.ready.pop_front() else {
                stack.pop();
                continue;
            };
            if entry.kind == crate::proto::Kind::Dir {
                dir.descend.insert(place(&entry.path), meta);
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_walk_goes_by_whole_paths_through_directories_of_every_width() {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path().join("root");
        let mut expected = vec![String::new(), "narrow".into(), "wide".into()];
        for (directory, width) in [("narrow", 40), ("wide", 6000)] {
            for index in 0..width {
                let path = format!("{directory}/{index:04}");
                if index % 9 == 0 {
                    std::fs::create_dir_all(root.join(&path).join("in")).unwrap();
                    for name in ["in/a", "in/b.tmp", "z"] {
                        std::fs::write(root.join(&path).join(name), "").unwrap();
                    }
                    std::fs::write(root.join(format!("{path}-")), "").unwrap();
                    expected.extend(["-", "/in", "/in/a", "/z"].map(|name| path.clone() + name));
                } else {
                    std::fs::write(root.join(&path), "").unwrap();
                }
                expected.push(path);
            }
        }
        expected.sort();
        let source = SourceScanRoot {
            root: Arc::new(Root::open(&root).unwrap()),
            relative: Vec::new(),
            expected_leaf: None,
        };
        let mut paths = Vec::new();
        let ignored = walk(source, &["*.tmp".into()], &mut |batch| {
            paths.extend(
                batch
                    .into_iter()
                    .map(|e| String::from_utf8(e.path).unwrap()),
            );
            Ok(())
        });
        assert_eq!(
            ignored.unwrap(),
            (40_u64.div_ceil(9)) + 6000_u64.div_ceil(9)
        );
        assert_eq!(paths, expected);
    }
}
