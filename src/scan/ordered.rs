//! Directory names and their contents have separate sort positions:
//! "a" precedes "a-", which precedes "a/b". Entries wait here until their
//! positions come up, those of a very wide directory part by part.
use super::ahead::{Contents, Reader, Reading, Wide};
use super::*;
use crate::fsops::SourceScanRoot;
use std::collections::BTreeMap;

struct Directory {
    ready: VecDeque<(Entry, Option<Box<RootMetadata>>)>,
    // What is left of a wide directory.
    rest: Option<Wide>,
    // Sort positions ending in '/' at which to visit a discovered directory.
    descend: BTreeMap<Vec<u8>, Box<RootMetadata>>,
}

/// A directory's sort position, which its contents follow.
fn place(path: &[u8]) -> Vec<u8> {
    [path, b"/"].concat()
}

impl Directory {
    fn open(
        reader: &mut Reader,
        path: &[u8],
        metadata: &RootMetadata,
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
            Contents::Listed {
                entries, ignored, ..
            } => {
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

    fn fill(&mut self, reader: &mut Reader, skipped: &mut u64) -> Result<()> {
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
    let mut reader = Reader::new(Reading {
        root: source.root,
        base: source.relative,
        ignore: build_ignore(patterns)?.map(Arc::new),
        report_ignored: false,
        link_targets: true,
        depth: None,
        place,
        hold: None,
    });
    let mut skipped = 0;
    let mut stack = vec![Directory::open(&mut reader, b"", &meta, &mut skipped)?];
    let mut batch = vec![entry];
    while let Some(dir) = stack.last_mut() {
        dir.fill(&mut reader, &mut skipped)?;
        if dir
            .descend
            .first_key_value()
            .is_some_and(|(key, _)| dir.ready.front().is_none_or(|(e, _)| key < &e.path))
        {
            let (mut path, meta) = dir.descend.pop_first().unwrap();
            path.pop();
            stack.push(Directory::open(&mut reader, &path, &meta, &mut skipped)?);
            continue;
        }
        let Some((entry, meta)) = dir.ready.pop_front() else {
            stack.pop();
            continue;
        };
        if let Some(meta) = meta {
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
}

#[cfg(test)]
mod tests {
    use super::super::ahead::PART;
    use super::*;

    #[test]
    fn a_walk_goes_by_whole_paths_through_directories_of_every_width() {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path().join("root");
        let mut expected = vec![String::new(), "narrow".into(), "wide".into()];
        // In the wide one, a directory ends a part, and a name that sorts
        // before its contents begins the next, twice.
        let ends = [PART - 1, 2 * PART - 2];
        let mut directories = 0;
        for (directory, width) in [("narrow", 40), ("wide", 6000)] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
            for index in 0..width {
                let path = format!("{directory}/{index:04}");
                if ends.contains(&index) || (directory == "narrow" && index % 9 == 0) {
                    directories += 1;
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
        assert_eq!(ignored.unwrap(), directories);
        let wide: Vec<_> = expected
            .iter()
            .filter(|path| path.starts_with("wide/") && path.matches('/').count() == 1)
            .collect();
        for part in [PART, 2 * PART] {
            assert_eq!(*wide[part], format!("{}-", wide[part - 1]));
        }
        assert_eq!(paths, expected);
    }
}
