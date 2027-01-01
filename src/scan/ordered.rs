//! Directory names and their contents have separate sort positions:
//! "a" precedes "a-", which precedes "a/b". Entries wait here until their
//! positions come up, those of a very wide directory part by part.
use super::ahead::{ByPlace, Contents, Directory, Order, Reader, Reading, Wide};
use super::*;
use crate::fsops::SourceScanRoot;

/// A directory on the way to where the walk is.
#[derive(Default)]
struct Level {
    ready: std::vec::IntoIter<Entry>,
    // What is left of a wide directory.
    rest: Option<Box<Wide>>,
    // Directories whose contents are still to come, the next one last.
    descend: Vec<ByPlace>,
}

impl Level {
    fn open(reader: &mut Reader, directory: &Arc<Directory>, skipped: &mut u64) -> Result<Self> {
        let mut level = Self::default();
        level.add(reader.take(directory), skipped)?;
        Ok(level)
    }

    fn add(&mut self, contents: Contents, skipped: &mut u64) -> Result<()> {
        match contents {
            Contents::Listed {
                entries, ignored, ..
            } => {
                *skipped += ignored;
                self.listed(entries)?;
            }
            Contents::Wide(wide) => self.rest = Some(wide),
            Contents::Failed(error) => return Err(error),
        }
        Ok(())
    }

    /// Keep the entries together so the walk can take a run of them at once.
    fn listed(&mut self, entries: Vec<Vec<Found>>) -> Result<()> {
        let mut ready = Vec::with_capacity(entries.iter().map(Vec::len).sum());
        for group in entries {
            for found in group {
                match found {
                    Ok((entry, directory, ..)) => {
                        ready.push(entry);
                        if let Some(directory) = directory {
                            self.descend.push(ByPlace(directory));
                        }
                    }
                    Err((path, error)) => {
                        return Err(
                            error.context(format!("inspect {}", String::from_utf8_lossy(&path)))
                        );
                    }
                }
            }
        }
        // A directory's contents sort after its own name, but can
        // come after other names even in the next part.
        self.descend.sort_unstable_by(|a, b| b.cmp(a));
        self.ready = ready.into_iter();
        Ok(())
    }

    fn fill(&mut self, reader: &mut Reader, skipped: &mut u64) -> Result<()> {
        while self.ready.as_slice().is_empty() {
            // Give back the buffer before descending into a child.
            self.ready = Default::default();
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
        bases: vec![(source.root, source.relative, Some(meta.dev))],
        ignore: build_ignore(patterns)?.map(Arc::new),
        report_ignored: false,
        link_targets: true,
        depth: None,
        selects: None,
        order: Order::ByPath,
        hold: None,
    });
    let mut skipped = 0;
    let start = reader.start(b"", meta);
    let mut stack = vec![Level::open(&mut reader, &start, &mut skipped)?];
    let mut batch = vec![entry];
    while let Some(level) = stack.last_mut() {
        level.fill(&mut reader, &mut skipped)?;
        // Take as many names as precede the next directory's contents
        // and fit in this batch.
        let mut count = level.ready.len().min(FIRST_BATCH - batch.len());
        if let Some(below) = level.descend.last() {
            count = level.ready.as_slice()[..count]
                .iter()
                .take_while(|entry| !below.0.comes_before(&entry.path))
                .count();
            if count == 0 {
                let ByPlace(below) = level.descend.pop().unwrap();
                stack.push(Level::open(&mut reader, &below, &mut skipped)?);
                continue;
            }
        }
        if count == 0 {
            stack.pop();
            continue;
        }
        batch.extend(level.ready.by_ref().take(count));
        if batch.len() >= FIRST_BATCH {
            let next = Vec::with_capacity(FIRST_BATCH);
            sink(std::mem::replace(&mut batch, next))?;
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
    fn a_listing_stops_at_the_first_failed_inspection() {
        let valid = Ok((crate::scan::tests::entry(), None, None, 1));
        let first = Err((b"b".to_vec(), anyhow::anyhow!("first")));
        let next = Err((b"c".to_vec(), anyhow::anyhow!("second")));
        let mut level = Level::default();
        let error = level
            .listed(vec![vec![valid], vec![first, next]])
            .unwrap_err();
        assert_eq!(format!("{error:#}"), "inspect b: first");
        assert!(level.ready.as_slice().is_empty());
    }

    #[test]
    fn child_directories_can_change_order_across_a_batch_boundary() {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        let mut expected = vec![String::new()];
        // The first batch ends with "a" and "a!". The contents of
        // "a!." come before those of either of them.
        for i in 0..FIRST_BATCH - 3 {
            let name = format!("{i:04}");
            std::fs::write(root.join(&name), "").unwrap();
            expected.push(name);
        }
        for name in ["a", "a!", "a!.", "a-", "a.", "a0", "a0/b", "a0/b."] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("x"), "").unwrap();
            expected.extend([name.to_owned(), format!("{name}/x")]);
        }
        expected.sort();
        let source = SourceScanRoot {
            root: Arc::new(Root::open(root).unwrap()),
            relative: Vec::new(),
            expected_leaf: None,
        };
        let mut batches = Vec::new();
        walk(source, &[], &mut |batch| {
            batches.push(batch);
            Ok(())
        })
        .unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), FIRST_BATCH);
        let paths = batches.iter().flatten().map(|entry| entry.path.as_slice());
        assert!(paths.eq(expected.iter().map(String::as_bytes)));
    }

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
