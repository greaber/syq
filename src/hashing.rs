pub(crate) use syq_proto::hashing::*;

pub(crate) fn copy_hashing_from_args(args: &crate::cli::Args) -> CopyHashing {
    CopyHashing {
        policy: args.hashing,
        expected_hash: None,
    }
}

/// Bound aggregate hashing parallelism across files and ranges on this host.
pub(crate) fn comparison_pool() -> anyhow::Result<&'static rayon::ThreadPool> {
    use std::sync::OnceLock;
    static POOL: OnceLock<Result<rayon::ThreadPool, String>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(
                std::thread::available_parallelism()
                    .map_or(1, usize::from)
                    .min(8),
            )
            .thread_name(|i| format!("syq-hash-{i}"))
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| anyhow::anyhow!("start comparison hashing threads: {e}"))
}

/// BLAKE3's native tree hash over bounded, concurrently read extents. A
/// truncation is an I/O error, even if another thread has already read EOF.
pub(crate) fn parallel_file_hash(
    file: &std::fs::File,
    size: u64,
    check: &mut impl FnMut(&std::fs::File, u64) -> anyhow::Result<()>,
) -> anyhow::Result<[u8; 32]> {
    use rayon::prelude::*;
    use std::os::unix::fs::FileExt;
    const STRIPE: usize = 1 << 20;
    let mut buffer = vec![0; 8 * STRIPE];
    let mut hash = blake3::Hasher::new();
    let mut offset = 0;
    let pool = comparison_pool()?;
    while offset < size {
        let n = (size - offset).min(buffer.len() as u64) as usize;
        check(file, offset)?;
        pool.install(|| -> std::io::Result<()> {
            buffer[..n]
                .par_chunks_mut(STRIPE)
                .enumerate()
                .try_for_each(|(i, stripe)| {
                    file.read_exact_at(stripe, offset + (i * STRIPE) as u64)
                })?;
            hash.update_rayon(&buffer[..n]);
            Ok(())
        })?;
        offset += n as u64;
        check(file, offset)?;
    }
    Ok(*hash.finalize().as_bytes())
}
