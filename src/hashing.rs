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

#[cfg(target_os = "linux")]
mod direct;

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
    const BUFFER: usize = 8 * STRIPE;
    let pool = comparison_pool()?;
    let mut read = |input: &std::fs::File, buffer: &mut [u8]| -> anyhow::Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        let mut offset = 0;
        while offset < size {
            let n = (size - offset).min(buffer.len() as u64) as usize;
            check(file, offset)?;
            pool.install(|| -> std::io::Result<()> {
                buffer[..n]
                    .par_chunks_mut(STRIPE)
                    .enumerate()
                    .try_for_each(|(i, stripe)| {
                        // The last partial block may be unaligned for direct I/O.
                        let source = if stripe.len().is_multiple_of(4096) {
                            input
                        } else {
                            file
                        };
                        source.read_exact_at(stripe, offset + (i * STRIPE) as u64)
                    })?;
                hash.update_rayon(&buffer[..n]);
                Ok(())
            })?;
            offset += n as u64;
            check(file, offset)?;
        }
        Ok(*hash.finalize().as_bytes())
    };
    #[cfg(target_os = "linux")]
    if let Some(input) = direct::cold_input(file, size)? {
        return read(&input, direct::Buffer::new(BUFFER)?.as_mut());
    }
    read(file, &mut vec![0; BUFFER])
}
