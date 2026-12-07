pub(crate) use syq_proto::hashing::*;

pub(crate) fn copy_hashing_from_args(args: &crate::cli::Args) -> CopyHashing {
    CopyHashing {
        policy: args.hashing,
        expected_hash: None,
    }
}
