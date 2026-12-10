//! collabo-data-parquet: the part of the collabo-data tools (multicall.rs) that holds arrow-rs's
//! Parquet command-line tools (../parquet): parquet-read, parquet-schema, parquet-rowcount,
//! parquet-layout, parquet-index, parquet-show-bloom-filter, parquet-concat, parquet-rewrite,
//! parquet-fromcsv. Apart from jq, plutil and yq, whose start-up the Arrow code (8 MB of the
//! guest's wasm) would slow.

mod multicall;

/// The guest has no fork() (wasm call stacks cannot be copied), and its musl does not declare it;
/// std's Command only falls back to it when posix_spawn cannot do the job, which the hand-over
/// (multicall.rs) never asks for, and exec needs none. The symbol is here so that std links; it
/// fails as the kernel would. As in git-lfs; in collabo-data, yq's defines it.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn fork() -> libc::pid_t {
    unsafe { *libc::__errno_location() = libc::ENOSYS };
    -1
}

fn main() {
    multicall::main("collabo-data-parquet", |_, argv| collabo_parquet::main(argv))
}
