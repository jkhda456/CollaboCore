# Sourced by the builds of the guest's Rust programs (the add-ons' build.sh), after
# python/build-rust-toolchain.sh has run:
#
#   GUEST_LIBC        a cargo --config: the guest's libc (.tools/rust-wasm/libc: crates.io's made the
#                     guest's by python/libc-wasm32) in place of crates.io's, whatever version a lock
#                     file names — cargo's `paths` override. The lock file stays as it is (`--locked`
#                     builds pass); a [patch] takes only where the versions are equal, is otherwise
#                     unused (crates.io's WALI libc then, with a warning), and rewrites the lock file.
#   GUEST_STD_STAMP   the guest std's stamp, written by each std build: an input of a stage that
#                     builds for the guest
#
#   guest_libc_check DIR [CARGO-ARG...]
#       stop when the libc of the graph cargo resolves in DIR (cargo metadata for the guest, with the
#       ARGs: the --config that names GUEST_LIBC, unless DIR's .cargo/config.toml has it) is not that one
#   guest_target_std TARGET_DIR
#       empty TARGET_DIR's guest part (wasm32-unknown-linux-musl/) when std was built again since the
#       last build there. Cargo cannot tell two std builds of one rustc apart: crates built against the
#       old one stay, and rustc stops at "can't find crate for `serde_json`" or "found possibly newer
#       version of crate `std`". (addons/python-extension/tools/lib.sh has the same: rust_target_std.)

GUEST_RUST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.tools/rust-wasm"
GUEST_LIBC="paths=[\"$GUEST_RUST/libc\"]"
GUEST_STD_STAMP="$GUEST_RUST/sysroot/lib/rustlib/wasm32-unknown-linux-musl/lib/libstd.stamp"
GUEST_NIGHTLY="$(sed -n 's/^NIGHTLY=\([^ ]*\).*/\1/p' "$(dirname "${BASH_SOURCE[0]}")/build-rust-toolchain.sh")"

guest_libc_check() {
  local dir="$1" found; shift
  found="$(cd "$dir" && RUSTC="$GUEST_RUST/bin/rustc" cargo +"$GUEST_NIGHTLY" metadata --format-version 1 \
      --filter-platform wasm32-unknown-linux-musl "$@" 2>/dev/null \
    | python3 -I -c 'import json, sys; print(" ".join(sorted({p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"] == "libc"})))')"
  [[ "$found" == "$GUEST_RUST/libc/Cargo.toml" ]] \
    || { echo "$dir: libc is not the guest's ($GUEST_RUST/libc): ${found:-none}" >&2; exit 1; }
}

guest_target_std() {
  local mark="$1/.std-stamp" now
  now="$(cat "$GUEST_STD_STAMP") $(stat -c %Y "$GUEST_STD_STAMP")"
  if [[ "$(cat "$mark" 2>/dev/null)" != "$now" ]]; then
    if [[ -d "$1/wasm32-unknown-linux-musl" ]]; then
      echo "  the guest's std changed: building everything in $1/wasm32-unknown-linux-musl again"
      rm -rf "${1:?}/wasm32-unknown-linux-musl"
    fi
    mkdir -p "$1"; echo "$now" > "$mark"
  fi
}
