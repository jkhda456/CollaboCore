#!/usr/bin/env bash
# Build the native engine (engine/target/release/collabo-core-engine).
#
# Uses the Rust toolchain from .tools (scripts/bootstrap-tools.sh) when this machine has one,
# else whatever cargo is installed. Arguments go to cargo; --tests runs the unit tests instead.
set -euo pipefail

E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$E")"
if [[ -x "$ROOT/.tools/cargo/bin/cargo" ]]; then
  export RUSTUP_HOME="$ROOT/.tools/rustup" CARGO_HOME="$ROOT/.tools/cargo"
  export PATH="$ROOT/.tools/rustup/toolchains/stable-$(uname -m)-unknown-linux-gnu/bin:$PATH"
fi

command -v cargo >/dev/null || { echo "no cargo; run: python3 build.py tools" >&2; exit 1; }
# the crates.io packages built with patches of ours (Cargo.toml's [patch.crates-io])
bash "$E/patch-crates.sh"
cd "$E"
if [[ "${1:-}" == "--tests" ]]; then
  exec cargo test --release
fi
cargo build --release "$@"
# where cargo put it: CARGO_TARGET_DIR (or CARGO_BUILD_TARGET_DIR) if set, relative to engine/
TARGET_DIR="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}"
[[ "$TARGET_DIR" == /* ]] || TARGET_DIR="$E/$TARGET_DIR"
ls -l "$TARGET_DIR/release/collabo-core-engine"
