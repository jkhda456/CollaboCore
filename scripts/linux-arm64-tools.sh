#!/usr/bin/env bash
# What an x64 Linux machine needs to build the engine for linux-arm64, made in .tools/ without
# root (scripts/package-runtime.sh calls this; it does nothing once it is all there):
#
#   .tools/linux-arm64/sysroot    the C library and libgcc for ARM64, from this distribution's own
#                                 cross packages (Debian, Ubuntu: apt-get download checks them
#                                 against the signed package lists), unpacked, not installed
#   .tools/linux-arm64/cc         clang-19 and lld-19 for that target and sysroot
#   the Rust target               aarch64-unknown-linux-gnu, for the toolchain `rustc` on PATH is
#
# The engine built so needs the glibc symbols of this distribution, as the linux-x64 one does.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$ROOT/.tools/linux-arm64"

for tool in clang-19 ld.lld-19 llvm-ar-19; do
  command -v "$tool" >/dev/null || { echo "linux-arm64: no $tool (python3 build.py deps)" >&2; exit 1; }
done

if [[ ! -f "$T/sysroot/.complete" ]]; then
  for tool in apt-get apt-cache dpkg-deb; do
    command -v "$tool" >/dev/null || {
      echo "linux-arm64: no $tool: the ARM64 C library comes from Debian's or Ubuntu's packages" >&2; exit 1; }
  done
  # the distribution's default cross gcc names the libgcc to take (gcc-15-aarch64-linux-gnu -> 15)
  gcc="$(apt-cache depends gcc-aarch64-linux-gnu 2>/dev/null | sed -n 's/^ *Depends: gcc-\([0-9]*\)-aarch64-linux-gnu$/\1/p')"
  [[ -n "$gcc" ]] || { echo "linux-arm64: the package lists have no gcc-aarch64-linux-gnu (sudo apt-get update?)" >&2; exit 1; }
  echo "== linux-arm64: the ARM64 C library -> .tools/linux-arm64/sysroot"
  rm -rf "$T/sysroot.part"; mkdir -p "$T/sysroot.part/debs"
  (cd "$T/sysroot.part/debs" && apt-get -qq download libc6-arm64-cross libc6-dev-arm64-cross \
     linux-libc-dev-arm64-cross libgcc-s1-arm64-cross "libgcc-$gcc-dev-arm64-cross")
  for deb in "$T"/sysroot.part/debs/*.deb; do dpkg-deb -x "$deb" "$T/sysroot.part"; done
  (cd "$T/sysroot.part/debs" && ls) > "$T/sysroot.part/.complete"
  rm -rf "$T/sysroot.part/debs" "$T/sysroot"
  mv "$T/sysroot.part" "$T/sysroot"
fi

cat > "$T/cc" <<'CC'
#!/bin/sh
# made by scripts/linux-arm64-tools.sh
S="$(dirname "$0")/sysroot"
exec clang-19 --target=aarch64-linux-gnu --sysroot="$S" -isystem "$S/usr/aarch64-linux-gnu/include" \
  -fuse-ld=lld-19 -Wno-unused-command-line-argument "$@"
CC
chmod +x "$T/cc"

libdir="$(rustc --print target-libdir --target aarch64-unknown-linux-gnu)"
if ! compgen -G "$libdir/libstd-*.rlib" >/dev/null; then
  toolchain="$(basename "$(rustc --print sysroot)")"
  rustup="${CARGO_HOME:-$HOME/.cargo}/bin/rustup"
  [[ -x "$rustup" ]] || rustup=rustup
  echo "== linux-arm64: the Rust target for $toolchain"
  "$rustup" target add --toolchain "$toolchain" aarch64-unknown-linux-gnu
fi
