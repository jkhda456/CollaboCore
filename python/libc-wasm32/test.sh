#!/usr/bin/env bash
# The guest's libc crate (.tools/rust-wasm/libc: crates.io's libc with inject.py) against the guest's own
# C headers, with libc's libc-test: every type's size and alignment, every field's offset and type,
# every constant's value and every function's signature (about 9,000 checks), the C side compiled by
# wasm-cc against userspace/sysroot, the test run in the guest. Passes when libc-test prints PASSED.
#
#   python/libc-wasm32/test.sh        after python/build-rust-toolchain.sh (and the userspace step)
#
# libc-test comes from libc's GitHub tag of the same version (crates.io's crate leaves it out), adapted
# by test/adapt.py; the work tree, ~1 GB with its target directory, is .tools/rust-wasm/libc-test. The
# guest is the packaged runtime (COLLABO_RUNTIME, default dist/runtime/collabo-core-linux-x64).
set -euo pipefail
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$D/../.." && pwd)"
R="$ROOT/.tools/rust-wasm"
U="$ROOT/userspace"
W="$R/libc-test"
RT="${COLLABO_RUNTIME:-$ROOT/dist/runtime/collabo-core-linux-x64}"
NIGHTLY=nightly-2026-07-22   # as python/build-rust-toolchain.sh
# libc's GitHub tag archive (its own libc-test): the hash of the download reviewed when it was added
TAG_SHA256=649de17c41c06acebe0b5d770ad82e10f5ebe0a04598e7ab92becb0f2dc64022

[[ -f "$R/libc/.collabo-libc" ]] || { echo "no $R/libc: run python/build-rust-toolchain.sh" >&2; exit 1; }
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$R/libc/Cargo.toml" | head -1)"
[[ "$VERSION" == 0.2.191 ]] || { echo "libc $VERSION: TAG_SHA256 is 0.2.191's archive" >&2; exit 1; }
for f in "$RT/bin/collabo-core-engine" "$RT/app/images/vmlinux.wasm" "$RT/app/images/initramfs.cpio"; do
  [[ -f "$f" ]] || { echo "missing $f (COLLABO_RUNTIME)" >&2; exit 1; }
done

mkdir -p "$W"
TAR="$W/libc-$VERSION.tar.gz"
if [[ ! -f "$TAR" ]]; then
  curl -fL --retry 3 -s -S -o "$TAR.part" "https://github.com/rust-lang/libc/archive/refs/tags/$VERSION.tar.gz" && mv "$TAR.part" "$TAR"
fi
echo "$TAG_SHA256  $TAR" | sha256sum -c --quiet - || { echo "checksum mismatch: $TAR (deleted)" >&2; rm -f "$TAR"; exit 1; }

# the tree: the guest's libc (src, build.rs, Cargo.toml) with the tag's libc-test beside it
T="$W/libc"
rm -rf "$T"; mkdir -p "$T"
tar -xzf "$TAR" -C "$W" "libc-$VERSION/libc-test" "libc-$VERSION/ctest" "libc-$VERSION/Cargo.toml" "libc-$VERSION/Cargo.lock"
mv "$W/libc-$VERSION/libc-test" "$W/libc-$VERSION/ctest" "$W/libc-$VERSION/Cargo.lock" "$T/"
cp "$W/libc-$VERSION/Cargo.toml" "$T/Cargo.toml"   # the workspace manifest (the crate's is normalized)
rm -rf "$W/libc-$VERSION"
cp -r "$R/libc/src" "$R/libc/build.rs" "$T/"
python3 -I "$D/test/adapt.py" "$T"
mkdir -p "$W/include/asm"
printf '#ifndef _WASM_UAPI_PTRACE_H\n#define _WASM_UAPI_PTRACE_H\n#endif\n' > "$W/include/asm/ptrace.h"

cat > "$W/wasm-cc-rust" <<SH
#!/bin/sh
for a; do shift; case "\$a" in --target=*) ;; *) set -- "\$@" "\$a" ;; esac; done
exec "$U/bin/wasm-cc" "\$@"
SH
chmod +x "$W/wasm-cc-rust"
export RUSTUP_HOME="$ROOT/.tools/rustup" CARGO_HOME="$ROOT/.tools/cargo" PATH="$ROOT/.tools/cargo/bin:$PATH"
HOST="$(rustc +"$NIGHTLY" -vV | sed -n 's/^host: //p')"
export "CARGO_TARGET_$(echo "$HOST" | tr a-z- A-Z_)_LINKER=clang-19" "CC_${HOST//-/_}=clang-19"
export CC_wasm32_unknown_linux_musl="$W/wasm-cc-rust" AR_wasm32_unknown_linux_musl=llvm-ar-19 \
       WASM_MUSL_SYSROOT="$U/sysroot" WASM_LD="$R/bin/wasm-ld" RUSTC="$R/bin/rustc" \
       RUSTFLAGS="-Clinker=$W/wasm-cc-rust" LIBC_TEST_EXTRA_INCLUDE="$W/include" CARGO_TARGET_DIR="$W/target"
echo "== libc-test $VERSION: build (log: $W/build.log)"
(cd "$T/libc-test" && cargo +"$NIGHTLY" test --target wasm32-unknown-linux-musl --test ctest --no-run) > "$W/build.log" 2>&1 \
  || { grep -E "error" "$W/build.log" | head -30; echo "FAILED: libc-test build (log: $W/build.log)" >&2; exit 1; }
EXE="$(sed -n 's/.*Executable tests\/ctest.rs (\(.*\))/\1/p' "$W/build.log" | tail -1)"
[[ -f "$EXE" ]] || { echo "no ctest executable (log: $W/build.log)" >&2; exit 1; }
if grep -q "signature mismatch" "$W/build.log"; then
  grep -A2 "signature mismatch" "$W/build.log" >&2; echo "FAILED: a value passed as another type (above)" >&2; exit 1
fi
mkdir -p "$W/run"; cp "$EXE" "$W/run/ctest"

echo "== libc-test $VERSION: run in the guest (log: $W/run.log)"
"$RT/bin/collabo-core-engine" exec --kernel "$RT/app/images/vmlinux.wasm" --initramfs "$RT/app/images/initramfs.cpio" \
  --mount "$W/run:/libc-test" --cwd /libc-test -- /libc-test/ctest > "$W/run.log" 2>&1 && rc=0 || rc=$?
grep "^bad " "$W/run.log" | head -40 || true
grep -o "PASSED [0-9]* tests" "$W/run.log" || true
[[ $rc -eq 0 ]] && grep -q "PASSED" "$W/run.log" || { echo "FAILED: libc-test in the guest (status $rc, log: $W/run.log)" >&2; exit 1; }
