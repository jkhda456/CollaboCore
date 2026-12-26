#!/usr/bin/env bash
# musl's dynamic loader and C library for arm64 (/lib/ld-musl-aarch64.so.1), in the base image for
# the arm64 programs the kernel's compatibility layer runs (kernel/arm64-compat): those linked to
# musl dynamically (Alpine's, the official Claude Code) need it to start. An arm64 program itself,
# not the guest's C library (src/musl, which is wasm32).
#
#   build-arm64-musl.sh        -> out/arm64-musl/ld-musl-aarch64.so.1
#
# The release, with Alpine 3.24's patches (patches/arm64-musl: its security fixes and the two that
# its programs count on); the long double functions are compiler-rt's, from src/llvm.
set -euo pipefail
U="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
V=1.2.6
SHA512=1adad96eddb3a2eb0cacb3e363b0046568925fcdd75cf8b0503f2139df1f693d64730779ca0ce8131b7624ab2d37f4247bb1d3393c523de6e30d2b1d7732555c
TAR="$U/src/dl/musl-$V.tar.gz"
mkdir -p "$U/src/dl" "$U/out/arm64-musl"
if [[ ! -f "$TAR" ]]; then
  curl -fsSL --max-time 300 -o "$TAR.part" "https://musl.libc.org/releases/musl-$V.tar.gz" ||
    curl -fsSL --max-time 300 -o "$TAR.part" "https://distfiles.alpinelinux.org/distfiles/v3.24/musl-$V.tar.gz"
  mv "$TAR.part" "$TAR"
fi
echo "$SHA512  $TAR" | sha512sum -c --quiet

B="$U/build/arm64-musl"
rm -rf "$B"; mkdir -p "$B/rt"
tar xzf "$TAR" -C "$B" --strip-components=1
for p in "$U"/patches/arm64-musl/*.patch; do patch -s -d "$B" -p1 < "$p"; done

CC="clang-19 --target=aarch64-linux-musl"
LD="$CC -fuse-ld=lld-19 -Wno-unused-command-line-argument"   # in CC: configure's link checks take no LDFLAGS
RT="$U/src/llvm/compiler-rt/lib/builtins"
cd "$B"
./configure --target=aarch64-linux-musl --prefix=/usr --syslibdir=/lib --disable-static --enable-wrapper=no \
  CC="$LD" AR=llvm-ar-19 RANLIB=llvm-ranlib-19 LIBCC="$B/rt/libbuiltins.a" >configure.log 2>&1 \
  || { tail -20 configure.log; exit 1; }
make obj/include/bits/alltypes.h >/dev/null
grep -q -- "--dynamic-list" config.mak || { echo "musl's configure found no linker options (see $B/configure.log)" >&2; exit 1; }
for f in addtf3 subtf3 multf3 divtf3 comparetf2 extenddftf2 extendsftf2 trunctfdf2 trunctfsf2 \
         fixtfsi fixtfdi fixunstfsi fixunstfdi floatsitf floatditf floatunsitf floatunditf \
         mulsc3 muldc3 multc3 aarch64/fp_mode; do
  $CC -O2 -fPIC -ffreestanding -fvisibility=hidden -nostdinc \
    -isystem "$(clang-19 -print-resource-dir)/include" -isystem "$B/include" -isystem "$B/arch/aarch64" -isystem "$B/arch/generic" \
    -isystem "$B/obj/include" -c "$RT/$f.c" -o "$B/rt/$(basename "$f").o" \
    || { echo "compiler-rt: $f did not compile" >&2; exit 1; }
done
llvm-ar-19 rcs rt/libbuiltins.a rt/*.o
make -j"$(nproc)" lib/libc.so >make.log 2>&1 || { tail -20 make.log; exit 1; }
# the loader runs its first functions before it has relocated itself: none may go through a PLT
if llvm-readelf-19 -r lib/libc.so | grep -E "JUMP_SL.* (memcpy|memset|__dls2|strlen)( |$)"; then echo "the loader calls through its PLT" >&2; exit 1; fi
llvm-strip-19 --strip-unneeded -o "$U/out/arm64-musl/ld-musl-aarch64.so.1" lib/libc.so
cp COPYRIGHT "$U/out/arm64-musl/COPYRIGHT"
ls -l "$U/out/arm64-musl/ld-musl-aarch64.so.1"
