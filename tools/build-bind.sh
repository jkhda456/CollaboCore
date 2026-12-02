#!/usr/bin/env bash
# BIND 9's DNS tools for the guest (wasm32 Linux, musl), the `bind` step of tools/build.sh: dig,
# host and nslookup (Debian's bind9-host and bind9-dnsutils), delv, nsupdate and mdig, as one
# program (patches/bind-multicall.c) into tools/stage/usr/bin/dig, the others links to it, and
# the license texts of what it carries into build/bind/licenses.
#
# BIND 9.20 needs libuv, liburcu (Userspace RCU) and OpenSSL, and nghttp2 for DNS over HTTPS
# (dig +https). They are built first, static, into build/bind-deps (OpenSSL and libedit, for
# nslookup's and nsupdate's line editing, are python/deps'). What they needed for the guest:
#   - liburcu: an architecture header for WebAssembly (patches/urcu-wasm.patch), the compiler's
#     atomics (--enable-compiler-atomic-builtins). The guest's kernel has no membarrier;
#     urcu-memb, BIND's flavour, then puts memory barriers on the read side itself.
#   - libuv: no fork or vfork, no io_uring, threads started through a function of
#     pthread_create's own type (patches/libuv-wasm.patch, as addons/node does for Node's copy).
#     Its release has no configure script (and this machine no cmake): its sources, as
#     CMakeLists.txt lists them for Linux, are compiled here, and a libuv.pc written.
#   - BIND: configure for another machine. libcap, which configure insists on for Linux, is
#     only named's (not built): LIBCAP_CFLAGS/LIBS stand in for it.
#
#   tools/build-bind.sh          the steps below that are not done yet; BIND's make always runs
#   FORCE=step[,step]            redoes those: urcu libuv nghttp2 bind-src bind-configure
set -euo pipefail
N="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$N")"
U="$ROOT/userspace"
DEPS="$ROOT/python/deps"
B="$N/build"
BD="$B/bind-deps"           # the libraries only BIND uses
STAGE="${STAGE:-$N/stage}"
FORCE=",${FORCE:-},"
CC="$U/bin/wasm-cc"
export PATH="$U/tools:$PATH"
JOBS="$(nproc)"
HOST=(--host=wasm32-unknown-linux-musl --build=x86_64-pc-linux-gnu)
LINK_FLAGS="-Wl,--import-memory -Wl,--max-memory=4294967296 -Wl,--shared-memory -Wl,--export-table -Wl,-z,stack-size=8388608"
export CONFIG_SITE="$ROOT/python/config.site"
PROGRAMS="dig host nslookup delv nsupdate mdig"

step() { # name output: true when the step must run
  if [[ "$FORCE" != *",$1,"* && -e "$2" ]]; then echo "== $1: up to date"; return 1; fi
  echo "== $1"; return 0
}
fetch() { # NAME: download (once) and check the source sources.lock names; prints its path
  local url sum file
  read -r _ url sum < <(grep -E "^$1 " "$N/sources.lock")
  file="$N/src/$(basename "$url")"
  mkdir -p "$N/src"
  [[ -f "$file" ]] || { echo "== fetch $(basename "$url")" >&2; curl -fsSL --retry 3 -o "$file.part" "$url" && mv "$file.part" "$file"; }
  echo "$sum  $file" | sha256sum -c --quiet - >&2 || { echo "checksum mismatch: $file (deleted)" >&2; rm -f "$file"; exit 1; }
  echo "$file"
}
untar() { # FILE TAR-ARGS...: tar of FILE; a .bz2 through Python's bz2 if this machine has no bzip2
  local file="$1"; shift
  if [[ "$file" == *.bz2 ]] && ! command -v bzip2 > /dev/null; then
    python3 -I -c 'import bz2, shutil, sys; shutil.copyfileobj(bz2.open(sys.argv[1]), sys.stdout.buffer)' "$file" \
      | tar "$@" -f -
  else
    tar "$@" -f "$file"
  fi
}
unpack() { # NAME: a fresh copy of the source under build/; prints the directory
  local file dir
  file="$(fetch "$1")"
  dir="$B/$(untar "$file" -t | awk -F/ 'NR == 1 { print $1 }')"
  rm -rf "$dir"; mkdir -p "$B"
  untar "$file" -x -C "$B"
  echo "$dir"
}
log() { "$@" > "$B/$STEP.log" 2>&1 || { tail -40 "$B/$STEP.log"; echo "FAILED: $STEP (log: $B/$STEP.log)" >&2; exit 1; }; }

mkdir -p "$B" "$BD"
DEPCONF=("${HOST[@]}" CC="$CC" AR=llvm-ar-19 RANLIB=llvm-ranlib-19 CFLAGS="-O2" LDFLAGS="$LINK_FLAGS" --prefix="$BD"
         --disable-shared --enable-static)
export PKG_CONFIG_LIBDIR="$BD/lib/pkgconfig:$DEPS/lib/pkgconfig" PKG_CONFIG_PATH=

STEP=urcu
if step urcu "$BD/lib/liburcu.a"; then
  S="$(unpack urcu)"
  (cd "$S" && patch -p1 --quiet < "$N/patches/urcu-wasm.patch")
  # configure wants a C++11 compiler, for its tests only: the library (src/) and its headers are
  # all that is built, so this machine's clang++ answers the question.
  (cd "$S" && log ./configure "${DEPCONF[@]}" CXX=clang++-19 --enable-compiler-atomic-builtins)
  # Only the flavour BIND uses (urcu, which is urcu-memb), the data structures and what both
  # share: urcu-bp's registry wants mmap, which the guest has not.
  log make -C "$S/src" -j"$JOBS" liburcu-common.la liburcu.la liburcu-cds.la
  log make -C "$S/include" install
  install -D -m644 -t "$BD/lib" "$S"/src/.libs/liburcu-common.a "$S"/src/.libs/liburcu.a "$S"/src/.libs/liburcu-cds.a
  install -D -m644 -t "$BD/lib/pkgconfig" "$S"/src/liburcu.pc "$S"/src/liburcu-cds.pc
fi

STEP=libuv
if step libuv "$BD/lib/libuv.a"; then
  S="$(unpack libuv)"
  (cd "$S" && patch -p1 --quiet < "$N/patches/libuv-wasm.patch")
  (cd "$S" && for f in src/fs-poll.c src/idna.c src/inet.c src/random.c src/strscpy.c src/strtok.c \
       src/thread-common.c src/threadpool.c src/timer.c src/uv-common.c src/uv-data-getter-setters.c \
       src/version.c src/unix/async.c src/unix/core.c src/unix/dl.c src/unix/fs.c src/unix/getaddrinfo.c \
       src/unix/getnameinfo.c src/unix/loop-watcher.c src/unix/loop.c src/unix/pipe.c src/unix/poll.c \
       src/unix/process.c src/unix/random-devurandom.c src/unix/signal.c src/unix/stream.c src/unix/tcp.c \
       src/unix/thread.c src/unix/tty.c src/unix/udp.c src/unix/proctitle.c src/unix/linux.c \
       src/unix/procfs-exepath.c src/unix/random-getrandom.c src/unix/random-sysctl-linux.c; do
     "$CC" -O2 -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -D_GNU_SOURCE -D_POSIX_C_SOURCE=200112 \
       -Iinclude -Isrc -c "$f" -o "$(echo "${f%.c}" | tr / _).o" || exit 1
   done > "$B/$STEP.log" 2>&1) || { tail -30 "$B/$STEP.log"; echo "FAILED: $STEP" >&2; exit 1; }
  rm -f "$BD/lib/libuv.a"
  mkdir -p "$BD/lib/pkgconfig" "$BD/include"
  llvm-ar-19 rcs "$BD/lib/libuv.a" "$S"/*.o
  cp -r "$S/include/." "$BD/include/"
  version="$(sed -n 's/^AC_INIT(\[libuv\], \[\([0-9.]*\)\].*/\1/p' "$S/configure.ac")"
  printf '%s\n' "prefix=$BD" 'libdir=${prefix}/lib' 'includedir=${prefix}/include' '' 'Name: libuv' \
    'Description: multi-platform support library with a focus on asynchronous I/O.' "Version: $version" \
    'Libs: -L${libdir} -luv -lpthread' 'Cflags: -I${includedir}' > "$BD/lib/pkgconfig/libuv.pc"
fi

STEP=nghttp2  # the library only, for DNS over HTTPS
if step nghttp2 "$BD/lib/libnghttp2.a"; then
  S="$(unpack nghttp2)"
  (cd "$S" && log ./configure "${DEPCONF[@]}" --enable-lib-only --disable-python-bindings)
  log make -C "$S/lib" -j"$JOBS"
  log make -C "$S/lib" install
fi

STEP=bind-src
S="$B/$(basename "$(awk '$1 == "bind" { print $2 }' "$N/sources.lock")" .tar.xz)"
if step bind-src "$S/configure"; then
  S="$(unpack bind)"
  [[ -f "$N/patches/bind-wasm.patch" ]] && (cd "$S" && patch -p1 --quiet < "$N/patches/bind-wasm.patch")
  rm -f "$S/config.status"
fi

STEP=bind-configure
if step bind-configure "$S/config.status"; then
  (cd "$S" && log ./configure "${HOST[@]}" CC="$CC" AR=llvm-ar-19 RANLIB=llvm-ranlib-19 CC_FOR_BUILD=clang-19 \
     --prefix=/usr --sysconfdir=/etc --localstatedir=/var CFLAGS="-O2" LDFLAGS="$LINK_FLAGS" \
     --disable-shared --enable-static --without-pic --with-openssl="$DEPS" --enable-doh --with-libnghttp2 \
     --with-readline=libedit --without-jemalloc --without-lmdb --without-libxml2 --without-json-c \
     --without-zlib --without-gssapi --disable-geoip --without-maxminddb --without-cmocka \
     --disable-dnstap --without-libidn2 --disable-chroot LIBCAP_CFLAGS=" " LIBCAP_LIBS=" ")
  # libtool would hand wasm-ld the -rpath every link gets (wasm-ld has none)
  sed -i 's/^hardcode_libdir_flag_spec=.*/hardcode_libdir_flag_spec=""/' "$S/libtool"
fi

STEP=bind  # the libraries and the tools' objects; bind.keys.h (delv's trust anchors) is the top's
log make -C "$S" bind.keys.h
log make -C "$S/lib" -j"$JOBS"
for d in bin/dig bin/delv bin/nsupdate; do log make -C "$S/$d" -j"$JOBS"; done
log make -C "$S/bin/tools" -j"$JOBS" mdig

# One program (patches/bind-multicall.c): each tool's main() compiled again as bind_main_<tool>,
# the rest of its objects as make built them, and the libraries once.
STEP=bind-multicall
MC="$B/bind-multicall"
rm -rf "$MC"; mkdir -p "$MC"
mkvar() { printf 'show:\n\t@echo %s\n' "$2" | make -s -C "$S/$1" -f Makefile -f - show; }
dir_of() { case $1 in dig|host|nslookup) echo bin/dig ;; mdig) echo bin/tools ;; *) echo "bin/$1" ;; esac; }
for p in $PROGRAMS; do
  d="$(dir_of "$p")"
  # delv.c and dighost.c (dig's, host's and nslookup's) each define a global progname
  rename=(); [[ $p == delv ]] && rename=(-Dprogname=delv_progname)
  pcppflags="$(mkvar "$d" "\$(${p}_CPPFLAGS)")"
  [[ -n "${pcppflags// /}" ]] || pcppflags="$(mkvar "$d" '$(AM_CPPFLAGS)')"
  (cd "$S/$d" && log $(mkvar "$d" '$(CC) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES)') $pcppflags \
     $(mkvar "$d" '$(CPPFLAGS) $(AM_CFLAGS) $(CFLAGS)') -Wno-missing-prototypes "${rename[@]}" -Dmain="bind_main_$p" -c "$p.c" -o "$MC/$p.o")
done
log "$CC" -O2 -c "$N/patches/bind-multicall.c" -o "$MC/multicall.o"
# libisc's constructor (isc__initialize: memory, TLS, message digests, the main thread's RCU
# registration) is alone in its object, which nothing refers to: from the archive a static link
# leaves it out (and wasm-ld drops it even when -u pulls the object in), so the object itself is
# on the line.
log "$CC" -o "$MC/dig" "$MC"/*.o "$S/lib/isc/libisc_la-lib.o" "$S/bin/dig/.libs/libdighost.a" \
  "$S/lib/ns/.libs/libns.a" "$S/lib/isccfg/.libs/libisccfg.a" "$S/lib/dns/.libs/libdns.a" "$S/lib/isc/.libs/libisc.a" \
  $(pkg-config --static --libs libedit) -L"$BD/lib" -lnghttp2 -luv -lurcu -lurcu-cds -lurcu-common \
  -L"$DEPS/lib" -lssl -lcrypto $LINK_FLAGS
rm -f "$STAGE"/usr/bin/{dig,host,nslookup,delv,nsupdate,mdig}
install -D "$MC/dig" "$STAGE/usr/bin/dig"

# Without the DWARF sections (as the other tools have none), and the license texts of what the
# program carries, for scripts/build-engine.sh: BIND (MPL-2.0, and the notices of the code in it
# from elsewhere), libuv, liburcu (LGPL-2.1-or-later; some headers MIT or Boehm-GC), nghttp2.
# OpenSSL and libedit are python/deps' (their texts are there already).
llvm-strip-19 --strip-debug "$STAGE/usr/bin/dig"
L="$B/bind/licenses"
rm -rf "$L"; mkdir -p "$L"
cat "$S/LICENSE" - "$S/COPYRIGHT" <<< $'\n---- COPYRIGHT ----\n' > "$L/bind.MPL-2.0.txt"
UV="$(ls -d "$B"/libuv-v*/ | head -1)"; RCU="$(ls -d "$B"/userspace-rcu-*/ | head -1)"
cat "$UV/LICENSE" - "$UV/LICENSE-extra" <<< $'\n---- LICENSE-extra ----\n' > "$L/libuv.MIT.txt"
{ cat "$RCU/LICENSE.md"
  for f in LGPL-2.1-or-later MIT LicenseRef-Boehm-GC; do printf '\n---- %s ----\n' "$f"; cat "$RCU/LICENSES/$f.txt"; done
} > "$L/urcu.LGPL-2.1-or-later.txt"
cp "$(ls -d "$B"/nghttp2-*/ | head -1)/COPYING" "$L/nghttp2.MIT.txt"
ls -l "$STAGE/usr/bin/dig"
