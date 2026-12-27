#!/usr/bin/env bash
# Build busybox (tombl fork, NOMMU) for wasm32-linux with the wasm-cc wrapper.
# Config mirrors distro/distro/busybox/package.nix.
set -euo pipefail
U="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$U/src/busybox"; OUT="$U/out/busybox"
export PATH="$U/tools:$PATH"
LF="-Wl,--import-memory -Wl,--max-memory=4294967296 -Wl,--shared-memory -Wl,--export-table -Wl,-z,stack-size=8388608"
cd "$SRC"

# Our changes (patches/busybox-*.patch), applied to the pinned source: the files they touch go
# back to the checkout first (those they add are removed), so an edited patch applies again cleanly.
mapfile -t patched < <(sed -n 's#^+++ b/##p' "$U"/patches/busybox-*.patch | sort -u)
for f in "${patched[@]}"; do
  if git cat-file -e "HEAD:$f" 2>/dev/null; then git checkout -q HEAD -- "$f"; else rm -f "$f"; fi # a new file
done
for p in "$U"/patches/busybox-*.patch; do git apply "$p"; done

config() { # name value
  sed -i "/CONFIG_$1=/d;/CONFIG_$1 is not set/d" .config
  case $2 in y|n|[0-9]*) echo "CONFIG_$1=$2" >> .config ;; *) echo "CONFIG_$1=\"$2\"" >> .config ;; esac
}
if [[ "${1:-}" != "--no-config" ]]; then
  make CC="$U/bin/wasm-cc" HOSTCC=clang-19 defconfig >/dev/null
  config STATIC y; config NOMMU y; config STATIC_LIBGCC n
  config CROSS_COMPILER_PREFIX llvm-
  config EXTRA_CFLAGS "-I$U/kheaders/include"
  config EXTRA_LDLIBS c
  for k in MOUNT SWITCH_ROOT CHROOT HUSH HUSH_TICK CROND CRONTAB FTPD HTTPD IFDOWN IFUP NC SCRIPT START_STOP_DAEMON \
           TCPSVD TIME TS UDPSVD WGET; do config $k y; done
  config SH_IS_ASH n; config SH_IS_HUSH y; config SH_IS_NONE n
  config BASH_IS_ASH n; config BASH_IS_HUSH n; config BASH_IS_NONE y
  config FEATURE_FTPD_AUTHENTICATION n
  # date +%N / +%3N: scripts time things with `date +%s%N`; without it %N printed nothing.
  config FEATURE_DATE_NANO y
  # cp over a file writes into it, as GNU cp: its inode, mode and hard links stay (the non-POSIX
  # way unlinked it and made a new one).
  config FEATURE_NON_POSIX_CP n
  # Embedding applet scripts (mim, nologin) needs host bzip2, which this machine lacks.
  config FEATURE_SH_EMBEDDED_SCRIPTS n
  # The kernel has no module support. Also, LLD 19 miscompiles the call to filename2modname()
  # (defined with different signatures in modutils.c and modprobe-small.c): the stub for the
  # mismatch is wired to function 0, which V8 rejects. Drop the applets that need it.
  for k in INSMOD RMMOD LSMOD MODINFO MODPROBE DEPMOD MODPROBE_SMALL; do config $k n; done
  for k in BOOTCHARTD CONSPY DEVMEM FBSPLASH HDPARM HEXEDIT INETD NSENTER SWAPOFF SWAPON TC TELNETD \
           SENDMAIL REFORMIME MAKEMIME POPMAILDIR INIT LINUXRC RUNSV RUNSVDIR SVLOGD HWCLOCK RTCWAKE; do config $k n; done
  # Every script, not busybox's default of U+02FF and below: past that, output (the line editor's
  # echo, ls, less, …) showed "?" for each column, so Korean typed at the prompt read "??".
  # Wide (CJK) and zero-width (combining) characters count their real columns.
  config LAST_SUPPORTED_WCHAR 0
  config UNICODE_WIDE_WCHARS y
  config UNICODE_COMBINING_WCHARS y
  # `yes` dies of SIGPIPE when oldconfig stops reading; that must not trip pipefail.
  (set +o pipefail; yes "" | make CC="$U/bin/wasm-cc" HOSTCC=clang-19 oldconfig >/dev/null)
fi

make -j"$(nproc)" CC="$U/bin/wasm-cc" HOSTCC=clang-19 CFLAGS_busybox="$LF"
rm -rf "$OUT"; mkdir -p "$OUT"
make CC="$U/bin/wasm-cc" HOSTCC=clang-19 CFLAGS_busybox="$LF" CONFIG_PREFIX="$OUT" install >/dev/null
ls -l "$OUT/bin/busybox"
