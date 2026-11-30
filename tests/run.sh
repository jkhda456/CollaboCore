#!/usr/bin/env bash
# All automated checks, no browser needed.
#   tests/run.sh           unit tests (host modules, web panels) + web import graph
#   tests/run.sh --boot    + guest boots: networking, workspace, Python (a few minutes)
#   tests/run.sh --all     + the desktop runtime (stdio protocol, screen and vi in a terminal, GUI
#                            programs, the Rust tools of tools.cpio in the guest) and the
#                            Dart package
# Needs a built tree (python3 build.py). Run through it: python3 build.py test [--boot|--all].
set -euo pipefail
T="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$T")"
export PATH="$ROOT/.tools/node/bin:$PATH"

echo "== import graph"; node "$T/check-release.mjs"

echo "== unit tests (bare imports resolved by the page's import map)"
if [[ ! -d "$T/node_modules/jsdom" || ! -d "$T/node_modules/fake-indexeddb" ]]; then
  (cd "$T" && echo '{"private":true,"type":"module"}' > package.json && npm install --silent jsdom fake-indexeddb)
fi
log="$(mktemp)"
if ! (cd "$ROOT" && node --import "$T/importmap-register.mjs" --test "$T"/*.test.mjs >"$log" 2>&1); then
  grep -E "^✖|Error|expected|actual" "$log" | head -30; echo "FAIL: unit tests"; exit 1
fi
grep -E "^ℹ (tests|pass|fail)" "$log"

echo "== engine unit tests (command line, network policy, request parsing)"
bash "$ROOT/engine/build.sh" --tests | grep -E "^test result:" || { echo "FAIL: engine unit tests"; exit 1; }

echo "== NodeFS with Windows' open-flag constants (emulated)"
(cd "$ROOT" && node --import "$T/win-fs-register.mjs" --test "$T/nodefs-windows.emul.mjs" 2>&1 | grep -E "^ℹ (pass|fail)")
(cd "$ROOT" && node --import "$T/win-fs-register.mjs" --test "$T/nodefs-windows.emul.mjs" >/dev/null 2>&1) || { echo "FAIL: NodeFS windows flags"; exit 1; }

MODE="${1:-}"
if [[ "$MODE" == "--boot" || "$MODE" == "--all" ]]; then
  echo "== guest boot: shell + HTTP through the host callback (mock)"
  out="$(NET=mock bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" \
    "wget -qO- --header 'x-test: 1' --post-data 'ping' http://api.example.test/v1/x")"
  grep -q "^\[host-fetch\] POST https://api.example.test/v1/x" <<<"$out" || { echo "$out" | tail -20; echo "FAIL: host did not see the request"; exit 1; }
  grep -q "mock response for https://api.example.test/v1/x" <<<"$out" || { echo "FAIL: guest did not get the response"; exit 1; }
  echo "guest -> host -> guest round trip ok (network device path)"

  echo "== guest boot: hfetch over vsock (request-level API, fake fetch)"
  out="$(API=mock bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" \
    "hfetch -d '{\"a\":1}' -H 'content-type: application/json' -H 'x-api-key: K' https://mock.test/v1/messages" \
    "hfetch -H 'cookie: x' https://mock.test/echo; echo rc=\$?" \
    "hfetch -f https://mock.test/status/404; echo rc=\$?" \
    "hfetch https://mock.test/big | wc -c")"
  grep -q '"x-api-key":"K"' <<<"$out" || { echo "$out" | tail -25; echo "FAIL: allowed headers/body did not reach fetch"; exit 1; }
  grep -q 'header-not-allowed: request header "cookie" is not allowed' <<<"$out" || { echo "FAIL: cookie was not refused"; exit 1; }
  grep -q '^rc=2' <<<"$out" || { echo "FAIL: refused request should exit 2"; exit 1; }
  grep -q '^rc=22' <<<"$out" || { echo "FAIL: -f on 404 should exit 22"; exit 1; }
  grep -q '^204800' <<<"$out" || { echo "FAIL: 200KB body not received intact"; exit 1; }
  echo "hfetch request-level API ok"

  echo "== guest boot: sbrk to the end of the 4 GiB memory (musl brk); futexes of two processes"
  progs="$(mktemp -d)"
  for p in brk-4gib futex-procs; do
    "$ROOT/userspace/bin/wasm-cc" -O2 -Wl,--import-memory -Wl,--max-memory=4294967296 -Wl,--shared-memory \
      -Wl,--export-table "$T/$p.c" -o "$progs/$p.wasm"
  done
  python3 "$ROOT/userspace/mkinitramfs.py" --overlay -o "$progs/progs.cpio" \
    --file "usr/bin/brk-4gib=$progs/brk-4gib.wasm" --file "usr/bin/futex-procs=$progs/futex-procs.wasm" >/dev/null 2>&1
  out="$(EXTRA_CPIO="$progs/progs.cpio" bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" \
    "brk-4gib; echo brk-rc=\$?" "futex-procs wait & sleep 1; futex-procs wake; wait" | tr -d '\r')"
  grep -q '^brk-rc=0' <<<"$out" || { grep -E "^brk-" <<<"$out"; echo "FAIL: sbrk did not reach the end of 4 GiB"; exit 1; }
  grep -E "^brk-pages" <<<"$out"
  grep -q '^futex-woke=0' <<<"$out" && grep -q '^futex-wait=timeout' <<<"$out" ||
    { grep -E "^futex-" <<<"$out"; echo "FAIL: a futex wake reached another process (addons/mod/0008)"; exit 1; }
  echo "futex wake stays in its process"

  echo "== guest boot: a program's trap ends it with SIGSEGV, a thread's ends its whole process; the machine goes on"
  python3 "$T/test_traps.py" >"$progs/traps.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/traps.txt" | head -40; echo "FAIL: guest traps (addons/mod/0009, 0010)"; exit 1; }
  tail -1 "$progs/traps.txt"

  echo "== guest boot: a loop without syscalls is preempted: SIGKILL/SIGTERM end it, SIGALRM reaches it (the engine's tick)"
  python3 "$T/test_preempt.py" >"$progs/preempt.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/preempt.txt" | head -40; echo "FAIL: preemption (kernel/patches/user-interrupt.patch, engine/src/user.rs on_epoch)"; exit 1; }
  tail -1 "$progs/preempt.txt"

  echo "== guest boot: the host stopping the machine (SIGSTOP, a laptop's sleep) is no RCU stall; a cpu held for good still is"
  python3 "$T/test_host_pause.py" >"$progs/host-pause.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/host-pause.txt" | head -40; echo "FAIL: host pause (kernel/patches/wasm-watchdog-host-pause.patch)"; exit 1; }
  tail -1 "$progs/host-pause.txt"

  echo "== guest boot: with memory full of page cache in single pages, 256 KiB allocations reclaim instead of the OOM killer; exec still works"
  python3 "$T/test_high_order_alloc.py" >"$progs/high-order.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/high-order.txt" | head -40; echo "FAIL: high-order allocations (kernel/patches/nommu-high-order-alloc.patch)"; exit 1; }
  tail -1 "$progs/high-order.txt"

  echo "== guest boot: tmpfs and the root share a limit (half of RAM), size= limits a mount; past it ENOSPC, not out of memory"
  python3 "$T/test_tmpfs_limit.py" >"$progs/tmpfs-limit.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/tmpfs-limit.txt" | head -40; echo "FAIL: tmpfs limits (kernel/patches/tmpfs-size-limit.patch)"; exit 1; }
  tail -1 "$progs/tmpfs-limit.txt"

  echo "== guest boot: dlopen of a shared library (functions, data, TLS, threads, setjmp)"
  python3 "$T/test_dlopen.py" >"$progs/dlopen.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/dlopen.txt" | head -40; echo "FAIL: dlopen (addons/mod/0019, 0020)"; exit 1; }
  tail -1 "$progs/dlopen.txt"

  echo "== guest boot: the boot images served by the engine and laid over the initramfs (the unpacked tree, what changes them)"
  python3 "$T/test_images.py" >"$progs/images.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/images.txt" | head -40; echo "FAIL: served boot images (engine/src/image_fs.rs, userspace/rootfs/init.c, kernel/patches/ramfs-xattr.patch)"; exit 1; }
  tail -1 "$progs/images.txt"

  echo "== engine logs: network log, command log (every exec in the guest), line limit, size limit, rotation"
  python3 "$T/test_logs.py" >"$progs/logs.txt" 2>&1 || { grep -A2 "^FAIL" "$progs/logs.txt"; echo "FAIL: engine logs"; exit 1; }
  tail -1 "$progs/logs.txt"

  echo "== network policy: privateNetworks by address, name and redirect; loopback by address; redirects checked hop by hop, secrets per host"
  python3 "$T/test_network_policy.py" >"$progs/network-policy.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/network-policy.txt" | head -40; echo "FAIL: network policy (engine/src/http.rs, net.rs)"; exit 1; }
  tail -1 "$progs/network-policy.txt"

  echo "== VPN: the guest's network through WireGuard (against wireguard-go), its DNS, the policy still deciding, nothing around it"
  python3 "$T/test_vpn.py" >"$progs/vpn.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/vpn.txt" | head -40; echo "FAIL: VPN (engine/src/vpn/, egress.rs)"; exit 1; }
  tail -1 "$progs/vpn.txt"

  echo "== guest boot: /work (virtiofs) exported as a zip, checked with Python's zipfile"
  zip="$(mktemp -d)/work.zip"
  WORK=1 WORK_OUT="$zip" bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" \
    "echo hello > a.txt && mkdir -p src/deep && echo 'int main(){}' > src/deep/main.c && chmod 755 src/deep/main.c" \
    "cp /bin/busybox bb; ln -s src/deep/main.c link; mv a.txt b.txt; echo again >> b.txt" \
    "dd if=/dev/zero of=zeros bs=1024 count=2048 2>/dev/null" >/dev/null
  python3 "$T/verify-work-zip.py" "$zip" "$ROOT/userspace/out/busybox/bin/busybox"

  echo "== guest boot: the workspace survives a reload (saved zip -> next boot)"
  state="$(mktemp -d)/state.zip"
  WORK=1 WORK_STATE="$state" WORK_OUT=/dev/null bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" \
    "mkdir -p proj && echo 'saved in visit one' > proj/note.txt" >/dev/null
  out="$(WORK=1 WORK_STATE="$state" WORK_OUT=/dev/null bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" "cat /work/proj/note.txt")"
  grep -q '^saved in visit one$' <<<"${out//$'\r'/}" || { echo "$out" | tail -15; echo "FAIL: workspace was not restored"; exit 1; }
  echo "restored after reload ok"

  echo "== guest boot: a full workspace refuses writes with ENOSPC and stays within its limit"
  out="$(WORK=1 WORK_MAX_BYTES=1000000 WORK_OUT=/dev/null bash "$ROOT/userspace/test-boot.sh" "$ROOT/userspace/out/initramfs.cpio" \
    "dd if=/dev/zero of=big bs=1024 count=2048 2>&1 | head -1")"
  grep -q "No space left on device" <<<"$out" || { echo "$out" | tail -15; echo "FAIL: no ENOSPC"; exit 1; }
  echo "capacity limit ok"

  if [[ -f "$ROOT/python/out/python.cpio" && -f "$ROOT/python/out/test.cpio" ]]; then
    PYCPIO="$ROOT/python/out/python.cpio:$ROOT/python/out/test.cpio"
    echo "== guest boot: CPython 3.13 stdlib smoke test (files, zlib, subprocess, threads, sockets, asyncio, memory, /work)"
    out="$(WORK=1 WORK_OUT=/dev/null EXTRA_CPIO="$PYCPIO" TEST_TIMEOUT_MS=400000 bash "$ROOT/userspace/test-boot.sh" \
      "$ROOT/userspace/out/initramfs.cpio" "ifconfig lo 127.0.0.1 up; python3 /usr/share/tests/smoke.py; echo smoke-rc=\$?" | tr -d '\r')"
    echo "$out" | grep -E "^(FAIL|SMOKE:|  FAILED)"
    grep -q "^smoke-rc=0" <<<"$out" || { echo "$out" | tail -25; echo "FAIL: python smoke test"; exit 1; }

    echo "== guest boot: the standard library's extension modules, pydantic/jiter (Rust, built in), openai"
    out="$(WORK=1 WORK_OUT=/dev/null EXTRA_CPIO="$PYCPIO" TEST_TIMEOUT_MS=600000 bash "$ROOT/userspace/test-boot.sh" \
      "$ROOT/userspace/out/initramfs.cpio" "python3 /usr/share/tests/stdlib.py; echo stdlib-rc=\$?" | tr -d '\r')"
    echo "$out" | grep -E "^(FAIL|STDLIB:)"
    grep -q "^stdlib-rc=0" <<<"$out" || { echo "$out" | tail -25; echo "FAIL: python stdlib tests"; exit 1; }

    echo "== guest boot: python 'collabo_core' client against the host request bridge (fake fetch)"
    out="$(API=mock EXTRA_CPIO="$PYCPIO" TEST_TIMEOUT_MS=300000 bash "$ROOT/userspace/test-boot.sh" \
      "$ROOT/userspace/out/initramfs.cpio" "python3 /usr/share/tests/hostapi.py; echo hostapi-rc=\$?" | tr -d '\r')"
    echo "$out" | grep -E "^(FAIL|HOSTAPI:)"
    grep -q "^hostapi-rc=0" <<<"$out" || { echo "$out" | tail -25; echo "FAIL: collabo_core tests"; exit 1; }

    echo "== guest boot: an extension module's functions called through pointers of other types (METH_NOARGS with only self, getters without closure)"
    python3 "$T/test_pyext_calls.py" >"$progs/pyext-calls.txt" 2>&1 || { grep -A3 "^FAIL" "$progs/pyext-calls.txt" | head -40; echo "FAIL: extension calls (python/patches/cpython-call-trampoline.patch, engine/src/dylink.rs params)"; exit 1; }
    tail -1 "$progs/pyext-calls.txt"
  else
    echo "(python not built: skipping the Python guest tests; run: python3 build.py python)"
  fi
fi
if [[ "$MODE" == "--all" ]]; then
  echo "== desktop runtime: stdio protocol end to end (dist/runtime)"
  log="$(mktemp)"
  if ! node --test --test-concurrency=1 --test-timeout=240000 "$T/runtime.e2e.mjs" >"$log" 2>&1; then
    grep -E "^✖|Error|expected|actual" "$log" | head -30; echo "FAIL: runtime tests"; exit 1
  fi
  grep -E "^ℹ (tests|pass|fail)" "$log"

  echo "== screen in a terminal (dist/runtime in a pseudo-terminal, as a person types)"
  runtime="$(ls -d "$ROOT"/dist/runtime/collabo-core-*/ | head -1)"
  if ! COLLABO_RUNTIME="$runtime" python3 "$ROOT/tools/tests/test_screen.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: screen"; exit 1
  fi
  tail -1 "$log"

  echo "== vi with Korean (UTF-8) text in a terminal (busybox vi, patches/busybox-vi-utf8.patch)"
  if ! COLLABO_RUNTIME="$runtime" python3 "$T/test_vi_utf8.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: vi"; exit 1
  fi
  tail -1 "$log"

  echo "== busybox for builds: diff -c/-C as GNU diff prints it, scripts without #! (patches/busybox-diff-context.patch, busybox-exec-script.patch)"
  if ! COLLABO_RUNTIME="$runtime" python3 "$T/test_busybox_tools.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: busybox tools"; exit 1
  fi
  tail -1 "$log"

  echo "== SQLite: the sqlite3 shell (also in a terminal) and Python's sqlite3, in the guest"
  if ! COLLABO_RUNTIME="$runtime" python3 "$ROOT/tools/tests/test_sqlite.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: sqlite"; exit 1
  fi
  tail -1 "$log"

  echo "== file(1): types, --mime, -z (in-process and through zstd), in the guest"
  if ! COLLABO_RUNTIME="$runtime" python3 "$ROOT/tools/tests/test_file.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: file"; exit 1
  fi
  tail -1 "$log"

  echo "== Subversion: file://, svn:// (svnserve), svn+ssh://, hooks, dump/load, vi in a terminal"
  if ! COLLABO_RUNTIME="$runtime" python3 "$ROOT/tools/tests/test_svn.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: svn"; exit 1
  fi
  tail -1 "$log"

  echo "== smbclient: SMB1 to SMB3.11, signing, encryption, share lists, tar, Korean names, a terminal (a Samba server on loopback)"
  if ! COLLABO_RUNTIME="$runtime" python3 "$ROOT/tools/tests/test_smbclient.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: smbclient"; exit 1
  fi
  tail -1 "$log"

  echo "== rg, column, scp, zip, perl: what agents reach for (perl's children without fork), in the guest"
  if ! COLLABO_RUNTIME="$runtime" python3 "$ROOT/tools/tests/test_agent_tools.py" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: agent tools"; exit 1
  fi
  tail -1 "$log"

  echo "== GUI programs: the display, input, screenshots (tools/gui, in the guest)"
  if ! python3 "$ROOT/tools/gui/tests/test_gui.py" guest "$runtime" >"$log" 2>&1; then
    grep -A3 "^FAIL" "$log" | head -30; echo "FAIL: gui"; exit 1
  fi
  tail -1 "$log"

  echo "== tools.cpio's Rust tools and openssl in the guest (xz, zstd, 7z, jq, git-lfs)"
  if ! bash "$ROOT/tools/rust/tests/test_guest.sh" "$runtime" >"$log" 2>&1; then
    grep -A12 "^FAIL" "$log" | head -40; echo "FAIL: rust tools in the guest"; exit 1
  fi
  tail -1 "$log"

  echo "== Dart package (dart/collabo_core) against the runtime"
  DART="$ROOT/.tools/dart-sdk/bin/dart"
  [[ -x "$DART" ]] || { echo "no Dart SDK in .tools/dart-sdk (see scripts/bootstrap-tools.sh DART=1)"; exit 1; }
  (cd "$ROOT/dart/collabo_core" && "$DART" pub get >/dev/null && "$DART" analyze >/dev/null \
    && COLLABO_CORE_RUNTIME="$ROOT/dist/runtime" "$DART" test --concurrency=1 --timeout=5m 2>&1 | tail -1)
  (cd "$ROOT/dart/collabo_core" && COLLABO_CORE_RUNTIME="$ROOT/dist/runtime" "$DART" test --concurrency=1 --timeout=5m >/dev/null 2>&1) \
    || { echo "FAIL: dart tests"; exit 1; }

  echo "== Flutter demo app (flutter/collabo_core_demo): analyze + a real sandbox inside the Flutter engine"
  FLUTTER="$ROOT/.tools/flutter/bin/flutter"
  if [[ -x "$FLUTTER" ]]; then
    (cd "$ROOT/flutter/collabo_core_demo" && "$FLUTTER" pub get >/dev/null && "$FLUTTER" analyze >/dev/null \
      && COLLABO_CORE_RUNTIME="$ROOT/dist/runtime" "$FLUTTER" test 2>&1 | tail -1) | grep -q "All tests passed" \
      || { echo "FAIL: flutter demo"; exit 1; }
    echo "flutter demo ok"
  else
    echo "(no Flutter SDK in .tools/flutter: skipped)"
  fi
fi
echo "all checks passed"
