# libc-wasm32: the `libc` crate for the guest

Rust reaches the C library through the `libc` crate, which spells out every type, structure,
constant and function of each platform by hand. crates.io's `libc` knows `wasm32` + Linux + musl
only as WALI (`wasm32-wali-linux-musl`: a 64-bit `long`, b64 layouts, a 32-bit `time_t` unless a cfg
asks), which is not the guest: tombl/linux's wasm32 port with its musl 1.2.5 (`userspace/build.sh`),
ILP32, with a 64-bit `time_t` from the start. Built with crates.io's `libc` as it is, a Rust program
here has a 4-byte `time_t`, a 76-byte `sigaction` (musl's is 140), and 103 other differences libc-test
finds; such a crate compiles and runs, and passes a `time_t` or fills a `stat` wrong. Before
0.2.171 crates.io's `libc` does not compile for this target at all.

This folder makes crates.io's `libc` the guest's:

| | |
|---|---|
| `wasm32.rs` | the platform's arch module (`musl/b32/wasm32`): its types, structures, constants and system calls. From tombl/libc `fc8cc62` (the fork the toolchain used until 2026-12, on libc 0.2.186), with `ipc_perm` and `msqid_ds` as musl's generic `bits/ipc.h` and `bits/msg.h` have them |
| `inject.py LIBC_DIR` | puts it in a libc tree and changes the places of libc's own code that pick a layout by architecture name (its docstring lists the eight rules: b32 not b64, musl 1.2 without time64 symbol redirects, `sched_param`, the pthread types' alignment, the time64 socket options, `timespec` without a private padding field; the ninth, no `shm_open` nor SysV shared memory, went on 2026-12-21 when the guest got them). Each rule stops when the code it changes is not where it expects |
| `test.sh` | libc's own libc-test (from the libc GitHub tag of the same version) for this target: ~9,000 checks of every type's size and alignment, every field's offset and type, every constant's value and every function's signature, against the guest's headers (`userspace/sysroot`), run in the guest |
| `test/adapt.py` | libc-test's build script for this target, with the skips: what the guest's C library leaves out on purpose (no MMU: memory mappings, `fork`, `mlock`, swap), what its kernel headers have not yet (`AT_HWCAP3/4`, `statx`'s atomic-write fields), `stat.__pad1` (musl's `__pad`), and four opaque types C returns by value differently (they only ever go by pointer) |

`python/build-rust-toolchain.sh` takes crates.io's `libc` `LIBC_VERSION` (0.2.191, by sha256),
applies `inject.py` into `.tools/rust-wasm/libc` (`.collabo-libc` says what it is), and builds the
guest's std with it. A change to `wasm32.rs` or `inject.py` rebuilds std (its stamp has their hash).

Every Rust build for the guest takes that `libc` in place of crates.io's with cargo's **`paths`
override** (`--config 'paths=["…/.tools/rust-wasm/libc"]'`): unlike a `[patch]`, which takes only
where the lock file names the same version (and is otherwise unused, with a warning), it replaces
`libc` by name, whatever version a lock file or a requirement names, and leaves the lock file as it
is (`--locked` builds pass). One `libc` for everything: it must be at least as new as any crate needs.
Where it is used, the build checks that the graph's `libc` is that one (`python/build-native.sh`;
`addons/python-extension/tools/lib.sh` `RUST_LIBC`, `rust_libc_check`; the add-ons' programs with
`python/rust-guest.sh` `GUEST_LIBC`, `guest_libc_check`: agent, c-sh, c-docu, typst).

    bash python/build-rust-toolchain.sh   # .tools/rust-wasm/libc, and std with it
    bash python/libc-wasm32/test.sh       # PASSED 9079 tests (libc 0.2.191)

A new `LIBC_VERSION`: its crate's sha256 in `build-rust-toolchain.sh`, its tag archive's in
`test.sh`, and `test.sh` passing; `inject.py` stops where a rule no longer fits.

Three of the rules fix what libc gets wrong for every 32-bit musl arch born with musl 1.2 (riscv32
and hexagon too, which upstream lists by name): `sched_param` follows `_REDIR_TIME64` in musl's
header, not 64-bit `time_t`; the pthread types' alignment lists; and, before 0.2.190, the time64
socket options (`SO_RCVTIMEO` 66: with the old 20, `set_read_timeout` of 300 ms in the guest was
no timeout at all, and 1.5 s was 1 s).
