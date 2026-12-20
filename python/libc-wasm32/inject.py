"""Make a crates.io libc tree the guest's: wasm32-unknown-linux-musl as tombl/linux's ILP32 musl port.

    inject.py LIBC_DIR

crates.io's libc takes wasm32 musl for WALI (wasm32-wali-linux-musl: 64-bit long, b64 layouts, 32-bit
time_t unless a cfg asks), which is not this platform. This puts wasm32.rs (beside this file) in as the
arch module musl/b32/wasm32 and changes the few places of libc's own code that pick a layout by
architecture name, so that every type, constant and function matches the guest's musl headers —
python/libc-wasm32/test.sh checks that with libc's own libc-test. Each rule stops (an assertion) when
the code it changes is not there as expected, so a libc version that moved things fails here rather
than building wrong; rules marked "before 0.2.190" do nothing where upstream changed the code so that
it is right without them.

  1. musl/b32/wasm32/mod.rs: wasm32.rs
  2. musl/b32/mod.rs: wasm32 takes that module
  3. musl/mod.rs: wasm32 is a b32 arch, not b64
  4. build.rs: wasm32 is one of the arches that exist only with musl 1.2 (loongarch64, hexagon, ...):
     64-bit time_t (musl_v1_2_3 / musl_v1_2, musl32_time64), and no time64 symbol redirects
     (__clock_gettime64 ...), which the port's musl does not have: it was born with 64-bit time_t
  5. new/musl/sched.rs: sched_param's layout follows musl's _REDIR_TIME64 (musl_redir_time64), not
     64-bit time_t (musl32_time64) — they differ on the 32-bit arches born with musl 1.2
  6. linux/mod.rs: pthread_mutex_t, pthread_rwlock_t, pthread_barrier_t are 4-aligned on wasm32, as on
     the 32-bit arches listed with hexagon (two lists for each of the three)
  7. linux/arch/generic/mod.rs (before 0.2.190): the time64 socket options (SO_RCVTIMEO 66,
     SO_TIMESTAMP 63, ...) on wasm32 too; libc chose them for arm and x86 by name
  8. unix/mod.rs: timespec without its private padding field on wasm32 (tv_sec, tv_nsec only), so
     that code building one as a struct literal (`libc::timespec { tv_sec, tv_nsec }`, as on 64-bit
     Linux: caio, ...) compiles. The layout stays musl's: time_t is 8-aligned here, so the struct is
     16 bytes with tv_nsec at 8 and the 4 bytes after it trailing padding, which the kernel drops
     ("In 32-bit mode, this drops the padding", get_timespec64)
  9. linux/mod.rs, linux_like/linux_l4re_shared.rs: no shm_open, shm_unlink, shmget, shmat, shmdt,
     shmctl on wasm32, as the guest's C library has none (userspace/patches/musl-wasm-mman.patch:
     memory shared between processes cannot exist there, a process being a memory of its own), so
     that Rust code asking for them stops at compile time, as C code does, not at the link
"""
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def edit(root, rel, change):
    path = os.path.join(root, rel)
    with open(path) as f:
        text = f.read()
    new = change(text)
    if new != text:
        with open(path, "w") as f:
            f.write(new)


def arch_module(root):
    musl = os.path.join(root, "src/unix/linux_like/linux/musl")
    os.makedirs(os.path.join(musl, "b32/wasm32"), exist_ok=True)
    shutil.copyfile(os.path.join(HERE, "wasm32.rs"), os.path.join(musl, "b32/wasm32/mod.rs"))


def b32_selects(text):
    if 'target_arch = "wasm32"' in text:
        return text
    text, n = re.subn(r'(\n(\s*)\} else \{\n\s*// Unknown target_arch)',
                      r'\n\2} else if #[cfg(any(target_arch = "wasm32"))] {\n\2    mod wasm32;\n\2    pub use self::wasm32::*;\1',
                      text, count=1)
    assert n == 1, "musl/b32/mod.rs: no arch chain ending in `// Unknown target_arch`"
    return text


def musl_b32_not_b64(text):
    text = re.sub(r'\n\s*// musl-linux ABI for wasm32 follows b64 convention', '', text)
    b64 = text.index("mod b64;")
    start = text.rindex("#[cfg(any(", 0, b64)
    text = text[:start] + re.sub(r'\n\s*target_arch = "wasm32",?', '', text[start:b64]) + text[b64:]
    b32 = text.index("mod b32;")
    start = text.rindex("#[cfg(any(", 0, b32)
    end = text.index("))]", start)
    if '"wasm32"' not in text[start:end]:
        block = text[start:end].rstrip().rstrip(",") + ',\n        target_arch = "wasm32"\n    '
        text = text[:start] + block + text[end:]
    return text


def build_rs(text):
    if 'target_arch == "wasm32"' in text:
        return text
    text, n = re.subn(r'target_arch == "loongarch64"', 'target_arch == "loongarch64"\n        || target_arch == "wasm32"', text, count=1)
    assert n == 1, "build.rs: no list of the arches that exist only with recent musl"
    return text


def sched_param(text):
    n = text.count("#[cfg(musl32_time64)]") + text.count("#[cfg(not(musl32_time64))]")
    assert n == 2, f"new/musl/sched.rs: {n} musl32_time64 cfgs, not sched_param's two"
    return text.replace("#[cfg(musl32_time64)]", "#[cfg(musl_redir_time64)]").replace(
        "#[cfg(not(musl32_time64))]", "#[cfg(not(musl_redir_time64))]")


def pthread_alignment(text):
    if 'target_arch = "wasm32"' in text:
        return text
    entries = re.findall(r'\n(\s*)target_arch = "hexagon",\n', text)
    assert len(entries) == 6, f"linux/mod.rs: {len(entries)} hexagon entries, not the 6 of the pthread alignments"
    return re.sub(r'\n(\s*)target_arch = "hexagon",\n', r'\n\1target_arch = "hexagon",\n\1target_arch = "wasm32",\n', text)


def socket_options(text):
    old = ('        any(target_arch = "arm", target_arch = "x86"),\n'
           '        any(target_env = "musl", target_env = "ohos")')
    return text.replace(old, '        any(target_arch = "arm", target_arch = "x86", target_arch = "wasm32"),\n'
                             '        any(target_env = "musl", target_env = "ohos")', 1)


def timespec_padding(text):
    start = text.index("pub struct timespec {")
    end = text.index("}", start)
    body = text[start:end]
    if 'not(target_arch = "wasm32")' in body:
        return text
    pad = re.compile(r'#\[cfg\(all\(musl32_time64, target_endian = "little"\)\)\](\s*)__pad0: Padding<u32>,')
    assert len(pad.findall(body)) == 1, "unix/mod.rs: timespec has no little-endian musl32_time64 __pad0"
    body = pad.sub(r'#[cfg(all(musl32_time64, target_endian = "little", not(target_arch = "wasm32")))]\1__pad0: Padding<u32>,', body)
    return text[:start] + body + text[end:]


WASM_OFF = '#[cfg(not(target_arch = "wasm32"))]'


def without_on_wasm(names, where):
    def change(text):
        for name in names:
            found = list(re.finditer(r'\n([ \t]*)((?:#\[[^\n]*\]\n[ \t]*)*)pub fn ' + name + r'\(', text))
            assert len(found) == 1, f"{where}: {len(found)} declarations of {name}, not one"
            m = found[0]
            if WASM_OFF in m.group(2):
                continue
            indent = m.group(1)
            text = (text[:m.start()] + "\n" + indent + WASM_OFF + "\n" + indent + m.group(2) + "pub fn " + name + "("
                    + text[m.end():])
        return text
    return change


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    arch_module(root)
    edit(root, "src/unix/linux_like/linux/musl/b32/mod.rs", b32_selects)
    edit(root, "src/unix/linux_like/linux/musl/mod.rs", musl_b32_not_b64)
    edit(root, "build.rs", build_rs)
    edit(root, "src/new/musl/sched.rs", sched_param)
    edit(root, "src/unix/linux_like/linux/mod.rs", pthread_alignment)
    edit(root, "src/unix/linux_like/linux/arch/generic/mod.rs", socket_options)
    edit(root, "src/unix/mod.rs", timespec_padding)
    edit(root, "src/unix/linux_like/linux/mod.rs", without_on_wasm(["shm_open", "shm_unlink"], "linux/mod.rs"))
    edit(root, "src/unix/linux_like/linux_l4re_shared.rs",
         without_on_wasm(["shmget", "shmat", "shmdt", "shmctl"], "linux_l4re_shared.rs"))


if __name__ == "__main__":
    main()
