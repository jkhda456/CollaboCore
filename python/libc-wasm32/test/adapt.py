"""Adapt libc's own libc-test (its build script) to wasm32-unknown-linux-musl as the guest has it.

    adapt.py LIBC_DIR

LIBC_DIR is a libc source tree (the GitHub tag's: crates.io's crate has no libc-test) with inject.py
applied. libc-test generates, from libc's Rust source, a C file that includes the platform's headers
and checks every type's size and alignment, every field's offset and type, every constant's value and
every function's signature against them, and a Rust test that compares; upstream's knows wasm32 Linux
only as WALI. Here, for tombl's ILP32 port (a target without "wali" in its name):

  * libc's cfgs as inject.py's build.rs sets them: musl 1.2 (64-bit time_t, no time64 redirects), b32
  * the kernel's headers, which the guest's sysroot has (libc-test leaves them out on wasm32)
  * LIBC_TEST_EXTRA_INCLUDE first on the include path (test.sh: a stand-in for asm/ptrace.h, which the
    sysroot has in the kernel's own, not the uapi, form), and every C error at once
  * the skips below, each one a difference that is not libc's: what the guest's C library leaves out
    on purpose, what the guest's kernel headers (older than libc's) have not yet, a padding field's
    name, and opaque types C returns by value differently (they only ever go by pointer)
"""
import os
import re
import sys

# The guest has no MMU: no fork (and no swap). (Its memory mappings are copies in the process's
# memory, userspace/patches/musl-wasm-mman.patch; shm_open and SysV shared memory are out of the
# C library and, by inject.py's rule 9, of the libc crate too: nothing to skip.)
ABSENT_FNS = ["daemon", "fork", "forkpty", "vfork", "swapon", "swapoff"]
ABSENT_CONSTS = ["KERN_REALROOTDEV", "VM_LAPTOP_MODE",
                 # newer than the guest's kernel headers
                 "AT_HWCAP3", "AT_HWCAP4"]
ABSENT_CONST_PREFIXES = []
ABSENT_FIELDS = [("statx", "stx_atomic_write_unit_min"), ("statx", "stx_atomic_write_unit_max"),
                 ("statx", "stx_atomic_write_segments_max"),  # newer than the guest's kernel headers
                 ("stat", "__pad1")]                            # musl calls it __pad (same type, place)
# struct { unsigned __attr; } in C, a byte array in libc: returned by value differently (only ever
# passed by pointer); af_alg_iv ends in a flexible array
BY_VALUE = ["pthread_mutexattr_t", "pthread_condattr_t", "pthread_barrierattr_t", "af_alg_iv"]


def main():
    root = sys.argv[1]
    path = os.path.join(root, "libc-test/build.rs")
    if not os.path.exists(path):
        path = os.path.join(root, "libc-test/build/main.rs")
    s = open(path).read()

    def sub(old, new):
        nonlocal s
        assert s.count(old) == 1, f"{path}: anchor not found once: {old[:70]!r}"
        s = s.replace(old, new)

    sub("fn ctest_cfg() -> ctest::TestGenerator {\n    let mut cfg = ctest::TestGenerator::new();\n",
        "fn ctest_cfg() -> ctest::TestGenerator {\n    let mut cfg = ctest::TestGenerator::new();\n"
        "    if let Ok(dir) = env::var(\"LIBC_TEST_EXTRA_INCLUDE\") {\n        cfg.include(dir);\n    }\n"
        "    cfg.flag(\"-ferror-limit=0\");\n")
    ours = '    let ours = wasm32 && !env::var("TARGET").unwrap().contains("wali"); // tombl\'s ILP32 musl port\n'
    if "musl_v1_2_3" in s:   # before 0.2.190
        m = re.search(r"\n    let musl_v1_2_3 = (.*);\n", s)
        assert m, f"{path}: no musl_v1_2_3"
        s = s.replace(m.group(0), "\n" + ours + f"    let musl_v1_2_3 = {m.group(1)} || (musl && ours);\n", 1)
        sub("    let b32 = arm || target.contains(\"hexagon\") || mips32 || ppc32 || x86_32;",
            "    let b32 = arm || target.contains(\"hexagon\") || mips32 || ppc32 || x86_32 || ours;")
    else:
        sub("    let time64 = env_flag(\"CARGO_CFG_LIBC_UNSTABLE_TIME64\");\n\n    let mut musl_v1_2",
            ours + "    let time64 = env_flag(\"CARGO_CFG_LIBC_UNSTABLE_TIME64\");\n\n    let mut musl_v1_2")
        sub("    if musl && (loongarch64 || hexagon || pauthtest/* || ohos */ || time64) {",
            "    if musl && (loongarch64 || hexagon || pauthtest/* || ohos */ || time64 || ours) {")
    sub("    if !wasm32 && !l4re {", "    if !(wasm32 && !ours) && !l4re {")

    q = lambda xs: ", ".join(f'"{x}"' for x in xs)
    qq = lambda xs: ", ".join(f'("{a}", "{b}")' for a, b in xs)
    skips = f'''    if ours {{
        let fns: &[&str] = &[{q(ABSENT_FNS)}];
        cfg.skip_fn(move |f| fns.contains(&f.ident()));
        let consts: &[&str] = &[{q(ABSENT_CONSTS)}];
        let prefixes: &[&str] = &[{q(ABSENT_CONST_PREFIXES)}];
        cfg.skip_const(move |c| consts.contains(&c.ident()) || prefixes.iter().any(|p| c.ident().starts_with(p)));
        let fields: &[(&str, &str)] = &[{qq(ABSENT_FIELDS)}];
        cfg.skip_struct_field(move |s, f| fields.contains(&(s.ident(), f.ident())));
        let by_value: &[&str] = &[{q(BY_VALUE)}];
        cfg.skip_roundtrip(move |name| by_value.contains(&name));
    }}

'''
    m = list(re.finditer(r'\n    ctest::generate_test\(&mut cfg, "\.\./src/lib\.rs", "ctest_output\.rs"\)\.unwrap\(\);\n\n    if !l4re \{\n        test_linux_like_apis', s))
    assert len(m) == 1, f"{path}: test_linux's generate_test not found once"
    s = s[:m[0].start() + 1] + skips + s[m[0].start() + 1:]
    open(path, "w").write(s)


if __name__ == "__main__":
    main()
