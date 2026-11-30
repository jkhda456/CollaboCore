# rsync 3.5.2 → Rust: work notes

Source: `~/workspace/original/rsync-3.5.2` (reference build with its test helpers:
`tools/build/ref/rsync-3.5.2`, built with `CC=clang-19 ./configure --disable-md2man
--disable-xxhash --disable-zstd --disable-lz4 --disable-openssl --disable-idn`;
`python3 runtests.py -j4 --race-timeout 2` there: 266 pass, 4 fail, 106 skip).

## Design

- One `Rs` struct (src/rs.rs) holds what rsync keeps in C globals; each C file's statics
  are a sub-state (`io: IoState`, `fs: FsState`, ...).  Functions are `impl Rs` methods in
  the module named after the C file.
- No fork in the guest: a fork is `Rs::fork_state()` (a clone with its own signal pipe and
  dup'ed descriptors) run on a new thread.  The receiver/generator split of do_recv() and a
  local transfer's server side use this.  The daemon runs each connection as a new process
  (inetd mode), because chroot/setuid are process-wide.
- Working directory: per pseudo-process dirfd (`fs.cwd_fd`); every relative path goes
  through the *at() wrappers in syscall.rs (`AT_FDCWD` means "our cwd", see `fdr()`).
  The real process cwd is never changed, except by the daemon's chroot()s (to "/" inside
  the new root, before any pseudo-process exists).
- exit_cleanup() is `Err(Exit)` propagated with `?` to the top of the pseudo-process, which
  runs the cleanup (cleanup.rs).  Where C exits inside rprintf() (message write failure),
  the exit is recorded (`set_pending_exit`) and returned by the next fallible call.
- Strings are bytes (`Bytes = Vec<u8>`); `bfmt!` formats with `Bs(&bytes)` arguments
  passed through raw (widths count bytes, as C's printf does).
- Error locations ("at main.c(1234)") are this port's file/line (`xc!`, `bail!`).

## Fork stand-ins in the daemon (clientserver.rs, socket.rs)

chroot, setuid and the environment are process-wide, so the daemon's forks are processes:

- a connection is its own process: inetd mode, or the listener's accept loop starting our
  binary again (`/proc/self/exe`, else argv[0] by PATH) with the socket on stdin and
  `RSYNC_INTERNAL_DAEMON_CHILD=1`; stdout/stderr stay the listener's, as after fork();
- becoming a daemon starts our binary again in a new session with
  `RSYNC_INTERNAL_DAEMON_DETACHED=1` (it makes the pid file, then stdio to /dev/null);
- "early exec", "pre-xfer exec" and the "name converter" are started where C forks them
  (before chroot/setuid) as `rsync --rsync-internal-pre-exec CMD`: the forked child's
  part (request and args from the pipe into RSYNC_REQUEST/RSYNC_ARG#, then the command);
- "post-xfer exec" is `rsync --rsync-internal-post-xfer 0|1 CMD`, started at the fork
  point; the daemon writes its exit status to it as the process ends (main()).  A daemon
  killed by a signal writes nothing: RSYNC_RAW_STATUS and RSYNC_EXIT_STATUS are then -1;
- sock_exec() ($RSYNC_CONNECT_PROG) spawns the shell on one end of socketpair_tcp().

## Status

Every C file is ported (acls.rs is the no-ACL build, as the reference build).

Testsuite, host build, 2026-11-29 (the reference build: 266 pass, 4 fail, 106 skip):

- `runtests.py -j4 --race-timeout 2 --rsync-bin <port>`: 267 pass, 5 fail, 104 skip.  Four
  failures are the reference's own (this environment): fake-super-backup-fifo-regression,
  hardlinks-emlink-recovery, link-dest-symlink-enotsup, partial-protected-regular-retry-linux.
  The fifth, rrsync-receiver-file-arg, timed out once while the VM froze under load; it passes
  alone and under -j4 otherwise.  append-shortsum and daemon-auth-digest-floor run here
  (xxhash/sha1 built in) where the reference skips them.
- `--use-tcp --daemon-tests-only` (a real listener, the accept loop): 129 pass, 39 skip (the
  reference: 128 pass, 40 skip; the same daemon-auth-digest-floor difference).

Guest: in tools.cpio (tools/rust/build.sh BINS); tools/rust/tests/test_guest.sh checks local
copies, the daemon by $RSYNC_CONNECT_PROG, the listener, the detached daemon and the exec hooks.
