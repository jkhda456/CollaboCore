//! Threads and sockets the guest can make this process use, held to a number: a connection, a
//! request or a question of the guest's takes a thread here, so a flood of them must not take all
//! the threads (or open files) this process may have. And a thread that cannot be had is an error
//! of that one connection: `std::thread::spawn` would panic, which ends the engine.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long `patiently` waits: connections that lead nowhere are given up after 10 s.
const PATIENCE: Duration = Duration::from_secs(20);

/// A thread for `run`, or the error when there is none to be had (`run` is then dropped).
pub fn spawn(name: &str, run: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new().name(name.into()).spawn(run).map(drop)
}

/// A thread for what the sandbox cannot do without (a process of the guest's, the app's request):
/// when there is none to be had, waits a while for others to end before it is an error.
pub fn patiently<T: Send + 'static>(name: &str, stack: Option<usize>, run: impl FnOnce() -> T + Send + 'static) -> std::io::Result<JoinHandle<T>> {
    // (a thread that cannot be had drops what it was to run)
    let run = Arc::new(Mutex::new(Some(run)));
    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut builder = std::thread::Builder::new().name(name.into());
        if let Some(stack) = stack {
            builder = builder.stack_size(stack);
        }
        let run = run.clone();
        let started = builder.spawn(move || {
            let run = run.lock().unwrap().take().expect("it runs once");
            run()
        });
        match started {
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            started => return started,
        }
    }
}

/// At most so many of something at once.
pub struct Slots {
    used: AtomicUsize,
    most: usize,
}

/// One of them, given back when dropped.
pub struct Slot(Arc<Slots>);

impl Slots {
    pub fn new(most: usize) -> Arc<Slots> {
        Arc::new(Slots { used: AtomicUsize::new(0), most })
    }

    pub fn take(self: &Arc<Slots>) -> Option<Slot> {
        self.used.fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| (used < self.most).then_some(used + 1)).ok()?;
        Some(Slot(self.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How many files and sockets this process may have open, raised as far as it is let (a shell
/// often gives 1024, or 256 on macOS, of a much higher hard limit); None where there is no such
/// limit (Windows).
pub fn open_files() -> Option<usize> {
    #[cfg(unix)]
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Some(256);
        }
        // (macOS refuses more than OPEN_MAX, 10240, whatever the hard limit says)
        let wanted = limit.rlim_max.min(if cfg!(target_os = "macos") { 10240 } else { 65536 });
        if limit.rlim_cur < wanted {
            let raised = libc::rlimit { rlim_cur: wanted, rlim_max: limit.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit.rlim_cur = wanted;
            }
        }
        Some(usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX))
    }
    #[cfg(not(unix))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_patient_thread_runs_once_and_gives_its_result() {
        assert_eq!(patiently("test", Some(1 << 20), || 7).unwrap().join().unwrap(), 7);
    }

    #[test]
    fn slots_are_given_back() {
        let slots = Slots::new(2);
        let (one, two) = (slots.take().unwrap(), slots.take().unwrap());
        assert!(slots.take().is_none());
        drop(one);
        let three = slots.take();
        assert!(three.is_some() && slots.take().is_none());
        drop((two, three));
        assert_eq!(slots.used.load(Ordering::Relaxed), 0);
    }
}
