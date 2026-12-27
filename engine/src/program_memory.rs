//! The machine's memory limit (`--memory`): the guest's RAM and its programs' memory together.
//!
//! The guest's RAM is the kernel's memory, and each program runs in a WebAssembly memory of its
//! own beside it, which the guest's kernel knows nothing of: without a limit the machine takes up
//! to 4 GiB of RAM (the page cache fills it in time) and then whatever its programs allocate.
//! With one, RAM is as large as the limit and every page of a program's memory is taken from it:
//! the kernel sets a page of its own aside (kernel/patches/wasm-zz-program-memory.patch, which
//! makes room by dropping cache) and the host gives what was behind that page back to its system
//! (shared_map::discard; on Windows and macOS it stays as it was, below).
//!
//! The engine asks the kernel at each place a program's memory comes from: exec (`exec`), fork
//! (the kernel counts that one itself) and the program's own `memory.grow` ([`growing`], which
//! wasmtime calls before the instruction takes effect). A program that gets nothing sees what it
//! would on a full machine: memory.grow answers -1 (malloc is NULL), exec and fork ENOMEM.
//!
//! The kernel's word is not taken for it: the kernel's memory cannot grow past the limit
//! (machine.rs), all programs together are held to it here as well ([`Limit`]), and a program
//! gets no other memory (`own_memory`, [`tables`]).
//!
//! Where the host cannot take pages back from the guest's RAM (Windows; macOS with memory shared
//! between processes), what the guest once used stays with the engine. The guest is held to its
//! limit all the same, but the engine may then hold up to that much again for the programs.
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use wasmtime::{AsContextMut, SharedMemory, StoreContextMut, StoreLimits, StoreLimitsBuilder};

use crate::machine::{HostState, PAGE_SIZE};

/// The smallest `--memory`: the kernel, the images' bookkeeping and a few programs.
pub const SMALLEST: u64 = 256 << 20;
/// The largest: a 32-bit kernel's RAM.
pub const LARGEST: u64 = 4 << 30;

/// Checks a limit given in bytes.
pub fn check(bytes: u64) -> Result<u64> {
    if !(SMALLEST..=LARGEST).contains(&bytes) {
        bail!("the memory limit must be from 256M to 4G");
    }
    Ok(bytes)
}

/// How long a program's memory waits for that of programs that just ended: the kernel counts a
/// process as gone a moment before its thread here lets go of the memory.
const LET_GO: Duration = Duration::from_secs(1);

/// The pages of all programs' memories, at most `most`.
pub struct Limit {
    most: u64,
    used: Mutex<u64>,
    freed: Condvar,
}

impl Limit {
    pub fn new(bytes: u64) -> Arc<Limit> {
        Arc::new(Limit { most: bytes / PAGE_SIZE, used: Mutex::new(0), freed: Condvar::new() })
    }

    fn take(&self, pages: u64) -> bool {
        let until = Instant::now() + LET_GO;
        let mut used = self.used.lock().unwrap();
        loop {
            if used.saturating_add(pages) <= self.most {
                *used += pages;
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if pages > self.most || left.is_zero() {
                return false;
            }
            used = self.freed.wait_timeout(used, left).unwrap().0;
        }
    }
}

/// One program's share of the limit, given back when its memory goes.
pub struct Charge {
    limit: Arc<Limit>,
    pages: Mutex<u64>,
}

impl Charge {
    /// `None`: no room for that many.
    pub fn new(limit: &Arc<Limit>, pages: u64) -> Option<Arc<Charge>> {
        limit.take(pages).then(|| Arc::new(Charge { limit: limit.clone(), pages: Mutex::new(pages) }))
    }

    fn grow(&self, pages: u64) -> bool {
        let taken = self.limit.take(pages);
        if taken {
            *self.pages.lock().unwrap() += pages;
        }
        taken
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let pages = *self.pages.get_mut().unwrap();
        *self.limit.used.lock().unwrap() -= pages;
        self.limit.freed.notify_all();
    }
}

/// Entries of all tables a thread's program may have: far more than any program's functions, and
/// some megabytes at most.
const TABLE_ENTRIES: usize = 1 << 20;

/// What a store's instances may have besides the memories they import: no memory at all, tables
/// of a sane size.
pub fn tables() -> StoreLimits {
    StoreLimitsBuilder::new().memory_size(0).table_elements(TABLE_ENTRIES).build()
}

/// Whether a program brings memory of its own besides the one it imports, or a table past
/// [`tables`]: under a limit it is no valid program (its instance could not be made).
pub fn own_memory(program: &[u8]) -> bool {
    use wasmparser::{Parser, Payload};
    for payload in Parser::new(0).parse_all(program) {
        match payload {
            Ok(Payload::MemorySection(memories)) if memories.count() > 0 => return true,
            Ok(Payload::TableSection(tables)) => {
                if tables.into_iter().flatten().any(|table| table.ty.initial > TABLE_ENTRIES as u64) {
                    return true;
                }
            }
            Ok(Payload::CodeSectionStart { .. }) | Err(_) => return false,
            _ => {}
        }
    }
    false
}

/// Calls one of the kernel's exports that take pages for a program: whether it got them.
fn ask_kernel(mut store: impl AsContextMut<Data = HostState>, export: &str, pages: u64) -> Result<bool> {
    let Some(kernel) = store.as_context().data().kernel_instance else { return Ok(false) };
    let take = kernel.get_typed_func::<i32, i32>(store.as_context_mut(), export)?;
    Ok(take.call(store.as_context_mut(), pages as u32 as i32)? == 0)
}

/// A program of `pages` is about to start, in the exec this thread's kernel is in. Under a limit
/// its charge; `Err(())`: no room.
pub fn exec(mut store: impl AsContextMut<Data = HostState>, pages: u64) -> Result<std::result::Result<Option<Arc<Charge>>, ()>> {
    let Some(limit) = store.as_context().data().shared.program_memory.clone() else { return Ok(Ok(None)) };
    if !ask_kernel(store.as_context_mut(), "program_memory_exec", pages)? {
        return Ok(Err(()));
    }
    Ok(Charge::new(&limit, pages).map(Some).ok_or(()))
}

/// wasmtime's hook, set on every store of a machine with a limit: code in it executes
/// memory.grow on a shared memory, the kernel on its own or a program on its own.
pub fn growing(mut store: StoreContextMut<'_, HostState>, memory: &SharedMemory, pages: u64) -> Result<bool> {
    let same = |other: &SharedMemory| std::ptr::eq(other.data().as_ptr(), memory.data().as_ptr());
    if same(&store.data().shared.memory) {
        return Ok(true); // up to its maximum, the limit
    }
    let Some(context) = store.data().user.context.clone().filter(|context| same(&context.memory)) else { return Ok(false) };
    // (what fails anyway is not charged: the kernel takes nothing back before the process ends)
    if memory.size().saturating_add(pages) > context.maximum_pages {
        return Ok(false);
    }
    // From here the thread is in the kernel, as in a system call.
    let was = std::mem::replace(&mut store.data_mut().user.in_user, false);
    let granted = ask_kernel(&mut store, "program_memory_grow", pages);
    store.data_mut().user.in_user = was;
    let granted = granted.map_err(crate::user::kernel_error)?;
    Ok(granted && context.charge.as_ref().is_none_or(|charge| charge.grow(pages)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_share_the_limit_and_give_it_back() {
        let limit = Limit::new(10 * PAGE_SIZE);
        let first = Charge::new(&limit, 4).unwrap();
        let second = Charge::new(&limit, 4).unwrap();
        assert!(first.grow(2));
        let begun = Instant::now();
        assert!(!second.grow(1), "10 of 10 are taken");
        assert!(begun.elapsed() >= LET_GO);
        drop(first);
        assert!(second.grow(6));
        drop(second);
        assert_eq!(*limit.used.lock().unwrap(), 0);
        assert!(Charge::new(&limit, 11).is_none());
        assert!(Charge::new(&limit, 10).is_some());
    }

    #[test]
    fn a_program_waits_for_one_that_is_ending() {
        let limit = Limit::new(10 * PAGE_SIZE);
        let first = Charge::new(&limit, 10).unwrap();
        let ending = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(first);
        });
        assert!(Charge::new(&limit, 10).is_some());
        ending.join().unwrap();
    }

    #[test]
    fn limits_are_from_256m_to_4g() {
        for (bytes, fine) in [(0, false), (SMALLEST - 1, false), (SMALLEST, true), (LARGEST, true), (LARGEST + 1, false)] {
            assert_eq!(check(bytes).is_ok(), fine, "{bytes}");
        }
    }

    #[test]
    fn memories_a_program_defines_are_found() {
        let header = b"\0asm\x01\0\0\0";
        let module = |sections: &[u8]| [header.as_slice(), sections].concat();
        // import section: env.memory, shared, 1..2 pages
        let import = b"\x02\x10\x01\x03env\x06memory\x02\x03\x01\x02";
        assert!(!own_memory(&module(import)));
        // memory section: one of 1 page; table section: funcref, 2^21 entries, then 1 entry
        assert!(own_memory(&module(&[import.as_slice(), b"\x05\x03\x01\0\x01"].concat())));
        assert!(own_memory(&module(b"\x04\x07\x01\x70\0\x80\x80\x80\x01")));
        assert!(!own_memory(&module(b"\x04\x04\x01\x70\0\x01")));
    }
}
