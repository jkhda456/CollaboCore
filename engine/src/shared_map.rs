//! Memory shared between guest processes.
//!
//! Each guest process has a WebAssembly memory of its own, and the guest's kernel only copies to
//! and from it. But every such memory is a fixed reservation of this process's address space (a
//! shared memory never moves), and so is the kernel's: so the engine backs the kernel's memory
//! (the guest's RAM) with an object of the host's, and maps pages of it into a process's memory
//! in place of the bytes that were there (`user.map_shared`). The kernel picks the pages, those
//! of a file in its page cache (kernel/patches/wasm-shared-map.patch), and every process that
//! maps them sees the same bytes, coherent, atomics included.
//!
//! This is the one place where the guest's requests change the host's own mappings, so it is held
//! to these rules, whatever the guest asks (its kernel may be anyone's code):
//!  * a mapping only ever goes inside the calling thread's own process memory, at an offset from
//!    its base, below its current size (never its guard pages, never past it); the memory is held
//!    (the thread's `UserContext`) for the whole call, so it cannot be freed and its addresses
//!    reused under the mapping;
//!  * what is mapped is only this machine's backing, below the kernel memory's current size: the
//!    guest sees nothing it could not see already;
//!  * the pages are always mapped readable and writable. A read-only page in a process's memory
//!    would fault in the host's own code (the kernel's copy to the process, the engine's dylink,
//!    wasmtime's memory.copy/memory.fill libcalls) and take the whole machine down. Write
//!    permission is the kernel's to check (it maps only through descriptors open for writing);
//!  * the number of mapped ranges is capped per machine, so the host's mapping count
//!    (vm.max_map_count) stays far away, and a failed mapping never leaves a hole where the host
//!    can help it: the range is the process's own memory again (ENOMEM), as it was.
//!
//! What the kernel is told: map 0 (mapped) or an error with nothing mapped; unmap 0 (the
//! process's own zero memory again) or an error with the range mapped as it was. -EFAULT is the
//! exception to both: the range is not known any more (part of it may still be mapped, or a hole).
//! The kernel then keeps the range's pages until the process has no memory, and ends it; and
//! nothing here touches that process memory's mappings again.
//!
//! The backing: a memfd on Linux and a POSIX shared memory object (unlinked at once) on macOS,
//! both mapped with MAP_FIXED, which replaces a range in one step. On Windows a pagefile-backed
//! section (SEC_RESERVE: committed as the kernel memory grows) in place of the kernel memory's
//! reservation; Windows has no such one-step replacement, so there the memories are reserved as
//! placeholders in 64 KiB pieces (engine/patches/wasmtime-37.0.3-windows-placeholders.patch),
//! a piece is swapped for a view of the section and back, and a fault in a piece while it is
//! being swapped waits for the swap's end (`mod windows`).
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use wasmtime::SharedMemory;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use posix as platform;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use unsupported as platform;
#[cfg(windows)]
use windows as platform;

const PAGE: u64 = crate::machine::PAGE_SIZE;
const EINVAL: i32 = -22;
const ENOMEM: i32 = -12;
const EFAULT: i32 = -14;
const EOPNOTSUPP: i32 = -95;

/// Ranges mapped at once, in the whole machine. Each takes at most two of the host's mappings
/// (the range, and the split of the one it sits in), so 8192 stay under 16384 of Linux's 65530.
const MAX_RANGES: usize = 8192;

/// The kernel's memory as an object of the host's, for mapping into processes.
pub struct Backing {
    object: platform::Object,
    /// The object's size: the kernel memory's maximum.
    size: u64,
    /// Ranges mapped now, in every process (`MAX_RANGES`).
    ranges: AtomicUsize,
}

/// A process memory's mapped ranges.
pub struct Aliases {
    backing: Arc<Backing>,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    /// start → (end, offset in the kernel's memory)
    ranges: BTreeMap<u64, (u64, u64)>,
    /// A map or unmap answered -EFAULT: the mappings are not known any more, and the process is
    /// ending. Every later call answers -EFAULT too, and changes nothing.
    broken: bool,
    /// The platform's own state for this memory.
    own: platform::Own,
}

/// Why the kernel memory has no backing: and whether trying spoilt the memory (it is made again).
struct Failure {
    error: anyhow::Error,
    spoiled: bool,
}

impl Aliases {
    pub fn new(backing: &Arc<Backing>) -> Arc<Aliases> {
        Arc::new(Aliases { backing: backing.clone(), table: Mutex::new(Table::default()) })
    }

    pub fn backing(&self) -> &Arc<Backing> {
        &self.backing
    }
}

impl Drop for Aliases {
    // The memory goes with them (the mappings are part of its reservation).
    fn drop(&mut self) {
        let count = self.table.get_mut().map(|table| table.ranges.len()).unwrap_or(0);
        self.backing.ranges.fetch_sub(count, Ordering::SeqCst);
    }
}

/// The guest's RAM: the shared memory `create` makes, and with `share` its backing, made before
/// anything is written to it (its bytes are not copied over). No backing, with a notice, where
/// that cannot be done: the machine then runs as before, without memory shared between
/// processes. A memory that a failed backing spoilt half way (Windows) is made again.
pub fn kernel_memory(
    share: bool,
    maximum: u64,
    create: impl Fn() -> Result<SharedMemory>,
) -> Result<(SharedMemory, Option<Arc<Backing>>)> {
    if !share {
        return Ok((create()?, None));
    }
    if let Err(error) = platform::prepare() {
        notice(&error);
        return Ok((create()?, None));
    }
    let memory = create()?;
    match platform::back(&memory, maximum) {
        Ok(object) => Ok((memory, Some(Arc::new(Backing { object, size: maximum, ranges: AtomicUsize::new(0) })))),
        Err(failure) => {
            notice(&failure.error);
            platform::unprepare();
            if failure.spoiled {
                drop(memory);
                Ok((create()?, None))
            } else {
                Ok((memory, None))
            }
        }
    }
}

/// `kernel.discard_memory`: the guest has no use for the bytes in this range of its RAM and does
/// not count on them. Where the host can, it takes the memory behind them back, and they read as
/// zeros; else they stay as they are.
pub fn discard(kernel: &SharedMemory, backing: Option<&Arc<Backing>>, at: u32, len: u32) {
    let (start, length) = (at as u64, len as u64);
    if length == 0 || start % PAGE != 0 || length % PAGE != 0 || start + length > kernel.data().len() as u64 {
        return;
    }
    #[cfg(target_os = "linux")]
    if let Some(backing) = backing {
        use std::os::fd::AsRawFd;
        let how = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        unsafe { libc::fallocate(backing.object.as_raw_fd(), how, start as libc::off_t, length as libc::off_t) };
        return;
    }
    // (macOS keeps the pages of a shared memory object as long as it is there)
    #[cfg(unix)]
    if backing.is_none() {
        #[cfg(target_os = "linux")]
        const HOW: libc::c_int = libc::MADV_DONTNEED;
        #[cfg(not(target_os = "linux"))]
        const HOW: libc::c_int = libc::MADV_FREE;
        unsafe { libc::madvise(kernel.data().as_ptr().add(start as usize) as *mut libc::c_void, length as usize, HOW) };
    }
    #[cfg(not(unix))]
    let _ = backing;
}

fn notice(error: &anyhow::Error) {
    crate::host_notice(format!("[collabo-core] no memory shared between guest processes: {error:#}"));
}

/// COLLABO_SHARED_MAP_FAULT (for tests): "map:N" — a map of N pages is made, then answered
/// -EFAULT; "unmap:N" — an unmap call of N pages is answered -EFAULT, with nothing unmapped;
/// both may be given, comma-separated. The worst a host can answer: what the kernel does with a
/// range it cannot know (tests/test_shared_map.py). (The kernel maps a run of pages next to each
/// other at a time, so only a map of one page is sure to be one call.)
fn injected_fault(unmap: bool, len: u64) -> bool {
    static FAULTS: std::sync::OnceLock<Vec<(bool, u64)>> = std::sync::OnceLock::new();
    FAULTS
        .get_or_init(|| {
            let value = std::env::var("COLLABO_SHARED_MAP_FAULT").unwrap_or_default();
            value
                .split(',')
                .filter_map(|part| {
                    let (kind, pages) = part.trim().split_once(':')?;
                    Some((kind == "unmap", pages.parse::<u64>().ok()? * PAGE))
                })
                .collect()
        })
        .contains(&(unmap, len))
}

/// `user.map_shared`: `len` bytes of the kernel's memory at `kernel_at` into the process memory
/// at `user_at`. 0 or a negative errno.
pub fn map(kernel: &SharedMemory, memory: &SharedMemory, aliases: Option<&Arc<Aliases>>, user_at: u32, kernel_at: u32, len: u32) -> i32 {
    let Some(aliases) = aliases else { return EOPNOTSUPP };
    let (user_at, kernel_at, len) = (user_at as u64, kernel_at as u64, len as u64);
    if len == 0 || user_at % PAGE != 0 || kernel_at % PAGE != 0 || len % PAGE != 0 {
        return EINVAL;
    }
    // below the current sizes: the memory only grows, so this holds at the mapping too
    let (user_end, kernel_end) = (user_at + len, kernel_at + len);
    if user_end > memory.data().len() as u64 || kernel_end > kernel.data().len() as u64 || kernel_end > aliases.backing.size {
        return EINVAL;
    }
    let mut table = aliases.table.lock().unwrap();
    if table.broken {
        return EFAULT;
    }
    // the kernel never maps over a mapped range: a caller that does is wrong, and gets nothing
    if table.ranges.range(..user_end).next_back().is_some_and(|(_, &(end, _))| end > user_at) {
        return EINVAL;
    }
    if aliases.backing.ranges.fetch_add(1, Ordering::SeqCst) >= MAX_RANGES {
        aliases.backing.ranges.fetch_sub(1, Ordering::SeqCst);
        return ENOMEM;
    }
    let mut result = platform::map(&aliases.backing.object, &mut table.own, memory, user_at, kernel_at, len);
    if result == 0 && injected_fault(false, len) {
        result = EFAULT;
    }
    match result {
        0 => {
            table.ranges.insert(user_at, (user_end, kernel_at));
            0
        }
        EFAULT => {
            // not known: counted as mapped until the memory goes, as the kernel keeps its pages
            table.broken = true;
            table.ranges.insert(user_at, (user_end, kernel_at));
            EFAULT
        }
        error => {
            aliases.backing.ranges.fetch_sub(1, Ordering::SeqCst);
            error
        }
    }
}

/// `user.unmap_shared`: the mapped ranges within `[user_at, user_at + len)` become zero memory
/// of the process's own again (and nothing else there changes). 0 or a negative errno.
pub fn unmap(memory: &SharedMemory, aliases: Option<&Arc<Aliases>>, user_at: u32, len: u32) -> i32 {
    let Some(aliases) = aliases else { return EOPNOTSUPP };
    let (start, len) = (user_at as u64, len as u64);
    if len == 0 || start % PAGE != 0 || len % PAGE != 0 {
        return EINVAL;
    }
    let end = start + len;
    if end > memory.data().len() as u64 {
        return EINVAL;
    }
    let mut table = aliases.table.lock().unwrap();
    if table.broken {
        return EFAULT;
    }
    if injected_fault(true, len) {
        table.broken = true;
        return EFAULT;
    }
    let overlapping: Vec<(u64, u64, u64)> = table
        .ranges
        .range(..end)
        .filter(|(_, &(range_end, _))| range_end > start)
        .map(|(&range_start, &(range_end, kernel_at))| (range_start, range_end, kernel_at))
        .collect();
    for (range_start, range_end, kernel_at) in overlapping {
        let (cut_start, cut_end) = (range_start.max(start), range_end.min(end));
        let head = cut_start > range_start;
        let tail = cut_end < range_end;
        // a split leaves one more range than before
        if head && tail && aliases.backing.ranges.fetch_add(1, Ordering::SeqCst) >= MAX_RANGES {
            aliases.backing.ranges.fetch_sub(1, Ordering::SeqCst);
            return ENOMEM;
        }
        let result = platform::unmap(&mut table.own, memory, cut_start, cut_end - cut_start);
        if result != 0 {
            // still mapped as it was, or (EFAULT) not known: the range stays as the kernel's does
            if head && tail {
                aliases.backing.ranges.fetch_sub(1, Ordering::SeqCst);
            }
            if result == EFAULT {
                table.broken = true;
            }
            return result;
        }
        table.ranges.remove(&range_start);
        if head {
            table.ranges.insert(range_start, (cut_start, kernel_at));
        }
        if tail {
            table.ranges.insert(cut_end, (range_end, kernel_at + (cut_end - range_start)));
        }
        if !head && !tail {
            aliases.backing.ranges.fetch_sub(1, Ordering::SeqCst);
        }
    }
    0
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod posix {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::{anyhow, Result};
    use wasmtime::SharedMemory;

    use super::{Failure, EFAULT, ENOMEM};

    pub(super) type Object = OwnedFd;

    #[derive(Default)]
    pub(super) struct Own;

    fn os_error(what: &str) -> anyhow::Error {
        anyhow::Error::new(std::io::Error::last_os_error()).context(what.to_string())
    }

    pub(super) fn prepare() -> Result<()> {
        Ok(())
    }

    pub(super) fn unprepare() {}

    /// A memfd of `size` bytes whose size never changes again (sealed): no SIGBUS from a mapping
    /// past its end.
    #[cfg(target_os = "linux")]
    fn object(size: u64) -> Result<OwnedFd> {
        let fd = unsafe { libc::memfd_create(c"collabo-guest-ram".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
        if fd < 0 {
            return Err(os_error("memfd_create"));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) } != 0 {
            return Err(os_error("sizing the memfd"));
        }
        let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
            return Err(os_error("sealing the memfd"));
        }
        Ok(fd)
    }

    /// A POSIX shared memory object of `size` bytes, its name unlinked at once (only this
    /// descriptor reaches it), close-on-exec. macOS sizes such an object once only: nothing can
    /// shrink it under the mappings afterwards.
    #[cfg(target_os = "macos")]
    fn object(size: u64) -> Result<OwnedFd> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        // within PSHMNAMLEN (31)
        let name = format!("/collabo-ram-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
        let name = std::ffi::CString::new(name)?;
        let fd = unsafe { libc::shm_open(name.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600 as libc::c_uint) };
        if fd < 0 {
            return Err(os_error("shm_open"));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        unsafe { libc::shm_unlink(name.as_ptr()) };
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(os_error("close-on-exec"));
        }
        if unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) } != 0 {
            return Err(os_error("sizing the shared memory object"));
        }
        Ok(fd)
    }

    /// Never spoils the memory: if only its first part was mapped, that part is the object's and
    /// stays, and the memory is whole, only not shared.
    pub(super) fn back(memory: &SharedMemory, maximum: u64) -> Result<OwnedFd, Failure> {
        let kept = |error| Failure { error, spoiled: false };
        let base = memory.data().as_ptr() as usize;
        let current = memory.data().len();
        let size = usize::try_from(maximum).map_err(|error| kept(error.into()))?;
        if current > size || size % super::PAGE as usize != 0 {
            return Err(kept(anyhow!("the kernel memory's size {current} is not within {size}")));
        }
        // only inside the memory's own reservation (wasmtime's, engine/patches/
        // wasmtime-37.0.3-shared-memory-capacity.patch): nothing else may be mapped over
        let reserved = memory.reserved_byte_size();
        if reserved < size {
            return Err(kept(anyhow!("the kernel memory reserves {reserved} bytes, not {size}")));
        }
        let fd = object(maximum).map_err(kept)?;
        // the part wasmtime made accessible, then the rest as it left it (no access): each in
        // place of wasmtime's anonymous pages, which the kernel memory's growth (mprotect)
        // turns into the file's from then on
        for (start, len, protection) in [
            (0, current, libc::PROT_READ | libc::PROT_WRITE),
            (current, size - current, libc::PROT_NONE),
        ] {
            if len == 0 {
                continue;
            }
            let at = (base + start) as *mut libc::c_void;
            let mapped = unsafe {
                libc::mmap(at, len, protection, libc::MAP_SHARED | libc::MAP_FIXED, fd.as_raw_fd(), start as libc::off_t)
            };
            if mapped != at {
                return Err(kept(os_error("mapping the backing over the kernel memory")));
            }
        }
        Ok(fd)
    }

    /// `[at, at + len)` is all mapped (msync finds no gap).
    fn whole(at: *mut libc::c_void, len: usize) -> bool {
        unsafe { libc::msync(at, len, libc::MS_ASYNC) == 0 }
    }

    /// After a failed MAP_FIXED of the file: ENOMEM if the old mapping is still there; else zero
    /// memory of the process's own again (ENOMEM: as it was, the C library's fresh pages), or
    /// EFAULT (a hole) if not even that.
    fn after_failure(at: *mut libc::c_void, len: usize) -> i32 {
        if whole(at, len) || anonymous(at, len) {
            ENOMEM
        } else {
            EFAULT
        }
    }

    /// Zero memory of the process's own, as wasmtime makes it.
    fn anonymous(at: *mut libc::c_void, len: usize) -> bool {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED;
        unsafe { libc::mmap(at, len, libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0) == at }
    }

    pub(super) fn map(fd: &OwnedFd, _own: &mut Own, memory: &SharedMemory, user_at: u64, kernel_at: u64, len: u64) -> i32 {
        // checked by the caller: user_at + len within the memory's current size
        let at = unsafe { memory.data().as_ptr().add(user_at as usize) } as *mut libc::c_void;
        let flags = libc::MAP_SHARED | libc::MAP_FIXED;
        let mapped = unsafe {
            libc::mmap(at, len as usize, libc::PROT_READ | libc::PROT_WRITE, flags, fd.as_raw_fd(), kernel_at as libc::off_t)
        };
        if mapped == at {
            0
        } else {
            after_failure(at, len as usize)
        }
    }

    pub(super) fn unmap(_own: &mut Own, memory: &SharedMemory, user_at: u64, len: u64) -> i32 {
        let at = unsafe { memory.data().as_ptr().add(user_at as usize) } as *mut libc::c_void;
        if anonymous(at, len as usize) {
            0
        } else if whole(at, len as usize) {
            ENOMEM // still the file's pages, as before
        } else if anonymous(at, len as usize) {
            0
        } else {
            EFAULT
        }
    }
}

#[cfg(windows)]
mod windows {
    //! Windows replaces a range only where it is a placeholder, and swaps only whole allocations:
    //! wasmtime reserves the memories as placeholders, each 64 KiB made accessible an allocation
    //! of its own (`SharedMemory::use_placeholders`, turned on before the kernel memory is made).
    //! The kernel memory's placeholders become one view of a pagefile-backed section; a process's
    //! piece becomes a placeholder, then a view of the section's page; and back.
    //!
    //! Between the two steps of a swap the piece is a placeholder: no access. Whatever touches it
    //! then (the program's other threads, the kernel's copies to the process in the host's code,
    //! wasmtime's memory.copy) faults, and this engine's exception handler, first of all of them,
    //! waits for the swap's end and runs the access again: a swap's ranges are listed in `SWAPS`
    //! while it lasts. A fault that a swap caused but that is handled only after the swap ended
    //! finds the page accessible: it runs again too.
    //!
    //! A piece given back to the process needs memory committed for it again; where Windows has
    //! none to give, the piece gets a view of the memory's sink (a section of one piece, committed
    //! when made), the process is ended (-EFAULT), and there is no hole for the host to fault in.
    use std::cell::Cell;
    use std::ffi::{c_void, CStr};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::OnceLock;

    use anyhow::{anyhow, bail, Result};
    use wasmtime::SharedMemory;
    use windows_sys::Win32::Foundation::{EXCEPTION_ACCESS_VIOLATION, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, VirtualAlloc, VirtualFree, VirtualQuery, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS,
        MEM_COMMIT, MEM_EXTENDED_PARAMETER, MEM_PRESERVE_PLACEHOLDER, MEM_PRIVATE, MEM_RELEASE, MEM_REPLACE_PLACEHOLDER,
        MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
        PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, SEC_RESERVE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::{Failure, EFAULT, ENOMEM, EOPNOTSUPP};

    const PIECE: usize = super::PAGE as usize;
    /// VirtualFree: placeholders next to each other merged (not in windows-sys).
    const MEM_COALESCE_PLACEHOLDERS: u32 = 0x1;

    /// The section that is the guest's RAM.
    pub(super) type Object = OwnedHandle;

    #[derive(Default)]
    pub(super) struct Own {
        /// One piece of memory committed ahead, for a piece that cannot get memory of its own
        /// back (made with the memory's first mapping).
        sink: Option<OwnedHandle>,
    }

    type VirtualAlloc2 =
        unsafe extern "system" fn(HANDLE, *const c_void, usize, u32, u32, *mut MEM_EXTENDED_PARAMETER, u32) -> *mut c_void;
    type MapViewOfFile3 = unsafe extern "system" fn(
        HANDLE,
        HANDLE,
        *const c_void,
        u64,
        usize,
        u32,
        u32,
        *mut MEM_EXTENDED_PARAMETER,
        u32,
    ) -> MEMORY_MAPPED_VIEW_ADDRESS;
    type UnmapViewOfFile2 = unsafe extern "system" fn(HANDLE, MEMORY_MAPPED_VIEW_ADDRESS, u32) -> i32;

    struct Api {
        virtual_alloc2: VirtualAlloc2,
        map_view: MapViewOfFile3,
        unmap_view: UnmapViewOfFile2,
    }

    /// Windows 10 1803 and later have all three: looked up, not linked, so that the engine still
    /// starts on an older Windows (without memory shared between processes).
    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            let find = |name: &CStr| {
                ["kernelbase.dll", "kernel32.dll"].into_iter().find_map(|dll| {
                    let wide: Vec<u16> = dll.encode_utf16().chain([0]).collect();
                    let module = unsafe { GetModuleHandleW(wide.as_ptr()) };
                    if module.is_null() {
                        return None;
                    }
                    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
                })
            };
            unsafe {
                Some(Api {
                    virtual_alloc2: std::mem::transmute::<unsafe extern "system" fn() -> isize, VirtualAlloc2>(find(c"VirtualAlloc2")?),
                    map_view: std::mem::transmute::<unsafe extern "system" fn() -> isize, MapViewOfFile3>(find(c"MapViewOfFile3")?),
                    unmap_view: std::mem::transmute::<unsafe extern "system" fn() -> isize, UnmapViewOfFile2>(
                        find(c"UnmapViewOfFile2")?,
                    ),
                })
            }
        })
        .as_ref()
    }

    fn os_error(what: &str) -> anyhow::Error {
        anyhow::Error::new(std::io::Error::last_os_error()).context(what.to_string())
    }

    fn query(at: usize) -> Option<MEMORY_BASIC_INFORMATION> {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        (unsafe { VirtualQuery(at as *const c_void, &mut info, size) } == size).then_some(info)
    }

    /// The piece at `at` is an allocation of its own, of private memory: one wasmtime made.
    fn is_piece(at: usize) -> bool {
        query(at).is_some_and(|info| {
            info.BaseAddress as usize == at
                && info.AllocationBase as usize == at
                && info.RegionSize == PIECE
                && info.State == MEM_COMMIT
                && info.Type == MEM_PRIVATE
        })
    }

    fn piece_to_placeholder(at: usize) -> bool {
        unsafe { VirtualFree(at as *mut c_void, PIECE, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) != 0 }
    }

    fn placeholder_to_piece(api: &Api, at: usize) -> bool {
        let flags = MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER;
        let allocated = unsafe { (api.virtual_alloc2)(GetCurrentProcess(), at as *const c_void, PIECE, flags, PAGE_READWRITE, null_mut(), 0) };
        allocated as usize == at
    }

    fn placeholder_to_view(api: &Api, section: &OwnedHandle, at: usize, offset: usize) -> bool {
        let view = unsafe {
            (api.map_view)(
                section.as_raw_handle(),
                GetCurrentProcess(),
                at as *const c_void,
                offset as u64,
                PIECE,
                MEM_REPLACE_PLACEHOLDER,
                PAGE_READWRITE,
                null_mut(),
                0,
            )
        };
        view.Value as usize == at
    }

    fn view_to_placeholder(api: &Api, at: usize) -> bool {
        let view = MEMORY_MAPPED_VIEW_ADDRESS { Value: at as *mut c_void };
        unsafe { (api.unmap_view)(GetCurrentProcess(), view, MEM_PRESERVE_PLACEHOLDER) != 0 }
    }

    #[derive(PartialEq)]
    enum Filled {
        /// memory of the process's own (zero)
        Own,
        /// the sink: no hole, but not the process's memory either
        Sink,
        /// nothing: a hole
        Hole,
    }

    /// The placeholder at `at` filled again.
    fn fill(api: &Api, sink: Option<&OwnedHandle>, at: usize) -> Filled {
        if placeholder_to_piece(api, at) {
            Filled::Own
        } else if sink.is_some_and(|sink| placeholder_to_view(api, sink, at, 0)) {
            Filled::Sink
        } else {
            Filled::Hole
        }
    }

    /// A pagefile-backed section of `size` bytes: committed as made (SEC_COMMIT), or as its pages
    /// are committed in a view (SEC_RESERVE).
    fn new_section(size: usize, reserve: bool) -> Option<OwnedHandle> {
        let protection = PAGE_READWRITE | if reserve { SEC_RESERVE } else { 0 };
        let handle = unsafe {
            CreateFileMappingW(INVALID_HANDLE_VALUE, null(), protection, (size as u64 >> 32) as u32, size as u32, null())
        };
        (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    // The swaps under way: (first piece << 32) | pieces, 0 for a free slot. A swapper waits for
    // a free slot; there is one swap at a time per process memory (its table's lock).
    const SLOTS: usize = 256;
    static SWAPS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    /// Swaps ended so far, each counted before its slot is freed (`settled` relies on the order).
    /// A fault that comes back with none ended since is not a swap's.
    static ENDED: AtomicU64 = AtomicU64::new(0);
    /// Any swap began: until then every fault goes straight on to wasmtime.
    static SWAPPED: AtomicBool = AtomicBool::new(false);

    struct Window(usize);

    impl Window {
        fn open(start: usize, len: usize) -> Window {
            let value = ((start / PIECE) as u64) << 32 | (len / PIECE) as u64;
            SWAPPED.store(true, Ordering::SeqCst);
            loop {
                for (index, slot) in SWAPS.iter().enumerate() {
                    if slot.compare_exchange(0, value, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                        return Window(index);
                    }
                }
                std::thread::yield_now();
            }
        }
    }

    impl Drop for Window {
        fn drop(&mut self) {
            ENDED.fetch_add(1, Ordering::SeqCst);
            SWAPS[self.0].store(0, Ordering::SeqCst);
        }
    }

    thread_local! {
        /// The last fault this thread ran again: (address, swaps ended then, times in a row).
        static LAST: Cell<(usize, u64, u32)> = const { Cell::new((0, 0, 0)) };
    }

    /// `at` can be read (written) now.
    fn accessible(at: usize, write: bool) -> bool {
        let Some(info) = query(at) else { return false };
        if info.State != MEM_COMMIT || info.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
            return false;
        }
        let writable = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        let readable = writable | PAGE_READONLY | PAGE_EXECUTE_READ;
        info.Protect & if write { writable } else { readable } != 0
    }

    /// A swap under way has `piece` in its range.
    fn swapping(piece: u64) -> bool {
        SWAPS.iter().any(|slot| {
            let value = slot.load(Ordering::SeqCst);
            value != 0 && piece >= value >> 32 && piece < (value >> 32) + (value & 0xffff_ffff)
        })
    }

    /// Waits for the swaps of the piece `at` is in; then whether `at` can be read (written).
    /// The next swap may begin between the wait and the look at the page, and close it again: "no"
    /// counts only if no swap can have caused it, that is, none is under way after the look, and
    /// none ended since before it.
    fn settled(at: usize, write: bool) -> bool {
        let piece = (at / PIECE) as u64;
        loop {
            let ended = ENDED.load(Ordering::SeqCst);
            if !swapping(piece) {
                if accessible(at, write) {
                    return true;
                }
                if !swapping(piece) && ENDED.load(Ordering::SeqCst) == ended {
                    return false;
                }
            }
            std::thread::yield_now();
        }
    }

    /// First of the process's exception handlers (wasmtime's, which turns a fault in wasm code
    /// into a trap, comes after): no allocation, no lock.
    unsafe extern "system" fn on_exception(pointers: *mut EXCEPTION_POINTERS) -> i32 {
        let record = unsafe { &*(*pointers).ExceptionRecord };
        if record.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || record.NumberParameters < 2 || !SWAPPED.load(Ordering::SeqCst) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        // 0 read, 1 write, 8 execution (never a swap's)
        let (kind, at) = (record.ExceptionInformation[0], record.ExceptionInformation[1]);
        if kind > 1 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if !settled(at, kind == 1) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let ended = ENDED.load(Ordering::SeqCst);
        let again = LAST.with(|last| {
            let (address, ended_then, times) = last.get();
            let times = if address == at && ended_then == ended { times + 1 } else { 0 };
            last.set((at, ended, times));
            times
        });
        if again >= 8 {
            EXCEPTION_CONTINUE_SEARCH
        } else {
            EXCEPTION_CONTINUE_EXECUTION
        }
    }

    fn watch_faults() -> bool {
        static HANDLER: OnceLock<bool> = OnceLock::new();
        *HANDLER.get_or_init(|| !unsafe { AddVectoredExceptionHandler(1, Some(on_exception)) }.is_null())
    }

    pub(super) fn prepare() -> Result<()> {
        if api().is_none() {
            bail!("this Windows has no MapViewOfFile3 (Windows 10 1803 and later have)");
        }
        if !SharedMemory::use_placeholders(true) {
            bail!("this Windows has no VirtualAlloc2 (Windows 10 1803 and later have)");
        }
        Ok(())
    }

    /// Memories made from now on as before: none can be shared.
    pub(super) fn unprepare() {
        SharedMemory::use_placeholders(false);
    }

    /// The kernel memory, just made (nothing written to it), becomes a view of a new section of
    /// its maximum size, committed as far as it is accessible.
    pub(super) fn back(memory: &SharedMemory, maximum: u64) -> Result<OwnedHandle, Failure> {
        let kept = |error| Failure { error, spoiled: false };
        let spoilt = |error| Failure { error, spoiled: true };
        let api = api().ok_or_else(|| kept(anyhow!("no MapViewOfFile3")))?;
        let base = memory.data().as_ptr() as usize;
        let current = memory.data().len();
        let size = usize::try_from(maximum).map_err(|error| kept(error.into()))?;
        if current == 0 || current > size || size % PIECE != 0 || base % PIECE != 0 {
            return Err(kept(anyhow!("the kernel memory's size {current} is not within {size}")));
        }
        let reserved = memory.reserved_byte_size();
        if reserved < size {
            return Err(kept(anyhow!("the kernel memory reserves {reserved} bytes, not {size}")));
        }
        // as wasmtime made it with placeholders: pieces, then a placeholder to the maximum at least
        let after = base + current;
        if !(base..after).step_by(PIECE).all(is_piece) {
            return Err(kept(anyhow!("the kernel memory is not reserved in pieces")));
        }
        let tail_end = match query(after) {
            _ if current == size => after,
            Some(info) if info.State == MEM_RESERVE && info.Type == MEM_PRIVATE => info.BaseAddress as usize + info.RegionSize,
            _ => after,
        };
        if tail_end < base + size {
            return Err(kept(anyhow!("no placeholder after the kernel memory up to its maximum")));
        }
        if !watch_faults() {
            return Err(kept(os_error("AddVectoredExceptionHandler")));
        }
        let section = new_section(size, true).ok_or_else(|| kept(os_error("CreateFileMapping")))?;
        // the memory taken apart (nothing was written to it): a failure from here spoils it
        for piece in (base..after).step_by(PIECE) {
            if !piece_to_placeholder(piece) {
                return Err(spoilt(os_error("a piece of the kernel memory back to a placeholder")));
            }
        }
        if current < size && tail_end > base + size {
            let split = unsafe { VirtualFree(after as *mut c_void, size - current, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) };
            if split == 0 {
                return Err(spoilt(os_error("splitting the placeholder after the kernel memory")));
            }
        }
        let single = query(base).is_some_and(|info| info.AllocationBase as usize == base && info.RegionSize == size);
        if !single && unsafe { VirtualFree(base as *mut c_void, size, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) } == 0 {
            return Err(spoilt(os_error("merging the kernel memory's placeholders")));
        }
        let view = unsafe {
            (api.map_view)(
                section.as_raw_handle(),
                GetCurrentProcess(),
                base as *const c_void,
                0,
                size,
                MEM_REPLACE_PLACEHOLDER,
                PAGE_READWRITE,
                null_mut(),
                0,
            )
        };
        if view.Value as usize != base {
            return Err(spoilt(os_error("mapping the section over the kernel memory")));
        }
        if unsafe { VirtualAlloc(base as *const c_void, current, MEM_COMMIT, PAGE_READWRITE) }.is_null() {
            return Err(spoilt(os_error("committing the kernel memory")));
        }
        Ok(section)
    }

    /// The pieces `[0, count)` from `start`, views now, memory of the process's own again:
    /// `error` if they all are, else EFAULT.
    fn undo(api: &Api, sink: &OwnedHandle, start: usize, count: usize, error: i32) -> i32 {
        let mut result = error;
        for index in 0..count {
            let piece = start + index * PIECE;
            if !view_to_placeholder(api, piece) || fill(api, Some(sink), piece) != Filled::Own {
                result = EFAULT;
            }
        }
        result
    }

    pub(super) fn map(section: &OwnedHandle, own: &mut Own, memory: &SharedMemory, user_at: u64, kernel_at: u64, len: u64) -> i32 {
        let Some(api) = api() else { return EOPNOTSUPP };
        // checked by the caller: user_at + len within the memory's current size
        let start = memory.data().as_ptr() as usize + user_at as usize;
        let (len, kernel_at) = (len as usize, kernel_at as usize);
        if start % PIECE != 0 || start / PIECE > u32::MAX as usize {
            return EOPNOTSUPP;
        }
        // only a memory wasmtime made in pieces can be swapped, nothing else is touched
        if !(start..start + len).step_by(PIECE).all(is_piece) {
            return EOPNOTSUPP;
        }
        if own.sink.is_none() {
            own.sink = new_section(PIECE, false);
        }
        let Some(sink) = own.sink.as_ref() else { return ENOMEM };
        let _window = Window::open(start, len);
        for index in 0..len / PIECE {
            let piece = start + index * PIECE;
            if !piece_to_placeholder(piece) {
                return undo(api, sink, start, index, ENOMEM);
            }
            if !placeholder_to_view(api, section, piece, kernel_at + index * PIECE) {
                let filled = fill(api, Some(sink), piece);
                let result = undo(api, sink, start, index, ENOMEM);
                return if filled == Filled::Own { result } else { EFAULT };
            }
        }
        0
    }

    pub(super) fn unmap(own: &mut Own, memory: &SharedMemory, user_at: u64, len: u64) -> i32 {
        let Some(api) = api() else { return ENOMEM };
        let start = memory.data().as_ptr() as usize + user_at as usize;
        let len = len as usize;
        let _window = Window::open(start, len);
        let mut result = 0;
        for index in 0..len / PIECE {
            let piece = start + index * PIECE;
            if !view_to_placeholder(api, piece) {
                // the first: still mapped, as it was; a later one: some are, some are not
                return if index == 0 { ENOMEM } else { EFAULT };
            }
            if fill(api, own.sink.as_ref(), piece) != Filled::Own {
                result = EFAULT;
            }
        }
        result
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unsupported {
    use anyhow::{bail, Result};
    use wasmtime::SharedMemory;

    use super::{Failure, EOPNOTSUPP};

    pub(super) type Object = ();

    #[derive(Default)]
    pub(super) struct Own;

    pub(super) fn prepare() -> Result<()> {
        bail!("not on this host")
    }

    pub(super) fn unprepare() {}

    pub(super) fn back(_memory: &SharedMemory, _maximum: u64) -> Result<(), Failure> {
        Err(Failure { error: anyhow::anyhow!("not on this host"), spoiled: false })
    }

    pub(super) fn map(_object: &(), _own: &mut Own, _memory: &SharedMemory, _user_at: u64, _kernel_at: u64, _len: u64) -> i32 {
        EOPNOTSUPP
    }

    pub(super) fn unmap(_own: &mut Own, _memory: &SharedMemory, _user_at: u64, _len: u64) -> i32 {
        EOPNOTSUPP
    }
}

#[cfg(test)]
mod tests {
    //! The host side alone, on whatever this host is: Linux and macOS (MAP_FIXED), Windows
    //! (placeholders, swaps, the exception handler).
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Arc;

    use wasmtime::{Config, Engine, MemoryType, SharedMemory};

    use super::*;

    const MAXIMUM_PAGES: u32 = 1024;

    fn engine() -> Engine {
        let mut config = Config::new();
        config.wasm_threads(true);
        Engine::new(&config).unwrap()
    }

    fn kernel(engine: &Engine) -> (SharedMemory, Arc<Backing>) {
        let (memory, backing) = kernel_memory(true, MAXIMUM_PAGES as u64 * PAGE, || {
            Ok(SharedMemory::new(engine, MemoryType::shared(8, MAXIMUM_PAGES))?)
        })
        .unwrap();
        (memory, backing.expect("a backing on this host"))
    }

    fn user(engine: &Engine) -> SharedMemory {
        SharedMemory::new(engine, MemoryType::shared(16, MAXIMUM_PAGES)).unwrap()
    }

    fn word(memory: &SharedMemory, at: u64) -> &AtomicU32 {
        unsafe { &*(memory.data().as_ptr().add(at as usize) as *const AtomicU32) }
    }

    #[test]
    fn processes_see_the_same_pages() {
        let engine = engine();
        let (kernel, backing) = kernel(&engine);
        let (one, two) = (user(&engine), user(&engine));
        let (one_aliases, two_aliases) = (Aliases::new(&backing), Aliases::new(&backing));
        word(&kernel, 3 * PAGE + 8).store(7, Ordering::SeqCst);
        word(&one, 5 * PAGE).store(99, Ordering::SeqCst);
        assert_eq!(map(&kernel, &one, Some(&one_aliases), (5 * PAGE) as u32, (2 * PAGE) as u32, (2 * PAGE) as u32), 0);
        assert_eq!(map(&kernel, &two, Some(&two_aliases), (9 * PAGE) as u32, (2 * PAGE) as u32, (2 * PAGE) as u32), 0);
        // what was there went (as MAP_FIXED), the kernel's page is there
        assert_eq!(word(&one, 5 * PAGE).load(Ordering::SeqCst), 0);
        assert_eq!(word(&one, 6 * PAGE + 8).load(Ordering::SeqCst), 7);
        word(&one, 5 * PAGE + 4).fetch_add(5, Ordering::SeqCst);
        assert_eq!(word(&two, 9 * PAGE + 4).fetch_add(1, Ordering::SeqCst), 5);
        assert_eq!(word(&kernel, 2 * PAGE + 4).load(Ordering::SeqCst), 6);
        // unmapped: zero memory of its own again, the other process still shares
        assert_eq!(unmap(&one, Some(&one_aliases), (5 * PAGE) as u32, (2 * PAGE) as u32), 0);
        assert_eq!(word(&one, 6 * PAGE + 8).load(Ordering::SeqCst), 0);
        word(&one, 6 * PAGE + 8).store(1, Ordering::SeqCst);
        assert_eq!(word(&two, 10 * PAGE + 8).load(Ordering::SeqCst), 7);
        assert_eq!(backing.ranges.load(Ordering::SeqCst), 1);
        drop((two_aliases, one_aliases));
        assert_eq!(backing.ranges.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn discarded_ram_reads_as_zeros_and_is_the_hosts_again() {
        let engine = engine();
        let (kernel, backing) = kernel(&engine);
        let at = |page: u64| word(&kernel, page * PAGE);
        for page in 0..4 {
            at(page).store(7, Ordering::SeqCst);
        }
        discard(&kernel, Some(&backing), PAGE as u32, 2 * PAGE as u32);
        // wrong ranges change nothing: off a page, past the end, nothing
        discard(&kernel, Some(&backing), 8, PAGE as u32);
        discard(&kernel, Some(&backing), 0, kernel.data().len() as u32 + PAGE as u32);
        discard(&kernel, Some(&backing), 0, 0);
        let now: Vec<u32> = (0..4).map(|page| at(page).load(Ordering::SeqCst)).collect();
        assert_eq!(now, if cfg!(target_os = "linux") { [7, 0, 0, 7] } else { [7, 7, 7, 7] });
        at(1).store(9, Ordering::SeqCst);
        assert_eq!(at(1).load(Ordering::SeqCst), 9);
    }

    #[test]
    fn unmapping_the_middle_keeps_both_ends() {
        let engine = engine();
        let (kernel, backing) = kernel(&engine);
        let memory = user(&engine);
        let aliases = Aliases::new(&backing);
        for page in 0..4 {
            word(&kernel, page * PAGE).store(page as u32 + 1, Ordering::SeqCst);
        }
        assert_eq!(map(&kernel, &memory, Some(&aliases), (4 * PAGE) as u32, 0, (4 * PAGE) as u32), 0);
        assert_eq!(unmap(&memory, Some(&aliases), (5 * PAGE) as u32, (2 * PAGE) as u32), 0);
        let seen: Vec<u32> = (4..8).map(|page| word(&memory, page * PAGE).load(Ordering::SeqCst)).collect();
        assert_eq!(seen, [1, 0, 0, 4]);
        assert_eq!(backing.ranges.load(Ordering::SeqCst), 2);
        // the whole range again: both ends go
        assert_eq!(unmap(&memory, Some(&aliases), (4 * PAGE) as u32, (4 * PAGE) as u32), 0);
        assert_eq!(word(&memory, 7 * PAGE).load(Ordering::SeqCst), 0);
        assert_eq!(backing.ranges.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn wrong_requests_change_nothing() {
        let engine = engine();
        let (kernel, backing) = kernel(&engine);
        let memory = user(&engine);
        let aliases = Aliases::new(&backing);
        let page = PAGE as u32;
        for (user_at, kernel_at, len) in [
            (2 * page + 4096, 0, page),     // not whole pages
            (2 * page, 4096, page),         // not whole pages
            (2 * page, 0, 0),               // nothing
            (15 * page, 0, 2 * page),       // past the process memory
            (2 * page, 7 * page, 2 * page), // past the kernel memory
        ] {
            assert_eq!(map(&kernel, &memory, Some(&aliases), user_at, kernel_at, len), EINVAL);
        }
        assert_eq!(map(&kernel, &memory, Some(&aliases), 2 * page, 0, page), 0);
        assert_eq!(map(&kernel, &memory, Some(&aliases), 2 * page, page, page), EINVAL); // over a mapping
        assert_eq!(map(&kernel, &memory, None, 3 * page, 0, page), EOPNOTSUPP);
        assert_eq!(unmap(&memory, Some(&aliases), 15 * page, 2 * page), EINVAL);
        assert_eq!(unmap(&memory, Some(&aliases), 6 * page, page), 0); // nothing mapped there
        assert_eq!(backing.ranges.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn grown_memories_map_too() {
        let engine = engine();
        let (kernel, backing) = kernel(&engine);
        let memory = user(&engine);
        let aliases = Aliases::new(&backing);
        kernel.grow(4).unwrap();
        word(&kernel, 10 * PAGE).store(42, Ordering::SeqCst);
        assert_eq!(map(&kernel, &memory, Some(&aliases), 0, (10 * PAGE) as u32, PAGE as u32), 0);
        assert_eq!(word(&memory, 0).load(Ordering::SeqCst), 42);
        memory.grow(4).unwrap();
        word(&memory, 18 * PAGE).store(3, Ordering::SeqCst);
        assert_eq!(map(&kernel, &memory, Some(&aliases), (18 * PAGE) as u32, (10 * PAGE) as u32, PAGE as u32), 0);
        assert_eq!(word(&memory, 18 * PAGE).load(Ordering::SeqCst), 42);
    }

    /// Another thread reads and writes a piece all the time while it is swapped back and forth
    /// (on Windows the exception handler keeps it going; MAP_FIXED never leaves a gap).
    #[test]
    fn accesses_during_swaps_go_on() {
        let engine = engine();
        let (kernel, backing) = kernel(&engine);
        let memory = user(&engine);
        let aliases = Aliases::new(&backing);
        let stop = Arc::new(AtomicBool::new(false));
        let base = memory.data().as_ptr() as usize;
        let toucher = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let cell = unsafe { &*((base + 3 * PAGE as usize + 64) as *const AtomicU32) };
                    cell.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        // back to back most of the time (the next swap begins while the handler still looks at the
        // last one), when the toucher may never get in between two; every 16th round waits until
        // its additions arrive, in the kernel's page and then in the process's own
        let arrives = |cell: &AtomicU32| {
            let before = cell.load(Ordering::SeqCst);
            let start = std::time::Instant::now();
            while cell.load(Ordering::SeqCst) == before {
                if start.elapsed().as_secs() >= 10 {
                    return false;
                }
                std::thread::yield_now();
            }
            true
        };
        // a failure is reported only after the toucher stopped: it would fault in the memory a
        // panic here drops, and end the process before the message
        let failed = (0..2000).find_map(|round| {
            let wait = round % 16 == 0;
            let mapped = map(&kernel, &memory, Some(&aliases), (3 * PAGE) as u32, PAGE as u32, PAGE as u32);
            if mapped != 0 {
                return Some((round, "map", mapped));
            }
            if wait && !arrives(word(&kernel, PAGE + 64)) {
                return Some((round, "no additions in the kernel's page", 0));
            }
            let unmapped = unmap(&memory, Some(&aliases), (3 * PAGE) as u32, PAGE as u32);
            if unmapped != 0 {
                return Some((round, "unmap", unmapped));
            }
            if wait && !arrives(word(&memory, 3 * PAGE + 64)) {
                return Some((round, "no additions in the process's own page", 0));
            }
            None
        });
        stop.store(true, Ordering::SeqCst);
        toucher.join().unwrap();
        assert_eq!(failed, None);
        drop(memory);
    }
}
