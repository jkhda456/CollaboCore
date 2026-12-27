//! Boots the WebAssembly Linux kernel with wasmtime.
//!
//! Shape (the same as the JavaScript host it replaces):
//!   * one `Engine` and one compiled `Module`, one shared linear memory (the guest's RAM),
//!   * the main thread instantiates the module, hands over the device tree and initramfs and
//!     calls `boot()`, then serves requests from the CPUs,
//!   * each virtual CPU is an OS thread with its own `Store` and instance over the same memory;
//!     the guest's atomics and futexes work because the memory is a wasm shared memory.
//!
//! Stage 1 (this file): boot, the boot console, CPU threads, and the timer. Virtio devices and
//! user programs (binfmt_wasm) are separate modules and not wired up yet.
use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use wasmtime::{Caller, Config, Engine, Instance, Linker, Module, Ref, SharedMemory, Store};

use crate::devicetree::{self, Node, Value};

pub const PAGE_SIZE: u64 = 65536;
const KERNEL_MEMORY_MAXIMUM_PAGES: u64 = 0xffff; // 4 GiB - 64 KiB, as the kernel expects

/// Why the guest stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    /// The host stopped it (Stopper).
    Clean,
    /// The guest ended itself: poweroff, halt, reboot or shutdown (reboot(2), which the kernel
    /// reports as a clean termination).
    PowerOff,
    Panic,
}

/// What a CPU thread asks the main thread to do.
enum Request {
    /// Bytes typed at the console, from whatever the host is reading.
    ConsoleInput(Vec<u8>),
    SpawnCpu { function: u32, arg: u32, name: String, user: Option<crate::user::UserContext> },
    BootConsole(Vec<u8>),
    BootConsoleClose,
    RunOnMain { function: u32, arg: u32 },
    /// A device has something for the guest (the host wrote to it from another thread).
    Wake,
    Terminate(Termination),
    CpuExited,
}

/// A wasm trap used to unwind a CPU thread that has halted. Not an error.
#[derive(Debug)]
struct Halt;
impl std::fmt::Display for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "kernel thread halted")
    }
}
impl std::error::Error for Halt {}

fn is_halt(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Halt>())
}

/// Shared by every CPU thread.
pub struct Shared {
    pub engine: Engine,
    /// Every virtio device, in the order the device tree lists them.
    pub devices: crate::virtio::Devices,
    module: Module,
    /// Guest programs already compiled, by the hash of their bytes. Every `posix_spawn` hands
    /// the host the whole program again, and compiling busybox takes about a second, so the
    /// same shell is compiled once and reused for the life of the machine.
    pub programs: Mutex<HashMap<u64, Module>>,
    pub memory: SharedMemory,
    /// The guest's RAM as a host file, for memory shared between processes (shared_map.rs).
    pub shared_backing: Option<Arc<crate::shared_map::Backing>>,
    /// The machine's memory limit, for its programs (BootOptions::memory).
    pub program_memory: Option<Arc<crate::program_memory::Limit>>,
    /// Programs are interrupted on a tick (BootOptions::preempt).
    preempt: bool,
    requests: Mutex<Sender<Request>>,
    /// Where the guest's early kernel messages go (before its console device exists).
    boot_console: Mutex<Box<dyn FnMut(&[u8]) + Send>>,
    exec_log: Option<ExecObserver>,
}

/// One program the guest started (`kernel.exec_log`, with `collabo.execlog=1`): what binfmt_wasm
/// saw once the file was a wasm program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecEvent {
    pub pid: u32,
    pub uid: u32,
    /// The working directory, as the kernel names it.
    pub cwd: String,
    /// The path execve was given.
    pub file: String,
    /// Empty when it failed.
    pub argv: Vec<String>,
    /// Bytes of the record the kernel left out (it keeps 4 KiB); the last part shown is cut.
    pub cut: usize,
    /// 0, or the errno the exec failed with.
    pub errno: i32,
}

pub type ExecObserver = Arc<dyn Fn(ExecEvent) + Send + Sync>;

impl ExecEvent {
    /// The kernel's record: "cwd\0file\0argv0\0argv1\0...", cut to its first bytes.
    pub(crate) fn parse(pid: i32, uid: i32, error: i32, record: &[u8], full_len: usize) -> ExecEvent {
        let mut parts = record.strip_suffix(b"\0").unwrap_or(record).split(|&b| b == 0);
        let mut text = || parts.next().map(|part| String::from_utf8_lossy(part).into_owned());
        let (cwd, file) = (text().unwrap_or_default(), text().unwrap_or_default());
        let argv = std::iter::from_fn(text).collect();
        ExecEvent {
            pid: pid as u32,
            uid: uid as u32,
            cwd,
            file,
            argv,
            cut: full_len.saturating_sub(record.len()),
            errno: -error.min(0),
        }
    }
}

/// Lets a device tell the machine, from any thread, that it has work for the guest. Devices
/// receive one when the machine boots; before that, waking is a no-op.
#[derive(Clone, Default)]
pub struct Waker(Arc<Mutex<Option<Sender<Request>>>>);

impl Waker {
    pub fn wake(&self) {
        if let Some(sender) = self.0.lock().unwrap().as_ref() {
            let _ = sender.send(Request::Wake);
        }
    }

    fn attach(&self, sender: Sender<Request>) {
        *self.0.lock().unwrap() = Some(sender);
    }
}

impl Shared {
    fn send(&self, request: Request) {
        let _ = self.requests.lock().unwrap().send(request);
    }
}

/// Per-store (per-thread) state.
pub struct HostState {
    pub shared: Arc<Shared>,
    is_worker: bool,
    /// Only the main thread answers these.
    devicetree: Vec<u8>,
    initramfs: Vec<u8>,
    /// This thread's kernel instance, once it exists (user programs call back into it).
    pub kernel_instance: Option<Instance>,
    /// The userspace program this thread is running, if any.
    pub user: crate::user::User,
    /// With a memory limit, what this thread's instances may have (program_memory.rs).
    limits: wasmtime::StoreLimits,
}

/// Copies out a range of a guest memory, or `None` if it is out of bounds. The guest may be
/// writing the same bytes concurrently: they are plain data, and every access is checked here.
pub fn guest_bytes(memory: &SharedMemory, address: u32, length: u32) -> Option<Vec<u8>> {
    let data = memory.data();
    let (start, end) = (address as usize, address as usize + length as usize);
    if end > data.len() {
        return None;
    }
    Some(data[start..end].iter().map(|cell| unsafe { *cell.get() }).collect())
}

fn read_memory(memory: &SharedMemory, address: u32, length: u32) -> Result<Vec<u8>> {
    guest_bytes(memory, address, length)
        .ok_or_else(|| anyhow!("guest memory access out of bounds: {address}+{length}"))
}

fn write_memory(memory: &SharedMemory, address: u32, bytes: &[u8]) -> Result<()> {
    let data = memory.data();
    let (start, end) = (address as usize, address as usize + bytes.len());
    if end > data.len() {
        bail!("guest memory write out of bounds: {address}+{}", bytes.len());
    }
    for (cell, byte) in data[start..end].iter().zip(bytes) {
        unsafe { *cell.get() = *byte };
    }
    Ok(())
}

fn now_nsec() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}

/// Registers the host functions the kernel imports. `is_worker` selects the few that differ
/// between the main thread and a CPU thread, exactly as the JavaScript host does.
fn link_kernel(linker: &mut Linker<HostState>) -> Result<()> {
    linker.func_wrap("kernel", "breakpoint", || {})?;
    linker.func_wrap("kernel", "return_address", |_level: i32| -> i32 { 0 })?;
    linker.func_wrap("kernel", "get_now_nsec", || -> i64 { now_nsec() })?;
    linker.func_wrap("kernel", "get_stacktrace", |_buf: i32, _size: i32| {})?;

    linker.func_wrap(
        "kernel",
        "boot_console_write",
        |caller: Caller<'_, HostState>, message: i32, length: i32| -> Result<()> {
            let state = caller.data();
            let bytes = read_memory(&state.shared.memory, message as u32, length as u32)?;
            if state.is_worker {
                state.shared.send(Request::BootConsole(bytes));
            } else {
                (state.shared.boot_console.lock().unwrap())(&bytes);
            }
            Ok(())
        },
    )?;
    linker.func_wrap("kernel", "boot_console_close", |caller: Caller<'_, HostState>| {
        caller.data().shared.send(Request::BootConsoleClose);
    })?;

    linker.func_wrap(
        "kernel",
        "terminate_machine",
        |caller: Caller<'_, HostState>, reason: i32| -> Result<()> {
            let termination = if reason == 0 { Termination::PowerOff } else { Termination::Panic };
            caller.data().shared.send(Request::Terminate(termination));
            Err(anyhow!(Halt))
        },
    )?;
    linker.func_wrap(
        "kernel",
        "exec_log",
        |caller: Caller<'_, HostState>, pid: i32, uid: i32, error: i32, record: i32, len: i32, full_len: i32| {
            let state = caller.data();
            let Some(observer) = &state.shared.exec_log else { return };
            if let Some(record) = guest_bytes(&state.shared.memory, record as u32, len as u32) {
                observer(ExecEvent::parse(pid, uid, error, &record, full_len as u32 as usize));
            }
        },
    )?;
    linker.func_wrap("kernel", "halt_worker", |caller: Caller<'_, HostState>| -> Result<()> {
        if !caller.data().is_worker {
            bail!("the kernel halted the main thread");
        }
        caller.data().shared.send(Request::CpuExited);
        Err(anyhow!(Halt))
    })?;
    linker.func_wrap(
        "kernel",
        "run_on_main",
        |caller: Caller<'_, HostState>, function: i32, arg: i32| {
            caller.data().shared.send(Request::RunOnMain { function: function as u32, arg: arg as u32 });
        },
    )?;
    // Pages whose bytes the kernel has no use for (kept for programs' memory: program_memory.rs).
    linker.func_wrap("kernel", "discard_memory", |caller: Caller<'_, HostState>, address: i32, length: i32| {
        let shared = &caller.data().shared;
        crate::shared_map::discard(&shared.memory, shared.shared_backing.as_ref(), address as u32, length as u32);
    })?;

    // A new kernel thread. `user_memory` says what the child does with this thread's program
    // memory: nothing (a kernel thread), share it (clone), or get a copy of it (fork).
    const USER_MEMORY_NONE: i32 = 0;
    const USER_MEMORY_SHARE: i32 = 1;
    const USER_MEMORY_COPY: i32 = 2;
    linker.func_wrap(
        "kernel",
        "spawn_worker",
        |caller: Caller<'_, HostState>, function: i32, arg: i32, comm: i32, comm_len: i32, user_memory: i32| -> Result<i32> {
            let state = caller.data();
            let name = read_memory(&state.shared.memory, comm as u32, comm_len as u32)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default();
            let user = match user_memory {
                USER_MEMORY_NONE => None,
                USER_MEMORY_SHARE | USER_MEMORY_COPY => {
                    let Some(context) = state.user.context.clone() else { return Ok(-22) };
                    if user_memory == USER_MEMORY_COPY {
                        // Synchronous, as the kernel's ABI requires: the child's memory exists
                        // before this call returns.
                        match crate::user::copy_context(&state.shared.engine, &context, state.shared.program_memory.as_ref()) {
                            Ok(copy) => Some(copy),
                            Err(_) => return Ok(-12), // out of memory
                        }
                    } else {
                        Some(context)
                    }
                }
                _ => return Ok(-22),
            };
            state.shared.send(Request::SpawnCpu { function: function as u32, arg: arg as u32, name, user });
            Ok(0)
        },
    )?;
    Ok(())
}

/// `boot.*` is answered by the main thread only (a CPU thread never asks).
fn link_boot(linker: &mut Linker<HostState>) -> Result<()> {
    fn hand_over(caller: &Caller<'_, HostState>, blob: &[u8], buffer: i32, size: i32) -> Result<i32> {
        let (address, capacity) = (buffer as u32, size as u32);
        if address == 0 && capacity == 0 {
            return Ok(blob.len() as i32);
        }
        if (capacity as usize) < blob.len() {
            bail!("the kernel's buffer is too small: {capacity} < {}", blob.len());
        }
        write_memory(&caller.data().shared.memory, address, blob)?;
        Ok(blob.len() as i32)
    }
    linker.func_wrap(
        "boot",
        "get_devicetree",
        |caller: Caller<'_, HostState>, buffer: i32, size: i32| -> Result<i32> {
            let blob = caller.data().devicetree.clone();
            hand_over(&caller, &blob, buffer, size)
        },
    )?;
    linker.func_wrap(
        "boot",
        "get_initramfs",
        |caller: Caller<'_, HostState>, buffer: i32, size: i32| -> Result<i32> {
            let blob = caller.data().initramfs.clone();
            hand_over(&caller, &blob, buffer, size)
        },
    )?;
    Ok(())
}

/// The imports the kernel needs. The memory is defined against `store` because wasmtime ties
/// externals to a store context; the memory itself is shared by every CPU thread.
fn make_linker(shared: &Arc<Shared>, store: &Store<HostState>) -> Result<Linker<HostState>> {
    let mut linker = Linker::new(&shared.engine);
    linker.define(store, "env", "memory", shared.memory.clone())?;
    link_kernel(&mut linker)?;
    link_boot(&mut linker)?;
    crate::user::link(&mut linker)?;
    link_user_entries(&mut linker)?;
    link_virtio(&mut linker)?;
    Ok(linker)
}

/// `virtio.*`. The kernel only calls these from the main thread (it moves device work there
/// with `run_on_main`), so they run with the main instance and can raise interrupts directly.
fn link_virtio(linker: &mut Linker<HostState>) -> Result<()> {
    linker.func_wrap(
        "virtio",
        "setup",
        |caller: Caller<'_, HostState>, device: i32, config_irq: i32, config_at: i32, config_len: i32| {
            let state = caller.data();
            let mut devices = state.shared.devices.0.lock().unwrap();
            if let Some(connected) = devices.get_mut(device as usize) {
                connected.setup(&state.shared.memory, config_irq as u32, config_at as u32 as u64, config_len as u32);
            }
        },
    )?;
    linker.func_wrap("virtio", "reset", |caller: Caller<'_, HostState>, device: i32| {
        let mut devices = caller.data().shared.devices.0.lock().unwrap();
        if let Some(connected) = devices.get_mut(device as usize) {
            connected.reset();
        }
    })?;
    linker.func_wrap(
        "virtio",
        "enable_vring",
        |caller: Caller<'_, HostState>, device: i32, queue: i32, size: i32, descriptors_at: i32, irq: i32| {
            let state = caller.data();
            let mut devices = state.shared.devices.0.lock().unwrap();
            if let Some(connected) = devices.get_mut(device as usize) {
                connected.enable_queue(
                    &state.shared.memory,
                    queue as u16,
                    size as u16,
                    descriptors_at as u32 as u64,
                    irq as u32,
                );
            }
        },
    )?;
    linker.func_wrap("virtio", "disable_vring", |caller: Caller<'_, HostState>, device: i32, queue: i32| {
        let mut devices = caller.data().shared.devices.0.lock().unwrap();
        if let Some(connected) = devices.get_mut(device as usize) {
            connected.disable_queue(queue as u16);
        }
    })?;
    linker.func_wrap("virtio", "set_features", |_caller: Caller<'_, HostState>, _device: i32, _features: i64| {})?;
    linker.func_wrap(
        "virtio",
        "notify",
        |mut caller: Caller<'_, HostState>, device: i32, queue: i32| -> Result<()> {
            let memory = caller.data().shared.memory.clone();
            let irqs = {
                let devices = caller.data().shared.devices.clone();
                let mut devices = devices.0.lock().unwrap();
                match devices.get_mut(device as usize) {
                    Some(connected) => connected.notify(&memory, queue as u16)?,
                    None => Vec::new(),
                }
            };
            raise_interrupts(&mut caller, &irqs)
        },
    )?;
    Ok(())
}

/// Tells the kernel a device finished something. Re-entering the kernel from a host call it made
/// is what the JavaScript host does too.
fn raise_interrupts(caller: &mut Caller<'_, HostState>, irqs: &[u32]) -> Result<()> {
    if irqs.is_empty() {
        return Ok(());
    }
    let trigger = caller
        .get_export("trigger_irq")
        .and_then(|export| export.into_func())
        .context("the kernel does not export trigger_irq")?
        .typed::<i32, ()>(&*caller)?;
    let mut seen = Vec::new();
    for irq in irqs {
        if seen.contains(irq) {
            continue;
        }
        seen.push(*irq);
        trigger.call(&mut *caller, *irq as i32)?;
    }
    Ok(())
}

/// The `user.*` imports that run guest code, so they need this thread's kernel instance.
fn link_user_entries(linker: &mut Linker<HostState>) -> Result<()> {
    linker.func_wrap(
        "user",
        "instantiate",
        |mut caller: Caller<'_, HostState>, fresh_memory: i32| -> Result<()> {
            let kernel = caller.data().kernel_instance.context("the kernel instance is not ready")?;
            crate::user::instantiate(&mut caller, &kernel, fresh_memory != 0)
        },
    )?;
    linker.func_wrap("user", "call", |mut caller: Caller<'_, HostState>| -> Result<()> {
        crate::user::call(&mut caller)
    })?;
    linker.func_wrap(
        "user",
        "call_signal_handler",
        |mut caller: Caller<'_, HostState>, function: i32, signal: i32| -> Result<()> {
            crate::user::call_signal_handler(&mut caller, function as u32, signal)
        },
    )?;
    linker.func_wrap(
        "user",
        "call_siginfo_handler",
        |mut caller: Caller<'_, HostState>, trampoline: i32, function: i32, signal: i32| -> Result<i32> {
            crate::user::call_siginfo_handler(&mut caller, trampoline as u32, function, signal)
        },
    )?;
    Ok(())
}

/// Calls `__indirect_function_table[function](arg)`, the kernel's entry point for a CPU thread
/// and for work the main thread must run.
fn call_indirect(store: &mut Store<HostState>, instance: &Instance, function: u32, arg: u32) -> Result<()> {
    let table = instance
        .get_table(&mut *store, "__indirect_function_table")
        .context("the kernel does not export __indirect_function_table")?;
    let entry = table.get(&mut *store, function as u64).context("function index out of range")?;
    let func = match entry {
        Ref::Func(Some(func)) => func,
        _ => bail!("no function at table index {function}"),
    };
    let results = func.ty(&*store).results().len();
    let mut out = vec![wasmtime::Val::I32(0); results];
    func.call(&mut *store, &[wasmtime::Val::I32(arg as i32)], &mut out)?;
    Ok(())
}

/// One virtual CPU: its own store and instance over the shared memory.
fn run_cpu(shared: Arc<Shared>, function: u32, arg: u32, user: Option<crate::user::UserContext>) -> Result<()> {
    let preempt = shared.preempt;
    let mut store = with_ticks(Store::new(
        &shared.engine,
        HostState {
            shared: shared.clone(),
            is_worker: true,
            devicetree: Vec::new(),
            initramfs: Vec::new(),
            kernel_instance: None,
            user: Default::default(),
            limits: crate::program_memory::tables(),
        },
    ), preempt);
    store.data_mut().user.context = user.clone();
    let linker = make_linker(&shared, &store)?;
    let instance = linker.instantiate(&mut store, &shared.module)?;
    store.data_mut().kernel_instance = Some(instance);
    // A thread that inherits a program runs in it from its first instruction.
    if user.is_some() {
        crate::user::instantiate(&mut store, &instance, false)?;
    }
    match call_indirect(&mut store, &instance, function, arg) {
        Ok(()) => Ok(()),
        Err(error) if is_halt(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Stops a running machine from another thread.
#[derive(Clone)]
pub struct Stopper(Sender<Request>);

impl Stopper {
    pub fn stop(&self) {
        let _ = self.0.send(Request::Terminate(Termination::Clean));
    }
}

/// A booted machine. Dropping it stops the guest.
pub struct Machine {
    shared: Arc<Shared>,
    requests: Receiver<Request>,
    store: Store<HostState>,
    instance: Instance,
    pub termination: Option<Termination>,
}

pub struct BootOptions {
    pub kernel: Vec<u8>,
    /// Virtio devices, in device tree order.
    pub devices: Vec<Box<dyn crate::virtio::Device>>,
    /// Extra kernel command line arguments (after `console=hvc0`).
    pub args: Vec<String>,
    pub cpus: u32,
    /// The cpio archive the kernel unpacks as its root filesystem.
    pub initcpio: Vec<u8>,
    /// Receives the guest's early kernel messages.
    pub boot_console: Box<dyn FnMut(&[u8]) + Send>,
    /// Receives every program the guest starts (the kernel reports them only when this is set).
    pub exec_log: Option<ExecObserver>,
    /// Interrupt a program running its own code every EPOCH_TICK, so that a loop without
    /// syscalls still gives up its cpu and takes signals (SIGKILL too). It costs a check in every
    /// loop and call of the guest's code: nothing for code that waits on I/O, up to about 15% for
    /// an interpreter's inner loop (Python, a shell); `--no-preempt` turns it off.
    pub preempt: bool,
    /// Memory shared between processes (shared_map.rs): the guest's RAM is a host memfd, whose
    /// pages the kernel can map into processes. `--no-shared-memory` turns it off.
    pub share_memory: bool,
    /// The most memory the guest gets, its RAM and its programs' memory together, in bytes
    /// (program_memory.rs). `None`: 4 GiB of RAM, and what its programs allocate beside it.
    pub memory: Option<u64>,
}

/// Native stack a guest thread's WebAssembly may use (wasmtime's `max_wasm_stack`).
pub const MAX_WASM_STACK: usize = 32 << 20;
/// Stack of the host threads that run guest CPUs: the wasm stack plus room for the host's own
/// frames (wasmtime, the kernel's host functions).
const CPU_THREAD_STACK: usize = MAX_WASM_STACK + (8 << 20);
/// How often a program running its own code is interrupted (user::on_epoch): the latency of a
/// signal to a loop that makes no syscalls, and of the scheduler taking its cpu back.
const EPOCH_TICK: std::time::Duration = std::time::Duration::from_millis(10);

/// The engine's settings: every machine's, and `compile`'s (precompile.rs), whose programs are
/// only used by an engine with the same compile settings (program_cache::settings_name).
pub fn engine_config(preempt: bool) -> Config {
    let mut config = Config::new();
    // Guest programs are compiled with LLVM's setjmp/longjmp lowering, which uses the
    // exception-handling instructions.
    config.wasm_threads(true).wasm_simd(true).wasm_bulk_memory(true).wasm_exceptions(true);
    // Guest programs that recurse deeply (a JavaScript engine's interpreter, say) need more
    // than wasmtime's 512 KiB of native stack, or a deep call traps and takes the whole
    // machine down. CPU threads are spawned with room for it (CPU_THREAD_STACK).
    config.max_wasm_stack(MAX_WASM_STACK);
    // WebAssembly has no asynchronous trap: without a check compiled into loops and calls, a
    // program that makes no syscalls never gives the kernel its cpu back, nor takes a signal
    // (not even SIGKILL). The check is a load and a compare; a thread bumps the epoch.
    config.epoch_interruption(preempt);
    config
}

/// A new store's tick (with preemption) and memory limit (with one): every store gets them, the
/// kernel's code passes through both unchanged.
fn with_ticks(mut store: Store<HostState>, preempt: bool) -> Store<HostState> {
    if store.data().shared.program_memory.is_some() {
        store.limiter(|state| &mut state.limits);
        store.shared_memory_growing(crate::program_memory::growing);
    }
    if preempt {
        store.epoch_deadline_callback(crate::user::on_epoch);
        store.set_epoch_deadline(1);
    }
    store
}

impl Machine {
    pub fn boot(options: BootOptions) -> Result<Machine> {
        let engine = Engine::new(&engine_config(options.preempt))?;
        crate::program_cache::check_images(&engine);
        if options.preempt {
            let ticks = engine.weak();
            std::thread::Builder::new().name("epoch".into()).spawn(move || loop {
                std::thread::sleep(EPOCH_TICK);
                match ticks.upgrade() {
                    Some(engine) => engine.increment_epoch(),
                    None => break,
                }
            })?;
        }
        // kept compiled on disk as large programs are (program_cache.rs): no compile at boot
        let module = crate::program_cache::load_or_compile(&engine, &options.kernel).context("compiling the kernel")?;

        let (memory_type, kernel_pages) = crate::module_info::memory_import(&options.kernel)?;
        let ram_pages = match options.memory {
            Some(bytes) => (bytes / PAGE_SIZE).min(KERNEL_MEMORY_MAXIMUM_PAGES),
            None => KERNEL_MEMORY_MAXIMUM_PAGES,
        };
        if options.memory.is_some() && !module.exports().any(|export| export.name() == "program_memory_grow") {
            bail!("this kernel cannot hold programs to a memory limit (--memory): it has no program_memory_grow");
        }
        let initcpio_address = kernel_pages * PAGE_SIZE;
        let initcpio_pages = (options.initcpio.len() as u64).div_ceil(PAGE_SIZE);
        let initial_pages = kernel_pages + initcpio_pages;
        if initial_pages >= ram_pages {
            bail!("the first image does not fit in {} MiB of memory", ram_pages * PAGE_SIZE >> 20);
        }
        if !memory_type.is_shared {
            bail!("the kernel must import a shared memory");
        }
        // backed (shared_map.rs) before anything is written to it: the host's object takes the
        // memory's place, not its bytes
        let (memory, shared_backing) =
            crate::shared_map::kernel_memory(options.share_memory, ram_pages * PAGE_SIZE, || {
                SharedMemory::new(
                    &engine,
                    wasmtime::MemoryType::shared(initial_pages as u32, ram_pages as u32),
                )
                .context("allocating the guest's memory")
            })?;

        let sections = crate::module_info::custom_section(&options.kernel, ".linux.sections")?;
        let initramfs = crate::module_info::custom_section(&options.kernel, ".linux.initramfs")?;

        // Built before the console closure and the devices are moved into the machine.
        // Transport features the host always offers: virtio 1.0, packed rings (what the host
        // transport implements), and indirect descriptors.
        const TRANSPORT_FEATURES: u64 = (1 << 32) | (1 << 34) | (1 << 28);
        let device_descriptions: Vec<(u32, u64, Vec<u8>)> = options
            .devices
            .iter()
            .map(|device| (device.device_id(), device.features() | TRANSPORT_FEATURES, device.config()))
            .collect();
        let devicetree = build_devicetree(
            &options,
            &sections,
            initcpio_address,
            ram_pages * PAGE_SIZE,
            &device_descriptions,
        );

        let (sender, requests) = channel();
        let mut devices = options.devices;
        let waker = Waker::default();
        waker.attach(sender.clone());
        for device in devices.iter_mut() {
            device.attach_waker(waker.clone());
        }
        let devices = crate::virtio::Devices::new(devices);
        let shared = Arc::new(Shared {
            engine,
            devices,
            module,
            programs: Mutex::new(HashMap::new()),
            memory,
            shared_backing,
            program_memory: options.memory.map(crate::program_memory::Limit::new),
            preempt: options.preempt,
            requests: Mutex::new(sender),
            boot_console: Mutex::new(options.boot_console),
            exec_log: options.exec_log.clone(),
        });

        // The initramfs the caller supplies is copied straight after the kernel image, and the
        // device tree tells the kernel where to find it.
        if !options.initcpio.is_empty() {
            write_memory(&shared.memory, initcpio_address as u32, &options.initcpio)?;
        }
        let mut store = with_ticks(Store::new(
            &shared.engine,
            HostState {
                shared: shared.clone(),
                is_worker: false,
                devicetree,
                initramfs,
                kernel_instance: None,
                user: Default::default(),
                limits: crate::program_memory::tables(),
            },
        ), options.preempt);
        let linker = make_linker(&shared, &store)?;
        let instance = linker.instantiate(&mut store, &shared.module)?;
        store.data_mut().kernel_instance = Some(instance);
        instance.get_typed_func::<(), ()>(&mut store, "boot")?.call(&mut store, ())?;

        Ok(Machine { shared, requests, store, instance, termination: None })
    }

    /// Serves the guest until it stops. CPU threads do the work; this thread answers them.
    pub fn run(&mut self) -> Result<Termination> {
        let mut cpus = 0usize;
        loop {
            let request = match self.requests.recv() {
                Ok(request) => request,
                Err(_) => return Ok(self.termination.unwrap_or(Termination::Clean)),
            };
            match request {
                Request::SpawnCpu { function, arg, name, user } => {
                    let shared = self.shared.clone();
                    cpus += 1;
                    std::thread::Builder::new().name(name).stack_size(CPU_THREAD_STACK).spawn(move || {
                        if let Err(error) = run_cpu(shared.clone(), function, arg, user) {
                            eprintln!("collabo-core: cpu thread failed: {error:?}");
                            shared.send(Request::Terminate(Termination::Panic));
                        }
                    })?;
                }
                Request::BootConsole(bytes) => (self.shared.boot_console.lock().unwrap())(&bytes),
                Request::ConsoleInput(bytes) => self.deliver_console_input(&bytes)?,
                Request::Wake => self.poll_devices()?,
                Request::BootConsoleClose => {}
                Request::RunOnMain { function, arg } => {
                    call_indirect(&mut self.store, &self.instance, function, arg)?;
                }
                Request::CpuExited => {
                    cpus = cpus.saturating_sub(1);
                }
                Request::Terminate(reason) => {
                    self.termination = Some(reason);
                    return Ok(reason);
                }
            }
            let _ = cpus;
        }
    }

    /// A handle that stops the machine from another thread.
    pub fn stopper(&self) -> Stopper {
        Stopper(self.shared.requests.lock().unwrap().clone())
    }

    /// A handle the host can use to type into the guest console from another thread.
    pub fn console_input(&self) -> Sender<Vec<u8>> {
        let requests = self.shared.requests.lock().unwrap().clone();
        let (sender, receiver) = channel::<Vec<u8>>();
        std::thread::spawn(move || {
            while let Ok(bytes) = receiver.recv() {
                if requests.send(Request::ConsoleInput(bytes)).is_err() {
                    break;
                }
            }
        });
        sender
    }

    /// Gives every device a chance to hand the guest what the host has queued for it.
    fn poll_devices(&mut self) -> Result<()> {
        let memory = self.shared.memory.clone();
        let devices = self.shared.devices.clone();
        let mut irqs = Vec::new();
        {
            let mut devices = devices.0.lock().unwrap();
            for connected in devices.iter_mut() {
                irqs.extend(connected.poll(&memory)?);
            }
        }
        self.raise(irqs)
    }

    /// Hands typed bytes to the console device and tells the kernel about them.
    fn deliver_console_input(&mut self, bytes: &[u8]) -> Result<()> {
        let memory = self.shared.memory.clone();
        let devices = self.shared.devices.clone();
        let mut irqs = Vec::new();
        {
            let mut devices = devices.0.lock().unwrap();
            for connected in devices.iter_mut() {
                irqs.extend(connected.console_input(bytes, &memory)?);
            }
        }
        self.raise(irqs)
    }

    /// Tells the kernel that these interrupt lines have fired, each one once.
    fn raise(&mut self, irqs: Vec<u32>) -> Result<()> {
        if irqs.is_empty() {
            return Ok(());
        }
        let trigger = self.instance.get_typed_func::<i32, ()>(&mut self.store, "trigger_irq")?;
        let mut seen = Vec::new();
        for irq in irqs {
            if seen.contains(&irq) {
                continue;
            }
            seen.push(irq);
            trigger.call(&mut self.store, irq as i32)?;
        }
        Ok(())
    }
}

fn build_devicetree(
    options: &BootOptions,
    sections: &[u8],
    initcpio_address: u64,
    memory_size: u64,
    device_descriptions: &[(u32, u64, Vec<u8>)],
) -> Vec<u8> {
    let mut root = Node::default();
    root.prop("#address-cells", Value::U32(1));
    root.prop("#size-cells", Value::U32(1));
    {
        let chosen = root.child("chosen");
        let mut seed = [0u8; 64];
        getrandom(&mut seed);
        chosen.prop("rng-seed", Value::Bytes(seed.to_vec()));
        let args = if options.args.is_empty() { String::new() } else { format!(" {}", options.args.join(" ")) };
        // collabo.wasmstack: how deep guest programs may recurse (bytes of native wasm stack).
        // collabo.version: this engine's version, for the guest's `version` command.
        // collabo.memory: programs' memory is taken from RAM (program_memory.rs).
        // collabo.execlog: the kernel reports every exec (kernel.exec_log).
        let exec_log = if options.exec_log.is_some() { " collabo.execlog=1" } else { "" };
        let memory = if options.memory.is_some() { " collabo.memory=1" } else { "" };
        let version = env!("CARGO_PKG_VERSION");
        chosen.prop(
            "bootargs",
            Value::Str(format!("console=hvc0 collabo.wasmstack={MAX_WASM_STACK} collabo.version={version}{memory}{exec_log}{args}")),
        );
        chosen.prop("ncpus", Value::U32(options.cpus));
        if !options.initcpio.is_empty() {
            chosen.prop("linux,initrd-start", Value::U32(initcpio_address as u32));
            chosen.prop("linux,initrd-end", Value::U32(initcpio_address as u32 + options.initcpio.len() as u32));
        }
        // The kernel reads its section table as a node of name -> [start, size] cells.
        let table = chosen.child("sections");
        for (name, cells) in crate::module_info::parse_sections(sections) {
            table.prop(&name, Value::Cells(cells));
        }
    }
    root.child("aliases");
    {
        let memory = root.child("memory");
        memory.prop("device_type", Value::Str("memory".into()));
        memory.prop("reg", Value::Cells(vec![0, memory_size as u32]));
    }
    {
        let reserved = root.child("reserved-memory");
        reserved.prop("#address-cells", Value::U32(1));
        reserved.prop("#size-cells", Value::U32(1));
        reserved.prop("ranges", Value::Empty);
    }
    for (index, device) in device_descriptions.iter().enumerate() {
        let node = root.child(&format!("virtio{index}"));
        node.prop("compatible", Value::Str("virtio,wasm".into()));
        node.prop("host-id", Value::U32(index as u32));
        node.prop("virtio-device-id", Value::U32(device.0));
        node.prop("features", Value::U64(device.1));
        node.prop("config", Value::Bytes(device.2.clone()));
    }
    let reservations: Vec<(u64, u64)> = if options.initcpio.is_empty() {
        Vec::new()
    } else {
        vec![(initcpio_address, options.initcpio.len() as u64)]
    };
    devicetree::generate(&root, &reservations, 0)
}

fn getrandom(buffer: &mut [u8]) {
    use rand::RngCore;
    rand::rng().fill_bytes(buffer);
}
