//! Compiled code for a program that translates other code: the arm64 compatibility layer
//! (kernel/arm64-compat) turns the hot parts of an arm64 program into small WebAssembly modules,
//! which only the host can compile and make callable. It asks through syscalls that Linux has none
//! of (`SYSCALL`; dylink.rs explains why not imports), answered here:
//!
//!   caps() -> bits                        what may be used (`CAPS`)
//!   compile(bytes, len, slot, flags) -> n compile a module that imports env.memory and env.table
//!                                         (the program's own) and exports the function "f", and
//!                                         put "f" in that slot of this thread's function table:
//!                                         now if it was compiled before, else once it is
//!                                         0: it will be; negative: not (the slot is as it was)
//!   free(slot)                            the function the slot had before
//!
//! Every thread is an instance with a table of its own (dylink.rs), and the layer has a CPU, with
//! slots, per thread: what one thread installs no other sees. A store keeps its instances until it
//! ends, so a thread may only install so many (`INSTALLS`); compiled modules are shared.
//!
//! Compiling takes milliseconds, the code meanwhile runs interpreted: threads of the engine's own
//! compile (`WORKERS`), and the thread that asked takes the result at its next call here or tick
//! (user::on_epoch).
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use anyhow::{bail, Context as _, Result};
use wasmtime::{AsContext, AsContextMut, Caller, Engine, Extern, Instance, Module, Ref, SharedMemory, Table};

use crate::machine::HostState;

pub const SYSCALL: i32 = 0x7d00_0100;

/// Available; 32-bit memory; shared memory; the program's table offered; SIMD; fused multiply-add
/// (wasmtime's relaxed_madd always is); modules enter each other through the table.
const CAPS: i32 = 1 | 2 | 8 | 16 | 32 | 64 | 512;
/// A thread's: a store keeps the code of all of them, and takes 10000 instances (wasmtime's default
/// limit).
const INSTALLS: usize = 5000;
/// The largest module (the layer's own limit is lower).
const LARGEST: usize = 1 << 20;
/// Compiling threads, and the modules that may wait for them: past that the layer interprets.
const WORKERS: usize = 2;
const WAITING: usize = 256;
/// Modules remembered for other threads and later programs; past that they are forgotten (the stores
/// that use them keep them).
const KNOWN: usize = 2000;

/// A module that is being compiled, or was.
type Compiled = Arc<OnceLock<Option<Module>>>;

struct Job {
    engine: Engine,
    bytes: Vec<u8>,
    result: Compiled,
}

#[derive(Default)]
struct Compiler {
    known: Mutex<HashMap<String, Compiled>>,
    queue: Mutex<VecDeque<Job>>,
    more: Condvar,
}

fn compiler() -> &'static Compiler {
    static COMPILER: OnceLock<&'static Compiler> = OnceLock::new();
    COMPILER.get_or_init(|| {
        let compiler: &'static Compiler = Box::leak(Box::default());
        for _ in 0..WORKERS {
            let _ = std::thread::Builder::new().name("jit".into()).spawn(move || loop {
                let job = {
                    let mut queue = compiler.queue.lock().unwrap();
                    loop {
                        match queue.pop_front() {
                            Some(job) => break job,
                            None => queue = compiler.more.wait(queue).unwrap(),
                        }
                    }
                };
                let _ = job.result.set(Module::from_binary(&job.engine, &job.bytes).ok());
            });
        }
        compiler
    })
}

/// A thread's side (`User`).
#[derive(Default)]
pub struct Thread {
    installs: usize,
    /// What the slots in use held before
    before: HashMap<u32, Ref>,
    /// Asked for, not in yet
    pending: Vec<(u32, Compiled)>,
}

fn table(mut store: impl AsContextMut<Data = HostState>) -> Result<Table> {
    let main = store.as_context().data().user.instance.context("no program is running")?;
    main.get_table(store.as_context_mut(), "__indirect_function_table").context("the program exports no function table")
}

fn memory(store: impl AsContext<Data = HostState>) -> Result<SharedMemory> {
    Ok(store.as_context().data().user.context.as_ref().context("no program is running")?.memory.clone())
}

fn install(mut store: impl AsContextMut<Data = HostState>, slot: u32, module: &Module) -> Result<()> {
    let memory = memory(store.as_context())?;
    let table = table(store.as_context_mut())?;
    let before = table.get(store.as_context_mut(), u64::from(slot)).context("no such table slot")?;
    let mut imports = Vec::new();
    for import in module.imports() {
        imports.push(match (import.module(), import.name()) {
            ("env", "memory") => Extern::SharedMemory(memory.clone()),
            ("env", "table") => Extern::Table(table),
            (module, name) => bail!("unknown import {module}.{name}"),
        });
    }
    let instance = Instance::new(store.as_context_mut(), module, &imports)?;
    let f = instance.get_func(store.as_context_mut(), "f").context("the module exports no f")?;
    table.set(store.as_context_mut(), u64::from(slot), Ref::Func(Some(f)))?;
    let mut context = store.as_context_mut();
    let thread = &mut context.data_mut().user.jit;
    thread.installs += 1;
    thread.before.entry(slot).or_insert(before);
    Ok(())
}

/// Puts what has been compiled since into this thread's table.
pub fn take_finished(mut store: impl AsContextMut<Data = HostState>) {
    if !store.as_context().data().user.jit.pending.iter().any(|(_, compiled)| compiled.get().is_some()) {
        return;
    }
    let mut context = store.as_context_mut();
    let (finished, rest) = std::mem::take(&mut context.data_mut().user.jit.pending).into_iter().partition(|(_, c)| c.get().is_some());
    context.data_mut().user.jit.pending = rest;
    let finished: Vec<(u32, Compiled)> = finished;
    for (slot, compiled) in finished {
        if let Some(Some(module)) = compiled.get() {
            // one that does not go in leaves the slot as it was: interpreted
            let _ = install(store.as_context_mut(), slot, module);
        }
    }
}

/// Whether the module runs code as it is instantiated: a tick may do that (`take_finished`), in the
/// middle of the program. One that cannot be read is said to: it is refused either way.
fn has_start(bytes: &[u8]) -> bool {
    let mut at = 8;
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let (mut size, mut shift) = (0u64, 0);
        loop {
            let Some(&byte) = bytes.get(at) else { return true };
            at += 1;
            size |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
            if shift > 28 {
                return true;
            }
        }
        if id == 8 {
            return true;
        }
        at += size as usize;
    }
    at != bytes.len()
}

fn compile(caller: &mut Caller<'_, HostState>, address: u32, len: u32, slot: u32) -> Result<()> {
    let thread = &caller.data().user.jit;
    if thread.installs + thread.pending.len() >= INSTALLS || len as usize > LARGEST {
        bail!("no more");
    }
    let bytes = crate::machine::guest_bytes(&memory(&*caller)?, address, len).context("guest memory out of bounds")?;
    if has_start(&bytes) {
        bail!("a module with a start function");
    }
    let key = crate::program_cache::sha256_hex(&bytes);
    let compiler = compiler();
    let known = compiler.known.lock().unwrap().get(&key).cloned();
    let compiled = match known {
        Some(compiled) => compiled,
        None => {
            let mut queue = compiler.queue.lock().unwrap();
            if queue.len() >= WAITING {
                bail!("too many waiting");
            }
            let result = Compiled::default();
            queue.push_back(Job { engine: caller.data().shared.engine.clone(), bytes, result: result.clone() });
            compiler.more.notify_one();
            let mut known = compiler.known.lock().unwrap();
            if known.len() >= KNOWN {
                known.clear();
            }
            known.insert(key, result.clone());
            result
        }
    };
    if let Some(module) = compiled.get() {
        return install(&mut *caller, slot, module.as_ref().context("it does not compile")?);
    }
    caller.data_mut().user.jit.pending.push((slot, compiled));
    Ok(())
}

/// Answers the calls above; None: not one of them.
pub fn syscall(caller: &mut Caller<'_, HostState>, nr: i32, a: [i32; 5]) -> Option<Result<i32>> {
    let op = nr.wrapping_sub(SYSCALL);
    if !(0..3).contains(&op) {
        return None;
    }
    let slot = |slot: i32| slot as u32;
    Some(Ok(match op {
        0 => CAPS,
        1 => {
            take_finished(&mut *caller);
            match compile(caller, a[0] as u32, a[1] as u32, slot(a[2])) {
                Ok(()) => 0,
                Err(_) => -1,
            }
        }
        _ => {
            let slot = slot(a[0]);
            let thread = &mut caller.data_mut().user.jit;
            thread.pending.retain(|(pending, _)| *pending != slot);
            if let Some(before) = thread.before.remove(&slot) {
                if let Ok(table) = table(&mut *caller) {
                    let _ = table.set(&mut *caller, u64::from(slot), before);
                }
            }
            0
        }
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn modules_with_a_start_function_are_found() {
        let with = |sections: &[u8]| [b"\0asm\x01\0\0\0", sections].concat();
        assert!(!super::has_start(&with(&[])));
        // a type section, a custom section
        assert!(!super::has_start(&with(&[1, 4, 1, 0x60, 0, 0, 0, 2, 1, b'x'])));
        assert!(super::has_start(&with(&[1, 4, 1, 0x60, 0, 0, 8, 1, 0])));
        // cut short, a size without an end
        assert!(super::has_start(&with(&[1, 4, 1])));
        assert!(super::has_start(&with(&[1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80])));
    }
}
