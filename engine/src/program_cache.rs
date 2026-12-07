//! Compiled guest programs on disk.
//!
//! Compiling a large guest program takes the host tens of seconds and gigabytes of memory (the wpe
//! add-on's browser is 170 MB of WebAssembly: about 20 s and 2.5 GB), and every new machine did it
//! again. Even a mid-sized one is worth keeping: python3 (16 MB) took 10 s at its first start in
//! every machine, and the kernel itself (6 MB) was compiled at every boot. A program (or library,
//! or the kernel) of at least [`LARGE`] bytes is compiled once and kept, serialized, in the cache
//! directory, named by the SHA-256 of its bytes and a hash of the engine's compile settings; later
//! machines map that file instead, which takes milliseconds, and its code is file-backed: shared
//! by the machines that run it, and pages the kernel can drop and read again. With the settings in
//! the name, engines that differ (`--no-preempt`) keep a file each instead of replacing each
//! other's; wasmtime still checks that a file was made by the same wasmtime with the same
//! settings, and one that was not is compiled again and replaced.
//!
//! The directory: `$COLLABO_PROGRAM_CACHE`, else `$XDG_CACHE_HOME/collabo-core/programs`, else
//! `~/.cache/collabo-core/programs` (`%LOCALAPPDATA%\collabo-core\programs` on Windows).
//! `COLLABO_PROGRAM_CACHE=off` turns it off. Files are only ever written by the engine; the oldest
//! unused ones go when the directory grows past [`BUDGET`].
//!
//! Before the directory, the images a machine boots with: an add-on's programs can be compiled
//! into its own cpio file (`collabo-core-engine compile`, precompile.rs; compiled_image.rs), and
//! [`add_image`] makes those known (image_fs.rs, as it opens the images). They are mapped from
//! there as the directory's files are, and go with the file when the add-on is downloaded again.

use std::collections::HashMap;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use anyhow::Result;
use wasmtime::{Engine, Module};

/// Smaller programs compile in well under a second; the directory does not keep them (an image
/// they were compiled into does).
const LARGE: usize = 1 << 20;
/// What the directory may hold before the least recently used files are deleted.
const BUDGET: u64 = 2 << 30;

/// Compiles `bytes`, or maps what was compiled from the same bytes before: into an image this
/// machine booted with, or by an earlier machine.
pub fn load_or_compile(engine: &Engine, bytes: &[u8]) -> Result<Module> {
    let large = bytes.len() >= LARGE;
    if !large && IN_IMAGES.lock().unwrap().is_empty() {
        return compile(engine, bytes);
    }
    let name = sha256_hex(bytes);
    if let Some(module) = from_image(engine, &name) {
        return Ok(module);
    }
    let Some(dir) = cache_dir().filter(|_| large) else {
        return compile(engine, bytes);
    };
    let path = dir.join(file_name(engine, &name));
    if path.is_file() {
        // SAFETY: the file is the engine's own serialization (written below, renamed into place
        // whole), in the user's own cache directory; wasmtime refuses one made by another
        // wasmtime or with other settings.
        match unsafe { Module::deserialize_file(engine, &path) } {
            Ok(module) => {
                touch(&path);
                return Ok(module);
            }
            Err(error) => crate::host_notice(format!("[collabo-core] compiling again ({}: {error})", path.display())),
        }
    }
    let module = compile(engine, bytes)?;
    match store(&module, &dir, &path) {
        // the mapped file instead of the compiled copy in memory
        Ok(()) => match unsafe { Module::deserialize_file(engine, &path) } {
            Ok(mapped) => {
                drop(module);
                give_back_freed_memory();
                Ok(mapped)
            }
            Err(_) => Ok(module),
        },
        Err(error) => {
            crate::host_notice(format!("[collabo-core] could not keep the compiled program in {}: {error}", dir.display()));
            Ok(module)
        }
    }
}

/// A program's SHA-256, lowercase hex: what both kinds of compiled copies are found by.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// A hash of the engine's compile settings (and of its wasmtime): code compiled with other
/// settings is not this engine's.
pub fn settings_name(engine: &Engine) -> String {
    let mut settings = std::collections::hash_map::DefaultHasher::new();
    engine.precompile_compatibility_hash().hash(&mut settings);
    format!("{:016x}", settings.finish())
}

/// The name of the directory's file for the program with SHA-256 `name`.
fn file_name(engine: &Engine, name: &str) -> String {
    format!("{name}-{}.cwasm", settings_name(engine))
}

/// The directory's file for that program, if there is one (`compile` copies it rather than
/// compiling again).
pub fn cached_file(engine: &Engine, name: &str) -> Option<PathBuf> {
    Some(cache_dir()?.join(file_name(engine, name))).filter(|path| path.is_file())
}

/// A program compiled into an image.
struct InImage {
    file: Arc<File>,
    offset: u64,
    length: usize,
    image: PathBuf,
}

/// The programs compiled into the images this process opened, by (SHA-256, settings).
static IN_IMAGES: LazyLock<Mutex<HashMap<(String, String), InImage>>> = LazyLock::new(Default::default);
/// The images with compiled programs, and the settings those are for, or None when another
/// engine compiled them (to say when they are not this engine's).
static STAMPED: LazyLock<Mutex<Vec<(PathBuf, Option<String>)>>> = LazyLock::new(Default::default);

/// Makes the programs compiled into `image` known. `file` is open on it, for mapping them. Only
/// this engine's (its version): another with the same wasmtime and settings would take them, but
/// what it compiles may differ all the same (our patches of wasmtime), and `compile` and the
/// launcher go by the version too.
pub fn add_image(image: &Path, file: File, stamp: &crate::compiled_image::Stamp) {
    let ours = stamp.engine == env!("CARGO_PKG_VERSION");
    let mut stamped = STAMPED.lock().unwrap();
    if !stamped.iter().any(|(path, _)| path == image) {
        stamped.push((image.to_path_buf(), ours.then(|| stamp.settings.clone())));
    }
    if !ours {
        return;
    }
    let file = Arc::new(file);
    let mut known = IN_IMAGES.lock().unwrap();
    for program in &stamp.programs {
        let Ok(length) = usize::try_from(program.length) else { continue };
        known.insert(
            (program.sha256.clone(), stamp.settings.clone()),
            InImage { file: file.clone(), offset: program.offset, length, image: image.to_path_buf() },
        );
    }
}

/// Says which images hold programs compiled for another engine or other settings: those are
/// compiled at their first run again, as if the image had none, until compiled into it again.
pub fn check_images(engine: &Engine) {
    let settings = settings_name(engine);
    for (image, theirs) in STAMPED.lock().unwrap().iter() {
        if theirs.as_ref() != Some(&settings) {
            eprintln!(
                "[collabo-core] {}: its compiled programs are for another engine or other settings; they compile \
                 at first run (launcher --addons compile NAME compiles them into it again)",
                image.display()
            );
        }
    }
}

/// The program with SHA-256 `name` from an image, mapped where it is.
fn from_image(engine: &Engine, name: &str) -> Option<Module> {
    let known = IN_IMAGES.lock().unwrap();
    let program = known.get(&(name.to_string(), settings_name(engine)))?;
    let file = program.file.try_clone().ok()?;
    // SAFETY: the bytes are the engine's own serialization, written into the image by `compile`
    // and found through the image's stamp (its CRC'd index); wasmtime refuses one made by another
    // wasmtime or with other settings. The image is replaced only by renaming a new file over it,
    // so the open file stays what it was.
    match unsafe { Module::deserialize_open_file_range(engine, file, program.offset, program.length) } {
        Ok(module) => Some(module),
        Err(error) => {
            crate::host_notice(format!("[collabo-core] compiling again ({}: {error})", program.image.display()));
            None
        }
    }
}

/// Where the program with SHA-256 `name` is in an image, for `settings` (tests).
#[cfg(test)]
pub fn image_program(name: &str, settings: &str) -> Option<(u64, usize)> {
    IN_IMAGES.lock().unwrap().get(&(name.to_string(), settings.to_string())).map(|p| (p.offset, p.length))
}

/// Whether the program is mapped from an image (tests).
#[cfg(test)]
pub fn in_image(engine: &Engine, bytes: &[u8]) -> bool {
    from_image(engine, &sha256_hex(bytes)).is_some()
}

/// Every compile, small ones too: what the compiler freed stays with the allocator otherwise (the
/// kernel and busybox at boot left ~150 MB, python3's first start ~350 MB).
fn compile(engine: &Engine, bytes: &[u8]) -> Result<Module> {
    let module = Module::new(engine, bytes);
    give_back_freed_memory();
    module
}

/// Compiling leaves gigabytes freed but held by the allocator (cranelift's per-function work);
/// glibc keeps such memory for later allocations unless asked to return it.
pub(crate) fn give_back_freed_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only returns free heap memory to the system.
    unsafe {
        libc::malloc_trim(0);
    }
}

fn cache_dir() -> Option<PathBuf> {
    let dir = match std::env::var_os("COLLABO_PROGRAM_CACHE") {
        Some(value) if value == "off" || value.is_empty() => return None,
        Some(value) => PathBuf::from(value),
        None => {
            let base = std::env::var_os("XDG_CACHE_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("LOCALAPPDATA").filter(|_| cfg!(windows)).map(PathBuf::from))
                .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))?;
            base.join("collabo-core").join("programs")
        }
    };
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

fn store(module: &Module, dir: &Path, path: &Path) -> Result<()> {
    let bytes = module.serialize()?;
    make_room(dir, bytes.len() as u64);
    // whole or not at all: other machines may be reading the directory
    let partial = dir.join(format!(".{}.{}.partial", std::process::id(), rand::random::<u32>()));
    std::fs::write(&partial, &bytes)?;
    if let Err(error) = std::fs::rename(&partial, path) {
        let _ = std::fs::remove_file(&partial);
        return Err(error.into());
    }
    Ok(())
}

/// Marks a file used (the budget deletes the least recently used first).
fn touch(path: &Path) {
    if let Ok(file) = std::fs::File::options().append(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}

/// Deletes the least recently used compiled programs until `incoming` more bytes fit the budget.
fn make_room(dir: &Path, incoming: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut files: Vec<(SystemTime, u64, PathBuf)> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().is_some_and(|e| e == "cwasm"))
        .filter_map(|entry| {
            let meta = entry.metadata().ok()?;
            Some((meta.modified().ok()?, meta.len(), entry.path()))
        })
        .collect();
    let mut total: u64 = files.iter().map(|(_, len, _)| len).sum::<u64>() + incoming;
    files.sort();
    for (_, len, path) in files {
        if total <= BUDGET {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total -= len;
        }
    }
}
