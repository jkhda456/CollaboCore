//! `collabo-core-engine compile [--no-preempt] IMAGE...`: the programs in cpio images (an
//! add-on's) compiled ahead, into the images themselves.
//!
//! A large guest program takes long to compile (the wpe add-on's browser, 167 MB of WebAssembly:
//! about a minute on a 3-core computer, 3 GB of memory), and that used to happen in the guest's
//! first exec of it, with the user waiting. Here every WebAssembly program and shared library in
//! an image, whatever its size (one that imports the guest kernel's `linux` calls or has a
//! `dylink.0` section), is compiled with the settings a machine's engine has (machine.rs
//! `engine_config`; `--no-preempt` for one that runs with it), and the image file is replaced by
//! the archive as it was followed by the compiled programs and a stamp that indexes them
//! (compiled_image.rs). A machine that boots with the image maps them from there (image_fs.rs,
//! program_cache.rs), so a program's first run takes as long as a later one.
//!
//! The new file is written beside the image (`.<name>.compiling`) and renamed over it once whole,
//! so the image is always either the old file or the new one, and a machine running with the old
//! one keeps it (a mapping of a truncated file would crash it). An image already compiled for
//! this engine and these settings is left as it is; one compiled for another (an engine update,
//! the other preemption setting) is compiled again, starting from its archive. A program the
//! program cache directory already has compiled is copied from there instead, and the directory's
//! copy is removed: the image's is the one used now. The launcher runs this for `--addons compile`
//! and after `--addons get --compile` (engine/src/bin/launcher/addons.rs).
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use wasmtime::{Engine, Module};

use crate::compiled_image::{aligned, Program, Stamp};

/// What `compile` takes.
const USAGE: &str = "usage: collabo-core-engine compile [--no-preempt] IMAGE.cpio...";

pub fn command(args: &[String]) -> Result<i32> {
    let mut preempt = true;
    let mut images = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--no-preempt" => preempt = false,
            option if option.starts_with('-') => bail!("compile: unknown option {option} ({USAGE})"),
            image => images.push(PathBuf::from(image)),
        }
    }
    if images.is_empty() {
        bail!("compile needs an image ({USAGE})");
    }
    let engine = Engine::new(&crate::machine::engine_config(preempt))?;
    let mut failed = false;
    for image in &images {
        if let Err(error) = compile_image(&engine, preempt, image) {
            eprintln!("{}: {error:#}", label(image));
            failed = true;
        }
    }
    Ok(if failed { 1 } else { 0 })
}

/// What a line about the image starts with: the add-on's name (`wpe` for wpe.cpio).
fn label(image: &Path) -> String {
    image.file_stem().map_or_else(|| image.display().to_string(), |stem| stem.to_string_lossy().into_owned())
}

/// A program found in the image.
struct Found {
    path: String,
    sha256: String,
    /// Where its bytes are in the image, and how many.
    offset: u64,
    size: u64,
}

fn compile_image(engine: &Engine, preempt: bool, image: &Path) -> Result<()> {
    let name = label(image);
    let file = File::open(image).with_context(|| format!("opening {}", image.display()))?;
    let before = identity(&file)?;
    let old = Stamp::read(&file);
    let end = old.as_ref().map_or(before.0, |stamp| stamp.archive_len);
    let found = programs(&file, end).with_context(|| format!("{} is not a cpio archive", image.display()))?;
    if found.is_empty() {
        eprintln!("{name}: no programs in it; nothing to compile");
        return Ok(());
    }
    let settings = crate::program_cache::settings_name(engine);
    if let Some(old) = &old {
        let theirs: HashSet<&str> = old.programs.iter().map(|p| p.sha256.as_str()).collect();
        let ours: HashSet<&str> = found.iter().map(|p| p.sha256.as_str()).collect();
        if old.settings == settings && old.engine == env!("CARGO_PKG_VERSION") && theirs == ours {
            eprintln!("{name}: already compiled ({}, {})", count(old.programs.len()), megabytes(old.compiled_bytes()));
            return Ok(());
        }
    }

    // the new file, beside the image (a rename does not cross file systems)
    let dir = image.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let file_name = image.file_name().context("an image file, not a folder")?.to_string_lossy().into_owned();
    let part = dir.join(format!(".{file_name}.compiling"));
    let _ = std::fs::remove_file(&part);
    let result = write_compiled(engine, preempt, &settings, &file, end, &found, &part, &name);
    let stamp = match result {
        Ok(stamp) => stamp,
        Err(error) => {
            let _ = std::fs::remove_file(&part);
            return Err(error);
        }
    };
    // Downloaded again meanwhile: that one stays.
    let now = File::open(image).ok().and_then(|f| identity(&f).ok());
    if now != Some(before) {
        let _ = std::fs::remove_file(&part);
        bail!("{} changed while its programs compiled; compile it again", image.display());
    }
    if let Ok(meta) = file.metadata() {
        let _ = std::fs::set_permissions(&part, meta.permissions());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&part, image) {
        let _ = std::fs::remove_file(&part);
        bail!("could not replace {} ({error}; is a sandbox running with it? Stop it and compile again)", image.display());
    }
    // The image's copies are the ones used now.
    for program in &stamp.programs {
        if let Some(cached) = crate::program_cache::cached_file(engine, &program.sha256) {
            let _ = std::fs::remove_file(cached);
        }
    }
    eprintln!(
        "{name}: {} compiled into {} (+{})",
        count(stamp.programs.len()),
        image.display(),
        megabytes(stamp.compiled_bytes())
    );
    Ok(())
}

/// The file's length and modification time: what tells that it was replaced.
fn identity(file: &File) -> Result<(u64, Option<SystemTime>)> {
    let meta = file.metadata()?;
    Ok((meta.len(), meta.modified().ok()))
}

/// The programs and shared libraries in the archive (its first `end` bytes), each once.
fn programs(file: &File, end: u64) -> Result<Vec<Found>> {
    let entries = crate::image_fs::entries(BufReader::new(file.try_clone()?), end).map_err(anyhow::Error::msg)?;
    let mut found: Vec<Found> = Vec::new();
    for entry in entries {
        let mut magic = [0u8; 8];
        if entry.mode & 0o170000 != 0o100000 || entry.size < magic.len() as u64 {
            continue;
        }
        read_at(file, &mut magic, entry.offset)?;
        if magic != *b"\0asm\x01\0\0\0" {
            continue;
        }
        let bytes = read_program(file, entry.offset, entry.size)?;
        if !is_guest_code(&bytes) {
            continue;
        }
        let sha256 = crate::program_cache::sha256_hex(&bytes);
        if !found.iter().any(|f| f.sha256 == sha256) {
            found.push(Found { path: entry.name, sha256, offset: entry.offset, size: entry.size });
        }
    }
    Ok(found)
}

/// A guest program (it calls the kernel: `linux` imports) or a shared library (`dylink.0`, the
/// first section of one), rather than WebAssembly some program in the guest reads as data.
fn is_guest_code(bytes: &[u8]) -> bool {
    use wasmparser::{Parser, Payload};
    for payload in Parser::new(0).parse_all(bytes) {
        match payload {
            Ok(Payload::Version { .. }) => {}
            Ok(Payload::CustomSection(section)) if section.name() == "dylink.0" => return true,
            Ok(Payload::CustomSection(_) | Payload::TypeSection(_)) => {}
            Ok(Payload::ImportSection(imports)) => {
                return imports.into_iter().any(|import| import.is_ok_and(|import| import.module == "linux"));
            }
            _ => return false,
        }
    }
    false
}

fn read_at(mut file: &File, buffer: &mut [u8], offset: u64) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)?;
    Ok(())
}

fn read_program(file: &File, offset: u64, size: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; usize::try_from(size)?];
    read_at(file, &mut bytes, offset)?;
    Ok(bytes)
}

/// Writes `part`: the archive, each program compiled (or copied from the program cache), the
/// stamp.
#[allow(clippy::too_many_arguments)]
fn write_compiled(
    engine: &Engine,
    preempt: bool,
    settings: &str,
    image: &File,
    end: u64,
    found: &[Found],
    part: &Path,
    name: &str,
) -> Result<Stamp> {
    let mut out = File::create(part).with_context(|| format!("creating {}", part.display()))?;
    let mut source = image.try_clone()?;
    source.seek(SeekFrom::Start(0))?;
    let copied = std::io::copy(&mut (&mut source).take(end), &mut out).with_context(|| format!("writing {}", part.display()))?;
    if copied != end {
        bail!("the archive ended early");
    }
    let mut at = end;
    let mut stamp = Stamp {
        archive_len: end,
        engine: env!("CARGO_PKG_VERSION").into(),
        settings: settings.into(),
        preempt,
        programs: Vec::new(),
    };
    for program in found {
        let what = format!("{name}: {} ({})", program.path, megabytes(program.size));
        let code = match cached(engine, &program.sha256) {
            Some(code) => {
                eprintln!("{what}: taken from the program cache");
                code
            }
            None => {
                let bytes = read_program(image, program.offset, program.size)?;
                let started = Instant::now();
                let compiled = with_progress(&what, || engine.precompile_module(&bytes));
                drop(bytes);
                crate::program_cache::give_back_freed_memory();
                match compiled {
                    Ok(code) => {
                        eprintln!("{what}: compiled in {} s", started.elapsed().as_secs());
                        code
                    }
                    // It would not compile at its first run either; the rest still can.
                    Err(error) => {
                        eprintln!("{what}: does not compile: {error}");
                        continue;
                    }
                }
            }
        };
        let start = aligned(at);
        out.write_all(&vec![0u8; (start - at) as usize])?;
        out.write_all(&code).with_context(|| format!("writing {}", part.display()))?;
        at = start + code.len() as u64;
        stamp.programs.push(Program { path: program.path.clone(), sha256: program.sha256.clone(), offset: start, length: code.len() as u64 });
    }
    if stamp.programs.is_empty() {
        bail!("none of its programs compiled");
    }
    out.write_all(&stamp.encode(at)).with_context(|| format!("writing {}", part.display()))?;
    out.sync_all().with_context(|| format!("writing {}", part.display()))?;
    Ok(stamp)
}

/// The program cache directory's compiled copy, when it has one that this engine takes.
fn cached(engine: &Engine, sha256: &str) -> Option<Vec<u8>> {
    let path = crate::program_cache::cached_file(engine, sha256)?;
    // SAFETY: the engine's own serialization, in the user's own cache directory (program_cache.rs).
    unsafe { Module::deserialize_file(engine, &path) }.ok()?;
    std::fs::read(path).ok()
}

/// Runs `work`, showing on a terminal how long it has taken so far.
fn with_progress<T>(what: &str, work: impl FnOnce() -> T) -> T {
    if !std::io::stderr().is_terminal() {
        eprintln!("{what}: compiling");
        return work();
    }
    // The ticker stops when `working` is dropped: at once, as a small program compiles in less
    // than its tick.
    let (working, done) = channel::<()>();
    let ticker = {
        let (what, started) = (what.to_string(), Instant::now());
        std::thread::spawn(move || {
            loop {
                eprint!("\r{what}: compiling… {} s ", started.elapsed().as_secs());
                let _ = std::io::stderr().flush();
                if done.recv_timeout(Duration::from_millis(500)) != Err(RecvTimeoutError::Timeout) {
                    break;
                }
            }
            eprint!("\r\x1b[K");
        })
    };
    let result = work();
    drop(working);
    let _ = ticker.join();
    result
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

fn count(programs: usize) -> String {
    if programs == 1 { "1 program".into() } else { format!("{programs} programs") }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module with these imports (module, name, a function of no type) and nothing else.
    fn module(imports: &[(&str, &str)], dylink: bool) -> Vec<u8> {
        let mut module = wasm_encoder::Module::new();
        if dylink {
            module.section(&wasm_encoder::CustomSection { name: "dylink.0".into(), data: (&[][..]).into() });
        }
        let mut types = wasm_encoder::TypeSection::new();
        types.ty().function([], []);
        module.section(&types);
        let mut section = wasm_encoder::ImportSection::new();
        for (from, name) in imports {
            section.import(from, name, wasm_encoder::EntityType::Function(0));
        }
        module.section(&section);
        module.finish()
    }

    #[test]
    fn guest_code_calls_the_kernel_or_is_a_library() {
        assert!(is_guest_code(&module(&[("env", "x"), ("linux", "syscall")], false)));
        assert!(is_guest_code(&module(&[("env", "x")], true)));
        assert!(!is_guest_code(&module(&[("wasi_snapshot_preview1", "fd_write")], false)));
        assert!(!is_guest_code(&module(&[], false)));
        assert!(!is_guest_code(b"\0asm\x01\0\0\0 broken"));
    }

    /// A cpio archive (newc) of these files.
    fn cpio(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in files.iter().copied().chain([("TRAILER!!!", &b""[..])]) {
            let fields = [0, 0o100755, 0, 0, 1, 0, data.len(), 0, 0, 0, 0, name.len() + 1, 0];
            out.extend_from_slice(b"070701");
            fields.iter().for_each(|f| out.extend_from_slice(format!("{f:08x}").as_bytes()));
            for part in [[name.as_bytes(), b"\0"].concat().as_slice(), data] {
                out.extend_from_slice(part);
                out.resize(out.len().next_multiple_of(4), 0);
            }
        }
        out
    }

    #[test]
    fn programs_of_any_size_compile_and_run_from_the_image() {
        let dir = std::env::temp_dir().join(format!("collabo-precompile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("small.cpio");
        let program = module(&[("linux", "small_program_test")], false);
        let data = module(&[], false);
        assert!(program.len() < 100);
        let archive = cpio(&[("bin/a", &program), ("bin/same", &program), ("share/data.wasm", &data), ("share/x", b"\0asm"), ("share/empty", b"")]);
        std::fs::write(&image, &archive).unwrap();

        let engine = Engine::new(&crate::machine::engine_config(true)).unwrap();
        compile_image(&engine, true, &image).unwrap();
        let file = File::open(&image).unwrap();
        let stamp = Stamp::read(&file).unwrap();
        assert_eq!(stamp.archive_len, archive.len() as u64);
        assert_eq!(stamp.programs.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), ["bin/a"]);
        // A second time there is nothing to do.
        let before = identity(&file).unwrap();
        compile_image(&engine, true, &image).unwrap();
        assert_eq!(identity(&File::open(&image).unwrap()).unwrap(), before);

        // What runs the program takes it from the image, and only it.
        crate::program_cache::add_image(&image, file, &stamp);
        assert!(crate::program_cache::in_image(&engine, &program));
        assert!(!crate::program_cache::in_image(&engine, &data));
        let loaded = crate::program_cache::load_or_compile(&engine, &program).unwrap();
        assert_eq!(loaded.imports().map(|i| i.name().to_string()).collect::<Vec<_>>(), ["small_program_test"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
