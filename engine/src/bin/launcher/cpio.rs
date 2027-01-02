//! `launcher --cpio`: makes the images the sandbox boots with, the base one (`/init`, busybox, /etc)
//! and the overlays laid over it (add-ons, python, tools): newc cpio archives, uncompressed.
//!
//! The options and the bytes that come out are those of userspace/mkinitramfs.py, which the build
//! uses (the base image is made before there is a launcher); tests/test_launcher_cpio.py compares
//! the two. It needs no root, no runtime folder and no launcher.conf: device nodes and ownership
//! are only header fields, and everything belongs to root with no times, so the same files always
//! make the same archive.
//!
//! The archive is written beside its place and renamed over it: a running sandbox keeps reading
//! the image it started with.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const USAGE: &str = "\
launcher --cpio: make a cpio image the sandbox boots with

  launcher --cpio -o OUT.cpio [--file DEST=SRC] [--dir PATH] [--link DEST=TARGET]
                  [--tree DEST=SRC] [--etc SRC]                       an overlay, such as an add-on
  launcher --cpio -o OUT.cpio --init INIT.wasm --busybox DIR [...]    a base image (initramfs)

  --file DEST=SRC     a file; runs (755) when it is a wasm program or starts with #!, else 644
  --dir PATH          an empty folder
  --link DEST=TARGET  a symbolic link
  --tree DEST=SRC     a folder and all in it (DEST `/`: the image's top); a file runs when it is a
                      wasm program, starts with #! or is executable here
  --etc SRC           a folder's files as /etc, their CRLF line ends made LF
  --init FILE         the program installed as /init
  --busybox DIR       busybox's `make install` folder (bin/, sbin/, usr/)
  --overlay           only what the other options name (so it is without --init and --busybox)
  -o, --output OUT    the image to write; one that is there is replaced

DEST is a path in the guest, SRC one on this computer, relative to the current folder. --file,
--dir, --link and --tree may be repeated. Folders on the way to DEST are made. Two things at one
path are an error.

An add-on of your own, turned on with `launcher --addon hello`:
  launcher --cpio -o app/images/addons/hello.cpio --file usr/bin/hello=hello.sh
";

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFCHR: u32 = 0o020000;

/// The base image's own folders.
const BASE_DIRS: [&str; 14] =
    ["bin", "sbin", "usr", "usr/bin", "usr/sbin", "etc", "dev", "proc", "sys", "tmp", "root", "mnt", "var", "var/tmp"];

/// What to put in an image.
#[derive(Debug, Default, PartialEq)]
struct Plan {
    output: PathBuf,
    /// /init and busybox's folder: a base image. None: an overlay.
    base: Option<(PathBuf, PathBuf)>,
    /// (path in the image, file here)
    files: Vec<(String, PathBuf)>,
    dirs: Vec<String>,
    /// (path in the image, target)
    links: Vec<(String, String)>,
    /// (path in the image, folder here); an empty path is the image's top
    trees: Vec<(String, PathBuf)>,
    etc: Option<PathBuf>,
}

/// `launcher --cpio ARGS`.
pub fn command(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return Ok(0);
    }
    let plan = plan(args)?;
    let made = make(&plan)?;
    eprintln!("{}: {} bytes, {} entries", plan.output.display(), made.bytes, made.entries);
    if let Some(why) = made.unshared {
        eprintln!("note: the engine unpacks the images into the guest's memory, rather than sharing them, when an overlay has {why}");
    }
    Ok(0)
}

fn plan(args: &[String]) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let (mut output, mut init, mut busybox, mut overlay) = (None, None, None, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (option, inline) = match arg.split_once('=') {
            Some((option, value)) if option.starts_with("--") => (option, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        if option == "--overlay" && inline.is_none() {
            overlay = true;
            continue;
        }
        if !["--file", "--dir", "--link", "--tree", "--etc", "--init", "--busybox", "-o", "--output"].contains(&option) {
            return Err(format!("--cpio has no option {arg} (launcher --cpio --help)"));
        }
        let value = inline.or_else(|| args.next().cloned()).filter(|v| !v.is_empty()).ok_or_else(|| format!("{option} needs a value"))?;
        let pair = |what: &str| match value.split_once('=') {
            Some((dest, other)) if !dest.is_empty() && !other.is_empty() => Ok((guest_path(dest)?, other.to_string())),
            _ => Err(format!("{option} expects DEST={what}, got {value}")),
        };
        // only a tree can be the image's top
        let named = |path: String| if path.is_empty() { Err(format!("{option} needs a path in the image, got {value}")) } else { Ok(path) };
        match option {
            "--file" => {
                let (dest, src) = pair("SRC")?;
                plan.files.push((named(dest)?, src.into()));
            }
            "--link" => {
                let (dest, target) = pair("TARGET")?;
                plan.links.push((named(dest)?, target));
            }
            "--tree" => {
                let (dest, src) = pair("SRC")?;
                plan.trees.push((dest, src.into()));
            }
            "--dir" => plan.dirs.push(named(guest_path(&value)?)?),
            "--etc" => plan.etc = Some(value.into()),
            "--init" => init = Some(value.into()),
            "--busybox" => busybox = Some(value.into()),
            _ => output = Some(value.into()),
        }
    }
    plan.output = output.ok_or("--cpio needs -o OUT.cpio")?;
    plan.base = match (init, busybox) {
        (Some(_), _) | (_, Some(_)) if overlay => return Err("--overlay takes no --init or --busybox: they make a base image".into()),
        (Some(init), Some(busybox)) => Some((init, busybox)),
        (None, None) => None,
        _ => return Err("a base image needs both --init and --busybox (an overlay neither)".into()),
    };
    if plan.base.is_none() && plan.files.is_empty() && plan.dirs.is_empty() && plan.links.is_empty() && plan.trees.is_empty() && plan.etc.is_none() {
        return Err("nothing to put in the image: --file, --dir, --link, --tree or --etc (launcher --cpio --help)".into());
    }
    Ok(plan)
}

/// A path of the guest's as the archive has it: no / at its ends, no empty or `.` parts.
fn guest_path(path: &str) -> Result<String, String> {
    let path = if cfg!(windows) { path.replace('\\', "/") } else { path.to_string() };
    let parts: Vec<&str> = path.split('/').filter(|part| !matches!(*part, "" | ".")).collect();
    if parts.contains(&"..") {
        return Err(format!("{path}: a path in the image cannot have .."));
    }
    Ok(parts.join("/"))
}

#[derive(Debug)]
struct Made {
    bytes: u64,
    entries: usize,
    /// What in an overlay keeps the engine from sharing the images (image_fs.rs, `arrange`).
    unshared: Option<String>,
}

fn make(plan: &Plan) -> Result<Made, String> {
    // Through a link, the file it names; what is there must be a file, not /dev/null or a folder.
    let output = plan.output.canonicalize().unwrap_or_else(|_| plan.output.clone());
    let at = |e: std::io::Error| format!("{}: {e}", output.display());
    if output.metadata().is_ok_and(|meta| !meta.is_file()) {
        return Err(format!("{}: not a file that can be replaced", output.display()));
    }
    let name = output.file_name().ok_or_else(|| format!("{}: not a file name", output.display()))?;
    let folder = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let folder = folder.canonicalize().map_err(|e| format!("{}: {e}", folder.display()))?;
    for source in plan.trees.iter().map(|(_, src)| src).chain(&plan.etc).chain(plan.base.iter().map(|(_, busybox)| busybox)) {
        if source.canonicalize().is_ok_and(|source| folder.starts_with(source)) {
            return Err(format!("{}: the image would be inside {}, which goes into it", output.display(), source.display()));
        }
    }
    let part = folder.join(format!(".{}.{}.part", name.to_string_lossy(), std::process::id()));
    let result = File::create(&part).map_err(|e| format!("{}: {e}", part.display())).and_then(|file| {
        let mut archive = Archive { out: BufWriter::with_capacity(1 << 20, file), bytes: 0, ino: 0, seen: BTreeMap::new() };
        fill(&mut archive, plan)?;
        archive.finish().map_err(|e| format!("writing {}: {e}", part.display()))?;
        let unshared = if plan.base.is_none() { archive.unshared() } else { None };
        Ok(Made { bytes: archive.bytes, entries: archive.seen.len(), unshared })
    });
    let result = result.and_then(|made| std::fs::rename(&part, &output).map(|()| made).map_err(at));
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

fn fill(archive: &mut Archive<impl Write>, plan: &Plan) -> Result<(), String> {
    if let Some((init, busybox)) = &plan.base {
        for dir in BASE_DIRS {
            archive.dir(dir, if matches!(dir, "tmp" | "var/tmp") { 0o1777 } else { 0o755 })?;
        }
        // The kernel opens /dev/console for init before any program runs; devtmpfs is only
        // mounted later, by /init.
        archive.device("dev/console", 5, 1, 0o600)?;
        archive.device("dev/null", 1, 3, 0o666)?;
        archive.file("init", init, |_, _| true)?;
        archive.tree("", busybox)?;
    }
    for (dest, src) in &plan.files {
        archive.parents(dest)?;
        // not by this computer's mode: a checkout on Windows or a shared folder loses it
        archive.file(dest, src, |_, head| is_program(head))?;
    }
    for dir in &plan.dirs {
        archive.dirs(dir)?;
    }
    for (dest, target) in &plan.links {
        archive.parents(dest)?;
        archive.link(dest, target)?;
    }
    for (dest, src) in &plan.trees {
        archive.dirs(dest)?;
        archive.tree(dest, src)?;
    }
    if let Some(src) = &plan.etc {
        archive.etc("etc", src)?;
    }
    Ok(())
}

/// A wasm module or a script, by its first bytes.
fn is_program(head: &[u8]) -> bool {
    head.starts_with(b"\0asm") || head.starts_with(b"#!")
}

#[cfg(unix)]
fn executable_here(meta: &std::fs::Metadata) -> bool {
    std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o100 != 0
}

#[cfg(not(unix))]
fn executable_here(_: &std::fs::Metadata) -> bool {
    false
}

/// A folder of this computer's, its names in order.
struct Listing {
    files: Vec<String>,
    /// Links, to folders too: they stay links.
    links: Vec<String>,
    dirs: Vec<String>,
}

fn listing(dir: &Path) -> Result<Listing, String> {
    let at = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut list = Listing { files: vec![], links: vec![], dirs: vec![] };
    for entry in std::fs::read_dir(dir).map_err(at)? {
        let entry = entry.map_err(at)?;
        let name = entry.file_name().into_string().map_err(|_| format!("{}: a name that is not UTF-8", entry.path().display()))?;
        let kind = entry.file_type().map_err(at)?;
        if kind.is_symlink() {
            list.links.push(name);
        } else if kind.is_dir() {
            list.dirs.push(name);
        } else if kind.is_file() {
            list.files.push(name);
        } else {
            return Err(format!("{}: not a file, a folder or a link", entry.path().display()));
        }
    }
    list.dirs.sort();
    Ok(list)
}

impl Listing {
    /// Files and links together, by name: (name, whether it is a link).
    fn leaves(&self) -> Vec<(&str, bool)> {
        let mut all: Vec<(&str, bool)> =
            self.files.iter().map(|f| (f.as_str(), false)).chain(self.links.iter().map(|l| (l.as_str(), true))).collect();
        all.sort();
        all
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

fn link_target(path: &Path) -> Result<String, String> {
    let target = std::fs::read_link(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let target = target.into_os_string().into_string().map_err(|_| format!("{}: its target is not UTF-8", path.display()))?;
    Ok(if cfg!(windows) { target.replace('\\', "/") } else { target })
}

struct Archive<W: Write> {
    out: W,
    bytes: u64,
    ino: u32,
    /// What is in it: path → mode.
    seen: BTreeMap<String, u32>,
}

impl<W: Write> Archive<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.bytes += data.len() as u64;
        self.out.write_all(data)
    }

    fn pad(&mut self) -> std::io::Result<()> {
        let count = self.bytes.next_multiple_of(4) - self.bytes;
        self.write(&[0; 3][..count as usize])
    }

    fn header(&mut self, path: &str, mode: u32, size: u32, nlink: u32, rdev: (u32, u32)) -> std::io::Result<()> {
        self.ino += 1;
        // ino, mode, uid, gid (root), nlink, mtime (none), size, dev, rdev, name size, check
        let fields = [self.ino, mode, 0, 0, nlink, 0, size, 0, 0, rdev.0, rdev.1, path.len() as u32 + 1, 0];
        let header = fields.iter().fold("070701".to_string(), |text, field| format!("{text}{field:08x}"));
        self.write(header.as_bytes())?;
        self.write(path.as_bytes())?;
        self.write(&[0])?;
        self.pad()
    }

    /// An entry's header; its data follows, then `pad`.
    fn entry(&mut self, path: &str, mode: u32, size: u64, nlink: u32, rdev: (u32, u32)) -> Result<(), String> {
        let size = u32::try_from(size).map_err(|_| format!("{path}: {size} bytes; a cpio image holds files of less than 4 GiB"))?;
        if path == "TRAILER!!!" {
            return Err(format!("{path}: the name that ends a cpio archive"));
        }
        if self.seen.insert(path.to_string(), mode).is_some() {
            return Err(format!("two things at /{path} in the image"));
        }
        self.header(path, mode, size, nlink, rdev).map_err(|e| format!("writing the image: {e}"))
    }

    fn data(&mut self, data: &[u8]) -> Result<(), String> {
        self.write(data).and_then(|()| self.pad()).map_err(|e| format!("writing the image: {e}"))
    }

    fn dir(&mut self, path: &str, perm: u32) -> Result<(), String> {
        self.entry(path, S_IFDIR | perm, 0, 2, (0, 0))
    }

    /// The folder at `path` and those on the way to it, where they are not in the archive yet.
    /// (The base image may have them too; that does no harm.)
    fn dirs(&mut self, path: &str) -> Result<(), String> {
        let ends = path.match_indices('/').map(|(at, _)| at).chain((!path.is_empty()).then_some(path.len()));
        for end in ends {
            match self.seen.get(&path[..end]) {
                None => self.dir(&path[..end], 0o755)?,
                Some(mode) if mode & S_IFMT == S_IFDIR => {}
                Some(_) => return Err(format!("/{} is both a folder and something else in the image", &path[..end])),
            }
        }
        Ok(())
    }

    fn parents(&mut self, path: &str) -> Result<(), String> {
        self.dirs(path.rsplit_once('/').map_or("", |(parent, _)| parent))
    }

    fn link(&mut self, path: &str, target: &str) -> Result<(), String> {
        self.entry(path, S_IFLNK | 0o777, target.len() as u64, 1, (0, 0))?;
        self.data(target.as_bytes())
    }

    fn device(&mut self, path: &str, major: u32, minor: u32, perm: u32) -> Result<(), String> {
        self.entry(path, S_IFCHR | perm, 0, 1, (major, minor))
    }

    /// A file of this computer's; `runs` says from its metadata and first bytes whether it is 755.
    fn file(&mut self, path: &str, src: &Path, runs: impl Fn(&std::fs::Metadata, &[u8]) -> bool) -> Result<(), String> {
        let at = |e: std::io::Error| format!("{}: {e}", src.display());
        // looked at before it is opened: opening a fifo would wait for its other end
        if !std::fs::metadata(src).map_err(at)?.is_file() {
            return Err(format!("{}: not a file", src.display()));
        }
        let mut file = File::open(src).map_err(at)?;
        let meta = file.metadata().map_err(at)?;
        let mut head = Vec::new();
        (&mut file).take(4).read_to_end(&mut head).map_err(at)?;
        self.entry(path, S_IFREG | if runs(&meta, &head) { 0o755 } else { 0o644 }, meta.len(), 1, (0, 0))?;
        let (mut body, mut left) = (head.as_slice().chain(file), meta.len());
        let mut buffer = vec![0; 256 << 10];
        loop {
            let count = match body.read(&mut buffer) {
                Ok(count) => count,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(at(e)),
            };
            if count as u64 > left || (count == 0 && left > 0) {
                return Err(format!("{}: changed while it was read; try again", src.display()));
            }
            if count == 0 {
                return self.data(&[]);
            }
            left -= count as u64;
            self.write(&buffer[..count]).map_err(|e| format!("writing the image: {e}"))?;
        }
    }

    /// What is in the folder `src`, at `dest`: a folder's files and links, then its folders.
    fn tree(&mut self, dest: &str, src: &Path) -> Result<(), String> {
        let list = listing(src)?;
        for (name, is_link) in list.leaves() {
            let (path, here) = (join(dest, name), src.join(name));
            if is_link {
                self.link(&path, &link_target(&here)?)?;
            } else {
                self.file(&path, &here, |meta, head| is_program(head) || executable_here(meta))?;
            }
        }
        for name in &list.dirs {
            let path = join(dest, name);
            self.dirs(&path)?;
            self.tree(&path, &src.join(name))?;
        }
        Ok(())
    }

    /// `src` as /etc. Its files come from a source tree, where a checkout on Windows or through a
    /// shared folder loses the executable bit and may turn LF into CRLF: a script is known by its
    /// #! line, and the guest's shell wants LF. A link to a file is that file.
    fn etc(&mut self, dest: &str, src: &Path) -> Result<(), String> {
        let list = listing(src)?;
        self.dirs(dest)?;
        for (name, is_link) in list.leaves() {
            let (path, here) = (join(dest, name), src.join(name));
            let meta = std::fs::metadata(&here).map_err(|e| format!("{}: {e}", here.display()))?;
            if is_link && meta.is_dir() {
                self.link(&path, &link_target(&here)?)?;
                continue;
            }
            if !meta.is_file() {
                return Err(format!("{}: not a file", here.display()));
            }
            let data = lf(&std::fs::read(&here).map_err(|e| format!("{}: {e}", here.display()))?);
            let perm = if data.starts_with(b"#!") || executable_here(&meta) { 0o755 } else { 0o644 };
            self.entry(&path, S_IFREG | perm, data.len() as u64, 1, (0, 0))?;
            self.data(&data)?;
        }
        for name in &list.dirs {
            self.etc(&join(dest, name), &src.join(name))?;
        }
        Ok(())
    }

    fn finish(&mut self) -> std::io::Result<()> {
        self.header("TRAILER!!!", 0, 0, 1, (0, 0))?;
        self.out.flush()
    }

    fn unshared(&self) -> Option<String> {
        if self.seen.contains_key("run") {
            return Some("a /run".into());
        }
        let (path, _) = self.seen.iter().find(|(path, mode)| !path.contains('/') && *mode & S_IFMT != S_IFDIR)?;
        Some(format!("something other than a folder at its top (/{path})"))
    }
}

/// CRLF line ends made LF.
fn lf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, &byte) in data.iter().enumerate() {
        if byte != b'\r' || data.get(i + 1) != Some(&b'\n') {
            out.push(byte);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    /// A folder of the test's own, gone after it.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let dir = std::env::temp_dir().join(format!("collabo-cpio-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Folder(dir)
        }

        fn put(&self, path: &str, data: &[u8]) -> String {
            let path = self.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
            path.display().to_string()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// (path, mode, data) of each entry but the trailer, which must be there.
    fn read(image: &Path) -> Vec<(String, u32, Vec<u8>)> {
        let bytes = std::fs::read(image).unwrap();
        let (mut at, mut out) = (0, Vec::new());
        loop {
            assert_eq!(&bytes[at..at + 6], b"070701");
            let field = |i: usize| u32::from_str_radix(std::str::from_utf8(&bytes[at + 6 + i * 8..at + 14 + i * 8]).unwrap(), 16).unwrap();
            let (mode, size, name_size) = (field(1), field(6) as usize, field(11) as usize);
            let name = String::from_utf8(bytes[at + 110..at + 110 + name_size - 1].to_vec()).unwrap();
            let data = (at + 110 + name_size).next_multiple_of(4);
            at = (data + size).next_multiple_of(4);
            if name == "TRAILER!!!" {
                assert_eq!(at, bytes.len());
                return out;
            }
            out.push((name, mode, bytes[data..data + size].to_vec()));
        }
    }

    #[test]
    fn an_overlay_has_what_the_options_name() {
        let dir = Folder::new("overlay");
        let script = dir.put("hello.sh", b"#!/bin/sh\necho hi\n");
        dir.put("share/b.txt", b"b");
        dir.put("share/a/x.wasm", b"\0asm\x01\0\0\0");
        std::fs::create_dir_all(dir.0.join("share/empty")).unwrap();
        let image = dir.0.join("out.cpio");
        let plan = plan(&args(&[
            "--tree", &format!("usr/share/demo/={}", dir.0.join("share").display()), &format!("--file=/usr/bin/hello={script}"),
            "--link", "usr/bin/hi=hello", "--dir", "var/cache/demo", "-o", &image.display().to_string(),
        ]))
        .unwrap();
        let made = make(&plan).unwrap();
        let entries = read(&image);
        assert_eq!(made.entries, entries.len());
        assert_eq!(made.bytes, std::fs::metadata(&image).unwrap().len());
        assert!(made.unshared.is_none());
        let names: Vec<(&str, u32)> = entries.iter().map(|(name, mode, _)| (name.as_str(), *mode)).collect();
        assert_eq!(
            names,
            [
                ("usr", 0o40755), ("usr/bin", 0o40755), ("usr/bin/hello", 0o100755), ("var", 0o40755), ("var/cache", 0o40755),
                ("var/cache/demo", 0o40755), ("usr/bin/hi", 0o120777), ("usr/share", 0o40755), ("usr/share/demo", 0o40755),
                ("usr/share/demo/b.txt", 0o100644), ("usr/share/demo/a", 0o40755), ("usr/share/demo/a/x.wasm", 0o100755),
                ("usr/share/demo/empty", 0o40755),
            ]
        );
        assert_eq!(entries[2].2, b"#!/bin/sh\necho hi\n");
        assert_eq!(entries[6].2, b"hello");
        // nothing of the making is left, and made again it is the same
        let before = std::fs::read(&image).unwrap();
        make(&plan).unwrap();
        assert_eq!(std::fs::read(&image).unwrap(), before);
        assert!(!std::fs::read_dir(&dir.0).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".part")));
    }

    #[test]
    fn a_base_image_has_init_busybox_and_the_console() {
        let dir = Folder::new("base");
        let init = dir.put("init.wasm", b"\0asm");
        dir.put("busybox/bin/busybox", b"\0asm");
        dir.put("etc/rc", b"#!/bin/sh\r\nx\r\n\r");
        let image = dir.0.join("out.cpio");
        let words = args(&["--init", &init, "--busybox", &dir.0.join("busybox").display().to_string(), "--etc", &dir.0.join("etc").display().to_string(), "-o", &image.display().to_string()]);
        make(&plan(&words).unwrap()).unwrap();
        let entries = read(&image);
        let find = |path: &str| entries.iter().find(|(name, ..)| name == path).map(|(_, mode, data)| (*mode, data.as_slice()));
        assert_eq!(find("init"), Some((0o100755, &b"\0asm"[..])));
        assert_eq!(find("bin/busybox"), Some((0o100755, &b"\0asm"[..])));
        assert_eq!(find("etc/rc"), Some((0o100755, &b"#!/bin/sh\nx\n\r"[..])));
        assert_eq!(find("dev/console"), Some((0o20600, &b""[..])));
        assert_eq!(find("tmp"), Some((0o41777, &b""[..])));
    }

    #[cfg(unix)]
    #[test]
    fn links_in_a_tree_stay_links() {
        let dir = Folder::new("links");
        dir.put("t/real/f", b"x");
        for (target, link) in [("real", "t/to-dir"), ("real/f", "t/to-file"), ("nowhere", "t/dangling")] {
            std::os::unix::fs::symlink(target, dir.0.join(link)).unwrap();
        }
        let image = dir.0.join("out.cpio");
        make(&plan(&args(&["--tree", &format!("/={}", dir.0.join("t").display()), "-o", &image.display().to_string()])).unwrap()).unwrap();
        let links: Vec<(String, Vec<u8>)> = read(&image).into_iter().filter(|(_, mode, _)| *mode == 0o120777).map(|(name, _, data)| (name, data)).collect();
        assert_eq!(links, [("dangling".into(), b"nowhere".to_vec()), ("to-dir".into(), b"real".to_vec()), ("to-file".into(), b"real/f".to_vec())]);
    }

    #[test]
    fn a_failure_leaves_the_image_that_was_there() {
        let dir = Folder::new("failure");
        let file = dir.put("f", b"new");
        let image = dir.put("out.cpio", b"old");
        let fails = |words: &[&str]| make(&plan(&args(&[words, &["-o", &image]].concat())).unwrap()).unwrap_err();
        let one = format!("a/x={file}");
        assert!(fails(&["--file", &one, "--file", &one]).contains("two things at /a/x"));
        assert!(fails(&["--file", &one, "--file", &format!("a/x/y={file}")]).contains("/a/x is both"));
        assert!(fails(&["--link", "a=b", "--dir", "a"]).contains("two things at /a"));
        assert!(fails(&["--file", "a/x=/nonexistent/f"]).contains("/nonexistent/f"));
        assert!(fails(&["--tree", "a=/nonexistent"]).contains("/nonexistent"));
        assert!(fails(&["--file", &format!("a={}", dir.0.display())]).contains("not a file"));
        assert!(fails(&["--tree", &format!("a={}", dir.0.display())]).contains("would be inside"));
        assert_eq!(std::fs::read(&image).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn mistakes_in_the_options_are_named() {
        let error = |words: &[&str]| plan(&args(words)).unwrap_err();
        assert!(error(&["--file", "a=b"]).contains("-o OUT.cpio"));
        assert!(error(&["-o", "x"]).contains("nothing to put"));
        assert!(error(&["-o", "x", "--file", "a"]).contains("DEST=SRC"));
        assert!(error(&["-o", "x", "--file"]).contains("needs a value"));
        assert!(error(&["-o", "x", "--file", "/=b"]).contains("needs a path"));
        assert!(error(&["-o", "x", "--file", "a/../b=c"]).contains(".."));
        assert!(error(&["-o", "x", "--init", "i"]).contains("both"));
        assert!(error(&["-o", "x", "--overlay", "--init", "i", "--busybox", "b"]).contains("--overlay"));
        assert!(error(&["-o", "x", "--files", "a=b"]).contains("no option --files"));
    }

    #[test]
    fn what_keeps_the_images_from_being_shared_is_said() {
        let dir = Folder::new("unshared");
        let file = dir.put("f", b"x");
        let image = dir.0.join("out.cpio").display().to_string();
        let why = |words: &[&str]| make(&plan(&args(&[words, &["-o", &image]].concat())).unwrap()).unwrap().unshared;
        assert!(why(&["--file", &format!("top={file}")]).unwrap().contains("/top"));
        assert!(why(&["--dir", "run/x"]).unwrap().contains("/run"));
        assert_eq!(why(&["--dir", "srv"]), None);
    }
}
