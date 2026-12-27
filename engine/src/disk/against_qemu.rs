//! The qcow2 and VHDX code against QEMU's own (tests only): images its tools make are written to
//! at random here, compared with a plain copy of the disk, and read back and checked by QEMU,
//! also as they are when the machine stops at any moment.
//!
//! Needs qemu-img and qemu-io: from $COLLABO_DISK_TOOLS (a program run as `it qemu-img ...`), or
//! .tools/disk-tools/run (tests/disk-tools.sh makes it), or the PATH. Without them the tests say
//! so and pass.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use super::*;

const MIB: usize = 1 << 20;

fn tool(name: &str) -> Option<Command> {
    let unpacked = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.tools/disk-tools/run");
    let runner = std::env::var_os("COLLABO_DISK_TOOLS").map(PathBuf::from).or_else(|| unpacked.exists().then_some(unpacked));
    let command = match runner {
        Some(runner) => {
            let mut command = Command::new(runner);
            command.arg(name);
            command
        }
        None => Command::new(name),
    };
    let mut probe = Command::new(command.get_program());
    probe.args(command.get_args()).arg("--version");
    if probe.output().is_ok_and(|output| output.status.success()) {
        return Some(command);
    }
    eprintln!("no {name} (tests/disk-tools.sh): not tested");
    None
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(format!("collabo-disk-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&path).unwrap();
        Folder(path)
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    /// qemu-img (or qemu-io), run in this folder; its words are split at spaces.
    fn run(&self, name: &str, arguments: &str) -> Output {
        tool(name).unwrap().args(arguments.split(' ')).current_dir(&self.0).output().unwrap()
    }
    fn img(&self, arguments: &str) {
        let output = self.run("qemu-img", arguments);
        assert!(output.status.success(), "qemu-img {arguments}: {}", String::from_utf8_lossy(&output.stderr));
    }
    /// The disk as QEMU reads it.
    fn raw(&self, format: &str, image: &str) -> Vec<u8> {
        self.img(&format!("convert -f {format} -O raw {image} out.raw"));
        std::fs::read(self.at("out.raw")).unwrap()
    }
    /// No errors in the image; clusters nothing uses only where `leaks` allows them.
    fn check(&self, format: &str, image: &str, leaks: bool, when: &str) {
        let output = self.run("qemu-img", &format!("check -f {format} {image}"));
        let fine = output.status.success() || leaks && output.status.code() == Some(3);
        assert!(fine, "{when}: {}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A small generator, so a failure can be run again.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % limit
    }
}

fn data(random: &mut Random, length: usize) -> Vec<u8> {
    let first = random.below(255) as u8 + 1;
    (0..length).map(|i| first.wrapping_add((i / 512) as u8)).collect()
}

fn same(a: &[u8], b: &[u8], when: &str) {
    assert_eq!(a.len(), b.len(), "{when}: the size");
    if let Some(at) = a.iter().zip(b).position(|(a, b)| a != b) {
        panic!("{when}: differs from {at:#x} on ({:#x}, not {:#x})", a[at], b[at]);
    }
}

fn whole(disk: &mut dyn Disk) -> Vec<u8> {
    let mut bytes = vec![0; disk.size() as usize];
    disk.read_at(&mut bytes, 0).unwrap();
    bytes
}

/// Writes at random to an image and to a copy of its disk, reopening it now and then.
fn exercise(folder: &Folder, image: &str, container: Container, format: &str, seed: u64) {
    let mut random = Random(seed);
    let path = folder.at(image);
    let mut model = folder.raw(format, image);
    for round in 0..3 {
        let when = format!("{image}, round {round}");
        let mut disk = open_container(&path, container, false).unwrap();
        same(&whole(&mut *disk), &model, &when);
        for step in 0..120 {
            let length = [512, 4096, 65536, 300 << 10][random.below(4)];
            let at = random.below((model.len() - length) / 512) * 512;
            let bytes = data(&mut random, length);
            disk.write_at(&bytes, at as u64).unwrap();
            model[at..at + length].copy_from_slice(&bytes);
            let mut back = vec![0; length];
            let at = random.below((model.len() - length) / 512) * 512;
            disk.read_at(&mut back, at as u64).unwrap();
            same(&back, &model[at..at + length], &when);
            if random.below(20) == 0 {
                disk.flush().unwrap();
            }
            if step == 60 {
                // as the file is if everything stopped here
                std::fs::copy(&path, folder.at("stopped")).unwrap();
                folder.check(format, "stopped", true, &format!("{when}, stopped"));
            }
        }
        disk.flush().unwrap();
        same(&whole(&mut *disk), &model, &when);
        drop(disk);
        folder.check(format, image, false, &when);
        same(&folder.raw(format, image), &model, &format!("{when}, read by QEMU"));
    }
}

/// A raw disk with stretches of data and of nothing.
fn base(folder: &Folder, size: usize) {
    let mut random = Random(77);
    let mut bytes = vec![0; size];
    for _ in 0..size / MIB {
        let at = random.below((size - 100_000) / 512) * 512;
        let some = data(&mut random, 100_000);
        bytes[at..at + some.len()].copy_from_slice(&some);
    }
    std::fs::write(folder.at("base.raw"), bytes).unwrap();
}

#[test]
fn qcow2_new_and_small_clusters() {
    if tool("qemu-img").is_none() {
        return;
    }
    let folder = Folder::new();
    folder.img("create -q -f qcow2 a.qcow2 40M");
    exercise(&folder, "a.qcow2", Container::Qcow2, "qcow2", 1);
    // many L2 tables and several refcount blocks
    folder.img("create -q -f qcow2 -o cluster_size=4k b.qcow2 40M");
    exercise(&folder, "b.qcow2", Container::Qcow2, "qcow2", 2);
    folder.img("create -q -f qcow2 -o compat=0.10,preallocation=metadata c.qcow2 24M");
    exercise(&folder, "c.qcow2", Container::Qcow2, "qcow2", 3);
    folder.img("create -q -f qcow2 -o refcount_bits=64,lazy_refcounts=on d.qcow2 24M");
    exercise(&folder, "d.qcow2", Container::Qcow2, "qcow2", 4);
}

#[test]
fn qcow2_deflated_backed_and_with_snapshots() {
    if tool("qemu-img").is_none() {
        return;
    }
    let folder = Folder::new();
    base(&folder, 24 * MIB);
    folder.img("convert -c -f raw -O qcow2 base.raw a.qcow2");
    exercise(&folder, "a.qcow2", Container::Qcow2, "qcow2", 5);

    // two layers over a raw disk, the top one longer
    folder.img("create -q -f qcow2 -F raw -b base.raw middle.qcow2");
    folder.img("create -q -f qcow2 -F qcow2 -b middle.qcow2 top.qcow2 30M");
    let before = std::fs::read(folder.at("middle.qcow2")).unwrap();
    exercise(&folder, "top.qcow2", Container::Qcow2, "qcow2", 6);
    assert!(before == std::fs::read(folder.at("middle.qcow2")).unwrap(), "the backing file was written to");

    folder.img("convert -f raw -O qcow2 -o cluster_size=16k base.raw s.qcow2");
    folder.img("snapshot -c first s.qcow2");
    exercise(&folder, "s.qcow2", Container::Qcow2, "qcow2", 7);
    folder.img("snapshot -a first s.qcow2");
    same(&folder.raw("qcow2", "s.qcow2"), &std::fs::read(folder.at("base.raw")).unwrap(), "the snapshot");
}

#[test]
fn qcow2_that_must_not_be_opened() {
    if tool("qemu-img").is_none() {
        return;
    }
    let folder = Folder::new();
    let why = |name: &str, read_only| match open_container(&folder.at(name), Container::Qcow2, read_only) {
        Ok(_) => "opened".to_string(),
        Err(error) => format!("{error:#}"),
    };
    // a backing file elsewhere, by any spelling of it
    std::fs::create_dir(folder.at("sub")).unwrap();
    std::fs::write(folder.at("secret"), vec![1; MIB]).unwrap();
    folder.img(&format!("create -q -f qcow2 -F raw -b {} sub/a.qcow2", folder.at("secret").display()));
    folder.img("create -q -f qcow2 -F raw -b ../secret sub/b.qcow2");
    #[cfg(unix)]
    std::os::unix::fs::symlink("../secret", folder.at("sub/link")).unwrap();
    #[cfg(unix)]
    folder.img("create -q -f qcow2 -F raw -b link sub/c.qcow2");
    for name in ["sub/a.qcow2", "sub/b.qcow2", #[cfg(unix)] "sub/c.qcow2"] {
        assert!(why(name, true).contains("own folder"), "{name}: {}", why(name, true));
    }
    folder.img("create -q -f qcow2 -F raw -b secret d.qcow2");
    assert_eq!(why("d.qcow2", true), "opened");
    folder.img("create -q -f qcow2 -o compression_type=zstd e.qcow2 1M");
    assert!(why("e.qcow2", true).contains("zstd"));
    assert!(why("secret", true).contains("not a qcow2"));

    // a data cluster made to lie over the image's header
    folder.img("create -q -f qcow2 f.qcow2 1M");
    let mut disk = open_container(&folder.at("f.qcow2"), Container::Qcow2, false).unwrap();
    disk.write_at(&[1; 512], 0).unwrap();
    disk.flush().unwrap();
    drop(disk);
    let mut bytes = std::fs::read(folder.at("f.qcow2")).unwrap();
    let l1 = u64::from_be_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let l2 = (u64::from_be_bytes(bytes[l1..l1 + 8].try_into().unwrap()) & 0x00ff_ffff_ffff_fe00) as usize;
    for target in [0u64, l1 as u64] {
        bytes[l2..l2 + 8].copy_from_slice(&(target | 1 << 63).to_be_bytes());
        std::fs::write(folder.at("f.qcow2"), &bytes).unwrap();
        let mut disk = open_container(&folder.at("f.qcow2"), Container::Qcow2, false).unwrap();
        assert!(disk.write_at(&[9; 512], 0).is_err());
        disk.flush().unwrap();
        drop(disk);
        let now = std::fs::read(folder.at("f.qcow2")).unwrap();
        assert!(now.starts_with(b"QFI\xfb") && now[l1..l1 + 8] == bytes[l1..l1 + 8], "written over at {target:#x}");
    }
}

#[test]
fn vhdx_dynamic_and_fixed() {
    if tool("qemu-img").is_none() {
        return;
    }
    let folder = Folder::new();
    folder.img("create -q -f vhdx -o subformat=dynamic,block_size=1M a.vhdx 40M");
    exercise(&folder, "a.vhdx", Container::Vhdx, "vhdx", 8);
    base(&folder, 24 * MIB);
    folder.img("convert -f raw -O vhdx -o subformat=dynamic,block_size=2M base.raw b.vhdx");
    exercise(&folder, "b.vhdx", Container::Vhdx, "vhdx", 9);
    folder.img("convert -f raw -O vhdx -o subformat=fixed base.raw c.vhdx");
    exercise(&folder, "c.vhdx", Container::Vhdx, "vhdx", 10);
}

/// A VHDX QEMU was stopped with: its log still holds the last changes of the block table.
#[test]
fn vhdx_log_is_applied() {
    if tool("qemu-io").is_none() {
        return;
    }
    let folder = Folder::new();
    folder.img("create -q -f vhdx -o subformat=dynamic,block_size=1M a.vhdx 40M");
    let commands = ["write -P 5 0 1M", "write -P 6 9M 3M", "flush", "write -P 7 30M 64k", "abort"];
    let mut io = tool("qemu-io").unwrap();
    for command in commands {
        io.args(["-c", command]);
    }
    io.args(["-f", "vhdx", "a.vhdx"]).current_dir(&folder.0).output().unwrap();
    // QEMU writes the log but not, in the headers, that there is one: as Hyper-V would, that here.
    // The block table's entries are taken out, so that only the log has them.
    let mut lost = std::fs::read(folder.at("a.vhdx")).unwrap();
    // (each of its entries is a log of its own, by its id: the last has the whole block table)
    let entries = (0..256).map(|page| MIB + page * 4096).filter(|at| lost[*at..].starts_with(b"loge"));
    let last = entries.max_by_key(|at| u64::from_le_bytes(lost[at + 16..at + 24].try_into().unwrap())).expect("a log QEMU left");
    let id: [u8; 16] = lost[last + 32..last + 48].try_into().unwrap();
    for at in [64 << 10, 128 << 10] {
        lost[at + 48..at + 64].copy_from_slice(&id);
        let sum = vhdx::checksum(&lost[at..at + 4096]);
        lost[at + 4..at + 8].copy_from_slice(&sum.to_le_bytes());
    }
    let regions = &lost[192 << 10..];
    let bat = regions[16..].chunks_exact(32).find(|e| e[..4] == [0x66, 0x77, 0xc2, 0x2d]).unwrap();
    let bat = u64::from_le_bytes(bat[16..24].try_into().unwrap()) as usize;
    lost[bat..bat + 4096].fill(0);
    std::fs::write(folder.at("a.vhdx"), &lost).unwrap();
    std::fs::write(folder.at("qemu.vhdx"), &lost).unwrap();
    let output = folder.run("qemu-img", "check -r all -f vhdx qemu.vhdx");
    assert!(output.status.success(), "QEMU: {}", String::from_utf8_lossy(&output.stderr));

    let mut wanted = vec![0; 40 * MIB];
    wanted[..MIB].fill(5);
    wanted[9 * MIB..12 * MIB].fill(6);
    wanted[30 * MIB..30 * MIB + (64 << 10)].fill(7);
    same(&folder.raw("vhdx", "qemu.vhdx"), &wanted, "as QEMU applies the log");
    let mut disk = open_container(&folder.at("a.vhdx"), Container::Vhdx, true).unwrap();
    same(&whole(&mut *disk), &wanted, "read-only");
    drop(disk);
    assert!(lost == std::fs::read(folder.at("a.vhdx")).unwrap(), "a read-only mount wrote to the image");
    let mut disk = open_container(&folder.at("a.vhdx"), Container::Vhdx, false).unwrap();
    same(&whole(&mut *disk), &wanted, "writable");
    drop(disk);
    exercise(&folder, "a.vhdx", Container::Vhdx, "vhdx", 11);
}

/// Images made here, which QEMU's tools and e2fsck find nothing wrong with.
#[test]
fn made_images() {
    let e2fsck = |path: &Path| Command::new("e2fsck").arg("-fn").arg(path).env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin").output();
    let folder = Folder::new();
    const GIB: usize = 1 << 30;
    // about where the layout changes: one group, a last group too short or just not, a new flex
    // group, the sizes of the journal
    let mut sizes = vec![16, 17, 100, 127, 128, 129, 130, 131, 255, 256, 257, 1023, 1024, 2047, 2048, 2049, 2050, 2051, 6145, 8192, 100 << 10, 1 << 20];
    sizes.extend([387, 641, 897, 1153, 3201]);
    let run = |path: &Path, when: &str| match e2fsck(path) {
        Ok(output) => assert!(output.status.success(), "{when}: {}", String::from_utf8_lossy(&output.stdout)),
        Err(_) => eprintln!("no e2fsck: not tested"),
    };
    for size in sizes {
        let path = folder.at("made.img");
        make(&path, Container::Raw, (size * MIB) as u64).unwrap();
        run(&path, &format!("{size} MiB"));
        assert!(make(&path, Container::Raw, (size * MIB) as u64).is_err(), "made over a file that is there");
        std::fs::remove_file(&path).unwrap();
    }
    if tool("qemu-img").is_none() {
        return;
    }
    for (container, format) in [(Container::Qcow2, "qcow2"), (Container::Vhdx, "vhdx")] {
        for size in [16 * MIB, 40 * MIB, 8 * GIB, 1100 * GIB] {
            let when = format!("{format} of {} MiB", size / MIB);
            make(&folder.at("made"), container, size as u64).unwrap();
            folder.check(format, "made", false, &when);
            if size < 100 * GIB {
                folder.img(&format!("convert -f {format} -O raw made made.raw"));
                assert_eq!(std::fs::metadata(folder.at("made.raw")).unwrap().len(), size as u64);
                run(&folder.at("made.raw"), &when);
            }
            // (a VHDX has a block of 1 MiB for the tables of each 2 GiB)
            let room = 20 * MIB + size / GIB * MIB * if format == "vhdx" { 1 } else { 0 } + size / GIB * (64 << 10);
            let length = std::fs::metadata(folder.at("made")).unwrap().len();
            assert!(length < room as u64, "{when}: its file has {length} bytes");
            if size == 40 * MIB {
                exercise(&folder, "made", container, format, 12);
            }
            std::fs::remove_file(folder.at("made")).unwrap();
        }
    }
}
