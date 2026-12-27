//! The value of `--mount` and of launcher.conf's `mount`: `HOST:GUEST[:OPTIONS]`. The launcher
//! reads it with this file too (which folders to make, where /work is).
//!
//! OPTIONS are separated by commas: `ro`, and for an image file its format: `zip`, a filesystem
//! (`squashfs`, `ext4`, `erofs`), the disk file it is in (`qcow2`, `vhdx`, `raw`), both
//! (`qcow2+ext4`), `pN` for partition N of the disk, and `size=8G` to have the file made, an
//! ext4 of that size, when it is not there.
//!
//! What a disk file is, is never guessed from its bytes: the guest writes those of a raw image,
//! and could make the next start take it for a qcow2 whose header names another file of this
//! computer. The name's extension says it, or the option does.
use std::path::Path;

/// The file a disk is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Container {
    Raw,
    Qcow2,
    Vhdx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filesystem {
    Ext4,
    Squashfs,
    Erofs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Image {
    Zip,
    /// `filesystem`: found by looking when not said, which is harmless: the guest reads it, in
    /// its own machine.
    Disk { container: Container, filesystem: Option<Filesystem>, partition: Option<u32> },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub read_only: bool,
    zip: bool,
    container: Option<Container>,
    filesystem: Option<Filesystem>,
    partition: Option<u32>,
    /// How large a disk to make when the file is not there.
    pub size: Option<u64>,
}

const EXPECTED: &str = "ro, zip, squashfs, ext4, erofs, qcow2, vhdx, raw, a disk and its filesystem (qcow2+ext4), pN for a partition, size=8G to have it made";

impl Options {
    pub fn parse(text: &str) -> Result<Options, String> {
        let mut options = Options::default();
        for word in text.split([',', '+']) {
            let twice = || format!("{text}: two formats where one goes");
            match word {
                "ro" => options.read_only = true,
                "zip" => options.zip = true,
                "raw" | "qcow2" | "vhdx" => {
                    let container = match word {
                        "raw" => Container::Raw,
                        "qcow2" => Container::Qcow2,
                        _ => Container::Vhdx,
                    };
                    if options.container.replace(container).is_some() {
                        return Err(twice());
                    }
                }
                "ext4" | "squashfs" | "erofs" => {
                    let filesystem = match word {
                        "ext4" => Filesystem::Ext4,
                        "squashfs" => Filesystem::Squashfs,
                        _ => Filesystem::Erofs,
                    };
                    if options.filesystem.replace(filesystem).is_some() {
                        return Err(twice());
                    }
                }
                _ if word.starts_with("size=") => options.size = Some(size(&word[5..])?),
                _ => match word.strip_prefix('p').and_then(|number| number.parse().ok()) {
                    Some(number @ 1..) => options.partition = Some(number),
                    _ => return Err(format!("unknown mount option {word:?} (one of: {EXPECTED})")),
                },
            }
        }
        if options.zip && (options.container.is_some() || options.filesystem.is_some() || options.partition.is_some()) {
            return Err(format!("{text}: a zip has no disk format, filesystem or partition"));
        }
        if options.size.is_some() {
            // what is made is an ext4, to write to, on a disk without partitions
            if options.zip || !matches!(options.filesystem, None | Some(Filesystem::Ext4)) {
                return Err(format!("{text}: size= makes an ext4, nothing else"));
            }
            if options.read_only || options.partition.is_some() {
                return Err(format!("{text}: size= goes with neither ro nor a partition"));
            }
        }
        Ok(options)
    }

    /// Whether these name an image's format.
    fn an_image(&self) -> bool {
        self.zip || self.container.is_some() || self.filesystem.is_some() || self.partition.is_some() || self.size.is_some()
    }
}

/// `512M`, `8G`, `1T`: 16 MiB to 8 TiB, in whole MiB.
fn size(text: &str) -> Result<u64, String> {
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match &text[digits.len()..] {
        "M" | "m" => 1u64 << 20,
        "G" | "g" => 1 << 30,
        "T" | "t" => 1 << 40,
        _ => return Err(format!("size={text}: a number and M, G or T is expected, as in size=8G")),
    };
    match digits.parse::<u64>().ok().and_then(|number| number.checked_mul(unit)) {
        Some(size) if (16 << 20..=8 << 40).contains(&size) => Ok(size),
        Some(_) => Err(format!("size={text}: from 16M to 8T")),
        None => Err(format!("size={text}: a number and M, G or T is expected, as in size=8G")),
    }
}

/// A mount as written: the host path, the guest's, the options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec<'a> {
    pub host: &'a str,
    pub guest: &'a str,
    pub options: &'a str,
}

/// Splits `HOST:GUEST[:OPTIONS]`, from the right, so a Windows drive letter stays with the host
/// path. The guest path is the part that starts with a `/`: what follows it is options.
pub fn split(spec: &str) -> Option<Spec<'_>> {
    let (host, last) = spec.rsplit_once(':').filter(|(host, _)| !host.is_empty())?;
    if last.starts_with('/') {
        return Some(Spec { host, guest: last, options: "" });
    }
    let (host, guest) = host.rsplit_once(':').filter(|(host, _)| !host.is_empty())?;
    guest.starts_with('/').then_some(Spec { host, guest, options: last })
}

impl Spec<'_> {
    pub fn parsed_options(&self) -> Result<Options, String> {
        match self.options {
            "" => Ok(Options::default()),
            text => Options::parse(text),
        }
    }
}

/// The image `host` is by its options, else by its extension; `None`: a folder is meant.
/// (A folder may have any name: for one that is there, only the options count.)
pub fn image(host: &Path, options: &Options) -> Result<Option<Image>, String> {
    let extension = host.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if host.is_dir() {
        return match options.an_image() {
            true => Err(format!("{} is a folder, not an image", host.display())),
            false => Ok(None),
        };
    }
    if options.zip {
        return Ok(Some(Image::Zip));
    }
    let (container, filesystem) = match extension.as_str() {
        "zip" if !options.an_image() => return Ok(Some(Image::Zip)),
        "qcow2" => (Some(Container::Qcow2), None),
        "vhdx" => (Some(Container::Vhdx), None),
        "squashfs" | "sqfs" | "sfs" => (None, Some(Filesystem::Squashfs)),
        "erofs" => (None, Some(Filesystem::Erofs)),
        "ext4" => (None, Some(Filesystem::Ext4)),
        _ => (None, None),
    };
    if !options.an_image() && container.is_none() && filesystem.is_none() {
        // an .img, or any file: nothing says what it is
        return match host.is_file() || matches!(extension.as_str(), "img" | "raw") {
            true => Err(format!(
                "{} is a file, not a folder: for an image, say its format after the guest path (one of: {EXPECTED})",
                host.display()
            )),
            false => Ok(None),
        };
    }
    if options.size.is_some() && (extension == "zip" || !matches!(options.filesystem.or(filesystem), None | Some(Filesystem::Ext4))) {
        return Err(format!("{}: size= makes an ext4, not a .{extension}", host.display()));
    }
    Ok(Some(Image::Disk {
        container: options.container.or(container).unwrap_or(Container::Raw),
        filesystem: options.filesystem.or(filesystem),
        partition: options.partition,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(spec: &str) -> Result<Option<Image>, String> {
        let spec = split(spec).unwrap();
        image(Path::new(spec.host), &spec.parsed_options()?)
    }

    fn disk(container: Container, filesystem: Option<Filesystem>, partition: Option<u32>) -> Option<Image> {
        Some(Image::Disk { container, filesystem, partition })
    }

    #[test]
    fn splits_from_the_right() {
        let of = |s| split(s).map(|s| (s.host, s.guest, s.options));
        assert_eq!(of("work:/work"), Some(("work", "/work", "")));
        assert_eq!(of(r"C:\data:/data:ro"), Some((r"C:\data", "/data", "ro")));
        assert_eq!(of("C:/a.img:/data:ext4,ro"), Some(("C:/a.img", "/data", "ext4,ro")));
        assert_eq!(of("/only-a-host-path"), None);
        assert_eq!(of("/host:relative"), None);
        assert_eq!(of("/host:rel:ro"), None);
    }

    #[test]
    fn a_format_is_said_or_the_extension_says_it() {
        use {Container::*, Filesystem::*};
        assert_eq!(found("none:/a").unwrap(), None);
        assert_eq!(found("none:/a:ro").unwrap(), None);
        assert_eq!(found("a.ZIP:/a").unwrap(), Some(Image::Zip));
        assert_eq!(found("a.jar:/a:zip").unwrap(), Some(Image::Zip));
        assert_eq!(found("a.sqfs:/a").unwrap(), disk(Raw, Some(Squashfs), None));
        assert_eq!(found("a.img:/a:ext4,ro").unwrap(), disk(Raw, Some(Ext4), None));
        assert_eq!(found("a.qcow2:/a").unwrap(), disk(Qcow2, None, None));
        assert_eq!(found("a.qcow2:/a:ext4").unwrap(), disk(Qcow2, Some(Ext4), None));
        assert_eq!(found("a.img:/a:qcow2+ext4,p2").unwrap(), disk(Qcow2, Some(Ext4), Some(2)));
        assert_eq!(found("a.vhdx:/a:p1").unwrap(), disk(Vhdx, None, Some(1)));
        assert_eq!(found("a.img:/a:size=8G").unwrap(), disk(Raw, None, None));
        assert_eq!(split("a.qcow2:/a:ext4,size=512m").unwrap().parsed_options().unwrap().size, Some(512 << 20));
        for wrong in ["a:/a:size=8", "a:/a:size=1M", "a:/a:size=9T", "a:/a:size=G", "a:/a:size=99999999999999T", "a:/a:size=1G,ro",
                      "a:/a:squashfs,size=1G", "a:/a:zip,size=1G", "a:/a:p1,size=1G", "a.zip:/a:size=1G"] {
            assert!(found(wrong).is_err(), "{wrong}");
        }
        for wrong in ["a.img:/a", "a:/a:zip+ext4", "a:/a:ext4,erofs", "a:/a:qcow2,raw", "a:/a:rw", "a:/a:p0", "a:/a:ext4,"] {
            assert!(found(wrong).is_err(), "{wrong}");
        }
        assert!(found(&format!("{}:/a:ext4", env!("CARGO_MANIFEST_DIR"))).is_err());
    }
}
