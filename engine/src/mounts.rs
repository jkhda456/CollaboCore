//! What `--mount` and an app's `mounts` share with the guest: a host folder (fs.rs), a zip
//! archive (image_fs.rs) or a disk image (disk/). mount_spec.rs reads how it is written.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};

use crate::limits::DiskWrites;
use crate::mount_spec::{self, Image, Options};
use crate::virtio::Device;
use crate::{disk, fs, image_fs};

pub struct Mount {
    /// What the guest finds it by: unique, free of spaces, at most 20 bytes.
    tag: String,
    pub host_path: PathBuf,
    pub guest_path: String,
    /// As far as known before it is opened: a zip is, a disk image may turn out to be.
    pub read_only: bool,
    image: Option<Image>,
    /// The disk to make when the file is not there.
    size: Option<u64>,
}

impl Mount {
    /// `HOST:GUEST[:OPTIONS]`, the `index`th of the machine's.
    pub fn parse(spec: &str, index: usize) -> Result<Mount> {
        let parts = mount_spec::split(spec)
            .ok_or_else(|| anyhow!("--mount expects HOST:GUEST[:OPTIONS], the guest path absolute: {spec}"))?;
        let options = parts.parsed_options().map_err(|why| anyhow!("--mount {spec}: {why}"))?;
        Mount::new(Path::new(parts.host), parts.guest, &options, index).map_err(|why| anyhow!("--mount {spec}: {why}"))
    }

    pub fn new(host_path: &Path, guest_path: &str, options: &Options, index: usize) -> Result<Mount, String> {
        let image = mount_spec::image(host_path, options)?;
        Ok(Mount {
            tag: format!("mount{index}"),
            host_path: host_path.into(),
            guest_path: guest_path.into(),
            read_only: options.read_only
                || match image {
                    Some(Image::Zip) => true,
                    Some(Image::Disk { filesystem: Some(filesystem), .. }) => !filesystem.writable(),
                    _ => false,
                },
            image,
            size: options.size,
        })
    }

    pub fn is_folder(&self) -> bool {
        self.image.is_none()
    }

    /// The device that serves it, and the kernel command line's word /etc/rc mounts it by.
    /// `read_only` is then what it really is.
    pub fn device(&mut self, outside_links: bool, limit: Option<&Arc<DiskWrites>>) -> Result<(String, Box<dyn Device>)> {
        let folder = |tag: &str, guest: &str, read_only| format!("collabo.mount={tag}:{guest}{}", if read_only { ":ro" } else { "" });
        if self.image.is_some() && !self.host_path.is_file() {
            match (self.image, self.size) {
                (Some(Image::Disk { container, .. }), Some(size)) => {
                    disk::make(&self.host_path, container, size)?;
                    eprintln!("[collabo-core] made {}: an empty ext4 of {}", self.host_path.display(), in_words(size));
                }
                (Some(Image::Disk { .. }), None) => {
                    bail!("mounting {}: no such file (the option size=8G has it made)", self.host_path.display())
                }
                _ => bail!("mounting {}: no such file", self.host_path.display()),
            }
        }
        Ok(match self.image {
            None => {
                let share = fs::Share {
                    tag: self.tag.clone(),
                    host_path: self.host_path.clone(),
                    read_only: self.read_only,
                    outside_links,
                    limit: limit.cloned(),
                };
                (folder(&self.tag, &self.guest_path, self.read_only), Box::new(fs::FsDevice::new(share)?))
            }
            Some(Image::Zip) => {
                (folder(&self.tag, &self.guest_path, true), Box::new(image_fs::ImageDevice::zip(&self.host_path, &self.tag)?))
            }
            Some(Image::Disk { container, filesystem, partition }) => {
                let device = disk::BlockDevice::open(&self.host_path, &self.tag, container, filesystem, partition, self.read_only)?;
                self.read_only = device.read_only;
                if let Some(size) = self.size.filter(|size| *size != device.size()) {
                    eprintln!(
                        "[collabo-core] {} stays at its size, {}: size={} is for making it",
                        self.host_path.display(),
                        in_words(device.size()),
                        in_words(size)
                    );
                }
                if !device.read_only {
                    disk::mounted_writable();
                }
                (device.argument(&self.guest_path), Box::new(device))
            }
        })
    }
}

/// A size as `size=` takes it.
fn in_words(size: u64) -> String {
    match size {
        _ if size % (1 << 40) == 0 => format!("{}T", size >> 40),
        _ if size % (1 << 30) == 0 => format!("{}G", size >> 30),
        _ => format!("{}M", size >> 20),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_take_unix_and_windows_paths() {
        let unix = Mount::parse("/home/me/proj:/work", 0).unwrap();
        assert_eq!(unix.host_path.to_string_lossy(), "/home/me/proj");
        assert_eq!(unix.guest_path, "/work");
        assert!(!unix.read_only && unix.is_folder());
        assert_eq!(unix.tag, "mount0");

        // A Windows host path carries a drive letter, so the guest path is taken from the right.
        let windows = Mount::parse(r"C:\Users\me\docs:/docs:ro", 1).unwrap();
        assert_eq!(windows.host_path.to_string_lossy(), r"C:\Users\me\docs");
        assert_eq!(windows.guest_path, "/docs");
        assert!(windows.read_only);
        assert_eq!(windows.tag, "mount1");

        assert!(Mount::parse("/only-a-host-path", 0).is_err());
        assert!(Mount::parse("/host:relative", 0).is_err());
        assert!(Mount::parse("/host:/work:rw", 0).is_err());
        let zip = Mount::parse("/none/a.zip:/a", 0).unwrap();
        assert!(zip.read_only && !zip.is_folder());
    }
}
