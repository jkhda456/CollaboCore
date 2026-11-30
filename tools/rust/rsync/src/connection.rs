//! connection.c: "max connections", counted by locking a 4-byte slot of the lock file.

use crate::core::*;
use crate::rs::Rs;

impl Rs {
    /// claim_connection(): true when a slot was locked (the descriptor stays open, so the
    /// lock lasts as long as this process).  On false, errno is the open() error, or 0
    /// when every slot is taken.
    pub fn claim_connection(&mut self, fname: &[u8], max_connections: i32) -> bool {
        if max_connections == 0 {
            return true;
        }
        // 'lock file = PATH': refuse symlinks not owned by uid 0 or our euid, so a planted
        // parent can't redirect a root daemon's O_CREAT open.
        let fd = self.open_no_attacker_symlinks(fname, libc::O_RDWR | libc::O_CREAT, 0o600);
        if fd < 0 {
            return false;
        }
        for i in 0..max_connections {
            if self.lock_range(fd, i * 4, 4) {
                return true;
            }
        }
        unsafe { libc::close(fd) };
        set_errno(0);
        false
    }
}
