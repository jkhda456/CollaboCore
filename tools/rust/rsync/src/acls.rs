//! acls.c: built without ACL support, as the reference build (no libacl): -A is refused
//! in option parsing, so preserve_acls is never set and these are never reached.

use crate::core::*;
use crate::flist::Fid;
use crate::rs::Rs;
use crate::rsync::StatX;

#[derive(Clone, Default)]
pub struct AclState;

#[derive(Clone, Debug, Default)]
pub struct RsyncAcl;

impl Rs {
    pub fn get_acl(&mut self, _fname: &[u8], _sx: &mut StatX) -> i32 {
        0
    }
    pub fn send_acl(&mut self, _f: i32, _sx: &mut StatX) -> R<()> {
        Ok(())
    }
    pub fn receive_acl(&mut self, _f: i32, _fid: Fid) -> R<()> {
        Ok(())
    }
    pub fn match_acl_ids(&mut self) {}
}
