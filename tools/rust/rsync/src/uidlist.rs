//! uidlist.c: the uid/gid name lists sent with the file list, --usermap/--groupmap and
//! --chown, and the name/id lookups.

use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

const NFLAGS_WILD_NAME_MATCH: u16 = 1 << 0;
const NFLAGS_NAME_MATCH: u16 = 1 << 1;

#[derive(Clone, Debug, Default)]
pub struct IdNode {
    pub name: Option<Bytes>,
    pub max_id: u32,
    pub id: u32,
    pub id2: u32,
    pub flags: u16,
}

#[derive(Clone, Default)]
pub struct UidState {
    /// Newest first, as the C lists are built by prepending.
    pub uidlist: Vec<IdNode>,
    pub gidlist: Vec<IdNode>,
    pub uidmap: Vec<IdNode>,
    pub gidmap: Vec<IdNode>,
    last_uid: Option<(u32, u32)>,
    last_gid: Option<(u32, u32, u16)>,
    groups: Option<Vec<u32>>,
    last_in: Option<(u32, bool)>,
}

pub fn getpw_name_of(uid: u32) -> Option<Bytes> {
    let mut buf = vec![0u8; 16384];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return None;
    }
    Some(unsafe { std::ffi::CStr::from_ptr(pw.pw_name) }.to_bytes().to_vec())
}

pub fn getgr_name_of(gid: u32) -> Option<Bytes> {
    let mut buf = vec![0u8; 65536];
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::group = std::ptr::null_mut();
    let r = unsafe { libc::getgrgid_r(gid, &mut gr, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return None;
    }
    Some(unsafe { std::ffi::CStr::from_ptr(gr.gr_name) }.to_bytes().to_vec())
}

/// (uid, gid of the user) for a user name.
pub fn getpw_by_name(name: &[u8]) -> Option<(u32, u32)> {
    let c = cstr(name);
    let mut buf = vec![0u8; 16384];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return None;
    }
    Some((pw.pw_uid, pw.pw_gid))
}

pub fn getgr_by_name(name: &[u8]) -> Option<u32> {
    let c = cstr(name);
    let mut buf = vec![0u8; 65536];
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::group = std::ptr::null_mut();
    let r = unsafe { libc::getgrnam_r(c.as_ptr(), &mut gr, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return None;
    }
    Some(gr.gr_gid)
}

pub fn pw_gid_of_uid(uid: u32) -> Option<u32> {
    let mut buf = vec![0u8; 16384];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return None;
    }
    Some(pw.pw_gid)
}

impl Rs {
    fn id_parse(&mut self, s: &[u8]) -> R<u32> {
        let mut num: u32 = 0;
        for &c in s {
            if !c.is_ascii_digit() {
                self.rprintf(FERROR, bfmt!("Invalid ID number: {}\n", Bs(s)));
                bail!(RERR_SYNTAX);
            }
            let tmp = num.wrapping_mul(10).wrapping_add((c - b'0') as u32);
            if tmp < num || num > u32::MAX / 10 {
                self.rprintf(FERROR, bfmt!("Invalid ID number: {}\n", Bs(s)));
                bail!(RERR_SYNTAX);
            }
            num = tmp;
        }
        Ok(num)
    }

    pub fn uid_to_user(&mut self, uid: u32) -> Option<Bytes> {
        if self.namecvt_active() {
            return self.namecvt_call_id("uid", uid);
        }
        getpw_name_of(uid)
    }

    pub fn gid_to_group(&mut self, gid: u32) -> Option<Bytes> {
        if self.namecvt_active() {
            return self.namecvt_call_id("gid", gid);
        }
        getgr_name_of(gid)
    }

    pub fn user_to_uid(&mut self, name: &[u8], num_ok: bool) -> R<Option<u32>> {
        if name.is_empty() {
            return Ok(None);
        }
        if num_ok && name.iter().all(|c| c.is_ascii_digit()) {
            return Ok(Some(self.id_parse(name)?));
        }
        if self.namecvt_active() {
            return Ok(self.namecvt_call_name("usr", name));
        }
        Ok(getpw_by_name(name).map(|p| p.0))
    }

    pub fn group_to_gid(&mut self, name: &[u8], num_ok: bool) -> R<Option<u32>> {
        if name.is_empty() {
            return Ok(None);
        }
        if num_ok && name.iter().all(|c| c.is_ascii_digit()) {
            return Ok(Some(self.id_parse(name)?));
        }
        if self.namecvt_active() {
            return Ok(self.namecvt_call_name("grp", name));
        }
        Ok(getgr_by_name(name))
    }

    fn is_in_group(&mut self, gid: u32) -> bool {
        if let Some((g, r)) = self.uid.last_in {
            if g == gid {
                return r;
            }
        }
        if self.uid.groups.is_none() {
            let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
            let mut v: Vec<libc::gid_t> = vec![0; (n.max(0) + 1) as usize];
            let n = if n > 0 { unsafe { libc::getgroups(n, v.as_mut_ptr()) } } else { 0 };
            v.truncate(n.max(0) as usize);
            let mut v: Vec<u32> = v.into_iter().map(|g| g as u32).collect();
            if !v.contains(&self.our_gid) {
                v.push(self.our_gid);
            }
            if self.debug_gte(DEBUG_OWN, 2) {
                let mut s = format!("process has {} gid{}: ", v.len(), if v.len() == 1 { "" } else { "s" });
                for g in &v {
                    s.push_str(&format!(" {}", *g as i32));
                }
                self.rprintf(FINFO, bfmt!("{}\n", s));
            }
            self.uid.groups = Some(v);
        }
        let r = self.uid.groups.as_ref().unwrap().contains(&gid);
        self.uid.last_in = Some((gid, r));
        r
    }

    fn recv_add_id(&mut self, is_uid: bool, id: u32, name: Option<Bytes>) -> R<IdNode> {
        let nm: Bytes = name.clone().unwrap_or_default();
        let map = if is_uid { self.uid.uidmap.clone() } else { self.uid.gidmap.clone() };
        let mut found: Option<&IdNode> = None;
        for node in &map {
            if node.flags & NFLAGS_WILD_NAME_MATCH != 0 {
                if !crate::wildmatch::wildmatch(node.name.as_deref().unwrap_or(b""), &nm) {
                    continue;
                }
            } else if node.flags & NFLAGS_NAME_MATCH != 0 {
                if node.name.as_deref().unwrap_or(b"") != &nm[..] {
                    continue;
                }
            } else if node.max_id != 0 {
                if id < node.id || id > node.max_id {
                    continue;
                }
            } else if node.id != id {
                continue;
            }
            found = Some(node);
            break;
        }
        let id2 = if let Some(n) = found {
            n.id2
        } else if !nm.is_empty() && id != 0 {
            if is_uid {
                self.user_to_uid(&nm, false)?.unwrap_or(id)
            } else {
                self.group_to_gid(&nm, false)?.unwrap_or(id)
            }
        } else {
            id
        };
        let flag = if !is_uid && self.o.am_root == 0 && !self.is_in_group(id2) { FLAG_SKIP_GROUP as u16 } else { 0 };
        let node = IdNode { name, max_id: 0, id, id2, flags: flag };
        if is_uid {
            self.uid.uidlist.insert(0, node.clone());
        } else {
            self.uid.gidlist.insert(0, node.clone());
        }
        if self.debug_gte(DEBUG_OWN, 2) {
            self.rprintf(FINFO, bfmt!("{}id {}({}) maps to {}\n", if is_uid { "u" } else { "g" }, id, Bs(&nm), id2));
        }
        Ok(node)
    }

    pub fn match_uid(&mut self, uid: u32) -> u32 {
        if let Some((i, i2)) = self.uid.last_uid {
            if i == uid {
                return i2;
            }
        }
        let node = match self.uid.uidlist.iter().find(|n| n.id == uid) {
            Some(n) => n.clone(),
            None => match self.recv_add_id(true, uid, None) {
                Ok(n) => n,
                Err(e) => {
                    self.set_pending_exit(e);
                    return uid;
                }
            },
        };
        self.uid.last_uid = Some((node.id, node.id2));
        node.id2
    }

    /// match_gid(): (gid, FLAG_SKIP_GROUP or 0).
    pub fn match_gid(&mut self, gid: u32) -> (u32, u32) {
        let (id2, fl) = match self.uid.last_gid {
            Some((i, i2, f)) if i == gid => (i2, f),
            _ => {
                let node = match self.uid.gidlist.iter().find(|n| n.id == gid) {
                    Some(n) => n.clone(),
                    None => match self.recv_add_id(false, gid, None) {
                        Ok(n) => n,
                        Err(e) => {
                            self.set_pending_exit(e);
                            return (gid, 0);
                        }
                    },
                };
                self.uid.last_gid = Some((node.id, node.id2, node.flags));
                (node.id2, node.flags)
            }
        };
        (id2, if fl as u32 & FLAG_SKIP_GROUP != 0 { FLAG_SKIP_GROUP } else { 0 })
    }

    pub fn add_uid(&mut self, uid: u32) -> Option<Bytes> {
        if self.uid.uidlist.iter().any(|n| n.id == uid) {
            return None;
        }
        let name = self.uid_to_user(uid);
        self.uid.uidlist.insert(0, IdNode { name: name.clone(), max_id: 0, id: uid, id2: 0, flags: 0 });
        name
    }

    pub fn add_gid(&mut self, gid: u32) -> Option<Bytes> {
        if self.uid.gidlist.iter().any(|n| n.id == gid) {
            return None;
        }
        let name = self.gid_to_group(gid);
        self.uid.gidlist.insert(0, IdNode { name: name.clone(), max_id: 0, id: gid, id2: 0, flags: 0 });
        name
    }

    fn send_one_name(&mut self, f: i32, id: u32, name: Option<&[u8]>) -> R<()> {
        let n = name.unwrap_or(b"");
        let len = n.len().min(255);
        self.write_varint30(f, id as i32)?;
        self.write_byte(f, len as u8)?;
        if len != 0 {
            self.write_buf(f, &n[..len])?;
        }
        Ok(())
    }

    fn send_one_list(&mut self, f: i32, uids: bool) -> R<()> {
        let list = if uids { self.uid.uidlist.clone() } else { self.uid.gidlist.clone() };
        for n in &list {
            if n.id != 0 {
                if let Some(nm) = &n.name {
                    self.send_one_name(f, n.id, Some(nm))?;
                }
            }
        }
        if self.compat.xmit_id0_names {
            let name = if uids { self.uid_to_user(0) } else { self.gid_to_group(0) };
            self.send_one_name(f, 0, name.as_deref())?;
        } else {
            self.write_varint30(f, 0)?;
        }
        Ok(())
    }

    pub fn send_id_lists(&mut self, f: i32) -> R<()> {
        if self.o.preserve_uid != 0 || self.o.preserve_acls != 0 {
            self.send_one_list(f, true)?;
        }
        if self.o.preserve_gid != 0 || self.o.preserve_acls != 0 {
            self.send_one_list(f, false)?;
        }
        Ok(())
    }

    fn read_id_name(&mut self, f: i32) -> R<Option<Bytes>> {
        let len = self.read_byte(f)? as usize;
        if len == 0 {
            return Ok(None);
        }
        let mut name = self.read_vec(f, len)?;
        if let Some(z) = name.iter().position(|&c| c == 0) {
            name.truncate(z);
        }
        if self.o.numeric_ids < 0 {
            return Ok(None);
        }
        Ok(Some(name))
    }

    pub fn recv_user_name(&mut self, f: i32, uid: u32) -> R<u32> {
        let name = self.read_id_name(f)?;
        Ok(self.recv_add_id(true, uid, name)?.id2)
    }

    /// recv_group_name(): (gid, FLAG_SKIP_GROUP or 0).
    pub fn recv_group_name(&mut self, f: i32, gid: u32) -> R<(u32, u32)> {
        let name = self.read_id_name(f)?;
        let n = self.recv_add_id(false, gid, name)?;
        Ok((n.id2, if n.flags as u32 & FLAG_SKIP_GROUP != 0 { FLAG_SKIP_GROUP } else { 0 }))
    }

    pub fn recv_id_list(&mut self, f: i32, fl_idx: usize) -> R<()> {
        if (self.o.preserve_uid != 0 || self.o.preserve_acls != 0) && self.o.numeric_ids <= 0 {
            loop {
                let id = self.read_varint30(f)? as u32;
                if id == 0 {
                    break;
                }
                self.recv_user_name(f, id)?;
            }
            if self.compat.xmit_id0_names {
                self.recv_user_name(f, 0)?;
            }
        }
        if (self.o.preserve_gid != 0 || self.o.preserve_acls != 0) && self.o.numeric_ids <= 0 {
            loop {
                let id = self.read_varint30(f)? as u32;
                if id == 0 {
                    break;
                }
                self.recv_group_name(f, id)?;
            }
            if self.compat.xmit_id0_names {
                self.recv_group_name(f, 0)?;
            }
        }
        if self.o.preserve_acls != 0 && (self.o.numeric_ids == 0 || self.o.usermap.is_some() || self.o.groupmap.is_some()) {
            self.match_acl_ids();
        }
        let files: Vec<Fid> = self.flists[fl_idx].files.clone();
        if self.o.am_root != 0 && self.o.preserve_uid != 0 && (self.o.numeric_ids == 0 || self.o.usermap.is_some()) {
            for &id in &files {
                let u = self.file(id).uid;
                let m = self.match_uid(u);
                self.file_mut(id).uid = m;
            }
        }
        if self.o.preserve_gid != 0 && (self.o.am_root == 0 || self.o.numeric_ids == 0 || self.o.groupmap.is_some()) {
            for &id in &files {
                let g = self.file(id).gid;
                let (m, fl) = self.match_gid(g);
                let f = self.file_mut(id);
                f.gid = m;
                f.flags |= fl;
            }
        }
        self.pending_exit()
    }

    pub fn parse_name_map(&mut self, map: &[u8], usernames: bool) -> R<()> {
        let which = if usernames { "user" } else { "group" };
        let parts: Vec<&[u8]> = map.split(|&c| c == b',').collect();
        let mut nodes: Vec<IdNode> = Vec::new();
        for cp in parts.iter().rev() {
            let colon = match cp.iter().position(|&c| c == b':') {
                Some(c) => c,
                None => {
                    self.rprintf(FERROR, bfmt!("No colon found in --{}map: {}\n", which, Bs(cp)));
                    bail!(RERR_SYNTAX);
                }
            };
            if colon + 1 >= cp.len() {
                self.rprintf(FERROR, bfmt!("No name found after colon --{}map: {}\n", which, Bs(cp)));
                bail!(RERR_SYNTAX);
            }
            let key = &cp[..colon];
            let val = &cp[colon + 1..];
            let mut node = IdNode::default();
            if key.first().map_or(false, |c| c.is_ascii_digit()) {
                let dash = key.iter().position(|&c| c == b'-');
                let bad = !key.iter().all(|&c| c.is_ascii_digit() || c == b'-')
                    || dash.map_or(false, |d| d + 1 >= key.len() || key[d + 1..].contains(&b'-'));
                if bad {
                    self.rprintf(FERROR, bfmt!("Invalid number in --{}map: {}\n", which, Bs(key)));
                    bail!(RERR_SYNTAX);
                }
                match dash {
                    Some(d) => {
                        node.max_id = self.id_parse(&key[d + 1..])?;
                        node.id = self.id_parse(&key[..d])?;
                    }
                    None => {
                        node.max_id = 0;
                        node.id = self.id_parse(key)?;
                    }
                }
            } else if key.iter().any(|&c| c == b'*' || c == b'[' || c == b'?') {
                node.flags = NFLAGS_WILD_NAME_MATCH;
                node.name = Some(key.to_vec());
            } else {
                node.flags = NFLAGS_NAME_MATCH;
                node.name = Some(key.to_vec());
            }
            let id = if usernames { self.user_to_uid(val, true)? } else { self.group_to_gid(val, true)? };
            match id {
                Some(i) => {
                    node.id2 = i;
                    nodes.push(node);
                }
                None => {
                    self.rprintf(FERROR, bfmt!("Unknown --{}map name on receiver: {}\n", which, Bs(val)));
                }
            }
        }
        // Each add_to_list() prepended, while parsing from the end: the result is the
        // map's own order.
        for n in nodes.into_iter() {
            if usernames {
                self.uid.uidmap.insert(0, n);
            } else {
                self.uid.gidmap.insert(0, n);
            }
        }
        if !self.compat.xmit_id0_names {
            let nm = if self.o.numeric_ids != 0 { None } else { Some(b"root".to_vec()) };
            self.recv_add_id(usernames, 0, nm)?;
        }
        Ok(())
    }

    /// getallgroups(): all the groups of a user, its own group first.
    pub fn getallgroups(&mut self, uid: u32) -> Result<Vec<u32>, &'static str> {
        let mut buf = vec![0u8; 16384];
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut res) };
        if r != 0 || res.is_null() {
            return Err("getpwuid failed");
        }
        let mut n: libc::c_int = 64;
        let mut v: Vec<libc::gid_t> = vec![0; n as usize];
        loop {
            let mut size = n;
            let r = unsafe { libc::getgrouplist(pw.pw_name, pw.pw_gid, v.as_mut_ptr(), &mut size) };
            if r < 0 {
                if size > n {
                    n = size;
                    v.resize(n as usize, 0);
                    continue;
                }
                return Err("getgrouplist failed");
            }
            v.truncate(size as usize);
            break;
        }
        let mut v: Vec<u32> = v.into_iter().map(|g| g as u32).collect();
        if v.first() != Some(&pw.pw_gid) {
            match v.iter().position(|&g| g == pw.pw_gid) {
                Some(j) => {
                    v[j] = v[0];
                    v[0] = pw.pw_gid;
                }
                None => {
                    let first = v.first().copied();
                    if let Some(f0) = first {
                        v.push(f0);
                    }
                    if v.is_empty() {
                        v.push(pw.pw_gid);
                    } else {
                        v[0] = pw.pw_gid;
                    }
                }
            }
        }
        Ok(v)
    }
}
