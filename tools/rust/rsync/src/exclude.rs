//! exclude.c: filter rules — parsing, per-directory merge files, matching, the implied
//! includes the receiver checks the sender's names against, and the rule exchange.
//!
//! Rules and rule lists live in arenas, so that (as in rsync) a directory's local list can
//! end in its parent's inherited rules without copying them.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::wildmatch::{litmatch_array, wildmatch_array};
use crate::{bail, bfmt};

pub const FL_FILTER: usize = 0;
pub const FL_CVS: usize = 1;
pub const FL_DAEMON: usize = 2;
pub const FL_IMPLIED: usize = 3;

const MAX_RULE_PREFIX: usize = 16;
const SLASH_WILD3_SUFFIX: &[u8] = b"/***";
const MAX_MERGE_DEPTH: i32 = 32;
const LOCAL_RULE: u8 = 1;
const REMOTE_RULE: u8 = 2;
const FILTRULES_FROM_CONTAINER: u32 = FILTRULE_ABS_PATH | FILTRULE_INCLUDE | FILTRULE_DIRECTORY | FILTRULE_NEGATE | FILTRULE_PERISHABLE;

#[derive(Clone, Default, Debug)]
pub struct Rule {
    pub pattern: Bytes,
    pub rflags: u32,
    pub slash_cnt: i32,
    pub mergelist: Option<usize>,
    pub elide: u8,
    pub next: Option<usize>,
}

#[derive(Clone, Default, Debug)]
pub struct RuleList {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    pub debug_type: Bytes,
}

/// push_local_filters()'s saved state.
#[derive(Clone)]
pub struct LocalFilterState {
    cnt: usize,
    lists: Vec<Option<(Option<usize>, Option<usize>)>>,
}

#[derive(Clone)]
pub struct ExState {
    rules: Vec<Rule>,
    free_rules: Vec<usize>,
    pub lists: Vec<RuleList>,
    free_lists: Vec<usize>,
    dirbuf: Bytes,
    dirbuf_depth: i32,
    parent_dirscan: bool,
    merge_depth: i32,
    mergelist_parents: Vec<Option<usize>>,
    cur_elide_value: u8,
    rule_src_in_file: bool,
    rule_src_file: Option<Bytes>,
    rule_src_line: i32,
    rule_src_named_at: Option<String>,
    partial_string: Bytes,
    pub saw_xattr_filter: bool,
    pub daemon_config_filter_file: bool,
    cvs_initialized: bool,
    cld_cur_depth: i32,
    cld_filt: Vec<Option<Option<LocalFilterState>>>,
}

impl Default for ExState {
    fn default() -> Self {
        let l = |d: &str| RuleList { head: None, tail: None, debug_type: d.as_bytes().to_vec() };
        ExState {
            rules: Vec::new(),
            free_rules: Vec::new(),
            lists: vec![l(""), l(" [global CVS]"), l(" [daemon]"), l(" [implied]")],
            free_lists: Vec::new(),
            dirbuf: Vec::new(),
            dirbuf_depth: 0,
            parent_dirscan: false,
            merge_depth: 0,
            mergelist_parents: Vec::new(),
            cur_elide_value: REMOTE_RULE,
            rule_src_in_file: false,
            rule_src_file: None,
            rule_src_line: 0,
            rule_src_named_at: None,
            partial_string: Vec::new(),
            saw_xattr_filter: false,
            daemon_config_filter_file: false,
            cvs_initialized: false,
            cld_cur_depth: -1,
            cld_filt: Vec::new(),
        }
    }
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

impl Rs {
    fn new_rule(&mut self, r: Rule) -> usize {
        if let Some(i) = self.ex.free_rules.pop() {
            self.ex.rules[i] = r;
            i
        } else {
            self.ex.rules.push(r);
            self.ex.rules.len() - 1
        }
    }

    fn new_list(&mut self, debug_type: Bytes) -> usize {
        let l = RuleList { head: None, tail: None, debug_type };
        if let Some(i) = self.ex.free_lists.pop() {
            self.ex.lists[i] = l;
            i
        } else {
            self.ex.lists.push(l);
            self.ex.lists.len() - 1
        }
    }

    fn text_from_file(&self, template: u32) -> bool {
        self.ex.rule_src_in_file || template & FILTRULE_FROM_FILE != 0
    }

    fn rule_src_where(&self) -> String {
        match &self.ex.rule_src_file {
            None => match &self.ex.rule_src_named_at {
                None => "a file read earlier".into(),
                Some(n) => format!("a file named at {}", n),
            },
            Some(f) => {
                if self.ex.rule_src_line < 0 {
                    String::from_utf8_lossy(f).into_owned()
                } else {
                    format!("{} line {}", String::from_utf8_lossy(f), self.ex.rule_src_line)
                }
            }
        }
    }

    fn rule_text(&self, template: u32, text: &[u8]) -> Bytes {
        if !self.text_from_file(template) {
            return text.to_vec();
        }
        format!("<rule from {}>", self.rule_src_where()).into_bytes()
    }

    fn rule_detail<'a>(&self, template: u32, d: &'a str) -> &'a str {
        if self.text_from_file(template) { "" } else { d }
    }

    fn filter_rule_err(&mut self, msg: &str, rulestr: &[u8]) -> Exit {
        let t = self.rule_text(0, rulestr);
        self.rprintf(FERROR, bfmt!("{}: {}\n", msg, Bs(&t)));
        crate::xc!(RERR_SYNTAX)
    }

    fn teardown_mergelist(&mut self, rid: usize) {
        let ml = match self.ex.rules[rid].mergelist {
            Some(m) => m,
            None => return,
        };
        if self.debug_gte(DEBUG_FILTER, 2) {
            let w = self.who_am_i();
            let dt = self.ex.lists[ml].debug_type.clone();
            let n = self.ex.mergelist_parents.len() as i32 - 1;
            self.rprintf(FINFO, bfmt!("[{}] deactivating mergelist #{}{}\n", w, n, Bs(&dt)));
        }
        self.ex.free_lists.push(ml);
        self.ex.rules[rid].mergelist = None;
        if let Some(p) = self.ex.mergelist_parents.iter().position(|&x| x == Some(rid)) {
            self.ex.mergelist_parents[p] = None;
        }
        while self.ex.mergelist_parents.last() == Some(&None) {
            self.ex.mergelist_parents.pop();
        }
    }

    fn free_filter(&mut self, rid: usize) {
        if self.ex.rules[rid].rflags & FILTRULE_PERDIR_MERGE != 0 {
            self.teardown_mergelist(rid);
        }
        self.ex.rules[rid] = Rule::default();
        self.ex.free_rules.push(rid);
    }

    fn free_filters(&mut self, mut ent: Option<usize>) {
        while let Some(r) = ent {
            ent = self.ex.rules[r].next;
            self.free_filter(r);
        }
    }

    fn add_rule(&mut self, listp: usize, pat: &[u8], rule: Rule, xflags: u32) -> R<()> {
        let mut rule = rule;
        let mut pat_len = pat.len();
        let mention: Option<&str> = if self.debug_gte(DEBUG_FILTER, 1) && pat_len > 0 && (pat[pat_len - 1] == b' ' || pat[pat_len - 1] == b'\t') {
            Some(" -- CAUTION: trailing whitespace!")
        } else if self.debug_gte(DEBUG_FILTER, 2) {
            Some("")
        } else {
            None
        };
        if let Some(m) = mention {
            let w = self.who_am_i();
            let pre = self.get_rule_prefix(&rule, pat, false).map(|(p, _)| p).unwrap_or_default();
            let pre = self.rule_detail(rule.rflags, &pre).to_string();
            let t = self.rule_text(rule.rflags, pat);
            let dt = self.ex.lists[listp].debug_type.clone();
            let m = self.rule_detail(rule.rflags, m).to_string();
            self.rprintf(FINFO, bfmt!("[{}] add_rule({}{}){}{}\n", w, pre, Bs(&t), Bs(&dt), m));
        }
        if xflags & (XFLG_ANCHORED2ABS | XFLG_ABS_IF_SLASH) != 0
            && (rule.rflags & FILTRULES_SIDES) == if self.o.am_sender != 0 { FILTRULE_RECEIVER_SIDE } else { FILTRULE_SENDER_SIDE }
        {
            return Ok(());
        }
        if pat_len > 1 && pat[pat_len - 1] == b'/' {
            pat_len -= 1;
            rule.rflags |= FILTRULE_DIRECTORY;
        }
        let pat = &pat[..pat_len];
        let mut slash_cnt = pat.iter().filter(|&&c| c == b'/').count() as i32;
        let mut pre: Bytes = Vec::new();
        if rule.rflags & (FILTRULE_ABS_PATH | FILTRULE_MERGE_FILE) == 0
            && ((xflags & (XFLG_ANCHORED2ABS | XFLG_ABS_IF_SLASH) != 0 && pat.first() == Some(&b'/'))
                || (xflags & XFLG_ABS_IF_SLASH != 0 && slash_cnt != 0))
        {
            rule.rflags |= FILTRULE_ABS_PATH;
            if pat.first() == Some(&b'/') {
                let dl = self.ex.dirbuf.len();
                let mdl = self.module_dirlen;
                if dl > mdl + 1 {
                    pre = self.ex.dirbuf[mdl..dl - 1].to_vec();
                }
            }
        }
        let suf = xflags & XFLG_DIR2WILD3 != 0 && bits_set_n_unset(rule.rflags, FILTRULE_DIRECTORY, FILTRULE_INCLUDE);
        if suf {
            rule.rflags &= !FILTRULE_DIRECTORY;
        }
        slash_cnt += pre.iter().filter(|&&c| c == b'/').count() as i32;
        let mut p = pre;
        p.extend_from_slice(pat);
        if suf {
            p.extend_from_slice(SLASH_WILD3_SUFFIX);
            slash_cnt += 1;
        }
        rule.elide = 0;
        if p.iter().any(|&c| c == b'*' || c == b'[' || c == b'?') {
            rule.rflags |= FILTRULE_WILD;
            if let Some(pos) = crate::util::find_sub(&p, b"**") {
                rule.rflags |= FILTRULE_WILD2;
                if pos == 0 {
                    rule.rflags |= FILTRULE_WILD2_PREFIX;
                }
                if p.len() >= 3 && p.ends_with(b"***") {
                    rule.rflags |= FILTRULE_WILD3_SUFFIX;
                }
            }
        }
        rule.pattern = p;
        if rule.rflags & FILTRULE_PERDIR_MERGE != 0 {
            let name: Bytes = match rule.pattern.iter().rposition(|&c| c == b'/') {
                Some(s) => rule.pattern[s + 1..].to_vec(),
                None => rule.pattern.clone(),
            };
            for i in 0..self.ex.mergelist_parents.len() {
                if let Some(ex) = self.ex.mergelist_parents[i] {
                    let ep = &self.ex.rules[ex].pattern;
                    let s = match ep.iter().rposition(|&c| c == b'/') {
                        Some(x) => &ep[x + 1..],
                        None => &ep[..],
                    };
                    if s == &name[..] {
                        return Ok(());
                    }
                }
            }
            let t = self.rule_text(rule.rflags, &name);
            let mut dt = b" [per-dir ".to_vec();
            dt.extend_from_slice(&t);
            dt.push(b']');
            let lp = self.new_list(dt.clone());
            rule.mergelist = Some(lp);
            if self.debug_gte(DEBUG_FILTER, 2) {
                let w = self.who_am_i();
                let n = self.ex.mergelist_parents.len();
                self.rprintf(FINFO, bfmt!("[{}] activating mergelist #{}{}\n", w, n, Bs(&dt)));
            }
            let rid = self.new_rule(rule);
            self.ex.mergelist_parents.push(Some(rid));
            self.link_rule(listp, rid);
        } else {
            rule.slash_cnt = slash_cnt;
            let rid = self.new_rule(rule);
            self.link_rule(listp, rid);
        }
        Ok(())
    }

    fn link_rule(&mut self, listp: usize, rid: usize) {
        let l = &self.ex.lists[listp];
        match l.tail {
            None => {
                self.ex.rules[rid].next = l.head;
                self.ex.lists[listp].head = Some(rid);
                self.ex.lists[listp].tail = Some(rid);
            }
            Some(t) => {
                self.ex.rules[rid].next = self.ex.rules[t].next;
                self.ex.rules[t].next = Some(rid);
                self.ex.lists[listp].tail = Some(rid);
            }
        }
    }

    fn maybe_add_literal_brackets_rule(&mut self, based_on: usize) {
        let arg = self.ex.rules[based_on].pattern.clone();
        let mut cnt = 0;
        let mut i = 0;
        while i < arg.len() {
            if arg[i] == b'\\' && i + 1 < arg.len() {
                i += 1;
            } else if arg[i] == b'[' {
                cnt += 1;
            }
            i += 1;
        }
        if cnt == 0 {
            return;
        }
        let mut p = Vec::with_capacity(arg.len() + cnt);
        let mut i = 0;
        while i < arg.len() {
            if arg[i] == b'\\' && i + 1 < arg.len() {
                p.push(arg[i]);
                i += 1;
            } else if arg[i] == b'[' {
                p.push(b'\\');
            }
            p.push(arg[i]);
            i += 1;
        }
        let b = &self.ex.rules[based_on];
        let r = Rule { pattern: p, rflags: b.rflags, slash_cnt: b.slash_cnt, mergelist: None, elide: 0, next: self.ex.lists[FL_IMPLIED].head };
        let dir = r.rflags & FILTRULE_DIRECTORY != 0;
        let pat = r.pattern.clone();
        let rid = self.new_rule(r);
        self.ex.lists[FL_IMPLIED].head = Some(rid);
        if self.debug_gte(DEBUG_FILTER, 3) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] add_implied_include({}{})\n", w, Bs(&pat), if dir { "/" } else { "" }));
        }
    }

    pub fn implied_include_partial_string(&mut self, s: &[u8]) {
        if s.is_empty() || s.len() >= MAXPATHLEN {
            self.ex.partial_string.clear();
            return;
        }
        self.ex.partial_string = s.to_vec();
    }

    pub fn free_implied_include_partial_string(&mut self) {
        if !self.ex.partial_string.is_empty() {
            let _ = self.add_implied_include(b"", 0);
        }
        self.ex.partial_string.clear();
    }

    fn push_implied(&mut self, r: Rule) -> usize {
        let rid = self.new_rule(r);
        if self.ex.lists[FL_IMPLIED].head.is_none() {
            self.ex.lists[FL_IMPLIED].head = Some(rid);
            self.ex.lists[FL_IMPLIED].tail = Some(rid);
        } else {
            self.ex.rules[rid].next = self.ex.lists[FL_IMPLIED].head;
            self.ex.lists[FL_IMPLIED].head = Some(rid);
        }
        rid
    }

    pub fn add_implied_include(&mut self, arg: &[u8], skip_daemon_module: i32) -> R<()> {
        if self.trust_sender_args {
            return Ok(());
        }
        let mut argv: Bytes = arg.to_vec();
        if !self.ex.partial_string.is_empty() {
            if self.ex.partial_string.len() + argv.len() >= MAXPATHLEN {
                self.ex.partial_string.clear();
                return Ok(());
            }
            let mut p = std::mem::take(&mut self.ex.partial_string);
            p.extend_from_slice(&argv);
            argv = p;
        }
        let mut arg: &[u8] = &argv;
        if skip_daemon_module != 0 {
            arg = match arg.iter().position(|&c| c == b'/') {
                Some(p) => &arg[p + 1..],
                None => b"",
            };
        }
        if self.o.relative_paths != 0 {
            if let Some(p) = crate::util::find_sub(arg, b"/./") {
                arg = &arg[p + 3..];
            }
        } else if let Some(p) = arg.iter().rposition(|&c| c == b'/') {
            arg = &arg[p + 1..];
        }
        if arg == b"." {
            arg = b"";
        }
        let arg = arg.to_vec();
        let mut saw_wild = false;
        let mut saw_live_open_brkt = false;
        let mut backslash_cnt = 0;
        let mut slash_cnt = 0i32;
        let mut final_arg: Bytes = arg.clone();
        if !arg.is_empty() {
            if arg.iter().any(|&c| c == b'*' || c == b'[' || c == b'?') {
                saw_wild = true;
            }
            let mut p: Bytes = vec![b'/'];
            slash_cnt += 1;
            let at = |i: usize| -> u8 { if i < arg.len() { arg[i] } else { 0 } };
            let mut i = 0;
            while i < arg.len() {
                match arg[i] {
                    b'\\' => {
                        if at(i + 1) == b']' {
                            if !saw_wild {
                                i += 1;
                            }
                        } else if at(i + 1) == 0 || !b"*[?".contains(&at(i + 1)) {
                            backslash_cnt += 1;
                            if saw_wild {
                                p.push(b'\\');
                            }
                        }
                        p.push(at(i));
                        i += 1;
                    }
                    b'/' => {
                        if *p.last().unwrap() == b'/' {
                            i += 1;
                            if at(i) == 0 {
                                slash_cnt -= 1;
                                p.pop();
                            }
                        } else if at(i + 1) == 0 {
                            i += 1;
                        } else {
                            slash_cnt += 1;
                            p.push(arg[i]);
                            i += 1;
                        }
                    }
                    b'.' => {
                        if *p.last().unwrap() == b'/' {
                            if at(i + 1) == b'/' {
                                i += 2;
                                if at(i) == 0 {
                                    slash_cnt -= 1;
                                    p.pop();
                                }
                            } else if at(i + 1) == 0 {
                                i += 1;
                                slash_cnt -= 1;
                                p.pop();
                            } else {
                                p.push(arg[i]);
                                i += 1;
                            }
                        } else {
                            p.push(arg[i]);
                            i += 1;
                        }
                    }
                    b'[' => {
                        saw_live_open_brkt = true;
                        p.push(arg[i]);
                        i += 1;
                    }
                    c => {
                        p.push(c);
                        i += 1;
                    }
                }
            }
            if !p.is_empty() {
                let rflags = FILTRULE_INCLUDE + if saw_wild { FILTRULE_WILD } else { 0 };
                let new_pat = p.clone();
                final_arg = new_pat.clone();
                let rid = self.push_implied(Rule { pattern: new_pat.clone(), rflags, slash_cnt, ..Default::default() });
                if self.debug_gte(DEBUG_FILTER, 3) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] add_implied_include({})\n", w, Bs(&new_pat)));
                }
                if saw_live_open_brkt {
                    self.maybe_add_literal_brackets_rule(rid);
                }
                if self.o.relative_paths != 0 && slash_cnt != 0 {
                    let mut sub_slash_cnt = slash_cnt;
                    let mut np = new_pat.clone();
                    while let Some(s) = np.iter().rposition(|&c| c == b'/') {
                        if s == 0 {
                            break;
                        }
                        np.truncate(s);
                        let mut found = false;
                        let mut ent = self.ex.lists[FL_IMPLIED].head;
                        while let Some(e) = ent {
                            if e != rid && self.ex.rules[e].pattern == np {
                                found = true;
                                break;
                            }
                            ent = self.ex.rules[e].next;
                        }
                        if found {
                            break;
                        }
                        let mut rf = FILTRULE_INCLUDE | FILTRULE_DIRECTORY;
                        if saw_wild && np.iter().any(|&c| c == b'*' || c == b'[' || c == b'?' || c == b'\\') {
                            rf |= FILTRULE_WILD;
                        }
                        sub_slash_cnt -= 1;
                        let r = Rule { pattern: np.clone(), rflags: rf, slash_cnt: sub_slash_cnt, mergelist: None, elide: 0, next: self.ex.lists[FL_IMPLIED].head };
                        let rr = self.new_rule(r);
                        self.ex.lists[FL_IMPLIED].head = Some(rr);
                        if self.debug_gte(DEBUG_FILTER, 3) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] add_implied_include({}/)\n", w, Bs(&np)));
                        }
                        if saw_live_open_brkt {
                            self.maybe_add_literal_brackets_rule(rr);
                        }
                    }
                }
            }
        }
        if self.o.recurse != 0 || self.o.xfer_dirs != 0 {
            let mut rflags = FILTRULE_INCLUDE | FILTRULE_WILD;
            if self.o.recurse != 0 {
                rflags |= FILTRULE_WILD2;
            }
            let src = if arg.is_empty() { Vec::new() } else { final_arg.clone() };
            let mut p: Bytes = Vec::new();
            if !saw_wild && backslash_cnt != 0 {
                for &c in &src {
                    if c == b'\\' {
                        p.push(b'\\');
                    }
                    p.push(c);
                }
            } else {
                p.extend_from_slice(&src);
            }
            p.extend_from_slice(b"/*");
            if self.o.recurse != 0 {
                p.push(b'*');
            }
            let pat = p.clone();
            let r = Rule { pattern: p, rflags, slash_cnt: slash_cnt + 1, mergelist: None, elide: 0, next: self.ex.lists[FL_IMPLIED].head };
            let rid = self.new_rule(r);
            self.ex.lists[FL_IMPLIED].head = Some(rid);
            if self.debug_gte(DEBUG_FILTER, 3) {
                let w = self.who_am_i();
                self.rprintf(FINFO, bfmt!("[{}] add_implied_include({})\n", w, Bs(&pat)));
            }
            if saw_live_open_brkt {
                self.maybe_add_literal_brackets_rule(rid);
            }
        }
        Ok(())
    }

    fn pop_filter_list(&mut self, listp: usize) {
        let tail = match self.ex.lists[listp].tail {
            Some(t) => t,
            None => return,
        };
        let inherited = self.ex.rules[tail].next;
        self.ex.rules[tail].next = None;
        let head = self.ex.lists[listp].head;
        self.free_filters(head);
        self.ex.lists[listp].head = inherited;
        self.ex.lists[listp].tail = None;
    }

    fn parse_merge_name(&mut self, template: u32, merge_file: &[u8], prefix_skip: usize) -> Option<Bytes> {
        if !self.ex.parent_dirscan && merge_file.first() != Some(&b'/') {
            if !merge_file.contains(&b'/') {
                return Some(merge_file.to_vec());
            }
        }
        let abs = merge_file.first() == Some(&b'/');
        let fnm: Bytes;
        if self.sanitize_paths {
            let r: Option<&[u8]> = if prefix_skip != 0 { Some(b"/") } else { None };
            let d = self.ex.dirbuf_depth;
            match self.sanitize_path(merge_file, r, d, SP_DEFAULT) {
                Some(s) if s.len() < MAXPATHLEN => fnm = s,
                _ => {
                    let t = self.rule_text(template, merge_file);
                    self.rprintf(FERROR, bfmt!("merge-file name overflows: {}\n", Bs(&t)));
                    return None;
                }
            }
        } else {
            fnm = crate::util::clean_fname(merge_file, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or_default();
        }
        if !abs {
            let d = &self.ex.dirbuf;
            let dl = d.len().saturating_sub(prefix_skip);
            if dl + fnm.len() >= MAXPATHLEN {
                let t = self.rule_text(template, &fnm);
                self.rprintf(FERROR, bfmt!("merge-file name overflows: {}\n", Bs(&t)));
                return None;
            }
            let mut b = d[prefix_skip.min(d.len())..].to_vec();
            b.extend_from_slice(&fnm);
            return Some(crate::util::clean_fname(&b, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or(b));
        }
        Some(fnm)
    }

    pub fn set_filter_dir(&mut self, dir: &[u8]) {
        let mut d: Bytes;
        if dir.first() != Some(&b'/') {
            d = self.fs.curr_dir.clone();
            d.push(b'/');
            if d.len() + dir.len() < MAXPATHLEN {
                d.extend_from_slice(dir);
            }
        } else {
            d = dir.to_vec();
        }
        let mut d = crate::util::clean_fname(&d, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or(d);
        let l = d.len();
        if l > 1 && d[l - 1] == b'.' && d[l - 2] == b'/' {
            d.truncate(l - 2);
        }
        if d.len() != 1 {
            d.push(b'/');
        }
        self.ex.dirbuf = d;
        if self.sanitize_paths {
            let mdl = self.module_dirlen.min(self.ex.dirbuf.len());
            self.ex.dirbuf_depth = crate::util::count_dir_elements(&self.ex.dirbuf[mdl..]);
        }
    }

    fn setup_merge_file(&mut self, mergelist_num: usize, ex: usize, lp: usize) -> R<bool> {
        let pat = self.ex.rules[ex].pattern.clone();
        let rf = self.ex.rules[ex].rflags;
        let x = match self.parse_merge_name(rf, &pat, 0) {
            Some(x) if x.first() == Some(&b'/') => x,
            _ => return Ok(false),
        };
        if self.debug_gte(DEBUG_FILTER, 2) {
            let w = self.who_am_i();
            let dt = self.ex.lists[lp].debug_type.clone();
            self.rprintf(FINFO, bfmt!("[{}] performing parent_dirscan for mergelist #{}{}\n", w, mergelist_num, Bs(&dt)));
        }
        let y = x.iter().rposition(|&c| c == b'/').unwrap();
        self.ex.rules[ex].pattern = x[y + 1..].to_vec();
        let mut xs: Bytes = x[..y].to_vec();
        if xs.is_empty() {
            xs = b"/".to_vec();
        }
        let buf0 = if xs.first() == Some(&b'/') { xs } else { crate::util::pathjoin(&self.ex.dirbuf, &xs) };
        let mut buf = crate::util::clean_fname(&buf0, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or(buf0);
        if buf.len() != 1 && buf.len() < MAXPATHLEN - 1 {
            buf.push(b'/');
        }
        let dirbuf = self.ex.dirbuf.clone();
        let mut xi = 0;
        while xi < buf.len() && xi < dirbuf.len() && buf[xi] == dirbuf[xi] {
            xi += 1;
        }
        let mut yi = xi;
        if xi < buf.len() {
            yi = dirbuf.len();
        }
        self.ex.parent_dirscan = true;
        let epat = self.ex.rules[ex].pattern.clone();
        let mut prefix: Bytes = buf[..xi].to_vec();
        while yi < dirbuf.len() {
            self.ex.dirbuf = dirbuf[..yi].to_vec();
            let mut name = prefix.clone();
            name.extend_from_slice(&epat);
            let rf = self.ex.rules[ex].rflags;
            self.parse_filter_file(lp, &name, rf, XFLG_ANCHORED2ABS)?;
            if self.ex.rules[ex].rflags & FILTRULE_NO_INHERIT != 0 {
                let h = self.ex.lists[lp].head;
                self.free_filters(h);
                self.ex.lists[lp].head = None;
            }
            self.ex.lists[lp].tail = None;
            while yi < dirbuf.len() {
                let c = dirbuf[yi];
                prefix.push(c);
                yi += 1;
                if c == b'/' {
                    break;
                }
            }
        }
        self.ex.dirbuf = dirbuf;
        self.ex.parent_dirscan = false;
        if self.debug_gte(DEBUG_FILTER, 2) {
            let w = self.who_am_i();
            let dt = self.ex.lists[lp].debug_type.clone();
            self.rprintf(FINFO, bfmt!("[{}] completed parent_dirscan for mergelist #{}{}\n", w, mergelist_num, Bs(&dt)));
        }
        Ok(true)
    }

    pub fn push_local_filters(&mut self, dir: &[u8]) -> R<Option<LocalFilterState>> {
        self.set_filter_dir(dir);
        if self.debug_gte(DEBUG_FILTER, 2) {
            let w = self.who_am_i();
            let d = self.ex.dirbuf.clone();
            self.rprintf(FINFO, bfmt!("[{}] pushing local filters for {}\n", w, Bs(&d)));
        }
        let cnt = self.ex.mergelist_parents.len();
        if cnt == 0 {
            return Ok(None);
        }
        let mut push = LocalFilterState { cnt, lists: Vec::with_capacity(cnt) };
        for i in 0..cnt {
            push.lists.push(self.ex.mergelist_parents[i].map(|ex| {
                let ml = self.ex.rules[ex].mergelist.unwrap();
                (self.ex.lists[ml].head, self.ex.lists[ml].tail)
            }));
        }
        let mut i = 0;
        while i < self.ex.mergelist_parents.len() {
            let ex = match self.ex.mergelist_parents[i] {
                Some(e) => e,
                None => {
                    i += 1;
                    continue;
                }
            };
            let lp = self.ex.rules[ex].mergelist.unwrap();
            if self.debug_gte(DEBUG_FILTER, 2) {
                let w = self.who_am_i();
                let dt = self.ex.lists[lp].debug_type.clone();
                self.rprintf(FINFO, bfmt!("[{}] pushing mergelist #{}{}\n", w, i, Bs(&dt)));
            }
            self.ex.lists[lp].tail = None;
            if self.ex.rules[ex].rflags & FILTRULE_NO_INHERIT != 0 {
                self.ex.lists[lp].head = None;
            }
            if self.ex.rules[ex].rflags & FILTRULE_FINISH_SETUP != 0 {
                self.ex.rules[ex].rflags &= !FILTRULE_FINISH_SETUP;
                if self.setup_merge_file(i, ex, lp)? {
                    self.set_filter_dir(dir);
                }
            }
            let mut name = self.ex.dirbuf.clone();
            name.extend_from_slice(&self.ex.rules[ex].pattern.clone());
            if name.len() < MAXPATHLEN {
                let rf = self.ex.rules[ex].rflags;
                let save = self.ex.dirbuf.clone();
                self.parse_filter_file(lp, &name, rf, XFLG_ANCHORED2ABS)?;
                self.ex.dirbuf = save;
            } else {
                self.io_error |= IOERR_GENERAL;
                let ff = self.full_fname(&self.ex.dirbuf.clone());
                let rf = self.ex.rules[ex].rflags;
                let t = self.rule_text(rf, &ff);
                self.rprintf(FERROR, bfmt!("cannot add local filter rules in long-named directory: {}\n", Bs(&t)));
            }
            i += 1;
        }
        Ok(Some(push))
    }

    pub fn pop_local_filters(&mut self, mem: Option<LocalFilterState>) {
        let old_cnt = mem.as_ref().map_or(0, |m| m.cnt);
        if self.debug_gte(DEBUG_FILTER, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] popping local filters\n", w));
        }
        let mut i = self.ex.mergelist_parents.len();
        while i > 0 {
            i -= 1;
            let ex = match self.ex.mergelist_parents.get(i).copied().flatten() {
                Some(e) => e,
                None => continue,
            };
            let lp = match self.ex.rules[ex].mergelist {
                Some(l) => l,
                None => continue,
            };
            if self.debug_gte(DEBUG_FILTER, 2) {
                let w = self.who_am_i();
                let dt = self.ex.lists[lp].debug_type.clone();
                self.rprintf(FINFO, bfmt!("[{}] popping mergelist #{}{}\n", w, i, Bs(&dt)));
            }
            self.pop_filter_list(lp);
            if i >= old_cnt && self.ex.lists[lp].head.is_some() {
                if self.debug_gte(DEBUG_FILTER, 2) {
                    let w = self.who_am_i();
                    let dt = self.ex.lists[lp].debug_type.clone();
                    self.rprintf(FINFO, bfmt!("[{}] freeing parent_dirscan filters of mergelist #{}{}\n", w, i, Bs(&dt)));
                }
                self.pop_filter_list(lp);
            }
        }
        let pop = match mem {
            Some(p) => p,
            None => return,
        };
        for i in 0..old_cnt {
            if let Some(ex) = self.ex.mergelist_parents.get(i).copied().flatten() {
                if let (Some(ml), Some(Some((h, t)))) = (self.ex.rules[ex].mergelist, pop.lists.get(i)) {
                    self.ex.lists[ml].head = *h;
                    self.ex.lists[ml].tail = *t;
                }
            }
        }
    }

    pub fn change_local_filter_dir(&mut self, dname: Option<&[u8]>, dir_depth: i32) -> R<()> {
        match dname {
            None => {
                while self.ex.cld_cur_depth >= 0 {
                    let d = self.ex.cld_cur_depth as usize;
                    if let Some(Some(st)) = self.ex.cld_filt.get_mut(d).map(|x| x.take()) {
                        self.pop_local_filters(st);
                    }
                    self.ex.cld_cur_depth -= 1;
                }
                Ok(())
            }
            Some(dn) => {
                while self.ex.cld_cur_depth >= dir_depth {
                    let d = self.ex.cld_cur_depth as usize;
                    if let Some(Some(st)) = self.ex.cld_filt.get_mut(d).map(|x| x.take()) {
                        self.pop_local_filters(st);
                    }
                    self.ex.cld_cur_depth -= 1;
                }
                self.ex.cld_cur_depth = dir_depth;
                let st = self.push_local_filters(dn)?;
                let d = dir_depth.max(0) as usize;
                if self.ex.cld_filt.len() <= d {
                    self.ex.cld_filt.resize(d + 1, None);
                }
                self.ex.cld_filt[d] = Some(st);
                Ok(())
            }
        }
    }

    fn rule_matches(&self, fname: &[u8], ex: &Rule, name_flags: i32) -> bool {
        let ret_match = ex.rflags & FILTRULE_NEGATE == 0;
        let mut name: &[u8] = if fname.first() == Some(&b'/') { &fname[1..] } else { fname };
        if name.is_empty() || ex.elide == self.ex.cur_elide_value {
            return false;
        }
        if (name_flags & NAME_IS_XATTR == 0) ^ (ex.rflags & FILTRULE_XATTR == 0) {
            return false;
        }
        let mut strings: Vec<&[u8]> = Vec::new();
        let cd = &self.fs.curr_dir;
        if ex.slash_cnt == 0 && ex.rflags & FILTRULE_WILD2 == 0 {
            if let Some(p) = name.iter().rposition(|&c| c == b'/') {
                name = &name[p + 1..];
            }
        } else if ex.rflags & FILTRULE_ABS_PATH != 0 && fname.first() != Some(&b'/') && cd.len() > self.module_dirlen + 1 {
            strings.push(&cd[self.module_dirlen + 1..]);
            strings.push(b"/");
        } else if ex.rflags & FILTRULE_WILD2_PREFIX != 0 && fname.first() != Some(&b'/') {
            strings.push(b"/");
        }
        strings.push(name);
        if name_flags & NAME_IS_DIR != 0 {
            if ex.rflags & FILTRULE_WILD3_SUFFIX != 0 {
                strings.push(b"/");
            }
        } else if ex.rflags & FILTRULE_DIRECTORY != 0 {
            return !ret_match;
        }
        let str_cnt = strings.len();
        let mut pattern: &[u8] = &ex.pattern;
        let mut anchored = false;
        if pattern.first() == Some(&b'/') {
            anchored = true;
            pattern = &pattern[1..];
        }
        let slash_handling = if !anchored && ex.slash_cnt != 0 && ex.rflags & FILTRULE_WILD2 == 0 {
            ex.slash_cnt + 1
        } else if !anchored && ex.rflags & FILTRULE_WILD2_PREFIX == 0 && ex.rflags & FILTRULE_WILD2 != 0 {
            -1
        } else {
            0
        };
        let joined: Bytes = strings.concat();
        if ex.rflags & FILTRULE_WILD != 0 {
            if wildmatch_array(pattern, &joined, slash_handling) {
                return ret_match;
            }
        } else if str_cnt > 1 {
            if litmatch_array(pattern, &joined, slash_handling) {
                return ret_match;
            }
        } else if anchored {
            if name == pattern {
                return ret_match;
            }
        } else {
            let (l1, l2) = (name.len(), pattern.len());
            if l2 <= l1 && &name[l1 - l2..] == pattern && (l1 == l2 || name[l1 - (l2 + 1)] == b'/') {
                return ret_match;
            }
        }
        !ret_match
    }

    fn report_filter_result(&mut self, code: i32, name: &[u8], ent: &Rule, name_flags: i32, type_: &[u8]) {
        let lvl = if self.o.am_sender != 0 || self.am_generator { 1 } else { 3 };
        if self.debug_gte(DEBUG_FILTER, lvl) {
            let w = self.who_am_i();
            let actions = [["show", "hid"], ["risk", "protect"]];
            let t = if name_flags & NAME_IS_XATTR != 0 {
                "xattr"
            } else if name_flags & NAME_IS_DIR != 0 {
                "directory"
            } else {
                "file"
            };
            let a = actions[(w.as_bytes()[0] == b'g') as usize][(ent.rflags & FILTRULE_INCLUDE == 0) as usize];
            let pt = self.rule_text(ent.rflags, &ent.pattern);
            let d = self.rule_detail(ent.rflags, if ent.rflags & FILTRULE_DIRECTORY != 0 { "/" } else { "" }).to_string();
            self.rprintf(code, bfmt!("[{}] {}ing {} {} because of pattern {}{}{}\n", w, a, t, Bs(name), Bs(&pt), d, Bs(type_)));
        }
    }

    pub fn name_is_excluded(&mut self, fname: &[u8], name_flags: i32, filter_level: i32) -> bool {
        if self.ex.lists[FL_DAEMON].head.is_some() && self.check_filter(FL_DAEMON, FLOG, fname, name_flags) < 0 {
            if name_flags & NAME_IS_XATTR == 0 {
                set_errno(libc::ENOENT);
            }
            return true;
        }
        if filter_level != ALL_FILTERS {
            return false;
        }
        if self.ex.lists[FL_FILTER].head.is_some() && self.check_filter(FL_FILTER, FINFO, fname, name_flags) < 0 {
            return true;
        }
        false
    }

    pub fn check_server_filter(&mut self, listp: usize, code: i32, name: &[u8], name_flags: i32) -> i32 {
        self.ex.cur_elide_value = LOCAL_RULE;
        let r = self.check_filter(listp, code, name, name_flags);
        self.ex.cur_elide_value = REMOTE_RULE;
        r
    }

    pub fn check_server_filter_main(&mut self, code: i32, name: &[u8], name_flags: i32) -> i32 {
        self.check_server_filter(FL_FILTER, code, name, name_flags)
    }

    pub fn check_implied_filter(&mut self, code: i32, name: &[u8], name_flags: i32) -> i32 {
        self.check_filter(FL_IMPLIED, code, name, name_flags)
    }

    pub fn filter_list_active(&self) -> bool {
        self.ex.lists[FL_FILTER].head.is_some()
    }

    pub fn implied_filter_list_active(&self) -> bool {
        self.ex.lists[FL_IMPLIED].head.is_some()
    }

    pub fn daemon_filter_list_active(&self) -> bool {
        self.ex.lists[FL_DAEMON].head.is_some()
    }

    pub fn check_daemon_filter(&mut self, code: i32, name: &[u8], is_dir: bool) -> i32 {
        self.check_filter(FL_DAEMON, code, name, if is_dir { NAME_IS_DIR } else { NAME_IS_FILE })
    }

    pub fn clear_implied_filter_list(&mut self) {
        self.ex.lists[FL_IMPLIED].head = None;
        self.ex.lists[FL_IMPLIED].tail = None;
    }

    pub fn is_implied_parent_dir(&self, name: &[u8]) -> bool {
        if self.ex.lists[FL_IMPLIED].head.is_none() {
            return false;
        }
        if name == b"." || name == b"/." {
            let mut ent = self.ex.lists[FL_IMPLIED].head;
            while let Some(e) = ent {
                let r = &self.ex.rules[e];
                if r.rflags & FILTRULE_INCLUDE != 0 && (r.pattern == b"/**" || r.pattern == b"/*") {
                    return false;
                }
                ent = r.next;
            }
            return true;
        }
        let mut parent_match = false;
        let mut ent = self.ex.lists[FL_IMPLIED].head;
        while let Some(e) = ent {
            let r = &self.ex.rules[e];
            ent = r.next;
            if r.rflags & (FILTRULE_PERDIR_MERGE | FILTRULE_CVS_IGNORE) != 0 {
                continue;
            }
            if !self.rule_matches(name, r, NAME_IS_DIR) {
                continue;
            }
            if r.rflags & FILTRULE_INCLUDE == 0 {
                continue;
            }
            if r.rflags & FILTRULE_DIRECTORY != 0 {
                parent_match = true;
                continue;
            }
            return false;
        }
        parent_match
    }

    /// check_filter(): -1 excluded, 1 included, 0 no match.
    pub fn check_filter(&mut self, listp: usize, code: i32, name: &[u8], name_flags: i32) -> i32 {
        let mut ent = self.ex.lists[listp].head;
        while let Some(e) = ent {
            let r = self.ex.rules[e].clone();
            ent = r.next;
            if self.fl.ignore_perishable && r.rflags & FILTRULE_PERISHABLE != 0 {
                continue;
            }
            if r.rflags & FILTRULE_PERDIR_MERGE != 0 {
                if let Some(ml) = r.mergelist {
                    let rc = self.check_filter(ml, code, name, name_flags);
                    if rc != 0 {
                        return rc;
                    }
                }
                continue;
            }
            if r.rflags & FILTRULE_CVS_IGNORE != 0 {
                let rc = self.check_filter(FL_CVS, code, name, name_flags);
                if rc != 0 {
                    return rc;
                }
                continue;
            }
            if self.rule_matches(name, &r, name_flags) {
                let dt = self.ex.lists[listp].debug_type.clone();
                self.report_filter_result(code, name, &r, name_flags, &dt);
                return if r.rflags & FILTRULE_INCLUDE != 0 { 1 } else { -1 };
            }
        }
        0
    }

    pub fn rule_template(&self, rflags: u32) -> u32 {
        rflags
    }

    /// parse_rule_tok(): (rule, pattern start, pattern len, rest index) or None at the end.
    fn parse_rule_tok(&mut self, rulestr: &[u8], template: u32, xflags: u32) -> R<Option<(Rule, usize, usize, usize)>> {
        let mut s = 0usize;
        let at = |i: usize| -> u8 { if i < rulestr.len() { rulestr[i] } else { 0 } };
        if template & FILTRULE_WORD_SPLIT != 0 {
            while is_space(at(s)) {
                s += 1;
            }
        }
        let start = s;
        if at(s) == 0 {
            return Ok(None);
        }
        let mut rule = Rule::default();
        rule.rflags = template & FILTRULES_FROM_CONTAINER;
        if self.ex.rule_src_in_file {
            rule.rflags |= FILTRULE_FROM_FILE;
        }
        let tokstr = &rulestr[start..];
        if template & FILTRULE_NO_PREFIXES != 0 {
            if at(s) == b'!' && template & FILTRULE_CVS_IGNORE != 0 {
                rule.rflags |= FILTRULE_CLEAR_LIST;
            }
        } else if xflags & XFLG_OLD_PREFIXES != 0 {
            if at(s) == b'-' && at(s + 1) == b' ' {
                rule.rflags &= !FILTRULE_INCLUDE;
                s += 2;
            } else if at(s) == b'+' && at(s + 1) == b' ' {
                rule.rflags |= FILTRULE_INCLUDE;
                s += 2;
            } else if at(s) == b'!' {
                rule.rflags |= FILTRULE_CLEAR_LIST;
            }
        } else {
            let mut ch: u8 = 0;
            let mut prefix_specifies_side = false;
            let rule_strcmp = |s: usize, r: &[u8]| -> Option<usize> {
                if rulestr.len() < s + r.len() || &rulestr[s..s + r.len()] != r {
                    return None;
                }
                let c = at(s + r.len());
                if is_space(c) || c == b'_' || c == 0 {
                    return Some(s + r.len() - 1);
                }
                if c == b',' {
                    return Some(s + r.len());
                }
                None
            };
            let word = match at(s) {
                b'c' => Some((b"clear" as &[u8], b'!')),
                b'd' => Some((b"dir-merge" as &[u8], b':')),
                b'e' => Some((b"exclude" as &[u8], b'-')),
                b'h' => Some((b"hide" as &[u8], b'H')),
                b'i' => Some((b"include" as &[u8], b'+')),
                b'm' => Some((b"merge" as &[u8], b'.')),
                b'p' => Some((b"protect" as &[u8], b'P')),
                b'r' => Some((b"risk" as &[u8], b'R')),
                b's' => Some((b"show" as &[u8], b'S')),
                _ => None,
            };
            let mut invalid_s = false;
            match word {
                Some((w, c)) => match rule_strcmp(s, w) {
                    Some(ns) => {
                        s = ns;
                        ch = c;
                    }
                    None => invalid_s = true,
                },
                None => {
                    ch = at(s);
                    if at(s + 1) == b',' {
                        s += 1;
                    }
                }
            }
            if invalid_s {
                return Err(self.filter_rule_err("Unknown filter rule", tokstr));
            }
            match ch {
                b':' => {
                    self.trust_sender_filter = true;
                    rule.rflags |= FILTRULE_PERDIR_MERGE | FILTRULE_FINISH_SETUP | FILTRULE_MERGE_FILE;
                }
                b'.' => rule.rflags |= FILTRULE_MERGE_FILE,
                b'+' => rule.rflags |= FILTRULE_INCLUDE,
                b'-' => {}
                b'S' => {
                    rule.rflags |= FILTRULE_INCLUDE | FILTRULE_SENDER_SIDE;
                    prefix_specifies_side = true;
                }
                b'H' => {
                    rule.rflags |= FILTRULE_SENDER_SIDE;
                    prefix_specifies_side = true;
                }
                b'R' => {
                    rule.rflags |= FILTRULE_INCLUDE | FILTRULE_RECEIVER_SIDE;
                    prefix_specifies_side = true;
                }
                b'P' => {
                    rule.rflags |= FILTRULE_RECEIVER_SIDE;
                    prefix_specifies_side = true;
                }
                b'!' => rule.rflags |= FILTRULE_CLEAR_LIST,
                _ => return Err(self.filter_rule_err("Unknown filter rule", tokstr)),
            }
            while ch != b'!' {
                s += 1;
                let c = at(s);
                if c == 0 || c == b' ' || c == b'_' {
                    break;
                }
                if template & FILTRULE_WORD_SPLIT != 0 && is_space(c) {
                    s -= 1;
                    break;
                }
                let invalid = |me: &mut Rs, s: usize| -> Exit {
                    let wh = format!(" '{}' at position {}", rulestr[s] as char, s - start);
                    let d = me.rule_detail(0, &wh).to_string();
                    let t = me.rule_text(0, tokstr);
                    me.rprintf(FERROR, bfmt!("invalid modifier{} in filter rule: {}\n", d, Bs(&t)));
                    crate::xc!(RERR_SYNTAX)
                };
                match c {
                    b'-' => {
                        if !bits_set_n_unset(rule.rflags, FILTRULE_MERGE_FILE, FILTRULE_NO_PREFIXES) {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_NO_PREFIXES;
                    }
                    b'+' => {
                        if !bits_set_n_unset(rule.rflags, FILTRULE_MERGE_FILE, FILTRULE_NO_PREFIXES) {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_NO_PREFIXES | FILTRULE_INCLUDE;
                    }
                    b'/' => rule.rflags |= FILTRULE_ABS_PATH,
                    b'!' => {
                        if rule.rflags & FILTRULE_MERGE_FILE != 0 {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_NEGATE;
                    }
                    b'C' => {
                        if rule.rflags & FILTRULE_NO_PREFIXES != 0 || prefix_specifies_side {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_NO_PREFIXES | FILTRULE_WORD_SPLIT | FILTRULE_NO_INHERIT | FILTRULE_CVS_IGNORE;
                    }
                    b'e' => {
                        if rule.rflags & FILTRULE_MERGE_FILE == 0 {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_EXCLUDE_SELF;
                    }
                    b'n' => {
                        if rule.rflags & FILTRULE_MERGE_FILE == 0 {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_NO_INHERIT;
                    }
                    b'p' => rule.rflags |= FILTRULE_PERISHABLE,
                    b'r' => {
                        if prefix_specifies_side {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_RECEIVER_SIDE;
                    }
                    b's' => {
                        if prefix_specifies_side {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_SENDER_SIDE;
                    }
                    b'w' => {
                        if rule.rflags & FILTRULE_MERGE_FILE == 0 {
                            return Err(invalid(self, s));
                        }
                        rule.rflags |= FILTRULE_WORD_SPLIT;
                    }
                    b'x' => {
                        rule.rflags |= FILTRULE_XATTR;
                        self.ex.saw_xattr_filter = true;
                    }
                    _ => return Err(invalid(self, s)),
                }
            }
            if at(s) != 0 {
                s += 1;
            }
        }
        if template & FILTRULES_SIDES != 0 {
            if rule.rflags & FILTRULES_SIDES != 0 {
                return Err(self.filter_rule_err("specified-side merge file contains specified-side filter", tokstr));
            }
            rule.rflags |= template & FILTRULES_SIDES;
        }
        let len = if template & FILTRULE_WORD_SPLIT != 0 {
            let mut cp = s;
            while at(cp) != 0 && !is_space(at(cp)) {
                cp += 1;
            }
            cp - s
        } else {
            rulestr.len().saturating_sub(s)
        };
        if rule.rflags & FILTRULE_CLEAR_LIST != 0 {
            if template & FILTRULE_NO_PREFIXES == 0 && xflags & XFLG_OLD_PREFIXES == 0 && len != 0 {
                return Err(self.filter_rule_err("'!' rule has trailing characters", tokstr));
            }
            if len > 1 {
                rule.rflags &= !FILTRULE_CLEAR_LIST;
            }
        } else if len == 0 && rule.rflags & FILTRULE_CVS_IGNORE == 0 {
            return Err(self.filter_rule_err("unexpected end of filter rule", tokstr));
        }
        if self.o.delete_excluded != 0 && rule.rflags & (FILTRULES_SIDES | FILTRULE_MERGE_FILE | FILTRULE_PERDIR_MERGE) == 0 {
            rule.rflags |= FILTRULE_SENDER_SIDE;
        }
        Ok(Some((rule, s, len, s + len)))
    }

    fn get_cvs_excludes(&mut self, rflags: u32) -> R<()> {
        if self.ex.cvs_initialized {
            return Ok(());
        }
        self.ex.cvs_initialized = true;
        let pr = if self.protocol_version >= 30 { FILTRULE_PERISHABLE } else { 0 };
        self.parse_filter_str(FL_CVS, crate::help::DEFAULT_CVSIGNORE.as_bytes(), rflags | pr, 0)?;
        let p: Option<Bytes> = if self.module_id >= 0 && self.lp_use_chroot(self.module_id) != 0 {
            Some(b"/".to_vec())
        } else {
            std::env::var_os("HOME").map(|h| {
                use std::os::unix::ffi::OsStrExt;
                h.as_bytes().to_vec()
            })
        };
        if let Some(p) = p {
            let f = crate::util::pathjoin(&p, b".cvsignore");
            if f.len() < MAXPATHLEN {
                self.parse_filter_file(FL_CVS, &f, rflags, 0)?;
            }
        }
        if let Some(c) = std::env::var_os("CVSIGNORE") {
            use std::os::unix::ffi::OsStrExt;
            let c = c.as_bytes().to_vec();
            self.parse_filter_str(FL_CVS, &c, rflags, 0)?;
        }
        Ok(())
    }

    pub fn parse_filter_str_main(&mut self, rulestr: &[u8], template: u32, xflags: u32) -> R<()> {
        self.parse_filter_str(FL_FILTER, rulestr, template, xflags)
    }

    pub fn parse_filter_file_main(&mut self, fname: &[u8], template: u32, xflags: u32) -> R<()> {
        self.parse_filter_file(FL_FILTER, fname, template, xflags)
    }

    pub fn parse_daemon_filter_str(&mut self, rulestr: &[u8], template: u32, xflags: u32) -> R<()> {
        self.parse_filter_str(FL_DAEMON, rulestr, template, xflags)
    }

    pub fn parse_daemon_filter_file(&mut self, fname: &[u8], template: u32, xflags: u32) -> R<()> {
        self.parse_filter_file(FL_DAEMON, fname, template, xflags)
    }

    pub fn parse_filter_str(&mut self, listp: usize, rulestr: &[u8], template: u32, xflags: u32) -> R<()> {
        let mut rest: &[u8] = rulestr;
        loop {
            let (rule, ps, pl, next) = match self.parse_rule_tok(rest, template, xflags)? {
                Some(x) => x,
                None => break,
            };
            let mut pat: Bytes = rest[ps..ps + pl].to_vec();
            let cur = rest;
            rest = &cur[next.min(cur.len())..];
            if pat.len() >= MAXPATHLEN {
                let t = self.rule_text(0, &pat);
                self.rprintf(FERROR, bfmt!("discarding over-long filter: {}\n", Bs(&t)));
                continue;
            }
            let new_rflags = rule.rflags;
            if new_rflags & FILTRULE_CLEAR_LIST != 0 {
                if self.debug_gte(DEBUG_FILTER, 2) {
                    let w = self.who_am_i();
                    let dt = self.ex.lists[listp].debug_type.clone();
                    self.rprintf(FINFO, bfmt!("[{}] clearing filter list{}\n", w, Bs(&dt)));
                }
                self.pop_filter_list(listp);
                self.ex.lists[listp].head = None;
                continue;
            }
            let mut rule = rule;
            if new_rflags & FILTRULE_MERGE_FILE != 0 {
                if pat.is_empty() {
                    pat = b".cvsignore".to_vec();
                }
                if new_rflags & FILTRULE_EXCLUDE_SELF != 0 {
                    let name_start = pat.iter().rposition(|&c| c == b'/').map_or(0, |p| p + 1);
                    let es = Rule { rflags: rule.rflags & FILTRULE_FROM_FILE, ..Default::default() };
                    let n = pat[name_start..].to_vec();
                    self.add_rule(listp, &n, es, 0)?;
                    rule.rflags &= !FILTRULE_EXCLUDE_SELF;
                }
                if new_rflags & FILTRULE_PERDIR_MERGE != 0 {
                    if self.ex.parent_dirscan {
                        let mdl = self.module_dirlen;
                        if let Some(p) = self.parse_merge_name(rule.rflags, &pat, mdl) {
                            self.add_rule(listp, &p, rule, 0)?;
                        }
                        continue;
                    }
                } else {
                    if let Some(p) = self.parse_merge_name(rule.rflags, &pat, 0) {
                        self.parse_filter_file(listp, &p, rule.rflags, XFLG_FATAL_ERRORS)?;
                    }
                    continue;
                }
            }
            self.add_rule(listp, &pat, rule, xflags)?;
            if new_rflags & FILTRULE_CVS_IGNORE != 0 && new_rflags & FILTRULE_MERGE_FILE == 0 {
                self.get_cvs_excludes(new_rflags)?;
            }
        }
        Ok(())
    }

    pub fn parse_filter_file(&mut self, listp: usize, fname: &[u8], template: u32, xflags: u32) -> R<()> {
        if fname.is_empty() {
            return Ok(());
        }
        if self.ex.merge_depth >= MAX_MERGE_DEPTH {
            let w = self.who_am_i();
            let t = self.rule_text(template, fname);
            self.rprintf(FERROR, bfmt!("[{}] merge-file include depth limit ({}) exceeded at {}\n", w, MAX_MERGE_DEPTH, Bs(&t)));
            if xflags & XFLG_FATAL_ERRORS != 0 {
                bail!(RERR_FILEIO);
            }
            return Ok(());
        }
        self.ex.merge_depth += 1;
        let r = self.parse_filter_file_inner(listp, fname, template, xflags);
        self.ex.merge_depth -= 1;
        r
    }

    fn parse_filter_file_inner(&mut self, listp: usize, fname: &[u8], template: u32, xflags: u32) -> R<()> {
        let word_split = template & FILTRULE_WORD_SPLIT != 0;
        let data: Option<Bytes>;
        let mut open_errno = 0;
        if fname != b"-" || self.o.am_server != 0 {
            let open_path: Bytes;
            if self.ex.lists[FL_DAEMON].head.is_some() {
                let line = fname.to_vec();
                let dir: Bytes = if line.first() == Some(&b'/') { line[self.module_dirlen.min(line.len())..].to_vec() } else { line.clone() };
                let dir = crate::util::clean_fname(&dir, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or_default();
                if self.check_filter(FL_DAEMON, FLOG, &dir, 0) < 0 {
                    if self.debug_gte(DEBUG_FILTER, 2) {
                        let w = self.who_am_i();
                        let t = self.rule_text(template, fname);
                        let d = self.rule_detail(template, " hidden by daemon filter").to_string();
                        self.rprintf(FINFO, bfmt!("[{}] parse_filter_file({}){}\n", w, Bs(&t), d));
                    }
                    return Ok(());
                }
                open_path = line;
            } else {
                open_path = fname.to_vec();
            }
            let save = self.fs.operator_path_resolve;
            if !self.ex.daemon_config_filter_file {
                self.fs.operator_path_resolve = true;
            }
            let fd = self.open_no_attacker_symlinks(&open_path, libc::O_RDONLY, 0);
            open_errno = errno();
            self.fs.operator_path_resolve = save;
            data = if fd < 0 { None } else { Some(read_all_fd(fd)) };
        } else {
            let mut v = Vec::new();
            use std::io::Read;
            let _ = std::io::stdin().read_to_end(&mut v);
            data = Some(v);
        }
        if self.debug_gte(DEBUG_FILTER, 2) {
            let w = self.who_am_i();
            let t = self.rule_text(template, fname);
            let d = self.rule_detail(template, if data.is_some() { "" } else { " [not found]" }).to_string();
            self.rprintf(FINFO, bfmt!("[{}] parse_filter_file({},{:x},{:x}){}\n", w, Bs(&t), template, xflags, d));
        }
        let data = match data {
            Some(d) => d,
            None => {
                if xflags & XFLG_FATAL_ERRORS != 0 {
                    let ie = if template & FILTRULE_INCLUDE != 0 { "in" } else { "ex" };
                    if self.text_from_file(template) {
                        let t = self.rule_text(template, fname);
                        self.rprintf(FERROR, bfmt!("failed to open {}clude file {}\n", ie, Bs(&t)));
                    } else {
                        self.rsyserr(FERROR, open_errno, &bfmt!("failed to open {}clude file {}", ie, Bs(fname)));
                    }
                    bail!(RERR_FILEIO);
                }
                return Ok(());
            }
        };
        let src_name = fname.to_vec();
        let save_in = self.ex.rule_src_in_file;
        let save_file = self.ex.rule_src_file.clone();
        let save_line = self.ex.rule_src_line;
        let save_named = self.ex.rule_src_named_at.clone();
        let named_by_file = self.text_from_file(template);
        if named_by_file {
            if self.ex.rule_src_in_file {
                self.ex.rule_src_named_at = Some(self.rule_src_where());
            } else {
                self.ex.rule_src_named_at = None;
            }
        }
        self.ex.rule_src_in_file = true;
        self.ex.rule_src_file = if named_by_file { None } else { Some(src_name.clone()) };
        self.ex.rule_src_line = if word_split { -1 } else { 0 };
        let eol_nulls = self.o.eol_nulls != 0;
        let mut i = 0usize;
        let n = data.len();
        let mut res = Ok(());
        loop {
            if self.ex.rule_src_line >= 0 {
                self.ex.rule_src_line += 1;
            }
            let mut line: Bytes = Vec::new();
            let mut overflow = false;
            let mut at_eof = false;
            loop {
                if i >= n {
                    at_eof = true;
                    break;
                }
                let ch = data[i];
                i += 1;
                if word_split && is_space(ch) {
                    break;
                }
                let eol = if eol_nulls { ch == 0 } else { ch == b'\n' || ch == b'\r' };
                if eol {
                    if ch == b'\r' {
                        if i < n {
                            if data[i] == b'\n' {
                                i += 1;
                            }
                        } else {
                            at_eof = true;
                        }
                    }
                    break;
                }
                if line.len() < BIGPATHBUFLEN - 1 {
                    line.push(ch);
                } else {
                    overflow = true;
                }
            }
            if overflow {
                let t = self.rule_text(0, b"");
                self.rprintf(FERROR, bfmt!("discarding over-long filter: {}\n", Bs(&t)));
                line.clear();
            }
            if !line.is_empty() && (word_split || (line[0] != b';' && line[0] != b'#')) {
                self.ex.rule_src_file = if named_by_file { None } else { Some(src_name.clone()) };
                if let Err(e) = self.parse_filter_str(listp, &line, template, xflags) {
                    res = Err(e);
                    break;
                }
            }
            if at_eof {
                break;
            }
        }
        self.ex.rule_src_in_file = save_in;
        self.ex.rule_src_file = save_file;
        self.ex.rule_src_line = save_line;
        self.ex.rule_src_named_at = save_named;
        res
    }

    /// get_rule_prefix(): (prefix, len) or None if the rule can't be expressed.
    pub fn get_rule_prefix(&self, rule: &Rule, pat: &[u8], for_xfer: bool) -> Option<(String, usize)> {
        let mut op = String::new();
        let mut legal_len: usize = if for_xfer && self.protocol_version < 29 { 1 } else { MAX_RULE_PREFIX - 1 };
        let rf = rule.rflags;
        if rf & FILTRULE_PERDIR_MERGE != 0 {
            if legal_len == 1 {
                return None;
            }
            op.push(':');
        } else if rf & FILTRULE_INCLUDE != 0 {
            op.push('+');
        } else if legal_len != 1 || ((pat.first() == Some(&b'-') || pat.first() == Some(&b'+')) && pat.get(1) == Some(&b' ')) {
            op.push('-');
        } else {
            legal_len = 0;
        }
        if rf & FILTRULE_ABS_PATH != 0 {
            op.push('/');
        }
        if rf & FILTRULE_NEGATE != 0 {
            op.push('!');
        }
        if rf & FILTRULE_CVS_IGNORE != 0 {
            op.push('C');
        } else {
            if rf & FILTRULE_NO_INHERIT != 0 {
                op.push('n');
            }
            if rf & FILTRULE_WORD_SPLIT != 0 {
                op.push('w');
            }
            if rf & FILTRULE_NO_PREFIXES != 0 {
                op.push(if rf & FILTRULE_INCLUDE != 0 { '+' } else { '-' });
            }
        }
        if rf & FILTRULE_EXCLUDE_SELF != 0 {
            op.push('e');
        }
        if rf & FILTRULE_XATTR != 0 {
            op.push('x');
        }
        if rf & FILTRULE_SENDER_SIDE != 0 && (!for_xfer || self.protocol_version >= 29) {
            op.push('s');
        }
        if rf & FILTRULE_RECEIVER_SIDE != 0
            && (!for_xfer || self.protocol_version >= 29 || (self.o.delete_excluded != 0 && self.o.am_sender != 0))
        {
            op.push('r');
        }
        if rf & FILTRULE_PERISHABLE != 0 {
            if !for_xfer || self.protocol_version >= 30 {
                op.push('p');
            } else if self.o.am_sender != 0 {
                return None;
            }
        }
        if op.len() > legal_len {
            return None;
        }
        if legal_len != 0 {
            op.push(' ');
        }
        let l = op.len();
        Some((op, l))
    }

    fn send_rules(&mut self, f_out: i32, listp: usize) -> R<()> {
        let mut ent = self.ex.lists[listp].head;
        while let Some(e) = ent {
            ent = self.ex.rules[e].next;
            let rf = self.ex.rules[e].rflags;
            let mut elide = 0u8;
            let am_sender = self.o.am_sender != 0;
            if rf & FILTRULE_SENDER_SIDE != 0 {
                elide = if am_sender { LOCAL_RULE } else { REMOTE_RULE };
            }
            if rf & FILTRULE_RECEIVER_SIDE != 0 {
                elide = if elide != 0 { 0 } else if am_sender { REMOTE_RULE } else { LOCAL_RULE };
            } else if self.o.delete_excluded != 0 && elide == 0 && (rf & FILTRULE_PERDIR_MERGE == 0 || rf & FILTRULE_NO_PREFIXES != 0) {
                elide = if am_sender { LOCAL_RULE } else { REMOTE_RULE };
            }
            self.ex.rules[e].elide = elide;
            if elide == LOCAL_RULE {
                continue;
            }
            if rf & FILTRULE_CVS_IGNORE != 0 && rf & FILTRULE_MERGE_FILE == 0 {
                let f = if am_sender || self.protocol_version < 29 { f_out } else { -2 };
                self.send_rules(f, FL_CVS)?;
                if f == f_out {
                    continue;
                }
            }
            let r = self.ex.rules[e].clone();
            let p = match self.get_rule_prefix(&r, &r.pattern, true) {
                Some(p) => p,
                None => {
                    self.rprintf(FERROR, b"filter rules are too modern for remote rsync.\n".to_vec());
                    bail!(RERR_PROTOCOL);
                }
            };
            if f_out < 0 {
                continue;
            }
            let dlen = if rf & FILTRULE_DIRECTORY != 0 { 1 } else { 0 };
            let total = p.1 + r.pattern.len() + dlen;
            if total == 0 {
                continue;
            }
            self.write_int(f_out, total as i32)?;
            if p.1 != 0 {
                self.write_buf(f_out, p.0.as_bytes())?;
            }
            self.write_buf(f_out, &r.pattern)?;
            if dlen != 0 {
                self.write_byte(f_out, b'/')?;
            }
        }
        Ok(())
    }

    pub fn send_filter_list(&mut self, f_out: i32) -> R<()> {
        let rwl = self.o.prune_empty_dirs != 0 || (self.o.delete_mode != 0 && (self.o.delete_excluded == 0 || self.protocol_version >= 29));
        let mut f_out = f_out;
        if self.local_server || (self.o.am_sender != 0 && !rwl) {
            f_out = -1;
        }
        if self.o.cvs_exclude != 0 && self.o.am_sender != 0 {
            if self.protocol_version >= 29 {
                self.parse_filter_str(FL_FILTER, b":C", 0, 0)?;
            }
            self.parse_filter_str(FL_FILTER, b"-C", 0, 0)?;
        }
        self.send_rules(f_out, FL_FILTER)?;
        if f_out >= 0 {
            self.write_int(f_out, 0)?;
        }
        if self.o.cvs_exclude != 0 {
            if self.o.am_sender == 0 || self.protocol_version < 29 {
                self.parse_filter_str(FL_FILTER, b":C", 0, 0)?;
            }
            if self.o.am_sender == 0 {
                self.parse_filter_str(FL_FILTER, b"-C", 0, 0)?;
            }
        }
        Ok(())
    }

    pub fn recv_filter_list(&mut self, f_in: i32) -> R<()> {
        let xflags = if self.protocol_version >= 29 { 0 } else { XFLG_OLD_PREFIXES };
        let rwl = self.o.prune_empty_dirs != 0 || (self.o.delete_mode != 0 && (self.o.delete_excluded == 0 || self.protocol_version >= 29));
        if !self.local_server && (self.o.am_sender != 0 || rwl) {
            loop {
                let len = self.read_int(f_in)? as u32 as usize;
                if len == 0 {
                    break;
                }
                if len >= BIGPATHBUFLEN {
                    return Err(self.overflow_exit("recv_rules"));
                }
                let mut line = self.read_vec(f_in, len)?;
                if let Some(z) = line.iter().position(|&c| c == 0) {
                    line.truncate(z);
                }
                self.parse_filter_str(FL_FILTER, &line, 0, xflags)?;
            }
        }
        if self.o.cvs_exclude != 0 {
            if self.local_server || self.o.am_sender != 0 || self.protocol_version < 29 {
                self.parse_filter_str(FL_FILTER, b":C", 0, 0)?;
            }
            if self.local_server || self.o.am_sender != 0 {
                self.parse_filter_str(FL_FILTER, b"-C", 0, 0)?;
            }
        }
        if self.local_server {
            self.send_rules(-1, FL_FILTER)?;
        }
        Ok(())
    }

    /// send_implied_dirs() runs with no filter_list: (head, tail) to put back.
    pub fn take_filter_list(&mut self) -> (Option<usize>, Option<usize>) {
        let l = &mut self.ex.lists[FL_FILTER];
        let s = (l.head, l.tail);
        l.head = None;
        l.tail = None;
        s
    }

    pub fn restore_filter_list(&mut self, s: (Option<usize>, Option<usize>)) {
        let l = &mut self.ex.lists[FL_FILTER];
        l.head = s.0;
        l.tail = s.1;
    }

    /// The rules of a list, in order (for batch files and debugging).
    pub fn filter_rules(&self, listp: usize) -> Vec<Rule> {
        let mut v = Vec::new();
        let mut ent = self.ex.lists[listp].head;
        while let Some(e) = ent {
            v.push(self.ex.rules[e].clone());
            ent = self.ex.rules[e].next;
        }
        v
    }
}

fn read_all_fd(fd: i32) -> Bytes {
    let mut v = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        v.extend_from_slice(&buf[..n as usize]);
    }
    unsafe { libc::close(fd) };
    v
}
