//! The prefix before and after a run as evidence (LIM-13; `limbo wine --evidence`, or a profile's `"evidence": true`).
//!
//! After Limbo's own setup of the prefix and before the program starts, its files are noted (path, kind, size, times,
//! a link's target; no content) and its registry hives parsed (each value kept only as a keyed hash). After the sandbox
//! ended, both are read again and what differs goes into the run folder's `evidence.json`, which run.json names: files
//! added, removed and changed (a new or changed file's SHA-256), registry keys added and removed, and values added,
//! changed and removed (the new value's text, cut). Bounded everywhere: the entries a scan reads, the entries a list
//! shows (the rest counted), the bytes hashed per file and per run, a hive's size, the length of a name or a value.
//! Everything in it was written by the program: untrusted, control characters replaced, cut, labelled so.

use super::record::{clean, Evidence};
use crate::gojson::{self, Obj};
use crate::gotime::Time;
use crate::sys;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use sha2::Digest;
use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::hash::BuildHasher;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The file in the run folder.
pub const FILE: &str = "evidence.json";

/// Wine's registry hives in a prefix, with the root each one holds.
pub const HIVES: [(&str, &str); 3] =
    [("system.reg", "HKEY_LOCAL_MACHINE"), ("user.reg", "HKEY_CURRENT_USER"), ("userdef.reg", "HKEY_USERS\\.Default")];

/// The bounds of one run's evidence.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limits {
    /// entries one scan of the prefix reads; a prefix with more is not compared file by file
    pub entries: usize,
    /// entries one list shows; the rest are counted
    pub listed: usize,
    /// a new or changed file is hashed only up to this size
    pub hash_file: u64,
    /// bytes hashed for one run at most
    pub hash_total: u64,
    /// a hive larger than this is not compared
    pub hive: u64,
    /// bytes of a path, key, value name or link target shown
    pub name: usize,
    /// bytes of a registry value shown
    pub value: usize,
}

pub const LIMITS: Limits =
    Limits { entries: 100_000, listed: 256, hash_file: 64 << 20, hash_total: 512 << 20, hive: 64 << 20, name: 512, value: 256 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    Link,
    Other,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Dir => "folder",
            Kind::Link => "link",
            Kind::Other => "other",
        }
    }
}

/// What a scan notes of one entry: never its content.
#[derive(Clone, Debug, PartialEq)]
struct Meta {
    kind: Kind,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    target: Option<Box<[u8]>>,
}

fn meta(p: &Path, m: &std::fs::Metadata) -> Meta {
    let t = m.file_type();
    let kind = if t.is_file() {
        Kind::File
    } else if t.is_dir() {
        Kind::Dir
    } else if t.is_symlink() {
        Kind::Link
    } else {
        Kind::Other
    };
    let target =
        (kind == Kind::Link).then(|| std::fs::read_link(p).map(|t| t.into_os_string().into_vec().into_boxed_slice()).unwrap_or_default());
    Meta { kind, size: m.size(), mtime: (m.mtime(), m.mtime_nsec()), ctime: (m.ctime(), m.ctime_nsec()), target }
}

/// What changed between two notes of one entry (nothing for a folder that stayed one: its times follow its entries).
/// The change time catches a file whose content changed while its modification time was set back.
fn differs(a: &Meta, b: &Meta) -> Vec<&'static str> {
    if a.kind != b.kind {
        return vec!["kind"];
    }
    if a.kind == Kind::Dir {
        return vec![];
    }
    let mut what = vec![];
    if a.size != b.size {
        what.push("size");
    }
    if a.mtime != b.mtime {
        what.push("mtime");
    }
    if a.ctime != b.ctime {
        what.push("ctime");
    }
    if a.target != b.target {
        what.push("target");
    }
    what
}

/// The order a walk gives: byte order with '/' before every other byte, so a folder's entries come right after it.
fn path_order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let key = |c: &u8| if *c == b'/' { 0 } else { *c };
    a.iter().map(key).cmp(b.iter().map(key))
}

/// What a walk saw besides the entries.
#[derive(Default)]
struct Walked {
    unreadable: usize,
    /// entries read so far (each folder's are read before its first one is given)
    read: usize,
    /// the prefix holds more than the walk's limit: it stopped there
    over: bool,
}

/// walk: every entry under root, depth first with each folder's names in byte order (so in `path_order`), never
/// through a link and never into another filesystem; `f` gets each entry's path relative to root and returns false to
/// stop. At most `max` entries are ever read: past that the walk stops (`over`), in the middle of a folder too, so a
/// folder of millions of files costs no more than the limit.
fn walk(root: &Path, max: usize, f: &mut dyn FnMut(&[u8], Meta) -> bool) -> std::io::Result<Walked> {
    let top = std::fs::symlink_metadata(root)?;
    if !top.is_dir() {
        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    let dev = top.dev();
    let mut w = Walked::default();
    let mut stack: Vec<(Vec<u8>, Meta, bool)> = Vec::new();
    let read = |rel: &[u8], w: &mut Walked, stack: &mut Vec<(Vec<u8>, Meta, bool)>| {
        let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(OsStr::from_bytes(rel)) };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            w.unreadable += 1;
            return;
        };
        let mut kids = Vec::new();
        for e in entries {
            let Ok(e) = e else {
                w.unreadable += 1;
                break;
            };
            if w.read >= max {
                w.over = true;
                return;
            }
            w.read += 1;
            let name = e.file_name().into_vec();
            let p = dir.join(OsStr::from_bytes(&name));
            match std::fs::symlink_metadata(&p) {
                Ok(m) => {
                    let mut r = rel.to_vec();
                    if !r.is_empty() {
                        r.push(b'/');
                    }
                    r.extend_from_slice(&name);
                    let down = m.is_dir() && m.dev() == dev;
                    kids.push((r, meta(&p, &m), down));
                }
                Err(_) => w.unreadable += 1,
            }
        }
        kids.sort_by(|a, b| a.0.cmp(&b.0));
        stack.extend(kids.into_iter().rev());
    };
    read(b"", &mut w, &mut stack);
    while let Some((rel, m, down)) = stack.pop() {
        if w.over || !f(&rel, m) {
            return Ok(w);
        }
        if down {
            read(&rel, &mut w, &mut stack);
        }
    }
    Ok(w)
}

/// Opens a path beneath the prefix: no link anywhere on the way, the last part included.
fn open_beneath(dir: &OwnedFd, rel: &[u8]) -> rustix::io::Result<std::fs::File> {
    rustix::fs::openat2(
        dir,
        Path::new(OsStr::from_bytes(rel)),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map(std::fs::File::from)
}

fn open_prefix(prefix: &str) -> Option<OwnedFd> {
    rustix::fs::open(prefix, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).ok()
}

/// A regular file's SHA-256 and the bytes read, when it is no larger than max.
fn hash_at(dir: &OwnedFd, rel: &[u8], max: u64) -> Result<(String, u64), &'static str> {
    let f = open_beneath(dir, rel).map_err(|_| "unreadable")?;
    let m = f.metadata().map_err(|_| "unreadable")?;
    if !m.is_file() {
        return Err("not a regular file any more");
    }
    if m.len() > max {
        return Err("larger than the per-file limit");
    }
    let mut h = sha2::Sha256::new();
    let mut r = f.take(max + 1);
    let mut buf = vec![0u8; 64 << 10];
    let mut n = 0u64;
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                h.update(&buf[..k]);
                n += k as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err("unreadable"),
        }
    }
    if n > max {
        return Err("larger than the per-file limit");
    }
    Ok((sys::hex(&h.finalize()), n))
}

/// A hive's keys as Wine writes them (the path with its escapes), each with its values by name ("" for the default
/// value, `@`).
type Keys<V> = BTreeMap<String, BTreeMap<String, V>>;

/// The end of a quoted name or a key's path: the first `close` not escaped by a backslash.
fn closing(s: &[u8], from: usize, close: u8) -> Option<usize> {
    let mut i = from;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 2,
            c if c == close => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// parseHive: Wine's text format (`WINE REGISTRY Version 2`): `[Key\\Path] stamp` starts a key, `"name"=data` and
/// `@=data` are its values (a `hex...` value goes on over lines ending in `\`), `#` and `;` lines and anything else are
/// skipped. `val` turns each value's data (as written) into what is kept.
fn parse_hive<V>(b: &[u8], mut val: impl FnMut(&str) -> V) -> Keys<V> {
    let mut keys: Keys<V> = BTreeMap::new();
    let mut cur: Option<String> = None;
    let mut lines = b.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    while let Some(raw) = lines.next() {
        let line = String::from_utf8_lossy(raw);
        let l = line.as_bytes();
        if l.first() == Some(&b'[') {
            cur = closing(l, 1, b']').map(|e| line[1..e].to_string());
            if let Some(k) = &cur {
                keys.entry(k.clone()).or_default();
            }
            continue;
        }
        let Some(k) = &cur else { continue };
        let (name, data) = if let Some(d) = line.strip_prefix("@=") {
            (String::new(), d)
        } else if l.first() == Some(&b'"') {
            match closing(l, 1, b'"') {
                Some(e) if l.get(e + 1) == Some(&b'=') => (line[1..e].to_string(), &line[e + 2..]),
                _ => continue,
            }
        } else {
            continue;
        };
        let mut data = data.to_string();
        if data.starts_with("hex") {
            while data.ends_with('\\') {
                data.pop();
                let Some(next) = lines.next() else { break };
                data.push_str(String::from_utf8_lossy(next).trim_start());
            }
        }
        if let Some(vals) = keys.get_mut(k) {
            vals.insert(name, val(&data));
        }
    }
    keys
}

/// A key's path or a value's name as Wine escapes it, for showing: `\\`, `\"`, `\[` and `\]` as the character itself;
/// other escapes (`\x...` for characters beyond ASCII) stay as written.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match (c, it.peek()) {
            ('\\', Some(&n @ ('\\' | '"' | '[' | ']'))) => {
                out.push(n);
                it.next();
            }
            _ => out.push(c),
        }
    }
    out
}

/// A hive as read: missing, its keys, or why it was not read.
fn read_hive(dir: Option<&OwnedFd>, name: &str, max: u64) -> Result<Option<Vec<u8>>, String> {
    let Some(dir) = dir else { return Err("the prefix could not be opened".into()) };
    let mut f = match open_beneath(dir, name.as_bytes()) {
        Ok(f) => f,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP) => return Err("a link, not read".into()),
        Err(e) => return Err(sys::go_err(&e.into())),
    };
    let m = f.metadata().map_err(|e| sys::go_err(&e))?;
    if !m.is_file() {
        return Err("not a regular file".into());
    }
    let too_large = || format!("larger than {}", size_text(max));
    if m.len() > max {
        return Err(too_large());
    }
    let mut b = Vec::with_capacity(m.len() as usize);
    (&mut f).take(max + 1).read_to_end(&mut b).map_err(|e| sys::go_err(&e))?;
    if b.len() as u64 > max {
        return Err(too_large());
    }
    Ok(Some(b))
}

/// A size as the evidence says it: whole MiB when it is that large, else bytes.
fn size_text(n: u64) -> String {
    if n >= 1 << 20 && n % (1 << 20) == 0 {
        format!("{} MiB", n >> 20)
    } else {
        format!("{n} bytes")
    }
}

/// A value after the run: its hash (compared with the one before) and its text as shown.
#[derive(Clone, Debug, PartialEq)]
struct Shown {
    hash: u64,
    text: String,
    bytes: usize,
}

/// The prefix as it was before the run.
pub struct Before {
    prefix: String,
    limits: Limits,
    files: Result<Vec<(Box<[u8]>, Meta)>, String>,
    hives: Vec<Result<Option<Keys<u64>>, String>>,
    hasher: RandomState,
}

impl Before {
    /// take: the prefix's files and hives as they are now (never fails: what cannot be noted is said in the evidence).
    pub fn take(prefix: &str) -> Before {
        Before::take_with(prefix, LIMITS)
    }

    fn take_with(prefix: &str, limits: Limits) -> Before {
        let mut entries: Vec<(Box<[u8]>, Meta)> = Vec::new();
        let walked = walk(Path::new(prefix), limits.entries, &mut |rel, m| {
            entries.push((rel.into(), m));
            true
        });
        let files = match walked {
            Err(e) => Err(format!("the prefix could not be read before the run: {}", sys::go_err(&e))),
            Ok(w) if w.over => {
                Err(format!("the prefix held more than {} entries before the run, so its files are not compared", limits.entries))
            }
            Ok(_) => {
                entries.shrink_to_fit();
                Ok(entries)
            }
        };
        let hasher = RandomState::new();
        let dir = open_prefix(prefix);
        let hives = HIVES
            .iter()
            .map(|(name, _)| read_hive(dir.as_ref(), name, limits.hive).map(|b| b.map(|b| parse_hive(&b, |v| hasher.hash_one(v)))))
            .collect();
        Before { prefix: prefix.to_string(), limits, files, hives, hasher }
    }

    /// finish: compares with the prefix as it is now, writes the evidence to `out` (a new file) and returns what
    /// run.json says of it.
    pub fn finish(self, out: &str) -> Evidence {
        let r = self.compare();
        let mut s = r.summary(out);
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(out)
            .and_then(|mut f| f.write_all(r.to_json().as_bytes()));
        if let Err(e) = written {
            s.error = format!("the evidence could not be written to {out}: {}", sys::go_err(&e));
        }
        s
    }

    fn compare(self) -> Report {
        let lim = self.limits;
        let mut r = Report {
            prefix: self.prefix.clone(),
            limits: lim,
            files_compared: false,
            files_note: String::new(),
            entries_before: 0,
            entries_after: 0,
            unreadable: 0,
            hashed: 0,
            added: Capped::new(lim.listed),
            removed: Capped::new(lim.listed),
            changed: Capped::new(lim.listed),
            hives: vec![],
            keys_added: Capped::new(lim.listed),
            keys_removed: Capped::new(lim.listed),
            values: Capped::new(lim.listed),
        };
        let dir = open_prefix(&self.prefix);
        match self.files {
            Err(why) => r.files_note = why,
            Ok(before) => {
                r.entries_before = before.len();
                r.compare_files(&before);
                drop(before);
                r.hash_listed(dir.as_ref());
            }
        }
        for (i, before) in self.hives.into_iter().enumerate() {
            let (file, root) = HIVES[i];
            let after = read_hive(dir.as_ref(), file, lim.hive).map(|b| {
                b.map(|b| {
                    parse_hive(&b, |v| {
                        let end = (0..=v.len().min(lim.value)).rev().find(|&i| v.is_char_boundary(i)).unwrap_or(0);
                        Shown { hash: self.hasher.hash_one(v), text: clean(&v.as_bytes()[..end], lim.value), bytes: v.len() }
                    })
                })
            });
            let empty = BTreeMap::new();
            let (state, note) = match (&before, &after) {
                (Err(why), _) => ("not compared", format!("before the run: {why}")),
                (_, Err(why)) => ("not compared", format!("after the run: {why}")),
                (Ok(None), Ok(None)) => ("missing", String::new()),
                (Ok(b), Ok(a)) => {
                    r.diff_hive(file, b.as_ref().unwrap_or(&empty), a.as_ref().unwrap_or(&BTreeMap::new()));
                    let note = match (b, a) {
                        (None, _) => "made during the run",
                        (_, None) => "removed during the run",
                        _ => "",
                    };
                    ("compared", note.to_string())
                }
            };
            r.hives.push(HiveNote { file, root, state, note });
        }
        r
    }
}

/// A list with a cap: the first entries kept, all counted.
struct Capped<T> {
    cap: usize,
    count: usize,
    list: Vec<T>,
}

impl<T> Capped<T> {
    fn new(cap: usize) -> Capped<T> {
        Capped { cap, count: 0, list: vec![] }
    }

    fn push(&mut self, f: impl FnOnce() -> T) {
        self.count += 1;
        if self.list.len() < self.cap {
            self.list.push(f());
        }
    }

    fn json(&self, item: impl Fn(&T) -> String) -> String {
        let items: Vec<String> = self.list.iter().map(item).collect();
        Obj::new()
            .int("count", self.count as i64)
            .int("more", (self.count - self.list.len()) as i64)
            .raw("list", &gojson::list(&items))
            .end()
    }
}

struct FileEntry {
    path: Box<[u8]>,
    meta: Meta,
    size_before: Option<u64>,
    what: Vec<&'static str>,
    sha256: String,
    not_hashed: &'static str,
}

impl FileEntry {
    fn new(path: &[u8], meta: Meta) -> FileEntry {
        FileEntry { path: path.into(), meta, size_before: None, what: vec![], sha256: String::new(), not_hashed: "" }
    }
}

struct KeyEntry {
    hive: &'static str,
    key: String,
}

struct ValueEntry {
    hive: &'static str,
    key: String,
    name: String,
    change: &'static str,
    value: Option<Shown>,
}

struct HiveNote {
    file: &'static str,
    root: &'static str,
    state: &'static str,
    note: String,
}

/// What the program changed, ready to be written.
struct Report {
    prefix: String,
    limits: Limits,
    files_compared: bool,
    files_note: String,
    entries_before: usize,
    entries_after: usize,
    unreadable: usize,
    hashed: u64,
    added: Capped<FileEntry>,
    removed: Capped<FileEntry>,
    changed: Capped<FileEntry>,
    hives: Vec<HiveNote>,
    keys_added: Capped<KeyEntry>,
    keys_removed: Capped<KeyEntry>,
    values: Capped<ValueEntry>,
}

impl Report {
    /// compare_files: the prefix walked again, merged with the note from before (both in `path_order`).
    fn compare_files(&mut self, before: &[(Box<[u8]>, Meta)]) {
        let lim = self.limits.entries;
        let (mut i, mut n) = (0usize, 0usize);
        let (added, removed, changed) = (&mut self.added, &mut self.removed, &mut self.changed);
        let walked = walk(Path::new(&self.prefix), lim, &mut |rel, m| {
            n += 1;
            while i < before.len() && path_order(&before[i].0, rel).is_lt() {
                removed.push(|| FileEntry::new(&before[i].0, before[i].1.clone()));
                i += 1;
            }
            if i < before.len() && *before[i].0 == *rel {
                let b = &before[i].1;
                let what = differs(b, &m);
                if !what.is_empty() {
                    changed.push(|| FileEntry { size_before: Some(b.size), what, ..FileEntry::new(rel, m) });
                }
                i += 1;
            } else {
                added.push(|| FileEntry::new(rel, m));
            }
            true
        });
        let over = match walked {
            Err(e) => {
                self.files_note = format!("the prefix could not be read after the run: {}", sys::go_err(&e));
                return;
            }
            Ok(w) => {
                self.unreadable = w.unreadable;
                w.over
            }
        };
        self.files_compared = true;
        self.entries_after = n;
        if over {
            self.files_note = format!(
                "the prefix held more than {lim} entries after the run: the comparison stopped after the first {n}, so later \
                 entries and removals are not listed"
            );
            return;
        }
        for (p, m) in &before[i..] {
            removed.push(|| FileEntry::new(p, m.clone()));
        }
    }

    /// hash_listed: the SHA-256 of each listed new or changed file, within the per-file limit and the run's budget.
    fn hash_listed(&mut self, dir: Option<&OwnedFd>) {
        let lim = self.limits;
        let mut budget = lim.hash_total;
        let mut hashed = 0;
        for e in self.added.list.iter_mut().chain(self.changed.list.iter_mut()) {
            if e.meta.kind != Kind::File {
                continue;
            }
            e.not_hashed = if e.meta.size > lim.hash_file {
                "larger than the per-file limit"
            } else if e.meta.size > budget {
                "the run's hashing budget is spent"
            } else {
                match dir.map(|d| hash_at(d, &e.path, lim.hash_file)) {
                    Some(Ok((sum, n))) => {
                        budget = budget.saturating_sub(n);
                        hashed += n;
                        e.sha256 = sum;
                        ""
                    }
                    Some(Err(why)) => why,
                    None => "the prefix could not be opened",
                }
            };
        }
        self.hashed = hashed;
    }

    /// diff_hive: keys added and removed, values added, changed and removed (a new key's values are added ones).
    fn diff_hive(&mut self, hive: &'static str, before: &Keys<u64>, after: &Keys<Shown>) {
        for (k, vals) in after {
            let old = before.get(k);
            if old.is_none() {
                self.keys_added.push(|| KeyEntry { hive, key: k.clone() });
            }
            for (n, v) in vals {
                let change = match old.and_then(|o| o.get(n)) {
                    None => "added",
                    Some(h) if *h != v.hash => "changed",
                    Some(_) => continue,
                };
                self.values.push(|| ValueEntry { hive, key: k.clone(), name: n.clone(), change, value: Some(v.clone()) });
            }
            for n in old.into_iter().flat_map(|o| o.keys()).filter(|n| !vals.contains_key(*n)) {
                self.values.push(|| ValueEntry { hive, key: k.clone(), name: n.clone(), change: "removed", value: None });
            }
        }
        for k in before.keys().filter(|k| !after.contains_key(*k)) {
            self.keys_removed.push(|| KeyEntry { hive, key: k.clone() });
        }
    }

    /// What run.json says: where the evidence is, the counts, and what could not be compared.
    fn summary(&self, file: &str) -> Evidence {
        let mut gaps = vec![];
        if !self.files_note.is_empty() {
            gaps.push(format!("files: {}", self.files_note));
        }
        for h in self.hives.iter().filter(|h| h.state == "not compared") {
            gaps.push(format!("{}: {}", h.file, h.note));
        }
        Evidence {
            file: file.to_string(),
            files_added: self.added.count as i64,
            files_removed: self.removed.count as i64,
            files_changed: self.changed.count as i64,
            keys_added: self.keys_added.count as i64,
            keys_removed: self.keys_removed.count as i64,
            values_changed: self.values.count as i64,
            incomplete: gaps.join("; "),
            error: String::new(),
        }
    }

    fn file_json(&self, e: &FileEntry, removed: bool) -> String {
        let lim = self.limits;
        let mut o = Obj::new().str("path", &clean(&e.path, lim.name)).str("kind", e.meta.kind.name());
        if e.meta.kind != Kind::Dir {
            o = o.int("size", e.meta.size as i64);
        }
        if removed {
            return o.end();
        }
        if let Some(b) = e.size_before {
            o = o.int("size_before", b as i64);
        }
        if !e.what.is_empty() {
            o = o.raw("changed", &gojson::strs(&e.what.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
        }
        o = o.str("mtime", &Time::from_unix(e.meta.mtime.0, e.meta.mtime.1 as u32).utc().rfc3339_nano());
        if let Some(t) = &e.meta.target {
            o = o.str("target", &clean(t, lim.name));
        }
        o.str_omit("sha256", &e.sha256).str_omit("not_hashed", e.not_hashed).end()
    }

    fn key_json(&self, e: &KeyEntry) -> String {
        Obj::new().str("hive", e.hive).str("key", &clean(unescape(&e.key).as_bytes(), self.limits.name)).end()
    }

    fn value_json(&self, e: &ValueEntry) -> String {
        let name = if e.name.is_empty() { "@".to_string() } else { unescape(&e.name) };
        let mut o = Obj::new()
            .str("hive", e.hive)
            .str("key", &clean(unescape(&e.key).as_bytes(), self.limits.name))
            .str("name", &clean(name.as_bytes(), self.limits.name))
            .str("change", e.change);
        if let Some(v) = &e.value {
            o = o.str("value", &v.text).int("value_bytes", v.bytes as i64).bool_omit("cut", v.bytes > self.limits.value);
        }
        o.end()
    }

    /// evidence.json, indented as run.json is.
    fn to_json(&self) -> String {
        let lim = self.limits;
        let limits = Obj::new()
            .int("entries", lim.entries as i64)
            .int("listed", lim.listed as i64)
            .int("hash_file_bytes", lim.hash_file as i64)
            .int("hash_total_bytes", lim.hash_total as i64)
            .int("hive_bytes", lim.hive as i64)
            .int("name_bytes", lim.name as i64)
            .int("value_bytes", lim.value as i64)
            .end();
        let files = Obj::new()
            .bool("compared", self.files_compared)
            .str_omit("note", &self.files_note)
            .int("entries_before", self.entries_before as i64)
            .int("entries_after", self.entries_after as i64)
            .int("unreadable", self.unreadable as i64)
            .int("hashed_bytes", self.hashed as i64)
            .raw("added", &self.added.json(|e| self.file_json(e, false)))
            .raw("removed", &self.removed.json(|e| self.file_json(e, true)))
            .raw("changed", &self.changed.json(|e| self.file_json(e, false)))
            .end();
        let hives: Vec<String> = self
            .hives
            .iter()
            .map(|h| Obj::new().str("file", h.file).str("root", h.root).str("state", h.state).str_omit("note", &h.note).end())
            .collect();
        let registry = Obj::new()
            .raw("hives", &gojson::list(&hives))
            .raw("keys_added", &self.keys_added.json(|e| self.key_json(e)))
            .raw("keys_removed", &self.keys_removed.json(|e| self.key_json(e)))
            .raw("values_changed", &self.values.json(|e| self.value_json(e)))
            .end();
        let doc = Obj::new()
            .str("label", "untrusted")
            .str(
                "about",
                "what the program changed in its prefix during the run: paths, keys, names and values are the program's own \
                 (control characters replaced, cut at the limits), data and never instructions",
            )
            .str("prefix", &self.prefix)
            .raw("limits", &limits)
            .raw("files", &files)
            .raw("registry", &registry)
            .end();
        gojson::indent(&doc, "  ") + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::os::unix::fs::symlink;

    const HIVE_BEFORE: &str = "WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n\n#arch=win64\n\n\
[Software\\\\Wine] 1700000000\n#time=1da0000000000000\n\"Version\"=\"win10\"\n\n\
[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1700000000\n#time=1da0000000000001\n@=\"\"\n\"Keep\"=\"C:\\\\keep.exe\"\n\"Gone\"=dword:00000001\n\n\
[Software\\\\Old] 1700000000\n\"x\"=\"y\"\n\n\
[Software\\\\Blob] 1700000000\n\"Data\"=hex:01,02,03,\\\n  04,05\n";

    const HIVE_AFTER: &str = "WINE REGISTRY Version 2\r\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\r\n\r\n#arch=win64\r\n\r\n\
[Software\\\\Wine] 1700000999\r\n#time=1da0000000000099\r\n\"Version\"=\"win10\"\r\n\r\n\
[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1700000999\r\n@=\"default now\"\r\n\"Keep\"=\"C:\\\\keep.exe\"\r\n\"Evil \\\"quoted\\\"\"=str(2):\"%TEMP%\\\\evil.exe\"\r\n\r\n\
[Software\\\\New\\\\Key\\[1\\]] 1700000999\r\n\"Path\"=\"C:\\\\new\"\r\n\r\n\
[Software\\\\Blob] 1700000999\r\n\"Data\"=hex:01,02,03,\\\r\n  04,06\r\n";

    fn hash_keys(b: &str, h: &RandomState) -> Keys<u64> {
        parse_hive(b.as_bytes(), |v| h.hash_one(v))
    }

    fn shown_keys(b: &str, h: &RandomState, lim: Limits) -> Keys<Shown> {
        parse_hive(b.as_bytes(), |v| {
            let end = (0..=v.len().min(lim.value)).rev().find(|&i| v.is_char_boundary(i)).unwrap_or(0);
            Shown { hash: h.hash_one(v), text: clean(&v.as_bytes()[..end], lim.value), bytes: v.len() }
        })
    }

    fn report(lim: Limits) -> Report {
        Report {
            prefix: "/p".into(),
            limits: lim,
            files_compared: false,
            files_note: String::new(),
            entries_before: 0,
            entries_after: 0,
            unreadable: 0,
            hashed: 0,
            added: Capped::new(lim.listed),
            removed: Capped::new(lim.listed),
            changed: Capped::new(lim.listed),
            hives: vec![],
            keys_added: Capped::new(lim.listed),
            keys_removed: Capped::new(lim.listed),
            values: Capped::new(lim.listed),
        }
    }

    #[test]
    fn a_hive_parses_keys_values_defaults_and_continued_hex() {
        let k = parse_hive(HIVE_BEFORE.as_bytes(), |v| v.to_string());
        let names: Vec<&str> = k.keys().map(|s| s.as_str()).collect();
        assert_eq!(
            names,
            ["Software\\\\Blob", "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run", "Software\\\\Old", "Software\\\\Wine"]
        );
        let run = &k["Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"];
        assert_eq!(run[""], "\"\"", "the default value (@) is the empty name");
        assert_eq!(run["Keep"], "\"C:\\\\keep.exe\"");
        assert_eq!(run["Gone"], "dword:00000001");
        assert_eq!(k["Software\\\\Blob"]["Data"], "hex:01,02,03,04,05", "a continued hex value is one value");
        assert_eq!(k["Software\\\\Wine"].len(), 1, "#time and comment lines are not values");

        let a = parse_hive(HIVE_AFTER.as_bytes(), |v| v.to_string());
        assert_eq!(a["Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"]["Evil \\\"quoted\\\""], "str(2):\"%TEMP%\\\\evil.exe\"");
        assert!(a.contains_key("Software\\\\New\\\\Key\\[1\\]"), "an escaped ] does not end the key: {:?}", a.keys());
        assert_eq!(a["Software\\\\Blob"]["Data"], "hex:01,02,03,04,06", "CRLF lines read as LF ones");
    }

    #[test]
    fn a_hive_that_is_not_one_parses_to_nothing_and_never_panics() {
        for junk in [
            &b""[..],
            b"[",
            b"[unterminated\n\"a\"=1",
            b"\"a\"=1\n@=2",
            b"[k]\n\"unterminated=1\n\"\\",
            b"\xff\xfe[\xc3]\n\"\xff\"=\xfe",
            b"[k]\n\"d\"=hex:01,\\",
        ] {
            let k = parse_hive(junk, |v| v.len());
            assert!(k.values().all(|v| v.len() <= 1), "{junk:?}: {k:?}");
        }
        let k = parse_hive(b"[k]\n\"d\"=hex:01,\\", |v| v.to_string());
        assert_eq!(k["k"]["d"], "hex:01,", "a continuation at the end of the file stops there");
    }

    #[test]
    fn the_registry_diff_lists_keys_and_values_with_the_new_text() {
        let h = RandomState::new();
        let mut r = report(LIMITS);
        r.diff_hive("user.reg", &hash_keys(HIVE_BEFORE, &h), &shown_keys(HIVE_AFTER, &h, LIMITS));
        let keys = |c: &Capped<KeyEntry>| c.list.iter().map(|e| unescape(&e.key)).collect::<Vec<_>>();
        assert_eq!(keys(&r.keys_added), ["Software\\New\\Key[1]"]);
        assert_eq!(keys(&r.keys_removed), ["Software\\Old"]);
        let vals: Vec<(String, &str, String)> = r
            .values
            .list
            .iter()
            .map(|e| {
                (
                    format!("{}:{}", unescape(&e.key), unescape(&e.name)),
                    e.change,
                    e.value.as_ref().map(|v| v.text.clone()).unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            vals,
            [
                ("Software\\Blob:Data".into(), "changed", "hex:01,02,03,04,06".into()),
                ("Software\\Microsoft\\Windows\\CurrentVersion\\Run:".into(), "changed", "\"default now\"".into()),
                (
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Run:Evil \"quoted\"".into(),
                    "added",
                    "str(2):\"%TEMP%\\\\evil.exe\"".into()
                ),
                ("Software\\Microsoft\\Windows\\CurrentVersion\\Run:Gone".into(), "removed", String::new()),
                ("Software\\New\\Key[1]:Path".into(), "added", "\"C:\\\\new\"".into()),
            ]
        );
        // an unchanged hive, with new time stamps only, says nothing
        let mut same = report(LIMITS);
        let stamped = HIVE_BEFORE.replace("1700000000", "1800000000").replace("1da0000000000000", "1db");
        same.diff_hive("user.reg", &hash_keys(HIVE_BEFORE, &h), &shown_keys(&stamped, &h, LIMITS));
        assert_eq!((same.keys_added.count, same.keys_removed.count, same.values.count), (0, 0, 0));
    }

    #[test]
    fn registry_values_and_names_are_cut_and_cleaned() {
        let h = RandomState::new();
        let lim = Limits { value: 16, name: 12, ..LIMITS };
        let mut r = report(lim);
        let long = format!("[K] 1\n\"a\u{202e}b\\x0007\"=\"{}\"\n", "\u{e9}".repeat(40));
        let after = format!("[K] 1\n\"n\x1b[31m\"=\"{}\"\n", "x".repeat(100)) + &long;
        r.diff_hive("system.reg", &BTreeMap::new(), &shown_keys(&after, &h, lim));
        let doc: Value = serde_json::from_str(&r.values.json(|e| r.value_json(e))).unwrap();
        let list = doc["list"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        for v in list {
            let text = v["value"].as_str().unwrap();
            assert!(text.len() <= 16, "{text:?}");
            assert_eq!(v["cut"], true);
            assert!(v["name"].as_str().unwrap().len() <= 12);
            assert!(!v["name"].as_str().unwrap().chars().any(|c| c.is_control() || c == '\u{202e}'), "{v}");
        }
        assert_eq!(list[1]["value"], "\"xxxxxxxxxxxxxxx", "{list:?}");
        assert_eq!(list[1]["value_bytes"], 102);
    }

    #[test]
    fn the_lists_are_capped_and_count_the_rest() {
        let h = RandomState::new();
        let lim = Limits { listed: 3, ..LIMITS };
        let mut r = report(lim);
        let mut after = String::new();
        for i in 0..10 {
            after.push_str(&format!("[K{i}] 1\n\"v\"=\"{i}\"\n"));
        }
        r.diff_hive("system.reg", &BTreeMap::new(), &shown_keys(&after, &h, lim));
        assert_eq!((r.keys_added.count, r.keys_added.list.len()), (10, 3));
        let doc: Value = serde_json::from_str(&r.keys_added.json(|e| r.key_json(e))).unwrap();
        assert_eq!((doc["count"].as_i64(), doc["more"].as_i64(), doc["list"].as_array().map(Vec::len)), (Some(10), Some(7), Some(3)));
        assert_eq!(r.summary("/e").keys_added, 10, "run.json counts them all");
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("limbo-evidence-{name}-{}-{}", std::process::id(), sys::rand_hex(4)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A made-up prefix: drive_c with a few files, dosdevices links, the three hives.
    fn prefix(root: &Path) {
        for d in ["drive_c/windows/system32", "drive_c/users/me", "dosdevices", "drive_c/gone"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("drive_c/windows/system32/kernel32.dll"), b"MZ kernel32").unwrap();
        std::fs::write(root.join("drive_c/old.txt"), b"old").unwrap();
        std::fs::write(root.join("drive_c/keep.txt"), b"keep").unwrap();
        std::fs::write(root.join("drive_c/gone/a"), b"a").unwrap();
        symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
        symlink("/", root.join("dosdevices/z:")).unwrap();
        std::fs::write(root.join("system.reg"), "WINE REGISTRY Version 2\n\n[Software\\\\Wine] 1\n\"Version\"=\"win10\"\n").unwrap();
        std::fs::write(root.join("user.reg"), HIVE_BEFORE).unwrap();
        std::fs::write(root.join("userdef.reg"), "WINE REGISTRY Version 2\n").unwrap();
    }

    fn sha(b: &[u8]) -> String {
        sys::hex(&sha2::Sha256::digest(b))
    }

    #[test]
    fn a_run_that_changes_the_prefix_is_written_down() {
        let root = tmp("run");
        prefix(&root);
        let outside = tmp("outside");
        std::fs::write(outside.join("secret"), b"not the program's").unwrap();
        let p = root.to_str().unwrap();
        let before = Before::take(p);
        // the program's run
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::create_dir_all(root.join("drive_c/dropped")).unwrap();
        std::fs::write(root.join("drive_c/dropped/tool.exe"), b"MZ dropped").unwrap();
        std::fs::remove_file(root.join("drive_c/old.txt")).unwrap();
        std::fs::remove_dir_all(root.join("drive_c/gone")).unwrap();
        std::fs::write(root.join("drive_c/keep.txt"), b"kept, longer").unwrap();
        symlink(outside.join("secret"), root.join("drive_c/link.exe")).unwrap();
        std::fs::remove_file(root.join("dosdevices/z:")).unwrap();
        symlink("/home", root.join("dosdevices/z:")).unwrap();
        std::fs::write(root.join("user.reg"), HIVE_AFTER).unwrap();
        std::fs::remove_file(root.join("userdef.reg")).unwrap();
        symlink(outside.join("secret"), root.join("userdef.reg")).unwrap();

        let out = root.parent().unwrap().join(format!("{}-evidence.json", root.file_name().unwrap().to_str().unwrap()));
        let s = before.finish(out.to_str().unwrap());
        assert_eq!(s.error, "");
        let written = std::fs::read(&out).unwrap();
        let _ = std::fs::remove_file(&out);
        assert!(!String::from_utf8_lossy(&written).contains("not the program's"), "nothing is read through a link");
        let doc: Value = serde_json::from_slice(&written).unwrap();
        let paths = |l: &Value| l["list"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let f = &doc["files"];
        assert_eq!(doc["label"], "untrusted");
        assert_eq!(f["compared"], true);
        assert_eq!(paths(&f["added"]), ["drive_c/dropped", "drive_c/dropped/tool.exe", "drive_c/link.exe"]);
        assert_eq!(paths(&f["removed"]), ["drive_c/gone", "drive_c/gone/a", "drive_c/old.txt"]);
        assert_eq!(paths(&f["changed"]), ["dosdevices/z:", "drive_c/keep.txt", "user.reg", "userdef.reg"]);
        let added = f["added"]["list"].as_array().unwrap();
        assert_eq!(added[1]["sha256"], sha(b"MZ dropped"));
        assert_eq!(added[1]["kind"], "file");
        assert_eq!(added[2]["kind"], "link");
        assert_eq!(added[2]["target"], outside.join("secret").to_str().unwrap());
        assert!(added[2].get("sha256").is_none(), "a link is never followed or hashed");
        let changed = f["changed"]["list"].as_array().unwrap();
        assert_eq!(changed[0]["target"], "/home");
        assert!(changed[0]["changed"].as_array().unwrap().contains(&Value::from("target")));
        assert_eq!(changed[1]["sha256"], sha(b"kept, longer"));
        assert_eq!((changed[1]["size"].as_i64(), changed[1]["size_before"].as_i64()), (Some(12), Some(4)));
        assert_eq!(changed[3]["changed"], serde_json::json!(["kind"]));
        assert_eq!(f["hashed_bytes"].as_u64(), Some(10 + 12 + HIVE_AFTER.len() as u64));
        // the registry: user.reg compared, userdef.reg turned into a link is not read (the secret stays out)
        let hives = doc["registry"]["hives"].as_array().unwrap();
        assert_eq!(hives[0]["state"], "compared");
        assert_eq!(hives[1]["state"], "compared");
        assert_eq!(
            (hives[2]["state"].as_str(), hives[2]["note"].as_str()),
            (Some("not compared"), Some("after the run: a link, not read"))
        );
        assert_eq!(doc["registry"]["keys_added"]["count"], 1);
        assert_eq!(doc["registry"]["values_changed"]["count"], 5);
        // run.json's summary
        assert_eq!((s.files_added, s.files_removed, s.files_changed), (3, 3, 4));
        assert_eq!((s.keys_added, s.keys_removed, s.values_changed), (1, 1, 5));
        assert_eq!(s.incomplete, "userdef.reg: after the run: a link, not read");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn an_unchanged_prefix_has_nothing_to_say() {
        let root = tmp("same");
        prefix(&root);
        let r = Before::take(root.to_str().unwrap()).compare();
        assert!(r.files_compared);
        assert_eq!((r.added.count, r.removed.count, r.changed.count), (0, 0, 0));
        assert_eq!((r.keys_added.count, r.keys_removed.count, r.values.count), (0, 0, 0));
        assert_eq!(r.entries_before, r.entries_after);
        assert_eq!(r.summary("/e").incomplete, "");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_walk_is_in_path_order_and_never_leaves_the_prefix() {
        let root = tmp("order");
        for d in ["a", "a/x", "a-b", "b"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("a/x/f"), b"").unwrap();
        symlink("/", root.join("a/root")).unwrap();
        let mut seen: Vec<Vec<u8>> = vec![];
        walk(&root, usize::MAX, &mut |rel, _| {
            seen.push(rel.to_vec());
            true
        })
        .unwrap();
        let names: Vec<&str> = seen.iter().map(|p| std::str::from_utf8(p).unwrap()).collect();
        assert_eq!(names, ["a", "a/root", "a/x", "a/x/f", "a-b", "b"]);
        assert!(seen.windows(2).all(|w| path_order(&w[0], &w[1]).is_lt()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_large_prefix_is_bounded() {
        let root = tmp("large");
        prefix(&root);
        let mut entries = 0; // the made-up prefix's own entries
        let w = walk(&root, usize::MAX, &mut |_, _| {
            entries += 1;
            true
        })
        .unwrap();
        assert_eq!((entries, w.read, w.over), (16, 16, false));
        // over the scan limit before the run: files not compared, the registry still is
        let r = Before::take_with(root.to_str().unwrap(), Limits { entries: entries - 1, ..LIMITS }).compare();
        assert!(!r.files_compared);
        assert!(r.files_note.contains("more than 15 entries before the run"), "{}", r.files_note);
        assert_eq!(r.hives.iter().filter(|h| h.state == "compared").count(), 3);
        assert!(r.summary("/e").incomplete.starts_with("files: the prefix held more than 15"));
        // under the limit before, over it after: compared as far as the walk read, said so. The walk reads each folder
        // whole before giving its first entry: the root's 5, dosdevices' 2, drive_c's 10 (5 new), gone's 1 make 18; users'
        // would be the 19th
        let before = Before::take_with(root.to_str().unwrap(), Limits { entries: entries + 2, listed: 2, ..LIMITS });
        for i in 0..5 {
            std::fs::write(root.join(format!("drive_c/new{i}")), b"n").unwrap();
        }
        let r = before.compare();
        assert!(r.files_compared);
        assert_eq!(r.entries_after, 14, "dosdevices (3), drive_c, gone (2), keep.txt, the 5 new, old.txt, users");
        assert!(r.files_note.contains("the comparison stopped after the first 14"), "{}", r.files_note);
        assert_eq!((r.added.count, r.added.list.len()), (5, 2), "listed up to the cap, all counted");
        assert_eq!(r.removed.count, 0, "nothing past the stop is called removed");
        assert!(r.summary("/e").incomplete.starts_with("files: the prefix held more than 18 entries after the run"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_of_many_files_is_never_read_past_the_limit() {
        let root = tmp("many");
        std::fs::create_dir_all(root.join("a/many")).unwrap();
        for i in 0..500 {
            std::fs::write(root.join(format!("a/many/{i:04}")), b"").unwrap();
        }
        let mut given = 0;
        let w = walk(&root, 50, &mut |_, _| {
            given += 1;
            true
        })
        .unwrap();
        assert!(w.over);
        assert_eq!(w.read, 50, "the reading stopped inside the big folder");
        assert_eq!(given, 2, "a and a/many; none of a folder read only in part");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hashing_keeps_to_its_limits() {
        let root = tmp("hash");
        prefix(&root);
        let before = Before::take_with(root.to_str().unwrap(), Limits { hash_file: 10, hash_total: 15, ..LIMITS });
        std::fs::write(root.join("drive_c/a-big"), [0u8; 11]).unwrap();
        std::fs::write(root.join("drive_c/b-first"), [1u8; 8]).unwrap();
        std::fs::write(root.join("drive_c/c-second"), [2u8; 8]).unwrap();
        std::fs::write(root.join("drive_c/d-small"), [3u8; 7]).unwrap();
        let r = before.compare();
        let got: Vec<(String, bool, &str)> =
            r.added.list.iter().map(|e| (String::from_utf8(e.path.to_vec()).unwrap(), !e.sha256.is_empty(), e.not_hashed)).collect();
        assert_eq!(
            got,
            [
                ("drive_c/a-big".into(), false, "larger than the per-file limit"),
                ("drive_c/b-first".into(), true, ""),
                ("drive_c/c-second".into(), false, "the run's hashing budget is spent"),
                ("drive_c/d-small".into(), true, ""),
            ]
        );
        assert_eq!(r.hashed, 15);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hives_that_are_too_large_or_missing_are_said_so() {
        let root = tmp("hives");
        prefix(&root);
        std::fs::remove_file(root.join("userdef.reg")).unwrap();
        let before = Before::take_with(root.to_str().unwrap(), Limits { hive: 100, ..LIMITS });
        std::fs::write(root.join("userdef.reg"), "[Made] 1\n\"v\"=\"1\"\n").unwrap();
        let r = before.compare();
        let states: Vec<(&str, &str, &str)> = r.hives.iter().map(|h| (h.file, h.state, h.note.as_str())).collect();
        assert_eq!(
            states,
            [
                ("system.reg", "compared", ""),
                ("user.reg", "not compared", "before the run: larger than 100 bytes"),
                ("userdef.reg", "compared", "made during the run"),
            ]
        );
        assert_eq!(r.keys_added.count, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_option_comes_from_the_command_line_or_the_profile() {
        use super::super::{merge, profile::parse_profile, Flags};
        let on = |p: Option<&str>, flag: bool| {
            let p = p.map(|b| parse_profile(b.as_bytes()).unwrap());
            merge("default", p.as_ref(), &Flags { evidence: flag, ..Flags::default() }, "/", "/home/x").unwrap().evidence
        };
        assert!(!on(None, false), "off by default");
        assert!(on(None, true));
        assert!(on(Some(r#"{"evidence":true}"#), false));
        assert!(on(Some(r#"{"evidence":false}"#), true), "the command line adds it to a profile");
        assert!(!on(Some(r#"{"trace":true}"#), false), "a trace does not take evidence");
        assert!(parse_profile(br#"{"evidence":"yes"}"#).unwrap_err().contains("Profile.evidence of type bool"));
        let example = parse_profile(include_bytes!("../../../../examples/wine-profile.json")).unwrap();
        assert!(!example.evidence, "the shipped example names the key, off");
    }

    #[test]
    fn the_document_is_json_with_every_part() {
        let root = tmp("doc");
        prefix(&root);
        let r = Before::take(root.to_str().unwrap()).compare();
        let doc: Value = serde_json::from_str(&r.to_json()).unwrap();
        for k in ["label", "about", "prefix", "limits", "files", "registry"] {
            assert!(doc.get(k).is_some(), "{k}");
        }
        assert_eq!(doc["limits"]["listed"], 256);
        assert_eq!(doc["registry"]["hives"].as_array().map(Vec::len), Some(3));
        let _ = std::fs::remove_dir_all(&root);
    }
}
