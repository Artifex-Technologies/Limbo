//! Base images proven before use (Go: internal/image, image.go and proofs.go; the weekly check stays in Go). Hashed in
//! full once; a root-owned record lets a later start skip the hash only while the file provably is the one hashed
//! (owner, mode, folder, device, inode, size, mtime and ctime). The record file is the Go daemon's, read and written in
//! the same format: either daemon trusts what the other proved.

use crate::gojson::{self, Obj};
use crate::gotime::Time;
use crate::{go_struct, sys};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

pub const PROOFS_FILE: &str = "image-proofs.json";
pub const BY_RECORD: &str = "record";
pub const BY_HASH: &str = "full";
pub const BY_MEMORY: &str = "memory";

const FILE_VERSION: i64 = 1;
const MAX_FILE_SIZE: usize = 1 << 20;
const MAX_RECORDS: usize = 1000;
const READ_CHUNK: usize = 1 << 20;
const DROP_CHUNK: u64 = 8 << 20;

/// A failed check: a mismatch (the file is not what the manifest says) or the file's own error.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckErr {
    Mismatch {
        path: String,
        want: String,
        got: String,
    },
    /// The file is missing or unreadable; `not_exist` says which (runs classify a missing image apart).
    Io {
        text: String,
        not_exist: bool,
    },
}

impl std::fmt::Display for CheckErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckErr::Mismatch { path, want, got } => {
                write!(f, "the checksum of {path} is wrong: the manifest says {want}, but the file has {got}")
            }
            CheckErr::Io { text, .. } => f.write_str(text),
        }
    }
}

fn mismatch(path: &str, want: &str, got: &str) -> CheckErr {
    CheckErr::Mismatch { path: path.into(), want: want.into(), got: got.into() }
}

fn io_err(op: &str, path: &str, e: &std::io::Error) -> CheckErr {
    CheckErr::Io { text: sys::go_path_error(op, path, e), not_exist: e.kind() == std::io::ErrorKind::NotFound }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sig {
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

impl Sig {
    fn of(st: &sys::Stat) -> Sig {
        Sig { dev: st.dev, ino: st.ino, size: st.size, mtime_ns: st.mtime_ns, ctime_ns: st.ctime_ns }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Record {
    pub path: String,
    pub sig: Sig,
    pub sha256: String,
    pub hashed_at: Time,
    pub refused_at: Option<Time>,
    pub found: String,
}

// Go embeds Sig in Record, so its fields are read as the record's own. (Go names a type error in them
// Record.images.Sig.dev, the port Record.images.dev; the text only ever says why a damaged file was ignored.)
impl gojson::FromGo for Record {
    fn read(&mut self, v: &gojson::Value, cx: &mut gojson::Ctx, ty: &str) {
        const NAMES: &[&str] = &["path", "dev", "ino", "size", "mtime_ns", "ctime_ns", "sha256", "hashed_at", "refused_at", "found"];
        cx.read_struct(v, "Record", ty, NAMES, |i, val, cx| match i {
            0 => self.path.read(val, cx, "string"),
            1 => self.sig.dev.read(val, cx, "uint64"),
            2 => self.sig.ino.read(val, cx, "uint64"),
            3 => self.sig.size.read(val, cx, "int64"),
            4 => self.sig.mtime_ns.read(val, cx, "int64"),
            5 => self.sig.ctime_ns.read(val, cx, "int64"),
            6 => self.sha256.read(val, cx, "string"),
            7 => self.hashed_at.read(val, cx, "time.Time"),
            8 => self.refused_at.read(val, cx, "*time.Time"),
            _ => self.found.read(val, cx, "string"),
        });
    }
}

impl Record {
    pub fn refused(&self) -> bool {
        self.refused_at.is_some()
    }

    fn json(&self) -> String {
        let mut o = Obj::new()
            .str("path", &self.path)
            .raw("dev", &self.sig.dev.to_string())
            .raw("ino", &self.sig.ino.to_string())
            .int("size", self.sig.size)
            .int("mtime_ns", self.sig.mtime_ns)
            .int("ctime_ns", self.sig.ctime_ns)
            .str("sha256", &self.sha256)
            .str("hashed_at", &self.hashed_at.rfc3339_nano());
        if let Some(t) = &self.refused_at {
            o = o.str("refused_at", &t.rfc3339_nano());
        }
        o.str_omit("found", &self.found).end()
    }

    fn valid(&self) -> Result<(), String> {
        let hex = |s: &str| s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        let q = crate::gotext::quote(&self.path);
        if !self.path.starts_with('/') || sys::clean(&self.path) != self.path {
            return Err(format!("record path {q} is not a clean absolute path"));
        }
        if !hex(&self.sha256) {
            return Err(format!("record for {}: bad sha256", self.path));
        }
        if !self.found.is_empty() && !hex(&self.found) {
            return Err(format!("record for {}: bad found", self.path));
        }
        if self.sig.size < 0 || self.hashed_at.is_zero() {
            return Err(format!("record for {}: bad size or time", self.path));
        }
        if self.refused_at.is_none() != self.found.is_empty() {
            return Err(format!("record for {}: a refusal needs both its time and what was found", self.path));
        }
        Ok(())
    }
}

#[derive(Default)]
struct RecordFile {
    version: i64,
    images: Option<Vec<Record>>,
}
go_struct!(RecordFile as "image.recordFile" { version: "version" => "int", images: "images" => "[]image.Record" });

/// One record for `limbo image list`.
#[derive(Clone, Debug)]
pub struct Status {
    pub record: Record,
    /// Whether a start would skip the hash now (for a manifest asking for the recorded SHA-256); `why` says why not.
    pub quick: bool,
    pub why: String,
}

pub const RESULT_OK: &str = "ok";
pub const RESULT_DROPPED: &str = "dropped";
pub const RESULT_CHANGED: &str = "changed";
pub const RESULT_GONE: &str = "gone";
pub const RESULT_ERROR: &str = "error";

/// One recorded image's result in the weekly check (Go's Outcome).
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub path: String,
    pub result: &'static str,
    pub detail: String,
    pub recorded: String,
    pub found: String,
    /// The file's device, inode, size and times were still those recorded (a change with no trace in its metadata).
    pub stat_same: bool,
    /// Not refused before for the same content (so the event is not repeated every week).
    pub newly_refused: bool,
    pub took_ns: i64,
}

/// How the weekly check failed: the record file was ignored (Go's ErrRecordsIgnored, with why), or anything else.
#[derive(Debug)]
pub enum VerifyErr {
    Ignored(String),
    Other(String),
}

/// What load made of the record file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    Missing,
    Ok,
    Ignored,
}

/// Remembers which images were hashed in full (the record file) and, for listings, what this process hashed itself.
pub struct Proofs {
    pub path: String,
    pub owner: u32,
    memory: Mutex<BTreeMap<String, (Sig, String)>>,
    pub now: fn() -> Time,
}

impl Proofs {
    pub fn new(path: &str, owner: u32) -> Proofs {
        Proofs { path: path.to_string(), owner, memory: Mutex::new(BTreeMap::new()), now: Time::now }
    }

    /// Proves that `path` has SHA-256 `want`: from its record when every rule holds, by a full hash otherwise.
    pub fn check(&self, path: &str, want: &str) -> (&'static str, Result<(), CheckErr>) {
        let (how, r) = self.check_open(path, want);
        (how, r.map(|_| ()))
    }

    /// [`Proofs::check`], and the file that was proven, still open: whoever may write to its folder can put another one in its place at
    /// any time (LIM-61).
    pub fn check_open(&self, path: &str, want: &str) -> (&'static str, Result<std::fs::File, CheckErr>) {
        self.check_found(path, sys::open_plain(path, true), want)
    }

    /// [`Proofs::check_open`] of what the caller has found and opened at `path`.
    pub fn check_found(
        &self,
        path: &str,
        f: std::io::Result<std::fs::File>,
        want: &str,
    ) -> (&'static str, Result<std::fs::File, CheckErr>) {
        let path = sys::clean(path);
        let f = match f {
            Ok(f) => f,
            Err(e) => return (BY_HASH, Err(not_opened(&path, &e))),
        };
        if !self.path.is_empty() {
            let recs = self.load().0;
            if let Some(rec) = recs.get(&path) {
                if !rec.refused() && rec.sha256 == want {
                    if let (Ok(s), Ok(m)) = (self.eligible(&path), f.metadata()) {
                        if s == rec.sig && s == Sig::of(&sys::Stat::of(&m)) {
                            return (BY_RECORD, Ok(f));
                        }
                    }
                }
            }
        }
        let r = self.hash(&path, &f, want);
        (BY_HASH, r.map(|()| f))
    }

    /// Check for listing profiles, never for a start: also takes what this process hashed itself, unchanged since.
    pub fn check_cached(&self, path: &str, want: &str) -> (&'static str, Result<(), CheckErr>) {
        let path = sys::clean(path);
        match self.known(&path, want) {
            Some(how) => (how, Ok(())),
            None => self.check_by_hash(&path, want),
        }
    }

    /// Whether `path` (clean) is known to have SHA-256 `want` without reading it: from its record, or because this process hashed it
    /// itself, unchanged since.
    pub fn known(&self, path: &str, want: &str) -> Option<&'static str> {
        let recs = self.load().0;
        let rec = recs.get(path);
        if rec.is_some_and(|r| r.refused()) {
            return None;
        }
        if let Some(rec) = rec.filter(|r| r.sha256 == want) {
            if let Ok(s) = self.eligible(path) {
                if s == rec.sig {
                    return Some(BY_RECORD);
                }
            }
        }
        let mem = self.memory.lock().unwrap_or_else(|e| e.into_inner()).get(path).cloned();
        if let Some((sig, sum)) = mem {
            if sum == want {
                if let Ok(m) = std::fs::metadata(path) {
                    if Sig::of(&sys::Stat::of(&m)) == sig {
                        return Some(BY_MEMORY);
                    }
                }
            }
        }
        None
    }

    fn check_by_hash(&self, path: &str, want: &str) -> (&'static str, Result<(), CheckErr>) {
        (BY_HASH, open_image(path).and_then(|f| self.hash(path, &f, want)))
    }

    fn hash(&self, path: &str, f: &std::fs::File, want: &str) -> Result<(), CheckErr> {
        let (sum, before, stable) = hash_file(path, f)?;
        if sum != want {
            return Err(mismatch(path, want, &sum));
        }
        if !stable {
            return Ok(());
        }
        self.memory.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_string(), (before, sum.clone()));
        if !self.path.is_empty() && rustix::process::geteuid().as_raw() == self.owner {
            if let Ok(s) = self.eligible(path) {
                if s == before {
                    let rec = Record {
                        path: path.to_string(),
                        sig: before,
                        sha256: sum,
                        hashed_at: (self.now)().utc(),
                        refused_at: None,
                        found: String::new(),
                    };
                    let _ = self.update(|recs| {
                        recs.insert(rec.path.clone(), rec.clone());
                    });
                }
            }
        }
        Ok(())
    }

    fn owner_name(&self) -> String {
        if self.owner == 0 {
            "root".into()
        } else {
            format!("uid {}", self.owner)
        }
    }

    /// The ownership rules on the image and its folder; never follows a link at the last step.
    fn eligible(&self, path: &str) -> Result<Sig, String> {
        let m = std::fs::symlink_metadata(path).map_err(|e| sys::go_path_error("lstat", path, &e))?;
        let st = sys::Stat::of(&m);
        if !st.is_regular() {
            return Err("not a regular file (a link or something else)".into());
        }
        if st.uid != self.owner {
            return Err(format!("owned by uid {}, not {}", st.uid, self.owner_name()));
        }
        if st.perm() & 0o022 != 0 {
            return Err("writable by group or others".into());
        }
        self.own_folder(&sys::dir(path))?;
        Ok(Sig::of(&st))
    }

    fn own_folder(&self, dir: &str) -> Result<(), String> {
        let m = std::fs::metadata(dir).map_err(|e| sys::go_path_error("stat", dir, &e))?;
        let st = sys::Stat::of(&m);
        if !st.is_dir() {
            return Err(format!("{dir} isn't a folder"));
        }
        if st.uid != self.owner {
            return Err(format!("its folder {dir} is owned by uid {}, not {}", st.uid, self.owner_name()));
        }
        if st.perm() & 0o022 != 0 {
            return Err(format!("its folder {dir} is writable by group or others"));
        }
        Ok(())
    }

    /// The trusted records, keyed by path (empty when the file is missing, damaged or not Owner's), and why the file was
    /// ignored (`Some` only then).
    pub fn load(&self) -> (BTreeMap<String, Record>, Option<String>) {
        let (m, _, why) = self.load_why();
        (m, why)
    }

    /// Go's loadWhy: the records, what was made of the file, and why it was ignored (Go's texts).
    pub fn load_why(&self) -> (BTreeMap<String, Record>, FileState, Option<String>) {
        let empty = BTreeMap::new();
        if self.path.is_empty() {
            return (empty, FileState::Missing, None);
        }
        let m = match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (empty, FileState::Missing, None),
            Err(e) => return (empty, FileState::Ignored, Some(sys::go_path_error("lstat", &self.path, &e))),
            Ok(m) => m,
        };
        let st = sys::Stat::of(&m);
        if !st.is_regular() {
            return (empty, FileState::Ignored, Some("the record file isn't a regular file".into()));
        }
        if st.uid != self.owner {
            return (empty, FileState::Ignored, Some(format!("the record file is owned by uid {}, not {}", st.uid, self.owner_name())));
        }
        if st.perm() & 0o022 != 0 {
            return (empty, FileState::Ignored, Some("the record file is writable by group or others".into()));
        }
        if let Err(e) = self.own_folder(&sys::dir(&self.path)) {
            return (empty, FileState::Ignored, Some(format!("the record file's folder: {e}")));
        }
        let mut f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&self.path) {
            Ok(f) => f,
            Err(e) => return (empty, FileState::Ignored, Some(sys::go_path_error("open", &self.path, &e))),
        };
        match f.metadata() {
            Ok(fm) if sys::Stat::of(&fm).dev == st.dev && sys::Stat::of(&fm).ino == st.ino => {}
            _ => return (empty, FileState::Ignored, Some("the record file changed while it was being opened".into())),
        }
        let mut b = Vec::new();
        if let Err(e) = (&mut f).take(MAX_FILE_SIZE as u64 + 1).read_to_end(&mut b) {
            return (empty, FileState::Ignored, Some(sys::go_path_error("read", &self.path, &e)));
        }
        if b.len() > MAX_FILE_SIZE {
            return (empty, FileState::Ignored, Some("the record file is too large".into()));
        }
        let (v, more) = match gojson::parse_first_more(&b) {
            Ok(x) => x,
            Err(e) => return (empty, FileState::Ignored, Some(format!("the record file is damaged: {e}"))),
        };
        let mut cx = gojson::Ctx::new(true);
        let mut rf = RecordFile::default();
        gojson::FromGo::read(&mut rf, &v, &mut cx, "image.recordFile");
        if let Err(e) = cx.finish() {
            return (empty, FileState::Ignored, Some(format!("the record file is damaged: {e}")));
        }
        if more {
            return (empty, FileState::Ignored, Some("the record file is damaged: data after the record".into()));
        }
        if rf.version != FILE_VERSION {
            return (empty, FileState::Ignored, Some(format!("the record file has version {}, not {FILE_VERSION}", rf.version)));
        }
        let images = rf.images.unwrap_or_default();
        if images.len() > MAX_RECORDS {
            return (empty, FileState::Ignored, Some("the record file has too many records".into()));
        }
        let mut out = BTreeMap::new();
        for r in images {
            if let Err(e) = r.valid() {
                return (empty, FileState::Ignored, Some(format!("the record file is damaged: {e}")));
            }
            if out.contains_key(&r.path) {
                return (empty, FileState::Ignored, Some(format!("the record file is damaged: {} is in it twice", r.path)));
            }
            out.insert(r.path.clone(), r);
        }
        (out, FileState::Ok, None)
    }

    /// Go's List: every record (sorted by path) with whether a start would skip the hash now and why not, what load
    /// made of the file, and why it was ignored.
    pub fn list(&self) -> (Vec<Status>, FileState, Option<String>) {
        let (recs, st, why) = self.load_why();
        let out = recs
            .into_values()
            .map(|r| {
                let (quick, why) = if r.refused() {
                    (false, format!("blocked by the weekly check: its checksum was {}", r.found))
                } else {
                    match self.eligible(&r.path) {
                        Err(e) => (false, e),
                        Ok(sig) if sig != r.sig => (false, "changed since it was last checked (the next start checks it in full)".into()),
                        Ok(_) => (true, String::new()),
                    }
                };
                Status { record: r, quick, why }
            })
            .collect();
        (out, st, why)
    }

    /// Go's VerifyAll, the weekly check: every recorded image hashed in full again and compared with its record, each
    /// reported as soon as it is done, then the records renewed, dropped or marked refused (only where nobody replaced
    /// them meanwhile). `Err(Ignored(why))` when the record file cannot be trusted.
    pub fn verify_all(&self, report: &mut dyn FnMut(&Outcome)) -> Result<Vec<Outcome>, VerifyErr> {
        if self.path.is_empty() {
            return Err(VerifyErr::Other("image proofs: no record file".into()));
        }
        let (recs, st, why) = self.load_why();
        if st == FileState::Ignored {
            return Err(VerifyErr::Ignored(why.unwrap_or_default()));
        }
        let mut outs = vec![];
        let mut apply: Vec<(Record, Option<Record>)> = vec![]; // (as checked, replacement or None to drop)
        for (path, rec) in recs {
            let start = std::time::Instant::now();
            let mut o = Outcome { path: path.clone(), recorded: rec.sha256.clone(), ..Default::default() };
            let r = open_image(&path).and_then(|f| hash_file(&path, &f));
            o.took_ns = start.elapsed().as_nanos() as i64;
            match r {
                Err(CheckErr::Io { not_exist: true, .. }) => {
                    o.result = RESULT_GONE;
                    o.detail = "the file is gone".into();
                    apply.push((rec, None));
                }
                Err(e) => {
                    o.result = RESULT_ERROR;
                    o.detail = e.to_string();
                }
                Ok((_, _, false)) => {
                    o.result = RESULT_DROPPED;
                    o.detail = "it changed while it was being read".into();
                    apply.push((rec, None));
                }
                Ok((sum, before, true)) if sum == rec.sha256 => match self.eligible(&path) {
                    Err(e) => {
                        o.result = RESULT_DROPPED;
                        o.detail = format!("can't use the quick check: {e}");
                        apply.push((rec, None));
                    }
                    Ok(sig) if sig != before => {
                        o.result = RESULT_DROPPED;
                        o.detail = "the path leads to another file than the one that was read".into();
                        apply.push((rec, None));
                    }
                    Ok(_) => {
                        o.result = RESULT_OK;
                        let renewed = Record {
                            path: path.clone(),
                            sig: before,
                            sha256: sum,
                            hashed_at: (self.now)().utc(),
                            refused_at: None,
                            found: String::new(),
                        };
                        apply.push((rec, Some(renewed)));
                    }
                },
                Ok((sum, before, true)) => {
                    o.result = RESULT_CHANGED;
                    o.stat_same = before == rec.sig;
                    o.newly_refused = !rec.refused() || rec.found != sum;
                    o.detail = format!("its checksum is now {sum}, but it was {} when it was recorded", rec.sha256);
                    let mut refused = rec.clone();
                    if o.newly_refused {
                        refused.refused_at = Some((self.now)().utc());
                        refused.found = sum.clone();
                    }
                    o.found = sum;
                    apply.push((rec, Some(refused)));
                }
            }
            report(&o);
            outs.push(o);
        }
        if apply.is_empty() {
            return Ok(outs);
        }
        self.update(|cur| {
            for (was, now) in apply {
                // only a record nobody replaced meanwhile (Go's sameRecord: times compared as instants)
                if cur.get(&was.path).is_some_and(|r| *r == was) {
                    match now {
                        Some(n) => {
                            cur.insert(was.path.clone(), n);
                        }
                        None => {
                            cur.remove(&was.path);
                        }
                    }
                }
            }
        })
        .map_err(VerifyErr::Other)?;
        Ok(outs)
    }

    fn update(&self, change: impl FnOnce(&mut BTreeMap<String, Record>)) -> Result<(), String> {
        self.own_folder(&sys::dir(&self.path)).map_err(|e| format!("couldn't save the record of checked images: {e}"))?;
        let lock = format!("{}.lock", self.path);
        let _l = sys::lock_file(&lock).map_err(|e| sys::go_path_error("open", &lock, &e))?;
        let mut recs = self.load().0;
        change(&mut recs);
        self.save(&recs).map_err(|e| sys::go_err(&e))
    }

    fn save(&self, recs: &BTreeMap<String, Record>) -> std::io::Result<()> {
        // sorted by path (the map's order), at most MAX_RECORDS
        let items: Vec<String> = recs.values().take(MAX_RECORDS).map(Record::json).collect();
        let doc = Obj::new().int("version", FILE_VERSION).raw("images", &gojson::list(&items)).end();
        let b = gojson::indent(&doc, "  ") + "\n";
        let (mut f, tmp) = sys::create_temp(&sys::dir(&self.path), ".image-proofs-*")?;
        let r = (|| {
            use std::io::Write;
            sys::chmod(&tmp, 0o600)?;
            f.write_all(b.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }
}

/// The largest file that is hashed as an image. A start waits for the hash, and a file with holes says any size and takes no space.
const MAX_IMAGE: i64 = 1 << 40;

/// Opens an image to be hashed (following a link, as before; a plain file only, so that no pipe holds this up).
fn open_image(path: &str) -> Result<std::fs::File, CheckErr> {
    sys::open_plain(path, true).map_err(|e| not_opened(path, &e))
}

fn not_opened(path: &str, e: &std::io::Error) -> CheckErr {
    // (a folder can be opened and not read: said as before)
    io_err(if e.raw_os_error() == Some(libc::EISDIR) { "read" } else { "open" }, path, e)
}

/// Hashes an open file, with its signature before and whether it was the same after.
fn hash_file(path: &str, f: &std::fs::File) -> Result<(String, Sig, bool), CheckErr> {
    let before = Sig::of(&sys::Stat::of(&f.metadata().map_err(|e| io_err("stat", path, &e))?));
    if before.size > MAX_IMAGE {
        return Err(io_err("read", path, &std::io::Error::other("larger than an image can be (1 TiB)")));
    }
    let sum = hash_open(f).map_err(|e| io_err("read", path, &e))?;
    let after = Sig::of(&sys::Stat::of(&f.metadata().map_err(|e| io_err("stat", path, &e))?));
    Ok((sum, before, after == before))
}

/// SHA-256 of the file from its current offset, dropping what was read from the page cache as it goes. No more is read than the
/// file holds as this begins: somebody could make it longer all the time.
pub fn hash_open(f: &std::fs::File) -> std::io::Result<String> {
    use rustix::fs::Advice;
    sys::fadvise(f, 0, 0, Advice::Sequential);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; READ_CHUNK];
    let (mut off, mut kept) = (0u64, 0u64);
    let mut content = f.take(f.metadata()?.len());
    loop {
        let n = match content.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                sys::fadvise(f, 0, 0, Advice::DontNeed);
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        off += n as u64;
        if off - kept >= DROP_CHUNK {
            sys::fadvise(f, kept, off - kept, Advice::DontNeed);
            kept = off;
        }
    }
    sys::fadvise(f, 0, 0, Advice::DontNeed);
    Ok(sys::hex(&h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LIM-61: whoever can write to an image's folder decides how much there is to read, and it is read for a request.
    #[test]
    fn an_image_is_read_to_its_length_and_no_further() {
        let (tx, rx) = std::sync::mpsc::channel();
        // (this one has the length 0, and goes on for ever)
        std::thread::spawn(move || tx.send(hash_open(&std::fs::File::open("/dev/zero").unwrap())));
        let of_nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap().unwrap(), of_nothing);

        let d = std::env::temp_dir().join(format!("limbo-image-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("large.qcow2");
        // (it takes no room: there is nothing in it)
        std::fs::File::create(&p).unwrap().set_len(MAX_IMAGE as u64 + 1).unwrap();
        let t = std::time::Instant::now();
        let (_, r) = Proofs::new("", 0).check(p.to_str().unwrap(), of_nothing);
        assert!(r.unwrap_err().to_string().contains("larger than an image can be (1 TiB)"));
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// LIM-61: the record is of the file at the path. When another one was opened before somebody put that there, it is hashed.
    #[test]
    fn a_record_does_not_vouch_for_another_open_file() {
        let d = std::env::temp_dir().join(format!("limbo-record-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let at = |f: &str| d.join(f).to_str().unwrap().to_string();
        let (path, other) = (at("image"), at("other"));
        std::fs::write(&path, "the image").unwrap();
        std::fs::write(&other, "another 1").unwrap();
        let want = sys::hex(&Sha256::digest(b"the image"));
        let p = Proofs::new(&at("records"), rustix::process::getuid().as_raw());
        assert_eq!((p.check(&path, &want).0, p.check(&path, &want).0), (BY_HASH, BY_RECORD));
        let (how, r) = p.check_found(&path, std::fs::File::open(&other), &want);
        assert!(how == BY_HASH && matches!(r, Err(CheckErr::Mismatch { .. })));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
