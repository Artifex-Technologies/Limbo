//! The way out of a guest's shared folder (Go: internal/exchange). A file leaves a root-only outbox only as a private
//! copy that ClamAV scanned clean; a known file is held, a scan that cannot run hands nothing out. The outbox is never
//! left: every path is opened beneath it (openat2 RESOLVE_BENEATH, the last part never through a link), as Go's os.Root.

use crate::engine::{self, Ctx};
use crate::events::Emitter;
use crate::gojson::{self, Obj};
use crate::gotime::Time;
use crate::{gotext, sys, Detail, Refusal};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_FILE_BYTES: i64 = 2 << 30;
const MAX_LISTED: usize = 1000;
const MAX_PATH_BYTES: usize = 512;
const MAX_WALK: usize = 20000;

pub const EVENT_FILE: &str = "exchange.file";
pub const EVENT_HELD: &str = "exchange.held";
pub const EVENT_FAIL: &str = "exchange.fail";
pub const CLEAN: &str = "clean";
pub const INFECTED: &str = "infected";

/// Scans one file: Ok((CLEAN|INFECTED, signature)), Err when it could not be scanned.
pub trait Scanner: Send + Sync {
    fn scan(&self, path: &str) -> Result<(String, String), String>;
}

/// The takes that are under way, each counted by whose it is.
#[derive(Clone, Default)]
pub struct Turns(Arc<Mutex<Vec<String>>>);

/// One of them, until it is dropped.
pub struct Turn(Turns, String);

impl Turns {
    fn begin(&self, whose: String, most: usize) -> Option<Turn> {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if all.iter().filter(|w| **w == whose).count() >= most {
            return None;
        }
        all.push(whose.clone());
        Some(Turn(self.clone(), whose))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut all = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = all.iter().position(|w| *w == self.1) {
            all.swap_remove(i);
        }
    }
}

/// The most files that one account can take out at a time, until each has reached it: a copy of 2 GiB and a scanner for each.
const MAX_OF_ACCOUNT: usize = 4;

pub struct Service {
    pub root: String,
    pub scratch: String,
    pub held: String,
    pub scanner: Option<Box<dyn Scanner>>,
    pub events: Option<Arc<dyn Emitter>>,
    pub turns: Turns,
}

pub struct File {
    pub path: String,
    pub size: i64,
    pub modified: Time,
}

pub struct Listing {
    pub guest: String,
    pub files: Vec<File>,
    pub unlisted: i64,
}

impl Listing {
    pub fn json(&self) -> String {
        let files: Vec<String> = self
            .files
            .iter()
            .map(|f| Obj::new().str("path", &f.path).int("size", f.size).str("modified", &f.modified.rfc3339_nano()).end())
            .collect();
        Obj::new().str("guest", &self.guest).raw("files", &gojson::list(&files)).int("unlisted", self.unlisted).end()
    }
}

/// A file that passed the scan: a private copy, removed on drop.
pub struct Taken {
    pub file: std::fs::File,
    pub path: String,
    pub sha256: String,
    pub size: i64,
    tmp: String,
}

impl Drop for Taken {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.tmp);
    }
}

fn refuse(status: u16, code: &str, remedy: &str, msg: String) -> Refusal {
    Refusal::new(Some(status), code, remedy, msg)
}

fn busy(why: String) -> Refusal {
    refuse(503, "busy", "try again when that's finished", why)
}

/// Makes the outbox (and the root above it) root-only. The engine calls it before a guest with a writable share starts.
pub fn prepare(root: &str, guest: &str) -> Result<(), String> {
    if !crate::manifest::name_ok(guest) {
        return Err("that isn't a guest's name".into());
    }
    for d in [root.to_string(), sys::join(&[root, guest])] {
        sys::mkdir_all(&d, 0o700).map_err(|e| sys::go_path_error("mkdir", &d, &e))?;
        let m = std::fs::symlink_metadata(&d).map_err(|e| sys::go_path_error("lstat", &d, &e))?;
        if !m.is_dir() {
            return Err(format!("{d} isn't a folder"));
        }
        sys::chmod(&d, 0o700).map_err(|e| sys::go_path_error("chmod", &d, &e))?;
    }
    Ok(())
}

/// Shown to people: valid UTF-8, no control or invisible formatting characters, bounded.
fn safe_name(p: &str) -> bool {
    !p.is_empty() && p.len() <= MAX_PATH_BYTES && !p.contains('\u{FFFD}') && !p.chars().any(|c| gotext::is_control(c) || gotext::is_cf(c))
}

fn clean_rel(p: &str) -> Option<String> {
    if !safe_name(p) || p.starts_with('/') || p.contains('\\') {
        return None;
    }
    let c = sys::clean(p);
    if c != p || c == "." || c == ".." || c.starts_with("../") {
        return None;
    }
    Some(c)
}

/// Go's exchange clip: control and format characters as '?', at most n bytes.
pub fn clip(s: &str, n: usize) -> String {
    let mut out = String::new();
    for mut c in s.chars() {
        if gotext::is_control(c) || gotext::is_cf(c) {
            c = '?';
        }
        if out.len() + c.len_utf8() > n {
            break;
        }
        out.push(c);
    }
    out
}

fn beneath(dir: &OwnedFd, rel: &str, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat2(
        dir,
        rel,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
    )
}

impl Service {
    pub fn outbox(&self, guest: &str) -> String {
        sys::join(&[&self.root, guest])
    }

    fn open(&self, guest: &str) -> Result<OwnedFd, Refusal> {
        if !crate::manifest::name_ok(guest) {
            return Err(refuse(
                404,
                "not_found",
                "check the guest's name",
                format!("couldn't find a guest named {}", gotext::quote(guest)),
            ));
        }
        let dir = self.outbox(guest);
        let no_outbox =
            || refuse(404, "not_found", "turn on the guest's shared folder first", format!("{} has no outbox", gotext::quote(guest)));
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            _ => return Err(no_outbox()),
        }
        rustix::fs::open(&dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
            .map_err(|e| Refusal::new(Some(500), "internal", "", sys::go_path_error("openat", &dir, &e.into())))
    }

    /// What a guest left in its outbox. One folder after the other: a guest puts as many into each other as a path has room for, and
    /// none of them may take an open file or room on the stack while the next one is read (LIM-61).
    pub fn list(&self, guest: &str) -> Result<Listing, Refusal> {
        use rustix::fs::FileType;
        let root = self.open(guest)?;
        let mut out = Listing { guest: guest.to_string(), files: Vec::new(), unlisted: 0 };
        let mut n = 0usize;
        let mut folders = vec![String::new()];
        'all: while let Some(folder) = folders.pop() {
            let at = if folder.is_empty() { "." } else { &folder };
            let Ok((dfd, names)) = beneath(&root, at, OFlags::RDONLY | OFlags::DIRECTORY).and_then(|d| read_names(&d).map(|n| (d, n)))
            else {
                out.unlisted += 1;
                continue;
            };
            for name in names {
                n += 1;
                if n > MAX_WALK {
                    break 'all;
                }
                let p = if folder.is_empty() { name.clone() } else { format!("{folder}/{name}") };
                let st = rustix::fs::statat(&dfd, name.as_str(), rustix::fs::AtFlags::SYMLINK_NOFOLLOW);
                match st.map(|st| (FileType::from_raw_mode(st.st_mode), st)) {
                    Ok((FileType::Directory, _)) if safe_name(&p) => folders.push(p),
                    Ok((FileType::RegularFile, st)) if safe_name(&p) && out.files.len() < MAX_LISTED => {
                        out.files.push(File { path: p, size: st.st_size, modified: Time::from_unix(st.st_mtime, st.st_mtime_nsec as u32) })
                    }
                    _ => out.unlisted += 1,
                }
            }
        }
        out.files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn emit(&self, kind: &str, guest: &str, d: Detail) -> std::io::Result<()> {
        match &self.events {
            Some(e) => e.emit(kind, guest, d),
            None => Ok(()),
        }
    }

    /// The place of one more file for an account, to be held until the file has reached it.
    pub fn turn(&self, uid: Option<u32>) -> Result<Turn, Refusal> {
        let whose = format!("account {uid:?}");
        self.turns.begin(whose, MAX_OF_ACCOUNT).ok_or_else(|| busy(format!("your account is already taking out {MAX_OF_ACCOUNT} files")))
    }

    /// Copies one file out of the outbox, scans the copy, and returns it if ClamAV finds nothing. One at a time for each guest: nobody
    /// waits for another one's scan (LIM-61).
    pub fn take(&self, guest: &str, rel: &str, mut detail: Detail) -> Result<Taken, Refusal> {
        let Some(p) = clean_rel(rel) else {
            return Err(refuse(
                400,
                "bad_request",
                "use the path exactly as it's listed",
                "that isn't the name of a file in the outbox".into(),
            ));
        };
        let root = self.open(guest)?;
        let _turn = self
            .turns
            .begin(format!("guest {guest}"), 1)
            .ok_or_else(|| busy(format!("another file is already being taken out of {guest}'s outbox")))?;
        let src = beneath(&root, &p, OFlags::RDONLY | OFlags::NONBLOCK)
            .map_err(|_| refuse(404, "not_found", "list the outbox again", format!("couldn't find that file in {guest}'s outbox")))?;
        let mut src = std::fs::File::from(src);
        let md = src.metadata();
        if !md.as_ref().is_ok_and(|m| m.is_file()) {
            return Err(refuse(400, "not_a_file", "choose a file, not a folder or anything else", "that isn't a plain file".into()));
        }
        if md.map(|m| m.len() as i64).unwrap_or(0) > MAX_FILE_BYTES {
            return Err(refuse(
                413,
                "too_large",
                "split the file inside the guest",
                format!("the file is larger than {MAX_FILE_BYTES} bytes"),
            ));
        }
        let internal = |e: std::io::Error| Refusal::new(Some(500), "internal", "", sys::go_err(&e));
        for d in [&self.scratch, &self.held] {
            sys::mkdir_all(d, 0o700).map_err(internal)?;
        }
        let (mut tmp, tmp_path) = sys::create_temp(&self.scratch, "take-*").map_err(internal)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 << 10];
        let mut n: i64 = 0;
        let copied: std::io::Result<()> = (|| {
            let mut lim = (&mut src).take(MAX_FILE_BYTES as u64 + 1);
            loop {
                let k = lim.read(&mut buf)?;
                if k == 0 {
                    break;
                }
                tmp.write_all(&buf[..k])?;
                h.update(&buf[..k]);
                n += k as i64;
            }
            if n > MAX_FILE_BYTES {
                return Err(std::io::Error::other("the file got too large while it was being copied"));
            }
            Ok(())
        })();
        if let Err(e) = copied {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(refuse(500, "copy_failed", "try again", format!("couldn't copy the file: {}", sys::go_err(&e))));
        }
        let sum = sys::hex(&h.finalize());
        detail.insert("path".into(), clip(&p, 200));
        detail.insert("sha256".into(), sum.clone());
        detail.insert("size".into(), n.to_string());
        let scanned = match &self.scanner {
            None => Err("no virus scanner is set up".to_string()),
            Some(s) => s.scan(&tmp_path),
        };
        let (result, sig) = match scanned {
            Ok(x) => x,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                detail.insert("reason".into(), clip(&e, 200));
                let _ = self.emit(EVENT_FAIL, guest, detail);
                return Err(refuse(
                    503,
                    "scanner_unavailable",
                    "check that ClamAV works (clamscan --version) and has its database (freshclam downloads it), then try again",
                    "couldn't scan the file for viruses, so it stays in the outbox".into(),
                ));
            }
        };
        if result != CLEAN {
            let held = sys::join(&[&self.held, &sum]);
            drop(tmp);
            let _ = std::fs::rename(&tmp_path, &held);
            let _ = sys::chmod(&held, 0o400);
            let _ = rustix::fs::unlinkat(&root, p.as_str(), rustix::fs::AtFlags::empty());
            detail.insert("signature".into(), clip(&sig, 200));
            let _ = self.emit(EVENT_HELD, guest, detail);
            return Err(refuse(
                409,
                "infected",
                "you don't need to do anything",
                format!("a virus scan found something in the file ({}), so it was held back", clip(&sig, 120)),
            ));
        }
        detail.insert("scan".into(), CLEAN.into());
        if let Err(e) = self.emit(EVENT_FILE, guest, detail) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(Refusal::new(Some(500), "internal", "", format!("couldn't record the file in the audit log: {}", sys::go_err(&e))));
        }
        if let Err(e) = tmp.seek(std::io::SeekFrom::Start(0)) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(internal(e));
        }
        Ok(Taken { file: tmp, path: p, sha256: sum, size: n, tmp: tmp_path })
    }
}

/// The names in a folder, no more than are looked at.
fn read_names(dfd: &OwnedFd) -> rustix::io::Result<Vec<String>> {
    let dup = rustix::fs::openat(dfd, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
    let mut d = rustix::fs::Dir::read_from(&dup)?;
    let mut names = Vec::new();
    while let Some(e) = d.read() {
        let e = e?;
        let b = e.file_name().to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        names.push(gotext::lossy(b));
        if names.len() > MAX_WALK {
            break;
        }
    }
    names.sort();
    Ok(names)
}

/// clamdscan (the running clamd), else clamscan. Exit 0 clean, 1 a match, anything else an error.
pub struct ClamAV {
    /// how long both together may take: the file is the guest's, and whoever asked for it waits
    pub within: Duration,
}

impl Default for ClamAV {
    fn default() -> ClamAV {
        ClamAV { within: Duration::from_secs(10 * 60) }
    }
}

pub fn look_path(name: &str) -> Option<String> {
    let path = std::env::var("PATH").unwrap_or_default();
    for d in path.split(':') {
        let d = if d.is_empty() { "." } else { d };
        let p = format!("{d}/{name}");
        if let Ok(m) = std::fs::metadata(&p) {
            use std::os::unix::fs::PermissionsExt;
            if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                return Some(p);
            }
        }
    }
    None
}

impl Scanner for ClamAV {
    fn scan(&self, p: &str) -> Result<(String, String), String> {
        let ctx = Ctx::background().with_timeout(self.within);
        let mut last = String::new();
        for argv in [vec!["clamdscan", "--no-summary", "--fdpass", "--", p], vec!["clamscan", "--no-summary", "--", p]] {
            if look_path(argv[0]).is_none() {
                last = format!("exec: {}: executable file not found in $PATH", gotext::quote(argv[0]));
                continue;
            }
            match says(&ctx, &argv) {
                Ok(found) => return Ok(found),
                Err(why) => last = format!("{}: {why}", argv[0]),
            }
            if ctx.done() {
                break;
            }
        }
        if last.is_empty() {
            last = "couldn't find a ClamAV scanner".into();
        }
        Err(last)
    }
}

/// What one scanner says of the file it is given, or why it says nothing.
fn says(ctx: &Ctx, argv: &[&str]) -> Result<(String, String), String> {
    let failed = |e: std::io::Error| sys::go_err(&e);
    let mut child = sys::command(argv[0])
        .args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(failed)?;
    let said = engine::reads(child.stdout.take()).map_err(|e| {
        let _ = child.kill().and_then(|()| child.wait());
        failed(e)
    })?;
    let (st, killed) = engine::wait_ctx(ctx, &mut child).map_err(failed)?;
    if killed {
        return Err("the scan took too long".into());
    }
    let said = said.join().unwrap_or_default();
    if st.success() {
        return Ok((CLEAN.into(), String::new()));
    }
    if st.code() != Some(1) {
        return Err(format!("exit status {}", st.code().unwrap_or(-1)));
    }
    let mut sig = "unknown signature".to_string();
    for line in gotext::lossy(&said).trim().split('\n') {
        if let Some((_, s)) = line.strip_suffix(" FOUND").and_then(|l| l.split_once(": ")).filter(|(_, s)| !s.is_empty()) {
            sig = s.to_string();
        }
    }
    Ok((INFECTED.into(), sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LIM-61: the file is the guest's, and one that a scanner goes on with for ever is not waited for.
    #[test]
    fn a_scanner_that_does_not_end_is_ended() {
        assert_eq!(ClamAV::default().within, Duration::from_secs(600));
        let t = std::time::Instant::now();
        let ask = |ms: u64, sh: &str| says(&Ctx::background().with_timeout(Duration::from_millis(ms)), &["sh", "-c", sh]);
        assert_eq!(ask(300, "echo '/x: OK'; exec sleep 30"), Err("the scan took too long".into()));
        assert!(t.elapsed() < Duration::from_secs(15));
        assert_eq!(ask(20_000, "echo '/x: OK'"), Ok((CLEAN.into(), String::new())));
        assert_eq!(ask(20_000, "echo '/x: Eicar: Test FOUND'; exit 1"), Ok((INFECTED.into(), "Eicar: Test".into())));
        assert_eq!(ask(20_000, "echo '/x:  FOUND'; exit 1"), Ok((INFECTED.into(), "unknown signature".into())));
        assert_eq!(ask(20_000, "exit 2"), Err("exit status 2".into()));
    }

    /// LIM-61: a guest leaves as many files as it likes, in as many folders. So many are looked at, in all of them together.
    #[test]
    fn an_outbox_is_looked_at_up_to_its_limit() {
        let root = std::env::temp_dir().join(format!("limbo-many-{}", std::process::id())).to_str().unwrap().to_string();
        for (folder, i) in ["a", "b"].iter().flat_map(|f| (0..MAX_WALK * 3 / 5).map(move |i| (f, i))) {
            if i == 0 {
                std::fs::create_dir_all(format!("{root}/win/{folder}")).unwrap();
            }
            std::fs::File::create(format!("{root}/win/{folder}/{i}")).unwrap();
        }
        let s = Service {
            root: root.clone(),
            scratch: String::new(),
            held: String::new(),
            scanner: None,
            events: None,
            turns: Turns::default(),
        };
        let l = s.list("win").unwrap_or_else(|e| panic!("{}", e.message));
        // (the two folders count, too)
        assert_eq!((l.files.len(), l.unlisted as usize), (MAX_LISTED, MAX_WALK - 2 - MAX_LISTED));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
