//! `limbo harmless FILE` (LIM-75): a harmless copy of a stranger's PDF or document (LIM-81), beside it. A throwaway guest without a network, as `limbo view`'s,
//! draws the pages; only their pixels come out, and this side makes a new PDF of them (crate::harmless). This runs as the person. The
//! original is only read, and nothing is ever replaced. With `--text`, a second guest reads the pictures (cli/harmless/text.rs).

use super::commands::{Fail, Io};
use super::flags::{self, FlagSet};
use super::open;
use super::view::{self, Keys, News, Window, STOPPED};
use crate::harmless::text::Text;
use crate::harmless::{self, Pictures, DPI, PIXELS};
use crate::sys;
use crate::viewer::{self, Viewer};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{fstatvfs, openat, renameat_with, unlinkat, AtFlags, Mode, OFlags, RenameFlags, CWD};
use rustix::io::Errno;
use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, IsTerminal, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::process::{ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};
use text::Reading;

mod text;

const USAGE: &str =
    "usage: limbo harmless [--text] FILE   (makes a copy of a PDF or a document beside it, a PDF that has pictures of its pages, and with --text their words)";
/// A guest that sends nothing for that long is not waited for.
const SILENT: Duration = Duration::from_secs(60);
/// The same for its first word on a document: LibreOffice works as long as src/viewer/pages lets it, and says nothing.
const SILENT_AT_FIRST: Duration = Duration::from_secs(300);
/// For all pages to be drawn, and as much again for all to be read.
const TAKES: Duration = Duration::from_secs(30 * 60);
/// How long the guest's program may take to end once nothing more is read of it: how it ends says whether all went well.
const ENDS: Duration = Duration::from_secs(5);
/// What stays free on the disk that the copy is written to; on a small one, a tenth of it.
const SPARE: u64 = 1 << 30;
/// The copy's name is the original's with this.
const COPY: &str = "harmless copy";
const COPY_WITH_TEXT: &str = "harmless copy with text";
/// How long Limbo may take to remove the guest that drew the pages.
const GOES: Duration = Duration::from_secs(60);
/// How the guest's program ends when the file asks for a password, when it cannot be read, when a page cannot be drawn, and when
/// all went well and the document has tracked changes (src/viewer/pages).
const LOCKED: i32 = 3;
const UNREAD: i32 = 4;
const NOT_ALL: i32 = 5;
const CHANGES: i32 = 6;
const HELD: &str = "the guest was held as dangerous";
const HELD_READER: &str = "the guest that read it was held as dangerous";
/// (a service from before LIM-80 never says so)
const UNSAID: &str =
    "Limbo's service did not say that the guest that drew the pages is gone. After an update it has to be started anew: sudo \
     systemctl restart limbo";

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("harmless");
    fs.bool("text", false, "the copy's text can be searched: a second guest reads the pages");
    fs.bool("times", false, "print how long each step took");
    let mut stderr = vec![];
    let r = flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    let [file] = &pos[..] else { return Err(USAGE.into()) };
    if io.euid == 0 {
        return Err("harmless: run it as yourself, without sudo: the file is handed over by you, and the copy is yours".into());
    }
    let seen = std::io::stderr().is_terminal();
    let r = make(file, fs.is_true("text"), fs.is_true("times"), seen, io);
    match &r {
        Ok((path, made)) => {
            let what = made.said();
            if seen {
                let _ = writeln!(io.err, "It is ready, {what}.");
            } else {
                open::notify("The harmless copy is ready", &format!("{}: {what}.", sys::base(path)));
            }
            let _ = writeln!(io.out, "{path}");
        }
        Err(e) if !seen => open::notify("No harmless copy was made", e),
        Err(_) => {}
    }
    r.map(|_| ()).map_err(|e| Fail::Msg(format!("harmless: {e}")))
}

struct Made {
    pages: usize,
    /// The guest's program found fault with the file: not all of it may be on the pages.
    doubt: bool,
    /// The document has tracked changes, which are on the pages unless it is set to hide them.
    changes: bool,
    /// None: it was not asked for
    text: Option<Reading>,
}

impl Made {
    fn said(&self) -> String {
        let count = |n: usize| if n == 1 { "1 page".to_string() } else { format!("{n} pages") };
        let why = |r: &Reading| if r.why.is_empty() { String::new() } else { format!(": {}", r.why) };
        let rest = match &self.text {
            None => ", signatures and text that can be selected".into(),
            Some(r @ Reading { text: None, without: 0, .. }) => format!(", signatures and text: none was found{}", why(r)),
            Some(r @ Reading { text: None, .. }) => format!(", signatures and text, which could not be added{}", why(r)),
            Some(r) => {
                let without = if r.without == 0 { String::new() } else { format!(". {} could not be read{}", count(r.without), why(r)) };
                format!(" and signatures. Its text can be searched, and can be wrong: what counts is the picture{without}")
            }
        };
        let mut s = format!("{} as pictures, without links, forms{rest}", count(self.pages));
        if self.doubt {
            s.push_str(". There were errors, so something may be missing on a page: compare it with the original");
        }
        if self.changes {
            s.push_str(". The document has tracked changes, so there can be deleted text in the copy: look before you pass it on");
        }
        s
    }
}

fn make(file: &str, text: bool, times: bool, seen: bool, io: &mut Io) -> Result<(String, Made), String> {
    let began = Instant::now();
    let step = |io: &mut Io, what: &str| {
        if times {
            let _ = writeln!(io.err, "{:6} ms  {what}", began.elapsed().as_millis());
        }
    };
    let content = view::whole_file(file)?;
    let document = !is_pdf(&content);
    if document && !is_document(&content) {
        let file = crate::gotext::quote(file);
        return Err(format!("{file} is neither a PDF nor a document of Word, Excel, PowerPoint or LibreOffice, and a harmless copy can be made of nothing else"));
    }
    let rights = content.metadata().map_err(|e| sys::go_path_error("stat", file, &e))?.permissions().mode();
    let public = rights & 0o044 == 0o044;
    let name = view::plain_name(file);
    let viewer = Viewer::load(viewer::FILE)?;
    let viewer = viewer.ok_or("the image that the pages are drawn in is not there yet. Make it once with: limbo viewer setup")?;
    if !viewer.makes_copies() {
        return Err(
            "the image is from before there were harmless copies, and is made anew within a day. At once: sudo limbo viewer renew".into()
        );
    }
    if document && !viewer.copies_documents() {
        return Err(
            "the image is from before there were copies of documents, and is made anew within a day. At once: sudo limbo viewer renew"
                .into(),
        );
    }
    if text && !viewer.reads_text() {
        return Err(
            "the image is from before copies could have text, and is made anew within a day. At once: sudo limbo viewer renew".into()
        );
    }
    let (tell, news) = mpsc::channel();
    view::signals().pass_on(tell.clone());
    // (cut from the path as it is: `link/..` is not where its text says)
    let folder = &file[..file.rfind('/').map_or(0, |i| i + 1)];
    // (made before the guest is, so that nobody waits for a copy that has no place)
    let part = Part::new(if folder.is_empty() { "." } else { folder })?;
    let runtime = (io.env)("XDG_RUNTIME_DIR");
    let keys = Keys::new(&runtime)?;
    if seen {
        let _ = writeln!(io.err, "A harmless copy of {name} is being made. Its pages are drawn in a throwaway guest.");
    } else {
        open::notify(&format!("A harmless copy of {name} is being made"), "Its pages are drawn in a throwaway guest.");
    }
    let (at, guest) = view::with_file(content, &name, &keys, false, &tell, &news, &mut |what| step(io, what))?;
    let mut ssh = Command::new("ssh");
    ssh.args(keys.ssh(&at)).arg(format!("{} {DPI} {PIXELS} \"$HOME/\"{}", viewer::PAGES, view::quoted(&name)));
    ssh.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ssh = Window::start(ssh)?;
    let stop = AtomicBool::new(false);
    let mut from = Timed {
        out: ssh.output().ok_or("ssh has no output")?,
        by: Instant::now() + TAKES,
        silent: if document { SILENT_AT_FIRST } else { SILENT },
        stop: &stop,
    };
    let mut heard = Heard::default();
    let (end, copied) = std::thread::scope(|s| {
        let (part, tell, stop) = (&part, tell.clone(), &stop);
        let (over, ended) = mpsc::channel::<()>();
        let copied = s.spawn(move || {
            let r = part.copy(&mut from, stop);
            if ended.recv_timeout(ENDS) == Err(RecvTimeoutError::Timeout) {
                let _ = tell.send(News::Useless);
            }
            r
        });
        let end = ssh.wait(&news, None, &mut |what| heard.goes_on(what));
        drop(over);
        heard.stopped |= matches!(end, Ok(None)) && !heard.dangerous && !heard.useless;
        let end = end.map(|end| end.map(|end| (end.code(), ssh.errors())));
        // (whatever still runs of it ends here, and with it what is read)
        drop(ssh);
        // the last page may still be packed, or written to a slow disk
        while !copied.is_finished() {
            heard.all(&news);
            stop.store(heard.stopped || heard.dangerous || end.is_err(), Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(25));
        }
        heard.all(&news);
        (end, copied.join().unwrap_or_else(|_| Err("the copy could not be made".into())))
    });
    let (pictures, doubt, changes) = judge(end, copied, &heard)?;
    step(io, "the pages are there");
    let pages = pictures.pages.len();
    let text = if text {
        // (the second guest starts when the first one is gone)
        drop((guest, keys));
        let r = match heard.waits_until_gone(&news) {
            false if heard.gone => Err(UNSAID.into()),
            false if !heard.stopped => Err("the guest that drew the pages did not go".into()),
            false => Err(STOPPED.into()),
            true => Keys::new(&runtime).and_then(|keys| {
                heard = Heard::default();
                let (at, _guest) = view::started(&keys, false, &tell, &news, &mut |what| step(io, what))?;
                let ssh = [vec!["ssh".into()], keys.ssh(&at)].concat();
                Ok(text::read(&ssh, &part.file, &pictures, &news, &mut heard))
            }),
        };
        heard.all(&news);
        // (whatever becomes of the text, the pictures are whole)
        match r {
            _ if heard.stopped => return Err(STOPPED.into()),
            Err(e) if e == STOPPED => return Err(e),
            Err(e) => Some(Reading::none(e, pages)),
            Ok(_) if heard.dangerous => Some(Reading::none(HELD_READER.into(), pages)),
            Ok(r) => {
                step(io, "the text is there");
                Some(r)
            }
        }
    } else {
        None
    };
    let mut text = text;
    if let Some(Err(e)) = text.as_ref().and_then(|r| r.text.as_ref()).map(|words| part.finish(&pictures, Some(words))) {
        // (the disk may have room for the pictures alone)
        text = Some(Reading::none(e.trim_start_matches(UNWRITTEN).into(), pages));
    }
    let words = text.as_ref().and_then(|r| r.text.as_ref());
    if words.is_none() {
        part.finish(&pictures, None)?;
    }
    // (a slow disk takes its time)
    heard.all(&news);
    if heard.stopped {
        return Err(STOPPED.into());
    }
    let kind = if words.is_some() { COPY_WITH_TEXT } else { COPY };
    let copy = part.place(&stem(&view::whole_name(file)), kind, public)?;
    Ok((format!("{folder}{copy}"), Made { pages, doubt, changes, text }))
}

/// What was heard of a guest while it worked.
#[derive(Default)]
struct Heard {
    stopped: bool,
    dangerous: bool,
    useless: bool,
    /// the service has taken the guest down
    down: bool,
    /// the service's connection is closed
    gone: bool,
}

impl Heard {
    /// No: it takes too long, or the person does not want to wait. (Also until the connection is closed: that would be taken for the
    /// next guest's else)
    fn waits_until_gone(&mut self, news: &mpsc::Receiver<News>) -> bool {
        let by = Instant::now() + GOES;
        while !self.gone && !self.stopped {
            match news.recv_timeout(by.saturating_duration_since(Instant::now())) {
                Ok(what) => self.goes_on(what),
                Err(_) => return false,
            };
        }
        self.down && !self.stopped
    }

    fn all(&mut self, news: &mpsc::Receiver<News>) {
        for what in news.try_iter() {
            self.goes_on(what);
        }
    }

    fn goes_on(&mut self, what: News) -> bool {
        match what {
            News::Stop => self.stopped = true,
            News::Held(level) => self.dangerous |= !level.is_empty(),
            News::Useless => self.useless = true,
            News::Down => self.down = true,
            News::Gone => self.gone = true,
            _ => {}
        }
        !(self.stopped || self.dangerous || self.useless)
    }
}

/// How the guest's program ended, and what it said; None: it did not.
type End = Option<(Option<i32>, String)>;

/// The pages, whether the file may have more than they show, and whether it has tracked changes; or why there is no copy.
fn judge<P>(end: Result<End, String>, copied: Result<P, String>, heard: &Heard) -> Result<(P, bool, bool), String> {
    if heard.dangerous || heard.stopped {
        return Err(if heard.dangerous { HELD } else { STOPPED }.into());
    }
    let Some((code, said)) = end? else {
        return copied.and_then(|_| Err("the guest's program did not end".into()));
    };
    let doubt = !said.is_empty();
    let said = if doubt { said } else { "it said nothing".into() };
    match (code, copied) {
        (Some(LOCKED), _) => Err("the file asks for a password. Open it with limbo view, which shows it without a copy".into()),
        (Some(UNREAD), _) => Err(format!("the guest could not read the file: {said}")),
        (Some(NOT_ALL), _) => Err(format!("the guest cannot draw every page: {said}")),
        (Some(255), _) => Err(format!("the connection to the guest broke: {said}")),
        (_, Err(e)) => Err(e),
        (Some(code @ (0 | CHANGES)), Ok(pages)) => Ok((pages, doubt, code == CHANGES)),
        (_, Ok(_)) => Err(format!("the guest's program failed: {said}")),
    }
}

/// As PDF readers look for it: near the start.
fn is_pdf(f: &File) -> bool {
    let mut b = [0u8; 1024];
    let n = f.read_at(&mut b, 0).unwrap_or(0);
    b[..n].windows(5).any(|w| w == b"%PDF-")
}

/// Whether it begins as documents do: a ZIP or an OLE file, or RTF. What it is, the guest finds out.
fn is_document(f: &File) -> bool {
    let mut b = [0u8; 8];
    let n = f.read_at(&mut b, 0).unwrap_or(0);
    [&b"PK\x03\x04"[..], b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"{\\rtf"].iter().any(|start| b[..n].starts_with(start))
}

/// How the names of the files end that a copy can be made of.
const ENDINGS: [&str; 15] = ["pdf", "doc", "docx", "docm", "rtf", "odt", "xls", "xlsx", "xlsm", "ods", "ppt", "pptx", "pptm", "odp", "odg"];

/// The original's name without its end, with room for what comes behind it.
fn stem(name: &str) -> String {
    let known = |end: &str| ENDINGS.iter().any(|e| end.eq_ignore_ascii_case(e));
    let stem = name.rsplit_once('.').filter(|(_, end)| known(end)).map_or(name, |(stem, _)| stem);
    // ('?' stands for what a name should not have, and is itself no name's on a USB stick)
    let mut stem = stem.replace('?', "_");
    while stem.len() > 200 {
        stem.pop();
    }
    if stem.is_empty() {
        "file".into()
    } else {
        stem
    }
}

/// The guest's output, which is not waited for without end.
struct Timed<'a> {
    out: ChildStdout,
    by: Instant,
    silent: Duration,
    stop: &'a AtomicBool,
}

impl Read for Timed<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let late = |w: String| Err(std::io::Error::other(w));
        let quiet = Instant::now() + self.silent;
        loop {
            let left = self.by.min(quiet).saturating_duration_since(Instant::now());
            // (the first of these also for one that never pauses)
            if self.by <= Instant::now() {
                return late(format!("they took longer than {} minutes", TAKES.as_secs() / 60));
            } else if left.is_zero() {
                let why = format!("the guest sent nothing for {} seconds", self.silent.as_secs());
                return Err(std::io::Error::new(ErrorKind::TimedOut, why));
            } else if self.stop.load(Ordering::Relaxed) {
                return late(STOPPED.into());
            }
            let limit = Timespec { tv_sec: 0, tv_nsec: left.min(Duration::from_millis(100)).as_nanos() as i64 };
            if poll(&mut [PollFd::new(&self.out, PollFlags::IN)], Some(&limit))? > 0 {
                self.silent = self.silent.min(SILENT);
                return self.out.read(b);
            }
        }
    }
}

/// The copy while it is written: hidden, for the person alone, and gone unless it is given its name.
struct Part {
    dir: OwnedFd,
    name: String,
    file: File,
}

impl Part {
    fn new(path: &str) -> Result<Part, String> {
        let failed = |e: Errno| {
            let why = sys::go_err(&e.into());
            format!(
                "the copy goes beside the original, and nothing can be written there ({why}). Copy the file into a folder of yours first"
            )
        };
        let dir = openat(CWD, path, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(failed)?;
        let hidden = || format!(".limbo-{}.part", sys::rand_hex(8));
        let (first, name) = (hidden(), hidden());
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = File::from(openat(&dir, &first, flags, Mode::RUSR | Mode::WUSR).map_err(failed)?);
        // Some network folders cannot give a name without replacing what has it, and that would come out only at the end. (The byte is the
        // copy's first one: rclone brings a file back that was deleted before anything was written to it.)
        let named = file
            .write_all_at(b"%", 0)
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))
            .and_then(|()| rename(&dir, &first, &name));
        if let Err(e) = named {
            drop(file);
            let _ = unlinkat(&dir, &*first, AtFlags::empty());
            return Err(failed(e));
        }
        let _ = unlinkat(&dir, &*first, AtFlags::empty());
        Ok(Part { dir, name, file })
    }

    /// Writes the pictures.
    fn copy(&self, from: &mut dyn Read, stop: &AtomicBool) -> Result<Pictures, String> {
        let mut to = BufWriter::new(&self.file);
        let room = |more: u64| {
            let disk = fstatvfs(&self.file).map_err(|e| sys::go_err(&e.into()))?;
            if disk.f_bavail * disk.f_frsize < more + SPARE.min(disk.f_blocks * disk.f_frsize / 10) {
                Err("the disk that the copy goes to is nearly full".to_string())
            } else {
                Ok(())
            }
        };
        let pictures = harmless::copy(&mut BufReader::with_capacity(1 << 20, from), &mut to, &room, stop)?;
        // (a disk tells of its fault only once, and later it would be taken for the text's)
        to.flush().and_then(|()| self.file.sync_all()).map_err(unwritten)?;
        Ok(pictures)
    }

    /// Writes the rest behind the pictures, in place of what may be there.
    fn finish(&self, pictures: &Pictures, text: Option<&Text>) -> Result<(), String> {
        self.file.set_len(pictures.at).and_then(|()| (&self.file).seek(SeekFrom::Start(pictures.at))).map_err(unwritten)?;
        let mut to = BufWriter::new(&self.file);
        pictures.end(&mut to, text)?;
        to.flush().and_then(|()| self.file.sync_all()).map_err(unwritten)
    }

    /// Gives the whole copy its name, one that nothing has yet. Others may read it only when everybody may read the
    /// original (`public`): whom a group or an access list lets in is not looked at.
    fn place(self, stem: &str, kind: &str, public: bool) -> Result<String, String> {
        // (a file system without rights of its own refuses, and has none to give)
        let _ = self.file.set_permissions(std::fs::Permissions::from_mode(if public { 0o666 & !umask() } else { 0o600 }));
        for n in 1..1000 {
            let name = if n == 1 { format!("{stem} ({kind}).pdf") } else { format!("{stem} ({kind} {n}).pdf") };
            match rename(&self.dir, &self.name, &name) {
                Ok(()) => return Ok(name),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(format!("the copy could not be named {name}: {}", sys::go_err(&e.into()))),
            }
        }
        Err("there are a thousand copies already".into())
    }
}

const UNWRITTEN: &str = "the copy could not be written: ";

fn unwritten(e: std::io::Error) -> String {
    format!("{UNWRITTEN}{}", sys::go_err(&e))
}

/// Another name in the same folder, never one that something has. (After the second way the first name is still there.)
fn rename(dir: &OwnedFd, from: &str, to: &str) -> Result<(), Errno> {
    match renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE) {
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => link(dir, from, to),
        r => r,
    }
}

fn link(dir: &OwnedFd, from: &str, to: &str) -> Result<(), Errno> {
    rustix::fs::linkat(dir, from, dir, to, AtFlags::empty())
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = unlinkat(&self.dir, &*self.name, AtFlags::empty());
    }
}

/// What the person's new files are not allowed.
fn umask() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mask = status.lines().find_map(|l| l.strip_prefix("Umask:"));
    mask.and_then(|m| u32::from_str_radix(m.trim(), 8).ok()).unwrap_or(0o077)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(String);

    impl Folder {
        fn new() -> Folder {
            let dir = std::env::temp_dir().join(format!("limbo-harmless-{}-{}", std::process::id(), sys::rand_hex(6)));
            std::fs::create_dir(&dir).unwrap();
            Folder(dir.to_str().unwrap().into())
        }
        fn names(&self) -> Vec<String> {
            sys::read_dir_sorted(&self.0).unwrap().into_iter().map(|(n, _)| n).collect()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    static GO: AtomicBool = AtomicBool::new(false);
    const ONE: &[u8] = b"pages 1\nP6\n1 1\n255\nabc";

    #[test]
    fn the_copy_has_its_name_only_when_it_is_whole_and_replaces_nothing() {
        let dir = Folder::new();
        let mode = |n: &str| std::fs::metadata(format!("{}/{n}", dir.0)).unwrap().permissions().mode() & 0o777;
        std::fs::write(format!("{}/a (harmless copy).pdf", dir.0), "mine").unwrap();
        std::os::unix::fs::symlink("/nowhere", format!("{}/a (harmless copy 2).pdf", dir.0)).unwrap();
        let part = Part::new(&dir.0).unwrap();
        let hidden = part.name.clone();
        assert!(hidden.starts_with('.') && mode(&hidden) == 0o600);
        let pictures = part.copy(&mut &ONE[..], &GO).unwrap();
        // (what the second guest reads is what the copy has)
        assert_eq!(pictures.pages[0].read(&part.file).unwrap(), b"abc");
        // what is written behind the pictures replaces what is there already
        part.finish(&pictures, None).unwrap();
        let whole = |p: &Part| std::fs::read(format!("{}/{}", dir.0, p.name)).unwrap();
        let once = whole(&part);
        (&part.file).write_all(&[7; 5000]).unwrap();
        part.finish(&pictures, None).unwrap();
        assert_eq!(whole(&part), once);
        assert_eq!(part.place("a", COPY, true).unwrap(), "a (harmless copy 3).pdf");
        assert_eq!(dir.names(), ["a (harmless copy 2).pdf", "a (harmless copy 3).pdf", "a (harmless copy).pdf"]);
        assert_eq!(std::fs::read_to_string(format!("{}/a (harmless copy).pdf", dir.0)).unwrap(), "mine");
        assert_eq!(mode("a (harmless copy 3).pdf"), 0o666 & !umask());
        assert!(std::fs::read(format!("{}/a (harmless copy 3).pdf", dir.0)).unwrap().starts_with(b"%PDF-"));
        // a private one stays private
        let part = Part::new(&dir.0).unwrap();
        // (the way for a folder that cannot rename without replacing)
        assert_eq!(link(&part.dir, &part.name, "a (harmless copy).pdf"), Err(Errno::EXIST));
        assert_eq!(link(&part.dir, &part.name, "b"), Ok(()));
        assert_eq!(part.place("a", COPY, false).unwrap(), "a (harmless copy 4).pdf");
        assert_eq!(mode("a (harmless copy 4).pdf"), 0o600);
        for n in ["b", "a (harmless copy 4).pdf"] {
            std::fs::remove_file(format!("{}/{n}", dir.0)).unwrap();
        }
        // one that is not whole leaves nothing
        let part = Part::new(&dir.0).unwrap();
        assert!(part.copy(&mut &ONE[..ONE.len() - 1], &GO).unwrap_err().contains("cut short"));
        assert_eq!(dir.names().len(), 4);
        drop(part);
        assert_eq!(dir.names().len(), 3);
        assert!(Part::new(&format!("{}/none", dir.0)).err().unwrap().contains("nothing can be written there (no such file"));
    }

    #[test]
    fn the_copy_is_called_after_the_original() {
        for (name, want) in [
            ("Rechnung 12.pdf", "Rechnung 12"),
            ("A.PDF", "A"),
            (".pdf", "file"),
            ("scan", "scan"),
            ("a.pdf.exe", "a.pdf.exe"),
            ("Letter.DOCX", "Letter"),
            ("v1.2 table.ods", "v1.2 table"),
            ("v1.2", "v1.2"),
            ("ä.pdf", "ä"),
            ("€€", "€€"),
            ("a?[2Jb?fdp.pdf", "a_[2Jb_fdp"),
        ] {
            assert_eq!(stem(name), want, "{name}");
        }
        let long = stem(&format!("{}.pdf", "€".repeat(80)));
        assert!(long.len() <= 200 && long.chars().all(|c| c == '€'));
    }

    #[test]
    fn why_there_is_no_copy() {
        let end = |code: i32| Ok(Some((Some(code), "SAID".to_string())));
        let quiet = |code: i32| Ok(Some((Some(code), String::new())));
        let no = || Err::<u32, _>("NOT READ".to_string());
        let heard = Heard::default();
        assert_eq!(judge(end(0), Ok(3), &heard), Ok((3, true, false)));
        assert_eq!(judge(quiet(0), Ok(3), &heard), Ok((3, false, false)));
        assert_eq!(judge(quiet(CHANGES), Ok(3), &heard), Ok((3, false, true)));
        assert!(judge(quiet(CHANGES), no(), &heard).is_err());
        for (end, copied, why) in [
            (end(LOCKED), no(), "asks for a password"),
            (end(UNREAD), no(), "could not read the file: SAID"),
            (end(NOT_ALL), no(), "cannot draw every page: SAID"),
            (end(255), no(), "connection to the guest broke: SAID"),
            (quiet(255), no(), "connection to the guest broke: it said nothing"),
            // (every page came, but the program says that something failed)
            (end(1), Ok(3), "program failed: SAID"),
            (end(0), no(), "NOT READ"),
            (Ok(None), no(), "NOT READ"),
            (Ok(None), Ok(3), "did not end"),
            (Err("GONE".into()), Ok(3), "GONE"),
        ] {
            let said = judge(end, copied, &heard).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
        // a whole copy too, when the person or Limbo ends it before it has its name
        for (what, why) in [(News::Stop, STOPPED), (News::Held("freeze".into()), HELD)] {
            let mut heard = Heard::default();
            assert!(!heard.goes_on(what));
            assert_eq!(judge(quiet(0), Ok(3), &heard).unwrap_err(), why);
        }
        assert!(Heard::default().goes_on(News::Held(String::new())));
    }

    #[test]
    fn the_second_guest_starts_only_when_the_first_is_said_to_be_gone() {
        for (what, want) in [
            (vec![News::Held(String::new()), News::Down, News::Gone], true),
            // (the service gave up, or ended itself)
            (vec![News::Gone, News::Down], false),
            (vec![News::Stop, News::Down], false),
            (vec![News::Down], false),
            (vec![], false),
        ] {
            let (tell, news) = mpsc::channel();
            what.into_iter().for_each(|n| tell.send(n).unwrap());
            drop(tell);
            assert_eq!(Heard::default().waits_until_gone(&news), want);
            assert!(!want || news.try_recv().is_err());
        }
    }

    #[test]
    fn what_is_said_of_a_copy() {
        let said = |text: Option<Reading>| Made { pages: 3, doubt: false, changes: false, text }.said();
        let some = || Some(Text::new(3));
        for (text, want) in [
            (None, "3 pages as pictures, without links, forms, signatures and text that can be selected"),
            (Some(Reading::none("WHY".into(), 3)), "3 pages as pictures, without links, forms, signatures and text, which could not be added: WHY"),
            (Some(Reading::none(String::new(), 0)), "3 pages as pictures, without links, forms, signatures and text: none was found"),
            (
                Some(Reading { text: some(), without: 0, why: String::new() }),
                "3 pages as pictures, without links, forms and signatures. Its text can be searched, and can be wrong: what counts is the picture",
            ),
        ] {
            assert_eq!(said(text), want);
        }
        assert!(said(Some(Reading { text: some(), without: 1, why: "WHY".into() })).ends_with("picture. 1 page could not be read: WHY"));
        let both = Made { pages: 1, doubt: true, changes: true, text: None }.said();
        assert!(both.contains(". There were errors, ") && both.ends_with("look before you pass it on"), "{both}");
    }

    #[test]
    fn only_a_pdf_and_documents_are_drawn() {
        let dir = Folder::new();
        for (text, want) in [
            (&b"%PDF-1.7\n"[..], (true, false)),
            (b"junk\n%PDF-1.4", (true, false)),
            (b"PK\x03\x04 and more", (false, true)),
            (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", (false, true)),
            (b"{\\rtf1", (false, true)),
            (b"\xd0\xcf\x11", (false, false)),
            (b"a text", (false, false)),
            (b"", (false, false)),
        ] {
            let path = format!("{}/x", dir.0);
            std::fs::write(&path, text).unwrap();
            let f = File::open(&path).unwrap();
            assert_eq!((is_pdf(&f), is_document(&f)), want, "{text:?}");
        }
    }

    #[test]
    fn a_guest_is_not_waited_for_without_end() {
        let short = Duration::from_millis(200);
        for (all, silent, does, why) in [
            (short, SILENT, "exec sleep 60", "took longer than"),
            (short, SILENT, "printf 'pages 1\\nP6\\n8000 8000\\n255\\n'; while :; do printf x; done", "took longer than"),
            (SILENT, short, "exec sleep 60", "sent nothing for"),
        ] {
            let mut c = Command::new("sh").args(["-c", does]).stdout(Stdio::piped()).spawn().unwrap();
            let mut from = Timed { out: c.stdout.take().unwrap(), by: Instant::now() + all, silent, stop: &GO };
            let dir = Folder::new();
            let said = Part::new(&dir.0).unwrap().copy(&mut from, &GO).unwrap_err();
            let _ = c.kill().and_then(|()| c.wait());
            assert!(said.contains(why), "{said}");
        }
    }

    #[test]
    fn only_the_first_word_may_take_longer() {
        let mut c = Command::new("sh").args(["-c", "printf x; exec sleep 60"]).stdout(Stdio::piped()).spawn().unwrap();
        let mut from = Timed { out: c.stdout.take().unwrap(), by: Instant::now() + TAKES, silent: SILENT_AT_FIRST, stop: &GO };
        let n = from.read(&mut [0; 9]).unwrap();
        let _ = c.kill().and_then(|()| c.wait());
        assert_eq!((n, from.silent), (1, SILENT));
    }

    /// The guest's program, with stand-ins for what draws.
    #[test]
    fn what_the_guests_program_says() {
        let dir = Folder::new();
        let bin = |name: &str, text: &str| {
            let path = format!("{}/{name}", dir.0);
            std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let run = || {
            let mut c = Command::new("sh");
            c.args([concat!(env!("CARGO_MANIFEST_DIR"), "/src/viewer/pages"), "150", "1000000", "/a b.pdf"]);
            let o = c.env("HOME", &dir.0).env("PATH", format!("{}:{}", dir.0, std::env::var("PATH").unwrap())).output().unwrap();
            (o.status.code(), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
        };
        let info = |rest: &str| {
            let head = "[ \"$*\" = '-f 1 -l 1000000 /a b.pdf' ] || exit 9; echo 'Title:  x'; echo 'Pages:           2'";
            bin("pdfinfo", &format!("{head}; echo 'Page    1 size:  400 x 500 pts'; {rest}"));
        };
        bin("head", "echo %PDF-1.7");
        bin("pdftoppm", "echo \"$*\"; echo 'Syntax Warning: odd' >&2");
        info("echo 'Page    2 size:  240 x 480 pts'");
        assert_eq!(run(), (Some(0), "pages 2\n-r 150 -cropbox /a b.pdf\n".into(), String::new()));
        bin("pdftoppm", "echo 'Syntax Error: no font' >&2; exit 1");
        assert_eq!(run(), (Some(1), "pages 2\n".into(), "Syntax Error: no font\n".into()));
        info("echo 'Page    2 size:  0 x 0 pts'");
        assert_eq!(run(), (Some(NOT_ALL), String::new(), "page 2 is missing\n".into()));
        info("echo 'Page    2 size:  480.5 x 480.2 pts'");
        assert_eq!(run(), (Some(NOT_ALL), String::new(), "page 2 is too large\n".into()));
        bin("pdfinfo", "echo 'Command Line Error: Incorrect password' >&2; exit 1");
        assert_eq!(run().0, Some(LOCKED));
        bin("pdfinfo", "echo 'Syntax Error: no trailer' >&2; exit 1");
        assert_eq!(run(), (Some(UNREAD), String::new(), "Syntax Error: no trailer\n".into()));
    }

    /// The same of a document, with stand-ins for LibreOffice too.
    #[test]
    fn what_the_guests_program_says_of_a_document() {
        let dir = Folder::new();
        let bin = |name: &str, text: &str| {
            let path = format!("{}/{name}", dir.0);
            std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let file = format!("{}/a b", dir.0);
        let run = |kind: &str, content: &[u8]| {
            std::fs::write(&file, content).unwrap();
            bin("file", &format!("echo '{kind}'"));
            let mut c = Command::new("sh");
            c.args([concat!(env!("CARGO_MANIFEST_DIR"), "/src/viewer/pages"), "150", "1000000", &file]);
            let o = c.env("HOME", &dir.0).env("PATH", format!("{}:{}", dir.0, std::env::var("PATH").unwrap())).output().unwrap();
            (o.status.code(), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
        };
        // (it is asked for "--convert-to KIND --outdir DIR FILE" last)
        let office = |fodt: &str, pdf: &str| {
            let to = "while [ $# -gt 5 ]; do shift; done; [ \"$1$3\" = --convert-to--outdir ] || exit 9; mkdir -p \"$4\"";
            bin("soffice", &format!("{to}; case $2 in fodt) {fodt} ;; pdf) {pdf} ;; esac"));
        };
        bin("pdfinfo", "echo 'Pages: 1'; echo 'Page    1 size:  400 x 500 pts'");
        bin("pdftoppm", "cat \"$4\"");
        bin("unzip", "echo '<manifest:encryption-data>'");
        let (word, sheet) = ("application/msword", "application/vnd.oasis.opendocument.spreadsheet");
        let (old, zip) = (b"\xd0\xcf\x11\xe0", b"PK\x03\x04");
        let drawn = "pages 1\nTHE PDF\n";

        office("echo '<text:changed-region x>' > \"$4/a.fodt\"", "echo THE PDF > \"$4/a.pdf\"");
        assert_eq!(run(word, old), (Some(CHANGES), drawn.into(), String::new()));
        // (a table is not asked for changes)
        assert_eq!(run(sheet, zip), (Some(0), drawn.into(), String::new()));
        // what cannot be asked for them is drawn all the same
        office("exit 1", "echo THE PDF > \"$4/a.pdf\"");
        assert_eq!(run(word, old), (Some(0), drawn.into(), String::new()));
        // a part of a PDF is none
        office("exit 1", "echo THE PDF > \"$4/a.pdf\"; exit 1");
        let (code, out, said) = run(word, old);
        assert!(code == Some(UNREAD) && out.is_empty() && said.contains("damaged, or asks for a password"), "{said}");
        office("exit 1", "exit 0");
        assert_eq!(run(word, old).0, Some(UNREAD));
        office("exit 1", "kill -9 $$");
        let (code, _, said) = run(word, old);
        assert!(code == Some(UNREAD) && said.contains("too long for it, or too much memory"), "{said}");
        // only what cannot be opened asks for a password (one macro of it may have one)
        office("exit 1", "exit 1");
        assert_eq!((run("application/encrypted", old).0, run(sheet, zip).0), (Some(LOCKED), Some(LOCKED)));
        // none of these gets as far as LibreOffice
        office("exit 1", "echo THE PDF > \"$4/a.pdf\"");
        for kind in ["application/java-archive", "application/octet-stream"] {
            assert!(run(kind, old).2.contains("no document that LibreOffice opens"));
        }
        assert_eq!(run("application/octet-stream", zip).0, Some(0));
        bin("unzip", "[ $1 != -tqq ] || exit 3");
        assert_eq!(run(sheet, zip), (Some(UNREAD), String::new(), "it is damaged\n".into()));
        // a table that asks for it is calculated anew
        let set = format!("{}/.config/libreoffice/4/user/registrymodifications.xcu", dir.0);
        assert!(!std::path::Path::new(&set).exists());
        bin("unzip", "echo '<calcPr calcId=\"1\" fullCalcOnLoad=\"1\"/>'");
        assert_eq!(run(sheet, zip).0, Some(0));
        assert!(std::fs::read_to_string(&set).unwrap().contains("OOXMLRecalcMode"));
        // (but a PDF is one, whatever `file` calls it)
        assert_eq!(run(word, b"%PDF-1.7"), (Some(0), "pages 1\n%PDF-1.7".into(), String::new()));
    }
}
