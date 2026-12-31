//! `limbo harmless FILE` (LIM-75): a harmless copy of a stranger's PDF, beside it. A throwaway guest without a network, as `limbo view`'s,
//! draws the pages; only their pixels come out, and this side makes a new PDF of them (crate::harmless). This runs as the person. The
//! original is only read, and nothing is ever replaced.

use super::commands::{Fail, Io};
use super::flags::{self, FlagSet};
use super::open;
use super::view::{self, Keys, News, Window, STOPPED};
use crate::harmless::{self, DPI, PIXELS};
use crate::sys;
use crate::viewer::{self, Viewer};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{fstatvfs, openat, renameat_with, unlinkat, AtFlags, Mode, OFlags, RenameFlags, CWD};
use rustix::io::Errno;
use std::fs::File;
use std::io::{BufReader, BufWriter, IsTerminal, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::process::{ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: limbo harmless FILE   (makes a copy of a PDF beside it that has pictures of its pages and nothing else)";
/// A guest that sends nothing for that long is not waited for.
const SILENT: Duration = Duration::from_secs(60);
const TAKES: Duration = Duration::from_secs(30 * 60);
/// How long the guest's program may take to end once nothing more is read of it: how it ends says whether all went well.
const ENDS: Duration = Duration::from_secs(5);
/// What stays free on the disk that the copy is written to; on a small one, a tenth of it.
const SPARE: u64 = 1 << 30;
/// The copy's name is the original's with this.
const COPY: &str = "harmless copy";
/// How the guest's program ends when the PDF asks for a password, when it cannot be read, and when a page cannot be drawn (src/viewer/pages).
const LOCKED: i32 = 3;
const UNREAD: i32 = 4;
const NOT_ALL: i32 = 5;
const HELD: &str = "the guest was held as dangerous";

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("harmless");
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
    let r = make(file, fs.is_true("times"), seen, io);
    match &r {
        Ok((path, Made { pages, doubt })) => {
            let pages = if *pages == 1 { "1 page".to_string() } else { format!("{pages} pages") };
            let compare =
                if *doubt { ". The PDF has errors, so something may be missing on a page: compare it with the original" } else { "" };
            let what = format!("{pages} as pictures, without links, forms, signatures and text that can be selected{compare}");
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

#[derive(Debug, PartialEq)]
struct Made {
    pages: u32,
    /// The guest's program found fault with the PDF: not all of it may be on the pages.
    doubt: bool,
}

fn make(file: &str, times: bool, seen: bool, io: &mut Io) -> Result<(String, Made), String> {
    let began = Instant::now();
    let step = |io: &mut Io, what: &str| {
        if times {
            let _ = writeln!(io.err, "{:6} ms  {what}", began.elapsed().as_millis());
        }
    };
    let content = view::whole_file(file)?;
    if !is_pdf(&content) {
        return Err(format!("{} is not a PDF, and a harmless copy can be made of nothing else yet", crate::gotext::quote(file)));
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
    let (tell, news) = mpsc::channel();
    view::signals().pass_on(tell.clone());
    // (cut from the path as it is: `link/..` is not where its text says)
    let folder = &file[..file.rfind('/').map_or(0, |i| i + 1)];
    // (made before the guest is, so that nobody waits for a copy that has no place)
    let part = Part::new(if folder.is_empty() { "." } else { folder })?;
    let keys = Keys::new(&(io.env)("XDG_RUNTIME_DIR"))?;
    if seen {
        let _ = writeln!(io.err, "A harmless copy of {name} is being made. Its pages are drawn in a throwaway guest.");
    } else {
        open::notify(&format!("A harmless copy of {name} is being made"), "Its pages are drawn in a throwaway guest.");
    }
    let (at, _guest) = view::with_file(content, &name, &keys, false, &tell, &news, &mut |what| step(io, what))?;
    let mut ssh = Command::new("ssh");
    ssh.args(keys.ssh(&at)).arg(format!("{} {DPI} {PIXELS} \"$HOME/\"{}", viewer::PAGES, view::quoted(&name)));
    ssh.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ssh = Window::start(ssh)?;
    let mut from = Timed { out: ssh.output().ok_or("ssh has no output")?, by: Instant::now() + TAKES, silent: SILENT };
    let mut heard = Heard::default();
    let stop = AtomicBool::new(false);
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
    let made = judge(end, copied, &heard)?;
    step(io, "the pages are there");
    let copy = part.place(&stem(&view::whole_name(file)), public)?;
    Ok((format!("{folder}{copy}"), made))
}

/// What was heard while the pages came.
#[derive(Default)]
struct Heard {
    stopped: bool,
    dangerous: bool,
    useless: bool,
}

impl Heard {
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
            _ => {}
        }
        !(self.stopped || self.dangerous || self.useless)
    }
}

/// How the guest's program ended, and what it said; None: it did not.
type End = Option<(Option<i32>, String)>;

/// What the copy is, or why there is none.
fn judge(end: Result<End, String>, copied: Result<u32, String>, heard: &Heard) -> Result<Made, String> {
    if heard.dangerous || heard.stopped {
        return Err(if heard.dangerous { HELD } else { STOPPED }.into());
    }
    let Some((code, said)) = end? else {
        return copied.and(Err("the guest's program did not end".into()));
    };
    let doubt = !said.is_empty();
    let said = if doubt { said } else { "it said nothing".into() };
    match (code, copied) {
        (Some(LOCKED), _) => Err("the PDF asks for a password. Open it with limbo view, which shows it without a copy".into()),
        (Some(UNREAD), _) => Err(format!("the guest could not read the PDF: {said}")),
        (Some(NOT_ALL), _) => Err(format!("the guest cannot draw every page: {said}")),
        (Some(255), _) => Err(format!("the connection to the guest broke: {said}")),
        (_, Err(e)) => Err(e),
        (Some(0), Ok(pages)) => Ok(Made { pages, doubt }),
        (_, Ok(_)) => Err(format!("the guest's program failed: {said}")),
    }
}

/// As PDF readers look for it: near the start.
fn is_pdf(f: &File) -> bool {
    let mut b = [0u8; 1024];
    let n = f.read_at(&mut b, 0).unwrap_or(0);
    b[..n].windows(5).any(|w| w == b"%PDF-")
}

/// The original's name without its end, with room for what comes behind it.
fn stem(name: &str) -> String {
    let cut = name.len().saturating_sub(4);
    let stem = if name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(".pdf") { &name[..cut] } else { name };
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
struct Timed {
    out: ChildStdout,
    by: Instant,
    silent: Duration,
}

impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let late = |w: String| Err(std::io::Error::other(w));
        let left = self.by.saturating_duration_since(Instant::now());
        let long = || late(format!("they took longer than {} minutes", TAKES.as_secs() / 60));
        // (one that never pauses, too)
        if left.is_zero() {
            return long();
        }
        let wait = left.min(self.silent);
        let limit = Timespec { tv_sec: wait.as_secs() as i64, tv_nsec: wait.subsec_nanos().into() };
        match poll(&mut [PollFd::new(&self.out, PollFlags::IN)], Some(&limit)) {
            Ok(0) if left <= self.silent => long(),
            Ok(0) => late(format!("the guest sent nothing for {} seconds", self.silent.as_secs())),
            Err(e) => Err(e.into()),
            Ok(_) => self.out.read(b),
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
                "the copy goes beside the original, and nothing can be written there ({why}). Copy the PDF into a folder of yours first"
            )
        };
        let dir = openat(CWD, path, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(failed)?;
        let hidden = || format!(".limbo-{}.part", sys::rand_hex(8));
        let (first, name) = (hidden(), hidden());
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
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

    fn copy(&self, from: &mut dyn Read, stop: &AtomicBool) -> Result<u32, String> {
        let mut to = BufWriter::new(&self.file);
        let room = |more: u64| {
            let disk = fstatvfs(&self.file).map_err(|e| sys::go_err(&e.into()))?;
            if disk.f_bavail * disk.f_frsize < more + SPARE.min(disk.f_blocks * disk.f_frsize / 10) {
                Err("the disk that the copy goes to is nearly full".to_string())
            } else {
                Ok(())
            }
        };
        let pages = harmless::copy(&mut BufReader::with_capacity(1 << 20, from), &mut to, &room, stop)?;
        let written = to.flush().and_then(|()| self.file.sync_all());
        written.map_err(|e| format!("the copy could not be written: {}", sys::go_err(&e)))?;
        Ok(pages)
    }

    /// Gives the whole copy its name, one that nothing has yet. Others may read it only when everybody may read the
    /// original (`public`): whom a group or an access list lets in is not looked at.
    fn place(self, stem: &str, public: bool) -> Result<String, String> {
        // (a file system without rights of its own refuses, and has none to give)
        let _ = self.file.set_permissions(std::fs::Permissions::from_mode(if public { 0o666 & !umask() } else { 0o600 }));
        for n in 1..1000 {
            let name = if n == 1 { format!("{stem} ({COPY}).pdf") } else { format!("{stem} ({COPY} {n}).pdf") };
            match rename(&self.dir, &self.name, &name) {
                Ok(()) => return Ok(name),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(format!("the copy could not be named {name}: {}", sys::go_err(&e.into()))),
            }
        }
        Err("there are a thousand copies already".into())
    }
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
        assert_eq!(part.copy(&mut &ONE[..], &GO).unwrap(), 1);
        assert_eq!(part.place("a", true).unwrap(), "a (harmless copy 3).pdf");
        assert_eq!(dir.names(), ["a (harmless copy 2).pdf", "a (harmless copy 3).pdf", "a (harmless copy).pdf"]);
        assert_eq!(std::fs::read_to_string(format!("{}/a (harmless copy).pdf", dir.0)).unwrap(), "mine");
        assert_eq!(mode("a (harmless copy 3).pdf"), 0o666 & !umask());
        assert!(std::fs::read(format!("{}/a (harmless copy 3).pdf", dir.0)).unwrap().starts_with(b"%PDF-"));
        // a private one stays private
        let part = Part::new(&dir.0).unwrap();
        // (the way for a folder that cannot rename without replacing)
        assert_eq!(link(&part.dir, &part.name, "a (harmless copy).pdf"), Err(Errno::EXIST));
        assert_eq!(link(&part.dir, &part.name, "b"), Ok(()));
        assert_eq!(part.place("a", false).unwrap(), "a (harmless copy 4).pdf");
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
        let no = || Err("NOT READ".to_string());
        let heard = Heard::default();
        assert_eq!(judge(end(0), Ok(3), &heard), Ok(Made { pages: 3, doubt: true }));
        assert_eq!(judge(quiet(0), Ok(3), &heard), Ok(Made { pages: 3, doubt: false }));
        for (end, copied, why) in [
            (end(LOCKED), no(), "asks for a password"),
            (end(UNREAD), no(), "could not read the PDF: SAID"),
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
    fn only_a_pdf_is_drawn() {
        let dir = Folder::new();
        for (text, want) in [("%PDF-1.7\n", true), ("junk\n%PDF-1.4", true), ("PK\x03\x04", false), ("", false)] {
            let path = format!("{}/x", dir.0);
            std::fs::write(&path, text).unwrap();
            assert_eq!(is_pdf(&File::open(&path).unwrap()), want, "{text}");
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
            let mut from = Timed { out: c.stdout.take().unwrap(), by: Instant::now() + all, silent };
            let dir = Folder::new();
            let said = Part::new(&dir.0).unwrap().copy(&mut from, &GO).unwrap_err();
            let _ = c.kill().and_then(|()| c.wait());
            assert!(said.contains(why), "{said}");
        }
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
}
