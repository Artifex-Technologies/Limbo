//! Small system helpers with Go's semantics where the Go code relied on them (os.MkdirAll, os.WriteFile, os.CreateTemp,
//! flock, posix_fadvise, statfs).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};

/// os.MkdirAll(path, perm): every missing folder made with `perm` (less the umask); an existing one is left as it is.
pub fn mkdir_all(path: impl AsRef<Path>, perm: u32) -> io::Result<()> {
    let p = path.as_ref();
    if p.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::metadata(p) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("mkdir {}: not a directory", p.display()))),
        Err(_) => {}
    }
    fs::DirBuilder::new().recursive(true).mode(perm).create(p)
}

/// os.WriteFile: create or truncate, `perm` for a new file.
pub fn write_file(path: impl AsRef<Path>, data: &[u8], perm: u32) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(perm).open(path)?;
    f.write_all(data)
}

/// Opens a plain file to read and nothing else: what is there is looked at before it is opened, so a pipe cannot hold this up
/// and a device is not touched. A link is followed only with `links`.
pub fn open_plain(path: &str, links: bool) -> io::Result<File> {
    open_found(&OpenOptions::new().read(true).custom_flags(libc::O_PATH | if links { 0 } else { libc::O_NOFOLLOW }).open(path)?.into())
}

/// As [`open_plain`], for what is there already found (an O_PATH descriptor): no name is looked up again.
pub fn open_found(at: &OwnedFd) -> io::Result<File> {
    let at = File::from(at.try_clone()?);
    let kind = at.metadata()?.file_type();
    if kind.is_dir() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    if !kind.is_file() {
        return Err(io::Error::other("not a plain file"));
    }
    // (its owner can hold a lease on it, for which an open that waits would wait 45 seconds: fcntl(2))
    OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(format!("/proc/self/fd/{}", at.as_raw_fd()))
}

/// What a path leads to, and who else than root has a say in that (LIM-61).
#[derive(Debug, Default, PartialEq)]
pub struct Way {
    /// what is there, links followed; None: nothing
    pub end: Option<FileType>,
    /// the first folder on the way in which others than root can put something else in the place of what comes next
    pub open: Option<String>,
    /// a link in such a folder, where the way ends: what it leads to is not looked at
    pub link: Option<String>,
    /// who that is, or, at the end of a way that is root's alone, who else has a say in the folder that is there (LIM-64)
    pub who: Option<Who>,
}

/// Who else than root can put something in a folder.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Who {
    /// the account that it belongs to, or what is there now
    Account(u32),
    /// a group: the folder is root's
    Group(u32),
    Everyone,
}

/// Whether others than root can put something else in a folder in the place of what is there now, which belongs to `there` (None:
/// there is nothing yet). In a folder like /tmp nobody else can take away what is root's.
fn others_choose((uid, gid, mode): (u32, u32, u32), there: Option<u32>, roots: impl Fn(u32) -> bool) -> Option<Who> {
    if !roots(uid) {
        return Some(Who::Account(uid));
    }
    match there.filter(|_| mode & 0o1000 != 0) {
        _ if mode & 0o022 == 0 => None,
        Some(uid) if roots(uid) => None,
        Some(uid) => Some(Who::Account(uid)),
        None if mode & 0o002 != 0 || gid == 0 => Some(Who::Everyone),
        None => Some(Who::Group(gid)),
    }
}

/// The way to an absolute path as the computer sees it, from its `root` on ("" for `/`): a service that does not see all of the
/// computer looks through [`crate::machine::Host::root`]. Nothing on the way is opened. Whoever is not root counts as root here, for
/// their own files, and looks from `/` where the computer's root is not for them. The way ends at a link that others than root can
/// change: root would walk where they want, through as many folders as they like, and tell them what is there.
pub fn way(root: &str, path: &str) -> io::Result<Way> {
    Ok(find(root, path)?.0)
}

/// [`way`], with what is at its end (an O_PATH descriptor), whatever is put in its place from now on.
pub fn find(root: &str, path: &str) -> io::Result<(Way, Option<OwnedFd>)> {
    let me = rustix::process::geteuid().as_raw();
    let roots = |uid: u32| uid == 0 || uid == me;
    let of = |st: &rustix::fs::Stat| (st.st_uid, st.st_gid, st.st_mode);
    let from = |r: &str| rustix::fs::open(r, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty());
    let top = match from(if root.is_empty() { "/" } else { root }) {
        Err(_) if me != 0 => from("/")?,
        top => top?,
    };
    let (mut way, mut links) = (Way::default(), 0);
    let mut at: Vec<(String, OwnedFd)> = vec![];
    let mut todo: Vec<String> = path.split('/').rev().map(String::from).collect();
    while let Some(part) = todo.pop() {
        if part == ".." {
            at.pop();
        }
        if ["", ".", ".."].contains(&part.as_str()) {
            continue;
        }
        let here = at.iter().fold(String::new(), |p, (name, _)| p + "/" + name);
        let dir = at.last().map_or(&top, |(_, fd)| fd);
        let folder = rustix::fs::fstat(dir)?;
        // (first as a folder: only then does the kernel mount a drive that is mounted when somebody goes there, open(2) and autofs(5))
        let as_a = |kind| rustix::fs::openat(dir, part.as_str(), kind | OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty());
        let next = match as_a(OFlags::DIRECTORY).or_else(|e| if e == rustix::io::Errno::NOTDIR { as_a(OFlags::empty()) } else { Err(e) }) {
            Ok(fd) => Some((rustix::fs::fstat(&fd)?, fd)),
            Err(rustix::io::Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        let who = others_choose(of(&folder), next.as_ref().map(|(st, _)| st.st_uid), roots);
        let open = who.is_some();
        if open && way.open.is_none() {
            way.open = Some(if here.is_empty() { "/".into() } else { here.clone() });
            way.who = who;
        }
        let Some((st, fd)) = next else { return Ok((way, None)) };
        let kind = FileType::from_raw_mode(st.st_mode);
        if kind == FileType::Symlink {
            links += 1;
            if links > 40 {
                return Err(rustix::io::Errno::LOOP.into());
            }
            if open {
                way.link = Some(format!("{here}/{part}"));
                return Ok((way, None));
            }
            let to = rustix::fs::readlinkat(&fd, "", Vec::new())?;
            let to = to.to_str().map_err(|_| io::Error::other("a link on the way is no text"))?;
            if to.starts_with('/') {
                at.clear();
            }
            todo.extend(to.split('/').rev().map(String::from));
        } else if todo.iter().all(String::is_empty) {
            way.end = Some(kind);
            if kind == FileType::Directory {
                way.who = way.who.or(others_choose(of(&st), None, roots));
            }
            return Ok((way, Some(fd)));
        } else if kind != FileType::Directory {
            return Err(rustix::io::Errno::NOTDIR.into());
        } else {
            at.push((part, fd));
        }
    }
    way.end = Some(FileType::Directory);
    Ok((way, Some(at.pop().map_or(top, |(_, fd)| fd))))
}

/// The most files that may be open here at first: the soft limit that [`many_files`] found, which every program started from here gets back.
static FEW_FILES: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// Lets this process have as many open files as the kernel allows it: a service is given 1,024, which many requests at a time would
/// use up, and then no hold can run a command (LIM-61). To be called before the first thread is made.
pub fn many_files() {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    let had = getrlimit(Resource::Nofile);
    if let (Some(few), Ok(())) = (had.current, setrlimit(Resource::Nofile, Rlimit { current: had.maximum, ..had })) {
        let _ = FEW_FILES.set(few);
    }
}

/// A program to be started, with the limit of open files that this process was given: some close every number up to it, one by one.
pub fn command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    use std::os::unix::process::CommandExt;
    let mut c = std::process::Command::new(program);
    if let Some(few) = FEW_FILES.get().copied() {
        // SAFETY: only two system calls are made between fork and exec
        unsafe {
            c.pre_exec(move || {
                setrlimit(Resource::Nofile, Rlimit { current: Some(few), ..getrlimit(Resource::Nofile) }).map_err(Into::into)
            });
        }
    }
    c
}

/// A program that is being started has this file too, by the same number. For a child between fork and exec.
pub fn keep_open(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: a system call that touches no memory
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// chmod.
pub fn chmod(path: impl AsRef<Path>, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Random bytes from the kernel, as hex.
pub fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match rustix::rand::getrandom(&mut b[got..], rustix::rand::GetRandomFlags::empty()) {
            Ok(k) => got += k,
            Err(_) => break,
        }
    }
    hex(&b)
}

/// Overwrites what must not stay in memory once it was used.
pub fn wipe(b: &mut [u8]) {
    b.fill(0);
    std::hint::black_box(b);
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// os.CreateTemp(dir, pattern): a new file 0600 named by the pattern with its `*` replaced by random digits.
pub fn create_temp(dir: &str, pattern: &str) -> io::Result<(File, String)> {
    for _ in 0..10_000 {
        let r = rand_hex(5);
        let name = match pattern.rsplit_once('*') {
            Some((a, b)) => format!("{a}{r}{b}"),
            None => format!("{pattern}{r}"),
        };
        let path = Path::new(dir).join(name).to_string_lossy().into_owned();
        match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("create_temp: no free name"))
}

/// A flock on `path` (made 0600, never through a link), held until the guard drops.
pub struct FileLock(File);

impl FileLock {
    /// One byte of the file as well, against everyone who asks for the same one (the flock has no part in it): with `wait` once
    /// they have let go of it, else false while someone has it. Held until the guard drops.
    pub fn byte(&self, at: u32, wait: bool) -> io::Result<bool> {
        // SAFETY: all zeros is a valid flock, and fcntl only reads it
        let mut l: libc::flock = unsafe { std::mem::zeroed() };
        (l.l_type, l.l_whence, l.l_start, l.l_len) = (libc::F_WRLCK as _, libc::SEEK_SET as _, at.into(), 1);
        loop {
            // SAFETY: the file is open and `l` outlives the call
            if unsafe { libc::fcntl(self.0.as_raw_fd(), if wait { libc::F_OFD_SETLKW } else { libc::F_OFD_SETLK }, &l) } == 0 {
                return Ok(true);
            }
            match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => {}
                e if e.kind() == io::ErrorKind::WouldBlock && !wait => return Ok(false),
                e => return Err(e),
            }
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the file is not enough: a program that is being started right now has a copy of it until it runs.
        // SAFETY: as in `byte`
        let mut all: libc::flock = unsafe { std::mem::zeroed() };
        (all.l_type, all.l_whence) = (libc::F_UNLCK as _, libc::SEEK_SET as _);
        unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_OFD_SETLK, &all) };
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

/// The lock held alone, once everyone else has let go of it.
pub fn lock_file(path: &str) -> io::Result<FileLock> {
    flock(path, rustix::fs::FlockOperation::LockExclusive)
}

/// As [`lock_file`], shared: any number of holders, none while someone holds it alone.
pub fn lock_file_shared(path: &str) -> io::Result<FileLock> {
    flock(path, rustix::fs::FlockOperation::LockShared)
}

/// As [`lock_file`], without waiting: None while anyone holds it.
pub fn try_lock_file(path: &str) -> io::Result<Option<FileLock>> {
    match flock(path, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(l) => Ok(Some(l)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e),
    }
}

fn flock(path: &str, how: rustix::fs::FlockOperation) -> io::Result<FileLock> {
    let f = open_lock_file(path)?;
    rustix::fs::flock(&f.0, how)?;
    Ok(f)
}

/// The lock file with no hold on the whole of it, for [`FileLock::byte`] alone.
pub fn open_lock_file(path: &str) -> io::Result<FileLock> {
    OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path).map(FileLock)
}

/// What Go's syscall.Stat_t gave the Go code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub uid: u32,
    pub mode: u32,
    pub blocks: i64,
}

impl Stat {
    pub fn of(m: &fs::Metadata) -> Stat {
        Stat {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size() as i64,
            mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
            ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
            uid: m.uid(),
            mode: m.mode(),
            blocks: m.blocks() as i64,
        }
    }
    pub fn perm(&self) -> u32 {
        self.mode & 0o777
    }
    pub fn is_regular(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
    }
    pub fn is_dir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }
}

/// posix_fadvise; advice is a hint, so its error is ignored.
pub fn fadvise(f: &File, off: u64, len: u64, advice: rustix::fs::Advice) {
    let _ = rustix::fs::fadvise(f, off, std::num::NonZeroU64::new(len), advice);
}

/// The mount of `path` forbids setuid programs and device nodes (ST_NOSUID and ST_NODEV).
pub fn mount_nosuid_nodev(path: &str) -> io::Result<bool> {
    let st = rustix::fs::statvfs(path)?;
    let f = st.f_flag;
    Ok(f.contains(rustix::fs::StatVfsMountFlags::NOSUID) && f.contains(rustix::fs::StatVfsMountFlags::NODEV))
}

/// The memory that programs can still have, in MiB.
pub fn mem_available_mb() -> Option<i64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
    Some(line.trim().split(' ').next()?.parse::<i64>().ok()? / 1024)
}

/// How much an ordinary program can still write where `path` lies.
pub fn free_bytes(path: &str) -> io::Result<u64> {
    let st = rustix::fs::statvfs(path)?;
    Ok(st.f_bavail * st.f_frsize)
}

/// Go's filepath.Clean.
pub fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    let body = parts.join("/");
    match (rooted, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".into(),
        (false, false) => body,
    }
}

/// Go's filepath.Join (cleaned, empty elements skipped).
pub fn join(parts: &[&str]) -> String {
    let v: Vec<&str> = parts.iter().copied().filter(|s| !s.is_empty()).collect();
    if v.is_empty() {
        return String::new();
    }
    clean(&v.join("/"))
}

/// Go's filepath.Dir.
pub fn dir(p: &str) -> String {
    match p.rfind('/') {
        Some(i) => clean(&p[..=i]),
        None => ".".into(),
    }
}

/// Go's filepath.Base.
pub fn base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return "/".into();
    }
    match t.rfind('/') {
        Some(i) => t[i + 1..].to_string(),
        None => t.to_string(),
    }
}

/// Lists a folder's entry names, sorted (Go's os.ReadDir order).
pub fn read_dir_sorted(dir: &str) -> io::Result<Vec<(String, fs::FileType)>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        out.push((e.file_name().to_string_lossy().into_owned(), e.file_type()?));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Hands freed heap back to the system (glibc's malloc_trim); cheap, called when a burst of work ends.
pub fn trim() {
    // SAFETY: malloc_trim only returns free memory to the system
    unsafe {
        libc::malloc_trim(0);
    }
}

/// One malloc arena for every thread: connection and run threads would otherwise each keep one (a fragmented heap).
pub fn one_arena() {
    // SAFETY: mallopt only sets an allocator parameter; called at startup, before other threads exist
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
}

/// An OS error as Go writes it: the C library's text with its first letter lower-cased ("no such file or directory").
pub fn go_err(e: &io::Error) -> String {
    let s = e.to_string();
    let s = match (e.raw_os_error(), s.rfind(" (os error ")) {
        (Some(_), Some(i)) => s[..i].to_string(),
        _ => s,
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => s,
    }
}

/// os.MkdirAll with Go's error text: "mkdir P: not a directory" for the first path in the way that is not a folder,
/// "mkdir P: permission denied" for the one that could not be made.
pub fn go_mkdir_all(path: &str, perm: u32) -> Result<(), String> {
    match fs::metadata(path) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => return Err(format!("mkdir {path}: not a directory")),
        Err(_) => {}
    }
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 0 && b[i - 1] == b'/' {
        i -= 1;
    }
    let mut j = i;
    while j > 0 && b[j - 1] != b'/' {
        j -= 1;
    }
    if j > 1 {
        go_mkdir_all(&path[..j - 1], perm)?;
    }
    match fs::DirBuilder::new().mode(perm).create(path) {
        Ok(()) => Ok(()),
        Err(e) => match fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => Ok(()),
            _ => Err(go_path_error("mkdir", path, &e)),
        },
    }
}

/// Go's *fs.PathError text: "open /x: no such file or directory".
pub fn go_path_error(op: &str, path: &str, e: &io::Error) -> String {
    format!("{op} {path}: {}", go_err(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_is_go() {
        for (i, o) in [("", "."), ("/", "/"), ("a//b/../c/.", "a/c"), ("/../x", "/x"), ("../../a", "../../a"), ("/a/b/", "/a/b")] {
            assert_eq!(clean(i), o, "{i}");
        }
        assert_eq!(dir("/a/b"), "/a");
        assert_eq!(dir("a"), ".");
        assert_eq!(base("/a/b.json"), "b.json");
    }

    /// LIM-54: what is no plain file is told without being opened (the kernel says of every opening which file it was), and a
    /// link is one only where it may be followed.
    #[test]
    fn only_a_plain_file_is_opened() {
        use rustix::fs::{inotify, FileType};
        let d = std::env::temp_dir().join(format!("limbo-plain-{}-{}", std::process::id(), rand_hex(4)));
        let p = |n: &str| d.join(n).to_str().unwrap().to_string();
        fs::create_dir_all(p("folder")).unwrap();
        fs::write(p("plain"), "text").unwrap();
        rustix::fs::mknodat(rustix::fs::CWD, p("pipe"), FileType::Fifo, 0o600.into(), 0).unwrap();
        // (with both its ends held here nobody waits in opening it)
        let _both = OpenOptions::new().read(true).write(true).open(p("pipe")).unwrap();
        for (link, to) in [("to-plain", "plain"), ("to-pipe", "pipe")] {
            std::os::unix::fs::symlink(to, p(link)).unwrap();
        }
        let seen = inotify::init(inotify::CreateFlags::NONBLOCK).unwrap();
        for f in ["plain", "pipe"] {
            inotify::add_watch(&seen, p(f), inotify::WatchFlags::OPEN).unwrap();
        }
        let mut buf = [std::mem::MaybeUninit::uninit(); 4096];
        let mut opened = || inotify::Reader::new(&seen, &mut buf).next().is_ok();
        for (name, links) in [("pipe", true), ("pipe", false), ("to-pipe", true), ("to-plain", false), ("folder", true), ("none", true)] {
            assert!(open_plain(&p(name), links).is_err(), "{name}");
            assert!(!opened(), "{name}");
        }
        for (name, links) in [("plain", true), ("plain", false), ("to-plain", true)] {
            assert_eq!(io::read_to_string(open_plain(&p(name), links).unwrap()).unwrap(), "text", "{name}");
            assert!(opened() && !opened(), "{name}");
        }
        assert!(open_plain("/dev/null", true).is_err());
        // a file whose owner holds a lease on it, and does not let go: said at once, not after 45 seconds
        let held = OpenOptions::new().read(true).write(true).open(p("plain")).unwrap();
        // SAFETY: the file is open; its owner is told by a signal that does nothing by itself (F_SETSIG is 10)
        let lease = |how: libc::c_int| unsafe {
            libc::fcntl(held.as_raw_fd(), 10, libc::SIGURG) | libc::fcntl(held.as_raw_fd(), libc::F_SETLEASE, how)
        };
        assert_eq!(lease(libc::F_WRLCK), 0);
        let t = std::time::Instant::now();
        assert!(open_plain(&p("plain"), true).is_err());
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
        lease(libc::F_UNLCK);
        assert!(open_plain(&p("plain"), true).is_ok());
        fs::remove_dir_all(&d).unwrap();
    }

    /// LIM-54: what is let go of is free at once, also while another program is being started: until that runs it has a copy of
    /// every file that is open here.
    #[test]
    fn a_lock_is_let_go_of_although_a_copy_of_its_file_is_open() {
        let path = std::env::temp_dir().join(format!("limbo-let-go-{}-{}", std::process::id(), rand_hex(4)));
        let path = path.to_str().unwrap();
        let held = lock_file(path).unwrap();
        assert!(held.byte(7, false).unwrap() && held.byte(u32::MAX, false).unwrap());
        let copy = held.0.try_clone().unwrap();
        drop(held);
        let next = try_lock_file(path).unwrap().expect("still held");
        assert!(next.byte(7, false).unwrap() && next.byte(u32::MAX, false).unwrap());
        drop((copy, next));
        fs::remove_file(path).unwrap();
    }

    /// LIM-54: two holders of one lock file have a byte of it each, and one byte has one holder.
    #[test]
    fn a_byte_of_a_shared_lock_has_one_holder() {
        let path = std::env::temp_dir().join(format!("limbo-byte-{}-{}", std::process::id(), rand_hex(4)));
        let path = path.to_str().unwrap();
        let (one, two) = (lock_file_shared(path).unwrap(), lock_file_shared(path).unwrap());
        assert!(one.byte(7, false).unwrap() && one.byte(7, true).unwrap());
        assert!(!two.byte(7, false).unwrap() && two.byte(8, false).unwrap() && two.byte(u32::MAX, true).unwrap());
        assert!(try_lock_file(path).unwrap().is_none(), "the file as a whole is still held by both");
        let let_go = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let_go.store(true, std::sync::atomic::Ordering::SeqCst);
                drop(one);
            });
            assert!(two.byte(7, true).unwrap() && let_go.load(std::sync::atomic::Ordering::SeqCst));
        });
        fs::remove_file(path).unwrap();
    }

    /// LIM-61, LIM-64: whose what is there is, where only root could make files of two accounts.
    #[test]
    fn only_what_is_roots_stays_in_a_folder_like_tmp() {
        let (one, team, all) = (Some(Who::Account(1000)), Some(Who::Group(50)), Some(Who::Everyone));
        for (uid, gid, mode, there, who) in [
            (0, 0, 0o755, None, None),
            (0, 50, 0o755, Some(1000), None),
            (0, 50, 0o775, Some(0), team),
            (0, 50, 0o775, Some(1000), team),
            (0, 0, 0o775, Some(0), all),
            (0, 50, 0o777, None, all),
            (0, 0, 0o1777, Some(0), None),
            (0, 0, 0o1777, Some(1000), one),
            (0, 0, 0o1777, None, all),
            (1000, 50, 0o755, Some(0), one),
            (1000, 50, 0o1777, Some(0), one),
            (1000, 50, 0o1777, Some(2000), one),
        ] {
            assert_eq!(others_choose((uid, gid, libc::S_IFDIR | mode), there, |uid| uid == 0), who, "{uid} {gid} {mode:o} {there:?}");
        }
    }

    /// LIM-61: where a path leads is told without opening it, and so is who else has a say in that: whoever may write to a folder on
    /// the way, unless it is one like /tmp and what comes next is root's (here: ours).
    #[test]
    fn the_way_to_a_file_tells_who_can_change_it() {
        use std::os::unix::fs::symlink;
        let d = std::env::temp_dir().join(format!("limbo-way-{}-{}", std::process::id(), rand_hex(6))).to_str().unwrap().to_string();
        for f in ["root/mine", "root/theirs/too", "root/sticky/sub"] {
            fs::create_dir_all(format!("{d}/{f}")).unwrap();
        }
        for f in ["root/mine/file", "root/theirs/file", "root/sticky/file", "outside"] {
            fs::write(format!("{d}/{f}"), "x").unwrap();
        }
        rustix::fs::mknodat(rustix::fs::CWD, format!("{d}/root/mine/pipe"), FileType::Fifo, 0o600.into(), 0).unwrap();
        for (to, link) in [
            ("/theirs/file", "mine/abs"),
            ("../mine/../mine/pipe", "mine/rel"),
            ("../../../../../outside", "mine/out"),
            ("nothing", "mine/dangling"),
            ("round", "mine/round"),
            ("/mine/file", "theirs/link"),
            ("/mine/file", "sticky/link"),
            ("/theirs", "mine/folder"),
        ] {
            symlink(to, format!("{d}/root/{link}")).unwrap();
        }
        chmod(format!("{d}/root/theirs"), 0o775).unwrap();
        chmod(format!("{d}/root/theirs/too"), 0o775).unwrap();
        chmod(format!("{d}/root/sticky"), 0o1777).unwrap();
        let root = format!("{d}/root");
        let some = |p: &str| Some(p.to_string());
        let (file, pipe, folder) = (Some(FileType::RegularFile), Some(FileType::Fifo), Some(FileType::Directory));
        for (path, end, open, link) in [
            ("/mine/file", file, None, None),
            ("/mine/pipe", pipe, None, None),
            ("/mine", folder, None, None),
            ("/", folder, None, None),
            ("/mine/none", None, None, None),
            ("/none/file", None, None, None),
            ("/theirs/file", file, some("/theirs"), None),
            ("/theirs/none", None, some("/theirs"), None),
            ("/theirs/too/none", None, some("/theirs"), None),
            // (links begin at the given root and do not leave it; one of root's own is root's word)
            ("/mine/abs", file, some("/theirs"), None),
            ("/mine/folder/file", file, some("/theirs"), None),
            ("/mine/rel", pipe, None, None),
            ("/mine/out", None, None, None),
            ("/mine/dangling", None, None, None),
            ("/theirs/link", None, some("/theirs"), some("/theirs/link")),
            // what is there in a folder like /tmp stays there, and what is not there can come from anybody
            ("/sticky/file", file, None, None),
            ("/sticky/link", file, None, None),
            ("/sticky/sub/none", None, None, None),
            ("/sticky/none", None, some("/sticky"), None),
        ] {
            let found = way(&root, path).unwrap();
            assert_eq!(found, Way { end, open, link, who: found.who }, "{path}");
            assert!(found.who.is_some() || found.open.is_none(), "{path}");
        }
        // another account's own folder (only root can give one away)
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(format!("{d}/root/mine"), Some(1000), None).unwrap();
            let theirs = Way { end: file, open: some("/mine"), link: None, who: Some(Who::Account(1000)) };
            assert_eq!(way(&root, "/mine/file").unwrap(), theirs);
            std::os::unix::fs::chown(format!("{d}/root/mine"), Some(0), None).unwrap();
        }
        assert_eq!(way(&root, "/mine/round").unwrap_err().raw_os_error(), Some(libc::ELOOP));
        // as many links as the kernel follows, and no more
        for i in 0..41 {
            symlink(if i == 0 { "file".into() } else { format!("l{i}") }, format!("{root}/mine/l{}", i + 1)).unwrap();
        }
        assert_eq!(way(&root, "/mine/l40").unwrap().end, file);
        assert_eq!(way(&root, "/mine/l41").unwrap_err().raw_os_error(), Some(libc::ELOOP));
        // a link of theirs through many folders to a file that is there: nobody goes to look
        let far = "a/".repeat(300);
        fs::create_dir_all(format!("{root}/theirs/{far}")).unwrap();
        fs::write(format!("{root}/theirs/{far}file"), "x").unwrap();
        symlink(far + "file", format!("{root}/theirs/far")).unwrap();
        let far = way(&root, "/theirs/far").unwrap();
        assert_eq!(far, Way { end: None, open: some("/theirs"), link: some("/theirs/far"), who: far.who });
        assert_eq!(way(&root, "/mine/file/more").unwrap_err().raw_os_error(), Some(libc::ENOTDIR));
        // from the computer's own root, and where that is not for us from here
        assert_eq!(way("", &format!("{d}/outside")).unwrap().end, file);
        if rustix::process::geteuid().as_raw() != 0 {
            assert_eq!(way("/proc/1/root", &format!("{d}/outside")).unwrap().end, file);
        }
        fs::remove_dir_all(&d).unwrap();
    }
}
