//! `limbo forget NAME [--delete-disk] [--yes]` (LIM-34): what a guest started by hand (`limbo up`) left on this computer.
//! `limbo instance remove` knows only registered instances, and only they may be changed over the sockets; a guest of a
//! person's own manifest is forgotten where it was started, by root on the state folder. Everything it deletes is named
//! first, is reached beneath Limbo's own folders without following a link, and belongs to this guest alone.

use super::commands::{self, trim_space, Fail, Io};
use super::flags::{self, FlagSet};
use super::local::{check_root_state_dir, default_state_dir};
use crate::engine::{self, Ctx, Runner};
use crate::events::{self, Emitter};
use crate::gotext::quote;
use crate::manifest::{name_ok, Manifest};
use crate::quarantine::Store;
use crate::virt::{self, Subnets};
use crate::{detail, gojson, instances, layer, machine, runs, sys};
use rustix::fd::{AsRawFd, OwnedFd};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};

const USAGE: &str =
    "usage: limbo forget NAME [--delete-disk] [--yes]   (with sudo; for a guest that was started with limbo up; for an instance: limbo instance remove)";

/// Limbo's folders whose files are never one guest's own: base images, files people and guests exchange, the daemon's
/// records.
const SHARED: [&str; 4] = ["images", "exchange", "inbox", "state"];

/// Where Limbo keeps things (the tests give their own).
struct Places<'a> {
    state: &'a str,
    limbo_root: &'a str,
    instances: &'a str,
    /// [`layer::KERNEL`]
    kernel: &'a str,
}

/// A plain file beneath one of Limbo's folders, or the folder of a guest's machine, as it was when it was found.
pub(super) struct Found {
    pub(super) path: String,
    pub(super) what: &'static str,
    dir: OwnedFd,
    name: String,
    pub(super) id: (u64, u64),
    folder: bool,
}

impl Found {
    /// Deletes the file (or folder) that was named, from the folder it was found in: not one put in its place since.
    pub(super) fn delete(&self) -> Result<(), String> {
        let failed = |e: rustix::io::Errno| sys::go_path_error("remove", &self.path, &e.into());
        let st = rustix::fs::statat(&self.dir, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
        if (st.st_dev, st.st_ino) != self.id {
            return Err(format!("couldn't delete {}: it was replaced by another file", self.path));
        }
        if self.folder {
            let found_in = format!("/proc/self/fd/{}", self.dir.as_raw_fd());
            return std::fs::remove_dir_all(sys::join(&[&found_in, &self.name])).map_err(|e| sys::go_path_error("remove", &self.path, &e));
        }
        rustix::fs::unlinkat(&self.dir, self.name.as_str(), AtFlags::empty()).map_err(failed)
    }
}

/// `path` beneath `root`, with no link on the way and a plain file at its end; None when there is no such file. The error
/// says why the file is not touched.
fn beneath(root: &str, path: &str, what: &'static str) -> Result<Option<Found>, String> {
    match find(root, path, what)? {
        Some(f) if f.folder => Err("not a plain file".into()),
        f => Ok(f),
    }
}

/// As [`beneath`], and it may be a folder.
pub(super) fn find(root: &str, path: &str, what: &'static str) -> Result<Option<Found>, String> {
    let rel = path.strip_prefix(root).and_then(|r| r.strip_prefix('/')).ok_or("outside Limbo's folders")?;
    let (parent, name) = rel.rsplit_once('/').unwrap_or((".", rel));
    let not_read = |e: rustix::io::Errno| format!("couldn't be read: {}", sys::go_err(&e.into()));
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(root, flags, Mode::empty())
        .and_then(|r| rustix::fs::openat2(&r, parent, flags, Mode::empty(), ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS));
    let dir = match dir {
        Ok(d) => d,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP) => return Err("behind a link".into()),
        Err(e) => return Err(not_read(e)),
    };
    let st = match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(not_read(e)),
    };
    let folder = match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => false,
        FileType::Directory => true,
        FileType::Symlink => return Err("a link".into()),
        _ => return Err("not a plain file".into()),
    };
    Ok(Some(Found { path: path.into(), what, dir, name: name.into(), id: (st.st_dev, st.st_ino), folder }))
}

/// What is deleted, in this order, and what stays, each with its reason.
#[derive(Default)]
struct Plan {
    delete: Vec<Found>,
    stays: Vec<(String, String)>,
}

impl Plan {
    fn add(&mut self, path: &str, found: Result<Option<Found>, String>) {
        match found {
            Ok(Some(f)) => self.delete.push(f),
            Ok(None) => {}
            Err(why) => self.stays.push((path.into(), why)),
        }
    }
}

/// The JSON of everything else Limbo knows: the records of the other guests and every registered instance.
fn others(p: &Places, name: &str) -> Result<Vec<(String, String)>, String> {
    let own = format!("{name}.manifest.json");
    let mut out = vec![];
    for (dir, end) in [(p.state, ".manifest.json"), (p.instances, ".json")] {
        let files = match sys::read_dir_sorted(dir) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(sys::go_path_error("open", dir, &e)),
        };
        for (f, _) in files {
            let Some(guest) = f.strip_suffix(end).filter(|_| dir != p.state || f != own) else { continue };
            let path = sys::join(&[dir, &f]);
            let text = std::fs::read_to_string(&path).map_err(|e| sys::go_path_error("read", &path, &e))?;
            out.push((guest.to_string(), text));
        }
    }
    Ok(out)
}

/// The older parts of a console log: libvirt's log keeper starts a new file when one is full and names the old ones
/// `LOG.0`, `LOG.1` and so on.
fn older_parts(log: &str) -> Vec<String> {
    let start = format!("{}.", sys::base(log));
    let part = |f: &str| f.strip_prefix(&start).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let files = sys::read_dir_sorted(&sys::dir(log)).unwrap_or_default();
    files.into_iter().filter(|(f, _)| part(f)).map(|(f, _)| sys::join(&[&sys::dir(log), &f])).collect()
}

/// The first of `others` whose JSON names `path`.
fn named_by<'a>(others: &'a [(String, String)], path: &str) -> Option<&'a str> {
    let mut q = String::new();
    gojson::write_str(&mut q, path);
    others.iter().find(|(_, text)| text.contains(&q)).map(|(g, _)| g.as_str())
}

/// The seed CD or the console log, which the manifest names wherever its author wanted it: deleted only when it is in
/// Limbo's folders, in a place that is not shared, and nothing else uses it.
fn named_file(p: &Places, m: &Manifest, others: &[(String, String)], path: &str, what: &'static str) -> Result<Option<Found>, String> {
    let root = if sys::dir(path) == p.state {
        let own = sys::base(path).starts_with(&format!("{}.", m.name));
        if !own || path.ends_with(".qcow2") || path.ends_with(".json") || path.ends_with(".xml") {
            return Err("one of the state folder's own files".into());
        }
        p.state
    } else {
        let rel = path.strip_prefix(p.limbo_root).and_then(|r| r.strip_prefix('/')).ok_or("outside Limbo's folders")?;
        let top = rel.split('/').next().unwrap_or_default();
        if SHARED.contains(&top) || path.starts_with(&format!("{}/", p.state)) {
            return Err("in a folder that isn't only for this guest".into());
        }
        p.limbo_root
    };
    if !m.exchange_dir.is_empty() && path.starts_with(&format!("{}/", m.exchange_dir)) {
        return Err("in its shared folder".into());
    }
    let mut rest = m.clone();
    rest.provision.seed_iso.clear();
    rest.console_log.clear();
    if named_by(&[(String::new(), rest.json())], path).is_some() {
        return Err("the manifest names it as something else too".into());
    }
    if let Some(g) = named_by(others, path) {
        return Err(format!("guest {g} uses it too"));
    }
    beneath(root, path, what)
}

fn plan(p: &Places, m: &Manifest, delete_disk: bool) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let others = others(p, &m.name)?;
    for (path, what) in [(&m.provision.seed_iso, "its seed CD"), (&m.console_log, "its console log")] {
        // (the same file under both names is deleted once)
        if !path.is_empty() && !plan.delete.iter().any(|f| f.path == *path) {
            let found = named_file(p, m, &others, path, what);
            // what keeps the log keeps its older parts
            let kept = found.as_ref().err().cloned();
            plan.add(path, found);
            for old in if what == "its console log" { older_parts(path) } else { vec![] } {
                let found = match &kept {
                    Some(why) => Err(why.clone()),
                    None => named_file(p, m, &others, &old, "an older part of its console log"),
                };
                plan.add(&old, found);
            }
        }
    }
    let in_state = |f: &str| sys::join(&[p.state, f]);
    let overlay = in_state(&virt::overlay_name(m));
    plan.add(&overlay, beneath(p.state, &overlay, "its throwaway disk"));
    let disk = in_state(&virt::persistent_disk_name(m));
    match (beneath(p.state, &disk, "its own disk"), named_by(&others, &disk)) {
        (Ok(Some(_)), Some(g)) => plan.stays.push((disk.clone(), format!("its own disk; guest {g} uses it too"))),
        (Ok(Some(_)), None) if !delete_disk => plan.stays.push((disk.clone(), "its own disk; to delete it too, add --delete-disk".into())),
        (f, _) => plan.add(&disk, f),
    }
    // so does the UUID that Windows knows the guest by (LIM-60), and the note that its disk is VirtIO's (LIM-55)
    for (path, what) in machine::beside(&disk) {
        // (one that a kill left before it was whole belongs to nothing: it goes in any case)
        let unfinished = machine::unfinished(&path);
        plan.add(&unfinished, beneath(p.state, &unfinished, "an unfinished note"));
        match beneath(p.state, &path, what) {
            Ok(Some(_)) if plan.stays.iter().any(|(s, _)| *s == disk) => plan.stays.push((path, format!("{what}; it stays with the disk"))),
            f => plan.add(&path, f),
        }
    }
    // what a machine remembers belongs to its disk and goes, or stays, with it (LIM-54)
    let of_disk =
        [(&overlay, "its throwaway disk's firmware variables and TPM state"), (&disk, "its firmware variables and its TPM's state")];
    for (disk, own) in of_disk {
        let stays = plan.stays.iter().any(|(s, _)| s == disk);
        for dir in machine::folders(disk) {
            let what = match dir.strip_prefix(&machine::dir(disk)) {
                Some("") => own,
                Some(".new" | ".old") => "firmware variables and TPM state left by an interrupted restore",
                _ => "firmware variables and TPM state of a snapshot",
            };
            match find(p.state, &dir, what) {
                Ok(Some(_)) if stays => plan.stays.push((dir, format!("{what}; it stays with the disk"))),
                f => plan.add(&dir, f),
            }
        }
    }
    if !m.exchange_dir.is_empty() {
        plan.stays.push((m.exchange_dir.clone(), "its shared folder, which is yours".into()));
    }
    // the record goes last: whatever fails before it can be tried again
    for (end, what) in [("network.xml", "its network's definition"), ("domain.xml", "its definition"), ("manifest.json", "its record")] {
        let path = in_state(&format!("{}.{end}", m.name));
        match beneath(p.state, &path, what) {
            Err(why) => return Err(format!("forget: couldn't delete {path}: {why}. Nothing was deleted")),
            f => plan.add(&path, f),
        }
    }
    // `limbo seed` put more beside the CD than the manifest names: whose it is, only a person knows
    let folder = sys::dir(&m.provision.seed_iso);
    let seed = plan.delete.iter().find(|f| f.what == "its seed CD").map(|f| f.path.clone());
    if seed.is_some() && folder != p.limbo_root && folder != p.state {
        for (f, _) in sys::read_dir_sorted(&folder).unwrap_or_default() {
            let path = sys::join(&[&folder, &f]);
            if !plan.delete.iter().any(|d| d.path == path) && !plan.stays.iter().any(|(s, _)| *s == path) {
                plan.stays.push((path, "next to its seed CD; if it was this guest's, delete it yourself".into()));
            }
        }
    }
    Ok(plan)
}

/// Refuses for a held guest, also one that is no longer there: what it left is evidence.
fn not_held(p: &Places, name: &str) -> Result<(), String> {
    match Store::open(&sys::join(&[p.state, "quarantine"]))?.holding(name) {
        Some(h) => Err(format!("forget: {name} is held ({}), so what it left is evidence. Decide about the hold first", h.id)),
        None => Ok(()),
    }
}

/// Refuses unless libvirt answers and knows neither the guest nor its network: running, paused and off alike.
fn gone_from_libvirt(runner: &dyn Runner, m: &Manifest, record: &str) -> Result<(), String> {
    for (list, name) in [("list", virt::domain_name(m)), ("net-list", virt::network_name(m))] {
        let args = ["-c", engine::CONNECT, list, "--all", "--name"].map(String::from);
        let known = runner
            .output(&Ctx::background().with_timeout(engine::ASK_LIBVIRT), "virsh", &args)
            .map_err(|e| format!("forget: couldn't ask libvirt whether {} still exists, so nothing was deleted: {}", m.name, e.text))?;
        if known.lines().any(|l| l.trim() == name) {
            return Err(format!(
                "forget: {} is running or wasn't shut down completely. Nothing was deleted. Shut it down first: sudo limbo down {record}",
                m.name
            ));
        }
    }
    Ok(())
}

/// A machine's folders (LIM-54), a guest's UUID (LIM-60) or its note of VirtIO (LIM-55) are here: without a record, a deletion that
/// was cut off left them, or an instance was removed and its disk kept.
fn left_behind(state: &str, name: &str) -> bool {
    let m = Manifest { name: name.into(), ..Manifest::default() };
    let disks = [virt::overlay_name(&m), virt::persistent_disk_name(&m)].map(|d| sys::join(&[state, &d]));
    let files = |d: &String| machine::beside(d).into_iter().any(|(f, _)| machine::exists(&f) || machine::exists(&machine::unfinished(&f)));
    disks.iter().any(|d| !machine::folders(d).is_empty() || files(d))
}

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("forget");
    fs.string("state-dir", &default_state_dir(io), "the state folder the guest was started with");
    fs.bool("delete-disk", false, "also delete the guest's own disk");
    fs.bool("yes", false, "don't ask");
    fs.bool("i-know", false, "allow a state folder other than the service's");
    let mut stderr = vec![];
    let r = flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    let [name] = pos.as_slice() else { return Err(USAGE.into()) };
    if io.euid != 0 {
        return Err("forget: this needs an administrator. Run it with sudo".into());
    }
    let state = sys::clean(&fs.str("state-dir"));
    check_root_state_dir(io, &state, fs.is_true("i-know"))?;
    let p = Places { state: &state, limbo_root: instances::DEFAULT_LIMBO_ROOT, instances: instances::DEFAULT_DIR, kernel: layer::KERNEL };
    forget(name, fs.is_true("delete-disk"), fs.is_true("yes"), &p, &engine::Exec, io)
}

fn forget(name: &str, delete_disk: bool, yes: bool, p: &Places, runner: &dyn Runner, io: &mut Io) -> Result<(), Fail> {
    if !name_ok(name) {
        return Err(format!("forget: {} isn't a valid guest name", quote(name)).into());
    }
    if runs::run_id_ok(name) {
        return Err(format!("forget: {name} is a validation run. Limbo's service deletes those when it starts").into());
    }
    let entry = sys::join(&[p.instances, &format!("{name}.json")]);
    match std::fs::symlink_metadata(&entry) {
        Ok(_) => return Err(format!("forget: {name} is a registered instance. To remove it: sudo limbo instance remove {name}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(sys::go_path_error("lstat", &entry, &e).into()),
    }
    let record = engine::manifest_path(p.state, name);
    let (m, record) = if machine::exists(&record) || !left_behind(p.state, name) {
        (engine::load_guest(p.state, name)?, record)
    } else {
        (Manifest { name: name.into(), ..Manifest::default() }, "MANIFEST".into())
    };
    not_held(p, name)?;
    gone_from_libvirt(runner, &m, &record)?;
    // (LIM-63: whether its card came back is looked at last)
    // (and the key of its disk is still in memory while the kernel has the device)
    if machine::exists(&crate::hostpolicy::Policy::note_path(p.state, name)) || layer::is_open(p.kernel, name) {
        return Err(format!(
            "forget: {name} wasn't shut down completely. Nothing was deleted. Shut it down first: sudo limbo down {record}"
        )
        .into());
    }
    let plan = plan(p, &m, delete_disk)?;
    // (without a record there may be nothing but a disk that stays)
    if !plan.delete.is_empty() {
        let _ = writeln!(io.out, "This deletes what guest {name} left:");
    }
    for f in &plan.delete {
        let _ = writeln!(io.out, "  {}  ({})", quote(&f.path), f.what);
    }
    if !plan.stays.is_empty() {
        let _ = writeln!(io.out, "This stays:");
        for (path, why) in &plan.stays {
            let _ = writeln!(io.out, "  {}  ({why})", quote(path));
        }
    }
    let _ = io.out.flush();
    if plan.delete.is_empty() {
        return Ok(());
    }
    if !yes {
        let _ = write!(io.err, "You can't undo this. Type yes to continue: ");
        let _ = io.err.flush();
        if trim_space(&commands::read_line(io.stdin, usize::MAX)) != b"yes" {
            return Err("forget: canceled. Nothing was deleted".into());
        }
        // the question may have waited for long
        not_held(p, name)?;
        gone_from_libvirt(runner, &m, &record)?;
    }
    let files = plan.delete.iter().map(|f| quote(&f.path)).collect::<Vec<_>>().join(" ");
    let mut who = (io.env)("SUDO_USER");
    if who.is_empty() {
        who = (io.env)("USER");
    }
    let log = events::Logger::open_go(&sys::join(&[p.state, "events.jsonl"]))?;
    log.emit(events::GUEST_FORGET, name, detail([("files", &files), ("user", &who)])).map_err(|e| Fail::Msg(sys::go_err(&e)))?;
    Subnets { path: sys::join(&[p.state, "subnets.json"]), in_use: None }.release(name)?;
    for f in &plan.delete {
        f.delete().map_err(|e| format!("forget: {e}. The rest is still there. Run the command again"))?;
    }
    let _ = writeln!(io.out, "Limbo has forgotten {name}.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::CmdErr;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    /// Limbo's folders in a temporary one, with a guest started by hand and taken down: a seed CD with its key beside it, a
    /// console log, its own disk.
    struct Host {
        root: String,
        /// what libvirt answers, one answer a question (the last one again), None: it cannot be asked
        libvirt: Mutex<Vec<Option<&'static str>>>,
        /// someone holds the guest as soon as libvirt has been asked
        held_meanwhile: AtomicBool,
    }

    impl Runner for Host {
        fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
            panic!("forget only asks: {name} {args:?}")
        }
        fn output(&self, _: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
            assert!(name == "virsh" && args.ends_with(&["--all".to_string(), "--name".to_string()]), "{name} {args:?}");
            if self.held_meanwhile.swap(false, Ordering::Relaxed) {
                let store = Store::open(&format!("{}/state/quarantine", self.root)).unwrap();
                store.quarantine("lab", "looked odd", "human:ada", "restrict", None).unwrap();
            }
            let mut l = self.libvirt.lock().unwrap();
            let a = if l.len() > 1 { l.remove(0) } else { l[0] };
            a.map(String::from).ok_or(CmdErr::new("virsh: failed to connect".into()))
        }
    }

    const EVERYTHING: [&str; 7] = [
        "guest/seed.iso",
        "guest/console.log",
        "guest/ssh_host_ed25519_key",
        "state/lab.disk.qcow2",
        "state/lab.network.xml",
        "state/lab.domain.xml",
        "state/lab.manifest.json",
    ];

    impl Host {
        fn new(tag: &str) -> Host {
            let root = std::env::temp_dir().join(format!("lim34-{tag}-{}", std::process::id())).to_str().unwrap().to_string();
            let _ = std::fs::remove_dir_all(&root);
            for d in ["state", "guest", "images", "exchange", "instances", "outside"] {
                std::fs::create_dir_all(format!("{root}/{d}")).unwrap();
            }
            let h = Host { root, libvirt: Mutex::new(vec![Some("limbo-other\n\n")]), held_meanwhile: AtomicBool::new(false) };
            for f in EVERYTHING {
                h.write(f, "x");
            }
            h.record("lab", "guest/seed.iso", "guest/console.log");
            h.write("state/subnets.json", r#"{"lab": 4, "other": 5}"#);
            h
        }
        fn write(&self, f: &str, text: &str) {
            std::fs::write(format!("{}/{f}", self.root), text).unwrap();
        }
        fn record(&self, name: &str, iso: &str, log: &str) {
            let r = &self.root;
            let text = format!(
                r#"{{"name":"{name}","os":"linux","image":{{"path":"{r}/images/base.qcow2","sha256":"{}"}},"exchange_dir":"{r}/outside","access":{{"user":"analyst"}},"app":{{"name":"A","exec":"a"}},"provision":{{"seed_iso":"{r}/{iso}"}},"console_log":"{r}/{log}"}}"#,
                "a".repeat(64)
            );
            let m = crate::manifest::parse(text.as_bytes()).unwrap();
            self.write(&format!("state/{name}.manifest.json"), &m.json());
        }
        fn has(&self, f: &str) -> bool {
            std::fs::symlink_metadata(format!("{}/{f}", self.root)).is_ok()
        }
        fn left(&self) -> Vec<&'static str> {
            EVERYTHING.into_iter().filter(|f| self.has(f)).collect()
        }
        /// (the result, what it printed)
        fn forget(&self, name: &str, delete_disk: bool, answer: Option<&str>) -> (Result<(), String>, String) {
            let (state, instances) = (format!("{}/state", self.root), format!("{}/instances", self.root));
            let p = Places { state: &state, limbo_root: &self.root, instances: &instances, kernel: &format!("{}/block", self.root) };
            let (mut out, mut err) = (vec![], vec![]);
            let mut io = Io {
                env: &|k| if k == "SUDO_USER" { "ada".into() } else { String::new() },
                euid: 0,
                stdin: &mut answer.unwrap_or("").as_bytes(),
                stdin_is_char_device: false,
                out: &mut out,
                err: &mut err,
            };
            let r = forget(name, delete_disk, answer.is_none(), &p, self, &mut io).map_err(|e| match e {
                Fail::Msg(m) => m,
                _ => "silent".into(),
            });
            (r, String::from_utf8(out).unwrap())
        }
        /// It refuses with `why` and everything is as it was.
        fn refused(&self, name: &str, answer: Option<&str>, why: &str) {
            let (r, _) = self.forget(name, true, answer);
            let e = r.expect_err(why);
            assert!(e.contains(why), "{e}");
            assert_eq!(self.left(), EVERYTHING, "{why}");
            assert!(!self.has("state/events.jsonl"), "{why}");
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn a_guest_started_by_hand_is_forgotten_with_its_cd_and_console_log() {
        let h = Host::new("all");
        let (r, out) = h.forget("lab", false, Some("yes\n"));
        r.unwrap();
        assert_eq!(h.left(), ["guest/ssh_host_ed25519_key", "state/lab.disk.qcow2"]);
        // it named exactly what it deleted, and what it left
        let (gone, stays) = out.split_once("This stays:\n").unwrap();
        let named = |s: &str| -> Vec<String> {
            s.lines().filter_map(|l| l.strip_prefix(&format!("  \"{}/", h.root))?.split('"').next().map(String::from)).collect()
        };
        assert_eq!(
            named(gone),
            ["guest/seed.iso", "guest/console.log", "state/lab.network.xml", "state/lab.domain.xml", "state/lab.manifest.json"]
        );
        assert_eq!(named(stays), ["state/lab.disk.qcow2", "outside", "guest/ssh_host_ed25519_key"]);
        assert!(h.has("outside") && h.has("images"));
        let log = std::fs::read_to_string(format!("{}/state/events.jsonl", h.root)).unwrap();
        assert!(
            log.contains(r#""kind":"guest.forget","guest":"lab""#) && log.contains(r#""user":"ada""#) && log.contains("/guest/seed.iso"),
            "{log}"
        );
        let subnets = std::fs::read_to_string(format!("{}/state/subnets.json", h.root)).unwrap();
        assert!(!subnets.contains("lab") && subnets.contains("other"), "{subnets}");
        // and now nothing is known of it
        assert!(h.forget("lab", false, None).0.unwrap_err().contains("no record"));

        let h = Host::new("disk");
        h.forget("lab", true, None).0.unwrap();
        assert_eq!(h.left(), ["guest/ssh_host_ed25519_key"]);
    }

    /// The folders a guest's machines may have left (LIM-54): of its throwaway disk, and of its own, a snapshot's and two that
    /// restores left among them; each with its words.
    const FOLDERS: [(&str, &str); 5] = [
        ("lab.overlay.qcow2.machine", "its throwaway disk's firmware variables and TPM state"),
        ("lab.disk.qcow2.machine", "its firmware variables and its TPM's state"),
        ("lab.disk.qcow2.machine.limbo-20261201T120000Z", "firmware variables and TPM state of a snapshot"),
        ("lab.disk.qcow2.machine.new", "firmware variables and TPM state left by an interrupted restore"),
        ("lab.disk.qcow2.machine.old", "firmware variables and TPM state left by an interrupted restore"),
    ];

    impl Host {
        fn with_machines(tag: &str) -> Host {
            let h = Host::new(tag);
            for f in FOLDERS.iter().map(|f| f.0).chain(["lab-2.disk.qcow2.machine", "other.disk.qcow2.machine"]) {
                std::fs::create_dir_all(format!("{}/state/{f}/tpm", h.root)).unwrap();
                h.write(&format!("state/{f}/vars.fd"), "x");
            }
            h
        }
        /// Those of the guest's folders that are left, after everything it printed was checked against them.
        fn machines_left(&self, out: &str) -> Vec<&'static str> {
            let (gone, stays) = out.split_once("This stays:\n").unwrap_or((out, ""));
            for (f, what) in FOLDERS {
                let line = format!("/state/{f}\"  ({what}");
                let (listed, not) = if self.has(&format!("state/{f}")) { (stays, gone) } else { (gone, stays) };
                assert!(listed.contains(&line) && !not.contains(&line), "{f}: {out}");
            }
            for f in ["lab-2", "other"] {
                assert!(self.has(&format!("state/{f}.disk.qcow2.machine/vars.fd")), "another guest's");
            }
            FOLDERS.into_iter().map(|f| f.0).filter(|f| self.has(&format!("state/{f}"))).collect()
        }
    }

    /// LIM-54: what a machine remembers goes with its disk or stays with it, and is named either way; without a disk it
    /// belongs to nothing and goes.
    #[test]
    fn what_a_guests_machine_remembers_goes_or_stays_with_its_disk() {
        let of_its_own = FOLDERS[1..].iter().map(|f| f.0).collect::<Vec<_>>();
        for (case, delete_disk, stays) in [("kept", false, true), ("deleted", true, false), ("used", true, true), ("gone", false, false)] {
            let h = Host::with_machines(&format!("machine-{case}"));
            if case == "used" {
                h.record("other", "guest/other.iso", "guest/other.log");
                let other = std::fs::read_to_string(format!("{}/state/other.manifest.json", h.root)).unwrap();
                h.write("state/other.manifest.json", &other.replace("/images/base.qcow2", "/state/lab.disk.qcow2"));
            }
            if case == "gone" {
                std::fs::remove_file(format!("{}/state/lab.disk.qcow2", h.root)).unwrap();
            }
            let (r, out) = h.forget("lab", delete_disk, None);
            r.unwrap();
            assert_eq!(h.has("state/lab.disk.qcow2"), stays, "{case}");
            assert_eq!(h.machines_left(&out), if stays { of_its_own.clone() } else { vec![] }, "{case}");
        }
        // a link in a folder's place is not followed, and stays
        let h = Host::new("machine-link");
        h.write("outside/vars.fd", "x");
        symlink("../outside", format!("{}/state/{}", h.root, FOLDERS[1].0)).unwrap();
        let (r, out) = h.forget("lab", true, None);
        r.unwrap();
        assert!(h.has("outside/vars.fd") && out.contains(&format!("/state/{}\"  (a link)", FOLDERS[1].0)), "{out}");
    }

    /// LIM-54: without a record (an instance that was removed, a deletion that was cut off) a guest is still known by such
    /// folders, under the same rules; a damaged record is one, and says more than they do.
    #[test]
    fn folders_that_a_cut_off_deletion_left_are_forgotten_without_a_record() {
        let h = Host::with_machines("leftovers");
        let record = format!("{}/state/lab.manifest.json", h.root);
        std::fs::write(&record, "{").unwrap();
        assert!(h.forget("lab", true, None).0.unwrap_err().contains("no record of a running guest"));
        std::fs::remove_file(&record).unwrap();
        *h.libvirt.lock().unwrap() = vec![Some("limbo-lab\n")];
        assert!(h.forget("lab", true, None).0.unwrap_err().contains("wasn't shut down completely"));
        *h.libvirt.lock().unwrap() = vec![Some("\n")];
        // the disk of an instance that was removed without it
        let (r, out) = h.forget("lab", false, None);
        r.unwrap();
        assert!(h.machines_left(&out).len() == 4 && h.has("state/lab.disk.qcow2"), "{out}");
        // nothing else goes, so nothing is asked and nothing claimed
        let (r, out) = h.forget("lab", false, Some(""));
        r.unwrap();
        assert!(out.starts_with("This stays:\n") && out.lines().count() == 6 && h.has("state/lab.disk.qcow2"), "{out}");
        h.held_meanwhile.store(true, Ordering::Relaxed);
        assert!(h.forget("lab", true, Some("yes\n")).0.unwrap_err().contains("is held"));
        assert!(h.has("state/lab.disk.qcow2"));

        let h = Host::with_machines("leftovers-alone");
        for f in EVERYTHING {
            std::fs::remove_file(format!("{}/{f}", h.root)).unwrap();
        }
        let (r, out) = h.forget("lab", false, None);
        r.unwrap();
        assert_eq!(h.machines_left(&out), [""; 0]);
        assert!(h.forget("lab", false, None).0.unwrap_err().contains("no record"));
    }

    /// LIM-60, LIM-55: the UUID that Windows knows a guest by, and the note that its disk is VirtIO's, go with the disk or stay with it,
    /// and are named either way. Each is enough to know a guest by whose instance was removed, so what that left can be deleted.
    #[test]
    fn the_uuid_and_the_note_of_virtio_go_or_stay_with_the_disk() {
        for (end, what) in [("uuid", "its UUID"), ("virtio", "the note that its disk is VirtIO's"), ("q35", "the version of its machine")] {
            let (file, others) = (format!("state/lab.disk.qcow2.{end}"), format!("state/lab-2.disk.qcow2.{end}"));
            let h = Host::new(end);
            for f in [&file, &others] {
                h.write(f, "x");
            }
            let (r, out) = h.forget("lab", false, None);
            r.unwrap();
            assert!(h.has(&file) && h.has("state/lab.disk.qcow2"), "{out}");
            assert!(out.contains(&format!("/lab.disk.qcow2.{end}\"  ({what}; it stays with the disk)")), "{out}");
            let (r, out) = h.forget("lab", true, None);
            r.unwrap();
            assert!(!h.has(&file) && !h.has("state/lab.disk.qcow2"), "{out}");
            assert!(out.contains(&format!("/lab.disk.qcow2.{end}\"  ({what})")), "{out}");
            assert!(h.has(&others) && h.forget("lab", true, None).0.unwrap_err().contains("no record"));
            // without its disk it says nothing
            h.write(&file, "x");
            h.forget("lab", false, None).0.unwrap();
            assert!(!h.has(&file));
            // what a kill left of writing it goes, also when the disk stays (LIM-66)
            let cut = format!("{file}.tmp");
            for disk in [true, false] {
                h.write(&cut, "x");
                if disk {
                    h.write("state/lab.disk.qcow2", "x");
                }
                let (r, out) = h.forget("lab", false, None);
                r.unwrap();
                assert!(!h.has(&cut) && out.contains("(an unfinished note)"), "{out}");
                assert_eq!(h.has("state/lab.disk.qcow2"), disk);
                let _ = std::fs::remove_file(format!("{}/state/lab.disk.qcow2", h.root));
            }
        }
    }

    /// Libvirt's log keeper starts a new console log when one is full: the older parts go with it, a file that only looks
    /// like one stays, and so do all of them when the log itself is not this guest's alone.
    #[test]
    fn the_older_parts_of_the_console_log_go_with_it() {
        let h = Host::new("parts");
        let others = ["guest/console.log.old", "guest/console.log.", "guest/console.logs.0"];
        for f in ["guest/console.log.0", "guest/console.log.1"].iter().chain(&others) {
            h.write(f, "x");
        }
        let (r, out) = h.forget("lab", false, None);
        r.unwrap();
        assert!(!h.has("guest/console.log.0") && !h.has("guest/console.log.1"), "{out}");
        assert!(out.contains("/guest/console.log.1\"  (an older part of its console log)"), "{out}");
        for f in others {
            assert!(h.has(f) && out.contains(&format!("/{f}\"  (next to its seed CD")), "{f}: {out}");
        }

        let h = Host::new("parts-shared");
        h.record("other", "guest/other.iso", "guest/console.log");
        h.write("guest/console.log.0", "x");
        let (r, out) = h.forget("lab", false, None);
        r.unwrap();
        assert!(h.has("guest/console.log") && h.has("guest/console.log.0"), "{out}");
        assert!(out.contains("/guest/console.log.0\"  (guest other uses it too)"), "{out}");
    }

    /// With --delete-disk too, a disk another guest's record names stays; so does a CD the manifest uses for something else.
    #[test]
    fn a_disk_another_guest_uses_stays() {
        let h = Host::new("base");
        h.record("other", "guest/other.iso", "guest/other.log");
        let other = std::fs::read_to_string(format!("{}/state/other.manifest.json", h.root)).unwrap();
        h.write("state/other.manifest.json", &other.replace("/images/base.qcow2", "/state/lab.disk.qcow2"));
        let (r, out) = h.forget("lab", true, None);
        r.unwrap();
        assert!(h.has("state/lab.disk.qcow2") && out.contains("its own disk; guest other uses it too"), "{out}");

        let h = Host::new("twice");
        h.record("lab", "guest/base.qcow2", "guest/console.log");
        h.write("guest/base.qcow2", "x");
        let own = std::fs::read_to_string(format!("{}/state/lab.manifest.json", h.root)).unwrap();
        h.write("state/lab.manifest.json", &own.replace("/images/base.qcow2", "/guest/base.qcow2"));
        let (r, out) = h.forget("lab", true, None);
        r.unwrap();
        assert!(h.has("guest/base.qcow2") && out.contains("the manifest names it as something else too"), "{out}");
    }

    #[test]
    fn a_guest_that_may_still_be_there_is_refused() {
        let h = Host::new("refused");
        let libvirt = |answers: Vec<Option<&'static str>>| *h.libvirt.lock().unwrap() = answers;
        libvirt(vec![Some("limbo-lab\nlimbo-other\n\n")]);
        h.refused("lab", None, "Shut it down first: sudo limbo down");
        // its network alone is still there
        libvirt(vec![Some("\n"), Some("default\nlimbo-lab\n\n")]);
        h.refused("lab", None, "Shut it down first: sudo limbo down");
        libvirt(vec![None]);
        h.refused("lab", None, "couldn't ask libvirt whether lab still exists, so nothing was deleted");
        // started while the question waited
        libvirt(vec![Some("\n"), Some("\n"), Some("limbo-lab\n")]);
        h.refused("lab", Some("yes\n"), "Shut it down first: sudo limbo down");
        libvirt(vec![Some("\n")]);
        for answer in ["", "y\n", "no\n"] {
            h.refused("lab", Some(answer), "canceled");
        }
        // LIM-63: whether its card is back was not looked at yet
        h.write("state/lab.drivers", "x");
        h.refused("lab", None, "wasn't shut down completely");
        std::fs::remove_file(format!("{}/state/lab.drivers", h.root)).unwrap();
        std::fs::create_dir_all(format!("{}/block/dm-3/dm", h.root)).unwrap();
        h.write("block/dm-3/dm/name", "limbo-layer-lab\n");
        h.refused("lab", None, "wasn't shut down completely");
        std::fs::remove_dir_all(format!("{}/block", h.root)).unwrap();
        // held while the question waited, and before it
        h.held_meanwhile.store(true, Ordering::Relaxed);
        h.refused("lab", Some("yes\n"), "is held");
        h.refused("lab", None, "is held");
    }

    #[test]
    fn only_a_guest_started_by_hand_is_forgotten() {
        let h = Host::new("names");
        for odd in ["../lab", "lab/", "LAB", "", "lab.manifest", "lab\n", "/etc/passwd"] {
            h.refused(odd, None, "isn't a valid guest name");
        }
        h.refused("r0123abcd", None, "validation run");
        h.refused("nobody", None, "no record");
        h.write("instances/lab.json", "{}");
        h.refused("lab", None, "sudo limbo instance remove lab");
        let mut io = Io {
            env: &|_| String::new(),
            euid: 1000,
            stdin: &mut std::io::empty(),
            stdin_is_char_device: false,
            out: &mut std::io::sink(),
            err: &mut std::io::sink(),
        };
        let r = run(&["lab".to_string(), "--yes".to_string()], &mut io);
        assert!(matches!(r, Err(Fail::Msg(m)) if m.contains("this needs an administrator")));
    }

    #[test]
    fn nothing_outside_limbos_folders_or_of_another_guest_is_deleted() {
        // (the CD the manifest names, the file that must survive, the reason given)
        for (iso, keeps, why) in [
            ("outside/link.iso", "outside/link.iso", "a link"),
            ("linked/seed.iso", "outside/seed.iso", "behind a link"),
            ("images/base.qcow2", "images/base.qcow2", "isn't only for this guest"),
            ("exchange/seed.iso", "exchange/seed.iso", "isn't only for this guest"),
            ("state/events.jsonl", "state/events.jsonl", "the state folder's own"),
            ("state/other.manifest.json", "state/other.manifest.json", "the state folder's own"),
            ("state/lab.disk.qcow2", "state/lab.disk.qcow2", "the state folder's own"),
            ("state/quarantine/q.json", "state/quarantine/q.json", "isn't only for this guest"),
            ("guest/shared.iso", "guest/shared.iso", "guest other uses it too"),
            ("guest/registered.iso", "guest/registered.iso", "guest reg uses it too"),
            ("guest", "guest/ssh_host_ed25519_key", "not a plain file"),
            ("outside/seed.iso", "outside/seed.iso", "in its shared folder"),
        ] {
            let h = Host::new("outside");
            h.record("other", "guest/shared.iso", "guest/other.log");
            let reg =
                std::fs::read_to_string(format!("{}/state/other.manifest.json", h.root)).unwrap().replace("shared.iso", "registered.iso");
            h.write("instances/reg.json", &format!(r#"{{"manifest":{reg}}}"#));
            std::fs::create_dir_all(format!("{}/state/quarantine", h.root)).unwrap();
            symlink("outside", format!("{}/linked", h.root)).unwrap();
            h.record("lab", iso, "guest/console.log");
            if iso == "outside/link.iso" {
                // a link where nothing else is wrong
                h.record("lab", "guest/link.iso", "guest/console.log");
                h.write("outside/link.iso", "a person's");
                symlink("../outside/link.iso", format!("{}/guest/link.iso", h.root)).unwrap();
            } else if !Path::new(&format!("{}/{keeps}", h.root)).exists() && !keeps.ends_with("q.json") && !keeps.ends_with("events.jsonl")
            {
                h.write(keeps, "a person's");
            }
            let q = r#"{"id":"q-1","guest":"other","reason":"x","source":"x","level":"restrict","status":"open","opened":"2026-01-01T00:00:00Z"}"#;
            h.write("state/quarantine/q.json", q);
            let (r, out) = h.forget("lab", false, None);
            r.unwrap();
            assert!(h.has(keeps), "{iso}");
            assert!(out.split_once("This stays:").unwrap().1.contains(why), "{iso}: {out}");
            assert!(!h.has("guest/console.log") && !h.has("state/lab.manifest.json"), "{iso}: the rest is forgotten");
        }
        // a path outside altogether
        let h = Host::new("etc");
        let m = std::fs::read_to_string(format!("{}/state/lab.manifest.json", h.root)).unwrap();
        h.write("state/lab.manifest.json", &m.replace(&format!("{}/guest/seed.iso", h.root), "/nonexistent-limbo/seed.iso"));
        let (r, out) = h.forget("lab", false, None);
        r.unwrap();
        assert!(out.contains("\"/nonexistent-limbo/seed.iso\"  (outside Limbo's folders)"), "{out}");
        // a record that is a link: nothing at all is deleted
        let h = Host::new("record");
        std::fs::rename(format!("{}/state/lab.domain.xml", h.root), format!("{}/outside/d", h.root)).unwrap();
        symlink("../outside/d", format!("{}/state/lab.domain.xml", h.root)).unwrap();
        h.refused("lab", None, ": a link. Nothing was deleted");
    }

    /// A file swapped after it was named is not the file that was named.
    #[test]
    fn a_file_put_in_the_place_of_a_named_one_stays() {
        let h = Host::new("swap");
        let iso = format!("{}/guest/seed.iso", h.root);
        let f = beneath(&h.root, &iso, "its seed CD").unwrap().unwrap();
        h.write("guest/new", "another");
        std::fs::rename(format!("{}/guest/new", h.root), &iso).unwrap();
        assert!(f.delete().unwrap_err().contains("replaced by another file"));
        assert_eq!(std::fs::read_to_string(&iso).unwrap(), "another");
    }
}
