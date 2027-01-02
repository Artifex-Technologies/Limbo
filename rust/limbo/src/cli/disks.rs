//! `limbo disks` (LIM-71): the disks, base images and CDs that Limbo keeps, the largest first, each with who uses it and whether it can
//! go, and `limbo disks remove FILE`. Root, on the files themselves, as `limbo forget`. Whoever deletes a base image breaks every guest
//! on it, so a file goes only when nothing that Limbo or libvirt knows names it, by any of its names, and nobody has it open; when that
//! cannot be told, it stays. A CD is never deleted here (an installer may be there on purpose for the next guest), and evidence, held
//! guests' disks and what people exchanged with guests are not even offered.

use super::commands::{self, trim_space, Fail, Io};
use super::flags::{self, FlagSet};
use super::forget::{find, Found};
use super::local::{check_root_state_dir, default_state_dir};
use super::{tabw, text};
use crate::engine::{self, Ctx, Runner};
use crate::events::{self, Emitter};
use crate::gojson::{self, Obj, Value};
use crate::gotext::quote;
use crate::quarantine::Store;
use crate::{detail, disk, instances, machine, sys};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{FileExt, MetadataExt};

const USAGE: &str =
    "usage: limbo disks [--json] | limbo disks remove FILE [--yes]   (with sudo; the disks, base images, and CDs that Limbo keeps)";

/// Folders that are not looked into: evidence, what waits for a verdict, and what people and guests gave each other.
const APART: [&str; 6] = ["evidence", "exchange", "exchange-held", "inbox", "quarantine", "samples"];
/// How deep, and how many files, are looked at. More than that is not Limbo's doing, and then nothing can go.
const DEPTH: usize = 6;
const MOST: usize = 20_000;
/// The largest file that is read as a manifest, and how many images may lie on each other.
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_BELOW: usize = 16;

/// Where Limbo keeps things (the tests give their own).
struct Places<'a> {
    state: &'a str,
    limbo_root: &'a str,
    instances: &'a str,
    profiles: &'a str,
}

/// A file by what it is and not by its name: a link or a second name leads to the same one.
type Id = (u64, u64);

fn id_of(path: &str) -> Option<Id> {
    std::fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| (m.dev(), m.ino()))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Cd,
    Image,
    Own,
    Throwaway,
}

impl Kind {
    fn of(path: &str) -> Option<Kind> {
        let f = sys::open_plain(path, false).ok()?;
        let mut at = [0u8; 5];
        if f.read_exact_at(&mut at[..4], 0).is_ok() && &at[..4] == b"QFI\xfb" {
            return Some(match path {
                p if p.ends_with(".disk.qcow2") => Kind::Own,
                p if p.ends_with(".overlay.qcow2") => Kind::Throwaway,
                _ => Kind::Image,
            });
        }
        let cd = f.read_exact_at(&mut at, 32_769).is_ok() && (&at == b"CD001" || &at == b"BEA01");
        (cd || path.ends_with(".iso")).then_some(Kind::Cd)
    }
    fn text(self) -> &'static str {
        match self {
            Kind::Cd => "CD",
            Kind::Image => "base image",
            Kind::Own => "guest's disk",
            Kind::Throwaway => "throwaway disk",
        }
    }
}

struct Kept {
    path: String,
    id: Id,
    kind: Kind,
    /// what deleting it gives back, with what belongs to the disk
    bytes: i64,
    /// the file has another name too, which keeps its space
    named_twice: bool,
    snapshots: usize,
    used_by: BTreeSet<String>,
    /// why it stays; None: it can go
    stays: Option<String>,
}

impl Kept {
    /// The guest whose disk it is by its name.
    fn guest(&self) -> Option<String> {
        let f = sys::base(&self.path);
        f.strip_suffix(".disk.qcow2").or(f.strip_suffix(".overlay.qcow2")).map(String::from)
    }
    fn json(&self) -> String {
        let o = Obj::new().str("path", &self.path).str("kind", self.kind.text()).int("bytes", self.bytes);
        let o = o.int("snapshots", self.snapshots as i64).strs("used_by", &self.used_by.iter().cloned().collect::<Vec<_>>());
        o.bool("can_go", self.stays.is_none()).str("why", self.stays.as_deref().unwrap_or_default()).end()
    }
}

#[derive(Default)]
struct Listing {
    files: Vec<Kept>,
    /// the space of the folders that are not looked into
    apart: i64,
}

/// What lies in Limbo's folders: disks and CDs, and the files that may be manifests.
#[derive(Default)]
struct Walk {
    disks: Vec<(String, Kind)>,
    manifests: Vec<String>,
    apart: i64,
    seen: usize,
    /// why the look was not a whole one
    cut: Option<String>,
}

impl Walk {
    fn folder(&mut self, dir: &str, depth: usize) {
        let files = match sys::read_dir_sorted(dir) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => return self.cut = Some(sys::go_path_error("open", dir, &e)),
        };
        for (name, what) in files {
            let path = sys::join(&[dir, &name]);
            self.seen += 1;
            if self.seen > MOST || depth > DEPTH {
                return self.cut = Some(format!("there are too many files in {dir} to look at all of them"));
            }
            if what.is_dir() {
                match APART.contains(&name.as_str()) {
                    true => self.apart += disk::usage(&path),
                    // (what a machine remembers is counted with its disk)
                    false if name.contains(".qcow2.machine") => {}
                    false => self.folder(&path, depth + 1),
                }
            } else if what.is_file() {
                if name.ends_with(".json") {
                    self.manifests.push(path);
                } else if let Some(kind) = Kind::of(&path) {
                    self.disks.push((path, kind));
                }
            }
        }
    }
}

/// Who uses which file, and why that may not be all.
#[derive(Default)]
struct Uses {
    by: BTreeMap<Id, BTreeSet<String>>,
    unsure: Option<String>,
}

impl Uses {
    /// `who` uses the file and every image that it lies on.
    fn add(&mut self, path: &str, who: &str) {
        let mut path = path.to_string();
        for _ in 0..MAX_BELOW {
            let Some(id) = id_of(&path) else { return };
            self.by.entry(id).or_default().insert(who.into());
            match disk::backing_file(&path) {
                Ok(below) if !below.is_empty() => {
                    path = if below.starts_with('/') { below } else { sys::join(&[&sys::dir(&path), &below]) }
                }
                _ => return,
            }
        }
    }

    /// Everything that a manifest names, wherever in it. `needed`: one that cannot be read leaves a doubt about all files.
    fn manifest(&mut self, path: &str, who: &str, needed: bool) {
        let read = || -> Result<Value, String> {
            let len = std::fs::metadata(path).map_err(|e| sys::go_path_error("stat", path, &e))?.len();
            if len > MAX_MANIFEST {
                return Err(format!("{path} is too large for a manifest"));
            }
            let text = std::fs::read(path).map_err(|e| sys::go_path_error("read", path, &e))?;
            gojson::parse(&text).map_err(|_| format!("{path} isn't JSON"))
        };
        match read() {
            Ok(v) => strings(&v, &mut |s| self.add(s, who)),
            Err(e) if needed => self.unsure = Some(e),
            Err(_) => {}
        }
    }

    /// The manifests of a folder: the instances, or the validation profiles.
    fn folder(&mut self, dir: &str, who: &str) {
        match sys::read_dir_sorted(dir) {
            Ok(files) => {
                for (f, name) in files.iter().filter_map(|(f, _)| Some((f, f.strip_suffix(".json")?))) {
                    self.manifest(&sys::join(&[dir, f]), &format!("{who} {name}"), true);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => self.unsure = Some(sys::go_path_error("open", dir, &e)),
        }
    }

    /// The machines libvirt knows, running or not, Limbo's and others.
    fn libvirt(&mut self, runner: &dyn Runner) {
        let ask = |args: &[&str]| {
            let args: Vec<String> = ["-c", engine::CONNECT].iter().chain(args).map(|a| a.to_string()).collect();
            runner.output(&Ctx::background().with_timeout(engine::ASK_LIBVIRT), "virsh", &args)
        };
        let silent = |e: engine::CmdErr| Some(format!("couldn't ask libvirt what its virtual machines use: {}", e.text));
        let names = match ask(&["list", "--all", "--name"]) {
            Ok(n) => n,
            Err(e) => return self.unsure = silent(e),
        };
        for name in names.lines().map(str::trim).filter(|n| !n.is_empty()) {
            let who = match name.strip_prefix("limbo-") {
                Some(guest) => format!("guest {guest}"),
                None => format!("the virtual machine {name}"),
            };
            match ask(&["dumpxml", "--", name]) {
                Ok(xml) => {
                    for value in xml.split(['\'', '"']).filter(|v| v.starts_with('/')) {
                        self.add(&unescaped(value), &who);
                    }
                }
                Err(e) => self.unsure = silent(e),
            }
        }
    }
}

fn strings(v: &Value, each: &mut dyn FnMut(&str)) {
    match v {
        Value::String(s) if s.starts_with('/') => each(s),
        Value::Array(l) => l.iter().for_each(|v| strings(v, each)),
        Value::Object(l) => l.iter().for_each(|(_, v)| strings(v, each)),
        _ => {}
    }
}

fn unescaped(xml: &str) -> String {
    let s = [("&lt;", "<"), ("&gt;", ">"), ("&apos;", "'"), ("&#39;", "'"), ("&quot;", "\""), ("&#34;", "\"")];
    s.iter().fold(xml.to_string(), |t, (a, b)| t.replace(a, b)).replace("&amp;", "&")
}

/// Whether a program has a lock on the file, as QEMU has on every disk of a running machine.
fn in_use(path: &str) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(f) = sys::open_plain(path, false) else { return true };
    // SAFETY: all zeros is a valid flock (the whole file), and the call only writes into it
    let mut l: libc::flock = unsafe { std::mem::zeroed() };
    (l.l_type, l.l_whence) = (libc::F_WRLCK as _, libc::SEEK_SET as _);
    unsafe { libc::fcntl(f.as_raw_fd(), libc::F_OFD_GETLK, &mut l) != 0 || l.l_type != libc::F_UNLCK as libc::c_short }
}

/// What lies beside a guest's disk and belongs to it: it goes with it.
fn belongings(disk: &str) -> Vec<(String, &'static str)> {
    let files = machine::beside(disk).into_iter().filter(|(f, _)| machine::exists(f));
    files.chain(machine::folders(disk).into_iter().map(|d| (d, "firmware variables and TPM state"))).collect()
}

fn look(p: &Places, runner: &dyn Runner) -> Result<Listing, String> {
    let mut walk = Walk::default();
    walk.folder(p.limbo_root, 0);
    if !p.state.starts_with(&format!("{}/", p.limbo_root)) {
        walk.folder(p.state, 0);
    }
    let mut uses = Uses { unsure: walk.cut.take(), ..Uses::default() };
    uses.folder(p.instances, "instance");
    uses.folder(p.profiles, "the validation profile");
    for path in &walk.manifests {
        match sys::base(path).strip_suffix(".manifest.json") {
            Some(guest) => uses.manifest(path, &format!("guest {guest}"), true),
            None => uses.manifest(path, &format!("the manifest {path}"), false),
        }
    }
    uses.libvirt(runner);
    // a disk that nobody else uses still needs the image below it
    for (path, _) in &walk.disks {
        if let Ok(below) = disk::backing_file(path) {
            if !below.is_empty() {
                uses.add(&below, &format!("the disk {path}"));
            }
        }
    }
    let mut files = vec![];
    for (path, kind) in walk.disks {
        let Ok(m) = std::fs::symlink_metadata(&path) else { continue };
        let id = (m.dev(), m.ino());
        let mut k = Kept {
            id,
            kind,
            bytes: if m.nlink() > 1 { 0 } else { disk::allocated(&path) },
            named_twice: m.nlink() > 1,
            snapshots: disk::snapshots(&path).map(|s| s.len()).unwrap_or_default(),
            used_by: uses.by.get(&id).cloned().unwrap_or_default(),
            stays: None,
            path,
        };
        if let Some(guest) = k.guest() {
            k.bytes += belongings(&k.path).iter().map(|(f, _)| disk::usage(f)).sum::<i64>();
            let folder = sys::dir(&k.path);
            // (a guest has its disk without naming it)
            if folder == p.state && machine::exists(&sys::join(&[p.instances, &format!("{guest}.json")])) {
                k.used_by.insert(format!("instance {guest}"));
            } else if machine::exists(&engine::manifest_path(&folder, &guest)) {
                k.used_by.insert(format!("guest {guest}"));
            }
            k.stays = held(&folder, &guest)?;
        }
        if k.stays.is_none() {
            k.stays = if !k.used_by.is_empty() {
                Some(format!("used by {}", k.used_by.iter().cloned().collect::<Vec<_>>().join(", ")))
            } else if kind == Kind::Cd {
                Some("it's a CD. You have to delete it yourself".into())
            } else if let Some(why) = &uses.unsure {
                Some(format!("couldn't find out whether something uses it: {why}"))
            } else {
                in_use(&k.path).then(|| "an app has it open".into())
            };
        }
        files.push(k);
    }
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    Ok(Listing { files, apart: walk.apart })
}

/// Why a held guest's disk stays, also when the guest is no longer there.
fn held(state: &str, guest: &str) -> Result<Option<String>, String> {
    let store = sys::join(&[state, "quarantine"]);
    if !machine::exists(&store) {
        return Ok(None);
    }
    Ok(Store::open(&store)?.holding(guest).map(|h| format!("evidence: guest {guest} is held ({}). Decide about it first", h.id)))
}

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("disks");
    fs.string("state-dir", &default_state_dir(io), "Limbo's state folder");
    fs.bool("json", false, "print JSON");
    fs.bool("yes", false, "remove: don't ask");
    fs.bool("i-know", false, "allow a state folder other than the service's");
    let mut stderr = vec![];
    let r = flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    let remove = match pos.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["list"] => None,
        ["remove", file] => Some(sys::clean(file)),
        _ => return Err(USAGE.into()),
    };
    if io.euid != 0 {
        return Err("disks: this needs an administrator. Run it with sudo".into());
    }
    let state = sys::clean(&fs.str("state-dir"));
    check_root_state_dir(io, &state, fs.is_true("i-know"))?;
    let p = Places {
        state: &state,
        limbo_root: instances::DEFAULT_LIMBO_ROOT,
        instances: instances::DEFAULT_DIR,
        profiles: crate::runs::DEFAULT_PROFILE_DIR,
    };
    match remove {
        Some(file) => delete(&file, fs.is_true("yes"), &p, &engine::Exec, io),
        None => list(fs.is_true("json"), &p, &engine::Exec, io),
    }
}

fn list(json: bool, p: &Places, runner: &dyn Runner, io: &mut Io) -> Result<(), Fail> {
    let kept = look(p, runner)?;
    let files = &kept.files;
    if json {
        let list = gojson::list(&files.iter().map(Kept::json).collect::<Vec<_>>());
        let _ = writeln!(io.out, "{}", Obj::new().raw("files", &list).int("apart_bytes", kept.apart).end());
        return Ok(());
    }
    let mut table = String::from("SIZE\tWHAT\tFILE\tUSED BY\n");
    for k in files {
        let more = match k.snapshots {
            0 => String::new(),
            1 => " (with a snapshot inside)".into(),
            n => format!(" (with {n} snapshots inside)"),
        };
        let size = if k.named_twice { "shared".into() } else { text::size(k.bytes) };
        let who = k.stays.as_deref().map_or("nothing (you can delete it)", |s| s.strip_prefix("used by ").unwrap_or(s));
        table += &format!("{size}\t{}\t{}\t{who}{more}\n", k.kind.text(), shown(&k.path));
    }
    if files.is_empty() {
        let _ = writeln!(io.out, "Limbo doesn't keep any disks, base images, or CDs here.");
    } else {
        let _ = io.out.write_all(&tabw::format(table.as_bytes()));
        let _ = writeln!(io.out, "\nTotal: {}.", text::size(files.iter().map(|k| k.bytes).sum()));
    }
    let free: Vec<&Kept> = files.iter().filter(|k| k.stays.is_none()).collect();
    if !free.is_empty() {
        let bytes = text::size(free.iter().map(|k| k.bytes).sum());
        let _ = writeln!(io.out, "You can free {bytes} of it: sudo limbo disks remove FILE");
    }
    if kept.apart > 0 {
        let _ = writeln!(io.out, "Not listed: evidence, samples, and shared folders ({}).", text::size(kept.apart));
    }
    Ok(())
}

/// A path as a terminal may show it: quoted only when there is something odd in it.
fn shown(path: &str) -> String {
    let q = quote(path);
    if q.len() == path.len() + 2 && !path.contains(' ') {
        path.into()
    } else {
        q
    }
}

/// The file as it can go now, or why it cannot.
fn can_go(file: &str, p: &Places, runner: &dyn Runner) -> Result<Kept, Fail> {
    let kept = look(p, runner)?.files.into_iter().find(|k| k.path == file);
    let k = kept.ok_or_else(|| format!("disks: {} isn't one of the files that limbo disks lists. Nothing was deleted", quote(file)))?;
    match &k.stays {
        Some(why) => Err(format!("disks: couldn't delete {}: {why}", quote(file)).into()),
        None => Ok(k),
    }
}

fn delete(file: &str, yes: bool, p: &Places, runner: &dyn Runner, io: &mut Io) -> Result<(), Fail> {
    let k = can_go(file, p, runner)?;
    let root = if file.starts_with(&format!("{}/", p.state)) { p.state } else { p.limbo_root };
    // the disk goes last: whatever fails before it can be tried again
    let mut paths = belongings(file);
    if k.guest().is_none() {
        paths.clear();
    }
    paths.push((file.to_string(), k.kind.text()));
    let mut plan: Vec<Found> = vec![];
    for (path, what) in paths {
        match find(root, &path, what) {
            Ok(Some(f)) => plan.push(f),
            Ok(None) => {}
            Err(why) => return Err(format!("disks: couldn't delete {}: {why}. Nothing was deleted", quote(&path)).into()),
        }
    }
    if plan.last().is_none_or(|f| f.id != k.id) {
        return Err(format!("disks: {} was replaced by another file. Nothing was deleted", quote(file)).into());
    }
    let _ = writeln!(io.out, "This deletes:");
    for f in &plan {
        let _ = writeln!(io.out, "  {}  ({})", quote(&f.path), f.what);
    }
    let _ = match k.guest() {
        Some(guest) => {
            let kept = if k.snapshots > 0 { ", and its snapshots" } else { "" };
            writeln!(io.out, "It holds everything that guest {guest} kept{kept}.")
        }
        None => writeln!(
            io.out,
            "No guest that Limbo knows about uses it. If a manifest in someone's own folder names it, that guest won't start anymore."
        ),
    };
    let _ = match k.named_twice {
        true => writeln!(io.out, "This doesn't free any space, because the file also has another name."),
        false => writeln!(io.out, "This frees {}.", text::size(k.bytes)),
    };
    let _ = io.out.flush();
    if !yes {
        let _ = write!(io.err, "You can't undo this. Type yes to continue: ");
        let _ = io.err.flush();
        if trim_space(&commands::read_line(io.stdin, usize::MAX)) != b"yes" {
            return Err("disks: canceled. Nothing was deleted".into());
        }
        // the question may have waited for long
        if can_go(file, p, runner)?.id != k.id {
            return Err(format!("disks: {} was replaced by another file. Nothing was deleted", quote(file)).into());
        }
    }
    let who = [(io.env)("SUDO_USER"), (io.env)("USER")].into_iter().find(|u| !u.is_empty()).unwrap_or_default();
    let log = events::Logger::open_go(&sys::join(&[p.state, "events.jsonl"]))?;
    let bytes = k.bytes.to_string();
    let d = detail([("path", file), ("what", k.kind.text()), ("bytes", &bytes), ("user", &who)]);
    log.emit(events::DISK_REMOVE, k.guest().as_deref().unwrap_or_default(), d).map_err(|e| Fail::Msg(sys::go_err(&e)))?;
    for f in &plan {
        f.delete().map_err(|e| format!("disks: {e}. The rest is still there. Run the command again"))?;
    }
    let _ = writeln!(io.out, "Deleted.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::CmdErr;
    use std::sync::Mutex;

    /// Limbo's folders in a temporary one, with a guest of every kind, and libvirt's machines by name (None: it does not answer).
    struct Host {
        root: String,
        machines: Mutex<Option<Vec<(&'static str, String)>>>,
    }

    impl Runner for Host {
        fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
            panic!("disks only asks: {name} {args:?}")
        }
        fn output(&self, _: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
            assert_eq!(name, "virsh");
            let l = self.machines.lock().unwrap();
            let Some(l) = l.as_ref() else { return Err(CmdErr::new("virsh: failed to connect".into())) };
            match args[2].as_str() {
                "list" => Ok(l.iter().map(|(n, _)| format!("{n}\n")).collect()),
                "dumpxml" => Ok(l.iter().find(|(n, _)| *n == args[4]).unwrap().1.clone()),
                other => panic!("disks only asks: {other}"),
            }
        }
    }

    /// The start of a qcow2 file that lies on `below`, and some space.
    fn qcow2(below: &str, kib: usize) -> Vec<u8> {
        let mut b = vec![0u8; 104];
        b[..4].copy_from_slice(b"QFI\xfb");
        b[7] = 3;
        if !below.is_empty() {
            b[15] = 104;
            b[16..20].copy_from_slice(&(below.len() as u32).to_be_bytes());
        }
        b.extend_from_slice(below.as_bytes());
        b.resize(kib << 10, 7);
        b
    }

    impl Host {
        fn new(tag: &str) -> Host {
            let root = std::env::temp_dir().join(format!("lim71-{tag}-{}/limbo", std::process::id())).to_str().unwrap().to_string();
            let _ = std::fs::remove_dir_all(&root);
            for d in [
                "images",
                "state/evidence/q1",
                "samples",
                "exchange/lab",
                "../etc/instances",
                "../etc/profiles",
                "hand/state",
                "../elsewhere",
            ] {
                std::fs::create_dir_all(format!("{root}/{d}")).unwrap();
            }
            let h = Host { root, machines: Mutex::new(Some(vec![])) };
            let r = h.root.clone();
            h.write("images/base.qcow2", &qcow2("", 400));
            // (an image on another one)
            h.write("images/tools.qcow2", &qcow2(&format!("{r}/images/base.qcow2"), 300));
            h.write("images/old.qcow2", &qcow2("", 500));
            let mut cd = vec![0u8; 40 << 10];
            cd[32_769..32_774].copy_from_slice(b"CD001");
            h.write("images/windows.iso", &cd);
            h.write("../etc/instances/lab.json", format!(r#"{{"manifest":{{"image":{{"path":"{r}/images/tools.qcow2"}}}}}}"#).as_bytes());
            h.write("state/lab.disk.qcow2", &qcow2(&format!("{r}/images/tools.qcow2"), 200));
            // an instance was removed and its disk kept
            h.write("state/gone.disk.qcow2", &qcow2("", 100));
            h.write("state/gone.disk.qcow2.uuid", b"x");
            std::fs::create_dir_all(format!("{r}/state/gone.disk.qcow2.machine")).unwrap();
            h.write("state/gone.disk.qcow2.machine/vars.fd", &[1; 8192]);
            for f in ["state/evidence/q1/disk.qcow2", "samples/disk.qcow2", "exchange/lab/mine.qcow2"] {
                h.write(f, &qcow2("", 50));
            }
            h
        }
        fn write(&self, f: &str, data: &[u8]) {
            std::fs::write(format!("{}/{f}", self.root), data).unwrap();
        }
        fn has(&self, f: &str) -> bool {
            std::fs::symlink_metadata(format!("{}/{f}", self.root)).is_ok()
        }
        /// (the result, what it printed)
        fn with(&self, stdin: &str, f: &dyn Fn(&Places, &mut Io) -> Result<(), Fail>) -> (Result<(), String>, String) {
            let [state, instances, profiles] = ["state", "../etc/instances", "../etc/profiles"].map(|d| format!("{}/{d}", self.root));
            let p = Places { state: &state, limbo_root: &self.root, instances: &instances, profiles: &profiles };
            let (mut out, mut err) = (vec![], vec![]);
            let mut io = Io {
                env: &|k| if k == "SUDO_USER" { "ada".into() } else { String::new() },
                euid: 0,
                stdin: &mut stdin.as_bytes(),
                stdin_is_char_device: false,
                out: &mut out,
                err: &mut err,
            };
            let r = f(&p, &mut io).map_err(|e| match e {
                Fail::Msg(m) => m,
                _ => "silent".into(),
            });
            (r, String::from_utf8(out).unwrap().replace(&self.root, "ROOT"))
        }
        /// Each file with why it stays ("" when it can go).
        fn listed(&self) -> Vec<(String, String)> {
            let (r, out) = self.with("", &|p, io| list(true, p, self, io));
            r.unwrap();
            let Value::Object(o) = gojson::parse(out.as_bytes()).unwrap() else { panic!("{out}") };
            let Value::Array(files) = &o[0].1 else { panic!("{out}") };
            let field = |f: &Value, k: &str| match f {
                Value::Object(o) => {
                    o.iter().find(|(n, _)| n == k).and_then(|(_, v)| if let Value::String(s) = v { Some(s.clone()) } else { None })
                }
                _ => None,
            };
            files.iter().map(|f| (field(f, "path").unwrap().replace("ROOT/", ""), field(f, "why").unwrap())).collect()
        }
        fn why(&self, file: &str) -> String {
            self.listed().into_iter().find(|(f, _)| f == file).unwrap_or_else(|| panic!("{file} is not listed")).1
        }
        fn delete(&self, file: &str, answer: Option<&str>) -> (Result<(), String>, String) {
            let path = format!("{}/{file}", self.root);
            self.with(answer.unwrap_or(""), &|p, io| delete(&path, answer.is_none(), p, self, io))
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(sys::dir(&self.root));
        }
    }

    #[test]
    fn every_disk_image_and_cd_says_who_uses_it() {
        let h = Host::new("list");
        let l = h.listed();
        let files: Vec<&str> = l.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(
            files,
            [
                "images/old.qcow2",
                "images/base.qcow2",
                "images/tools.qcow2",
                "state/lab.disk.qcow2",
                "state/gone.disk.qcow2",
                "images/windows.iso"
            ],
            "the largest first, and nothing of evidence, samples and shared folders"
        );
        assert_eq!([h.why("images/old.qcow2"), h.why("state/gone.disk.qcow2")], ["", ""]);
        // the guest's own disk, the image that its manifest names, and the one below that
        assert_eq!(h.why("state/lab.disk.qcow2"), "used by instance lab");
        assert_eq!(h.why("images/tools.qcow2"), "used by instance lab, the disk ROOT/state/lab.disk.qcow2");
        assert!(h.why("images/base.qcow2").contains("instance lab"));
        assert!(h.why("images/windows.iso").contains("delete it yourself"));
        let (_, out) = h.with("", &|p, io| list(false, p, &h, io));
        assert!(out.contains("You can free 612 KiB of it"), "{out}");
        assert!(out.contains("Not listed: evidence, samples, and shared folders"), "{out}");
    }

    #[test]
    fn whoever_names_the_file_by_any_of_its_names_keeps_it() {
        let h = Host::new("names");
        let r = h.root.clone();
        let old = "images/old.qcow2";
        assert_eq!(h.why(old), "");
        // a validation profile that names a link to it
        std::os::unix::fs::symlink(format!("{r}/{old}"), format!("{r}/../elsewhere/link.qcow2")).unwrap();
        h.write("../etc/profiles/check.json", format!(r#"{{"image":{{"path":"{r}/../elsewhere/link.qcow2"}}}}"#).as_bytes());
        assert_eq!(h.why(old), "used by the validation profile check");
        std::fs::remove_file(format!("{r}/../etc/profiles/check.json")).unwrap();
        // the record of a guest started by hand with another state folder, and a manifest that lies beside
        h.write("hand/state/mine.manifest.json", format!(r#"{{"image":{{"path":"{r}/{old}"}}}}"#).as_bytes());
        h.write("hand/mine.json", format!(r#"{{"image":{{"path":"{r}/{old}"}}}}"#).as_bytes());
        assert_eq!(h.why(old), "used by guest mine, the manifest ROOT/hand/mine.json");
        std::fs::remove_dir_all(format!("{r}/hand")).unwrap();
        // a machine of somebody else in libvirt, whose own disk lies on it
        h.write("../elsewhere/other.qcow2", &qcow2(&format!("{r}/{old}"), 10));
        *h.machines.lock().unwrap() = Some(vec![("office", format!("<disk><source file='{r}/../elsewhere/other.qcow2'/></disk>"))]);
        assert!(h.why(old).contains("the virtual machine office"), "{}", h.why(old));
    }

    #[test]
    fn a_doubt_keeps_everything() {
        let h = Host::new("doubt");
        *h.machines.lock().unwrap() = None;
        assert!(h.why("images/old.qcow2").contains("couldn't ask libvirt"));
        assert!(h.delete("images/old.qcow2", None).0.unwrap_err().contains("couldn't ask libvirt"));
        *h.machines.lock().unwrap() = Some(vec![]);
        h.write("../etc/instances/broken.json", b"{");
        assert!(h.why("images/old.qcow2").contains("broken.json isn't JSON"));
        assert!(h.why("state/gone.disk.qcow2").contains("couldn't find out"));
        std::fs::remove_file(format!("{}/../etc/instances/broken.json", h.root)).unwrap();
        // QEMU's lock on the disk of a running machine
        let f = std::fs::File::open(format!("{}/images/old.qcow2", h.root)).unwrap();
        let mut l: libc::flock = unsafe { std::mem::zeroed() };
        (l.l_type, l.l_start, l.l_len) = (libc::F_RDLCK as _, 100, 1);
        assert_eq!(unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&f), libc::F_OFD_SETLK, &l) }, 0);
        assert_eq!(h.why("images/old.qcow2"), "an app has it open");
        // (let go of by name: a program that another test starts at this moment has the file open, too, until its own begins)
        l.l_type = libc::F_UNLCK as _;
        assert_eq!(unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&f), libc::F_OFD_SETLK, &l) }, 0);
        assert_eq!(h.why("images/old.qcow2"), "");
    }

    #[test]
    fn only_what_nobody_uses_is_deleted_and_only_after_a_yes() {
        let h = Host::new("delete");
        let old = "images/old.qcow2";
        let (r, out) = h.delete(old, Some("no\n"));
        assert!(r.unwrap_err().contains("canceled") && h.has(old));
        assert!(out.contains("\"ROOT/images/old.qcow2\"  (base image)") && out.contains("This frees 500 KiB"), "{out}");
        assert!(!h.has("state/events.jsonl"));
        h.delete(old, Some("yes\n")).0.unwrap();
        assert!(!h.has(old));
        let log = std::fs::read_to_string(format!("{}/state/events.jsonl", h.root)).unwrap();
        assert!(log.contains(r#""kind":"disk.remove""#) && log.contains("/images/old.qcow2") && log.contains(r#""user":"ada""#), "{log}");
        // a disk goes with what belongs to it
        h.delete("state/gone.disk.qcow2", None).0.unwrap();
        for f in ["state/gone.disk.qcow2", "state/gone.disk.qcow2.uuid", "state/gone.disk.qcow2.machine"] {
            assert!(!h.has(f), "{f}");
        }
        for (f, why) in [
            ("images/base.qcow2", "used by"),
            ("state/lab.disk.qcow2", "used by instance lab"),
            ("images/windows.iso", "delete it yourself"),
            ("samples/disk.qcow2", "isn't one of the files"),
            ("state/evidence/q1/disk.qcow2", "isn't one of the files"),
            ("../etc/instances/lab.json", "isn't one of the files"),
            ("images/../images/tools.qcow2", "isn't one of the files"),
        ] {
            assert!(h.delete(f, None).0.unwrap_err().contains(why), "{f}");
        }
        assert!(["images/base.qcow2", "images/windows.iso", "samples/disk.qcow2", "../etc/instances/lab.json"].iter().all(|f| h.has(f)));
    }

    #[test]
    fn a_held_guests_disk_is_evidence_and_a_second_name_frees_nothing() {
        let h = Host::new("held");
        let store = Store::open(&format!("{}/state/quarantine", h.root)).unwrap();
        store.quarantine("gone", "looked odd", "human:ada", "restrict", None).unwrap();
        assert!(h.why("state/gone.disk.qcow2").starts_with("evidence: guest gone is held"));
        assert!(h.delete("state/gone.disk.qcow2", None).0.unwrap_err().contains("evidence"));
        std::fs::hard_link(format!("{}/images/old.qcow2", h.root), format!("{}/../elsewhere/second.qcow2", h.root)).unwrap();
        let (r, out) = h.delete("images/old.qcow2", None);
        r.unwrap();
        assert!(out.contains("This doesn't free any space") && h.has("../elsewhere/second.qcow2"), "{out}");
    }
}
