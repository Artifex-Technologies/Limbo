//! LIM-54: a Windows guest on the machine Windows 11 asks for (`"machine": "uefi-tpm"`: UEFI firmware, a TPM 2.0), and the
//! guests from before, which start as they did. Nothing real runs: `Host` stands in for virsh, qemu-img and nft and does to
//! the files what libvirt 12.10 and qemu-img were seen to do (docs/ARCHITECTURE.md section 6): it refuses to undefine a
//! domain with firmware variables unless told what becomes of them, deletes the TPM's folder unless told to keep it, makes
//! both anew where they are missing, writes the firmware's messages to the serial port's file, and gives each run of a guest
//! a number of its own. At each start it looks, as QEMU's and swtpm's accounts would, which machines' folders are open.

use limbo::api::{EngineActions, Peer, Principal, Server};
use limbo::cli::act;
use limbo::cli::commands::{self, Io};
use limbo::engine::{CmdErr, Ctx, Engine, EngineErr, Runner};
use limbo::events::Recorder;
use limbo::http::{Body, Request};
use limbo::instances::{self, Caller};
use limbo::manifest::{self, Manifest};
use limbo::quarantine::{OnDisk, Store};
use limbo::virt::Subnets;
use limbo::{disk, machine, provision, runs, sys};
use rustix::fs::inotify;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const FIRMWARE: &str = "BdsDxe: failed to load Boot0003 \"UEFI QEMU HARDDISK QM00001 \" from PciRoot(0x0)/Pci(0x1F,0x2): Not Found\r\n\
                        BdsDxe: loading Boot0002 \"UEFI QEMU DVD-ROM QM00005 \" from PciRoot(0x0)/Pci(0x1F,0x2)\r\n\
                        BdsDxe: starting Boot0002 \"UEFI QEMU DVD-ROM QM00005 \" from PciRoot(0x0)/Pci(0x1F,0x2)\r\n";

/// The start of a disk: nothing, or partitioned for one of the two machines.
#[derive(Clone, Copy, Debug, PartialEq)]
enum On {
    Nothing,
    Bios,
    Uefi,
}

/// A qcow2 file as the format has it: the header, the two tables, the first cluster, the snapshots' table.
fn qcow2(path: &str, on: On, backing: &str, snapshots: &[&str], gb: u64) {
    let mut f = vec![0u8; 0x30000 + 1024];
    f[0..4].copy_from_slice(b"QFI\xfb");
    f[4..8].copy_from_slice(&3u32.to_be_bytes());
    if !backing.is_empty() {
        f[8..16].copy_from_slice(&512u64.to_be_bytes());
        f[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
        f[512..512 + backing.len()].copy_from_slice(backing.as_bytes());
    }
    f[20..24].copy_from_slice(&16u32.to_be_bytes());
    f[24..32].copy_from_slice(&(gb << 30).to_be_bytes());
    f[36..40].copy_from_slice(&128u32.to_be_bytes());
    f[40..48].copy_from_slice(&0x10000u64.to_be_bytes());
    if on != On::Nothing {
        f[0x10000..0x10008].copy_from_slice(&(0x20000u64 | 1 << 63).to_be_bytes());
        f[0x20000..0x20008].copy_from_slice(&(0x30000u64 | 1 << 63).to_be_bytes());
        f[0x30000 + 450] = if on == On::Uefi { 0xee } else { 7 };
        f[0x30000 + 510..0x30000 + 512].copy_from_slice(&[0x55, 0xaa]);
    }
    if on == On::Uefi {
        f[0x30000 + 512..0x30000 + 520].copy_from_slice(b"EFI PART");
    }
    f[60..64].copy_from_slice(&(snapshots.len() as u32).to_be_bytes());
    let table = f.len() as u64;
    f[64..72].copy_from_slice(&table.to_be_bytes());
    for (i, name) in snapshots.iter().enumerate() {
        let (start, id) = (f.len(), (i + 1).to_string());
        let mut e = vec![0u8; 40];
        e[12..14].copy_from_slice(&(id.len() as u16).to_be_bytes());
        e[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
        f.extend(e);
        f.extend(id.as_bytes());
        f.extend(name.as_bytes());
        while (f.len() - start) % 8 != 0 {
            f.push(0);
        }
    }
    std::fs::write(path, f).unwrap();
}

/// A disk qemu-img made here: what is on it, the file below it, its snapshots.
#[derive(Clone)]
struct Disk {
    on: On,
    backing: String,
    snapshots: Vec<(String, On)>,
}

/// What someone else does right before a command that starts with this, the first time or a later one.
struct Meanwhile {
    at: String,
    after: usize,
    what: Box<dyn FnOnce() + Send>,
}

#[derive(Default)]
struct Libvirt {
    calls: Vec<String>,
    disks: BTreeMap<String, Disk>,
    /// the networks it knows, and whether they are active
    networks: BTreeMap<String, bool>,
    /// the domains it knows, with their XML, and those that run, with the number of their run
    domains: BTreeMap<String, String>,
    running: BTreeMap<String, u32>,
    /// whose network link is down: that is saved with a guest's memory (LIM-65)
    link_down: std::collections::BTreeSet<String>,
    /// those that libvirt saved with their memory
    saved: std::collections::BTreeSet<String>,
    /// one of those that run is paused; libvirt does not answer who runs
    paused: bool,
    silent: bool,
    runs: u32,
    /// the UUID that each run of a guest had, and how many were made up here
    uuids: Vec<(String, String)>,
    made_up: usize,
    /// the versions of `q35` that QEMU has, the newest first; none: libvirt writes down what it was given
    q35: Vec<&'static str>,
    /// what the firmware writes at the next starts
    firmware: String,
    /// how many machines' states were made here, so each is told from the others
    machines: usize,
    /// the runs that got a key, and when
    keys: Vec<(u32, Instant)>,
    /// the open files that the last start was given: the name, what the definition says of it, and the file's number
    given: Vec<(String, String, u64)>,
    /// a command (its start) that fails, one whose end nobody lives to see, and one nobody lives to give
    fails: Option<String>,
    cut: Option<String>,
    cut_before: Option<String>,
    meanwhile: Option<Meanwhile>,
    /// what someone does right after libvirt has answered a question
    then: Option<Meanwhile>,
}

struct Host {
    dir: String,
    virt: Arc<Mutex<Libvirt>>,
    events: Arc<Recorder>,
    store: Arc<Store>,
    eng: Arc<Engine>,
    svc: Arc<instances::Service>,
}

struct Stand(Arc<Mutex<Libvirt>>);

fn between(text: &str, from: &str, to: &str) -> Option<String> {
    Some(text.split_once(from)?.1.split_once(to)?.0.to_string())
}

/// What the variables' file and the TPM's state of a defined domain are called.
fn state_of(xml: &str) -> Option<(String, String)> {
    let vars = between(xml, "<nvram template=\"/usr/share/edk2/x64/OVMF_VARS.4m.fd\">", "</nvram>")?;
    Some((vars, between(xml, "<source type=\"dir\" path=\"", "\"").expect("a TPM goes with UEFI")))
}

/// The machines' folders in a state folder that other accounts can pass through.
fn open_folders(state: &str) -> Vec<String> {
    let files = sys::read_dir_sorted(state).unwrap_or_default().into_iter().map(|f| f.0);
    let open = |f: &String| match std::fs::symlink_metadata(format!("{state}/{f}")).unwrap().permissions().mode() & 0o777 {
        0o700 => false,
        0o711 => true,
        other => panic!("{f}: {other:o}"),
    };
    files.filter(|f| f.contains(".machine") && open(f)).collect()
}

impl Libvirt {
    fn write_disk(&self, path: &str) {
        let d = &self.disks[path];
        let names: Vec<&str> = d.snapshots.iter().map(|s| s.0.as_str()).collect();
        qcow2(path, d.on, &d.backing, &names, 64);
    }

    fn start(&mut self, dom: &str) {
        if !self.saved.remove(dom) {
            self.link_down.remove(dom);
        }
        self.runs += 1;
        self.running.insert(dom.into(), self.runs);
        let xml = &self.domains[dom];
        self.uuids.push((dom.into(), between(xml, "<uuid>", "</uuid>").unwrap()));
        if let Some((vars, tpm)) = state_of(xml) {
            let on = |d: &&String| state_of(&self.domains[*d]).map(|s| sys::base(&sys::dir(&s.0)));
            let mut open: Vec<String> = self.running.keys().filter_map(|d| on(&d)).collect();
            open.sort();
            assert_eq!(open_folders(&sys::dir(&sys::dir(&vars))), open, "the folders that are open are those of the guests that run");
            self.machines += 1;
            if !machine::exists(&vars) {
                std::fs::write(&vars, format!("variables {}", self.machines)).unwrap();
            }
            if !machine::exists(&tpm) {
                std::fs::create_dir(&tpm).unwrap();
                std::fs::write(format!("{tpm}/tpm2-00.permall"), format!("TPM {}", self.machines)).unwrap();
            }
        }
        if let Some(log) = between(xml, "<source path=\"", "\"") {
            std::fs::write(log, &self.firmware).unwrap();
        }
    }

    fn does(&mut self, name: &str, a: &[&str]) -> Result<(), String> {
        match (name, a) {
            // (no qemu-img opens the image, LIM-61)
            ("qemu-img", ["create", "-u", "-f", "qcow2", "-b", base, "-F", "qcow2", path, size]) => {
                assert_eq!(Ok(size.parse().unwrap()), disk::virtual_size(std::fs::canonicalize(base).unwrap().to_str().unwrap()));
                self.disks.insert(path.to_string(), Disk { on: On::Nothing, backing: base.to_string(), snapshots: vec![] });
                self.write_disk(path);
            }
            ("qemu-img", ["resize", alone, _]) => assert!(self.disks.contains_key(&alone_at(alone))),
            ("qemu-img", ["snapshot", how, id, alone]) => {
                let path = &alone_at(alone);
                let d = self.disks.get_mut(path).unwrap();
                match *how {
                    "-c" => d.snapshots.push((id.to_string(), d.on)),
                    "-a" => d.on = d.snapshots.iter().find(|s| s.0 == *id).unwrap().1,
                    _ => d.snapshots.retain(|s| s.0 != *id),
                }
                self.write_disk(path);
            }
            ("virsh", ["net-define" | "define", path]) => {
                let xml = std::fs::read_to_string(path).unwrap();
                let named = between(&xml, "<name>", "</name>").unwrap();
                if a[0] == "define" {
                    let given = between(&xml, "<uuid>", "</uuid>");
                    self.made_up += given.is_none() as usize;
                    let uuid = given.clone().unwrap_or(format!("0f0f0f0f-0000-4000-8000-{:012x}", self.made_up));
                    // (none: a guest that a test put there by its name alone)
                    let has = |xml: &String| between(xml, "<uuid>", "</uuid>").unwrap_or_default();
                    if let Some((other, _)) = self.domains.iter().find(|(d, xml)| **d != named && has(xml) == uuid) {
                        return Err(format!("error: operation failed: domain '{other}' is already defined with uuid {uuid}"));
                    }
                    if let Some(old) = self.domains.get(&named).map(has).filter(|old| *old != uuid) {
                        return Err(format!("error: operation failed: domain '{named}' already exists with uuid {old}"));
                    }
                    let xml = if given.is_some() { xml } else { xml.replacen("</name>", &format!("</name>\n  <uuid>{uuid}</uuid>"), 1) };
                    let newest = self.q35.first().unwrap_or(&"q35");
                    self.domains.insert(named, xml.replacen("machine=\"q35\"", &format!("machine=\"{newest}\""), 1));
                } else if self.networks.insert(named.clone(), false).is_some() {
                    return Err(format!("error: operation failed: network '{named}' already exists"));
                }
            }
            ("virsh", [how @ ("net-start" | "net-destroy"), net]) => {
                let active = self.networks.get_mut(*net).ok_or(format!("error: failed to get network '{net}'"))?;
                if *how == "net-start" && *active {
                    return Err("error: Requested operation is not valid: network is already active".into());
                }
                if std::mem::replace(active, *how == "net-start") == (*how == "net-start") {
                    return Err(format!("error: Requested operation is not valid: network '{net}' is not active"));
                }
            }
            ("virsh", ["net-undefine", net]) => drop(self.networks.remove(*net).ok_or("error: failed to get network")?),
            ("virsh", ["dominfo" | "start" | "destroy", dom, ..]) if !self.domains.contains_key(*dom) => {
                return Err("error: failed to get domain".into())
            }
            ("virsh", ["start", dom] | ["start", dom, "--paused"]) => self.start(dom),
            // (of one that is off it changes the definition alone, and says that all is well)
            ("virsh", ["domif-setlink", dom, _, _]) if self.domains.contains_key(*dom) && !self.running.contains_key(*dom) => {}
            ("virsh", ["domif-setlink", dom, _, "down"]) => drop(self.link_down.insert(dom.to_string())),
            ("virsh", ["domif-setlink", dom, _, "up"]) => drop(self.link_down.remove(*dom)),
            ("virsh", ["resume", dom]) => assert!(self.running.contains_key(*dom)),
            ("virsh", ["destroy", dom]) => {
                if self.running.remove(*dom).is_none() {
                    return Err("error: Requested operation is not valid: domain is not running".into());
                }
            }
            ("virsh", ["undefine", dom, how @ ..]) => {
                let xml = self.domains.get(*dom).ok_or("error: failed to get domain")?;
                if self.saved.contains(*dom) && !how.contains(&"--managed-save") {
                    return Err("error: Refusing to undefine while domain managed save image exists".into());
                }
                self.saved.remove(*dom);
                if let Some((vars, tpm)) = state_of(xml) {
                    if how.contains(&"--nvram") {
                        std::fs::remove_file(vars).unwrap();
                    } else if !how.contains(&"--keep-nvram") {
                        return Err("error: Requested operation is not valid: Cannot undefine domain with NVRAM/varstore".into());
                    }
                    if !how.contains(&"--keep-tpm") {
                        std::fs::remove_dir_all(tpm).unwrap();
                    }
                }
                self.domains.remove(*dom);
            }
            ("virsh", ["send-key", run, "KEY_ENTER"]) => {
                let run = run.parse().ok().filter(|r| self.running.values().any(|x| x == r)).ok_or("error: failed to get domain")?;
                self.keys.push((run, Instant::now()));
            }
            ("qemu-img", _) => panic!("qemu-img {a:?}"),
            _ => {}
        }
        Ok(())
    }

    /// `virsh list`: its options in Limbo's order.
    fn lists(&self, how: &[&str]) -> String {
        let off = self.domains.keys().filter(|d| !self.running.contains_key(*d));
        let lines: Vec<String> = match how {
            ["--id", "--name"] => {
                let mut runs: Vec<_> = self.running.iter().map(|(d, run)| (run, d)).collect();
                runs.sort();
                runs.into_iter().map(|(run, d)| format!("{run} {d}")).collect()
            }
            ["--name", "--state-running"] if self.paused => vec![],
            ["--name"] | ["--name", "--state-running"] => self.running.keys().cloned().collect(),
            ["--name", "--inactive", "--without-managed-save"] => off.filter(|d| !self.saved.contains(*d)).cloned().collect(),
            ["--name", "--inactive", "--with-managed-save"] => self.saved.iter().cloned().collect(),
            _ => panic!("virsh list {how:?}"),
        };
        lines.join("\n") + "\n\n"
    }
}

impl Stand {
    /// The command as its line and words, once what happens before it has happened.
    fn asked<'a>(&self, name: &str, args: &'a [String]) -> (String, Vec<&'a str>) {
        let a: Vec<&str> = args.iter().map(String::as_str).skip(if name == "virsh" { 2 } else { 0 }).collect();
        let line = format!("{name} {}", a.join(" "));
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = match &mut l.meanwhile {
            Some(m) if line.starts_with(&m.at) && m.after == 0 => l.meanwhile.take(),
            Some(m) if line.starts_with(&m.at) => {
                m.after -= 1;
                None
            }
            _ => None,
        };
        drop(l);
        if let Some(m) = now {
            (m.what)();
        }
        self.0.lock().unwrap_or_else(|e| e.into_inner()).calls.push(line.clone());
        (line, a)
    }
}

/// The disk that a `qemu-img` command names, which opens it without the image below it (LIM-61).
fn alone_at(source: &str) -> String {
    let what: serde_json::Value = serde_json::from_str(source.strip_prefix("json:").unwrap()).unwrap();
    assert!(what["backing"].is_null() && what.as_object().unwrap().contains_key("backing"), "{source}");
    what["file"]["filename"].as_str().unwrap().into()
}

impl Runner for Stand {
    /// `virsh` gives libvirt open files, and starts the guest whose they are: libvirt knows them by the names in its definition.
    fn run_with(&self, ctx: &Ctx, name: &str, args: &[String], files: &[&std::fs::File]) -> Result<(), CmdErr> {
        let [c, uri, all] = args else { panic!("{args:?}") };
        let (gives, start) = all.rsplit_once("; ").unwrap();
        let dom = start.split(' ').nth(1).unwrap();
        let xml = self.0.lock().unwrap().domains[dom].clone();
        let mut given = vec![];
        for (give, f) in gives.split("; ").zip(files) {
            let ["dom-fd-associate", of, "--name", group, "--pass-fds", number] = give.split(' ').collect::<Vec<_>>()[..] else {
                panic!("{give}")
            };
            use std::os::fd::AsRawFd;
            assert!(of == dom && number == f.as_raw_fd().to_string(), "{give}");
            let named = between(&xml, "<source file=\"", &format!("\" fdgroup=\"{group}\">")).unwrap();
            let named = named.rsplit('"').next().unwrap().to_string();
            assert!(xml.contains(&format!("{named}\" fdgroup=\"{group}\">\n")), "{xml}");
            given.push((group.to_string(), named, std::os::unix::fs::MetadataExt::ino(&f.metadata().unwrap())));
        }
        assert_eq!((given.len(), xml.matches("fdgroup").count()), (files.len(), files.len()));
        self.0.lock().unwrap().given = given;
        self.run(ctx, "", name, &[&[c.clone(), uri.clone()][..], &start.split(' ').map(String::from).collect::<Vec<_>>()].concat())
    }
    fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        let (line, a) = self.asked(name, args);
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let is = |what: &Option<String>| what.as_ref().is_some_and(|w| line.starts_with(w.as_str()));
        let failed = CmdErr::new;
        // Limbo is killed here (no panic message: this is no failure of the test)
        let killed = || std::panic::resume_unwind(Box::new("cut"));
        if l.silent && name == "virsh" {
            return Err(failed(format!("{line}: exit status 1: error: failed to connect to the hypervisor")));
        }
        if is(&l.fails) {
            return Err(failed(format!("{line}: exit status 1: error: made to fail")));
        }
        if is(&l.cut_before) {
            l.cut_before = None;
            killed();
        }
        let cut = is(&l.cut);
        let r = l.does(name, &a).map_err(|e| failed(format!("{line}: exit status 1: {e}")));
        if cut {
            l.cut = None;
            killed();
        }
        r
    }
    fn output(&self, _: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
        let (line, a) = self.asked(name, args);
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if a[..] == ["net-list", "--all", "--name"] {
            return Ok(l.networks.keys().cloned().collect::<Vec<_>>().join("\n") + "\n\n");
        }
        if let ["domif-getlink", dom, tap] = a[..] {
            return Ok(format!("{tap} {}\n\n", if l.link_down.contains(dom) { "down" } else { "up" }));
        }
        if a[..] == ["-machine", "help"] {
            if l.q35.is_empty() {
                return Err(CmdErr::new(format!("{line}: exit status 1")));
            }
            let all = l.q35.iter().map(|v| format!("{v:<20} Standard PC (Q35 + ICH9, 2009)\n")).collect::<String>();
            return Ok(format!("Supported machines are:\nq35                  Standard PC (alias of {:?})\n{all}", l.q35.first()));
        }
        assert!(a[0] == "list" || a[0] == "dumpxml", "{line}");
        if l.silent {
            return Err(CmdErr::new(format!("{line}: exit status 1: error: failed to connect to the hypervisor")));
        }
        if let ["dumpxml", "--inactive", dom] = a[..] {
            let xml = l.domains.get(dom).ok_or(CmdErr::new(format!("{line}: exit status 1: error: failed to get domain '{dom}'")))?;
            return Ok(xml.replace('"', "'"));
        }
        let (answer, then) = (l.lists(&a[1..]), l.then.take_if(|t| line.starts_with(&t.at)));
        drop(l);
        if let Some(t) = then {
            (t.what)();
        }
        Ok(answer)
    }
}

/// The manifest's parts that the tests change.
#[derive(Clone, Copy, Default)]
struct Win {
    machine: &'static str,
    disposable: bool,
    /// the base image, "win" when empty
    image: &'static str,
    more: &'static str,
}

const NEW: Win = Win { machine: "uefi-tpm", disposable: false, image: "", more: "" };

/// The folders of the machines of the two disks a guest named win may have.
const OWN: &str = "win.disk.qcow2.machine";
const THROWAWAY: &str = "win.overlay.qcow2.machine";

impl Host {
    /// Limbo's folders with an image, Windows' ISO and a license beside them; `on` is what is installed in the image.
    fn new(on: On) -> Host {
        let d = std::env::temp_dir().join(format!("limbo-lim54-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
        for sub in ["instances", "images", "exchange"] {
            std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
        }
        for f in ["win.iso", "license"] {
            std::fs::write(format!("{d}/{f}"), "x").unwrap();
        }
        let virt = Arc::new(Mutex::new(Libvirt { firmware: FIRMWARE.into(), ..Default::default() }));
        let events = Arc::new(Recorder::default());
        let store = Arc::new(Store::open(&format!("{d}/quarantine")).unwrap());
        let eng = Arc::new(Self::engine(&d, &virt, &events, &store, |_| {}));
        let svc = instances::Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng.clone());
        let h = Host { dir: d, virt, events, store, eng, svc: Arc::new(svc) };
        h.image("win", on, "", 64);
        h
    }

    fn engine(d: &str, virt: &Arc<Mutex<Libvirt>>, events: &Arc<Recorder>, store: &Arc<Store>, set: impl Fn(&mut machine::Host)) -> Engine {
        let mut eng = Engine::new(Arc::new(Stand(virt.clone())), events.clone(), &format!("{d}/state"));
        eng.holds = Some(store.clone());
        eng.subnets = Some(Subnets { path: format!("{d}/state/subnets.json"), in_use: Some(Vec::new) });
        eng.uefi = machine::Host {
            ready: || Ok(()),
            root: String::new(),
            starts_cd: Duration::from_millis(300),
            asks: Duration::ZERO,
            ..Default::default()
        };
        set(&mut eng.uefi);
        eng
    }

    /// Limbo in another terminal, on a computer that is another one in `set`.
    fn another(&self, set: impl Fn(&mut machine::Host)) -> Arc<Engine> {
        Arc::new(Self::engine(&self.dir, &self.virt, &self.events, &self.store, set))
    }

    /// The daemon's answers.
    fn server(&self) -> Server {
        Server {
            store: self.store.clone(),
            actions: Arc::new(EngineActions(self.eng.clone())),
            events: self.events.clone(),
            runs: None,
            instances: Some(self.svc.clone()),
            licenses: None,
            settings: None,
            exchange: None,
            views: None,
            kvm: || false,
        }
    }

    fn image(&self, name: &str, on: On, backing: &str, gb: u64) {
        qcow2(&format!("{}/images/{name}.qcow2", self.dir), on, backing, &[], gb);
    }

    fn manifest(&self, w: &Win) -> Manifest {
        let (d, image) = (&self.dir, if w.image.is_empty() { "win" } else { w.image });
        let sum = sys::hex(&<sha2::Sha256 as sha2::Digest>::digest(std::fs::read(format!("{d}/images/{image}.qcow2")).unwrap()));
        let machine = if w.machine.is_empty() { String::new() } else { format!(r#","machine":"{}""#, w.machine) };
        manifest::parse(
            format!(
                r#"{{"name":"win","os":"windows","image":{{"path":"{d}/images/{image}.qcow2","sha256":"{sum}"}},"disposable":{},"access":{{"user":"analyst"}},"app":{{"name":"A","exec":"a"}},"windows":{{"iso":"{d}/win.iso","license_file":"{d}/license"}},"provision":{{"seed_iso":"{d}/seed.iso","ssh_public_key":"ssh-ed25519 AAAAkey limbo"}}{machine}{}}}"#,
                w.disposable,
                w.more.replace("DIR", d)
            )
            .as_bytes(),
        )
        .unwrap()
    }

    /// The seed CD as `limbo seed` fills it for a machine.
    fn seed_cd(&self, machine: &'static str) {
        let pair = (b"-----BEGIN OPENSSH PRIVATE KEY-----".to_vec(), format!("ssh-ed25519 {}", "A".repeat(68)).into_bytes());
        let o = provision::WindowsOptions { password: "not-a-real-one".into(), product_key: String::new(), host_key: Some(pair) };
        let files = provision::build_windows(&self.manifest(&Win { machine, ..Win::default() }), &o).unwrap();
        let cd: Vec<u8> = [vec![0u8; 0x8000]].into_iter().chain(files.into_iter().map(|f| f.1)).flatten().collect();
        std::fs::write(format!("{}/seed.iso", self.dir), cd).unwrap();
    }

    fn state(&self, f: &str) -> String {
        format!("{}/state/{f}", self.dir)
    }
    /// True when the start had to say that it did not begin Windows' installation again.
    fn up(&self, m: &Manifest) -> Result<bool, String> {
        self.eng.up(&Ctx::background(), &mut m.clone()).map_err(|e| e.to_string())
    }
    fn down(&self, m: &Manifest) -> Result<(), String> {
        self.eng.down(&Ctx::background(), m).map_err(|e| e.to_string())
    }
    /// The commands since the last question that change something, without the looks at who runs.
    fn calls(&self) -> Vec<String> {
        let all = std::mem::take(&mut self.libvirt().calls);
        let looks = ["virsh list", "virsh domif-getlink", "virsh net-list", "virsh dominfo", "virsh dumpxml"];
        all.into_iter().filter(|c| !looks.iter().any(|l| c.starts_with(l))).collect()
    }
    fn libvirt(&self) -> std::sync::MutexGuard<'_, Libvirt> {
        self.virt.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// How many keys were pressed since the last question.
    fn keys(&self) -> usize {
        std::mem::take(&mut self.libvirt().keys).len()
    }
    fn meanwhile(&self, at: &str, after: usize, what: impl FnOnce() + Send + 'static) {
        self.libvirt().meanwhile = Some(Meanwhile { at: at.into(), after, what: Box::new(what) });
    }
    /// Windows, or the firmware, writes to the guest's own disk.
    fn write_disk(&self, on: On) {
        let mut l = self.libvirt();
        let p = self.state("win.disk.qcow2");
        l.disks.get_mut(&p).unwrap().on = on;
        l.write_disk(&p);
    }
    fn on_disk(&self) -> Option<disk::Table> {
        disk::partition_table(Some(&self.state("win.disk.qcow2")), &format!("{}/images/win.qcow2", self.dir), true)
    }
    /// What the machine in a folder of the state remembers: its variables and its TPM's state.
    fn remembers(&self, folder: &str) -> (String, String) {
        let r = |f: &str| std::fs::read_to_string(self.state(&format!("{folder}/{f}"))).unwrap_or_else(|_| "nothing".into());
        (r("vars.fd"), r("tpm/tpm2-00.permall"))
    }
    /// Windows on the guest's own machine writes new variables and TPM state.
    fn changes(&self, how: &str) {
        for f in ["vars.fd", "tpm/tpm2-00.permall"] {
            std::fs::write(self.state(&format!("{OWN}/{f}")), how).unwrap();
        }
    }
    /// The state folder's names that have to do with the guest, and those of them that are machines' folders.
    fn left(&self) -> Vec<String> {
        sys::read_dir_sorted(&self.state("")).unwrap_or_default().into_iter().map(|f| f.0).filter(|f| f.starts_with("win.")).collect()
    }
    fn machines(&self) -> Vec<String> {
        self.left().into_iter().filter(|f| f.contains(".machine")).collect()
    }
    /// The machines' folders that are open now.
    fn open(&self) -> Vec<String> {
        open_folders(&self.state(""))
    }
    /// As a kill of Limbo at the end of the command that starts with `at`.
    fn cut(&self, at: &str, what: impl FnOnce()) {
        self.libvirt().cut = Some(at.into());
        let r = catch_unwind(AssertUnwindSafe(what));
        assert!(r.is_err() && self.libvirt().cut.is_none(), "{at} was not reached");
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const UNDEFINE_NEW: &str = "virsh undefine limbo-win --keep-nvram --keep-tpm";
const LOOK: &str = "virsh list --id --name";

/// Whatever would wait for ever ends the test instead.
fn within<T: Send + 'static>(s: u64, what: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(what()));
    rx.recv_timeout(Duration::from_secs(s)).expect("it did not end")
}

/// Whether one of these files was opened while `what` ran.
fn opened(files: &[&str], what: impl FnOnce()) -> bool {
    let seen = inotify::init(inotify::CreateFlags::NONBLOCK).unwrap();
    for f in files {
        inotify::add_watch(&seen, *f, inotify::WatchFlags::OPEN).unwrap();
    }
    what();
    let mut buf = [std::mem::MaybeUninit::uninit(); 4096];
    let one = inotify::Reader::new(&seen, &mut buf).next().is_ok();
    one
}

// ---- the start that installs Windows ----

/// The first start presses one key, after the start and the firmware's message, and has a serial port for that; once
/// something is on the disk a start presses none and has none, and says so once. The machine is the same one from start to
/// start, and its folder is open only while it runs.
#[test]
fn the_start_that_installs_presses_one_key_and_no_other_start_does() {
    let h = Host::new(On::Nothing);
    h.seed_cd("uefi-tpm");
    let m = h.manifest(&NEW);
    assert_eq!(h.up(&m), Ok(false));
    let calls = h.calls();
    let run = h.libvirt().running["limbo-win"];
    assert_eq!(calls[calls.len() - 2..], ["virsh start limbo-win".to_string(), format!("virsh send-key {run} KEY_ENTER")]);
    assert_eq!(h.keys(), 1);
    let xml = std::fs::read_to_string(h.state("win.domain.xml")).unwrap();
    let log = h.state(&format!("{OWN}/firmware.log"));
    assert!(xml.contains(&format!("<source path=\"{log}\"></source>")), "{xml}");
    // the record is the manifest, without the port
    assert!(!std::fs::read_to_string(h.state("win.manifest.json")).unwrap().contains("firmware.log"));
    assert_eq!(h.open(), [OWN]);

    std::fs::write(format!("{log}.0"), "an older part").unwrap();
    let first = h.remembers(OWN);
    assert_eq!(first, ("variables 1".into(), "TPM 1".into()));
    h.down(&m).unwrap();
    assert!(h.calls().contains(&UNDEFINE_NEW.to_string()));
    assert!(!machine::exists(&log) && !machine::exists(&format!("{log}.0")) && h.open().is_empty());

    // powered off before Setup wrote anything: the next start begins it again
    assert_eq!((h.up(&m), h.keys()), (Ok(false), 1));
    h.write_disk(On::Uefi);
    h.down(&m).unwrap();
    h.calls();
    for says in [true, false, false] {
        assert_eq!((h.up(&m), h.keys()), (Ok(says), 0));
        let calls = h.calls();
        assert!(!calls.iter().any(|c| c.contains("send-key") || c.contains("qemu-img create")), "{calls:?}");
        assert!(!std::fs::read_to_string(h.state("win.domain.xml")).unwrap().contains("<serial"));
        assert_eq!(h.remembers(OWN), first);
        h.down(&m).unwrap();
        h.calls();
    }
}

/// LIM-44: a Windows guest without a network asks its own gateway for names at every start. That is refused and noted, and is no
/// probe, for which Heimdall would hold the guest; any other port of the host's is one. It hangs on the record of the start: a
/// daemon that cannot read it knows no gateway (an older one, after an update).
#[test]
fn a_guest_without_a_network_may_ask_its_gateway_for_names() {
    let h = Host::new(On::Uefi);
    let m = h.manifest(&Win { more: r#","network":{"mode":"none"}"#, ..NEW });
    h.up(&m).unwrap();
    // (the start chose its network)
    let started = limbo::engine::load_guest(&h.state(""), "win").unwrap();
    let gateway = limbo::virt::addr(&started).gateway;
    let rules = limbo::policy::nft(&started).unwrap();
    assert!(!rules.contains("dport 53 accept") && rules.contains("log prefix \"limbo:win:h\""), "{rules}");
    // as the kernel hands over what that rule logs: the start of the IPv4 packet
    let sent = |proto: u8, port: u8| {
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, proto, 0, 0, 10, 213, gateway[2], 2];
        p.extend(gateway);
        p.extend([0xc0, 0, 0, port, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        limbo::flows::decode("limbo:win:h", &p).expect("a packet")
    };
    let seen = |packets: &[(u8, u8)]| {
        let rec = Arc::new(Recorder::default());
        let mut a = limbo::flows::Aggregator::new(Some(rec.clone()), limbo::gotime::Time::now);
        let state = h.state("");
        a.gateway = Some(Box::new(move |g: &str| limbo::engine::gateway_of(&state, g)));
        packets.iter().for_each(|(proto, port)| a.handle(&sent(*proto, *port)));
        let events = rec.events.lock().unwrap();
        events.iter().map(|(kind, guest, d)| format!("{kind} {guest} {}", d.get("reason").unwrap_or(&d["dport"]))).collect::<Vec<_>>()
    };
    let (udp, tcp) = (17, 6);
    assert_eq!(seen(&[(udp, 53), (udp, 53), (tcp, 53)]), ["net.blocked win 53"; 2]);
    assert_eq!(seen(&[(tcp, 22)]), ["net.blocked win 22", "net.anomaly win host_probe"]);
    let record = h.state("win.manifest.json");
    let text = std::fs::read_to_string(&record).unwrap();
    std::fs::write(&record, text.replacen('{', r#"{"of_a_later_version": true,"#, 1)).unwrap();
    assert_eq!(seen(&[(udp, 53)]), ["net.blocked win 53", "net.anomaly win host_probe"]);
    std::fs::write(&record, text).unwrap();
    h.down(&m).unwrap();
}

/// The key comes as long after the firmware's message as the loader takes to ask, and never before the message; the wait for
/// that ends when it is over. (What the program waits, 2 s and 30 s, is in machine.rs's own test.)
#[test]
fn the_key_waits_for_the_message_and_the_loader() {
    let h = Host::new(On::Nothing);
    let m = h.manifest(&NEW);
    h.libvirt().firmware = "BdsDxe: loading Boot0002".into();
    let (log, said) = (h.state(&format!("{OWN}/firmware.log")), Arc::new(Mutex::new(None)));
    let when = said.clone();
    h.meanwhile(LOOK, 3, move || {
        std::fs::write(log, FIRMWARE).unwrap();
        *when.lock().unwrap() = Some(Instant::now());
    });
    let asks = Duration::from_millis(400);
    let eng = h.another(|c| (c.starts_cd, c.asks) = (Duration::from_secs(30), asks));
    // (another guest runs already, whose name begins alike)
    h.libvirt().domains.insert("limbo-win-b".into(), String::new());
    h.libvirt().running.insert("limbo-win-b".into(), 0);
    eng.up(&Ctx::background(), &mut m.clone()).unwrap();
    let l = h.libvirt();
    let (key, run) = (l.keys[0], l.running["limbo-win"]);
    drop(l);
    let waited = key.1 - said.lock().unwrap().unwrap();
    assert!(key.0 == run && waited >= asks && waited < Duration::from_secs(8), "{waited:?}");
    h.down(&m).unwrap();
    h.libvirt().running.clear();

    h.libvirt().firmware = String::new();
    let (limit, start) = (Duration::from_millis(700), Instant::now());
    h.another(|c| c.starts_cd = limit).up(&Ctx::background(), &mut m.clone()).unwrap_err();
    assert!(start.elapsed() >= limit && start.elapsed() < Duration::from_secs(8), "{:?}", start.elapsed());
}

/// A manifest's own console log is where the message is looked for, and it stays the guest's port and file.
#[test]
fn a_console_log_of_its_own_serves_for_the_message() {
    let h = Host::new(On::Nothing);
    let m = h.manifest(&Win { more: r#","console_log":"DIR/console.log""#, ..NEW });
    h.up(&m).unwrap();
    assert_eq!(h.keys(), 1);
    h.down(&m).unwrap();
    assert!(machine::exists(&format!("{}/console.log", h.dir)));
}

/// A console log in a folder that Limbo's service sees otherwise than the rest of the computer does: refused before anything
/// is made, with the folders that do. A start that does not install has no need of it.
#[test]
fn a_console_log_the_service_cannot_read_is_refused_first() {
    for (on, dir, want) in [
        (On::Nothing, "", Some("that folder doesn't exist, or it's hidden from Limbo's service")),
        (On::Nothing, "/none", Some("that folder doesn't exist, or it's hidden from Limbo's service")),
        (On::Uefi, "", None),
    ] {
        let h = Host::new(on);
        std::fs::create_dir_all(format!("{0}/computer{0}/images", h.dir)).unwrap();
        std::fs::copy(format!("{0}/images/win.qcow2", h.dir), format!("{0}/computer{0}/images/win.qcow2", h.dir)).unwrap();
        let mut m = h.manifest(&NEW);
        m.console_log = format!("{}{dir}/console.log", h.dir);
        let root = format!("{}/computer", h.dir);
        let r = h.another(|c| c.root = root.clone()).up(&Ctx::background(), &mut m);
        let Some(want) = want else {
            r.unwrap();
            continue;
        };
        let e = r.unwrap_err().to_string();
        assert!(
            e.contains(&m.console_log) && e.contains(want) && e.contains("Change console_log in the manifest to a path in /var/lib/limbo"),
            "{e}"
        );
        assert!(h.calls().is_empty() && h.left().is_empty());
        // nor is one needed that the manifest does not name
        m.console_log.clear();
        h.another(|c| c.root = root.clone()).up(&Ctx::background(), &mut m).unwrap();
        assert_eq!(h.keys(), 1);
    }
}

/// No message, no key: the start fails, says why, and what it set up is taken down. The same when the firmware starts
/// something else, and when its messages cannot be read, which is not the CD's fault.
#[test]
fn without_the_firmwares_message_no_key_is_pressed() {
    for says in [
        "",
        "BdsDxe: starting Boot0003 \"UEFI QEMU HARDDISK QM00001 \" from PciRoot(0x0)\r\n",
        "BdsDxe: loading Boot0002 \"UEFI QEMU DVD-ROM QM00005 \"",
        "no file",
    ] {
        let h = Host::new(On::Nothing);
        h.libvirt().firmware = says.into();
        let log = h.state(&format!("{OWN}/firmware.log"));
        if says == "no file" {
            let log = log.clone();
            h.meanwhile(LOOK, 0, move || std::fs::remove_file(log).unwrap());
        }
        let (eng, mut m) = (h.eng.clone(), h.manifest(&NEW));
        let e = within(20, move || eng.up(&Ctx::background(), &mut m)).unwrap_err().to_string();
        if says == "no file" {
            assert!(e.contains(&format!("couldn't read the firmware's messages in {log}")) && !e.contains("win.iso"), "{e}");
        } else {
            assert!(e.contains("didn't start within") && e.contains("win.iso"), "{e}");
        }
        let calls = h.calls();
        assert!(h.keys() == 0 && !calls.iter().any(|c| c.contains("send-key")), "{calls:?}");
        assert!(calls.contains(&"virsh destroy limbo-win".to_string()) && calls.contains(&UNDEFINE_NEW.to_string()), "{calls:?}");
        assert!(h.libvirt().domains.is_empty() && h.open().is_empty());
    }
}

// ---- what fits what ----

/// A guest from before the key, installed with or without a word about its machine: the same commands and the same
/// definition as ever, also from an exported image.
#[test]
fn a_guest_from_before_starts_as_it_did() {
    for (machine, disposable) in [("", false), ("bios", false), ("", true)] {
        let h = Host::new(On::Bios);
        let m = h.manifest(&Win { machine, disposable, ..Win::default() });
        assert_eq!(h.up(&m), Ok(false));
        h.down(&m).unwrap();
        let (d, own) = (&h.dir, h.state(if disposable { "win.overlay.qcow2" } else { "win.disk.qcow2" }));
        let calls: Vec<String> = std::mem::take(&mut h.libvirt().calls).into_iter().filter(|c| !c.starts_with("nft")).collect();
        assert_eq!(
            calls,
            [
                // (at first, and once nobody else can start it)
                "virsh list --name".into(),
                "virsh list --name".into(),
                "virsh net-list --all --name".into(),
                // (whether libvirt saved it with its memory: a disposable one goes only by its network, LIM-60)
                if disposable { String::new() } else { "virsh list --name --inactive --with-managed-save".into() },
                format!("qemu-img create -u -f qcow2 -b {d}/images/win.qcow2 -F qcow2 {own} {}", 64u64 << 30),
                format!("virsh net-define {d}/state/win.network.xml"),
                "virsh net-start limbo-win".into(),
                format!("virsh define {d}/state/win.domain.xml"),
                "virsh start limbo-win".into(),
                "virsh destroy limbo-win".into(),
                // (the version of its machine, once for each disk: LIM-66)
                if disposable { String::new() } else { "virsh dumpxml --inactive limbo-win".into() },
                "virsh undefine limbo-win".into(),
                "virsh net-destroy limbo-win".into(),
                "virsh net-undefine limbo-win".into(),
            ]
            .into_iter()
            .filter(|c: &String| !c.is_empty())
            .collect::<Vec<_>>()
        );
        let xml = std::fs::read_to_string(h.state("win.domain.xml")).unwrap();
        for new in ["<loader", "<nvram", "<smm", "<tpm", "<serial"] {
            assert!(!xml.contains(new), "{new} in {xml}");
        }
        assert!(h.machines().is_empty());
    }
}

/// What helps a registered guest when a change of its manifest does: the daemon starts from its own copy of it.
const AGAIN: &str = ". To change the manifest, edit the file you added the guest from, then run: sudo limbo instance remove win; sudo limbo instance add FILE (its disk and snapshots stay, its settings don't)";

/// A manifest that names another machine than the disk was installed for, or than the seed CD installs for, and one below
/// what Setup asks for: refused with what to do, by hand and for a registered guest, before anything is made.
#[test]
fn what_does_not_fit_is_refused_before_anything_changes() {
    let (add, change) = ("add \"machine\": \"uefi-tpm\" to the manifest", "change that line in the manifest to \"machine\": \"uefi-tpm\"");
    let anew = "change that line in the manifest to \"machine\": \"bios\", or install Windows again on an empty disk";
    let cd = "make the CD again (limbo seed)";
    let small = |k: &str, n: &str| {
        (format!("set {k} to {n} or more in the manifest until Windows is installed"), format!("run limbo instance set win --{k} {n}"))
    };
    // (what the image holds, the manifest's machine, the seed CD's, more of the manifest, what helps or None)
    let manifest = |what: &str| Some((what.to_string(), format!("{what}{AGAIN}")));
    let memory = (small("memory_mb", "4096").0, small("memory-mb", "4096").1);
    let cases = [
        (On::Uefi, "", None, "", manifest(add)),
        (On::Uefi, "bios", None, "", manifest(change)),
        (On::Bios, "uefi-tpm", None, "", manifest(anew)),
        (On::Nothing, "", Some("uefi-tpm"), "", manifest(add)),
        (On::Nothing, "bios", Some("uefi-tpm"), "", manifest(change)),
        (On::Nothing, "uefi-tpm", Some("bios"), "", Some((cd.into(), cd.into()))),
        (On::Nothing, "uefi-tpm", Some("uefi-tpm"), r#","memory_mb":4095"#, Some(memory)),
        (On::Nothing, "uefi-tpm", Some("uefi-tpm"), r#","cpus":1"#, Some(small("cpus", "2"))),
        // what fits starts; once Windows is there the seed CD and Setup's wishes say nothing any more
        (On::Nothing, "", Some("bios"), r#","memory_mb":2048,"cpus":1"#, None),
        (On::Nothing, "uefi-tpm", Some("uefi-tpm"), r#","memory_mb":4096,"cpus":2"#, None),
        (On::Nothing, "uefi-tpm", None, "", None),
        (On::Bios, "", Some("uefi-tpm"), "", None),
        (On::Uefi, "uefi-tpm", Some("bios"), r#","memory_mb":2048,"cpus":1"#, None),
    ];
    for (on, machine, cd, more, want) in &cases {
        for disposable in [false, true] {
            let h = Host::new(*on);
            if let Some(cd) = cd {
                h.seed_cd(cd);
            }
            let r = h.eng.up(&Ctx::background(), &mut h.manifest(&Win { machine, disposable, more, image: "" }));
            let what = format!("{on:?} {machine:?} {cd:?} {more}");
            let Some((by_hand, instance)) = want else {
                r.expect(&what);
                continue;
            };
            let Err(EngineErr::Machine(e)) = r else { panic!("{what}: {r:?}") };
            assert_eq!((&e.by_hand, &e.instance), (by_hand, instance), "{what}");
            // (the text says what is wrong first, and what is written there now where a line has to change)
            assert!(e.to_string().starts_with(&e.why) && e.to_string().ends_with(&limbo::capital(by_hand)), "{what}: {e}");
            assert!(!by_hand.starts_with("change that line") || e.why.contains(&format!("\"machine\": {machine:?}")), "{what}: {e}");
            assert!(!by_hand.starts_with("set ") || e.why.contains("needs at least 2 processors, 4096 MiB"), "{what}: {e}");
            assert!(h.calls().is_empty() && h.left().is_empty(), "{what}: something was made: {:?}", h.left());
            assert_eq!(h.eng.subnets.as_ref().unwrap().lookup("win"), None, "{what}");
            let evs = h.events.events.lock().unwrap();
            assert!(evs.len() == 2 && evs[1].0 == "gate.blocked" && evs[1].2["reason"] == e.to_string(), "{what}: {evs:?}");
        }
    }

    // the guest's own disk counts, not the empty image it began on
    let h = Host::new(On::Nothing);
    let m = h.manifest(&NEW);
    h.up(&m).unwrap();
    h.write_disk(On::Uefi);
    h.down(&m).unwrap();
    assert!(h.up(&h.manifest(&Win::default())).unwrap_err().contains("win.disk.qcow2 was installed on a machine with UEFI"));
}

/// 64 GB for a new Windows, whether the image has them (also one behind a link) or `disk_gb` makes them; an installed one is as
/// large as it is.
#[test]
fn a_disk_too_small_for_setup_is_refused() {
    for (gb, more, on, fits, link) in [
        (63, "", On::Nothing, false, false),
        (63, "", On::Nothing, false, true),
        (8, r#","disk_gb":63"#, On::Nothing, false, false),
        (8, r#","disk_gb":64"#, On::Nothing, true, false),
        (64, "", On::Nothing, true, false),
        (8, "", On::Uefi, true, false),
    ] {
        let h = Host::new(on);
        h.image(if link { "real" } else { "win" }, on, "", gb);
        if link {
            std::fs::remove_file(format!("{}/images/win.qcow2", h.dir)).unwrap();
            std::os::unix::fs::symlink("real.qcow2", format!("{}/images/win.qcow2", h.dir)).unwrap();
        }
        let r = h.eng.up(&Ctx::background(), &mut h.manifest(&Win { more, ..NEW }));
        match r {
            Ok(_) => assert!(fits, "{gb} {more}"),
            Err(EngineErr::Machine(e)) => {
                assert!(!fits && e.why.contains("a 64 GB disk, and this guest has disk_gb"), "{gb} {more}: {e}");
                assert!(e.by_hand.starts_with("set disk_gb to 64") && e.instance == "run limbo instance set win --disk-gb 64", "{e:?}");
            }
            Err(e) => panic!("{gb} {more}: {e}"),
        }
    }
}

/// What the computer lacks is asked about for a new machine only, and said before anything is made.
#[test]
fn a_computer_without_the_firmware_or_the_tpm_is_told_first() {
    let h = Host::new(On::Nothing);
    let eng = h.another(|c| c.ready = || Err("FILE (package) is missing".into()));
    let up = |machine| eng.up(&Ctx::background(), &mut h.manifest(&Win { machine, ..Win::default() })).map_err(|e| e.to_string());
    let e = up("uefi-tpm").unwrap_err();
    assert!(e.starts_with("FILE (package) is missing. Install the packages (sudo limbo setup)"), "{e}");
    assert!(h.calls().is_empty() && h.left().is_empty());
    up("").unwrap();
}

/// What the program itself plans for a manifest, on a computer without any command.
fn plan(h: &Host, m: &Manifest) -> String {
    let file = format!("{}/m.json", h.dir);
    std::fs::write(&file, m.json()).unwrap();
    let mut limbo = std::process::Command::new(env!("CARGO_BIN_EXE_limbo-rs"));
    let out = limbo.args(["plan", "--state-dir", &h.state(""), &file]).env("PATH", &h.dir).output().unwrap();
    assert!(out.status.success() && !machine::exists(&h.state("")), "a plan changes nothing");
    String::from_utf8(out.stdout).unwrap()
}

/// The program names each file that is not where it looks for it (here the TPM's), and its plan prints what would be refused.
#[test]
fn the_plan_names_the_files_that_are_not_there() {
    let h = Host::new(On::Nothing);
    let said = plan(&h, &h.manifest(&NEW));
    let gate = said.lines().find(|l| l.starts_with("# GATE: ")).unwrap_or_else(|| panic!("{said}"));
    assert!(gate.contains("aren't in their usual place") && gate.contains("swtpm (swtpm), swtpm_setup (swtpm). "), "{gate}");
}

/// The file below the guest's own disk is the manifest's image or the start is refused; whatever else that disk's header
/// names, a pipe, a device or any file, is not opened (QEMU's account writes it). What the image itself names below it is
/// opened only once the image's checksum is the manifest's.
#[test]
fn no_file_that_a_disk_names_is_opened() {
    let h = Host::new(On::Nothing);
    let m = h.manifest(&NEW);
    h.up(&m).unwrap();
    h.down(&m).unwrap();
    let (pipe, file) = (format!("{}/pipe", h.dir), format!("{}/file", h.dir));
    rustix::fs::mknodat(rustix::fs::CWD, &pipe, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
    std::fs::write(&file, "another's").unwrap();
    // (nor is the disk judged by an image it does not stand on: this one's is for the other machine)
    h.image("other", On::Uefi, "", 64);
    // (the last two would lead to the manifest's own image if they were taken for paths: QEMU takes one for a server, and the other from
    // where the kernel finds it, links on the way included; Limbo writes whole paths)
    for named in [&pipe, &file, "/dev/null", "nbd:192.0.2.1:10809:exportname=/../images/win.qcow2", "../images/win.qcow2"] {
        qcow2(&h.state("win.disk.qcow2"), On::Nothing, named, &[], 64);
        for m in [m.clone(), h.manifest(&Win { image: "other", ..Win::default() })] {
            let eng = h.eng.clone();
            let mut r = None;
            assert!(!opened(&[&pipe, &file], || r = Some(within(20, move || eng.up(&Ctx::background(), &mut m.clone())))), "{named}");
            let e = r.unwrap().unwrap_err().to_string();
            assert!(e.contains(&format!("is based on \"{named}\", but its manifest names")), "{e}");
        }
    }

    // the same image by another whole path is the manifest's
    qcow2(&h.state("win.disk.qcow2"), On::Nothing, &format!("{0}/images/../images/win.qcow2", h.dir), &[], 64);
    h.up(&m).unwrap();
    h.down(&m).unwrap();

    let h = Host::new(On::Nothing);
    h.image("below", On::Uefi, "", 64);
    let below = format!("{}/images/below.qcow2", h.dir);
    h.image("top", On::Nothing, &below, 64);
    let mut m = h.manifest(&Win { disposable: true, image: "top", ..Win::default() });
    // (a plan checks no checksum)
    assert!(!opened(&[&below], || assert!(!plan(&h, &m).contains("# GATE: "))));
    let sum = std::mem::replace(&mut m.image.sha256, "0".repeat(64));
    assert!(!opened(&[&below], || drop(h.up(&m).unwrap_err())));
    assert_eq!(h.events.events.lock().unwrap().last().unwrap().0, "image.rejected");
    m.image.sha256 = sum;
    assert!(opened(&[&below], || assert!(h.up(&m).unwrap_err().contains("was installed on a machine with UEFI"))));
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    let new = h.manifest(&Win { image: "top", ..Win::default() });
    assert!(!opened(&[&below], || assert_eq!(h.svc.add(&new, "", &root).unwrap().note, "")), "nobody has checked its checksum");
}

// ---- one guest name, two disks ----

/// A persistent guest of the new kind, installed and stopped, registered as an instance.
fn installed() -> (Host, Manifest, Caller) {
    let h = Host::new(On::Nothing);
    let m = h.manifest(&NEW);
    h.up(&m).unwrap();
    h.write_disk(On::Uefi);
    h.down(&m).unwrap();
    let _ = std::fs::remove_file(h.state(&format!("{OWN}/installation-begun")));
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&m, "", &root).unwrap();
    h.calls();
    h.keys();
    (h, m, root)
}

const STEPS: [&str; 6] = ["qemu-img create", "virsh net-define", "virsh net-start", "nft -f", "virsh define", "virsh start"];

/// A throwaway guest that has a kept guest's name, of either machine, takes nothing of it along, whatever becomes of it: the
/// kept one starts on its own machine afterwards, and its snapshot is whole.
#[test]
fn a_throwaway_guest_of_the_same_name_leaves_the_kept_one_alone() {
    type Fate = (&'static str, fn(&Host, &Manifest, &Manifest));
    let fates: [Fate; 8] = [
        ("up and down", |h, thrown, _| {
            h.up(thrown).unwrap();
            h.down(thrown).unwrap();
        }),
        ("a start that fails at each step", |h, thrown, _| {
            for step in STEPS {
                h.libvirt().fails = Some(step.into());
                h.up(thrown).unwrap_err();
                h.libvirt().fails = None;
            }
        }),
        ("a kill at each step", |h, thrown, _| {
            for step in STEPS {
                h.cut(step, || drop(h.up(thrown)));
                let _ = h.down(thrown);
            }
        }),
        // the manifest's file was changed since: `limbo down` goes by the file
        ("down of the kept one, off, as disposable", |h, _, kept| {
            let _ = h.down(&Manifest { disposable: true, ..kept.clone() });
        }),
        ("down of the kept one, running, as disposable", |h, _, kept| {
            h.up(kept).unwrap();
            h.down(&Manifest { disposable: true, ..kept.clone() }).unwrap();
        }),
        ("held as dangerous", |h, thrown, _| {
            h.up(thrown).unwrap();
            let (rec, _) = h.store.quarantine("win", "looked odd", "human:x", "restrict", None).unwrap();
            h.store.decide(&rec.id, "dangerous", "human:x", "").unwrap();
            h.down(thrown).unwrap();
            assert!(machine::exists(&h.state(&format!("evidence/{}.overlay.qcow2", rec.id))));
            assert_eq!(machine::exists(&h.state(&format!("evidence/{}.overlay.qcow2.machine", rec.id))), thrown.uefi());
            h.store.close(&rec.id, "human:x").unwrap();
        }),
        // it powered itself off, and the daemon starts: it is a person's, and stays until the instance is started
        ("the daemon's pass", |h, thrown, _| {
            h.up(thrown).unwrap();
            h.libvirt().running.clear();
            h.svc.tear_down_stopped(&mut |_| {});
            assert!(h.libvirt().domains.contains_key("limbo-win"));
            let root = Caller { admin: true, uid: 0, user: "root".into() };
            h.svc.start("win", &root, instances::Start::AsSet).unwrap();
            h.svc.stop("win", &root).unwrap();
        }),
        ("the daemon's pass over the kept one", |h, _, kept| {
            h.up(kept).unwrap();
            h.libvirt().running.clear();
            assert_eq!(h.open(), [OWN]);
            h.svc.tear_down_stopped(&mut |_| {});
            assert!(h.libvirt().domains.is_empty() && h.open().is_empty());
        }),
    ];
    for (machine, on) in [("", On::Bios), ("bios", On::Bios), ("uefi-tpm", On::Uefi)] {
        for (fate, befalls) in &fates {
            let what = format!("{machine:?}, {fate}");
            let (h, kept, root) = installed();
            h.image("exported", on, "", 64);
            let thrown = h.manifest(&Win { machine, disposable: true, image: "exported", more: "" });
            h.changes("at the snapshot");
            let id = h.svc.snapshot("win", &root).unwrap().id;
            h.changes("since");
            befalls(&h, &thrown, &kept);
            assert_eq!(h.machines(), [OWN.to_string(), format!("{OWN}.{id}")], "{what}");
            assert!(h.open().is_empty() && !machine::exists(&h.state("win.overlay.qcow2")), "{what}");
            for then in ["since", "at the snapshot"] {
                h.up(&kept).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(h.remembers(OWN), (then.to_string(), then.to_string()), "{what}");
                h.down(&kept).unwrap();
                h.svc.restore("win", &id, &root).unwrap();
            }
        }
    }
}

/// A disposable guest leaves nothing of its machine: after a stop, a start that failed at any step, a kill of Limbo at any
/// step, and the daemon's pass over what runs left when nothing says any more what they were.
#[test]
fn a_disposable_guest_leaves_nothing() {
    let nothing_of = |h: &Host, what: &str| {
        let left: Vec<String> = h.left().into_iter().filter(|f| !f.ends_with(".xml") && !f.ends_with(".json")).collect();
        assert!(left.is_empty(), "{what}: {left:?}");
        assert!(h.libvirt().domains.is_empty(), "{what}");
    };
    let throwaway = Win { disposable: true, ..NEW };
    let h = Host::new(On::Uefi);
    let m = h.manifest(&throwaway);
    h.up(&m).unwrap();
    assert_eq!(h.remembers(THROWAWAY).1, "TPM 1");
    h.down(&m).unwrap();
    nothing_of(&h, "stop");
    h.up(&m).unwrap();
    assert_eq!(h.remembers(THROWAWAY).1, "TPM 2", "another TPM each time");
    h.down(&m).unwrap();

    for step in STEPS.into_iter().chain(["virsh send-key"]) {
        let h = Host::new(On::Nothing);
        let m = h.manifest(&throwaway);
        h.libvirt().fails = Some(step.into());
        h.up(&m).unwrap_err();
        nothing_of(&h, &format!("{step} failed"));

        h.libvirt().fails = None;
        h.cut(step, || drop(h.up(&m)));
        assert!(machine::exists(&h.state(THROWAWAY)), "{step}: what the kill left");
        // (what the kill left half made is not all there to be stopped)
        let _ = h.down(&m);
        nothing_of(&h, &format!("killed after {step}"));
    }

    // a run whose record is damaged: the folder says what libvirt has to be told
    let h = Host::new(On::Uefi);
    let mut m = h.manifest(&throwaway);
    m.name = "r0123abcd".into();
    h.up(&m).unwrap();
    std::fs::create_dir_all(h.state("runs/r0123abcd")).unwrap();
    std::fs::write(h.state("r0123abcd.manifest.json"), "{").unwrap();
    let mgr = runs::Manager::new(&h.dir, &h.state(""), h.eng.clone(), Arc::new(runs::Ssh), h.events.clone());
    assert_eq!(mgr.reap_orphans(), 1);
    assert!(h.libvirt().domains.is_empty());
    let left = sys::read_dir_sorted(&h.state("")).unwrap();
    assert!(!left.iter().any(|f| f.0.starts_with("r0123abcd")), "{left:?}");
}

/// A disposable guest held as dangerous: its disk becomes evidence, and what its machine remembers with it, also when the
/// disk is no longer there. Held for less, it goes as ever.
#[test]
fn the_evidence_of_a_held_guest_includes_its_machine() {
    for (dangerous, with_disk) in [(true, true), (true, false), (false, true)] {
        let h = Host::new(On::Uefi);
        let m = h.manifest(&Win { disposable: true, ..NEW });
        h.up(&m).unwrap();
        let (rec, _) = h.store.quarantine("win", "looked odd", "human:x", "restrict", None).unwrap();
        if dangerous {
            h.store.decide(&rec.id, "dangerous", "human:x", "").unwrap();
        }
        if !with_disk {
            std::fs::remove_file(h.state("win.overlay.qcow2")).unwrap();
        }
        h.down(&m).unwrap();
        assert!(h.machines().is_empty());
        let kept = h.remembers(&format!("evidence/{}.overlay.qcow2.machine", rec.id));
        assert_eq!(kept.1 == "TPM 1" && kept.0 == "variables 1", dangerous, "{kept:?}");
        assert!(open_folders(&h.state("evidence")).is_empty());
        assert_eq!(machine::exists(&h.state(&format!("evidence/{}.overlay.qcow2", rec.id))), dangerous && with_disk);
    }

    // records that `limbo down` can no longer read: both may be evidence, and stay
    let h = Host::new(On::Uefi);
    let m = h.manifest(&Win { disposable: true, ..NEW });
    let mut eng = Host::engine(&h.dir, &h.virt, &h.events, &h.store, |_| {});
    eng.holds = Some(Arc::new(OnDisk(format!("{}/quarantine", h.dir))));
    eng.up(&Ctx::background(), &mut m.clone()).unwrap();
    std::fs::write(format!("{}/quarantine/q-1.json", h.dir), "{").unwrap();
    let e = eng.down(&Ctx::background(), &m).unwrap_err().to_string();
    assert!(e.contains("the throwaway disk of win stays, because it might be evidence: the quarantine record q-1.json is damaged"), "{e}");
    assert!(machine::exists(&h.state("win.overlay.qcow2")) && h.machines() == [THROWAWAY] && h.open().is_empty());
}

// ---- a start and what others do meanwhile ----

/// Whoever takes a guest down while its start waits for the CD, or right before the key, ends that start at once: no key, and
/// not one command more, also when another run's guest is there by then.
#[test]
fn a_start_whose_guest_is_taken_down_ends_and_touches_nothing_more() {
    // (before which command, how many of it before that, the firmware's message is there)
    for (at, after, said) in
        [(LOOK, 0, false), (LOOK, 1, false), (LOOK, 2, false), (LOOK, 1, true), (LOOK, 2, true), ("virsh send-key", 0, true)]
    {
        // (at the very first look another run cannot be told from this start's own; Limbo's starts of a guest never overlap)
        for another in [false, true].into_iter().filter(|a| !a || (at, after) != (LOOK, 0)) {
            for disposable in [false, true] {
                let h = Host::new(On::Nothing);
                let m = h.manifest(&Win { disposable, ..NEW });
                if !said {
                    h.libvirt().firmware = String::new();
                }
                let (terminal, virt, down) = (h.another(|_| {}), h.virt.clone(), m.clone());
                let xml = h.state("win.domain.xml");
                h.meanwhile(at, after, move || {
                    let defined = std::fs::read_to_string(&xml).unwrap();
                    terminal.down(&Ctx::background(), &down).unwrap();
                    let mut l = virt.lock().unwrap();
                    if another {
                        // (not this Limbo's: a start by it waits for this one)
                        terminal.subnets.as_ref().unwrap().allocate("win").unwrap();
                        l.domains.insert("limbo-win".into(), defined);
                        l.runs += 1;
                        let run = l.runs;
                        l.running.insert("limbo-win".into(), run);
                    }
                    l.calls.clear();
                });
                let start = Instant::now();
                let eng = h.another(|c| c.starts_cd = Duration::from_secs(60));
                let e = eng.up(&Ctx::background(), &mut m.clone()).unwrap_err();
                let what = format!("{at} {after} {said} {another} {disposable}");
                assert_eq!(e, EngineErr::TakenDown, "{what}");
                assert!(e.to_string().contains("was shut down before") && start.elapsed() < Duration::from_secs(20), "{what}: {e}");
                let calls = h.calls();
                assert!(calls.iter().all(|c| c.starts_with("virsh send-key")), "{what}: {calls:?}");
                assert!(h.keys() == 0 && h.libvirt().running.contains_key("limbo-win") == another, "{what}");
                assert_eq!(eng.subnets.as_ref().unwrap().lookup("win").is_some(), another, "{what}: the subnet is the other one's");
            }
        }
    }
}

/// A guest that stops by itself while its start waits has nobody else to clean up after it. One that somebody is taking down
/// looks the same at first, and is left to them.
#[test]
fn a_guest_that_stops_by_itself_before_the_cd_is_cleaned_up() {
    for taken_down in [false, true] {
        let h = Host::new(On::Nothing);
        h.libvirt().firmware = String::new();
        let virt = h.virt.clone();
        h.meanwhile(LOOK, 1, move || {
            let mut l = virt.lock().unwrap();
            l.running.clear();
            l.calls.clear();
            drop(l);
            if taken_down {
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(300));
                    virt.lock().unwrap().domains.clear();
                });
            }
        });
        let e = h.another(|c| c.starts_cd = Duration::from_secs(60)).up(&Ctx::background(), &mut h.manifest(&NEW)).unwrap_err();
        assert_eq!((e == EngineErr::TakenDown, e.to_string().contains("shut itself down")), (taken_down, !taken_down), "{e}");
        assert_eq!((h.calls().is_empty(), h.open().is_empty()), (taken_down, !taken_down));
        assert!(h.libvirt().domains.is_empty() && h.keys() == 0);
    }
}

/// A second start of a guest that is there, running or (with UEFI) stopped and not taken down, is refused and touches nothing of
/// it: at once, or once the first start, which it waited for, is over.
#[test]
fn a_guest_that_is_there_is_not_started_over() {
    for (on, disposable) in [(On::Nothing, false), (On::Uefi, false), (On::Uefi, true)] {
        let h = Host::new(on);
        let m = h.manifest(&Win { disposable, ..NEW });
        let (eng, m2) = (h.another(|_| {}), m.clone());
        let (tx, rx) = mpsc::channel();
        h.meanwhile("virsh start", 0, move || {
            std::thread::spawn(move || tx.send(eng.up(&Ctx::background(), &mut m2.clone())));
            std::thread::sleep(Duration::from_millis(300));
        });
        h.up(&m).unwrap();
        let folder = if disposable { THROWAWAY } else { OWN };
        let (run, was) = (h.libvirt().running["limbo-win"], h.remembers(folder));
        let refused = |e: String| {
            assert!(e.contains("a guest named win is already running") && e.ends_with("shut it down first (limbo down)"), "{e}");
            assert_eq!((h.libvirt().running.get("limbo-win").copied(), h.remembers(folder)), (Some(run), was.clone()));
            assert!(h.open() == [folder] && h.eng.subnets.as_ref().unwrap().lookup("win").is_some());
        };
        refused(rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap_err().to_string());
        h.calls();
        refused(h.up(&m).unwrap_err());
        assert!(h.calls().is_empty());
        // nor is a throwaway one of the other machine put in its place
        h.image("bios", On::Bios, "", 64);
        refused(h.up(&h.manifest(&Win { disposable: true, image: "bios", ..Win::default() })).unwrap_err());
        assert!(h.calls().is_empty());
        assert_eq!(h.keys(), usize::from(on == On::Nothing));
        // it powered itself off
        h.libvirt().running.clear();
        assert!(h.up(&m).unwrap_err().contains("there's already a guest named win") && h.calls().is_empty());
        h.down(&m).unwrap();
        h.up(&m).unwrap();
    }
}

/// LIM-62: whatever machine a guest has, a second `limbo up` says that it runs and changes nothing: also when the first is still
/// under way, when the guest is paused, and when the daemon started it. One that stopped starts, as ever.
#[test]
fn a_second_start_leaves_a_guest_that_runs_as_it_is() {
    for (machine, on) in [("", On::Bios), ("bios", On::Bios), ("uefi-tpm", On::Uefi)] {
        for disposable in [false, true] {
            let what = format!("{machine:?}, disposable: {disposable}");
            let h = Host::new(on);
            let m = h.manifest(&Win { machine, disposable, ..Win::default() });
            let (eng, m2, (tx, rx)) = (h.another(|_| {}), m.clone(), mpsc::channel());
            h.meanwhile("virsh start", 0, move || {
                std::thread::spawn(move || tx.send(eng.up(&Ctx::background(), &mut m2.clone())));
                std::thread::sleep(Duration::from_millis(300));
            });
            h.up(&m).unwrap();
            let files = |h: &Host| -> Vec<(String, Vec<u8>)> {
                let read = |f: String| std::fs::read(h.state(&f)).ok().map(|b| (f, b));
                sys::read_dir_sorted(&h.state("")).unwrap().into_iter().filter_map(|f| read(f.0)).collect()
            };
            let (run, was) = (h.libvirt().running["limbo-win"], files(&h));
            let refused = |e: EngineErr| {
                assert_eq!(e, EngineErr::Runs("win".into()), "{what}");
                let l = h.libvirt();
                assert_eq!((l.running.get("limbo-win"), l.networks.get("limbo-win")), (Some(&run), Some(&true)), "{what}");
            };
            let blocked = |h: &Host| {
                let last = h.events.events.lock().unwrap().last().cloned().unwrap();
                assert_eq!((last.0.as_str(), last.1.as_str()), (limbo::events::GATE_BLOCKED, "win"), "{what}");
            };
            refused(rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap_err());
            blocked(&h);
            h.calls();
            for paused in [false, true] {
                h.libvirt().paused = paused;
                refused(h.eng.up(&Ctx::background(), &mut m.clone()).unwrap_err());
                assert!(h.calls().is_empty() && files(&h) == was, "{what}");
            }
            blocked(&h);
            h.libvirt().paused = false;
            h.down(&m).unwrap();
            h.up(&m).unwrap();
        }
    }
}

/// LIM-62: a start by hand of a guest that the daemon has just started, for the guests from before the key.
#[test]
fn a_guest_that_the_daemon_started_is_not_started_over_by_hand() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win::default());
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&m, "", &root).unwrap();
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    let run = h.libvirt().running["limbo-win"];
    let e = h.up(&m).unwrap_err();
    assert_eq!(e, "a guest named win is already running, so nothing was changed. To start it again, shut it down first (limbo down)");
    assert_eq!(h.libvirt().running["limbo-win"], run);
    // nor does the daemon take a paused one for one that was left behind
    h.libvirt().paused = true;
    let e = h.svc.start("win", &root, instances::Start::AsSet).unwrap_err();
    assert_eq!((e.code.as_str(), e.status, h.libvirt().running["limbo-win"]), (instances::CODE_RUNNING, Some(409), run), "{}", e.message);
    // and says that it runs, so that Stop is offered
    let v = h.svc.get("win", &root).unwrap();
    assert!(v.running && v.state == "running", "{}", v.state);
    h.libvirt().paused = false;
    // and the daemon says so of one that was started by hand between its look and its start, in its own words
    h.svc.stop("win", &root).unwrap();
    let (terminal, mut m2, (tx, rx)) = (h.another(|_| {}), m.clone(), mpsc::channel());
    let what = move || {
        std::thread::spawn(move || tx.send(terminal.up(&Ctx::background(), &mut m2)));
        std::thread::sleep(Duration::from_millis(400));
    };
    h.libvirt().then = Some(Meanwhile { at: "virsh list --name".into(), after: 0, what: Box::new(what) });
    let daemon = h.svc.start("win", &root, instances::Start::AsSet);
    let hand = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(daemon.is_ok() != hand.is_ok(), "one of the two");
    if let Err(e) = daemon {
        assert_eq!((e.code.as_str(), e.status), (instances::CODE_RUNNING, Some(409)), "{}", e.message);
    }
    assert_eq!(h.libvirt().running.len(), 1);
}

/// LIM-62: when libvirt does not say who runs, nothing is started: it could be this guest.
#[test]
fn nothing_starts_while_libvirt_does_not_say_who_runs() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win::default());
    h.up(&m).unwrap();
    h.calls();
    h.libvirt().silent = true;
    let e = h.up(&m).unwrap_err();
    assert!(e.contains("virsh list --name"), "{e}");
    let last = h.events.events.lock().unwrap().last().cloned().unwrap();
    assert_eq!((last.0.as_str(), last.1.as_str()), (limbo::events::GATE_BLOCKED, "win"));
    assert!(h.calls().is_empty() && h.libvirt().running.len() == 1);
    // nor does the daemon take it for one that was left behind
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&m, "", &root).unwrap();
    let e = h.svc.start("win", &root, instances::Start::AsSet).unwrap_err();
    assert!(
        e.message.starts_with("couldn't find out which guests are running") && e.message.contains("virsh list --name"),
        "{}",
        e.message
    );
    assert!(h.calls().is_empty() && h.libvirt().running.len() == 1);
}

/// LIM-62: what belongs to a guest is neither deleted nor changed while libvirt does not say who runs: it can be one that runs.
#[test]
fn nothing_of_a_guest_is_deleted_while_libvirt_does_not_say_who_runs() {
    let h = Host::new(On::Uefi);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&h.manifest(&Win { machine: "uefi-tpm", ..Win::default() }), "", &root).unwrap();
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    h.svc.stop("win", &root).unwrap();
    let kept = h.svc.snapshot("win", &root).unwrap().id;
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    let disk = h.state("win.disk.qcow2");
    let was = (std::fs::read(&disk).unwrap(), h.remembers(OWN));
    let there = |h: &Host| (std::fs::read(&disk).unwrap(), h.remembers(OWN)) == was && h.svc.get("win", &root).is_ok();
    h.calls();
    h.events.events.lock().unwrap().clear();
    h.libvirt().silent = true;
    let r = [
        ("free space", h.svc.free_space("win", &root).err()),
        ("remove", h.svc.remove("win", false, &root).err()),
        ("remove with its disk", h.svc.remove("win", true, &root).err()),
        ("snapshot", h.svc.snapshot("win", &root).err()),
        ("restore", h.svc.restore("win", &kept, &root).err()),
        ("forget", h.svc.forget_snapshot("win", &kept, &root).err()),
        ("stop", h.svc.stop("win", &root).err()),
    ];
    for (what, e) in r {
        let e = e.unwrap_or_else(|| panic!("{what} was done"));
        assert!(e.message.starts_with("couldn't find out which guests are running") && e.status == Some(500), "{what}: {}", e.message);
        assert!(e.remedy.contains("virsh -c qemu:///system list"), "{what}: {}", e.remedy);
    }
    assert!(there(&h) && !h.calls().iter().any(|c| c.starts_with("qemu-img")) && h.events.events.lock().unwrap().is_empty());
    h.libvirt().silent = false;
    assert_eq!(h.svc.free_space("win", &root).unwrap_err().code, instances::CODE_RUNNING);
    // (one that went off by itself is there until it is cleared away)
    let on = std::mem::take(&mut h.libvirt().running);
    assert_eq!(h.svc.free_space("win", &root).unwrap_err().code, instances::CODE_RUNNING);
    h.libvirt().running = on;
    h.svc.stop("win", &root).unwrap();
    h.svc.free_space("win", &root).unwrap();
}

/// LIM-62: what is looked at while the guest is off is done before anybody can start it, by hand too.
#[test]
fn a_start_by_hand_waits_for_the_snapshot() {
    let h = Host::new(On::Bios);
    let (m, root) = (h.manifest(&Win::default()), Caller { admin: true, uid: 0, user: "root".into() });
    h.svc.add(&m, "", &root).unwrap();
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    h.svc.stop("win", &root).unwrap();
    h.calls();
    let (terminal, mut m2, (tx, rx)) = (h.another(|_| {}), m.clone(), mpsc::channel());
    let what = move || {
        std::thread::spawn(move || tx.send(terminal.up(&Ctx::background(), &mut m2)));
        std::thread::sleep(Duration::from_millis(400));
    };
    h.libvirt().then = Some(Meanwhile { at: "virsh list --name".into(), after: 0, what: Box::new(what) });
    h.svc.snapshot("win", &root).unwrap();
    rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    let calls = h.calls();
    let at = |what: &str| calls.iter().position(|c| c.starts_with(what)).unwrap_or_else(|| panic!("{what}: {calls:#?}"));
    assert!(at("qemu-img snapshot -c") < at("virsh start"), "{calls:#?}");
}

/// LIM-62: a guest that could not be stopped, or of which libvirt does not say that it is off, keeps its disk, its network, its
/// firewall and its subnet. Once that is known the same stop takes everything.
#[test]
fn a_guest_that_may_still_run_keeps_what_belongs_to_it() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win { disposable: true, ..Win::default() });
    let subnet = || h.eng.subnets.as_ref().unwrap().lookup("win");
    let whole = |h: &Host, said: &str| {
        let calls = h.calls();
        assert!(said.contains("might still be running") && calls.iter().all(|c| c.starts_with("virsh destroy")), "{said}: {calls:#?}");
        assert!(h.libvirt().running.len() == 1 && h.libvirt().networks["limbo-win"] && subnet().is_some());
        assert!(machine::exists(&h.state("win.overlay.qcow2")));
    };
    h.up(&m).unwrap();
    h.calls();
    h.libvirt().silent = true;
    whole(&h, &h.down(&m).unwrap_err());
    h.libvirt().silent = false;
    h.libvirt().fails = Some("virsh destroy".into());
    whole(&h, &h.down(&m).unwrap_err());
    // it is off, whatever else is wrong
    let ran = std::mem::take(&mut h.libvirt().running);
    let e = h.down(&m).unwrap_err();
    assert!(e.contains("made to fail") && !e.contains("might still be running"), "{e}");
    assert!(!machine::exists(&h.state("win.overlay.qcow2")) && subnet().is_none() && h.libvirt().networks.is_empty());
    assert!(h.calls().iter().any(|c| c.starts_with("nft delete table")) && ran.len() == 1);
}

/// LIM-62: a start that fails after the guest runs, because libvirt has stopped answering, says that the guest may run and leaves it
/// what it has: the next start sees that it runs, and a stop takes everything.
#[test]
fn a_start_that_fails_without_an_answer_leaves_the_guest_whole() {
    let h = Host::new(On::Nothing);
    let m = h.manifest(&Win { machine: "uefi-tpm", ..Win::default() });
    let virt = h.virt.clone();
    h.meanwhile("virsh list --id", 0, move || virt.lock().unwrap().silent = true);
    let e = h.up(&m).unwrap_err();
    assert!(e.contains("virsh list --id") && e.contains("might still be running"), "{e}");
    assert!(h.eng.subnets.as_ref().unwrap().lookup("win").is_some() && !h.calls().iter().any(|c| c.starts_with("nft delete")));
    h.libvirt().silent = false;
    assert_eq!(h.eng.up(&Ctx::background(), &mut m.clone()), Err(EngineErr::Runs("win".into())));
    h.down(&m).unwrap();
    assert!(h.libvirt().networks.is_empty() && h.eng.subnets.as_ref().unwrap().lookup("win").is_none());
}

/// LIM-62: Stop goes by who runs, too: when libvirt fails to describe the guest once, and when Limbo's record of the start is gone.
#[test]
fn a_stop_never_says_of_a_guest_that_runs_that_it_does_not() {
    let h = Host::new(On::Bios);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&h.manifest(&Win::default()), "", &root).unwrap();
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    h.libvirt().fails = Some("virsh dominfo".into());
    assert!(!h.svc.stop("win", &root).unwrap().running && h.libvirt().running.is_empty());
    h.libvirt().fails = None;
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    std::fs::remove_file(h.state("win.manifest.json")).unwrap();
    let e = h.svc.stop("win", &root).unwrap_err();
    assert_eq!((e.code.as_str(), e.status), (instances::CODE_STOP_FAILED, Some(500)));
    assert!(e.message.starts_with("\"win\" is running, but") && e.remedy.contains("limbo down"), "{} ({})", e.message, e.remedy);
    h.libvirt().running.clear();
    assert_eq!(h.svc.stop("win", &root).unwrap_err().code, instances::CODE_NOT_RUNNING);
}

/// LIM-62: the record of a dangerous guest is closed only when libvirt says that the guest is gone: its throwaway disk is kept no longer
/// then.
#[test]
fn a_hold_is_closed_only_when_the_guest_is_known_to_be_gone() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win { disposable: true, ..Win::default() });
    h.up(&m).unwrap();
    let srv = h.server();
    let ask = |path: &str, body: &str| {
        let (method, raw_path, body) = ("POST".into(), format!("/v1/quarantine{path}"), body.as_bytes().to_vec());
        let r = srv.handle(Principal::Admin, Peer::default(), &Request { method, raw_path, body, body_too_large: false, cap: 0 });
        let Body::Bytes(b) = &r.body else { panic!("a file") };
        (r.status, String::from_utf8_lossy(b).into_owned())
    };
    let (_, said) = ask("", r#"{"guest":"win","reason":"odd","level":"isolate"}"#);
    let id = between(&said, "\"id\":\"", "\"").unwrap();
    assert_eq!(ask(&format!("/{id}/verdict"), r#"{"verdict":"dangerous","by":"me"}"#).0, 200);
    let close = || ask(&format!("/{id}/close"), r#"{"by":"me"}"#);
    assert_eq!(close().0, 409);
    // (without Limbo's record too, and when only the list has it)
    std::fs::rename(h.state("win.manifest.json"), h.state("aside")).unwrap();
    h.libvirt().fails = Some("virsh dominfo".into());
    assert_eq!(close().0, 409);
    h.libvirt().fails = None;
    h.libvirt().silent = true;
    let (status, said) = close();
    assert!(status == 500 && said.contains("stays open") && said.contains("failed to connect to the hypervisor"), "{status} {said}");
    h.libvirt().silent = false;
    std::fs::rename(h.state("aside"), h.state("win.manifest.json")).unwrap();
    // one that is off and still there
    let runs = std::mem::take(&mut h.libvirt().running);
    assert_eq!(close().0, 409);
    h.libvirt().running = runs;
    h.down(&m).unwrap();
    assert_eq!(close().0, 200);
}

/// LIM-62: that a guest runs is said before anything else is found wrong with a second start: what it needs is in use by itself, or was
/// there only as it was started.
#[test]
fn that_a_guest_runs_is_said_first() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win::default());
    h.up(&m).unwrap();
    let mut sinkhole = m.clone();
    sinkhole.network.mode = limbo::manifest::NET_SINKHOLE.into();
    let mut card = m.clone();
    card.devices.pci = Some(vec!["0000:01:00.0".into()]);
    let (mut iso, mut image) = (m.clone(), m.clone());
    iso.windows.iso = format!("{}/gone.iso", h.dir);
    image.image.path = format!("{}/gone.qcow2", h.dir);
    for (what, m) in [("sinkhole", sinkhole), ("device", card), ("installation CD", iso), ("image", image)] {
        h.events.events.lock().unwrap().clear();
        assert_eq!(h.eng.up(&Ctx::background(), &mut m.clone()), Err(EngineErr::Runs("win".into())), "{what}");
        let events: Vec<String> = h.events.events.lock().unwrap().iter().map(|e| e.0.clone()).collect();
        assert_eq!(events, [limbo::events::GATE_BLOCKED], "{what}");
    }
    h.down(&m).unwrap();
}

/// LIM-62: a start that is stopped before it asks who runs was refused by nobody, and no command is begun for it.
#[test]
fn a_start_that_was_stopped_is_none_that_was_refused() {
    let h = Host::new(On::Bios);
    let mut m = h.manifest(&Win::default());
    let mut eng = Host::engine(&h.dir, &h.virt, &h.events, &h.store, |_| {});
    eng.runner = Arc::new(limbo::engine::Exec);
    let (over, stop) = Ctx::background().with_cancel();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let late = Ctx::background().with_timeout(Duration::ZERO);
    for (ctx, why) in [(over, "context canceled"), (late, "context deadline exceeded")] {
        let e = eng.up(&ctx, &mut m).unwrap_err().to_string();
        assert!(e.contains("virsh -c qemu:///system list --name") && e.contains(why), "{e}");
        // (it is not even looked for)
        let e = limbo::engine::Runner::run(&*eng.runner, &ctx, "", "no-such-program", &[]).unwrap_err();
        assert!(e.text.contains(why) && !e.not_found, "{e:?}");
    }
    let events: Vec<String> = h.events.events.lock().unwrap().iter().map(|e| e.0.clone()).collect();
    assert!(!events.iter().any(|e| e == limbo::events::GATE_BLOCKED), "{events:?}");
}

/// LIM-62: which driver a passed-on device had is written down as its guest starts, and compared once the guest is down. A second start
/// would write down the one it has while the guest runs, and the computer would want a restart for nothing. A run is taken down also after
/// its start was refused: the driver is written down for that one too, and is not what a later start goes by.
#[test]
fn a_second_start_leaves_the_record_of_the_guest_s_device() {
    const CARD: &str = "0000:01:00.0";
    let h = Host::new(On::Bios);
    let root = format!("{}/root", h.dir);
    let put = |f: &str, text: &str| {
        std::fs::create_dir_all(sys::dir(&format!("{root}/{f}"))).unwrap();
        std::fs::write(format!("{root}/{f}"), text).unwrap();
    };
    put("etc/os-release", "ID=labyrinth\n");
    put("etc/limbo/host-policy.json", &format!(r#"{{"pci_allow":["{CARD}"]}}"#));
    put(&format!("sys/bus/pci/devices/{CARD}/iommu_group/devices/{CARD}"), "");
    std::fs::create_dir_all(h.state("")).unwrap();
    let approval = h.state("passthrough-approval.json");
    std::fs::write(&approval, format!(r#"{{"devices":["{CARD}"],"expires":"2999-01-01T00:00:00Z","by":"me"}}"#)).unwrap();
    std::fs::set_permissions(&approval, PermissionsExt::from_mode(0o600)).unwrap();
    let mut policy = limbo::hostpolicy::Policy::new(&h.state(""), &format!("{}/run", h.dir));
    policy.root = root.clone();
    policy.open_files = Some(Box::new(Default::default));
    let virt = h.virt.clone();
    let own = Arc::new(Mutex::new("nvidia"));
    let off = own.clone();
    policy.driver = Some(Box::new(move |_| if virt.lock().unwrap().running.is_empty() { *off.lock().unwrap() } else { "vfio-pci" }.into()));
    let mut eng = Host::engine(&h.dir, &h.virt, &h.events, &h.store, |_| {});
    eng.hardware = Some(Arc::new(policy));
    let mut m = h.manifest(&Win::default());
    m.devices.pci = Some(vec![CARD.into()]);
    eng.up(&Ctx::background(), &mut m).unwrap();
    assert_eq!(eng.up(&Ctx::background(), &mut m.clone()), Err(EngineErr::Runs("win".into())));
    // (libvirt answers only when it is asked again)
    h.libvirt().silent = true;
    let virt = h.virt.clone();
    h.meanwhile("virsh list --name", 1, move || virt.lock().unwrap().silent = false);
    assert_eq!(eng.up(&Ctx::background(), &mut m.clone()), Err(EngineErr::Runs("win".into())));
    eng.down(&Ctx::background(), &m).unwrap();
    let stuck = || h.events.events.lock().unwrap().iter().any(|e| e.0 == limbo::events::HARDWARE_STUCK);
    assert!(!stuck(), "the card is back with its driver");
    let mut other = m.clone();
    other.image.sha256 = "0".repeat(64);
    let refused = |eng: &Engine| assert!(matches!(eng.up(&Ctx::background(), &mut other.clone()), Err(EngineErr::Image(_))));
    refused(&eng);
    // from now on it is kept for guests
    *own.lock().unwrap() = "vfio-pci";
    eng.up(&Ctx::background(), &mut m).unwrap();
    eng.down(&Ctx::background(), &m).unwrap();
    assert!(!stuck(), "the card has the driver it had when the guest started");
    refused(&eng);
    let _ = eng.down(&Ctx::background(), &m);
    assert!(!stuck(), "the card never left its driver");

    // LIM-61: a guest whose stop had no answer ends by itself, and the next start takes down what it left: its card is compared with
    // what was written down for that guest, and one that did not come back goes to no other guest (LIM-63)
    *own.lock().unwrap() = "nvidia";
    eng.up(&Ctx::background(), &mut m).unwrap();
    h.libvirt().silent = true;
    assert!(matches!(eng.down(&Ctx::background(), &m), Err(EngineErr::MayRun(_))));
    h.libvirt().silent = false;
    h.libvirt().running.clear();
    *own.lock().unwrap() = "vfio-pci";
    assert!(!stuck());
    let e = eng.up(&Ctx::background(), &mut m);
    assert!(stuck() && e == Err(EngineErr::Hardware(limbo::hostpolicy::Refused::RebootNeeded)), "the card did not come back: {e:?}");
    h.events.events.lock().unwrap().clear();
    eng.hardware.as_ref().unwrap().clear().unwrap();
    eng.up(&Ctx::background(), &mut m).unwrap();
    eng.down(&Ctx::background(), &m).unwrap();
    assert!(!stuck(), "the card has the driver it had when this guest started");

    // one that no driver took back: that is said, and not an empty name
    *own.lock().unwrap() = "nvidia";
    eng.up(&Ctx::background(), &mut m).unwrap();
    *own.lock().unwrap() = "";
    let _ = eng.down(&Ctx::background(), &m);
    let said = format!("{:?}", h.events.events.lock().unwrap());
    assert!(stuck() && said.contains(&format!("device {CARD} has no driver after its guest was shut down")), "{said}");
}

/// LIM-61: what a manifest names is a plain file, or it is not opened and nothing starts: a pipe would hold up whoever opens it, for
/// ever. QEMU does that for the CDs and Limbo for the image, which has the checksum of what was there before.
#[test]
fn what_a_manifest_names_is_a_plain_file_or_nothing_starts() {
    let h = Host::new(On::Bios);
    let whole = h.manifest(&Win::default());
    let at = |f: &str| format!("{}/{f}", h.dir);
    let pipe = at("pipe");
    assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
    std::fs::create_dir(at("folder")).unwrap();
    std::os::unix::fs::symlink(&pipe, at("link")).unwrap();
    type Names = (&'static str, fn(&mut Manifest) -> &mut String);
    let names: [Names; 6] = [
        ("windows.iso", |m| &mut m.windows.iso),
        ("windows.license_file", |m| &mut m.windows.license_file),
        ("provision.seed_iso", |m| &mut m.provision.seed_iso),
        ("media_iso", |m| &mut m.media_iso),
        ("console_log", |m| &mut m.console_log),
        ("image", |m| &mut m.image.path),
    ];
    for (key, of) in names {
        for there in [pipe.clone(), at("folder"), at("link"), "/dev/null".into()] {
            let mut m = whole.clone();
            *of(&mut m) = there.clone();
            let eng = h.eng.clone();
            let e = within(20, move || eng.up(&Ctx::background(), &mut m)).unwrap_err().to_string();
            let why = match key {
                "image" if there == at("folder") => "is a directory",
                "windows.iso" | "windows.license_file" => "is missing or empty",
                "image" => "not a plain file",
                _ => "isn't a plain file",
            };
            assert!(e.contains(why) && e.contains(&there), "{key} {there}: {e}");
            assert!(h.calls().is_empty() && h.left().is_empty(), "{key} {there}");
        }
    }
    // (what is not there is libvirt's to say, and a link to a plain file is one)
    std::fs::write(at("cd"), "x").unwrap();
    std::os::unix::fs::symlink(at("cd"), at("link to the cd")).unwrap();
    for there in [at("nothing"), at("link to the cd")] {
        let mut m = whole.clone();
        m.provision.seed_iso = there;
        h.up(&m).unwrap();
        h.down(&m).unwrap();
    }

    // The daemon has no /home and a /tmp of its own: what it does not see is looked at where the computer has it.
    let hidden = format!("{}/home/ann", h.dir);
    std::fs::create_dir_all(format!("{0}/computer{hidden}", h.dir)).unwrap();
    let root = format!("{}/computer", h.dir);
    let eng = h.another(|c| c.root = root.clone());
    assert!(std::process::Command::new("mkfifo").arg(format!("{root}{hidden}/cd")).status().unwrap().success());
    std::os::unix::fs::symlink(format!("{hidden}/cd"), format!("{root}{hidden}/link")).unwrap();
    h.calls();
    for (key, of) in names.into_iter().filter(|(key, _)| ["provision.seed_iso", "media_iso", "console_log"].contains(key)) {
        for there in ["cd", "link"].map(|f| format!("{hidden}/{f}")) {
            let mut m = whole.clone();
            *of(&mut m) = there.clone();
            let eng = eng.clone();
            let e = within(20, move || eng.up(&Ctx::background(), &mut m)).unwrap_err().to_string();
            assert!(e.contains("isn't a plain file") && e.contains(&there) && h.calls().is_empty(), "{key} {there}: {e}");
        }
    }
    // (the ISO is seen by the daemon or missing)
}

/// LIM-61: whoever may write to a file's folder decides what is there. Libvirt gives QEMU's account the file that a CD's path leads to,
/// and its log keeper writes the console log as root: no link of others than root is followed for the first, and the second lies
/// where root alone can change anything (here root is whoever runs the test).
#[test]
fn others_than_root_do_not_choose_the_files_of_a_guest() {
    let h = Host::new(On::Bios);
    let whole = h.manifest(&Win::default());
    let at = |f: &str| format!("{}/{f}", h.dir);
    for (dir, mode) in [("theirs", 0o777), ("ours", 0o755)] {
        std::fs::create_dir(at(dir)).unwrap();
        std::fs::write(at(&format!("{dir}/file")), "x").unwrap();
        std::os::unix::fs::symlink(at("win.iso"), at(&format!("{dir}/link"))).unwrap();
        sys::chmod(at(dir), mode).unwrap();
    }
    type Names = (&'static str, fn(&mut Manifest) -> &mut String);
    let cds: [Names; 3] = [
        ("provision.seed_iso", |m| &mut m.provision.seed_iso),
        ("media_iso", |m| &mut m.media_iso),
        ("windows.iso", |m| &mut m.windows.iso),
    ];
    for (key, of) in cds {
        for (there, fits) in [("ours/link", true), ("ours/file", true), ("theirs/file", true), ("theirs/link", false)] {
            let mut m = whole.clone();
            *of(&mut m) = at(there);
            let r = h.up(&m);
            if fits {
                r.unwrap_or_else(|e| panic!("{key} {there}: {e}"));
                h.down(&m).unwrap();
                h.calls();
                continue;
            }
            let e = r.unwrap_err();
            assert!(e.contains(&format!("{key} {0} goes through the link {0}, which other accounts can change", at(there))), "{e}");
            assert!(e.ends_with(". Use the path that the link leads to") && h.calls().is_empty() && h.libvirt().networks.is_empty());
        }
    }
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    for (there, fits) in [("ours/file", true), ("ours/new", true), ("theirs/file", false), ("theirs/new", false), ("theirs/link", false)] {
        let mut m = whole.clone();
        m.console_log = at(there);
        let (r, added) = (h.up(&m), h.svc.add(&m, "", &root));
        if fits {
            r.unwrap_or_else(|e| panic!("{there}: {e}"));
            added.unwrap();
            h.down(&m).unwrap();
            h.svc.remove("win", false, &root).unwrap();
            h.calls();
            continue;
        }
        let why = format!("root writes console_log {}, and other accounts can change {}", at(there), at("theirs"));
        let e = r.unwrap_err();
        assert!(e.contains(&why) && e.ends_with("Change console_log in the manifest to a path in /var/lib/limbo, or take it out"), "{e}");
        assert!(h.calls().is_empty());
        // and it is said when the guest is registered
        let e = added.unwrap_err();
        let there = h.svc.get("win", &root).is_ok_and(|v| v.kind == "instance");
        assert!(e.message.contains(&why) && e.status == Some(400) && !there, "{}", e.message);
    }
}

/// LIM-61: libvirt opens the image to look for another one below it, and a pipe that somebody put there would hold up libvirt itself. It
/// is told that there is none, and only when there is none.
#[test]
fn libvirt_is_told_when_nothing_lies_below_the_image() {
    let h = Host::new(On::Bios);
    h.image("top", On::Bios, &format!("{}/images/win.qcow2", h.dir), 64);
    std::os::unix::fs::symlink("win.qcow2", format!("{}/images/link.qcow2", h.dir)).unwrap();
    for (image, alone) in [("win", true), ("link", true), ("top", false)] {
        let m = h.manifest(&Win { image, disposable: true, ..Win::default() });
        h.up(&m).unwrap();
        let xml = h.libvirt().domains["limbo-win"].clone();
        let below = between(&xml, "<backingStore type=\"file\">", "<target").unwrap();
        assert_eq!(below.contains("<backingStore>") || below.contains("<backingStore/>"), alone, "{image}: {below}");
        h.down(&m).unwrap();
    }
    std::fs::write(format!("{}/images/other.qcow2", h.dir), "not one that Limbo knows").unwrap();
    h.calls();
    let e = h.up(&h.manifest(&Win { image: "other", disposable: true, ..Win::default() })).unwrap_err();
    assert!(
        e.contains("couldn't use the image")
            && e.contains("images/other.qcow2")
            && e.contains("isn't a qcow2 image")
            && h.calls().is_empty(),
        "{e}"
    );
}

/// LIM-61: somebody who may write to a folder puts another file into it after Limbo has looked. QEMU gets the file that was looked at, or
/// proven, already open: libvirt neither opens the name nor gives QEMU's account what is there now.
#[test]
fn what_somebody_puts_there_after_the_look_is_not_what_the_guest_gets() {
    let h = Host::new(On::Bios);
    let whole = h.manifest(&Win { disposable: true, ..Win::default() });
    let at = |f: &str| format!("{}/{f}", h.dir);
    std::fs::create_dir(at("theirs")).unwrap();
    sys::chmod(at("theirs"), 0o777).unwrap();
    std::fs::write(at("secret"), "root's").unwrap();
    let number = |f: &str| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(f).unwrap());
    type Names = (&'static str, &'static str, fn(&mut Manifest) -> &mut String);
    let names: [Names; 4] = [
        ("image", "images/win.qcow2", |m| &mut m.image.path),
        ("seed", "win.iso", |m| &mut m.provision.seed_iso),
        ("windows", "win.iso", |m| &mut m.windows.iso),
        ("media", "win.iso", |m| &mut m.media_iso),
    ];
    for (group, like, of) in names {
        let (there, secret) = (at(&format!("theirs/{group}")), at("secret"));
        std::fs::copy(at(like), &there).unwrap();
        let (looked_at, mut m, name) = (number(&there), whole.clone(), there.clone());
        *of(&mut m) = there.clone();
        h.meanwhile("virsh net-define", 0, move || {
            // (the file stays, so that no other one gets its number)
            std::fs::rename(&name, format!("{name}.was")).unwrap();
            std::os::unix::fs::symlink(secret, &name).unwrap();
        });
        h.up(&m).unwrap_or_else(|e| panic!("{group}: {e}"));
        assert_eq!(h.libvirt().given, [(group.to_string(), there.clone(), looked_at)]);
        let xml = h.libvirt().domains["limbo-win"].clone();
        let source = between(&xml, &format!("\" fdgroup=\"{group}\">"), "</source>").unwrap();
        assert!(source.contains("<seclabel model=\"dac\" relabel=\"no\">"), "{xml}");
        h.down(&m).unwrap();
        h.calls();
        // the link itself is refused, whatever it leads to
        let e = h.up(&m).unwrap_err();
        assert!(e.contains(&format!("goes through the link {there}, which other accounts can change")), "{e}");
        assert!(h.calls().is_empty(), "{group}");
    }
    // all of them in one start: each open file is handed over by its own name
    let mut all = whole.clone();
    for (group, like, of) in names {
        let there = at(&format!("theirs/all-{group}"));
        std::fs::copy(at(like), &there).unwrap();
        *of(&mut all) = there;
    }
    h.up(&all).unwrap();
    let mut given = std::mem::take(&mut h.libvirt().given);
    given.sort();
    let of = |group: &str| (group.to_string(), at(&format!("theirs/all-{group}")), number(&at(&format!("theirs/all-{group}"))));
    assert_eq!(given, ["image", "media", "seed", "windows"].map(of));
    h.down(&all).unwrap();
    // where only root changes anything the names do: nothing is handed over
    h.libvirt().given.clear();
    h.up(&whole).unwrap();
    assert!(h.libvirt().given.is_empty() && h.calls().contains(&"virsh start limbo-win".to_string()));
}

/// LIM-61: a private file in somebody's folder may be one that they cannot read: a guest gets it only if it is a CD. Those of `limbo
/// seed` are, and private, and they start as ever.
#[test]
fn a_private_file_in_somebodys_folder_is_given_only_as_a_cd() {
    let h = Host::new(On::Bios);
    let mut m = h.manifest(&Win { disposable: true, ..Win::default() });
    let cd = format!("{}/theirs/cd", h.dir);
    std::fs::create_dir(sys::dir(&cd)).unwrap();
    sys::chmod(sys::dir(&cd), 0o777).unwrap();
    m.provision.seed_iso = cd.clone();
    let mut iso = vec![0u8; 0x8800];
    iso[0x8001..0x8006].copy_from_slice(b"CD001");
    for (content, mode, fits) in [(&iso[..], 0o600, true), (b"text", 0o644, true), (b"text", 0o640, false), (&iso[1..], 0o600, false)] {
        std::fs::write(&cd, content).unwrap();
        sys::chmod(&cd, mode).unwrap();
        let r = h.up(&m);
        if fits {
            r.unwrap();
            h.down(&m).unwrap();
            h.calls();
            continue;
        }
        let e = r.unwrap_err();
        assert!(e.contains(&cd) && e.contains("chmod a+r") && h.calls().is_empty(), "{e}");
    }
    std::fs::remove_file(&cd).unwrap();
    let e = h.up(&m).unwrap_err();
    assert!(e.contains(&cd) && e.contains("no such file") && h.calls().is_empty(), "{e}");
}

/// LIM-61: nobody proves what lies below an image, and libvirt opens that by its name.
#[test]
fn an_image_on_another_one_is_where_only_root_changes_anything() {
    let h = Host::new(On::Bios);
    let at = |f: &str| format!("{}/images/{f}.qcow2", h.dir);
    std::fs::create_dir(format!("{}/images/theirs", h.dir)).unwrap();
    sys::chmod(format!("{}/images/theirs", h.dir), 0o777).unwrap();
    std::fs::write(at("raw"), "a disk without a header").unwrap();
    std::fs::copy(at("win"), at("theirs/win")).unwrap();
    std::fs::create_dir(format!("{}/images/deeper", h.dir)).unwrap();
    h.image("deeper/middle", On::Bios, "lowest.qcow2", 64);
    std::fs::copy(at("win"), at("deeper/lowest")).unwrap();
    for (n, (top, below, fits)) in [
        ("top", at("win"), Ok(())),
        ("top", "win.qcow2".into(), Ok(())),
        ("top", at("raw"), Ok(())),
        // (each name goes from the folder of the image that has it)
        ("top", "deeper/middle.qcow2".into(), Ok(())),
        ("top", at("theirs/win"), Err("other accounts can change")),
        ("theirs/top", at("win"), Err("other accounts can change")),
        ("top", at("none"), Err("no such file")),
        ("top", "nbd:192.0.2.1:10809".into(), Err("no such file")),
        ("top", at("top"), Err("is based on a chain of more than 8 other files")),
    ]
    .into_iter()
    .enumerate()
    {
        h.image(top, On::Bios, &below, 64);
        let m = h.manifest(&Win { image: top, disposable: true, ..Win::default() });
        match (h.up(&m), fits) {
            (Ok(_), Ok(())) => h.down(&m).unwrap(),
            (Err(e), Err(why)) => assert!(e.contains(why) && h.calls().is_empty(), "{n}: {e}"),
            (r, _) => panic!("{n}: {r:?}"),
        }
        h.calls();
    }
}

/// LIM-61: root's virtiofsd shows the guest a read-only shared folder, whatever its path leads to by then. What is shown is looked at
/// before the guest runs.
#[test]
fn a_guest_does_not_run_with_another_folder_than_the_manifests() {
    let h = Host::new(On::Bios);
    let at = |f: &str| format!("{}/{f}", h.dir);
    for (dir, mode) in [("theirs", 0o777), ("ours", 0o755)] {
        std::fs::create_dir_all(at(&format!("{dir}/share"))).unwrap();
        std::fs::write(at(&format!("{dir}/file")), "x").unwrap();
        std::os::unix::fs::symlink(at("ours/share"), at(&format!("{dir}/link"))).unwrap();
        sys::chmod(at(dir), mode).unwrap();
    }
    let of = |f: &str| {
        let md = std::fs::metadata(at(f)).unwrap();
        (std::os::unix::fs::MetadataExt::dev(&md), std::os::unix::fs::MetadataExt::ino(&md))
    };
    let sees = |shown: Option<(u64, u64)>| {
        h.another(|c| {
            c.shows = Box::new(move |domain| {
                assert_eq!(domain, "limbo-win");
                shown.ok_or(std::io::ErrorKind::NotFound.into())
            })
        })
    };
    let (own, other) = (Some(of("theirs/share")), Some(of("ours/share")));
    let cases = [
        ("theirs/share", own, &["virsh start limbo-win --paused", "virsh resume limbo-win"][..], ""),
        ("theirs/share", other, &["virsh start limbo-win --paused"], "another folder was put in its place, so the guest didn't run"),
        ("theirs/share", None, &["virsh start limbo-win --paused"], "couldn't check what the guest would see"),
        // (nobody but root can change these: there is nothing to look at)
        ("ours/share", None, &["virsh start limbo-win"], ""),
        ("ours/link", None, &["virsh start limbo-win"], ""),
        (
            "theirs/link",
            own,
            &[],
            "theirs/link, which other accounts can change, so nothing was started. Use the path that the link leads to",
        ),
        ("theirs/file", own, &[], "isn't a folder, so nothing was started"),
        ("theirs/none", own, &[], "isn't a folder, so nothing was started"),
    ];
    // (a guest that keeps its disk is no different)
    for (disposable, (dir, shown, starts, why)) in [true, false].into_iter().flat_map(|d| cases.map(|c| (d, c))) {
        let mut m = h.manifest(&Win { disposable, ..Win::default() });
        m.exchange_dir = at(dir);
        h.events.events.lock().unwrap().clear();
        let r = sees(shown).up(&Ctx::background(), &mut m);
        let calls = h.calls();
        let started: Vec<&String> = calls.iter().filter(|c| c.starts_with("virsh start") || c.starts_with("virsh resume")).collect();
        assert_eq!(started, starts, "{dir}");
        if why.is_empty() {
            r.unwrap();
            // LIM-64: what others have a say in is shown by way of Limbo, with their rights
            let xml = std::fs::read_to_string(h.state("win.domain.xml")).unwrap();
            let by_limbo = xml.contains("<binary path=\"/usr/lib/limbo/virtiofsd\">");
            assert_eq!(by_limbo, starts.len() == 2, "{xml}");
            h.down(&m).unwrap();
            h.calls();
        } else {
            let e = r.unwrap_err().to_string();
            assert!(e.contains(why) && e.contains(&at(dir)), "{e}");
            let said = h.events.events.lock().unwrap();
            assert!(said.iter().any(|s| s.0 == "gate.blocked" && s.2["reason"] == e), "{e}");
            assert!(h.libvirt().domains.is_empty() && h.libvirt().running.is_empty() && h.libvirt().networks.is_empty());
        }
    }
}

/// LIM-61: a guest that libvirt may not have stopped can still run. Its firewall table stays then, and so do its disk and its network;
/// and a hold on it is applied, for the firewall needs no libvirt.
#[test]
fn a_guest_that_libvirt_does_not_speak_of_keeps_its_firewall() {
    let h = Host::new(On::Uefi);
    let m = h.manifest(&Win { machine: "uefi-tpm", disposable: true, ..Win::default() });
    h.up(&m).unwrap();
    h.calls();
    h.libvirt().silent = true;
    let e = h.down(&m).unwrap_err();
    assert!(e.contains("The guest might still be running, so its network, firewall, and disk stay"), "{e}");
    assert_eq!(h.calls(), ["virsh destroy limbo-win"]);
    assert!(machine::exists(&h.state("win.overlay.qcow2")) && h.eng.subnets.as_ref().unwrap().lookup("win").is_some());

    let hold = EngineActions(h.eng.clone());
    use limbo::api::Actions;
    let held = hold.guest_to_hold("win").unwrap();
    assert!(hold.defined(&held));
    hold.hold(&held, "restrict").unwrap();
    assert!(hold.hold(&held, "isolate").unwrap_err().contains("couldn't turn off the network of win"));
    assert_eq!(h.calls().iter().filter(|c| *c == "nft -f -").count(), 2);
    h.libvirt().silent = false;
    h.down(&m).unwrap();
    assert!(!hold.defined(&held) && h.left().iter().all(|f| !f.contains("overlay")));
}

/// LIM-61: whoever is killed while a guest is set up or taken down leaves its network, and libvirt makes no second one of that name.
/// The next start takes it away, and does not fail first.
#[test]
fn a_network_that_was_left_behind_does_not_fail_the_next_start() {
    let steps = ["virsh net-define", "virsh net-start", "nft -f", "virsh define", "virsh undefine", "virsh net-destroy"];
    for (step, new) in steps.into_iter().flat_map(|s| [(s, false), (s, true)]) {
        let h = Host::new(if new { On::Uefi } else { On::Bios });
        let m = h.manifest(&Win { machine: if new { "uefi-tpm" } else { "" }, ..Win::default() });
        if ["virsh undefine", "virsh net-destroy"].contains(&step) {
            h.up(&m).unwrap();
            h.cut(step, || drop(h.down(&m)));
        } else {
            h.cut(step, || drop(h.up(&m)));
        }
        assert!(h.libvirt().networks.contains_key("limbo-win") && h.libvirt().running.is_empty(), "{step}");
        if new && step == "virsh define" {
            // (what its machine remembers is at stake: it is taken down by whoever knows that)
            let e = h.up(&m).unwrap_err();
            assert!(e.contains("there's already a guest named win: it stopped, but wasn't shut down completely"), "{e}");
            h.down(&m).unwrap();
        }
        h.up(&m).unwrap_or_else(|e| panic!("{step}: {e}"));
        assert!(h.libvirt().running.contains_key("limbo-win"));
        h.down(&m).unwrap();
        assert!(h.libvirt().networks.is_empty() && h.libvirt().domains.is_empty(), "{step}");
        // and nothing is taken away where there was nothing
        h.calls();
        h.up(&m).unwrap();
        assert!(!h.calls().iter().any(|c| c.contains("undefine") || c.contains("destroy")), "{step}");
    }

    // what was left goes by its own manifest: the disk that was to be thrown away does not stay because the next one is kept
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win { disposable: true, ..Win::default() });
    h.cut("nft -f", || drop(h.up(&m)));
    let overlay = h.state("win.overlay.qcow2");
    assert!(machine::exists(&overlay));
    let kept = h.manifest(&Win::default());
    h.up(&kept).unwrap();
    assert!(!machine::exists(&overlay));
    h.down(&kept).unwrap();

    // and a network that cannot be taken away is said to be what is in the way
    h.cut("virsh net-define", || drop(h.up(&kept)));
    h.libvirt().fails = Some("virsh net-undefine".into());
    h.calls();
    let e = h.up(&kept).unwrap_err();
    assert!(
        e.contains("an earlier start of win left its network limbo-win, and it couldn't be removed: ") && e.contains("made to fail"),
        "{e}"
    );
    assert!(!h.calls().iter().any(|c| c.starts_with("virsh net-define") || c.starts_with("virsh define")));
}

/// LIM-61: libvirt saves a guest with its memory by itself (virt-manager's Save, libvirt-guests when the computer shuts down). It cannot
/// start it again without the open files, and after a restart of the computer the guest has no network and no firewall. Limbo's start
/// lets it go on, and its stop gives up what was in the memory.
#[test]
fn a_guest_that_libvirt_saved_goes_on() {
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    for (on, machine, disposable) in [(On::Bios, "", true), (On::Bios, "", false), (On::Uefi, "uefi-tpm", false)] {
        let h = Host::new(on);
        let mut m = h.manifest(&Win { machine, disposable, ..Win::default() });
        let theirs = format!("{}/theirs", h.dir);
        std::fs::create_dir(&theirs).unwrap();
        sys::chmod(&theirs, 0o777).unwrap();
        for (cd, of) in [("a", &mut m.media_iso), ("b", &mut m.provision.seed_iso)] {
            std::fs::copy(format!("{}/win.iso", h.dir), format!("{theirs}/{cd}")).unwrap();
            *of = format!("{theirs}/{cd}");
        }
        let save = |after_a_restart: bool| {
            let mut l = h.libvirt();
            l.running.remove("limbo-win").unwrap();
            l.saved.insert("limbo-win".into());
            l.given.clear();
            if after_a_restart {
                l.networks.insert("limbo-win".into(), false);
            }
        };
        h.up(&m).unwrap();
        for after_a_restart in [false, true] {
            save(after_a_restart);
            h.calls();
            h.up(&m).unwrap();
            let calls = h.calls();
            let at = |c: &str| calls.iter().position(|x| x == c).unwrap_or_else(|| panic!("{c}: {calls:?}"));
            assert!(at("virsh net-start limbo-win") < at("nft -f -") && at("nft -f -") < at("virsh start limbo-win"));
            let l = h.libvirt();
            assert_eq!((calls.len(), l.given.len(), l.networks["limbo-win"]), (3, 2, true), "{calls:?}");
        }

        // what cannot go on stays as it is, whatever is in the way
        save(false);
        let mut other = m.clone();
        other.memory_mb += 1024;
        let e = h.up(&other).unwrap_err();
        assert!(
            e.contains("its manifest or settings have changed since it was started") && e.contains("(limbo down)") && h.calls().is_empty(),
            "{e}"
        );
        for step in ["virsh net-start", "nft -f -", "virsh start"] {
            h.libvirt().fails = Some(step.into());
            let e = h.up(&m).unwrap_err();
            assert!(e.contains("made to fail\nwin is still saved in libvirt, with its memory (limbo down discards it)"), "{e}");
            let l = h.libvirt();
            assert!(l.saved.contains("limbo-win") && l.networks.contains_key("limbo-win") && l.running.is_empty(), "{step}");
        }
        h.libvirt().fails = None;
        // (a hold before the start, and one while the guest gets its network and its firewall)
        for during in [false, true] {
            let store = h.store.clone();
            let hold = move || drop(store.quarantine("win", "x", "test", "restrict", None).unwrap());
            if during {
                h.meanwhile("nft -f -", 0, hold);
            } else {
                hold();
            }
            let e = h.up(&m).unwrap_err();
            assert!(e.contains("guest is quarantined") && h.libvirt().saved.contains("limbo-win") && h.libvirt().running.is_empty(), "{e}");
            let id = h.store.holding("win").unwrap().id;
            h.store.decide(&id, "safe", "test", "").unwrap();
        }

        // whoever stops it gives its memory up
        h.down(&m).unwrap();
        assert!(h.libvirt().saved.is_empty() && h.libvirt().domains.is_empty() && h.libvirt().networks.is_empty());
        h.up(&m).unwrap();
        h.down(&m).unwrap();
        if disposable {
            continue;
        }
        // the daemon's start and stop do the same
        h.svc.add(&m, "", &root).unwrap();
        h.svc.start("win", &root, instances::Start::AsSet).unwrap();
        save(true);
        h.calls();
        h.svc.start("win", &root, instances::Start::AsSet).unwrap();
        assert!(h.calls().iter().all(|c| !c.contains("destroy") && !c.contains("define")) && h.libvirt().running.contains_key("limbo-win"));
        save(false);
        h.svc.stop("win", &root).unwrap();
        assert!(h.libvirt().saved.is_empty() && h.libvirt().domains.is_empty());
    }
}

/// LIM-65: a guest that was saved while it was isolated comes back with its link down. When the hold is over and it goes on, the link
/// goes up as at a release; a hold that comes at that moment wins.
#[test]
fn a_guest_saved_while_it_was_isolated_gets_its_link_back() {
    for held_again in [false, true] {
        let h = Host::new(On::Bios);
        let m = h.manifest(&Win { machine: "", ..Win::default() });
        h.up(&m).unwrap();
        let rec = h.store.quarantine("win", "x", "test", "isolate", None).unwrap();
        h.eng.isolate(&Ctx::background(), &m).unwrap();
        assert!(h.libvirt().link_down.contains("limbo-win"));
        {
            let mut l = h.libvirt();
            l.running.remove("limbo-win").unwrap();
            l.saved.insert("limbo-win".into());
        }
        h.store.decide(&h.store.holding("win").unwrap().id, "safe", "test", "").unwrap();
        // (libvirt says that the release worked, and what is saved stays as it is)
        h.eng.release(&Ctx::background(), &m).unwrap();
        assert!(h.libvirt().link_down.contains("limbo-win"));
        drop(rec);
        if held_again {
            let store = h.store.clone();
            h.meanwhile("virsh domif-setlink", 0, move || drop(store.quarantine("win", "x", "test", "isolate", None).unwrap()));
        }
        h.calls();
        h.up(&m).unwrap();
        let calls = h.calls();
        assert!(h.libvirt().running.contains_key("limbo-win"));
        assert_eq!(h.libvirt().link_down.contains("limbo-win"), held_again, "{calls:?}");
        let up = h.events.events.lock().unwrap().iter().filter(|e| e.0 == limbo::events::LINK_UP).count();
        assert_eq!((up, calls.iter().filter(|c| c.contains("domif-setlink")).count()), (2, 1 + held_again as usize), "{calls:?}");
    }
}

/// LIM-65: while libvirt does not say who runs, the list says so of each guest, and the status too; nobody is told that a guest is off.
#[test]
fn a_guest_is_not_called_stopped_when_nobody_knows() {
    let (h, m, root) = installed();
    let states = || h.svc.list(&root).into_iter().map(|v| (v.state, v.running)).collect::<Vec<_>>();
    assert_eq!(states(), [("stopped".to_string(), false)]);
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    assert_eq!(states(), [("running".to_string(), true)]);
    assert!(h.svc.list_and_answer(&root).1);
    h.libvirt().silent = true;
    h.calls();
    assert_eq!(states(), [("unknown".to_string(), false)]);
    assert!(!h.svc.list_and_answer(&root).1);
    let asked: Vec<String> = std::mem::take(&mut h.libvirt().calls);
    assert!(asked.iter().all(|c| c == "virsh list --name"), "nothing else is asked, which would only take as long again: {asked:?}");
    h.libvirt().silent = false;
    assert_eq!(states(), [("running".to_string(), true)]);
    drop(m);
}

/// LIM-61: QEMU's account writes a guest's own disk, header and all, and root's qemu-img opens what that names. A disk that does not
/// lie on the manifest's image, or has its content elsewhere, gets no snapshot, goes back to none, forgets none, and does not start.
#[test]
fn a_disk_that_names_another_file_is_not_opened_for_a_snapshot() {
    let (h, m, root) = installed();
    let id = h.svc.snapshot("win", &root).unwrap().id;
    h.calls();
    let disk = h.state("win.disk.qcow2");
    let good = std::fs::read(&disk).unwrap();
    let below = format!("{}/images/other.qcow2", h.dir);
    std::fs::write(&below, "somebody else's").unwrap();
    let mut elsewhere = good.clone();
    elsewhere[8..16].copy_from_slice(&0x8000u64.to_be_bytes());
    elsewhere[16..20].copy_from_slice(&(below.len() as u32).to_be_bytes());
    elsewhere[0x8000..0x8000 + below.len()].copy_from_slice(below.as_bytes());
    let mut data = good.clone();
    data[79] |= 1 << 2;
    for (bad, why) in [(elsewhere, "but its manifest names"), (data, "its content is in another file")] {
        std::fs::write(&disk, &bad).unwrap();
        let said = [
            h.svc.snapshot("win", &root).map(drop).unwrap_err().message,
            h.svc.restore("win", &id, &root).unwrap_err().message,
            h.svc.forget_snapshot("win", &id, &root).unwrap_err().message,
            h.up(&m).unwrap_err(),
        ];
        assert!(said[..3].iter().all(|s| s.contains(why)), "{said:?}");
        assert!(h.calls().iter().all(|c| !c.starts_with("qemu-img")));
        assert!(std::fs::read(&disk).unwrap() == bad);
    }
    std::fs::write(&disk, &good).unwrap();
    h.svc.restore("win", &id, &root).unwrap();
    h.svc.forget_snapshot("win", &id, &root).unwrap();
}

/// LIM-61: a request for an instance that another one starts, stops or changes waits a moment and is told so then: each that waits
/// holds one of the daemon's connections, and the start before it may take minutes.
#[test]
fn nobody_waits_long_for_another_request() {
    let (mut h, _, root) = installed();
    let mut svc =
        instances::Service::new(&format!("{}/instances", h.dir), &h.state(""), &h.dir, &format!("{}/exchange", h.dir), h.eng.clone());
    svc.patience = Duration::from_millis(200);
    h.svc = Arc::new(svc);
    let (go, gone) = mpsc::channel::<()>();
    let (tx, rx) = mpsc::channel();
    h.meanwhile("virsh start", 0, move || {
        tx.send(()).unwrap();
        let _ = gone.recv_timeout(Duration::from_secs(20));
    });
    let (svc, by) = (h.svc.clone(), root.clone());
    let first = std::thread::spawn(move || svc.start("win", &by, instances::Start::AsSet).map(|_| ()));
    rx.recv_timeout(Duration::from_secs(20)).unwrap();
    let t = Instant::now();
    type Asks = fn(&instances::Service, &Caller) -> Result<(), limbo::Refusal>;
    let asked: [Asks; 5] = [
        |s, c| s.start("win", c, instances::Start::AsSet).map(drop),
        |s, c| s.stop("win", c).map(drop),
        |s, c| s.snapshot("win", c).map(drop),
        |s, c| s.free_space("win", c).map(drop),
        |s, c| s.remove("win", false, c).map(drop),
    ];
    for ask in asked {
        let e = ask(&h.svc, &root).unwrap_err();
        assert_eq!((e.code.as_str(), e.status), (instances::CODE_RUNNING, Some(409)), "{}", e.message);
        assert!(e.message.contains("\"win\" is already being started, stopped, or changed"), "{}", e.message);
    }
    assert!(t.elapsed() >= Duration::from_secs(1) && t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    go.send(()).unwrap();
    first.join().unwrap().unwrap();
    h.svc.stop("win", &root).unwrap();
}

/// Up, down, and up again while the first start still waits for the CD: the first ends, and only then the second begins, with
/// the one key for its own run.
#[test]
fn a_start_after_a_stop_waits_for_the_first_ones_end() {
    let h = Host::new(On::Nothing);
    h.libvirt().firmware = String::new();
    let m = h.manifest(&NEW);
    let (terminal, m2, virt) = (h.another(|_| {}), m.clone(), h.virt.clone());
    let (tx, rx) = mpsc::channel();
    h.meanwhile(LOOK, 1, move || {
        terminal.down(&Ctx::background(), &m2).unwrap();
        virt.lock().unwrap().firmware = FIRMWARE.into();
        std::thread::spawn(move || tx.send(terminal.up(&Ctx::background(), &mut m2.clone())));
        std::thread::sleep(Duration::from_millis(300));
        assert!(virt.lock().unwrap().running.is_empty(), "the second start waits");
    });
    let first = h.another(|c| c.starts_cd = Duration::from_secs(60)).up(&Ctx::background(), &mut m.clone());
    assert_eq!(first, Err(EngineErr::TakenDown));
    assert_eq!(rx.recv_timeout(Duration::from_secs(20)).unwrap(), Ok(false));
    let l = h.libvirt();
    assert_eq!(l.keys.iter().map(|k| k.0).collect::<Vec<_>>(), [l.running["limbo-win"]]);
}

/// The daemon does not take a guest for one that was left behind while someone starts it by hand.
#[test]
fn the_daemon_leaves_a_start_by_hand_alone() {
    let (h, m, root) = installed();
    let (svc, by) = (h.svc.clone(), root.clone());
    let (tx, rx) = mpsc::channel();
    // (it is defined by then, and does not run yet)
    let start = move || svc.start("win", &by, instances::Start::AsSet).map(|_| ());
    h.meanwhile("virsh start", 0, move || drop(tx.send(within(20, start))));
    h.up(&m).unwrap();
    let e = rx.recv().unwrap().unwrap_err();
    assert_eq!((e.code.as_str(), e.status), (instances::CODE_RUNNING, Some(409)), "{}", e.message);
    assert!(e.message.contains("is already being started") && h.libvirt().running.contains_key("limbo-win"));

    // one that did stop by itself is cleared away while nobody else can start it
    h.libvirt().running.clear();
    let (eng, (tx, rx)) = (h.another(|_| {}), mpsc::channel());
    h.meanwhile("virsh undefine", 0, move || tx.send(eng.starting("win", false).unwrap().is_some()).unwrap());
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    assert!(!rx.recv().unwrap() && h.libvirt().running.contains_key("limbo-win"));
}

/// The daemon asks who runs once nobody can start the guest any more: one that is started by hand right after it asked is not
/// taken for one that was left behind. One of the two starts, and the other is told that the guest is there.
#[test]
fn a_guest_that_was_just_started_by_hand_is_not_cleared_away() {
    for disposable in [false, true] {
        let (h, _, root) = installed();
        let (terminal, mut m, (tx, rx)) = (h.another(|_| {}), h.manifest(&Win { disposable, ..NEW }), mpsc::channel());
        let what = move || {
            std::thread::spawn(move || tx.send(terminal.up(&Ctx::background(), &mut m)));
            std::thread::sleep(Duration::from_millis(400));
        };
        h.libvirt().then = Some(Meanwhile { at: "virsh list --name".into(), after: 0, what: Box::new(what) });
        let daemon = h.svc.start("win", &root, instances::Start::AsSet).map_err(|e| e.message);
        let hand = rx.recv_timeout(Duration::from_secs(20)).unwrap().map_err(|e| e.to_string());
        assert!(daemon.is_ok() != hand.is_ok(), "{:?} {hand:?}", daemon.err());
        let said = daemon.err().or(hand.err()).unwrap();
        assert!(said.contains("a guest named win is already running") || said == "\"win\" is already running", "{said}");
        assert!(h.libvirt().running.len() == 1 && !h.calls().iter().any(|c| c.starts_with("virsh destroy")));
    }
}

/// While somebody starts a registered guest by hand the daemon touches neither its disk nor what belongs to that, also before
/// libvirt knows the guest.
#[test]
fn the_daemon_leaves_the_disk_of_a_start_by_hand_alone() {
    let (h, m, root) = installed();
    let id = h.svc.snapshot("win", &root).unwrap().id;
    let (svc, (tx, rx)) = (h.svc.clone(), mpsc::channel());
    h.meanwhile("virsh net-define", 0, move || {
        let said = [
            svc.snapshot("win", &root).map(drop),
            svc.restore("win", &id, &root),
            svc.forget_snapshot("win", &id, &root),
            svc.free_space("win", &root).map(drop),
            svc.remove("win", true, &root).map(drop),
        ];
        tx.send(said.map(|r| r.map_err(|e| (e.code, e.message)))).unwrap();
    });
    let (disk, was) = (h.state("win.disk.qcow2"), (h.remembers(OWN), h.machines()));
    h.up(&m).unwrap();
    let busy = Err((instances::CODE_RUNNING.to_string(), "\"win\" is already being started".to_string()));
    assert_eq!(rx.recv().unwrap(), [busy.clone(), busy.clone(), busy.clone(), busy.clone(), busy]);
    assert!(machine::exists(&disk) && (h.remembers(OWN), h.machines()) == was);
}

/// Everything that makes or removes a guest's things does so alone. A start that comes while the guest is being taken down
/// begins when that is over, and nothing of it goes with the old one: neither its firewall table, nor its subnet, nor its record.
#[test]
fn a_start_waits_for_the_end_of_a_stop() {
    for (w, by_the_daemon) in [
        (NEW, false),
        (NEW, true),
        (Win { disposable: true, ..NEW }, false),
        (Win { disposable: true, image: "bios", ..Win::default() }, false),
        (Win { image: "bios", ..Win::default() }, true),
    ] {
        let h = Host::new(On::Uefi);
        h.image("bios", On::Bios, "", 64);
        let (m, root) = (h.manifest(&w), Caller { admin: true, uid: 0, user: "root".into() });
        if by_the_daemon {
            h.svc.add(&m, "", &root).unwrap();
        }
        h.up(&m).unwrap();
        h.calls();
        let (again, mut m2, (tx, rx)) = (h.another(|_| {}), m.clone(), mpsc::channel());
        h.meanwhile("nft delete table", 0, move || {
            std::thread::spawn(move || tx.send(again.up(&Ctx::background(), &mut m2)));
            std::thread::sleep(Duration::from_millis(400));
        });
        if by_the_daemon {
            assert!(h.svc.stop("win", &root).is_ok());
        } else {
            h.down(&m).unwrap();
        }
        rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
        let calls = h.calls();
        let at = |c: &str| calls.iter().rposition(|x| x.starts_with(c)).unwrap();
        assert!(at("nft delete table") < at("virsh net-define") && at("nft delete table") < at("nft -f"), "{calls:?}");
        assert!(h.libvirt().running.contains_key("limbo-win") && h.eng.subnets.as_ref().unwrap().lookup("win").is_some());
        for f in ["win.manifest.json", "win.domain.xml", "win.network.xml"] {
            assert!(machine::exists(&h.state(f)), "{f}, by the daemon: {by_the_daemon}");
        }
        h.down(&m).unwrap();
    }
}

/// A stop that comes while a start is setting the guest up waits until the guest runs and then takes all of it down. It does not
/// wait for the installation CD, and for a start that hangs only so long.
#[test]
fn a_stop_waits_until_the_guest_is_set_up() {
    for at in STEPS {
        for w in [NEW, Win { disposable: true, ..NEW }, Win { disposable: true, image: "bios", ..Win::default() }] {
            let h = Host::new(On::Uefi);
            h.image("bios", On::Bios, "", 64);
            let m = h.manifest(&w);
            let (terminal, m2, virt, (tx, rx)) = (h.another(|_| {}), m.clone(), h.virt.clone(), mpsc::channel());
            h.meanwhile(at, 0, move || {
                std::thread::spawn(move || tx.send(terminal.down(&Ctx::background(), &m2)));
                std::thread::sleep(Duration::from_millis(200));
                let so_far = virt.lock().unwrap().calls.clone();
                assert!(!so_far.iter().any(|c| c.contains("destroy") || c.contains("delete")), "{at}: {so_far:?}");
            });
            h.up(&m).unwrap();
            rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
            let l = h.libvirt();
            assert!(l.running.is_empty() && l.domains.is_empty() && l.networks.is_empty(), "{at}");
            assert!(l.calls.last().unwrap().starts_with("nft delete table"), "{at}: {:?}", l.calls);
            drop(l);
            assert!(h.eng.subnets.as_ref().unwrap().lookup("win").is_none() && h.open().is_empty(), "{at}");
        }
    }

    // a start that hangs in the middle: a stop goes on without it in the end, another start does not
    within(60, || {
        let h = Host::new(On::Uefi);
        let m = h.manifest(&NEW);
        let (terminal, m2, (tx, rx)) = (h.another(|_| {}), m.clone(), mpsc::channel());
        h.meanwhile("virsh start", 0, move || {
            let soon = || Ctx::background().with_timeout(Duration::from_millis(300));
            let start = Instant::now();
            let stopped = terminal.down(&soon(), &m2);
            drop(tx.send((stopped, start.elapsed())));
        });
        assert!(h.up(&m).is_err());
        let (stopped, took) = rx.recv().unwrap();
        assert!(stopped.is_ok() && took >= Duration::from_millis(300) && took < Duration::from_secs(20), "{took:?} {stopped:?}");
        assert!(h.libvirt().domains.is_empty() && h.libvirt().networks.is_empty());
        h.up(&m).unwrap();
        let (again, mut m2, (tx, rx)) = (h.another(|_| {}), m.clone(), mpsc::channel());
        h.meanwhile("nft delete table", 0, move || {
            drop(tx.send(again.up(&Ctx::background().with_timeout(Duration::from_millis(300)), &mut m2)));
        });
        h.down(&m).unwrap();
        let e = rx.recv().unwrap().unwrap_err().to_string();
        assert!(e.contains("win is still being shut down") && h.libvirt().domains.is_empty(), "{e}");
    });
}

/// A guest that is held while its start sets it up does not run: libvirt did not know it yet when the hold looked for it, and the
/// hold said that it counts from the next start on.
#[test]
fn a_hold_during_the_set_up_counts() {
    for at in STEPS[..5].iter() {
        for w in [NEW, Win { disposable: true, image: "bios", ..Win::default() }] {
            let h = Host::new(On::Uefi);
            h.image("bios", On::Bios, "", 64);
            let store = h.store.clone();
            h.meanwhile(at, 0, move || drop(store.quarantine("win", "looked odd", "human:x", "restrict", None).unwrap()));
            let e = h.up(&h.manifest(&w)).unwrap_err();
            assert!(e.contains("guest is quarantined (q-"), "{at}: {e}");
            assert!(!h.calls().iter().any(|c| c.starts_with("virsh start")) && h.libvirt().domains.is_empty(), "{at}");
        }
    }
}

/// A start that fails at any step leaves no machine's folder open and nothing of the guest behind but its own disk.
#[test]
fn a_start_that_fails_leaves_nothing_open() {
    for at in STEPS {
        let h = Host::new(On::Uefi);
        h.libvirt().fails = Some(at.into());
        assert!(h.up(&h.manifest(&NEW)).unwrap_err().contains("made to fail"), "{at}");
        let l = h.libvirt();
        assert!(l.domains.is_empty() && l.networks.is_empty() && l.running.is_empty(), "{at}");
        drop(l);
        assert!(h.open().is_empty() && h.eng.subnets.as_ref().unwrap().lookup("win").is_none(), "{at}");
    }
}

/// A start that failed, before or after its guest ran, cleans up alone: a stop that comes meanwhile waits for the end of that.
#[test]
fn a_failed_start_cleans_up_alone() {
    for ran in [false, true] {
        let h = Host::new(if ran { On::Nothing } else { On::Uefi });
        if ran {
            h.libvirt().firmware = String::new();
        } else {
            h.libvirt().fails = Some("virsh start".into());
        }
        let m = h.manifest(&NEW);
        let (terminal, m2, virt, (tx, rx)) = (h.another(|_| {}), m.clone(), h.virt.clone(), mpsc::channel());
        h.meanwhile("nft delete table", 0, move || {
            std::thread::spawn(move || tx.send(terminal.down(&Ctx::background(), &m2)));
            std::thread::sleep(Duration::from_millis(200));
            let calls = virt.lock().unwrap().calls.clone();
            assert_eq!(calls.iter().filter(|c| c.starts_with("virsh destroy")).count(), 1, "ran: {ran}, {calls:?}");
        });
        assert!(h.up(&m).is_err());
        // (it finds nothing to stop any more)
        let _ = rx.recv_timeout(Duration::from_secs(20)).expect("the stop did not end");
        assert!(h.libvirt().domains.is_empty() && h.libvirt().networks.is_empty() && h.open().is_empty());
    }
}

/// A guest that is held while `limbo up` waits for another start of it is not started: the program itself, which reads the
/// records the daemon writes.
#[test]
fn a_hold_counts_after_the_wait_too() {
    let h = Host::new(On::Uefi);
    let (bin, manifest) = (format!("{}/bin", h.dir), format!("{}/m.json", h.dir));
    std::fs::create_dir(&bin).unwrap();
    for (program, ..) in limbo::cli::setup::REQUIRED {
        sys::write_file(format!("{bin}/{program}"), b"#!/bin/sh\nexit 1\n", 0o755).unwrap();
    }
    std::fs::write(&manifest, h.manifest(&Win { disposable: true, ..NEW }).json()).unwrap();
    let first = h.eng.starting("win", true).unwrap();
    let limbo = std::process::Command::new(env!("CARGO_BIN_EXE_limbo-rs"))
        .args(["up", "--state-dir", &h.state(""), &manifest])
        .env("PATH", &bin)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // it has looked at the holds and at the image
    let (log, limit) = (h.state("events.jsonl"), Instant::now() + Duration::from_secs(20));
    let last = || std::fs::read_to_string(&log).unwrap_or_default().lines().last().unwrap_or_default().to_string();
    while !last().contains("image.verified") {
        assert!(Instant::now() < limit, "{}", last());
        std::thread::sleep(Duration::from_millis(5));
    }
    let daemon = Store::open(&h.state("quarantine")).unwrap();
    daemon.quarantine("win", "looked odd", "human:x", "restrict", None).unwrap();
    drop(first);
    let out = limbo.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(1) && said.contains("guest is quarantined (q-"), "{said}");
    assert!(last().contains("gate.blocked") && h.left().is_empty(), "{} {:?}", last(), h.left());
}

/// A guest that powered itself off, or whose start was cut off right before libvirt was asked for it, has its folder shut
/// before another guest's machine runs (`Libvirt::start` looks).
#[test]
fn what_a_guest_left_open_is_shut_before_another_one_starts() {
    for cut in [false, true] {
        let h = Host::new(On::Uefi);
        let m = h.manifest(&NEW);
        if cut {
            h.libvirt().cut_before = Some("virsh start".into());
            assert!(catch_unwind(AssertUnwindSafe(|| h.up(&m))).is_err());
        } else {
            h.up(&m).unwrap();
            h.libvirt().running.clear();
        }
        assert_eq!(h.open(), [OWN]);
        let other = Manifest { name: "other".into(), ..m.clone() };
        // (not one that someone is starting right now: that one's folder has to be open)
        let starting = h.eng.starting("win", true).unwrap();
        let (eng, mut again) = (h.eng.clone(), other.clone());
        let up = move || catch_unwind(AssertUnwindSafe(|| eng.up(&Ctx::background(), &mut again))).is_err();
        assert!(within(20, up), "the stand-in saw it open");
        h.down(&other).unwrap();
        drop(starting);
        h.up(&other).unwrap();
        assert_eq!(h.open(), ["other.disk.qcow2.machine"]);
        // one that could not be stopped may still run, and needs its own
        h.libvirt().fails = Some("virsh destroy".into());
        h.down(&other).unwrap_err();
        assert_eq!(h.open(), ["other.disk.qcow2.machine"]);
    }
}

// ---- snapshots, free space, removing ----

/// A snapshot keeps the disk, the variables and the TPM's state, a restore brings the three back together, and forgetting
/// it deletes its copy. (The stand-in's disk is told by what is on it: UEFI at the snapshot, nothing since.)
#[test]
fn a_snapshot_is_the_disk_the_variables_and_the_tpm() {
    let (h, m, root) = installed();
    h.changes("at the snapshot");
    // what swtpm leaves beside its state is no part of the machine that could be mistaken for one
    std::os::unix::fs::symlink("/etc/passwd", h.state(&format!("{OWN}/tpm/link"))).unwrap();
    assert!(h.svc.snapshot("win", &root).unwrap_err().message.contains("tpm/link"));
    assert!(h.calls().iter().all(|c| !c.contains("snapshot -c")), "nothing was kept");
    assert_eq!(h.machines(), [OWN]);
    std::fs::remove_file(h.state(&format!("{OWN}/tpm/link"))).unwrap();

    let id = h.svc.snapshot("win", &root).unwrap().id;
    let then = h.remembers(OWN);
    assert_eq!(h.remembers(&format!("{OWN}.{id}")), then);
    h.changes("since");
    h.write_disk(On::Nothing);
    h.svc.restore("win", &id, &root).unwrap();
    assert_eq!((h.remembers(OWN), h.on_disk()), (then.clone(), Some(disk::Table::Gpt)));
    assert_eq!(h.machines(), [OWN.to_string(), format!("{OWN}.{id}")]);
    assert!(h.open().is_empty());
    h.up(&m).unwrap();
    // the copies are nobody's but root's while the guest runs, too
    assert_eq!(h.open(), [OWN]);
    h.down(&m).unwrap();

    h.svc.forget_snapshot("win", &id, &root).unwrap();
    assert_eq!(h.machines(), [OWN]);

    // a snapshot that qemu-img refuses leaves no copy
    h.libvirt().fails = Some("qemu-img snapshot -c".into());
    h.svc.snapshot("win", &root).unwrap_err();
    assert_eq!(h.machines(), [OWN]);
}

/// Limbo killed at each step of a snapshot, a restore and a forgetting: whatever is there afterwards and looks whole is
/// whole, and the rest is refused until the restore is made again.
#[test]
fn a_cut_in_the_middle_never_leaves_a_mix_that_looks_whole() {
    let (h, m, root) = installed();
    h.changes("then");
    let id = h.svc.snapshot("win", &root).unwrap().id;
    let copy = format!("{OWN}.{id}");
    let then = h.remembers(&copy);
    let whole = |on: On, how: &str| {
        h.write_disk(on);
        h.changes(how);
    };

    // a copy without a snapshot on the disk (cut before qemu-img): not offered, and gone at the next one
    let lost = format!("{OWN}.limbo-20200101T000000Z");
    std::fs::create_dir_all(h.state(&format!("{lost}/tpm"))).unwrap();
    assert_eq!(h.svc.snapshots("win", &root).unwrap().0.len(), 1);
    std::thread::sleep(Duration::from_millis(1100));
    h.cut("qemu-img snapshot -c", || drop(h.svc.snapshot("win", &root)));
    assert!(!machine::exists(&h.state(&lost)));
    // cut right after qemu-img: it is on the disk, and whole
    let second = h.svc.snapshots("win", &root).unwrap().0.pop().unwrap().id;
    assert_eq!(h.remembers(&format!("{OWN}.{second}")), then);

    // a restore cut before the disk changed, and after: the guest does not start, nor is it snapshotted
    let refused = |what: &str| {
        let Err(EngineErr::Machine(e)) = h.eng.up(&Ctx::background(), &mut m.clone()) else { panic!("{what}") };
        assert!(e.why.contains("A restore was interrupted") && e.instance.starts_with("go back to a snapshot (again)"), "{what}: {e:?}");
        assert_eq!(h.svc.snapshot("win", &root).unwrap_err().code, instances::CODE_NO_DISK, "{what}");
    };
    whole(On::Uefi, "since");
    let machines = h.machines();
    h.libvirt().fails = Some("qemu-img snapshot -a".into());
    h.svc.restore("win", &id, &root).unwrap_err();
    assert_eq!((h.remembers(OWN).0.as_str(), h.machines()), ("since", machines), "somebody reads the disk, so nothing of it changed");
    h.up(&m).unwrap();
    h.down(&m).unwrap();
    let disk = h.state("win.disk.qcow2");
    h.meanwhile("qemu-img snapshot -a", 0, move || {
        let f = std::fs::OpenOptions::new().append(true).open(disk).unwrap();
        (&f).write_all(b"half of it").unwrap();
    });
    h.svc.restore("win", &id, &root).unwrap_err();
    refused("qemu-img failed in the middle");
    h.libvirt().fails = None;
    h.svc.restore("win", &id, &root).unwrap();
    whole(On::Uefi, "since");
    h.cut("qemu-img snapshot -a", || drop(h.svc.restore("win", &id, &root)));
    refused("cut after the disk changed");
    h.svc.restore("win", &id, &root).unwrap();
    assert_eq!(h.remembers(OWN), then);
    h.up(&m).unwrap();
    h.down(&m).unwrap();
    // cut while the copy was made, the guest untouched; or at the very end, with the old one still there
    for more in ["new", "old"].map(|f| format!("{OWN}.{f}")) {
        whole(On::Uefi, "since");
        machine::make(&h.state(&more)).unwrap();
        std::fs::create_dir(h.state(&format!("{more}/tpm"))).unwrap();
        std::fs::write(h.state(&format!("{more}/tpm/of-another-time")), "x").unwrap();
        h.up(&m).unwrap();
        h.down(&m).unwrap();
        h.svc.restore("win", &id, &root).unwrap();
        assert_eq!(h.remembers(OWN), then);
        assert!(!machine::exists(&h.state(&more)) && !machine::exists(&h.state(&format!("{OWN}/tpm/of-another-time"))), "{more}");
    }
    // a copy that cannot be made leaves the guest as it was, and nothing else
    std::os::unix::fs::symlink("/etc/passwd", h.state(&format!("{copy}/tpm/link"))).unwrap();
    whole(On::Uefi, "since");
    h.svc.restore("win", &id, &root).unwrap_err();
    assert!(h.remembers(OWN).0 == "since" && h.machines().len() == 3, "{:?}", h.machines());

    // a snapshot whose copy is gone is not restored to a disk with another time's TPM
    std::fs::remove_dir_all(h.state(&copy)).unwrap();
    let e = h.svc.restore("win", &id, &root).unwrap_err();
    assert!(e.message.contains("TPM state of snapshot") && h.remembers(OWN).0 == "since", "{}", e.message);

    // forgetting: off the disk first, so a cut leaves only a copy nobody offers
    h.cut("qemu-img snapshot -d", || drop(h.svc.forget_snapshot("win", &second, &root)));
    assert!(machine::exists(&h.state(&format!("{OWN}.{second}"))));
    assert!(!h.svc.snapshots("win", &root).unwrap().0.iter().any(|s| s.id == second));
}

/// Free space and remove: what the machine remembers goes with the disk, snapshots' copies too, or stays with it and is named.
#[test]
fn what_the_machine_remembers_goes_or_stays_with_the_disk() {
    let (h, m, root) = installed();
    h.svc.snapshot("win", &root).unwrap();
    assert_eq!(h.machines().len(), 2);
    h.svc.free_space("win", &root).unwrap();
    assert_eq!(h.machines().len(), 0);
    // and the next start is a first one, on a new machine
    h.up(&m).unwrap();
    assert_eq!((h.keys(), h.remembers(OWN).1.as_str()), (1, "TPM 2"));
    h.write_disk(On::Uefi);
    h.down(&m).unwrap();

    let kept = h.svc.remove("win", false, &root).unwrap();
    assert!(kept.starts_with("its own disk stays, with its firmware variables") && kept.ends_with(&format!("/state/{OWN}")), "{kept}");
    assert!(h.machines().len() == 1 && machine::exists(&h.state("win.disk.qcow2")));
    h.svc.add(&m, "", &root).unwrap();
    h.svc.snapshot("win", &root).unwrap();
    // over the socket too the answer says it
    let srv = h.server();
    let (method, raw_path, body) = ("DELETE".into(), "/v1/instances/win".into(), br#"{"delete_disk":true}"#.to_vec());
    let r = srv.handle(Principal::Admin, Peer::default(), &Request { method, raw_path, body, body_too_large: false, cap: 0 });
    let Body::Bytes(gone) = &r.body else { panic!("a file") };
    let want = r#"{"removed":"win","note":"its own disk was deleted, with its firmware variables and TPM state"}"#;
    assert_eq!((r.status, String::from_utf8_lossy(gone).trim_end()), (200, want));
    assert!(h.machines().is_empty() && !machine::exists(&h.state("win.disk.qcow2")));
    // an instance without such a machine has nothing to say
    h.image("old", On::Bios, "", 64);
    h.svc.add(&h.manifest(&Win { image: "old", ..Win::default() }), "", &root).unwrap();
    assert_eq!(h.svc.remove("win", true, &root).unwrap(), "");
}

/// A disk that is gone (deleted by hand) takes what belonged to it along: the next start does not put a new disk on it.
#[test]
fn a_new_disk_never_meets_an_old_machine() {
    let (h, m, _) = installed();
    std::fs::remove_file(h.state("win.disk.qcow2")).unwrap();
    std::fs::create_dir_all(h.state(&format!("{OWN}.limbo-20200101T000000Z"))).unwrap();
    h.up(&m).unwrap();
    assert_eq!((h.remembers(OWN).1.as_str(), h.machines()), ("TPM 2", vec![OWN.to_string()]));
}

// ---- a guest the daemon knows ----

/// A new Windows whose manifest names no machine is told so when it is registered, and what the daemon says when it does not
/// start is what helps: the changed file registered again, with the disk and the snapshots as they were.
#[test]
fn a_registered_guest_is_told_what_helps_and_it_does() {
    let h = Host::new(On::Nothing);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    let add = |w: &Win| h.svc.add(&h.manifest(w), "", &root).unwrap().note;
    let said = add(&Win::default());
    assert!(said.contains("doesn't name a machine") && said.contains("add \"machine\": \"uefi-tpm\" to the manifest now"), "{said}");
    assert!(said.contains("sudo limbo instance remove win; sudo limbo instance add FILE"), "{said}");
    h.svc.remove("win", false, &root).unwrap();
    for named in [NEW, Win { machine: "bios", ..Win::default() }] {
        assert_eq!(add(&named), "");
        h.svc.remove("win", false, &root).unwrap();
    }
    h.image("bios", On::Bios, "", 64);
    assert_eq!(add(&Win { image: "bios", ..Win::default() }), "", "installed long ago");
    h.svc.remove("win", false, &root).unwrap();

    // installed, with a snapshot, and then registered from a file without the line
    let (h, m, root) = installed();
    h.changes("then");
    let id = h.svc.snapshot("win", &root).unwrap().id;
    let machines = h.machines();
    h.svc.remove("win", false, &root).unwrap();
    h.svc.add(&h.manifest(&Win::default()), "", &root).unwrap();
    let e = h.svc.start("win", &root, instances::Start::AsSet).unwrap_err();
    assert_eq!(
        (e.code.as_str(), &e.remedy),
        (instances::CODE_START_FAILED, &format!("add \"machine\": \"uefi-tpm\" to the manifest{AGAIN}"))
    );
    assert!(e.message.contains("was installed on a machine with UEFI") && !e.message.contains("add "), "{}", e.message);
    h.svc.remove("win", false, &root).unwrap();
    h.svc.add(&m, "", &root).unwrap();
    assert_eq!(h.machines(), machines);
    assert_eq!(h.svc.start("win", &root, instances::Start::AsSet).unwrap().note, "");
    h.svc.stop("win", &root).unwrap();
    h.changes("since");
    h.svc.restore("win", &id, &root).unwrap();
    assert_eq!(h.remembers(OWN), ("then".into(), "then".into()));
}

/// What a command tells the person at the terminal beside its output.
fn told(command: impl FnOnce(&mut Io)) -> String {
    let (mut stdin, mut out, mut err) = (std::io::empty(), vec![], vec![]);
    command(&mut Io { env: &|_| String::new(), euid: 0, stdin: &mut stdin, stdin_is_char_device: false, out: &mut out, err: &mut err });
    String::from_utf8(err).unwrap()
}

/// The first start after Windows' installation was begun says once that it presses no key, and what empties the disk.
#[test]
fn a_cut_off_installation_is_told_once_how_it_begins_again() {
    let h = Host::new(On::Nothing);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&h.manifest(&NEW), "", &root).unwrap();
    let start = || h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    assert!(start().json().contains(r#""state":"running""#) && h.keys() == 1);
    h.write_disk(On::Uefi);
    h.svc.stop("win", &root).unwrap();
    let said = start();
    assert!(
        said.note.starts_with("No key was pressed") && said.note.ends_with(": limbo instance stop win; limbo instance free-space win"),
        "{}",
        said.note
    );
    assert!(said.json().contains(r#""note":"No key was pressed"#) && h.keys() == 0);
    // `limbo instance` hands the daemon's words on
    let (sock, answer) = (format!("{}/sock", h.dir), said.json());
    let daemon = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        let (mut c, _) = daemon.accept().unwrap();
        write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
        // (what it asks is read to its end, or closing would take the answer along)
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let _ = std::io::copy(&mut c, &mut std::io::sink());
    });
    let args = ["--socket", &sock, "start", "win"].map(String::from);
    assert_eq!(told(|io| commands::run("instance", &args, io).unwrap().unwrap()), format!("note: {}\n", said.note));
    h.svc.stop("win", &root).unwrap();
    assert!(!start().json().contains("\"note\""));
    h.svc.stop("win", &root).unwrap();
    // and that does empty it
    h.svc.free_space("win", &root).unwrap();
    assert!(start().note.is_empty() && h.keys() == 1);

    // by hand
    let h = Host::new(On::Nothing);
    let m = h.manifest(&NEW);
    for first in [true, false] {
        assert_eq!(told(|io| act::up(&h.eng, &mut m.clone(), &h.state(""), io).unwrap()), "");
        h.write_disk(On::Uefi);
        h.down(&m).unwrap();
        let said = told(|io| act::up(&h.eng, &mut m.clone(), &h.state(""), io).unwrap());
        let frees = format!(": sudo limbo down MANIFEST; sudo rm {}\n", h.state("win.disk.qcow2"));
        assert!(said.starts_with("note: No key was pressed for the Windows CD") && said.ends_with(&frees), "{first} {said}");
        h.down(&m).unwrap();
        std::fs::remove_file(h.state("win.disk.qcow2")).unwrap();
    }
}

/// The found sum of a file would tell somebody what a file is that they may not read: it is for the administrator. The other one
/// learns which file it is, the sum that it should have, and what to do.
#[test]
fn the_sum_of_a_wrong_image_is_told_to_the_administrator_only() {
    let h = Host::new(On::Bios);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    let ann = Caller { admin: false, uid: 1000, user: "ann".into() };
    let m = h.manifest(&Win::default());
    h.svc.add(&m, "ann", &root).unwrap();
    h.image("win", On::Bios, "", 65);
    let path = format!("{}/images/win.qcow2", h.dir);
    let found = limbo::image::hash_open(&std::fs::File::open(&path).unwrap()).unwrap();
    assert_ne!(found, m.image.sha256);
    for (who, told) in [(&ann, false), (&root, true)] {
        let e = h.svc.start("win", who, instances::Start::AsSet).unwrap_err();
        let said = format!("{} {}", e.message, e.remedy);
        assert_eq!(said.contains(&found), told, "{said}");
        assert!(
            said.contains(&path) && said.contains(&m.image.sha256) && said.contains("sha256sum") && said.contains("download it again"),
            "{said}"
        );
    }
}

// ---- the UUID of a guest that keeps its disk (LIM-60) ----

const UUID: &str = "win.disk.qcow2.uuid";

impl Host {
    /// The UUID that each start since the last question gave its guest.
    fn uuids(&self) -> Vec<String> {
        std::mem::take(&mut self.libvirt().uuids).into_iter().map(|u| u.1).collect()
    }
    fn written(&self) -> String {
        std::fs::read_to_string(self.state(UUID)).unwrap_or_default().trim().into()
    }
    /// As the Limbo before LIM-60 left a guest that it had started: nobody wrote its UUID down, and libvirt had made it up.
    fn started_by_an_older_limbo(&self, m: &Manifest) -> String {
        self.up(m).unwrap();
        let ours = self.written();
        std::fs::remove_file(self.state(UUID)).unwrap();
        let old = "0ddba11a-1111-4111-8111-111111111111";
        let mut l = self.libvirt();
        let xml = l.domains["limbo-win"].replace(&ours, old);
        l.domains.insert("limbo-win".into(), xml);
        l.uuids.clear();
        old.into()
    }
}

/// Every start of a guest defines the same computer, whatever its machine, for as long as it has its disk: its settings may change, and
/// it may be taken down by hand, power itself off, be registered anew or be forgotten without its disk. Nothing else in the definition
/// changes from start to start. Another disk is another computer.
#[test]
fn a_guest_is_the_same_computer_for_as_long_as_it_has_its_disk() {
    for w in [NEW, Win { machine: "", ..NEW }] {
        let h = Host::new(if w.machine.is_empty() { On::Bios } else { On::Uefi });
        let (m, root) = (h.manifest(&w), Caller { admin: true, ..Default::default() });
        let start = || {
            assert!(h.svc.start("win", &root, instances::Start::AsSet).unwrap().running);
            std::fs::read_to_string(h.state("win.domain.xml")).unwrap()
        };
        h.svc.add(&m, "", &root).unwrap();
        let first = start();
        let uuid = h.written();
        assert!(uuid.len() == 36 && uuid.as_bytes()[14] == b'4' && b"89ab".contains(&uuid.as_bytes()[19]), "{uuid}");
        assert!(first.contains(&format!("\n  <uuid>{uuid}</uuid>\n")), "{first}");
        assert_eq!(std::fs::metadata(h.state(UUID)).unwrap().permissions().mode() & 0o777, 0o600);
        // stopped, and powered off by itself
        h.svc.stop("win", &root).unwrap();
        assert_eq!(start(), first);
        h.libvirt().running.clear();
        assert_eq!(start(), first);
        // more memory
        h.svc.stop("win", &root).unwrap();
        h.svc.configure("win", &instances::Change { memory_mb: Some(8192), ..Default::default() }, &root).unwrap();
        start();
        // registered anew, and started by hand
        h.svc.stop("win", &root).unwrap();
        h.svc.remove("win", false, &root).unwrap();
        assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
        h.svc.add(&m, "", &root).unwrap();
        start();
        assert_eq!(h.uuids(), vec![uuid.clone(); 6]);
        // no disk, no UUID
        h.svc.stop("win", &root).unwrap();
        h.svc.free_space("win", &root).unwrap();
        assert!(!h.left().iter().any(|f| f.starts_with("win.disk")), "{:?}", h.left());
        start();
        h.svc.stop("win", &root).unwrap();
        h.svc.remove("win", true, &root).unwrap();
        assert!(!h.left().iter().any(|f| f.starts_with("win.disk")), "{:?}", h.left());
        h.up(&m).unwrap();
        // and one that was deleted by hand leaves none behind either
        h.down(&m).unwrap();
        std::fs::remove_file(h.state("win.disk.qcow2")).unwrap();
        h.up(&m).unwrap();
        let mut all = h.uuids();
        all.push(uuid);
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 4, "each disk has one of its own: {all:?}");
    }
}

/// A snapshot that is restored is the same computer at another time.
#[test]
fn a_restored_snapshot_is_the_same_computer() {
    for w in [NEW, Win { machine: "", ..NEW }] {
        let h = Host::new(if w.machine.is_empty() { On::Bios } else { On::Uefi });
        let (m, root) = (h.manifest(&w), Caller { admin: true, ..Default::default() });
        h.svc.add(&m, "", &root).unwrap();
        assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
        let id = h.svc.snapshot("win", &root).unwrap().id;
        assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
        h.svc.restore("win", &id, &root).unwrap();
        assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
        h.svc.forget_snapshot("win", &id, &root).unwrap();
        assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
        assert_eq!(h.uuids(), vec![h.written(); 4]);
    }
}

/// Two guests from one image are two computers, whichever is started when. A copy of a guest's files is that guest, on another computer:
/// here libvirt has one of the two at a time.
#[test]
fn two_guests_from_one_image_are_two_computers() {
    let h = Host::new(On::Uefi);
    let (one, two) = (h.manifest(&NEW), Manifest { name: "two".into(), ..h.manifest(&NEW) });
    h.up(&one).unwrap();
    h.up(&two).unwrap();
    let uuids = h.uuids();
    assert_ne!(uuids[0], uuids[1]);
    h.down(&two).unwrap();
    for f in ["", ".uuid"] {
        std::fs::copy(h.state(&format!("win.disk.qcow2{f}")), h.state(&format!("two.disk.qcow2{f}"))).unwrap();
    }
    let e = h.up(&two).unwrap_err();
    assert!(e.contains(&format!("domain 'limbo-win' is already defined with uuid {}", uuids[0])), "{e}");
    h.down(&one).unwrap();
    h.up(&two).unwrap();
    assert_eq!(h.uuids(), [uuids[0].clone()]);
}

/// A disposable guest is another computer at each start, so nothing that runs in it can tell that it was here before; and it has nothing
/// to do with the guest of its name that keeps its disk.
#[test]
fn a_disposable_guest_is_another_computer_at_each_start() {
    for (machine, on) in [("uefi-tpm", On::Uefi), ("", On::Bios)] {
        let h = Host::new(on);
        let (kept, thrown) = (h.manifest(&Win { machine, ..NEW }), h.manifest(&Win { machine, disposable: true, ..NEW }));
        assert!(h.up(&kept).is_ok() && h.down(&kept).is_ok());
        let own = h.written();
        for _ in 0..3 {
            h.up(&thrown).unwrap();
            assert!(!std::fs::read_to_string(h.state("win.domain.xml")).unwrap().contains("<uuid>"));
            h.down(&thrown).unwrap();
        }
        // (its stop may be told of the other manifest)
        h.up(&thrown).unwrap();
        std::fs::remove_file(h.state(UUID)).unwrap();
        h.down(&kept).unwrap();
        assert_eq!(h.written(), "", "that of the throwaway guest is not the kept one's");
        let mut all = h.uuids();
        all.sort();
        all.dedup();
        assert!(all.len() == 5 && all.contains(&own), "{all:?}");
    }
}

/// An update of QEMU brings a newer machine, and a guest with a disk of its own keeps the one it had (LIM-66), whichever way it ended,
/// for as long as QEMU has that. Then, and on a new disk, it gets the newest.
#[test]
fn a_guest_keeps_the_version_of_its_machine() {
    const Q35: &str = "win.disk.qcow2.q35";
    let bios = Win { machine: "", ..NEW };
    let has = |h: &Host| between(&h.libvirt().domains["limbo-win"], " machine=\"", "\"").unwrap();
    let written = |h: &Host| std::fs::read_to_string(h.state(Q35)).unwrap_or_default();
    let new = || {
        let h = Host::new(On::Bios);
        h.libvirt().q35 = vec!["pc-q35-9.2", "pc-q35-9.0"];
        let m = h.manifest(&bios);
        h.up(&m).unwrap();
        assert_eq!((has(&h).as_str(), written(&h).as_str()), ("pc-q35-9.2", ""));
        (h, m)
    };
    let updated = |h: &Host| h.libvirt().q35 = vec!["pc-q35-10.1", "pc-q35-9.2"];
    let (h, m) = new();
    updated(&h);
    for _ in 0..3 {
        h.down(&m).unwrap();
        assert_eq!(written(&h), "pc-q35-9.2\n");
        h.up(&m).unwrap();
        assert_eq!(has(&h), "pc-q35-9.2");
    }
    // QEMU does not answer: libvirt will say whether there is such a machine
    h.down(&m).unwrap();
    std::fs::write(h.state(Q35), "pc-q35-9.0").unwrap();
    let all = std::mem::take(&mut h.libvirt().q35);
    h.up(&m).unwrap();
    assert_eq!(has(&h), "pc-q35-9.0");
    h.libvirt().q35 = all;
    // QEMU has it no longer
    h.down(&m).unwrap();
    h.up(&m).unwrap();
    assert_eq!((has(&h).as_str(), written(&h).as_str()), ("pc-q35-10.1", ""));
    h.down(&m).unwrap();
    assert_eq!(written(&h), "pc-q35-10.1\n");
    // what is no version of it is not given to libvirt
    std::fs::write(h.state(Q35), "pc-q35-9.2' x='").unwrap();
    h.up(&m).unwrap();
    assert_eq!(has(&h), "pc-q35-10.1");

    // nothing was left of it but its definition: the computer was started anew
    let (h, m) = new();
    updated(&h);
    {
        let mut l = h.libvirt();
        (l.running, l.networks) = Default::default();
    }
    h.up(&m).unwrap();
    assert_eq!(has(&h), "pc-q35-9.2");
    // another disk is another computer
    h.down(&m).unwrap();
    std::fs::remove_file(h.state("win.disk.qcow2")).unwrap();
    h.up(&m).unwrap();
    assert_eq!((has(&h).as_str(), written(&h).as_str()), ("pc-q35-10.1", ""));

    let h = Host::new(On::Bios);
    h.libvirt().q35 = vec!["pc-q35-9.2"];
    let m = h.manifest(&Win { disposable: true, ..bios });
    for _ in 0..2 {
        h.up(&m).unwrap();
        assert!(std::fs::read_to_string(h.state("win.domain.xml")).unwrap().contains(" machine=\"q35\""));
        h.down(&m).unwrap();
        assert!(!h.left().iter().any(|f| f.ends_with(".q35")));
    }
}

/// A guest from before this was written down keeps the UUID that libvirt has for it, whichever way it ends and starts again. One that
/// libvirt no longer has gets a new one, once.
#[test]
fn a_guest_from_before_keeps_the_uuid_that_libvirt_has() {
    let bios = Win { machine: "", ..NEW };
    type End<'a> = &'a dyn Fn(&Host, &Manifest);
    let ways: [(&str, End); 5] = [
        ("stopped", &|h, m| h.down(m).unwrap()),
        ("powered off, and cleared away by the daemon", &|h, _| {
            h.libvirt().running.clear();
            h.svc.tear_down_stopped(&mut |_| {});
        }),
        ("powered off", &|h, _| h.libvirt().running.clear()),
        ("saved by libvirt", &|h, _| {
            let mut l = h.libvirt();
            l.running.clear();
            l.saved.insert("limbo-win".into());
        }),
        ("powered off, and its network is gone", &|h, _| {
            let mut l = h.libvirt();
            (l.running, l.networks) = Default::default();
        }),
    ];
    for (what, end) in ways {
        let h = Host::new(On::Bios);
        let (m, root) = (h.manifest(&bios), Caller { admin: true, ..Default::default() });
        h.svc.add(&m, "", &root).unwrap();
        let old = h.started_by_an_older_limbo(&m);
        end(&h, &m);
        for _ in 0..2 {
            // (by hand, without the daemon's look before)
            h.up(&m).unwrap_or_else(|e| panic!("{what}: {e}"));
            h.down(&m).unwrap();
        }
        assert_eq!((h.uuids(), h.written()), (vec![old.clone(); 2], old), "{what}");
    }
    let h = Host::new(On::Bios);
    let m = h.manifest(&bios);
    let old = h.started_by_an_older_limbo(&m);
    h.down(&m).unwrap();
    std::fs::remove_file(h.state(UUID)).unwrap();
    for _ in 0..3 {
        assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
    }
    let new = h.uuids();
    assert!(new[0] != old && new == vec![h.written(); 3], "{new:?}");
}

/// What cannot be read or written down is never answered with another UUID: the start is refused before anything changes, and a stop
/// leaves the guest in libvirt, which knows it.
#[test]
fn no_guest_gets_another_uuid_for_want_of_an_answer() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win { machine: "", ..NEW });
    assert!(h.up(&m).is_ok() && h.down(&m).is_ok());
    let uuid = h.written();
    h.calls();
    for damaged in ["", "none\n", "{}"] {
        std::fs::write(h.state(UUID), damaged).unwrap();
        let e = h.up(&m).unwrap_err();
        assert!(e.contains("couldn't read the UUID that win had until now, so nothing was started") && e.contains(UUID), "{e}");
        assert_eq!(h.calls(), [""; 0]);
        let blocked = h.events.events.lock().unwrap().last().cloned().unwrap();
        assert_eq!(blocked.0, limbo::events::GATE_BLOCKED);
    }
    // (as a person may write it)
    std::fs::write(h.state(UUID), uuid.to_uppercase()).unwrap();
    h.up(&m).unwrap();
    h.down(&m).unwrap();
    assert_eq!(h.uuids(), vec![uuid; 2]);
    std::fs::remove_file(h.state(UUID)).unwrap();

    let old = h.started_by_an_older_limbo(&m);
    let no_room = h.state(&format!("{UUID}.tmp"));
    std::fs::create_dir_all(&no_room).unwrap();
    let e = h.down(&m).unwrap_err();
    assert!(e.contains("couldn't save the UUID of win, so the guest stays in libvirt"), "{e}");
    let l = h.libvirt();
    assert!(l.running.is_empty() && l.networks.is_empty() && l.domains.contains_key("limbo-win"));
    drop(l);
    std::fs::remove_dir_all(&no_room).unwrap();
    h.up(&m).unwrap();
    assert_eq!((h.uuids(), h.written()), (vec![old.clone()], old));
}

/// Limbo is killed at any step of a guest's first start: the next one has one UUID, and keeps it. At any step of the first stop of a guest
/// from before, that guest keeps its own.
#[test]
fn a_kill_costs_no_guest_its_uuid() {
    for step in ["qemu-img create", "virsh net-define", "virsh net-start", "virsh define", "virsh start"] {
        let h = Host::new(On::Bios);
        let m = h.manifest(&Win { machine: "", ..NEW });
        h.cut(step, || drop(h.up(&m)));
        let _ = h.down(&m);
        h.uuids();
        for _ in 0..2 {
            assert!(h.up(&m).is_ok() && h.down(&m).is_ok(), "{step}");
        }
        assert_eq!(h.uuids(), vec![h.written(); 2], "{step}");
    }
    for step in ["virsh destroy", "virsh undefine", "virsh net-destroy", "virsh net-undefine", "nft delete"] {
        let h = Host::new(On::Bios);
        let m = h.manifest(&Win { machine: "", ..NEW });
        let old = h.started_by_an_older_limbo(&m);
        h.cut(step, || drop(h.down(&m)));
        h.up(&m).unwrap();
        assert_eq!((h.uuids(), h.written()), (vec![old.clone()], old), "{step}");
    }
}

/// A guest that libvirt saved and that has lost its network would be defined anew over what was saved, now that its UUID is the same, and
/// libvirt would go on with the saved one. It stays as it was saved, and a stop gives that up.
#[test]
fn a_saved_guest_without_its_network_is_not_defined_over() {
    let h = Host::new(On::Bios);
    let m = h.manifest(&Win { machine: "", ..NEW });
    h.up(&m).unwrap();
    let mut l = h.libvirt();
    l.running.clear();
    l.saved.insert("limbo-win".into());
    l.networks.clear();
    drop(l);
    h.calls();
    let other = Manifest { memory_mb: 6000, ..m.clone() };
    assert!(h
        .up(&other)
        .unwrap_err()
        .contains("libvirt saved win with its memory, and its manifest or settings have changed since it was started"));
    assert!(h.up(&m).unwrap_err().contains("still saved in libvirt, with its memory (limbo down discards it)"));
    assert_eq!(h.calls(), ["virsh net-start limbo-win"]);
    let _ = h.down(&m);
    assert!(h.up(&m).is_ok() && h.libvirt().saved.is_empty());
    assert_eq!(h.uuids(), vec![h.written(); 2]);
}

// ---- VirtIO's disk and network card (LIM-55) ----

const NOTE: &str = "win.disk.qcow2.virtio";
const VIRTIO: &str = r#","virtio":true"#;

impl Host {
    /// The seed CD of `limbo seed --virtio-win`: with the disk's driver, or its description that names it.
    fn seed_cd_with_drivers(&self, machine: &'static str) {
        self.seed_cd(machine);
        let cd = std::fs::File::options().append(true).open(format!("{}/seed.iso", self.dir));
        std::io::Write::write_all(&mut cd.unwrap(), b"SourceDisksFiles\r\nviostor.sys = 1\r\n").unwrap();
    }
    /// The disk's bus and the network card's model that the last start defined.
    fn hardware(&self) -> (String, String) {
        let xml = std::fs::read_to_string(self.state("win.domain.xml")).unwrap();
        let disk = between(&xml, "device=\"disk\"", "</disk>").unwrap();
        let card = between(&xml, "<interface", "</interface>").unwrap();
        (between(&disk, "bus=\"", "\"").unwrap(), between(&card, "<model type=\"", "\"").unwrap())
    }
    fn noted(&self) -> bool {
        machine::exists(&self.state(NOTE))
    }
}

/// A Windows starts with the kind of disk that it is installed on: the seed CD says it for an empty disk, and the note beside the
/// disk for one that is not. Anything else is refused with what to do, before anything is made, on both machines.
#[test]
fn a_windows_gets_the_kind_of_disk_it_was_installed_on() {
    for machine in ["uefi-tpm", "bios"] {
        let there = if machine == "bios" { On::Bios } else { On::Uefi };
        for (cd, drivers, more, refused) in [
            (true, true, VIRTIO, None),
            (true, true, "", Some("add \"virtio\": true to the manifest")),
            (true, false, VIRTIO, Some("make the CD again with the drivers (limbo seed --virtio-win CD)")),
            (true, false, "", None),
            // (a CD of the person's own making, or none: Limbo cannot tell)
            (false, false, VIRTIO, None),
        ] {
            let h = Host::new(On::Nothing);
            match (cd, drivers) {
                (true, true) => h.seed_cd_with_drivers(machine),
                (true, false) => h.seed_cd(machine),
                _ => (),
            }
            let what = format!("{machine} {cd} {drivers} {more:?}");
            let (m, other) = (
                h.manifest(&Win { machine, more, ..NEW }),
                h.manifest(&Win { machine, more: if more.is_empty() { VIRTIO } else { "" }, ..NEW }),
            );
            if let Some(want) = refused {
                let Err(EngineErr::Machine(e)) = h.eng.up(&Ctx::background(), &mut m.clone()) else { panic!("{what} started") };
                assert_eq!(e.by_hand, want, "{what}");
                assert!(e.instance.starts_with(want) && h.calls().is_empty() && h.left().is_empty(), "{what}: {e:?}");
                continue;
            }
            h.up(&m).expect(&what);
            let kind = if more.is_empty() { ("sata", "e1000e") } else { ("virtio", "virtio") };
            let same = || {
                let (disk, card) = h.hardware();
                assert_eq!(((disk.as_str(), card.as_str()), h.noted()), (kind, !more.is_empty()), "{what}");
            };
            same();
            // nothing is on the disk yet: another CD and another line may still change it
            h.down(&m).unwrap();
            h.write_disk(there);
            // Windows is there, and its seed CD says nothing any more
            let _ = std::fs::remove_file(format!("{}/seed.iso", h.dir));
            let now = std::fs::read(h.state("win.disk.qcow2")).unwrap();
            h.calls();
            let e = h.up(&other).unwrap_err();
            let (has, change) = if more.is_empty() { ("an emulated disk", "Take") } else { ("a VirtIO disk", "Add") };
            assert!(e.contains(&format!("win.disk.qcow2 has used {has}")) && e.contains(&format!("{change} \"virtio\": true ")), "{e}");
            assert!(e.ends_with("or install Windows again on an empty disk") && h.calls().is_empty(), "{e}");
            assert_eq!(std::fs::read(h.state("win.disk.qcow2")).unwrap(), now);
            h.up(&m).expect(&what);
            same();
            h.down(&m).unwrap();
        }
    }
}

/// The note is there for as long as the disk is: it goes with it, and a new disk may be of the other kind. A guest from before has none,
/// and gets none by itself. A disposable guest has none: its manifest, and its image, say it anew at each start.
#[test]
fn the_note_of_virtio_lives_as_long_as_the_disk() {
    let h = Host::new(On::Uefi);
    let root = Caller { admin: true, ..Default::default() };
    let (old, new) = (h.manifest(&NEW), h.manifest(&Win { more: VIRTIO, ..NEW }));
    for m in [&new, &old, &new] {
        h.svc.add(m, "", &root).unwrap();
        for _ in 0..2 {
            assert!(h.svc.start("win", &root, instances::Start::AsSet).unwrap().running);
            assert_eq!((h.noted(), h.hardware().0 == "virtio"), (m.virtio, m.virtio));
            h.svc.stop("win", &root).unwrap();
        }
        if m.virtio {
            assert_eq!(std::fs::metadata(h.state(NOTE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // registered anew it is the same guest; the other kind of disk is refused
        h.svc.remove("win", false, &root).unwrap();
        assert_eq!(h.noted(), m.virtio);
        assert!(h.up(if m.virtio { &old } else { &new }).is_err());
        h.svc.add(m, "", &root).unwrap();
        h.svc.remove("win", true, &root).unwrap();
        assert!(!h.left().iter().any(|f| f.starts_with("win.disk")), "{:?}", h.left());
    }
    // a disk that was deleted by hand leaves a note behind, which says nothing about the next one
    h.up(&new).unwrap();
    h.down(&new).unwrap();
    std::fs::remove_file(h.state("win.disk.qcow2")).unwrap();
    h.up(&old).unwrap();
    assert!(!h.noted() && h.hardware().0 == "sata");
    h.down(&old).unwrap();

    let thrown = h.manifest(&Win { more: VIRTIO, disposable: true, ..NEW });
    h.up(&thrown).unwrap();
    assert!(h.hardware().0 == "virtio" && !h.left().iter().any(|f| f.ends_with(".virtio")), "{:?}", h.left());
    h.down(&thrown).unwrap();
    h.up(&old).unwrap();
}

/// LIM-56: with the setting on, each start keeps the disk as it was before, with the machine that belongs to it, and the oldest of
/// these snapshots go, never one taken by hand. What goes wrong is said, and the guest starts all the same.
#[test]
fn a_snapshot_is_taken_before_each_start_and_the_newest_few_are_kept() {
    let mut h = Host::new(On::Nothing);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    h.svc.add(&h.manifest(&NEW), "", &root).unwrap();
    let set = |h: &Host, n: i64| h.svc.configure("win", &instances::Change { start_snapshots: Some(n), ..Default::default() }, &root);
    let start = |h: &Host| {
        h.calls();
        let v = h.svc.start("win", &root, instances::Start::AsSet).unwrap();
        assert!(v.running, "it starts, whatever became of the snapshot");
        let calls: Vec<String> =
            h.calls().into_iter().filter(|c| c.starts_with("qemu-img snapshot") || c.starts_with("virsh start")).collect();
        h.svc.stop("win", &root).unwrap();
        (v.note, calls)
    };
    let names = |h: &Host| h.svc.snapshots("win", &root).unwrap().0.into_iter().map(|s| s.id).collect::<Vec<_>>();
    // on before the first start: there is no disk yet to go back to
    assert_eq!(set(&h, 2).unwrap().overrides.start_snapshots, 2);
    assert_eq!((start(&h).1.len(), names(&h).len()), (1, 0));
    h.write_disk(On::Uefi);
    let _ = std::fs::remove_file(h.state(&format!("{OWN}/installation-begun")));

    let old = ["limbo-start-20261202T120000Z", "limbo-20261203T120000Z", "limbo-start-20261201T120000Z", "by-hand"];
    {
        let mut l = h.libvirt();
        let p = h.state("win.disk.qcow2");
        l.disks.get_mut(&p).unwrap().snapshots = old.iter().map(|n| (n.to_string(), On::Uefi)).collect();
        l.write_disk(&p);
    }
    h.changes("before the start");
    let (note, calls) = start(&h);
    let have = names(&h);
    let new = have.last().unwrap().clone();
    assert!(note.is_empty() && new.starts_with(instances::START_PREFIX) && instances::snapshot_id_ok(&new), "{note} {have:?}");
    assert_eq!(have, [old[0], old[1], &new], "the oldest of its own is gone, the one taken by hand is not");
    assert!(calls[0].starts_with(&format!("qemu-img snapshot -c {new} ")), "{calls:?}");
    assert!(calls[1].starts_with(&format!("qemu-img snapshot -d {} ", old[2])) && calls[2].starts_with("virsh start"), "{calls:?}");
    assert_eq!(h.remembers(&format!("{OWN}.{new}")).0, "before the start", "the machine's variables and TPM are kept with it");
    let json: Vec<String> = h.svc.snapshots("win", &root).unwrap().0.iter().map(|s| s.json()).collect();
    assert!(!json[1].contains("before_start") && json[2].ends_with(r#""before_start":true}"#), "{json:?}");

    // no room, a qemu-img that fails, and the old one that cannot be removed: said, and nothing else is touched
    Arc::get_mut(&mut h.svc).unwrap().free_bytes = |_| Ok((5 << 30) - 1);
    let (note, calls) = start(&h);
    assert_eq!(note, "No snapshot was taken before this start: only 4 GB are free, and a snapshot needs 5.");
    assert_eq!(calls.len(), 1);
    // (with an interrupted installation as well: the command is the last thing on the line)
    std::fs::write(h.state(&format!("{OWN}/installation-begun")), "").unwrap();
    let (note, _) = start(&h);
    assert!(note.starts_with("No snapshot was taken before this start: only 4 GB are free, and a snapshot needs 5. No key was"), "{note}");
    assert!(note.ends_with("limbo instance free-space win"), "{note}");
    Arc::get_mut(&mut h.svc).unwrap().free_bytes = |_| Ok(5 << 30);
    std::thread::sleep(Duration::from_millis(1100)); // (their names tell seconds)
    h.libvirt().fails = Some("qemu-img snapshot -c".into());
    let (note, _) = start(&h);
    assert!(note.starts_with("No snapshot was taken before this start: ") && note.contains("made to fail"), "{note}");
    assert_eq!(names(&h), have);
    assert_eq!(h.machines().iter().filter(|m| m.contains("limbo-start-")).count(), 1, "no copy of a machine is left: {:?}", h.machines());
    h.libvirt().fails = Some("qemu-img snapshot -d".into());
    let (note, _) = start(&h);
    assert!(note.starts_with(&format!("Couldn't remove the old snapshot {}: ", old[0])), "{note}");
    h.libvirt().fails = None;

    // one that libvirt saved with its memory goes on with the disk of that memory
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    h.libvirt().running.clear();
    h.libvirt().saved.insert("limbo-win".into());
    let now = names(&h);
    std::thread::sleep(Duration::from_millis(1100));
    h.svc.start("win", &root, instances::Start::AsSet).unwrap();
    h.svc.stop("win", &root).unwrap();
    assert_eq!(names(&h), now);

    // off again, and what may be chosen
    for bad in [-1, 6] {
        assert_eq!(set(&h, bad).unwrap_err().code, instances::CODE_OUT_OF_RANGE);
    }
    assert_eq!(h.svc.snapshots("win", &root).unwrap().1, 2);
    assert!(!set(&h, 0).unwrap().json().contains("start_snapshots"));
    assert_eq!(h.svc.snapshots("win", &root).unwrap().1, 0);
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!((start(&h).1.len(), names(&h)), (1, now));
}
