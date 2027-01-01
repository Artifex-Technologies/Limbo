//! LIM-63: a card that is passed on to guests is compared with the driver it had before, once for each guest that had it, whoever takes
//! that guest down and however often: a start that fails and the run it was for, somebody else meanwhile, another `limbo`, a daemon that
//! was killed and started again. A card that is kept on vfio-pci for guests is no card that did not come back. Nothing real runs:
//! `Stand` stands in for virsh, and gives a card to a guest's run and back as libvirt does (managed='yes').

#[allow(dead_code)]
mod common;
use limbo::engine::{CmdErr, Ctx, Engine, EngineErr, Runner};
use limbo::events::{Recorder, HARDWARE_STUCK};
use limbo::hostpolicy::{Policy, Refused};
use limbo::manifest::Manifest;
use limbo::runs::{self, ExecErr, Executor, Manager, Output, RunResult};
use limbo::sys;
use limbo::virt::Subnets;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CARD: &str = "0000:03:00.0";
const FOR_GUESTS: &str = "vfio-pci";

#[derive(Default)]
struct Libvirt {
    calls: Vec<String>,
    networks: BTreeSet<String>,
    domains: BTreeSet<String>,
    running: BTreeSet<String>,
    /// the card's driver now, the one that it had before a guest got it, and whether it stays where it is when the guest ends
    driver: String,
    before: String,
    stays: bool,
    /// a command (its start) that fails once it has done what it does; one that ends Limbo then, and one that ends it before
    fails: Option<String>,
    cut: Option<String>,
    cut_before: Option<String>,
}

impl Libvirt {
    fn ends(&mut self, dom: &str) -> bool {
        let ran = self.running.remove(dom);
        if ran && !self.stays {
            self.driver = self.before.clone();
        }
        ran
    }
    fn does(&mut self, a: &[&str]) -> Result<(), String> {
        let gone = |d: &str| Err(format!("error: failed to get domain '{d}'\nerror: Domain not found: no domain with matching name '{d}'"));
        match a {
            [how @ ("net-define" | "define"), path] => {
                let xml = std::fs::read_to_string(path).unwrap();
                let name = xml.split_once("<name>").unwrap().1.split_once("</name>").unwrap().0.to_string();
                if *how == "define" { &mut self.domains } else { &mut self.networks }.insert(name);
            }
            ["net-destroy" | "net-undefine", net] if !self.networks.contains(*net) => {
                return Err(format!(
                    "error: failed to get network '{net}'\nerror: Network not found: no network with matching name '{net}'"
                ))
            }
            ["net-undefine", net] => drop(self.networks.remove(*net)),
            ["start", dom, ..] => {
                self.running.insert(dom.to_string());
                self.before = std::mem::replace(&mut self.driver, FOR_GUESTS.into());
            }
            ["destroy" | "undefine" | "dominfo", dom, ..] if !self.domains.contains(*dom) => return gone(dom),
            ["destroy", dom] => {
                if !self.ends(dom) {
                    return Err("error: Requested operation is not valid: domain is not running".into());
                }
            }
            ["undefine", dom, ..] => drop(self.domains.remove(*dom)),
            _ => {}
        }
        Ok(())
    }
}

struct Stand(Arc<Mutex<Libvirt>>);

impl Runner for Stand {
    fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        let a: Vec<&str> = args.iter().map(String::as_str).skip(if name == "virsh" { 2 } else { 0 }).collect();
        let line = format!("{name} {}", a.join(" "));
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        l.calls.push(line.clone());
        // (no panic message: this is no failure of the test)
        let killed = || std::panic::resume_unwind(Box::new("cut"));
        if l.cut_before.take_if(|w| line.starts_with(w.as_str())).is_some() {
            killed();
        }
        let r = if name == "virsh" { l.does(&a) } else { Ok(()) };
        if l.cut.take_if(|w| line.starts_with(w.as_str())).is_some() {
            killed();
        }
        if l.fails.as_ref().is_some_and(|w| line.starts_with(w.as_str())) {
            // (libvirt takes the card back from a guest that could not be started)
            if let ["start", dom, ..] = a[..] {
                l.ends(dom);
            }
            return Err(CmdErr::new(format!("{line}: exit status 1: error: made to fail")));
        }
        r.map_err(|e| CmdErr::new(format!("{line}: exit status 1: {e}")))
    }
    fn output(&self, _: &Ctx, _: &str, args: &[String]) -> Result<String, CmdErr> {
        let l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let names: Vec<String> = match args.iter().map(String::as_str).skip(2).collect::<Vec<_>>()[..] {
            ["net-list", ..] => l.networks.iter().cloned().collect(),
            ["list", "--name"] => l.running.iter().cloned().collect(),
            _ => vec![],
        };
        Ok(names.join("\n") + "\n\n")
    }
}

/// The guest of a run is ready at once, and its command does `during`.
#[derive(Default)]
struct Exec {
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Executor for Exec {
    fn wait_ready(&self, _: &Ctx, _: &str, _: &str, _: &str) -> Result<(), ExecErr> {
        Ok(())
    }
    fn run(&self, _: &Ctx, _: &str, _: &str, _: &str, _: &str, _: Option<&[u8]>, _: i64) -> (Output, Option<ExecErr>) {
        if let Some(f) = self.during.lock().unwrap().take() {
            f();
        }
        ((String::new(), String::new(), 0, false), None)
    }
}

struct Host {
    dir: String,
    virt: Arc<Mutex<Libvirt>>,
    events: Arc<Recorder>,
    exec: Arc<Exec>,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Host {
    /// A computer whose card has this driver while no guest has it.
    fn new(driver: &str) -> Host {
        let d = std::env::temp_dir().join(format!("limbo-lim63-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
        let put = |f: &str, body: &str, mode: u32| {
            let f = format!("{d}/{f}");
            std::fs::create_dir_all(sys::dir(&f)).unwrap();
            std::fs::write(&f, body).unwrap();
            std::fs::set_permissions(&f, PermissionsExt::from_mode(mode)).unwrap();
        };
        put("root/etc/os-release", "ID=labyrinth\n", 0o644);
        put("root/etc/limbo/host-policy.json", &format!(r#"{{"pci_allow":["{CARD}"]}}"#), 0o644);
        put(&format!("root/sys/bus/pci/devices/{CARD}/iommu_group/devices/{CARD}"), "", 0o644);
        put("state/passthrough-approval.json", &format!(r#"{{"devices":["{CARD}"],"expires":"2999-01-01T00:00:00Z","by":"me"}}"#), 0o600);
        std::fs::write(format!("{d}/base.qcow2"), common::image()).unwrap();
        let virt = Arc::new(Mutex::new(Libvirt { driver: driver.into(), ..Default::default() }));
        let h = Host { dir: d, virt, events: Default::default(), exec: Default::default() };
        h.boots("6f1c0a52-3c1e-4b8e-9d0a-2b7f4e5c8a11");
        let profile =
            format!(r#"{{"manifest":{},"ssh_identity":"/etc/limbo/keys/agent","max_seconds":60}}"#, h.manifest("template").json());
        std::fs::create_dir(format!("{}/profiles", h.dir)).unwrap();
        std::fs::write(format!("{}/profiles/card.json", h.dir), profile).unwrap();
        h
    }
    /// The number of this start of the computer.
    fn boots(&self, id: &str) {
        let f = format!("{}/root/proc/sys/kernel/random/boot_id", self.dir);
        std::fs::create_dir_all(sys::dir(&f)).unwrap();
        std::fs::write(f, format!("{id}\n")).unwrap();
    }
    fn manifest(&self, name: &str) -> Manifest {
        let (image, sum) = (format!("{}/base.qcow2", self.dir), sys::hex(&<sha2::Sha256 as sha2::Digest>::digest(common::image())));
        limbo::manifest::parse(
            format!(
                r#"{{"name":"{name}","os":"linux","disposable":true,"image":{{"path":"{image}","sha256":"{sum}"}},"network":{{"mode":"none"}},"devices":{{"pci":["{CARD}"]}},"access":{{"user":"analyst"}},"app":{{"name":"x","exec":"true"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample analyst@host"}}}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }
    fn policy(&self) -> Policy {
        let mut p = Policy::new(&self.state(""), &format!("{}/run", self.dir));
        p.root = format!("{}/root", self.dir);
        p.open_files = Some(Box::new(Default::default));
        let virt = self.virt.clone();
        p.driver = Some(Box::new(move |_| virt.lock().unwrap_or_else(|e| e.into_inner()).driver.clone()));
        p
    }
    /// A `limbo` of its own: the daemon after a start, or somebody's in a terminal.
    fn limbo(&self) -> Arc<Engine> {
        let mut eng = Engine::new(Arc::new(Stand(self.virt.clone())), self.events.clone(), &self.state(""));
        eng.hardware = Some(Arc::new(self.policy()));
        eng.subnets = Some(Subnets { path: self.state("subnets.json"), in_use: Some(Vec::new) });
        Arc::new(eng)
    }
    /// The daemon, once it has cleaned up what the one before left.
    fn daemon(&self) -> Arc<Manager> {
        let mut m = Manager::new(&format!("{}/profiles", self.dir), &self.state(""), self.limbo(), self.exec.clone(), self.events.clone());
        m.build_seed = Box::new(|_, _, _, _| Ok(()));
        let m = runs::into_arc(m);
        m.reap_orphans();
        m
    }
    fn state(&self, f: &str) -> String {
        format!("{}/state/{f}", self.dir)
    }
    fn libvirt(&self) -> std::sync::MutexGuard<'_, Libvirt> {
        self.virt.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn blocked(&self) -> bool {
        let stuck = self.events.events.lock().unwrap().iter().any(|e| e.0 == HARDWARE_STUCK);
        assert_eq!(stuck, self.policy().blocked(), "the log says what the block says");
        stuck
    }
    /// Notes of drivers that wait for the end of a guest.
    fn notes(&self) -> Vec<String> {
        sys::read_dir_sorted(&self.state("")).unwrap().into_iter().map(|f| f.0).filter(|f| f.ends_with(".drivers")).collect()
    }
    /// What the next guest with the card is told.
    fn next_runs(&self, what: &str) {
        assert!(!self.blocked(), "{what}: the card is where it was");
        assert_eq!(self.notes(), [""; 0], "{what}");
        let r = run(&self.daemon());
        assert_eq!((r.status.as_str(), self.blocked()), ("done", false), "{what}: {r:?}");
    }
    /// As a kill of Limbo: `at` is reached.
    fn killed(&self, what: impl FnOnce()) -> bool {
        let r = catch_unwind(AssertUnwindSafe(what));
        let mut l = self.libvirt();
        (l.cut, l.cut_before) = (None, None);
        r.is_err()
    }
}

/// A run with the card, to its end.
fn run(m: &Manager) -> RunResult {
    let id = m.start_agent("card", "true", None, "", 30).unwrap();
    let t = Instant::now();
    loop {
        let r = m.get(&id).unwrap();
        if r.status != "running" {
            return r;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "run {id} did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn up(eng: &Engine, m: &Manifest) -> Result<bool, EngineErr> {
    eng.up(&Ctx::background(), &mut m.clone())
}
fn down(eng: &Engine, m: &Manifest) {
    eng.down(&Ctx::background(), m).unwrap();
}

/// What a start does, in its order; the card is the guest's from the last one on.
const STEPS: [&str; 6] = ["qemu-img create", "virsh net-define", "virsh net-start", "nft -f", "virsh define", "virsh start"];

/// The start of a run fails, at any of its steps: it takes down what it made, and the run that it was for does so again.
#[test]
fn a_run_whose_start_fails_does_not_block_the_card() {
    for driver in [FOR_GUESTS, "nvidia", ""] {
        for step in STEPS {
            let h = Host::new(driver);
            let m = h.daemon();
            h.libvirt().fails = Some(step.into());
            let r = run(&m);
            assert_eq!(r.status, "failed", "{r:?}");
            assert!(h.libvirt().fails.take().is_some() && h.libvirt().calls.iter().any(|c| c.starts_with(step)), "{step}");
            assert!(!h.blocked(), "{driver:?}, {step}: the card is where it was");
            // nothing is left of it, and that is what its end says (LIM-66)
            let end = h.events.events.lock().unwrap().iter().find(|e| e.0 == limbo::events::RUN_END).unwrap().2.clone();
            assert_eq!((end.get("status").map(String::as_str), end.get("teardown")), (Some("failed"), None), "{step}: {end:?}");
            assert!(sys::read_dir_sorted(&h.state("runs")).unwrap().is_empty(), "{step}");
            let r = run(&m);
            assert_eq!((r.status.as_str(), h.blocked()), ("done", false), "{driver:?}, {step}: {r:?}");
        }
    }
}

/// A run is taken down at its end also when its start never came to the card, and when somebody else has taken its guest down.
#[test]
fn a_run_that_never_had_the_card_or_lost_it_does_not_block_it() {
    let h = Host::new(FOR_GUESTS);
    let mut m = Manager::new(&format!("{}/profiles", h.dir), &h.state(""), h.limbo(), h.exec.clone(), h.events.clone());
    m.build_seed = Box::new(|_, _, _, _| Err(EngineErr::Other("no seed CD".into())));
    assert_eq!(run(&runs::into_arc(m)).status, "failed");
    h.next_runs("no seed CD");

    // the approval ends between the question and the start
    let mut m = Manager::new(&format!("{}/profiles", h.dir), &h.state(""), h.limbo(), h.exec.clone(), h.events.clone());
    let (approval, aside) = (h.state("passthrough-approval.json"), h.state("aside"));
    let (from, to) = (approval.clone(), aside.clone());
    m.build_seed = Box::new(move |_, _, _, _| std::fs::rename(&from, &to).map_err(|e| EngineErr::Other(e.to_string())));
    let r = run(&runs::into_arc(m));
    let why = h.events.events.lock().unwrap().iter().rev().find_map(|e| e.2.get("reason").cloned()).unwrap_or_default();
    assert!(r.status == "failed" && why.ends_with(&Refused::NeedsApproval.to_string()), "{why}: {r:?}");
    std::fs::rename(&aside, &approval).unwrap();
    h.next_runs("the approval was over");

    // Heimdall's verdict, or root by hand, while the command runs
    let (other, state) = (h.limbo(), h.state(""));
    *h.exec.during.lock().unwrap() = Some(Box::new(move || {
        let files = sys::read_dir_sorted(&state).unwrap();
        let id = files.iter().find_map(|f| f.0.strip_suffix(".manifest.json")).unwrap();
        down(&other, &limbo::engine::load_guest(&state, id).unwrap());
    }));
    run(&h.daemon());
    assert!(h.exec.during.lock().unwrap().is_none());
    h.next_runs("somebody else took it down");
}

/// The daemon is killed at any step of a run's start or end, and started again: it takes down what the run left, and knows which driver
/// the card had. A second one that is killed over that changes nothing.
#[test]
fn a_daemon_that_was_killed_knows_the_cards_driver() {
    let ends = ["virsh destroy", "virsh undefine", "virsh net-destroy", "virsh net-undefine", "nft delete"];
    for driver in [FOR_GUESTS, "nvidia"] {
        for (i, step) in STEPS.iter().chain(&ends).enumerate() {
            for before in [true, false] {
                let what = format!("{driver}, killed {} {step}", if before { "before" } else { "after" });
                let cut = |h: &Host| {
                    let mut l = h.libvirt();
                    *(if before { &mut l.cut_before } else { &mut l.cut }) = Some(step.to_string());
                };
                let h = Host::new(driver);
                let (eng, mut m) = (h.limbo(), h.manifest("r0123abcd"));
                std::fs::create_dir_all(h.state("runs/r0123abcd")).unwrap();
                if i < STEPS.len() {
                    cut(&h);
                    assert!(h.killed(|| drop(eng.up(&Ctx::background(), &mut m))), "{what}");
                } else {
                    eng.up(&Ctx::background(), &mut m).unwrap();
                    cut(&h);
                    assert!(h.killed(|| drop(eng.down(&Ctx::background(), &m))), "{what}");
                }
                h.libvirt().cut = Some("virsh undefine".into());
                assert!(h.killed(|| drop(h.daemon())), "{what}");
                drop(h.daemon());
                h.next_runs(&what);
            }
        }
    }
}

/// `limbo up` and `limbo down` are two programs.
#[test]
fn another_limbo_takes_the_guest_down() {
    for driver in [FOR_GUESTS, "nvidia", ""] {
        let h = Host::new(driver);
        let m = h.manifest("lab");
        up(&h.limbo(), &m).unwrap();
        assert_eq!(std::fs::read_to_string(h.state("lab.drivers")).unwrap(), format!("{}{CARD} {driver}\n", BOOT));
        down(&h.limbo(), &m);
        // and once more
        let _ = h.limbo().down(&Ctx::background(), &m);
        h.next_runs(driver);
    }
}

const BOOT: &str = "boot_id 6f1c0a52-3c1e-4b8e-9d0a-2b7f4e5c8a11\n";

/// A card that did not come back blocks the next guest, whichever way the first one ended and whoever cleaned up.
#[test]
fn a_card_that_did_not_come_back_is_noticed_every_time() {
    let stuck = || {
        let h = Host::new("nvidia");
        h.libvirt().stays = true;
        h
    };
    let refused = |h: &Host, what: &str| {
        assert!(h.blocked(), "{what}");
        assert_eq!(h.notes(), [""; 0], "{what}");
        assert_eq!(up(&h.limbo(), &h.manifest("lab")), Err(EngineErr::Hardware(Refused::RebootNeeded)), "{what}");
    };
    // a run whose start failed with the card already taken
    let h = stuck();
    h.libvirt().fails = Some("virsh start".into());
    assert_eq!(run(&h.daemon()).status, "failed");
    refused(&h, "a start that failed");
    // a daemon that was killed while the run went on; no record of the run says which devices it had
    for record in [true, false] {
        let h = stuck();
        up(&h.limbo(), &h.manifest("r0123abcd")).unwrap();
        std::fs::create_dir_all(h.state("runs/r0123abcd")).unwrap();
        if !record {
            std::fs::remove_file(h.state("r0123abcd.manifest.json")).unwrap();
        }
        h.daemon();
        refused(&h, "a daemon that was killed");
    }
    // a stop that was killed when nothing of the guest was left but the question whether the card is back: the next start asks it
    let h = stuck();
    let m = h.manifest("lab");
    up(&h.limbo(), &m).unwrap();
    h.libvirt().cut = Some("nft delete".into());
    assert!(h.killed(|| drop(h.limbo().down(&Ctx::background(), &m))));
    assert!(h.libvirt().networks.is_empty() && !h.blocked());
    assert_eq!(up(&h.limbo(), &m), Err(EngineErr::Hardware(Refused::RebootNeeded)));
    refused(&h, "a stop that was killed");
    assert!(h.libvirt().domains.is_empty(), "nothing was started");
    // another driver than its own, and none
    for now in ["nouveau", ""] {
        let h = Host::new("nvidia");
        up(&h.limbo(), &m).unwrap();
        h.libvirt().before = now.into();
        down(&h.limbo(), &m);
        refused(&h, now);
    }
}

/// A stop was killed when nothing of the guest was left but the question whether the card is back, and a guest of another name is to
/// have the card next: the question is asked before that (LIM-66). A guest that runs, or is being taken down, keeps its note.
#[test]
fn another_guest_asks_about_the_card_first() {
    for stays in [true, false] {
        let h = Host::new("nvidia");
        h.libvirt().stays = stays;
        let (lab, other) = (h.manifest("lab"), h.manifest("other"));
        up(&h.limbo(), &lab).unwrap();
        h.libvirt().cut = Some("nft delete".into());
        assert!(h.killed(|| drop(h.limbo().down(&Ctx::background(), &lab))));
        assert!(h.notes() == ["lab.drivers"] && !h.blocked());
        let r = up(&h.limbo(), &other);
        assert_eq!(h.blocked(), stays);
        if stays {
            assert_eq!((r, h.notes()), (Err(EngineErr::Hardware(Refused::RebootNeeded)), vec![]));
        } else {
            assert_eq!((r, h.notes()), (Ok(false), vec!["other.drivers".to_string()]));
        }
    }
    let h = Host::new("nvidia");
    up(&h.limbo(), &h.manifest("lab")).unwrap();
    h.libvirt().fails = Some("virsh start".into());
    assert!(up(&h.limbo(), &h.manifest("other")).is_err());
    assert!(h.notes().contains(&"lab.drivers".to_string()));
}

/// What is written down counts for this start of the computer only: the next one gives every device its driver. A guest from before
/// there were notes, and one whose note says nothing, are told by vfio-pci alone, as ever.
#[test]
fn a_note_is_over_with_the_computers_next_start() {
    let after = |driver: &str, now: &str, change: &dyn Fn(&Host)| {
        let h = Host::new(driver);
        let m = h.manifest("lab");
        up(&h.limbo(), &m).unwrap();
        h.libvirt().before = now.into();
        change(&h);
        down(&h.limbo(), &m);
        let blocked = h.blocked();
        let _ = h.limbo().down(&Ctx::background(), &m);
        assert_eq!((h.blocked(), h.notes()), (blocked, vec![]), "a second time");
        blocked
    };
    let reboot = |h: &Host| {
        h.boots("11111111-3c1e-4b8e-9d0a-2b7f4e5c8a11");
        let mut l = h.libvirt();
        l.running.clear();
        l.driver = l.before.clone();
    };
    // (the owner keeps the card for guests from this start on)
    assert!(!after("nvidia", FOR_GUESTS, &reboot));
    // nobody can say that it was started anew
    let unknown = |h: &Host| {
        reboot(h);
        h.boots("none");
    };
    assert!(after("nvidia", FOR_GUESTS, &unknown) && !after("nvidia", "nvidia", &unknown));
    let forgotten = |h: &Host| std::fs::remove_file(h.state("lab.drivers")).unwrap();
    let damaged = |h: &Host| std::fs::write(h.state("lab.drivers"), BOOT).unwrap();
    for change in [&forgotten as &dyn Fn(&Host), &damaged] {
        assert!(after("nvidia", FOR_GUESTS, change) && !after("nvidia", "nvidia", change));
    }
}

/// Without a note nobody could tell afterwards whether the card came back, so nothing is started.
#[test]
fn no_guest_gets_the_card_when_its_driver_cannot_be_written_down() {
    let h = Host::new("nvidia");
    std::fs::create_dir_all(h.state("lab.drivers.tmp")).unwrap();
    let e = up(&h.limbo(), &h.manifest("lab")).unwrap_err().to_string();
    assert!(e.contains("which driver the guest's device has could not be written down, so nothing was started"), "{e}");
    let l = h.libvirt();
    assert!(l.calls.is_empty() && l.driver == "nvidia", "{:?}", l.calls);
}

/// LIM-49: what the host drew is still in a graphics card's memory when a guest gets it. So a guest gets only one that is kept for
/// guests, and the card of the desktop is refused when a person approves it and when a guest or a run starts. Another kind of device goes
/// from its driver to the guest as before.
#[test]
fn a_graphics_card_that_the_host_has_used_is_not_given_to_a_guest() {
    for (class, driver, given) in [
        ("0x030000", "nvidia", false),
        ("0x030200", "nvidia", false),
        ("0x030000", "", false),
        ("0x030000", FOR_GUESTS, true),
        ("0x040300", "snd_hda_intel", true),
    ] {
        let h = Host::new(driver);
        std::fs::write(format!("{}/root/sys/bus/pci/devices/{CARD}/class", h.dir), format!("{class}\n")).unwrap();
        let (eng, what) = (h.limbo(), format!("{class} on {driver:?}"));
        let approved = h.policy().can_approve(&[CARD.to_string()]);
        let started = up(&eng, &h.manifest("lab"));
        if given {
            assert!(approved.is_ok() && started.is_ok(), "{what}: {approved:?} {started:?}");
            down(&eng, &h.manifest("lab"));
            continue;
        }
        let why = approved.unwrap_err().to_string();
        assert!(why.starts_with(&format!("hardware passthrough denied: graphics card {CARD} is not kept for guests")), "{what}: {why}");
        assert!(started.unwrap_err().to_string().ends_with(&why), "{what}");
        assert_eq!((h.libvirt().driver.as_str(), h.notes().len(), h.blocked()), (driver, 0, false), "{what}: nothing was begun");
        let run = h.daemon().start_agent("card", "true", None, "", 30);
        assert_eq!(run.unwrap_err().code, "hardware_denied", "{what}");
    }
}
