//! LIM-39: when the daemon starts, instances that powered themselves off meanwhile lose what they left behind (network,
//! firewall table), and no other guest loses anything: not one that runs, is paused, starts, or is saved to go on later,
//! not one that is held, not one Limbo's records do not know, and none at all when libvirt cannot be asked. Libvirt is a
//! stand-in that keeps each domain's state and answers `virsh list` by its flags; nothing real is run.

#[allow(dead_code)]
mod common;
use limbo::engine::{CmdErr, Ctx, Engine, Runner};
use limbo::events::Recorder;
use limbo::instances::{Caller, Service};
use limbo::manifest::{self, Manifest};
use limbo::quarantine::Store;
use limbo::sys;
use limbo::virt::Subnets;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, PartialEq)]
enum Dom {
    Running,
    /// active, but not in state running (paused, starting, shutting down)
    Active,
    /// off, its memory saved by libvirt to go on later
    Saved,
    Off,
}

#[derive(Default)]
struct Libvirt {
    domains: Mutex<BTreeMap<String, Dom>>,
    /// command lines that fail, with their stderr
    fail: Mutex<BTreeMap<String, String>>,
    calls: Mutex<Vec<String>>,
    /// the state folder, to see whether a start holds its lock while libvirt starts the guest
    state: String,
    lock_free_at_start: Mutex<Vec<bool>>,
    /// started by someone with virsh as soon as this command has run
    started_after: Mutex<Option<(String, String)>>,
}

impl Libvirt {
    fn answer(&self, name: &str, args: &[String]) -> Result<String, CmdErr> {
        let line = format!("{name} {}", args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        let err = |stderr: &str| Err(CmdErr::new(format!("{line}: exit status 1: {stderr}")));
        if let Some((_, stderr)) = self.fail.lock().unwrap().iter().find(|(k, _)| line.starts_with(k.as_str())) {
            return err(stderr);
        }
        let mut doms = self.domains.lock().unwrap();
        if let Some((_, late)) = self.started_after.lock().unwrap().take_if(|(after, _)| line.ends_with(after.as_str())) {
            doms.insert(late, Dom::Running);
        }
        if name != "virsh" {
            return Ok(String::new());
        }
        let has = |f: &str| args.iter().any(|a| a == f);
        match args[2].as_str() {
            "list" => {
                let names = doms.iter().filter(|(_, d)| match d {
                    Dom::Running => has("--all") || has("--state-running"),
                    Dom::Active => has("--all"),
                    Dom::Saved => (has("--all") || has("--inactive")) && !has("--without-managed-save"),
                    Dom::Off => has("--all") || has("--inactive"),
                });
                return Ok(names.map(|(n, _)| format!("{n}\n")).collect::<String>() + "\n");
            }
            "destroy" if doms.get(&args[3]) == Some(&Dom::Off) => {
                return err("error: Failed to destroy domain\nerror: Requested operation is not valid: domain is not running");
            }
            "start" => {
                let free = sys::try_lock_file(&format!("{}/starts.lock", self.state)).unwrap().is_some();
                self.lock_free_at_start.lock().unwrap().push(free);
            }
            _ => {}
        }
        Ok(String::new())
    }
}

impl Runner for Libvirt {
    fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        self.answer(name, args).map(|_| ())
    }
    fn output(&self, _: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
        self.answer(name, args)
    }
}

struct Host {
    dir: String,
    libvirt: Arc<Libvirt>,
    events: Arc<Recorder>,
    holds: Arc<Store>,
    eng: Arc<Engine>,
    svc: Service,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn guest(name: &str, disposable: bool) -> Manifest {
    manifest::parse(
        format!(
            r#"{{"name":"{name}","os":"linux","disposable":{disposable},"image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}}}"#,
            "a".repeat(64)
        )
        .as_bytes(),
    )
    .unwrap()
}

impl Host {
    fn new() -> Host {
        let dir =
            std::env::temp_dir().join(format!("limbo-lim39-{}-{}", std::process::id(), sys::rand_hex(4))).to_string_lossy().into_owned();
        let state = format!("{dir}/state");
        std::fs::create_dir_all(&state).unwrap();
        let libvirt = Arc::new(Libvirt { state: state.clone(), ..Libvirt::default() });
        let events = Arc::new(Recorder::default());
        let holds = Arc::new(Store::open(&format!("{state}/quarantine")).unwrap());
        let mut eng = Engine::new(libvirt.clone(), events.clone(), &state);
        eng.holds = Some(holds.clone());
        let eng = Arc::new(eng);
        let mut svc = Service::new(&format!("{dir}/instances"), &state, &dir, &format!("{dir}/exchange"), eng.clone());
        svc.holds = Some(holds.clone());
        svc.events = Some(events.clone());
        Host { dir, libvirt, events, holds, eng, svc }
    }

    fn file(&self, name: &str) -> String {
        format!("{}/state/{name}", self.dir)
    }

    /// What `up` leaves in the state folder, and the guest's own disk.
    fn started(&self, m: &Manifest) {
        for (f, body) in [("network.xml", "<network/>"), ("domain.xml", "<domain/>"), ("manifest.json", &m.json()), ("disk.qcow2", "disk")]
        {
            std::fs::write(self.file(&format!("{}.{f}", m.name)), body).unwrap();
        }
    }

    fn registered(&self, name: &str) {
        self.svc.add(&guest(name, false), "", &Caller { admin: true, uid: 0, user: "root".into() }).unwrap();
    }

    /// A registered instance that was started, its domain in this state now.
    fn instance(&self, name: &str, dom: Dom) {
        self.registered(name);
        self.started(&guest(name, false));
        self.libvirt.domains.lock().unwrap().insert(format!("limbo-{name}"), dom);
    }

    fn pass(&self) -> Vec<String> {
        self.libvirt.calls.lock().unwrap().clear();
        let mut said = vec![];
        self.svc.tear_down_stopped(&mut |l| said.push(l));
        said
    }

    /// The commands that change something (all but `virsh list`).
    fn changes(&self) -> Vec<String> {
        self.libvirt.calls.lock().unwrap().iter().filter(|c| !c.contains(" list ")).cloned().collect()
    }

    fn has_record(&self, name: &str) -> bool {
        std::fs::metadata(self.file(&format!("{name}.manifest.json"))).is_ok()
    }
}

const TEARDOWN: [&str; 6] = [
    "virsh -c qemu:///system destroy limbo-napper",
    // (its UUID, which nobody wrote down yet: LIM-60)
    "virsh -c qemu:///system dumpxml --inactive limbo-napper",
    "virsh -c qemu:///system undefine limbo-napper",
    "virsh -c qemu:///system net-destroy limbo-napper",
    "virsh -c qemu:///system net-undefine limbo-napper",
    "nft delete table inet limbo_napper",
];

/// Of every kind of guest there can be, only the instance libvirt knows to be off loses its network; its disk stays.
#[test]
fn only_an_instance_that_is_off_is_torn_down() {
    let h = Host::new();
    h.instance("napper", Dom::Off);
    h.instance("awake", Dom::Running);
    h.instance("paused", Dom::Active);
    h.instance("saved", Dom::Saved);
    h.instance("held", Dom::Off);
    h.holds.quarantine("held", "looked odd", "human:me", "restrict", None).unwrap();
    // registered and started, but libvirt has never heard of it
    h.registered("unknown");
    h.started(&guest("unknown", false));
    // registered and off in libvirt, but nothing says Limbo started it
    h.registered("norecord");
    // started by hand: one that is no instance, and a disposable one under an instance's name
    h.started(&guest("byhand", false));
    h.registered("throwaway");
    h.started(&guest("throwaway", true));
    for n in ["norecord", "byhand", "throwaway"] {
        h.libvirt.domains.lock().unwrap().insert(format!("limbo-{n}"), Dom::Off);
    }

    let said = h.pass();
    assert_eq!(said, ["napper had stopped by itself: its network and firewall table are removed"]);
    assert_eq!(h.changes(), TEARDOWN);
    assert!(!h.has_record("napper") && std::fs::metadata(h.file("napper.disk.qcow2")).is_ok(), "its files go, its disk stays");
    for n in ["awake", "paused", "saved", "held", "unknown", "byhand", "throwaway"] {
        assert!(h.has_record(n), "{n}");
    }
    let evs: Vec<(String, String)> = h.events.events.lock().unwrap().iter().map(|(k, g, _)| (k.clone(), g.clone())).collect();
    assert!(evs.ends_with(&[("guest.stop".into(), "napper".into()), ("policy.remove".into(), "napper".into())]), "{evs:?}");

    // the next start of the daemon finds nothing more to do
    h.libvirt.domains.lock().unwrap().remove("limbo-napper");
    assert!(h.pass().is_empty() && h.changes().is_empty());
}

/// Libvirt cannot be asked: nothing is torn down, and it is said why.
#[test]
fn nothing_is_torn_down_when_libvirt_cannot_be_asked() {
    let h = Host::new();
    h.instance("napper", Dom::Off);
    h.libvirt.fail.lock().unwrap().insert("virsh -c qemu:///system list".into(), "error: failed to connect to the hypervisor".into());
    let said = h.pass();
    assert!(said.len() == 1 && said[0].starts_with("libvirt cannot be asked") && said[0].contains("failed to connect"), "{said:?}");
    assert_eq!(h.libvirt.calls.lock().unwrap().len(), 1, "asked once, nothing done");
    assert!(h.has_record("napper"));
}

/// Without a started instance libvirt is not even asked.
#[test]
fn libvirt_is_asked_only_about_started_instances() {
    let h = Host::new();
    h.registered("fresh");
    h.started(&guest("byhand", false));
    assert!(h.pass().is_empty());
    assert!(h.libvirt.calls.lock().unwrap().is_empty());
}

/// Between `virsh define` and the end of `virsh start` a guest looks like one that is off. A start (by `limbo up` in a
/// terminal too: another process) holds the lock meanwhile, and the pass then leaves every guest alone.
#[test]
fn a_guest_being_started_keeps_its_network() {
    let h = Host::new();
    h.instance("napper", Dom::Off);
    let start = sys::lock_file_shared(&h.file("starts.lock")).unwrap();
    let said = h.pass();
    assert!(said.len() == 1 && said[0].starts_with("a guest is being started"), "{said:?}");
    assert!(h.libvirt.calls.lock().unwrap().is_empty());
    assert!(h.has_record("napper"));
    drop(start);
    assert_eq!(h.pass().len(), 1);
    assert_eq!(h.changes(), TEARDOWN);

    // the engine's start does hold it until libvirt has started the guest, and no longer
    let img = format!("{}/base.qcow2", h.dir);
    std::fs::write(&img, common::image()).unwrap();
    let mut m = guest("late", false);
    m.image.sha256 = limbo::image::hash_open(&std::fs::File::open(&img).unwrap()).unwrap();
    m.image.path = img;
    h.eng.up(&Ctx::background(), &mut m).unwrap();
    assert_eq!(*h.libvirt.lock_free_at_start.lock().unwrap(), [false], "held while virsh starts the guest");
    assert!(sys::try_lock_file(&h.file("starts.lock")).unwrap().is_some(), "free after the start");
}

/// `limbo up` for a guest whose teardown is under way waits before it takes the guest's subnet: the pass gives the old one
/// back, and a start that had read it before would run without one on record (`limbo address` would not find the guest).
#[test]
fn a_start_during_the_pass_keeps_its_subnet() {
    let h = Host::new();
    let subnets = |h: &Host| Subnets { path: h.file("subnets.json"), in_use: None };
    let old = subnets(&h).allocate("late").unwrap();
    let mut eng = Engine::new(h.libvirt.clone(), h.events.clone(), &format!("{}/state", h.dir));
    eng.subnets = Some(subnets(&h));
    let img = format!("{}/base.qcow2", h.dir);
    std::fs::write(&img, common::image()).unwrap();
    let mut m = guest("late", false);
    m.image.sha256 = limbo::image::hash_open(&std::fs::File::open(&img).unwrap()).unwrap();
    m.image.path = img;

    let pass = sys::try_lock_file(&h.file("starts.lock")).unwrap().unwrap();
    std::thread::scope(|s| {
        let up = s.spawn(|| eng.up(&Ctx::background(), &mut m));
        // the last thing a start says before it needs the lock
        let begun = std::time::Instant::now();
        while !h.events.events.lock().unwrap().iter().any(|(k, _, _)| k == "image.verified") {
            assert!(begun.elapsed().as_secs() < 20, "the start gets to the lock");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        subnets(&h).release("late").unwrap();
        drop(pass);
        up.join().unwrap().unwrap();
    });
    assert_eq!(subnets(&h).lookup("late"), Some(old), "on record while it runs");
}

/// A guest someone starts with virsh while the one before it is torn down is asked about again, and left.
#[test]
fn each_guest_is_asked_about_right_before_its_teardown() {
    let h = Host::new();
    h.instance("napper", Dom::Off);
    h.instance("second", Dom::Off);
    *h.libvirt.started_after.lock().unwrap() = Some(("delete table inet limbo_napper".into(), "limbo-second".into()));
    assert_eq!(h.pass().len(), 1);
    assert_eq!(h.changes(), TEARDOWN);
    assert!(h.has_record("second"));
}

/// After the host restarted, the network is defined but not active and the table is gone: that is no failure. Anything
/// else that cannot be removed is said, and the guest's files stay.
#[test]
fn a_restart_of_the_host_is_no_failure_and_a_real_one_is_said() {
    let gone = [
        (
            "virsh -c qemu:///system net-destroy",
            "error: Failed to destroy network limbo-napper\nerror: Requested operation is not valid: network 'limbo-napper' is not active",
        ),
        (
            "nft delete table",
            "Error: Could not process rule: No such file or directory\ndelete table inet limbo_napper\n                  ^^^^^^^^^^^^",
        ),
    ];
    let h = Host::new();
    h.instance("napper", Dom::Off);
    *h.libvirt.fail.lock().unwrap() = gone.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    assert_eq!(h.pass(), ["napper had stopped by itself: its network and firewall table are removed"]);
    assert!(!h.has_record("napper"));

    h.started(&guest("napper", false));
    h.libvirt
        .fail
        .lock()
        .unwrap()
        .insert("virsh -c qemu:///system net-undefine".into(), "error: failed to connect to the hypervisor".into());
    let said = h.pass();
    assert!(said.len() == 1 && said[0].contains("not everything it left could be removed") && said[0].contains("net-undefine"), "{said:?}");
    assert!(said[0].ends_with(&format!("; to try again: sudo limbo down {}", h.file("napper.manifest.json"))), "{said:?}");
    assert!(!said[0].contains("net-destroy") && !said[0].contains("nft"), "{said:?}");
    assert!(h.has_record("napper"));
}
