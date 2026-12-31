//! Guests' tables against the real kernel and the real nft (LIM-77): what `nft flush ruleset` leaves, who may change a table, and
//! what the service does about one that is gone. Only inside a throwaway user and network namespace, which
//! scripts/netns-tables.sh makes; elsewhere it returns at once. libvirt is a stand-in; a guest runs when its network device is there.

use limbo::engine::{manifest_path, CmdErr, Ctx, Engine, Exec, Runner};
use limbo::events::Recorder;
use limbo::manifest::Manifest;
use limbo::quarantine::{self, Store};
use limbo::tables::{self, Keeper, Netlink};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Host {
    virsh: Mutex<Vec<String>>,
    no_nft: AtomicBool,
    /// libvirt answers only when nobody waits any more
    hangs: AtomicBool,
    /// or is busy with this guest
    busy: Mutex<String>,
}

impl Runner for Host {
    fn run(&self, ctx: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        match name {
            "nft" if self.no_nft.load(Ordering::SeqCst) => Err(CmdErr::new("nft: out of order".into())),
            "nft" => Exec.run(ctx, stdin, name, args),
            _ => {
                while !ctx.done() && *self.busy.lock().unwrap() == args[3] {
                    std::thread::sleep(Duration::from_millis(10));
                }
                self.virsh.lock().unwrap().push(args[2..].join(" "));
                Ok(())
            }
        }
    }
    fn output(&self, ctx: &Ctx, _: &str, args: &[String]) -> Result<String, CmdErr> {
        while self.hangs.load(Ordering::SeqCst) {
            if ctx.done() {
                return Err(CmdErr::new("no answer".into()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(if args.iter().any(|a| a == "domif-getlink") { "vl-lab down\n" } else { "" }.into())
    }
}

fn nft(args: &str) -> (bool, String) {
    let o = Command::new("nft").args(args.split(' ')).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
}
fn table(name: &str) -> String {
    let (there, text) = nft(&format!("list table inet limbo_{name}"));
    if there {
        // (nft guesses the owner's program and writes it behind the name)
        text.split_once(" # progname").map_or(text.clone(), |(name, rest)| name.to_string() + &rest[rest.find('\n').unwrap_or(0)..])
    } else {
        String::new()
    }
}
fn within(what: &str, f: impl Fn() -> bool) -> Duration {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(20), "{what}: not within 20 s\n{}", nft("list ruleset").1);
        std::thread::sleep(Duration::from_millis(1));
    }
    t.elapsed()
}

struct Lab {
    dir: String,
    host: Arc<Host>,
    log: Arc<Recorder>,
    store: Arc<Store>,
}

impl Lab {
    fn engine(&self, keeper: Option<Arc<Keeper>>) -> Engine {
        let mut e = Engine::new(self.host.clone(), self.log.clone(), &self.dir);
        e.holds = Some(self.store.clone());
        e.tables = keeper;
        e
    }
    /// As `limbo serve` starts. The thread, and with it the owner of the tables, ends with the test.
    fn service(&self) -> (Arc<Keeper>, Arc<Engine>) {
        let notices = tables::notices().unwrap();
        let keeper = Arc::new(Keeper::new(Box::new(Netlink)));
        let eng = Arc::new(self.engine(Some(keeper.clone())));
        keeper.look_at_tables(&eng);
        let (k, e) = (keeper.clone(), eng.clone());
        std::thread::spawn(move || k.watch(&e, &notices));
        (keeper, eng)
    }
    fn guest(&self, name: &str) -> Manifest {
        let text = format!(
            r#"{{"name":"{name}","os":"linux","image":{{"path":"/lab.qcow2","sha256":"{}"}},"cpus":1,"memory_mb":512,"subnet":7,
            "network":{{"mode":"internet-only"}},"disposable":true,"access":{{"user":"analyst"}},"app":{{"name":"a","exec":"true"}}}}"#,
            "0".repeat(64)
        );
        std::fs::write(manifest_path(&self.dir, name), text).unwrap();
        assert!(Command::new("ip").args(["link", "add", &format!("vl-{name}"), "type", "dummy"]).status().unwrap().success());
        limbo::engine::load_guest(&self.dir, name).unwrap()
    }
    /// The service lets go of the guest's table, after it has heard of all that was done to it.
    fn let_go(&self, keeper: &Keeper) {
        std::thread::sleep(Duration::from_millis(300));
        assert!(keeper.let_go("limbo_lab") && !keeper.let_go("limbo_other"));
        assert!(table("lab").contains("flags persist"), "{}", table("lab"));
    }
    fn events(&self, kind: &str) -> usize {
        self.log.events.lock().unwrap().iter().filter(|(k, _, _)| k == kind).count()
    }
}

#[test]
fn a_flush_leaves_the_tables_of_guests() {
    if std::env::var_os("LIMBO_NETNS_TEST").is_none() {
        eprintln!("skipped: run scripts/netns-tables.sh");
        return;
    }
    // (it flushes the ruleset: never this computer's own)
    let net = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).ok();
    assert!(net("self").is_some() && net("self") != net("1"), "run it by scripts/netns-tables.sh");
    let dir = std::env::temp_dir().join(format!("limbo-tables-{}", std::process::id())).to_str().unwrap().to_string();
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&format!("{dir}/quarantine")).unwrap());
    let lab = Lab { dir, store, host: Arc::default(), log: Arc::default() };

    // a guest of an older Limbo runs, whose table does not last, when the service starts
    let old = lab.guest("old");
    let before = std::env::temp_dir().join(format!("limbo-old-{}.nft", std::process::id()));
    std::fs::write(&before, limbo::policy::nft(&old).unwrap()).unwrap();
    assert!(nft(&format!("-f {}", before.display())).0);
    let (keeper, eng) = lab.service();
    if Command::new("nft").args(["-c", "add table inet limbo_x { flags persist; }"]).status().unwrap().success() {
        within("the older table is taken", || table("old").contains("flags owner,persist"));
        assert_eq!(lab.events("policy.restore"), 0);
        lasting(&lab, &keeper, &eng);
        tables::set_plain();
    } else {
        eprintln!("this computer has no tables that last");
        within("that is noticed", tables::plain);
        assert!(!table("old").contains("flags"), "{}", table("old"));
    }
    assert!(table("old").contains("iifname \"lb-old\" goto blocked"), "{}", table("old"));

    // where tables do not last, a flush takes them and they come back
    let plain = lab.guest("lab");
    eng.release(&Ctx::background(), &plain).unwrap();
    assert!(!table("lab").is_empty() && !table("lab").contains("flags"));
    assert!(nft("flush ruleset").0);
    let took = within("it is loaded again", || !table("lab").is_empty());
    eprintln!("without persist: loaded again within {} ms", took.as_millis());
    let _ = std::fs::remove_dir_all(&lab.dir);
    let _ = std::fs::remove_file(before);
}

fn lasting(lab: &Lab, keeper: &Keeper, eng: &Engine) {
    let ctx = Ctx::background();
    // a guest that the service starts itself
    let m = lab.guest("lab");
    eng.release(&ctx, &m).unwrap();
    assert!(table("lab").contains("flags owner,persist"));
    let rules = table("lab");
    assert!(nft("flush ruleset").0);
    assert!(table("lab") == rules && !table("old").is_empty(), "{}", table("lab"));
    assert!(!nft("delete table inet limbo_lab").0 && !nft("add rule inet limbo_lab input accept").0);

    // the service itself holds and releases it
    eng.restrict(&ctx, &m).unwrap();
    assert!(!table("lab").contains("accept\n\t\tiifname \"lb-lab\" goto blocked") && table("lab").contains("flags owner,persist"));
    let held = table("lab");
    assert_ne!(held, rules);
    eng.release(&ctx, &m).unwrap();
    assert_eq!(table("lab"), rules);

    // `limbo down` in a terminal: refused until the service lets go, and what it loads is taken again
    let terminal = lab.engine(None);
    assert!(tables::has_owner(&terminal.restrict(&ctx, &m).unwrap_err().to_string()));
    lab.let_go(keeper);
    terminal.restrict(&ctx, &m).unwrap();
    within("it is taken again", || table("lab").contains("flags owner,persist"));
    assert_eq!(table("lab"), held);
    eng.release(&ctx, &m).unwrap();

    // without an owner it is gone, and is loaded again; its link, which Limbo did not take down, stays as it is
    lab.host.virsh.lock().unwrap().clear();
    lab.let_go(keeper);
    assert!(nft("flush ruleset").0);
    let took = within("it is loaded again", || table("lab").contains("flags owner,persist"));
    eprintln!("loaded again within {} ms", took.as_millis());
    assert_eq!(table("lab"), rules);
    within("it is written down", || lab.events("policy.restore") == 1);
    std::thread::sleep(Duration::from_millis(100));
    assert!(lab.host.virsh.lock().unwrap().is_empty(), "{:?}", lab.host.virsh.lock().unwrap());

    // the one of a guest that is held, as held
    let store = eng.holds.as_ref().unwrap().clone();
    let (hold, _) = lab.store.quarantine("lab", "a try", "test", quarantine::LEVEL_RESTRICT, None).unwrap();
    assert!(store.holding("lab").is_some());
    eng.restrict(&ctx, &m).unwrap();
    lab.let_go(keeper);
    assert!(nft("flush ruleset").0);
    within("it is loaded again", || table("lab").contains("flags owner,persist"));
    assert_eq!(table("lab"), held);
    within("it is written down", || lab.events("policy.restore") == 2);
    lab.store.decide(&hold.id, "safe", "test", "").unwrap();
    eng.release(&ctx, &m).unwrap();

    // when it cannot be loaded, the guest has no network until it can, also while libvirt is busy with another one that lost its table
    *lab.host.busy.lock().unwrap() = "limbo-old".into();
    lab.host.virsh.lock().unwrap().clear();
    lab.host.no_nft.store(true, Ordering::SeqCst);
    lab.let_go(keeper);
    assert!(keeper.let_go("limbo_old") && nft("flush ruleset").0);
    let took = within("the link is down", || lab.host.virsh.lock().unwrap().contains(&"domif-setlink limbo-lab vl-lab down".into()));
    assert!(took < Duration::from_secs(1), "{took:?}");
    lab.host.no_nft.store(false, Ordering::SeqCst);
    lab.host.busy.lock().unwrap().clear();
    within("both are loaded after all", || ["lab", "old"].iter().all(|g| table(g).contains("flags owner,persist")));
    within("all is written down", || lab.events("policy.restore") == 6);
    within("the link is up", || lab.host.virsh.lock().unwrap().contains(&"domif-setlink limbo-lab vl-lab up".into()));

    // libvirt hangs: every guest has its table again at once all the same
    lab.host.hangs.store(true, Ordering::SeqCst);
    lab.let_go(keeper);
    assert!(keeper.let_go("limbo_old") && nft("flush ruleset").0);
    let took = within("both are loaded again", || ["lab", "old"].iter().all(|g| table(g).contains("flags owner,persist")));
    assert!(took < Duration::from_secs(1), "{took:?}");
    lab.host.hangs.store(false, Ordering::SeqCst);

    // nobody needs it after all: it is taken again, without a notice from the kernel
    lab.let_go(keeper);
    let took = within("it is taken again", || table("lab").contains("flags owner,persist"));
    assert!(took > Duration::from_secs(5) && table("lab") == rules, "{took:?}");

    // a verdict that is written down after the table was loaded with the rules of the hold
    let (hold, _) = lab.store.quarantine("lab", "a try", "test", quarantine::LEVEL_RESTRICT, None).unwrap();
    lab.let_go(keeper);
    assert!(nft("flush ruleset").0);
    within("it is loaded as held", || table("lab") == held);
    // (and also when nft fails at first)
    lab.host.no_nft.store(true, Ordering::SeqCst);
    lab.store.decide(&hold.id, "safe", "test", "").unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(table("lab"), held);
    lab.host.no_nft.store(false, Ordering::SeqCst);
    within("it is loaded as let out", || table("lab") == rules);

    // a stop takes it away for good
    std::fs::remove_file(manifest_path(&lab.dir, "lab")).unwrap();
    assert!(Command::new("ip").args(["link", "del", "vl-lab"]).status().unwrap().success());
    lab.let_go(keeper);
    assert!(nft("delete table inet limbo_lab").0);
    std::thread::sleep(Duration::from_millis(1500));
    assert!(table("lab").is_empty() && !table("old").is_empty());
}
