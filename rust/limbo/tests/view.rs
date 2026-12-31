//! LIM-73: the service's side of `limbo view`: who gets a throwaway guest, with what, and that it goes with whoever asked for it. Libvirt,
//! cryptsetup and ssh-keygen are stand-ins; the whole way with a real guest and its window was tried in a VM (docs/ARCHITECTURE.md).

#[allow(dead_code)]
mod common;
use limbo::api::{Actions, Peer, Principal, Server, SettingsStore};
use limbo::engine::{CmdErr, Ctx, Engine, Runner};
use limbo::events::Recorder;
use limbo::http::{Body, Request, Response};
use limbo::manifest::Manifest;
use limbo::quarantine::Store;
use limbo::settings::Settings;
use limbo::sys;
use limbo::views::Views;
use limbo::virt::Subnets;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEMZqDFMMdWwPSyRVkYFJzuUQhDJKeKyCGbKOHhyF6hB";

#[derive(Default)]
struct World {
    dir: String,
    calls: Mutex<Vec<String>>,
    fails: Mutex<String>,
    /// the next key is made only once both are there
    waits: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    /// a log on the disk that the guest filled: it can be written again once the guest's layer is gone
    full: Mutex<Option<Arc<Recorder>>>,
}

impl World {
    fn devices(&self) -> Vec<String> {
        limbo::layer::all(&format!("{}/block", self.dir))
    }
}

impl Runner for World {
    fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        let line = format!("{name} {}", args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        let fails = self.fails.lock().unwrap().clone();
        if !fails.is_empty() && line.contains(&fails) {
            return Err(CmdErr::new(format!("{line}: exit status 1: broken")));
        }
        let device = |guest: &str| format!("{}/block/dm-{guest}", self.dir);
        match (name, args[0].as_str()) {
            ("cryptsetup", "open") => {
                let layer = args.last().unwrap();
                let guest = layer.strip_prefix("limbo-layer-").unwrap();
                std::fs::create_dir_all(format!("{}/dm", device(guest))).unwrap();
                std::fs::write(format!("{}/dm/name", device(guest)), format!("{layer}\n")).unwrap();
            }
            ("virsh", _) if args[2] == "destroy" => {
                if let Some(log) = self.full.lock().unwrap().take() {
                    log.fail.store(false, Ordering::SeqCst);
                }
                let _ = std::fs::remove_dir_all(device(args[3].strip_prefix("limbo-").unwrap()));
            }
            ("ssh-keygen", _) => {
                let waits = self.waits.lock().unwrap().take();
                if let Some((inside, go)) = waits {
                    inside.wait();
                    go.wait();
                }
                std::fs::write(args.last().unwrap(), "PRIVATE").unwrap();
                std::fs::write(format!("{}.pub", args.last().unwrap()), format!("{KEY}\n")).unwrap();
            }
            _ => {}
        }
        Ok(())
    }
    fn output(&self, _: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
        Ok(String::new())
    }
}

struct NoActions;
impl Actions for NoActions {
    fn guest(&self, _: &str) -> Result<Manifest, String> {
        Err("none".into())
    }
    fn defined(&self, _: &Manifest) -> bool {
        false
    }
    fn hold(&self, _: &Manifest, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn release(&self, _: &Manifest) -> Result<(), String> {
        Ok(())
    }
    fn down(&self, _: &Manifest) -> Result<(), String> {
        Ok(())
    }
}

struct NoPassword;
impl SettingsStore for NoPassword {
    fn load(&self) -> (Settings, Option<String>) {
        (Settings { ask_password: false, ..Settings::default() }, None)
    }
    fn save(&self, _: Settings) -> std::io::Result<()> {
        Ok(())
    }
}

struct Try {
    w: Arc<World>,
    events: Arc<Recorder>,
    store: Arc<Store>,
    views: Arc<Views>,
    srv: Server,
}

impl Drop for Try {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.w.dir);
    }
}

fn a_try(free_mb: fn() -> i64) -> Try {
    let dir = std::env::temp_dir().join(format!("limbo-view-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
    for sub in ["state", "block", "images"] {
        std::fs::create_dir_all(format!("{dir}/{sub}")).unwrap();
    }
    let image = format!("{dir}/images/viewer-1.qcow2");
    std::fs::write(&image, common::image()).unwrap();
    let sum = limbo::image::hash_open(&std::fs::File::open(&image).unwrap()).unwrap();
    let word = format!(
        r#"{{"format":1,"types":["text/plain"],"image":{{"path":"{image}","sha256":"{sum}"}},"made":"2026-12-30","base":"Debian"}}"#
    );
    std::fs::write(format!("{dir}/viewer.json"), word).unwrap();
    let (w, events) = (Arc::new(World { dir: dir.clone(), ..World::default() }), Arc::new(Recorder::default()));
    let mut eng = Engine::new(w.clone(), events.clone(), &format!("{dir}/state"));
    eng.kernel = format!("{dir}/block");
    eng.subnets = Some(Subnets { path: format!("{dir}/state/subnets.json"), in_use: Some(Vec::new) });
    let store = Arc::new(Store::open(&format!("{dir}/q")).unwrap());
    let mut views = Views::new(Arc::new(eng), store.clone(), &format!("{dir}/viewer.json"));
    views.free_mb = free_mb;
    views.pause = Duration::from_millis(1);
    let views = Arc::new(views);
    let srv = Server {
        store: store.clone(),
        actions: Arc::new(NoActions),
        events: events.clone(),
        runs: None,
        instances: None,
        licenses: None,
        settings: Some(Arc::new(NoPassword)),
        exchange: None,
        views: Some(views.clone()),
        kvm: || false,
    };
    Try { w, events, store, views, srv }
}

impl Try {
    fn ask(&self, p: Principal, key: &str, network: &str) -> Response {
        self.send(p, &format!(r#"{{"key":"{key}","network":"{network}"}}"#))
    }
    fn send(&self, p: Principal, body: &str) -> Response {
        let body = body.as_bytes().to_vec();
        let req = Request { method: "POST".into(), raw_path: "/v1/views".into(), body, body_too_large: false, cap: 0 };
        self.srv.handle(p, Peer { uid: Some(rustix::process::getuid().as_raw()), pid: 1 }, &req)
    }
    fn refused(&self, r: Response, code: &str) {
        assert!(r.stays.is_none() && text(&r).contains(&format!(r#""code":"{code}""#)), "{code}: {}", text(&r));
    }
    /// Nothing of any guest is left.
    fn swept(&self) {
        assert!(self.w.devices().is_empty(), "{:?}", self.w.devices());
        assert!(sys::read_dir_sorted(&format!("{}/state/runs", self.w.dir)).unwrap_or_default().is_empty());
        let files = sys::read_dir_sorted(&format!("{}/state", self.w.dir)).unwrap();
        assert!(files.iter().all(|(n, _)| !n.contains("manifest") && !n.contains("overlay")), "{files:?}");
    }
    fn said(&self, kind: &str) -> Vec<limbo::Detail> {
        self.events.events.lock().unwrap().iter().filter(|(k, ..)| k == kind).map(|(.., d)| d.clone()).collect()
    }
}

fn who() -> String {
    limbo::osuser::user_name(rustix::process::getuid().as_raw()).unwrap_or_default()
}

fn text(r: &Response) -> String {
    match &r.body {
        Body::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Body::File(..) => "<file>".into(),
    }
}

#[test]
fn a_file_gets_a_guest_that_goes_with_whoever_asked() {
    let t = a_try(|| 8000);
    let mut r = t.ask(Principal::User, KEY, "none");
    assert_eq!(r.status, 200, "{}", text(&r));
    let [guest] = &t.w.devices()[..] else { panic!("{:?}", t.w.devices()) };
    for part in [&format!(r#""guest":"{guest}""#), r#""user":"limbo""#, r#""address":"10.213."#, &format!(r#""host_key":"{KEY}""#)] {
        assert!(text(&r).contains(part), "{part}: {}", text(&r));
    }
    let xml = std::fs::read_to_string(format!("{}/state/{guest}.domain.xml", t.w.dir)).unwrap();
    for part in ["<locked></locked>", "/dev/mapper/limbo-layer-", "viewer-1.qcow2"] {
        assert!(xml.contains(part), "{part}\n{xml}");
    }
    // the person is known, and nothing of the file is asked
    assert_eq!(t.said("view.open"), [limbo::detail([("network", "none"), ("by", &who())])]);
    // held: said once, and the guest stays to be looked at
    let mut stays = r.stays.take().unwrap();
    assert_eq!(stays(false).as_deref(), Some(""));
    t.store.quarantine(guest, "test", "it looks bad", "restrict", None).unwrap();
    assert_eq!([stays(false), stays(false)], [Some("{\"held\":\"restrict\"}\n".into()), Some(String::new())]);
    // a verdict cuts it off, and the record keeps its level
    let id = t.store.holding(guest).unwrap().id;
    t.store.decide(&id, "dangerous", "ann", "").unwrap();
    assert_eq!([stays(false), stays(false)], [Some("{\"held\":\"isolate\"}\n".into()), Some(String::new())]);
    assert_eq!(t.w.devices().len(), 1);
    drop(stays);
    t.swept();
    assert_eq!(t.said("view.close"), [limbo::detail([("result", "gone")])]);
    // released, and held again
    let mut stays = t.ask(Principal::User, KEY, "none").stays.unwrap();
    let [guest] = &t.w.devices()[..] else { panic!("{:?}", t.w.devices()) };
    for _ in 0..2 {
        let id = t.store.quarantine(guest, "test", "it looks bad", "restrict", None).unwrap().0.id;
        assert_eq!(stays(false).as_deref(), Some("{\"held\":\"restrict\"}\n"));
        t.store.decide(&id, "safe", "ann", "").unwrap();
        assert_eq!([stays(false), stays(false)], [Some("{\"held\":\"\"}\n".into()), Some(String::new())]);
    }
    drop(stays);
    // one that ended by itself is noticed
    let mut stays = t.ask(Principal::User, KEY, "none").stays.unwrap();
    std::fs::remove_dir_all(format!("{}/block/dm-{}", t.w.dir, t.w.devices()[0])).unwrap();
    assert_eq!(stays(false), None);
    // the last that is said, when it is taken down
    assert_eq!([stays(true), stays(true)], [Some("{\"gone\":true}\n".into()), None]);
    drop(stays);
    t.swept();
}

#[test]
fn the_internet_takes_the_password_each_time() {
    let t = a_try(|| 8000);
    // (also where the settings ask for no password otherwise)
    t.refused(t.ask(Principal::User, KEY, "internet-only"), "password_required");
    t.refused(t.ask(Principal::User, KEY, "allow"), "bad_request");
    let r = t.ask(Principal::Admin, KEY, "internet-only");
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(t.said("view.open")[0]["network"], "internet-only");
    // root says for whom; nobody else is believed
    let body = format!(r#"{{"key":"{KEY}","network":"none","by":"ann"}}"#);
    for (p, by) in [(Principal::Admin, "ann"), (Principal::User, who().as_str())] {
        assert_eq!(t.send(p, &body).status, 200);
        assert_eq!(t.said("view.open").last().unwrap()["by"], by);
    }
    for p in [Principal::Control, Principal::Agent] {
        assert_eq!(t.ask(p, KEY, "none").status, 404, "no program starts one");
    }
}

#[test]
fn what_cannot_be_opened_leaves_nothing() {
    let t = a_try(|| 8000);
    for key in ["", "ssh-rsa AAAA", &format!("{KEY} me"), &format!("{KEY}\\nssh-ed25519 AAAA")] {
        t.refused(t.ask(Principal::User, key, "none"), "bad_request");
    }
    for step in ["ssh-keygen", "xorriso", "cryptsetup open", "virsh -c qemu:///system start"] {
        *t.w.fails.lock().unwrap() = step.into();
        t.refused(t.ask(Principal::User, KEY, "none"), "view_failed");
        t.swept();
    }
    t.w.fails.lock().unwrap().clear();
    // four at once, and the place of one that is closed is free again
    let mut open: Vec<Response> = (0..4).map(|_| t.ask(Principal::User, KEY, "none")).collect();
    assert!(open.iter().all(|r| r.status == 200));
    t.refused(t.ask(Principal::User, KEY, "none"), "busy");
    open.pop();
    assert_eq!(t.ask(Principal::User, KEY, "none").status, 200);
    drop(open);
    t.swept();
    std::fs::remove_file(format!("{}/viewer.json", t.w.dir)).unwrap();
    t.refused(t.ask(Principal::User, KEY, "none"), "no_viewer");
    let t = a_try(|| 3000);
    t.refused(t.ask(Principal::User, KEY, "none"), "no_memory");
}

#[test]
fn a_guest_goes_also_when_that_is_not_easy() {
    // it has filled the disk, so nothing goes into the log while it is there
    let t = a_try(|| 8000);
    let r = t.ask(Principal::User, KEY, "none");
    t.events.fail.store(true, Ordering::SeqCst);
    *t.w.full.lock().unwrap() = Some(t.events.clone());
    drop(r);
    t.swept();
    assert_eq!(t.said("view.close"), [limbo::detail([("result", "gone")])]);
    // or nothing goes into the log at all: once is enough, and nothing of the guest waits for a next start
    let r = t.ask(Principal::User, KEY, "none");
    t.w.calls.lock().unwrap().clear();
    t.events.fail.store(true, Ordering::SeqCst);
    drop(r);
    t.events.fail.store(false, Ordering::SeqCst);
    assert_eq!(t.w.calls.lock().unwrap().iter().filter(|c| c.contains(" destroy limbo-r")).count(), 1);
    t.swept();
    // libvirt does not end it: tried again, then said, and its record stays for the service's next start, for which it is no run
    let r = t.ask(Principal::User, KEY, "none");
    t.w.calls.lock().unwrap().clear();
    *t.w.fails.lock().unwrap() = " destroy ".into();
    // (and whoever asked does not hear that it is gone)
    assert_eq!(r.stays.unwrap()(true).as_deref(), Some(""));
    assert_eq!(t.w.calls.lock().unwrap().iter().filter(|c| c.contains(" destroy limbo-r")).count(), 3);
    assert_eq!(t.said("view.close").last().unwrap()["result"], "failed");
    let [guest] = &t.w.devices()[..] else { panic!("{:?}", t.w.devices()) };
    assert!(std::path::Path::new(&format!("{}/state/{guest}.manifest.json", t.w.dir)).exists());
    t.w.fails.lock().unwrap().clear();
    let mut eng = Engine::new(t.w.clone(), t.events.clone(), &format!("{}/state", t.w.dir));
    eng.kernel = format!("{}/block", t.w.dir);
    let runs =
        limbo::runs::Manager::new("/nowhere", &format!("{}/state", t.w.dir), Arc::new(eng), Arc::new(limbo::runs::Ssh), t.events.clone());
    assert_eq!(runs.reap_orphans(), 1);
    t.swept();
    assert_eq!(t.said("view.close").last().unwrap()["result"], "gone");
    assert!(t.said("run.error").is_empty());
}

#[test]
fn the_service_takes_its_guests_with_it() {
    let t = a_try(|| 8000);
    let mut stays = t.ask(Principal::User, KEY, "none").stays.unwrap();
    let connection = std::thread::spawn(move || while stays(false).is_some() {});
    t.views.end(Duration::from_secs(20));
    t.swept();
    connection.join().unwrap();
    t.refused(t.ask(Principal::User, KEY, "none"), "ends");
}

#[test]
fn those_that_are_starting_are_counted_with_their_memory() {
    // two would fit after what stays free, and both would see the memory of the other as free
    let t = a_try(|| 4000);
    let (inside, go) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    *t.w.waits.lock().unwrap() = Some((inside.clone(), go.clone()));
    std::thread::scope(|s| {
        let first = s.spawn(|| t.ask(Principal::User, KEY, "none").status);
        inside.wait();
        t.refused(t.ask(Principal::User, KEY, "none"), "no_memory");
        go.wait();
        assert_eq!(first.join().unwrap(), 200);
    });
    assert_eq!(t.ask(Principal::User, KEY, "none").status, 200);
}
