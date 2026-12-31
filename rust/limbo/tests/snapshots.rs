//! LIM-21: an instance's snapshots through the sockets: the routes are on user.sock and admin.sock only, the list answers
//! as Settings reads it, and a restore or a forget without {"confirm": true} changes nothing.

use limbo::api::{self, EngineActions, Peer, Present, Principal, Server, SettingsStore, R};
use limbo::engine::{Engine, FakeRunner};
use limbo::events::Emitter;
use limbo::http::{Body, Request};
use limbo::quarantine::Store;
use limbo::settings::Settings;
use limbo::{instances, Detail};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Events(Mutex<Vec<(String, Detail)>>);

impl Emitter for Events {
    fn emit(&self, kind: &str, _: &str, d: Detail) -> std::io::Result<()> {
        self.0.lock().unwrap().push((kind.into(), d));
        Ok(())
    }
}

#[derive(Default)]
struct File(Mutex<Settings>);

impl SettingsStore for File {
    fn load(&self) -> (Settings, Option<String>) {
        (*self.0.lock().unwrap(), None)
    }
    fn save(&self, s: Settings) -> std::io::Result<()> {
        *self.0.lock().unwrap() = s;
        Ok(())
    }
}

const SNAPSHOT_ROUTES: [R; 4] = [R::ListSnapshots, R::TakeSnapshot, R::RestoreSnapshot, R::ForgetSnapshot];

#[test]
fn the_snapshot_routes_are_the_persons_and_roots_only() {
    let all = Present { runs: true, samples: true, instances: true, licenses: true, exchange: true, views: true };
    for p in [Principal::User, Principal::Admin] {
        let ids: Vec<R> = api::routes(p, all).iter().map(|r| r.id).collect();
        assert!(SNAPSHOT_ROUTES.iter().all(|r| ids.contains(r)), "{p:?}");
    }
    for p in [Principal::Control, Principal::Agent] {
        let ids: Vec<R> = api::routes(p, all).iter().map(|r| r.id).collect();
        assert!(!SNAPSHOT_ROUTES.iter().any(|r| ids.contains(r)), "{p:?}: an automated actor never restores a disk");
    }
    let none = Present { instances: false, ..all };
    assert!(!api::routes(Principal::User, none).iter().any(|r| SNAPSHOT_ROUTES.contains(&r.id)), "only with instances");
}

#[test]
fn a_restore_needs_its_confirmation() {
    let dir = std::env::temp_dir().join(format!("limbo-snapshots-api-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let d = dir.to_string_lossy().into_owned();
    let ev = Arc::new(Events::default());
    let runner = Arc::new(FakeRunner::default());
    runner.fail.lock().unwrap().insert("virsh -c qemu:///system dominfo".into(), "error: failed to get domain".into());
    let eng = Arc::new(Engine::new(runner.clone(), ev.clone(), &format!("{d}/state")));
    let inst = instances::Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng.clone());
    let srv = Server {
        store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
        actions: Arc::new(EngineActions(eng)),
        events: ev.clone(),
        runs: None,
        instances: Some(Arc::new(inst)),
        licenses: None,
        settings: Some(Arc::new(File(Mutex::new(Settings { ask_password: false, ..Default::default() })))),
        exchange: None,
        views: None,
        kvm: || false,
    };
    let ask = |p: Principal, method: &str, path: &str, body: &str| {
        let req = Request { method: method.into(), raw_path: path.into(), body: body.as_bytes().to_vec(), body_too_large: false, cap: 0 };
        let r = srv.handle(p, Peer::default(), &req);
        let b = match &r.body {
            Body::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            Body::File(..) => "<file>".into(),
        };
        (r.status, b)
    };
    let manifest = format!(
        r#"{{"manifest":{{"name":"lab","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}}},"owner":""}}"#,
        "a".repeat(64)
    );
    let (code, body) = ask(Principal::Admin, "POST", "/v1/instances", &manifest);
    assert_eq!(code, 200, "{body}");

    // nothing yet: an empty list, as Settings reads it
    let (code, body) = ask(Principal::Admin, "GET", "/v1/instances/lab/snapshots", "");
    assert_eq!((code, body.trim()), (200, r#"{"snapshots":[],"start_snapshots":0}"#));
    // a restore or a forget without the confirmation changes nothing, and runs nothing
    for (method, path) in [
        ("POST", "/v1/instances/lab/snapshots/limbo-20261201T120000Z/restore"),
        ("DELETE", "/v1/instances/lab/snapshots/limbo-20261201T120000Z"),
    ] {
        for body in ["", "{}", r#"{"confirm":false}"#] {
            let (code, answer) = ask(Principal::Admin, method, path, body);
            assert_eq!(code, 400, "{method} {path} {body}: {answer}");
            assert!(answer.contains("confirm"), "{answer}");
        }
    }
    assert!(!runner.calls.lock().unwrap().iter().any(|(n, ..)| n == "qemu-img"));
    // with it, an id the disk does not hold is not found (and before the first start there is no disk)
    let (code, answer) = ask(Principal::Admin, "POST", "/v1/instances/lab/snapshots/limbo-20261201T120000Z/restore", r#"{"confirm":true}"#);
    assert_eq!(code, 409, "{answer}");
    assert!(answer.contains("no_disk"), "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}
