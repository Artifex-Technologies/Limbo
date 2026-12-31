//! LIM-61: what one account takes out of its guests' outboxes at a time: a copy and a scanner for each file, for as long as the
//! scanner needs and whoever asked goes on reading.

use limbo::api::{Actions, Peer, Principal, Server, SettingsStore};
use limbo::events::Recorder;
use limbo::exchange::{self, Scanner};
use limbo::http::{Body, Request, Response};
use limbo::manifest::Manifest;
use limbo::quarantine::Store;
use limbo::settings::Settings;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

struct NoActions;

impl Actions for NoActions {
    fn guest(&self, _: &str) -> Result<Manifest, String> {
        Err("no guest".into())
    }
    fn defined(&self, _: &Manifest) -> bool {
        false
    }
    fn hold(&self, _: &Manifest, _: &str) -> Result<(), String> {
        Err("no".into())
    }
    fn release(&self, _: &Manifest) -> Result<(), String> {
        Err("no".into())
    }
    fn down(&self, _: &Manifest) -> Result<(), String> {
        Err("no".into())
    }
}

struct NoPassword;

impl SettingsStore for NoPassword {
    fn load(&self) -> (Settings, Option<String>) {
        (Settings { ask_password: false, ..Default::default() }, None)
    }
    fn save(&self, _: Settings) -> std::io::Result<()> {
        Ok(())
    }
}

/// A scanner that is not done with a file named "slow" until the test says so.
struct Waits(Arc<AtomicUsize>, Mutex<mpsc::Receiver<()>>);

impl Scanner for Waits {
    fn scan(&self, path: &str) -> Result<(String, String), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if std::fs::read(path).unwrap() == b"slow" {
            self.1.lock().unwrap().recv_timeout(Duration::from_secs(30)).unwrap();
        }
        Ok((exchange::CLEAN.into(), String::new()))
    }
}

#[test]
fn one_account_takes_a_few_files_at_a_time_and_one_of_each_guest() {
    let d =
        std::env::temp_dir().join(format!("limbo-take-{}-{}", std::process::id(), limbo::sys::rand_hex(6))).to_str().unwrap().to_string();
    for guest in ["one", "two"] {
        std::fs::create_dir_all(format!("{d}/exchange/{guest}")).unwrap();
        std::fs::write(format!("{d}/exchange/{guest}/file"), "x").unwrap();
    }
    std::fs::write(format!("{d}/exchange/one/slow"), "slow").unwrap();
    let (scans, (done, wait)) = (Arc::new(AtomicUsize::new(0)), mpsc::channel());
    let srv = Server {
        views: None,
        store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
        actions: Arc::new(NoActions),
        events: Arc::new(Recorder::default()),
        runs: None,
        instances: None,
        licenses: None,
        settings: Some(Arc::new(NoPassword)),
        exchange: Some(Arc::new(exchange::Service {
            root: format!("{d}/exchange"),
            scratch: format!("{d}/scratch"),
            held: format!("{d}/held"),
            scanner: Some(Box::new(Waits(scans.clone(), Mutex::new(wait)))),
            events: None,
            turns: exchange::Turns::default(),
        })),
        kvm: || false,
    };
    let take = |who: Principal, uid: u32, guest: &str, file: &str| {
        let req = Request {
            method: "POST".into(),
            raw_path: format!("/v1/exchange/{guest}/take"),
            body: format!(r#"{{"path":"{file}"}}"#).into_bytes(),
            body_too_large: false,
            cap: 0,
        };
        srv.handle(who, Peer { uid: Some(uid), pid: 1 }, &req)
    };
    let busy = |r: &Response| match &r.body {
        Body::Bytes(b) => r.status == 503 && String::from_utf8_lossy(b).contains("\"code\":\"busy\""),
        Body::File(..) => false,
    };
    std::thread::scope(|s| {
        let slow = s.spawn(|| take(Principal::User, 1000, "one", "slow"));
        while scans.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        // the second of the same guest is told at once, whoever asks, and no scanner runs for it
        assert!(busy(&take(Principal::User, 1000, "one", "file")) && busy(&take(Principal::Admin, 0, "one", "file")));
        assert_eq!(scans.load(Ordering::SeqCst), 1);
        assert_eq!(take(Principal::User, 1000, "two", "file").status, 200);
        done.send(()).unwrap();
        assert_eq!(slow.join().unwrap().status, 200);
    });

    // what was not read yet counts: its copy is still there
    let mut answers: Vec<Response> = (0..4).map(|_| take(Principal::User, 1000, "one", "file")).collect();
    assert!(answers.iter().all(|r| r.status == 200));
    assert!(busy(&take(Principal::User, 1000, "two", "file")));
    assert_eq!(take(Principal::User, 1001, "two", "file").status, 200);
    let roots: Vec<Response> = (0..5).map(|_| take(Principal::Admin, 0, "two", "file")).collect();
    assert!(roots.iter().all(|r| r.status == 200));
    answers.pop();
    assert_eq!(take(Principal::User, 1000, "two", "file").status, 200);
    // (and one that is refused gives its place back)
    for _ in 0..5 {
        assert_eq!(take(Principal::User, 1000, "one", "none").status, 404);
    }
    assert_eq!(std::fs::read_dir(format!("{d}/scratch")).unwrap().count(), 0);
    std::fs::remove_dir_all(&d).unwrap();
}
