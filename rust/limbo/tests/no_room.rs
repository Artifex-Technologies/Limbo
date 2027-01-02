//! LIM-61: what a hold does and says when this computer can start no command, has no open file left, or no room on its disk. This file
//! has one test, because PATH and the limit of open files are the whole program's.

use limbo::api::{EngineActions, Peer, Principal, Server};
use limbo::engine::{Ctx, Engine, Exec, Runner};
use limbo::events::Emitter;
use limbo::http::{Body, Request};
use limbo::quarantine::Store;
use limbo::{exchange, sys, Detail};
use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Default)]
struct Events(AtomicBool);

impl Emitter for Events {
    fn emit(&self, _: &str, _: &str, _: Detail) -> std::io::Result<()> {
        match self.0.load(Ordering::SeqCst) {
            true => Err(std::io::Error::from_raw_os_error(libc::ENOSPC)),
            false => Ok(()),
        }
    }
}

#[test]
fn a_hold_is_applied_or_says_that_it_is_not() {
    let d = std::env::temp_dir().join(format!("limbo-room-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
    for sub in ["bin", "state", "exchange/lab"] {
        std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    // each says that it ran; the file of the first cannot be run, or can
    let (cannot, can) = ("#!/none/such\n", "#!/bin/sh\necho \"${0##*/} $*\" >> \"${0%/*}/asked\"\n");
    let program = |name: &str, does: &str| {
        std::fs::write(format!("{d}/bin/{name}.new"), does).unwrap();
        std::fs::set_permissions(format!("{d}/bin/{name}.new"), PermissionsExt::from_mode(0o755)).unwrap();
        std::fs::rename(format!("{d}/bin/{name}.new"), format!("{d}/bin/{name}")).unwrap();
    };
    std::env::set_var("PATH", format!("{d}/bin:{}", std::env::var("PATH").unwrap()));
    let asked = || {
        let said = std::fs::read_to_string(format!("{d}/bin/asked")).unwrap_or_default();
        let _ = std::fs::remove_file(format!("{d}/bin/asked"));
        said.lines().map(String::from).collect::<Vec<_>>()
    };
    let events = Arc::new(Events::default());
    let eng = Arc::new(Engine::new(Arc::new(Exec), events.clone(), &format!("{d}/state")));
    let m = r#"{"name":"lab","os":"linux","image":{"path":"/images/base.qcow2","sha256":"SUM"},"access":{"user":"a"},"app":{"name":"A","exec":"a"}}"#;
    std::fs::write(format!("{d}/state/lab.manifest.json"), m.replace("SUM", &"a".repeat(64))).unwrap();
    let srv = Server {
        store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
        actions: Arc::new(EngineActions(eng)),
        events: events.clone(),
        runs: None,
        instances: None,
        licenses: None,
        settings: None,
        exchange: None,
        views: None,
        kvm: || false,
    };
    let ask = |path: &str, body: &str| {
        let req = Request { method: "POST".into(), raw_path: path.into(), body: body.as_bytes().to_vec(), body_too_large: false, cap: 0 };
        let r = srv.handle(Principal::Control, Peer::default(), &req);
        let Body::Bytes(b) = &r.body else { panic!("a file") };
        (r.status, String::from_utf8_lossy(b).into_owned())
    };
    let hold = |level: &str| ask("/v1/quarantine", &format!(r#"{{"guest":"lab","reason":"probed the host","level":"{level}"}}"#));
    let (nft, link) = ("nft -f -", "virsh -c qemu:///system domif-setlink limbo-lab vl-lab down");

    // virsh cannot be started, so nobody knows whether the guest is there: the firewall closes, and the answer says what is missing
    program("virsh", cannot);
    program("nft", can);
    let (st, body) = hold("isolate");
    assert!(st == 200 && body.contains("\"applied\":false") && body.contains("couldn't turn off the network of lab"), "{body}");
    assert_eq!(asked(), [nft]);
    // nor does the link stay up for want of nft
    program("virsh", can);
    program("nft", cannot);
    let (_, body) = hold("isolate");
    assert!(body.contains("\"applied\":false") && body.contains("couldn't restrict lab"), "{body}");
    assert_eq!(asked(), ["virsh -c qemu:///system dominfo limbo-lab", link]);
    program("nft", can);

    // a guest has filled the disk: no event and no record can be written. Both parts of the hold are applied, and the answer is an error
    events.0.store(true, Ordering::SeqCst);
    let (st, body) = hold("isolate");
    let said = "the firewall of lab is closed, but the event couldn't be recorded: no space left on device";
    assert!(st == 200 && body.contains(said), "{body}");
    assert_eq!(asked()[1..], [nft, link]);
    events.0.store(false, Ordering::SeqCst);
    let id = body.split("\"id\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    std::fs::rename(format!("{d}/q"), format!("{d}/no q")).unwrap();
    let raise = format!("/v1/quarantine/{id}/raise");
    for how in ["open", "raise"] {
        let (st, body) = if how == "open" { hold("restrict") } else { ask(&raise, r#"{"level":"isolate"}"#) };
        assert!(st == 500 && body.contains("couldn't save the hold (") && body.contains("Right now, lab is held"), "{body}");
        // (at the level that the record has, which the first of these did not lower)
        assert_eq!(asked()[1..], [nft, link]);
    }
    program("nft", cannot);
    let (st, body) = hold("restrict");
    assert!(st == 500 && body.contains("Right now, lab isn't completely held: couldn't restrict lab"), "{body}");
    program("nft", can);
    asked();
    // what is no hold is refused as before
    assert_eq!(ask("/v1/quarantine/none/raise", r#"{"level":"isolate"}"#).0, 404);
    assert!(asked().is_empty());
    std::fs::rename(format!("{d}/no q"), format!("{d}/q")).unwrap();
    // there is room again: what nobody asks for a second time is written, and another process or the next start knows of it
    let written = || Store::open(&format!("{d}/q")).unwrap().holding("lab").unwrap().evidence.is_some_and(|e| e.len() == 4);
    assert!(!written());
    let by = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !written() {
        assert!(std::time::Instant::now() < by, "the hold was not written");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // an outbox of 250 folders in each other takes a few open files and not 250
    let folder = "a/".repeat(250);
    std::fs::create_dir_all(format!("{d}/exchange/lab/{folder}")).unwrap();
    std::fs::write(format!("{d}/exchange/lab/{folder}b"), "x").unwrap();
    let outbox = exchange::Service {
        root: format!("{d}/exchange"),
        scratch: format!("{d}/scratch"),
        held: format!("{d}/held"),
        scanner: None,
        events: None,
        turns: exchange::Turns::default(),
    };
    let limit = |n: u64| setrlimit(Resource::Nofile, Rlimit { current: Some(n), ..getrlimit(Resource::Nofile) }).unwrap();
    limit(64);
    let l = outbox.list("lab").unwrap();
    assert_eq!((l.files.len(), l.unlisted, l.files[0].path.len()), (1, 0, 501));

    // no file can be opened any more: the answer says so. With as many as the kernel allows the hold is applied, and what is started has
    // the limit that this program had
    let mut full = vec![];
    while let Ok(f) = std::fs::File::open("/dev/null") {
        full.push(f);
    }
    let (st, body) = hold("isolate");
    assert!(st == 500 && body.contains("(too many open files)") && body.contains("isn't completely held"), "{body}");
    sys::many_files();
    let (st, body) = hold("isolate");
    assert!(st == 200 && body.contains("\"applied\":true"), "{body}");
    assert_eq!(asked()[1..], [nft, link]);
    let of_a_child = Exec.output(&Ctx::background(), "sh", &["-c".to_string(), "ulimit -Sn".into()]).unwrap();
    assert_eq!((of_a_child.trim(), full.len() < 64), ("64", true));
    std::fs::remove_dir_all(&d).unwrap();
}
