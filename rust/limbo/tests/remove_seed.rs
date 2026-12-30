//! LIM-72: the seed CD that `limbo new` made goes with the guest's disk (its own private key is on it); any other one stays.

use limbo::engine::{Engine, FakeRunner};
use limbo::events::Recorder;
use limbo::instances::{self, Caller};
use limbo::manifest;
use std::sync::Arc;

#[test]
fn the_seed_cd_goes_with_the_disk_when_limbo_new_made_it() {
    let dir = std::env::temp_dir().join(format!("limbo-remove-seed-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    let d = dir.to_string_lossy().into_owned();
    for f in ["state", "seeds"] {
        std::fs::create_dir_all(dir.join(f)).unwrap();
    }
    let runner = Arc::new(FakeRunner::default());
    // no guest of that name is there
    runner
        .fail
        .lock()
        .unwrap()
        .insert("virsh -c qemu:///system dominfo".into(), "error: failed to get domain 'x'\nerror: Domain not found".into());
    let eng = Arc::new(Engine::new(runner, Arc::new(Recorder::default()), &format!("{d}/state")));
    let svc = instances::Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng);
    let root = Caller { admin: true, uid: 0, user: "root".into() };
    let own = instances::seed_cd(&d, "lab");
    assert_eq!(own, format!("{d}/seeds/lab.iso"));
    // (the CD, whether the disk goes too, whether the CD is there afterwards)
    for (cd, disk, stays) in [(own.clone(), false, true), (own, true, false), (format!("{d}/seeds/other.iso"), true, true)] {
        std::fs::write(&cd, "a CD").unwrap();
        let m = format!(
            r#"{{"name":"lab","os":"linux","image":{{"path":"{d}/i.qcow2","sha256":"{}"}},"access":{{"user":"limbo"}},
                "app":{{"name":"a","exec":"a"}},"provision":{{"seed_iso":"{cd}"}}}}"#,
            "0".repeat(64)
        );
        svc.add(&manifest::parse(m.as_bytes()).unwrap(), "", &root).map_err(|e| e.to_string()).unwrap();
        svc.remove("lab", disk, &root).map_err(|e| e.to_string()).unwrap();
        assert_eq!(std::fs::exists(&cd).unwrap(), stays, "{cd} {disk}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
