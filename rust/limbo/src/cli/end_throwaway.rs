//! `limbo end-throwaway` (LIM-73): run by limbo-end-throwaway.service before the computer hibernates, and by limbo-throwaway.service at a
//! shutdown. What a guest with a key for one start only has written can be read by whoever has the key, and both would come to the disk
//! with the memory: hibernation writes it there, and so does libvirt when it saves its guests at a shutdown. So these guests end before.

use super::local::DAEMON_STATE_DIR;
use crate::engine::{self, Ctx, Engine, Exec};
use crate::events::{Emitter, Logger};
use crate::hostpolicy::Policy;
use crate::manifest::{self, Manifest};
use crate::quarantine::OnDisk;
use crate::virt::Subnets;
use crate::{hostfw, layer, sys, Detail};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long all of it may take, but for the last command (the units' own limits are above this).
const ENDS_TAKE: Duration = Duration::from_secs(40);
/// How long a start that is under way is waited for (`--wait`: from now on no other begins, [`layer::SLEEPS`]).
const STARTS_TAKE: Duration = Duration::from_secs(20);

pub fn run(args: &[String]) -> i32 {
    let state = DAEMON_STATE_DIR;
    let log = Logger::open(&sys::join(&[state, "events.jsonl"]));
    let mut eng = Engine::new(Arc::new(Exec), Arc::new(Regardless(log)), state);
    eng.service = crate::tables::service();
    eng.ufw_active = Some(hostfw::ufw_active);
    eng.hardware = Some(Arc::new(Policy::new(state, "")));
    eng.subnets = Some(Subnets { path: sys::join(&[state, "subnets.json"]), in_use: None });
    eng.holds = Some(Arc::new(OnDisk(sys::join(&[state, "quarantine"]))));
    let by = Instant::now() + STARTS_TAKE;
    while args.iter().any(|a| a == "--wait") && !matches!(eng.no_start_under_way(), Ok(Some(_))) && Instant::now() < by {
        std::thread::sleep(Duration::from_millis(50));
    }
    let left = end_all(&eng);
    left.iter().for_each(|why| eprintln!("limbo end-throwaway: {why}"));
    i32::from(!left.is_empty())
}

/// The event log, or why there is none. An event that cannot be written is said and stops nothing here: a throwaway guest can have
/// filled the disk itself.
struct Regardless<E>(std::io::Result<E>);

impl<E: Emitter> Emitter for Regardless<E> {
    fn emit(&self, kind: &str, guest: &str, detail: Detail) -> std::io::Result<()> {
        let not = match &self.0 {
            Ok(log) => log.emit(kind, guest, detail).err().map(|e| sys::go_err(&e)),
            Err(e) => Some(sys::go_err(e)),
        };
        if let Some(e) = not {
            eprintln!("limbo end-throwaway: {guest}: {kind} couldn't be written to the event log: {e}");
        }
        Ok(())
    }
}

/// Ends every guest that has such a key: by its record, and by the device that the kernel has for one whose record is gone or cannot be
/// read. All at once, so that one that does not end takes no time from the others. What could not be ended, and why.
fn end_all(eng: &Engine) -> Vec<String> {
    let mut guests: BTreeMap<String, Manifest> = BTreeMap::new();
    for name in layer::all(&eng.kernel).into_iter().filter(|n| manifest::name_ok(n)) {
        guests.insert(name.clone(), Manifest { name, disposable: true, one_time_key: true, ..Manifest::default() });
    }
    for (file, _) in sys::read_dir_sorted(&eng.state_dir).unwrap_or_default() {
        let Some(guest) = file.strip_suffix(".manifest.json") else { continue };
        if let Ok(m) = engine::load_guest(&eng.state_dir, guest) {
            if m.one_time_key {
                guests.insert(guest.into(), m);
            }
        }
    }
    let ctx = &Ctx::background().with_timeout(ENDS_TAKE);
    std::thread::scope(|all| {
        let ends: Vec<_> =
            guests.iter().map(|(name, m)| (name, all.spawn(|| eng.down_and_forget(ctx, m, true).map_err(|e| e.to_string())))).collect();
        let failed = ends.into_iter().filter_map(|(name, end)| {
            let why = end.join().unwrap_or_else(|_| Err("it couldn't be ended".into())).err()?;
            Some(format!("{name}: {why}"))
        });
        failed.collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::FakeRunner;
    use crate::events::Recorder;

    #[test]
    fn a_full_disk_or_no_event_log_keeps_no_guest() {
        let full = Recorder::default();
        full.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("limbo-end-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
        std::fs::create_dir_all(format!("{d}/block/dm-0/dm")).unwrap();
        std::fs::write(format!("{d}/block/dm-0/dm/name"), "limbo-layer-once\n").unwrap();
        for log in [Ok(full), Err(std::io::Error::other("read-only"))] {
            let runner = Arc::new(FakeRunner::default());
            let mut eng = Engine::new(runner.clone(), Arc::new(Regardless(log)), &d);
            eng.kernel = format!("{d}/block");
            assert_eq!(end_all(&eng), Vec::<String>::new());
            let calls = runner.calls.lock().unwrap();
            assert!(["destroy", "remove"].iter().all(|w| calls.iter().any(|c| c.1.iter().any(|a| a == w))), "{calls:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_guests_with_a_one_time_key_are_ended() {
        let d = std::env::temp_dir().join(format!("limbo-end-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
        // the kernel has a device for one guest whose record cannot be read, and for one without a record; the others are not Limbo's
        for (i, name) in ["limbo-layer-broken", "limbo-layer-gone", "home", "limbo-layer-../x"].iter().enumerate() {
            std::fs::create_dir_all(format!("{d}/block/dm-{i}/dm")).unwrap();
            std::fs::write(format!("{d}/block/dm-{i}/dm/name"), format!("{name}\n")).unwrap();
        }
        std::fs::create_dir_all(format!("{d}/block/loop0")).unwrap();
        std::fs::write(format!("{d}/broken.manifest.json"), "{").unwrap();
        for (name, more) in [("once", r#","disposable":true,"one_time_key":true"#), ("lab", r#","disposable":true"#), ("own", "")] {
            let m = format!(
                r#"{{"name":"{name}","os":"linux","image":{{"path":"/i.qcow2","sha256":"{}"}},"access":{{"user":"a"}},"app":{{"name":"A","exec":"a"}}{more}}}"#,
                "a".repeat(64)
            );
            std::fs::write(format!("{d}/{name}.manifest.json"), m).unwrap();
        }
        let runner = Arc::new(FakeRunner::default());
        let mut eng = Engine::new(runner.clone(), Arc::new(Recorder::default()), &d);
        eng.kernel = format!("{d}/block");
        let asked = |what: &str| {
            let calls = std::mem::take(&mut *runner.calls.lock().unwrap());
            let mut of: Vec<String> =
                calls.into_iter().filter(|c| c.1.iter().any(|a| a == what)).map(|c| c.1.last().unwrap().clone()).collect();
            of.sort();
            of
        };
        // (libvirt cannot end one: that is said, the others end, and its record stays for the next try)
        runner.fail.lock().unwrap().insert("virsh -c qemu:///system undefine limbo-once".into(), "error: busy".into());
        runner.fail.lock().unwrap().insert("dmsetup remove --retry limbo-layer-gone".into(), "device is busy".into());
        let left = end_all(&eng);
        assert!(
            matches!(&left[..], [a, b] if a.starts_with("gone: ") && a.contains("still in memory") && b.starts_with("once: ")),
            "{left:?}"
        );
        assert_eq!(asked("destroy"), ["limbo-broken", "limbo-gone", "limbo-once"]);
        assert!(std::fs::exists(format!("{d}/once.manifest.json")).unwrap());
        runner.fail.lock().unwrap().clear();
        for i in 0..2 {
            std::fs::remove_dir_all(format!("{d}/block/dm-{i}")).unwrap();
        }
        assert_eq!(end_all(&eng), Vec::<String>::new());
        assert_eq!(asked("destroy"), ["limbo-once"]);
        let left: Vec<String> =
            sys::read_dir_sorted(&d).unwrap().into_iter().map(|(f, _)| f).filter(|f| f.ends_with("manifest.json")).collect();
        assert_eq!(left, ["lab.manifest.json", "own.manifest.json"]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
