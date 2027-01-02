//! LIM-73: the disk layer of a throwaway guest lies in a file that is encrypted with a key for this start only. Libvirt and cryptsetup
//! are stand-ins: a folder is what the kernel says of its devices. What the real ones leave on a disk was tried in a VM (docs/ARCHITECTURE.md).

#[allow(dead_code)]
mod common;
use limbo::engine::{CmdErr, Ctx, Engine, Runner};
use limbo::events::Recorder;
use limbo::manifest::{self, Manifest};
use limbo::sys;
use limbo::virt::Subnets;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

struct Host {
    dir: String,
    /// each command, and what it was given to read
    calls: Mutex<Vec<(String, String)>>,
    fails: Mutex<String>,
    deferred: AtomicBool,
    halfway: AtomicBool,
    saved: AtomicBool,
}

impl Host {
    fn device(&self) -> String {
        format!("{}/block/dm-0", self.dir)
    }
    fn layer(&self) -> String {
        format!("{}/state/once.overlay.qcow2", self.dir)
    }
    fn there(&self) -> (bool, bool) {
        (std::fs::exists(self.device()).unwrap(), std::fs::exists(self.layer()).unwrap())
    }
    fn calls(&self, of: &str) -> Vec<(String, String)> {
        std::mem::take(&mut *self.calls.lock().unwrap()).into_iter().filter(|(line, _)| line.starts_with(of)).collect()
    }
    fn fails(&self, line: &str) {
        *self.fails.lock().unwrap() = line.into();
    }
}

impl Runner for Host {
    fn run(&self, _: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        let line = format!("{name} {}", args.join(" "));
        self.calls.lock().unwrap().push((line.clone(), stdin.into()));
        let fails = self.fails.lock().unwrap().clone();
        if !fails.is_empty() && line.starts_with(&fails) {
            return Err(CmdErr::new(format!("{line}: exit status 1: broken")));
        }
        match (name, args[0].as_str()) {
            ("cryptsetup", "open") => {
                std::fs::create_dir_all(format!("{}/dm", self.device())).unwrap();
                std::fs::write(format!("{}/dm/name", self.device()), "limbo-layer-once\n").unwrap();
                if self.halfway.load(Ordering::SeqCst) {
                    return Err(CmdErr::new(format!("{line}: signal: killed: ")));
                }
            }
            ("dmsetup", "remove") if args[1] == "--deferred" => self.deferred.store(true, Ordering::SeqCst),
            ("dmsetup", "remove") => std::fs::remove_dir_all(self.device()).unwrap(),
            // (whatever ends QEMU: the kernel does what was put off until then)
            ("virsh", _) if args[2] == "destroy" && self.deferred.swap(false, Ordering::SeqCst) => {
                std::fs::remove_dir_all(self.device()).unwrap()
            }
            _ => {}
        }
        Ok(())
    }
    fn output(&self, _: &Ctx, _: &str, args: &[String]) -> Result<String, CmdErr> {
        // (the guest that libvirt has saved, and its network)
        let asked = args.iter().any(|a| a == "--with-managed-save" || a == "net-list");
        Ok(if asked && self.saved.load(Ordering::SeqCst) { "limbo-once\n".into() } else { String::new() })
    }
}

fn host() -> (Arc<Host>, Engine, Manifest) {
    let dir = std::env::temp_dir().join(format!("limbo-key-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
    for sub in ["state", "block"] {
        std::fs::create_dir_all(format!("{dir}/{sub}")).unwrap();
    }
    std::fs::write(format!("{dir}/base.qcow2"), common::image()).unwrap();
    let h = Arc::new(Host {
        dir: dir.clone(),
        calls: Mutex::default(),
        fails: Mutex::default(),
        deferred: AtomicBool::new(false),
        halfway: AtomicBool::new(false),
        saved: AtomicBool::new(false),
    });
    let mut eng = Engine::new(h.clone(), Arc::new(Recorder::default()), &format!("{dir}/state"));
    eng.kernel = format!("{dir}/block");
    eng.subnets = Some(Subnets { path: format!("{dir}/state/subnets.json"), in_use: Some(Vec::new) });
    let m = manifest::parse(text(&dir, r#","disposable":true,"one_time_key":true"#).as_bytes()).unwrap();
    (h, eng, m)
}

fn text(dir: &str, more: &str) -> String {
    let sum = common::on_our_image("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    format!(
        r#"{{"name":"once","os":"linux","image":{{"path":"{dir}/base.qcow2","sha256":"{sum}"}},"access":{{"user":"a"}},"app":{{"name":"A","exec":"a"}}{more}}}"#
    )
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_layer_is_encrypted_and_goes_with_its_key() {
    let (h, eng, mut m) = host();
    let mut keys = vec![];
    for _ in 0..2 {
        eng.up(&Ctx::background(), &mut m).unwrap();
        assert_eq!(h.there(), (true, true));
        let xml = std::fs::read_to_string(format!("{}/state/once.domain.xml", h.dir)).unwrap();
        // (libvirt is given the kernel's device: neither the file nor a key)
        for part in ["<disk type=\"block\"", "<source dev=\"/dev/mapper/limbo-layer-once\">", "dumpCore=\"off\"", "<locked></locked>"] {
            assert!(xml.contains(part), "{part}\n{xml}");
        }
        assert!(!xml.contains("overlay.qcow2"), "{xml}");
        let calls = h.calls("");
        let made: Vec<&(String, String)> = calls.iter().filter(|(l, _)| l.starts_with("cryptsetup") || l.starts_with("qemu-img")).collect();
        let [(open, key), (create, _)] = made[..] else { panic!("{made:?}") };
        assert!(open.ends_with(&format!("--sector-size 4096 {} limbo-layer-once", h.layer())), "{open}");
        assert!(create.ends_with(&format!(" /dev/mapper/limbo-layer-once {}", 10u64 << 30)), "{create}");
        assert!(key.len() == 128 && calls.iter().all(|(l, _)| !l.contains(key)), "the key is on a command line");
        let kept: String = sys::read_dir_sorted(&format!("{}/state", h.dir))
            .unwrap()
            .iter()
            .filter(|(f, _)| !f.ends_with("qcow2"))
            .map(|(f, _)| std::fs::read_to_string(format!("{}/state/{f}", h.dir)).unwrap())
            .collect();
        assert!(!kept.contains(key), "the key is in a file");
        keys.push(key.clone());
        eng.down(&Ctx::background(), &m).unwrap();
        assert_eq!(h.there(), (false, false));
        h.calls("");
    }
    assert_ne!(keys[0], keys[1]);
}

/// After a power cut the file is there and its device is not; after a crash of limbo alone both are, also when the record of the start is
/// gone and nothing says what kind of guest it was.
#[test]
fn what_an_unfinished_start_left_goes() {
    let (h, eng, mut m) = host();
    for (power_cut, record) in [(true, true), (true, false), (false, true), (false, false)] {
        eng.up(&Ctx::background(), &mut m).unwrap();
        if power_cut {
            std::fs::remove_dir_all(h.device()).unwrap();
            h.deferred.store(false, Ordering::SeqCst);
        }
        let left = if record { m.clone() } else { Manifest { name: "once".into(), disposable: true, ..Manifest::default() } };
        eng.down_and_forget(&Ctx::background(), &left, true).unwrap();
        assert_eq!(h.there(), (false, false), "power cut: {power_cut}, record: {record}");
    }
    // and a start over such leftovers begins with a new file and a new key
    eng.up(&Ctx::background(), &mut m).unwrap();
    h.calls("");
    eng.up(&Ctx::background(), &mut m).unwrap();
    let lines: Vec<String> =
        h.calls("").into_iter().map(|(l, _)| l).filter(|l| l.contains("limbo-layer-once") || l.contains("systemctl")).collect();
    let begins = |i: usize, with: &str| assert!(lines[i].starts_with(with), "{with}: {lines:?}");
    begins(0, "dmsetup remove --retry limbo-layer-once");
    // (whoever ends such guests at a shutdown is there before there is a key)
    begins(1, "systemctl start limbo-throwaway.service");
    begins(2, "cryptsetup open");
    begins(3, "qemu-img create");
    begins(4, "dmsetup remove --deferred limbo-layer-once");
    assert_eq!(lines.len(), 5, "{lines:?}");
}

#[test]
fn a_start_that_fails_leaves_no_layer() {
    let start = "virsh -c qemu:///system start";
    for broken in ["systemctl start", "cryptsetup open", "qemu-img create", start, "dmsetup remove --deferred"] {
        let (h, eng, mut m) = host();
        h.fails(broken);
        assert!(eng.up(&Ctx::background(), &mut m).unwrap_err().to_string().contains("broken"), "{broken}");
        assert_eq!(h.there(), (false, false), "{broken}");
    }
    // cryptsetup is killed when the kernel has the device and udev has not named it yet
    let (h, eng, mut m) = host();
    h.halfway.store(true, Ordering::SeqCst);
    assert!(eng.up(&Ctx::background(), &mut m).unwrap_err().to_string().contains("killed"));
    assert_eq!(h.there(), (false, false));
    // a key that stays in memory is said, and the file goes all the same
    let (h, eng, mut m) = host();
    eng.up(&Ctx::background(), &mut m).unwrap();
    h.deferred.store(false, Ordering::SeqCst);
    h.fails("dmsetup remove");
    let said = eng.down(&Ctx::background(), &m).unwrap_err().to_string();
    assert!(said.contains("the key of once's disk is still in memory"), "{said}");
    assert_eq!(h.there(), (true, false));
}

#[test]
fn the_disk_has_the_size_that_was_asked_for() {
    let (h, eng, mut m) = host();
    m.disk_gb = 20;
    eng.up(&Ctx::background(), &mut m).unwrap();
    assert!(h.calls("qemu-img").iter().all(|(l, _)| l.ends_with(&(20u64 << 30).to_string())));
    assert!(std::fs::metadata(h.layer()).unwrap().len() > 20 << 30);
    eng.down(&Ctx::background(), &m).unwrap();
    m.disk_gb = 9;
    assert!(eng.up(&Ctx::background(), &mut m).unwrap_err().to_string().contains("a disk can only get bigger"));
    assert_eq!(h.there(), (false, false));
}

#[test]
fn only_a_throwaway_linux_guest_without_files_here_can_have_one() {
    let whole = r#","disposable":true,"one_time_key":true"#;
    assert!(manifest::parse(text("/i", whole).as_bytes()).unwrap().one_time_key);
    for more in [
        r#","one_time_key":true"#.to_string(),
        format!(r#"{whole},"exchange_dir":"/srv/x""#),
        format!(r#"{whole},"console_log":"/var/log/x""#),
    ] {
        assert!(manifest::parse(text("/i", &more).as_bytes()).unwrap_err().contains("one_time_key only works for"), "{more}");
    }
    assert!(manifest::parse(text("/i", whole).replace("linux", "windows").as_bytes()).is_err());
}

/// The guest powered itself off, or QEMU crashed: nobody has asked limbo to take it down yet.
#[test]
fn the_key_goes_when_the_guest_ends_by_itself() {
    let (h, eng, mut m) = host();
    eng.up(&Ctx::background(), &mut m).unwrap();
    h.run(&Ctx::background(), "", "virsh", &["-c", "x", "destroy", "limbo-once"].map(String::from)).unwrap();
    assert_eq!(h.there(), (false, true));
    eng.down(&Ctx::background(), &m).unwrap();
    assert_eq!(h.there(), (false, false));
}

/// Another guest had the name, and libvirt saved it with its memory: that is not thrown away without a word.
#[test]
fn a_saved_guest_of_the_same_name_is_kept() {
    let (h, eng, mut m) = host();
    let other = Manifest { disposable: false, one_time_key: false, ..m.clone() };
    std::fs::write(format!("{}/state/once.manifest.json", h.dir), other.json()).unwrap();
    h.saved.store(true, Ordering::SeqCst);
    let said = eng.up(&Ctx::background(), &mut m).unwrap_err().to_string();
    assert!(said.contains("saved"), "{said}");
    assert!(h.calls("").iter().all(|(l, _)| !l.contains("undefine") && !l.starts_with("cryptsetup")));
}
