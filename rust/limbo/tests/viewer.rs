//! LIM-73: the image that files are opened in is made in a throwaway guest. Libvirt, ssh and the guest are stand-ins; the real thing was
//! tried in a VM (docs/ARCHITECTURE.md).

#[allow(dead_code)]
mod common;
use limbo::engine::{CmdErr, Ctx, Engine, Runner};
use limbo::events::Recorder;
use limbo::manifest::{Image, Manifest};
use limbo::runs::{ExecErr, Executor, Output};
use limbo::viewer::{self, Viewer};
use limbo::virt::Subnets;
use limbo::{gotime, sys};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct World {
    dir: String,
    lines: Mutex<Vec<String>>,
    /// what the guest was told: as whom, the command, its input
    told: Mutex<Vec<(String, String, String)>>,
    /// how the guest's command ends
    fails: Mutex<Option<(i64, String)>>,
    /// for how many looks the guest still runs
    runs_on: Mutex<u32>,
}

impl Runner for World {
    fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        self.lines.lock().unwrap().push(format!("{name} {}", args.join(" ")));
        match name {
            "ssh-keygen" => {
                let key = args.last().unwrap();
                std::fs::write(key, format!("PRIVATE {}", sys::base(key))).unwrap();
                std::fs::write(format!("{key}.pub"), "ssh-ed25519 AAAAkey limbo\n").unwrap();
            }
            "xorriso" => {
                let files = sys::read_dir_sorted(args.last().unwrap()).unwrap();
                let names: Vec<String> = files.into_iter().map(|(n, _)| n).collect();
                self.lines.lock().unwrap().push(format!("the CD has {}", names.join(" ")));
            }
            _ => {}
        }
        Ok(())
    }
    fn output(&self, _: &Ctx, _: &str, args: &[String]) -> Result<String, CmdErr> {
        let mut on = self.runs_on.lock().unwrap();
        // (only once the guest was told something)
        if args.last().is_some_and(|a| a == "--name") && args.contains(&"list".into()) && !self.told.lock().unwrap().is_empty() && *on > 0 {
            *on -= 1;
            let id = sys::read_dir_sorted(&format!("{}/state/runs", self.dir)).unwrap().remove(0).0;
            return Ok(format!("limbo-{id}\n"));
        }
        Ok(String::new())
    }
}

impl Executor for World {
    fn wait_ready(&self, _: &Ctx, _: &str, _: &str, identity: &str) -> Result<(), ExecErr> {
        assert_eq!(std::fs::read_to_string(identity).unwrap(), "PRIVATE key");
        Ok(())
    }
    fn run(&self, _: &Ctx, _: &str, user: &str, _: &str, command: &str, stdin: Option<&[u8]>, _: i64) -> (Output, Option<ExecErr>) {
        let input = String::from_utf8(stdin.unwrap().to_vec()).unwrap();
        self.told.lock().unwrap().push((user.into(), command.into(), input));
        let (code, err) = self.fails.lock().unwrap().clone().unwrap_or_default();
        ((String::new(), err, code, false), None)
    }
}

struct Try {
    w: Arc<World>,
    eng: Engine,
    events: Arc<Recorder>,
    from: Image,
    ctx: Ctx,
}

impl Drop for Try {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.w.dir);
    }
}

fn a_try() -> Try {
    let dir = std::env::temp_dir().join(format!("limbo-viewer-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
    for sub in ["state", "images"] {
        std::fs::create_dir_all(format!("{dir}/{sub}")).unwrap();
    }
    let path = format!("{dir}/images/debian-1.qcow2");
    std::fs::write(&path, common::image()).unwrap();
    let sha256 = limbo::image::hash_open(&std::fs::File::open(&path).unwrap()).unwrap();
    let (w, events) = (Arc::new(World { dir: dir.clone(), runs_on: Mutex::new(1), ..World::default() }), Arc::new(Recorder::default()));
    let mut eng = Engine::new(w.clone(), events.clone(), &format!("{dir}/state"));
    eng.subnets = Some(Subnets { path: format!("{dir}/state/subnets.json"), in_use: Some(Vec::new) });
    Try { w, eng, events, from: Image { path, sha256 }, ctx: Ctx::background() }
}

impl Try {
    fn file(&self) -> String {
        format!("{}/viewer.json", self.w.dir)
    }
    fn build(&self, from: &Image, text: &str, renewed: bool) -> Result<Viewer, String> {
        let flatten = |m: &Manifest, out: &str| {
            assert!(m.disposable && m.trim && m.display && !m.one_time_key && m.background == renewed);
            std::fs::write(out, [&common::image()[..], text.as_bytes()].concat()).map_err(|e| e.to_string())
        };
        let host = viewer::Host { engine: &self.eng, exec: &*self.w, file: &self.file(), flatten: &flatten, script: Some("cyrl") };
        host.build(&self.ctx, &host.alone()?, from, "Debian 13 20261217-2695", renewed)
    }
    fn images(&self) -> Vec<String> {
        sys::read_dir_sorted(&format!("{}/images", self.w.dir)).unwrap().into_iter().map(|(n, _)| n).collect()
    }
    /// Nothing of the guest that it was made in is left.
    fn swept(&self) {
        let left = sys::read_dir_sorted(&format!("{}/state/runs", self.w.dir)).unwrap();
        assert!(left.is_empty(), "{left:?}");
        let files = sys::read_dir_sorted(&format!("{}/state", self.w.dir)).unwrap();
        assert!(files.iter().all(|(n, _)| ["manifest", "overlay", "viewer.guest"].iter().all(|x| !n.contains(x))), "{files:?}");
    }
    fn lines(&self, of: &str) -> Vec<String> {
        self.w.lines.lock().unwrap().iter().filter(|l| l.starts_with(of)).cloned().collect()
    }
}

#[test]
fn the_image_is_made_in_a_guest_and_said_to_everybody() {
    let t = a_try();
    let v = t.build(&t.from, "the first image", false).unwrap();
    assert_eq!(Viewer::load(&t.file()).unwrap(), Some(v.clone()));
    let mode = |p: &str| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&t.file()), mode(&v.image.path)), (0o644, 0o644));
    let text = std::fs::read_to_string(t.file()).unwrap();
    let state = std::fs::metadata(format!("{}/state", t.w.dir)).unwrap().permissions().mode() & 0o777;
    assert_eq!(state, 0o711, "QEMU's account goes through it");
    for part in ["\"format\": 1,", "\"application/pdf\"", "\"base\": \"Debian 13 20261217-2695\""] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!v.older_than(30, &gotime::Time::now()) && v.is_complete());
    assert!(std::fs::read(&v.image.path).unwrap().ends_with(b"the first image"));
    // cloud-init's account did it, through sudo, and the guest was waited for
    let told = t.w.told.lock().unwrap().remove(0);
    assert_eq!((told.0.as_str(), told.1.as_str()), ("limbo", "sudo -n sh -s"));
    assert_eq!(t.lines("the CD has"), ["the CD has meta-data user-data"]);
    assert_eq!(*t.w.runs_on.lock().unwrap(), 0);
    t.swept();
    // renewed from itself: root's key is on the CD, and the old file goes
    let new = t.build(&v.image, "the second image", true).unwrap();
    assert_eq!(t.w.told.lock().unwrap().remove(0).0, "root");
    assert_eq!(t.lines("the CD has")[1], "the CD has authorized_keys host_key root_key");
    assert_eq!(t.images(), ["debian-1.qcow2", &sys::base(&new.image.path)]);
    t.swept();
    let said = t
        .events
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, ..)| k == "viewer.image")
        .map(|(_, _, d)| d["result"].clone())
        .collect::<Vec<_>>();
    assert_eq!(said, ["made", "made"]);
    // taken away: the word first, then the image, and no other file
    assert!(viewer::remove(&t.file()).unwrap());
    assert_eq!(t.images(), ["debian-1.qcow2"]);
    assert!(!viewer::remove(&t.file()).unwrap());
}

#[test]
fn what_fails_leaves_the_old_image_in_use() {
    let t = a_try();
    let v = t.build(&t.from, "the first image", false).unwrap();
    *t.w.fails.lock().unwrap() = Some((100, "E: no\u{1b}[2J such package\n".into()));
    let e = t.build(&v.image, "never", true).unwrap_err();
    assert!(e.contains("could not be installed in the guest: E: no") && !e.contains('\u{1b}'), "{e}");
    t.swept();
    assert_eq!(t.images(), ["debian-1.qcow2", &sys::base(&v.image.path)]);
    assert_eq!(Viewer::load(&t.file()).unwrap(), Some(v));
    let last = t.events.events.lock().unwrap().iter().rfind(|(k, ..)| k == "viewer.image").unwrap().2.clone();
    assert_eq!(last["result"], "failed");
}

/// A stop from outside takes the guest down, and what a kill or a power cut left goes with the next try.
#[test]
fn a_try_that_was_stopped_or_killed_leaves_nothing() {
    let mut t = a_try();
    let v = t.build(&t.from, "the first image", false).unwrap();
    let (ctx, stop) = Ctx::background().with_cancel();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    t.ctx = ctx;
    assert_eq!(t.build(&v.image, "never", true).unwrap_err(), "it was stopped");
    t.swept();
    // killed: its guest, its half-written file, and an image that viewer.json had no time to name
    let state = format!("{}/state", t.w.dir);
    std::fs::create_dir_all(format!("{state}/runs/r0123abcd")).unwrap();
    std::fs::write(format!("{state}/viewer.guest"), "r0123abcd").unwrap();
    for left in [".viewer-r0123abcd.part", ".viewer-0123abcd.base.qcow2", "viewer-0123456789ab.qcow2", "other.qcow2"] {
        std::fs::write(format!("{}/images/{left}", t.w.dir), "left").unwrap();
    }
    // (while nobody can tell which image is in use, none goes)
    let word = std::fs::read(t.file()).unwrap();
    std::fs::write(t.file(), "{").unwrap();
    let next = || {
        let flatten = |_: &Manifest, _: &str| Err(String::new());
        viewer::Host { engine: &t.eng, exec: &*t.w, file: &t.file(), flatten: &flatten, script: Some("cyrl") }.alone().map(drop)
    };
    next().unwrap();
    assert!(t.lines("virsh").iter().any(|l| l.ends_with("destroy limbo-r0123abcd")), "{:?}", t.lines("virsh"));
    t.swept();
    let its = sys::base(&v.image.path);
    let mut all = vec!["debian-1.qcow2", "other.qcow2", "viewer-0123456789ab.qcow2", &its];
    all.sort_unstable();
    assert_eq!(t.images(), all);
    std::fs::write(t.file(), word).unwrap();
    let alone = viewer::alone(&state).unwrap();
    assert!(next().unwrap_err().contains("is being made at the moment"));
    drop(alone);
    next().unwrap();
    assert_eq!(t.images(), ["debian-1.qcow2", "other.qcow2", &its]);
}

/// The word on the image names a file that root deletes: only one that this made.
#[test]
fn a_foreign_image_is_never_deleted() {
    let t = a_try();
    let other = format!("{}/images/debian-1.qcow2", t.w.dir);
    std::fs::write(
        t.file(),
        format!(r#"{{"format":1,"types":[],"image":{{"path":"{other}","sha256":""}},"made":"2026-01-01","base":""}}"#),
    )
    .unwrap();
    let v = Viewer::load(&t.file()).unwrap().unwrap();
    // (as one from before LIM-75)
    assert!(v.older_than(30, &gotime::Time::now()) && !v.makes_copies() && !v.reads_text() && !v.copies_documents());
    assert!(viewer::remove(&t.file()).unwrap());
    assert_eq!(t.images(), ["debian-1.qcow2"]);
    // (as one from before LIM-81)
    let pdf = r#"["application/pdf"]"#;
    std::fs::write(t.file(), format!(r#"{{"format":1,"types":{pdf},"copies":{pdf},"texts":{pdf},"image":{{"path":"/x"}}}}"#)).unwrap();
    let v = Viewer::load(&t.file()).unwrap().unwrap();
    assert!(v.makes_copies() && v.reads_text() && !v.copies_documents() && !v.is_complete());
    // one of another kind is not guessed at, and can be taken away
    for strange in ["{", r#"{"format":2,"image":{"path":"/x"}}"#, "{}"] {
        std::fs::write(t.file(), strange).unwrap();
        assert!(Viewer::load(&t.file()).is_err(), "{strange}");
        assert!(viewer::remove(&t.file()).unwrap());
    }
}

/// The guest's own files are written by its shell: nothing in them may end the text early.
#[test]
fn the_guest_gets_every_file_whole() {
    let t = a_try();
    t.build(&t.from, "x", false).unwrap();
    let script = t.w.told.lock().unwrap().remove(0).2;
    // (and is told the script of this computer's language)
    assert!(script.starts_with("own_script=cyrl\n"), "{}", &script[..200]);
    let dir = format!("{}/guest", t.w.dir);
    std::fs::create_dir_all(&dir).unwrap();
    // the part that writes the files, run here with every path inside a folder of its own
    let (from, to) = (script.find("mkdir -p /usr/lib/limbo\n").unwrap(), script.find("# The last part of build.sh").unwrap());
    let here = script[from..to].replace("mkdir -p /", &format!("mkdir -p {dir}/")).replace("cat > /", &format!("cat > {dir}/"));
    let here = here.lines().map(|l| match l.strip_prefix("chmod ") {
        Some(l) => format!("chmod {}\n", l.replacen(" /", &format!(" {dir}/"), 1)),
        None => format!("{l}\n"),
    });
    let st = std::process::Command::new("sh").arg("-ec").arg(here.collect::<String>()).status().unwrap();
    assert!(st.success());
    let source = |f: &str| std::fs::read_to_string(format!("{}/src/viewer/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    for (path, file) in [
        ("usr/lib/limbo/enter", "enter"),
        ("usr/lib/limbo/open", "open"),
        ("usr/lib/limbo/pages", "pages"),
        ("usr/lib/limbo/words", "words"),
        ("usr/lib/libreoffice/share/registry/limbo.xcd", "limbo.xcd"),
        ("etc/systemd/system/limbo-enter.service", "limbo-enter.service"),
        ("etc/systemd/network/10-limbo.network", "limbo.network"),
        ("etc/xdg/xfce4/xfconf/xfce-perchannel-xml/ristretto.xml", "ristretto.xml"),
    ] {
        assert_eq!(std::fs::read_to_string(format!("{dir}/{path}")).unwrap(), source(file), "{path}");
    }
    assert_eq!(std::fs::metadata(format!("{dir}/usr/lib/limbo/open")).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(std::process::Command::new("sh").arg("-n").arg("-c").arg(&script).status().unwrap().success());
}
