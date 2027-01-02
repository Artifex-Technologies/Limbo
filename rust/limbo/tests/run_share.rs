//! LIM-28: a validation run may name a host folder to share read-only into its guest when its profile lists it (or a
//! folder inside one) in `share_dirs`, which only root writes; every part of the folder's path must be root's alone and
//! no link. Against stand-ins (no virsh, qemu-img, nft, xorriso or ssh runs): what the engine wrote (the domain XML), the
//! seed, the command the guest was given and the log. The host's folders are a made-up tree (`tree`), so the rule is
//! checked the same way on any computer (a CI runner's / or /usr may be writable by others); the real lstat is checked
//! on files of the test's own.

#[allow(dead_code)]
mod common;
use limbo::api::{Actions, Peer, Principal, Server};
use limbo::engine::{Ctx, Engine, FakeRunner};
use limbo::events::Recorder;
use limbo::http::{Body, Request};
use limbo::manifest::Manifest;
use limbo::quarantine::Store;
use limbo::runs::{self, ExecErr, Executor, Manager, Output, PathStat};
use limbo::virt::Subnets;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Answers every run at once; keeps each command, and the guest's domain XML as the engine wrote it for that run.
#[derive(Default)]
struct Exec {
    state: String,
    seen: Mutex<Vec<(String, String)>>,
}

impl Executor for Exec {
    fn wait_ready(&self, _: &Ctx, _: &str, _: &str, _: &str) -> Result<(), ExecErr> {
        Ok(())
    }
    fn run(&self, _: &Ctx, ip: &str, _: &str, _: &str, command: &str, _: Option<&[u8]>, _: i64) -> (Output, Option<ExecErr>) {
        // the guest's XML while it is up (the run's state files go with it)
        let dom = std::fs::read_dir(&self.state)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().ends_with(".domain.xml"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .unwrap_or_default();
        self.seen.lock().unwrap().push((command.to_string(), dom));
        ((format!("ran on {ip}\n"), String::new(), 0, false), None)
    }
}

/// The made-up host folders: /srv, /srv/repos and /srv/repos/foo root's 0755, /srv/tmp root's and sticky 1777 (with ok,
/// root's, inside), /srv/link a link, /srv/user someone else's, /srv/open root's but writable by everyone, /srv/file a
/// file. Anything else is not there.
fn tree(p: &str) -> Option<PathStat> {
    let dir = |uid: u32, mode: u32| Some(PathStat { link: false, dir: true, uid, mode: 0o40000 | mode });
    match p {
        "/" | "/srv" | "/srv/repos" | "/srv/repos/foo" | "/srv/tmp/ok" => dir(0, 0o755),
        "/srv/tmp" => dir(0, 0o1777),
        "/srv/user" => dir(1000, 0o755),
        "/srv/open" => dir(0, 0o777),
        "/srv/link" => Some(PathStat { link: true, dir: false, uid: 0, mode: 0o120777 }),
        "/srv/file" => Some(PathStat { link: false, dir: false, uid: 0, mode: 0o100644 }),
        _ => None,
    }
}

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

struct Host {
    dir: String,
    m: Arc<Manager>,
    exec: Arc<Exec>,
    events: Arc<Recorder>,
    runner: Arc<FakeRunner>,
    seeds: Arc<Mutex<Vec<String>>>,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host() -> Host {
    let dir = std::env::temp_dir().join(format!("limbo-lim28-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    let d = dir.to_string_lossy().into_owned();
    for sub in ["state", "profiles", "images"] {
        std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    let img = format!("{d}/images/base.qcow2");
    std::fs::write(&img, common::image()).unwrap();
    let sha = limbo::image::hash_open(&std::fs::File::open(&img).unwrap()).unwrap();
    let profile = |name: &str, manifest_extra: &str, extra: &str| {
        let body = format!(
            r#"{{"manifest":{{"name":"template","os":"linux","disposable":true,"image":{{"path":"{img}","sha256":"{sha}"}},"network":{{"mode":"none"}},"access":{{"user":"analyst"}},"app":{{"name":"x","exec":"true"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample analyst@host"}}{manifest_extra}}},"ssh_identity":"/etc/limbo/keys/agent","max_seconds":60{extra}}}"#
        );
        std::fs::write(format!("{d}/profiles/{name}.json"), body).unwrap();
    };
    profile("repos", "", r#","allow_bundle":true,"share_dirs":["/srv/repos","/srv/tmp","/srv/link","/srv/user","/srv/open","/srv/file"]"#);
    profile("plain", "", "");
    profile("sealed", "", r#","allow_sample":true,"share_dirs":["/srv/repos"]"#);
    profile("relative", "", r#","share_dirs":["srv/repos"]"#);
    profile("root", "", r#","share_dirs":["/"]"#);
    profile("unclean", "", r#","share_dirs":["/srv/repos/"]"#);
    profile("both", r#","exchange_dir":"/srv/x""#, r#","share_dirs":["/srv/repos"]"#);
    profile("nothing-stays", r#","one_time_key":true"#, r#","share_dirs":["/srv/repos"]"#);

    let runner = Arc::new(FakeRunner::default());
    let events = Arc::new(Recorder::default());
    let state = format!("{d}/state");
    let mut eng = Engine::new(runner.clone(), events.clone(), &state);
    eng.subnets = Some(Subnets { path: format!("{state}/subnets.json"), in_use: Some(Vec::new) });
    let exec = Arc::new(Exec { state: state.clone(), ..Exec::default() });
    let mut m = Manager::new(&format!("{d}/profiles"), &state, Arc::new(eng), exec.clone(), events.clone());
    let seeds = Arc::new(Mutex::new(vec![]));
    let s2 = seeds.clone();
    m.build_seed = Box::new(move |_, mf, _, _| {
        s2.lock().unwrap().push(runs::run_seed(mf).map_err(limbo::engine::EngineErr::Other)?.user_data);
        Ok(())
    });
    m.sample_dir = format!("{d}/images");
    m.share_stat = tree;
    Host { dir: d, m: runs::into_arc(m), exec, events, runner, seeds }
}

impl Host {
    fn wait(&self, id: &str) -> runs::RunResult {
        let t = Instant::now();
        loop {
            let r = self.m.get(id).unwrap();
            if r.status != "running" {
                return r;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "run {id} did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn starts(&self) -> Vec<limbo::Detail> {
        self.events.events.lock().unwrap().iter().filter(|(k, ..)| k == limbo::events::RUN_START).map(|(_, _, d)| d.clone()).collect()
    }
}

#[test]
fn a_listed_folder_is_shared_read_only() {
    let h = host();
    // a listed folder, one inside a listed folder, and one inside a sticky folder of root's (as /tmp is)
    for share in ["/srv/repos", "/srv/repos/foo", "/srv/tmp/ok"] {
        h.exec.seen.lock().unwrap().clear();
        h.seeds.lock().unwrap().clear();
        let id = h.m.start_agent("repos", "ls \"$LIMBO_SHARE_DIR\"", None, share, 30).unwrap();
        let r = h.wait(&id);
        assert_eq!((r.status.as_str(), r.code.as_str()), ("done", ""), "{share}: {r:?}");
        let (command, dom) = h.exec.seen.lock().unwrap()[0].clone();
        // libvirt gets the folder as the guest's read-only virtiofs share, as an instance's read-only shared folder
        let fs = dom.split("<filesystem").nth(1).unwrap_or_else(|| panic!("{share}: no shared folder in {dom}"));
        let fs = fs.split("</filesystem>").next().unwrap();
        assert!(fs.contains(&format!("<source dir=\"{share}\"")) && fs.contains("<target dir=\"limbo-exchange\""), "{fs}");
        assert!(fs.contains("<readonly"), "{share}: not read-only: {fs}");
        assert!(dom.contains("<access mode=\"shared\""), "virtiofs needs shared memory: {dom}");
        // the guest mounts it read-only before the command, which runs only when it is there
        let seed = h.seeds.lock().unwrap()[0].clone();
        assert!(
            seed.ends_with(
                "mounts:\n  - [\"limbo-exchange\", \"/mnt/limbo-share\", \"virtiofs\", \"ro,nosuid,nodev,nofail\", \"0\", \"0\"]\n"
            ),
            "{seed}"
        );
        assert!(
            command.starts_with("{ grep -q ' /mnt/limbo-share virtiofs ro,' /proc/mounts || { echo")
                && command.ends_with("exit 125; }; } && export LIMBO_SHARE_DIR=/mnt/limbo-share && ls \"$LIMBO_SHARE_DIR\""),
            "{command}"
        );
        let start = h.starts().pop().unwrap();
        assert_eq!(start.get("share_dir").map(String::as_str), Some(share), "the log names the folder");
    }

    // with a bundle too: the bundle's own unpacking comes after the check
    let id = h.m.start_agent("repos", "true", Some(b"main.py\0".to_vec()), "/srv/repos", 30).unwrap();
    h.wait(&id);
    let command = h.exec.seen.lock().unwrap().last().unwrap().0.clone();
    assert!(command.contains("&& export LIMBO_SHARE_DIR=/mnt/limbo-share && rm -rf \"$HOME/agent\""), "{command}");

    // a run without one: no shared folder, no mount, the command as given, nothing in the log
    h.exec.seen.lock().unwrap().clear();
    h.seeds.lock().unwrap().clear();
    let id = h.m.start_agent("plain", "true", None, "", 30).unwrap();
    h.wait(&id);
    let (command, dom) = h.exec.seen.lock().unwrap()[0].clone();
    assert_eq!(command, "true");
    assert!(!dom.contains("<filesystem") && !h.seeds.lock().unwrap()[0].contains("mounts:"));
    assert!(!h.starts().pop().unwrap().contains_key("share_dir"));
}

#[test]
fn only_root_listed_folders_whose_paths_only_root_controls() {
    let h = host();
    h.runner.calls.lock().unwrap().clear();
    let refused = |profile: &str, share: &str| h.m.start_agent(profile, "true", None, share, 30).unwrap_err();
    // not on the list: an agent cannot add a folder
    for (profile, share) in [("repos", "/etc"), ("repos", "/srv/repository"), ("repos", "/srv"), ("plain", "/srv/repos")] {
        let e = refused(profile, share);
        assert_eq!(e.code, "bad_request", "{share}");
        assert!(e.message.ends_with("doesn't list that folder in share_dirs") && e.remedy.contains("share_dirs"), "{share}: {e:?}");
    }
    // not an absolute, clean path
    let long = format!("/srv/repos/{}", "a".repeat(1100));
    for share in ["srv/repos", "/srv/repos/", "/srv/repos/../../etc", "/srv//repos", "/srv/./repos", "/srv/repos\n", &long] {
        let e = refused("repos", share);
        assert_eq!((e.code.as_str(), e.message.as_str()), ("bad_request", "share_dir must be an absolute, clean path"), "{share:?}");
    }
    let e = refused("repos", "/srv/repos/missing");
    assert_eq!((e.code.as_str(), e.message.as_str()), ("bad_request", "share_dir doesn't exist"));
    // a link, a file, someone else's folder, one anybody may change: anywhere in the path
    for (share, why) in [
        ("/srv/link", "is a link"),
        ("/srv/link/x", "is a link"),
        ("/srv/file", "isn't a folder"),
        ("/srv/user", "doesn't belong to root"),
        ("/srv/user/x", "doesn't belong to root"),
        ("/srv/open", "can be changed by other accounts"),
    ] {
        let e = refused("repos", share);
        assert_eq!(e.code, "profile_invalid", "{share}");
        assert_eq!(e.message, format!("couldn't share share_dir: it, or a folder above it, {why}"), "{share}");
    }
    // a profile whose list is broken is refused whole, as its other errors are
    for profile in ["relative", "root", "unclean", "both", "nothing-stays"] {
        let e = refused(profile, "/srv/repos");
        assert_eq!(e.code, "profile_invalid", "{profile}: {e:?}");
    }
    // a sample profile that lists folders is no sealed one
    std::fs::write(format!("{}/images/s.bin", h.dir), b"MZ").unwrap();
    let e = h.m.start_sample("sealed", "file sample", "s.bin", 30, false).unwrap_err();
    assert!(e.remedy.contains("no shared folder"), "{e:?}");
    // nor is a pipe in the inbox waited for (LIM-61)
    rustix::fs::mknodat(rustix::fs::CWD, format!("{}/images/pipe", h.dir), rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
    let (m, (tx, rx)) = (h.m.clone(), std::sync::mpsc::channel());
    std::thread::spawn(move || tx.send(m.start_sample("sealed", "file sample", "pipe", 30, false).unwrap_err().message));
    assert_eq!(rx.recv_timeout(Duration::from_secs(20)).unwrap(), "the sample isn't a regular file");
    // nothing reached the stand-ins, and no run started
    assert!(h.runner.calls.lock().unwrap().is_empty());
    assert!(h.starts().is_empty());
}

/// The daemon's own lstat: never through a link, with the owner and mode as the file system has them.
#[test]
fn the_real_lstat_reads_links_as_links() {
    let d = std::env::temp_dir().join(format!("limbo-lim28-lstat-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    std::fs::create_dir_all(d.join("dir")).unwrap();
    std::os::unix::fs::symlink(d.join("dir"), d.join("link")).unwrap();
    std::fs::write(d.join("file"), b"x").unwrap();
    let p = |n: &str| d.join(n).to_string_lossy().into_owned();
    let me = rustix::process::getuid().as_raw();
    let dir = runs::lstat(&p("dir")).unwrap();
    assert!(dir.dir && !dir.link && dir.uid == me && dir.mode & 0o170000 == 0o040000, "{dir:?}");
    let link = runs::lstat(&p("link")).unwrap();
    assert!(link.link && !link.dir, "{link:?}");
    let file = runs::lstat(&p("file")).unwrap();
    assert!(!file.dir && !file.link, "{file:?}");
    assert!(runs::lstat(&p("missing")).is_none());
    let _ = std::fs::remove_dir_all(&d);
}

/// Over agent.sock: the request's `share_dir`, and the profiles' lists in limbo_profiles' answer.
#[test]
fn the_agent_socket_takes_share_dir() {
    let h = host();
    let srv = Server {
        store: Arc::new(Store::open(&format!("{}/q", h.dir)).unwrap()),
        actions: Arc::new(NoActions),
        events: h.events.clone(),
        runs: Some(h.m.clone()),
        instances: None,
        licenses: None,
        settings: None,
        exchange: None,
        views: None,
        kvm: || false,
    };
    let ask = |method: &str, path: &str, body: &str| {
        let req = Request { method: method.into(), raw_path: path.into(), body: body.as_bytes().to_vec(), body_too_large: false, cap: 0 };
        let r = srv.handle(Principal::Agent, Peer::default(), &req);
        let b = match &r.body {
            Body::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            Body::File(..) => String::new(),
        };
        (r.status, b)
    };
    let (st, b) = ask("GET", "/v1/profiles", "");
    assert_eq!(st, 200);
    assert!(
        b.contains(
            r#""name":"repos","network":"none","sudo":false,"passthrough":false,"max_seconds":60,"share_dirs":["/srv/repos","/srv/tmp","#
        ),
        "{b}"
    );
    assert!(b.contains(r#""name":"plain","network":"none","sudo":false,"passthrough":false,"max_seconds":60}"#), "{b}");
    let (st, b) = ask("POST", "/v1/runs", r#"{"profile":"repos","command":"true","share_dir":"/srv/repos/foo"}"#);
    assert_eq!(st, 202, "{b}");
    let id = b.split('"').nth(3).unwrap().to_string();
    h.wait(&id);
    assert_eq!(h.starts().pop().unwrap().get("share_dir").map(String::as_str), Some("/srv/repos/foo"));
    let (st, b) = ask("POST", "/v1/runs", r#"{"profile":"repos","command":"true","share_dir":"/etc"}"#);
    assert_eq!(st, 400, "{b}");
    assert!(b.contains(r#""code":"bad_request""#) && b.contains("doesn't list"), "{b}");
}
