//! LIM-42: the agent socket ends a run that was started over it, and no other. Against stand-ins (no virsh, qemu-img, nft,
//! xorriso or ssh runs): the guest's command goes on until it is broken off, or until the test lets it end.

#[allow(dead_code)]
mod common;
use limbo::api::{Actions, Peer, Principal, Server};
use limbo::engine::{Ctx, Engine, FakeRunner};
use limbo::events::{Recorder, RUN_END};
use limbo::http::{Body, Request};
use limbo::manifest::Manifest;
use limbo::quarantine::Store;
use limbo::runs::{self, ExecErr, Executor, Manager, Output};
use limbo::virt::Subnets;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PAUSE: Duration = Duration::from_millis(5);

/// The command `boot` never gets its guest ready, `long` runs, `deaf` runs and does not notice that it is broken off; each
/// ends well when `over` is set.
#[derive(Default)]
struct Exec {
    running: AtomicBool,
    over: AtomicBool,
    boots: AtomicBool,
}

impl Exec {
    /// Until the test ends it: Err when it was broken off first.
    fn go_on(&self, ctx: &Ctx, deaf: bool) -> Result<(), ExecErr> {
        self.running.store(true, Ordering::SeqCst);
        while !self.over.load(Ordering::SeqCst) {
            if ctx.done() && !deaf {
                return Err(ExecErr { text: "signal: killed".into(), connection: true, not_found: false });
            }
            std::thread::sleep(PAUSE);
        }
        Ok(())
    }
}

impl Executor for Exec {
    fn wait_ready(&self, ctx: &Ctx, _: &str, _: &str, _: &str) -> Result<(), ExecErr> {
        if self.boots.load(Ordering::SeqCst) {
            self.go_on(ctx, false)?;
        }
        Ok(())
    }
    fn run(&self, ctx: &Ctx, _: &str, _: &str, _: &str, command: &str, _: Option<&[u8]>, _: i64) -> (Output, Option<ExecErr>) {
        let err = self.go_on(ctx, command.contains("deaf")).err();
        (("so far\n".into(), String::new(), 0, false), err)
    }
    fn samples(&self) -> bool {
        true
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
    exec: Arc<Exec>,
    events: Arc<Recorder>,
    runner: Arc<FakeRunner>,
    srv: Server,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host() -> Host {
    let dir = std::env::temp_dir().join(format!("limbo-lim42-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    let d = dir.to_string_lossy().into_owned();
    for sub in ["state", "profiles", "inbox"] {
        std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    let img = format!("{d}/base.qcow2");
    std::fs::write(&img, common::image()).unwrap();
    std::fs::write(format!("{d}/inbox/found.bin"), b"a sample").unwrap();
    let sha = limbo::image::hash_open(&std::fs::File::open(&img).unwrap()).unwrap();
    let profile = format!(
        r#"{{"manifest":{{"name":"template","os":"linux","disposable":true,"image":{{"path":"{img}","sha256":"{sha}"}},"network":{{"mode":"none"}},"access":{{"user":"analyst"}},"app":{{"name":"x","exec":"true"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample analyst@host"}}}},"ssh_identity":"/etc/limbo/keys/agent","max_seconds":60,"allow_sample":true}}"#
    );
    std::fs::write(format!("{d}/profiles/sealed.json"), profile).unwrap();
    let (runner, events, exec) = (Arc::new(FakeRunner::default()), Arc::new(Recorder::default()), Arc::new(Exec::default()));
    let state = format!("{d}/state");
    let mut eng = Engine::new(runner.clone(), events.clone(), &state);
    eng.subnets = Some(Subnets { path: format!("{state}/subnets.json"), in_use: Some(Vec::new) });
    let mut m = Manager::new(&format!("{d}/profiles"), &state, Arc::new(eng), exec.clone(), events.clone());
    m.build_seed = Box::new(|_, _, _, _| Ok(()));
    m.sample_dir = format!("{d}/inbox");
    let srv = Server {
        store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
        actions: Arc::new(NoActions),
        events: events.clone(),
        runs: Some(runs::into_arc(m)),
        instances: None,
        licenses: None,
        settings: None,
        exchange: None,
        views: None,
        kvm: || false,
    };
    Host { dir: d, exec, events, runner, srv }
}

impl Host {
    fn ask(&self, p: Principal, method: &str, path: &str, body: &str) -> (u16, String) {
        let req = Request { method: method.into(), raw_path: path.into(), body: body.as_bytes().to_vec(), body_too_large: false, cap: 0 };
        let r = self.srv.handle(p, Peer::default(), &req);
        let Body::Bytes(b) = &r.body else { panic!("a file for {path}") };
        (r.status, String::from_utf8_lossy(b).trim().to_string())
    }

    /// A run started on P's socket, once its guest does something.
    fn start(&self, p: Principal, path: &str, body: &str) -> String {
        self.exec.running.store(false, Ordering::SeqCst);
        let (st, b) = self.ask(p, "POST", path, body);
        assert_eq!(st, 202, "{b}");
        self.until("the guest is up", || self.exec.running.load(Ordering::SeqCst));
        b.split('"').nth(3).unwrap().to_string()
    }

    fn until(&self, what: &str, ok: impl Fn() -> bool) {
        let t = Instant::now();
        while !ok() {
            assert!(t.elapsed() < Duration::from_secs(20), "{what}: timed out");
            std::thread::sleep(PAUSE);
        }
    }

    fn stop(&self, id: &str) -> (u16, String) {
        self.ask(Principal::Agent, "POST", &format!("/v1/runs/{id}/stop"), "")
    }

    /// The run's result as the agent socket shows it, once it is over.
    fn result(&self, id: &str) -> String {
        let get = || self.ask(Principal::Agent, "GET", &format!("/v1/runs/{id}"), "").1;
        self.until("the run is over", || !get().contains(r#""status":"running""#));
        get()
    }

    /// The codes with which the runs ended, by the log.
    fn ends(&self) -> Vec<String> {
        let ev = self.events.events.lock().unwrap();
        ev.iter().filter(|(k, ..)| k == RUN_END).map(|(_, _, d)| d.get("code").cloned().unwrap_or_default()).collect()
    }
}

const LONG: &str = r#"{"profile":"sealed","command":"long","timeout_seconds":60}"#;
const YES: &str = r#"{"stopped":true}"#;
const NO: &str = r#"{"stopped":false}"#;

/// LIM-62: a run whose guest could not be stopped is told as such, and the guest's record stays: it is taken down by it, by hand or when
/// the daemon starts next.
#[test]
fn a_run_whose_guest_may_still_run_keeps_its_record() {
    let h = host();
    let id = h.start(Principal::Agent, "/v1/runs", LONG);
    let record = format!("{}/state/{id}.manifest.json", h.dir);
    *h.runner.running.lock().unwrap() = format!("limbo-{id}\n");
    let fails = ("virsh -c qemu:///system destroy".into(), "error: failed to connect to the hypervisor".into());
    h.runner.fail.lock().unwrap().extend([fails]);
    h.exec.over.store(true, Ordering::SeqCst);
    let said = h.result(&id);
    assert!(said.contains(runs::CODE_TEARDOWN_FAILED) && std::path::Path::new(&record).exists(), "{said}");
    let calls = h.runner.calls.lock().unwrap();
    assert!(!calls.iter().any(|(name, a, _)| name == "nft" && a[0] == "delete" || a.iter().any(|x| x == "undefine")), "{calls:#?}");
}

#[test]
fn the_agent_stops_its_run_and_the_guest_goes() {
    let h = host();
    let id = h.start(Principal::Agent, "/v1/runs", LONG);
    assert_eq!(h.stop(&id), (200, YES.into()));
    let r = h.result(&id);
    assert!(r.contains(r#""status":"failed""#) && r.contains(r#""code":"stopped""#), "{r}");
    assert!(r.contains("so far") && !r.contains("exit_code"), "what it had printed is there, and no verdict: {r}");
    assert!(r.contains(r#""error":"stopped: the run was stopped by the program that started it. Start it again"#), "{r}");
    let gone = ["destroy".to_string(), format!("limbo-{id}")];
    let calls = h.runner.calls.lock().unwrap().clone();
    assert!(calls.iter().any(|(_, args, _)| args.ends_with(&gone)), "the guest is destroyed: {calls:?}");
    assert_eq!(h.ends(), ["stopped"]);
    // once more, or after a run that ended by itself, there is nothing to stop
    assert_eq!(h.stop(&id), (200, NO.into()));
    h.exec.over.store(true, Ordering::SeqCst);
    let id = h.start(Principal::Agent, "/v1/runs", LONG);
    assert!(h.result(&id).contains(r#""status":"done""#));
    assert_eq!(h.stop(&id), (200, NO.into()));
    assert_eq!(h.ends(), ["stopped", ""]);
}

#[test]
fn a_guest_that_still_starts_is_stopped_too() {
    let h = host();
    h.exec.boots.store(true, Ordering::SeqCst);
    let id = h.start(Principal::Agent, "/v1/runs", LONG);
    assert_eq!(h.stop(&id), (200, YES.into()));
    assert!(h.result(&id).contains(r#""code":"stopped""#));
}

#[test]
fn a_command_that_was_over_first_keeps_its_result() {
    let h = host();
    let id = h.start(Principal::Agent, "/v1/runs", &LONG.replace("long", "deaf"));
    assert_eq!(h.stop(&id), (200, YES.into()));
    h.exec.over.store(true, Ordering::SeqCst);
    let r = h.result(&id);
    assert!(r.contains(r#""status":"done""#) && r.contains(r#""exit_code":0"#) && !r.contains("stopped"), "{r}");
}

#[test]
fn no_other_run_and_no_other_socket() {
    let h = host();
    let sample = r#"{"profile":"sealed","command":"long","sample":"found.bin","timeout_seconds":60}"#;
    let roots = h.start(Principal::Admin, "/v1/sample-runs", sample);
    let mine = h.start(Principal::Agent, "/v1/runs", LONG);
    // root's sample run is answered like a run that never was, and goes on
    let (st, b) = h.stop(&roots);
    assert!(st == 404 && b.contains(r#""code":"run_unknown""#), "{st} {b}");
    assert_eq!(h.stop("r00000000"), (st, b));
    // the route is on the agent's socket alone, and only as a POST
    for p in [Principal::Admin, Principal::Control, Principal::User] {
        assert_eq!(h.ask(p, "POST", &format!("/v1/runs/{mine}/stop"), "").0, 404, "{p:?}");
    }
    assert_eq!(h.ask(Principal::Agent, "GET", &format!("/v1/runs/{mine}/stop"), "").0, 405);
    std::thread::sleep(PAUSE * 10);
    for id in [&roots, &mine] {
        assert!(h.ask(Principal::Agent, "GET", &format!("/v1/runs/{id}"), "").1.contains(r#""status":"running""#), "{id}");
    }
    // another run of the agent's is not touched by the first one's stop
    assert_eq!(h.stop(&mine), (200, YES.into()));
    h.result(&mine);
    assert!(h.ask(Principal::Agent, "GET", &format!("/v1/runs/{roots}"), "").1.contains(r#""status":"running""#));
    h.exec.over.store(true, Ordering::SeqCst);
    assert!(h.result(&roots).contains(r#""status":"done""#));
}
