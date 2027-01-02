//! LIM-37 (my decision, 2026-12-02): a member of limbo-users may start a registered instance without the password when it
//! starts with no network at all; a start with network, devices or a shared folder the guest can write to still asks.
//! The engine runs against stand-ins (no virsh, qemu-img or nft is run): what it would have done is checked from the commands
//! it gave them, the rules it fed nft and the network and domain XML it wrote.

#[allow(dead_code)]
mod common;
use limbo::api::{Actions, Peer, Principal, Server, SettingsStore};
use limbo::engine::{Engine, FakeRunner};
use limbo::events::Recorder;
use limbo::http::{Body, Request, Response};
use limbo::manifest::{self, Manifest};
use limbo::quarantine::Store;
use limbo::settings::Settings;
use limbo::virt::Subnets;
use limbo::{instances, Detail};
use std::sync::Arc;

struct NoActions;

impl Actions for NoActions {
    fn guest(&self, _: &str) -> Result<Manifest, String> {
        Err("no guest".into())
    }
    fn defined(&self, _: &Manifest) -> bool {
        false
    }
    fn hold(&self, _: &Manifest, _: &str) -> Result<(), String> {
        Err("no hold".into())
    }
    fn release(&self, _: &Manifest) -> Result<(), String> {
        Err("no release".into())
    }
    fn down(&self, _: &Manifest) -> Result<(), String> {
        Err("no down".into())
    }
}

/// The password switch, on.
struct SwitchOn;

impl SettingsStore for SwitchOn {
    fn load(&self) -> (Settings, Option<String>) {
        (Settings { ask_password: true, ..Default::default() }, None)
    }
    fn save(&self, _: Settings) -> std::io::Result<()> {
        Ok(())
    }
}

struct Host {
    dir: String,
    runner: Arc<FakeRunner>,
    events: Arc<Recorder>,
    srv: Server,
}

impl Host {
    fn new() -> Host {
        let dir = std::env::temp_dir().join(format!("limbo-lim37-{}-{}", std::process::id(), limbo::sys::rand_hex(6)));
        let d = dir.to_string_lossy().into_owned();
        for sub in ["state", "instances", "images", "exchange"] {
            std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
        }
        std::fs::write(format!("{d}/images/base.qcow2"), common::image()).unwrap();
        let runner = Arc::new(FakeRunner::default());
        let events = Arc::new(Recorder::default());
        let state = format!("{d}/state");
        let mut eng = Engine::new(runner.clone(), events.clone(), &state);
        eng.subnets = Some(Subnets { path: format!("{state}/subnets.json"), in_use: Some(Vec::new) });
        eng.exchange_root = format!("{d}/exchange");
        let eng = Arc::new(eng);
        let mut inst = instances::Service::new(&format!("{d}/instances"), &state, &d, &format!("{d}/exchange"), eng);
        inst.events = Some(events.clone());
        let srv = Server {
            store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
            actions: Arc::new(NoActions),
            events: events.clone(),
            runs: None,
            instances: Some(Arc::new(inst)),
            licenses: None,
            settings: Some(Arc::new(SwitchOn)),
            exchange: None,
            views: None,
            kvm: || false,
        };
        Host { dir: d, runner, events, srv }
    }

    fn manifest(&self, name: &str, extra: &str) -> String {
        let f = std::fs::File::open(format!("{}/images/base.qcow2", self.dir)).unwrap();
        let sha = limbo::image::hash_open(&f).unwrap();
        format!(
            r#"{{"name":"{name}","os":"linux","image":{{"path":"{}/images/base.qcow2","sha256":"{sha}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}{extra}}}"#,
            self.dir
        )
    }

    fn ask(&self, p: Principal, method: &str, path: &str, body: &str) -> (u16, String) {
        let req = Request { method: method.into(), raw_path: path.into(), body: body.as_bytes().to_vec(), body_too_large: false, cap: 0 };
        let peer = Peer { uid: Some(rustix::process::getuid().as_raw()), pid: 1 };
        let r: Response = self.srv.handle(p, peer, &req);
        let body = match &r.body {
            Body::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            Body::File(..) => "<file>".into(),
        };
        (r.status, body)
    }

    fn register(&self, name: &str, extra: &str) {
        let body = format!(r#"{{"manifest":{},"owner":""}}"#, self.manifest(name, extra));
        let (st, b) = self.ask(Principal::Admin, "POST", "/v1/instances", &body);
        assert_eq!(st, 200, "{b}");
    }

    /// The commands given to the stand-ins since the last call, one line each, with what nft was fed.
    fn take_calls(&self) -> Vec<(String, String)> {
        let mut c = self.runner.calls.lock().unwrap();
        let out = c.iter().map(|(n, a, stdin)| (format!("{n} {}", a.join(" ")), stdin.clone())).collect();
        c.clear();
        out
    }

    fn requests(&self) -> Vec<(String, Detail)> {
        let evs = self.events.events.lock().unwrap();
        evs.iter().filter(|(k, ..)| k == instances::EVENT_REQUEST).map(|(_, g, d)| (g.clone(), d.clone())).collect()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_registered_guest_starts_without_network_and_without_the_password() {
    let h = Host::new();
    h.register("lab", r#","network":{"mode":"internet-only"}"#);
    h.take_calls();

    // a start with network still needs the password, with or without a body
    for body in ["", "{}"] {
        let (st, b) = h.ask(Principal::User, "POST", "/v1/instances/lab/start", body);
        assert_eq!(st, 403, "{b}");
        assert!(b.contains(r#""code":"password_required""#), "{b}");
    }
    // a start that asks for any other network, or adds anything, is refused as a bad request
    for body in [r#"{"network":"internet-only"}"#, r#"{"network":"none","cpus":4}"#, r#"{"network":{"mode":"none"}}"#] {
        let (st, b) = h.ask(Principal::User, "POST", "/v1/instances/lab/start", body);
        assert_eq!(st, 400, "{body}: {b}");
        assert!(b.contains(r#""code":"bad_request""#), "{body}: {b}");
    }
    assert!(h.take_calls().is_empty(), "nothing reached the stand-ins");
    assert!(h.requests().is_empty(), "nothing was asked of the engine");

    // without network: started, as the guest's own network mode none, whatever its manifest says
    let (st, b) = h.ask(Principal::User, "POST", "/v1/instances/lab/start", r#"{"network":"none"}"#);
    assert_eq!(st, 200, "{b}");
    let calls = h.take_calls();
    let lines: Vec<&str> = calls.iter().map(|(l, _)| l.as_str()).collect();
    for want in ["virsh -c qemu:///system net-start limbo-lab", "nft -f -", "virsh -c qemu:///system start limbo-lab"] {
        assert!(lines.contains(&want), "{want} not in {lines:?}");
    }
    // the rules nft was fed: mode none's table, nothing forwarded from the guest, no DNS to the host
    let rules = &calls.iter().find(|(l, _)| l == "nft -f -").unwrap().1;
    let fwd = rules.split("chain forward {").nth(1).unwrap();
    assert!(!fwd.lines().any(|l| l.contains("iifname \"lb-lab\"") && l.trim_end().ends_with(" accept")), "{rules}");
    assert!(fwd.contains("iifname \"lb-lab\" goto blocked"), "{rules}");
    assert!(!rules.contains("dport 53 accept"), "{rules}");
    // libvirt's network has no forward (isolated), and the started copy says none
    let state = format!("{}/state", h.dir);
    let net = std::fs::read_to_string(format!("{state}/lab.network.xml")).unwrap();
    assert!(net.contains("<bridge name=\"lb-lab\"") && !net.contains("<forward"), "{net}");
    let dom = std::fs::read_to_string(format!("{state}/lab.domain.xml")).unwrap();
    assert!(dom.contains("<source network=\"limbo-lab\"") && !dom.contains("<filesystem"), "{dom}");
    let started = manifest::load(&format!("{state}/lab.manifest.json")).unwrap();
    assert_eq!(started.network.mode, "none");
    // the instance's own settings are untouched: its next start has its network again
    assert!(std::fs::metadata(format!("{state}/instances/lab.json")).is_err(), "no override was written");
    // who started what without network, in the log
    let uid = rustix::process::getuid().as_raw();
    let req = h.requests();
    assert_eq!(req.len(), 1, "{req:?}");
    let (guest, d) = &req[0];
    assert_eq!(guest, "lab");
    let get = |k: &str| d.get(k).cloned().unwrap_or_default();
    assert_eq!(
        [get("action"), get("network"), get("password"), get("user"), get("principal"), get("peer")],
        [
            "start".to_string(),
            "none".into(),
            "not asked: no network".into(),
            limbo::osuser::user_name(uid).unwrap_or_default(),
            "user".into(),
            format!("uid={uid}"),
        ]
    );

    // while it runs, its row says it runs without network until the next start
    *h.runner.running.lock().unwrap() = "limbo-lab\n".into();
    let (st, b) = h.ask(Principal::User, "GET", "/v1/instances/lab", "");
    assert_eq!(st, 200, "{b}");
    assert!(b.contains(r#""network":"internet-only","allow":[],"started_network":"none","#), "{b}");
    // and a second start is refused as running, before anything is run
    let (st, b) = h.ask(Principal::User, "POST", "/v1/instances/lab/start", r#"{"network":"none"}"#);
    assert_eq!(st, 409, "{b}");
}

#[test]
fn devices_and_a_writable_shared_folder_still_need_the_password() {
    let h = Host::new();
    // `limbo instance add` takes no disposable guest, and only a disposable one gets devices; a record root wrote by hand
    // into the instances folder is read as it is
    std::fs::write(
        format!("{}/instances/usb.json", h.dir),
        format!(r#"{{"manifest":{},"owner":""}}"#, h.manifest("usb", r#","disposable":true,"devices":{"usb":["1234:5678"]}"#)),
    )
    .unwrap();
    let outbox = format!("{}/exchange/outbox", h.dir);
    h.register("outbox", &format!(r#","exchange_dir":"{outbox}","exchange_writable":true"#));
    h.take_calls();
    for (name, why) in [("usb", "uses devices of your computer (USB or PCI)"), ("outbox", "has a shared folder that it can write to")] {
        let (st, b) = h.ask(Principal::User, "POST", &format!("/v1/instances/{name}/start"), r#"{"network":"none"}"#);
        assert_eq!(st, 403, "{name}: {b}");
        assert!(b.contains(r#""code":"password_required""#) && b.contains(why), "{name}: {b}");
    }
    assert!(h.take_calls().is_empty(), "nothing reached the stand-ins");
    assert!(h.requests().is_empty());

    // a shared folder the guest only reads does not: it starts without network, the folder read-only
    let ro = format!("{}/images", h.dir);
    h.register("reader", &format!(r#","exchange_dir":"{ro}""#));
    let (st, b) = h.ask(Principal::User, "POST", "/v1/instances/reader/start", r#"{"network":"none"}"#);
    assert_eq!(st, 200, "{b}");
    let dom = std::fs::read_to_string(format!("{}/state/reader.domain.xml", h.dir)).unwrap();
    let fs = dom.split("<filesystem").nth(1).unwrap().split("</filesystem>").next().unwrap();
    assert!(fs.contains("<readonly/>") || fs.contains("<readonly></readonly>"), "{fs}");

    // root asks no password for anything: the same start is root's to make, without network, and logged without
    // the waiver
    let (st, b) = h.ask(Principal::Admin, "POST", "/v1/instances/outbox/start", r#"{"network":"none"}"#);
    assert_ne!(st, 403, "{b}");
    let req = h.requests();
    let (_, d) = req.iter().find(|(g, _)| g == "outbox").unwrap();
    assert_eq!(d.get("network").map(String::as_str), Some("none"));
    assert!(d.get("password").is_none() && d.get("principal").map(String::as_str) == Some("admin"), "{d:?}");
}

/// `limbo instance start NAME --no-network` sends the start without network; the flag goes with start only.
#[test]
fn the_cli_asks_for_a_start_without_network() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("limbo-lim37-cli-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("user.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        // the head, then as many bytes as Content-Length says
        loop {
            let n = c.read(&mut buf).unwrap();
            req.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&req).into_owned();
            if let Some(end) = text.find("\r\n\r\n") {
                let len = text.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |v| v.trim().parse::<usize>().unwrap());
                if req.len() >= end + 4 + len || n == 0 {
                    break;
                }
            }
        }
        let body = r#"{"name":"lab","kind":"instance","os":"linux","state":"running","cpus":2,"memory_mb":4096,"network":"internet-only","started_network":"none","disk":{"own_bytes":0,"base_bytes":0},"owner":""}"#;
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        c.write_all(answer.as_bytes()).unwrap();
        String::from_utf8_lossy(&req).into_owned()
    });
    let env = |_: &str| String::new();
    let (mut stdin, mut out, mut err) = (std::io::empty(), Vec::new(), Vec::new());
    let mut io =
        limbo::cli::commands::Io { env: &env, euid: 1000, stdin: &mut stdin, stdin_is_char_device: false, out: &mut out, err: &mut err };
    let args: Vec<String> = ["--socket", sock.to_str().unwrap(), "start", "lab", "--no-network"].iter().map(|s| s.to_string()).collect();
    assert!(limbo::cli::commands::run("instance", &args, &mut io).unwrap().is_ok());
    let req = server.join().unwrap();
    assert!(req.starts_with("POST /v1/instances/lab/start HTTP/1.1\r\n"), "{req}");
    assert!(req.ends_with("\r\n\r\n{\"network\":\"none\"}"), "{req}");
    let shown = String::from_utf8(out).unwrap();
    assert!(shown.contains("none now (internet-only from the next start)"), "{shown}");

    for sub in ["stop", "set"] {
        let args: Vec<String> = ["--socket", sock.to_str().unwrap(), sub, "lab", "--no-network"].iter().map(|s| s.to_string()).collect();
        let (mut stdin, mut out, mut err) = (std::io::empty(), Vec::new(), Vec::new());
        let mut io = limbo::cli::commands::Io {
            env: &env,
            euid: 1000,
            stdin: &mut stdin,
            stdin_is_char_device: false,
            out: &mut out,
            err: &mut err,
        };
        match limbo::cli::commands::run("instance", &args, &mut io).unwrap() {
            Err(limbo::cli::commands::Fail::Msg(m)) => assert_eq!(m, "--no-network only works with start", "{sub}"),
            _ => panic!("{sub}: --no-network was taken"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
