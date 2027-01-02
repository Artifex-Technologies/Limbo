//! LIM-57: a sample run's traffic is kept as a pcap file, with its hash in the log and a largest size, and `limbo analyze
//! --pcap` copies it out. Against stand-ins (no virsh, nft or ssh runs): the packets come through a socket pair where the
//! daemon would listen on the guest's bridge; tests/sinkhole_netns.rs listens on a real one.

#[allow(dead_code)]
mod common;
use limbo::cli::analyze;
use limbo::cli::commands::{Fail, Io};
use limbo::engine::{Ctx, Engine, FakeRunner};
use limbo::events::Recorder;
use limbo::runs::{self, ExecErr, Executor, Manager, Output, RunResult};
use limbo::virt::Subnets;
use limbo::{netcap, sys};
use sha2::Digest;
use std::io::{Read, Write};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The guest: sends its packets while the command runs.
#[derive(Default)]
struct Guest {
    wire: Mutex<Option<UnixDatagram>>,
    sends: Mutex<Vec<Vec<u8>>>,
}

impl Executor for Guest {
    fn wait_ready(&self, _: &Ctx, _: &str, _: &str, _: &str) -> Result<(), ExecErr> {
        Ok(())
    }
    fn run(&self, _: &Ctx, _: &str, _: &str, _: &str, _: &str, _: Option<&[u8]>, _: i64) -> (Output, Option<ExecErr>) {
        if let Some(w) = &*self.wire.lock().unwrap() {
            w.set_nonblocking(true).unwrap();
            for p in &*self.sends.lock().unwrap() {
                // (nobody reads any more once the file is full)
                let t = Instant::now();
                while w.send(p).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) && t.elapsed() < Duration::from_secs(5) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        (("ran\n".into(), String::new(), 0, false), None)
    }
}

struct Host {
    dir: String,
    m: Arc<Manager>,
    guest: Arc<Guest>,
    events: Arc<Recorder>,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host(limit: u64) -> Host {
    let d = std::env::temp_dir().join(format!("limbo-lim57-{}-{}", std::process::id(), sys::rand_hex(4))).to_str().unwrap().to_string();
    for sub in ["state/captures", "profiles", "images", "inbox"] {
        std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    let img = format!("{d}/images/base.qcow2");
    std::fs::write(&img, common::image()).unwrap();
    std::fs::write(format!("{d}/inbox/s.bin"), b"MZ").unwrap();
    let sha = limbo::image::hash_open(&std::fs::File::open(&img).unwrap()).unwrap();
    let body = format!(
        r#"{{"manifest":{{"name":"template","os":"linux","disposable":true,"image":{{"path":"{img}","sha256":"{sha}"}},"network":{{"mode":"none"}},"access":{{"user":"analyst"}},"app":{{"name":"x","exec":"true"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample analyst@host"}}}},"ssh_identity":"/etc/limbo/keys/agent","max_seconds":60,"allow_sample":true}}"#
    );
    std::fs::write(format!("{d}/profiles/sealed.json"), body).unwrap();
    let (events, guest, state) = (Arc::new(Recorder::default()), Arc::new(Guest::default()), format!("{d}/state"));
    let mut nc = netcap::Service::new(events.clone(), &state);
    nc.limit = limit;
    let g2 = guest.clone();
    nc.open = Box::new(move |bridge, gateway, vm| {
        assert!(bridge.starts_with("lb-r") && gateway[..3] == vm[..3] && gateway != vm, "{bridge} {gateway:?} {vm:?}");
        let (a, b) = UnixDatagram::pair()?;
        *g2.wire.lock().unwrap() = Some(a);
        Ok(b.into())
    });
    let mut eng = Engine::new(Arc::new(FakeRunner::default()), events.clone(), &state);
    eng.subnets = Some(Subnets { path: format!("{state}/subnets.json"), in_use: Some(Vec::new) });
    eng.netcap = Some(Arc::new(nc));
    let mut m = Manager::new(&format!("{d}/profiles"), &state, Arc::new(eng), guest.clone(), events.clone());
    m.build_seed = Box::new(|_, _, _, _| Ok(()));
    m.sample_dir = format!("{d}/inbox");
    Host { dir: d, m: runs::into_arc(m), guest, events }
}

impl Host {
    fn run(&self, capture: bool) -> RunResult {
        let id = self.m.start_sample("sealed", "true", "s.bin", 30, capture).unwrap();
        let t = Instant::now();
        loop {
            let r = self.m.get(&id).unwrap();
            if r.status != "running" {
                assert_eq!(r.status, "done", "{r:?}");
                return r;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "run {id} did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn event(&self, kind: &str) -> Vec<limbo::Detail> {
        self.events.events.lock().unwrap().iter().filter(|(k, ..)| k == kind).map(|(_, _, d)| d.clone()).collect()
    }
    fn files(&self) -> Vec<String> {
        sys::read_dir_sorted(&format!("{}/state/captures", self.dir)).unwrap().into_iter().map(|(n, _)| n).collect()
    }
}

/// The packets of a pcap file, read as the format says.
fn packets(b: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(b[..24], netcap::header());
    let (mut at, mut v) = (24, vec![]);
    while at < b.len() {
        let n = u32::from_le_bytes(b[at + 8..at + 12].try_into().unwrap()) as usize;
        assert_eq!(b[at + 8..at + 12], b[at + 12..at + 16]);
        v.push(b[at + 16..at + 16 + n].to_vec());
        at += 16 + n;
    }
    v
}

#[test]
fn what_the_guest_sent_is_in_the_file() {
    let h = host(netcap::LIMIT);
    let sent: Vec<Vec<u8>> = (1..200usize).map(|n| vec![n as u8; n * 7]).collect();
    *h.guest.sends.lock().unwrap() = sent.clone();
    let r = h.run(true);
    let file = format!("{}/state/captures/{}.pcap", h.dir, r.id);
    let b = std::fs::read(&file).unwrap();
    assert_eq!(packets(&b), sent);
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&file).unwrap().permissions()) & 0o777, 0o600);
    // the log and the result say the same of it
    let stop = h.event("capture.stop").pop().unwrap();
    let want = [
        ("bytes", b.len().to_string()),
        ("dropped", "0".into()),
        ("ended", "run_end".into()),
        ("file", file.clone()),
        ("packets", "199".into()),
        ("sha256", sys::hex(&sha2::Sha256::digest(&b))),
    ];
    assert_eq!(stop, want.iter().map(|(k, v)| (k.to_string(), v.clone())).collect());
    let shown: Vec<String> = want.iter().map(|(k, v)| format!("\"{k}\":\"{v}\"")).collect();
    assert!(r.json().contains(&format!("\"capture\":{{{}}}", shown.join(","))), "{}", r.json());
    // the start was written down before the guest's
    let kinds: Vec<String> = h.events.events.lock().unwrap().iter().map(|(k, ..)| k.clone()).collect();
    let at = |k: &str| kinds.iter().position(|x| x == k).unwrap();
    assert!(at("capture.start") < at("guest.start") && at("guest.stop") < at("capture.stop"), "{kinds:?}");

    // a run that does not ask for it leaves nothing
    let r = h.run(false);
    assert!(r.capture.is_none() && !r.json().contains("capture") && h.files().len() == 1);
}

/// LIM-73: nothing of such a guest is to stay here, so its traffic is not recorded, and the log does not say what was opened in it.
#[test]
fn a_guest_with_a_one_time_key_is_neither_recorded_nor_described() {
    let h = host(netcap::LIMIT);
    let profile = format!("{}/profiles/sealed.json", h.dir);
    let text = std::fs::read_to_string(&profile).unwrap().replace(r#""disposable":true"#, r#""disposable":true,"one_time_key":true"#);
    std::fs::write(&profile, text).unwrap();
    let e = h.m.start_sample("sealed", "true", "s.bin", 30, true).unwrap_err();
    assert!(e.message.contains("one_time_key") && e.remedy.contains("without capture"), "{e:?}");
    h.run(false);
    let start = h.event("run.start").pop().unwrap();
    assert_eq!(start.keys().map(|k| k.to_string()).collect::<Vec<_>>(), ["profile"]);
    assert!(h.files().is_empty());
}

#[test]
fn a_full_file_ends_whole_and_says_so() {
    let h = host(1000);
    *h.guest.sends.lock().unwrap() = vec![vec![7; 84]; 50];
    let r = h.run(true);
    let b = std::fs::read(format!("{}/state/captures/{}.pcap", h.dir, r.id)).unwrap();
    assert_eq!((b.len(), packets(&b).len()), (924, 9), "one more packet would be over 1000 bytes");
    assert!(r.json().contains(r#""ended":"limit""#), "{}", r.json());
    assert_eq!(h.event("capture.capped"), [limbo::detail([("limit", "1000")])]);
}

#[test]
fn the_newest_stay_and_an_unfinished_one_goes() {
    let h = host(netcap::LIMIT);
    let at = |n: String| format!("{}/state/captures/{n}", h.dir);
    for i in 0..netcap::KEEP + 2 {
        let f = std::fs::File::create(at(format!("r{i:08x}.pcap"))).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1000 - i as u64)).unwrap();
    }
    for other in ["notes.pcap", "r0000beef.pcap.part"] {
        std::fs::write(at(other.into()), "x").unwrap();
    }
    h.m.engine.netcap.as_ref().unwrap().tidy();
    assert!(!h.files().contains(&"r0000beef.pcap.part".into()) && h.files().contains(&"notes.pcap".into()));
    let r = h.run(true);
    let left = h.files();
    assert_eq!(left.iter().filter(|n| n.starts_with('r')).count(), netcap::KEEP);
    assert!(left.contains(&format!("{}.pcap", r.id)) && left.contains(&"r00000000.pcap".into()), "{left:?}");
    assert!(left.contains(&"notes.pcap".into()), "a file that is no run's is left alone");
    let gone: Vec<String> = h.event("capture.remove").iter().map(|d| d["file"].rsplit('/').next().unwrap().into()).collect();
    assert_eq!(gone, ["r0000beef.pcap.part", "r00000011.pcap", "r00000010.pcap", "r0000000f.pcap"]);
}

/// `limbo analyze --pcap OUT` against a daemon that answers what it is told to.
#[test]
fn analyze_copies_the_file_out_and_checks_it() {
    let h = host(netcap::LIMIT);
    let d = &h.dir;
    let kept = format!("{d}/kept.pcap");
    std::fs::write(&kept, netcap::header()).unwrap();
    let sum = sys::hex(&sha2::Sha256::digest(netcap::header()));
    let analyze = |sha: &str, ended: &str, out: &str| -> (Result<(), String>, String, String) {
        let sock = format!("{d}/{}.sock", sys::rand_hex(4));
        let l = UnixListener::bind(&sock).unwrap();
        l.set_nonblocking(true).unwrap();
        let done = format!(
            r#"{{"status":"done","stdout":"out\n","capture":{{"file":"{kept}","sha256":"{sha}","packets":"0","bytes":"24","dropped":"0","ended":"{ended}"}}}}"#
        );
        let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let o2 = over.clone();
        let daemon = std::thread::spawn(move || {
            let mut asked = String::new();
            for (code, body) in [("202 Accepted", r#"{"id":"r1"}"#), ("200 OK", &done)] {
                let mut c = loop {
                    match l.accept() {
                        Ok((c, _)) => break c,
                        Err(_) if o2.load(std::sync::atomic::Ordering::SeqCst) => return asked,
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                };
                c.set_nonblocking(false).unwrap();
                c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
                let mut b = [0u8; 4096];
                while let Ok(n) = c.read(&mut b) {
                    asked.push_str(&String::from_utf8_lossy(&b[..n]));
                    if n == 0 || asked.ends_with('}') || asked.ends_with("\r\n\r\n") && asked.contains("GET") {
                        break;
                    }
                }
                write!(
                    c,
                    "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            asked
        });
        let args: Vec<String> =
            ["--socket", &sock, "--inbox", &format!("{d}/inbox"), "--pcap", out, &format!("{d}/inbox/s.bin")].map(String::from).into();
        let (mut stdin, mut o, mut e) = (std::io::empty(), vec![], vec![]);
        let mut io = Io { env: &|_| String::new(), euid: 1, stdin: &mut stdin, stdin_is_char_device: false, out: &mut o, err: &mut e };
        let r = analyze::run(&args, &mut io).map_err(|e| match e {
            Fail::Msg(m) => m,
            _ => "another error".into(),
        });
        over.store(true, std::sync::atomic::Ordering::SeqCst);
        (r, String::from_utf8(e).unwrap(), daemon.join().unwrap())
    };
    let out = format!("{d}/out.pcap");
    let (r, said, asked) = analyze(&sum, "limit", &out);
    assert_eq!(r, Ok(()));
    assert!(asked.contains(r#"{"capture":true,"command":"#), "{asked}");
    assert!(said.contains(&format!("{out}: 0 packets, sha256 {sum}; this is the guest's own data, untrusted")), "{said}");
    assert!(said.contains("the recording stopped at its size limit (24 bytes)"), "{said}");
    assert_eq!(std::fs::read(&out).unwrap(), netcap::header());
    // a file that is there already is not written over, and no guest is booted for it
    let (r, _, asked) = analyze(&sum, "run_end", &out);
    assert!(r.unwrap_err().ends_with("file exists") && asked.is_empty());
    // another file than the one that was recorded is not handed out
    let (r, ..) = analyze("ab", "run_end", &format!("{d}/other.pcap"));
    assert!(r.unwrap_err().contains("isn't what was recorded"));
    assert!(!std::path::Path::new(&format!("{d}/other.pcap")).exists());
}
