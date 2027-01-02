//! testdata/parity/runs.json: the runs module's branches, as Go's internal/runs answered them at the pinned commit (its
//! parity_test.go; docs/RUST_PORT.md "The Go side"). Each scenario is a Manager with its own folder, profiles, base images,
//! inbox and fake host (the host policy on a made-up sysfs), a runner that fails the command lines starting with a prefix
//! (`<line>: exit status 1: <stderr>`, or the not-found error), and an executor that answers what the scenario says
//! (output, exit, a cut, an ssh failure or another error, or a wait until released or until the command's time ends).
//! Compared: what each step answered (a start's refusal with its code, message and remedy, a run's result as the API
//! shows it), the host commands per run, the executor's calls, the events per run and the files left in the state
//! folder. Run ids are read in the order the runs started (r00000001, ...), with the MACs derived from them, and a
//! result's times as 2000-01-01. What needs a caller's context (a boot budget ended through it, a caller that goes away)
//! is left to the daemon differential: `Manager::start_agent` takes none.

mod common;
use common::{fixture, s, Diffs};
use limbo::engine::{self, CmdErr, Ctx, Engine, Runner};
use limbo::events::Recorder;
use limbo::gotime::Time;
use limbo::hostpolicy::Policy;
use limbo::manifest::Manifest;
use limbo::runs::{self, ExecErr, Executor, Manager, Output, RunResult};
use limbo::virt::{self, Subnets};
use limbo::{api, gojson, gotext, sys};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Rule {
    prefix: String,
    stderr: String,
    not_found: bool,
}

fn rules(v: &Value) -> Vec<Rule> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|r| Rule { prefix: s(&r["prefix"]), stderr: s(&r["stderr"]), not_found: r["not_found"].as_bool().unwrap_or(false) })
                .collect()
        })
        .unwrap_or_default()
}

/// Records every host command and fails those starting with a rule's prefix, as the real runner words it.
#[derive(Default)]
struct PRunner {
    calls: Mutex<Vec<(String, String)>>,
    rules: Mutex<Vec<Rule>>,
}

impl Runner for PRunner {
    fn run(&self, _: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        let line = format!("{name} {}", args.join(" "));
        self.calls.lock().unwrap().push((line.clone(), stdin.to_string()));
        for r in self.rules.lock().unwrap().iter() {
            if line.starts_with(&r.prefix) {
                if r.not_found {
                    return Err(CmdErr { not_found: true, ..CmdErr::new(format!("{line}: {}: ", engine::not_found(name).text)) });
                }
                return Err(CmdErr::new(format!("{line}: exit status 1: {}", r.stderr.trim())));
            }
        }
        Ok(())
    }
    /// Go's runs never asked for output: a call here shows up as a command Go did not run.
    fn output(&self, _: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
        self.calls.lock().unwrap().push((format!("{name} {} (output)", args.join(" ")), String::new()));
        Ok(String::new())
    }
}

#[derive(Clone)]
struct Failure {
    kind: String,
    text: String,
}

fn failure(v: &Value) -> Option<Failure> {
    (!v.is_null()).then(|| Failure { kind: s(&v["kind"]), text: s(&v["text"]) })
}

/// What Go's error is to the classification: errConnection (an ssh failure), exec.ErrNotFound, or any other.
fn exec_err(f: &Failure) -> ExecErr {
    match f.kind.as_str() {
        "connection" => ExecErr { text: format!("ssh connection failed: {}", f.text), connection: true, not_found: false },
        "not_found" => ExecErr { text: engine::not_found("ssh").text, connection: false, not_found: true },
        _ => ExecErr { text: f.text.clone(), connection: false, not_found: false },
    }
}

#[derive(Clone, Default)]
struct Spec {
    out: Vec<u8>,
    err_out: Vec<u8>,
    exit: i64,
    truncated: bool,
    err: Option<Failure>,
    ready: Option<Failure>,
    block: String,
}

fn bytes(v: &Value) -> Vec<u8> {
    v.as_str().map(|b| api::base64_std(b).expect("base64")).unwrap_or_default()
}

fn spec(v: &Value) -> Spec {
    Spec {
        out: bytes(&v["out"]),
        err_out: bytes(&v["err_out"]),
        exit: v["exit"].as_i64().unwrap_or(0),
        truncated: v["truncated"].as_bool().unwrap_or(false),
        err: failure(&v["err"]),
        ready: failure(&v["ready"]),
        block: s(&v["block"]),
    }
}

struct ExecState {
    spec: Spec,
    calls: Vec<String>,
    entered: usize,
    release: Arc<AtomicBool>,
}

/// The executor: Go's fake answered with raw bytes, which the ssh executor makes valid UTF-8 (gotext::to_valid_utf8) before
/// the Rust one hands them on.
struct PExec {
    st: Mutex<ExecState>,
    bundles: bool,
    samples: bool,
}

fn stdin_text(b: Option<&[u8]>) -> String {
    match b {
        None => "<none>".into(),
        Some(b) if b.len() <= 64 => String::from_utf8_lossy(b).into_owned(),
        Some(b) => format!("sha256:{} ({} bytes)", sys::hex(&Sha256::digest(b)), b.len()),
    }
}

impl Executor for PExec {
    fn wait_ready(&self, _: &Ctx, ip: &str, user: &str, identity: &str) -> Result<(), ExecErr> {
        let mut st = self.st.lock().unwrap();
        st.calls.push(format!("ready {ip} {user} {identity}"));
        st.spec.ready.as_ref().map_or(Ok(()), |f| Err(exec_err(f)))
    }

    fn run(
        &self,
        ctx: &Ctx,
        ip: &str,
        user: &str,
        identity: &str,
        command: &str,
        stdin: Option<&[u8]>,
        limit: i64,
    ) -> (Output, Option<ExecErr>) {
        let (x, rel) = {
            let mut st = self.st.lock().unwrap();
            st.calls.push(format!("run {ip} {user} {identity} {limit}\n{command}\n{}", stdin_text(stdin)));
            st.entered += 1;
            (st.spec.clone(), st.release.clone())
        };
        let text = |b: &[u8]| gotext::to_valid_utf8(b);
        if !x.block.is_empty() {
            while !rel.load(Ordering::SeqCst) {
                if ctx.done() {
                    if x.block == "ctx" {
                        let t = if ctx.cancelled() { "context canceled" } else { "context deadline exceeded" };
                        return (
                            (String::new(), String::new(), 0, false),
                            Some(ExecErr { text: t.into(), connection: false, not_found: false }),
                        );
                    }
                    return ((text(&x.out), text(&x.err_out), -1, false), None);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        ((text(&x.out), text(&x.err_out), x.exit, x.truncated), x.err.as_ref().map(exec_err))
    }

    fn bundles(&self) -> bool {
        self.bundles
    }

    fn samples(&self) -> bool {
        self.samples
    }
}

fn no_subnets_in_use() -> Vec<i64> {
    vec![]
}

fn policy_now() -> Time {
    Time::from_unix(1_793_534_400, 0)
}

fn tempdir() -> String {
    let p = std::env::temp_dir().join(format!("limbo-runs-{}-{}", std::process::id(), sys::rand_hex(6)));
    std::fs::create_dir_all(&p).unwrap();
    p.to_string_lossy().into_owned()
}

/// Go's test's writeFile: the folders above with 0755, the file as os.WriteFile writes it.
fn write_file(p: &str, body: &[u8], mode: u32) {
    let parent = std::path::Path::new(p).parent().unwrap();
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(parent).unwrap();
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(p).unwrap();
    f.write_all(body).unwrap();
}

fn mkdir(p: &str, mode: u32) {
    std::fs::DirBuilder::new().recursive(true).mode(mode).create(p).unwrap();
}

fn smap(v: &Value) -> BTreeMap<String, String> {
    v.as_object().map(|o| o.iter().map(|(k, x)| (k.clone(), s(x))).collect()).unwrap_or_default()
}

fn walk(dir: &str, rel: &str, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path().to_string_lossy().into_owned();
        if p.ends_with(".lock") {
            continue;
        }
        let r = format!("{rel}/{}", e.file_name().to_string_lossy());
        let md = std::fs::symlink_metadata(&p).unwrap();
        let mode = md.permissions().mode() & 0o777;
        if md.is_dir() {
            out.push(format!("{r}/ {mode:o}"));
            walk(&p, &r, out);
        } else {
            out.push(format!("{r} {mode:o}\n{}", String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default())));
        }
    }
}

fn result_text(mut r: RunResult) -> String {
    let fixed = Time::from_unix(946_684_800, 0);
    if !r.started.is_zero() {
        r.started = fixed;
    }
    if !r.ended.is_zero() {
        r.ended = fixed;
    }
    r.json()
}

fn started(ids: &mut Vec<String>, r: Result<String, limbo::Refusal>) -> String {
    match r {
        Ok(id) => {
            ids.push(id.clone());
            format!("id {id}")
        }
        Err(e) => format!("error {e}\ncode {}\nmessage {}\nremedy {}", e.code, e.message, e.remedy),
    }
}

fn settle(m: &Manager, name: &str, id: &str) -> RunResult {
    for _ in 0..6000 {
        let r = m.get(id).unwrap_or_else(|| panic!("{name}: run {id} vanished"));
        if r.status != "running" {
            return r;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("{name}: run {id} never finished")
}

/// Joins a group's entries of both sides under the keys either has.
fn groups(d: &mut Diffs, what: &str, got: &BTreeMap<String, Vec<String>>, want: &BTreeMap<String, Vec<String>>) {
    let keys: BTreeSet<&String> = got.keys().chain(want.keys()).collect();
    for k in keys {
        let g = got.get(k).map(|v| v.join("\n--\n")).unwrap_or_default();
        let w = want.get(k).map(|v| v.join("\n--\n")).unwrap_or_default();
        d.eq(&format!("{what} {k}"), &g, &w);
    }
}

#[test]
fn runs_match_go() {
    let mut d = Diffs { reworded: true, ..Default::default() };
    let cases = fixture("runs");
    assert!(!cases.is_empty());
    for c in cases {
        let sc = &c["in"];
        let name = s(&sc["name"]);
        let dir = tempdir();
        let state = format!("{dir}/state");
        let sub = |x: &str| x.replace("$T", &dir);
        write_file(&format!("{dir}/base.img"), &common::image(), 0o600);
        for (n, b) in smap(&sc["images"]) {
            write_file(&format!("{dir}/{n}"), b.as_bytes(), 0o600);
        }
        let prof_dir = format!("{dir}/profiles");
        if !sc["profiles"].is_null() {
            mkdir(&prof_dir, 0o755);
        }
        for (n, b) in smap(&sc["profiles"]) {
            write_file(&format!("{prof_dir}/{n}"), common::on_our_image(&sub(&b)).as_bytes(), 0o644);
        }

        let runner = Arc::new(PRunner::default());
        *runner.rules.lock().unwrap() = rules(&sc["fail"]);
        let ev = Arc::new(Recorder::default());
        let mut e = Engine::new(runner.clone(), ev.clone(), &state);
        e.subnets = Some(Subnets { path: format!("{state}/subnets.json"), in_use: Some(no_subnets_in_use) });
        let h = &sc["host"];
        if !h.is_null() {
            let root = format!("{dir}/host");
            for (p, b) in smap(&h["files"]) {
                write_file(&format!("{root}/{p}"), b.as_bytes(), 0o644);
            }
            let run = format!("{dir}/run");
            mkdir(&run, 0o755);
            if h["blocked"].as_bool().unwrap_or(false) {
                write_file(&format!("{run}/passthrough.blocked"), b"", 0o644);
            }
            let mut p = Policy::new(&format!("{dir}/hp"), &run);
            p.root = root;
            p.now = policy_now;
            let open: BTreeMap<String, Vec<String>> = h["open"]
                .as_object()
                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_array().unwrap().iter().map(s).collect())).collect())
                .unwrap_or_default();
            p.open_files = Some(Box::new(move || open.clone()));
            p.driver = Some(Box::new(|_: &str| String::new()));
            let usb = smap(&h["usb_drv"]);
            p.usb_driver = Some(Box::new(move |i: &str| usb.get(i).cloned().unwrap_or_default()));
            e.hardware = Some(Arc::new(p));
        }
        let caps = s(&sc["caps"]);
        let fx = Arc::new(PExec {
            st: Mutex::new(ExecState { spec: spec(&sc["exec"]), calls: vec![], entered: 0, release: Arc::new(AtomicBool::new(false)) }),
            bundles: matches!(caps.as_str(), "both" | "bundle"),
            samples: matches!(caps.as_str(), "both" | "sample"),
        });
        let mut m = Manager::new(&prof_dir, &state, Arc::new(e), fx.clone(), ev.clone());
        let contained = Arc::new(AtomicBool::new(false));
        let c2 = contained.clone();
        m.contained = Some(Box::new(move || c2.load(Ordering::SeqCst)));
        let inbox = |k: &str| !sc[k].is_null();
        if inbox("inbox") || inbox("inbox_links") || inbox("inbox_dirs") {
            m.sample_dir = format!("{dir}/inbox");
            mkdir(&m.sample_dir, 0o700);
            for (n, b) in smap(&sc["inbox"]) {
                write_file(&format!("{}/{n}", m.sample_dir), b.as_bytes(), 0o600);
            }
            for (n, to) in smap(&sc["inbox_links"]) {
                std::os::unix::fs::symlink(sub(&to), format!("{}/{n}", m.sample_dir)).unwrap();
            }
            for n in sc["inbox_dirs"].as_array().cloned().unwrap_or_default() {
                mkdir(&format!("{}/{}", m.sample_dir, s(&n)), 0o700);
            }
        }
        let m = runs::into_arc(m);

        let mut ids: Vec<String> = vec![];
        let mut outs: Vec<String> = vec![];
        for st in sc["steps"].as_array().unwrap() {
            let num = |k: &str| st[k].as_i64().unwrap_or(0);
            let profile = s(&st["profile"]);
            let mut command = s(&st["command"]);
            if num("command_size") > 0 {
                command = "a".repeat(num("command_size") as usize);
            }
            let mut bundle = s(&st["bundle"]).into_bytes();
            if num("bundle_size") > 0 {
                bundle = vec![b'a'; num("bundle_size") as usize];
            }
            let timeout = num("timeout");
            let run_id = |ids: &Vec<String>| ids[num("run") as usize - 1].clone();
            let out = match s(&st["op"]).as_str() {
                "start" => started(&mut ids, m.start_agent(&profile, &command, None, "", timeout)),
                "bundle" => started(&mut ids, m.start_agent(&profile, &command, Some(bundle), "", timeout)),
                "sample" => started(&mut ids, m.start_sample(&profile, &command, &s(&st["sample"]), timeout, false)),
                "many" => {
                    let mut n = 0;
                    for _ in 0..num("n") {
                        let id = m.start_agent(&profile, &command, None, "", timeout).unwrap_or_else(|e| panic!("{name}: {e}"));
                        ids.push(id.clone());
                        if settle(&m, &name, &id).status == "done" {
                            n += 1;
                        }
                    }
                    format!("{n} done")
                }
                "wait" => result_text(settle(&m, &name, &run_id(&ids))),
                "get" => m.get(&run_id(&ids)).map(result_text).unwrap_or_else(|| "<none>".into()),
                "entered" => {
                    let mut i = 0;
                    while fx.st.lock().unwrap().entered < num("n") as usize {
                        i += 1;
                        assert!(i < 6000, "{name}: the executor never held {} commands", num("n"));
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    String::new()
                }
                "release" => {
                    let mut x = fx.st.lock().unwrap();
                    x.release.store(true, Ordering::SeqCst);
                    x.release = Arc::new(AtomicBool::new(false));
                    String::new()
                }
                "exec" => {
                    fx.st.lock().unwrap().spec = spec(&st["exec"]);
                    String::new()
                }
                "fail" => {
                    *runner.rules.lock().unwrap() = rules(&st["fail"]);
                    String::new()
                }
                "contain" => {
                    contained.store(st["on"].as_bool().unwrap_or(false), Ordering::SeqCst);
                    String::new()
                }
                "stop" => m.stop_agent_runs().to_string(),
                "reap" => m.reap_orphans().to_string(),
                "mkdir" => {
                    mkdir(&format!("{dir}/{}", s(&st["path"])), 0o700);
                    String::new()
                }
                "write" => {
                    let body = sub(&s(&st["body"])).into_bytes();
                    write_file(&format!("{dir}/{}", s(&st["path"])), &if body == b"abc" { common::image() } else { body }, 0o600);
                    String::new()
                }
                "put" => {
                    write_file(&format!("{prof_dir}/{}", s(&st["path"])), common::on_our_image(&sub(&s(&st["body"]))).as_bytes(), 0o644);
                    String::new()
                }
                "rm" => {
                    std::fs::remove_file(format!("{dir}/{}", s(&st["path"]))).unwrap();
                    String::new()
                }
                "profiles" => serde_json::to_string(&m.profiles()).unwrap(),
                "details" => m.details_json(),
                "skipped" => gojson::list(&m.skipped().iter().map(|x| x.json()).collect::<Vec<_>>()),
                "skipped_all" => gojson::list(&m.skipped_all().iter().map(|x| x.json()).collect::<Vec<_>>()),
                op => panic!("{name}: op {op}"),
            };
            outs.push(out);
        }
        for id in &ids {
            if m.get(id).is_some() {
                settle(&m, &name, id); // one no longer in the record (more than 50 runs ago) has ended
            }
        }

        // run ids in start order, and the MACs derived from them
        let mut reps: Vec<(String, String)> = vec![];
        for (i, id) in ids.iter().enumerate() {
            let n = format!("r{:08}", i + 1);
            let mac = |x: &str| virt::addr(&Manifest { name: x.to_string(), ..Manifest::default() }).mac;
            reps.push((mac(id), mac(&n)));
            reps.push((id.clone(), n));
        }
        let norm = |x: &str| {
            let mut x = common::as_go_had_it(&x.replace(&dir, "$T"));
            for (a, b) in &reps {
                x = x.replace(a.as_str(), b);
            }
            x
        };
        let run_of =
            |texts: &[&str]| ids.iter().find(|id| texts.iter().any(|t| t.contains(id.as_str()))).map_or("-".to_string(), |x| norm(x));
        let o = &c["out"];

        let want_steps: Vec<String> = o["steps"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(outs.len(), want_steps.len(), "{name}: steps");
        for (i, (got, want)) in outs.iter().zip(&want_steps).enumerate() {
            d.eq(&format!("{name}: step {} {}", i + 1, st_text(&sc["steps"][i])), &norm(got), want);
        }
        let quiet = sc["quiet"].as_bool().unwrap_or(false);
        if !quiet {
            let mut calls: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (cmd, stdin) in runner.calls.lock().unwrap().iter() {
                // whether the guest runs already, asked before each start since LIM-62, and whether its network was left behind,
                // since LIM-61 (as in parity_engine.rs)
                if ["list --name", "net-list --all --name"].iter().any(|q| *cmd == format!("virsh -c qemu:///system {q} (output)")) {
                    continue;
                }
                calls.entry(run_of(&[cmd, stdin])).or_default().push(norm(&format!("{cmd}\n{stdin}")));
            }
            let want: BTreeMap<String, Vec<String>> = o["calls"]
                .as_object()
                .map(|g| {
                    g.iter()
                        .map(|(k, v)| (k.clone(), v.as_array().unwrap().iter().map(|c| common::tables_made_anew(&s(c))).collect()))
                        .collect()
                })
                .unwrap_or_default();
            groups(&mut d, &format!("{name}: calls of"), &calls, &want);

            let got: Vec<String> = fx.st.lock().unwrap().calls.iter().map(|x| norm(x)).collect();
            let want: Vec<String> = o["exec"].as_array().map(|a| a.iter().map(s).collect()).unwrap_or_default();
            d.eq(&format!("{name}: executor calls"), &got.join("\n--\n"), &want.join("\n--\n"));

            let ev_text = |k: &str, g: &str, det: &BTreeMap<String, String>| format!("{k}|{g}|{}", serde_json::to_string(det).unwrap());
            let mut evs: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (k, g, det) in ev.events.lock().unwrap().iter() {
                let key = if ids.contains(g) { norm(g) } else { "-".to_string() };
                let mut det: BTreeMap<String, String> = det.iter().map(|(a, b)| (a.clone(), norm(b))).collect();
                if k == "run.end" {
                    // the techniques a sample run's output suggests (LIM-7, docs/RUST_PORT.md "Changed since the Go build
                    // left"): Go never had the key; its content is checked by runs.rs's tests
                    det.remove("suggested");
                }
                evs.entry(key).or_default().push(ev_text(k, &norm(g), &det));
            }
            let want: BTreeMap<String, Vec<String>> = o["events"]
                .as_object()
                .map(|g| {
                    g.iter()
                        .map(|(k, v)| {
                            let list = v
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|x| ev_text(&s(&x["kind"]), &s(&x["guest"]), &smap(&x["detail"])))
                                .collect();
                            (k.clone(), list)
                        })
                        .collect()
                })
                .unwrap_or_default();
            groups(&mut d, &format!("{name}: events of"), &evs, &want);
        }

        let mut files = vec![];
        if let Ok(md) = std::fs::symlink_metadata(&state) {
            files.push(format!("/ {:o}", md.permissions().mode() & 0o777));
            walk(&state, "", &mut files);
        }
        let mut files: Vec<String> = files.iter().map(|x| norm(x)).collect();
        files.sort();
        let want: Vec<String> = o["files"].as_array().map(|a| a.iter().map(s).collect()).unwrap_or_default();
        d.eq(&format!("{name}: files"), &files.join("\n--\n"), &want.join("\n--\n"));
        drop(m);
        let _ = std::fs::remove_dir_all(&dir);
    }
    d.done("runs");
}

/// A step as the report names it: its op and what it was given, without the long fields.
fn st_text(st: &Value) -> String {
    let mut o = st.as_object().cloned().unwrap_or_default();
    o.remove("exec");
    o.remove("body");
    serde_json::to_string(&o).unwrap().chars().take(120).collect()
}
