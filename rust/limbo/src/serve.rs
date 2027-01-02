//! `limbo serve`: the sockets, one per principal, and the guests' network events (Go: cmd/limbo/serve_linux.go).
//!
//! One thread waits in poll(2) on the listening sockets, the NFLOG socket and a signalfd; an idle daemon does nothing.
//! Each connection is answered on a short-lived thread of its own (a request may start a guest, which takes seconds),
//! and each validation run has its own thread (package runs). Startup does what the Go daemon does, in the same order,
//! with the same refusals and messages.

use crate::api::{self, Peer, Principal, Server, SettingsFile};
use crate::engine::{self, Engine};
use crate::events::{self, Emitter, Logger};
use crate::flows::{self, Aggregator};
use crate::gotime::Time;
use crate::hostpolicy::{self, Policy};
use crate::image::{self, Proofs};
use crate::instances;
use crate::quarantine::Store;
use crate::runs::{self, Manager};
use crate::tables::{self, Keeper};
use crate::virt::{self, Subnets};
use crate::{exchange, gotext, http, license, netcap, osuser, settings, sinkhole, sys, Detail, Refusal};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The flags, as Go's flag package reads them.
#[derive(Clone, Debug)]
pub struct Flags {
    pub state_dir: String,
    pub run_dir: String,
    pub heimdall_group: String,
    pub agent_group: String,
    pub profile_dir: String,
    pub inbox: String,
    pub contained: String,
    pub users_group: String,
    pub instances_dir: String,
    pub settings: String,
    pub licenses_dir: String,
    pub limbo_root: String,
    pub exchange_root: String,
}

fn default_state_dir() -> String {
    if let Ok(d) = std::env::var("LIMBO_STATE_DIR") {
        if !d.is_empty() {
            return d;
        }
    }
    if rustix::process::geteuid().is_root() {
        return "/var/lib/limbo/state".into();
    }
    match std::env::var("HOME") {
        Ok(h) if !h.is_empty() => sys::join(&[&h, ".local", "state", "limbo"]),
        _ => "limbo-state".into(),
    }
}

impl Default for Flags {
    fn default() -> Self {
        Flags {
            state_dir: default_state_dir(),
            run_dir: "/run/limbo".into(),
            heimdall_group: "limbo-heimdall".into(),
            agent_group: "limbo-agent".into(),
            profile_dir: crate::runs::DEFAULT_PROFILE_DIR.into(),
            inbox: "/var/lib/limbo/inbox".into(),
            contained: "/etc/heimdall/contained".into(),
            users_group: "limbo-users".into(),
            instances_dir: instances::DEFAULT_DIR.into(),
            settings: settings::DEFAULT_PATH.into(),
            licenses_dir: license::DEFAULT_DIR.into(),
            limbo_root: instances::DEFAULT_LIMBO_ROOT.into(),
            exchange_root: instances::DEFAULT_EXCHANGE_ROOT.into(),
        }
    }
}

/// Go's flag parsing: "-name value", "--name value", "-name=value"; "--" or a non-flag ends the flags.
pub fn parse_flags(args: &[String]) -> Result<Flags, String> {
    let mut f = Flags::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" || !a.starts_with('-') || a == "-" {
            break;
        }
        let name = a.trim_start_matches('-');
        let (name, inline) = match name.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (name, None),
        };
        let slot: &mut String = match name {
            "state-dir" => &mut f.state_dir,
            "run-dir" => &mut f.run_dir,
            "heimdall-group" => &mut f.heimdall_group,
            "agent-group" => &mut f.agent_group,
            "profile-dir" => &mut f.profile_dir,
            "inbox" => &mut f.inbox,
            "contained-marker" => &mut f.contained,
            "users-group" => &mut f.users_group,
            "instances-dir" => &mut f.instances_dir,
            "settings" => &mut f.settings,
            "licenses-dir" => &mut f.licenses_dir,
            "limbo-root" => &mut f.limbo_root,
            "exchange-root" => &mut f.exchange_root,
            "h" | "help" => return Err("flag: help requested".into()),
            other => return Err(format!("flag provided but not defined: -{other}")),
        };
        match inline {
            Some(v) => *slot = v,
            None => {
                i += 1;
                match args.get(i) {
                    Some(v) => *slot = v.clone(),
                    None => return Err(format!("flag needs an argument: -{name}")),
                }
            }
        }
        i += 1;
    }
    Ok(f)
}

/// The programs Limbo shells out to (Go: internal/deps).
const REQUIRED: &[(&str, &str)] = &[
    ("virsh", "libvirt"),
    ("qemu-img", "qemu-base"),
    ("qemu-system-x86_64", "qemu-base"),
    ("dnsmasq", "dnsmasq"),
    ("nft", "nftables"),
    ("ssh", "openssh"),
    ("xorriso", "libisoburn"),
];

pub fn preflight() -> Result<(), String> {
    let missing: Vec<String> =
        REQUIRED.iter().filter(|(c, _)| exchange::look_path(c).is_none()).map(|(c, p)| format!("{c} ({p})")).collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!("Limbo's runtime dependencies are not installed: {}. Run: sudo limbo setup", missing.join(", ")))
}

/// A folder only root may write (or a missing one).
fn check_profile_dir(dir: &str, what: &str) -> Result<(), String> {
    let m = match std::fs::metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(sys::go_path_error("stat", dir, &e)),
        Ok(m) => m,
    };
    let st = sys::Stat::of(&m);
    if !st.is_dir() {
        return Err(format!("serve: {dir} is not a directory"));
    }
    if st.perm() & 0o022 != 0 {
        return Err(format!("serve: {dir} is group- or world-writable; refusing to load {what} from it"));
    }
    if st.uid != 0 {
        return Err(format!("serve: {dir} is not owned by root; refusing to load {what} from it"));
    }
    Ok(())
}

fn check_host_policy(file: &str) -> Result<(), String> {
    let m = match std::fs::metadata(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(sys::go_path_error("stat", file, &e)),
        Ok(m) => m,
    };
    let st = sys::Stat::of(&m);
    if st.perm() & 0o022 != 0 {
        return Err(format!("serve: {file} is group- or world-writable; refusing to start"));
    }
    if st.uid != 0 {
        return Err(format!("serve: {file} is not owned by root; refusing to start"));
    }
    Ok(())
}

fn share_event_log(state_dir: &str, log_path: &str, group: &str) -> Result<(), String> {
    sys::chmod(state_dir, 0o711).map_err(|e| sys::go_path_error("chmod", state_dir, &e))?;
    let Some(gid) = osuser::group_gid(group) else {
        eprintln!("limbo: group {} not found; the event log stays root-only and Heimdall cannot read it", gotext::quote(group));
        return Ok(());
    };
    rustix::fs::chown(log_path, None, Some(rustix::fs::Gid::from_raw(gid)))
        .map_err(|e| sys::go_path_error("chown", log_path, &e.into()))?;
    sys::chmod(log_path, 0o640).map_err(|e| sys::go_path_error("chmod", log_path, &e))
}

/// The socket at `path`, made with the umask tightened, then given its group and final mode before it is used.
pub fn listen(path: &str, mode: u32, group: &str) -> Result<UnixListener, String> {
    if let Ok(m) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if !m.file_type().is_socket() {
            return Err(format!("api: {path} exists and is not a socket"));
        }
        std::fs::remove_file(path).map_err(|e| sys::go_path_error("remove", path, &e))?;
    }
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
    let l = UnixListener::bind(path);
    rustix::process::umask(old);
    let l = l.map_err(|e| format!("listen unix {path}: bind: {}", sys::go_err(&e)))?;
    let fail = |e: String| {
        let _ = std::fs::remove_file(path);
        Err(e)
    };
    if !group.is_empty() {
        let Some(gid) = osuser::group_gid(group) else {
            return fail(format!(
                "api: group {} for {path} does not exist (create it first, e.g. via sysusers): group: unknown group {group}",
                gotext::quote(group)
            ));
        };
        if let Err(e) = rustix::fs::chown(path, None, Some(rustix::fs::Gid::from_raw(gid))) {
            return fail(sys::go_path_error("chown", path, &e.into()));
        }
    }
    if let Err(e) = sys::chmod(path, mode) {
        return fail(sys::go_path_error("chmod", path, &e));
    }
    Ok(l)
}

/// Passes events through, and tells the flow aggregator when a guest is torn down (the name may be reused).
struct Forgetting {
    log: Arc<Logger>,
    agg: Arc<Mutex<Aggregator>>,
}

impl Emitter for Forgetting {
    fn emit(&self, kind: &str, guest: &str, d: Detail) -> io::Result<()> {
        if kind == events::POLICY_REMOVE {
            self.agg.lock().unwrap_or_else(|e| e.into_inner()).forget(guest);
        }
        self.log.emit(kind, guest, d)
    }
}

/// Guests in network mode sinkhole that kept running while the daemon was down (persistent ones: runs were reaped) get
/// their responder back. Until then their table still redirects everything to it, so nothing left the host meanwhile.
fn reattach_sinkholes(eng: &Engine, state_dir: &str) {
    let Some(sh) = &eng.sinkhole else { return };
    let mut guests = vec![];
    for (file, ft) in sys::read_dir_sorted(state_dir).unwrap_or_default() {
        let Some(guest) = file.strip_suffix(".manifest.json") else { continue };
        if !ft.is_file() {
            continue;
        }
        if let Ok(m) = engine::load_guest(state_dir, guest) {
            if m.network.mode == crate::manifest::NET_SINKHOLE {
                guests.push(m);
            }
        }
    }
    // libvirt is asked only when there is a sinkhole guest to look for
    if guests.is_empty() {
        return;
    }
    let Ok(running) = eng.running_domains(&engine::Ctx::background()) else { return };
    for m in guests.iter().filter(|m| running.contains(&virt::domain_name(m))) {
        if let Err(e) = sh.start(m) {
            eprintln!("limbo serve: {e}");
        }
    }
}

fn kvm() -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata("/dev/kvm").is_ok_and(|m| m.file_type().is_char_device())
}

/// The connections being answered now, on all sockets.
static CONNS: AtomicUsize = AtomicUsize::new(0);
/// The most of them on one socket; past it a new one waits. Each socket has its own: whatever a person's programs ask on user.sock,
/// Heimdall's holds come through on control.sock (LIM-61).
const MAX_CONNS: usize = 128;
/// The most of one account on user.sock, so that one person's programs leave room for another's; past it the answer is "busy".
const MAX_OF_ACCOUNT: usize = 32;
/// How many are taken from one socket before the others have their turn.
const AT_ONCE: usize = 32;

/// The connections of one socket that are being answered, by [`account`].
#[derive(Default)]
struct Slots(Mutex<HashMap<Option<u32>, usize>>);

/// One of them; it is free again when this goes.
struct Slot(Arc<Slots>, Option<u32>);

impl Slots {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Option<u32>, usize>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn full(&self) -> bool {
        self.lock().values().sum::<usize>() >= MAX_CONNS
    }
    /// None when the account has `most` of them already.
    fn take(self: &Arc<Slots>, uid: Option<u32>, most: usize) -> Option<Slot> {
        let mut now = self.lock();
        let its = now.entry(uid).or_default();
        if *its >= most {
            return None;
        }
        *its += 1;
        CONNS.fetch_add(1, Ordering::SeqCst);
        Some(Slot(self.clone(), uid))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut now = self.0.lock();
        if let Some(its) = now.get_mut(&self.1) {
            *its -= 1;
            if *its == 0 {
                now.remove(&self.1);
            }
        }
        drop(now);
        // the last connection out hands freed heap back (a burst of requests leaves nothing behind)
        if CONNS.fetch_sub(1, Ordering::SeqCst) == 1 {
            sys::trim();
        }
    }
}

/// Whose part of a socket a connection takes. An account has thousands of ids besides its own (/etc/subuid), which its programs can
/// take on: all that have no name here are counted as one.
fn account(uid: Option<u32>) -> Option<u32> {
    uid.filter(|u| osuser::user_name(*u).is_some())
}

/// The place of a new connection on a socket whose others are `its`, and whether it only hears that its account has too many. None: it
/// gets no answer at all, since as many are being told so already (`refused`).
fn place(its: &Arc<Slots>, refused: &Arc<Slots>, who: Principal, uid: Option<u32>) -> Option<(Slot, bool)> {
    let most = if who == Principal::User { MAX_OF_ACCOUNT } else { MAX_CONNS };
    let own = its.take(account(uid), most).map(|slot| (slot, false));
    own.or_else(|| refused.take(None, MAX_OF_ACCOUNT).map(|slot| (slot, true)))
}

fn peer_of(s: &UnixStream) -> Peer {
    match rustix::net::sockopt::socket_peercred(s) {
        Ok(c) => Peer { uid: Some(c.uid.as_raw()), pid: c.pid.as_raw_nonzero().get() },
        Err(_) => Peer::default(),
    }
}

/// Answers that the account has too many requests under way; who is slow to send its own gets no answer.
fn refuse(s: UnixStream) {
    const WAITS: Duration = Duration::from_secs(1);
    let until = http::Until::new(&s, WAITS);
    if http::read_request(&until).is_err() {
        return;
    }
    let why = format!("your account already has {MAX_OF_ACCOUNT} requests to Limbo in progress");
    let r = Refusal::new(Some(503), "busy", "try again when they're finished", why);
    let (status, body) = api::error_body(&api::Fail::Coded(503, r));
    until.next(WAITS);
    let _ = http::write_response(&until, "", http::Response::json(status, body));
}

/// The thread of one connection. Its stack is small: whatever a request makes Limbo do goes no deeper than the request lets it.
fn conn_thread(f: impl FnOnce() + Send + 'static) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("conn".into()).stack_size(256 << 10).spawn(f)
}

fn answer(srv: Arc<Server>, p: Principal, peer: Peer, s: UnixStream, times: http::Times) {
    let until = http::Until::new(&s, times.head);
    // a run's bundle may make its request larger than any other, on the agent socket only (LIM-29)
    let cap = |method: &str, path: &str| {
        // (its head is read)
        until.next(times.body);
        if p == Principal::Agent && method == "POST" && path == "/v1/runs" {
            http::RUN_BODY
        } else {
            http::MAX_BODY
        }
    };
    let req = match http::read_request_capped(&until, &cap) {
        Ok(r) => r,
        Err(http::ReadErr::Closed) => return,
        Err(http::ReadErr::Status(st, text)) => {
            until.next(times.body);
            let _ = std::io::Write::write_all(
                &mut &until,
                format!("HTTP/1.1 {text}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n{text}").as_bytes(),
            );
            let _ = st;
            return;
        }
    };
    // a handler that panics loses this connection, not the daemon (Go's server recovers a handler's panic too)
    let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| srv.handle(p, peer, &req)));
    if let Ok(mut resp) = resp {
        until.next(resp.time(times.body));
        let stays = resp.stays.take();
        let open = stays.is_some();
        // (whoever reads on until the connection ends is told so by the missing length)
        resp.stays = open.then(|| Box::new(|_| None) as http::Stays);
        if http::write_response(&until, &req.method, resp).is_ok() {
            if let Some(stays) = stays {
                stay(&s, &until, times.body, stays);
            }
        }
    }
}

/// Until whoever asked is gone, or there is nothing more to wait for.
fn stay(s: &UnixStream, until: &http::Until, short: Duration, mut more: http::Stays) {
    stay_open(s, until, short, &mut more);
    if let Some(line) = more(true) {
        until.next(short);
        let _ = std::io::Write::write_all(&mut &*until, line.as_bytes());
    }
}

fn stay_open(s: &UnixStream, until: &http::Until, short: Duration, more: &mut http::Stays) {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let second = Timespec { tv_sec: 1, tv_nsec: 0 };
    loop {
        let mut fds = [PollFd::new(s, PollFlags::IN | PollFlags::RDHUP)];
        match poll(&mut fds, Some(&second)) {
            Ok(0) => {}
            Err(rustix::io::Errno::INTR) => continue,
            // (nothing more is asked on such a connection: whatever comes is its end)
            _ => return,
        }
        let Some(line) = more(false) else { return };
        until.next(short);
        if !line.is_empty() && std::io::Write::write_all(&mut &*until, line.as_bytes()).is_err() {
            return;
        }
    }
}

fn block_signals() -> Result<OwnedFd, String> {
    // SAFETY: plain libc calls on a local sigset; the fd returned is owned here
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err("serve: cannot block signals".into());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            return Err(format!("serve: signalfd: {}", sys::go_err(&io::Error::last_os_error())));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// How long the guests of open files have to go when the service ends: less than limbo.service's TimeoutStopSec.
const VIEWS_END: Duration = Duration::from_secs(75);

/// Runs the daemon until SIGINT or SIGTERM. The error is what the Go daemon would print after "limbo: ".
pub fn run(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args)?;
    sys::one_arena();
    sys::many_files();
    if !rustix::process::geteuid().is_root() {
        return Err("serve: must run as root (it manages libvirt and nftables)".into());
    }
    preflight()?;
    check_profile_dir(&f.profile_dir, "validation profiles")?;
    check_profile_dir(&f.instances_dir, "validation profiles")?;
    let log_path = sys::join(&[&f.state_dir, "events.jsonl"]);
    let log = Arc::new(Logger::open(&log_path).map_err(|e| sys::go_path_error("open", &log_path, &e))?);
    share_event_log(&f.state_dir, &log_path, &f.heimdall_group)?;
    let store = Arc::new(Store::open(&sys::join(&[&f.state_dir, "quarantine"]))?);
    check_host_policy(hostpolicy::DEFAULT_CONFIG)?;

    let agg = Arc::new(Mutex::new(Aggregator::new(Some(log.clone() as Arc<dyn Emitter>), Time::now)));
    // the flows each guest was seen making before a restart are not new now (LIM-6; only for the same guest instances)
    crate::flowmem::load(&f.state_dir, &mut agg.lock().unwrap_or_else(|e| e.into_inner()));
    {
        let state = f.state_dir.clone();
        agg.lock().unwrap_or_else(|e| e.into_inner()).gateway = Some(Box::new(move |g: &str| engine::gateway_of(&state, g)));
    }
    let emitter: Arc<dyn Emitter> = Arc::new(Forgetting { log: log.clone(), agg: agg.clone() });
    let mut eng = Engine::new(Arc::new(engine::Exec), emitter, &f.state_dir);
    // (the notices first, so that nothing happens unheard between the look at the tables and the first wait)
    let notices = tables::notices();
    let keeper = Arc::new(Keeper::new(Box::new(tables::Netlink)));
    eng.tables = Some(keeper.clone());
    eng.holds = Some(store.clone());
    eng.hardware = Some(Arc::new(Policy::new(&f.state_dir, &f.run_dir)));
    eng.ufw_active = Some(crate::hostfw::ufw_active);
    eng.exchange_root = f.exchange_root.clone();
    eng.subnets = Some(Subnets { path: sys::join(&[&f.state_dir, "subnets.json"]), in_use: None });
    eng.images = Some(Arc::new(Proofs::new(&sys::join(&[&f.state_dir, image::PROOFS_FILE]), 0)));
    eng.sinkhole = Some(Arc::new(sinkhole::Service::new(log.clone())));
    let recordings = Arc::new(netcap::Service::new(log.clone(), &f.state_dir));
    recordings.tidy();
    eng.netcap = Some(recordings);
    let eng = Arc::new(eng);
    // before anything else: what follows can wait for libvirt, and a guest whose table went while the service was off runs without one
    keeper.look_at_tables(&eng);

    let mut mgr = Manager::new(&f.profile_dir, &f.state_dir, eng.clone(), Arc::new(runs::Ssh), log.clone());
    sys::mkdir_all(&f.inbox, 0o700).map_err(|e| sys::go_path_error("mkdir", &f.inbox, &e))?;
    let _ = sys::chmod(&f.inbox, 0o700);
    mgr.sample_dir = f.inbox.clone();
    let marker = f.contained.clone();
    mgr.contained = Some(Box::new(move || std::fs::symlink_metadata(&marker).is_ok()));
    let mgr = runs::into_arc(mgr);
    let n = mgr.reap_orphans();
    if n > 0 {
        eprintln!("limbo serve: destroyed {n} guest(s) left by an interrupted run");
    }
    reattach_sinkholes(&eng, &f.state_dir);

    let exch = exchange::Service {
        root: f.exchange_root.clone(),
        scratch: sys::join(&[&f.state_dir, "exchange-scratch"]),
        held: sys::join(&[&f.state_dir, "exchange-held"]),
        scanner: Some(Box::new(exchange::ClamAV::default())),
        events: Some(log.clone()),
        turns: exchange::Turns::default(),
    };
    let mut inst = instances::Service::new(&f.instances_dir, &f.state_dir, &f.limbo_root, &f.exchange_root, eng.clone());
    inst.holds = Some(store.clone());
    inst.events = Some(log.clone());
    inst.host_limits = Some(instances::host_limits);
    // a new instance's processors and memory when its manifest names none (LIM-22): read at each registration
    let settings_path = f.settings.clone();
    inst.defaults = Some(Box::new(move || {
        let (s, _) = crate::settings::load(&settings_path, true);
        (s.default_cpus, s.default_memory_mb)
    }));
    let licenses: Option<Arc<license::Store>> = match license::Store::open(&f.licenses_dir, true) {
        Ok(l) => Some(Arc::new(l)),
        Err(e) => {
            eprintln!("limbo serve: Windows licenses unavailable: {e}");
            None
        }
    };
    if let Some(l) = &licenses {
        let l = l.clone();
        inst.license_of = Some(Box::new(move |g: &str| l.assigned_to(g).unwrap_or_default()));
    }
    inst.tear_down_stopped(&mut |line| eprintln!("limbo serve: {line}"));
    let views = crate::views::Views::new(eng.clone(), store.clone(), crate::viewer::FILE);
    let srv = Arc::new(Server {
        store,
        actions: Arc::new(api::EngineActions(eng.clone())),
        events: log.clone(),
        runs: Some(mgr.clone() as Arc<dyn api::RunService>),
        instances: Some(Arc::new(inst)),
        licenses: licenses.map(|l| l as Arc<dyn api::LicenseService>),
        settings: Some(Arc::new(SettingsFile { path: f.settings.clone(), require_root: true })),
        exchange: Some(Arc::new(exch)),
        views: Some(Arc::new(views)),
        kvm,
    });

    sys::mkdir_all(&f.run_dir, 0o755).map_err(|e| sys::go_path_error("mkdir", &f.run_dir, &e))?;
    let mut socks: Vec<(&str, Principal, u32, String)> = vec![
        ("admin.sock", Principal::Admin, 0o600, String::new()),
        ("control.sock", Principal::Control, 0o660, f.heimdall_group.clone()),
        ("agent.sock", Principal::Agent, 0o660, f.agent_group.clone()),
    ];
    if osuser::group_gid(&f.users_group).is_some() {
        socks.push(("user.sock", Principal::User, 0o660, f.users_group.clone()));
    } else {
        eprintln!(
            "limbo: group {} not found; user.sock (the Settings page) is not offered. Run: sudo limbo setup",
            gotext::quote(&f.users_group)
        );
    }
    // signals are taken through a signalfd, so every thread made from here on has them blocked
    let sigfd = block_signals()?;
    match notices {
        Ok(fd) => {
            let eng = eng.clone();
            // (without the thread, the tables that were taken above stay so)
            let _ = std::thread::Builder::new().name("tables".into()).stack_size(512 << 10).spawn(move || keeper.watch(&eng, &fd));
        }
        Err(e) => eprintln!("limbo serve: nobody will notice when a guest's firewall table is taken away: {}", sys::go_err(&e)),
    }
    let mut listeners: Vec<(UnixListener, Principal, String)> = vec![];
    for (name, who, mode, group) in &socks {
        let path = sys::join(&[&f.run_dir, name]);
        match listen(&path, *mode, group) {
            Ok(l) => {
                eprintln!("limbo: {} listening on {path} (mode {:o}, group {})", who.as_str(), mode, gotext::quote(group));
                l.set_nonblocking(true).map_err(|e| sys::go_err(&e))?;
                listeners.push((l, *who, path));
            }
            Err(e) => {
                for (_, _, p) in &listeners {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
        }
    }
    let nflog = match flows::listen(crate::policy::NFLOG_GROUP) {
        Ok(fd) => Some(fd),
        Err(e) => {
            eprintln!("limbo serve: guest network events unavailable: {e}");
            None
        }
    };
    let r = serve_loop(&srv, &listeners, nflog.as_ref(), &sigfd, &agg, &f.state_dir);
    if let Some(views) = &srv.views {
        views.end(VIEWS_END);
    }
    for (_, _, p) in &listeners {
        let _ = std::fs::remove_file(p);
    }
    r
}

fn serve_loop(
    srv: &Arc<Server>,
    listeners: &[(UnixListener, Principal, String)],
    nflog_fd: Option<&OwnedFd>,
    sigfd: &OwnedFd,
    agg: &Arc<Mutex<Aggregator>>,
    state_dir: &str,
) -> Result<(), String> {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut buf = vec![0u8; 1 << 16];
    let mut last_trim = std::time::Instant::now();
    let mut nflog = nflog_fd;
    // the flows' "first time" memory, written at most every 30 s while it changes, and at the stop (LIM-6)
    const KEEP_EVERY: Duration = Duration::from_secs(30);
    let mut unsaved = false;
    let mut last_save = std::time::Instant::now();
    let keep = |agg: &Arc<Mutex<Aggregator>>| {
        if let Err(e) = crate::flowmem::save(state_dir, &agg.lock().unwrap_or_else(|e| e.into_inner())) {
            eprintln!("limbo serve: the flows seen could not be kept for a restart: {}", sys::go_err(&e));
        }
    };
    let slots: Vec<Arc<Slots>> = listeners.iter().map(|_| Arc::default()).collect();
    let refused = Arc::<Slots>::default();
    loop {
        // a socket that is full is asked again soon, and meanwhile the others are served
        let full: Vec<bool> = slots.iter().map(|s| s.full()).collect();
        let events = |full: &bool| if *full { PollFlags::empty() } else { PollFlags::IN };
        let mut fds: Vec<PollFd> = listeners.iter().zip(&full).map(|((l, _, _), f)| PollFd::new(l, events(f))).collect();
        fds.push(PollFd::new(sigfd, PollFlags::IN));
        if let Some(n) = nflog {
            fds.push(PollFd::new(n, PollFlags::IN));
        }
        // waiting forever unless the flows' memory has something to write later
        let save = unsaved.then(|| KEEP_EVERY.saturating_sub(last_save.elapsed()));
        let look = full.contains(&true).then_some(Duration::from_millis(20));
        let wait = [save, look].into_iter().flatten().min();
        let wait = wait.map(|d| rustix::event::Timespec { tv_sec: d.as_secs() as i64, tv_nsec: i64::from(d.subsec_nanos()) });
        match poll(&mut fds, wait.as_ref()) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(format!("serve: poll: {}", sys::go_err(&e.into()))),
        }
        let ready: Vec<bool> = fds.iter().map(|p| !p.revents().is_empty()).collect();
        drop(fds);
        if ready[listeners.len()] {
            if unsaved || agg.lock().unwrap_or_else(|e| e.into_inner()).take_changed() {
                keep(agg);
            }
            return Ok(());
        }
        for (i, (l, who, _)) in listeners.iter().enumerate() {
            if !ready[i] {
                continue;
            }
            for _ in 0..AT_ONCE {
                if slots[i].full() {
                    break;
                }
                let Ok((s, _)) = l.accept() else { break };
                let _ = s.set_nonblocking(false);
                let peer = peer_of(&s);
                let Some((slot, busy)) = place(&slots[i], &refused, *who, peer.uid) else { continue };
                let srv = srv.clone();
                let who = *who;
                // (a thread that cannot be made drops its slot too)
                let _ = conn_thread(move || {
                    let _slot = slot;
                    match busy {
                        true => refuse(s),
                        false => answer(srv, who, peer, s, http::Times::USUAL),
                    }
                });
            }
        }
        if let Some(n) = nflog {
            if ready[listeners.len() + 1] {
                loop {
                    match rustix::io::read(n, &mut buf[..]) {
                        Ok(0) => break,
                        Ok(k) => {
                            let mut a = agg.lock().unwrap_or_else(|e| e.into_inner());
                            for (prefix, payload) in flows::parse_messages(&buf[..k]) {
                                if let Some(p) = flows::decode(&prefix, &payload) {
                                    a.handle(&p);
                                }
                            }
                        }
                        // ENOBUFS: the kernel dropped copies we were too slow for
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(rustix::io::Errno::INTR) | Err(rustix::io::Errno::NOBUFS) => continue,
                        Err(e) => {
                            eprintln!("limbo serve: guest network events stopped: flows: reading NFLOG: {}", sys::go_err(&e.into()));
                            nflog = None;
                            break;
                        }
                    }
                }
            }
        }
        unsaved |= agg.lock().unwrap_or_else(|e| e.into_inner()).take_changed();
        if unsaved && last_save.elapsed() >= KEEP_EVERY {
            keep(agg);
            unsaved = false;
            last_save = std::time::Instant::now();
        }
        // freed heap goes back to the system at most once a minute (a burst of requests or a run leaves none behind)
        if last_trim.elapsed() > Duration::from_secs(60) && CONNS.load(Ordering::SeqCst) == 0 {
            // SAFETY: malloc_trim only returns free memory to the system
            unsafe {
                libc::malloc_trim(0);
            }
            last_trim = std::time::Instant::now();
        }
        let _ = (sigfd.as_fd().as_raw_fd(), &listeners);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CmdErr, Ctx, Runner};
    use crate::events::Recorder;
    use std::io::{Read, Write};
    use std::sync::{mpsc, Condvar};
    use std::time::Instant;

    #[test]
    fn each_account_has_its_part_of_a_socket_and_gets_it_back() {
        let slots = Arc::<Slots>::default();
        let of = |uid: u32| slots.take(Some(uid), MAX_OF_ACCOUNT);
        let ann: Vec<Slot> = (0..MAX_OF_ACCOUNT).map(|_| of(1000).unwrap()).collect();
        assert!(of(1000).is_none() && !slots.full());
        let others: Vec<Slot> = (1001..1004).flat_map(|uid| (0..MAX_OF_ACCOUNT).map(move |_| uid)).map(|uid| of(uid).unwrap()).collect();
        assert!(slots.full());
        drop(ann);
        assert!(!slots.full() && of(1003).is_none());
        // (the one that was only tried is free again, and nothing is remembered of an account that has none)
        assert!(of(1000).is_some());
        drop(others);
        assert!(slots.lock().is_empty());

        // LIM-61: whoever takes on the ids that belong to an account without a name of their own stays one of them
        let me = rustix::process::getuid().as_raw();
        let nobodys: Vec<u32> = (3_000_000_000..).filter(|u| osuser::user_name(*u).is_none()).take(4).collect();
        assert_eq!((account(Some(me)), account(Some(0)), account(None)), (osuser::user_name(me).is_some().then_some(me), Some(0), None));
        let theirs: Vec<Slot> =
            nobodys.iter().cycle().take(4 * MAX_OF_ACCOUNT).filter_map(|u| slots.take(account(Some(*u)), MAX_OF_ACCOUNT)).collect();
        assert_eq!((theirs.len(), slots.full()), (MAX_OF_ACCOUNT, false));
    }

    #[test]
    fn as_many_as_are_answered_are_told_to_wait_and_the_rest_are_let_go() {
        // (all of Sarina's requests come from one account)
        let roots = [Principal::Admin, Principal::Control, Principal::Agent].map(|who| (who, MAX_CONNS));
        for (who, most) in roots.into_iter().chain([(Principal::User, MAX_OF_ACCOUNT)]) {
            let (its, refused) = (Arc::<Slots>::default(), Arc::<Slots>::default());
            let all: Vec<_> = (0..MAX_CONNS + 2 * MAX_OF_ACCOUNT).map_while(|_| place(&its, &refused, who, Some(0))).collect();
            assert_eq!(all.iter().map(|(_, busy)| *busy).collect::<Vec<_>>(), [vec![false; most], vec![true; MAX_OF_ACCOUNT]].concat());
            drop(all);
            assert!(place(&its, &refused, who, Some(0)).is_some_and(|(_, busy)| !busy));
        }
        // whoever is told so and sends nothing does not keep that place either
        let ((a, _b), t) = (UnixStream::pair().unwrap(), Instant::now());
        refuse(a);
        assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    }

    /// LIM-61: a time each for the head, the body and the answer: a request that comes slowly, and one whose work takes longer than any of
    /// them (a start may), are answered all the same.
    #[test]
    fn each_part_of_a_request_has_its_own_time() {
        /// A hold that takes its time.
        struct Slow(Duration);
        impl Runner for Slow {
            fn run(&self, _: &Ctx, _: &str, _: &str, _: &[String]) -> Result<(), CmdErr> {
                std::thread::sleep(self.0);
                Ok(())
            }
            fn output(&self, _: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
                Ok(String::new())
            }
        }
        struct Clean;
        impl exchange::Scanner for Clean {
            fn scan(&self, _: &str) -> Result<(String, String), String> {
                Ok((exchange::CLEAN.into(), String::new()))
            }
        }
        let ms = Duration::from_millis;
        let dir = std::env::temp_dir().join(format!("limbo-times-{}-{}", std::process::id(), sys::rand_hex(6)));
        let d = dir.to_string_lossy().into_owned();
        let events = Arc::new(Recorder::default());
        let srv = Arc::new(Server {
            views: None,
            store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
            actions: Arc::new(api::EngineActions(Arc::new(Engine::new(Arc::new(Slow(ms(2500))), events.clone(), &format!("{d}/state"))))),
            events,
            runs: None,
            instances: None,
            licenses: None,
            settings: None,
            exchange: Some(Arc::new(exchange::Service {
                root: format!("{d}/exchange"),
                scratch: format!("{d}/scratch"),
                held: format!("{d}/held"),
                scanner: Some(Box::new(Clean)),
                events: None,
                turns: exchange::Turns::default(),
            })),
            kvm: || false,
        });
        let times = http::Times { head: ms(1500), body: ms(2000) };
        let begin = |who: Principal| {
            let ((a, b), srv) = (UnixStream::pair().unwrap(), srv.clone());
            b.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            (conn_thread(move || answer(srv, who, Peer::default(), a, times)).unwrap(), b)
        };
        let rest = |mut b: UnixStream| {
            let mut answer = String::new();
            b.read_to_string(&mut answer).map(|_| answer).unwrap_or_default()
        };
        // a body of brackets in brackets is refused as any other that is no request, and does not end the daemon: it is no deeper than
        // the stack is large, also where it is read and dropped again
        for (n, why) in [(30_000, "exceeded max depth"), (crate::gojson::MAX_DEPTH, "cannot unmarshal array")] {
            let ((one, mut b), body) = (begin(Principal::Control), "[".repeat(n) + &"]".repeat(n));
            write!(b, "POST /v1/quarantine HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            let a = rest(b);
            assert!(a.starts_with("HTTP/1.1 400") && a.contains(why), "{a}");
            one.join().unwrap();
        }
        // nothing comes: it ends by itself
        let ((one, b), t) = (begin(Principal::Control), Instant::now());
        assert_eq!(rest(b), "");
        assert!(t.elapsed() >= ms(1400) && t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
        one.join().unwrap();
        // the body comes when the head's time is over, and the hold takes longer than the body's
        let (one, mut b) = begin(Principal::Control);
        let body = r#"{"guest":"lab","reason":"probed the host","level":"isolate"}"#;
        write!(b, "POST /v1/quarantine HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
        std::thread::sleep(ms(1700));
        b.write_all(body.as_bytes()).unwrap();
        let (t, a) = (Instant::now(), rest(b));
        assert!(a.starts_with("HTTP/1.1 ") && t.elapsed() > ms(2000), "{:?} {a}", t.elapsed());
        one.join().unwrap();
        // a file of 4 MiB has 16 s more than another answer: whoever begins to read it late has all of it
        std::fs::create_dir_all(format!("{d}/exchange/lab")).unwrap();
        std::fs::write(format!("{d}/exchange/lab/file"), "x".repeat(4 << 20)).unwrap();
        let ((one, mut b), body) = (begin(Principal::Admin), r#"{"path":"file"}"#);
        write!(b, "POST /v1/exchange/lab/take HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        std::thread::sleep(ms(3000));
        assert!(rest(b).len() > 4 << 20);
        one.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// LIM-61: a guest makes folders in folders in its outbox, as deep as a path can be: whoever asks for the status has them counted, on
    /// the small stack of a connection.
    #[test]
    fn the_status_counts_an_outbox_of_folders_in_folders() {
        let dir = std::env::temp_dir().join(format!("limbo-deep-{}", sys::rand_hex(3)));
        let d = dir.to_string_lossy().into_owned();
        std::fs::create_dir_all(format!("{d}/images")).unwrap();
        let down = format!("{d}/e/lab/{}", "a/".repeat(1900));
        std::fs::create_dir_all(&down).unwrap();
        std::fs::write(format!("{down}b"), vec![1; 100_000]).unwrap();
        let events = Arc::new(Recorder::default());
        let eng = Arc::new(Engine::new(Arc::new(Hangs::default()), events.clone(), &format!("{d}/state")));
        let srv = Arc::new(Server {
            store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
            actions: Arc::new(api::EngineActions(eng.clone())),
            events,
            runs: None,
            instances: Some(Arc::new(instances::Service::new(&format!("{d}/i"), &format!("{d}/state"), &d, &format!("{d}/e"), eng))),
            licenses: None,
            settings: None,
            exchange: None,
            views: None,
            kvm: || false,
        });
        let (a, mut b) = UnixStream::pair().unwrap();
        let one = conn_thread(move || answer(srv, Principal::User, Peer::default(), a, http::Times::USUAL)).unwrap();
        b.write_all(b"GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut a = String::new();
        b.read_to_string(&mut a).unwrap();
        one.join().unwrap();
        let counted = a.split_once("\"exchange_bytes\":").and_then(|(_, n)| n.split([',', '}']).next()?.parse::<u64>().ok());
        assert!(counted.is_some_and(|n| n >= 100_000), "{a}");
        // (std would hold a file open for each)
        assert!(std::process::Command::new("rm").args(["-rf", &d]).status().unwrap().success());
    }

    /// LIM-73: a connection that stays is there until whoever asked goes, or until it is told that there is nothing more.
    #[test]
    fn a_connection_that_stays_lives_as_long_as_the_other_end() {
        let start = |more: http::Stays| {
            let (a, b) = UnixStream::pair().unwrap();
            let t = conn_thread(move || stay(&a, &http::Until::new(&a, Duration::from_secs(5)), Duration::from_secs(5), more)).unwrap();
            (t, b)
        };
        let mut said = vec![None, Some("two\n".into()), Some(String::new()), Some("one\n".to_string())];
        let (t, mut b) = start(Box::new(move |over| if over { Some("the end\n".into()) } else { said.pop().unwrap() }));
        let mut all = String::new();
        b.read_to_string(&mut all).unwrap();
        t.join().unwrap();
        assert_eq!(all, "one\ntwo\nthe end\n");
        let (t, mut b) = start(Box::new(|over| Some(if over { "the end\n" } else { "" }.into())));
        std::thread::sleep(Duration::from_millis(1200));
        assert!(!t.is_finished());
        // (one that closes only its own side hears the end)
        b.shutdown(std::net::Shutdown::Write).unwrap();
        all.clear();
        b.read_to_string(&mut all).unwrap();
        t.join().unwrap();
        assert_eq!(all, "the end\n");
        let (t, b) = start(Box::new(|_| Some(String::new())));
        drop(b);
        t.join().unwrap();
    }

    /// Libvirt, whose `start` waits for ever, as one does whose QEMU opens a pipe.
    #[derive(Default)]
    struct Stuck {
        ends: Mutex<bool>,
        told: Condvar,
        starts: AtomicUsize,
    }

    impl Runner for Stuck {
        fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
            if name == "virsh" && args[2] == "start" {
                self.starts.fetch_add(1, Ordering::SeqCst);
                let mut ends = self.ends.lock().unwrap();
                while !*ends {
                    ends = self.told.wait(ends).unwrap();
                }
            }
            Ok(())
        }
        fn output(&self, _: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
            Ok(String::new())
        }
    }

    /// Libvirt hangs: `virsh` is ended at the end of its time.
    #[derive(Default)]
    struct Hangs(Mutex<Vec<String>>);

    impl Runner for Hangs {
        fn run(&self, ctx: &Ctx, _: &str, name: &str, _: &[String]) -> Result<(), CmdErr> {
            self.0.lock().unwrap().push(name.into());
            if name != "virsh" {
                return Ok(());
            }
            let t = Instant::now();
            while !ctx.done() && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(CmdErr { no_answer: true, ..CmdErr::new("virsh: signal: killed".into()) })
        }
        fn output(&self, _: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
            Err(CmdErr::new("not asked for".into()))
        }
    }

    /// LIM-61: Heimdall waits 10 s for a hold. A libvirt that does not say whether the guest is there does not keep the firewall from
    /// closing around it.
    #[test]
    fn a_hold_does_not_wait_for_a_libvirt_that_hangs() {
        let dir = std::env::temp_dir().join(format!("limbo-hangs-{}-{}", std::process::id(), sys::rand_hex(6)));
        let d = dir.to_string_lossy().into_owned();
        let (libvirt, events) = (Arc::new(Hangs::default()), Arc::new(Recorder::default()));
        let srv = Server {
            store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
            actions: Arc::new(api::EngineActions(Arc::new(Engine::new(libvirt.clone(), events.clone(), &format!("{d}/state"))))),
            events,
            runs: None,
            instances: None,
            licenses: None,
            settings: None,
            exchange: None,
            views: None,
            kvm: || false,
        };
        let m = crate::manifest::Manifest { name: "lab".into(), ..Default::default() };
        let t = Instant::now();
        assert!(srv.actions.defined(&m));
        srv.actions.hold(&m, "restrict").unwrap();
        assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
        assert_eq!(*libvirt.0.lock().unwrap(), ["virsh", "nft"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ask(path: &str, method: &str, what: &str, body: &str) -> io::Result<String> {
        let mut s = UnixStream::connect(path)?;
        s.set_read_timeout(Some(Duration::from_secs(60)))?;
        write!(s, "{method} {what} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len())?;
        let mut answer = String::new();
        s.read_to_string(&mut answer)?;
        Ok(answer)
    }

    /// LIM-61: starts that hang, asked for again and again by one account, take its own part of user.sock and nothing else.
    #[test]
    fn requests_that_hang_hold_up_nobody_else() {
        let dir = std::env::temp_dir().join(format!("limbo-lim61-{}-{}", std::process::id(), sys::rand_hex(6)));
        let d = dir.to_string_lossy().into_owned();
        for sub in ["state", "instances", "exchange", "run"] {
            std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
        }
        let image = format!("{d}/base.qcow2");
        std::fs::write(&image, [&b"QFI\xfb"[..], &[0; 60]].concat()).unwrap();
        let sha = image::hash_open(&std::fs::File::open(&image).unwrap()).unwrap();
        let (libvirt, events) = (Arc::new(Stuck::default()), Arc::new(Recorder::default()));
        let mut eng = Engine::new(libvirt.clone(), events.clone(), &format!("{d}/state"));
        eng.subnets = Some(Subnets { path: format!("{d}/state/subnets.json"), in_use: Some(Vec::new) });
        let eng = Arc::new(eng);
        let mut inst = instances::Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng.clone());
        inst.patience = Duration::from_secs(3);
        let root = instances::Caller { admin: true, uid: 0, user: "root".into() };
        let m = format!(
            r#"{{"name":"lab","os":"linux","image":{{"path":"{image}","sha256":"{sha}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}}}"#
        );
        inst.add(&crate::manifest::parse(m.as_bytes()).unwrap(), "", &root).unwrap();
        let srv = Arc::new(Server {
            store: Arc::new(Store::open(&format!("{d}/q")).unwrap()),
            actions: Arc::new(api::EngineActions(eng)),
            events: events.clone(),
            runs: None,
            instances: Some(Arc::new(inst)),
            licenses: None,
            settings: None,
            exchange: None,
            views: None,
            kvm: || false,
        });
        let at = |name: &str| format!("{d}/run/{name}");
        let listeners =
            [("control.sock", Principal::Control), ("admin.sock", Principal::Admin), ("user.sock", Principal::User)].map(|(n, who)| {
                let l = UnixListener::bind(at(n)).unwrap();
                l.set_nonblocking(true).unwrap();
                (l, who, at(n))
            });
        let (ended, mut end) = UnixStream::pair().unwrap();
        let agg = Arc::new(Mutex::new(Aggregator::new(None, Time::now)));
        let state = format!("{d}/state");
        let serving = std::thread::spawn(move || {
            let r = serve_loop(&srv, &listeners, None, &ended.into(), &agg, &state);
            // SAFETY: a plain timespec of this thread, filled by the call
            let worked = unsafe {
                let mut t: libc::timespec = std::mem::zeroed();
                assert_eq!(libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t), 0);
                Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
            };
            (r, worked)
        });

        // 200 programs of one account, each with a start of the guest whose start hangs
        let (tx, answers) = mpsc::channel();
        for _ in 0..200 {
            let (tx, sock) = (tx.clone(), at("user.sock"));
            std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn(move || tx.send(ask(&sock, "POST", "/v1/instances/lab/start", r#"{"network":"none"}"#).unwrap_or_default()))
                .unwrap();
        }
        let t = Instant::now();
        while libvirt.starts.load(Ordering::SeqCst) == 0 {
            assert!(t.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
        }
        // (time for all of them to be there)
        std::thread::sleep(Duration::from_millis(500));
        for (sock, method, what, body, says) in [
            (
                "control.sock",
                "POST",
                "/v1/quarantine",
                r#"{"guest":"lab","reason":"probed the host","level":"isolate"}"#,
                "\"applied\":true",
            ),
            ("admin.sock", "GET", "/v1/instances", "", "\"name\":\"lab\""),
        ] {
            let t = Instant::now();
            let a = ask(&at(sock), method, what, body).unwrap();
            assert!(a.starts_with("HTTP/1.1 200") && a.contains(says), "{sock}: {a}");
            assert!(t.elapsed() < Duration::from_secs(1), "{sock}: {:?}", t.elapsed());
        }
        assert_eq!(libvirt.starts.load(Ordering::SeqCst), 1);

        // all but the first are answered, or let go, while that one still hangs
        let count = |all: &[String], what: &str| all.iter().filter(|a| a.contains(what)).count();
        let most: Vec<String> = (0..199).map(|_| answers.recv_timeout(Duration::from_secs(30)).unwrap()).collect();
        assert_eq!(count(&most, "is already being started, stopped, or changed"), MAX_OF_ACCOUNT - 1);
        let busy = count(&most, "\"code\":\"busy\"");
        assert!(busy >= 1 && busy + count(&most, "HTTP/1.1") >= MAX_OF_ACCOUNT, "{busy}");
        assert!(most.iter().filter(|a| a.contains("busy")).all(|a| a.starts_with("HTTP/1.1 503 ")));
        assert!(most.iter().all(|a| a.is_empty() || a.contains("already")), "{most:?}");
        // and the account is heard again
        let a = ask(&at("user.sock"), "GET", "/v1/instances", "").unwrap();
        assert!(a.starts_with("HTTP/1.1 200"), "{a}");

        // a socket that is full of requests which do not go on waits by itself: the hold and the other accounts do not
        let head = |sock: &str| {
            let mut s = UnixStream::connect(at(sock)).unwrap();
            s.write_all(b"POST /v1/instances HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n").unwrap();
            s
        };
        let mut waiting: Vec<UnixStream> = (0..MAX_CONNS).map(|_| head("admin.sock")).collect();
        let mut later = UnixStream::connect(at("admin.sock")).unwrap();
        later.write_all(b"GET /v1/instances HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        later.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
        assert!(later.read(&mut [0; 1]).is_err(), "there is a place left on admin.sock");
        for (sock, method, what, body) in [
            ("control.sock", "POST", "/v1/quarantine", r#"{"guest":"lab","reason":"once more","level":"isolate"}"#),
            ("user.sock", "GET", "/v1/instances", ""),
        ] {
            let t = Instant::now();
            let a = ask(&at(sock), method, what, body).unwrap();
            assert!(a.starts_with("HTTP/1.1 200") && t.elapsed() < Duration::from_secs(1), "{sock}: {:?} {a}", t.elapsed());
        }
        waiting.pop();
        later.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        assert_eq!(later.read(&mut [0; 1]).unwrap(), 1);
        drop(waiting);

        *libvirt.ends.lock().unwrap() = true;
        libvirt.told.notify_all();
        let last = answers.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(last.starts_with("HTTP/1.1 "), "{last}");
        end.write_all(b"x").unwrap();
        let (r, worked) = serving.join().unwrap();
        r.unwrap();
        // (a full socket is looked at now and then, not all the time)
        assert!(worked < Duration::from_millis(400), "{worked:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
