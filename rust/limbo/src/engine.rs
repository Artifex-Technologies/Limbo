//! Bringing a guest up and down (Go: internal/engine and internal/runner). The ordering rule that matters: the guest's
//! firewall table is loaded before the guest starts, and anything that fails after partial setup is torn back down. All
//! side effects go through a Runner, so the tests and the Go fixtures compare the exact command sequence.

use crate::events::{self, Emitter};
use crate::hostpolicy::{Policy, Refused};
use crate::image::{CheckErr, Proofs};
use crate::manifest::{self, Manifest};
use crate::quarantine::{self, Holder};
use crate::virt::{self, Subnets};
use crate::{detail, disk, exchange, gotext, hostfw, license, machine, policy, sinkhole, sys, Detail};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const CONNECT: &str = "qemu:///system";

/// The last line `virsh destroy` writes for a domain that is defined but not running (libvirt's "operation invalid"
/// for an inactive domain): a guest that powered itself off or crashed (`on_poweroff` and `on_crash` are destroy).
const DESTROY_NOT_RUNNING: &str = "error: Requested operation is not valid: domain is not running";

const NO_SUCH_FILE: &str = "No such file or directory";

/// Held shared by every start, from before it takes the guest's subnet until it is over, and alone by the daemon's pass over
/// stopped guests ([`Engine::no_start_under_way`]), so a guest that is being started is never taken for a stopped one.
const STARTS_LOCK: &str = "starts.lock";

/// How often a start that waits for the installation CD looks whether it is time for the key, and whether its guest is there.
const LOOK_AGAIN: Duration = Duration::from_millis(200);

/// How long a start or a stop waits for another one that makes or removes the same guest's things: one that hangs must not
/// keep a guest from being stopped.
const OTHERS_TAKE: Duration = Duration::from_secs(60);

/// How long libvirt has to say which guests there are: whoever asks, and whoever waits for them, must not hang with it.
pub const ASK_LIBVIRT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });

/// `virsh destroy` failed only because the domain was not running: there was nothing to stop (LIM-36). Exactly
/// libvirt's answer as the last line of what virsh wrote; any other failure, a different wording included, is one.
fn not_running(e: &EngineErr) -> bool {
    let EngineErr::Cmd(c) = e else { return false };
    let last = c.text.rsplit('\n').next().unwrap_or_default();
    !c.not_found && (last == DESTROY_NOT_RUNNING || last.ends_with(&format!(": {DESTROY_NOT_RUNNING}")))
}

/// `virsh net-destroy` failed only because the guest's network was not active, as after a restart of the host (LIM-39):
/// libvirt's answer as the last line, as above. Any other failure is one.
fn network_not_active(e: &EngineErr, network: &str) -> bool {
    let EngineErr::Cmd(c) = e else { return false };
    let last = c.text.rsplit('\n').next().unwrap_or_default();
    let gone = format!("error: Requested operation is not valid: network '{network}' is not active");
    !c.not_found && (last == gone || last.ends_with(&format!(": {gone}")))
}

/// `nft delete table` failed only because there is no such table, as after a restart of the host (LIM-39).
fn no_such_table(e: &CmdErr) -> bool {
    // nft's message, then the command with the table underlined; it may name a table that looks alike
    let Some((_, said)) = e.text.split_once(": Error: ") else { return false };
    let said = said.strip_prefix("Could not process rule: ").unwrap_or(said);
    let line = said.split('\n').next().unwrap_or_default();
    !e.not_found && (line == NO_SUCH_FILE || line.starts_with(&format!("{NO_SUCH_FILE}; did you mean table ")))
}

/// Go's context, as far as the engine needs it: a deadline and cancel flags (a child is cancelled with its parents).
#[derive(Clone, Default)]
pub struct Ctx {
    pub deadline: Option<Instant>,
    pub cancels: Vec<Arc<AtomicBool>>,
}

impl Ctx {
    pub fn background() -> Ctx {
        Ctx::default()
    }
    pub fn with_timeout(&self, d: Duration) -> Ctx {
        let dl = Instant::now() + d;
        Ctx { deadline: Some(self.deadline.map_or(dl, |x| x.min(dl))), cancels: self.cancels.clone() }
    }
    /// A child context and the flag that cancels it.
    pub fn with_cancel(&self) -> (Ctx, Arc<AtomicBool>) {
        let c = Arc::new(AtomicBool::new(false));
        let mut child = self.clone();
        child.cancels.push(c.clone());
        (child, c)
    }
    pub fn deadline_exceeded(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
    pub fn cancelled(&self) -> bool {
        self.cancels.iter().any(|c| c.load(Ordering::SeqCst))
    }
    pub fn done(&self) -> bool {
        self.deadline_exceeded() || self.cancelled()
    }
}

/// Why a command failed, as Go's exec reports it, with what runs classify on.
#[derive(Clone, Debug, PartialEq)]
pub struct CmdErr {
    pub text: String,
    pub not_found: bool,
}

/// Executes host commands. `Exec` is the real one; the tests record instead.
pub trait Runner: Send + Sync {
    fn run(&self, ctx: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr>;
    fn output(&self, ctx: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr>;
}

pub struct Exec;

/// Waits for a child until it exits or the context ends (then it is killed): (status, killed). The wait sleeps in
/// poll(2) on a pidfd, so a command's end is seen at once; a cancel is noticed within 100 ms.
pub fn wait_ctx(ctx: &Ctx, child: &mut std::process::Child) -> std::io::Result<(std::process::ExitStatus, bool)> {
    if ctx.deadline.is_none() && ctx.cancels.is_empty() {
        return child.wait().map(|s| (s, false));
    }
    let pidfd = rustix::process::Pid::from_raw(child.id() as i32)
        .and_then(|p| rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()).ok());
    loop {
        if let Some(s) = child.try_wait()? {
            return Ok((s, false));
        }
        if ctx.done() {
            let _ = child.kill();
            return child.wait().map(|s| (s, true));
        }
        let mut wait_ms: u64 = 100;
        if let Some(d) = ctx.deadline {
            wait_ms = wait_ms.min(d.saturating_duration_since(Instant::now()).as_millis() as u64 + 1);
        }
        match &pidfd {
            Some(fd) => {
                let mut fds = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
                let t = rustix::event::Timespec { tv_sec: (wait_ms / 1000) as i64, tv_nsec: ((wait_ms % 1000) * 1_000_000) as i64 };
                let _ = rustix::event::poll(&mut fds, Some(&t));
            }
            None => std::thread::sleep(Duration::from_millis(wait_ms.min(25))),
        }
    }
}

pub fn status_text(s: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (s.code(), s.signal()) {
        (Some(c), _) => format!("exit status {c}"),
        (None, Some(sig)) => format!("signal: {}", signal_name(sig)),
        _ => "exit status -1".into(),
    }
}

fn signal_name(sig: i32) -> &'static str {
    match sig {
        libc::SIGKILL => "killed",
        libc::SIGTERM => "terminated",
        libc::SIGINT => "interrupt",
        libc::SIGSEGV => "segmentation fault",
        libc::SIGABRT => "aborted",
        libc::SIGPIPE => "broken pipe",
        libc::SIGHUP => "hangup",
        _ => "signal",
    }
}

/// exec.LookPath's error, as Go words it.
pub fn not_found(name: &str) -> CmdErr {
    CmdErr { text: format!("exec: {}: executable file not found in $PATH", gotext::quote(name)), not_found: true }
}

fn cmd_err(name: &str, args: &[String], what: &str, stderr: &[u8]) -> String {
    format!("{name} {}: {what}: {}", args.join(" "), gotext::trim_space(&gotext::lossy(stderr)))
}

/// A command is not begun once its context is over.
fn not_over(ctx: &Ctx, name: &str, args: &[String]) -> Result<(), CmdErr> {
    if !ctx.done() {
        return Ok(());
    }
    let why = if ctx.cancelled() { "context canceled" } else { "context deadline exceeded" };
    Err(CmdErr { text: cmd_err(name, args, why, b""), not_found: false })
}

impl Runner for Exec {
    fn run(&self, ctx: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        not_over(ctx, name, args)?;
        let Some(path) = exchange::look_path(name) else {
            let nf = not_found(name);
            return Err(CmdErr { text: cmd_err(name, args, &nf.text, b""), not_found: true });
        };
        let mut c = Command::new(path);
        c.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
        c.stdin(if stdin.is_empty() { Stdio::null() } else { Stdio::piped() });
        let mut child = c.spawn().map_err(|e| CmdErr { text: cmd_err(name, args, &sys::go_err(&e), b""), not_found: false })?;
        if !stdin.is_empty() {
            if let Some(mut w) = child.stdin.take() {
                let s = stdin.to_string();
                std::thread::spawn(move || {
                    let _ = w.write_all(s.as_bytes());
                });
            }
        }
        let mut errb = Vec::new();
        let mut se = child.stderr.take();
        let reader = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(s) = se.as_mut() {
                let _ = s.read_to_end(&mut b);
            }
            b
        });
        let (st, _) =
            wait_ctx(ctx, &mut child).map_err(|e| CmdErr { text: cmd_err(name, args, &sys::go_err(&e), b""), not_found: false })?;
        if let Ok(b) = reader.join() {
            errb = b;
        }
        if st.success() {
            return Ok(());
        }
        Err(CmdErr { text: cmd_err(name, args, &status_text(&st), &errb), not_found: false })
    }

    fn output(&self, ctx: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
        not_over(ctx, name, args)?;
        let Some(path) = exchange::look_path(name) else {
            let nf = not_found(name);
            return Err(CmdErr { text: cmd_err(name, args, &nf.text, b""), not_found: true });
        };
        let mut child = Command::new(path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CmdErr { text: cmd_err(name, args, &sys::go_err(&e), b""), not_found: false })?;
        let mut so = child.stdout.take();
        let mut se = child.stderr.take();
        let out_t = std::thread::spawn(move || {
            let mut b = Vec::new();
            let mut chunk = [0u8; 8192];
            if let Some(s) = so.as_mut() {
                while let Ok(n) = s.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    // at most 1 MiB is kept; the rest is read and dropped (Go's limitWriter)
                    let room = (1usize << 20).saturating_sub(b.len());
                    b.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
            b
        });
        let err_t = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(s) = se.as_mut() {
                let _ = s.read_to_end(&mut b);
            }
            b
        });
        let (st, _) = wait_ctx(ctx, &mut child).map_err(|e| CmdErr { text: sys::go_err(&e), not_found: false })?;
        let out = out_t.join().unwrap_or_default();
        let errb = err_t.join().unwrap_or_default();
        if st.success() {
            return Ok(gotext::lossy_owned(out));
        }
        Err(CmdErr { text: cmd_err(name, args, &status_text(&st), &errb), not_found: false })
    }
}

/// What can go wrong in the engine, with what callers tell apart.
#[derive(Clone, Debug, PartialEq)]
pub enum EngineErr {
    Quarantined(String),
    Hardware(Refused),
    NoPolicy,
    Image(CheckErr),
    /// The guest's machine does not do (LIM-54); nothing was changed.
    Machine(machine::Misfit),
    /// A guest of this name runs already (LIM-62), whoever started it; nothing was changed.
    Runs(String),
    /// Someone took the guest down, and what belongs to it with it, before its start was over.
    TakenDown,
    /// The guest could not be stopped, or libvirt did not say that it is off: what belongs to it was left as it is.
    MayRun(String),
    Cmd(CmdErr),
    Other(String),
}

impl std::fmt::Display for EngineErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineErr::Quarantined(r) => write!(f, "engine: guest is quarantined: {r}"),
            EngineErr::Hardware(r) => write!(f, "engine: hardware passthrough denied: {r}"),
            EngineErr::NoPolicy => f.write_str("engine: hardware passthrough denied: no host policy is configured"),
            EngineErr::Image(e) => write!(f, "{e}"),
            EngineErr::Machine(e) => write!(f, "{e}"),
            EngineErr::Runs(g) => {
                write!(f, "engine: a guest named {g} runs already, and nothing was changed: to start it anew, stop it first (limbo down)")
            }
            EngineErr::TakenDown => {
                f.write_str("engine: the guest was taken down while its start waited for the installation CD: no key was pressed")
            }
            EngineErr::Cmd(c) => f.write_str(&c.text),
            EngineErr::MayRun(why) => write!(
                f,
                "{why}\nengine: the guest may still run, so its network, its firewall and its disk stay: once libvirt answers, take it down again"
            ),
            EngineErr::Other(s) => f.write_str(s),
        }
    }
}

impl From<String> for EngineErr {
    fn from(s: String) -> EngineErr {
        EngineErr::Other(s)
    }
}

fn other(e: impl std::fmt::Display) -> EngineErr {
    EngineErr::Other(e.to_string())
}

fn io_other(e: std::io::Error) -> EngineErr {
    EngineErr::Other(sys::go_err(&e))
}

pub struct Engine {
    pub runner: Arc<dyn Runner>,
    pub events: Arc<dyn Emitter>,
    pub state_dir: String,
    pub holds: Option<Arc<dyn Holder>>,
    pub hardware: Option<Arc<Policy>>,
    pub ufw_active: Option<fn() -> bool>,
    pub exchange_root: String,
    pub subnets: Option<Subnets>,
    pub images: Option<Arc<Proofs>>,
    /// The responders of guests in network mode sinkhole; only `limbo serve` has them, so elsewhere such a guest is
    /// refused.
    pub sinkhole: Option<Arc<sinkhole::Service>>,
    /// What a Windows guest with UEFI and a TPM needs to know of this computer (LIM-54).
    pub uefi: machine::Host,
    before: Mutex<BTreeMap<String, Option<BTreeMap<String, String>>>>,
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// Where Up leaves the copy of a guest's manifest.
pub fn manifest_path(state_dir: &str, guest: &str) -> String {
    sys::join(&[state_dir, &format!("{guest}.manifest.json")])
}

/// The manifest Up recorded for a guest, read back by name only.
pub fn load_guest(state_dir: &str, guest: &str) -> Result<Manifest, String> {
    let probe = Manifest { name: guest.to_string(), ..Manifest::default() };
    probe.validate_name()?;
    let m = manifest::load(&manifest_path(state_dir, guest))
        .map_err(|e| format!("engine: no record of a running guest {}: {e}", gotext::quote(guest)))?;
    if m.name != guest {
        return Err(format!("engine: manifest record for {} names a different guest", gotext::quote(guest)));
    }
    Ok(m)
}

impl Engine {
    pub fn new(runner: Arc<dyn Runner>, events: Arc<dyn Emitter>, state_dir: &str) -> Engine {
        Engine {
            runner,
            events,
            state_dir: state_dir.to_string(),
            holds: None,
            hardware: None,
            ufw_active: None,
            exchange_root: String::new(),
            subnets: None,
            images: None,
            sinkhole: None,
            uefi: machine::Host::default(),
            before: Mutex::new(BTreeMap::new()),
        }
    }

    fn emit(&self, kind: &str, guest: &str, d: Detail) -> Result<(), EngineErr> {
        self.events.emit(kind, guest, d).map_err(io_other)
    }

    fn virsh(&self, ctx: &Ctx, args: &[&str]) -> Result<(), EngineErr> {
        let mut a = s(&["-c", CONNECT]);
        a.extend(args.iter().map(|x| x.to_string()));
        self.runner.run(ctx, "", "virsh", &a).map_err(EngineErr::Cmd)
    }

    pub fn check_hardware(&self, m: &Manifest) -> Result<(), EngineErr> {
        if !m.devices.any() {
            return Ok(());
        }
        match &self.hardware {
            None => Err(EngineErr::NoPolicy),
            Some(h) => h.check(m).map_err(EngineErr::Hardware),
        }
    }

    pub fn ready_hardware(&self, m: &Manifest) -> Result<(), EngineErr> {
        if !m.devices.any() {
            return Ok(());
        }
        match &self.hardware {
            None => Err(EngineErr::NoPolicy),
            Some(h) => h.ready(m).map_err(EngineErr::Hardware),
        }
    }

    fn not_held(&self, g: &str) -> Result<(), EngineErr> {
        let Some(rec) = self.holds.as_ref().and_then(|h| h.holding(g)) else { return Ok(()) };
        let reason = format!("guest is quarantined ({}, {})", rec.id, rec.status);
        let _ = self.events.emit(events::GATE_BLOCKED, g, detail([("reason", &reason)]));
        Err(EngineErr::Quarantined(reason))
    }

    fn runs_already(&self, g: &str) -> EngineErr {
        let e = EngineErr::Runs(g.into());
        let _ = self.events.emit(events::GATE_BLOCKED, g, detail([("reason", &e.to_string())]));
        e
    }

    /// Verifies, configures and starts the guest. `m.subnet` is set to the guest's allocated subnet. True once after Windows'
    /// installation was begun, when this start did not begin it again ([`machine::no_key`] has the words).
    pub fn up(&self, ctx: &Ctx, m: &mut Manifest) -> Result<bool, EngineErr> {
        let g = m.name.clone();
        self.not_held(&g)?;
        // Said before anything else is found wrong: a guest that runs has its device in use and its approval may be over. The question
        // that decides, and that needs an answer, comes below, once nobody else can start it.
        if matches!(self.active(ctx, m), Ok(true)) {
            return Err(self.runs_already(&g));
        }
        for check in [Self::check_hardware, Self::ready_hardware] {
            if let Err(e) = check(self, m) {
                let _ = self.events.emit(
                    events::GATE_BLOCKED,
                    &g,
                    detail([("reason", &e.to_string()), ("pci", &m.devices.pci().join(",")), ("usb", &m.devices.usb().join(","))]),
                );
                return Err(e);
            }
        }
        // (a run is taken down after a start that is refused below, too, and its device's driver is compared then)
        self.note_driver(m, false);
        if let Err(e) = self.sinkhole_ready(m) {
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
            return Err(EngineErr::Other(e));
        }
        if let Err(e) = self.exchange_safe(m) {
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
            return Err(EngineErr::Other(e));
        }
        if let Err(e) = license::check(m) {
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
            return Err(EngineErr::Other(e));
        }
        let (how, r) = match &self.images {
            Some(p) => p.check(&m.image.path, &m.image.sha256),
            None => Proofs::new("", 0).check(&m.image.path, &m.image.sha256),
        };
        if let Err(e) = r {
            let _ = self.events.emit(events::IMAGE_REJECTED, &g, detail([("reason", &e.to_string())]));
            return Err(EngineErr::Image(e));
        }
        self.emit(events::IMAGE_VERIFIED, &g, detail([("sha256", &m.image.sha256), ("check", how)]))?;
        // before the subnet: the daemon's pass gives a stopped guest's back, and a start must not go on with one it read earlier
        let _starting = self.starting(&g, true).map_err(EngineErr::Other)?;
        let Some(setting_up) = self.changing(ctx, &g).map_err(EngineErr::Other)? else {
            return Err(EngineErr::Other(format!("engine: {g} is still being taken down: start it again when that is over")));
        };
        self.not_held(&g)?;
        // From here on a start that fails takes down what there is of the guest, and one that throws its disk away has done that before:
        // never those of a guest that runs. When libvirt does not say who runs it can be one.
        match self.active(ctx, m) {
            Ok(false) => {}
            Ok(true) => return Err(self.runs_already(&g)),
            // (a start that was stopped, or whose time is up, was not refused)
            Err(e) if ctx.done() => return Err(e),
            Err(e) => {
                let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e.to_string())]));
                return Err(e);
            }
        }
        self.note_driver(m, true);
        let installs = match self.machine_fits(ctx, m) {
            Ok(installs) => installs,
            Err(e) => {
                let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e.to_string())]));
                return Err(EngineErr::Machine(e));
            }
        };
        if let Some(sn) = &self.subnets {
            match sn.allocate(&g) {
                Ok(x) => m.subnet = x,
                Err(e) => {
                    let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
                    return Err(EngineErr::Other(e));
                }
            }
        }
        let r = self.up_defined(ctx, m, installs, setting_up);
        if r.as_ref().is_err_and(|e| !matches!(e, EngineErr::TakenDown | EngineErr::MayRun(_))) {
            if let Some(sn) = &self.subnets {
                let _ = sn.release(&g);
            }
        }
        r.map(|()| m.uefi() && !installs && machine::was_begun(&sys::join(&[&self.state_dir, &virt::disk_name(m)])))
    }

    /// `installs`: this start is the one that installs Windows on a machine with UEFI. `setting_up`: [`Engine::changing`].
    fn up_defined(&self, ctx: &Ctx, m: &Manifest, installs: bool, setting_up: sys::FileLock) -> Result<(), EngineErr> {
        let g = &m.name;
        let root_disk = sys::join(&[&self.state_dir, &virt::disk_name(m)]);
        let net_xml = virt::network_xml(m);
        let defined = machine::with_port(m, &root_disk, installs);
        let dom_xml = virt::domain_xml(&defined, &root_disk).map_err(other)?;
        let rules = policy::nft(m).map_err(other)?;
        let net_path = sys::join(&[&self.state_dir, &format!("{g}.network.xml")]);
        let dom_path = sys::join(&[&self.state_dir, &format!("{g}.domain.xml")]);
        sys::write_file(&net_path, net_xml.as_bytes(), 0o600).map_err(|e| other(sys::go_path_error("open", &net_path, &e)))?;
        sys::write_file(&dom_path, dom_xml.as_bytes(), 0o600).map_err(|e| other(sys::go_path_error("open", &dom_path, &e)))?;
        let mp = manifest_path(&self.state_dir, g);
        sys::write_file(&mp, crate::gojson::indent(&m.json(), "  ").as_bytes(), 0o600)
            .map_err(|e| other(sys::go_path_error("open", &mp, &e)))?;
        let mut define = detail([("os", &m.os), ("network", &m.network.mode)]);
        if !m.devices.pci().is_empty() {
            define.insert("pci".into(), m.devices.pci().join(","));
        }
        if !m.devices.usb().is_empty() {
            define.insert("usb".into(), m.devices.usb().join(","));
        }
        self.emit(events::GUEST_DEFINE, g, define)?;
        let mut setting_up = Some(setting_up);
        let r = (|| {
            self.prepare_disk(ctx, m, &root_disk)?;
            self.virsh(ctx, &["net-define", &net_path])?;
            self.virsh(ctx, &["net-start", &virt::network_name(m)])?;
            if m.network.mode == manifest::NET_SINKHOLE {
                if let Some(sh) = &self.sinkhole {
                    sh.start(m).map_err(EngineErr::Other)?;
                }
            }
            self.emit(events::POLICY_APPLY, g, detail([("table", &policy::table_name(m))]))?;
            self.runner
                .run(ctx, &rules, "nft", &s(&["-f", "-"]))
                .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("engine: loading firewall rules: {}", e.text), ..e }))?;
            self.open_host_firewall(ctx, m)?;
            self.virsh(ctx, &["define", &dom_path])?;
            if m.uefi() {
                self.let_in(ctx, &root_disk)?;
            }
            // (libvirt knows the guest now, so a hold that comes after this look reaches it; one before found nothing to hold)
            self.not_held(g)?;
            self.emit(events::GUEST_START, g, Detail::new())?;
            self.virsh(ctx, &["start", &virt::domain_name(m)])?;
            // (the guest is whole: whoever wants to stop it need not wait for its installation CD)
            setting_up = None;
            if installs {
                self.start_the_cd(ctx, m, &defined.console_log)?;
                machine::begun(&root_disk);
            }
            Ok(())
        })();
        match r {
            // (what belongs to a guest that someone took down is gone with it)
            Err(e) if e != EngineErr::TakenDown => {
                let _changing = setting_up.or_else(|| self.changing(&Ctx::background(), g).ok().flatten());
                match self.teardown(&Ctx::background(), m) {
                    Err(EngineErr::MayRun(why)) => Err(EngineErr::MayRun(format!("{e}\n{why}"))),
                    _ => Err(e),
                }
            }
            r => r,
        }
    }

    /// Microsoft's UEFI loader on the installation CD waits a few seconds for a key, and without one the firmware goes on and
    /// nothing is installed. It gets one key, once, after the firmware has said that it starts the CD: in Setup or in Windows
    /// the key would press a button, so only a start with an empty disk comes here ([`machine::fits`]). The guest may be taken
    /// down meanwhile, and another one started: the key goes to this start's own run or to none.
    fn start_the_cd(&self, ctx: &Ctx, m: &Manifest, log: &str) -> Result<(), EngineErr> {
        let run = self.run_of(ctx, m)?.unwrap_or_default();
        let by = Instant::now() + self.uefi.starts_cd;
        loop {
            self.still_runs(ctx, m, &run)?;
            let said = machine::cd_starts(log);
            if matches!(said, Ok(true)) {
                break;
            }
            if Instant::now() >= by || ctx.done() {
                let s = self.uefi.starts_cd.as_secs();
                return Err(EngineErr::Other(match said {
                    Err(e) => format!("engine: the firmware's messages could not be read in {log} within {s} s: {}", sys::go_err(&e)),
                    Ok(_) => format!(
                        "engine: the firmware did not start the installation CD {} within {s} s: is it Windows' own, for a 64-bit PC?",
                        m.windows.iso
                    ),
                }));
            }
            std::thread::sleep(LOOK_AGAIN.min(self.uefi.starts_cd));
        }
        std::thread::sleep(self.uefi.asks);
        self.still_runs(ctx, m, &run)?;
        self.virsh(ctx, &["send-key", &run, "KEY_ENTER"]).or_else(|e| self.still_runs(ctx, m, &run).and(Err(e)))
    }

    /// The number libvirt has given the guest's run: a new one at every start, which its UUID need not be. None: it does not run.
    fn run_of(&self, ctx: &Ctx, m: &Manifest) -> Result<Option<String>, EngineErr> {
        let out = self.runner.output(ctx, "virsh", &s(&["-c", CONNECT, "list", "--id", "--name"])).map_err(EngineErr::Cmd)?;
        let name = virt::domain_name(m);
        Ok(out.lines().filter_map(|l| l.trim().split_once(' ')).find(|(_, n)| n.trim() == name).map(|(id, _)| id.into()))
    }

    /// The guest's run is still the one this start made, or how it ended. Whoever takes a guest down undefines it right after it
    /// has stopped; one that stays defined stopped by itself, and what it leaves is this start's to remove.
    fn still_runs(&self, ctx: &Ctx, m: &Manifest, run: &str) -> Result<(), EngineErr> {
        for _ in 0..10 {
            match self.run_of(ctx, m)? {
                Some(now) if now == run => return Ok(()),
                None if self.defined(ctx, m) => std::thread::sleep(LOOK_AGAIN.min(self.uefi.starts_cd)),
                _ => return Err(EngineErr::TakenDown),
            }
        }
        Err(EngineErr::Other("engine: the guest stopped by itself before the firmware had started the installation CD".into()))
    }

    /// QEMU and swtpm may pass through the folder of the disk's machine from now on. Every swtpm runs as one account, and a guest
    /// that powered itself off has left its folder open to it: such folders are shut before another swtpm runs.
    fn let_in(&self, ctx: &Ctx, disk: &str) -> Result<(), EngineErr> {
        for off in self.stopped_domains(ctx).unwrap_or_default() {
            let Some(guest) = off.strip_prefix("limbo-") else { continue };
            // (not one that is being started, as this one is)
            if let Ok(Some(_alone)) = self.starting(guest, false) {
                self.disks(guest).iter().try_for_each(|d| machine::let_in(d, false))?;
            }
        }
        Ok(machine::let_in(disk, true)?)
    }

    /// The two disks a guest of this name may have: a throwaway one and its own.
    fn disks(&self, guest: &str) -> [String; 2] {
        let m = Manifest { name: guest.into(), ..Manifest::default() };
        [virt::overlay_name(&m), virt::persistent_disk_name(&m)].map(|d| sys::join(&[&self.state_dir, &d]))
    }

    /// [`machine::fits`], and no guest of this name was left behind: it would be this start's to clean up when its network is in
    /// the way. Libvirt is asked only where a machine with UEFI is at stake.
    fn machine_fits(&self, ctx: &Ctx, m: &Manifest) -> Result<bool, machine::Misfit> {
        let at_stake = m.uefi() || self.disks(&m.name).iter().any(|d| machine::exists(&machine::dir(d)));
        if at_stake && self.defined(ctx, m) {
            return Err(machine::Misfit {
                why: format!("a guest named {} is there already: it stopped and was not taken down", m.name),
                by_hand: "take it down first (limbo down)".into(),
                instance: format!("limbo instance stop {}", m.name),
            });
        }
        machine::fits(&self.state_dir, m, &self.uefi, true)
    }

    fn prepare_disk(&self, ctx: &Ctx, m: &Manifest, overlay: &str) -> Result<(), EngineErr> {
        let mut fresh = m.disposable;
        if !fresh {
            if std::fs::symlink_metadata(overlay).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                fresh = true;
            } else {
                kept_overlay_on(overlay, &m.image.path).map_err(EngineErr::Other)?;
            }
        }
        if fresh {
            let _ = std::fs::remove_file(overlay);
            machine::remove_all(overlay)?;
        }
        // the machine's folder is there before its disk: a disk without one is a cut-off restore's
        if m.uefi() && !machine::exists(&machine::dir(overlay)) {
            machine::make(&machine::dir(overlay))?;
        }
        if fresh {
            self.runner
                .run(ctx, "", "qemu-img", &s(&["create", "-f", "qcow2", "-b", &m.image.path, "-F", "qcow2", overlay]))
                .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("engine: creating the guest's overlay: {}", e.text), ..e }))?;
        }
        if m.disk_gb > 0 {
            self.runner.run(ctx, "", "qemu-img", &s(&["resize", "-f", "qcow2", overlay, &format!("{}G", m.disk_gb)])).map_err(|e| {
                EngineErr::Cmd(CmdErr {
                    text: format!("engine: growing the guest's disk to {} GiB (a disk can only grow): {}", m.disk_gb, e.text),
                    ..e
                })
            })?;
        }
        Ok(())
    }

    /// Stops the guest and removes everything Up made; every step runs, failures joined. A guest that already stopped
    /// by itself (powered off inside, or crashed) is torn down the same way, and that is no failure. One that may still run keeps
    /// what belongs to it ([`EngineErr::MayRun`]).
    pub fn down(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        // (no stop fails for want of it)
        let _changing = self.changing(ctx, &m.name);
        self.emit(events::GUEST_STOP, &m.name, Detail::new())?;
        self.teardown(ctx, m)
    }

    /// [`Engine::down`], and once nothing of the guest is left its definitions and manifest copy go as well
    /// ([`Engine::clean_state`]), before a start that waits for this stop writes its own.
    pub fn down_and_forget(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let _changing = self.changing(ctx, &m.name);
        self.emit(events::GUEST_STOP, &m.name, Detail::new())?;
        self.teardown(ctx, m)?;
        self.clean_state(m);
        Ok(())
    }

    fn teardown(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let mut errs: Vec<String> = vec![];
        let dn = virt::domain_name(m);
        let nn = virt::network_name(m);
        // libvirt undefines no guest that has firmware variables without being told what becomes of them, and deletes a TPM's
        // state unless told to keep it: it keeps both, and what is to go goes below. The folders say so too, for a guest whose
        // record is gone or was changed since: whichever disk it started from, only the throwaway one's folder ever goes.
        let disks = self.disks(&m.name);
        let mut undefine = vec!["undefine", dn.as_str()];
        if m.uefi() || disks.iter().any(|d| machine::exists(&machine::dir(d))) {
            undefine.extend(["--keep-nvram", "--keep-tpm"]);
        }
        for step in [&["destroy", dn.as_str()][..], &undefine, &["net-destroy", &nn], &["net-undefine", &nn]] {
            match self.virsh(ctx, step) {
                Err(e) if step[0] == "destroy" && not_running(&e) => {}
                Err(e) if step[0] == "net-destroy" && network_not_active(&e, &nn) => {}
                Err(e) => {
                    errs.push(e.to_string());
                    if step[0] == "destroy" && !matches!(self.active(ctx, m), Ok(false)) {
                        return Err(EngineErr::MayRun(errs.concat()));
                    }
                    continue;
                }
                Ok(()) => {}
            }
            if step[0] == "destroy" {
                errs.extend(disks.iter().filter_map(|d| machine::let_in(d, false).err()));
            }
        }
        if let Some(sh) = &self.sinkhole {
            sh.stop(&m.name);
        }
        disks.iter().for_each(|d| machine::remove_log(d));
        if m.disposable {
            for r in [self.discard_overlay(m), self.discard_machine(m)] {
                errs.extend(r.err());
            }
        }
        if let Err(e) = self.close_host_firewall(ctx, m) {
            errs.push(e);
        }
        if let Err(e) = self.runner.run(ctx, "", "nft", &s(&["delete", "table", "inet", &policy::table_name(m)])) {
            if !no_such_table(&e) {
                errs.push(e.text);
            }
        }
        self.settle_hardware(m);
        if let Err(e) = self.events.emit(events::POLICY_REMOVE, &m.name, Detail::new()) {
            errs.push(sys::go_err(&e));
        }
        if let Some(sn) = &self.subnets {
            if let Err(e) = sn.release(&m.name) {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(EngineErr::Other(errs.join("\n")))
        }
    }

    /// Writes down which driver a passed-on device has before the guest gets it, for [`Engine::settle_hardware`]. `alone`: nobody else
    /// has the guest; before that is known, what the start of one that is there wrote down stays.
    fn note_driver(&self, m: &Manifest, alone: bool) {
        if m.devices.pci().is_empty() {
            return;
        }
        let now = self.hardware.as_ref().map(|h| h.before(m));
        let mut before = self.before.lock().unwrap_or_else(|e| e.into_inner());
        if alone || !before.contains_key(&m.name) {
            before.insert(m.name.clone(), now);
        }
    }

    fn settle_hardware(&self, m: &Manifest) {
        if m.devices.pci().is_empty() {
            return;
        }
        let Some(h) = &self.hardware else { return };
        let before = self.before.lock().unwrap_or_else(|e| e.into_inner()).remove(&m.name).flatten();
        if let Err(e) = h.after(m, before.as_ref()) {
            let _ = self.events.emit(events::HARDWARE_STUCK, &m.name, detail([("reason", &e), ("pci", &m.devices.pci().join(","))]));
        }
    }

    fn open_host_firewall(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        if !self.ufw_active.is_some_and(|f| f()) {
            return Ok(());
        }
        for args in hostfw::ufw_open_mode(&virt::bridge_name(m), &m.network.mode) {
            if let Err(e) = self.runner.run(ctx, "", "ufw", &args) {
                return Err(EngineErr::Cmd(CmdErr {
                    text: format!("engine: opening the bridge in the host firewall (ufw {}): {}", args.join(" "), e.text),
                    ..e
                }));
            }
        }
        Ok(())
    }

    fn close_host_firewall(&self, ctx: &Ctx, m: &Manifest) -> Result<(), String> {
        if !self.ufw_active.is_some_and(|f| f()) {
            return Ok(());
        }
        let mut errs = vec![];
        for args in hostfw::ufw_close_mode(&virt::bridge_name(m), &m.network.mode) {
            if let Err(e) = self.runner.run(ctx, "", "ufw", &args) {
                errs.push(format!("ufw {}: {}", args.join(" "), e.text));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    /// A guest in network mode sinkhole starts only where its responder can run: under `limbo serve`, with the account.
    fn sinkhole_ready(&self, m: &Manifest) -> Result<(), String> {
        if m.network.mode != manifest::NET_SINKHOLE {
            return Ok(());
        }
        match &self.sinkhole {
            None => Err("network mode sinkhole needs limbo serve, which runs the sinkhole's responder for the guest's whole life: start the guest as a sample or validation run, or from the Settings page".into()),
            Some(sh) => sh.ready(),
        }
    }

    fn exchange_safe(&self, m: &Manifest) -> Result<(), String> {
        if m.exchange_dir.is_empty() || !m.exchange_writable {
            return Ok(());
        }
        let own = sys::join(&[&self.exchange_root, &m.name]);
        if self.exchange_root.is_empty() || m.exchange_dir != own {
            return Err(format!(
                "exchange_dir {} is writable for the guest, but a guest may only write to its own outbox {own}, where nothing reaches a person before ClamAV has scanned it (limbo exchange take)",
                m.exchange_dir
            ));
        }
        exchange::prepare(&self.exchange_root, &m.name)?;
        match sys::mount_nosuid_nodev(&m.exchange_dir) {
            Err(e) => Err(format!("exchange_dir {}: {}", m.exchange_dir, sys::go_err(&e))),
            Ok(false) => Err(format!("exchange_dir {} is writable for the guest but its mount allows setuid programs and device nodes: put it on a mount with nosuid,nodev (for example a bind mount of the folder onto itself with those options), or make the share read-only", m.exchange_dir)),
            Ok(true) => Ok(()),
        }
    }

    // ---- holds (Go: engine/hold.go) ----

    /// The deny-all ruleset in place of the guest's, atomically; attempted even if the event cannot be written.
    pub fn restrict(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let rules = policy::nft_restrict(m).map_err(other)?;
        let log_err = self.events.emit(events::POLICY_RESTRICT, &m.name, detail([("table", &policy::table_name(m))]));
        self.runner
            .run(ctx, &rules, "nft", &s(&["-f", "-"]))
            .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("engine: restricting {}: {}", m.name, e.text), ..e }))?;
        log_err.map_err(io_other)
    }

    pub fn isolate(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        self.restrict(ctx, m)?;
        let log_err = self.events.emit(events::LINK_DOWN, &m.name, detail([("interface", &virt::tap_name(m))]));
        self.virsh(ctx, &["domif-setlink", &virt::domain_name(m), &virt::tap_name(m), "down"])
            .map_err(|e| EngineErr::Other(format!("engine: taking link down for {}: {e}", m.name)))?;
        log_err.map_err(io_other)
    }

    pub fn hold(&self, ctx: &Ctx, m: &Manifest, level: &str) -> Result<(), EngineErr> {
        match level {
            quarantine::LEVEL_RESTRICT => self.restrict(ctx, m),
            quarantine::LEVEL_ISOLATE => self.isolate(ctx, m),
            _ => Err(EngineErr::Other(quarantine::QErr::BadLevel.text().into())),
        }
    }

    /// Restores the manifest's firewall and the link. Loosens, so it fails closed on the audit log.
    pub fn release(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let rules = policy::nft_release(m).map_err(other)?;
        self.emit(events::POLICY_RELEASE, &m.name, detail([("table", &policy::table_name(m))]))?;
        self.runner
            .run(ctx, &rules, "nft", &s(&["-f", "-"]))
            .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("engine: releasing {}: {}", m.name, e.text), ..e }))?;
        self.emit(events::LINK_UP, &m.name, detail([("interface", &virt::tap_name(m))]))?;
        self.virsh(ctx, &["domif-setlink", &virt::domain_name(m), &virt::tap_name(m), "up"])
    }

    fn discard_overlay(&self, m: &Manifest) -> Result<(), String> {
        let ov = sys::join(&[&self.state_dir, &virt::overlay_name(m)]);
        match std::fs::metadata(&ov) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(sys::go_path_error("stat", &ov, &e)),
            Ok(_) => {}
        }
        if let Some(to) = self.evidence(m)? {
            return std::fs::rename(&ov, &to).map_err(|e| format!("rename {ov} {to}: {}", sys::go_err(&e)));
        }
        std::fs::remove_file(&ov).map_err(|e| sys::go_path_error("remove", &ov, &e))
    }

    /// What the machine of a disposable guest remembers goes where its disk goes.
    fn discard_machine(&self, m: &Manifest) -> Result<(), String> {
        let ov = sys::join(&[&self.state_dir, &virt::overlay_name(m)]);
        let dir = machine::dir(&ov);
        if machine::exists(&dir) {
            if let Some(to) = self.evidence(m)?.map(|disk| machine::dir(&disk)) {
                return std::fs::rename(&dir, &to).map_err(|e| format!("rename {dir} {to}: {}", sys::go_err(&e)));
            }
        }
        machine::remove_all(&ov)
    }

    /// Where the disk of a disposable guest that is held as dangerous goes; None for every other one's. An error, and so it
    /// stays, when nobody can tell which it is ([`quarantine::OnDisk`]).
    fn evidence(&self, m: &Manifest) -> Result<Option<String>, String> {
        let Some(rec) = self.holds.as_ref().and_then(|h| h.holding(&m.name)) else { return Ok(None) };
        match rec.status.as_str() {
            quarantine::STATUS_DANGEROUS => {}
            quarantine::STATUS_OPEN => return Ok(None),
            _ => return Err(format!("engine: the throwaway disk of {} stays, it may be evidence: {}", m.name, rec.id)),
        }
        let dir = sys::join(&[&self.state_dir, "evidence"]);
        sys::mkdir_all(&dir, 0o700).map_err(|e| sys::go_path_error("mkdir", &dir, &e))?;
        Ok(Some(sys::join(&[&dir, &format!("{}.overlay.qcow2", rec.id)])))
    }

    /// The guest exists in libvirt.
    pub fn defined(&self, ctx: &Ctx, m: &Manifest) -> bool {
        self.virsh(ctx, &["dominfo", &virt::domain_name(m)]).is_ok()
    }

    /// Removes a torn-down guest's definitions and manifest copy, unless it is held.
    pub fn clean_state(&self, m: &Manifest) {
        if let Some(h) = &self.holds {
            if h.holding(&m.name).is_some() {
                return;
            }
        }
        for f in [format!("{}.network.xml", m.name), format!("{}.domain.xml", m.name), format!("{}.manifest.json", m.name)] {
            let _ = std::fs::remove_file(sys::join(&[&self.state_dir, &f]));
        }
    }

    /// The domains libvirt has defined and knows to be off, in one virsh call: not one that runs, is paused, is starting
    /// or shutting down, and not one whose memory is saved to go on later. An error when libvirt cannot be asked.
    pub fn stopped_domains(&self, ctx: &Ctx) -> Result<std::collections::HashSet<String>, CmdErr> {
        let out = self.runner.output(ctx, "virsh", &s(&["-c", CONNECT, "list", "--name", "--inactive", "--without-managed-save"]))?;
        Ok(out.split('\n').map(gotext::trim_space).filter(|n| !n.is_empty()).map(String::from).collect())
    }

    /// Held by a start until it is over, its clean-up included: the lock file shared, for the proof below, and in it the guest's
    /// own place alone, so that of two starts of one guest the second begins when nothing of the first can reach it any more.
    /// Without `wait` None while someone starts the guest.
    pub fn starting(&self, guest: &str, wait: bool) -> Result<Option<sys::FileLock>, String> {
        sys::mkdir_all(&self.state_dir, 0o700).map_err(|e| sys::go_err(&e))?;
        let path = sys::join(&[&self.state_dir, STARTS_LOCK]);
        let failed = |e: std::io::Error| sys::go_path_error("lock", &path, &e);
        let lock = sys::lock_file_shared(&path).map_err(failed)?;
        Ok(lock.byte(place(guest), wait).map_err(failed)?.then_some(lock))
    }

    /// Held by whoever makes or removes a guest's things, which all go by its name: by a start until its guest runs, and again
    /// while it cleans up after itself; by a stop from its beginning to its end. The start before may be over (its guest is
    /// gone) while the stop that ended it still removes what was the guest's, and the next start must not meet that. A stop
    /// never waits for a start that waits, for the CD or for another start, so nobody waits in a circle. None when someone
    /// else has it for longer than [`OTHERS_TAKE`], or at the context's end.
    fn changing(&self, ctx: &Ctx, guest: &str) -> Result<Option<sys::FileLock>, String> {
        sys::mkdir_all(&self.state_dir, 0o700).map_err(|e| sys::go_err(&e))?;
        let path = sys::join(&[&self.state_dir, STARTS_LOCK]);
        let failed = |e: std::io::Error| sys::go_path_error("lock", &path, &e);
        let lock = sys::open_lock_file(&path).map_err(failed)?;
        let by = Instant::now() + OTHERS_TAKE;
        while !lock.byte(place(guest) + 1, false).map_err(failed)? {
            if ctx.done() || Instant::now() >= by {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(Some(lock))
    }

    /// The proof that nobody (`limbo up` in a terminal included) is starting a guest now, and that nobody can until it is
    /// dropped; None while someone is.
    pub fn no_start_under_way(&self) -> std::io::Result<Option<sys::FileLock>> {
        sys::try_lock_file(&sys::join(&[&self.state_dir, STARTS_LOCK]))
    }

    fn active(&self, ctx: &Ctx, m: &Manifest) -> Result<bool, EngineErr> {
        Ok(self.running_domains(ctx).map_err(EngineErr::Cmd)?.contains(&virt::domain_name(m)))
    }

    /// The libvirt domains that run now, in one virsh call. A paused one is among them: it is there as much, with all that is in its
    /// memory. (QEMU itself pauses a guest whose disk finds no room.)
    pub fn running_domains(&self, ctx: &Ctx) -> Result<std::collections::HashSet<String>, CmdErr> {
        let ask = ctx.with_timeout(ASK_LIBVIRT);
        let out =
            self.runner.output(&ask, "virsh", &s(&["-c", CONNECT, "list", "--name"])).map_err(|e| match ask.done() && !ctx.done() {
                true => CmdErr { text: format!("virsh -c {CONNECT} list --name: no answer within {} s", ASK_LIBVIRT.as_secs()), ..e },
                false => e,
            })?;
        Ok(out.split('\n').map(gotext::trim_space).filter(|n| !n.is_empty()).map(String::from).collect())
    }
}

/// The first of a guest's own two bytes in the lock file (FNV-1a; guests whose names meet in one only wait for each other).
fn place(guest: &str) -> u32 {
    guest.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193)) & !1
}

/// A persistent guest's kept overlay must be based on the manifest's image.
pub(crate) fn kept_overlay_on(overlay: &str, base: &str) -> Result<(), String> {
    let mut b = disk::backing_file(overlay).map_err(|e| format!("engine: reading the guest's own disk {overlay}: {e}"))?;
    if b == base {
        return Ok(());
    }
    if !b.is_empty() && !b.starts_with('/') {
        b = sys::join(&[&sys::dir(overlay), &b]);
    }
    if !b.is_empty() {
        if let (Ok(fb), Ok(fm)) = (std::fs::metadata(&b), std::fs::metadata(base)) {
            use std::os::unix::fs::MetadataExt;
            if fb.dev() == fm.dev() && fb.ino() == fm.ino() {
                return Ok(());
            }
        }
    }
    Err(format!(
        "engine: the guest's own disk {overlay} is based on {}, but its manifest names {base}; put that image back in the manifest, or free the guest's space (its own disk) to start again from the manifest's image",
        gotext::quote(&b)
    ))
}

/// A runner that records each command and answers from a script (tests and the Go fixtures).
#[derive(Default)]
pub struct FakeRunner {
    pub calls: Mutex<Vec<(String, Vec<String>, String)>>,
    /// a command line ("virsh -c qemu:///system start limbo-x") that fails, with its stderr
    pub fail: Mutex<BTreeMap<String, String>>,
    /// what `virsh ... list --name` prints
    pub running: Mutex<String>,
}

impl Runner for FakeRunner {
    fn run(&self, _ctx: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        let line = format!("{name} {}", args.join(" "));
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push((name.to_string(), args.to_vec(), stdin.to_string()));
        if let Some(stderr) =
            self.fail.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(k, _)| line.starts_with(k.as_str())).map(|x| x.1.clone())
        {
            return Err(CmdErr { text: cmd_err(name, args, "exit status 1", stderr.as_bytes()), not_found: false });
        }
        Ok(())
    }
    fn output(&self, _ctx: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push((name.to_string(), args.to_vec(), String::new()));
        Ok(self.running.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LIM-62: a libvirt that takes the question and never answers it holds up nobody for longer than that. A start that was stopped
    /// meanwhile is told so in the words it had before.
    #[test]
    fn who_runs_is_not_asked_for_ever() {
        struct Hangs;
        impl Runner for Hangs {
            fn run(&self, _: &Ctx, _: &str, _: &str, _: &[String]) -> Result<(), CmdErr> {
                Ok(())
            }
            fn output(&self, ctx: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
                for _ in 0..1000 {
                    if ctx.done() {
                        return Err(CmdErr { text: "ended".into(), not_found: false });
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                panic!("it is still waited for")
            }
        }
        let eng = Engine::new(Arc::new(Hangs), Arc::new(events::Recorder::default()), "/nonexistent");
        let late = eng.running_domains(&Ctx::background()).unwrap_err().text;
        assert_eq!(late, "virsh -c qemu:///system list --name: no answer within 1 s");
        let (ctx, stop) = Ctx::background().with_cancel();
        stop.store(true, Ordering::SeqCst);
        assert_eq!(eng.running_domains(&ctx).unwrap_err().text, "ended");
    }

    /// LIM-36: only libvirt's own answer for an inactive domain, as virsh's last line, counts as "already stopped".
    #[test]
    fn destroy_of_a_domain_that_is_not_running_is_told_apart() {
        let cmd = |stderr: &str, not_found: bool| {
            EngineErr::Cmd(CmdErr {
                text: cmd_err("virsh", &s(&["-c", CONNECT, "destroy", "limbo-lab"]), "exit status 1", stderr.as_bytes()),
                not_found,
            })
        };
        let virsh = format!("error: Failed to destroy domain 'limbo-lab'\n{DESTROY_NOT_RUNNING}\n");
        assert!(not_running(&cmd(&virsh, false)));
        assert!(not_running(&cmd(DESTROY_NOT_RUNNING, false)), "libvirt's line alone");
        for other in [
            "error: failed to connect to the hypervisor",
            "error: failed to get domain 'limbo-lab'",
            "error: Requested operation is not valid: domain is not running yet",
            "error: domain is not running",
            &format!("{DESTROY_NOT_RUNNING}\nerror: and then something else"),
        ] {
            assert!(!not_running(&cmd(other, false)), "{other}");
        }
        assert!(!not_running(&cmd(&virsh, true)));
        assert!(!not_running(&EngineErr::Other(DESTROY_NOT_RUNNING.into())));
    }

    /// LIM-39: a network that is not active and a table that does not exist (as after a restart of the host) are nothing to
    /// remove; the texts are libvirt's and nft 1.1's own. Every other failure stays one.
    #[test]
    fn a_network_and_a_table_that_are_gone_are_told_apart() {
        let net = |stderr: &str| {
            network_not_active(
                &EngineErr::Cmd(CmdErr {
                    text: cmd_err("virsh", &s(&["-c", CONNECT, "net-destroy", "limbo-lab"]), "exit status 1", stderr.as_bytes()),
                    not_found: false,
                }),
                "limbo-lab",
            )
        };
        assert!(net(
            "error: Failed to destroy network limbo-lab\nerror: Requested operation is not valid: network 'limbo-lab' is not active\n"
        ));
        for other in [
            "error: failed to connect to the hypervisor",
            "error: Requested operation is not valid: network 'limbo-other' is not active",
            "error: Requested operation is not valid: network state driver is not active",
        ] {
            assert!(!net(other), "{other}");
        }
        let table = |stderr: &str| {
            no_such_table(&CmdErr {
                text: cmd_err("nft", &s(&["delete", "table", "inet", "limbo_lab"]), "exit status 1", stderr.as_bytes()),
                not_found: false,
            })
        };
        let at = "\ndelete table inet limbo_lab\n                  ^^^^^^^^^\n";
        assert!(table(&format!("Error: Could not process rule: No such file or directory{at}")));
        assert!(table(&format!("Error: No such file or directory; did you mean table 'limbo_la' in family inet?{at}")));
        for other in [
            "Error: Could not process rule: Operation not permitted",
            "nft: error while loading shared libraries: No such file or directory",
        ] {
            assert!(!table(&format!("{other}{at}")), "{other}");
        }
    }

    #[test]
    fn a_sinkhole_guest_starts_only_where_its_responder_can_run() {
        let doc = format!(
            r#"{{"name":"sh","os":"linux","image":{{"path":"/i/x.qcow2","sha256":"{}"}},"network":{{"mode":"sinkhole"}},"access":{{"user":"a"}},"app":{{"name":"a","exec":"true"}}}}"#,
            "0".repeat(64)
        );
        let runner = Arc::new(FakeRunner::default());
        let rec = Arc::new(events::Recorder::default());
        let mut e = Engine::new(runner.clone(), rec.clone(), "/nonexistent-limbo-state");
        let mut m = manifest::parse(doc.as_bytes()).unwrap();
        // the command line's engine has no responders
        let err = e.up(&Ctx::background(), &mut m).unwrap_err().to_string();
        assert!(err.contains("needs limbo serve"), "{err}");
        // the daemon's, without the account
        let mut sh = sinkhole::Service::new(rec.clone());
        sh.account = Some("limbo-no-such-account-x".into());
        e.sinkhole = Some(Arc::new(sh));
        let err = e.up(&Ctx::background(), &mut m).unwrap_err().to_string();
        assert!(err.contains("needs the account limbo-no-such-account-x"), "{err}");
        // (who runs is asked first, and changes nothing)
        let asked = s(&["-c", CONNECT, "list", "--name"]);
        assert!(runner.calls.lock().unwrap().iter().all(|(name, args, _)| name == "virsh" && *args == asked), "nothing was set up");
        let evs = rec.events.lock().unwrap();
        assert_eq!(evs.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["gate.blocked", "gate.blocked"]);
    }
}
