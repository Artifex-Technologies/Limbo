//! Bringing a guest up and down (Go: internal/engine and internal/runner). The ordering rule that matters: the guest's
//! firewall table is loaded before the guest starts, and anything that fails after partial setup is torn back down. All
//! side effects go through a Runner, so the tests and the Go fixtures compare the exact command sequence.

use crate::events::{self, Emitter};
use crate::hostpolicy::{Policy, Refused};
use crate::image::{CheckErr, Proofs};
use crate::manifest::{self, Manifest};
use crate::quarantine::{self, Holder};
use crate::tables::{self, Keeper};
use crate::virt::{self, Subnets};
use crate::{detail, disk, exchange, gotext, hostfw, layer, license, machine, netcap, policy, sinkhole, sys, Detail};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Stdio;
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

/// Libvirt did not say: `virsh` had no answer in its time, or nobody to ask. What was asked about may be there, and may run.
fn unanswered(e: &EngineErr) -> bool {
    matches!(e, EngineErr::Cmd(c) if c.no_answer || c.text.contains("error: failed to connect to the hypervisor"))
}

/// `virsh` found no guest of that name: libvirt was asked, and has none.
fn no_such_domain(e: &EngineErr) -> bool {
    matches!(e, EngineErr::Cmd(c) if !c.not_found && c.text.contains("error: failed to get domain"))
}

/// `virsh` found no network of that name, as [`no_such_domain`].
fn no_such_network(e: &EngineErr) -> bool {
    matches!(e, EngineErr::Cmd(c) if !c.not_found && c.text.contains("error: failed to get network"))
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
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CmdErr {
    pub text: String,
    pub not_found: bool,
    /// it was ended, or never begun, because its time was over or this computer could not run it: what it was asked is not known (LIM-61)
    pub no_answer: bool,
}

impl CmdErr {
    pub fn new(text: String) -> CmdErr {
        CmdErr { text, ..CmdErr::default() }
    }
}

/// Executes host commands. `Exec` is the real one; the tests record instead.
pub trait Runner: Send + Sync {
    fn run(&self, ctx: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr>;
    fn output(&self, ctx: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr>;
    /// As `run`, for a command that is given open files; `args` names them by their numbers.
    fn run_with(&self, ctx: &Ctx, name: &str, args: &[String], _files: &[&File]) -> Result<(), CmdErr> {
        self.run(ctx, "", name, args)
    }
}

pub struct Exec;

/// How long libvirt may take for any other answer than [`ASK_LIBVIRT`]'s. A guest is ended the hard way within it, also one with passed-through devices.
const LIBVIRT_ANSWERS: Duration = Duration::from_secs(60);
/// How long a guest may take to be started, or its own disk to be made: QEMU and qemu-img open files that the manifest names, and
/// who may write to their folder can put a pipe in the place of one after Limbo has looked ([`Engine::plain_files`]). QEMU would
/// wait for that pipe for ever, and the request with it (LIM-61). Ending `virsh` ends that wait, and the clean-up ends the guest.
const FILES_OPEN: Duration = Duration::from_secs(120);

/// The command by which `virsh` gives libvirt an open file for a guest that it starts next.
const GIVE: &str = "dom-fd-associate";

/// The longest a command may take, where one is waited for that need not end by itself. None: it ends when its work is done, and
/// cut short it would leave that half done.
fn limit(name: &str, args: &[String]) -> Option<Duration> {
    match (name, args.first().map(String::as_str), args.get(2).and_then(|a| a.split(' ').next())) {
        ("virsh", _, Some("start" | GIVE)) | ("qemu-img", Some("create" | "resize"), _) => Some(FILES_OPEN),
        // (cryptsetup and dmsetup wait for udev, which can be broken)
        ("virsh" | "cryptsetup" | "dmsetup" | "systemctl", ..) => Some(LIBVIRT_ANSWERS),
        _ => None,
    }
}

/// Waits for a command as [`wait_ctx`] does, for `limit` at most. When it did not end well: how, in words, and whether it was ended
/// before it had answered.
pub fn wait_limited(ctx: &Ctx, limit: Option<Duration>, child: &mut std::process::Child) -> std::io::Result<Result<(), (String, bool)>> {
    let (st, killed) = wait_ctx(&limit.map_or_else(|| ctx.clone(), |l| ctx.with_timeout(l)), child)?;
    Ok(match limit {
        _ if st.success() => Ok(()),
        Some(l) if killed && !ctx.done() => Err((format!("no response within {} s", l.as_secs()), true)),
        _ => Err((status_text(&st), killed)),
    })
}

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
    CmdErr { not_found: true, ..CmdErr::new(format!("exec: {}: executable file not found in $PATH", gotext::quote(name))) }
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
    Err(CmdErr { no_answer: true, ..CmdErr::new(cmd_err(name, args, why, b"")) })
}

/// How much of what a program writes is kept.
const KEPT: usize = 1 << 20;

/// Reads what a program writes, on a thread of its own: at most [`KEPT`] is kept, the rest is read and dropped (Go's limitWriter).
pub fn reads(from: Option<impl Read + Send + 'static>) -> std::io::Result<std::thread::JoinHandle<Vec<u8>>> {
    std::thread::Builder::new().spawn(move || {
        let (mut b, mut chunk) = (vec![], [0u8; 8192]);
        let Some(mut from) = from else { return b };
        while let Ok(n) = from.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let room = KEPT.saturating_sub(b.len());
            b.extend_from_slice(&chunk[..n.min(room)]);
        }
        b
    })
}

impl Exec {
    /// Runs a command to its end; what it wrote to its output is told where that is `asked` for. The numbers of `files` are in `args`.
    fn ask(&self, ctx: &Ctx, stdin: &str, name: &str, args: &[String], files: &[&File], asked: bool) -> Result<Vec<u8>, CmdErr> {
        not_over(ctx, name, args)?;
        let Some(path) = exchange::look_path(name) else {
            let nf = not_found(name);
            return Err(CmdErr { text: cmd_err(name, args, &nf.text, b""), ..nf });
        };
        // (this computer has no room for it, or no more open files: nobody was asked)
        let could_not = |e: std::io::Error| CmdErr { no_answer: true, ..CmdErr::new(cmd_err(name, args, &sys::go_err(&e), b"")) };
        let mut c = sys::command(path);
        // (what they say is told apart by its words: not in the language of the computer, which systemd hands to a service)
        c.env("LC_ALL", "C");
        c.args(args).stdout(if asked { Stdio::piped() } else { Stdio::null() }).stderr(Stdio::piped());
        c.stdin(if stdin.is_empty() { Stdio::null() } else { Stdio::piped() });
        let kept: Vec<i32> = files.iter().map(|f| f.as_raw_fd()).collect();
        if !kept.is_empty() {
            // SAFETY: one system call for each file is made between fork and exec, and the files are open until this function ends
            unsafe {
                c.pre_exec(move || kept.iter().try_for_each(|fd| sys::keep_open(*fd)));
            }
        }
        let mut child = c.spawn().map_err(could_not)?;
        let feed = child.stdin.take().map(|mut w| {
            let mut s = stdin.as_bytes().to_vec();
            std::thread::Builder::new().spawn(move || {
                let _ = w.write_all(&s);
                // (it can be a key)
                sys::wipe(&mut s);
            })
        });
        let threads = feed.transpose().and_then(|_| Ok((reads(child.stdout.take())?, reads(child.stderr.take())?)));
        let (out, err) = threads.map_err(|e| {
            let _ = child.kill().and_then(|()| child.wait());
            could_not(e)
        })?;
        let end = wait_limited(ctx, limit(name, args), &mut child).map_err(could_not)?;
        let (out, err) = (out.join().unwrap_or_default(), err.join().unwrap_or_default());
        if end.is_ok() && out.len() >= KEPT {
            // (a list that was cut says of some guests that they are not there)
            return Err(CmdErr::new(cmd_err(name, args, "the answer is larger than 1 MiB, so only part of it was kept", &err)));
        }
        end.map(|()| out).map_err(|(why, no_answer)| CmdErr { no_answer, ..CmdErr::new(cmd_err(name, args, &why, &err)) })
    }
}

impl Runner for Exec {
    fn run(&self, ctx: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
        self.ask(ctx, stdin, name, args, &[], false).map(|_| ())
    }
    fn run_with(&self, ctx: &Ctx, name: &str, args: &[String], files: &[&File]) -> Result<(), CmdErr> {
        self.ask(ctx, "", name, args, files, false).map(|_| ())
    }
    fn output(&self, ctx: &Ctx, name: &str, args: &[String]) -> Result<String, CmdErr> {
        self.ask(ctx, "", name, args, &[], true).map(gotext::lossy_owned)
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
            EngineErr::Quarantined(r) => write!(f, "{r}"),
            EngineErr::Hardware(r) => write!(f, "couldn't give the guest its device: {r}"),
            EngineErr::NoPolicy => f.write_str("couldn't give the guest its device: passthrough isn't set up"),
            EngineErr::Image(e) => write!(f, "{e}"),
            EngineErr::Machine(e) => write!(f, "{e}"),
            EngineErr::Runs(g) => {
                write!(
                    f,
                    "a guest named {g} is already running, so nothing was changed. To start it again, shut it down first (limbo \
                    down)"
                )
            }
            EngineErr::TakenDown => f.write_str("the guest was shut down before the installation CD started, so no key was pressed"),
            EngineErr::Cmd(c) => f.write_str(&c.text),
            EngineErr::MayRun(why) => write!(
                f,
                "{why}\nThe guest might still be running, so its network, firewall, and disk stay. Shut it down again when libvirt is \
                responding"
            ),
            EngineErr::Other(s) => f.write_str(s),
        }
    }
}

impl From<machine::Misfit> for EngineErr {
    fn from(e: machine::Misfit) -> EngineErr {
        EngineErr::Machine(e)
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

/// What was done, for a hold, although its event could not be written.
fn no_event(done: &str, e: &std::io::Error) -> EngineErr {
    other(format!("{done}, but the event couldn't be recorded: {}", sys::go_err(e)))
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
    /// The recordings of sample runs' traffic (LIM-57); only `limbo serve` has them.
    pub netcap: Option<Arc<netcap::Service>>,
    /// What a Windows guest with UEFI and a TPM needs to know of this computer (LIM-54).
    pub uefi: machine::Host,
    /// [`layer::KERNEL`]
    pub kernel: String,
    /// Who keeps the guests' tables: `limbo serve`.
    pub tables: Option<Arc<Keeper>>,
    /// The socket of the service that may keep them, for any other process of root's (none: "").
    pub service: String,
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
        .map_err(|e| format!("there's no record of a running guest {}: {e}", gotext::quote(guest)))?;
    if m.name != guest {
        return Err(format!("the record of {} is for another guest", gotext::quote(guest)));
    }
    Ok(m)
}

/// A guest's own gateway, by the record of its start: where it may ask for names without that being a probe (`flows`).
pub fn gateway_of(state_dir: &str, guest: &str) -> Option<crate::flows::Ip> {
    load_guest(state_dir, guest).ok().map(|m| crate::flows::Ip::V4(crate::virt::addr(&m).gateway))
}

/// What a start found of the files that the manifest names, and holds on to until the guest runs.
#[derive(Default)]
struct Files {
    /// the image: its size as the guest sees it, and whether nothing lies below it
    size: i64,
    alone: bool,
    /// those that others than root can put something else in the place of: QEMU is given these ([`virt::GIVEN`])
    given: Vec<(&'static str, File)>,
    /// the read-only shared folder, by device and inode, where others than root have a say in what is in it or in its place
    shown: Option<(u64, u64)>,
    /// the UUID of a guest that keeps its disk
    uuid: Option<String>,
}

/// Whether a file that others than root may have put in its place can be given to a guest: everybody may read it, or it says that it
/// is a CD (ISO 9660), as the private ones of `limbo seed` do. Any other may be one that whoever put it there cannot read.
fn for_a_guest(f: &File) -> bool {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let mut b = [0u8; 5];
    f.metadata().is_ok_and(|m| m.mode() & 0o004 != 0) || f.read_exact_at(&mut b, 0x8001).is_ok() && &b == b"CD001"
}

fn open_found(at: Option<OwnedFd>) -> std::io::Result<File> {
    at.ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT)).and_then(|at| sys::open_found(&at))
}

/// Root follows no link that others than root can change: they would choose what it leads to.
fn by_their_link(key: &str, path: &str, link: &str, guest: &str) -> EngineErr {
    let why = format!("{key} {path} goes through the link {link}, which other accounts can change, so nothing was started");
    machine::Misfit::manifest(why, "use the path that the link leads to", guest).into()
}

/// The way to a file of the manifest, as libvirt and QEMU see it: the daemon has no /home, and a /tmp of its own. There is a plain
/// file at its end, or nothing, which is theirs to say.
fn way_to(root: &str, key: &str, path: &str) -> Result<(sys::Way, Option<OwnedFd>), EngineErr> {
    let q = gotext::quote(path);
    let (way, at) =
        sys::find(root, path).map_err(|e| other(format!("couldn't look at {key} {q}, so nothing was started: {}", sys::go_err(&e))))?;
    if way.end.is_some_and(|kind| kind != rustix::fs::FileType::RegularFile) {
        return Err(other(format!("{key} {q} isn't a plain file, so nothing was started")));
    }
    Ok((way, at))
}

/// Nobody proves what lies below an image, and libvirt and qemu-img open it by its name: all of that, and then the image too, is where
/// only root can change what is there. `theirs`: a folder on the way to the image where others can; `below`: what its header names.
pub(crate) fn below_fits(root: &str, m: &Manifest, theirs: Option<String>, below: String) -> Result<(), EngineErr> {
    let path = &m.image.path;
    let (mut at, mut open, mut below) = (path.clone(), theirs, below);
    for _ in 0..disk::MAX_BACKING {
        if let Some(folder) = open {
            let why = format!("the image {path} is based on another one, and other accounts can change {folder}, so nothing was done");
            let change = "make a single file of them where only root can change it (qemu-img convert -O qcow2), and put its path and \
                SHA-256 in the manifest";
            return Err(machine::Misfit::manifest(why, change, &m.name).into());
        }
        if below.is_empty() {
            return Ok(());
        }
        at = if below.starts_with('/') { std::mem::take(&mut below) } else { sys::join(&[&sys::dir(&at), &below]) };
        let (way, found) = way_to(root, "image.path", &at)?;
        open = way.open;
        if open.is_some() {
            continue;
        }
        let f = open_found(found)
            .map_err(|e| other(format!("couldn't open a file that the image {path} is based on: {at}: {}", sys::go_err(&e))))?;
        // (the last one may be of another kind, which names nothing)
        below = disk::backing_of(&f).unwrap_or_default();
    }
    Err(other(format!("the image {path} is based on a chain of more than {} other files", disk::MAX_BACKING)))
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
            netcap: None,
            uefi: machine::Host::default(),
            kernel: layer::KERNEL.into(),
            tables: None,
            service: String::new(),
        }
    }

    fn emit(&self, kind: &str, guest: &str, d: Detail) -> Result<(), EngineErr> {
        self.events.emit(kind, guest, d).map_err(io_other)
    }

    /// Runs what changes the guest's table, whose owner lets go of it for that.
    fn with_table(&self, m: &Manifest, run: impl Fn() -> Result<(), CmdErr>) -> Result<(), CmdErr> {
        if let Some(keeper) = &self.tables {
            return keeper.changing(&policy::table_name(m), || {
                // (a program that another thread starts at this moment still has a copy of the owner's socket, until it runs)
                for _ in 0..5 {
                    match run() {
                        Err(e) if tables::has_owner(&e.text) => std::thread::sleep(Duration::from_millis(20)),
                        r => return r,
                    }
                }
                run()
            });
        }
        // (more than once: the service itself may have changed the table meanwhile, for a hold, and has it again then)
        for _ in 0..5 {
            match run() {
                Err(e) if tables::has_owner(&e.text) && !self.service.is_empty() => tables::ask_to_let_go(&self.service, &m.name)
                    .map_err(|why| CmdErr { text: format!("{}; {why}", e.text.trim_end()), ..e })?,
                r => return r,
            }
        }
        run()
    }

    /// Loads the guest's table from a script of [`policy`].
    fn load_table(&self, ctx: &Ctx, m: &Manifest, rules: &str) -> Result<(), CmdErr> {
        self.with_table(m, || self.run_table(ctx, m, rules))
    }

    /// Has nft load the table: as one that lasts, where this computer has such tables.
    pub(crate) fn run_table(&self, ctx: &Ctx, m: &Manifest, rules: &str) -> Result<(), CmdErr> {
        let load = |rules: &str| self.runner.run(ctx, rules, "nft", &s(&["-f", "-"]));
        if tables::plain() {
            return load(rules);
        }
        match load(&policy::nft_lasting(m, rules)) {
            Err(e) if tables::not_known(&e.text) => load(rules).inspect(|()| tables::set_plain()),
            r => r,
        }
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
            Some(h) => h.ready(m).and_then(|()| h.kept_for_guests(m)).map_err(EngineErr::Hardware),
        }
    }

    fn not_held(&self, g: &str) -> Result<(), EngineErr> {
        let Some(rec) = self.holds.as_ref().and_then(|h| h.holding(g)) else { return Ok(()) };
        let reason = format!("the guest is quarantined ({}, {})", rec.id, rec.status);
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
        if let Err(e) = self.sinkhole_ready(m) {
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
            return Err(EngineErr::Other(e));
        }
        if let Err(e) = self.exchange_safe(m) {
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
            return Err(EngineErr::Other(e));
        }
        let blocked = |e: EngineErr| {
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e.to_string())]));
            e
        };
        let mut files = license::check(m).map_err(EngineErr::Other).and_then(|()| self.files_fit(m)).map_err(blocked)?;
        let path = &m.image.path;
        let (theirs, found) = match sys::find(&self.uefi.root, path) {
            Ok((way, at)) => {
                if let Some(link) = way.link {
                    return Err(blocked(by_their_link("image.path", path, &link, &m.name)));
                }
                (way.open, open_found(at))
            }
            Err(e) => (None, Err(e)),
        };
        let (how, r) = match &self.images {
            Some(p) => p.check_found(path, found, &m.image.sha256),
            None => Proofs::new("", 0).check_found(path, found, &m.image.sha256),
        };
        let image = match r {
            Ok(image) => image,
            Err(e) => {
                let _ = self.events.emit(events::IMAGE_REJECTED, &g, detail([("reason", &e.to_string())]));
                return Err(EngineErr::Image(e));
            }
        };
        self.emit(events::IMAGE_VERIFIED, &g, detail([("sha256", &m.image.sha256), ("check", how)]))?;
        self.image_fits(m, image, theirs, &mut files).map_err(blocked)?;
        // before the subnet: the daemon's pass gives a stopped guest's back, and a start must not go on with one it read earlier
        let _starting = self.starting(&g, true).map_err(EngineErr::Other)?;
        let Some(setting_up) = self.changing(ctx, &g).map_err(EngineErr::Other)? else {
            return Err(EngineErr::Other(format!("{g} is still being shut down. Start it again when that's finished")));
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
        let net = virt::network_name(m);
        let left = self.networks(ctx)?.contains(&net);
        // (one that keeps its UUID would be defined anew over what libvirt saved, and libvirt goes on with that)
        // (nor does one whose disk went with its key: what libvirt saved of it is of no use)
        let keyless = m.one_time_key && load_guest(&self.state_dir, &g).is_ok_and(|was| was.one_time_key);
        if (left || !m.disposable) && !keyless && self.saved(ctx, m)? {
            return self.go_on(ctx, m, &files).map(|()| false);
        }
        let installs = match self.machine_fits(ctx, m) {
            Ok(installs) => installs,
            Err(e) => {
                let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e.to_string())]));
                return Err(EngineErr::Machine(e));
            }
        };
        files.uuid = self.uuid_for(ctx, m).map_err(blocked)?;
        // A start or a stop that was cut short has left its network, and libvirt makes no second one of that name. What else that
        // guest had goes with it, by its own manifest: its network may have been another kind, and its disk one to throw away.
        if left {
            let left = load_guest(&self.state_dir, &g).unwrap_or_else(|_| m.clone());
            let r = self.teardown(ctx, &left, false);
            if self.networks(ctx)?.contains(&net) {
                let why = r.err().map(|e| format!(": {e}")).unwrap_or_default();
                return Err(EngineErr::Other(format!("an earlier start of {g} left its network {net}, and it couldn't be removed{why}")));
            }
        }
        self.note_drivers(m).map_err(blocked)?;
        if let Some(sn) = &self.subnets {
            match sn.allocate(&g) {
                Ok(x) => m.subnet = x,
                Err(e) => {
                    let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e)]));
                    return Err(EngineErr::Other(e));
                }
            }
        }
        let r = self.up_defined(ctx, m, installs, setting_up, &files);
        if r.as_ref().is_err_and(|e| !matches!(e, EngineErr::TakenDown | EngineErr::MayRun(_))) {
            if let Some(sn) = &self.subnets {
                let _ = sn.release(&g);
            }
        }
        r.map(|()| m.uefi() && !installs && machine::was_begun(&sys::join(&[&self.state_dir, &virt::disk_name(m)])))
    }

    /// A guest that libvirt saved with its memory (virt-manager's Save, libvirt-guests when the computer shuts down) goes on where it
    /// was, by the manifest that it was started from. Only a start by Limbo can do that: libvirt needs the open files again, and after a
    /// restart of the computer the guest's network is off and its firewall table gone. One that cannot go on stays saved.
    fn go_on(&self, ctx: &Ctx, m: &mut Manifest, files: &Files) -> Result<(), EngineErr> {
        let g = m.name.clone();
        let was = load_guest(&self.state_dir, &g).map_err(EngineErr::Other)?;
        m.subnet = was.subnet;
        if was.json() != m.json() {
            let e = machine::Misfit {
                why: format!("libvirt saved {g} with its memory, and its manifest or settings have changed since it was started"),
                by_hand: "start it with the settings it had then, or give up what was in its memory (limbo down)".into(),
                instance: format!("set them back, or give up what was in its memory: limbo instance stop {g}"),
            };
            let _ = self.events.emit(events::GATE_BLOCKED, &g, detail([("reason", &e.to_string())]));
            return Err(EngineErr::Machine(e));
        }
        let begun = (|| {
            // (what was written down when it was started still counts, unless the computer was started anew since)
            self.note_driver(m, false)?;
            match self.virsh(ctx, &["net-start", &virt::network_name(m)]) {
                Err(EngineErr::Cmd(e)) if e.text.ends_with("error: Requested operation is not valid: network is already active") => {}
                r => r?,
            }
            if let Some(sh) = self.sinkhole.as_ref().filter(|_| m.network.mode == manifest::NET_SINKHOLE) {
                sh.start(m).map_err(EngineErr::Other)?;
            }
            self.emit(events::POLICY_APPLY, &g, detail([("table", &policy::table_name(m))]))?;
            let rules = policy::nft_release(m).map_err(other)?;
            self.load_table(ctx, m, &rules).map_err(EngineErr::Cmd)?;
            self.open_host_firewall(ctx, m)?;
            if m.uefi() {
                self.let_in(ctx, &sys::join(&[&self.state_dir, &virt::disk_name(m)]))?;
            }
            self.not_held(&g)?;
            self.emit(events::GUEST_START, &g, Detail::new())?;
            self.begin(ctx, m, files)?;
            self.link_again(ctx, m);
            Ok(())
        })();
        let Err(e) = begun else { return Ok(()) };
        match (self.saved(&Ctx::background(), m), e) {
            (Ok(true), EngineErr::Cmd(e)) => {
                let text = format!("{}\n{g} is still saved in libvirt, with its memory (limbo down discards it)", e.text);
                Err(EngineErr::Cmd(CmdErr { text, ..e }))
            }
            (Ok(true), e) => Err(e),
            // (libvirt has read its memory, and the guest that has it now must not run)
            (Ok(false), e) => match self.teardown(&Ctx::background(), m, false) {
                Err(EngineErr::MayRun(why)) => Err(EngineErr::MayRun(format!("{e}\n{why}"))),
                _ => Err(e),
            },
            (Err(_), e) => Err(EngineErr::MayRun(e.to_string())),
        }
    }

    /// `installs`: this start is the one that installs Windows on a machine with UEFI. `setting_up`: [`Engine::changing`].
    fn up_defined(&self, ctx: &Ctx, m: &Manifest, installs: bool, setting_up: sys::FileLock, files: &Files) -> Result<(), EngineErr> {
        let g = &m.name;
        let root_disk = sys::join(&[&self.state_dir, &virt::disk_name(m)]);
        let net_xml = virt::network_xml(m);
        let defined = machine::with_port(m, &root_disk, installs);
        let q35 = self.q35_for(ctx, m);
        let given: Vec<&str> = files.given.iter().map(|(name, _)| *name).collect();
        let dom_xml =
            virt::domain_xml_on(&defined, &root_disk, files.uuid.as_deref(), q35.as_deref(), files.alone, &given, files.shown.is_some())
                .map_err(other)?;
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
            self.prepare_disk(ctx, m, &root_disk, files)?;
            self.virsh(ctx, &["net-define", &net_path])?;
            self.virsh(ctx, &["net-start", &virt::network_name(m)])?;
            if let Some(nc) = &self.netcap {
                nc.begin(m).map_err(EngineErr::Other)?;
            }
            if m.network.mode == manifest::NET_SINKHOLE {
                if let Some(sh) = &self.sinkhole {
                    sh.start(m).map_err(EngineErr::Other)?;
                }
            }
            self.emit(events::POLICY_APPLY, g, detail([("table", &policy::table_name(m))]))?;
            self.load_table(ctx, m, &rules)
                .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("couldn't load the firewall rules: {}", e.text), ..e }))?;
            self.open_host_firewall(ctx, m)?;
            self.virsh(ctx, &["define", &dom_path])?;
            if m.uefi() {
                self.let_in(ctx, &root_disk)?;
            }
            // (libvirt knows the guest now, so a hold that comes after this look reaches it; one before found nothing to hold)
            self.not_held(g)?;
            self.emit(events::GUEST_START, g, Detail::new())?;
            self.begin(ctx, m, files)?;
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
                match self.teardown(&Ctx::background(), m, false) {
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
                    Err(e) => format!("couldn't read the firmware's messages in {log} within {s} seconds: {}", sys::go_err(&e)),
                    Ok(_) => format!(
                        "the installation CD {} didn't start within {s} seconds. It might not be a Windows CD for 64-bit PCs",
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
        Err(EngineErr::Other("the guest shut itself down before the installation CD started".into()))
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
                why: format!("there's already a guest named {}: it stopped, but wasn't shut down completely", m.name),
                by_hand: "shut it down completely first (limbo down)".into(),
                instance: format!("run limbo instance stop {}", m.name),
            });
        }
        machine::fits(&self.state_dir, m, &self.uefi, true)
    }

    /// Starts the guest in libvirt with the files it is given, and what it must show was looked at before it runs its first instruction:
    /// a folder cannot be given as an open one.
    fn begin(&self, ctx: &Ctx, m: &Manifest, files: &Files) -> Result<(), EngineErr> {
        let dom = virt::domain_name(m);
        let mut start = vec!["start", &dom];
        if files.shown.is_some() {
            start.push("--paused");
        }
        if files.given.is_empty() {
            self.virsh(ctx, &start)?;
        } else {
            // (libvirt forgets what it was given when this `virsh` ends, so it is one that does both)
            let give = files.given.iter().map(|(name, f)| format!("{GIVE} {dom} --name {name} --pass-fds {}; ", f.as_raw_fd()));
            let all = give.collect::<String>() + &start.join(" ");
            let open: Vec<&File> = files.given.iter().map(|(_, f)| f).collect();
            let old = |e: CmdErr| CmdErr { text: e.text.replace("unknown command:", "libvirt 9.0 or newer is needed for"), ..e };
            self.runner.run_with(ctx, "virsh", &s(&["-c", CONNECT, &all]), &open).map_err(|e| EngineErr::Cmd(old(e)))?;
        }
        if m.one_time_key {
            return layer::close_with_its_guest(&*self.runner, &m.name).map_err(|e| {
                EngineErr::Cmd(CmdErr { text: format!("the key of {}'s disk would stay after the guest is gone: {}", m.name, e.text), ..e })
            });
        }
        let Some(folder) = files.shown else { return Ok(()) };
        let why = match (self.uefi.shows)(&dom) {
            Ok(shown) if shown == folder => return self.virsh(ctx, &["resume", &dom]),
            Ok(_) => "another folder was put in its place".into(),
            Err(e) => format!("couldn't check what the guest would see: {}", sys::go_err(&e)),
        };
        let e = other(format!("exchange_dir {}: {why}, so the guest didn't run", m.exchange_dir));
        let _ = self.events.emit(events::GATE_BLOCKED, &m.name, detail([("reason", &e.to_string())]));
        Err(e)
    }

    /// The UUID that a guest is defined with (LIM-60). Windows takes one with another UUID for another computer, which can end its
    /// activation, so a guest has one for as long as it has its disk: the one written down beside it; for a guest from before that was
    /// done the one that libvirt has for it now; else a new one, as for a new disk. A disposable guest gets none from here: libvirt
    /// makes one up at each start, and nothing in the guest can tell that it was here before.
    fn uuid_for(&self, ctx: &Ctx, m: &Manifest) -> Result<Option<String>, EngineErr> {
        if m.disposable {
            return Ok(None);
        }
        let disk = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        let known = if !machine::exists(&disk) {
            None
        } else if let Some(uuid) = machine::uuid(&disk).map_err(|why| {
            let why = format!("couldn't read the UUID that {} had until now, so nothing was started: {why}", m.name);
            machine::Misfit::either(
                why,
                "write it into that file, or delete the file. If you delete it, the guest gets a new UUID, and Windows might ask \
                you to activate it again",
            )
        })? {
            Some(uuid)
        } else {
            self.libvirts_uuid(ctx, m, &disk)?
        };
        Ok(Some(known.map_or_else(machine::new_uuid, Ok).map_err(EngineErr::Other)?))
    }

    /// The UUID that the guest with this disk has in libvirt; None when libvirt has no such guest.
    fn libvirts_uuid(&self, ctx: &Ctx, m: &Manifest, disk: &str) -> Result<Option<String>, EngineErr> {
        Ok(self.definition(ctx, m, disk)?.and_then(|xml| machine::uuid_in(&xml)))
    }

    /// The version of QEMU's machine that a guest with a disk of its own had until now (LIM-66): an update of QEMU brings a newer one,
    /// which Windows would see as a change of its computer. None for a new disk or a throwaway one, when nobody knows it, and when
    /// QEMU no longer has it: the guest gets the newest then, and that is written down at its next stop.
    fn q35_for(&self, ctx: &Ctx, m: &Manifest) -> Option<String> {
        let disk = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        if m.disposable || !machine::exists(&disk) {
            return None;
        }
        let had = machine::q35(&disk).or_else(|| machine::q35_in(&self.definition(ctx, m, &disk).ok()??))?;
        let has = self.runner.output(ctx, "qemu-system-x86_64", &s(&["-machine", "help"])).unwrap_or_default();
        if has.is_empty() || has.lines().any(|l| l.split_whitespace().next() == Some(&had)) {
            return Some(had);
        }
        machine::forget_q35(&disk);
        None
    }

    /// Libvirt's definition of the guest with this disk (a throwaway one of the same name has another); None when it has none.
    fn definition(&self, ctx: &Ctx, m: &Manifest, disk: &str) -> Result<Option<String>, EngineErr> {
        let how = s(&["-c", CONNECT, "dumpxml", "--inactive", &virt::domain_name(m)]);
        match self.runner.output(ctx, "virsh", &how).map_err(EngineErr::Cmd) {
            Ok(xml) => Ok(Some(xml).filter(|xml| xml.contains(&format!("<source file='{disk}'")))),
            Err(e) if no_such_domain(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Writes down what only libvirt knows of a guest that is about to go from there: the version of its machine, and the UUID of one
    /// from before Limbo did that. Only the UUID is worth a stop that does not finish.
    fn save_known(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let disk = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        let [uuid, q35] = [machine::uuid_path(&disk), machine::q35_path(&disk)].map(|f| machine::exists(&f));
        if !machine::exists(&disk) || (uuid && q35) {
            return Ok(());
        }
        let xml = match self.definition(ctx, m, &disk) {
            Err(_) if uuid => return Ok(()),
            xml => xml?.unwrap_or_default(),
        };
        if let Some(had) = machine::q35_in(&xml).filter(|_| !q35) {
            let _ = machine::keep_q35(&disk, &had);
        }
        machine::uuid_in(&xml).filter(|_| !uuid).map_or(Ok(()), |uuid| machine::keep_uuid(&disk, &uuid)).map_err(EngineErr::Other)
    }

    /// No `qemu-img` opens the image: it would go by the name, and others may have put another file there since it was hashed.
    fn prepare_disk(&self, ctx: &Ctx, m: &Manifest, overlay: &str, files: &Files) -> Result<(), EngineErr> {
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
        if let Some(uuid) = files.uuid.as_ref().filter(|_| !machine::exists(&machine::uuid_path(overlay))) {
            machine::keep_uuid(overlay, uuid)?;
        }
        if !m.disposable {
            machine::note_virtio(overlay, m.virtio)?;
        }
        // the machine's folder is there before its disk: a disk without one is a cut-off restore's
        if m.uefi() && !machine::exists(&machine::dir(overlay)) {
            machine::make(&machine::dir(overlay))?;
        }
        if m.one_time_key {
            return self.prepare_layer(ctx, m, overlay, files.size);
        }
        if fresh {
            self.runner
                .run(
                    ctx,
                    "",
                    "qemu-img",
                    &s(&["create", "-u", "-f", "qcow2", "-b", &m.image.path, "-F", "qcow2", overlay, &files.size.to_string()]),
                )
                .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("couldn't create the guest's disk: {}", e.text), ..e }))?;
        }
        if m.disk_gb > 0 {
            let alone = disk::source(&[overlay], true);
            self.runner.run(ctx, "", "qemu-img", &s(&["resize", &alone, &format!("{}G", m.disk_gb)])).map_err(|e| {
                EngineErr::Cmd(CmdErr {
                    text: format!("couldn't make the guest's disk {} GiB large (a disk can only get bigger): {}", m.disk_gb, e.text),
                    ..e
                })
            })?;
        }
        Ok(())
    }

    /// The disk of a guest with a key for this start only: a device over the file, and the layer on it, in its whole size at once.
    fn prepare_layer(&self, ctx: &Ctx, m: &Manifest, file: &str, image: i64) -> Result<(), EngineErr> {
        let size = if m.disk_gb > 0 { m.disk_gb << 30 } else { image };
        if size < image {
            return Err(EngineErr::Other(format!("disk_gb {} is smaller than the image (a disk can only get bigger)", m.disk_gb)));
        }
        let failed = |e: CmdErr| EngineErr::Cmd(CmdErr { text: format!("couldn't create the guest's encrypted disk: {}", e.text), ..e });
        let device = layer::open(&*self.runner, ctx, &self.kernel, file, &m.name, size as u64).map_err(failed)?;
        let create = ["create", "-u", "-f", "qcow2", "-b", &m.image.path, "-F", "qcow2", &device, &size.to_string()];
        self.runner.run(ctx, "", "qemu-img", &s(&create)).map_err(failed)
    }

    /// Stops the guest and removes everything Up made; every step runs, failures joined. A guest that already stopped
    /// by itself (powered off inside, or crashed) is torn down the same way, and that is no failure. One that may still run keeps
    /// what belongs to it ([`EngineErr::MayRun`]).
    pub fn down(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        // (no stop fails for want of it)
        let _changing = self.changing(ctx, &m.name);
        self.emit(events::GUEST_STOP, &m.name, Detail::new())?;
        self.teardown(ctx, m, false)
    }

    /// [`Engine::down`] for the guest of a run, which has gone before when its start failed or when an earlier stop got that far:
    /// what this is for is reached then, and it is no failure (LIM-66).
    pub fn down_run(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let _changing = self.changing(ctx, &m.name);
        self.emit(events::GUEST_STOP, &m.name, Detail::new())?;
        self.teardown(ctx, m, true)
    }

    /// [`Engine::down`], and once nothing of the guest is left its definitions and manifest copy go as well
    /// ([`Engine::clean_state`]), before a start that waits for this stop writes its own.
    /// `gone`: as in [`Engine::down_run`].
    pub fn down_and_forget(&self, ctx: &Ctx, m: &Manifest, gone: bool) -> Result<(), EngineErr> {
        let _changing = self.changing(ctx, &m.name);
        self.emit(events::GUEST_STOP, &m.name, Detail::new())?;
        self.teardown(ctx, m, gone)?;
        self.clean_state(m);
        Ok(())
    }

    /// The same for a guest that nobody comes back to: it goes also when the event log cannot be written, since it can have filled the
    /// disk itself. The log's failure is told once the guest is gone.
    pub fn down_regardless(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let _changing = self.changing(ctx, &m.name);
        let stop = self.emit(events::GUEST_STOP, &m.name, Detail::new()).err().map(|e| e.to_string());
        let removed = self.take_down(ctx, m, true)?;
        self.clean_state(m);
        if let Some(e) = stop.or(removed) {
            eprintln!("limbo: {} is gone; that is not in the event log: {e}", m.name);
        }
        Ok(())
    }

    /// `gone`: a guest or a network that libvirt does not have is no failure.
    fn teardown(&self, ctx: &Ctx, m: &Manifest, gone: bool) -> Result<(), EngineErr> {
        self.take_down(ctx, m, gone)?.map_or(Ok(()), |e| Err(EngineErr::Other(e)))
    }

    /// Some: all is gone, and only the event log does not have it.
    fn take_down(&self, ctx: &Ctx, m: &Manifest, gone: bool) -> Result<Option<String>, EngineErr> {
        let mut errs: Vec<String> = vec![];
        let dn = virt::domain_name(m);
        let nn = virt::network_name(m);
        // libvirt undefines no guest that has firmware variables without being told what becomes of them, and deletes a TPM's
        // state unless told to keep it: it keeps both, and what is to go goes below. The folders say so too, for a guest whose
        // record is gone or was changed since: whichever disk it started from, only the throwaway one's folder ever goes.
        let disks = self.disks(&m.name);
        let mut undefine = vec!["undefine", dn.as_str()];
        // libvirt had the guest, which can have had its devices then
        let mut had = false;
        if m.uefi() || disks.iter().any(|d| machine::exists(&machine::dir(d))) {
            undefine.extend(["--keep-nvram", "--keep-tpm"]);
        }
        for step in [&["destroy", dn.as_str()][..], &undefine, &["net-destroy", &nn], &["net-undefine", &nn]] {
            if step[0] == "undefine" {
                // (the guest stays in libvirt then, off, and the next stop or start takes it from there)
                if let Err(e) = self.save_known(ctx, m) {
                    errs.push(format!("couldn't save the UUID of {}, so the guest stays in libvirt: {e}", m.name));
                    had = true;
                    continue;
                }
            }
            let r = self.virsh(ctx, step);
            had |= match step[0] {
                "destroy" => r.is_ok(),
                "undefine" => !matches!(&r, Err(e) if no_such_domain(e)),
                _ => false,
            };
            match r {
                Err(e) if step[0] == "destroy" && not_running(&e) => {}
                Err(e) if step[0] == "net-destroy" && network_not_active(&e, &nn) => {}
                Err(e) if gone && (no_such_domain(&e) || no_such_network(&e)) => {}
                // (whoever stops a guest that libvirt saved gives up its memory, as that of one that runs)
                Err(EngineErr::Cmd(e)) if step[0] == "undefine" && e.text.contains("while domain managed save image exists") => {
                    errs.extend(self.virsh(ctx, &[step, &["--managed-save"]].concat()).err().map(|e| e.to_string()));
                }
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
        // (by its device and not by the manifest, whose record can be gone)
        if let Err(e) = layer::close(&*self.runner, &self.kernel, &m.name) {
            errs.push(format!("the key of {}'s disk is still in memory: {}", m.name, e.text));
        }
        if m.disposable {
            for r in [self.discard_overlay(m), self.discard_machine(m)] {
                errs.extend(r.err());
            }
        }
        if let Err(e) = self.close_host_firewall(ctx, m) {
            errs.push(e);
        }
        if let Err(e) = self.with_table(m, || self.runner.run(ctx, "", "nft", &s(&["delete", "table", "inet", &policy::table_name(m)]))) {
            if tables::has_owner(&e.text) {
                errs.push(format!("{} is off, but its firewall table stays until its next start or stop: {}", m.name, e.text));
            } else if !no_such_table(&e) {
                errs.push(e.text);
            }
        }
        self.settle_hardware(m, had);
        let logged = self.events.emit(events::POLICY_REMOVE, &m.name, Detail::new()).err().map(|e| sys::go_err(&e));
        let before = errs.len();
        if let Some(sn) = &self.subnets {
            if let Err(e) = sn.release(&m.name) {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            Ok(logged)
        } else {
            if let Some(e) = logged {
                errs.insert(before, e);
            }
            Err(EngineErr::Other(errs.join("\n")))
        }
    }

    /// The devices' drivers are written down for this start, whose guest nobody else has. An earlier guest of this name whose stop was
    /// cut off may have left a note: that is settled first, and a device that did not come back from it goes to no other.
    fn note_drivers(&self, m: &Manifest) -> Result<(), EngineErr> {
        self.settle_hardware(m, false);
        self.settle_others(m);
        if m.devices.any() && self.hardware.as_ref().is_some_and(|h| h.blocked()) {
            return Err(EngineErr::Hardware(Refused::RebootNeeded));
        }
        self.note_driver(m, true)
    }

    /// Another guest whose stop was cut off before its devices were compared left a note of them too (LIM-66): one of them that this
    /// guest is to get is looked at now, since nobody can tell afterwards whose it was. A guest that runs, or that somebody starts or
    /// stops at this moment, keeps its note: libvirt gives its device to no second one.
    fn settle_others(&self, m: &Manifest) {
        let Some(h) = &self.hardware else { return };
        for other in h.noted_for(m) {
            let left = Manifest { name: other, ..Manifest::default() };
            let Some(_changing) = self.changing_now(&left.name) else { continue };
            if matches!(self.active(&Ctx::background(), &left), Ok(false)) {
                self.settle_hardware(&left, false);
            }
        }
    }

    fn note_driver(&self, m: &Manifest, anew: bool) -> Result<(), EngineErr> {
        let Some(h) = self.hardware.as_ref().filter(|_| !m.devices.pci().is_empty()) else { return Ok(()) };
        h.note(m, anew).map_err(|e| other(format!("couldn't save which driver the guest's device has, so nothing was started: {e}")))
    }

    /// `had`: libvirt had this guest until now ([`Policy::settle`]).
    fn settle_hardware(&self, m: &Manifest, had: bool) {
        if let Some(Err((why, devices))) = self.hardware.as_ref().map(|h| h.settle(m, had)) {
            let _ = self.events.emit(events::HARDWARE_STUCK, &m.name, detail([("reason", &why), ("pci", &devices)]));
        }
    }

    fn open_host_firewall(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        if !self.ufw_active.is_some_and(|f| f()) {
            return Ok(());
        }
        for args in hostfw::ufw_open_mode(&virt::bridge_name(m), &m.network.mode) {
            if let Err(e) = self.runner.run(ctx, "", "ufw", &args) {
                return Err(EngineErr::Cmd(CmdErr {
                    text: format!("couldn't let the guest's network through the firewall (ufw {}): {}", args.join(" "), e.text),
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
            None => Err("network mode sinkhole only works through Limbo's service, which runs the sinkhole for as long as the guest is \
                on. Start the guest in Settings, or as a sample or validation run"
                .into()),
            Some(sh) => sh.ready(),
        }
    }

    /// The CDs, which QEMU opens for the guest, are plain files, where they are there: a pipe would hold it up, and a device is not for
    /// it. Whoever may write to a file's folder can put a link there, and only root's own links are followed; they can also put another
    /// file there at any time, and libvirt would make QEMU's account the owner of it, whosever it is. So QEMU gets what was looked at
    /// here as an open file. That needs no right of its own to it, and what is private stays so unless it is meant for a guest.
    fn files_fit(&self, m: &Manifest) -> Result<Files, EngineErr> {
        let mut files = Files::default();
        let [_, seed, windows, media] = virt::GIVEN;
        for (name, key, path) in [
            (seed, "provision.seed_iso", &m.provision.seed_iso),
            (media, "media_iso", &m.media_iso),
            (windows, "windows.iso", &m.windows.iso),
        ] {
            if path.is_empty() {
                continue;
            }
            let (way, at) = way_to(&self.uefi.root, key, path)?;
            if let Some(link) = way.link {
                return Err(by_their_link(key, path, &link, &m.name));
            }
            let Some(folder) = way.open else { continue };
            let f = open_found(at)
                .map_err(|e| other(format!("couldn't open {key} {}, so nothing was started: {}", gotext::quote(path), sys::go_err(&e))))?;
            if !for_a_guest(&f) {
                let why = format!(
                    "not everyone can read {key} {path}, it doesn't look like a CD, and other accounts can change {folder}, so nothing \
                    was started"
                );
                let what = "if the guest may have it, let everyone read it (chmod a+r), or keep it where only root can change the files";
                return Err(machine::Misfit::either(why, what).into());
            }
            files.given.push((name, f));
        }
        // (the daemon's own outbox, which a guest may write to, is looked at in `exchange_safe`)
        if !m.exchange_dir.is_empty() && !m.exchange_writable {
            files.shown = self.share_fits(m)?;
        }
        self.console_log_fits(m)?;
        Ok(files)
    }

    /// Root's virtiofsd shows the guest all that is in its read-only shared folder, whosever that is: so the folder is found by no link
    /// that others can change, and where they can put another one in its place, or something in it, it is told by its device and inode
    /// ([`Engine::begin`]), and shown with the rights of who has that say alone ([`crate::share`]).
    fn share_fits(&self, m: &Manifest) -> Result<Option<(u64, u64)>, EngineErr> {
        let dir = &m.exchange_dir;
        let failed = |why: &str| other(format!("exchange_dir {} {why}, so nothing was started", gotext::quote(dir)));
        let (way, at) = sys::find(&self.uefi.root, dir).map_err(|e| failed(&format!("couldn't be checked ({})", sys::go_err(&e))))?;
        if let Some(link) = way.link {
            return Err(by_their_link("exchange_dir", dir, &link, &m.name));
        }
        if way.who.is_none() {
            return Ok(None);
        }
        let at = at.filter(|_| way.end == Some(rustix::fs::FileType::Directory)).ok_or_else(|| failed("isn't a folder"))?;
        let st = rustix::fs::fstat(&at).map_err(|e| failed(&format!("couldn't be checked ({})", sys::go_err(&e.into()))))?;
        Ok(Some((st.st_dev, st.st_ino)))
    }

    /// What a start needs of the image that was just proven, and that is still open here. Where others can put another file in its place
    /// (`theirs`: in which folder) QEMU gets this one.
    fn image_fits(&self, m: &Manifest, image: File, theirs: Option<String>, files: &mut Files) -> Result<(), EngineErr> {
        let not = |why: String| other(format!("couldn't use the image {}, so nothing was started: {why}", m.image.path));
        files.size = disk::size_of(&image).map_err(not)?;
        let below = disk::backing_of(&image).map_err(not)?;
        files.alone = below.is_empty();
        if files.alone {
            files.given.extend(theirs.map(|_| (virt::GIVEN[0], image)));
            return Ok(());
        }
        below_fits(&self.uefi.root, m, theirs, below)
    }

    /// Libvirt's log keeper makes the console log, as root and through every link, and what the guest writes goes into it. A pipe in
    /// its place would hold up that one program, and with it every guest of the computer. So the log is where root alone decides what
    /// is there.
    pub fn console_log_fits(&self, m: &Manifest) -> Result<(), EngineErr> {
        if m.console_log.is_empty() {
            return Ok(());
        }
        if let Some(folder) = way_to(&self.uefi.root, "console_log", &m.console_log)?.0.open {
            let why = format!("root writes console_log {}, and other accounts can change {folder}", m.console_log);
            return Err(machine::Misfit::manifest(why, machine::A_PLACE, &m.name).into());
        }
        Ok(())
    }

    fn exchange_safe(&self, m: &Manifest) -> Result<(), String> {
        if m.exchange_dir.is_empty() || !m.exchange_writable {
            return Ok(());
        }
        let own = sys::join(&[&self.exchange_root, &m.name]);
        if self.exchange_root.is_empty() || m.exchange_dir != own {
            return Err(format!(
                "the guest can write to exchange_dir {}, but a guest may only write to its own outbox {own}. From there, files only \
                reach you after a virus scan (limbo exchange take)",
                m.exchange_dir
            ));
        }
        exchange::prepare(&self.exchange_root, &m.name)?;
        match sys::mount_nosuid_nodev(&m.exchange_dir) {
            Err(e) => Err(format!("exchange_dir {}: {}", m.exchange_dir, sys::go_err(&e))),
            Ok(false) => Err(format!(
                "the guest can write to exchange_dir {}, but that mount allows setuid programs and device nodes. \
                Mount it with nosuid,nodev (for example, bind mount the folder onto itself with those options), or make the share \
                read-only",
                m.exchange_dir
            )),
            Ok(true) => Ok(()),
        }
    }

    // ---- holds (Go: engine/hold.go) ----

    /// The deny-all ruleset in place of the guest's, atomically; attempted even if the event cannot be written.
    pub fn restrict(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        // the guest is not left with what its manifest allows
        match self.close_firewall(ctx, m) {
            Err(EngineErr::Cmd(e)) => {
                let text = match self.link_down(ctx, m) {
                    Ok(()) => format!("{}. Its network was turned off instead", e.text),
                    Err(also) => format!("{}; {also}", e.text),
                };
                Err(EngineErr::Cmd(CmdErr { text, ..e }))
            }
            r => r,
        }
    }

    fn close_firewall(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let rules = policy::nft_restrict(m).map_err(other)?;
        let log_err = self.events.emit(events::POLICY_RESTRICT, &m.name, detail([("table", &policy::table_name(m))]));
        self.load_table(ctx, m, &rules)
            .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("couldn't restrict {}: {}", m.name, e.text), ..e }))?;
        log_err.map_err(|e| no_event(&format!("the firewall of {} is closed", m.name), &e))
    }

    /// Closes the firewall around the guest and takes its network down: the one is done although the other, or its event, failed.
    pub fn isolate(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let closed = self.close_firewall(ctx, m);
        let logged = self.events.emit(events::LINK_DOWN, &m.name, detail([("interface", &virt::tap_name(m))]));
        let down = self.set_link_down(ctx, m);
        let mut errs: Vec<EngineErr> = [
            closed,
            down,
            logged.map_err(|e| {
                // (whether it is off is what `down` says)
                other(format!("couldn't record the event for turning off the network of {}: {}", m.name, sys::go_err(&e)))
            }),
        ]
        .into_iter()
        .filter_map(Result::err)
        .collect();
        match errs.len() {
            0 | 1 => errs.pop().map_or(Ok(()), Err),
            _ => Err(other(errs.iter().map(EngineErr::to_string).collect::<Vec<_>>().join("; "))),
        }
    }

    pub(crate) fn set_link_down(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        self.virsh(ctx, &["domif-setlink", &virt::domain_name(m), &virt::tap_name(m), "down"])
            .map_err(|e| EngineErr::Other(format!("couldn't turn off the network of {}: {e}", m.name)))
    }

    /// Takes the guest's network down, also when that cannot be written down.
    pub(crate) fn link_down(&self, ctx: &Ctx, m: &Manifest) -> Result<(), EngineErr> {
        let _ = self.events.emit(events::LINK_DOWN, &m.name, detail([("interface", &virt::tap_name(m))]));
        self.set_link_down(ctx, m)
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
        self.load_table(ctx, m, &rules)
            .map_err(|e| EngineErr::Cmd(CmdErr { text: format!("couldn't lift the restrictions of {}: {}", m.name, e.text), ..e }))?;
        self.emit(events::LINK_UP, &m.name, detail([("interface", &virt::tap_name(m))]))?;
        self.virsh(ctx, &["domif-setlink", &virt::domain_name(m), &virt::tap_name(m), "up"])
    }

    /// A guest that was saved while it was isolated comes back with its link down, also when the verdict was safe: of a guest that
    /// is saved, a release changes the definition alone, which is not what goes on (LIM-65). It has the firewall of its manifest now, so its link goes up as at a release. A hold that comes
    /// meanwhile wins: it is written down before it takes the link down, so whichever of the two came last here, the link is down.
    /// False when nobody could tell, or it could not be done.
    pub(crate) fn link_again(&self, ctx: &Ctx, m: &Manifest) -> bool {
        let (dom, tap) = (virt::domain_name(m), virt::tap_name(m));
        let free = || self.holds.as_ref().is_none_or(|h| h.holding(&m.name).is_none());
        let asked = self.runner.output(ctx, "virsh", &s(&["-c", CONNECT, "domif-getlink", &dom, &tap]));
        let Ok(said) = asked else { return false };
        if !said.trim().ends_with(" down") || !free() {
            return true;
        }
        // (loosens, so not without its event)
        if self.emit(events::LINK_UP, &m.name, detail([("interface", &tap)])).is_err() {
            return false;
        }
        let up = self.virsh(ctx, &["domif-setlink", &dom, &tap, "up"]).is_ok();
        if !free() {
            let _ = self.isolate(&Ctx::background(), m);
        }
        up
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
        if m.one_time_key {
            // nobody can read it any more, and that it goes was promised
            return Ok(None);
        }
        let Some(rec) = self.holds.as_ref().and_then(|h| h.holding(&m.name)) else { return Ok(None) };
        match rec.status.as_str() {
            quarantine::STATUS_DANGEROUS => {}
            quarantine::STATUS_OPEN => return Ok(None),
            _ => return Err(format!("the throwaway disk of {} stays, because it might be evidence: {}", m.name, rec.id)),
        }
        let dir = sys::join(&[&self.state_dir, "evidence"]);
        sys::mkdir_all(&dir, 0o700).map_err(|e| sys::go_path_error("mkdir", &dir, &e))?;
        Ok(Some(sys::join(&[&dir, &format!("{}.overlay.qcow2", rec.id)])))
    }

    /// The guest exists in libvirt, or libvirt does not say: a hold is applied to it then, and nothing of it is closed or deleted.
    pub fn defined(&self, ctx: &Ctx, m: &Manifest) -> bool {
        self.virsh(ctx, &["dominfo", &virt::domain_name(m)]).map_or_else(|e| unanswered(&e), |()| true)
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

    /// Libvirt saved the guest with its memory, to go on later.
    pub fn saved(&self, ctx: &Ctx, m: &Manifest) -> Result<bool, EngineErr> {
        let how = s(&["-c", CONNECT, "list", "--name", "--inactive", "--with-managed-save"]);
        let out = self.runner.output(ctx, "virsh", &how).map_err(EngineErr::Cmd)?;
        Ok(out.lines().any(|l| l.trim() == virt::domain_name(m)))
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

    /// [`Engine::changing`], without waiting: None while someone else has it, or when that cannot be told.
    pub(crate) fn changing_now(&self, guest: &str) -> Option<sys::FileLock> {
        let lock = sys::open_lock_file(&sys::join(&[&self.state_dir, STARTS_LOCK])).ok()?;
        lock.byte(place(guest) + 1, false).ok()?.then_some(lock)
    }

    /// The proof that nobody (`limbo up` in a terminal included) is starting a guest now, and that nobody can until it is
    /// dropped; None while someone is.
    pub fn no_start_under_way(&self) -> std::io::Result<Option<sys::FileLock>> {
        sys::try_lock_file(&sys::join(&[&self.state_dir, STARTS_LOCK]))
    }

    fn active(&self, ctx: &Ctx, m: &Manifest) -> Result<bool, EngineErr> {
        Ok(self.running_domains(ctx).map_err(EngineErr::Cmd)?.contains(&virt::domain_name(m)))
    }

    /// The networks that libvirt has, active or not.
    fn networks(&self, ctx: &Ctx) -> Result<std::collections::HashSet<String>, EngineErr> {
        let out = self.runner.output(ctx, "virsh", &s(&["-c", CONNECT, "net-list", "--all", "--name"])).map_err(EngineErr::Cmd)?;
        Ok(out.lines().map(|l| l.trim().to_string()).collect())
    }

    /// The libvirt domains that run now, in one virsh call. A paused one is among them: it is there as much, with all that is in its
    /// memory. (QEMU itself pauses a guest whose disk finds no room.)
    pub fn running_domains(&self, ctx: &Ctx) -> Result<std::collections::HashSet<String>, CmdErr> {
        let ask = ctx.with_timeout(ASK_LIBVIRT);
        let out =
            self.runner.output(&ask, "virsh", &s(&["-c", CONNECT, "list", "--name"])).map_err(|e| match ask.done() && !ctx.done() {
                true => CmdErr { text: format!("virsh -c {CONNECT} list --name: no response within {} s", ASK_LIBVIRT.as_secs()), ..e },
                false => e,
            })?;
        Ok(out.split('\n').map(gotext::trim_space).filter(|n| !n.is_empty()).map(String::from).collect())
    }
}

/// The first of a guest's own two bytes in the lock file (FNV-1a; guests whose names meet in one only wait for each other).
fn place(guest: &str) -> u32 {
    guest.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193)) & !1
}

/// A persistent guest's kept overlay must be based on the manifest's image, and hold its content itself. QEMU's account writes the
/// overlay, its header included, and root's qemu-img opens the files which that names.
pub(crate) fn kept_overlay_on(overlay: &str, base: &str) -> Result<(), String> {
    let failed = |e: String| format!("couldn't read the guest's own disk {overlay}: {e}");
    if disk::data_elsewhere(overlay).map_err(failed)? {
        return Err(format!(
            "the guest's own disk {overlay} says that its content is in another file. Limbo's disks never do that, so the file wasn't \
            opened"
        ));
    }
    let b = disk::backing_file(overlay).map_err(failed)?;
    if b == base {
        return Ok(());
    }
    // (Limbo writes whole paths. Anything else can be a server for QEMU, or lead elsewhere than it looks by a link on its way.)
    if b.starts_with('/') && same_file("/proc/1/root", &b, base) {
        return Ok(());
    }
    Err(format!(
        "the guest's own disk {overlay} is based on {}, but its manifest names {base}. Put that image back in the manifest, or free up \
        the guest's space to start over from the manifest's image (this deletes the guest's own disk)",
        gotext::quote(&b)
    ))
}

/// Two names of one file, as this process sees them or else as the computer does from its `root` on: `limbo serve` sees no /home.
fn same_file(root: &str, a: &str, b: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let at = |p: &str| std::fs::metadata(p).or_else(|_| std::fs::metadata(format!("{root}{p}")));
    matches!((at(a), at(b)), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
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
            return Err(CmdErr::new(cmd_err(name, args, "exit status 1", stderr.as_bytes())));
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

    /// The name of the image below is one by its whole path: another one is found from the folder that QEMU stands in, not from Limbo's.
    #[test]
    fn a_disk_on_an_image_without_a_whole_path_is_not_taken() {
        let d = std::env::temp_dir().join(format!("limbo-below-{}-{}", std::process::id(), sys::rand_hex(6)));
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap().to_string_lossy().into_owned();
        let (base, link, disk) = (format!("{d}/base.qcow2"), format!("{d}/link.qcow2"), format!("{d}/own.qcow2"));
        std::fs::write(&base, "an image").unwrap();
        std::os::unix::fs::symlink("base.qcow2", &link).unwrap();
        // (the same file, from where this test runs)
        let up = "../".repeat(std::env::current_dir().unwrap().components().count() - 1);
        let near = format!("{up}{}", &base[1..]);
        assert!(std::fs::metadata(&near).is_ok());
        let own = |below: &str| {
            let mut f = vec![0u8; 0x200];
            f[..4].copy_from_slice(b"QFI\xfb");
            f[4..8].copy_from_slice(&3u32.to_be_bytes());
            f[8..16].copy_from_slice(&0x200u64.to_be_bytes());
            f[16..20].copy_from_slice(&(below.len() as u32).to_be_bytes());
            f.extend(below.as_bytes());
            std::fs::write(&disk, f).unwrap();
            disk.clone()
        };
        for (below, fits) in [(&base, true), (&link, true), (&near, false)] {
            assert_eq!(kept_overlay_on(&own(below), &base).is_ok(), fits, "{below}");
        }
        // (a file is one by its number and by the file system that has given it: these two have the same number)
        let number = |p: &str| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(p).unwrap());
        assert_eq!(number("/proc"), number("/sys"));
        assert!(kept_overlay_on(&own("/proc"), "/proc").is_ok() && kept_overlay_on(&own("/proc"), "/sys").is_err());

        // LIM-61: an image in somebody's home folder, which only the computer sees and not this process, by a link there and by its own name
        let there = |p: &str| format!("{d}/computer/{p}");
        std::fs::create_dir_all(there("home/ann/isos")).unwrap();
        std::fs::write(there("home/ann/isos/win.qcow2"), "an image").unwrap();
        std::fs::write(there("home/ann/isos/other.qcow2"), "an image").unwrap();
        std::os::unix::fs::symlink("isos", there("home/ann/VMs")).unwrap();
        let same = |b: &str| same_file(&there(""), "home/ann/VMs/win.qcow2", b);
        assert!(same("home/ann/isos/win.qcow2") && !same("home/ann/isos/other.qcow2") && !same("home/ann/isos/none"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// LIM-65: an answer of which a part was dropped is none: guests that are missing in it would count as gone.
    #[test]
    fn an_answer_that_was_cut_is_an_error() {
        let says = |n: usize| {
            Exec.output(&Ctx::background(), "head", &s(&["-c", &n.to_string(), "/dev/zero"])).map(|a| a.len()).map_err(|e| e.text)
        };
        assert_eq!(says(KEPT - 1), Ok(KEPT - 1));
        let e = says(KEPT + 1).unwrap_err();
        assert!(e.contains("the answer is larger than 1 MiB"), "{e}");
    }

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
                        return Err(CmdErr::new("ended".into()));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                panic!("it is still waited for")
            }
        }
        let eng = Engine::new(Arc::new(Hangs), Arc::new(events::Recorder::default()), "/nonexistent");
        let late = eng.running_domains(&Ctx::background()).unwrap_err().text;
        assert_eq!(late, "virsh -c qemu:///system list --name: no response within 1 s");
        let (ctx, stop) = Ctx::background().with_cancel();
        stop.store(true, Ordering::SeqCst);
        assert_eq!(eng.running_domains(&ctx).unwrap_err().text, "ended");
    }

    /// LIM-61: `virsh` waits for libvirt, which waits for QEMU, which waits for a pipe: it is ended, and the words say so. What does its
    /// work and ends is not.
    #[test]
    fn a_command_that_waits_for_ever_is_ended() {
        let args = |v: &[&str]| s(v);
        let virsh = |v: &[&str]| limit("virsh", &[&args(&["-c", CONNECT])[..], &args(v)[..]].concat());
        assert_eq!(virsh(&["start", "limbo-lab"]), Some(FILES_OPEN));
        assert_eq!(virsh(&["dom-fd-associate limbo-lab --name seed --pass-fds 7; start limbo-lab"]), Some(FILES_OPEN));
        for other in [&["list", "--name"][..], &["destroy", "limbo-lab"], &["dominfo", "limbo-start"], &["send-key", "3", "KEY_ENTER"]] {
            assert_eq!(virsh(other), Some(LIBVIRT_ANSWERS), "{other:?}");
        }
        assert_eq!(limit("qemu-img", &args(&["create", "-f", "qcow2"])), Some(FILES_OPEN));
        assert_eq!(limit("qemu-img", &args(&["resize", "-f", "qcow2"])), Some(FILES_OPEN));
        // (cut short, these leave a disk half changed)
        for whole in [&["snapshot", "-a", "x"][..], &["convert", "-O", "qcow2"]] {
            assert_eq!(limit("qemu-img", &args(whole)), None);
        }
        assert_eq!((limit("nft", &args(&["-f", "-"])), limit("xorriso", &[])), (None, None));

        let t = Instant::now();
        let ended = |ctx: &Ctx, limit: Option<Duration>, sh: &str| {
            wait_limited(ctx, limit, &mut std::process::Command::new("sh").args(["-c", sh]).spawn().unwrap()).unwrap()
        };
        let (none, soon) = (Ctx::background(), Some(Duration::from_millis(1100)));
        assert_eq!(ended(&none, soon, "exec sleep 30"), Err(("no response within 1 s".into(), true)));
        // the caller's own end is told as before
        assert_eq!(ended(&none.with_timeout(Duration::from_millis(50)), soon, "exec sleep 30"), Err(("signal: killed".into(), true)));
        assert!(t.elapsed() < Duration::from_secs(15));
        assert_eq!((ended(&none, soon, "exit 0"), ended(&none, soon, "exit 3")), (Ok(()), Err(("exit status 3".into(), false))));
        assert_eq!(ended(&none, None, "sleep 0.1; kill -9 $$"), Err(("signal: killed".into(), false)));
        // and the runner says so of a command, however its time ended
        let short = none.with_timeout(Duration::from_millis(50));
        let unknown = |ctx: &Ctx, a: &[&str]| {
            let (r, o) = (Exec.run(ctx, "", "sh", &args(a)).unwrap_err(), Exec.output(ctx, "sh", &args(a)).unwrap_err());
            (r.no_answer, o.no_answer)
        };
        assert_eq!((unknown(&short, &["-c", "exec sleep 30"]), unknown(&short, &["-c", "exit 0"])), ((true, true), (true, true)));
        assert_eq!(unknown(&none, &["-c", "exit 1"]), (false, false));
        // in the words that this program knows, whatever the computer's language
        assert_eq!(Exec.output(&none, "sh", &args(&["-c", "echo $LC_ALL"])).unwrap(), "C\n");
    }

    /// LIM-36: only libvirt's own answer for an inactive domain, as virsh's last line, counts as "already stopped".
    #[test]
    fn destroy_of_a_domain_that_is_not_running_is_told_apart() {
        let cmd = |stderr: &str, not_found: bool| {
            EngineErr::Cmd(CmdErr {
                not_found,
                ..CmdErr::new(cmd_err("virsh", &s(&["-c", CONNECT, "destroy", "limbo-lab"]), "exit status 1", stderr.as_bytes()))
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
                &EngineErr::Cmd(CmdErr::new(cmd_err(
                    "virsh",
                    &s(&["-c", CONNECT, "net-destroy", "limbo-lab"]),
                    "exit status 1",
                    stderr.as_bytes(),
                ))),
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
            no_such_table(&CmdErr::new(cmd_err("nft", &s(&["delete", "table", "inet", "limbo_lab"]), "exit status 1", stderr.as_bytes())))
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
        assert!(err.contains("only works through Limbo's service"), "{err}");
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
