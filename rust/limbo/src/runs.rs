//! Validation and sample runs: a command in a throwaway guest (Go: internal/runs). The caller names a profile, never a
//! manifest; profiles live in a root-only folder; each run gets a fresh guest that is torn down whatever happens. Each
//! run is a thread of its own (Go: a goroutine).

use crate::engine::{Ctx, Engine, EngineErr};
use crate::events::{self, Emitter};
use crate::gojson::{self, Obj};
use crate::gotime::Time;
use crate::hostpolicy::Refused;
use crate::image::{CheckErr, Proofs};
use crate::manifest::{self, Manifest};
use crate::{detail, go_struct, gotext, provision, sys, virt, Refusal};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_COMMAND: usize = 4096;
/// A bundle's size unless its profile names another (`max_bundle_bytes`)...
const MAX_BUNDLE: usize = 40 << 10;
/// ... up to this (LIM-29, the owner's answer of 2026-11-25: an app rebuild with many images needs more). The request carrying
/// it is larger still (base64): http::RUN_BODY.
pub const MAX_BUNDLE_CEILING: usize = 1 << 20;
const MAX_SAMPLE: usize = 64 << 20;
const DEFAULT_SECONDS: i64 = 300;
const MAX_RESULTS: usize = 50;
const MAX_CONCURRENT: usize = 2;
const MAX_SAMPLES: usize = 1;
const DEFAULT_OUTPUT_CAP: i64 = 64 << 10;
const READY_WAIT_SECONDS: u64 = 180;
const BOOT_BUDGET_SECONDS: u64 = 300;
const TEARDOWN_TIMEOUT_MS: u64 = 60_000;
const MAX_SKIPPED: usize = 20;
/// LIM-28: the most host folders a profile lists in `share_dirs`, and the longest path a run may name.
const MAX_SHARE_DIRS: usize = 32;
const MAX_SHARE_PATH: usize = 1024;
/// Where a run's guest finds its read-only shared folder (cloud-init mounts it before the command runs).
pub const SHARE_MOUNT: &str = "/mnt/limbo-share";

pub const CODE_BAD_REQUEST: &str = "bad_request";
pub const CODE_PROFILE_INVALID: &str = "profile_invalid";
pub const CODE_PROFILE_UNKNOWN: &str = "profile_unknown";
pub const CODE_BUSY: &str = "busy";
pub const CODE_IMAGE_MISSING: &str = "image_missing";
pub const CODE_IMAGE_MISMATCH: &str = "image_mismatch";
pub const CODE_BOOT_FAILED: &str = "boot_failed";
pub const CODE_BOOT_TIMEOUT: &str = "boot_timeout";
pub const CODE_COMMAND_TIMEOUT: &str = "command_timeout";
pub const CODE_GUEST_KILLED: &str = "guest_killed";
pub const CODE_HOST_RESOURCES: &str = "host_resources";
pub const CODE_VIRT_UNAVAIL: &str = "virt_unavailable";
pub const CODE_RUN_FAILED: &str = "run_failed";
pub const CODE_HARDWARE_DENIED: &str = "hardware_denied";
pub const CODE_APPROVAL_REQUIRED: &str = "approval_required";
pub const CODE_HARDWARE_BUSY: &str = "hardware_busy";
pub const CODE_REBOOT_REQUIRED: &str = "reboot_required";
pub const CODE_OUTPUT_TRUNC: &str = "output_truncated";
pub const CODE_TEARDOWN_FAILED: &str = "teardown_failed";
pub const CODE_CONTAINED: &str = "contained";
pub const CODE_STOPPED: &str = "stopped";
pub const CODE_MORE: &str = "more";
/// `limbo doctor` alone: a profile whose base image nobody read for it ([`Manager::read_images`]).
pub const CODE_IMAGE_UNREAD: &str = "image_unread";

fn new_err(code: &str, remedy: &str, msg: String) -> Refusal {
    Refusal::new(None, code, remedy, msg)
}

fn bad_profile(short: &str, msg: String) -> Refusal {
    let mut e = new_err(CODE_PROFILE_INVALID, "ask an administrator to fix the profile file", msg);
    e.short = short.into();
    e
}

/// Where the validation profiles are.
pub const DEFAULT_PROFILE_DIR: &str = "/etc/limbo/validation";

/// `^[a-z][a-z0-9-]{0,31}$`
pub fn profile_name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `^r[0-9a-f]{8}$`
pub fn run_id_ok(n: &str) -> bool {
    n.len() == 9 && n.starts_with('r') && n[1..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
fn sample_name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub manifest: Manifest,
    pub ssh_identity: String,
    pub max_seconds: i64,
    pub max_output_bytes: i64,
    pub allow_bundle: bool,
    pub allow_sample: bool,
    /// the largest bundle this profile takes (0: MAX_BUNDLE); at most MAX_BUNDLE_CEILING
    pub max_bundle_bytes: i64,
    /// LIM-28: host folders a run may name to share read-only into its guest (each, or a folder inside one); only root
    /// writes profiles, so an agent cannot add one
    pub share_dirs: Option<Vec<String>>,
}
go_struct!(Profile as "runs.Profile" {
    manifest: "manifest" => "manifest.Manifest", ssh_identity: "ssh_identity" => "string", max_seconds: "max_seconds" => "int",
    max_output_bytes: "max_output_bytes" => "int", allow_bundle: "allow_bundle" => "bool", allow_sample: "allow_sample" => "bool",
    max_bundle_bytes: "max_bundle_bytes" => "int", share_dirs: "share_dirs" => "[]string",
});

impl Profile {
    /// The largest bundle this profile takes.
    pub fn bundle_cap(&self) -> usize {
        if self.max_bundle_bytes > 0 {
            (self.max_bundle_bytes as usize).min(MAX_BUNDLE_CEILING)
        } else {
            MAX_BUNDLE
        }
    }
}

/// A profile's own limits checked: a bundle cap above the ceiling or below zero is a broken profile, not a smaller one;
/// so is a share_dirs entry that is not an absolute, clean folder path other than `/`, or one beside a shared folder of
/// the profile's own manifest (a guest has one).
fn check_limits(p: &Profile, q: &str) -> Result<(), Refusal> {
    if p.max_bundle_bytes < 0 || p.max_bundle_bytes as u64 > MAX_BUNDLE_CEILING as u64 {
        return Err(bad_profile(
            "the profile's max_bundle_bytes isn't from 0 to 1048576",
            format!("profile {q}: max_bundle_bytes must be from 0 to {MAX_BUNDLE_CEILING}"),
        ));
    }
    let dirs = p.share_dirs.as_deref().unwrap_or_default();
    if dirs.len() > MAX_SHARE_DIRS || dirs.iter().any(|d| !share_path_ok(d) || d == "/") {
        return Err(bad_profile(
            "the profile's share_dirs aren't absolute, clean folder paths",
            format!("profile {q}: share_dirs can have at most {MAX_SHARE_DIRS} absolute, clean paths, and not /"),
        ));
    }
    if !dirs.is_empty() && !p.manifest.exchange_dir.is_empty() {
        return Err(bad_profile(
            "the profile has both share_dirs and a shared folder of its own",
            format!("profile {q}: share_dirs and the manifest's exchange_dir can't be used together (a guest has one shared folder)"),
        ));
    }
    if !dirs.is_empty() && p.manifest.one_time_key {
        return Err(bad_profile(
            "the profile has both share_dirs and one_time_key",
            format!("profile {q}: share_dirs and the manifest's one_time_key can't be used together (a shared folder isn't encrypted)"),
        ));
    }
    Ok(())
}

/// An absolute, clean path (no empty, `.` or `..` part, no trailing slash, no control character), not too long.
fn share_path_ok(p: &str) -> bool {
    p.starts_with('/') && sys::clean(p) == p && p.len() <= MAX_SHARE_PATH && !p.chars().any(char::is_control)
}

/// What the share check reads of one part of a path, never through a link; None when it is not there.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathStat {
    pub link: bool,
    pub dir: bool,
    pub uid: u32,
    pub mode: u32,
}

pub type Lstat = fn(&str) -> Option<PathStat>;

/// The real one: lstat(2).
pub fn lstat(p: &str) -> Option<PathStat> {
    let m = std::fs::symlink_metadata(p).ok()?;
    Some(PathStat { link: m.file_type().is_symlink(), dir: m.is_dir(), uid: m.uid(), mode: m.mode() })
}

/// LIM-28: the host folder a run names (`dir`), checked before its guest is made: on the profile's list (a listed folder or one
/// inside it), and every part of its path, `/` included, a folder (never a link) that is root's and that nobody else may
/// change (not writable by group or others, or sticky as /tmp is), so nobody but root can put something else in its place
/// before the guest's virtiofs opens it.
pub fn check_share(p: &Profile, profile: &str, dir: &str, stat: Lstat) -> Result<(), Refusal> {
    let q = gotext::quote(profile);
    let refuse = |msg: String| {
        new_err(CODE_BAD_REQUEST, "use a folder that the profile lists in share_dirs (limbo_profiles shows them), or one inside it", msg)
    };
    if !share_path_ok(dir) {
        return Err(refuse("share_dir must be an absolute, clean path".into()));
    }
    let listed = p.share_dirs.iter().flatten().any(|l| dir == l || dir.starts_with(&format!("{l}/")));
    if !listed {
        return Err(refuse(format!("profile {q} doesn't list that folder in share_dirs")));
    }
    let mut at = String::from("/");
    for part in std::iter::once("").chain(dir.split('/').skip(1)) {
        if !part.is_empty() {
            at = sys::join(&[&at, part]);
        }
        let m = stat(&at).ok_or_else(|| refuse("share_dir doesn't exist".into()))?;
        // writable by group or others: only with the sticky bit, where nobody may rename or remove what root owns
        let open = m.mode & 0o022 != 0 && m.mode & 0o1000 == 0;
        let why = if m.link {
            "is a link"
        } else if !m.dir {
            "isn't a folder"
        } else if m.uid != 0 {
            "doesn't belong to root"
        } else if open {
            "can be changed by other accounts"
        } else {
            continue;
        };
        return Err(new_err(
            CODE_PROFILE_INVALID,
            "ask an administrator for a folder whose path only root can change (no links, not writable by others)",
            // the agent's own path is not repeated (messages carry no host paths); the folder is what it sent
            format!("couldn't share share_dir: it, or a folder above it, {why}"),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RunResult {
    pub id: String,
    pub profile: String,
    pub status: String,
    pub exit_code: Option<i64>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub error: String,
    pub code: String,
    pub remedy: String,
    pub started: Time,
    pub ended: Time,
    /// What the guest asked the sinkhole for (network mode sinkhole only): `{"totals":{...},"records":[...]}`, every
    /// value a bounded, escaped string the guest controlled in part.
    pub sinkhole: Option<String>,
    /// The file its traffic was kept in, when that was asked for (LIM-57): where, its SHA-256 and size, how it ended.
    pub capture: Option<String>,
}

impl RunResult {
    pub fn json(&self) -> String {
        let mut o = Obj::new().str("id", &self.id).str("profile", &self.profile).str("status", &self.status);
        if let Some(c) = self.exit_code {
            o = o.int("exit_code", c);
        }
        o = o
            .str("stdout", &self.stdout)
            .str("stderr", &self.stderr)
            .bool_omit("truncated", self.truncated)
            .str_omit("error", &self.error)
            .str_omit("code", &self.code)
            .str_omit("remedy", &self.remedy)
            .str("started", &self.started.rfc3339_nano())
            .str("ended", &self.ended.rfc3339_nano());
        if let Some(sh) = &self.sinkhole {
            o = o.raw("sinkhole", sh);
        }
        if let Some(c) = &self.capture {
            o = o.raw("capture", c);
        }
        o.end()
    }
}

/// A failure while running a command in a guest.
#[derive(Clone, Debug)]
pub struct ExecErr {
    pub text: String,
    /// ssh's own failure (exit 255), not the command's
    pub connection: bool,
    pub not_found: bool,
}

/// What a command printed: (stdout, stderr, exit, truncated).
pub type Output = (String, String, i64, bool);

/// Runs a command inside a guest. Real one: ssh.
pub trait Executor: Send + Sync {
    fn wait_ready(&self, ctx: &Ctx, ip: &str, user: &str, identity: &str) -> Result<(), ExecErr>;
    /// `stdin` carries a bundle (unpacked) or a sample (stored read-only), as `wrap` says.
    fn run(
        &self,
        ctx: &Ctx,
        ip: &str,
        user: &str,
        identity: &str,
        command: &str,
        stdin: Option<&[u8]>,
        limit: i64,
    ) -> (Output, Option<ExecErr>);
    fn bundles(&self) -> bool {
        true
    }
    fn samples(&self) -> bool {
        true
    }
}

/// Builds the cloud-init ISO for a run's guest.
pub type SeedBuilder = Box<dyn Fn(&Ctx, &Manifest, &str, &str) -> Result<(), EngineErr> + Send + Sync>;

#[derive(Default)]
struct State {
    results: HashMap<String, RunResult>,
    order: Vec<String>,
    dev_held: HashMap<String, Vec<String>>,
    kinds: HashMap<String, &'static str>,
    cancels: HashMap<String, Arc<AtomicBool>>,
    /// the runs ended by `stop_agent_run`
    stopped: HashSet<String>,
}

pub struct Manager {
    pub profile_dir: String,
    pub state_dir: String,
    pub engine: Arc<Engine>,
    pub exec: Arc<dyn Executor>,
    pub events: Arc<dyn Emitter>,
    pub build_seed: SeedBuilder,
    pub sample_dir: String,
    pub contained: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    pub images: Arc<Proofs>,
    /// Whether listing the profiles reads a base image whole when nothing else says that it is right, which takes minutes; without it
    /// (`limbo doctor`, LIM-59) such a profile is listed among the skipped, as `CODE_IMAGE_UNREAD`.
    pub read_images: bool,
    st: Mutex<State>,
    scan_mu: Mutex<HashMap<String, String>>,
    /// a gate each run's thread waits on before it starts (tests); None in the daemon
    pub hold_runs: Mutex<Option<Arc<AtomicBool>>>,
    /// how a shared folder's path is read (LIM-28): lstat in the daemon, a made-up tree in tests
    pub share_stat: Lstat,
    me: Mutex<std::sync::Weak<Manager>>,
}

const AGENT: &str = "agent";
const SAMPLE: &str = "sample";

/// The real seed: user-data and meta-data packed by xorriso into a CD only root may read (LIM-38). QEMU still reads it:
/// libvirt hands a disk without `relabel='no'` to QEMU's user when the guest starts, and the run's folders are traversable.
pub fn seed_iso(engine: &Engine, ctx: &Ctx, m: &Manifest, work_dir: &str, iso: &str) -> Result<(), EngineErr> {
    let s = run_seed(m).map_err(EngineErr::Other)?;
    pack_cd(engine, ctx, &[("user-data", &s.user_data), ("meta-data", &s.meta_data)], work_dir, iso)
}

/// These files as a guest's seed CD ([`seed_iso`]).
pub fn pack_cd(engine: &Engine, ctx: &Ctx, files: &[(&str, &str)], work_dir: &str, iso: &str) -> Result<(), EngineErr> {
    sys::mkdir_all(work_dir, 0o700).map_err(|e| EngineErr::Other(sys::go_path_error("mkdir", work_dir, &e)))?;
    for (name, body) in files {
        let p = sys::join(&[work_dir, name]);
        sys::write_file(&p, body.as_bytes(), 0o600).map_err(|e| EngineErr::Other(sys::go_path_error("open", &p, &e)))?;
    }
    let args: Vec<String> = ["-as", "mkisofs", "-o", iso, "-V", "cidata", "-J", "-r", work_dir].iter().map(|x| x.to_string()).collect();
    provision::private_cd(iso, || engine.runner.run(ctx, "", "xorriso", &args).map_err(EngineErr::Cmd))
}

impl Manager {
    pub fn new(profile_dir: &str, state_dir: &str, engine: Arc<Engine>, exec: Arc<dyn Executor>, events: Arc<dyn Emitter>) -> Manager {
        let e2 = engine.clone();
        let images = engine.images.clone().unwrap_or_else(|| Arc::new(Proofs::new("", 0)));
        Manager {
            profile_dir: profile_dir.into(),
            state_dir: state_dir.into(),
            engine,
            exec,
            events,
            build_seed: Box::new(move |ctx, m, work, iso| seed_iso(&e2, ctx, m, work, iso)),
            sample_dir: String::new(),
            contained: None,
            images,
            read_images: true,
            st: Mutex::new(State::default()),
            scan_mu: Mutex::new(HashMap::new()),
            hold_runs: Mutex::new(None),
            share_stat: lstat,
            me: Mutex::new(std::sync::Weak::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn load_profile(&self, name: &str) -> Result<Profile, Refusal> {
        if !profile_name_ok(name) {
            return Err(new_err(
                CODE_PROFILE_INVALID,
                "use a name from limbo_profiles",
                "profile names can only have lowercase letters, digits, and hyphens".into(),
            ));
        }
        let q = gotext::quote(name);
        let b = std::fs::read(sys::join(&[&self.profile_dir, &format!("{name}.json")])).map_err(|_| {
            new_err(CODE_PROFILE_UNKNOWN, "call limbo_profiles to see which ones there are", format!("couldn't find a profile named {q}"))
        })?;
        let (mut p, r) = gojson::decode(&b, Profile::default(), "runs.Profile", true);
        if let Err(e) = r {
            return Err(bad_profile("the profile file isn't valid JSON or has unknown fields", format!("profile {q} isn't valid ({e})")));
        }
        if !p.manifest.disposable {
            return Err(bad_profile(
                "the profile isn't marked disposable",
                format!(
                    "profile {q} isn't marked disposable, so it can't be \
                used"
                ),
            ));
        }
        if p.manifest.os != manifest::OS_LINUX {
            return Err(bad_profile("the profile isn't for a Linux guest", format!("profile {q} isn't for a Linux guest")));
        }
        if !p.ssh_identity.starts_with('/') {
            return Err(bad_profile(
                "the profile's ssh_identity isn't an absolute path",
                format!("profile {q}: ssh_identity must be an absolute path"),
            ));
        }
        if p.max_seconds <= 0 {
            p.max_seconds = 900;
        }
        if p.max_output_bytes <= 0 {
            p.max_output_bytes = DEFAULT_OUTPUT_CAP;
        }
        check_limits(&p, &q)?;
        let mf = manifest::parse(p.manifest.json().as_bytes())
            .map_err(|e| bad_profile("the profile's manifest isn't valid", format!("profile {q} isn't valid ({e})")))?;
        p.manifest = mf;
        Ok(p)
    }

    /// An agent's run (agent.sock): a command, with a bundle of files (an empty one is none) and, since LIM-28, a host
    /// folder from the profile's `share_dirs` shared read-only ("" for none).
    pub fn start_agent(&self, profile: &str, command: &str, bundle: Option<Vec<u8>>, share: &str, timeout: i64) -> Result<String, Refusal> {
        self.start_logged(profile, command, bundle.filter(|b| !b.is_empty()), None, share, AGENT, timeout, false)
    }

    /// One file from root's inbox analysed in a sealed guest (admin socket only); `capture` keeps the guest's traffic.
    pub fn start_sample(&self, profile: &str, command: &str, sample: &str, timeout: i64, capture: bool) -> Result<String, Refusal> {
        if !sample_name_ok(sample) || self.sample_dir.is_empty() {
            return Err(new_err(
                CODE_BAD_REQUEST,
                "put the file in Limbo's inbox, and send only its name",
                "the sample must be a plain file name in the inbox".into(),
            ));
        }
        let path = sys::join(&[&self.sample_dir, sample]);
        // (a pipe, and one whose owner holds a lease on it, are not waited for)
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let mut f = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(&path).map_err(|_| {
            new_err(
                CODE_BAD_REQUEST,
                "put the file in Limbo's inbox first",
                format!("couldn't open the sample {} in the inbox", gotext::quote(sample)),
            )
        })?;
        if !f.metadata().is_ok_and(|m| m.is_file()) {
            return Err(new_err(CODE_BAD_REQUEST, "send a regular file", "the sample isn't a regular file".into()));
        }
        let mut b = Vec::new();
        let r = (&mut f).take(MAX_SAMPLE as u64 + 1).read_to_end(&mut b);
        if r.is_err() || b.is_empty() || b.len() > MAX_SAMPLE {
            return Err(new_err(
                CODE_BAD_REQUEST,
                "send a file of 1 byte to 64 MiB",
                format!("the sample is empty, can't be read, or is larger than {MAX_SAMPLE} bytes"),
            ));
        }
        self.start_logged(profile, command, None, Some(b), "", SAMPLE, timeout, capture)
    }

    /// Ends every agent run now (Heimdall contained Sarina). Sample runs go on.
    pub fn stop_agent_runs(&self) -> i64 {
        let st = self.lock();
        let mut n = 0;
        for (id, k) in &st.kinds {
            if *k == AGENT {
                if let Some(c) = st.cancels.get(id) {
                    c.store(true, Ordering::SeqCst);
                    n += 1;
                }
            }
        }
        n
    }

    /// Ends one agent run now, for the agent that started it (LIM-42): whether it was still running. None when there is no
    /// such run; a sample run is root's, and here there is none.
    pub fn stop_agent_run(&self, id: &str) -> Option<bool> {
        let mut st = self.lock();
        match st.kinds.get(id) {
            Some(k) if *k != AGENT => return None,
            Some(_) => {}
            None => return st.results.contains_key(id).then_some(false),
        }
        st.cancels.get(id)?.store(true, Ordering::SeqCst);
        st.stopped.insert(id.to_string());
        Some(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_logged(
        &self,
        profile: &str,
        command: &str,
        bundle: Option<Vec<u8>>,
        sample: Option<Vec<u8>>,
        share: &str,
        kind: &'static str,
        timeout: i64,
        capture: bool,
    ) -> Result<String, Refusal> {
        let r = self.start_inner(profile, command, bundle, sample, share, kind, timeout, capture);
        if let Err(e) = &r {
            let guest = if profile_name_ok(profile) { profile } else { "" };
            let _ = self.events.emit(events::RUN_ERROR, guest, detail([("code", &e.code)]));
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        &self,
        profile: &str,
        command: &str,
        bundle: Option<Vec<u8>>,
        sample: Option<Vec<u8>>,
        share: &str,
        kind: &'static str,
        timeout: i64,
        capture: bool,
    ) -> Result<String, Refusal> {
        if kind == AGENT && self.contained.as_ref().is_some_and(|c| c()) {
            return Err(new_err(
                CODE_CONTAINED,
                "wait until the owner ends it in Settings > Security",
                "agents can't start runs during Heimdall's containment of Sarina".into(),
            ));
        }
        let p = self.load_profile(profile)?;
        let q = gotext::quote(profile);
        if kind == SAMPLE {
            let mf = &p.manifest;
            // sealed: no route out (none, or sinkhole since 2026-11-18: the guest's calls reach a log on this computer)
            let sealed_net = mf.network.mode == manifest::NET_NONE || mf.network.mode == manifest::NET_SINKHOLE;
            // a profile that lists host folders to share (LIM-28) is no sealed one either
            let shares = p.share_dirs.as_ref().is_some_and(|d| !d.is_empty());
            if !p.allow_sample || !sealed_net || mf.access.sudo || !mf.exchange_dir.is_empty() || shares || mf.devices.any() {
                return Err(new_err(
                    CODE_PROFILE_INVALID,
                    "use a sealed profile with allow_sample (network none or sinkhole, no sudo, no shared folder, no devices)",
                    format!("profile {q} isn't allowed to analyze samples"),
                ));
            }
            if !self.exec.samples() {
                return Err(new_err(CODE_BAD_REQUEST, "start the run without a sample", "samples aren't supported here".into()));
            }
            if capture && mf.one_time_key {
                return Err(new_err(
                    CODE_BAD_REQUEST,
                    "start the run without capture",
                    format!("profile {q} keeps nothing of its guests (one_time_key), and that includes recordings"),
                ));
            }
            if capture && self.engine.netcap.is_none() {
                return Err(new_err(
                    CODE_BAD_REQUEST,
                    "start the run without capture",
                    "recording a guest's traffic isn't supported here".into(),
                ));
            }
        }
        if let Some(b) = &bundle {
            if !p.allow_bundle {
                return Err(new_err(
                    CODE_BAD_REQUEST,
                    "use a profile that accepts files (allow_bundle in the profile)",
                    format!("profile {q} doesn't accept files"),
                ));
            }
            if b.len() > p.bundle_cap() {
                return Err(new_err(
                    CODE_BAD_REQUEST,
                    "send less: only source files, no data or programs. Or use a profile with a larger max_bundle_bytes",
                    format!("the bundle is larger than {} bytes", p.bundle_cap()),
                ));
            }
            if !self.exec.bundles() {
                return Err(new_err(CODE_BAD_REQUEST, "start the run without files", "bundles aren't supported here".into()));
            }
        }
        if !share.is_empty() {
            check_share(&p, profile, share, self.share_stat)?;
        }
        if p.manifest.network.mode == manifest::NET_SINKHOLE {
            let ready = match &self.engine.sinkhole {
                None => Err("it isn't supported".to_string()),
                Some(sh) => sh.ready(),
            };
            if let Err(e) = ready {
                return Err(new_err(
                    CODE_PROFILE_INVALID,
                    "ask an administrator to create the limbo-sinkhole account (docs/SINKHOLE.md), or use a profile with network mode \
                    none",
                    format!("profile {q} uses network mode sinkhole, which can't run here: {e}"),
                ));
            }
        }
        if std::fs::metadata(&p.manifest.image.path).is_err() {
            return Err(new_err(
                CODE_IMAGE_MISSING,
                "ask an administrator to restore the profile's base image",
                format!("the base image of profile {q} is missing or can't be read"),
            ));
        }
        for check in [Engine::check_hardware, Engine::ready_hardware] {
            if let Err(e) = check(&self.engine, &p.manifest) {
                let _ = self.events.emit(events::GATE_BLOCKED, profile, detail([("reason", &e.to_string())]));
                return Err(hardware_err(&e));
            }
        }
        if command.is_empty() || command.len() > MAX_COMMAND || command.contains('\0') {
            return Err(new_err(
                CODE_BAD_REQUEST,
                "send a command that isn't empty and has no NUL bytes",
                format!("the command must have 1 to {MAX_COMMAND} bytes"),
            ));
        }
        let mut timeout = if timeout <= 0 { DEFAULT_SECONDS } else { timeout };
        if timeout > p.max_seconds {
            timeout = p.max_seconds;
        }
        let mut st = self.lock();
        let running = st.kinds.values().filter(|k| **k == kind).count();
        if kind == SAMPLE && running >= MAX_SAMPLES {
            return Err(new_err(CODE_BUSY, "wait about a minute, then try again", "another sample is already being analyzed".into()));
        }
        if kind != SAMPLE && running >= MAX_CONCURRENT {
            return Err(new_err(
                CODE_BUSY,
                "wait about a minute, then try again",
                format!("{MAX_CONCURRENT} validation runs are already in progress"),
            ));
        }
        for d in p.manifest.devices.all() {
            if st.dev_held.values().any(|held| held.contains(&d)) {
                return Err(new_err(
                    CODE_BUSY,
                    "wait until the run that uses the device is finished, then try again",
                    "another run is using a device that this profile needs".into(),
                ));
            }
        }
        let id = format!("r{}", sys::rand_hex(4));
        if p.manifest.devices.any() {
            st.dev_held.insert(id.clone(), p.manifest.devices.all());
        }
        let res = RunResult {
            id: id.clone(),
            profile: profile.to_string(),
            status: "running".into(),
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            error: String::new(),
            code: String::new(),
            remedy: String::new(),
            started: Time::now().utc(),
            ended: Time::default(),
            sinkhole: None,
            capture: None,
        };
        st.results.insert(id.clone(), res);
        let (ctx, cancel) = Ctx::background().with_cancel();
        st.kinds.insert(id.clone(), kind);
        st.cancels.insert(id.clone(), cancel);
        st.order.push(id.clone());
        while st.order.len() > MAX_RESULTS {
            let old = st.order.remove(0);
            st.results.remove(&old);
        }
        drop(st);
        let stdin = sample.map(|s| (s, true)).or(bundle.map(|b| (b, false)));
        let me = self.self_arc();
        let id2 = id.clone();
        let cmd = command.to_string();
        let limit = Duration::from_secs(timeout as u64);
        let mut p = p;
        if !share.is_empty() {
            // LIM-28: the folder, read-only, the way an instance's read-only shared folder is (virtiofs, <readonly/>)
            (p.manifest.exchange_dir, p.manifest.exchange_writable) = (share.to_string(), false);
        }
        if let Some(nc) = self.engine.netcap.as_ref().filter(|_| capture) {
            nc.want(&id);
        }
        let spawned = std::thread::Builder::new().name(format!("run-{id}")).stack_size(256 << 10).spawn(move || {
            if let Some(m) = me.upgrade() {
                m.execute(&ctx, &id2, &p, &cmd, stdin, limit);
            }
        });
        if spawned.is_err() {
            self.finish(&id, |r| {
                r.status = "failed".into();
            });
        }
        Ok(id)
    }

    /// The Arc this manager lives in (set by `into_arc`), so a run's thread can hold it.
    fn self_arc(&self) -> std::sync::Weak<Manager> {
        self.me.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn get(&self, id: &str) -> Option<RunResult> {
        self.lock().results.get(id).cloned()
    }

    fn finish(&self, id: &str, f: impl FnOnce(&mut RunResult)) {
        let mut st = self.lock();
        if let Some(r) = st.results.get_mut(id) {
            f(r);
            r.ended = Time::now().utc();
        }
        st.dev_held.remove(id);
        if let Some(c) = st.cancels.remove(id) {
            c.store(true, Ordering::SeqCst);
        }
        st.kinds.remove(id);
        st.stopped.remove(id);
    }

    fn execute(&self, ctx: &Ctx, id: &str, p: &Profile, command: &str, stdin: Option<(Vec<u8>, bool)>, limit: Duration) {
        if let Some(gate) = self.hold_runs.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            while !gate.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let mut mf = p.manifest.clone();
        mf.name = id.to_string();
        let runs_dir = sys::join(&[&self.state_dir, "runs"]);
        let run_dir = sys::join(&[&runs_dir, id]);
        let iso = sys::join(&[&run_dir, "seed.iso"]);
        mf.provision.seed_iso = iso.clone();
        let mut start = detail([
            ("profile", &sys::base(&p.ssh_identity)),
            ("command_sha256", &sys::hex(&Sha256::digest(command.as_bytes()))),
            ("command", &clip(command, 200)),
        ]);
        match &stdin {
            Some((b, false)) => {
                start.insert("bundle_sha256".into(), sys::hex(&Sha256::digest(b)));
                start.insert("bundle_bytes".into(), b.len().to_string());
            }
            Some((s, true)) => {
                start.insert("sample_sha256".into(), sys::hex(&Sha256::digest(s)));
                start.insert("sample_bytes".into(), s.len().to_string());
            }
            None => {}
        }
        if mf.one_time_key {
            // (a hash is enough to say which known file it was)
            start.retain(|k, _| k == "profile");
        }
        if shared(&mf) {
            start.insert("share_dir".into(), mf.exchange_dir.clone());
        }
        let _ = self.events.emit(events::RUN_START, id, start);
        let boot = ctx.with_timeout(Duration::from_secs(BOOT_BUDGET_SECONDS));
        let mut out: Output = (String::new(), String::new(), 0, false);
        let mut timed_out = false;
        let mut fail: Option<Refusal> = None;
        let mut leaked = false;
        let (mut sink, mut kept): (Option<String>, Option<String>) = (None, None);
        for d in [&runs_dir, &run_dir] {
            if let Err(e) = mkdir_traversable(d) {
                fail = Some(classify("prepare", &Failure::text(&sys::go_err(&e)), false));
                break;
            }
        }
        if fail.is_none() {
            (|| {
                if let Err(e) = (self.build_seed)(&boot, &mf, &sys::join(&[&run_dir, "seed"]), &iso) {
                    fail = Some(classify("seed", &Failure::engine(&e), boot.deadline_exceeded()));
                    return;
                }
                if let Err(e) = self.engine.up(&boot, &mut mf) {
                    fail = Some(classify("up", &Failure::engine(&e), boot.deadline_exceeded()));
                    return;
                }
                let ip = virt::ip4(virt::addr(&mf).guest);
                let wctx = boot.with_timeout(Duration::from_secs(READY_WAIT_SECONDS));
                if let Err(e) = self.exec.wait_ready(&wctx, &ip, &mf.access.user, &p.ssh_identity) {
                    fail = Some(classify("ready", &Failure::exec(&e), wctx.deadline_exceeded()));
                    return;
                }
                let cctx = ctx.with_timeout(limit);
                let wrapped = wrap(command, stdin.as_ref(), shared(&mf));
                let (o, err) = self.exec.run(
                    &cctx,
                    &ip,
                    &mf.access.user,
                    &p.ssh_identity,
                    &wrapped,
                    stdin.as_ref().map(|x| x.0.as_slice()),
                    p.max_output_bytes,
                );
                out = o;
                timed_out = cctx.deadline_exceeded() && !ctx.cancelled();
                if let Some(e) = err {
                    if !timed_out {
                        fail = Some(classify("command", &Failure::exec(&e), false));
                    }
                }
            })();
            let dctx = Ctx::background().with_timeout(Duration::from_millis(TEARDOWN_TIMEOUT_MS));
            let down = self.engine.down_run(&dctx, &mf);
            leaked = down.is_err();
            sink = self.engine.sinkhole.as_ref().and_then(|s| s.take(id));
            kept = self.engine.netcap.as_ref().and_then(|n| n.take(id));
            // (one that may still run is taken down by its record: when the daemon starts next, or by hand)
            if !matches!(down, Err(EngineErr::MayRun(_))) {
                self.engine.clean_state(&mf);
            }
            if !leaked {
                let _ = std::fs::remove_dir_all(&run_dir);
            }
        }
        // whatever a stop broke off, the stop is what ended the run; one that came after the command changes nothing
        if fail.is_some() && self.lock().stopped.contains(id) {
            fail = Some(new_err(
                CODE_STOPPED,
                "start it again if you still need its result",
                "the run was stopped by the program that started it".into(),
            ));
        }
        let (status, note): (&str, Option<Refusal>) = if let Some(f) = fail {
            ("failed", Some(f))
        } else if timed_out {
            (
                "timeout",
                Some(new_err(
                    CODE_COMMAND_TIMEOUT,
                    "raise timeout_seconds (up to the profile's limit), or run something shorter",
                    format!("the command was still running after {} seconds and was stopped", limit.as_secs()),
                )),
            )
        } else if leaked {
            (
                "done",
                Some(new_err(
                    CODE_TEARDOWN_FAILED,
                    &format!(
                        "ask an administrator to delete the leftover guest limbo-{id} (to see it: virsh -c qemu:///system list \
                        --all)"
                    ),
                    "the command finished, but its guest couldn't be cleaned up completely".into(),
                )),
            )
        } else if out.3 {
            (
                "done",
                Some(new_err(
                    CODE_OUTPUT_TRUNC,
                    "filter the output (grep, tail) and run it again if you need the missing part",
                    "the command finished, but its output was cut off at the profile's size limit".into(),
                )),
            )
        } else {
            ("done", None)
        };
        let sample = matches!(stdin, Some((_, true)));
        if let Some((mut b, _)) = stdin {
            sys::wipe(&mut b);
        }
        let d = end_detail(status, &out, note.as_ref().map(|n| n.code.as_str()), leaked, sample);
        let _ = self.events.emit(events::RUN_END, id, d);
        if let Some(n) = &note {
            if n.code != CODE_OUTPUT_TRUNC {
                let _ = self.events.emit(events::RUN_ERROR, id, detail([("code", &n.code)]));
            }
        }
        sys::trim();
        self.finish(id, |r| {
            r.status = status.into();
            r.sinkhole = sink;
            r.capture = kept;
            r.stdout = sanitize(&out.0);
            r.stderr = sanitize(&out.1);
            r.truncated = out.3;
            if status == "done" {
                r.exit_code = Some(out.2);
            }
            if let Some(n) = note {
                r.code = n.code.clone();
                r.remedy = n.remedy.clone();
                if n.code != CODE_OUTPUT_TRUNC {
                    r.error = n.to_string();
                }
            }
        });
    }

    /// Destroys guests left by runs that did not finish (a restart mid-run, a failed teardown). Once, at startup.
    pub fn reap_orphans(&self) -> i64 {
        let dir = sys::join(&[&self.state_dir, "runs"]);
        let mut n = 0;
        for (id, ft) in sys::read_dir_sorted(&dir).unwrap_or_default() {
            if !ft.is_dir() || !run_id_ok(&id) {
                continue;
            }
            let mf = crate::engine::load_guest(&self.state_dir, &id).unwrap_or(Manifest {
                name: id.clone(),
                disposable: true,
                ..Manifest::default()
            });
            let down = self.engine.down_regardless(&Ctx::background(), &mf);
            // (the guest of an open file, LIM-73: no run)
            let work = sys::join(&[&dir, &id]);
            if std::path::Path::new(&work).join(crate::views::MARK).exists() {
                let _ = self.events.emit(events::VIEW_CLOSE, &id, crate::views::closed(&down));
                if down.is_ok() {
                    let _ = std::fs::remove_dir_all(&work);
                    n += 1;
                }
                continue;
            }
            if down.is_err() {
                let _ = self.events.emit(events::RUN_ERROR, &id, detail([("code", CODE_TEARDOWN_FAILED), ("during", "startup reap")]));
                continue;
            }
            let _ = std::fs::remove_dir_all(&work);
            let _ = self.events.emit(events::RUN_ERROR, &id, detail([("code", CODE_GUEST_KILLED), ("during", "startup reap")]));
            n += 1;
        }
        n
    }

    // ---- profiles ----

    fn scan(&self) -> (Vec<(String, Profile)>, Vec<Skipped>) {
        let mut seen = self.scan_mu.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(ents) = sys::read_dir_sorted(&self.profile_dir) else { return (vec![], vec![]) };
        let (mut ok, mut skipped) = (vec![], vec![]);
        let mut now: HashMap<String, String> = HashMap::new();
        for (file, ft) in ents {
            if !ft.is_file() || !file.ends_with(".json") {
                continue;
            }
            let n = file.trim_end_matches(".json").to_string();
            let n = file.strip_suffix(".json").map(String::from).unwrap_or(n);
            let mut sk = if !profile_name_ok(&n) {
                Skipped {
                    name: String::new(),
                    code: CODE_PROFILE_INVALID.into(),
                    reason: "the profile's file name isn't a valid profile name".into(),
                    remedy: "rename it. Use only lowercase letters, digits, and hyphens".into(),
                }
            } else {
                match self.load_profile(&n) {
                    Err(e) => skip_for(&e),
                    Ok(p) => match self.check_image(&p) {
                        Err(e) => skip_for(&e),
                        Ok(()) => match self.engine.check_hardware(&p.manifest) {
                            Err(e) => skip_for(&hardware_err(&e)),
                            Ok(()) if self.unread(&p) => Skipped {
                                name: n.clone(),
                                code: CODE_IMAGE_UNREAD.into(),
                                reason: p.manifest.image.path.clone(),
                                remedy: String::new(),
                            },
                            Ok(()) => {
                                ok.push((n, p));
                                continue;
                            }
                        },
                    },
                }
            };
            if sk.name.is_empty() && profile_name_ok(&n) {
                sk.name = n.clone();
            }
            now.insert(file.clone(), sk.code.clone());
            if seen.get(&file) != Some(&sk.code) {
                let guest = if profile_name_ok(&n) { n.as_str() } else { "" };
                let _ = self.events.emit(events::RUN_ERROR, guest, detail([("code", &sk.code), ("during", "profile scan")]));
            }
            skipped.push(sk);
        }
        *seen = now;
        ok.sort_by(|a, b| a.0.cmp(&b.0));
        skipped.sort_by(|a, b| a.name.cmp(&b.name));
        (ok, skipped)
    }

    fn unread(&self, p: &Profile) -> bool {
        let img = &p.manifest.image;
        !self.read_images && self.images.known(&sys::clean(&img.path), &img.sha256).is_none()
    }

    fn check_image(&self, p: &Profile) -> Result<(), Refusal> {
        let img = &p.manifest.image;
        let missing = || {
            new_err(
                CODE_IMAGE_MISSING,
                "ask an administrator to restore the profile's base image",
                "the profile's base image is missing".into(),
            )
        };
        if std::fs::metadata(&img.path).is_err() {
            return Err(missing());
        }
        if self.unread(p) {
            return Ok(());
        }
        match self.images.check_cached(&img.path, &img.sha256).1 {
            Ok(()) => Ok(()),
            Err(CheckErr::Mismatch { .. }) => Err(new_err(
                CODE_IMAGE_MISMATCH,
                "ask an administrator to check the image and update the profile's sha256",
                "the profile's base image doesn't match its recorded checksum".into(),
            )),
            Err(_) => Err(missing()),
        }
    }

    pub fn profiles(&self) -> Vec<String> {
        self.scan().0.into_iter().map(|(n, _)| n).collect()
    }

    pub fn details_json(&self) -> String {
        let items: Vec<String> = self
            .scan()
            .0
            .iter()
            .map(|(n, p)| {
                let mut o = Obj::new()
                    .str("name", n)
                    .str("network", &p.manifest.network.mode)
                    .bool("sudo", p.manifest.access.sudo)
                    .bool("passthrough", p.manifest.devices.any())
                    .int("max_seconds", p.max_seconds);
                // LIM-28: the host folders a run may name (only when the profile lists some: Go's answer otherwise)
                if let Some(d) = p.share_dirs.as_ref().filter(|d| !d.is_empty()) {
                    o = o.strs("share_dirs", d);
                }
                o.end()
            })
            .collect();
        gojson::list(&items)
    }

    /// The uncapped list, for `limbo doctor` (Go's SkippedAll).
    pub fn skipped_all(&self) -> Vec<Skipped> {
        self.scan().1
    }

    pub fn skipped(&self) -> Vec<Skipped> {
        let mut sk = self.scan().1;
        if sk.len() > MAX_SKIPPED {
            let more = sk.len() - MAX_SKIPPED;
            sk.truncate(MAX_SKIPPED);
            sk.push(Skipped {
                name: String::new(),
                code: CODE_MORE.into(),
                reason: format!("{more} more profiles were skipped"),
                remedy: "run limbo doctor, or see Limbo's log: journalctl -u limbo".into(),
            });
        }
        sk
    }
}

/// A Manager in an Arc, with the weak self-reference its run threads use.
pub fn into_arc(m: Manager) -> Arc<Manager> {
    let a = Arc::new(m);
    *a.me.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&a);
    a
}

#[derive(Clone, Debug, PartialEq)]
pub struct Skipped {
    pub name: String,
    pub code: String,
    pub reason: String,
    pub remedy: String,
}

impl Skipped {
    pub fn json(&self) -> String {
        Obj::new().str("name", &self.name).str("code", &self.code).str("reason", &self.reason).str("remedy", &self.remedy).end()
    }
}

fn skip_for(e: &Refusal) -> Skipped {
    let mut s = Skipped { name: String::new(), code: e.code.clone(), reason: e.short.clone(), remedy: e.remedy.clone() };
    if s.reason.is_empty() {
        match e.code.as_str() {
            CODE_IMAGE_MISSING => s.reason = "the profile's base image is missing".into(),
            CODE_IMAGE_MISMATCH => s.reason = "the profile's base image doesn't match its recorded checksum".into(),
            _ => {
                s.code = CODE_PROFILE_INVALID.into();
                s.reason = "couldn't read the profile file".into();
                s.remedy = "ask an administrator to fix the profile file".into();
            }
        }
    }
    s
}

/// What went wrong at a stage, with what classify tells apart.
pub struct Failure {
    pub text: String,
    pub not_exist: bool,
    pub mismatch: bool,
    pub not_found: bool,
    pub connection: bool,
}

impl Failure {
    pub fn text(t: &str) -> Failure {
        Failure { text: t.into(), not_exist: false, mismatch: false, not_found: false, connection: false }
    }
    pub fn engine(e: &EngineErr) -> Failure {
        let mut f = Failure::text(&e.to_string());
        match e {
            EngineErr::Image(CheckErr::Mismatch { .. }) => f.mismatch = true,
            EngineErr::Image(CheckErr::Io { not_exist, .. }) => f.not_exist = *not_exist,
            EngineErr::Cmd(c) => f.not_found = c.not_found,
            _ => {}
        }
        f
    }
    pub fn exec(e: &ExecErr) -> Failure {
        let mut f = Failure::text(&e.text);
        f.connection = e.connection;
        f.not_found = e.not_found;
        f
    }
}

/// What went wrong at a stage of a run, as a coded error; raw text (host paths) is never copied into the message.
pub fn classify(stage: &str, f: &Failure, deadline_exceeded: bool) -> Refusal {
    let text = f.text.to_lowercase();
    if deadline_exceeded && stage != "command" {
        return new_err(
            CODE_BOOT_TIMEOUT,
            "try once more. If it happens again, check how busy your computer is, and check the guest image",
            "the guest wasn't ready in time".into(),
        );
    }
    if f.not_exist && stage == "up" {
        return new_err(
            CODE_IMAGE_MISSING,
            "ask an administrator to restore the profile's base image",
            "the profile's base image is missing".into(),
        );
    }
    if f.mismatch {
        return new_err(
            CODE_IMAGE_MISMATCH,
            "ask an administrator to check the image and update the profile's sha256",
            "the profile's base image doesn't match its recorded checksum".into(),
        );
    }
    if text.contains("no space left") || text.contains("cannot allocate memory") || text.contains("out of memory") {
        return new_err(
            CODE_HOST_RESOURCES,
            "ask an administrator to free up disk space or memory, then try again",
            "your computer ran out of disk space or memory".into(),
        );
    }
    if f.not_found || text.contains("failed to connect to the hypervisor") || text.contains("failed to connect socket") {
        return new_err(
            CODE_VIRT_UNAVAIL,
            "ask an administrator to run limbo doctor, and to check that libvirtd and QEMU are running",
            "libvirt, QEMU, or another program that guests need isn't available on your computer".into(),
        );
    }
    if f.connection && stage == "command" {
        return new_err(
            CODE_GUEST_KILLED,
            "try again. If it happens again, the command might be crashing the guest or shutting it down",
            "the guest stopped responding while the command was running".into(),
        );
    }
    if stage == "command" {
        return new_err(
            CODE_RUN_FAILED,
            "try again. If it happens again, ask an administrator to look at Limbo's log (journalctl -u limbo)",
            "couldn't run the command in the guest (the command itself didn't fail)".into(),
        );
    }
    new_err(
        CODE_BOOT_FAILED,
        "try once more. If it happens again, ask an administrator to look at Limbo's log (journalctl -u limbo)",
        "couldn't start the guest, or couldn't reach it".into(),
    )
}

/// Guest output made safe for JSON and a model: valid UTF-8, no control characters but newline and tab.
pub fn sanitize(s: &str) -> String {
    s.chars().filter(|&c| !((c as u32) < 0x20 && c != '\n' && c != '\t' || c as u32 == 0x7f)).collect()
}

/// The engine's hardware refusal as the coded error a model may see.
pub fn hardware_err(e: &EngineErr) -> Refusal {
    let (code, remedy, msg, short) = match e {
        EngineErr::Hardware(Refused::NeedsApproval) => (
            CODE_APPROVAL_REQUIRED,
            "tell the user that a GPU test needs their approval. They can give it in a terminal: sudo limbo passthrough approve \
            DEVICE. You can't approve it yourself",
            "the profile needs a real device, and the user hasn't approved a GPU test window",
            "the profile needs a GPU test window that the user hasn't approved",
        ),
        EngineErr::Hardware(Refused::Busy(_)) => (
            CODE_HARDWARE_BUSY,
            "tell the user to close the apps that use the GPU, then try again",
            "the device is already in use",
            "the profile's device is already in use",
        ),
        EngineErr::Hardware(Refused::RebootNeeded) => (
            CODE_REBOOT_REQUIRED,
            "tell the user that the GPU didn't come back correctly after an earlier run, and that the computer has to be restarted",
            "a passthrough device didn't come back correctly",
            "a passthrough device won't work again until you restart your computer",
        ),
        _ => (
            CODE_HARDWARE_DENIED,
            "use a profile without devices, or ask an administrator",
            "the profile needs a device that isn't allowed on your computer",
            "the profile needs a device that isn't allowed on your computer",
        ),
    };
    let mut r = new_err(code, remedy, msg.into());
    r.short = short.into();
    r
}

pub(crate) fn mkdir_traversable(p: &str) -> std::io::Result<()> {
    sys::mkdir_all(p, 0o711)?;
    sys::chmod(p, 0o711)
}

fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        gotext::byte_prefix(s, n)
    }
}

// ---- ssh ----

/// The real executor: ssh with host key checking off (each run's guest is disposable, its address fixed by Limbo).
pub struct Ssh;

fn ssh_args(ip: &str, user: &str, identity: &str) -> Vec<String> {
    [
        "-i",
        identity,
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "LogLevel=ERROR",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([format!("{user}@{ip}")])
    .collect()
}

pub fn bundle_wrap(command: &str) -> String {
    format!(
        r#"rm -rf "$HOME/agent" && mkdir "$HOME/agent" && tar --no-same-owner --no-same-permissions -xf - -C "$HOME/agent" && cd "$HOME/agent" && ({command})"#
    )
}

pub fn sample_wrap(command: &str) -> String {
    format!(
        r#"umask 077 && rm -rf "$HOME/sample" && mkdir "$HOME/sample" && cat > "$HOME/sample/sample" && chmod 0400 "$HOME/sample/sample" && cd "$HOME/sample" && export LIMBO_SAMPLE_DIR="$HOME/sample" && ({command})"#
    )
}

fn ctx_err(ctx: &Ctx) -> ExecErr {
    let t = if ctx.cancelled() { "context canceled" } else { "context deadline exceeded" };
    ExecErr { text: t.into(), connection: false, not_found: false }
}

impl Ssh {
    fn spawn_capture(ctx: &Ctx, args: Vec<String>, stdin: Option<&[u8]>, limit: i64) -> (Output, Option<ExecErr>) {
        use std::process::Stdio;
        let Some(path) = crate::exchange::look_path("ssh") else {
            return (
                (String::new(), String::new(), 0, false),
                Some(ExecErr { text: crate::engine::not_found("ssh").text, connection: false, not_found: true }),
            );
        };
        let mut c = sys::command(path);
        c.args(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) => {
                return (
                    (String::new(), String::new(), 0, false),
                    Some(ExecErr { text: sys::go_err(&e), connection: false, not_found: false }),
                )
            }
        };
        if let (Some(mut data), Some(mut w)) = (stdin.map(|d| d.to_vec()), child.stdin.take()) {
            let _ = std::thread::Builder::new().spawn(move || {
                use std::io::Write;
                let _ = w.write_all(&data);
                sys::wipe(&mut data);
            });
        }
        let cap = |r: Option<Box<dyn Read + Send>>| {
            std::thread::Builder::new().spawn(move || {
                let (mut b, mut trunc) = (Vec::new(), false);
                let mut chunk = [0u8; 8192];
                if let Some(mut r) = r {
                    while let Ok(n) = r.read(&mut chunk) {
                        if n == 0 {
                            break;
                        }
                        let room = (limit.max(0) as usize).saturating_sub(b.len());
                        if n > room {
                            trunc = true;
                        }
                        b.extend_from_slice(&chunk[..n.min(room)]);
                    }
                }
                (b, trunc)
            })
        };
        let so = cap(child.stdout.take().map(|x| Box::new(x) as Box<dyn Read + Send>));
        let se = cap(child.stderr.take().map(|x| Box::new(x) as Box<dyn Read + Send>));
        // (this computer has no room for a thread: a panic here would leave the guest running and the run without an end)
        let (so, se) = match (so, se) {
            (Ok(so), Ok(se)) => (so, se),
            (so, se) => {
                let _ = child.kill().and_then(|()| child.wait());
                let text = so.err().or(se.err()).map_or_else(String::new, |e| sys::go_err(&e));
                return ((String::new(), String::new(), 0, false), Some(ExecErr { text, connection: false, not_found: false }));
            }
        };
        let status = match crate::engine::wait_ctx(ctx, &mut child) {
            Ok((s, _)) => Some(s),
            _ => None,
        };
        let (ob, ot) = so.join().unwrap_or_default();
        let (eb, et) = se.join().unwrap_or_default();
        // Go keeps the bytes and makes them valid UTF-8 (a run of bad bytes as one U+FFFD) before they are shown
        let (o, e) = (gotext::to_valid_utf8(&ob), gotext::to_valid_utf8(&eb));
        let trunc = ot || et;
        match status {
            Some(s) if s.success() => ((o, e, 0, trunc), None),
            Some(s) if s.code() == Some(255) => {
                let t = format!("ssh connection failed: {e}");
                ((o, e, 0, trunc), Some(ExecErr { text: t, connection: true, not_found: false }))
            }
            Some(s) if s.code().is_some() => ((o, e, s.code().unwrap_or(0) as i64, trunc), None),
            // killed by a signal (its time ran out, or the run was stopped): Go reads exit -1 and no error
            Some(_) => ((o, e, -1, trunc), None),
            None => ((o, e, 0, trunc), Some(ctx_err(ctx))),
        }
    }
}

impl Executor for Ssh {
    fn wait_ready(&self, ctx: &Ctx, ip: &str, user: &str, identity: &str) -> Result<(), ExecErr> {
        loop {
            let mut a = ssh_args(ip, user, identity);
            a.push("true".into());
            let (_, err) = Ssh::spawn_capture(ctx, a, None, 0);
            if err.is_none() && !ctx.done() {
                return Ok(());
            }
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < until {
                if ctx.done() {
                    return Err(ctx_err(ctx));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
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
        let mut a = ssh_args(ip, user, identity);
        a.push(command.to_string());
        Ssh::spawn_capture(ctx, a, stdin, limit)
    }
}

/// `run.end`'s detail: the status, the exit code of a run that ran, the code of a failure, a teardown that did not finish,
/// and for a sample run that ran the ATT&CK techniques names in its output suggest (LIM-7: Limbo's own table's IDs, never the
/// output's text).
fn end_detail(status: &str, out: &Output, code: Option<&str>, leaked: bool, sample: bool) -> crate::Detail {
    let mut d = detail([("status", status)]);
    if status == "done" {
        d.insert("exit_code".into(), out.2.to_string());
    }
    if let Some(c) = code {
        d.insert("code".into(), c.to_string());
    }
    if leaked {
        d.insert("teardown".into(), "failed".into());
    }
    if sample && status == "done" {
        let ids = crate::attackhints::ids(&out.0);
        if !ids.is_empty() {
            d.insert("suggested".into(), ids);
        }
    }
    d
}

/// The run's command for the executor: a bundle is unpacked first, a sample stored read-only first.
pub fn wrap(command: &str, stdin: Option<&(Vec<u8>, bool)>, shared: bool) -> String {
    let inner = match stdin {
        Some((_, true)) => sample_wrap(command),
        Some((_, false)) => bundle_wrap(command),
        None => command.to_string(),
    };
    if !shared {
        return inner;
    }
    // LIM-28: the command runs only when the shared folder is there, read-only; it finds it in LIMBO_SHARE_DIR
    format!(
        "{{ grep -q ' {SHARE_MOUNT} virtiofs ro,' /proc/mounts || {{ echo 'limbo: the shared folder is not mounted read-only at {SHARE_MOUNT}' >&2; exit 125; }}; }} && export LIMBO_SHARE_DIR={SHARE_MOUNT} && {inner}"
    )
}

/// A run's guest shares a folder read-only (the profile's own, or one the run named; LIM-28).
fn shared(m: &Manifest) -> bool {
    !m.exchange_dir.is_empty() && !m.exchange_writable
}

/// A run's cloud-init seed: provision's, and for a guest that shares a folder read-only, the mount that puts it at
/// SHARE_MOUNT before the command (read-only in the guest too; `nofail`, so the command's own check says it is missing).
pub fn run_seed(m: &Manifest) -> Result<provision::Seed, String> {
    let mut s = provision::build(m)?;
    if shared(m) {
        let q = crate::gojson::str_json;
        s.user_data.push_str(&format!(
            "mounts:\n  - [{}, {}, \"virtiofs\", \"ro,nosuid,nodev,nofail\", \"0\", \"0\"]\n",
            q(virt::SHARE_TAG),
            q(SHARE_MOUNT)
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CmdErr, Runner};
    use std::os::unix::fs::PermissionsExt;

    /// xorriso as `seed_iso` calls it: notes the CD's mode and size when it is started, writes into it, or fails.
    #[derive(Default)]
    struct Packer {
        fails: bool,
        found: Mutex<Vec<(u32, u64)>>,
    }

    impl Runner for Packer {
        fn run(&self, _: &Ctx, _: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
            assert_eq!((name, args[2].as_str()), ("xorriso", "-o"));
            let md = std::fs::symlink_metadata(&args[3]).expect("the CD is made before xorriso starts");
            self.found.lock().unwrap().push((md.permissions().mode() & 0o777, md.len()));
            std::fs::write(&args[3], "a CD").unwrap();
            if self.fails {
                return Err(CmdErr::new("xorriso: exit status 5".into()));
            }
            Ok(())
        }
        fn output(&self, _: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
            unreachable!("the seed asks for no output")
        }
    }

    /// LIM-38: a run's seed CD is owner-only from its first byte, and a failed build leaves none. The guest's definition
    /// leaves its label to libvirt (no `relabel='no'`, as the base image has), which is how QEMU may open a 0600 CD.
    #[test]
    fn a_runs_seed_cd_is_owner_only_and_left_to_libvirt_to_hand_over() {
        let d = std::env::temp_dir().join(format!("limbo-lim38-{}", std::process::id())).to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let iso = format!("{d}/seed.iso");
        let m = manifest::parse(
            format!(
                r#"{{"name":"r1234abcd","os":"linux","disposable":true,"image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"vet"}},"app":{{"name":"A","exec":"a"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAkey vet@host","seed_iso":"{iso}"}}}}"#,
                "a".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap();
        let build = |fails: bool| {
            let packer = Arc::new(Packer { fails, ..Packer::default() });
            let eng = Engine::new(packer.clone(), Arc::new(events::Recorder::default()), &d);
            let r = seed_iso(&eng, &Ctx::background(), &m, &format!("{d}/seed"), &iso);
            let found = packer.found.lock().unwrap().clone();
            (r, found)
        };
        let (r, found) = build(false);
        r.unwrap();
        assert_eq!(found, [(0o600, 0)], "an empty file only its owner may read");
        let md = std::fs::symlink_metadata(&iso).unwrap();
        assert_eq!((md.permissions().mode() & 0o777, md.len()), (0o600, 4));

        let (r, _) = build(true);
        assert_eq!(r.unwrap_err().to_string(), "xorriso: exit status 5");
        assert!(std::fs::symlink_metadata(&iso).is_err(), "no CD is left after a failed build");

        let xml = virt::domain_xml(&m, "/state/r1234abcd.overlay.qcow2").unwrap();
        let disk = |file: &str| xml.split("<disk").find(|d| d.contains(&format!("<source file=\"{file}\">"))).unwrap().to_string();
        assert!(!disk(&iso).contains("seclabel"), "{xml}");
        assert!(disk("/state/r1234abcd.overlay.qcow2").contains("relabel=\"no\""), "the base image keeps its owner: {xml}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// LIM-29: a profile may take bundles up to its own max_bundle_bytes, never past the ceiling; without it, 40 KiB.
    #[test]
    fn a_profile_raises_the_bundle_cap_up_to_the_ceiling() {
        let with = |n: i64| Profile { max_bundle_bytes: n, ..Profile::default() };
        assert_eq!(with(0).bundle_cap(), 40 << 10);
        assert_eq!(with(200_000).bundle_cap(), 200_000, "a bundle over 40 KiB fits this one");
        assert_eq!(with(MAX_BUNDLE_CEILING as i64).bundle_cap(), 1 << 20);
        assert!(check_limits(&with(200_000), "\"p\"").is_ok());
        for bad in [-1, MAX_BUNDLE_CEILING as i64 + 1, i64::MAX] {
            let e = check_limits(&with(bad), "\"p\"").expect_err("over the ceiling, or below zero");
            assert!(e.message.contains("max_bundle_bytes"), "{}", e.message);
        }
    }

    /// LIM-7: a sample run that ran says which techniques names in its output suggest; a validation run, a failed run and
    /// an output without such names do not.
    #[test]
    fn run_end_names_a_sample_runs_suggested_techniques() {
        let out: Output = ("== imports\nKERNEL32.dll!CreateRemoteThread\nptrace@GLIBC_2.2.5\n".into(), String::new(), 0, false);
        let d = end_detail("done", &out, None, false, true);
        assert_eq!(d.get("suggested").map(String::as_str), Some("T1055,T1055.008"));
        assert_eq!(d.get("exit_code").map(String::as_str), Some("0"));
        assert!(!end_detail("done", &out, None, false, false).contains_key("suggested"));
        assert!(!end_detail("timeout", &out, Some(CODE_COMMAND_TIMEOUT), false, true).contains_key("suggested"));
        let plain: Output = ("PE32 executable\n".into(), String::new(), 0, false);
        assert!(!end_detail("done", &plain, None, false, true).contains_key("suggested"));
        // the rest as before
        let d = end_detail("failed", &plain, Some("boot_failed"), true, false);
        assert_eq!(
            d.into_iter().collect::<Vec<_>>(),
            [("code".into(), "boot_failed".into()), ("status".into(), "failed".into()), ("teardown".into(), "failed".into())]
        );
    }

    /// LIM-61: a computer that has no room for one more thread. The ssh that was started is ended and the run is told, so it comes to
    /// its end and takes its guest down. (The limit is a whole process's, so the test runs itself in one of its own.)
    #[test]
    fn an_ssh_that_no_thread_can_read_is_ended() {
        use rustix::process::{setrlimit, Resource, Rlimit};
        const ALONE: &str = "LIMBO_TEST_NO_ROOM";
        if std::env::var_os(ALONE).is_none() {
            let d = std::env::temp_dir().join(format!("limbo-no-thread-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("ssh"), "#!/bin/sh\nexec sleep 30\n").unwrap();
            sys::chmod(d.join("ssh"), 0o755).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "runs::tests::an_ssh_that_no_thread_can_read_is_ended"])
                .env(ALONE, "1")
                .env("PATH", format!("{}:{}", d.display(), std::env::var("PATH").unwrap()))
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
            std::fs::remove_dir_all(&d).unwrap();
            return;
        }
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let kib: u64 = status.split_once("VmSize:").unwrap().1.split_whitespace().next().unwrap().parse().unwrap();
        // (a thread's stack takes 2 MiB)
        let most = Some((kib + 1024) << 10);
        setrlimit(Resource::As, Rlimit { current: most, maximum: most }).unwrap();
        let t = std::time::Instant::now();
        let (_, e) = Ssh::spawn_capture(&Ctx::background(), vec![], None, 100);
        assert!(e.unwrap().text.contains("temporarily unavailable") && t.elapsed() < Duration::from_secs(20));
        let children = sys::read_dir_sorted("/proc/self/task").unwrap().into_iter();
        let left = children.map(|(t, _)| std::fs::read_to_string(format!("/proc/self/task/{t}/children")).unwrap_or_default());
        assert_eq!(left.collect::<String>(), "");
    }
}
