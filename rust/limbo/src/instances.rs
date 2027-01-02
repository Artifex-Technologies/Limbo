//! What the Settings page shows and changes (Go: internal/instances): registered instances, their figures, the few
//! things a person may change, laid over the manifest at start within its bounds. Who may ask is the api's business; the
//! rules here hold whoever asks: an owner's instance only by them (or root), a held guest never except by root, a held
//! guest's disk is evidence.

use crate::engine::{self, Ctx, Engine, EngineErr};
use crate::events::Emitter;
use crate::gojson::{self, Obj};
use crate::gotime::Time;
use crate::image::CheckErr;
use crate::manifest::{self, Allow, Manifest, Network};
use crate::quarantine::Holder;
use crate::{detail, disk, go_struct, gotext, machine, marks, sys, virt, Detail, Refusal};
use std::collections::HashSet;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const DEFAULT_DIR: &str = "/etc/limbo/instances";
pub const DEFAULT_LIMBO_ROOT: &str = "/var/lib/limbo";
pub const DEFAULT_EXCHANGE_ROOT: &str = "/var/lib/limbo/exchange";

pub const CODE_NOT_FOUND: &str = "not_found";
pub const CODE_BAD_REQUEST: &str = "bad_request";
pub const CODE_OUT_OF_RANGE: &str = "out_of_range";
pub const CODE_NOT_OWNER: &str = "not_owner";
pub const CODE_HELD: &str = "held_by_heimdall";
pub const CODE_RUNNING: &str = "running";
/// An instance's state while libvirt does not say who runs (LIM-65).
pub const STATE_UNKNOWN: &str = "unknown";
pub const CODE_NOT_RUNNING: &str = "not_running";
pub const CODE_READ_ONLY: &str = "not_an_instance";
pub const CODE_START_FAILED: &str = "start_failed";
pub const CODE_STOP_FAILED: &str = "stop_failed";
pub const CODE_EXISTS: &str = "exists";
pub const CODE_TOO_MANY: &str = "too_many";
pub const CODE_NO_DISK: &str = "no_disk";

/// The most snapshots an instance keeps (LIM-21); each holds what changed between it and the next.
pub const MAX_SNAPSHOTS: usize = 8;
/// Limbo's snapshots are named `limbo-YYYYMMDDTHHMMSSZ` (UTC); others in the file (made by hand) are left alone.
pub const SNAPSHOT_PREFIX: &str = "limbo-";
/// Those that Limbo takes by itself before a start (LIM-56) are named `limbo-start-YYYYMMDDTHHMMSSZ`: only they are removed again
/// without being asked.
pub const START_PREFIX: &str = "limbo-start-";
/// The most of them that an instance keeps, beside those taken by hand.
pub const MAX_START_SNAPSHOTS: i64 = 5;
/// With less than this free no snapshot is taken before a start: from then on what the guest changes takes new room.
const ROOM_FOR_START_SNAPSHOT: u64 = 5 << 30;

/// A snapshot of an instance's own disk.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub id: String,
    pub taken: Time,
}

impl Snapshot {
    pub fn json(&self) -> String {
        let o = Obj::new().str("id", &self.id).str("taken", &self.taken.rfc3339());
        if self.before_start() { o.bool("before_start", true) } else { o }.end()
    }

    /// Taken by Limbo itself before a start.
    pub fn before_start(&self) -> bool {
        self.id.starts_with(START_PREFIX)
    }
}

/// A name Limbo gave a snapshot: one of the prefixes, then 8 digits, T, 6 digits, Z.
pub fn snapshot_id_ok(id: &str) -> bool {
    let Some(rest) = id.strip_prefix(START_PREFIX).or_else(|| id.strip_prefix(SNAPSHOT_PREFIX)) else { return false };
    let b = rest.as_bytes();
    b.len() == 16 && b[..8].iter().all(u8::is_ascii_digit) && b[8] == b'T' && b[9..15].iter().all(u8::is_ascii_digit) && b[15] == b'Z'
}

pub const EVENT_REQUEST: &str = "instance.request";
pub const EVENT_CHANGE: &str = "instance.change";
pub const EVENT_ADD: &str = "instance.add";
pub const EVENT_REMOVE: &str = "instance.remove";

const HOST_RESERVE_MB: i64 = 2048;

/// What says why libvirt does not answer: 'limbo doctor' only looks whether virsh is there.
pub(crate) const ASK_YOURSELF: &str =
    "check that libvirt is running (sudo virsh -c qemu:///system list), then try again. To turn it on: sudo limbo setup";

/// How long the pass at the daemon's start waits for one guest's teardown (LIM-39): the sockets open only after it.
const TEAR_DOWN: Duration = Duration::from_secs(60);

/// How an instance starts (LIM-37).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Start {
    /// as its manifest and settings say
    AsSet,
    /// this once in network mode none, whatever the manifest and settings say
    NoNetwork,
    /// network mode none, asked on user.sock while the password switch is on: only for a guest that gets no devices and
    /// no shared folder it can write to (those still need the password)
    NoNetworkNoPassword,
}

/// Who asked: root (admin socket) or a member of limbo-users (user.sock).
#[derive(Clone, Debug, Default)]
pub struct Caller {
    pub admin: bool,
    pub uid: i64,
    pub user: String,
}

fn refuse(status: u16, code: &str, remedy: &str, msg: String) -> Refusal {
    Refusal::new(Some(status), code, remedy, msg)
}

#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub manifest: Manifest,
    pub owner: String,
}
go_struct!(Entry as "instances.Entry" { manifest: "manifest" => "manifest.Manifest", owner: "owner" => "string" });

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Overrides {
    pub cpus: i64,
    pub memory_mb: i64,
    pub disk_gb: i64,
    pub shared_folder: String,
    pub clipboard: String,
    pub devices: Option<Vec<String>>,
    pub network: Option<Network>,
    /// How many snapshots taken before a start are kept (LIM-56); 0: none is taken.
    pub start_snapshots: i64,
    /// The color of its windows' frame on the desktop (LIM-74, marks.rs); empty: the one that goes by its name.
    pub color: String,
}
go_struct!(Overrides as "instances.Overrides" {
    cpus: "cpus" => "int", memory_mb: "memory_mb" => "int", disk_gb: "disk_gb" => "int", shared_folder: "shared_folder" => "string",
    clipboard: "clipboard" => "string", devices: "devices" => "*[]string", network: "network" => "*manifest.Network",
    start_snapshots: "start_snapshots" => "int", color: "color" => "string",
});

impl Overrides {
    pub fn json(&self) -> String {
        let mut o = Obj::new()
            .int_omit("cpus", self.cpus)
            .int_omit("memory_mb", self.memory_mb)
            .int_omit("disk_gb", self.disk_gb)
            .str_omit("shared_folder", &self.shared_folder)
            .str_omit("clipboard", &self.clipboard);
        if let Some(d) = &self.devices {
            o = o.strs("devices", d);
        }
        if let Some(n) = &self.network {
            o = o.raw("network", &n.json());
        }
        o.int_omit("start_snapshots", self.start_snapshots).str_omit("color", &self.color).end()
    }
}

/// A change request; absent fields stay as they are.
#[derive(Clone, Debug, Default)]
pub struct Change {
    pub cpus: Option<i64>,
    pub memory_mb: Option<i64>,
    pub disk_gb: Option<i64>,
    pub shared_folder: Option<String>,
    pub clipboard: Option<String>,
    pub devices: Option<Vec<String>>,
    pub network: Option<Network>,
    pub start_snapshots: Option<i64>,
    /// One of marks::COLORS, or "auto" for the one that goes by the name.
    pub color: Option<String>,
}
go_struct!(Change as "instances.Change" {
    cpus: "cpus" => "*int", memory_mb: "memory_mb" => "*int", disk_gb: "disk_gb" => "*int", shared_folder: "shared_folder" => "*string",
    clipboard: "clipboard" => "*string", devices: "devices" => "*[]string", network: "network" => "*manifest.Network",
    start_snapshots: "start_snapshots" => "*int", color: "color" => "*string",
});

#[derive(Clone, Debug, PartialEq)]
pub struct Hold {
    pub id: String,
    pub status: String,
    pub level: String,
    pub by: String,
    pub since: Time,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct DiskFig {
    pub base_bytes: i64,
    pub own_bytes: i64,
    pub virtual_bytes: i64,
    pub disk_gb: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub name: String,
    pub kind: String,
    pub os: String,
    pub state: String,
    pub running: bool,
    pub address: String,
    pub cpus: i64,
    pub memory_mb: i64,
    pub network: String,
    /// The effective allow list (manifest or override; LIM-33): empty unless `network` is allowlist.
    pub allow: Vec<Allow>,
    /// The network mode the running guest was started with, when it is not `network` (LIM-37: a start without network;
    /// or root changed the network while it ran): empty otherwise.
    pub started_network: String,
    pub disk: DiskFig,
    pub shared_folder: String,
    pub clipboard: String,
    pub devices: Vec<String>,
    pub disposable: bool,
    /// The manifest gives the guest a screen (`display`: SPICE with no listener, reached only through libvirt; LIM-45:
    /// `limbo instance open` refuses a guest without one).
    pub display: bool,
    pub owner: String,
    pub mine: bool,
    pub hold: Option<Hold>,
    pub held_by_heimdall: bool,
    pub pending: bool,
    pub license: String,
    pub overrides: Overrides,
    /// What the person who added or started it should know, said once (LIM-54): empty otherwise.
    pub note: String,
}

impl View {
    pub fn json(&self) -> String {
        let hold = match &self.hold {
            None => "null".to_string(),
            Some(h) => Obj::new()
                .str("id", &h.id)
                .str("status", &h.status)
                .str("level", &h.level)
                .str("by", &h.by)
                .str("since", &h.since.rfc3339_nano())
                .end(),
        };
        Obj::new()
            .str("name", &self.name)
            .str("kind", &self.kind)
            .str("os", &self.os)
            .str("state", &self.state)
            .bool("running", self.running)
            .str("address", &self.address)
            .int("cpus", self.cpus)
            .int("memory_mb", self.memory_mb)
            .str("network", &self.network)
            .raw(
                "allow",
                &gojson::list(
                    &self
                        .allow
                        .iter()
                        .map(|x| Obj::new().str("addr", &x.addr).int("port", x.port).str("proto", &x.proto).end())
                        .collect::<Vec<_>>(),
                ),
            )
            .str_omit("started_network", &self.started_network)
            .raw(
                "disk",
                &Obj::new()
                    .int("base_bytes", self.disk.base_bytes)
                    .int("own_bytes", self.disk.own_bytes)
                    .int("virtual_bytes", self.disk.virtual_bytes)
                    .int("disk_gb", self.disk.disk_gb)
                    .end(),
            )
            .str("shared_folder", &self.shared_folder)
            .str("clipboard", &self.clipboard)
            .strs("devices", &self.devices)
            .bool("disposable", self.disposable)
            .bool("display", self.display)
            .str("color", crate::marks::color(&self.name, &self.overrides.color))
            .str("owner", &self.owner)
            .bool("mine", self.mine)
            .raw("hold", &hold)
            .bool("held_by_heimdall", self.held_by_heimdall)
            .bool("pending", self.pending)
            .str("license", &self.license)
            .raw("overrides", &self.overrides.json())
            .str_omit("note", &self.note)
            .end()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Space {
    pub total_bytes: i64,
    pub images_bytes: i64,
    pub guests_bytes: i64,
    pub evidence_bytes: i64,
    pub exchange_bytes: i64,
}

impl Space {
    pub fn json(&self) -> String {
        Obj::new()
            .int("total_bytes", self.total_bytes)
            .int("images_bytes", self.images_bytes)
            .int("guests_bytes", self.guests_bytes)
            .int("evidence_bytes", self.evidence_bytes)
            .int("exchange_bytes", self.exchange_bytes)
            .end()
    }
}

pub struct Service {
    pub dir: String,
    pub state_dir: String,
    pub limbo_root: String,
    pub exchange_root: String,
    pub guests: Arc<Engine>,
    pub holds: Option<Arc<dyn Holder>>,
    pub events: Option<Arc<dyn Emitter>>,
    pub license_of: Option<Box<dyn Fn(&str) -> String + Send + Sync>>,
    pub host_limits: Option<fn() -> (i64, i64)>,
    /// The processors and memory (MiB) a new instance gets when its manifest names none (settings.json, LIM-22); 0: Limbo's
    /// own. None: Limbo's own.
    pub defaults: Option<Box<dyn Fn() -> (i64, i64) + Send + Sync>>,
    /// the instances that somebody changes, starts or stops now, and how long the next one waits for that
    busy: Mutex<HashSet<String>>,
    free: Condvar,
    pub patience: Duration,
    /// How much is free where a file lies.
    pub free_bytes: fn(&str) -> std::io::Result<u64>,
}

/// `^[a-z_][a-z0-9_-]{0,31}$` (manifest's user rule)
fn user_ok(n: &str) -> bool {
    manifest::user_ok(n)
}

/// Held while an instance is changed, started or stopped ([`Service::turn`]).
struct Turn<'a> {
    of: &'a Service,
    name: String,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.of.busy.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.name);
        self.of.free.notify_all();
    }
}

fn not_found(name: &str) -> Refusal {
    refuse(
        404,
        CODE_NOT_FOUND,
        "list the instances (GET /v1/instances) to see which ones there are",
        format!("couldn't find an instance named {}", gotext::quote(name)),
    )
}

fn shared(m: &Manifest) -> &'static str {
    if m.exchange_dir.is_empty() {
        "off"
    } else if m.exchange_writable {
        "writable"
    } else {
        "read-only"
    }
}

impl Service {
    pub fn new(dir: &str, state_dir: &str, limbo_root: &str, exchange_root: &str, guests: Arc<Engine>) -> Service {
        Service {
            dir: dir.into(),
            state_dir: state_dir.into(),
            limbo_root: limbo_root.into(),
            exchange_root: exchange_root.into(),
            guests,
            holds: None,
            events: None,
            license_of: None,
            host_limits: None,
            free_bytes: sys::free_bytes,
            defaults: None,
            busy: Mutex::default(),
            free: Condvar::new(),
            patience: Duration::from_secs(10),
        }
    }

    /// The caller's turn to change, start or stop the instance: one at a time, and nobody waits for the one before longer than
    /// [`Service::patience`]. What that one waits for can take minutes, and every request that waits holds a connection (LIM-61).
    fn turn(&self, name: &str) -> Result<Turn<'_>, Refusal> {
        let busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        let waited = self.free.wait_timeout_while(busy, self.patience, |b| b.contains(name));
        let (mut busy, _) = waited.unwrap_or_else(|e| e.into_inner());
        if !busy.insert(name.to_string()) {
            let why = format!("{} is already being started, stopped, or changed", gotext::quote(name));
            return Err(refuse(409, CODE_RUNNING, "wait until that's finished, then try again", why));
        }
        Ok(Turn { of: self, name: name.to_string() })
    }

    fn entry_path(&self, name: &str) -> String {
        sys::join(&[&self.dir, &format!("{name}.json")])
    }
    fn override_path(&self, name: &str) -> String {
        sys::join(&[&self.state_dir, "instances", &format!("{name}.json")])
    }

    fn load(&self, name: &str) -> Result<Entry, Refusal> {
        if !manifest::name_ok(name) {
            return Err(not_found(name));
        }
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.entry_path(name))
            .map_err(|_| not_found(name))?;
        let mut b = Vec::new();
        let _ = std::io::Read::read_to_end(&mut f, &mut b);
        let q = gotext::quote(name);
        let (mut e, r) = gojson::decode(&b, Entry::default(), "instances.Entry", true);
        if r.is_err() {
            return Err(refuse(
                500,
                CODE_BAD_REQUEST,
                "ask an administrator to fix it or add it again (limbo instance add)",
                format!("the record of {q} is damaged"),
            ));
        }
        match manifest::parse(e.manifest.json().as_bytes()) {
            Ok(m) if m.name == name => e.manifest = m,
            _ => {
                return Err(refuse(
                    500,
                    CODE_BAD_REQUEST,
                    "ask an administrator to fix it or add it again (limbo instance add)",
                    format!("the manifest of {q} isn't valid"),
                ))
            }
        }
        Ok(e)
    }

    fn overrides(&self, name: &str) -> Overrides {
        match std::fs::read(self.override_path(name)) {
            // Go ignores the error and keeps what was read before it
            Ok(b) => match gojson::parse(&b) {
                Ok(v) => {
                    let mut o = Overrides::default();
                    let mut cx = gojson::Ctx::new(false);
                    gojson::FromGo::read(&mut o, &v, &mut cx, "instances.Overrides");
                    o
                }
                Err(_) => Overrides::default(),
            },
            Err(_) => Overrides::default(),
        }
    }

    fn save_overrides(&self, name: &str, o: &Overrides) -> Result<(), String> {
        let p = self.override_path(name);
        sys::mkdir_all(sys::dir(&p), 0o700).map_err(|e| sys::go_err(&e))?;
        let tmp = format!("{p}.tmp");
        sys::write_file(&tmp, gojson::indent(&o.json(), "  ").as_bytes(), 0o600).map_err(|e| sys::go_path_error("open", &tmp, &e))?;
        std::fs::rename(&tmp, &p).map_err(|e| sys::go_err(&e))
    }

    /// The manifest an instance starts from: its own, with the person's changes laid over it.
    pub fn effective(&self, e: &Entry, o: &Overrides) -> Result<Manifest, Refusal> {
        let mut m = e.manifest.clone();
        // Go copies the device lists with append(nil, ...): an empty list becomes nil (written as null)
        m.devices.pci = m.devices.pci.filter(|v| !v.is_empty());
        m.devices.usb = m.devices.usb.filter(|v| !v.is_empty());
        if o.cpus > 0 {
            m.cpus = o.cpus;
        }
        if o.memory_mb > 0 {
            m.memory_mb = o.memory_mb;
        }
        if o.disk_gb > 0 {
            m.disk_gb = o.disk_gb;
        }
        match o.shared_folder.as_str() {
            "off" => {
                m.exchange_dir = String::new();
                m.exchange_writable = false;
            }
            "on" if m.exchange_dir.is_empty() => {
                m.exchange_dir = sys::join(&[&self.exchange_root, &m.name]);
                m.exchange_writable = true;
            }
            _ => {}
        }
        if !o.clipboard.is_empty() {
            m.clipboard = o.clipboard.clone();
        }
        if let Some(devs) = &o.devices {
            let (mut pci, mut usb) = (None::<Vec<String>>, None::<Vec<String>>);
            for d in devs {
                if manifest::usb_id_ok(d) {
                    usb.get_or_insert_with(Vec::new).push(d.clone());
                } else {
                    pci.get_or_insert_with(Vec::new).push(d.clone());
                }
            }
            m.devices.pci = pci;
            m.devices.usb = usb;
        }
        if let Some(n) = &o.network {
            m.network = Network { mode: n.mode.clone(), allow: n.allow.clone().filter(|a| !a.is_empty()) };
        }
        m.validate().map_err(|e| refuse(400, CODE_OUT_OF_RANGE, "choose values that the guest's manifest allows", e))?;
        Ok(m)
    }

    fn hold(&self, name: &str) -> Option<Hold> {
        let rec = self.holds.as_ref()?.holding(name)?;
        let by = if rec.source.starts_with("human") || rec.source.starts_with("admin") { "person" } else { "heimdall" };
        Some(Hold { id: rec.id, status: rec.status, level: rec.level, by: by.into(), since: rec.opened })
    }

    fn started_from(&self, name: &str) -> Result<Manifest, String> {
        manifest::load(&sys::join(&[&self.state_dir, &format!("{name}.manifest.json")]))
    }

    fn running(&self) -> Result<HashSet<String>, Refusal> {
        self.guests.running_domains(&Ctx::background()).map_err(|e| {
            let why = format!("couldn't find out which guests are running, so nothing was changed: {}", e.text);
            Refusal::new(Some(500), "internal", ASK_YOURSELF, why)
        })
    }

    /// Refused while the guest is there, running or left behind, and while libvirt does not say: then it can be one that runs, and
    /// what is to be deleted or changed is its disk.
    fn not_there(&self, m: &Manifest) -> Result<(), Refusal> {
        if self.running()?.contains(&virt::domain_name(m)) || self.guests.defined(&Ctx::background(), m) {
            let why = format!("{} is running", gotext::quote(&m.name));
            return Err(refuse(409, CODE_RUNNING, "stop it first", why));
        }
        Ok(())
    }

    fn view(&self, m: &Manifest, kind: &str, e: Option<&Entry>, o: &Overrides, running: Option<&HashSet<String>>, c: &Caller) -> View {
        let mut v = View {
            name: m.name.clone(),
            kind: kind.into(),
            os: m.os.clone(),
            state: "stopped".into(),
            running: running.is_some_and(|r| r.contains(&virt::domain_name(m))),
            address: String::new(),
            cpus: m.cpus,
            memory_mb: m.memory_mb,
            network: m.network.mode.clone(),
            allow: if m.network.mode == manifest::NET_ALLOWLIST { m.network.allow.clone().unwrap_or_default() } else { vec![] },
            started_network: String::new(),
            disk: DiskFig::default(),
            shared_folder: shared(m).into(),
            clipboard: m.clipboard.clone(),
            devices: m.devices.all(),
            disposable: m.disposable,
            display: m.display,
            owner: String::new(),
            mine: false,
            hold: None,
            held_by_heimdall: false,
            pending: false,
            license: String::new(),
            overrides: o.clone(),
            note: String::new(),
        };
        if v.running {
            v.state = "running".into();
        } else if running.is_none() {
            v.state = STATE_UNKNOWN.into();
        }
        if let Ok(cur) = self.started_from(&m.name) {
            if cur.subnet > 0 && (v.running || running.is_some() && self.guests.defined(&Ctx::background(), &cur)) {
                v.address = virt::ip4(virt::addr(&cur).guest);
            }
            if v.running && cur.network.mode != m.network.mode {
                v.started_network = cur.network.mode.clone();
            }
        }
        if let Some(h) = self.hold(&m.name) {
            v.held_by_heimdall = h.by == "heimdall";
            v.hold = Some(h);
            v.state = "held".into();
        }
        let own = sys::join(&[&self.state_dir, &virt::disk_name(m)]);
        v.disk =
            DiskFig { base_bytes: disk::allocated(&m.image.path), own_bytes: disk::allocated(&own), virtual_bytes: 0, disk_gb: m.disk_gb };
        if let Ok(n) = disk::virtual_size(&own) {
            v.disk.virtual_bytes = n;
        } else if let Ok(n) = disk::virtual_size(&m.image.path) {
            v.disk.virtual_bytes = n;
        }
        if let Some(e) = e {
            v.owner = e.owner.clone();
            v.mine = c.admin || e.owner.is_empty() || e.owner == c.user;
            if v.running {
                if let Ok(cur) = self.started_from(&m.name) {
                    v.pending = cur.cpus != m.cpus
                        || cur.memory_mb != m.memory_mb
                        || cur.disk_gb != m.disk_gb
                        || shared(&cur) != shared(m)
                        || cur.clipboard != m.clipboard
                        || cur.devices.all().join(",") != m.devices.all().join(",");
                }
            }
        }
        if let Some(f) = &self.license_of {
            v.license = f(&m.name);
        }
        v
    }

    /// Every instance, then every other guest Limbo has running, sorted by kind then name.
    pub fn list(&self, c: &Caller) -> Vec<View> {
        self.list_and_answer(c).0
    }

    /// [`Service::list`], and whether libvirt said who runs. A list is better than none while it does not, and says of each guest that
    /// nobody knows (LIM-65).
    pub fn list_and_answer(&self, c: &Caller) -> (Vec<View>, bool) {
        let running = self.running().ok();
        let running = running.as_ref();
        let mut out = vec![];
        let mut seen = HashSet::new();
        for (file, _) in sys::read_dir_sorted(&self.dir).unwrap_or_default() {
            let Some(name) = file.strip_suffix(".json") else { continue };
            if !manifest::name_ok(name) {
                continue;
            }
            let Ok(e) = self.load(name) else { continue };
            let o = self.overrides(name);
            let m = self.effective(&e, &o).unwrap_or_else(|_| e.manifest.clone());
            out.push(self.view(&m, "instance", Some(&e), &o, running, c));
            seen.insert(name.to_string());
        }
        let mut others = vec![];
        for (file, _) in sys::read_dir_sorted(&self.state_dir).unwrap_or_default() {
            let Some(name) = file.strip_suffix(".manifest.json") else { continue };
            if seen.contains(name) || !manifest::name_ok(name) {
                continue;
            }
            let Ok(m) = self.started_from(name) else { continue };
            if m.name != name {
                continue;
            }
            let kind = if crate::runs::run_id_ok(name) { "run" } else { "manual" };
            others.push(self.view(&m, kind, None, &Overrides::default(), running, c));
        }
        others.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
        out.extend(others);
        (out, running.is_some())
    }

    pub fn get(&self, name: &str, c: &Caller) -> Result<View, Refusal> {
        self.list(c).into_iter().find(|v| v.name == name).ok_or_else(|| not_found(name))
    }

    pub fn space(&self) -> Space {
        let mut sp = Space {
            total_bytes: disk::usage(&self.limbo_root),
            images_bytes: disk::usage(&sys::join(&[&self.limbo_root, "images"])),
            guests_bytes: 0,
            evidence_bytes: disk::usage(&sys::join(&[&self.state_dir, "evidence"])),
            exchange_bytes: disk::usage(&self.exchange_root),
        };
        for (f, ft) in sys::read_dir_sorted(&self.state_dir).unwrap_or_default() {
            if f.ends_with(".qcow2") && ft.is_file() {
                sp.guests_bytes += disk::allocated(&sys::join(&[&self.state_dir, &f]));
            }
        }
        let mut base = HashSet::new();
        let root = format!("{}/", sys::clean(&self.limbo_root));
        for (f, _) in sys::read_dir_sorted(&self.dir).unwrap_or_default() {
            let Some(name) = f.strip_suffix(".json") else { continue };
            if let Ok(e) = self.load(name) {
                let p = sys::clean(&e.manifest.image.path);
                if !base.contains(&p) && !p.starts_with(&root) {
                    sp.total_bytes += disk::allocated(&p);
                    base.insert(p);
                }
            }
        }
        sp
    }

    fn may_change(&self, name: &str, c: &Caller) -> Result<Entry, Refusal> {
        let e = match self.load(name) {
            Ok(e) => e,
            Err(err) => {
                if manifest::name_ok(name) && std::fs::metadata(sys::join(&[&self.state_dir, &format!("{name}.manifest.json")])).is_ok() {
                    return Err(refuse(
                        409,
                        CODE_READ_ONLY,
                        "only instances can be changed here. To make one from a manifest: sudo limbo instance add FILE",
                        format!("{} is a run, or a guest that someone started by hand, not an instance", gotext::quote(name)),
                    ));
                }
                return Err(err);
            }
        };
        let q = gotext::quote(name);
        if !c.admin && !e.owner.is_empty() && e.owner != c.user {
            return Err(refuse(
                403,
                CODE_NOT_OWNER,
                &format!("ask {} to do it, or do it as an administrator", e.owner),
                format!("{q} belongs to {}", e.owner),
            ));
        }
        if let Some(h) = self.hold(name) {
            if !c.admin {
                return Err(refuse(
                    409,
                    CODE_HELD,
                    "first decide about it in Settings > Security. That needs your password",
                    format!("{q} is held ({}, {})", h.id, h.status),
                ));
            }
        }
        Ok(e)
    }

    fn audit(&self, kind: &str, guest: &str, c: &Caller, mut d: Detail) -> Result<(), Refusal> {
        let Some(ev) = &self.events else { return Ok(()) };
        d.insert("principal".into(), if c.admin { "admin" } else { "user" }.into());
        d.insert("peer".into(), format!("uid={}", c.uid));
        ev.emit(kind, guest, d).map_err(|e| Refusal::new(Some(500), "internal", "", sys::go_err(&e)))
    }

    /// LIM-37: the guest as it starts without network: mode none for this start only (the settings keep their own), and
    /// without the password only when it gets no devices and no shared folder it can write to.
    fn without_network(name: &str, mut m: Manifest, how: Start) -> Result<Manifest, Refusal> {
        let q = gotext::quote(name);
        if how == Start::NoNetworkNoPassword {
            let needs = if m.devices.any() {
                "uses devices of your computer (USB or PCI)"
            } else if !m.exchange_dir.is_empty() && m.exchange_writable {
                "has a shared folder that it can write to"
            } else {
                ""
            };
            if !needs.is_empty() {
                return Err(refuse(
                    403,
                    "password_required",
                    "run the same command with sudo or pkexec",
                    format!("{q} {needs}, so starting it always needs your password, even without a network"),
                ));
            }
        }
        m.network = Network { mode: manifest::NET_NONE.into(), allow: None };
        m.validate().map_err(|e| {
            refuse(400, CODE_OUT_OF_RANGE, "start it with its own network", format!("couldn't start {q} without a network: {e}"))
        })?;
        Ok(m)
    }

    pub fn start(&self, name: &str, c: &Caller, how: Start) -> Result<View, Refusal> {
        let e = self.may_change(name, c)?;
        let turn = self.turn(name)?;
        let o = self.overrides(name);
        let mut m = self.effective(&e, &o)?;
        if how != Start::AsSet {
            m = Self::without_network(name, m, how)?;
        }
        // (a guest that someone is starting by hand right now was not left behind, and one that runs by the time this is held is
        // seen to run)
        let alone = self.no_start_of(name)?;
        let runs = || {
            let why = format!("{} is already running", gotext::quote(name));
            refuse(409, CODE_RUNNING, "to start it again, stop it first", why)
        };
        if self.running()?.contains(&virt::domain_name(&m)) {
            return Err(runs());
        }
        let mut d = detail([("action", "start")]);
        if how != Start::AsSet {
            d.insert("network".into(), manifest::NET_NONE.into());
        }
        if how == Start::NoNetworkNoPassword {
            // who started what without the password: the account by name beside the peer's uid
            d.insert("password".into(), "not asked: no network".into());
            d.insert("user".into(), c.user.clone());
        }
        self.audit(EVENT_REQUEST, name, c, d)?;
        let ctx = Ctx::background();
        // (one that libvirt saved goes on)
        let mut goes_on = false;
        if self.guests.defined(&ctx, &m) {
            goes_on = !matches!(self.guests.saved(&ctx, &m), Ok(false));
            if !goes_on {
                let prev = self.started_from(name).unwrap_or_else(|_| m.clone());
                let _ = self.guests.down(&ctx, &prev);
            }
        }
        // (the disk of one that goes on belongs to the memory that libvirt saved with it)
        let kept = if goes_on { String::new() } else { self.snapshot_before_start(&e, &o, c) };
        drop(alone);
        let begun = self.guests.up(&ctx, &mut m).map_err(|err| {
            let (why, remedy) = match &err {
                // (someone started it by hand a moment ago)
                EngineErr::Runs(_) => return runs(),
                EngineErr::Machine(misfit) => (misfit.why.clone(), misfit.instance.as_str()),
                // (what the file's own sum is tells of a file that this account may have no right to read)
                EngineErr::Image(CheckErr::Mismatch { path, want, .. }) => {
                    let why = if c.admin {
                        err.to_string()
                    } else {
                        format!("its image {path} isn't the file it was added with. The right file's SHA-256 is {want}")
                    };
                    (
                        why,
                        "check the file with sha256sum. If it's a damaged or wrong download, download it again. If it's the file you \
                        want, ask an administrator to add the guest again with its SHA-256",
                    )
                }
                _ => (err.to_string(), "run limbo doctor, or see Limbo's log: journalctl -u limbo"),
            };
            refuse(500, CODE_START_FAILED, remedy, format!("couldn't start {}: {why}", gotext::quote(name)))
        })?;
        drop(turn);
        let mut v = self.get(name, c)?;
        if begun {
            v.note = machine::no_key(&format!("limbo instance stop {name}; limbo instance free-space {name}"));
        }
        if !kept.is_empty() {
            v.note = if v.note.is_empty() { kept } else { format!("{kept} {}", v.note) };
        }
        Ok(v)
    }

    /// Held against a start by hand (`limbo up`), which knows nothing of the instance's turn: refused while there is one.
    fn no_start_of(&self, name: &str) -> Result<sys::FileLock, Refusal> {
        self.guests.starting(name, false).map_err(internal)?.ok_or_else(|| {
            let q = gotext::quote(name);
            refuse(409, CODE_RUNNING, "wait until it's running, or stop it", format!("{q} is already being started"))
        })
    }

    pub fn stop(&self, name: &str, c: &Caller) -> Result<View, Refusal> {
        self.may_change(name, c)?;
        let turn = self.turn(name)?;
        // (nothing is taken from a guest that libvirt may not have stopped, and it is not said of one that it does not run)
        let running = self.running()?;
        let ctx = Ctx::background();
        let q = gotext::quote(name);
        let m = match self.started_from(name) {
            Ok(m) if self.guests.defined(&ctx, &m) => m,
            record => {
                // (nor is it said of a guest that libvirt does not speak of)
                let runs = running.contains(&virt::domain_name(&Manifest { name: name.into(), ..Manifest::default() }));
                match record {
                    Ok(m) if runs => m,
                    Err(why) if runs => {
                        let why = format!("{q} is running, but the record of its start can't be read: {why}");
                        return Err(refuse(500, CODE_STOP_FAILED, "ask an administrator to shut it down: sudo limbo down MANIFEST", why));
                    }
                    _ => return Err(refuse(409, CODE_NOT_RUNNING, "you don't need to do anything", format!("{q} isn't running"))),
                }
            }
        };
        self.audit(EVENT_REQUEST, name, c, detail([("action", "stop")]))?;
        if let Err(err) = self.guests.down_and_forget(&ctx, &m, false) {
            return Err(refuse(
                500,
                CODE_STOP_FAILED,
                "see Limbo's log (journalctl -u limbo). An administrator can clean up with limbo down",
                format!("couldn't stop {q} completely: {err}"),
            ));
        }
        drop(turn);
        self.get(name, c)
    }

    /// LIM-39: tears down what is left of instances that powered themselves off while nobody watched: the network, the
    /// firewall table and the responder of a guest that was started and not stopped. Once, when the daemon starts and
    /// before it answers anyone. A guest is touched only when all of this is known: it is a registered instance, `up`
    /// left its record in the state folder, it is not held (a person decides about it), no guest is being started, and
    /// libvirt says right now that its domain is defined and off. Whatever cannot be asked is not known, so it is left
    /// as it is. `say` gets a line for each guest torn down and for each reason to leave things.
    pub fn tear_down_stopped(&self, say: &mut dyn FnMut(String)) {
        let mut started = vec![];
        for (file, _) in sys::read_dir_sorted(&self.dir).unwrap_or_default() {
            let Some(name) = file.strip_suffix(".json") else { continue };
            if self.load(name).is_err() || self.hold(name).is_some() {
                continue;
            }
            match engine::load_guest(&self.state_dir, name) {
                // a disposable guest of an instance's name was started by hand: its disk would go with it
                Ok(m) if !m.disposable => started.push(m),
                _ => {}
            }
        }
        // libvirt is asked only when there is a started guest to ask about
        if started.is_empty() {
            return;
        }
        let _no_start = match self.guests.no_start_under_way() {
            Ok(Some(l)) => l,
            Ok(None) => return say("a guest is being started: what stopped guests left behind stays until their next start or stop".into()),
            Err(e) => return say(format!("what stopped guests left behind stays: starts.lock: {}", sys::go_err(&e))),
        };
        for m in &started {
            let name = &m.name;
            // asked again for each guest: someone may have started one with virsh while the one before was torn down
            match self.guests.stopped_domains(&Ctx::background().with_timeout(engine::ASK_LIBVIRT)) {
                Ok(off) if off.contains(&virt::domain_name(m)) => {}
                Ok(_) => continue,
                Err(e) => return say(format!("libvirt cannot be asked which guests are off, so their networks stay: {}", e.text)),
            }
            match self.guests.down_and_forget(&Ctx::background().with_timeout(TEAR_DOWN), m, false) {
                Ok(()) => say(format!("{name} had stopped by itself: its network and firewall table are removed")),
                Err(e) => say(format!(
                    "{name} had stopped by itself, but not everything it left could be removed: {e}; to try again: sudo limbo down {}",
                    engine::manifest_path(&self.state_dir, name)
                )),
            }
        }
    }

    pub fn configure(&self, name: &str, ch: &Change, c: &Caller) -> Result<View, Refusal> {
        let e = self.may_change(name, c)?;
        let turn = self.turn(name)?;
        let mut o = self.overrides(name);
        let (cpus, mem_mb) = self.host_limits.map(|f| f()).unwrap_or((64, 1 << 20));
        let bad = |remedy: String, msg: String| refuse(400, CODE_OUT_OF_RANGE, &remedy, msg);
        let mut changed: Vec<&str> = vec![];
        if let Some(n) = ch.cpus {
            if n < 1 || n > cpus {
                return Err(bad(
                    format!("choose 1 to {cpus}"),
                    format!(
                        "the number of processors is out of range (your computer has \
                    {cpus})"
                    ),
                ));
            }
            o.cpus = n;
            changed.push("cpus");
        }
        if let Some(n) = ch.memory_mb {
            let limit = (mem_mb - HOST_RESERVE_MB).max(512);
            if n < 512 || n > limit {
                return Err(bad(
                    format!("choose 512 to {limit} MiB"),
                    format!("the amount of memory is out of range (your computer keeps {HOST_RESERVE_MB} MiB for itself)"),
                ));
            }
            o.memory_mb = n;
            changed.push("memory_mb");
        }
        if let Some(n) = ch.disk_gb {
            let mut cur = 0i64;
            if let Ok(m) = self.effective(&e, &o) {
                if let Ok(x) = disk::virtual_size(&sys::join(&[&self.state_dir, &virt::disk_name(&m)])) {
                    cur = x;
                } else if let Ok(x) = disk::virtual_size(&m.image.path) {
                    cur = x;
                }
            }
            let min = ((cur + ((1 << 30) - 1)) >> 30).max(1);
            if n < min || n > manifest::MAX_DISK_GB {
                return Err(bad(
                    format!("choose {min} to {} GiB", manifest::MAX_DISK_GB),
                    "the disk size is out of range (a disk can only get bigger)".into(),
                ));
            }
            o.disk_gb = n;
            changed.push("disk_gb");
        }
        if let Some(sf) = &ch.shared_folder {
            if sf != "off" && sf != "on" {
                return Err(bad("send \"off\" or \"on\"".into(), "shared_folder must be off or on".into()));
            }
            o.shared_folder = sf.clone();
            changed.push("shared_folder");
        }
        if let Some(cb) = &ch.clipboard {
            if cb != manifest::CLIP_OFF && cb != manifest::CLIP_TEXT {
                return Err(bad("send \"off\" or \"text\"".into(), "clipboard must be off or text".into()));
            }
            o.clipboard = cb.clone();
            changed.push("clipboard");
        }
        if let Some(devs) = &ch.devices {
            let allowed: HashSet<String> = e.manifest.devices.all().into_iter().collect();
            let mut seen = HashSet::new();
            for d in devs {
                if !allowed.contains(d) || !seen.insert(d.clone()) {
                    return Err(bad(
                        "choose only devices that the instance's manifest names".into(),
                        format!(
                            "the manifest doesn't name device {}. An administrator decides which devices a guest can use",
                            gotext::quote(d)
                        ),
                    ));
                }
            }
            o.devices = Some(devs.clone());
            changed.push("devices");
        }
        let mut d = Detail::new();
        if let Some(n) = &ch.network {
            if !c.admin {
                return Err(refuse(
                    403,
                    CODE_NOT_OWNER,
                    "change it in Settings with your password",
                    "only an administrator can change a guest's network".into(),
                ));
            }
            if let Some(h) = self.hold(name) {
                return Err(refuse(
                    409,
                    CODE_HELD,
                    "first decide about it in Settings > Security",
                    format!("{} is held ({}), so its network stays as it is", gotext::quote(name), h.id),
                ));
            }
            let n = Network { mode: n.mode.clone(), allow: n.allow.clone().filter(|a| !a.is_empty()) };
            n.validate().map_err(|err| {
                bad("choose none, internet-only, sinkhole, or allowlist with at least one address:proto:port".into(), err)
            })?;
            d.insert("network".into(), n.mode.clone());
            o.network = Some(n);
            changed.push("network");
        }
        if let Some(n) = ch.start_snapshots {
            if !(0..=MAX_START_SNAPSHOTS).contains(&n) {
                return Err(bad(
                    format!("choose 1 to {MAX_START_SNAPSHOTS}, or 0 for none"),
                    format!("the number of snapshots before a start is out of range (at most {MAX_START_SNAPSHOTS})"),
                ));
            }
            o.start_snapshots = n;
            changed.push("start_snapshots");
        }
        if let Some(w) = &ch.color {
            // (it says how far a guest is trusted: a program of the person's must not give one another's color)
            if !c.admin {
                return Err(refuse(
                    403,
                    CODE_NOT_OWNER,
                    "run the command with sudo or pkexec",
                    "only an administrator can change a guest's color".into(),
                ));
            }
            if w != marks::AUTO && !marks::COLORS.contains(&w.as_str()) {
                return Err(bad(
                    format!("choose {}, or {}", marks::COLORS.join(", "), marks::AUTO),
                    format!("{} isn't a color for guests", gotext::quote(w)),
                ));
            }
            o.color = if w == marks::AUTO { String::new() } else { w.clone() };
            d.insert("color".into(), w.clone());
            changed.push("color");
        }
        if changed.is_empty() {
            return Err(bad(
                "send at least one of cpus, memory_mb, disk_gb, shared_folder, clipboard, devices, network, start_snapshots, or color"
                    .into(),
                "there's nothing to change".into(),
            ));
        }
        self.effective(&e, &o)?;
        d.insert("changed".into(), changed.join(","));
        self.audit(EVENT_CHANGE, name, c, d)?;
        self.save_overrides(name, &o).map_err(|err| Refusal::new(Some(500), "internal", "", err))?;
        drop(turn);
        self.get(name, c)
    }

    pub fn free_space(&self, name: &str, c: &Caller) -> Result<i64, Refusal> {
        let e = self.may_change(name, c)?;
        let q = gotext::quote(name);
        if let Some(h) = self.hold(name) {
            return Err(refuse(
                409,
                CODE_HELD,
                "first decide about it in Settings > Security. Its disk is evidence",
                format!("{q} is held ({})", h.id),
            ));
        }
        let _turn = self.turn(name)?;
        let _alone = self.no_start_of(name)?;
        let m = &e.manifest;
        self.not_there(m)?;
        let p = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        let n = disk::allocated(&p);
        self.audit(EVENT_CHANGE, name, c, detail([("changed", "free_space")]))?;
        match std::fs::remove_file(&p) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                Err(Refusal::new(Some(500), "internal", "", sys::go_path_error("remove", &p, &err)))
            }
            // after the disk: what belongs to a disk that is gone never starts a guest
            _ => machine::remove_all(&p).map(|()| n).map_err(internal),
        }
    }

    /// The snapshots Limbo took of an instance's own disk (LIM-21), oldest first: none before its first start or after
    /// free-space. Whoever may see the instance may list them. With them how many taken before a start are kept.
    pub fn snapshots(&self, name: &str, c: &Caller) -> Result<(Vec<Snapshot>, i64), Refusal> {
        let kept = self.get(name, c)?.overrides.start_snapshots;
        let e = self.load(name)?;
        Ok((self.own_snapshots(&e.manifest), kept))
    }

    fn own_snapshots(&self, m: &Manifest) -> Vec<Snapshot> {
        let p = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        let mut v: Vec<Snapshot> = disk::snapshots(&p)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| snapshot_id_ok(&s.name))
            .map(|s| Snapshot { id: s.name, taken: Time::from_unix(s.taken, 0).utc() })
            .collect();
        // (the time is the end of either kind's name)
        let when = |s: &Snapshot| s.id[s.id.len() - 16..].to_string();
        v.sort_by_key(|s| (when(s), s.id.clone()));
        v
    }

    /// Keeps the instance's disk as it is now (`qemu-img snapshot -c`), to go back to later. Only while it is stopped,
    /// never for a held guest, at most MAX_SNAPSHOTS. What a machine with UEFI and a TPM remembers is copied before
    /// (LIM-54): the disk's own list says which snapshots there are, so one that is on it is whole.
    pub fn snapshot(&self, name: &str, c: &Caller) -> Result<Snapshot, Refusal> {
        let _turn = self.turn(name)?;
        let (e, p, _alone) = self.stopped_disk(name, c)?;
        let own = machine::dir(&p);
        if e.manifest.uefi() && !machine::exists(&own) {
            return Err(refuse(
                409,
                CODE_NO_DISK,
                "go back to one of its snapshots (again), or free up its space",
                format!("the firmware variables and TPM state of {} are missing", gotext::quote(name)),
            ));
        }
        if self.own_snapshots(&e.manifest).iter().filter(|s| !s.before_start()).count() >= MAX_SNAPSHOTS {
            return Err(refuse(
                409,
                CODE_TOO_MANY,
                "forget a snapshot first",
                format!("{} already has {MAX_SNAPSHOTS} snapshots, and it can't have more", gotext::quote(name)),
            ));
        }
        self.keep_as_it_is(&e.manifest, &p, SNAPSHOT_PREFIX, c)
    }

    /// The snapshot itself, of a disk that nothing uses and that may be snapshotted; `prefix`: which kind it is.
    fn keep_as_it_is(&self, m: &Manifest, p: &str, prefix: &str, c: &Caller) -> Result<Snapshot, Refusal> {
        let own = machine::dir(p);
        let now = Time::now().utc();
        let (y, mo, d, h, mi, sec) = now.civil();
        let id = format!("{prefix}{y:04}{mo:02}{d:02}T{h:02}{mi:02}{sec:02}Z");
        if self.own_snapshots(m).iter().any(|s| s.id == id) {
            return Err(refuse(409, CODE_EXISTS, "try again in a second", format!("snapshot {id} was just taken")));
        }
        self.audit(EVENT_CHANGE, &m.name, c, detail([("changed", "snapshot"), ("snapshot", &id)]))?;
        tidy_machines(p);
        let copy = machine::snapshot_dir(p, &id);
        let made = if machine::exists(&own) { machine::copy(&own, &copy).map_err(internal) } else { Ok(()) };
        if let Err(err) = made.and_then(|()| self.snapshot_img("-c", &id, p)) {
            let _ = machine::remove(&copy);
            return Err(err);
        }
        Ok(Snapshot { id, taken: Time::from_unix(now.unix(), 0).utc() })
    }

    /// LIM-56: with the setting on, the disk is kept as it is before the guest starts, and of the snapshots taken this way the
    /// newest few stay. Never a reason not to start: what went wrong is the answer (empty: nothing did, or nothing was to do).
    /// The caller has the instance's turn and keeps it from being started otherwise.
    fn snapshot_before_start(&self, e: &Entry, o: &Overrides, c: &Caller) -> String {
        let m = &e.manifest;
        let p = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        // off; its first start, there is nothing to go back to yet; a held guest's disk is evidence and stays as it is; and what is
        // not whole does not start: `up` says why
        if o.start_snapshots <= 0
            || disk::virtual_size(&p).is_err()
            || self.hold(&m.name).is_some()
            || (m.uefi() && !machine::exists(&machine::dir(&p)))
            || engine::kept_overlay_on(&p, &m.image.path).is_err()
        {
            return String::new();
        }
        let none = |why: String| format!("No snapshot was taken before this start: {why}.");
        match (self.free_bytes)(&p) {
            Ok(free) if free >= ROOM_FOR_START_SNAPSHOT => {}
            Ok(free) => return none(format!("only {} GB are free, and a snapshot needs 5", free >> 30)),
            Err(err) => return none(format!("couldn't check how much space is free ({err})")),
        }
        if let Err(err) = self.keep_as_it_is(m, &p, START_PREFIX, c) {
            return none(err.message);
        }
        // the oldest go only once the new one is there
        let mine: Vec<Snapshot> = self.own_snapshots(m).into_iter().filter(Snapshot::before_start).collect();
        for old in mine.iter().take(mine.len().saturating_sub(o.start_snapshots as usize)) {
            if let Err(err) = self.drop_snapshot(m, &p, &old.id, c) {
                return format!("Couldn't remove the old snapshot {}: {}.", old.id, err.message);
            }
        }
        String::new()
    }

    /// Puts the instance's disk back as it was when a snapshot was taken (`qemu-img snapshot -a`): what changed since is
    /// gone. The snapshot stays. What a machine with UEFI and a TPM remembers goes back with it (LIM-54): it is taken away
    /// before the disk changes and put back after, and without it the guest does not start
    /// ([`Engine::up`](crate::engine::Engine::up)), so wherever this is cut off, a disk never meets another time's TPM.
    pub fn restore(&self, name: &str, id: &str, c: &Caller) -> Result<(), Refusal> {
        let _turn = self.turn(name)?;
        let (e, p, _alone) = self.stopped_disk(name, c)?;
        self.known_snapshot(&e.manifest, name, id)?;
        let own = machine::dir(&p);
        let copy = machine::snapshot_dir(&p, id);
        let has = machine::exists(&copy);
        if !has && (e.manifest.uefi() || machine::exists(&own)) {
            return Err(refuse(
                409,
                CODE_NO_DISK,
                "go back to another snapshot, or free up the guest's space",
                format!("the firmware variables and TPM state of snapshot {id} are missing"),
            ));
        }
        self.audit(EVENT_CHANGE, name, c, detail([("changed", "restore"), ("snapshot", id)]))?;
        if !has {
            return self.snapshot_img("-a", id, &p);
        }
        let (new, old) = (format!("{own}.new"), format!("{own}.old"));
        machine::copy(&copy, &new).map_err(|e| {
            let _ = machine::remove(&new);
            internal(e)
        })?;
        let mv = |from: &str, to: &str| {
            std::fs::rename(from, to).map_err(|e| internal(sys::go_path_error("rename", from, &e)))?;
            machine::sync_dir(&self.state_dir).map_err(internal)
        };
        let aside = machine::exists(&own);
        if aside {
            machine::remove(&old).map_err(internal)?;
            mv(&own, &old)?;
        }
        let as_it_is = || std::fs::symlink_metadata(&p).ok().map(|m| sys::Stat::of(&m));
        let before = as_it_is();
        if let Err(e) = self.snapshot_img("-a", id, &p) {
            // (nothing was written, as when someone else reads the disk right now: its machine still belongs to it)
            if aside && before.is_some() && before == as_it_is() {
                mv(&old, &own)?;
                let _ = machine::remove(&new);
            }
            return Err(e);
        }
        mv(&new, &own)?;
        let _ = machine::remove(&old);
        Ok(())
    }

    /// Deletes a snapshot (`qemu-img snapshot -d`); the disk as it is now stays.
    pub fn forget_snapshot(&self, name: &str, id: &str, c: &Caller) -> Result<(), Refusal> {
        let _turn = self.turn(name)?;
        let (e, p, _alone) = self.stopped_disk(name, c)?;
        self.known_snapshot(&e.manifest, name, id)?;
        self.drop_snapshot(&e.manifest, &p, id, c)
    }

    fn drop_snapshot(&self, m: &Manifest, p: &str, id: &str, c: &Caller) -> Result<(), Refusal> {
        self.audit(EVENT_CHANGE, &m.name, c, detail([("changed", "forget_snapshot"), ("snapshot", id)]))?;
        self.snapshot_img("-d", id, p)?;
        machine::remove(&machine::snapshot_dir(p, id)).map_err(internal)
    }

    fn known_snapshot(&self, m: &Manifest, name: &str, id: &str) -> Result<(), Refusal> {
        if snapshot_id_ok(id) && self.own_snapshots(m).iter().any(|s| s.id == id) {
            return Ok(());
        }
        Err(refuse(
            404,
            CODE_NOT_FOUND,
            &format!("run limbo instance snapshots {name} to see which ones there are"),
            format!("{} has no snapshot {}", gotext::quote(name), gotext::quote(id)),
        ))
    }

    /// The instance as its owner (or root) may change it, not held, stopped, with its own disk: the entry, the disk's path, and
    /// what keeps it from being started meanwhile. The caller has the instance's turn.
    fn stopped_disk(&self, name: &str, c: &Caller) -> Result<(Entry, String, sys::FileLock), Refusal> {
        let e = self.may_change(name, c)?;
        let q = gotext::quote(name);
        if let Some(h) = self.hold(name) {
            return Err(refuse(
                409,
                CODE_HELD,
                "first decide about it in Settings > Security. Its disk is evidence",
                format!("{q} is held ({})", h.id),
            ));
        }
        let alone = self.no_start_of(name)?;
        let m = &e.manifest;
        self.not_there(m)?;
        let p = sys::join(&[&self.state_dir, &virt::persistent_disk_name(m)]);
        if disk::virtual_size(&p).is_err() {
            return Err(refuse(409, CODE_NO_DISK, "start it once first", format!("{q} doesn't have a disk of its own yet")));
        }
        engine::kept_overlay_on(&p, &m.image.path).map_err(|why| refuse(409, CODE_NO_DISK, "free up its space to start over", why))?;
        Ok((e, p, alone))
    }

    /// `qemu-img snapshot` for a snapshot of an instance's own disk. The disk is opened alone, without the image below it: none of
    /// this reads that, and it can lie where somebody puts a pipe in its place.
    fn snapshot_img(&self, how: &str, id: &str, path: &str) -> Result<(), Refusal> {
        let a = ["snapshot", how, id, &disk::source(&[path], true)].map(String::from);
        self.guests.runner.run(&Ctx::background(), "", "qemu-img", &a).map_err(|e| Refusal::new(Some(500), "internal", "", e.text))
    }

    /// Registers an instance (root only). `raw` is the manifest as the caller sent it (Go marshals and parses it).
    pub fn add(&self, m: &Manifest, owner: &str, c: &Caller) -> Result<View, Refusal> {
        if !c.admin {
            return Err(refuse(
                403,
                CODE_BAD_REQUEST,
                "run the command with sudo or pkexec",
                "only an administrator can add instances".into(),
            ));
        }
        // what the manifest leaves out (0) comes from the settings' defaults, before Limbo's own fill it in
        let mut m = m.clone();
        if let Some(d) = &self.defaults {
            let (cpus, mem) = d();
            if m.cpus == 0 {
                m.cpus = cpus;
            }
            if m.memory_mb == 0 {
                m.memory_mb = mem;
            }
        }
        let pm = manifest::parse(m.json().as_bytes())
            .map_err(|e| refuse(400, CODE_BAD_REQUEST, "correct the manifest. To check it: limbo validate FILE", e))?;
        if pm.disposable {
            return Err(refuse(
                400,
                CODE_BAD_REQUEST,
                "set \"disposable\": false. Disposable guests are for runs",
                "an instance keeps its disk, so it can't be disposable".into(),
            ));
        }
        if crate::runs::run_id_ok(&pm.name) {
            return Err(refuse(
                400,
                CODE_BAD_REQUEST,
                "choose another name",
                format!("names like {} are reserved for runs", gotext::quote(&pm.name)),
            ));
        }
        if !owner.is_empty() && !user_ok(owner) {
            return Err(refuse(
                400,
                CODE_BAD_REQUEST,
                "use the name of an account on your computer",
                format!("the owner {} isn't an account name", gotext::quote(owner)),
            ));
        }
        // (said now, and not first when it does not start)
        self.guests
            .console_log_fits(&pm)
            .map_err(|e| refuse(400, CODE_BAD_REQUEST, "change the manifest, then add it again", e.to_string()))?;
        let _turn = self.turn(&pm.name)?;
        if std::fs::symlink_metadata(self.entry_path(&pm.name)).is_ok() {
            return Err(refuse(
                409,
                CODE_EXISTS,
                "remove it first, or choose another name",
                format!("there's already an instance named {}", gotext::quote(&pm.name)),
            ));
        }
        let internal = |e: std::io::Error| Refusal::new(Some(500), "internal", "", sys::go_err(&e));
        sys::mkdir_all(&self.dir, 0o755).map_err(internal)?;
        let doc = Obj::new().raw("manifest", &pm.json()).str_omit("owner", owner).end();
        let tmp = format!("{}.tmp", self.entry_path(&pm.name));
        sys::write_file(&tmp, gojson::indent(&doc, "  ").as_bytes(), 0o644).map_err(internal)?;
        std::fs::rename(&tmp, self.entry_path(&pm.name)).map_err(internal)?;
        let _ = self.audit(EVENT_ADD, &pm.name, c, detail([("owner", owner)]));
        let e = Entry { manifest: pm.clone(), owner: owner.into() };
        let mut v = self.view(&pm, "instance", Some(&e), &Overrides::default(), Some(&HashSet::new()), c);
        // LIM-54: said now, not only when the seed CD does not fit
        let own = sys::join(&[&self.state_dir, &virt::persistent_disk_name(&pm)]);
        let own = Some(own.as_str()).filter(|d| machine::exists(d));
        if pm.os == manifest::OS_WINDOWS
            && pm.machine.is_empty()
            && disk::partition_table(own, &pm.image.path, false) == Some(disk::Table::Empty)
        {
            v.note = format!(
                "Nothing is installed on its disk yet, and its manifest doesn't name a machine. So it gets a BIOS and no TPM, and \
                Windows 11 doesn't support that. For a new Windows, add \"machine\": \"uefi-tpm\" to the manifest now, then run: sudo \
                limbo instance remove {0}; sudo limbo instance add FILE. For an old Windows, add \"machine\": \"bios\"",
                pm.name
            );
        }
        Ok(v)
    }

    /// Forgets an instance, with or without its own disk. What it returns says where the disk went when a machine with UEFI and
    /// a TPM belongs to it (LIM-54), and is empty for every other instance.
    pub fn remove(&self, name: &str, delete_disk: bool, c: &Caller) -> Result<String, Refusal> {
        if !c.admin {
            return Err(refuse(
                403,
                CODE_BAD_REQUEST,
                "run the command with sudo or pkexec",
                "only an administrator can remove instances".into(),
            ));
        }
        let e = self.load(name)?;
        let _turn = self.turn(name)?;
        let q = gotext::quote(name);
        let _alone = self.no_start_of(name)?;
        self.not_there(&e.manifest)?;
        if delete_disk {
            if let Some(h) = self.hold(name) {
                return Err(refuse(
                    409,
                    CODE_HELD,
                    "first decide about it in Settings > Security. Its disk is evidence",
                    format!("{q} is held ({})", h.id),
                ));
            }
        }
        let _ = self.audit(EVENT_REMOVE, name, c, detail([("delete_disk", if delete_disk { "true" } else { "false" })]));
        std::fs::remove_file(self.entry_path(name))
            .map_err(|err| Refusal::new(Some(500), "internal", "", sys::go_path_error("remove", &self.entry_path(name), &err)))?;
        let _ = std::fs::remove_file(self.override_path(name));
        let own = sys::join(&[&self.state_dir, &virt::persistent_disk_name(&e.manifest)]);
        let machine = machine::folders(&own);
        if delete_disk {
            let _ = std::fs::remove_file(&own);
            machine::remove_all(&own).map_err(internal)?;
            // the seed CD that `limbo new` put there holds the guest's own key
            let seed = seed_cd(&self.limbo_root, name);
            if e.manifest.provision.seed_iso == seed {
                let _ = std::fs::remove_file(&seed);
            }
        }
        Ok(match (machine.is_empty(), delete_disk) {
            (true, _) => String::new(),
            (_, true) => "its own disk was deleted, with its firmware variables and TPM state".into(),
            (_, false) => format!("its own disk stays, with its firmware variables and TPM state: {}", machine.join(", ")),
        })
    }
}

/// Where `limbo new` puts the seed CD of the guest `name` (LIM-72).
pub fn seed_cd(limbo_root: &str, name: &str) -> String {
    sys::join(&[limbo_root, "seeds", &format!("{name}.iso")])
}

fn internal(e: String) -> Refusal {
    Refusal::new(Some(500), "internal", "", e)
}

/// Deletes what a snapshot or a restore that was cut off left beside a disk whose machine is whole: every folder but the
/// machine's own and those of the snapshots the disk holds.
fn tidy_machines(disk: &str) {
    let Ok(on_disk) = disk::snapshots(disk) else { return };
    let mut belong: Vec<String> = on_disk.iter().map(|s| machine::snapshot_dir(disk, &s.name)).collect();
    belong.push(machine::dir(disk));
    for d in machine::folders(disk).iter().filter(|d| !belong.contains(d)) {
        let _ = machine::remove(d);
    }
}

/// The host's processors and memory (MiB).
pub fn host_limits() -> (i64, i64) {
    let mut mem = 0;
    if let Ok(t) = std::fs::read_to_string("/proc/meminfo") {
        for line in t.lines() {
            if let Some(r) = line.strip_prefix("MemTotal:") {
                let kb: i64 = r.trim().trim_end_matches("kB").trim().parse().unwrap_or(0);
                mem = kb / 1024;
                break;
            }
        }
    }
    // Go's runtime.NumCPU: the CPUs this process may run on (no cgroup quota, unlike available_parallelism)
    let cpus = rustix::thread::sched_getaffinity(None).map(|s| s.count() as i64).unwrap_or(1);
    (cpus, mem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::FakeRunner;
    use crate::events::Recorder;

    fn allow(v: &View) -> String {
        v.allow.iter().map(|a| format!("{}:{}:{}", a.addr, a.proto, a.port)).collect::<Vec<_>>().join(",")
    }

    /// LIM-61: nobody waits for a request that is about another instance, nor longer than the one before takes.
    #[test]
    fn a_turn_comes_as_soon_as_it_is_free() {
        let eng = Arc::new(Engine::new(Arc::new(FakeRunner::default()), Arc::new(Recorder::default()), "/nowhere"));
        let mut svc = Service::new("/nowhere", "/nowhere", "/nowhere", "/nowhere", eng);
        assert_eq!(svc.patience, Duration::from_secs(10));
        svc.patience = Duration::from_secs(30);
        let (svc, t) = (&svc, std::time::Instant::now());
        let one = svc.turn("one").unwrap();
        drop(svc.turn("two").unwrap());
        std::thread::scope(|s| {
            let next = s.spawn(move || svc.turn("one").map(drop).is_ok());
            std::thread::sleep(Duration::from_millis(300));
            assert!(!next.is_finished());
            drop(one);
            assert!(next.join().unwrap());
        });
        assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    }

    /// LIM-22: a new instance whose manifest names no processors or memory gets the settings' defaults; one that names
    /// them keeps its own; without defaults, Limbo's own (2 and 4096).
    #[test]
    fn a_new_instance_takes_the_settings_defaults() {
        let dir = std::env::temp_dir().join(format!("limbo-defaults-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let eng = Arc::new(Engine::new(Arc::new(FakeRunner::default()), Arc::new(Recorder::default()), &format!("{d}/state")));
        let mut svc = Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng);
        svc.defaults = Some(Box::new(|| (4, 8192)));
        let root = Caller { admin: true, uid: 0, user: "root".into() };
        // as the API decodes it: what the caller left out is 0
        let m = |name: &str, extra: &str| {
            let doc = format!(
                r#"{{"name":"{name}","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}{extra}}}"#,
                "a".repeat(64)
            );
            let (m, r) = crate::gojson::decode(doc.as_bytes(), Manifest::default(), "manifest.Manifest", true);
            r.unwrap();
            m
        };
        let v = svc.add(&m("plain", ""), "", &root).unwrap();
        assert_eq!((v.cpus, v.memory_mb), (4, 8192));
        let v = svc.add(&m("own", r#","cpus":1,"memory_mb":2048"#), "", &root).unwrap();
        assert_eq!((v.cpus, v.memory_mb), (1, 2048));
        svc.defaults = Some(Box::new(|| (0, 0)));
        let v = svc.add(&m("builtin", ""), "", &root).unwrap();
        assert_eq!((v.cpus, v.memory_mb), (2, 4096));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A qcow2 file on /images/base.qcow2 whose snapshot table holds `names` (taken a minute apart), as qemu-img writes it.
    fn disk_with(path: &str, names: &[&str]) {
        let at = 4096usize;
        let mut f = vec![0u8; at];
        f[0..4].copy_from_slice(b"QFI\xfb");
        f[4..8].copy_from_slice(&3u32.to_be_bytes());
        let below = b"/images/base.qcow2";
        f[8..16].copy_from_slice(&512u64.to_be_bytes());
        f[16..20].copy_from_slice(&(below.len() as u32).to_be_bytes());
        f[512..512 + below.len()].copy_from_slice(below);
        f[24..32].copy_from_slice(&(10u64 << 30).to_be_bytes());
        f[60..64].copy_from_slice(&(names.len() as u32).to_be_bytes());
        f[64..72].copy_from_slice(&(at as u64).to_be_bytes());
        for (i, name) in names.iter().enumerate() {
            let start = f.len();
            let id = (i + 1).to_string();
            let mut e = vec![0u8; 40];
            e[12..14].copy_from_slice(&(id.len() as u16).to_be_bytes());
            e[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
            e[16..20].copy_from_slice(&(1_796_126_400u32 + 60 * i as u32).to_be_bytes());
            f.extend(e);
            f.extend(id.as_bytes());
            f.extend(name.as_bytes());
            while (f.len() - start) % 8 != 0 {
                f.push(0);
            }
        }
        std::fs::write(path, f).unwrap();
    }

    /// LIM-21: snapshots of an instance's own disk: listed (Limbo's own only, oldest first), taken, restored and forgotten
    /// through qemu-img, each logged; refused before the first start, while running, for someone else's instance, past
    /// the limit, and for an id the disk does not hold.
    #[test]
    fn an_instances_disk_is_snapshotted_and_restored() {
        let dir = std::env::temp_dir().join(format!("limbo-snapshots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        std::fs::create_dir_all(format!("{d}/state")).unwrap();
        let runner = Arc::new(FakeRunner::default());
        // no guest is defined in the hypervisor
        runner.fail.lock().unwrap().insert("virsh -c qemu:///system dominfo".into(), "error: failed to get domain".into());
        let rec = Arc::new(Recorder::default());
        let eng = Arc::new(Engine::new(runner.clone(), rec.clone(), &format!("{d}/state")));
        let mut svc = Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng);
        svc.events = Some(rec.clone());
        let root = Caller { admin: true, uid: 0, user: "root".into() };
        let alice = Caller { admin: false, uid: 1000, user: "alice".into() };
        let bob = Caller { admin: false, uid: 1001, user: "bob".into() };
        let m = manifest::parse(
            format!(
                r#"{{"name":"lab","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}}}"#,
                "a".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap();
        svc.add(&m, "alice", &root).unwrap();
        let code = |r: Result<Snapshot, Refusal>| r.map(|_| String::new()).unwrap_or_else(|e| e.code.clone());

        // before its first start: no disk of its own
        assert!(svc.snapshots("lab", &alice).unwrap().0.is_empty());
        assert_eq!(code(svc.snapshot("lab", &alice)), CODE_NO_DISK);

        let disk = format!("{d}/state/lab.disk.qcow2");
        disk_with(&disk, &["limbo-20261201T120100Z", "made-by-hand", "limbo-20261201T120000Z"]);
        let ids: Vec<String> = svc.snapshots("lab", &alice).unwrap().0.into_iter().map(|s| s.id).collect();
        assert_eq!(ids, ["limbo-20261201T120000Z", "limbo-20261201T120100Z"], "Limbo's own, oldest first");
        assert_eq!(svc.snapshots("lab", &bob).unwrap().0.len(), 2, "whoever may see it may list them");

        let taken = svc.snapshot("lab", &alice).unwrap();
        assert!(snapshot_id_ok(&taken.id), "{}", taken.id);
        svc.restore("lab", "limbo-20261201T120000Z", &alice).unwrap();
        svc.forget_snapshot("lab", "limbo-20261201T120100Z", &root).unwrap();
        let qemu: Vec<String> =
            runner.calls.lock().unwrap().iter().filter(|(n, ..)| n == "qemu-img").map(|(_, a, _)| a.join(" ")).collect();
        // (by itself, without the image below it: LIM-61)
        let alone = format!(r#"json:{{"driver":"qcow2","file":{{"driver":"file","filename":"{disk}"}},"backing":null}}"#);
        assert_eq!(
            qemu,
            [
                format!("snapshot -c {} {alone}", taken.id),
                format!("snapshot -a limbo-20261201T120000Z {alone}"),
                format!("snapshot -d limbo-20261201T120100Z {alone}")
            ]
        );
        let changed: Vec<String> = rec
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, ..)| k == EVENT_CHANGE)
            .map(|(_, g, dt)| format!("{g} {} {}", dt["changed"], dt["snapshot"]))
            .collect();
        assert_eq!(
            changed,
            [
                format!("lab snapshot {}", taken.id),
                "lab restore limbo-20261201T120000Z".to_string(),
                "lab forget_snapshot limbo-20261201T120100Z".to_string()
            ]
        );

        // refused: someone else's, an id it does not hold (or not Limbo's), past the limit, while running
        assert_eq!(code(svc.snapshot("lab", &bob)), CODE_NOT_OWNER);
        for id in ["limbo-20261201T235959Z", "made-by-hand", "../x"] {
            assert_eq!(svc.restore("lab", id, &alice).unwrap_err().code, CODE_NOT_FOUND, "{id}");
        }
        let eight: Vec<String> = (0..8).map(|i| format!("limbo-20261201T1200{i:02}Z")).collect();
        disk_with(&disk, &eight.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(code(svc.snapshot("lab", &alice)), CODE_TOO_MANY);
        // (those taken before a start do not count)
        let more = ["limbo-start-20261201T120000Z", "limbo-start-20261202T120000Z"];
        disk_with(&disk, &eight[..7].iter().map(String::as_str).chain(more).collect::<Vec<_>>());
        assert_eq!(code(svc.snapshot("lab", &alice)), "");
        *runner.running.lock().unwrap() = "limbo-lab\n".into();
        assert_eq!(code(svc.snapshot("lab", &alice)), CODE_RUNNING);
        assert_eq!(svc.restore("lab", &eight[0], &alice).unwrap_err().code, CODE_RUNNING);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_limbos_own_snapshot_names_are_taken() {
        assert!(snapshot_id_ok("limbo-20261201T120000Z"));
        assert!(snapshot_id_ok("limbo-start-20261201T120000Z") && !snapshot_id_ok("limbo-stop-20261201T120000Z"));
        for bad in ["limbo-20261201T120000", "limbo-2026120xT120000Z", "x-20261201T120000Z", "limbo-20261201T120000Z/..", ""] {
            assert!(!snapshot_id_ok(bad), "{bad}");
        }
    }

    /// LIM-33: the view carries the effective allow list, from the manifest or from root's override, and none outside
    /// allowlist mode, so Settings can show and edit the list without losing the manifest's entries.
    #[test]
    fn the_view_gives_the_effective_allow_list() {
        let dir = std::env::temp_dir().join(format!("limbo-view-allow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let eng = Arc::new(Engine::new(Arc::new(FakeRunner::default()), Arc::new(Recorder::default()), &format!("{d}/state")));
        let svc = Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng);
        let root = Caller { admin: true, uid: 0, user: "root".into() };
        let m = |name: &str, net: &str| {
            manifest::parse(
                format!(
                    r#"{{"name":"{name}","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}},"network":{net}}}"#,
                    "a".repeat(64)
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let v = svc.add(&m("lab", r#"{"mode":"allowlist","allow":[{"addr":"1.1.1.1","proto":"udp","port":53}]}"#), "", &root).unwrap();
        assert_eq!((v.network.as_str(), allow(&v)), ("allowlist", "1.1.1.1:udp:53".to_string()));
        assert!(v.json().contains(r#""network":"allowlist","allow":[{"addr":"1.1.1.1","port":53,"proto":"udp"}],"disk":"#), "{}", v.json());
        let v = svc.add(&m("plain", r#"{"mode":"none"}"#), "", &root).unwrap();
        assert!(v.allow.is_empty() && v.json().contains(r#""network":"none","allow":[],"#), "{}", v.json());

        let net =
            |mode: &str, allow: Option<Vec<Allow>>| Change { network: Some(Network { mode: mode.into(), allow }), ..Default::default() };
        let v = svc.configure("lab", &net("internet-only", None), &root).unwrap();
        assert_eq!((v.network.as_str(), allow(&v)), ("internet-only", String::new()));
        let v = svc
            .configure("lab", &net("allowlist", Some(vec![Allow { addr: "9.9.9.9".into(), port: 853, proto: "tcp".into() }])), &root)
            .unwrap();
        assert_eq!((v.network.as_str(), allow(&v)), ("allowlist", "9.9.9.9:tcp:853".to_string()));
        let listed = svc.list(&root);
        assert_eq!(listed.iter().map(|v| format!("{} {}", v.name, allow(v))).collect::<Vec<_>>(), ["lab 9.9.9.9:tcp:853", "plain "]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// LIM-45: the view says whether the guest has a screen (the manifest's `display`), which `limbo instance open`
    /// needs before it starts or attaches to anything.
    #[test]
    fn the_view_says_whether_there_is_a_screen() {
        let dir = std::env::temp_dir().join(format!("limbo-view-display-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let eng = Arc::new(Engine::new(Arc::new(FakeRunner::default()), Arc::new(Recorder::default()), &format!("{d}/state")));
        let svc = Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng);
        let root = Caller { admin: true, uid: 0, user: "root".into() };
        let m = |name: &str, extra: &str| {
            manifest::parse(
                format!(
                    r#"{{"name":"{name}","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}{extra}}}"#,
                    "a".repeat(64)
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let v = svc.add(&m("screen", r#","display":true"#), "", &root).unwrap();
        assert!(v.display && v.json().contains(r#""disposable":false,"display":true,"color":""#), "{}", v.json());
        let v = svc.add(&m("headless", ""), "", &root).unwrap();
        assert!(!v.display && v.json().contains(r#""disposable":false,"display":false,"color":""#), "{}", v.json());
        let listed = svc.list(&root);
        assert_eq!(listed.iter().map(|v| format!("{} {}", v.name, v.display)).collect::<Vec<_>>(), ["headless false", "screen true"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// LIM-74: a guest has a color from the start; root alone gives it another, a word the desktop knows, or its first one back.
    #[test]
    fn an_administrator_alone_changes_a_guests_color() {
        let dir = std::env::temp_dir().join(format!("limbo-color-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let rec = Arc::new(Recorder::default());
        let eng = Arc::new(Engine::new(Arc::new(FakeRunner::default()), rec, &format!("{d}/state")));
        let svc = Service::new(&format!("{d}/instances"), &format!("{d}/state"), &d, &format!("{d}/exchange"), eng);
        let root = Caller { admin: true, uid: 0, user: "root".into() };
        let alice = Caller { admin: false, uid: 1000, user: "alice".into() };
        let m = manifest::parse(
            format!(
                r#"{{"name":"lab","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}}}"#,
                "a".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap();
        let first = marks::color("lab", "");
        assert!(svc.add(&m, "alice", &root).unwrap().json().contains(&format!(r#""color":"{first}","owner":"#)));
        let set = |w: &str, c: &Caller| svc.configure("lab", &Change { color: Some(w.into()), ..Change::default() }, c);
        let other = marks::COLORS.into_iter().find(|c| *c != first).unwrap();
        let no = set(other, &alice).unwrap_err();
        assert_eq!((no.code.as_str(), no.status), (CODE_NOT_OWNER, Some(403)));
        for bad in ["plaid", "", "Red"] {
            let no = set(bad, &root).unwrap_err();
            assert!(no.remedy.contains("teal") && no.remedy.contains("auto"), "{no:?}");
        }
        let v = set(other, &root).unwrap().json();
        assert!(
            v.contains(&format!(r#""display":false,"color":"{other}""#)) && v.contains(&format!(r#""overrides":{{"color":"{other}"}}"#)),
            "{v}"
        );
        let v = set(marks::AUTO, &root).unwrap().json();
        assert!(v.contains(&format!(r#""color":"{first}""#)) && v.contains(r#""overrides":{}"#), "{v}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// LIM-36: a guest that powered itself off is still defined in libvirt (shut off), with its network and firewall
    /// table; `stop` tears all of it down, removes the started guest's files and reports it stopped, although `virsh
    /// destroy` answers that the domain is not running. Any other destroy failure is still a failed stop.
    #[test]
    fn stop_tears_down_a_guest_that_powered_itself_off() {
        let dir = std::env::temp_dir().join(format!("limbo-stop-shut-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let state = format!("{d}/state");
        std::fs::create_dir_all(&state).unwrap();
        let runner = Arc::new(FakeRunner::default());
        let rec = Arc::new(Recorder::default());
        let eng = Arc::new(Engine::new(runner.clone(), rec.clone(), &state));
        let mut svc = Service::new(&format!("{d}/instances"), &state, &d, &format!("{d}/exchange"), eng);
        svc.events = Some(rec.clone());
        let root = Caller { admin: true, uid: 0, user: "root".into() };
        let m = manifest::parse(
            format!(
                r#"{{"name":"lab","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"Office","exec":"soffice"}}}}"#,
                "a".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap();
        svc.add(&m, "", &root).unwrap();
        // what Up leaves in the state folder for a started guest
        let files = ["lab.network.xml", "lab.domain.xml", "lab.manifest.json"].map(|f| format!("{state}/{f}"));
        let started = || {
            for f in &files {
                let body = if f.ends_with(".json") { gojson::indent(&m.json(), "  ") } else { "<xml/>".into() };
                std::fs::write(f, body).unwrap();
            }
        };
        // libvirt: the domain is defined but not running (it powered itself off), so destroy fails as virsh words it
        runner.fail.lock().unwrap().insert(
            "virsh -c qemu:///system destroy".into(),
            "error: Failed to destroy domain 'limbo-lab'\nerror: Requested operation is not valid: domain is not running\n".into(),
        );
        started();
        let v = svc.stop("lab", &root).unwrap();
        assert_eq!((v.state.as_str(), v.running, v.address.as_str()), ("stopped", false, ""));
        let ran: Vec<String> = runner.calls.lock().unwrap().iter().map(|(n, a, _)| format!("{n} {}", a.join(" "))).collect();
        for want in [
            "virsh -c qemu:///system undefine limbo-lab",
            "virsh -c qemu:///system net-destroy limbo-lab",
            "virsh -c qemu:///system net-undefine limbo-lab",
            "nft delete table inet limbo_lab",
        ] {
            assert!(ran.iter().any(|c| c == want), "{want} not in {ran:?}");
        }
        for f in &files {
            assert!(std::fs::metadata(f).is_err(), "{f} is left");
        }
        let kinds: Vec<String> = rec.events.lock().unwrap().iter().map(|(k, ..)| k.clone()).collect();
        assert!(kinds.ends_with(&[EVENT_REQUEST.into(), "guest.stop".into(), "policy.remove".into()]), "{kinds:?}");

        // destroy failing for any other reason is still a failed stop, and the started guest's files stay
        for stderr in ["error: failed to connect to the hypervisor", "error: Requested operation is not valid: domain is not running yet"] {
            runner.fail.lock().unwrap().insert("virsh -c qemu:///system destroy".into(), stderr.into());
            started();
            let err = svc.stop("lab", &root).unwrap_err();
            assert_eq!(err.code, CODE_STOP_FAILED, "{stderr}");
            assert!(files.iter().all(|f| std::fs::metadata(f).is_ok()), "{stderr}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
