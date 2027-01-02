//! Whether this host lets a guest have real hardware, and whether now is a safe moment (Go: internal/hostpolicy, the
//! parts limbo serve uses). LykanOS never (hard-coded), Labyrinth only for devices on root's list, any other OS never;
//! a person's approval, nothing on the host using the device, no earlier damage. Everything fails closed. Approving
//! is `limbo passthrough approve` at a terminal (cli/passthrough.rs): no socket route can approve, here or in Go.

use crate::gotime::Time;
use crate::manifest::{self, Devices, Manifest};
use crate::{go_struct, gojson, gotext, sys};
use std::collections::{BTreeMap, HashSet};

pub const DEFAULT_CONFIG: &str = "/etc/limbo/host-policy.json";
const CONFIG_REL: &str = "etc/limbo/host-policy.json";
const OS_RELEASE_REL: &str = "etc/os-release";
const PCI_REL: &str = "sys/bus/pci/devices";
const USB_REL: &str = "sys/bus/usb/devices";
const APPROVAL_FILE: &str = "passthrough-approval.json";
const BLOCKED_FILE: &str = "passthrough.blocked";
const MAX_WHO: usize = 10;
/// The kernel's random id of this boot (a new one at every boot), read under `root`.
const BOOT_ID_REL: &str = "proc/sys/kernel/random/boot_id";
/// The first line of the state marker and of a note: this, then the boot id it was written in.
const BOOT_PREFIX: &str = "boot_id ";
/// `<guest>.drivers` in the state folder ([`Policy::note`]).
const NOTE: &str = "drivers";

/// Why hardware is refused: the kinds runs tell apart.
#[derive(Clone, Debug, PartialEq)]
pub enum Refused {
    Denied(String),
    NeedsApproval,
    Busy(Vec<String>),
    RebootNeeded,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Denied(r) => write!(f, "{r}"),
            Refused::NeedsApproval => f.write_str("passthrough isn't approved right now"),
            Refused::Busy(who) => write!(f, "the device is already in use by: {}", who.join(", ")),
            Refused::RebootNeeded => f.write_str(
                "a passthrough device didn't come back correctly after an earlier guest. Restart your \
                computer",
            ),
        }
    }
}

/// The note of a guest's devices, as it is found.
enum Noted {
    /// there is none
    Nothing,
    /// the computer was started anew since, and gave every device its driver
    Over,
    Drivers(Vec<(String, String)>),
    Unreadable,
}

fn deny(s: String) -> Refused {
    Refused::Denied(s)
}

#[derive(Default)]
struct Config {
    pci_allow: Option<Vec<String>>,
    usb_allow: Option<Vec<String>>,
    usb_standing: Option<Vec<String>>,
}
go_struct!(Config as "hostpolicy.Config" { pci_allow: "pci_allow" => "[]string", usb_allow: "usb_allow" => "[]string", usb_standing: "usb_standing" => "[]string" });

/// A person's permission, for a limited time, to hand the named devices to guests (root's file in the state folder).
#[derive(Default)]
pub struct Approval {
    pub devices: Option<Vec<String>>,
    pub expires: Time,
    pub by: String,
}

/// The driver that keeps a PCI device for guests.
const FOR_GUESTS: &str = "vfio-pci";

/// MaxApproval: how long one approval can last at most (2 hours, in nanoseconds).
pub const MAX_APPROVAL: i64 = 2 * 3600 * 1_000_000_000;
go_struct!(Approval as "hostpolicy.Approval" { devices: "devices" => "[]string", expires: "expires" => "time.Time", by: "by" => "string" });

/// The host's policy. `root` is where the host's files are read from ("/" in production, a folder in tests).
pub struct Policy {
    pub root: String,
    pub state_dir: String,
    pub run_dir: String,
    pub now: fn() -> Time,
    /// process label -> the files it holds open (None: /proc)
    pub open_files: Option<Box<dyn Fn() -> BTreeMap<String, Vec<String>> + Send + Sync>>,
    pub driver: Option<Box<dyn Fn(&str) -> String + Send + Sync>>,
    pub usb_driver: Option<Box<dyn Fn(&str) -> String + Send + Sync>>,
}

impl Policy {
    pub fn new(state_dir: &str, run_dir: &str) -> Policy {
        Policy {
            root: "/".into(),
            state_dir: state_dir.into(),
            run_dir: run_dir.into(),
            now: Time::now,
            open_files: None,
            driver: None,
            usb_driver: None,
        }
    }

    fn at(&self, rel: &str) -> String {
        sys::join(&[&self.root, rel])
    }

    fn read_trim(&self, rel: &str) -> String {
        std::fs::read(self.at(rel)).map(|b| gotext::trim_space(&gotext::lossy(&b)).to_string()).unwrap_or_default()
    }

    fn config(&self) -> Result<Config, Refused> {
        let b = std::fs::read(self.at(CONFIG_REL)).map_err(|_| deny("your computer has no list of devices for passthrough".into()))?;
        gojson::unmarshal(&b, Config::default(), "hostpolicy.Config")
            .map_err(|_| deny("couldn't read your computer's list of devices for passthrough".into()))
    }

    pub fn standing(&self) -> (Vec<String>, Vec<String>) {
        let Ok(cfg) = self.config() else { return (vec![], vec![]) };
        let allowed: HashSet<String> = cfg.usb_allow.unwrap_or_default().iter().map(|a| gotext::to_lower(a)).collect();
        let (mut standing, mut ignored) = (vec![], vec![]);
        for s in cfg.usb_standing.unwrap_or_default() {
            let id = gotext::to_lower(&s);
            if manifest::usb_id_ok(&id) && allowed.contains(&id) {
                standing.push(id);
            } else {
                ignored.push(s);
            }
        }
        (standing, ignored)
    }

    pub fn host_id(&self) -> String {
        let Ok(b) = std::fs::read(self.at(OS_RELEASE_REL)) else { return String::new() };
        for line in gotext::lossy(&b).split('\n') {
            let line = gotext::trim_space(line.strip_suffix('\r').unwrap_or(line));
            if let Some(v) = line.strip_prefix("ID=") {
                return gotext::to_lower(v.trim_matches(['"', '\'']));
            }
        }
        String::new()
    }

    /// May the host ever give these devices (static).
    pub fn check(&self, m: &Manifest) -> Result<(), Refused> {
        if !m.devices.any() {
            return Ok(());
        }
        let id = self.host_id();
        if id == "lykanos" || id == "chymaera" {
            return Err(deny(format!("this operating system ({id}) doesn't allow passthrough")));
        }
        if id != "labyrinth" {
            return Err(deny("this operating system doesn't allow passthrough".into()));
        }
        let cfg = self.config()?;
        let allowed: HashSet<String> = cfg.pci_allow.unwrap_or_default().iter().map(|a| gotext::to_lower(a)).collect();
        self.check_usb(m.devices.usb(), &cfg.usb_allow.unwrap_or_default())?;
        let want: HashSet<&String> = m.devices.pci().iter().collect();
        for a in m.devices.pci() {
            if !allowed.contains(a) {
                return Err(deny(format!("device {a} isn't on your computer's list for passthrough")));
            }
            let dev = format!("{PCI_REL}/{a}");
            if std::fs::metadata(self.at(&dev)).is_err() {
                return Err(deny(format!("device {a} isn't in your computer")));
            }
            if self.read_trim(&format!("{dev}/boot_vga")) == "1" {
                return Err(deny(format!("device {a} is your computer's main display")));
            }
            let members = sys::read_dir_sorted(&self.at(&format!("{dev}/iommu_group/devices"))).unwrap_or_default();
            if members.is_empty() {
                return Err(deny(format!("device {a} has no IOMMU group (the IOMMU might be turned off)")));
            }
            for (n, _) in members {
                if want.contains(&n) || self.read_trim(&format!("{PCI_REL}/{n}/class")).starts_with("0x0604") {
                    continue;
                }
                return Err(deny(format!("device {a} shares an IOMMU group with {n}, so a guest has to get both")));
            }
        }
        Ok(())
    }

    /// A graphics card that the host has used may still hold what it drew, and nothing clears its memory before a guest gets it
    /// (LIM-49): only one that is kept for guests, on vfio-pci since the start, may be given. Asked before an approval and before
    /// every start. (Whether it was on another driver earlier in this boot cannot be seen.)
    pub fn kept_for_guests(&self, m: &Manifest) -> Result<(), Refused> {
        for a in m.devices.pci() {
            if self.read_trim(&format!("{PCI_REL}/{a}/class")).starts_with("0x03") && self.driver(a) != FOR_GUESTS {
                return Err(deny(format!(
                    "graphics card {a} isn't reserved for guests, so its memory might still hold what was on your screen. It has to use \
                    {FOR_GUESTS} from startup (ARCHITECTURE.md, section 4.1)"
                )));
            }
        }
        Ok(())
    }

    fn check_usb(&self, ids: &[String], allow: &[String]) -> Result<(), Refused> {
        let ok: HashSet<String> = allow.iter().map(|a| gotext::to_lower(a)).collect();
        for id in ids {
            if !ok.contains(id) {
                return Err(deny(format!("USB device {id} isn't on your computer's list for passthrough")));
            }
            let devs = self.usb_devices(id);
            if devs.is_empty() {
                return Err(deny(format!("USB device {id} isn't plugged in")));
            }
            if devs.len() > 1 {
                return Err(deny(format!("{} USB devices with ID {id} are plugged in. Leave only the one for the guest", devs.len())));
            }
            if self.read_trim(&format!("{USB_REL}/{}/bDeviceClass", devs[0])) == "09" {
                return Err(deny(format!("USB device {id} is a hub")));
            }
        }
        Ok(())
    }

    fn usb_devices(&self, id: &str) -> Vec<String> {
        let (vendor, product) = id.split_once(':').unwrap_or((id, ""));
        let mut out = vec![];
        for (n, _) in sys::read_dir_sorted(&self.at(USB_REL)).unwrap_or_default() {
            if n.contains(':') {
                continue;
            }
            let dir = format!("{USB_REL}/{n}");
            if gotext::to_lower(&self.read_trim(&format!("{dir}/idVendor"))) == vendor
                && gotext::to_lower(&self.read_trim(&format!("{dir}/idProduct"))) == product
            {
                out.push(n);
            }
        }
        out
    }

    fn approval_path(&self) -> String {
        sys::join(&[&self.state_dir, APPROVAL_FILE])
    }

    fn blocked_path(&self) -> String {
        let d = if self.run_dir.is_empty() { "/run/limbo" } else { &self.run_dir };
        sys::join(&[d, BLOCKED_FILE])
    }

    /// The devices approved now (an approval file that is unreadable, damaged, expired or readable by others counts as none).
    fn approved(&self) -> Option<Vec<String>> {
        if self.state_dir.is_empty() {
            return None;
        }
        let m = std::fs::metadata(self.approval_path()).ok()?;
        if !m.is_file() || sys::Stat::of(&m).perm() & 0o077 != 0 {
            return None;
        }
        let b = std::fs::read(self.approval_path()).ok()?;
        let a = gojson::unmarshal(&b, Approval::default(), "hostpolicy.Approval").ok()?;
        if !(self.now)().before(&a.expires) {
            return None;
        }
        Some(a.devices.unwrap_or_default())
    }

    /// Approval: the approval in effect, or None (unreadable, damaged, expired or readable by others counts as none).
    pub fn approval(&self) -> Option<Approval> {
        if self.state_dir.is_empty() {
            return None;
        }
        let m = std::fs::metadata(self.approval_path()).ok()?;
        if !m.is_file() || sys::Stat::of(&m).perm() & 0o077 != 0 {
            return None;
        }
        let b = std::fs::read(self.approval_path()).ok()?;
        let a = gojson::unmarshal(&b, Approval::default(), "hostpolicy.Approval").ok()?;
        if !(self.now)().before(&a.expires) {
            return None;
        }
        Some(a)
    }

    /// CanApprove: the devices are eligible here (check) and nothing on the host uses them; writes nothing.
    pub fn can_approve(&self, devs: &[String]) -> Result<(), Refused> {
        if self.blocked() {
            return Err(Refused::RebootNeeded);
        }
        let m = Manifest { devices: split(devs), ..Default::default() };
        self.check(&m)?;
        self.kept_for_guests(&m)?;
        let who = self.busy(&m.devices);
        if !who.is_empty() {
            return Err(Refused::Busy(who));
        }
        Ok(())
    }

    /// Approve: records the approval of `devs` for `d` nanoseconds, after the same checks as can_approve.
    pub fn approve(&self, devs: &[String], d: i64, by: &str) -> Result<Approval, String> {
        if self.state_dir.is_empty() {
            return Err("couldn't save the approval: there's no state folder".into());
        }
        if d <= 0 || d > MAX_APPROVAL {
            return Err("an approval can last from 1 minute to 2 hours".into());
        }
        self.can_approve(devs).map_err(|e| e.to_string())?;
        let a = Approval { devices: Some(devs.to_vec()), expires: (self.now)().add(d).utc(), by: by.to_string() };
        let b = gojson::Obj::new().strs("devices", devs).str("expires", &a.expires.rfc3339_nano()).str("by", by).end();
        sys::go_mkdir_all(&self.state_dir, 0o700)?;
        let tmp = format!("{}.tmp", self.approval_path());
        sys::write_file(&tmp, b.as_bytes(), 0o600).map_err(|e| sys::go_path_error("open", &tmp, &e))?;
        std::fs::rename(&tmp, self.approval_path()).map_err(|e| format!("rename {tmp} {}: {}", self.approval_path(), sys::go_err(&e)))?;
        Ok(a)
    }

    /// Revoke: ends any approval now.
    pub fn revoke(&self) -> Result<(), String> {
        if self.state_dir.is_empty() {
            return Ok(());
        }
        go_remove(&self.approval_path())
    }

    fn state_blocked_path(&self) -> String {
        sys::join(&[&self.state_dir, BLOCKED_FILE])
    }

    /// Clear: removes both reboot-needed markers (both tried; the first failure returned).
    pub fn clear(&self) -> Result<(), String> {
        let mut first = Ok(());
        if !self.state_dir.is_empty() {
            first = go_remove(&self.state_blocked_path());
        }
        let run = go_remove(&self.blocked_path());
        first.and(run)
    }

    /// Blocked: an earlier run left a device in a bad state and the host has not rebooted since. The state folder's
    /// marker names the boot it was written in, so it outlasts any restart of the daemon (systemd empties /run/limbo at
    /// every stop) and stops counting only once the boot id differs; anything that does not prove that (unreadable,
    /// damaged, no boot named, this boot's id unknown) counts. The run folder's marker counts while it is there.
    pub fn blocked(&self) -> bool {
        present(&self.blocked_path()) || self.state_blocked()
    }

    fn state_blocked(&self) -> bool {
        if self.state_dir.is_empty() || !present(&self.state_blocked_path()) {
            return false;
        }
        let Ok(b) = std::fs::read(self.state_blocked_path()) else { return true };
        !self.earlier_boot(&b)
    }

    /// What was written with [`Self::boot_line`] first is proven to be from an earlier boot.
    fn earlier_boot(&self, b: &[u8]) -> bool {
        let line = b.split(|&c| c == b'\n').next().unwrap_or_default();
        let now = self.boot_id();
        let then = line.strip_prefix(BOOT_PREFIX.as_bytes());
        then.is_some_and(|then| is_boot_id(then) && is_boot_id(now.as_bytes()) && then != now.as_bytes())
    }

    /// The line that names this boot ("unknown" when its id cannot be read: that is never proven to be an earlier one).
    fn boot_line(&self) -> String {
        let id = self.boot_id();
        format!("{BOOT_PREFIX}{}\n", if is_boot_id(id.as_bytes()) { id.as_str() } else { "unknown" })
    }

    /// This boot's id as the kernel gives it ("" if unreadable).
    fn boot_id(&self) -> String {
        self.read_trim(BOOT_ID_REL)
    }

    /// Records that a device did not come back: the state folder's marker with this boot's id ("unknown" when it
    /// cannot be read: such a marker counts until cleared by hand), then the run folder's.
    pub fn block(&self, why: &str) {
        if !self.state_dir.is_empty() && sys::mkdir_all(&self.state_dir, 0o700).is_ok() {
            let _ = sys::write_file(self.state_blocked_path(), format!("{}{why}\n", self.boot_line()).as_bytes(), 0o600);
        }
        let p = self.blocked_path();
        if sys::mkdir_all(sys::dir(&p), 0o755).is_ok() {
            let _ = sys::write_file(&p, format!("{why}\n").as_bytes(), 0o600);
        }
    }

    /// Is handing the guest its devices safe right now.
    pub fn ready(&self, m: &Manifest) -> Result<(), Refused> {
        if !m.devices.any() {
            return Ok(());
        }
        if self.blocked() {
            return Err(Refused::RebootNeeded);
        }
        let mut have: HashSet<String> = self.approved().unwrap_or_default().into_iter().collect();
        have.extend(self.standing().0);
        if m.devices.all().iter().any(|d| !have.contains(d)) {
            return Err(Refused::NeedsApproval);
        }
        let who = self.busy(&m.devices);
        if !who.is_empty() {
            return Err(Refused::Busy(who));
        }
        Ok(())
    }

    fn busy(&self, d: &Devices) -> Vec<String> {
        let mut exact: HashSet<String> = HashSet::new();
        let mut prefix: Vec<String> = vec![];
        let mut who: Vec<String> = vec![];
        for id in d.usb() {
            for dev in self.usb_devices(id) {
                let dir = format!("{USB_REL}/{dev}");
                let bus: i64 = gotext::atoi(&self.read_trim(&format!("{dir}/busnum"))).unwrap_or(0);
                let num: i64 = gotext::atoi(&self.read_trim(&format!("{dir}/devnum"))).unwrap_or(0);
                exact.insert(format!("/dev/bus/usb/{bus:03}/{num:03}"));
                for (n, _) in sys::read_dir_sorted(&self.at(USB_REL)).unwrap_or_default() {
                    if !n.starts_with(&format!("{dev}:")) {
                        continue;
                    }
                    let drv = self.usb_driver(&n);
                    if !drv.is_empty() && drv != "usbfs" {
                        who.push(format!("your computer's {drv} driver"));
                    }
                }
            }
        }
        for a in d.pci() {
            let dev = format!("{PCI_REL}/{a}");
            for (n, _) in sys::read_dir_sorted(&self.at(&format!("{dev}/drm"))).unwrap_or_default() {
                exact.insert(format!("/dev/dri/{n}"));
            }
            for (n, _) in sys::read_dir_sorted(&self.at(&format!("{dev}/sound"))).unwrap_or_default() {
                if let Some(c) = n.strip_prefix("card") {
                    prefix.push(format!("/dev/snd/controlC{c}"));
                    prefix.push(format!("/dev/snd/pcmC{c}D"));
                }
            }
            if self.read_trim(&format!("{dev}/vendor")) == "0x10de" {
                prefix.push("/dev/nvidia".into());
            }
        }
        let open = match &self.open_files {
            Some(f) => f(),
            None => scan_proc(),
        };
        for (label, files) in open {
            if files.iter().any(|f| exact.contains(f) || prefix.iter().any(|p| f.starts_with(p.as_str()))) {
                who.push(label);
            }
        }
        who.sort();
        if who.len() > MAX_WHO {
            let more = who.len() - MAX_WHO;
            who.truncate(MAX_WHO);
            who.push(format!("and {more} more"));
        }
        who
    }

    fn usb_driver(&self, iface: &str) -> String {
        if let Some(f) = &self.usb_driver {
            return f(iface);
        }
        std::fs::read_link(format!("/sys/bus/usb/devices/{iface}/driver")).map(|t| sys::base(&t.to_string_lossy())).unwrap_or_default()
    }

    fn driver(&self, addr: &str) -> String {
        if let Some(f) = &self.driver {
            return f(addr);
        }
        std::fs::read_link(format!("/sys/bus/pci/devices/{addr}/driver")).map(|t| sys::base(&t.to_string_lossy())).unwrap_or_default()
    }

    /// The host driver of each requested PCI device, to compare with after teardown.
    pub fn before(&self, m: &Manifest) -> BTreeMap<String, String> {
        m.devices.pci().iter().map(|a| (a.clone(), self.driver(a))).collect()
    }

    /// After teardown, every device must be back under its driver; if not, a reboot is needed (the markers block every
    /// later passthrough start until the host reboots).
    pub fn after(&self, m: &Manifest, before: Option<&BTreeMap<String, String>>) -> Result<(), String> {
        self.back(m.devices.pci(), before)
    }

    fn back(&self, devices: &[String], before: Option<&BTreeMap<String, String>>) -> Result<(), String> {
        for a in devices {
            let now = self.driver(a);
            let want = before.and_then(|b| b.get(a));
            if want.is_some_and(|w| *w != now) || (want.is_none() && now == FOR_GUESTS) {
                let has = if now.is_empty() { "no driver".into() } else { format!("the driver {}", gotext::quote(&now)) };
                let why = format!("device {a} has {has} after its guest was shut down");
                self.block(&why);
                return Err(why);
            }
        }
        Ok(())
    }

    /// Where the note of a guest's devices is while they may be the guest's.
    pub fn note_path(state_dir: &str, guest: &str) -> String {
        sys::join(&[state_dir, &format!("{guest}.{NOTE}")])
    }

    /// Writes down which driver each PCI device of a guest has before the guest gets it, for [`Self::settle`] (LIM-63). It is in the
    /// state folder, because the guest may be taken down by another `limbo` than the one that started it. `anew`: also over the note
    /// that is there.
    pub fn note(&self, m: &Manifest, anew: bool) -> Result<(), String> {
        if !anew && !matches!(self.noted(&m.name), Noted::Nothing | Noted::Over) {
            return Ok(());
        }
        if self.state_dir.is_empty() {
            return Err("there's no state folder".into());
        }
        let lines: String = m.devices.pci().iter().map(|a| format!("{a} {}\n", self.driver(a))).collect();
        let path = Self::note_path(&self.state_dir, &m.name);
        let tmp = format!("{path}.tmp");
        sys::write_file(&tmp, (self.boot_line() + &lines).as_bytes(), 0o600).map_err(|e| sys::go_path_error("open", &tmp, &e))?;
        std::fs::rename(&tmp, &path).map_err(|e| sys::go_path_error("rename", &tmp, &e))
    }

    fn noted(&self, guest: &str) -> Noted {
        if self.state_dir.is_empty() {
            return Noted::Nothing;
        }
        let b = match std::fs::read(Self::note_path(&self.state_dir, guest)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Noted::Nothing,
            Err(_) => return Noted::Unreadable,
        };
        if self.earlier_boot(&b) {
            return Noted::Over;
        }
        let text = gotext::lossy(&b);
        let devices: Option<Vec<_>> = text.lines().skip(1).map(|l| l.split_once(' ').map(|(a, d)| (a.into(), d.into()))).collect();
        devices.filter(|d| !d.is_empty()).map_or(Noted::Unreadable, Noted::Drivers)
    }

    /// The other guests whose note names a device of this one.
    pub fn noted_for(&self, m: &Manifest) -> Vec<String> {
        let ours = m.devices.pci();
        if ours.is_empty() || self.state_dir.is_empty() {
            return vec![];
        }
        let files = sys::read_dir_sorted(&self.state_dir).unwrap_or_default().into_iter();
        let guests = files.filter_map(|(f, _)| f.strip_suffix(&format!(".{NOTE}")).map(String::from)).filter(|g| *g != m.name);
        guests.filter(|g| matches!(self.noted(g), Noted::Drivers(d) if d.iter().any(|(a, _)| ours.contains(a)))).collect()
    }

    /// Once a guest is gone: its devices must be back under the drivers that were written down for it, and else a reboot is needed
    /// ([`Self::block`]). The note is used up by that, and what never got a device has none, so however often a guest is taken down, it
    /// is asked once. `had`: there was a guest. One without a note is from before there were notes, and a device of it that is on
    /// vfio-pci counts as one that did not come back. The error is why, and the devices.
    pub fn settle(&self, m: &Manifest, had: bool) -> Result<(), (String, String)> {
        let (devices, before) = match self.noted(&m.name) {
            Noted::Drivers(d) => (d.iter().map(|(a, _)| a.clone()).collect(), Some(d.into_iter().collect())),
            Noted::Unreadable => (m.devices.pci().to_vec(), None),
            Noted::Nothing if had => (m.devices.pci().to_vec(), None),
            Noted::Nothing => return Ok(()),
            Noted::Over => (vec![], None),
        };
        let r = self.back(&devices, before.as_ref());
        // (where the block found no room, the next one to take the guest down has to find this)
        if r.is_ok() || self.blocked() {
            let _ = std::fs::remove_file(Self::note_path(&self.state_dir, &m.name));
        }
        r.map_err(|why| (why, devices.join(",")))
    }
}

/// For every process: the files it holds open.
fn scan_proc() -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let pid = e.file_name().to_string_lossy().into_owned();
        if gotext::atoi(&pid).is_none() {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        let files: Vec<String> =
            fds.flatten().filter_map(|fd| std::fs::read_link(fd.path()).ok()).map(|t| t.to_string_lossy().into_owned()).collect();
        if files.is_empty() {
            continue;
        }
        let comm =
            std::fs::read(format!("/proc/{pid}/comm")).map(|b| gotext::trim_space(&gotext::lossy(&b)).to_string()).unwrap_or_default();
        out.insert(format!("{comm} ({pid})"), files);
    }
    out
}

/// split: the named devices sorted into PCI addresses and USB IDs by their form (a USB ID is vendor:product).
fn split(devs: &[String]) -> Devices {
    let (mut pci, mut usb) = (None::<Vec<String>>, None::<Vec<String>>);
    for x in devs {
        if manifest::usb_id_ok(x) {
            usb.get_or_insert_with(Vec::new).push(x.clone());
        } else {
            pci.get_or_insert_with(Vec::new).push(x.clone());
        }
    }
    Devices { pci, usb }
}

/// os.Remove, and its error unless the path did not exist (as `!os.IsNotExist(err)` reads it): unlink, then rmdir;
/// when both fail, rmdir's error unless it is ENOTDIR.
/// Something is at `p`, or it cannot be told that nothing is (anything but "does not exist" counts).
fn present(p: &str) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(_) => true,
        Err(e) => e.raw_os_error() != Some(libc::ENOENT),
    }
}

/// The form the kernel writes a boot id in: a lower-case UUID (8-4-4-4-12 hex digits).
fn is_boot_id(s: &[u8]) -> bool {
    std::str::from_utf8(s).is_ok_and(crate::machine::uuid_ok)
}

fn go_remove(p: &str) -> Result<(), String> {
    let Err(e) = std::fs::remove_file(p) else { return Ok(()) };
    let e = match std::fs::remove_dir(p) {
        Ok(()) => return Ok(()),
        Err(e1) if e1.raw_os_error() != Some(libc::ENOTDIR) => e1,
        Err(_) => e,
    };
    if e.kind() == std::io::ErrorKind::NotFound {
        return Ok(());
    }
    Err(sys::go_path_error("remove", p, &e))
}
