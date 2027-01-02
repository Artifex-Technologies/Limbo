//! A manifest turned into libvirt definitions, the guests' names and their subnets (Go: internal/virt). The XML is
//! written as Go's encoding/xml MarshalIndent writes it, byte for byte, with every value escaped (a manifest value can
//! never leave its attribute).

use crate::gojson;
use crate::manifest::{self, Manifest};
use crate::{machine, sys};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub fn domain_name(m: &Manifest) -> String {
    format!("limbo-{}", m.name)
}
pub fn network_name(m: &Manifest) -> String {
    format!("limbo-{}", m.name)
}
/// CONTRACT (Heimdall relies on it, 2026-11-07): a tap named tap_name on the bridge named bridge_name is Limbo's own guest.
pub fn bridge_name(m: &Manifest) -> String {
    format!("lb-{}", m.name)
}
pub fn tap_name(m: &Manifest) -> String {
    format!("vl-{}", m.name)
}
pub fn overlay_name(m: &Manifest) -> String {
    format!("{}.overlay.qcow2", m.name)
}
pub fn persistent_disk_name(m: &Manifest) -> String {
    format!("{}.disk.qcow2", m.name)
}
pub fn disk_name(m: &Manifest) -> String {
    if m.disposable {
        overlay_name(m)
    } else {
        persistent_disk_name(m)
    }
}

/// A guest's addressing in 10.213.X.0/24.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addressing {
    pub gateway: [u8; 4],
    pub guest: [u8; 4],
    pub mac: String,
}

pub fn ip4(a: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

pub fn addr(m: &Manifest) -> Addressing {
    let h = Sha256::digest(m.name.as_bytes());
    let mut x = 1 + (h[0] as i64) % 254;
    if (1..=254).contains(&m.subnet) {
        x = m.subnet;
    }
    Addressing {
        gateway: [10, 213, x as u8, 1],
        guest: [10, 213, x as u8, 2],
        mac: format!("52:54:00:{:02x}:{:02x}:{:02x}", h[1], h[2], h[3]),
    }
}

// ---- XML, as encoding/xml writes it ----

/// One element: its attributes (only the non-empty ones are written, as `omitempty` does), its text or its children.
struct El {
    name: &'static str,
    attrs: Vec<(&'static str, String)>,
    text: Option<String>,
    kids: Vec<El>,
}

fn el(name: &'static str) -> El {
    El { name, attrs: Vec::new(), text: None, kids: Vec::new() }
}

impl El {
    /// An attribute always written (no omitempty).
    fn at(mut self, k: &'static str, v: impl Into<String>) -> El {
        self.attrs.push((k, v.into()));
        self
    }
    /// An attribute left out when empty (Go's attrs struct, all omitempty).
    fn ao(self, k: &'static str, v: &str) -> El {
        if v.is_empty() {
            self
        } else {
            self.at(k, v)
        }
    }
    fn text(mut self, t: impl Into<String>) -> El {
        self.text = Some(t.into());
        self
    }
    fn kid(mut self, k: El) -> El {
        self.kids.push(k);
        self
    }
}

/// [`esc`] for the other modules: xml.EscapeText.
pub(crate) fn esc_text(s: &str, out: &mut String) {
    esc(s, out)
}

/// Go's EscapeText/EscapeString: the five specials and the white space Go writes as character references; a character
/// XML does not allow becomes U+FFFD.
fn esc(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if !in_char_range(c) => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
}

fn in_char_range(c: char) -> bool {
    let r = c as u32;
    r == 0x09
        || r == 0x0A
        || r == 0x0D
        || (0x20..=0xD7FF).contains(&r)
        || (0xE000..=0xFFFD).contains(&r)
        || (0x10000..=0x10FFFF).contains(&r)
}

fn render(e: &El, depth: usize, out: &mut String) {
    if depth > 0 {
        out.push('\n');
    }
    out.push_str(&"  ".repeat(depth));
    out.push('<');
    out.push_str(e.name);
    for (k, v) in &e.attrs {
        out.push(' ');
        out.push_str(k);
        out.push_str("=\"");
        esc(v, out);
        out.push('"');
    }
    out.push('>');
    if let Some(t) = &e.text {
        esc(t, out);
    }
    for k in &e.kids {
        render(k, depth + 1, out);
    }
    if !e.kids.is_empty() {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    }
    out.push_str("</");
    out.push_str(e.name);
    out.push('>');
}

fn marshal(e: &El) -> String {
    let mut s = String::new();
    render(e, 0, &mut s);
    s.push('\n');
    s
}

fn pci_hostdev(a: &str) -> Result<El, String> {
    let b = a.as_bytes();
    if b.len() != 12 || b[4] != b':' || b[7] != b':' || b[10] != b'.' {
        return Err(format!("this isn't a PCI address: {}", crate::gotext::quote(a)));
    }
    Ok(el("hostdev").at("mode", "subsystem").at("type", "pci").at("managed", "yes").kid(
        el("source").kid(
            el("address")
                .at("domain", format!("0x{}", &a[0..4]))
                .at("bus", format!("0x{}", &a[5..7]))
                .at("slot", format!("0x{}", &a[8..10]))
                .at("function", format!("0x{}", &a[11..12])),
        ),
    ))
}

fn usb_hostdev(id: &str) -> Result<El, String> {
    if !manifest::usb_id_ok(id) {
        return Err(format!("this isn't a USB ID: {}", crate::gotext::quote(id)));
    }
    Ok(el("hostdev")
        .at("mode", "subsystem")
        .at("type", "usb")
        .kid(el("source").kid(el("vendor").at("id", format!("0x{}", &id[0..4]))).kid(el("product").at("id", format!("0x{}", &id[5..9])))))
}

struct Disk<'a> {
    device: &'a str,
    driver_type: &'a str,
    file: &'a str,
    backing: Option<&'a str>,
    /// there is nothing below `backing`
    ends: bool,
    dev: &'a str,
    bus: &'a str,
    boot: Option<i32>,
    readonly: bool,
    /// Windows' own disk on VirtIO ([`Manifest::virtio`])
    windows_virtio: bool,
    /// [`Manifest::trim`]
    trim: bool,
    /// `file` is a device ([`crate::layer`])
    block: bool,
    /// the name under which QEMU is given what the manifest names here (below the guest's own disk: the image) as an open file
    given: Option<&'a str>,
}

fn disk_el(d: &Disk) -> El {
    let as_it_is = || el("seclabel").at("model", "dac").at("relabel", "no");
    let (kind, at) = if d.block { ("block", "dev") } else { ("file", "file") };
    let mut from = el("source").ao(at, d.file);
    if let Some(name) = d.given.filter(|_| d.backing.is_none()) {
        from = from.at("fdgroup", name).kid(as_it_is());
    }
    let mut driver = el("driver").ao("type", d.driver_type).ao("name", "qemu");
    if d.windows_virtio {
        // What Windows deletes leaves the file as well. A write that the host could not do stops the guest: the driver of 0.1.302
        // can tell Windows that such a write is on the disk (its issue 1755).
        driver = driver.at("discard", "unmap").at("error_policy", "stop").at("rerror_policy", "report");
    }
    if d.trim && !d.windows_virtio {
        driver = driver.at("discard", "unmap");
    }
    let mut e = el("disk").at("type", kind).at("device", d.device).kid(driver).kid(from);
    if d.windows_virtio {
        // A cluster of the file. With QEMU's own 4 KiB, a cluster of NTFS, Windows 11 since May 2026 gives up (its issue 1574).
        e = e.kid(el("blockio").at("discard_granularity", "65536"));
    }
    if let Some(base) = d.backing {
        let mut from = el("source").at("file", base);
        if let Some(name) = d.given {
            from = from.at("fdgroup", name);
        }
        let mut below = el("backingStore").at("type", "file").kid(el("format").ao("type", "qcow2")).kid(from.kid(as_it_is()));
        if d.ends {
            below = below.kid(el("backingStore"));
        }
        e = e.kid(below);
    }
    e = e.kid(el("target").ao("dev", d.dev).ao("bus", d.bus));
    if let Some(o) = d.boot {
        e = e.kid(el("boot").at("order", o.to_string()));
    }
    if d.readonly {
        e = e.kid(el("readonly"));
    }
    e
}

/// The virtiofs tag of a guest's shared folder (the guest mounts it by this name).
pub const SHARE_TAG: &str = "limbo-exchange";

/// The libvirt domain. `root_disk` is the overlay the guest boots from, never the base image; what a machine with UEFI and a
/// TPM remembers is in the folder that belongs to it ([`machine::dir`]).
pub fn domain_xml(m: &Manifest, root_disk: &str) -> Result<String, String> {
    domain_xml_on(m, root_disk, None, None, false, &[], false)
}

/// What of a manifest can be given to QEMU as an open file ([`domain_xml_on`]), and the names it has there for libvirt.
pub const GIVEN: [&str; 4] = ["image", "seed", "windows", "media"];

/// `uuid`: the one that a guest with a disk of its own keeps (LIM-60); without it libvirt makes one up at each start. `q35`: the
/// version of the machine that such a guest had until now; without it libvirt takes QEMU's newest. `alone`: the
/// guest's image is known to lie on no other, and libvirt is told so: else it opens the image to look (LIM-61). `given`:
/// which of [`GIVEN`] the start hands over as open files. Libvirt opens no name for them then, and changes nobody's owner.
/// `theirs`: others than root have a say in the shared folder, so Limbo stands before virtiofsd ([`crate::share`], LIM-64).
pub fn domain_xml_on(
    m: &Manifest,
    root_disk: &str,
    uuid: Option<&str>,
    q35: Option<&str>,
    alone: bool,
    given: &[&str],
    theirs: bool,
) -> Result<String, String> {
    let [image, seed, windows, media] = GIVEN.map(|name| given.contains(&name).then_some(name));
    let win = m.os == manifest::OS_WINDOWS;
    let (bus, nic, root_dev) = if win && !m.virtio { ("sata", "e1000e", "sda") } else { ("virtio", "virtio", "vda") };
    let seed_dev = if win { "sdb" } else { "sda" };
    let mut d = el("domain").at("type", "kvm").kid(el("name").text(domain_name(m)));
    if let Some(uuid) = uuid {
        d = d.kid(el("uuid").text(uuid));
    }
    if m.background {
        d = d.kid(el("resource").kid(el("partition").text(BACKGROUND)));
    }
    let mut memory = el("memory").at("unit", "MiB");
    if m.one_time_key {
        memory = memory.at("dumpCore", "off");
    }
    d = d.kid(memory.text(m.memory_mb.to_string()));
    d = d.kid(el("vcpu").text(m.cpus.to_string()));
    if m.one_time_key {
        // what the guest has in memory goes to no swap, and into no dump of a QEMU that crashed
        d = d.kid(el("memoryBacking").kid(el("locked")));
    }
    if !m.exchange_dir.is_empty() {
        d = d.kid(el("memoryBacking").kid(el("source").ao("type", "memfd")).kid(el("access").ao("mode", "shared")));
    }
    let mut os = el("os").kid(el("type").at("arch", "x86_64").at("machine", q35.unwrap_or("q35")).text("hvm"));
    let state = machine::dir(root_disk);
    if m.uefi() {
        os = os
            .kid(el("loader").at("readonly", "yes").at("secure", "yes").at("type", "pflash").text(machine::OVMF_CODE))
            .kid(el("nvram").at("template", machine::OVMF_VARS).text(sys::join(&[&state, "vars.fd"])));
    }
    d = d.kid(os);
    let mut feat = el("features").kid(el("acpi")).kid(el("apic"));
    if win {
        feat = feat.kid(el("hyperv").kid(el("relaxed").ao("state", "on")).kid(el("spinlocks").at("state", "on").at("retries", "8191")));
    }
    if m.uefi() {
        // Secure Boot's firmware keeps its variables from the guest's system by it
        feat = feat.kid(el("smm").at("state", "on"));
    }
    d = d.kid(feat);
    // Without a topology QEMU gives each processor a socket of its own, and Windows uses two sockets at most (Home: one)
    d = d.kid(if win {
        let cores = el("topology").at("sockets", "1").at("cores", m.cpus.to_string()).ao("threads", "1");
        el("cpu").at("mode", "host-passthrough").kid(cores)
    } else {
        el("cpu").ao("mode", "host-passthrough")
    });
    d = d.kid(el("on_poweroff").text("destroy")).kid(el("on_reboot").text("restart")).kid(el("on_crash").text("destroy"));

    let mut dev = el("devices");
    let layer = m.one_time_key.then(|| crate::layer::device(&m.name));
    let win_iso = win && !m.windows.iso.is_empty();
    dev = dev.kid(disk_el(&Disk {
        device: "disk",
        driver_type: "qcow2",
        file: layer.as_deref().unwrap_or(root_disk),
        backing: Some(&m.image.path),
        ends: alone,
        dev: root_dev,
        bus,
        boot: win_iso.then_some(1),
        readonly: false,
        windows_virtio: win && m.virtio,
        trim: m.trim,
        block: layer.is_some(),
        given: image,
    }));
    if !m.provision.seed_iso.is_empty() {
        dev = dev.kid(disk_el(&Disk {
            device: "cdrom",
            driver_type: "raw",
            file: &m.provision.seed_iso,
            backing: None,
            ends: false,
            dev: seed_dev,
            bus: "sata",
            boot: None,
            readonly: true,
            windows_virtio: false,
            trim: false,
            block: false,
            given: seed,
        }));
    }
    if win_iso {
        dev = dev.kid(disk_el(&Disk {
            device: "cdrom",
            driver_type: "raw",
            file: &m.windows.iso,
            backing: None,
            ends: false,
            dev: "sdc",
            bus: "sata",
            boot: Some(2),
            readonly: true,
            windows_virtio: false,
            trim: false,
            block: false,
            given: windows,
        }));
    }
    if !m.media_iso.is_empty() {
        dev = dev.kid(disk_el(&Disk {
            device: "cdrom",
            driver_type: "raw",
            file: &m.media_iso,
            backing: None,
            ends: false,
            dev: if win { "sdd" } else { "sdb" },
            bus: "sata",
            boot: None,
            readonly: true,
            windows_virtio: false,
            trim: false,
            block: false,
            given: media,
        }));
    }
    let a = addr(m);
    dev = dev.kid(
        el("interface")
            .at("type", "network")
            .kid(el("mac").ao("address", &a.mac))
            .kid(el("source").ao("network", &network_name(m)))
            .kid(el("target").ao("dev", &tap_name(m)))
            .kid(el("model").ao("type", nic)),
    );
    if !m.exchange_dir.is_empty() {
        let mut fs = el("filesystem").at("type", "mount").at("accessmode", "passthrough").kid(el("driver").ao("type", "virtiofs"));
        if theirs {
            fs = fs.kid(el("binary").ao("path", crate::share::SERVER));
        }
        fs = fs.kid(el("source").ao("dir", &m.exchange_dir)).kid(el("target").ao("dir", SHARE_TAG));
        if !m.exchange_writable {
            fs = fs.kid(el("readonly"));
        }
        dev = dev.kid(fs);
    }
    if !m.console_log.is_empty() {
        dev = dev.kid(el("serial").at("type", "file").kid(el("source").ao("path", &m.console_log)).kid(el("target").at("port", "0")));
    }
    // no channel of any kind between the guest and the computer: libvirt's daemon, which is root, would read what a guest says on the
    // guest agent's (LIM-68, docs/ARCHITECTURE.md section 6)
    if m.display {
        // SPICE with no listener: a viewer reaches it only through libvirt (virDomainOpenGraphicsFD), never a port or a
        // socket file; no spicevmc channel, so no clipboard, file drop or USB redirection
        dev = dev.kid(el("graphics").at("type", "spice").kid(el("listen").ao("type", "none")));
        dev = dev.kid(el("input").at("type", "tablet").at("bus", "usb"));
    }
    dev = dev.kid(el("video").kid(el("model").ao("type", if win || m.display { "vga" } else { "none" })));
    dev = dev.kid(el("memballoon").ao("model", "none"));
    if m.uefi() {
        dev = dev.kid(
            el("tpm").at("model", "tpm-crb").kid(
                el("backend")
                    .at("type", "emulator")
                    .at("version", "2.0")
                    .kid(el("source").at("type", "dir").at("path", sys::join(&[&state, "tpm"]))),
            ),
        );
    }
    for p in m.devices.pci() {
        dev = dev.kid(pci_hostdev(p)?);
    }
    for u in m.devices.usb() {
        dev = dev.kid(usb_hostdev(u)?);
    }
    d = d.kid(dev);
    Ok(marshal(&d))
}

/// The guest's private network: isolated for modes none and sinkhole (no forward), NAT otherwise.
pub fn network_xml(m: &Manifest) -> String {
    let a = addr(m);
    let sinkhole = m.network.mode == manifest::NET_SINKHOLE;
    let mut n = el("network");
    if sinkhole {
        n = n.at("xmlns:dnsmasq", "http://libvirt.org/schemas/network/dnsmasq/1.0");
    }
    n = n.kid(el("name").text(network_name(m)));
    if m.network.mode != manifest::NET_NONE && !sinkhole {
        n = n.kid(el("forward").ao("mode", "nat"));
    }
    n = n.kid(el("bridge").ao("name", &bridge_name(m)));
    n = n.kid(
        el("ip")
            .at("address", ip4(a.gateway))
            .at("netmask", "255.255.255.0")
            .kid(el("dhcp").kid(el("host").at("mac", &a.mac).at("name", &m.name).at("ip", ip4(a.guest)))),
    );
    if sinkhole {
        // An isolated network gives the guest no default route (libvirt has dnsmasq announce none), so a sample that
        // calls an address it carries would fail inside the guest and never reach the sinkhole's log. The gateway is
        // announced as the router; the host still forwards nothing (isolated network, and the guest's own table).
        n = n.kid(el("dnsmasq:options").kid(el("dnsmasq:option").at("value", format!("dhcp-option=option:router,{}", ip4(a.gateway)))));
    }
    marshal(&n)
}

// ---- subnets ----

/// Each guest's own 10.213.X.0/24, recorded in `<state>/subnets.json` under an exclusive lock.
pub struct Subnets {
    pub path: String,
    /// Subnets a host interface already uses; None reads the real interfaces.
    pub in_use: Option<fn() -> Vec<i64>>,
}

/// Where a guest runs that nobody waits for: limbochores.slice.
const BACKGROUND: &str = "/limbochores";

pub const ERR_NO_SUBNET: &str = "all 254 networks for guests (10.213.1-254.0/24) are in use";

impl Subnets {
    fn lock(&self) -> std::io::Result<sys::FileLock> {
        sys::mkdir_all(sys::dir(&self.path), 0o700)?;
        sys::lock_file(&format!("{}.lock", self.path))
    }

    fn read(&self) -> BTreeMap<String, i64> {
        let mut out = BTreeMap::new();
        let Ok(b) = std::fs::read(&self.path) else { return out };
        let Ok(raw) = gojson::unmarshal(&b, BTreeMap::<String, i64>::new(), "map[string]int") else { return out };
        for (name, x) in raw {
            if (1..=254).contains(&x) && manifest::name_ok(&name) {
                out.insert(name, x);
            }
        }
        out
    }

    fn write(&self, m: &BTreeMap<String, i64>) -> std::io::Result<()> {
        let mut s = String::from("{");
        for (i, (k, v)) in m.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            gojson::write_str(&mut s, k);
            s.push(':');
            s.push_str(&v.to_string());
        }
        s.push('}');
        let b = gojson::indent(&s, "  ") + "\n";
        let tmp = format!("{}.tmp", self.path);
        sys::write_file(&tmp, b.as_bytes(), 0o644)?;
        sys::chmod(&tmp, 0o644)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// The guest's X, recording the lowest free one if it has none.
    pub fn allocate(&self, name: &str) -> Result<i64, String> {
        if !manifest::name_ok(name) {
            return Err(format!("this isn't a valid guest name: {}", crate::gotext::quote(name)));
        }
        let _l = self.lock().map_err(|e| sys::go_err(&e))?;
        let mut m = self.read();
        if let Some(&x) = m.get(name) {
            return Ok(x);
        }
        let mut taken: std::collections::HashSet<i64> = m.values().copied().collect();
        let used = match self.in_use {
            Some(f) => f(),
            None => host_subnets(),
        };
        taken.extend(used);
        for x in 1..=254 {
            if !taken.contains(&x) {
                m.insert(name.to_string(), x);
                return self.write(&m).map(|_| x).map_err(|e| sys::go_err(&e));
            }
        }
        Err(ERR_NO_SUBNET.into())
    }

    pub fn lookup(&self, name: &str) -> Option<i64> {
        self.read().get(name).copied()
    }

    pub fn release(&self, name: &str) -> Result<(), String> {
        let _l = self.lock().map_err(|e| sys::go_err(&e))?;
        let mut m = self.read();
        if m.remove(name).is_none() {
            return Ok(());
        }
        self.write(&m).map_err(|e| sys::go_err(&e))
    }
}

/// The X of every 10.213.X.0/24 a host interface has an address in.
pub fn host_subnets() -> Vec<i64> {
    let mut out = Vec::new();
    // SAFETY: getifaddrs fills a list we only read and then free with freeifaddrs
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut p = ifap;
        while !p.is_null() {
            let a = (*p).ifa_addr;
            if !a.is_null() && (*a).sa_family as i32 == libc::AF_INET {
                let sin = a as *const libc::sockaddr_in;
                let b = (*sin).sin_addr.s_addr.to_ne_bytes();
                if b[0] == 10 && b[1] == 213 {
                    out.push(b[2] as i64);
                }
            }
            p = (*p).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sinkhole_network_is_isolated_and_announces_its_router() {
        let doc = format!(
            r#"{{"name":"sh","os":"linux","image":{{"path":"/i/x.qcow2","sha256":"{}"}},"subnet":7,"network":{{"mode":"sinkhole"}},"access":{{"user":"a"}},"app":{{"name":"a","exec":"true"}}}}"#,
            "0".repeat(64)
        );
        let m = crate::manifest::parse(doc.as_bytes()).unwrap();
        let x = super::network_xml(&m);
        assert!(x.starts_with("<network xmlns:dnsmasq=\"http://libvirt.org/schemas/network/dnsmasq/1.0\">\n  <name>limbo-sh</name>"));
        assert!(!x.contains("<forward"), "{x}");
        assert!(x.contains("<dnsmasq:option value=\"dhcp-option=option:router,10.213.7.1\"></dnsmasq:option>"), "{x}");
    }

    fn guest(os: &str, extra: &str) -> crate::manifest::Manifest {
        let win = if os == "windows" { r#","windows":{"iso":"/i/win.iso","license_file":"/i/lic"}"# } else { "" };
        let doc = format!(
            r#"{{"name":"g","os":"{os}","image":{{"path":"/i/x.qcow2","sha256":"{}"}},"disposable":true,"access":{{"user":"a"}},"app":{{"name":"a","exec":"true"}}{win}{extra}}}"#,
            "0".repeat(64)
        );
        crate::manifest::parse(doc.as_bytes()).unwrap()
    }

    #[test]
    fn no_screen_and_no_tools_cd_unless_asked() {
        for os in ["linux", "windows"] {
            let x = super::domain_xml(&guest(os, ""), "/s/o.qcow2").unwrap();
            assert!(!x.contains("<graphics") && !x.contains("<input") && !x.contains("media") && !x.contains("<channel"), "{x}");
        }
        assert!(super::domain_xml(&guest("linux", ""), "/s/o.qcow2").unwrap().contains("<model type=\"none\">"));
    }

    #[test]
    fn a_screen_has_no_listener_no_channel_and_a_tablet() {
        for os in ["linux", "windows"] {
            let x = super::domain_xml(&guest(os, r#","display":true"#), "/s/o.qcow2").unwrap();
            assert!(x.contains("<graphics type=\"spice\">\n      <listen type=\"none\"></listen>\n    </graphics>"), "{x}");
            assert!(x.contains("<input type=\"tablet\" bus=\"usb\"></input>"), "{x}");
            assert!(x.contains("<model type=\"vga\">"), "{x}");
            for no in ["port=", "autoport", "\"socket", "socket=", "<channel", "spicevmc", "redirdev", "<sound", "<audio"] {
                assert!(!x.contains(no), "{no} in {x}");
            }
        }
    }

    #[test]
    fn the_tools_cd_is_read_only_after_the_other_drives() {
        let x = super::domain_xml(&guest("windows", r#","media_iso":"/m/tools.iso","provision":{"seed_iso":"/s/seed.iso"}"#), "/s/o.qcow2")
            .unwrap();
        let cd = x.split("<disk").find(|d| d.contains("/m/tools.iso")).expect("tools CD");
        assert!(cd.contains("device=\"cdrom\"") && cd.contains("<readonly>") && cd.contains("dev=\"sdd\""), "{cd}");
        assert!(!cd.contains("<boot"), "{cd}");
        let x = super::domain_xml(&guest("linux", r#","media_iso":"/m/tools.iso","provision":{"seed_iso":"/s/seed.iso"}"#), "/s/o.qcow2")
            .unwrap();
        let cd = x.split("<disk").find(|d| d.contains("/m/tools.iso")).expect("tools CD");
        assert!(cd.contains("dev=\"sdb\"") && cd.contains("<readonly>"), "{cd}");
        let devs: Vec<&str> = x.split("dev=\"").skip(1).map(|t| &t[..3]).collect();
        let mut seen = devs.clone();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), devs.len(), "two drives share a name: {devs:?}");
    }

    /// LIM-54: one of the two machines, for Windows guests only.
    #[test]
    fn a_machine_must_be_one_of_the_two_and_a_windows_guests() {
        for (os, machine, want) in [
            ("windows", "uefi", "machine must be \"uefi-tpm\" or \"bios\""),
            ("windows", "UEFI-TPM", "machine must be"),
            ("linux", "uefi-tpm", "only works for Windows guests"),
            ("linux", "bios", "only works for Windows guests"),
        ] {
            let doc = format!(
                r#"{{"name":"g","os":"{os}","image":{{"path":"/i/x.qcow2","sha256":"{}"}},"access":{{"user":"a"}},"app":{{"name":"a","exec":"true"}},"machine":"{machine}"}}"#,
                "0".repeat(64)
            );
            let e = crate::manifest::parse(doc.as_bytes()).unwrap_err();
            assert!(e.contains(want), "{os} {machine}: {e}");
        }
    }

    #[test]
    fn a_tools_cd_path_must_be_absolute_and_clean() {
        for bad in ["tools.iso", "/m/../tools.iso", "/m//tools.iso"] {
            let doc = format!(
                r#"{{"name":"g","os":"linux","image":{{"path":"/i/x.qcow2","sha256":"{}"}},"access":{{"user":"a"}},"app":{{"name":"a","exec":"true"}},"media_iso":"{bad}"}}"#,
                "0".repeat(64)
            );
            let e = crate::manifest::parse(doc.as_bytes()).unwrap_err();
            assert!(e.to_string().contains("media_iso must be an absolute, clean path"), "{bad}: {e}");
        }
    }

    /// LIM-54: UEFI that can do Secure Boot and a TPM 2.0, their state in a folder named after the guest's disk, and nothing
    /// else changed; a manifest that names no machine, or a BIOS one, is defined as ever.
    #[test]
    fn a_new_windows_guest_gets_uefi_and_a_tpm_and_no_other_guest_does() {
        let old = super::domain_xml(&guest("windows", ""), "/s/g.disk.qcow2").unwrap();
        assert_eq!(super::domain_xml(&guest("windows", r#","machine":"bios""#), "/s/g.disk.qcow2").unwrap(), old);
        let new = super::domain_xml(&guest("windows", r#","machine":"uefi-tpm""#), "/s/g.disk.qcow2").unwrap();
        let mut want = old.clone();
        for (before, more) in [
            (
                "\n  </os>",
                "\n    <loader readonly=\"yes\" secure=\"yes\" type=\"pflash\">/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd</loader>\
                 \n    <nvram template=\"/usr/share/edk2/x64/OVMF_VARS.4m.fd\">/s/g.disk.qcow2.machine/vars.fd</nvram>",
            ),
            ("\n  </features>", "\n    <smm state=\"on\"></smm>"),
            (
                "\n  </devices>",
                "\n    <tpm model=\"tpm-crb\">\n      <backend type=\"emulator\" version=\"2.0\">\
                 \n        <source type=\"dir\" path=\"/s/g.disk.qcow2.machine/tpm\"></source>\n      </backend>\n    </tpm>",
            ),
        ] {
            assert!(!old.contains(more) && old.matches(before).count() == 1);
            want = want.replace(before, &format!("{more}{before}"));
        }
        assert_eq!(new, want);
    }

    /// LIM-55: with `"virtio": true` the disk and the network card are VirtIO's, and nothing else is changed: the CDs keep their
    /// names on the SATA controller. A manifest without it, or with false, is defined as ever; a Linux guest is asked not to say it.
    /// Windows uses the processors of two sockets at most, however many it is given.
    #[test]
    fn a_windows_guests_processors_are_the_cores_of_one() {
        let x = super::domain_xml(&guest("windows", r#","cpus":6"#), "/s/o.qcow2").unwrap();
        let cpu = "  <cpu mode=\"host-passthrough\">\n    <topology sockets=\"1\" cores=\"6\" threads=\"1\"></topology>\n  </cpu>\n";
        assert!(x.contains("<vcpu>6</vcpu>") && x.contains(cpu), "{x}");
        let x = super::domain_xml(&guest("linux", r#","cpus":6"#), "/s/o.qcow2").unwrap();
        assert!(x.contains("<cpu mode=\"host-passthrough\"></cpu>"), "{x}");
    }

    #[test]
    fn virtio_changes_a_windows_guests_disk_and_network_card_only() {
        for machine in ["uefi-tpm", "bios"] {
            let all = format!(
                r#","machine":"{machine}","media_iso":"/m/t.iso","provision":{{"seed_iso":"/s/seed.iso"}},"network":{{"mode":"internet-only"}}"#
            );
            let xml = |more: &str| super::domain_xml(&guest("windows", &format!("{all}{more}")), "/s/g.disk.qcow2").unwrap();
            let old = xml("");
            assert_eq!(xml(r#","virtio":false"#), old);
            let mut want = old.clone();
            for (before, after) in [
                (
                    "<driver type=\"qcow2\" name=\"qemu\"></driver>",
                    "<driver type=\"qcow2\" name=\"qemu\" discard=\"unmap\" error_policy=\"stop\" rerror_policy=\"report\"></driver>",
                ),
                (
                    "<source file=\"/s/g.disk.qcow2\"></source>",
                    "<source file=\"/s/g.disk.qcow2\"></source>\n      <blockio discard_granularity=\"65536\"></blockio>",
                ),
                ("<target dev=\"sda\" bus=\"sata\"></target>", "<target dev=\"vda\" bus=\"virtio\"></target>"),
                ("<model type=\"e1000e\"></model>", "<model type=\"virtio\"></model>"),
            ] {
                assert_eq!(old.matches(before).count(), 1, "{before} in {old}");
                want = want.replace(before, after);
            }
            let new = xml(r#","virtio":true"#);
            assert_eq!(new, want);
            for cd in ["sdb", "sdc", "sdd"] {
                assert!(new.contains(&format!("<target dev=\"{cd}\" bus=\"sata\">")), "{new}");
            }
        }
        let e = crate::manifest::parse(guest("linux", "").json().replacen('{', r#"{"virtio":true,"#, 1).as_bytes()).unwrap_err();
        assert!(e.contains("virtio only works for Windows guests"), "{e}");
    }

    #[test]
    fn the_saved_copy_keeps_them_and_omits_them_when_unset() {
        let m = guest("windows", r#","display":true,"media_iso":"/m/tools.iso","machine":"uefi-tpm","virtio":true"#);
        let back = crate::manifest::parse(m.json().as_bytes()).unwrap();
        assert!(back.display && back.media_iso == "/m/tools.iso" && back.uefi() && back.virtio);
        let j = guest("windows", "").json();
        assert!(!["display", "media_iso", "machine", "virtio"].iter().any(|k| j.contains(k)), "{j}");
    }
}
