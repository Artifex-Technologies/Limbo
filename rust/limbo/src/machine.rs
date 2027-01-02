//! The machine Windows 11 asks for (LIM-54). A Windows guest whose manifest says `"machine": "uefi-tpm"` gets UEFI firmware
//! that can do Secure Boot (no keys are enrolled, so it is not on) and a TPM 2.0. What such a machine remembers, the
//! firmware's variables and the TPM's state, belongs to one disk: it is a folder beside it, named after it ([`dir`]), and
//! is made, kept, copied with a snapshot and deleted together with that disk.
//!
//! In the folder libvirt makes `vars.fd` from the firmware's template and `tpm/`, for the accounts that run QEMU and swtpm.
//! A guest of any kind that keeps its disk is one computer from start to start: its UUID is in a file beside that disk ([`uuid`],
//! LIM-60).
//!
//! All guests' swtpm run as one account, so other accounts can pass through the folder (0711) only from just before its
//! guest starts until that is taken down; before and after it is root's alone (0700), as the copies of it always are.

use crate::{disk, engine, exchange, manifest, sys, virt};
use manifest::Manifest;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::time::Duration;

/// The firmware and the empty variables that go with it, as edk2-ovmf installs them.
pub const OVMF_CODE: &str = "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd";
pub const OVMF_VARS: &str = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";

/// What only these guests need on the host: (file or command, package, purpose), as `limbo setup`'s list has them.
pub const NEEDS: [(&str, &str, &str); 4] = [
    (OVMF_CODE, "edk2-ovmf", "the UEFI firmware of a new Windows guest"),
    (OVMF_VARS, "edk2-ovmf", "the UEFI firmware of a new Windows guest"),
    ("swtpm", "swtpm", "the TPM 2.0 of a new Windows guest"),
    ("swtpm_setup", "swtpm", "the TPM 2.0 of a new Windows guest"),
];

/// What of [`NEEDS`] is not here.
pub fn missing() -> Vec<(&'static str, &'static str, &'static str)> {
    let here = |c: &str| if c.starts_with('/') { std::fs::metadata(c).is_ok() } else { exchange::look_path(c).is_some() };
    NEEDS.into_iter().filter(|(c, ..)| !here(c)).collect()
}

/// What a start needs to know of the host (the tests give their own).
pub struct Host {
    /// Everything of [`NEEDS`] is here, or what is not.
    pub ready: fn() -> Result<(), String>,
    /// The computer's own files, some of which `limbo serve` does not see: its unit gives it no /home and a /tmp of its own.
    pub root: String,
    /// How long the firmware has until it starts the installation CD, and the CD's loader until it asks for a key.
    pub starts_cd: Duration,
    pub asks: Duration,
    /// The folder (device and inode) that a guest sees as its shared one, by the name of its domain.
    pub shows: Box<dyn Fn(&str) -> io::Result<(u64, u64)> + Send + Sync>,
}

impl Default for Host {
    fn default() -> Host {
        Host {
            ready,
            root: "/proc/1/root".into(),
            starts_cd: Duration::from_secs(30),
            asks: Duration::from_secs(2),
            shows: Box::new(|domain| shows("/run/libvirt/qemu", domain)),
        }
    }
}

/// The folder that virtiofsd shows a guest is the root of its own small world. Libvirt writes its process number to
/// `<its number of the run>-<the domain>-fs0-fs.pid` (`run`: the folder of these files).
fn shows(run: &str, domain: &str) -> io::Result<(u64, u64)> {
    let mut last = None;
    for e in std::fs::read_dir(run)? {
        let e = e?;
        let name = e.file_name();
        let Some((id, rest)) = name.to_str().and_then(|n| n.split_once('-')) else { continue };
        if rest.strip_suffix("-fs0-fs.pid") == Some(domain) {
            last = last.max(id.parse::<u32>().ok().map(|id| (id, e.path())));
        }
    }
    let (_, file) = last.ok_or(io::ErrorKind::NotFound)?;
    let pid: u32 = std::fs::read_to_string(file)?.trim().parse().map_err(io::Error::other)?;
    let root = std::fs::metadata(format!("/proc/{pid}/root"))?;
    Ok((root.dev(), root.ino()))
}

fn ready() -> Result<(), String> {
    let not_here: Vec<String> = missing().iter().map(|(c, p, _)| format!("{c} ({p})")).collect();
    if not_here.is_empty() {
        return Ok(());
    }
    Err(format!("\"machine\": \"uefi-tpm\" needs files that aren't in their usual place: {}", not_here.join(", ")))
}

/// Why a guest's machine does not do for its disk, its seed CD or this computer, and what helps: a guest that starts from a
/// manifest's file, and a registered instance, which starts from the daemon's own copy of it.
#[derive(Clone, Debug, PartialEq)]
pub struct Misfit {
    pub why: String,
    pub by_hand: String,
    pub instance: String,
}

impl Misfit {
    /// What helps is a change of the manifest.
    pub(crate) fn manifest(why: String, change: &str, guest: &str) -> Misfit {
        let instance = format!(
            "{change}. To change the manifest, edit the file you added the guest from, then run: sudo limbo instance remove {guest}; sudo \
            limbo instance add FILE (its disk and snapshots stay, its settings don't)"
        );
        Misfit { why, by_hand: change.into(), instance }
    }
    /// What helps is the same for both.
    pub(crate) fn either(why: String, what: &str) -> Misfit {
        Misfit { why, by_hand: what.into(), instance: what.into() }
    }
}

impl std::fmt::Display for Misfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::and_then(&self.why, &self.by_hand))
    }
}

/// A Windows guest's disk starts only on the machine it was installed for, with the kind of disk it was installed on, and its seed
/// CD prepares an empty one for one of them. Where Limbo can tell that the manifest names the other, or that something the machine
/// or Windows Setup needs is not there, this says so; it changes nothing. True when the start is the one that installs Windows on a
/// machine with UEFI. `checked`: the image's checksum is the manifest's.
pub fn fits(state: &str, m: &Manifest, host: &Host, checked: bool) -> Result<bool, Misfit> {
    if m.os != manifest::OS_WINDOWS {
        return Ok(false);
    }
    let path = sys::join(&[state, &virt::persistent_disk_name(m)]);
    let own = Some(path.as_str()).filter(|d| !m.disposable && exists(d));
    // on a disk of another image the start fails later, as ever: nothing here goes by it
    if own.is_some_and(|d| engine::kept_overlay_on(d, &m.image.path).is_err()) {
        return Ok(false);
    }
    let on = own.unwrap_or(&m.image.path);
    let table = disk::partition_table(own, &m.image.path, checked);
    let empty = table == Some(disk::Table::Empty);
    let needs_uefi = |what: String| {
        let (but, change) = if m.machine.is_empty() {
            (", but the manifest doesn't name that machine", "add \"machine\": \"uefi-tpm\" to the manifest")
        } else {
            (", but the manifest says \"machine\": \"bios\"", "change that line in the manifest to \"machine\": \"uefi-tpm\"")
        };
        Misfit::manifest(what + but, change, &m.name)
    };
    if table == Some(disk::Table::Gpt) && !m.uefi() {
        return Err(needs_uefi(format!("Windows on {on} was installed on a machine with UEFI")));
    }
    if table == Some(disk::Table::Mbr) && m.uefi() {
        return Err(Misfit::manifest(
            format!("Windows on {on} was installed on a machine with a BIOS and can't start with \"machine\": \"uefi-tpm\""),
            "change that line in the manifest to \"machine\": \"bios\", or install Windows again on an empty disk",
            &m.name,
        ));
    }
    let iso = &m.provision.seed_iso;
    let cd = Some(iso).filter(|iso| empty && !iso.is_empty()).and_then(|iso| cd_kind(iso));
    if cd == Some(manifest::MACHINE_UEFI_TPM) && !m.uefi() {
        return Err(needs_uefi(format!("the seed CD {iso} installs Windows for a machine with UEFI and a TPM")));
    }
    virtio_fits(m, own, empty)?;
    if !m.uefi() {
        return Ok(false);
    }
    if cd == Some(manifest::MACHINE_BIOS) {
        return Err(Misfit::either(
            format!("the seed CD {iso} installs Windows for a machine with a BIOS, but the manifest says \"machine\": \"uefi-tpm\""),
            "make the CD again (limbo seed)",
        ));
    }
    if empty {
        big_enough(m, on)?;
        if let Some(why) = hidden(&m.console_log, &host.root) {
            return Err(Misfit::manifest(
                format!("installing Windows needs the firmware's messages in console_log {}, and {why}", m.console_log),
                A_PLACE,
                &m.name,
            ));
        }
    }
    if own.is_some_and(|d| !empty && !exists(&dir(d))) {
        return Err(Misfit {
            why: format!("the firmware variables and TPM state of {on} are missing. A restore was interrupted, or someone deleted them"),
            by_hand: "to install Windows again, delete that disk".into(),
            instance: format!(
                "go back to a snapshot (again): limbo instance restore {0} ID. Or free up the guest's space and install Windows again: \
                limbo instance free-space {0}",
                m.name
            ),
        });
    }
    (host.ready)().map(|()| empty).map_err(|why| {
        Misfit::either(
            why,
            "install the packages (sudo limbo setup). If they're already installed, your system keeps their files \
            somewhere else",
        )
    })
}

/// Microsoft's minimum for Windows 11, below which Setup stops at "This PC can't run Windows 11".
const PROCESSORS: i64 = 2;
const MEMORY_MB: i64 = 4096;
const DISK_GB: i64 = 64;

/// Setup finds what it asks for on the empty disk `on` and the machine.
fn big_enough(m: &Manifest, on: &str) -> Result<(), Misfit> {
    let on = std::fs::canonicalize(on).map_or(on.into(), |p| p.to_string_lossy().into_owned());
    let disk = disk::virtual_size(&on).map_or(DISK_GB, |n| m.disk_gb.max(n >> 30));
    let sizes = [("cpus", m.cpus, PROCESSORS), ("memory_mb", m.memory_mb, MEMORY_MB), ("disk_gb", disk, DISK_GB)];
    let small: Vec<_> = sizes.into_iter().filter(|(_, has, needs)| has < needs).collect();
    if small.is_empty() {
        return Ok(());
    }
    let all = |f: &dyn Fn(&str, i64, i64) -> String, by: &str| {
        small.iter().map(|(k, has, needs)| f(k, *has, *needs)).collect::<Vec<_>>().join(by)
    };
    Err(Misfit {
        why: format!(
            "Windows Setup needs at least {PROCESSORS} processors, {MEMORY_MB} MiB of memory, and a {DISK_GB} GB disk, and this guest \
            has {}",
            all(&|k, has, _| format!("{k} {has}"), ", ")
        ),
        by_hand: format!("set {} or more in the manifest until Windows is installed", all(&|k, _, needs| format!("{k} to {needs}"), ", ")),
        instance: format!("run limbo instance set {} {}", m.name, all(&|k, _, needs| format!("--{} {needs}", k.replace('_', "-")), " ")),
    })
}

/// What helps against a console log in a place that does not do.
pub(crate) const A_PLACE: &str = "change console_log in the manifest to a path in /var/lib/limbo, or take it out";

/// Why the firmware's messages cannot be read in a manifest's console log, though libvirt's log keeper may write them there.
fn hidden(log: &str, root: &str) -> Option<&'static str> {
    if log.is_empty() {
        return None;
    }
    let id = |p: &str| std::fs::metadata(p).map(|md| (md.dev(), md.ino()));
    let folder = std::fs::canonicalize(sys::dir(log)).map(|p| p.to_string_lossy().into_owned());
    let seen = folder.is_ok_and(|f| match (id(&f), id(&format!("{root}{f}"))) {
        (Ok(here), Ok(there)) => here == there,
        // who may not look at the computer's own files (not root) cannot tell
        (here, Err(e)) => here.is_ok() && e.kind() != io::ErrorKind::NotFound,
        _ => false,
    });
    if !seen {
        return Some(
            "that folder doesn't exist, or it's hidden from Limbo's service (which has no /home, /root, or /run/user, and its \
            own /tmp and /var/tmp)",
        );
    }
    let plain = std::fs::metadata(log).map_or(true, |md| md.is_file());
    (!plain).then_some("that isn't a plain file")
}

pub fn exists(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The folder of what the machine that starts from `disk` remembers. It goes by the disk, never by the guest: a guest's own
/// disk and a throwaway one of the same guest name are two disks, and what belongs to one never meets the other.
pub fn dir(disk: &str) -> String {
    format!("{disk}.machine")
}

/// The machine's folder as a snapshot of the disk keeps it.
pub fn snapshot_dir(disk: &str, id: &str) -> String {
    format!("{}.{id}", dir(disk))
}

/// Every folder that belongs to a disk: its own, its snapshots', and what a cut-off restore left.
pub fn folders(disk: &str) -> Vec<String> {
    let (state, own) = (sys::dir(disk), sys::base(&dir(disk)));
    let more = format!("{own}.");
    let files = sys::read_dir_sorted(&state).unwrap_or_default();
    files.into_iter().map(|(f, _)| f).filter(|f| *f == own || f.starts_with(&more)).map(|f| sys::join(&[&state, &f])).collect()
}

/// Deletes one of them; nothing there is no error.
pub fn remove(dir: &str) -> Result<(), String> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(sys::go_path_error("remove", dir, &e)),
        _ => Ok(()),
    }
}

fn remove_file(path: &str) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(sys::go_path_error("remove", path, &e)),
        _ => Ok(()),
    }
}

/// The files beside a guest's own disk that say something of it, and what; each belongs to the disk and goes or stays with it.
pub fn beside(disk: &str) -> [(String, &'static str); 3] {
    [
        (uuid_path(disk), "its UUID"),
        (virtio_path(disk), "the note that its disk is VirtIO's"),
        (q35_path(disk), "the version of its machine"),
    ]
}

/// Deletes all of them, and what is written down beside the disk they belong to: that is gone.
pub fn remove_all(disk: &str) -> Result<(), String> {
    let files = beside(disk).map(|f| f.0);
    let failed: Vec<String> =
        folders(disk).iter().map(|d| remove(d)).chain(files.iter().map(|f| remove_file(f))).filter_map(Result::err).collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("\n"))
    }
}

/// An empty folder, root's alone.
pub fn make(dir: &str) -> Result<(), String> {
    remove(dir)?;
    std::fs::DirBuilder::new().mode(0o700).create(dir).map_err(|e| sys::go_path_error("mkdir", dir, &e))
}

/// Lets QEMU and swtpm pass through a disk's folder, or no longer; nothing there is no error.
pub fn let_in(disk: &str, yes: bool) -> Result<(), String> {
    let dir = dir(disk);
    match sys::chmod(&dir, if yes { 0o711 } else { 0o700 }) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(sys::go_path_error("chmod", &dir, &e)),
        _ => Ok(()),
    }
}

/// The largest file of a machine that is copied: the variables take half a MiB, a TPM's state a few KiB.
const MAX_FILE: u64 = 16 << 20;

/// A copy of the machine's variables and TPM state at `to`, on the disk when this returns. It is root's: libvirt gives each
/// file to the account that needs it when the guest starts. The TPM's folder belongs to the account that runs swtpm, which a
/// guest may have got at: only plain files right in it are taken, and no link is followed.
pub fn copy(from: &str, to: &str) -> Result<(), String> {
    make(to)?;
    // (a machine that never started has neither)
    let mut files = vec!["vars.fd".to_string()];
    files.retain(|f| exists(&sys::join(&[from, f])));
    let tpm = [from, to].map(|d| sys::join(&[d, "tpm"]));
    if exists(&tpm[0]) {
        make(&tpm[1])?;
        let of_tpm = sys::read_dir_sorted(&tpm[0]).map_err(|e| sys::go_path_error("open", &tpm[0], &e))?;
        files.extend(of_tpm.into_iter().map(|(f, _)| format!("tpm/{f}")));
    }
    for f in &files {
        let src = sys::join(&[from, f]);
        copy_file(&src, &sys::join(&[to, f])).map_err(|e| sys::go_path_error("copy", &src, &e))?;
    }
    for made in [&tpm[1], to, &sys::dir(to)] {
        if exists(made) {
            sync_dir(made)?;
        }
    }
    Ok(())
}

fn copy_file(from: &str, to: &str) -> io::Result<()> {
    let f = sys::open_plain(from, false)?;
    if f.metadata()?.len() > MAX_FILE {
        return Err(io::Error::other("larger than any of these files can be"));
    }
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)?;
    io::copy(&mut f.take(MAX_FILE), &mut out)?;
    out.sync_all()
}

/// Puts what was renamed, made or deleted in a folder on the disk.
pub fn sync_dir(dir: &str) -> Result<(), String> {
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| sys::go_path_error("sync", dir, &e))
}

// ---- the UUID of a guest that keeps its disk ----

/// Beside the disk, and not in the folder: that is there for a machine with UEFI only, and snapshots have copies of it.
pub fn uuid_path(disk: &str) -> String {
    format!("{disk}.uuid")
}

/// The UUID of the guest whose own disk this is; None when nobody wrote one down.
pub fn uuid(disk: &str) -> Result<Option<String>, String> {
    let path = uuid_path(disk);
    let mut text = String::new();
    match sys::open_plain(&path, false).and_then(|f| f.take(100).read_to_string(&mut text)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(sys::go_path_error("read", &path, &e)),
        Ok(_) => {}
    }
    let uuid = text.trim().to_ascii_lowercase();
    if uuid_ok(&uuid) {
        Ok(Some(uuid))
    } else {
        Err(format!("{path} doesn't contain a UUID"))
    }
}

/// Writes it down for good: whole and on the disk, or not at all.
pub fn keep_uuid(disk: &str, uuid: &str) -> Result<(), String> {
    keep(&uuid_path(disk), uuid)
}

/// What [`keep`] writes before it is whole: a kill can leave it.
pub fn unfinished(path: &str) -> String {
    format!("{path}.tmp")
}

fn keep(path: &str, line: &str) -> Result<(), String> {
    let tmp = unfinished(path);
    let written = sys::write_file(&tmp, format!("{line}\n").as_bytes(), 0o600)
        .and_then(|()| std::fs::File::open(&tmp)?.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        sys::go_path_error("write", path, &e)
    })?;
    sync_dir(&sys::dir(path))
}

/// One that says nothing of this computer or its owner: random bits, and the two marks of that kind (RFC 9562, version 4).
pub fn new_uuid() -> Result<String, String> {
    let mut h = sys::rand_hex(16);
    if h.len() != 32 || h == "0".repeat(32) {
        return Err("couldn't get random numbers for a guest's UUID".into());
    }
    let variant = ["8", "9", "a", "b"][usize::from(h.as_bytes()[16]) % 4];
    h.replace_range(12..13, "4");
    h.replace_range(16..17, variant);
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// 8-4-4-4-12 hex digits, lower case.
pub(crate) fn uuid_ok(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// The UUID in libvirt's definition of a guest.
pub fn uuid_in(xml: &str) -> Option<String> {
    let (uuid, _) = xml.split_once("<uuid>")?.1.split_once("</uuid>")?;
    uuid_ok(uuid).then(|| uuid.into())
}

// ---- the version of its machine ----

/// Beside a guest's own disk: which version of QEMU's `q35` it has had since its first stop (LIM-66).
pub fn q35_path(disk: &str) -> String {
    format!("{disk}.q35")
}

/// The version written down; None when there is none, or nothing that can be one.
pub fn q35(disk: &str) -> Option<String> {
    let mut text = String::new();
    sys::open_plain(&q35_path(disk), false).ok()?.take(100).read_to_string(&mut text).ok()?;
    Some(text.trim().to_string()).filter(|v| q35_ok(v))
}

pub fn keep_q35(disk: &str, version: &str) -> Result<(), String> {
    keep(&q35_path(disk), version)
}

pub fn forget_q35(disk: &str) {
    let _ = std::fs::remove_file(q35_path(disk));
}

/// The version in libvirt's definition of a guest: libvirt writes there what `q35` was when the guest was defined.
pub fn q35_in(xml: &str) -> Option<String> {
    let (_, os) = xml.split_once("<type arch='x86_64' machine='")?;
    Some(os.split_once('\'')?.0.to_string()).filter(|v| q35_ok(v))
}

/// "pc-q35-10.1".
fn q35_ok(s: &str) -> bool {
    let digits = |n: &str| (1..=3).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit());
    s.strip_prefix("pc-q35-").and_then(|v| v.split_once('.')).is_some_and(|(a, b)| digits(a) && digits(b))
}

// ---- a Windows guest's disk and network card ----

/// Beside a guest's own disk whose Windows has VirtIO's disk and network card (LIM-55): a Windows that was installed on one kind of
/// disk stops with a blue screen on the other, and nothing on the disk itself says which it is.
pub fn virtio_path(disk: &str) -> String {
    format!("{disk}.virtio")
}

/// Writes down which of the two a guest's own disk is used with.
pub fn note_virtio(disk: &str, yes: bool) -> Result<(), String> {
    let path = virtio_path(disk);
    match yes {
        _ if yes == exists(&path) => return Ok(()),
        true => sys::write_file(&path, b"", 0o600).map_err(|e| sys::go_path_error("write", &path, &e))?,
        false => remove_file(&path)?,
    }
    sync_dir(&sys::dir(&path))
}

/// The guest starts with the kind of disk that its Windows was installed on, or that its seed CD has drivers for.
fn virtio_fits(m: &Manifest, own: Option<&str>, empty: bool) -> Result<(), Misfit> {
    const ADD: &str = "add \"virtio\": true to the manifest";
    const TAKE_OUT: &str = "take \"virtio\": true out of the manifest";
    if empty {
        let iso = &m.provision.seed_iso;
        return match Some(iso).filter(|iso| !iso.is_empty()).and_then(|iso| cd_virtio(iso)) {
            Some(true) if !m.virtio => Err(Misfit::manifest(
                format!("the seed CD {iso} installs Windows on a VirtIO disk, but the manifest doesn't name one"),
                ADD,
                &m.name,
            )),
            Some(false) if m.virtio => Err(Misfit::either(
                format!(
                    "the manifest says \"virtio\": true, but the seed CD {iso} has no drivers for that, so Windows Setup wouldn't find a \
                    disk"
                ),
                "make the CD again with the drivers (limbo seed --virtio-win CD)",
            )),
            _ => Ok(()),
        };
    }
    let Some(disk) = own else { return Ok(()) };
    let (what, change) = match (exists(&virtio_path(disk)), m.virtio) {
        (true, false) => ("a VirtIO disk and network card until now, but the manifest doesn't name them", ADD),
        (false, true) => ("an emulated disk and network card until now, and can't start with \"virtio\": true", TAKE_OUT),
        _ => return Ok(()),
    };
    let anew = "or install Windows again on an empty disk";
    Err(Misfit::manifest(format!("Windows on {disk} has used {what}"), &format!("{change}, {anew}"), &m.name))
}

// ---- installing Windows on it ----

/// What is on a seed CD: `limbo seed` makes one of less than 4 MiB, with its files on it as they are.
fn on_cd(iso: &str) -> Option<String> {
    let mut b = vec![];
    sys::open_plain(iso, true).ok()?.take(4 << 20).read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// Whether a seed CD of `limbo seed` has the VirtIO drivers; None when it is not one of those.
pub fn cd_virtio(iso: &str) -> Option<bool> {
    // (the disk's driver is named by the file that describes it)
    on_cd(iso).filter(|cd| cd.contains(crate::provision::SETUP_SCRIPT)).map(|cd| cd.contains("viostor.sys"))
}

/// The machine a seed CD's answer file prepares the disk for; None when there is no such answer file on it.
pub fn cd_kind(iso: &str) -> Option<&'static str> {
    let text = on_cd(iso)?;
    let (_, rest) = text.split_once("<DiskConfiguration>")?;
    let (disk, _) = rest.split_once("</DiskConfiguration>")?;
    Some(if disk.contains("<Type>EFI</Type>") { manifest::MACHINE_UEFI_TPM } else { manifest::MACHINE_BIOS })
}

/// Where the firmware's messages go while Windows is installed, when the manifest names no console log: in the machine's
/// folder, where libvirt's log keeper makes the file for root alone.
const LOG: &str = "firmware.log";

/// The guest as it is defined: the start that installs Windows needs a serial port, for the firmware's messages, and one
/// without a console log has it for this start only.
pub fn with_port(m: &Manifest, disk: &str, installs: bool) -> Manifest {
    let mut m = m.clone();
    if installs && m.console_log.is_empty() {
        m.console_log = sys::join(&[&dir(disk), LOG]);
    }
    m
}

/// Deletes the log and its older parts: only the start that installs Windows needs them.
pub fn remove_log(disk: &str) {
    let dir = dir(disk);
    for (f, _) in sys::read_dir_sorted(&dir).unwrap_or_default() {
        if f.strip_prefix(LOG).is_some_and(|r| r.is_empty() || r.starts_with('.')) {
            let _ = std::fs::remove_file(sys::join(&[&dir, &f]));
        }
    }
}

/// The firmware has written to `log` that it starts the CD drive; an error when the log cannot be read.
pub fn cd_starts(log: &str) -> io::Result<bool> {
    let mut b = vec![];
    sys::open_plain(log, true)?.take(64 << 10).read_to_end(&mut b)?;
    let starts = |l: &str| l.split_once("BdsDxe: starting Boot").is_some_and(|(_, what)| what.contains("DVD-ROM"));
    Ok(String::from_utf8_lossy(&b).lines().any(starts))
}

/// Left in the folder by the start that pressed the key.
const BEGUN: &str = "installation-begun";

pub fn begun(disk: &str) {
    let _ = sys::write_file(sys::join(&[&dir(disk), BEGUN]), b"", 0o600);
}

/// Windows' installation was begun on this disk; true once.
pub fn was_begun(disk: &str) -> bool {
    std::fs::remove_file(sys::join(&[&dir(disk), BEGUN])).is_ok()
}

/// What the first start says after Windows' installation was begun, when something is on the disk; `free` is what empties it.
pub fn no_key(free: &str) -> String {
    format!(
        "No key was pressed for the Windows CD, because the installation was already started once and the guest's disk isn't empty \
        anymore. The guest starts from its disk. If the installation was interrupted, free up the guest's space before you start it \
        again: {free}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn scratch(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("limbo-machine-{name}-{}", std::process::id())).to_str().unwrap().to_string();
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Each disk has folders of its own: a guest's own disk, a throwaway one of the same guest name, a guest whose name begins
    /// alike.
    #[test]
    fn two_disks_never_share_a_folder() {
        let d = scratch("names");
        let disks = ["win.disk.qcow2", "win.overlay.qcow2", "win-2.disk.qcow2"].map(|f| format!("{d}/{f}"));
        let id = "limbo-20261201T120000Z";
        for disk in &disks {
            for f in [dir(disk), snapshot_dir(disk, id), format!("{}.new", dir(disk))] {
                make(&f).unwrap();
            }
        }
        for disk in &disks {
            assert_eq!(folders(disk), [dir(disk), snapshot_dir(disk, id), format!("{}.new", dir(disk))]);
        }
        remove_all(&disks[1]).unwrap();
        assert_eq!([0, 1, 2].map(|i| folders(&disks[i]).len()), [3, 0, 3]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A copy is the variables and the TPM's state and nothing else, root's alone whatever the modes were, and only of plain
    /// files: nothing the TPM's account may have put there is followed or waited for.
    #[test]
    fn a_copy_takes_plain_files_and_is_its_owners_alone() {
        let d = scratch("copy");
        let disk = format!("{d}/win.disk.qcow2");
        let (from, to) = (dir(&disk), snapshot_dir(&disk, "limbo-20261201T120000Z"));
        make(&from).unwrap();
        std::fs::create_dir(format!("{from}/tpm")).unwrap();
        for f in ["vars.fd", "firmware.log", "firmware.log.0", BEGUN, "tpm/.lock", "tpm/state"] {
            std::fs::write(format!("{from}/{f}"), f).unwrap();
            sys::chmod(format!("{from}/{f}"), 0o664).unwrap();
        }
        copy(&from, &to).unwrap();
        // over one that was cut off
        std::fs::write(format!("{to}/half"), "x").unwrap();
        copy(&from, &to).unwrap();
        let names = |p: &str| sys::read_dir_sorted(p).unwrap().into_iter().map(|f| f.0).collect::<Vec<_>>();
        assert_eq!((names(&to), names(&format!("{to}/tpm"))), (vec!["tpm".into(), "vars.fd".into()], vec![".lock".into(), "state".into()]));
        let mode = |f: &str| std::fs::metadata(format!("{to}/{f}")).unwrap().permissions().mode() & 0o777;
        assert_eq!(["", "tpm", "vars.fd", "tpm/.lock", "tpm/state"].map(mode), [0o700, 0o700, 0o600, 0o600, 0o600]);
        assert_eq!(std::fs::read_to_string(format!("{to}/tpm/state")).unwrap(), "tpm/state");

        let odd = format!("{from}/tpm/odd");
        for make_odd in [
            &(|p: &str| symlink("state", p).unwrap()) as &dyn Fn(&str),
            &|p| std::fs::create_dir(p).unwrap(),
            &|p| rustix::fs::mknodat(rustix::fs::CWD, p, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap(),
            &|p| std::fs::File::create(p).unwrap().set_len(MAX_FILE + 1).unwrap(),
        ] {
            make_odd(&odd);
            // (one that waits for a pipe's other end fails here)
            let (tx, rx) = std::sync::mpsc::channel();
            let (from, to) = (from.clone(), to.clone());
            std::thread::spawn(move || tx.send(copy(&from, &to)));
            assert!(rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap_err().contains("tpm/odd"));
            if std::fs::remove_file(&odd).is_err() {
                std::fs::remove_dir(&odd).unwrap();
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The firmware's message is a line of its own that names the CD drive, whatever the terminal's codes are before it; a log
    /// that cannot be read is told from one that says nothing.
    #[test]
    fn the_firmwares_message_is_told_apart() {
        let d = scratch("log");
        let log = format!("{d}/log");
        for (text, want) in [
            ("\x1b[2J\x1b[01;01HBdsDxe: starting Boot0002 \"UEFI QEMU DVD-ROM QM00005 \" from PciRoot(0x0)\r\n", true),
            ("BdsDxe: loading Boot0002 \"UEFI QEMU DVD-ROM QM00005 \" from PciRoot(0x0)\r\n", false),
            ("BdsDxe: starting Boot0003 \"UEFI QEMU HARDDISK QM00001 \"\r\nBdsDxe: loading Boot0002 \"UEFI QEMU DVD-ROM \"\r\n", false),
            ("BdsDxe: failed to load Boot0002 \"UEFI QEMU DVD-ROM QM00005 \": Not Found\r\n", false),
            ("", false),
        ] {
            std::fs::write(&log, text).unwrap();
            assert_eq!(cd_starts(&log).unwrap(), want, "{text}");
        }
        assert!(cd_starts(&format!("{d}/none")).is_err() && cd_starts(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The limits a start goes by, for whoever makes an engine: the firmware takes some seconds to start the CD, and the CD's
    /// loader asks for a key for about five.
    #[test]
    fn a_start_waits_30_s_for_the_cd_and_2_s_for_its_question() {
        let e = engine::Engine::new(std::sync::Arc::new(engine::Exec), std::sync::Arc::new(crate::events::Recorder::default()), "/x");
        assert_eq!((e.uefi.starts_cd, e.uefi.asks), (Duration::from_secs(30), Duration::from_secs(2)));
        assert_eq!(e.uefi.root, "/proc/1/root");
    }

    /// The folder that a guest sees is that of the process of its last run, of no other guest's.
    #[test]
    fn what_virtiofsd_shows_is_found_by_the_last_run() {
        let d = scratch("shows");
        let here = std::fs::metadata("/").unwrap();
        let write = |f: &str, pid: &str| std::fs::write(format!("{d}/{f}"), pid).unwrap();
        for f in ["9-limbo-lab-fs0-fs.pid", "11-limbo-lab2-fs0-fs.pid", "x-limbo-lab-fs0-fs.pid", "12-limbo-lab-swtpm.pid"] {
            write(f, "none");
        }
        assert!(shows(&d, "limbo-lab").is_err() && shows(&d, "limbo-none").is_err() && shows(&format!("{d}/none"), "limbo-lab").is_err());
        write("10-limbo-lab-fs0-fs.pid", &format!("{}\n", std::process::id()));
        assert_eq!(shows(&d, "limbo-lab").unwrap(), (here.dev(), here.ino()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Limbo's service sees no /home and a /tmp of its own: the folder of a console log is compared with the computer's.
    #[test]
    fn a_console_log_the_service_cannot_see_is_told_apart() {
        let d = scratch("hidden");
        for f in ["here", "computer"] {
            std::fs::create_dir_all(format!("{d}/{f}")).unwrap();
        }
        let log = format!("{d}/here/log");
        symlink(format!("{d}/here"), format!("{d}/link")).unwrap();
        // the same folder in both, whichever way the manifest names it; and none named
        for log in [&log, &format!("{d}/link/log"), ""] {
            assert_eq!(hidden(log, ""), None, "{log}");
        }
        // the service's own in its place, or none at the computer's
        let other = format!("{d}/computer");
        assert!(hidden(&log, &other).unwrap().contains("hidden from Limbo's service"));
        std::fs::create_dir_all(format!("{other}{d}/here")).unwrap();
        assert!(hidden(&log, &other).unwrap().contains("hidden from Limbo's service"));
        assert!(hidden(&format!("{d}/none/log"), "").unwrap().contains("doesn't exist"));
        // no file the firmware's messages can be read from
        std::fs::create_dir(&log).unwrap();
        assert_eq!(hidden(&log, ""), Some("that isn't a plain file"));
        // (an ordinary account may not look at the computer's own files, and is not held up for it)
        assert_eq!(hidden(&format!("{d}/here/another"), "/proc/1/root"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What is missing is told by package, once each.
    #[test]
    fn the_packages_are_named() {
        let pkgs = crate::cli::setup::packages(&NEEDS);
        assert_eq!(pkgs, ["edk2-ovmf", "swtpm"]);
    }
}
