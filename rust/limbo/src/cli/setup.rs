//! `limbo doctor` and `limbo setup` (cmd/limbo/setup.go, internal/deps), line for line: what is installed and what is
//! missing, and the root-only setup that installs it (pacman), makes the groups and enables libvirt (systemctl). Same
//! output, errors and programs run as Go; rust/parity/cli-differential.py compares the two binaries with fake programs
//! on PATH and the profile folder in a mount namespace of its own.

use super::commands::{trim_space, Fail, Io};
use super::flags::{parse_interspersed, FlagSet};
use super::goexec;
use crate::events::Recorder;
use crate::hostfw::{self, foreign};
use crate::image::Proofs;
use crate::viewer::{self, Viewer};
use crate::{engine, machine, runs, sys};
use std::sync::Arc;

/// deps.Required: (command, package, purpose).
pub const REQUIRED: [(&str, &str, &str); 7] = [
    ("virsh", "libvirt", "defines, starts, and stops guests"),
    ("qemu-img", "qemu-base", "creates the guests' disks"),
    ("qemu-system-x86_64", "qemu-base", "the hypervisor (KVM)"),
    ("dnsmasq", "dnsmasq", "DHCP and DNS on each guest's private network"),
    ("nft", "nftables", "each guest's firewall"),
    ("ssh", "openssh", "validation runs reach the guest over ssh"),
    ("xorriso", "libisoburn", "builds the cloud-init seed disk"),
];

const LIBVIRT_SOCKETS: [&str; 5] =
    ["virtlogd.socket", "virtqemud.socket", "virtnetworkd.socket", "virtstoraged.socket", "virtnodedevd.socket"];
const WINE_SHIM: &str = "/usr/lib/limbo/bin/wine";

/// Whether `wine` on PATH, followed to the file it ends at (`real`), is Limbo's: limbo itself, which started as wine is
/// the shim (LIM-25: /usr/lib/limbo/bin/wine is a link to /usr/bin/limbo), or the shell shim an older package installed.
fn is_limbos_wine(real: &str, limbo: Option<&str>) -> bool {
    real == WINE_SHIM || limbo == Some(real)
}

/// deps.Missing: the required commands not on PATH.
pub fn missing() -> Vec<(&'static str, &'static str, &'static str)> {
    REQUIRED.iter().copied().filter(|(c, _, _)| goexec::look_path(c).is_err()).collect()
}

/// Where distributions have the parts of QEMU that are packages of their own.
const PARTS: [&str; 3] = ["/usr/lib/qemu/", "/usr/lib64/qemu/", "/usr/lib/x86_64-linux-gnu/qemu/"];

/// What only some guests need on the host, as [`REQUIRED`]: Debian's (`limbo new`, `limbo viewer`), and the windows of any of them.
/// Libvirt gives every such screen SPICE's sound part, muted or not, and QEMU crashes without it.
const SOME_NEED: [(&str, &str, &str); 4] = [
    ("ui-spice-core.so", "qemu-ui-spice-core", SCREEN),
    ("audio-spice.so", "qemu-audio-spice", SCREEN),
    ("waypipe", "waypipe", "shows a Linux guest's windows on your desktop"),
    ("cryptsetup", "cryptsetup", "encrypts the disks of throwaway guests, so nothing on them can be read afterward"),
];
const SCREEN: &str = "the screen of a guest that has one, such as Debian or Windows";

/// What of [`SOME_NEED`] is not here.
pub fn some_missing() -> Vec<(&'static str, &'static str, &'static str)> {
    let here = |c: &str| match c.ends_with(".so") {
        true => PARTS.iter().any(|p| exists(&format!("{p}{c}"))),
        false => goexec::look_path(c).is_ok(),
    };
    SOME_NEED.into_iter().filter(|(c, ..)| !here(c)).collect()
}

/// What of it a guest with a screen needs.
pub fn screen_missing() -> Vec<(&'static str, &'static str, &'static str)> {
    some_missing().into_iter().filter(|m| m.2 == SCREEN).collect()
}

/// deps.Packages: the packages of the missing commands, once each, sorted.
pub fn packages(missing: &[(&str, &str, &str)]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for (_, p, _) in missing {
        if !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    out.sort();
    out
}

/// What `limbo setup` installs of what is missing: what every guest needs, what some do, and what a new Windows guest does.
fn to_install(every: &[(&str, &str, &str)], some: &[(&str, &str, &str)], windows: &[(&str, &str, &str)]) -> Vec<String> {
    packages(&[every, some, windows].concat())
}

fn exists(p: &str) -> bool {
    std::fs::metadata(p).is_ok()
}

fn has_group(name: &str) -> bool {
    goexec::run("getent", &["group".to_string(), name.to_string()]).is_ok()
}

/// fmt's %-20s: padded with spaces to 20 characters.
fn pad20(s: &str) -> String {
    let n = s.chars().count();
    format!("{s}{}", " ".repeat(20usize.saturating_sub(n)))
}

/// What realSetupEnv's skippedProfiles finds: the validation profiles that exist but are not offered. `images`: also those whose base
/// image is wrong, which only reading it whole can say where no proof of it is recorded.
fn skipped_profiles(images: bool) -> Vec<runs::Skipped> {
    let ev: Arc<Recorder> = Arc::new(Recorder::default()); // Go's Manager here has no event log
    let eng = Arc::new(engine::Engine::new(Arc::new(engine::Exec), ev.clone(), ""));
    let mut m = runs::Manager::new(runs::DEFAULT_PROFILE_DIR, "", eng, Arc::new(runs::Ssh), ev);
    m.images = Arc::new(Proofs::new(&sys::join(&[super::local::DAEMON_STATE_DIR, crate::image::PROOFS_FILE]), 0));
    m.read_images = images;
    m.skipped_all()
}

/// The lines for a firewall of this computer that keeps guests from getting an address (LIM-76) or from getting out (LIM-78); none
/// when there is no such.
fn firewall_lines(root: bool) -> String {
    let ufw = hostfw::ufw_active();
    // without nft no guest starts, which is said above; ufw is opened for each guest
    if goexec::look_path("nft").is_err() || (ufw && !root) {
        return String::new();
    }
    let note = |text: &str| optional_line(false, "", &format!("{} {text}", pad20("host firewall")));
    if !root {
        return note("not checked: only an administrator can read its rules (sudo limbo doctor)");
    }
    let args = ["-j", "-t", "list", "ruleset"].map(String::from);
    let (out, r) = goexec::output("nft", &args);
    let conf = std::fs::read_to_string("/etc/libvirt/network.conf").unwrap_or_default();
    let way_out = foreign::way_out();
    let host = foreign::Host { ufw, by_iptables: foreign::libvirt_by_iptables(&conf), way_out: way_out.as_deref() };
    match r.and_then(|()| foreign::blocks(&out, host)) {
        Ok(found) => found.iter().map(|b| note(&blocked(b))).collect(),
        Err(e) => note(&format!("couldn't read its rules: nft {}: {e}", args.join(" "))),
    }
}

/// The line for a computer whose guests' firewall tables anybody can take away (LIM-77): its kernel or its nft is too old.
fn lasting_line(root: bool) -> String {
    if !root || goexec::look_path("nft").is_err() {
        return String::new();
    }
    // (a trial: nothing is loaded)
    let trial = ["-c", "add table inet limbo_doctor { flags persist; }"].map(String::from);
    match engine::Runner::run(&engine::Exec, &engine::Ctx::background(), "", "nft", &trial) {
        Err(e) if crate::tables::not_known(&e.text) => optional_line(
            false,
            "",
            &format!(
                "{} can be removed by other software, for example with nft flush ruleset. Limbo loads it again right away. Linux 6.9 with a newer nft prevents it (docs/HOST-FIREWALL.md)",
                pad20("guests' firewall")
            ),
        ),
        _ => String::new(),
    }
}

fn blocked(b: &foreign::Block) -> String {
    let (does, but) = match b.unsure {
        true => ("seems to keep", " (Limbo can't read all of its rules)"),
        false => ("keeps", ""),
    };
    // a chain for bridges sees the frames of a guest's tap
    let guest = if b.chain.starts_with("bridge ") { "vl-*" } else { "lb-*" };
    let (what, todo) = match b.need {
        foreign::Need::Address => ("getting an address", format!("allow UDP 67 and 53 in from {guest}")),
        foreign::Need::Answer => ("getting an address", format!("allow UDP 68 out to {guest}")),
        foreign::Need::Internet => ("reaching the internet", format!("allow forwarded traffic from {guest} and the replies to it")),
    };
    let chain = crate::wine::record::clean(b.chain.as_bytes(), 200);
    format!("{chain} {does} guests from {what}{but}: {todo} (docs/HOST-FIREWALL.md)")
}

/// The lines for the validation profiles: those not offered, and those whose base image was not read (LIM-59).
/// `root`: this is root, who has the recorded checks.
fn profile_lines(found: &[runs::Skipped], root: bool) -> String {
    let (unread, skipped): (Vec<_>, Vec<_>) = found.iter().partition(|s| s.code == runs::CODE_IMAGE_UNREAD);
    let mut out = String::new();
    if !skipped.is_empty() {
        out += "\nValidation profiles that exist but aren't offered:\n";
    }
    for s in skipped {
        let name = if s.name.is_empty() { "(unnamed file)" } else { s.name.as_str() };
        out += &format!("  SKIPPED  {} {}: {}. {}\n", pad20(name), s.code, s.reason, s.remedy);
    }
    if !unread.is_empty() {
        out += "\nValidation profiles whose base image wasn't checked:\n";
        for s in unread {
            out += &format!("  NOTE     {} {}\n", pad20(&s.name), s.reason);
        }
        out += "  To check them, which can take a few minutes: limbo doctor --images\n";
        if !root {
            out += "  An administrator can see the checks that were recorded when guests started: sudo limbo doctor\n";
        }
    }
    out
}

/// The lines for what only a new Windows guest needs (LIM-54), a package each: a note with what is not found, never a failure,
/// because Linux guests need none of it.
fn windows_lines(missing: &[(&str, &str, &str)]) -> String {
    optional_lines(&machine::NEEDS, missing, "Linux guests don't need it")
}

/// A line a package of `needs`; `others` says who can do without.
fn optional_lines(needs: &[(&str, &str, &str)], missing: &[(&str, &str, &str)], others: &str) -> String {
    let line = |(_, p, purpose): (&str, &str, &str)| {
        let not: Vec<&str> = missing.iter().filter(|m| m.1 == p).map(|m| m.0).collect();
        let what = format!("{} {purpose}", pad20(p));
        let note = format!("{what}: not found: {} (sudo limbo setup installs the package; {others})", not.join(", "));
        optional_line(not.is_empty(), &what, &note)
    };
    let mut needs = needs.to_vec();
    needs.dedup_by_key(|n| n.1);
    needs.into_iter().map(line).collect()
}

/// The image that `limbo view` opens files in, which each computer makes for itself.
fn viewer_line(file: &str) -> String {
    let what = format!("{} opens files you don't trust, each in its own throwaway guest (limbo view)", pad20("viewer-image"));
    let note = match Viewer::load(file) {
        Ok(Some(v)) => {
            return optional_line(
                std::path::Path::new(&v.image.path).exists(),
                &what,
                &format!("{what}: {} is missing (to make it again: limbo viewer setup)", v.image.path),
            )
        }
        Ok(None) => format!("{what}: not set up yet (limbo viewer setup)"),
        Err(e) => format!("{what}: {e}"),
    };
    optional_line(false, &what, &note)
}

/// One line of an optional section: ok, or a note, never a failure.
fn optional_line(good: bool, ok: &str, note: &str) -> String {
    if good {
        format!("  ok       {ok}\n")
    } else {
        format!("  NOTE     {note}\n")
    }
}

/// The lines for LIM-13's networks of the sandbox's own: `limbo wine --internet` and `--allow` refuse to run without
/// /usr/bin/pasta or /usr/bin/nft. A note, never a failure: the default network (none) and host need neither.
fn wine_net_lines(has_pasta: bool, has_nft: bool) -> String {
    optional_line(
        has_pasta,
        "pasta (passt; the sandbox's own network for --internet and --allow)",
        "pasta (passt) isn't installed: limbo wine --internet and --allow won't run without it (sudo pacman -S passt)",
    ) + &optional_line(
        has_nft,
        "nft (filters that network)",
        "nft isn't installed: limbo wine --internet and --allow won't run without it (sudo pacman -S nftables)",
    )
}

fn doctor_wine(io: &mut Io) {
    let _ = writeln!(io.out, "\nWine backend (limbo wine; optional):");
    let line = |io: &mut Io, good: bool, ok: &str, note: &str| {
        let _ = io.out.write_all(optional_line(good, ok, note).as_bytes());
    };
    line(
        io,
        exists("/usr/bin/bwrap"),
        "bubblewrap (the sandbox that limbo wine runs apps in)",
        "bubblewrap isn't installed: limbo wine won't run without it (sudo pacman -S bubblewrap)",
    );
    let net = wine_net_lines(exists(crate::wine::net::PASTA_PATH), exists(crate::wine::net::NFT_PATH));
    let _ = io.out.write_all(net.as_bytes());
    let has_wine = exists("/usr/bin/wine");
    line(io, has_wine, "wine", "Wine isn't installed (sudo pacman -S wine, or wine-staging)");
    if !has_wine {
        return;
    }
    match goexec::look_path("wine") {
        Ok(p) => {
            let real = std::fs::canonicalize(&p).map(|r| r.to_string_lossy().into_owned()).unwrap_or_else(|_| p.clone());
            let limbo = std::fs::canonicalize("/usr/bin/limbo").ok().map(|r| r.to_string_lossy().into_owned());
            if is_limbos_wine(&real, limbo.as_deref()) {
                line(io, true, &format!("`wine` on PATH is Limbo's ({p}): apps that run wine are sandboxed"), "");
            } else {
                line(
                    io,
                    false,
                    "",
                    &format!("`wine` on PATH is {p}: apps that run wine bypass Limbo. To send them through Limbo: sudo ln -s {WINE_SHIM} /usr/local/bin/wine"),
                );
            }
        }
        Err(_) => line(io, false, "", "no `wine` on PATH"),
    }
}

/// doctor: what is and is not ready; whether Limbo can run guests here. Changes nothing. `images`: base images without a recorded
/// check are read whole.
pub fn doctor(io: &mut Io, images: bool) -> bool {
    let mut ok = true;
    let _ = writeln!(io.out, "Runtime dependencies:");
    let miss = missing();
    for (c, p, purpose) in REQUIRED {
        if miss.iter().any(|m| m.0 == c) {
            let _ = writeln!(io.out, "  MISSING  {} {purpose} (package {p})", pad20(c));
            ok = false;
        } else {
            let _ = writeln!(io.out, "  ok       {} {purpose}", pad20(c));
        }
    }
    let (some, windows) = (some_missing(), machine::missing());
    let lines = optional_lines(&SOME_NEED, &some, "other guests don't need it") + &windows_lines(&windows) + &viewer_line(viewer::FILE);
    let _ = io.out.write_all(lines.as_bytes());
    let _ = writeln!(io.out, "\nSystem:");
    let mut check = |io: &mut Io, good: bool, okm: &str, bad: &str| {
        if good {
            let _ = writeln!(io.out, "  ok       {okm}");
        } else {
            let _ = writeln!(io.out, "  MISSING  {bad}");
            ok = false;
        }
    };
    check(
        io,
        exists("/dev/kvm"),
        "/dev/kvm (hardware virtualization is available)",
        "/dev/kvm: no hardware virtualization (turn on VT-x/AMD-V in your firmware settings, or nested virtualization if this is a VM)",
    );
    let groups = has_group("limbo-heimdall") && has_group("limbo-agent") && has_group("limbo-users");
    check(
        io,
        groups,
        "groups limbo-heimdall, limbo-agent, and limbo-users exist",
        "groups limbo-heimdall / limbo-agent / limbo-users: run `sudo limbo setup` (or install the package so sysusers creates them)",
    );
    let _ = io.out.write_all(firewall_lines(io.euid == 0).as_bytes());
    let _ = io.out.write_all(lasting_line(io.euid == 0).as_bytes());
    let _ = io.out.write_all(profile_lines(&skipped_profiles(images), io.euid == 0).as_bytes());
    doctor_wine(io);
    if !miss.is_empty() {
        let _ = writeln!(io.out, "\nFix: sudo limbo setup   (installs: {})", to_install(&miss, &some, &windows).join(" "));
    }
    ok
}

pub fn doctor_cmd(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("doctor");
    fs.bool("images", false, "also check the base images that have no recorded check, which can take a few minutes");
    let mut stderr = vec![];
    let r = parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    r.map_err(Fail::Msg)?;
    if !doctor(io, fs.is_true("images")) {
        return Err(Fail::Msg("doctor: Limbo can't run guests on your computer yet".into()));
    }
    Ok(())
}

/// env.run: the program with this process's stdin, stdout and stderr (what it prints is the person's to see).
fn run_visible(io: &mut Io, name: &str, args: &[String]) -> Result<(), String> {
    let _ = io.out.flush();
    goexec::run_inherit(name, args, |_| {})
}

/// env.confirm: the prompt, then one line of stdin starting with y or Y.
fn confirm(io: &mut Io, prompt: &str) -> bool {
    let _ = write!(io.out, "{prompt} [y/N] ");
    let _ = io.out.flush();
    // bufio.Reader.ReadString('\n') over stdin: one read of up to 4096 bytes at a time until a newline or the end
    let mut line = vec![];
    let mut buf = [0u8; 4096];
    loop {
        match io.stdin.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(i) = buf[..n].iter().position(|&c| c == b'\n') {
                    line.extend_from_slice(&buf[..=i]);
                    break;
                }
                line.extend_from_slice(&buf[..n]);
            }
        }
    }
    let t = crate::gotext::to_lower(&crate::gotext::lossy(trim_space(&line)));
    t.starts_with('y')
}

pub fn setup_cmd(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("setup");
    fs.bool("yes", false, "don't ask for confirmation");
    fs.bool("upgrade", false, "update the whole system (pacman -Syu) before installing; needed when the package database is out of date");
    fs.bool("enable-service", false, "also turn on limbo.service (the control API)");
    let mut stderr = vec![];
    let r = parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    r.map_err(Fail::Msg)?;
    let (yes, upgrade, service) = (fs.is_true("yes"), fs.is_true("upgrade"), fs.is_true("enable-service"));
    if io.euid != 0 {
        return Err(Fail::Msg(
            "setup: this needs an administrator (it installs packages and turns on services). Run: sudo limbo setup".into(),
        ));
    }
    let pkgs = to_install(&missing(), &some_missing(), &machine::missing());
    let _ = writeln!(io.out, "Limbo setup will:");
    if !pkgs.is_empty() {
        let verb = if upgrade { "pacman -Syu --needed  (a FULL system update, then these)" } else { "pacman -S --needed" };
        let _ = writeln!(io.out, "  - install: {}   [{verb}]", pkgs.join(" "));
    } else {
        let _ = writeln!(io.out, "  - install nothing: everything Limbo needs is already installed");
    }
    let _ = writeln!(io.out, "  - turn on libvirt's services ({})", LIBVIRT_SOCKETS.join(", "));
    let _ = writeln!(io.out, "  - create the limbo-heimdall, limbo-agent, and limbo-users groups");
    if service {
        let _ = writeln!(io.out, "  - turn on limbo.service (the control API)");
    }
    let _ = writeln!(io.out);
    if !yes && !confirm(io, "Continue?") {
        return Err(Fail::Msg("setup: canceled. Nothing was changed".into()));
    }
    let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };
    if !pkgs.is_empty() {
        if goexec::look_path("pacman").is_err() {
            return Err(Fail::Msg(format!(
                "setup: your system doesn't have pacman. Install these with your package manager, then run `limbo doctor`: {}",
                pkgs.join(" ")
            )));
        }
        let mut a = if upgrade { s(&["-Syu", "--needed", "--noconfirm"]) } else { s(&["-S", "--needed", "--noconfirm"]) };
        a.extend(pkgs.iter().cloned());
        if let Err(e) = run_visible(io, "pacman", &a) {
            return Err(Fail::Msg(format!(
                "setup: pacman failed: {e}\n\nIf it says a package wasn't found or a dependency conflicts, your package database is probably out of date.\n\
                 Update the system first (sudo pacman -Syu) and run `sudo limbo setup` again,\nor run `sudo limbo setup --upgrade` to do both now."
            )));
        }
    }
    if exists("/usr/lib/sysusers.d/limbo.conf") {
        run_visible(io, "systemd-sysusers", &s(&["/usr/lib/sysusers.d/limbo.conf"]))
            .map_err(|e| Fail::Msg(format!("setup: couldn't create the groups: {e}")))?;
    } else {
        for g in ["limbo-heimdall", "limbo-agent", "limbo-users"] {
            if has_group(g) {
                continue;
            }
            run_visible(io, "groupadd", &s(&["--system", g]))
                .map_err(|e| Fail::Msg(format!("setup: couldn't create the group {g}: {e}")))?;
        }
    }
    let mut a = s(&["enable", "--now"]);
    a.extend(s(&LIBVIRT_SOCKETS));
    run_visible(io, "systemctl", &a).map_err(|e| Fail::Msg(format!("setup: couldn't turn on libvirt: {e}")))?;
    if service {
        run_visible(io, "systemctl", &s(&["enable", "--now", "limbo.service"]))
            .map_err(|e| Fail::Msg(format!("setup: couldn't turn on limbo.service: {e}")))?;
    }
    let _ = writeln!(io.out, "\nSetup finished. Checking:");
    if !doctor(io, false) {
        return Err(Fail::Msg("setup: finished, but `limbo doctor` still reports problems (above)".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LIM-25: `wine` on PATH that ends at limbo (through /usr/lib/limbo/bin/wine, now a link) is Limbo's; so is an older
    /// package's shell shim; Wine's own loader is not.
    #[test]
    fn wine_on_path_that_ends_at_limbo_is_limbos() {
        let limbo = Some("/usr/bin/limbo");
        assert!(is_limbos_wine("/usr/bin/limbo", limbo));
        assert!(is_limbos_wine(WINE_SHIM, limbo));
        assert!(!is_limbos_wine("/usr/bin/wine", limbo));
        assert!(!is_limbos_wine("/usr/bin/limbo", None));
    }

    /// LIM-54: the UEFI firmware and the TPM of a new Windows guest, a line a package.
    #[test]
    fn doctor_reports_what_a_new_windows_guest_needs() {
        let (firmware, tpm) =
            ("edk2-ovmf            the UEFI firmware of a new Windows guest", "swtpm                the TPM 2.0 of a new Windows guest");
        assert_eq!(windows_lines(&[]), format!("  ok       {firmware}\n  ok       {tpm}\n"));
        // (the files by name: the package may be here and have them elsewhere)
        let not = |files: &str| format!("not found: {files} (sudo limbo setup installs the package; Linux guests don't need it)");
        let ovmf = format!("{}, {}", machine::OVMF_CODE, machine::OVMF_VARS);
        assert_eq!(
            windows_lines(&machine::NEEDS),
            format!("  NOTE     {firmware}: {}\n  NOTE     {tpm}: {}\n", not(&ovmf), not("swtpm, swtpm_setup"))
        );
        assert_eq!(windows_lines(&machine::NEEDS[3..]), format!("  ok       {firmware}\n  NOTE     {tpm}: {}\n", not("swtpm_setup")));
        // and setup installs it, each package once, with what every guest needs or alone
        assert_eq!(to_install(&REQUIRED[..1], &SOME_NEED[..1], &machine::NEEDS), ["edk2-ovmf", "libvirt", "qemu-ui-spice-core", "swtpm"]);
        assert_eq!(to_install(&[], &[], &machine::NEEDS[3..]), ["swtpm"]);
        assert!(to_install(&[], &[], &[]).is_empty());
        let some = optional_lines(&SOME_NEED, &SOME_NEED[2..3], "other guests don't need it");
        assert!(some.contains("  ok       qemu-ui-spice-core   the screen") && some.contains("  NOTE     waypipe "), "{some}");
        assert!(some.contains("not found: waypipe (sudo limbo setup installs the package; other guests don't need it)"), "{some}");
    }

    /// LIM-73: the image for files of strangers is made by the person, so its absence is said and is nothing wrong.
    #[test]
    fn doctor_says_whether_files_can_be_opened_in_a_guest() {
        let file =
            std::env::temp_dir().join(format!("limbo-viewer-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
        let what = "viewer-image         opens files you don't trust, each in its own throwaway guest (limbo view)";
        assert_eq!(viewer_line(&file), format!("  NOTE     {what}: not set up yet (limbo viewer setup)\n"));
        let word = |image: &str| {
            format!(r#"{{"format":1,"types":[],"image":{{"path":"{image}","sha256":"0"}},"made":"2026-12-30","base":"Debian"}}"#)
        };
        std::fs::write(&file, word(&file)).unwrap();
        assert_eq!(viewer_line(&file), format!("  ok       {what}\n"));
        std::fs::write(&file, word("/nowhere/x.qcow2")).unwrap();
        assert!(viewer_line(&file).contains("NOTE") && viewer_line(&file).contains("/nowhere/x.qcow2 is missing"));
        std::fs::remove_file(&file).unwrap();
    }

    /// LIM-76, LIM-78
    #[test]
    fn doctor_names_a_firewall_that_keeps_guests_back() {
        let line = |chain: &str, need, unsure| blocked(&foreign::Block { chain: chain.into(), need, unsure });
        let (address, internet) = (foreign::Need::Address, foreign::Need::Internet);
        assert_eq!(
            line("inet a\u{1b} input", address, false),
            "inet a? input keeps guests from getting an address: allow UDP 67 and 53 in from lb-* (docs/HOST-FIREWALL.md)"
        );
        assert_eq!(
            line("ip filter FORWARD", internet, true),
            "ip filter FORWARD seems to keep guests from reaching the internet (Limbo can't read all of its rules): \
             allow forwarded traffic from lb-* and the replies to it (docs/HOST-FIREWALL.md)"
        );
        assert!(line("inet t out", foreign::Need::Answer, false).contains("getting an address: allow UDP 68 out to lb-* ("));
        assert!(line("bridge b i", internet, false).contains("forwarded traffic from vl-*"));
    }

    /// LIM-59: a base image that nobody read is named, with how to have it checked, apart from the profiles that are not offered.
    #[test]
    fn doctor_names_the_images_it_did_not_check() {
        let sk = |name: &str, code: &str, reason: &str, remedy: &str| runs::Skipped {
            name: name.into(),
            code: code.into(),
            reason: reason.into(),
            remedy: remedy.into(),
        };
        let broken = sk("", "profile_invalid", "the profile file could not be read", "fix it");
        let unread = sk("fedora", runs::CODE_IMAGE_UNREAD, "/images/fedora.qcow2", "");
        assert_eq!(profile_lines(&[], false), "");
        let skipped = "\nValidation profiles that exist but aren't offered:\n  SKIPPED  (unnamed file)       profile_invalid: the profile \
                       file could not be read. fix it\n";
        assert_eq!(profile_lines(std::slice::from_ref(&broken), false), skipped);
        let both = format!(
            "{skipped}\nValidation profiles whose base image wasn't checked:\n  NOTE     fedora               /images/fedora.qcow2\n  \
             To check them, which can take a few minutes: limbo doctor --images\n"
        );
        let found = [unread, broken];
        assert_eq!(profile_lines(&found, true), both);
        assert_eq!(
            profile_lines(&found, false),
            both + "  An administrator can see the checks that were recorded when guests started: sudo limbo doctor\n"
        );
    }

    /// LIM-13: pasta and nft, each found or not, as an ok line or a note (doctor's result does not depend on them).
    #[test]
    fn doctor_reports_pasta_and_nft_for_the_finer_networks() {
        assert_eq!(
            wine_net_lines(true, true),
            "  ok       pasta (passt; the sandbox's own network for --internet and --allow)\n  \
             ok       nft (filters that network)\n"
        );
        assert_eq!(
            wine_net_lines(false, false),
            "  NOTE     pasta (passt) isn't installed: limbo wine --internet and --allow won't run without it \
             (sudo pacman -S passt)\n  NOTE     nft isn't installed: limbo wine --internet and --allow won't run \
             without it (sudo pacman -S nftables)\n"
        );
        assert_eq!(
            wine_net_lines(true, false),
            "  ok       pasta (passt; the sandbox's own network for --internet and --allow)\n  NOTE     nft isn't \
             installed: limbo wine --internet and --allow won't run without it (sudo pacman -S nftables)\n"
        );
        assert_eq!(
            wine_net_lines(false, true),
            "  NOTE     pasta (passt) isn't installed: limbo wine --internet and --allow won't run without it \
             (sudo pacman -S passt)\n  ok       nft (filters that network)\n"
        );
    }
}
