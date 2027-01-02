//! The Go CLI's commands that read a manifest and the files here (cmd/limbo/main.go, report_cmd.go): `limbo version |
//! validate | plan | address | report`, an unknown command (which Go reads as one taking a manifest), and no command. Same arguments,
//! output, errors and exit status as Go; rust/parity/cli-differential.py compares the two binaries.

use super::commands::{Fail, Io};
use super::flags::FlagSet;
use crate::gotext::quote;
use crate::manifest::{self, Manifest};
use crate::{launch, license, machine, policy, sys, virt};

pub const VERSION: &str = crate::api::VERSION;

/// limbo.service's state folder.
pub const DAEMON_STATE_DIR: &str = "/var/lib/limbo/state";

const USAGE: &str = "usage: limbo <validate|plan|seed|up|launch|down|address|export|screenshot|capture|version> <manifest> [args] | limbo new [DISTRIBUTION [NAME]] | limbo viewer [setup|remove] | limbo view [--internet] FILE | limbo harmless [--text] FILE | limbo serve | limbo quarantine ... | limbo report | limbo doctor | limbo setup | limbo passthrough ... | limbo forget NAME [--delete-disk] | limbo disks [remove FILE] | limbo analyze FILE | limbo settings|instance|license|exchange ... | limbo image list|verify | limbo wine [options] -- PROGRAM [ARGS] | limbo wine-tools fetch [dxvk] [vkd3d-proton] | limbo virtio-win fetch";

/// The commands main.go's `run` handled before its manifest flag set that main.rs and commands.rs run.
const OWN_SWITCH: [&str; 6] = ["serve", "quarantine", "settings", "instance", "license", "exchange"];

/// `limbo` with no command, `version`, `validate`, `plan`, `seed`, `address`, `report`, `analyze`, `image`, `doctor`, `setup`, `passthrough`, `wine`, `wine-tools` (LIM-9), `virtio-win` (LIM-55), `forget` (LIM-34), `disks` (LIM-71), `new` (LIM-72), `viewer` and `view` (LIM-73) and any command Go does not know; None
/// for the rest.
pub fn run(cmd: Option<&str>, args: &[String], io: &mut Io) -> Option<Result<(), Fail>> {
    let Some(cmd) = cmd else { return Some(Err(Fail::Msg(USAGE.into()))) };
    if cmd == "version" {
        let _ = writeln!(io.out, "{VERSION}");
        return Some(Ok(()));
    }
    if cmd == "report" {
        return Some(report(args, io));
    }
    if cmd == "analyze" {
        return Some(super::analyze::run(args, io));
    }
    if cmd == "image" {
        return Some(super::image::run(args, io));
    }
    if cmd == "doctor" {
        return Some(super::setup::doctor_cmd(args, io));
    }
    if cmd == "setup" {
        return Some(super::setup::setup_cmd(args, io));
    }
    if cmd == "passthrough" {
        return Some(super::passthrough::run(args, io));
    }
    if cmd == "forget" {
        return Some(super::forget::run(args, io));
    }
    if cmd == "new" {
        return Some(super::new::run(args, io));
    }
    if cmd == "view" {
        return Some(super::view::run(args, io));
    }
    if cmd == "harmless" {
        return Some(super::harmless::run(args, io));
    }
    if cmd == "viewer" {
        return Some(super::viewer::run(args, io));
    }
    if cmd == "disks" {
        return Some(super::disks::run(args, io));
    }
    if cmd == "wine" {
        return Some(super::wine::run(args, io));
    }
    if cmd == "wine-tools" {
        return Some(super::wine::tools(args, io));
    }
    if cmd == "virtio-win" {
        return Some(super::wine::virtio_win(args, io));
    }
    if cmd == "net" {
        return Some(super::net::run(args, io));
    }
    if OWN_SWITCH.contains(&cmd) {
        return None;
    }
    Some(manifest_cmd(cmd, args, io))
}

/// defaultStateDir: $LIMBO_STATE_DIR, the daemon's folder for root, else ~/.local/state/limbo ("limbo-state" with no
/// $HOME).
pub fn default_state_dir(io: &Io) -> String {
    let d = (io.env)("LIMBO_STATE_DIR");
    if !d.is_empty() {
        return d;
    }
    if io.euid == 0 {
        return DAEMON_STATE_DIR.into();
    }
    let home = (io.env)("HOME");
    if home.is_empty() {
        return "limbo-state".into();
    }
    sys::join(&[&home, ".local", "state", "limbo"])
}

/// checkRootStateDir: as root, only the daemon's state folder unless --i-know.
pub fn check_root_state_dir(io: &Io, state: &str, i_know: bool) -> Result<(), Fail> {
    if io.euid != 0 || i_know || sys::clean(state) == DAEMON_STATE_DIR {
        return Ok(());
    }
    Err(Fail::Msg(format!(
        "can't use the state folder {state} with sudo: the service's is {DAEMON_STATE_DIR}, which has the quarantine holds and \
         what Heimdall reads. To use yours anyway, add --i-know"
    )))
}

/// The flags every manifest command shares (main.go's `run`).
pub struct Opts {
    pub state: String,
    pub iso: String,
    pub i_know: bool,
    pub seconds: i64,
    pub check: bool,
    pub identity: String,
    pub virtio_win: super::seed::VirtioWin,
    pub pos: Vec<String>,
}

fn parse(cmd: &str, args: &[String], io: &mut Io) -> Result<Opts, Fail> {
    let name: &'static str = Box::leak(cmd.to_string().into_boxed_str());
    let mut fs = FlagSet::new(name);
    fs.string("state-dir", &default_state_dir(io), "folder for the event log and the generated definitions");
    fs.string("iso", "", "seed: also build the seed CD at this path: cloud-init for Linux, the answer file for Windows (needs xorriso)");
    fs.bool("i-know", false, "with sudo, allow a state folder other than the service's");
    fs.int("seconds", 120, "capture: how long to record (at most 3600)");
    fs.bool("check", false, "launch: run every check (hold, address, pinned key, ssh, the app and waypipe in the guest, waypipe and a display here) without opening a window");
    fs.string("identity", "", "launch: the ssh private key to use (default: your ssh defaults)");
    fs.string(
        "virtio-win",
        "",
        "seed: also put the VirtIO drivers for Windows on the seed CD, from this virtio-win CD (limbo virtio-win fetch)",
    );
    fs.string("virtio-win-sha256", "", "seed: that CD's SHA-256, if it isn't the CD that limbo virtio-win fetch downloads");
    let mut stderr = vec![];
    let r = fs.parse(args, &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    Ok(Opts {
        state: fs.str("state-dir"),
        iso: fs.str("iso"),
        i_know: fs.is_true("i-know"),
        seconds: fs.num("seconds"),
        check: fs.is_true("check"),
        identity: fs.str("identity"),
        virtio_win: super::seed::VirtioWin { cd: fs.str("virtio-win"), sha256: fs.str("virtio-win-sha256") },
        pos,
    })
}

fn unknown(cmd: &str) -> Fail {
    Fail::Msg(format!("unknown command {}. To see all commands, run: limbo", quote(cmd)))
}

fn manifest_cmd(cmd: &str, args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut o = parse(cmd, args, io)?;
    // a guest of `limbo new` by its name
    if cmd == "launch" && io.euid != 0 {
        if let Some((manifest, identity)) = o.pos.first().and_then(|n| super::new::by_name(n, io)) {
            o.pos[0] = manifest;
            if o.identity.is_empty() {
                o.identity = identity;
            }
        }
    }
    if o.pos.is_empty() {
        let more = match cmd {
            "seed" => " FOLDER",
            "capture" | "export" | "screenshot" => " FILE",
            "launch" => "|NAME",
            "validate" | "plan" | "up" | "down" | "address" => "",
            _ => return Err(unknown(cmd)),
        };
        return Err(Fail::Msg(format!("{cmd}: no manifest given. Usage: limbo {cmd} MANIFEST{more}")));
    }
    let m = manifest::load(&o.pos[0])?;
    match cmd {
        "validate" => {
            let _ = writeln!(io.out, "{}: ok ({} guest, network {})", m.name, m.os, m.network.mode);
            Ok(())
        }
        "plan" => plan(&m, &o.state, &machine::Host::default(), io),
        "seed" => {
            if o.pos.len() != 2 {
                return Err(Fail::Msg("seed: this needs a manifest and a folder to write to. Usage: limbo seed MANIFEST FOLDER".into()));
            }
            super::seed::seed(&m, &o.pos[1], &o.iso, &o.virtio_win, io)
        }
        "address" => {
            let ip = guest_address(&m, &o.state)?;
            let _ = writeln!(io.out, "{ip}");
            Ok(())
        }
        "capture" => {
            if o.pos.len() != 2 {
                return Err("capture: this needs a manifest and a file to write to. Usage: limbo capture MANIFEST FILE".into());
            }
            if io.euid != 0 {
                return Err("capture: this needs an administrator (it records USB traffic). Run it with sudo".into());
            }
            super::capture::capture(&m, &o.pos[1], o.seconds, io)
        }
        "export" | "screenshot" => {
            if o.pos.len() != 2 {
                return Err(Fail::Msg(format!("{cmd}: this needs a manifest and a file to write to. Usage: limbo {cmd} MANIFEST FILE")));
            }
            check_root_state_dir(io, &o.state, o.i_know)?;
            if io.euid != 0 {
                return Err(Fail::Msg(format!(
                    "{cmd}: this needs an administrator (it reads the guest's disk or screen). Run it with sudo"
                )));
            }
            if cmd == "export" {
                return super::act::export(&m, &o.state, &o.pos[1], io);
            }
            super::act::screenshot(&m, &o.pos[1], io)
        }
        "up" | "down" | "launch" => {
            check_root_state_dir(io, &o.state, o.i_know)?;
            super::act::act(cmd, m, &o.state, o.check, &o.identity, io)
        }
        _ => Err(unknown(cmd)),
    }
}

/// guestAddress: the guest's IPv4 address from the subnet recorded at up (the state folder's record, then the
/// daemon's).
pub fn guest_address(m: &Manifest, state: &str) -> Result<String, String> {
    for dir in [state, DAEMON_STATE_DIR] {
        let s = virt::Subnets { path: sys::join(&[dir, "subnets.json"]), in_use: None };
        if let Some(x) = s.lookup(&m.name) {
            let mut cp = m.clone();
            cp.subnet = x;
            return Ok(virt::ip4(virt::addr(&cp).guest));
        }
    }
    Err(format!("guest {} isn't running (no subnet is recorded for it)", quote(&m.name)))
}

/// plan: everything `up` would apply, changing nothing.
fn plan(m: &Manifest, state: &str, host: &machine::Host, io: &mut Io) -> Result<(), Fail> {
    if let Err(e) = license::check(m) {
        let _ = writeln!(io.out, "# GATE: {e}");
    }
    let disk = sys::join(&[state, &virt::disk_name(m)]);
    let installs = match machine::fits(state, m, host, false) {
        Ok(installs) => installs,
        Err(e) => {
            let _ = writeln!(io.out, "# GATE: {e}");
            false
        }
    };
    let net = virt::network_xml(m);
    let dom = virt::domain_xml(&machine::with_port(m, &disk, installs), &disk)?;
    let rules = policy::nft(m)?;
    let launch_line = match launch::build(m, "<known_hosts holding the pinned key>") {
        Ok(c) => c.args.join(" "),
        Err(e) => format!("not possible: {e}"),
    };
    let _ = writeln!(io.out, "# addresses are placeholders: each guest's subnet is given and recorded at up (limbo address MANIFEST)");
    let _ = write!(io.out, "# libvirt network\n{net}\n# libvirt domain\n{dom}\n# nftables\n{rules}\n# launch\n{launch_line}\n");
    Ok(())
}

// ---- report (cmd/limbo/report_cmd.go) ----

fn report(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("report");
    fs.string("state-dir", &default_state_dir(io), "folder that has events.jsonl and quarantine/");
    fs.string("guest", "", "only this guest");
    fs.string("since", "", "only this period: a duration like 24h or 7d, or a date like 2026-10-01");
    fs.string("out", "", "write to this file instead of standard output");
    fs.bool("plain", false, "show the timeline in plain words, one sentence for each event");
    let mut stderr = vec![];
    let r = super::flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    r.map_err(Fail::Msg)?;
    let (state, since, out) = (fs.str("state-dir"), fs.str("since"), fs.str("out"));
    let now = crate::gotime::Time::now().utc();
    let mut inp = crate::report::Input {
        events: vec![],
        skipped: 0,
        records: vec![],
        guest: fs.str("guest"),
        since: Default::default(),
        now,
        words: fs.is_true("plain"),
    };
    if !since.is_empty() {
        inp.since = parse_since(&since, now)?;
    }
    let (evs, skipped, err) = crate::events::read(&sys::join(&[&state, "events.jsonl"]));
    if let Some(e) = err {
        if !e.not_exist {
            return Err(Fail::Msg(e.msg));
        }
    }
    inp.events = evs;
    inp.skipped = skipped;
    let store = crate::quarantine::Store::open(&sys::join(&[&state, "quarantine"]))?;
    inp.records = store.list();
    let doc = crate::report::render(&inp);
    if out.is_empty() {
        let _ = io.out.write_all(doc.as_bytes());
        return Ok(());
    }
    sys::write_file(&out, doc.as_bytes(), 0o644).map_err(|e| Fail::Msg(sys::go_path_error("open", &out, &e)))
}

/// parseSince: "36h", "7d" or a calendar date.
pub fn parse_since(s: &str, now: crate::gotime::Time) -> Result<crate::gotime::Time, String> {
    let n = s.len();
    if n > 1 && s.ends_with('d') {
        if let Some(days) = sscanf_int(&s[..n - 1]) {
            if days > 0 {
                // Go: now.Add(-time.Duration(days) * 24 * time.Hour), int64 arithmetic that wraps
                return Ok(now.add(days.wrapping_neg().wrapping_mul(86_400_000_000_000)));
            }
        }
    }
    if let Some(d) = crate::gotime::parse_duration(s) {
        if d > 0 {
            return Ok(now.add(-d));
        }
    }
    if let Some(t) = crate::gotime::parse_date(s) {
        return Ok(t);
    }
    Err("--since must be a duration (24h, 7d) or a date (2026-10-01)".into())
}

/// fmt's isSpace (the scanner's own table).
fn fmt_space(c: char) -> bool {
    matches!(c as u32, 0x09..=0x0d | 0x20 | 0x85 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000)
}

/// `fmt.Sscanf(s, "%d", &n)`: spaces skipped (a newline is an error), an optional sign, at least one digit, within
/// int64; anything after the number is left unread.
fn sscanf_int(s: &str) -> Option<i64> {
    scan_int(s).map(|(n, _)| n)
}

/// fmt's scanInt for %d into an int: the number and how many bytes of `s` it took (spaces before it included).
pub fn scan_int(s: &str) -> Option<(i64, usize)> {
    let mut rest = s;
    loop {
        let c = rest.chars().next()?;
        if c == '\r' && rest[1..].starts_with('\n') {
            rest = &rest[1..];
            continue;
        }
        if c == '\n' {
            return None;
        }
        if !fmt_space(c) {
            break;
        }
        rest = &rest[c.len_utf8()..];
    }
    let skipped = s.len() - rest.len();
    let b = rest.as_bytes();
    let sign = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let digits = b[sign..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    rest[..sign + digits].parse().ok().map(|n| (n, skipped + sign + digits))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LIM-54: `limbo plan` prints the serial port that the start which installs Windows has, and what would be refused.
    #[test]
    fn a_plan_shows_the_installing_start_and_its_refusals() {
        let d = std::env::temp_dir().join(format!("limbo-plan-{}", std::process::id())).to_str().unwrap().to_string();
        std::fs::create_dir_all(&d).unwrap();
        // an empty qcow2 of 64 GiB: the header, and a first table that names nothing
        let mut image = [0u8; 1 << 17];
        image[..4].copy_from_slice(b"QFI\xfb");
        (image[7], image[23], image[27]) = (3, 16, 16);
        (image[39], image[45]) = (128, 1);
        std::fs::write(format!("{d}/new.qcow2"), image).unwrap();
        let plan = |more: &str, ready: fn() -> Result<(), String>| {
            let doc = format!(
                r#"{{"name":"win","os":"windows","image":{{"path":"{d}/new.qcow2","sha256":"{}"}},"access":{{"user":"a"}},"app":{{"name":"a","exec":"a"}}{more}}}"#,
                "0".repeat(64)
            );
            let (mut out, mut err) = (vec![], vec![]);
            let mut io = Io {
                env: &|_| String::new(),
                euid: 1000,
                stdin: &mut std::io::empty(),
                stdin_is_char_device: false,
                out: &mut out,
                err: &mut err,
            };
            let host = machine::Host { ready, ..Default::default() };
            super::plan(&manifest::parse(doc.as_bytes()).unwrap(), &format!("{d}/state"), &host, &mut io).unwrap();
            String::from_utf8(out).unwrap()
        };
        let port = format!("<source path=\"{d}/state/win.disk.qcow2.machine/firmware.log\"></source>");
        let new = plan(r#","machine":"uefi-tpm""#, || Ok(()));
        // (the one gate is Windows' own: no ISO and no license here)
        assert!(new.contains(&port) && new.matches("# GATE: ").count() == 1, "{new}");
        let small = plan(r#","machine":"uefi-tpm","cpus":1"#, || Ok(()));
        assert!(small.contains("# GATE: Windows Setup stops on a machine below") && !small.contains(&port), "{small}");
        let missing = plan(r#","machine":"uefi-tpm""#, || Err("no TPM here".into()));
        assert!(missing.contains("# GATE: no TPM here: "), "{missing}");
        let old = plan("", || Err("not asked".into()));
        assert!(!old.contains("<serial") && old.matches("# GATE: ").count() == 1, "{old}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
