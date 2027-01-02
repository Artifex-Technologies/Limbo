//! `limbo wine [options] [--] PROGRAM [ARGS]` (cmd/limbo/wine_cmd.go): a Windows program with Wine, on the desktop,
//! inside its prefix's bubblewrap sandbox (crate::wine). Limbo's `wine` on PATH runs `limbo wine --shim`. Same
//! arguments, output, errors, events, records and exit status as Go; rust/parity/cli-differential.py compares the two
//! binaries on a made-up host (fake bwrap, display and sound sockets, graphics nodes and accounts in a namespace).

use super::commands::{Fail, Io};
use super::flags::FlagSet;
use super::local::default_state_dir;
use crate::events::{self, Emitter};
use crate::pinned::{Fetched, Pinned};
use crate::wine::{self, profile, run::Run, Dirs, Flags};
use crate::{sys, virtio, Detail};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;

/// Wine's command names (the ones Wine installs as links to its loader, and wine64): started as one of them, through a
/// link to /usr/bin/limbo in /usr/lib/limbo/bin, limbo is Limbo's `wine` on PATH (LIM-25; until then a shell script,
/// packaging/wine/wine) and runs `limbo wine --shim -- [NAME] ARGS` (main.rs). The package links every one but wine64.
pub const SHIM_NAMES: [&str; 13] = [
    "wine",
    "wine64",
    "wineboot",
    "winecfg",
    "wineconsole",
    "winedbg",
    "winefile",
    "winemine",
    "winepath",
    "msiexec",
    "notepad",
    "regedit",
    "regsvr32",
];

/// The command line limbo runs when started under one of Wine's names: `wine` and `wine64` run what they are given,
/// another name runs that program (`winecfg ARGS` is `wine winecfg ARGS`); under any other name, the command line as given.
pub fn shim_args(args: Vec<String>) -> Vec<String> {
    let name = args.first().map(|a| a.rsplit('/').next().unwrap_or(a)).unwrap_or_default();
    if !SHIM_NAMES.contains(&name) {
        return args;
    }
    let mut v = vec![args[0].clone(), "wine".into(), "--shim".into(), "--".into()];
    if name != "wine" && name != "wine64" {
        v.push(name.to_string());
    }
    v.extend(args.into_iter().skip(1));
    v
}

const USAGE: &str = "usage: limbo wine [options] [--] PROGRAM [ARGS]   (runs Windows apps with Wine, in a sandbox)";

/// The command.
pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut environ = BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        match (k.to_str(), v.to_str()) {
            (Some(k), Some(v)) => {
                environ.insert(k.to_string(), v.to_string());
            }
            // a variable the command reads or hands to the sandbox cannot be carried as it is: refused (Go, removed
            // 2026-11-15, kept the bytes); any other is never read and never reaches the sandbox, so leaving it out
            // changes nothing
            (k, _) if k.is_some_and(reads) => {
                return Err(Fail::Msg(format!("wine: ${}, which limbo reads, isn't UTF-8", k.unwrap_or_default())));
            }
            _ => {}
        }
    }
    let cwd = match getwd() {
        Ok(Some(c)) => Ok(c),
        Ok(None) => return Err("wine: the path of the current folder isn't UTF-8. Run this from another folder".into()),
        Err(e) => Err(e),
    };
    wine_cmd(args, io, &environ, cwd)
}

/// The host variables `limbo wine` reads (the probe, the folders, the shim, the caller) or hands to the sandbox.
fn reads(k: &str) -> bool {
    const READ: [&str; 16] = [
        "USER",
        "HOME",
        "XDG_RUNTIME_DIR",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XAUTHORITY",
        "PULSE_SERVER",
        "PULSE_COOKIE",
        "WINEPREFIX",
        "LIMBO_STATE_DIR",
        "SUDO_USER",
        "SUDO_UID",
        "SUDO_GID",
        "PKEXEC_UID",
        "TMPDIR",
        "PWD",
    ];
    READ.contains(&k) || k.starts_with("XDG_") || crate::wine::sandbox::pass_env(k)
}

/// os.Getwd: $PWD when it names the working folder, else getcwd; Ok(None) when the answer is not UTF-8.
fn getwd() -> Result<Option<String>, String> {
    let pwd = std::env::var_os("PWD").unwrap_or_default();
    if pwd.as_encoded_bytes().first() == Some(&b'/') {
        let dot = std::fs::metadata(".").map_err(|e| sys::go_path_error("stat", ".", &e))?;
        if let Ok(d) = std::fs::metadata(&pwd) {
            if d.dev() == dot.dev() && d.ino() == dot.ino() {
                return Ok(pwd.to_str().map(String::from));
            }
        }
    }
    match std::env::current_dir() {
        Ok(p) => Ok(p.to_str().map(String::from)),
        Err(e) => Err(format!("getwd: {}", sys::go_err(&e))),
    }
}

fn wine_cmd(args: &[String], io: &mut Io, environ: &BTreeMap<String, String>, cwd: Result<String, String>) -> Result<(), Fail> {
    let mut fs = FlagSet::new("wine");
    fs.usage_header(USAGE);
    fs.string(
        "prefix",
        "",
        "the prefix ~/.local/share/limbo/wine/NAME, with its profile ~/.config/limbo/wine/NAME.json (default \"default\")",
    );
    fs.bool("network", false, "share your computer's network (default: no network at all)");
    fs.bool(
        "internet",
        false,
        "give the sandbox its own network through pasta: it reaches the internet, but not your computer's networks or local services",
    );
    fs.list("allow", "HOST[:PORT],... give the sandbox its own network through pasta that only reaches these (repeatable)");
    fs.list("share", "a folder (or file) the app can read, at the same path inside (repeatable)");
    fs.list("share-rw", "a folder (or file) the app can read and change (repeatable)");
    fs.list("env", "NAME=VALUE in the app's environment (repeatable)");
    fs.bool("no-gpu", false, "no graphics card (software rendering)");
    fs.bool("no-audio", false, "no sound");
    fs.bool("no-x11", false, "Wayland only (an X11 app can read the windows and keys of other X11 apps)");
    fs.bool("no-display", false, "no display (for console apps)");
    fs.bool("headless", false, "no display and no sound, for console apps in the background");
    fs.string(
        "windows",
        "",
        "the Windows version the prefix reports: win11, win10 (a new prefix's default), win81, win8, win7, vista, winxp64, winxp, win2k, win98",
    );
    fs.string("arch", "", "a new prefix's architecture: win64 (the default; it runs 32-bit apps too) or win32");
    fs.bool("trace", false, "record what the app does in Wine (processes, DLLs, network use, services) in the run's folder");
    fs.bool(
        "evidence",
        false,
        "record what the app changed in its prefix (files added, removed, or changed; registry keys and values) in the run's folder",
    );
    fs.bool(
        "dxvk",
        false,
        "use DXVK (Direct3D 8 to 11 through Vulkan) in the prefix, from the release that limbo wine-tools fetch downloads",
    );
    fs.bool(
        "vkd3d-proton",
        false,
        "use VKD3D-Proton (Direct3D 12 through Vulkan) in the prefix, from the release that limbo wine-tools fetch downloads",
    );
    fs.bool("dry-run", false, "print the sandbox and the steps; change nothing");
    fs.string("state-dir", &default_state_dir(io), "Limbo's state folder, with the event log and the run folders");
    fs.bool("shim", false, "for Limbo's wine command on PATH: the prefix comes from WINEPREFIX");
    let mut stderr = vec![];
    let r = fs.parse(args, &mut stderr);
    let _ = io.err.write_all(&stderr);
    let rest = r.map_err(Fail::Msg)?;
    let f = Flags {
        network: fs.is_true("network"),
        no_gpu: fs.is_true("no-gpu"),
        no_audio: fs.is_true("no-audio"),
        no_x11: fs.is_true("no-x11"),
        no_display: fs.is_true("no-display"),
        headless: fs.is_true("headless"),
        share: fs.strs("share"),
        share_rw: fs.strs("share-rw"),
        env: fs.strs("env"),
        windows: fs.str("windows"),
        arch: fs.str("arch"),
        trace: fs.is_true("trace"),
        evidence: fs.is_true("evidence"),
        internet: fs.is_true("internet"),
        allow: fs.strs("allow"),
        dxvk: fs.is_true("dxvk"),
        vkd3d_proton: fs.is_true("vkd3d-proton"),
    };
    let (dry, shim, state) = (fs.is_true("dry-run"), fs.is_true("shim"), fs.str("state-dir"));

    let h = wine::probe::probe(environ)?;
    let cwd = cwd?;
    let dirs = Dirs::default_dirs(io.env, &h.home, &state);
    let (via, parent) = if shim { ("path", parent_name()) } else { ("cli", vec![]) };

    // refusals before a run exists go to the log too
    let log_path = sys::join(&[&state, "events.jsonl"]);
    let mut log: Option<events::Logger> = None;
    let open_log = |log: &mut Option<events::Logger>| -> Result<(), String> {
        if log.is_some() || dry {
            return Ok(());
        }
        let l = events::Logger::open_go(&log_path).map_err(|e| format!("wine: couldn't open the event log, so nothing was run: {e}"))?;
        *log = Some(l);
        Ok(())
    };
    let log_err = |e: &std::io::Error| format!("write {log_path}: {}", sys::go_err(e));
    let refuse = |log: &mut Option<events::Logger>, guest: &str, err: String| -> Fail {
        if open_log(log).is_ok() {
            if let Some(l) = log.as_ref() {
                let mut d: Detail = crate::detail([("reason", &err), ("via", via)]);
                if !parent.is_empty() {
                    d.insert("parent".into(), crate::gotext::lossy(&parent));
                }
                let _ = l.emit(wine::run::WINE_REFUSED, guest, d);
            }
        }
        Fail::Msg(err)
    };

    let mut name = fs.str("prefix");
    if shim && !name.is_empty() {
        return Err("wine: --shim takes the prefix from WINEPREFIX, so leave out --prefix".into());
    } else if shim {
        let wp = environ_get(io, "WINEPREFIX");
        name = wine::shim_prefix(&wp, &dirs).map_err(|e| refuse(&mut log, "wine", e))?;
    } else if name.is_empty() {
        name = wine::DEFAULT_PREFIX.into();
    }
    wine::valid_name(&name)?;
    if !f.windows.is_empty() {
        wine::valid_windows(&f.windows)?;
    }
    if !f.arch.is_empty() {
        wine::valid_arch(&f.arch)?;
    }
    let mut profile_path = dirs.profile(&name);
    let (p, profile_sha) = profile::load_profile(&profile_path).map_err(|e| refuse(&mut log, &wine::guest(&name), e))?;
    if p.is_none() {
        profile_path.clear();
    }
    let o = wine::merge(&name, p.as_ref(), &f, &cwd, &h.home).map_err(|e| refuse(&mut log, &wine::guest(&name), e))?;
    let (program, prog_args) = if let Some((first, more)) = rest.split_first() {
        (first.clone(), more.to_vec())
    } else if let Some(p) = p.as_ref().filter(|p| !p.program.is_empty()) {
        (p.program.clone(), p.args.clone().unwrap_or_default())
    } else if shim {
        return Err("usage: wine PROGRAM [ARGS]   (this is Limbo's wine, which runs apps in Limbo's sandbox; see limbo wine --help)".into());
    } else {
        (String::new(), vec![])
    };

    let mut r = Run {
        options: o,
        host: h,
        dirs,
        program,
        args: prog_args,
        cwd,
        via: via.into(),
        parent: parent.clone(),
        profile: profile_path,
        profile_sha,
        log: None,
        stop_grace: std::time::Duration::ZERO,
        log_err: &log_err,
    };
    if dry {
        return r.dry_run(io.out).map_err(Fail::Msg);
    }
    open_log(&mut log)?;
    r.log = log.as_ref().map(|l| l as &dyn Emitter);
    let _ = io.out.flush();
    let (code, err) = r.run();
    if let Some(e) = err {
        return Err(Fail::Msg(e));
    }
    if code != 0 {
        return Err(Fail::Exit(code));
    }
    Ok(())
}

const TOOLS_USAGE: &str =
    "usage: limbo wine-tools fetch [dxvk] [vkd3d-proton]   (downloads the pinned DXVK and VKD3D-Proton releases for limbo wine --dxvk and --vkd3d-proton)";

/// The event of a fetch (LIM-9), in the person's own log.
pub const WINE_FETCH: &str = "wine.fetch";

/// `limbo wine-tools fetch [NAME...]` (LIM-9): the pinned DXVK and VKD3D-Proton archives (both when none is named) into
/// Limbo's folder in the person's cache, downloaded by curl as the person, outside every sandbox, and kept only when
/// their size and SHA-256 are the pinned ones. The only command of `limbo wine`'s that fetches anything; each fetch is
/// said on the terminal and logged (`wine.fetch`).
pub fn tools(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("wine-tools");
    fs.usage_header(TOOLS_USAGE);
    fs.string("state-dir", &default_state_dir(io), "Limbo's state folder, with the event log");
    let mut stderr = vec![];
    let r = fs.parse(args, &mut stderr);
    let _ = io.err.write_all(&stderr);
    let rest = r.map_err(Fail::Msg)?;
    let Some(("fetch", names)) = rest.split_first().map(|(a, b)| (a.as_str(), b)) else { return Err(TOOLS_USAGE.into()) };
    let mut rels: Vec<&wine::dx::Release> = vec![];
    for n in names {
        let rel = wine::dx::by_name(n).ok_or_else(|| format!("wine-tools: {} isn't dxvk or vkd3d-proton", crate::gotext::quote(n)))?;
        if !rels.iter().any(|r| r.name == rel.name) {
            rels.push(rel);
        }
    }
    if rels.is_empty() {
        rels = wine::dx::RELEASES.to_vec();
    }
    let rels: Vec<(&str, &Pinned)> = rels.iter().map(|r| (r.name, &r.pin)).collect();
    fetch("wine-tools", WINE_FETCH, &rels, &fs.str("state-dir"), io)
}

const VIRTIO_USAGE: &str =
    "usage: limbo virtio-win fetch   (downloads the pinned CD with VirtIO drivers for Windows, for limbo seed --virtio-win)";

/// The event of a fetch of the drivers (LIM-55), in the person's own log.
pub const VIRTIO_FETCH: &str = "virtio-win.fetch";

/// `limbo virtio-win fetch` (LIM-55): the pinned CD with the VirtIO drivers for Windows, as `limbo wine-tools fetch` fetches.
pub fn virtio_win(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("virtio-win");
    fs.usage_header(VIRTIO_USAGE);
    fs.string("state-dir", &default_state_dir(io), "Limbo's state folder, with the event log");
    let mut stderr = vec![];
    let r = fs.parse(args, &mut stderr);
    let _ = io.err.write_all(&stderr);
    if r.map_err(Fail::Msg)? != ["fetch"] {
        return Err(VIRTIO_USAGE.into());
    }
    fetch("virtio-win", VIRTIO_FETCH, &[("virtio-win", &virtio::VIRTIO_WIN)], &fs.str("state-dir"), io)?;
    let _ =
        writeln!(io.out, "To put its drivers on a Windows guest's seed CD: limbo seed --virtio-win THAT_FILE --iso SEED.iso MANIFEST DIR");
    Ok(())
}

/// Fetches pinned files into Limbo's folder in the person's cache, as the person, and logs each as `event`.
fn fetch(cmd: &str, event: &str, pins: &[(&str, &Pinned)], state: &str, io: &mut Io) -> Result<(), Fail> {
    if io.euid == 0 {
        return Err(Fail::Msg(format!("{cmd}: run this without sudo, so the files belong to you")));
    }
    let home = (io.env)("HOME");
    if !home.starts_with('/') || home == "/" {
        return Err(Fail::Msg(format!("{cmd}: you have no home folder ($HOME) to keep the files in")));
    }
    let store = wine::dx::store(&Dirs::default_dirs(io.env, &home, state));
    let log_path = sys::join(&[state, "events.jsonl"]);
    let log =
        events::Logger::open_go(&log_path).map_err(|e| format!("{cmd}: couldn't open the event log, so nothing was downloaded: {e}"))?;
    let mut failed = false;
    for (name, pin) in pins {
        let curl = pin.curl();
        let say = |url: &str, f: &std::fs::File| {
            eprintln!("limbo {cmd}: downloading {} from {url} ({} bytes)...", pin.label(), pin.size);
            curl(url, f)
        };
        let r = pin.fetch(&store, &say);
        let path = sys::join(&[&store, pin.file()]);
        let mut d: Detail =
            crate::detail([("name", name), ("version", pin.version), ("url", pin.url), ("sha256", pin.sha256), ("path", &path)]);
        match &r {
            Ok(how) => {
                let (what, result) =
                    if *how == Fetched::Present { ("already downloaded", "already_here") } else { ("downloaded", "fetched") };
                d.insert("result".into(), result.into());
                let _ = writeln!(io.out, "{}: {what}, and its SHA-256 {} is the pinned one: {path}", pin.label(), pin.sha256);
            }
            Err(e) => {
                d.insert("result".into(), "refused".into());
                d.insert("reason".into(), wine::record::clean(e.as_bytes(), 300));
                let _ = writeln!(io.err, "limbo {cmd}: {e}");
                failed = true;
            }
        }
        log.emit(event, "", d).map_err(|e| format!("write {log_path}: {}", sys::go_err(&e)))?;
    }
    if failed {
        return Err(Fail::Silent);
    }
    Ok(())
}

fn environ_get(io: &Io, k: &str) -> String {
    (io.env)(k)
}

/// parentName: the program that ran Limbo's wine command (its /proc comm), for the event log.
fn parent_name() -> Vec<u8> {
    let ppid = rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get());
    let Ok(b) = std::fs::read(format!("/proc/{ppid}/comm")) else { return vec![] };
    match std::str::from_utf8(&b) {
        Ok(s) => crate::gotext::trim_space(s).as_bytes().to_vec(),
        Err(_) => b.trim_ascii().to_vec(),
    }
}
