//! `limbo instance open NAME` and `limbo instance shortcut NAME` (LIM-45): a guest with a screen opened in a window with
//! one click from the desktop's app list, as a Remote Desktop window opens a Windows computer. `open` starts the guest
//! when it is not running (with the desktop's own password window when Limbo asks for the password) and attaches
//! virt-viewer to its screen; closing the window leaves the guest running. `shortcut` writes the app list's entry for
//! the person who asks, no root. The decisions are pure functions here, tested below; commands.rs does the requests
//! and the two programs are started by the thin functions at the end.

use crate::gojson::{self, Value};
use crate::gotext::quote;
use std::process::{Command, Stdio};

/// What `open` reads from the instance's view (GET /v1/instances/NAME).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Guest {
    pub name: String,
    pub kind: String,
    pub os: String,
    pub running: bool,
    pub display: bool,
    /// the hold's record id when the guest is held, else None
    pub hold: Option<String>,
    /// its windows' color (empty from a Limbo without them)
    pub color: String,
}

/// Reads the members `open` needs; a view that is not a JSON object is an error.
pub fn read_view(raw: &[u8]) -> Result<Guest, String> {
    let Value::Object(m) = gojson::parse(raw).map_err(|e| e.0)? else {
        return Err("the answer about the instance isn't a JSON object".into());
    };
    let get = |k: &str| m.iter().rev().find(|(key, _)| key == k).map(|(_, v)| v);
    let s = |k: &str| match get(k) {
        Some(Value::String(v)) => v.clone(),
        _ => String::new(),
    };
    let b = |k: &str| matches!(get(k), Some(Value::Bool(true)));
    let hold = match get("hold") {
        None | Some(Value::Null) => None,
        Some(Value::Object(h)) => Some(
            h.iter()
                .rev()
                .find_map(|(k, v)| match (k.as_str(), v) {
                    ("id", Value::String(id)) => Some(id.clone()),
                    _ => None,
                })
                .unwrap_or_default(),
        ),
        // anything else in "hold" is not "not held": refuse rather than open a guest that may be held
        Some(_) => Some(String::new()),
    };
    Ok(Guest { name: s("name"), kind: s("kind"), os: s("os"), running: b("running"), display: b("display"), hold, color: s("color") })
}

/// What `open` does with a guest.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// its manifest gives it no screen: nothing to open
    NoScreen,
    /// held in quarantine (the record id): only a person releases it, never this command
    Held(String),
    /// not running, and not a registered instance (a run or a hand-started guest): nothing this command may start
    NotStartable,
    /// a registered instance that is not running: start it, then attach
    Start,
    /// running: attach
    Attach,
}

/// The decision, in order: no screen, held, then running or not.
pub fn step(g: &Guest) -> Step {
    if !g.display {
        Step::NoScreen
    } else if let Some(id) = &g.hold {
        Step::Held(id.clone())
    } else if g.running {
        Step::Attach
    } else if g.kind == "instance" {
        Step::Start
    } else {
        Step::NotStartable
    }
}

/// The one-line refusal for the steps that open nothing.
pub fn refusal(name: &str, s: &Step) -> Option<String> {
    let q = quote(name);
    match s {
        Step::NoScreen => Some(format!(
            "{q} has no screen to open. Set \"display\": true in its manifest, then run: sudo limbo instance remove {name}; \
             sudo limbo instance add MANIFEST (its disk stays)"
        )),
        Step::Held(id) if id.is_empty() => {
            Some(format!("{q} is held in quarantine. To see why: sudo limbo quarantine list, then sudo limbo quarantine show ID"))
        }
        Step::Held(id) => Some(format!("{q} is held in quarantine. To see why: sudo limbo quarantine show {id}")),
        Step::NotStartable => Some(format!("{q} isn't running, and only registered instances can be started this way")),
        Step::Start | Step::Attach => None,
    }
}

/// The error code of a refusal's body (`{"code": ...}`), or "".
pub fn code(raw: &[u8]) -> String {
    match gojson::parse(raw) {
        Ok(Value::Object(m)) => m
            .iter()
            .rev()
            .find_map(|(k, v)| match (k.as_str(), v) {
                ("code", Value::String(c)) => Some(c.clone()),
                _ => None,
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// The name in the app list: Windows for a Windows guest, else the instance's name.
pub fn default_label(name: &str, os: &str) -> String {
    if os == "windows" {
        "Windows".into()
    } else {
        name.into()
    }
}

/// virt-viewer on the guest's screen through libvirt (`--attach`: the SPICE screen has no listener, virt.rs), waiting
/// for the guest to come up. The domain is virt::domain_name's; the window's title names it (virt-viewer has no option for that:
/// `--title` is remote-viewer's, and virt-viewer ends over it).
pub fn viewer_args(name: &str) -> Vec<String> {
    vec!["--connect".into(), "qemu:///system".into(), "--attach".into(), "--wait".into(), format!("limbo-{name}")]
}

/// The label as one line of a desktop entry: control characters (a newline would start a key of its own) become spaces,
/// a backslash is escaped (the entry's string escapes), and the ends are trimmed.
fn entry_text(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// The app list's entry for the instance (freedesktop Desktop Entry). `name` must be a valid instance name; the label is
/// cleaned to one line and must not be empty.
pub fn desktop_entry(name: &str, os: &str, label: &str) -> Result<String, String> {
    if !crate::manifest::name_ok(name) {
        return Err(format!("{} isn't a valid instance name", quote(name)));
    }
    let label = entry_text(label);
    if label.is_empty() {
        return Err("shortcut: --label is empty".into());
    }
    let keywords = if os == "windows" { "windows;virtual machine;vm;limbo;guest;" } else { "virtual machine;vm;limbo;guest;" };
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName={label}\nComment={label} in a Limbo guest\nExec=env LIMBO_NOTIFY=1 limbo instance open {name}\n\
         Icon=computer\nTerminal=false\nCategories=System;Emulator;\nKeywords={keywords}\n"
    ))
}

/// Where the entry goes: $XDG_DATA_HOME/applications (an absolute value only, as the XDG spec says), else
/// ~/.local/share/applications.
pub fn shortcut_dir(env: &dyn Fn(&str) -> String) -> Result<String, String> {
    let data = env("XDG_DATA_HOME");
    if data.starts_with('/') {
        return Ok(crate::sys::join(&[&crate::sys::clean(&data), "applications"]));
    }
    let home = env("HOME");
    if !home.starts_with('/') {
        return Err("shortcut: $HOME isn't set, so there's no app list to add it to".into());
    }
    Ok(crate::sys::join(&[&home, ".local", "share", "applications"]))
}

pub fn shortcut_path(dir: &str, name: &str) -> String {
    crate::sys::join(&[dir, &format!("limbo-{name}.desktop")])
}

/// Writes the entry (a new file renamed over the old one, so the app list never reads half of it).
pub fn write_shortcut(path: &str, text: &str) -> Result<(), String> {
    let dir = std::path::Path::new(path).parent().map(|p| p.to_path_buf()).unwrap_or_default();
    std::fs::create_dir_all(&dir).map_err(|e| format!("shortcut: {}: {}", dir.display(), crate::sys::go_err(&e)))?;
    let tmp = format!("{path}.tmp");
    crate::sys::write_file(&tmp, text.as_bytes(), 0o644).map_err(|e| format!("shortcut: {tmp}: {}", crate::sys::go_err(&e)))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("shortcut: {path}: {}", crate::sys::go_err(&e))
    })
}

/// Deletes the entry; true when there was one.
pub fn remove_shortcut(path: &str) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("shortcut: {path}: {}", crate::sys::go_err(&e))),
    }
}

// ---- the two programs ----

/// `pkexec limbo instance start NAME`: the start as root through the desktop's own password window, when Limbo asks
/// for the password. This binary's own path, so the start is the same limbo's.
pub fn start_with_password(name: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("open: couldn't find limbo's own path: {e}"))?;
    let st = Command::new("pkexec").arg(exe).args(["instance", "start", name]).stdin(Stdio::null()).stdout(Stdio::null()).status();
    match st {
        Ok(s) if s.success() => Ok(()),
        // pkexec's own: 126 the password window was closed or the action not allowed, 127 the password was wrong
        Ok(s) if matches!(s.code(), Some(126) | Some(127)) => Err(format!("couldn't start {}: no password was entered", quote(name))),
        Ok(s) => Err(format!("couldn't start {} (limbo instance start: {s})", quote(name))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("couldn't ask for your password, because pkexec isn't installed (sudo pacman -S polkit)".into())
        }
        Err(e) => Err(format!("pkexec: {e}")),
    }
}

/// virt-viewer on the guest's screen until its window is closed; the guest keeps running.
pub fn view(name: &str, socket: Option<&crate::wine::wayland::Context>) -> Result<(), String> {
    let mut viewer = Command::new("virt-viewer");
    crate::marks::on_socket(&mut viewer, socket);
    match viewer.args(viewer_args(name)).stdin(Stdio::null()).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("virt-viewer: {s}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("virt-viewer, which shows the guest's screen, isn't installed (sudo pacman -S virt-viewer)".into())
        }
        Err(e) => Err(format!("virt-viewer: {e}")),
    }
}

/// A desktop notification (`limbo instance open` started from the app list, where no terminal shows its refusals). Best
/// effort: without notify-send the message is only on stderr, as from a terminal.
pub fn notify(summary: &str, body: &str) {
    let body = plain(body);
    let _ = Command::new("notify-send")
        .args(["--app-name=Limbo", "--icon=computer", "--", summary, &body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A notification's text may have markup, links too, and what is told can come from a stranger's file name or from within a guest.
fn plain(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strangers_words_are_no_markup_in_a_notification() {
        assert_eq!(plain("\"<a href='x'>A & B</a>\" is not a file"), "\"&lt;a href='x'&gt;A &amp; B&lt;/a&gt;\" is not a file");
    }

    fn g(display: bool, hold: Option<&str>, running: bool, kind: &str) -> Guest {
        Guest {
            name: "win11".into(),
            kind: kind.into(),
            os: "windows".into(),
            running,
            display,
            hold: hold.map(String::from),
            color: String::new(),
        }
    }

    #[test]
    fn the_view_is_read() {
        let raw = br#"{"name":"win11","kind":"instance","os":"windows","state":"held","running":false,"disposable":false,
            "display":true,"hold":{"id":"q-1a2b3c4d","status":"open","level":"isolate","by":"heimdall","since":"T"}}"#;
        assert_eq!(read_view(raw).unwrap(), g(true, Some("q-1a2b3c4d"), false, "instance"));
        let raw = br#"{"name":"lab","kind":"instance","os":"linux","running":true,"hold":null}"#;
        let v = read_view(raw).unwrap();
        assert!(v.running && !v.display && v.hold.is_none() && v.os == "linux");
        // a hold that is not an object or null still counts as held
        assert_eq!(read_view(br#"{"display":true,"hold":"x"}"#).unwrap().hold, Some(String::new()));
        assert!(read_view(b"[]").is_err() && read_view(b"oops").is_err());
    }

    #[test]
    fn the_decision() {
        // no screen wins over everything, then the hold, then running
        assert_eq!(step(&g(false, Some("q-1"), true, "instance")), Step::NoScreen);
        assert_eq!(step(&g(false, None, false, "instance")), Step::NoScreen);
        assert_eq!(step(&g(true, Some("q-1"), true, "instance")), Step::Held("q-1".into()));
        assert_eq!(step(&g(true, Some("q-1"), false, "instance")), Step::Held("q-1".into()));
        assert_eq!(step(&g(true, None, true, "instance")), Step::Attach);
        assert_eq!(step(&g(true, None, true, "run")), Step::Attach);
        assert_eq!(step(&g(true, None, false, "instance")), Step::Start);
        assert_eq!(step(&g(true, None, false, "manual")), Step::NotStartable);
        assert_eq!(step(&g(true, None, false, "run")), Step::NotStartable);
    }

    #[test]
    fn the_refusals() {
        let no = refusal("win11", &Step::NoScreen).unwrap();
        assert!(no.contains(r#""display": true"#) && no.contains("sudo limbo instance add"), "{no}");
        let held = refusal("win11", &Step::Held("q-1a2b3c4d".into())).unwrap();
        assert_eq!(held, r#""win11" is held in quarantine. To see why: sudo limbo quarantine show q-1a2b3c4d"#);
        assert!(refusal("win11", &Step::Held(String::new())).unwrap().contains("sudo limbo quarantine list"));
        assert!(refusal("x", &Step::NotStartable).is_some());
        assert_eq!(refusal("x", &Step::Start), None);
        assert_eq!(refusal("x", &Step::Attach), None);
        for s in [Step::NoScreen, Step::Held("q-1".into()), Step::NotStartable] {
            assert!(!refusal("win11", &s).unwrap().contains('\n'));
        }
    }

    #[test]
    fn the_refusal_code() {
        let raw = br#"{"code":"password_required","error":"Limbo changes need the password on this computer","message":"m","remedy":"r"}"#;
        assert_eq!(code(raw), "password_required");
        assert_eq!(code(br#"{"error":"x"}"#), "");
        assert_eq!(code(b"server returned 500"), "");
    }

    #[test]
    fn the_viewer_command() {
        // (every option here is in `virt-viewer --help` of 11.0)
        assert_eq!(viewer_args("win11"), ["--connect", "qemu:///system", "--attach", "--wait", "limbo-win11"]);
        // the domain is the one virt.rs names
        let m = crate::manifest::Manifest { name: "win11".into(), ..Default::default() };
        assert_eq!(viewer_args("win11")[4], crate::virt::domain_name(&m));
    }

    #[test]
    fn the_labels() {
        assert_eq!(default_label("win11", "windows"), "Windows");
        assert_eq!(default_label("lab", "linux"), "lab");
    }

    #[test]
    fn the_desktop_entry() {
        assert_eq!(
            desktop_entry("win11", "windows", "Windows").unwrap(),
            "[Desktop Entry]\nType=Application\nName=Windows\nComment=Windows in a Limbo guest\nExec=env LIMBO_NOTIFY=1 limbo instance open win11\n\
             Icon=computer\nTerminal=false\nCategories=System;Emulator;\nKeywords=windows;virtual machine;vm;limbo;guest;\n"
        );
        let lab = desktop_entry("lab", "linux", "lab").unwrap();
        assert!(lab.contains("\nKeywords=virtual machine;vm;limbo;guest;\n") && !lab.contains("windows"), "{lab}");
        // a label never adds a line, a key or an escape of its own
        let e = desktop_entry("win11", "windows", "Work\nExec=rm -rf ~\r\\n\t ").unwrap();
        assert!(e.contains("\nName=Work Exec=rm -rf ~ \\\\n\n"), "{e}");
        assert_eq!(e.lines().filter(|l| l.starts_with("Exec=")).count(), 1);
        assert_eq!(e.lines().count(), 9);
        assert!(desktop_entry("win11", "windows", " \n ").is_err());
        assert!(desktop_entry("../x", "windows", "x").is_err());
        assert!(desktop_entry("Win", "windows", "x").is_err());
    }

    #[test]
    fn where_the_shortcut_goes() {
        let env = |data: &'static str, home: &'static str| {
            move |k: &str| match k {
                "XDG_DATA_HOME" => data.to_string(),
                "HOME" => home.to_string(),
                _ => String::new(),
            }
        };
        assert_eq!(shortcut_dir(&env("/d/data/", "/h")).unwrap(), "/d/data/applications");
        // a relative XDG_DATA_HOME is ignored
        assert_eq!(shortcut_dir(&env("rel", "/h")).unwrap(), "/h/.local/share/applications");
        assert_eq!(shortcut_dir(&env("", "/h")).unwrap(), "/h/.local/share/applications");
        assert!(shortcut_dir(&env("", "")).is_err());
        assert_eq!(shortcut_path("/h/.local/share/applications", "win11"), "/h/.local/share/applications/limbo-win11.desktop");
    }

    #[test]
    fn writing_and_removing_the_shortcut() {
        let dir = std::env::temp_dir().join(format!("limbo-shortcut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let apps = dir.join("share").join("applications");
        let path = shortcut_path(apps.to_str().unwrap(), "win11");
        let text = desktop_entry("win11", "windows", "Windows").unwrap();
        write_shortcut(&path, &text).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        // written again over the old one, and no temporary file left
        write_shortcut(&path, "x\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "x\n");
        assert_eq!(std::fs::read_dir(&apps).unwrap().count(), 1);
        assert_eq!(remove_shortcut(&path), Ok(true));
        assert_eq!(remove_shortcut(&path), Ok(false));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
