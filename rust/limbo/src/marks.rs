//! How the desktop tells a guest's windows from this computer's own (LIM-74): each guest has a colour, and the program that shows its
//! windows here (waypipe, virt-viewer) is started on a Wayland socket of its own, which limbo asks the compositor for and which says
//! whose windows come through it (wp_security_context_v1, wine/wayland.rs). Yggdrasil's compositor draws a frame in that colour and
//! the guest's name on everything from there (its docs/CONTRACTS.md, "A guest's windows"). Nothing in the guest has a part in it.
//! Such a socket also keeps screen capture, the list of windows and the like from the program behind it.
//!
//! A desktop that cannot do this shows the window as before, and limbo says so.

use crate::wine::wayland::{self, Context, Outcome};
use std::path::Path;
use std::process::Command;

/// The colours a guest can have: the words the compositor knows.
pub const COLORS: [&str; 8] = ["blue", "teal", "green", "yellow", "orange", "red", "pink", "purple"];
/// What `limbo instance set --color` takes to go back to the colour that goes by the name.
pub const AUTO: &str = "auto";

/// The guest's colour: the one that was chosen, else one that goes by its name, the same each time.
pub fn color(name: &str, chosen: &str) -> &'static str {
    if let Some(c) = COLORS.iter().find(|c| **c == chosen) {
        return c;
    }
    // FNV-1a, its bits mixed once more: names of one length that differ in a letter would share a few colours
    let h = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    let h = (h ^ (h >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    COLORS[((h >> 32) % COLORS.len() as u64) as usize]
}

/// The app id that says whose socket it is. `throwaway`: nothing is to come out of the guest or go into it by the clipboard or a drag,
/// which waypipe passes on and cannot be told to leave: the compositor gives such a socket neither (LIM-73).
pub fn app_id(name: &str, color: &str, throwaway: bool) -> String {
    format!("guest/{name}/{color}{}", if throwaway { "/throwaway" } else { "" })
}

/// The compositor's socket, as Wayland programs find it.
fn compositor(env: &dyn Fn(&str) -> String) -> Option<String> {
    let (display, runtime) = (env("WAYLAND_DISPLAY"), env("XDG_RUNTIME_DIR"));
    if display.starts_with('/') {
        return Some(display);
    }
    (!display.is_empty() && runtime.starts_with('/')).then(|| format!("{runtime}/{display}"))
}

/// The socket for a guest's windows, open while it lives; None where the desktop has none to give, and then the sentence to say, if any.
pub fn socket(name: &str, color: &str, throwaway: bool, env: &dyn Fn(&str) -> String) -> (Option<Context>, Option<String>) {
    // (no Wayland session: the program itself says that it has no display, or uses X11)
    let Some(from) = compositor(env) else { return (None, None) };
    let runtime = env("XDG_RUNTIME_DIR");
    if !runtime.starts_with('/') {
        return (None, None);
    }
    let id = format!("{name}-{}", std::process::id());
    let dir = Path::new(&runtime).join("limbo-guests").join(&id);
    // (one of a limbo that was killed, whose number this one has now)
    let _ = std::fs::remove_file(dir.join("wayland-0"));
    let _ = std::fs::remove_dir(&dir);
    let unmarked = |why: &str| format!("limbo: {why}, so nothing marks {name}'s windows as a guest's");
    match wayland::make(Path::new(&from), &dir, &app_id(name, color, throwaway), &id) {
        Outcome::Made(c) => (Some(c), None),
        Outcome::NoManager => (None, Some(unmarked("your desktop has no Wayland security contexts"))),
        Outcome::Unreachable(why) if why.starts_with("connect:") => (None, None),
        Outcome::Unreachable(why) => (None, Some(unmarked(&format!("couldn't get a Wayland security context ({why})")))),
    }
}

/// What the compositor offers on a throwaway guest's socket, and on no other, when it keeps the clipboard, the primary selection and
/// every drag from it (Yggdrasil's docs/CONTRACTS.md).
const CLOSED: &str = "yggdrasil_closed_selection_v1";

/// Whether nothing goes between that socket's programs and the rest of the desktop; else the reason why it cannot be used.
pub fn closed(socket: &Context) -> Result<(), String> {
    match wayland::globals(&socket.socket) {
        Ok(all) if all.iter().any(|g| g == CLOSED) => Ok(()),
        Ok(_) => Err("your desktop doesn't keep the guest's window away from your clipboard, as an up-to-date Yggdrasil does".into()),
        Err(e) => Err(format!("your desktop isn't responding on the window's own socket ({e})")),
    }
}

/// Starts `c` on that socket and on nothing else: with X11 at hand a toolkit could show its windows there, where nothing marks them.
pub fn on_socket(c: &mut Command, socket: Option<&Context>) {
    if let Some(s) = socket {
        c.env("WAYLAND_DISPLAY", &s.socket).env("GDK_BACKEND", "wayland").env_remove("DISPLAY").env_remove("WAYLAND_SOCKET");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_has_the_color_that_was_chosen_or_always_the_same() {
        assert_eq!(color("lab", "red"), "red");
        for chosen in ["", AUTO, "plaid", "Red"] {
            assert_eq!(color("lab", chosen), color("lab", ""), "{chosen}");
        }
        // every colour is some name's
        let some: std::collections::HashSet<&str> = (0..200).map(|i| color(&format!("guest-{i}"), "")).collect();
        assert_eq!(some.len(), COLORS.len(), "{some:?}");
        // told once and kept: a guest does not change its colour with a new limbo
        assert_eq!([color("lab", ""), color("win11", ""), color("arch", "")], ["pink", "blue", "red"]);
    }

    #[test]
    fn a_throwaway_guest_is_told_apart() {
        assert_eq!([app_id("lab", "red", false), app_id("lab", "red", true)], ["guest/lab/red", "guest/lab/red/throwaway"]);
    }

    #[test]
    fn the_compositor_is_found_as_wayland_programs_find_it() {
        let at = |display: &'static str, runtime: &'static str| {
            compositor(&move |k: &str| match k {
                "WAYLAND_DISPLAY" => display.to_string(),
                "XDG_RUNTIME_DIR" => runtime.to_string(),
                _ => String::new(),
            })
        };
        assert_eq!(at("wayland-1", "/run/user/1000").as_deref(), Some("/run/user/1000/wayland-1"));
        assert_eq!(at("/tmp/w", "").as_deref(), Some("/tmp/w"));
        assert_eq!((at("", "/run/user/1000"), at("wayland-1", "")), (None, None));
    }

    #[test]
    fn a_program_on_the_socket_has_no_other_display() {
        let socket = wayland::testing_context("/run/user/1/limbo-guests/lab-1/wayland-0");
        let mut c = Command::new("true");
        on_socket(&mut c, None);
        assert_eq!(c.get_envs().count(), 0, "without a socket everything is as it was");
        on_socket(&mut c, Some(&socket));
        let env: Vec<(String, Option<String>)> =
            c.get_envs().map(|(k, v)| (k.to_string_lossy().into(), v.map(|v| v.to_string_lossy().into()))).collect();
        for want in [
            ("WAYLAND_DISPLAY", Some("/run/user/1/limbo-guests/lab-1/wayland-0")),
            ("GDK_BACKEND", Some("wayland")),
            ("DISPLAY", None),
            ("WAYLAND_SOCKET", None),
        ] {
            assert!(env.contains(&(want.0.into(), want.1.map(String::from))), "{want:?}: {env:?}");
        }
    }
}
