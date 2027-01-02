//! `limbo after-update` (LIM-44): run by pacman's hook (packaging/arch/limbo-after-update.hook) once an update that replaced limbo is in
//! place. A daemon that goes on as it was cannot read what the new one writes: it took a new guest's DNS question to its own gateway for
//! a probe, and Heimdall held the guest. So `limbo.service` starts anew, unless a run is under way: a restart ends that run's guest.

use super::goexec;
use super::local::DAEMON_STATE_DIR;
use crate::runs;
use std::io::Write;

/// What the program sees of the computer: its files below `root`, and what systemctl says (None: it failed).
struct Host<'a> {
    root: &'a str,
    systemctl: &'a dyn Fn(&[&str]) -> Option<String>,
}

pub fn run(out: &mut dyn Write) {
    let systemctl = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (said, r) = goexec::combined_output("systemctl", &args);
        r.ok().map(|()| String::from_utf8_lossy(&said).trim().to_string())
    };
    // an update goes on whether or not its messages can be written
    let _ = after_update(&Host { root: "", systemctl: &systemctl }, out);
}

fn after_update(h: &Host, out: &mut dyn Write) -> std::io::Result<()> {
    // in a chroot (an installation, an ISO's build) nothing runs
    if !std::path::Path::new(&format!("{}/run/systemd/system", h.root)).is_dir() {
        return Ok(());
    }
    if (h.systemctl)(&["is-active", "limbo.service"]).is_some() {
        if a_run_is_under_way(h) {
            writeln!(out, "==> A run is in progress or a file is open in limbo view, so limbo.service keeps running the old version. When that's finished:")?;
            writeln!(out, "    sudo systemctl restart limbo.service")?;
        } else if (h.systemctl)(&["--no-block", "try-restart", "limbo.service"]).is_none() {
            writeln!(out, "==> Couldn't restart limbo.service, so it keeps running the old version. To try again:")?;
            writeln!(out, "    sudo systemctl restart limbo.service")?;
        }
    }
    // The drop-in limbo-qemu-io-uring.conf counts for a libvirt daemon from its next start on. virtqemud ends by itself two minutes
    // after its last guest; while guests run it goes on as it is (Seccomp is 0 without a filter).
    for daemon in ["virtqemud", "libvirtd"] {
        let pid = (h.systemctl)(&["show", "-P", "MainPID", &format!("{daemon}.service")]).filter(|p| p != "0");
        let status = pid.and_then(|p| std::fs::read_to_string(format!("{}/proc/{p}/status", h.root)).ok()).unwrap_or_default();
        if status.lines().any(|l| l.strip_prefix("Seccomp:").is_some_and(|v| v.trim() == "0")) {
            writeln!(
                out,
                "==> Windows guests with a TPM can get stuck while they start, until you restart {daemon} (guests keep running):"
            )?;
            writeln!(out, "    sudo systemctl restart {daemon}.service")?;
        }
    }
    Ok(())
}

/// Whether a run or an open file (LIM-73) has its folder, which is there from its start until its guest is gone. A folder that cannot be read counts as one.
fn a_run_is_under_way(h: &Host) -> bool {
    match std::fs::read_dir(format!("{}{DAEMON_STATE_DIR}/runs", h.root)) {
        Ok(l) => l.into_iter().any(|e| e.map_or(true, |e| e.file_name().to_str().is_some_and(runs::run_id_ok))),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Rig {
        root: String,
    }

    impl Rig {
        fn new(name: &str) -> Rig {
            let root = std::env::temp_dir().join(format!("limbo-after-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("run/systemd/system")).unwrap();
            Rig { root: root.to_string_lossy().into_owned() }
        }
        fn write(&self, file: &str, text: &str) {
            let p = format!("{}/{file}", self.root);
            std::fs::create_dir_all(std::path::Path::new(&p).parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        /// What is said, and the changes asked of systemctl; `answers`: what it says to the start of a command (else it fails).
        fn update(&self, answers: &[(&str, &str)]) -> (String, Vec<String>) {
            let changes = RefCell::new(vec![]);
            let systemctl = |args: &[&str]| {
                let line = args.join(" ");
                if line.contains("restart") {
                    changes.borrow_mut().push(line.clone());
                }
                answers.iter().find(|(cmd, _)| line.starts_with(cmd)).map(|(_, said)| said.to_string())
            };
            let mut out = vec![];
            after_update(&Host { root: &self.root, systemctl: &systemctl }, &mut out).unwrap();
            (String::from_utf8(out).unwrap(), changes.into_inner())
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    const RESTART: &str = "--no-block try-restart limbo.service";
    const ACTIVE: (&str, &str) = ("is-active limbo.service", "active");

    /// LIM-44: a running service starts anew; not while a run is under way, not one that is off, and nothing in a chroot.
    #[test]
    fn the_service_runs_the_new_version_unless_a_run_is_under_way() {
        let h = Rig::new("service");
        let fine = [ACTIVE, (RESTART, "")];
        assert_eq!(h.update(&fine), (String::new(), vec![RESTART.to_string()]));
        assert_eq!(h.update(&[(RESTART, "")]), (String::new(), vec![]), "off, it stays off");
        // the folder is there, and nothing in it but something that is not a run's
        h.write("var/lib/limbo/state/runs/notes", "");
        assert_eq!(h.update(&fine).1, [RESTART]);
        let (said, asked) = h.update(&[ACTIVE]);
        assert!(said.contains("Couldn't restart") && asked == [RESTART], "{said}");

        h.write("var/lib/limbo/state/runs/r0123abcd/profile", "");
        let (said, asked) = h.update(&fine);
        assert!(asked.is_empty() && said.starts_with("==> A run is in progress"), "{said}");
        assert!(said.ends_with("    sudo systemctl restart limbo.service\n"), "{said}");

        std::fs::remove_dir_all(format!("{}/run", h.root)).unwrap();
        assert_eq!(h.update(&fine), (String::new(), vec![]));
    }

    /// LIM-67: a libvirt daemon that was started without the filter is named; one that has it, or does not run, is not.
    #[test]
    fn a_libvirt_daemon_without_the_filter_is_named() {
        let h = Rig::new("qemu");
        let runs = [("show -P MainPID virtqemud.service", "41"), ("show -P MainPID libvirtd.service", "0")];
        h.write("proc/0/status", "Seccomp:\t0\n");
        for (seccomp, named) in [("0", true), ("2", false)] {
            h.write("proc/41/status", &format!("Name:\tvirtqemud\nSeccomp:\t{seccomp}\nSeccomp_filters:\t0\n"));
            let said = h.update(&runs).0;
            assert_eq!(said.contains("sudo systemctl restart virtqemud.service"), named, "{said}");
            assert!(!said.contains("libvirtd"), "{said}");
        }
    }
}
