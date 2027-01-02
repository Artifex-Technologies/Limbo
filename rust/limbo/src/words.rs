//! Each event in plain words (LIM-23): what `limbo report --plain` shows in its timeline instead of the event's name and
//! its `key=value` details, and what Settings' Limbo page saves as the evidence report. One sentence per kind in
//! docs/EVENTS.md. The details come from the log as they are; where a detail came from a guest (a path, a name it asked
//! for, the first bytes it sent) it is said to be the guest's, and the report bounds and escapes the whole sentence.

use crate::events::Event;

/// The sentence for `e`, or None for a kind this list does not know (the report then shows its name and details).
pub fn sentence(e: &Event) -> Option<String> {
    let d = |k: &str| e.detail.as_ref().and_then(|m| m.get(k)).map(String::as_str).unwrap_or("");
    let or = |k: &str, none: &str| if d(k).is_empty() { none.to_string() } else { d(k).to_string() };
    let guest = if e.guest.is_empty() { "the guest".to_string() } else { format!("guest {}", e.guest) };
    let s = match e.kind.as_str() {
        // a guest's life
        "image.verified" => format!(
            "The base image of {guest} matched its checksum{}.",
            match d("check") {
                "full" => " (checked in full)",
                "record" => " (checked in full earlier, and the file hasn't changed since)",
                _ => "",
            }
        ),
        "image.rejected" if d("during") == "weekly check" => {
            format!("The weekly check found that a base image has changed: {}.", or("reason", "no reason given"))
        }
        "image.rejected" => {
            format!("{} wasn't started: its base image failed the check ({}).", cap(&guest), or("reason", "no reason given"))
        }
        "image.fetch" if d("result") == "refused" => {
            format!("The image of {} wasn't used: {}.", or("distribution", "a distribution"), or("reason", "no reason given"))
        }
        "image.fetch" => format!("The image of {} was downloaded from {}.", or("distribution", "a distribution"), or("url", "its server")),
        "viewer.image" if d("result") == "failed" => {
            format!("The image for limbo view couldn't be made: {}.", or("reason", "no reason given"))
        }
        "viewer.image" => format!("The image for limbo view was made from {}.", or("base", "a distribution's")),
        "view.open" => format!(
            "A file was opened in {guest}, a throwaway guest ({}).",
            if d("network") == "none" { "no network" } else { "with internet" }
        ),
        "view.close" if d("result") == "failed" => {
            format!("The throwaway {guest} couldn't be removed completely: {}.", or("reason", "no reason given"))
        }
        "view.close" => format!("The throwaway {guest} is gone, with everything in it."),
        "gate.blocked" => format!("{} wasn't started: {}.", cap(&guest), or("reason", "Limbo didn't allow it")),
        "guest.define" => {
            format!("{} was set up ({}, network {}).", cap(&guest), or("os", "its system"), or("network", "as its manifest says"))
        }
        "policy.apply" => format!("The firewall rules of {guest} were loaded."),
        "guest.start" => format!("{} started.", cap(&guest)),
        "app.launch" => format!("The app {} of {guest} was opened on the desktop.", or("app", "(unnamed)")),
        "guest.stop" => format!("{} was stopped.", cap(&guest)),
        "guest.forget" => format!("What {guest} left was deleted by {}: {}.", or("user", "an administrator"), or("files", "its files")),
        "disk.remove" => {
            format!("The {} {} was deleted by {}.", or("what", "disk"), or("path", "(unnamed)"), or("user", "an administrator"))
        }
        "policy.remove" => format!("The firewall rules of {guest} were removed."),
        // quarantine
        "quarantine.open" => format!(
            "{} was put under quarantine ({}) by {}: {}.",
            cap(&guest),
            level(d("level")),
            or("source", "someone"),
            or("reason", "no reason given")
        ),
        "quarantine.raise" => format!("The quarantine of {guest} was tightened ({}).", level(d("level"))),
        "quarantine.advisory" => {
            format!("{} added an opinion to the quarantine of {guest}. It changed nothing.", cap(&or("source", "someone")))
        }
        "quarantine.verdict" => match d("verdict") {
            "safe" => format!("{} was judged safe by {} and let out of quarantine.", cap(&guest), or("by", "a person")),
            "dangerous" => format!("{} was judged dangerous by {} and stays cut off.", cap(&guest), or("by", "a person")),
            "closed" => format!("The quarantine record of {guest} was closed by {}.", or("by", "a person")),
            v => format!("A verdict ({v}) was given on {guest} by {}.", or("by", "a person")),
        },
        "policy.restrict" => format!("{} was cut off: its firewall blocks everything now.", cap(&guest)),
        "policy.release" => format!("{} got its own firewall rules back.", cap(&guest)),
        "policy.restore" => match d("result") {
            "failed" => format!(
                "Something else on your computer removed the firewall rules of {guest}, and Limbo couldn't load them again: {}.",
                or("reason", "no reason given")
            ),
            _ => format!("Something else on your computer removed the firewall rules of {guest}, and Limbo loaded them again."),
        },
        "link.down" => format!("The network link of {guest} was disconnected ({}).", or("interface", "its link")),
        "link.up" => format!("The network link of {guest} was connected again ({}).", or("interface", "its link")),
        // validation runs
        "run.start" => format!(
            "A test run ({}) started with the profile {}{}.",
            e.guest,
            or("profile", "(none)"),
            if d("share_dir").is_empty() {
                String::new()
            } else {
                format!(" and the shared folder {}, which it can only read", d("share_dir"))
            }
        ),
        "run.end" => format!(
            "The test run {} ended: {}{}{}{}.",
            e.guest,
            or("status", "no status"),
            if d("exit_code").is_empty() { String::new() } else { format!(", exit code {}", d("exit_code")) },
            if d("teardown") == "failed" { "; its guest couldn't be removed completely" } else { "" },
            if d("suggested").is_empty() {
                String::new()
            } else {
                format!("; names in its output suggest the ATT&CK techniques {} (not verified)", d("suggested").replace(',', ", "))
            }
        ),
        "run.error" if d("during") == "startup reap" => {
            format!("A test run left over from before ({}) was cleaned up when Limbo started.", e.guest)
        }
        "run.error" => format!("A test run ({}) wasn't allowed or failed: {}.", e.guest, or("code", "no code")),
        // the network a guest uses
        "net.flow" => {
            format!("{} reached {} for the first time ({}, {}).", cap(&guest), dest(e), or("proto", "?"), or("scope", "somewhere"))
        }
        "net.blocked" => {
            format!("{} was blocked from reaching {} ({}, {}).", cap(&guest), dest(e), or("proto", "?"), or("scope", "somewhere"))
        }
        "net.anomaly" => format!(
            "{}'s blocked connections look like probing ({}): {} times, toward {}.",
            cap(&guest),
            or("reason", "unusual"),
            or("count", "several"),
            dest(e)
        ),
        "net.capped" => {
            format!("{} reached {} different destinations. Any others aren't recorded.", cap(&guest), or("limit", "the limit of"))
        }
        // a sample run's sinkhole
        "sinkhole.start" => {
            format!("The sinkhole of {guest} started. Every name it asks for leads back to Limbo, and nothing leaves your computer.")
        }
        "sinkhole.dns" => {
            format!("{} asked for the name {} ({}). The guest chose that name.", cap(&guest), or("name", "(none)"), or("type", "?"))
        }
        "sinkhole.connect" => format!(
            "{} tried to connect ({} port {}){}. It only reached the sinkhole.",
            cap(&guest),
            or("proto", "?"),
            or("dport", "?"),
            match (d("sni"), d("host")) {
                ("", "") => String::new(),
                ("", h) => format!(" asking for {h}"),
                (s, _) => format!(" asking for {s}"),
            }
        ),
        "sinkhole.capped" => {
            format!("{} made more than {} sinkhole contacts. The rest were only counted.", cap(&guest), or("limit", "the limit of"))
        }
        "sinkhole.stop" => format!(
            "The sinkhole of {guest} stopped: {} name lookups, {} TCP and {} UDP contacts.",
            or("dns", "0"),
            or("tcp", "0"),
            or("udp", "0")
        ),
        // a sample run's traffic kept as a file
        "capture.start" => format!("Limbo started recording the network traffic of {guest} in a file."),
        "capture.capped" => {
            format!(
                "The recording of the network traffic of {guest} is full ({} bytes), so later traffic isn't in it.",
                or("limit", "its limit of")
            )
        }
        "capture.stop" => format!(
            "The network traffic of {guest} is in {} ({} packets). It's the guest's own data, so don't trust it.",
            or("file", "a file"),
            or("packets", "some")
        ),
        "capture.remove" => {
            format!("Limbo removed the recording {}, to make room or because it was never finished.", or("file", "of a run"))
        }
        // instances, settings, licenses (Settings' Limbo page)
        "instance.request" => format!(
            "{} asked to {} {guest}{}{}.",
            if d("user").is_empty() { "Someone" } else { d("user") },
            or("action", "change"),
            if d("network") == "none" { " without network" } else { "" },
            if d("password").is_empty() { String::new() } else { format!(" (password {})", d("password")) }
        ),
        "instance.change" if d("changed") == "free_space" => format!("The disk of {guest} was reset to its base image."),
        "instance.change" => format!("The settings of {guest} were changed ({}).", or("changed", "something")),
        "instance.add" => {
            format!("{} was registered{}.", cap(&guest), if d("owner").is_empty() { String::new() } else { format!(" for {}", d("owner")) })
        }
        "instance.remove" => format!("{} was removed{}.", cap(&guest), if d("delete_disk") == "true" { ", with its disk" } else { "" }),
        "settings.change" if !d("default_cpus").is_empty() => {
            let own = |v: &str, unit: &str| if v == "0" { "Limbo's default".to_string() } else { format!("{v}{unit}") };
            format!(
                "The defaults for new guests were changed: processors {}, memory {}.",
                own(d("default_cpus"), ""),
                own(d("default_memory_mb"), " MiB")
            )
        }
        "settings.change" => {
            format!("Limbo was set {} for a password before changes.", if d("ask_password") == "true" { "to ask" } else { "not to ask" })
        }
        "license.add" => format!("A Windows license ({}) was stored.", or("id", "?")),
        "license.remove" => format!("A Windows license ({}) was removed.", or("id", "?")),
        "license.reveal" => format!("A Windows license ({}) was shown in full.", or("id", "?")),
        "license.assign" => format!("A Windows license ({}) was assigned to {guest}.", or("id", "?")),
        "license.unassign" => format!("A Windows license ({}) is no longer assigned to {guest}.", or("id", "?")),
        // files from a guest
        "exchange.file" => format!(
            "A file was taken from {guest}'s outbox after ClamAV found nothing in it ({} bytes). The guest named it: {}.",
            or("size", "?"),
            or("path", "(none)")
        ),
        "exchange.held" => format!(
            "A file in {guest}'s outbox was held, because ClamAV detected {} in it. The guest named it: {}.",
            or("signature", "malware"),
            or("path", "(none)")
        ),
        "exchange.fail" => {
            format!("A file in {guest}'s outbox couldn't be scanned, so it stayed there ({}).", or("reason", "no reason given"))
        }
        // Windows programs on the desktop
        "wine.setup" if d("step") == "dxvk" || d("step") == "vkd3d-proton" => {
            format!("{} {} was installed in a Windows prefix ({}).", dx_title(d("step")), or("version", "?"), or("run", "?"))
        }
        "wine.setup" => format!(
            "A Windows prefix was {} ({}).",
            if d("step") == "windows" { "set to another Windows version" } else { "made" },
            or("run", "?")
        ),
        "wine.fetch" | "virtio-win.fetch" => {
            let (title, used) = match e.kind.as_str() {
                "wine.fetch" => (dx_title(d("name")), "limbo wine"),
                _ => ("The CD of VirtIO drivers for Windows", "limbo seed"),
            };
            match d("result") {
                "refused" => format!("The download of {title} {} wasn't used: {}.", or("version", "?"), or("reason", "no reason given")),
                "already_here" => format!("{title} {} was already downloaded, and its SHA-256 is the pinned one.", or("version", "?")),
                _ => format!("{title} {} was downloaded for {used}, and its SHA-256 is the pinned one.", or("version", "?")),
            }
        }
        "wine.start" => format!(
            "A Windows app started in its sandbox (network {}, graphics card {}){}.",
            or("network", "?"),
            or("gpu", "?"),
            if d("trace") == "on" { ", traced" } else { "" }
        ),
        "wine.stop" => format!("A Windows app ended: {} after {} s.", or("status", "?"), or("seconds", "?")),
        "wine.refused" => format!("A Windows app wasn't run: {}.", or("reason", "no reason given")),
        // devices passed through
        "passthrough.approve" => format!("A device was approved for passthrough ({}) until {}.", or("devices", "?"), or("expires", "?")),
        "passthrough.revoke" => format!("An approval for passthrough was removed ({}).", or("devices", "?")),
        "hardware.stuck" => {
            format!("Your computer didn't get a device back from {guest}: {}. Restart your computer to free it.", or("reason", "?"))
        }
        _ => return None,
    };
    Some(s)
}

/// "guest lab" -> "Guest lab", "the guest" -> "The guest".
fn cap(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// A DXVK or VKD3D-Proton release by its name in the log (LIM-9).
fn dx_title(name: &str) -> &str {
    crate::wine::dx::by_name(name).map_or("A Direct3D translation", |r| r.pin.title)
}

fn level(l: &str) -> &str {
    match l {
        "restrict" => "cut off from the network",
        "isolate" => "cut off, with its network link disconnected",
        "" => "no level given",
        other => other,
    }
}

/// "1.2.3.4 port 443", or an ICMP type, or the address alone.
fn dest(e: &Event) -> String {
    let d = |k: &str| e.detail.as_ref().and_then(|m| m.get(k)).map(String::as_str).unwrap_or("");
    let a = if d("dst").is_empty() { "somewhere" } else { d("dst") };
    if !d("dport").is_empty() {
        format!("{a} port {}", d("dport"))
    } else if !d("icmp_type").is_empty() {
        format!("{a} (ICMP type {})", d("icmp_type"))
    } else {
        a.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ev(kind: &str, guest: &str, kv: &[(&str, &str)]) -> Event {
        Event {
            time: Default::default(),
            kind: kind.into(),
            guest: guest.into(),
            detail: Some(kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>()),
        }
    }

    /// LIM-23's check: every kind docs/EVENTS.md lists (and the passthrough ones ARCHITECTURE.md names) has its sentence,
    /// also with no details at all.
    #[test]
    fn every_documented_kind_has_a_sentence() {
        let doc = include_str!("../../../docs/EVENTS.md");
        let mut kinds: Vec<String> = doc
            .lines()
            .filter(|l| l.starts_with("| `"))
            .flat_map(|l| l.split('|').nth(1).unwrap_or("").split('/').map(|k| k.trim().trim_matches('`').to_string()).collect::<Vec<_>>())
            .collect();
        kinds.extend(["passthrough.approve", "passthrough.revoke", "hardware.stuck"].map(String::from));
        assert!(kinds.len() >= 49, "{kinds:?}");
        for k in &kinds {
            let s = sentence(&ev(k, "lab", &[])).unwrap_or_else(|| panic!("no sentence for {k}"));
            assert!(s.ends_with('.') && !s.contains("{"), "{k}: {s}");
            assert!(sentence(&Event { detail: None, ..ev(k, "", &[]) }).is_some(), "{k} with no details");
        }
        assert!(sentence(&ev("made.up", "lab", &[])).is_none());
    }

    /// LIM-37: a start without network says so, and who asked when no password was.
    #[test]
    fn a_start_without_network_in_words() {
        let req = |kv: &[(&str, &str)]| sentence(&ev("instance.request", "lab", kv)).unwrap();
        assert_eq!(req(&[("action", "start")]), "Someone asked to start guest lab.");
        assert_eq!(
            req(&[("action", "start"), ("network", "none"), ("password", "not asked: no network"), ("user", "ada")]),
            "ada asked to start guest lab without network (password not asked: no network)."
        );
    }

    /// LIM-28: a run that shares a host folder names it.
    #[test]
    fn a_shared_folder_in_words() {
        let start = |kv: &[(&str, &str)]| sentence(&ev("run.start", "r1234abcd", kv)).unwrap();
        assert_eq!(start(&[("profile", "repos")]), "A test run (r1234abcd) started with the profile repos.");
        assert_eq!(
            start(&[("profile", "repos"), ("share_dir", "/srv/limbo/repos/foo")]),
            "A test run (r1234abcd) started with the profile repos and the shared folder /srv/limbo/repos/foo, which it can only read."
        );
    }

    /// LIM-9's events in plain words.
    #[test]
    fn the_direct3d_releases_in_words() {
        let fetch = |kv: &[(&str, &str)]| sentence(&ev("wine.fetch", "", kv)).unwrap();
        assert_eq!(
            fetch(&[("name", "dxvk"), ("version", "3.2"), ("result", "fetched")]),
            "DXVK 3.2 was downloaded for limbo wine, and its SHA-256 is the pinned one."
        );
        assert_eq!(
            fetch(&[("name", "vkd3d-proton"), ("version", "3.1"), ("result", "refused"), ("reason", "the download failed")]),
            "The download of VKD3D-Proton 3.1 wasn't used: the download failed."
        );
        let cd = |result: &str| sentence(&ev("virtio-win.fetch", "", &[("version", "0.1.302"), ("result", result)])).unwrap();
        assert_eq!(
            cd("fetched"),
            "The CD of VirtIO drivers for Windows 0.1.302 was downloaded for limbo seed, and its SHA-256 is the pinned one."
        );
        assert_eq!(
            cd("already_here"),
            "The CD of VirtIO drivers for Windows 0.1.302 was already downloaded, and its SHA-256 is the pinned one."
        );
        let setup = sentence(&ev("wine.setup", "wine:game", &[("step", "dxvk"), ("version", "3.2"), ("run", "r1")])).unwrap();
        assert_eq!(setup, "DXVK 3.2 was installed in a Windows prefix (r1).");
    }

    #[test]
    fn some_sentences() {
        assert_eq!(
            sentence(&ev("quarantine.open", "lab", &[("level", "isolate"), ("source", "heimdall"), ("reason", "host probe")])).unwrap(),
            "Guest lab was put under quarantine (cut off, with its network link disconnected) by heimdall: host probe."
        );
        assert_eq!(
            sentence(&ev("net.blocked", "lab", &[("dst", "192.0.2.1"), ("dport", "22"), ("proto", "tcp"), ("scope", "lan")])).unwrap(),
            "Guest lab was blocked from reaching 192.0.2.1 port 22 (tcp, lan)."
        );
        assert_eq!(
            sentence(&ev("run.end", "r1234abcd", &[("status", "finished"), ("exit_code", "0"), ("teardown", "failed")])).unwrap(),
            "The test run r1234abcd ended: finished, exit code 0; its guest couldn't be removed completely."
        );
        assert_eq!(
            sentence(&ev("run.end", "r1234abcd", &[("status", "done"), ("exit_code", "0"), ("suggested", "T1055,T1055.008")])).unwrap(),
            "The test run r1234abcd ended: done, exit code 0; names in its output suggest the ATT&CK techniques T1055, \
             T1055.008 (not verified)."
        );
        assert_eq!(
            sentence(&ev("image.rejected", "", &[("during", "weekly check"), ("reason", "base.qcow2 changed")])).unwrap(),
            "The weekly check found that a base image has changed: base.qcow2 changed."
        );
        assert_eq!(
            sentence(&ev("settings.change", "", &[("ask_password", "true")])).unwrap(),
            "Limbo was set to ask for a password before changes."
        );
        assert_eq!(
            sentence(&ev("settings.change", "", &[("default_cpus", "4"), ("default_memory_mb", "0")])).unwrap(),
            "The defaults for new guests were changed: processors 4, memory Limbo's default."
        );
    }
}
