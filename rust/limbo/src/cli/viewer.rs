//! `limbo viewer` (LIM-73): the image that `limbo view` opens files in (crate::viewer). `setup` runs as the person, fetches Debian's cloud
//! image as `limbo new` does, and has root make the image from it: `limbo viewer install IMAGE SHA256 BUILD` through the password window.
//! `renew` is limbo-viewer-renew.timer's.

use super::commands::{Fail, Io};
use super::flags::{self, FlagSet};
use super::local::{default_state_dir, DAEMON_STATE_DIR};
use super::{act, new, setup};
use crate::distros::{Distro, Web};
use crate::engine::Ctx;
use crate::events::Logger;
use crate::viewer::{self, Host, Viewer};
use crate::{gotime, instances, manifest, runs, sys};
use std::io::IsTerminal;
use std::sync::atomic::Ordering;
use std::sync::Arc;

const USAGE: &str = "usage: limbo viewer [setup | remove | renew]   (the image that limbo view opens files in)";
/// The distribution that it is made from.
const DISTRO: &str = "debian";
/// An image older than this is made anew.
const DAYS: i64 = 30;

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("viewer");
    fs.string("state-dir", &default_state_dir(io), "where the event log is");
    let mut stderr = vec![];
    let r = flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    let root = |io: &Io, what: &str| match io.euid {
        0 => Ok(()),
        _ => Err(Fail::Msg(format!("viewer {what}: must run as root (the image is Limbo's): sudo limbo viewer {what}"))),
    };
    match pos.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => show(viewer::FILE, io),
        ["setup"] => set_up(&fs.str("state-dir"), io),
        ["install", image, sha256, build] => {
            root(io, "install")?;
            install(image, sha256, build, io)
        }
        // (limbo view --internet runs it)
        ["open", key] => {
            root(io, "open")?;
            super::view::open_for(key, io)
        }
        ["renew"] => {
            root(io, "renew")?;
            renew(io)
        }
        ["remove"] => {
            root(io, "remove")?;
            let _alone = match std::path::Path::new(DAEMON_STATE_DIR).is_dir() {
                true => Some(viewer::alone(DAEMON_STATE_DIR).map_err(|e| format!("viewer remove: {e}"))?),
                false => None,
            };
            let said = if viewer::remove(viewer::FILE)? {
                "The image is deleted; no file can be opened with limbo view."
            } else {
                "There is no image."
            };
            let _ = writeln!(io.out, "{said}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn show(file: &str, io: &mut Io) -> Result<(), Fail> {
    let _ = match Viewer::load(file)? {
        Some(v) => writeln!(
            io.out,
            "Files can be opened with limbo view{}. The image was made on {} from {}; it is made anew every {DAYS} days.\n{}",
            match (v.makes_copies(), v.reads_text()) {
                (true, true) if v.copies_documents() => {
                    ", and limbo harmless makes a harmless copy of a PDF or a document, with --text one that can be searched"
                }
                (true, true) => ", and limbo harmless makes a harmless copy of a PDF, with --text one that can be searched",
                (true, false) => ", and limbo harmless makes a harmless copy of a PDF",
                _ => "",
            },
            v.made,
            v.base,
            v.image.path
        ),
        None => writeln!(io.out, "There is no image to open files in yet: limbo viewer setup"),
    };
    Ok(())
}

fn set_up(state: &str, io: &mut Io) -> Result<(), Fail> {
    if io.euid == 0 {
        return Err("viewer setup: run it as yourself, without sudo. It asks for the password when it needs it".into());
    }
    let missing = [setup::missing(), setup::some_missing()].concat();
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(|(c, _, _)| *c).collect();
        return Err(format!("viewer setup: Limbo needs more on this computer first ({}). Run: sudo limbo setup", names.join(", ")).into());
    }
    let distro = Distro::find(DISTRO).ok_or("viewer setup: no distribution to make it from")?;
    let _ = writeln!(
        io.out,
        "This makes the image that limbo view opens files in, on this computer: {} with a viewer for documents, pictures, films and text.\n\
         It fetches about 1 GB, keeps about 1 GB (60 MB of it to read the text of pages), and takes some minutes. The image comes from {}{}",
        distro.title, distro.folder, distro.file
    );
    let _ = io.out.flush();
    let cache = new::image_cache(state, io);
    let kept = sys::join(&[instances::DEFAULT_LIMBO_ROOT, "images"]);
    let image = new::fetch("viewer setup", distro, &cache, &kept, &Web::new(std::io::stderr().is_terminal()), state, io)?;
    let _ = writeln!(io.out, "Limbo now makes the image from it; that needs your password.");
    let _ = io.out.flush();
    let build = image.build.as_deref().unwrap_or_default();
    new::as_root(&["viewer", "install", &image.path, &image.sha256, build])
        .map_err(|e| format!("viewer setup: {e}. What was fetched is kept: the same command goes on from there"))?;
    if image.path.starts_with(&format!("{cache}/")) {
        let _ = std::fs::remove_file(&image.path);
    }
    let _ = writeln!(io.out, "Done. Open a file with: limbo view FILE\nMake a harmless copy of a PDF or a document with: limbo harmless FILE\nOne whose text can be searched: limbo harmless --text FILE");
    Ok(())
}

/// As root: Limbo's own copy of the distribution's image, whose checksum is taken of the copy, and the image made from it.
fn install(image: &str, sha256: &str, build: &str, io: &mut Io) -> Result<(), Fail> {
    let distro = Distro::find(DISTRO).ok_or("viewer install: no distribution to make it from")?;
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if !hex(sha256, 64) || build.len() > 40 || !build.bytes().all(|c| c.is_ascii_digit() || c == b'-') {
        return Err("viewer install: this is the last step of limbo viewer setup, which runs it".into());
    }
    // (a name of its own: a guest of limbo new may be on the same image, and this one goes)
    let from = manifest::Image { path: viewer::part(viewer::FILE), sha256: sha256.into() };
    let v = on_this_computer(|host, ctx| {
        let alone = host.alone()?;
        new::put_image(image, &from)?;
        let _ = writeln!(io.out, "Installing the viewers and all updates in it. This takes some minutes.");
        let _ = io.out.flush();
        let r = host.build(ctx, &alone, &from, format!("{} {build}", distro.title).trim_end(), false);
        let _ = std::fs::remove_file(&from.path);
        r
    });
    let _ = writeln!(io.out, "The image is {}.", v.map_err(|e| format!("viewer install: {e}"))?.image.path);
    Ok(())
}

fn renew(io: &mut Io) -> Result<(), Fail> {
    let Some(v) = Viewer::load(viewer::FILE)? else { return Ok(()) };
    // (one from before LIM-75, LIM-80 or LIM-81 cannot make every harmless copy)
    if !v.older_than(DAYS, &gotime::Time::now()) && v.is_complete() {
        return Ok(());
    }
    let new = on_this_computer(|host, ctx| host.build(ctx, &host.alone()?, &v.image, &v.base, true));
    let new = new.map_err(|e| format!("viewer renew: {e}. The image of {} stays in use", v.made))?;
    let _ = writeln!(io.out, "The image that limbo view opens files in was made anew: {}", new.image.path);
    Ok(())
}

/// `make` with this computer's engine, and what ends when this process is told to stop.
fn on_this_computer(make: impl FnOnce(&Host, &Ctx) -> Result<Viewer, String>) -> Result<Viewer, String> {
    let state = DAEMON_STATE_DIR;
    let log = Arc::new(Logger::open_go(&sys::join(&[state, "events.jsonl"]))?);
    let engine = act::engine(log, state);
    let flatten = |m: &manifest::Manifest, out: &str| {
        // (half the size, and read as fast)
        act::flatten(m, state, out, &["-c", "-o", "compression_type=zstd"]).map_err(|e| match e {
            Fail::Msg(m) => m,
            _ => "the image could not be written".into(),
        })
    };
    make(&Host { engine: &engine, exec: &runs::Ssh, file: viewer::FILE, flatten: &flatten, script: viewer::own_script() }, &until_stopped())
}

/// A context that a signal to end cancels, instead of ending the process: the guest is taken down first. The programs that this starts
/// get the signals as ever.
fn until_stopped() -> Ctx {
    let (ctx, stop) = Ctx::background().with_cancel();
    // SAFETY: plain calls on a local signal set
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    std::thread::spawn(move || {
        let mut signal = 0;
        // SAFETY: waits for one of the set, which every thread of this process has blocked
        unsafe { libc::sigwait(&set, &mut signal) };
        stop.store(true, Ordering::SeqCst);
    });
    ctx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(args: &[&str], euid: u32) -> String {
        let (mut out, mut err) = (vec![], vec![]);
        let env = |_: &str| String::new();
        let mut io = Io { env: &env, euid, stdin: &mut std::io::empty(), stdin_is_char_device: false, out: &mut out, err: &mut err };
        match run(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &mut io) {
            Err(Fail::Msg(m)) => m,
            _ => panic!("{args:?} was not refused"),
        }
    }

    #[test]
    fn who_may_do_what() {
        for args in [&["remove"][..], &["renew"], &["install", "/i", "a", "b"]] {
            assert!(said(args, 1000).contains("must run as root"), "{args:?}");
        }
        assert!(said(&["setup"], 0).contains("run it as yourself"));
        assert!(said(&["else"], 1000).starts_with("usage: limbo viewer"));
        // nothing but what setup hands over is looked at
        for (sha, build) in [("../x", "1"), (&"a".repeat(64) as &str, "$(x)"), (&"A".repeat(64), "20261217-1")] {
            assert!(said(&["install", "/nowhere", sha, build], 0).contains("last step of limbo viewer setup"), "{sha} {build}");
        }
    }
}
