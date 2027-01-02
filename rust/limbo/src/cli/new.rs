//! `limbo new [DISTRIBUTION [NAME]]` (LIM-72): a Linux guest, set up in one go. It names the distributions there are, asks what is not
//! said in the command line (with suggestions that Enter takes), fetches the image and checks it (crate::distros), makes the keys and
//! the seed CD, and has the guest registered as an instance. All of it runs as the person, but for the last step, `limbo new install
//! FOLDER IMAGE`: it puts copies of the image and the seed CD where Limbo's service reads them, and asks for the password.
//!
//! Windows is not among the choices, and Limbo never fetches it.

use super::commands::{self, trim_space, Fail, Io};
use super::flags::{self, FlagSet};
use super::local::default_state_dir;
use super::{client, goexec, seed, setup, tabw, text};
use crate::distros::{Distro, Image, Web, DISTROS};
use crate::events::{self, Emitter};
use crate::gojson::{self, Obj};
use crate::gotext::{self, quote};
use crate::manifest::{self, Manifest};
use crate::wine::prefix;
use crate::{detail, instances, sys};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

const USAGE: &str = "usage: limbo new [DISTRIBUTION [NAME]] [--memory-mb N] [--cpus N] [--disk-gb N] [--no-internet] [--yes]   \
                     (sets up a new Linux guest; without a distribution, it lists the ones you can choose)";
const MANIFEST: &str = "manifest.json";
const IDENTITY: &str = "id_ed25519";
/// The guest's own account.
const USER: &str = "limbo";
const MAX_MANIFEST: u64 = 1 << 20;
/// What has to stay free on the disk that takes the image, and the least a guest's disk may be.
const SPARE: u64 = 1 << 30;
const MIN_DISK_GB: i64 = 5;

/// What this reaches outside of the person's folders (the tests give their own).
struct Host<'a> {
    distros: &'a [Distro],
    limbo_root: &'a str,
    web: Web,
    /// whether Limbo has an instance of that name; Err: it could not be asked
    exists: &'a dyn Fn(&str) -> Result<bool, String>,
    /// `limbo new install FOLDER IMAGE` as root
    install: &'a dyn Fn(&str, &str) -> Result<(), String>,
    limits: (i64, i64),
}

/// The folder of the guests that `limbo new` made for this person.
fn guests(io: &Io) -> Option<String> {
    let (home, data) = ((io.env)("HOME"), (io.env)("XDG_DATA_HOME"));
    if data.starts_with('/') {
        return Some(sys::join(&[&data, "limbo", "guests"]));
    }
    (home.starts_with('/') && home != "/").then(|| sys::join(&[&home, ".local/share/limbo/guests"]))
}

/// The manifest and the key of such a guest, for `limbo launch NAME`. A file of that name in the folder one is in goes first.
pub fn by_name(name: &str, io: &Io) -> Option<(String, String)> {
    if !manifest::name_ok(name) || std::fs::symlink_metadata(name).is_ok() {
        return None;
    }
    let dir = sys::join(&[&guests(io)?, name]);
    let m = sys::join(&[&dir, MANIFEST]);
    std::fs::symlink_metadata(&m).is_ok().then(|| (m, sys::join(&[&dir, IDENTITY])))
}

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("new");
    fs.int("memory-mb", 0, "the guest's memory");
    fs.int("cpus", 0, "how many processors it can use");
    fs.int("disk-gb", 0, "how large its disk can get, in GB; it only takes up what the guest stores");
    fs.bool("no-internet", false, "no network at all; you can't install anything in the guest then");
    fs.bool("yes", false, "don't ask; use the suggested value for everything you don't set here");
    fs.string("state-dir", &default_state_dir(io), "Limbo's state folder, with the event log");
    let mut stderr = vec![];
    let r = flags::parse_interspersed(&mut fs, args.to_vec(), &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    if let ["install", folder, image] = pos.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        return install_as_root(folder, image, io);
    }
    if pos.len() > 2 {
        return Err(USAGE.into());
    }
    if io.euid == 0 {
        return Err("new: run this without sudo, so the guest's files belong to you. It asks for your password when it needs it".into());
    }
    let ask = Ask {
        memory_mb: fs.num("memory-mb"),
        cpus: fs.num("cpus"),
        disk_gb: fs.num("disk-gb"),
        no_internet: fs.is_true("no-internet"),
        questions: std::io::stdin().is_terminal() && !fs.is_true("yes"),
    };
    let host = Host {
        distros: &DISTROS,
        limbo_root: instances::DEFAULT_LIMBO_ROOT,
        web: Web::new(std::io::stderr().is_terminal()),
        exists: &|name| exists(commands::USER_SOCK, name),
        install: &with_password,
        limits: instances::host_limits(),
    };
    let mut missing = setup::missing();
    // (the kernel of its image starts only with a graphics adapter: crate::distros)
    if pos.first().is_some_and(|d| d == "debian") {
        missing.extend(setup::screen_missing());
    }
    if !pos.is_empty() && !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(|(c, _, _)| *c).collect();
        return Err(format!("new: some of the software Limbo needs isn't installed ({}). Run: sudo limbo setup", names.join(", ")).into());
    }
    make(&pos, ask, &fs.str("state-dir"), &host, io)
}

/// What the command line said (0: nothing), and whether the rest may be asked.
struct Ask {
    memory_mb: i64,
    cpus: i64,
    disk_gb: i64,
    no_internet: bool,
    questions: bool,
}

/// One question; Enter takes the suggestion.
fn question(io: &mut Io, what: &str, suggested: &str) -> Result<String, Fail> {
    let _ = match suggested {
        "" => write!(io.out, "{what}: "),
        s => write!(io.out, "{what} [{s}]: "),
    };
    let _ = io.out.flush();
    let line = commands::read_line(io.stdin, 256);
    if line.is_empty() {
        let _ = writeln!(io.out);
        return Err("new: canceled. Nothing was set up".into());
    }
    let said = gotext::lossy(trim_space(&line));
    Ok(if said.is_empty() { suggested.into() } else { said })
}

fn number(io: &mut Io, given: i64, questions: bool, what: &str, suggested: i64, range: (i64, i64)) -> Result<i64, Fail> {
    let fits = |n: i64| (range.0..=range.1).contains(&n);
    let wrong = |n: &str| format!("{what}: {n} isn't a number from {} to {}", range.0, range.1);
    if given != 0 || !questions {
        let n = if given == 0 { suggested } else { given };
        return if fits(n) { Ok(n) } else { Err(format!("new: {}", wrong(&n.to_string())).into()) };
    }
    loop {
        let said = question(io, what, &suggested.to_string())?;
        match said.parse::<i64>() {
            Ok(n) if fits(n) => return Ok(n),
            _ => {
                let _ = writeln!(io.out, "{}", wrong(&said));
            }
        }
    }
}

fn yes(io: &mut Io, what: &str) -> Result<bool, Fail> {
    loop {
        match question(io, what, "yes")?.to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => {
                let _ = writeln!(io.out, "Type yes or no.");
            }
        }
    }
}

fn choices(distros: &[Distro]) -> Vec<u8> {
    let rows: String = distros.iter().enumerate().map(|(i, d)| format!("  {}\t{}\t{}\t{}\n", i + 1, d.id, d.title, d.about)).collect();
    tabw::format(rows.as_bytes())
}

/// Where a person's own copies of distributions' images are.
pub(super) fn image_cache(state: &str, io: &Io) -> String {
    let cache = crate::wine::Dirs::default_dirs(io.env, &(io.env)("HOME"), state).cache;
    sys::join(&[&sys::dir(&cache), "images"])
}

/// The distribution's image, fetched and checked for the command `who`, with its line in the event log.
pub(super) fn fetch(who: &str, distro: &Distro, cache: &str, kept: &str, web: &Web, state: &str, io: &mut Io) -> Result<Image, Fail> {
    let log = events::Logger::open_go(&sys::join(&[state, "events.jsonl"]))
        .map_err(|e| format!("{who}: couldn't open the event log, so nothing was downloaded: {e}"))?;
    let url = format!("{}{}", distro.folder, distro.file);
    let got = distro.image(cache, kept, web, &mut |s| {
        let _ = writeln!(io.err, "{s}");
    });
    let mut d = detail([("distribution", distro.title), ("url", &url)]);
    match &got {
        Ok(i) => {
            d.extend(detail([
                ("sha256", &i.sha256),
                ("signed", i.signed.as_deref().unwrap_or("no")),
                ("result", if i.fetched { "fetched" } else { "already_here" }),
            ]));
            d.extend(i.build.iter().map(|b| ("build".into(), b.clone())));
        }
        Err(e) => d.extend(detail([("result", "refused"), ("reason", &crate::wine::record::clean(e.as_bytes(), 300))])),
    }
    log.emit(events::IMAGE_FETCH, "", d).map_err(|e| Fail::Msg(sys::go_err(&e)))?;
    let image = got.map_err(|e| format!("{who}: {e}"))?;
    let _ = match &image.signed {
        Some(day) => writeln!(io.out, "The image matches the one {} lists, and its signature is valid (signed on {day}).", distro.title),
        None => writeln!(
            io.out,
            "The image matches the one {} lists. {} doesn't sign that list, so only the secure connection to its server vouches for it.",
            distro.title, distro.title
        ),
    };
    Ok(image)
}

fn make(pos: &[String], ask: Ask, state: &str, host: &Host, io: &mut Io) -> Result<(), Fail> {
    let find = |id: &str| host.distros.iter().find(|d| d.id == id);
    let distro = match pos.first() {
        Some(id) => find(id).ok_or_else(|| {
            let ids: Vec<&str> = host.distros.iter().map(|d| d.id).collect();
            format!("new: {} isn't one of the distributions you can choose: {}", quote(id), ids.join(", "))
        })?,
        None => {
            let _ = writeln!(io.out, "You can choose one of these Linux distributions for a new guest:");
            let _ = io.out.write_all(&choices(host.distros));
            if !ask.questions {
                let _ = writeln!(io.out, "To set one up: limbo new DISTRIBUTION [NAME]");
                return Ok(());
            }
            loop {
                let said = question(io, "Which one (its number or name)", "")?;
                let by_number = said.parse::<usize>().ok().and_then(|n| host.distros.get(n.wrapping_sub(1)));
                if let Some(d) = by_number.or_else(|| find(&said)) {
                    break d;
                }
            }
        }
    };
    let all = guests(io).ok_or("new: you have no home folder ($HOME) to keep the guest's files in")?;
    // the suggested name is one of which nothing is there, not even a setup that was not finished
    let there = |name: &str| std::fs::symlink_metadata(sys::join(&[&all, name])).is_ok();
    let used = |name: &str| matches!((host.exists)(name), Ok(true));
    let suggested = (1..100)
        .map(|n| if n == 1 { distro.id.to_string() } else { format!("{}-{n}", distro.id) })
        .find(|n| !there(n) && !used(n))
        .unwrap_or_default();
    let name = match pos.get(1) {
        Some(n) => n.clone(),
        None if !ask.questions => suggested,
        None => loop {
            let n = question(io, "Name of the guest", &suggested)?;
            if manifest::name_ok(&n) && !used(&n) {
                break n;
            }
            let _ = writeln!(
                io.out,
                "Choose a name that no other guest has: up to 12 lowercase letters, digits, and dashes, starting with a letter."
            );
        },
    };
    if !manifest::name_ok(&name) || crate::runs::run_id_ok(&name) {
        return Err(format!(
            "new: {} can't be a guest's name. Use up to 12 lowercase letters, digits, and dashes, starting with a letter",
            quote(&name)
        )
        .into());
    }
    if used(&name) {
        return Err(format!("new: there's already a guest called {name} (limbo instance show {name}). Choose another name").into());
    }
    let (cpus, mem) = host.limits;
    let q = ask.questions;
    let memory_mb = number(io, ask.memory_mb, q, "Memory in MB", (mem / 4 / 1024 * 1024).clamp(2048, 4096), (512, mem.max(512)))?;
    let cpus = number(io, ask.cpus, q, "Processors", (cpus / 4).clamp(1, 4), (1, cpus.clamp(1, 64)))?;
    let what = "Largest size of its disk in GB (it only takes up what the guest stores)";
    let disk_gb = number(io, ask.disk_gb, q, what, 20, (MIN_DISK_GB, manifest::MAX_DISK_GB))?;
    let internet = !ask.no_internet && (!q || yes(io, "Let it use the internet (it can't reach your home network)")?);

    let _ = writeln!(
        io.out,
        "\nGuest {name}: {}, {memory_mb} MB of memory, {cpus} processor{}, a disk of up to {disk_gb} GB, {}.",
        distro.title,
        if cpus == 1 { "" } else { "s" },
        if internet { "with internet access" } else { "without a network" }
    );
    if !internet {
        let _ =
            writeln!(io.out, "Without the internet, its first start can't install anything, so limbo launch can't show windows from it.");
    }
    let _ = writeln!(io.out, "Its image comes from {}{}", distro.folder, distro.file);
    if q && !yes(io, "Set it up")? {
        return Err("new: canceled. Nothing was set up".into());
    }
    let _ = io.out.flush();

    let cache = image_cache(state, io);
    let kept = sys::join(&[host.limbo_root, "images"]);
    let image = fetch("new", distro, &cache, &kept, &host.web, state, io)?;

    let folder = sys::join(&[&all, &name]);
    let m = Manifest {
        name: name.clone(),
        os: manifest::OS_LINUX.into(),
        image: manifest::Image { path: sys::join(&[&kept, &sys::base(&image.path)]), sha256: image.sha256.clone() },
        cpus,
        memory_mb,
        disk_gb,
        network: manifest::Network { mode: if internet { manifest::NET_INTERNET_ONLY } else { manifest::NET_NONE }.into(), allow: None },
        clipboard: manifest::CLIP_TEXT.into(),
        access: manifest::Access { user: USER.into(), sudo: true },
        app: manifest::App { name: "terminal".into(), exec: "foot".into() },
        display: distro.display,
        provision: manifest::Provision {
            packages: internet.then(|| distro.packages.map(String::from).to_vec()),
            seed_iso: instances::seed_cd(host.limbo_root, &name),
            ..Default::default()
        },
        ..Default::default()
    };
    prepare(&folder, m, io)?;
    let _ = writeln!(io.out, "Limbo adds the guest now. This needs your password.");
    let _ = io.out.flush();
    (host.install)(&folder, &image.path).map_err(|e| {
        format!(
            "new: {e}. The guest isn't added yet, but everything is ready for it. To add it: sudo limbo new install {} {}",
            quote(&folder),
            quote(&image.path)
        )
    })?;
    // Limbo has its own copies now, and the guest's private key is no business of this folder
    let _ = std::fs::remove_dir_all(sys::join(&[&folder, "seed"]));
    let _ = std::fs::remove_file(sys::join(&[&folder, "seed.iso"]));
    if image.path.starts_with(&format!("{cache}/")) {
        let _ = std::fs::remove_file(&image.path);
    }
    let _ = write!(
        io.out,
        "Guest {name} is ready.\n  Start it:                limbo instance start {name}\n  Open a terminal in it:   limbo launch {name}\n  \
         Stop it:                 limbo instance stop {name}\n"
    );
    if internet {
        let _ = writeln!(
            io.out,
            "Its first start installs what it needs to show windows, which takes a few minutes. To see if it's ready: limbo launch --check {name}"
        );
    }
    Ok(())
}

/// A new key pair at `path`, and its public half.
fn key_pair(path: &str, comment: &str) -> Result<String, String> {
    if std::fs::symlink_metadata(path).is_err() {
        let args = ["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path].map(String::from);
        let (out, r) = goexec::combined_output("ssh-keygen", &args);
        r.map_err(|e| format!("ssh-keygen: {e}: {}", gotext::lossy(&out)))?;
    }
    let public = format!("{path}.pub");
    let b = std::fs::read(&public).map_err(|e| sys::go_path_error("open", &public, &e))?;
    Ok(gotext::lossy(trim_space(&b)))
}

/// The guest's folder: the key to get into it, its seed CD and its manifest. What a setup that was not finished left there is made
/// again, but for that key.
fn prepare(folder: &str, mut m: Manifest, io: &mut Io) -> Result<(), Fail> {
    prefix::ensure_dir(folder)?;
    let seed_dir = sys::join(&[folder, "seed"]);
    let _ = std::fs::remove_dir_all(&seed_dir);
    prefix::ensure_dir(&seed_dir)?;
    let comment = format!("limbo-{}", m.name);
    m.provision.ssh_public_key = key_pair(&sys::join(&[folder, IDENTITY]), &comment)?;
    let host_key = key_pair(&sys::join(&[&seed_dir, seed::HOST_KEY_FILE]), &comment)?;
    m.provision.host_key = host_key.split(' ').take(2).collect::<Vec<_>>().join(" ");
    let m = manifest::parse(m.json().as_bytes())?;
    let mut quiet = vec![];
    let mut to =
        Io { env: io.env, euid: io.euid, stdin: &mut std::io::empty(), stdin_is_char_device: false, out: &mut quiet, err: &mut *io.err };
    seed::seed(&m, &seed_dir, &sys::join(&[folder, "seed.iso"]), &Default::default(), &mut to)?;
    let text = gojson::indent(&m.json(), "  ") + "\n";
    prefix::write_file_atomic(&sys::join(&[folder, MANIFEST]), text.as_bytes())?;
    Ok(())
}

/// Whether Limbo's service has an instance `name`.
fn exists(sock: &str, name: &str) -> Result<bool, String> {
    let resp = client::send(sock, "GET", &format!("/v1/instances/{name}"), None)?;
    match resp.head.code {
        200 => Ok(true),
        404 => Ok(false),
        _ => Err(format!("limbo.service answered {}", resp.head.status)),
    }
}

/// The last step through the desktop's own password window, by this same program.
fn with_password(folder: &str, image: &str) -> Result<(), String> {
    as_root(&["new", "install", folder, image])
}

pub(super) fn as_root(args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("couldn't find limbo's own path: {e}"))?;
    let st = Command::new("pkexec").arg(exe).args(args).stdin(Stdio::null()).status();
    match st {
        Ok(s) if s.success() => Ok(()),
        Ok(s) if matches!(s.code(), Some(126) | Some(127)) => Err("no password was entered".into()),
        Ok(_) => Err("Limbo's administrator step failed".into()),
        Err(e) => Err(format!("pkexec: {}", sys::go_err(&e))),
    }
}

// ---- as root ----

fn install_as_root(folder: &str, image: &str, io: &mut Io) -> Result<(), Fail> {
    if io.euid != 0 {
        return Err("new install: this needs an administrator. It's the last step of limbo new, which asks for your password itself".into());
    }
    let mut owner = (io.env)("SUDO_USER");
    if owner.is_empty() {
        owner = crate::osuser::lookup_id(&(io.env)("PKEXEC_UID")).map(|u| u.0).unwrap_or_default();
    }
    if owner.is_empty() || owner == "root" {
        return Err("new install: run this with sudo from the account that the guest is for".into());
    }
    install(folder, image, &owner, instances::DEFAULT_LIMBO_ROOT, commands::ADMIN_SOCK, io)
}

/// Copies the image and the seed CD into Limbo's folder and registers the guest. The folder is the person's, who could change it
/// meanwhile: each file is opened once, no link is followed, and the image's checksum is taken of the copy.
fn install(folder: &str, image: &str, owner: &str, limbo_root: &str, sock: &str, io: &mut Io) -> Result<(), Fail> {
    let not = |e: String| Fail::Msg(format!("new install: {e}"));
    let path = sys::join(&[folder, MANIFEST]);
    let text = read_plain(&path, MAX_MANIFEST).map_err(not)?;
    let m = manifest::parse(&text)?;
    let images = sys::join(&[limbo_root, "images"]);
    let seed_at = instances::seed_cd(limbo_root, &m.name);
    let plain_name = sys::clean(&m.image.path) == m.image.path && sys::dir(&m.image.path) == images && m.image.path.ends_with(".qcow2");
    if !plain_name || m.provision.seed_iso != seed_at || m.os != manifest::OS_LINUX || m.disposable {
        return Err(not(format!("{path} wasn't written by limbo new")));
    }
    if exists(sock, &m.name)
        .map_err(|e| not(format!("couldn't ask Limbo's service ({e}). To turn it on: sudo systemctl enable --now limbo")))?
    {
        return Err(not(format!("there's already a guest called {}", m.name)));
    }
    let _ = writeln!(io.out, "Copying the image to {}", m.image.path);
    let _ = io.out.flush();
    let new_image = put_image(image, &m.image).map_err(not)?;
    let r = put_seed(&sys::join(&[folder, "seed.iso"]), &seed_at).and_then(|()| {
        let body = Obj::new().raw("manifest", &m.json()).str("owner", owner).end();
        commands::do_json(sock, "POST", "/v1/instances", Some(body)).map(drop)
    });
    if let Err(e) = r {
        let _ = std::fs::remove_file(&seed_at);
        if new_image {
            let _ = std::fs::remove_file(&m.image.path);
        }
        return Err(not(e));
    }
    Ok(())
}

fn read_plain(path: &str, most: u64) -> Result<Vec<u8>, String> {
    let f = sys::open_plain(path, false).map_err(|e| sys::go_path_error("open", path, &e))?;
    let mut b = vec![];
    f.take(most + 1).read_to_end(&mut b).map_err(|e| sys::go_path_error("read", path, &e))?;
    if b.len() as u64 > most {
        return Err(format!("{path} is too large"));
    }
    Ok(b)
}

/// The image at its place; false when it is there already.
pub(super) fn put_image(from: &str, image: &manifest::Image) -> Result<bool, String> {
    let to = &image.path;
    if std::fs::symlink_metadata(to).is_ok() {
        let there = sys::open_plain(to, false).and_then(|f| crate::image::hash_open(&f)).map_err(|e| sys::go_path_error("read", to, &e))?;
        if there == image.sha256 {
            return Ok(false);
        }
        return Err(format!("{to} isn't the image this guest is made for, and other guests might use it"));
    }
    let dir = sys::dir(to);
    sys::go_mkdir_all(&dir, 0o755)?;
    let src = sys::open_plain(from, false).map_err(|e| sys::go_path_error("open", from, &e))?;
    let size = src.metadata().map_err(|e| sys::go_path_error("stat", from, &e))?.size();
    let free = sys::free_bytes(&dir).map_err(|e| sys::go_path_error("statfs", &dir, &e))?;
    if free < size.saturating_add(SPARE) {
        let (size, free) = (text::size(size as i64), text::size(free as i64));
        return Err(format!("the image needs {size}, but {dir} only has {free} free"));
    }
    let (out, tmp) = sys::create_temp(&dir, ".new-*").map_err(|e| sys::go_path_error("open", &dir, &e))?;
    let r = copy(&src, size, &out).map_err(|e| sys::go_path_error("write", &tmp, &e)).and_then(|sum| {
        if sum != image.sha256 {
            return Err(format!("{from} has the SHA-256 {sum}, not {}. Nothing was installed", image.sha256));
        }
        sys::chmod(&tmp, 0o644).and_then(|()| std::fs::rename(&tmp, to)).map_err(|e| sys::go_path_error("rename", &tmp, &e))
    });
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r.map(|()| true)
}

/// The first `size` bytes of `src` into `out`, on the disk when this returns, and their SHA-256.
fn copy(src: &File, size: u64, mut out: &File) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut content = src.take(size);
    loop {
        match content.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                h.update(&buf[..n]);
                out.write_all(&buf[..n])?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    out.sync_all()?;
    Ok(sys::hex(&h.finalize()))
}

/// The seed CD at its place, for root (and the guest that gets it) only: the guest's private key is on it.
fn put_seed(from: &str, to: &str) -> Result<(), String> {
    let b = read_plain(from, 64 << 20)?;
    let dir = sys::dir(to);
    sys::go_mkdir_all(&dir, 0o711)?;
    let (mut f, tmp) = sys::create_temp(&dir, ".new-*").map_err(|e| sys::go_path_error("open", &dir, &e))?;
    let r = f.write_all(&b).and_then(|()| f.sync_all()).and_then(|()| std::fs::rename(&tmp, to));
    r.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        sys::go_path_error("write", to, &e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distros::{fake, Signed};
    use std::io::{BufRead, BufReader};
    use std::sync::{Arc, Mutex};

    /// A home folder, a folder of Limbo's, a server with one distribution, and a stand-in for Limbo's service.
    struct World {
        dir: String,
        server: fake::Server,
        /// what the service has, by name
        there: Arc<Mutex<Vec<String>>>,
        /// what it refuses the next guest with
        no: Arc<Mutex<Option<&'static str>>>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl World {
        fn new(name: &str) -> World {
            let dir = fake::scratch(&format!("new-{name}"));
            for d in ["home", "limbo"] {
                std::fs::create_dir(format!("{dir}/{d}")).unwrap();
            }
            let w = World { dir, server: fake::Server::start(), there: Arc::default(), no: Arc::default(), asked: Arc::default() };
            let l = std::os::unix::net::UnixListener::bind(w.sock()).unwrap();
            let (there, no, asked) = (w.there.clone(), w.no.clone(), w.asked.clone());
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let mut r = BufReader::new(c.try_clone().unwrap());
                    let (mut first, mut long) = (String::new(), 0);
                    r.read_line(&mut first).unwrap();
                    loop {
                        let mut l = String::new();
                        r.read_line(&mut l).unwrap();
                        if let Some(n) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                            long = n.trim().parse().unwrap();
                        }
                        if l.trim().is_empty() {
                            break;
                        }
                    }
                    let mut body = vec![0; long];
                    r.read_exact(&mut body).unwrap();
                    let name = first.split(' ').nth(1).unwrap().rsplit('/').next().unwrap().to_string();
                    let get = first.starts_with("GET");
                    let why = if get { None } else { no.lock().unwrap().take() };
                    let (code, text) = match (get, there.lock().unwrap().contains(&name), why) {
                        (true, true, _) => ("200 OK", "{}".to_string()),
                        (true, false, _) => ("404 Not Found", r#"{"error":"no such instance"}"#.into()),
                        (false, _, Some(why)) => ("400 Bad Request", format!(r#"{{"error":"{why}"}}"#)),
                        (false, _, None) => ("200 OK", "{}".into()),
                    };
                    if first.starts_with("POST") {
                        asked.lock().unwrap().push(String::from_utf8(body).unwrap());
                    }
                    let _ = write!(c, "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
                }
            });
            w
        }
        fn sock(&self) -> String {
            format!("{}/admin.sock", self.dir)
        }
        fn root(&self) -> String {
            format!("{}/limbo", self.dir)
        }
        fn guest(&self, name: &str) -> String {
            format!("{}/home/.local/share/limbo/guests/{name}", self.dir)
        }
        fn io<T>(&self, euid: u32, typed: &str, f: impl FnOnce(&mut Io) -> T) -> (T, String) {
            let home = format!("{}/home", self.dir);
            let env = |k: &str| if k == "HOME" { home.clone() } else { String::new() };
            let (mut out, mut err) = (vec![], vec![]);
            let mut stdin = typed.as_bytes();
            let r = f(&mut Io { env: &env, euid, stdin: &mut stdin, stdin_is_char_device: false, out: &mut out, err: &mut err });
            (r, String::from_utf8([out, err].concat()).unwrap())
        }
        fn install(&self, folder: &str, image: &str) -> Result<(), String> {
            self.io(0, "", |io| install(folder, image, "ada", &self.root(), &self.sock(), io)).0.map_err(text_of)
        }
        /// `limbo new` with those words, and what is typed (None: nobody is asked).
        fn new_guest(&self, pos: &[&str], typed: Option<&str>, password: bool) -> (Result<(), String>, String) {
            let pos: Vec<String> = pos.iter().map(|s| s.to_string()).collect();
            let distros = [self.server.distro(Signed::List("list.sig", fake::KEY))];
            let host = Host {
                distros: &distros,
                limbo_root: &self.root(),
                web: fake::web(),
                exists: &|n| exists(&self.sock(), n),
                install: &|f, i| if password { self.install(f, i) } else { Err("no password was entered".into()) },
                limits: (8, 32_000),
            };
            let ask = Ask { memory_mb: 0, cpus: 0, disk_gb: 0, no_internet: false, questions: typed.is_some() };
            let state = format!("{}/home/state", self.dir);
            let (r, out) = self.io(1000, typed.unwrap_or_default(), |io| make(&pos, ask, &state, &host, io));
            (r.map_err(text_of), out)
        }
        fn files(&self, dir: &str) -> Vec<String> {
            sys::read_dir_sorted(&format!("{}/{dir}", self.dir)).unwrap_or_default().into_iter().map(|(n, _)| n).collect()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn text_of(f: Fail) -> String {
        match f {
            Fail::Msg(m) => m,
            _ => "failed".into(),
        }
    }

    const IMAGE: &str = "arch-9f678eb67626.qcow2";

    #[test]
    fn a_guest_is_set_up_as_suggested_without_a_question() {
        let w = World::new("plain");
        let (r, out) = w.new_guest(&["arch"], None, true);
        assert_eq!(r, Ok(()), "{out}");
        assert!(out.contains("4096 MB of memory, 2 processors, a disk of up to 20 GB, with internet access"), "{out}");
        assert!(out.contains("its signature is valid (signed on 2026-12-30)") && out.contains("limbo launch arch"), "{out}");
        // Limbo's copies, with the rights they need
        let mode = |p: String| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(format!("{}/images/{IMAGE}", w.root())), 0o644);
        assert_eq!(mode(format!("{}/seeds/arch.iso", w.root())), 0o600);
        assert_eq!(mode(format!("{}/seeds", w.root())), 0o711);
        assert_eq!((w.files("limbo/images"), w.files("limbo/seeds")), (vec![IMAGE.to_string()], vec!["arch.iso".to_string()]));
        // the person keeps the manifest and the key, not the guest's private one, and not the image twice
        assert_eq!(w.files("home/.local/share/limbo/guests/arch"), ["id_ed25519", "id_ed25519.pub", "manifest.json"]);
        assert_eq!(w.files("home/.cache/limbo/images"), [".lock"]);
        // what the service was sent
        let sent = w.asked.lock().unwrap().join("\n");
        let m = manifest::load(&format!("{}/manifest.json", w.guest("arch"))).unwrap();
        assert_eq!(sent, Obj::new().raw("manifest", &m.json()).str("owner", "ada").end());
        assert_eq!((m.network.mode.as_str(), m.disposable, m.access.sudo), ("internet-only", false, true));
        assert_eq!(m.provision.packages.as_deref().unwrap(), ["waypipe", "foot", "a-font"]);
        assert_eq!(m.image.sha256, fake::SHA256);
        assert!(crate::launch::known_hosts_line(&Manifest { subnet: 7, ..m.clone() }).is_ok());
        let log = std::fs::read_to_string(format!("{}/home/state/events.jsonl", w.dir)).unwrap();
        assert!(log.contains("image.fetch") && log.contains(r#""result":"fetched""#), "{log}");
        // limbo launch NAME finds it, but a file of that name goes first, and a name that leads elsewhere is none
        let found = |n: &str| w.io(1000, "", |io| by_name(n, io)).0;
        let g = w.guest("arch");
        assert_eq!(found("arch"), Some((format!("{g}/manifest.json"), format!("{g}/id_ed25519"))));
        assert_eq!((found("other"), found("../guests/arch"), found("src")), (None, None, None));

        // a second one takes Limbo's image, and the next free name
        w.there.lock().unwrap().push("arch".into());
        w.server.asked();
        assert_eq!(w.new_guest(&["arch"], None, true).0, Ok(()));
        assert!(w.server.asked().is_empty());
        assert_eq!(w.files("limbo/seeds"), ["arch-2.iso", "arch.iso"]);
        let e = w.new_guest(&["arch", "arch"], None, true).0.unwrap_err();
        assert!(e.contains("there's already a guest called arch"), "{e}");
    }

    #[test]
    fn what_is_not_said_is_asked() {
        let w = World::new("asked");
        // two answers that are none, a name, too much memory, then a number; one processor, Enter, no internet, go on
        let typed = "7\narch\nMy Guest\nwork\n999999\n3000\n1\n\nno\nyes\n";
        let (r, out) = w.new_guest(&[], Some(typed), true);
        assert_eq!(r, Ok(()), "{out}");
        assert!(out.contains("999999 isn't a number from 512 to 32000") && out.contains("up to 12 lowercase letters"), "{out}");
        assert!(out.contains("Guest work: Test Linux, 3000 MB of memory, 1 processor, a disk of up to 20 GB, without a network"), "{out}");
        let m = manifest::load(&format!("{}/manifest.json", w.guest("work"))).unwrap();
        assert_eq!((m.network.mode.as_str(), m.provision.packages.is_none()), ("none", true));
        // no at the end, or no answer at all, fetches and leaves nothing
        w.server.asked();
        for typed in ["arch\nx\n\n\n\n\nno\n", "arch\nx\n"] {
            let (r, _) = w.new_guest(&[], Some(typed), true);
            assert!(r.unwrap_err().contains("Nothing was set up"));
        }
        assert!(w.server.asked().is_empty() && !std::path::Path::new(&w.guest("x")).exists());
        // without a terminal and without a word: which there are
        let (r, out) = w.new_guest(&[], None, true);
        assert!(r.is_ok() && out.contains("Test Linux") && out.contains("limbo new DISTRIBUTION"), "{out}");
        for (pos, why) in [(["gentoo", "x"], "isn't one of the distributions"), (["arch", "Has Space"], "can't be a guest's name")] {
            let e = w.new_guest(&pos, None, true).0.unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn a_setup_without_the_password_can_be_finished() {
        let w = World::new("unfinished");
        let (r, _) = w.new_guest(&["arch", "lab"], None, false);
        let e = r.unwrap_err();
        assert!(e.contains("no password was entered") && e.contains("sudo limbo new install"), "{e}");
        assert!(w.files("limbo").is_empty());
        let key = std::fs::read(format!("{}/id_ed25519", w.guest("lab"))).unwrap();
        // the command it names, or the same command again
        let cached = format!("{}/home/.cache/limbo/images/{IMAGE}", w.dir);
        w.install(&w.guest("lab"), &cached).unwrap();
        assert_eq!(w.files("limbo/seeds"), ["lab.iso"]);
        w.server.asked();
        assert_eq!(w.new_guest(&["arch", "lab"], None, true).0, Ok(()));
        assert!(w.server.asked().is_empty());
        assert_eq!(std::fs::read(format!("{}/id_ed25519", w.guest("lab"))).unwrap(), key);
    }

    #[test]
    fn the_root_step_takes_only_what_limbo_new_made() {
        let w = World::new("root");
        w.new_guest(&["arch", "lab"], None, false).0.unwrap_err();
        let (folder, cached) = (w.guest("lab"), format!("{}/home/.cache/limbo/images/{IMAGE}", w.dir));
        let manifest = format!("{folder}/manifest.json");
        let good = std::fs::read_to_string(&manifest).unwrap();
        let nothing = |why: &str| {
            let e = w.install(&folder, &cached).unwrap_err();
            assert!(e.contains(why), "{e}");
            assert!(w.files("limbo/images").is_empty() && w.files("limbo/seeds").is_empty(), "{why}");
        };
        // another place for the image or the CD than Limbo's own
        for (from, to) in [("limbo/images/arch", "limbo/images/../arch"), ("limbo/images/", "limbo/"), ("seeds/lab.iso", "seeds/other.iso")]
        {
            assert!(good.contains(from));
            std::fs::write(&manifest, good.replace(from, to)).unwrap();
            nothing("wasn't written by limbo new");
        }
        // a link in the place of the manifest
        std::fs::rename(&manifest, format!("{folder}/other")).unwrap();
        std::os::unix::fs::symlink(format!("{folder}/other"), &manifest).unwrap();
        nothing("not a plain file");
        std::fs::remove_file(&manifest).unwrap();
        std::fs::write(&manifest, &good).unwrap();
        // the service refuses the guest, or has one of that name
        *w.no.lock().unwrap() = Some("not today");
        nothing("not today");
        w.there.lock().unwrap().push("lab".into());
        nothing("there's already a guest called lab");
        w.there.lock().unwrap().clear();
        // the image was changed after it was checked, or is a link
        let mut b = fake::image();
        b[5000] ^= 1;
        std::fs::write(&cached, b).unwrap();
        nothing("Nothing was installed");
        std::fs::remove_file(&cached).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &cached).unwrap();
        nothing("not a plain file");
        std::fs::remove_file(&cached).unwrap();
        std::fs::write(&cached, fake::image()).unwrap();
        // another file has the image's place: it stays, for the guests that may use it
        let at = format!("{}/images/{IMAGE}", w.root());
        std::fs::write(&at, "another").unwrap();
        assert!(w.install(&folder, &cached).unwrap_err().contains("isn't the image this guest is made for"));
        assert_eq!(std::fs::read(&at).unwrap(), b"another");
        std::fs::remove_file(&at).unwrap();
        w.install(&folder, &cached).unwrap();
    }
}
