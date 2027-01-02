//! The image that a stranger's file is opened in (LIM-73): a small Debian with one viewer per kind of file. It is made on this computer and
//! by nobody else: Debian's own cloud image is started once, installs its updates and the viewers from Debian's signed archive, forgets
//! what is its own, and its disk becomes the image. `limbo view` starts a new throwaway guest from it for every file.
//!
//! What gets old is made anew the same way, from the image itself, so that nothing has to be fetched on this computer's side.

use crate::engine::{Ctx, Engine, EngineErr};
use crate::gojson::{self, Obj};
use crate::manifest::{self, Manifest};
use crate::runs::{self, Executor};
use crate::{detail, events, go_struct, gotime, image, machine, sys, virt};
use std::time::{Duration, Instant};

/// What there is, for everybody to read: Yggdrasil's file manager offers to open a file this way when its type is in here
/// (docs/CONTRACTS.md). Without an image there is no such file.
pub const FILE: &str = "/var/lib/limbo/viewer.json";
const FORMAT: i64 = 1;
/// The account in the guest.
pub const USER: &str = "limbo";
/// The program in it that shows a file.
pub const OPEN: &str = "/usr/lib/limbo/open";
/// The program in it that draws the pages of a PDF or a document for a harmless copy (crate::harmless).
pub const PAGES: &str = "/usr/lib/limbo/pages";
/// The types that a harmless copy can be made of.
pub const COPIES: [&str; 16] = [
    PDF,
    "application/msword",
    "application/rtf",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.graphics",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-word.document.macroenabled.12",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12",
    "text/rtf",
];
const PDF: &str = "application/pdf";
/// The program in it that reads the words of a page for a harmless copy with text (crate::harmless::text), and the types that have one.
pub const WORDS: &str = "/usr/lib/limbo/words";
pub const TEXTS: [&str; 16] = COPIES;
/// The scripts that it can read besides Latin, by the languages that are written in them. A letter outside of them is not taken from the
/// guest (crate::harmless::text).
const SCRIPTS: [(&str, &str); 27] = [
    ("arab", "ar fa ur ps sd ug ckb ks az_IR pa_PK"),
    ("armn", "hy"),
    ("beng", "bn as mni"),
    ("cyrl", "ru uk be bg mk sr kk ky mn tg tt ce cv os sah mhr ab crh_RU kv mdf"),
    ("deva", "hi mr ne mai bho kok sa doi brx raj anp gbm hne sat the"),
    ("ethi", "am ti gez tig wal byn"),
    ("geor", "ka"),
    ("grek", "el"),
    ("gujr", "gu"),
    ("guru", "pa"),
    ("hang", "ko"),
    ("hans", "zh cmn"),
    ("hant", "zh_TW zh_HK zh_MO cmn_TW yue nan_TW hak_TW lzh_TW"),
    ("hebr", "he iw yi"),
    ("jpan", "ja"),
    ("khmr", "km"),
    ("knda", "kn tcy"),
    ("laoo", "lo"),
    ("mlym", "ml"),
    ("mymr", "my shn mnw"),
    ("orya", "or"),
    ("sinh", "si"),
    ("taml", "ta"),
    ("telu", "te"),
    ("thai", "th"),
    ("tibt", "bo dz"),
    // (Latin letters, with more marks than the others')
    ("viet", "vi"),
];

/// The script of this computer's own language, when it is not Latin.
pub fn own_script() -> Option<&'static str> {
    // (systemd's place for it, and Debian's older one)
    let lang = |f: &str| {
        let text = std::fs::read_to_string(f).ok()?;
        text.lines().find_map(|l| l.trim().strip_prefix("LANG=").map(|v| v.trim_matches(['"', '\'']).to_string()))
    };
    script_of(&lang("/etc/locale.conf").or_else(|| lang("/etc/default/locale"))?)
}

fn script_of(lang: &str) -> Option<&'static str> {
    match lang.split('@').nth(1) {
        Some("latin") => return None,
        Some("cyrillic") => return Some("cyrl"),
        Some("devanagari") => return Some("deva"),
        _ => {}
    }
    let place = lang.split(['.', '@']).next()?;
    let of = |name: &str| SCRIPTS.iter().find(|(_, l)| l.split(' ').any(|l| l == name)).map(|(s, _)| *s);
    of(place).or_else(|| of(place.split('_').next()?))
}
/// The types that it has a viewer for (src/viewer/open), some under an older and a newer name. No sound: nobody would hear it. No web
/// pages: they would be shown as text.
pub const TYPES: [&str; 50] = [
    "application/pdf",
    "application/postscript",
    "image/vnd.djvu",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
    "image/tiff",
    "image/svg+xml",
    "image/avif",
    "image/heif",
    "image/heic",
    "image/x-icon",
    "image/vnd.microsoft.icon",
    "image/x-eps",
    "video/mp4",
    "video/x-matroska",
    "video/matroska",
    "video/webm",
    "video/quicktime",
    "video/x-msvideo",
    "video/vnd.avi",
    "video/mpeg",
    "video/ogg",
    "video/3gpp",
    "application/msword",
    "application/rtf",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.graphics",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-word.document.macroenabled.12",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12",
    "text/plain",
    "text/x-log",
    "text/csv",
    "text/markdown",
    "text/rtf",
    "text/xml",
    "application/xml",
    "application/json",
    "application/yaml",
    "application/toml",
];

/// Why a guest that runs may not answer: Limbo makes room for it in ufw, and in no other firewall.
pub const SILENT: &str =
    "If your computer has a firewall other than ufw, it might be keeping guests from getting an address (docs/HOST-FIREWALL.md)";
/// How long the updates and the programs may take over a slow line.
const BUILD_TAKES: Duration = Duration::from_secs(3600);
const STARTS: Duration = Duration::from_secs(180);
const GOES_OFF: Duration = Duration::from_secs(90);
const TAKES_DOWN: Duration = Duration::from_secs(60);
/// How the names begin of what lies among the images only while one is made.
const PART: &str = ".viewer-";
/// What the image needs while it is made, on the disk of Limbo's images.
const ROOM: u64 = 6 << 30;
const DISK_GB: i64 = 20;
/// The end of an error of the guest's own that is shown.
const SHOWN: usize = 500;

const BUILD: &str = include_str!("viewer/build.sh");
const FINISH: &str = include_str!("viewer/finish.sh");
/// Files of the image: where, for whom, what.
const FILES: [(&str, &str, &str); 8] = [
    ("/usr/lib/limbo/enter", "755", include_str!("viewer/enter")),
    (OPEN, "755", include_str!("viewer/open")),
    (PAGES, "755", include_str!("viewer/pages")),
    (WORDS, "755", include_str!("viewer/words")),
    ("/usr/lib/libreoffice/share/registry/limbo.xcd", "644", include_str!("viewer/limbo.xcd")),
    ("/etc/systemd/system/limbo-enter.service", "644", include_str!("viewer/limbo-enter.service")),
    ("/etc/systemd/network/10-limbo.network", "644", include_str!("viewer/limbo.network")),
    ("/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/ristretto.xml", "644", include_str!("viewer/ristretto.xml")),
];

/// The whole of what the guest does to become the image.
fn script(own: Option<&str>) -> String {
    let mut s = format!("own_script={}\n{BUILD}", own.unwrap_or_default());
    for (path, mode, text) in FILES {
        let end = "LIMBO-END-OF-FILE";
        s.push_str(&format!("mkdir -p {}\ncat > {path} <<'{end}'\n{text}{end}\nchmod {mode} {path}\n", sys::dir(path)));
    }
    s + FINISH
}

/// [`FILE`]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Viewer {
    format: i64,
    types: Vec<String>,
    /// [`COPIES`]; empty in an image that is from before LIM-75
    copies: Vec<String>,
    /// [`TEXTS`]; empty in an image that is from before LIM-80
    texts: Vec<String>,
    pub image: manifest::Image,
    /// the day it was made (YYYY-MM-DD), and from what at first
    pub made: String,
    pub base: String,
}
go_struct!(Viewer as "viewer" {
    format: "format" => "int", types: "types" => "[]string", copies: "copies" => "[]string", texts: "texts" => "[]string", image: "image" => "manifest.Image", made: "made" => "string", base: "base" => "string",
});

impl Viewer {
    /// What `file` says; None when there is no such file.
    pub fn load(file: &str) -> Result<Option<Viewer>, String> {
        let text = match std::fs::read(file) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(sys::go_path_error("open", file, &e)),
        };
        let v = gojson::unmarshal(&text, Viewer::default(), "viewer").map_err(|e| format!("{file}: {}", e.0))?;
        if v.format != FORMAT || !v.image.path.starts_with('/') {
            return Err(format!(
                "this version of Limbo can't read {file}. To start over: sudo limbo viewer remove, then limbo viewer setup"
            ));
        }
        Ok(Some(v))
    }

    fn json(&self) -> String {
        let image = Obj::new().str("path", &self.image.path).str("sha256", &self.image.sha256).end();
        let o = Obj::new().int("format", self.format).strs("types", &self.types);
        let o = if self.copies.is_empty() { o } else { o.strs("copies", &self.copies) };
        let o = if self.texts.is_empty() { o } else { o.strs("texts", &self.texts) }.raw("image", &image);
        gojson::indent(&o.str("made", &self.made).str("base", &self.base).end(), "  ") + "\n"
    }

    /// Whole or not at all, and readable by everybody from the first moment.
    fn save(&self, file: &str) -> std::io::Result<()> {
        let (mut f, tmp) = sys::create_temp(&sys::dir(file), ".viewer-*")?;
        let r = std::io::Write::write_all(&mut f, self.json().as_bytes())
            .and_then(|()| sys::chmod(&tmp, 0o644))
            .and_then(|()| f.sync_all())
            .and_then(|()| std::fs::rename(&tmp, file));
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    /// Whether harmless copies can be made in it.
    pub fn makes_copies(&self) -> bool {
        self.copies.iter().any(|t| t == PDF)
    }

    /// Whether also of documents; not in an image that is from before LIM-81.
    pub fn copies_documents(&self) -> bool {
        self.makes_copies() && COPIES.iter().all(|t| self.copies.iter().any(|c| c == t))
    }

    /// Whether these can have text.
    pub fn reads_text(&self) -> bool {
        self.makes_copies() && self.texts.iter().any(|t| t == PDF)
    }

    /// Whether it can do all that this version of Limbo wants of it.
    pub fn is_complete(&self) -> bool {
        self.copies_documents() && self.reads_text()
    }

    /// Whether it was made that long ago, or nobody can say when.
    pub fn older_than(&self, days: i64, now: &gotime::Time) -> bool {
        gotime::parse_date(&self.made).is_none_or(|t| now.sub(&t) > days * 86_400 * 1_000_000_000)
    }
}

/// The image and the word on it go. A guest that runs from it still has it open and goes on.
pub fn remove(file: &str) -> Result<bool, String> {
    let Some(v) = Viewer::load(file).unwrap_or_default().or_else(|| machine::exists(file).then(Viewer::default)) else { return Ok(false) };
    std::fs::remove_file(file).map_err(|e| sys::go_path_error("remove", file, &e))?;
    if ours(&v.image.path, file) {
        std::fs::remove_file(&v.image.path).map_err(|e| sys::go_path_error("remove", &v.image.path, &e))?;
    }
    Ok(true)
}

fn images(file: &str) -> String {
    sys::join(&[&sys::dir(file), "images"])
}

/// An image that this made, and not whatever else the file names.
fn ours(image: &str, file: &str) -> bool {
    sys::dir(image) == images(file) && sys::base(image).starts_with("viewer-") && image.ends_with(".qcow2")
}

/// Nobody else makes or removes the image while this lives.
pub struct Alone(#[allow(dead_code)] sys::FileLock);

/// As [`Host::alone`], and nothing is looked at.
pub fn alone(state: &str) -> Result<Alone, String> {
    let lock = sys::join(&[state, "viewer.lock"]);
    let held = sys::try_lock_file(&lock).map_err(|e| sys::go_path_error("open", &lock, &e))?;
    held.map(Alone).ok_or_else(|| "the image is being made right now. Try again when that's finished".into())
}

/// The name of a copy of the distribution's image that is only there while the image is made from it.
pub fn part(file: &str) -> String {
    sys::join(&[&images(file), &format!("{PART}{}.base.qcow2", sys::rand_hex(4))])
}

/// A new key pair at `path`: the private and the public one.
pub(crate) fn key_pair(e: &Engine, ctx: &Ctx, path: &str) -> Result<(String, String), String> {
    let args = ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path].map(String::from);
    e.runner.run(ctx, "", "ssh-keygen", &args).map_err(|e| e.text)?;
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| sys::go_path_error("open", p, &e));
    Ok((read(path)?, read(&format!("{path}.pub"))?.trim_end().to_string()))
}

/// What it needs outside of the engine (the tests give their own).
pub struct Host<'a> {
    pub engine: &'a Engine,
    pub exec: &'a dyn Executor,
    /// [`FILE`], beside the folder of the images
    pub file: &'a str,
    /// the guest's disk and what lies below it, as the one image at this path
    pub flatten: &'a dyn Fn(&Manifest, &str) -> Result<(), String>,
    /// [`own_script`]
    pub script: Option<&'static str>,
}

impl Host<'_> {
    /// The right to make or remove the image, one at a time. What an earlier try left when it was killed or the power went, goes: its
    /// guest, and files among the images that nothing names.
    pub fn alone(&self) -> Result<Alone, String> {
        let e = self.engine;
        runs::mkdir_traversable(&e.state_dir).map_err(|err| sys::go_path_error("mkdir", &e.state_dir, &err))?;
        let lock = alone(&e.state_dir)?;
        let note = self.note();
        if let Some(id) = std::fs::read_to_string(&note).ok().filter(|id| runs::run_id_ok(id)) {
            let m = crate::engine::load_guest(&e.state_dir, &id).unwrap_or(Manifest {
                name: id.clone(),
                disposable: true,
                ..Default::default()
            });
            let ctx = Ctx::background().with_timeout(TAKES_DOWN);
            e.down_and_forget(&ctx, &m, true).map_err(|err| format!("couldn't stop the guest left from an earlier try: {err}"))?;
            let _ = std::fs::remove_dir_all(sys::join(&[&e.state_dir, "runs", &id]));
        }
        let _ = std::fs::remove_file(&note);
        let dir = images(self.file);
        // (one that cannot be read may name an image that is in use)
        let named = Viewer::load(self.file).map(|v| v.map(|v| v.image.path));
        for (name, _) in sys::read_dir_sorted(&dir).unwrap_or_default() {
            let path = sys::join(&[&dir, &name]);
            if name.starts_with(PART) || (ours(&path, self.file) && matches!(&named, Ok(n) if n.as_deref() != Some(&*path))) {
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(lock)
    }

    /// The file with the name of the guest that the image is made in.
    fn note(&self) -> String {
        sys::join(&[&self.engine.state_dir, "viewer.guest"])
    }

    /// Makes the image from `from` (`base` in words): Debian's own, or the last one of this when it is `renewed`. When `ctx` ends, so
    /// does the guest, and nothing has changed.
    pub fn build(&self, ctx: &Ctx, _alone: &Alone, from: &manifest::Image, base: &str, renewed: bool) -> Result<Viewer, String> {
        let r = self.build_from(ctx, from, base, renewed);
        let d = match &r {
            Ok(v) => detail([("result", "made"), ("sha256", &v.image.sha256), ("base", base)]),
            Err(e) => detail([("result", "failed"), ("reason", &crate::wine::record::clean(e.as_bytes(), 300)), ("base", base)]),
        };
        self.engine.events.emit(events::VIEWER_IMAGE, "", d).map_err(|e| sys::go_err(&e))?;
        r
    }

    fn build_from(&self, ctx: &Ctx, from: &manifest::Image, base: &str, renewed: bool) -> Result<Viewer, String> {
        let e = self.engine;
        let dir = images(self.file);
        let free = sys::free_bytes(&dir).map_err(|e| sys::go_path_error("statfs", &dir, &e))?;
        if free < ROOM {
            let size = |n: u64| crate::cli::text::size(n as i64);
            return Err(format!("making the image needs {} on the disk of {dir}, but only {} is free", size(ROOM), size(free)));
        }
        let old = Viewer::load(self.file).unwrap_or_default();
        // named as a run, with a run's folder: what a crash leaves of it goes when limbo serve next starts (Manager::reap_orphans), or with
        // the next try
        let id = format!("r{}", sys::rand_hex(4));
        let runs = sys::join(&[&e.state_dir, "runs"]);
        let work = sys::join(&[&runs, &id]);
        for d in [&runs, &work] {
            runs::mkdir_traversable(d).map_err(|e| sys::go_path_error("mkdir", d, &e))?;
        }
        std::fs::write(self.note(), &id).map_err(|e| sys::go_path_error("write", &self.note(), &e))?;
        let part = sys::join(&[&dir, &format!("{PART}{id}.part")]);
        let mut m = Manifest {
            name: id.clone(),
            os: manifest::OS_LINUX.into(),
            image: from.clone(),
            cpus: 4.min(crate::instances::host_limits().0),
            memory_mb: 2048,
            disk_gb: DISK_GB,
            network: manifest::Network { mode: manifest::NET_INTERNET_ONLY.into(), allow: None },
            clipboard: manifest::CLIP_OFF.into(),
            disposable: true,
            access: manifest::Access { user: USER.into(), sudo: !renewed },
            app: manifest::App { name: "viewer".into(), exec: OPEN.into() },
            provision: manifest::Provision { seed_iso: sys::join(&[&work, "seed.iso"]), ..Default::default() },
            // (its kernel starts only with a graphics adapter: crate::distros)
            display: true,
            trim: true,
            background: renewed,
            ..Default::default()
        };
        let made = self.inside(ctx, &mut m, &work, renewed).and_then(|()| (self.flatten)(&m, &part));
        let down = e.down_run(&Ctx::background().with_timeout(TAKES_DOWN), &m);
        if !matches!(down, Err(EngineErr::MayRun(_))) {
            e.clean_state(&m);
        }
        if down.is_ok() {
            let _ = std::fs::remove_dir_all(&work);
            let _ = std::fs::remove_file(self.note());
        }
        let stopped = || if ctx.cancelled() { Err("it was stopped".to_string()) } else { Ok(()) };
        let r = made.and_then(|()| stopped()).and_then(|()| self.take(&part, &dir, base));
        // (whatever a stop broke off, the stop is what ended it)
        let r = r.map_err(|e| stopped().err().unwrap_or(e));
        if r.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        let new = r?;
        if let Some(old) = old.filter(|o| o.image.path != new.image.path && ours(&o.image.path, self.file)) {
            let _ = std::fs::remove_file(&old.image.path);
        }
        Ok(new)
    }

    /// Starts the guest, has it become the image, and waits until it is off.
    fn inside(&self, ctx: &Ctx, m: &mut Manifest, work: &str, renewed: bool) -> Result<(), String> {
        let (e, said) = (self.engine, |e: EngineErr| e.to_string());
        let ctx = &ctx.with_timeout(BUILD_TAKES);
        let key = sys::join(&[work, "key"]);
        m.provision.ssh_public_key = key_pair(e, ctx, &key)?.1;
        let (host_key, _) = key_pair(e, ctx, &sys::join(&[work, "host_key"]))?;
        let (seed, iso) = (sys::join(&[work, "seed"]), m.provision.seed_iso.clone());
        if renewed {
            let public = &m.provision.ssh_public_key;
            let files = [("authorized_keys", public.as_str()), ("root_key", public), ("host_key", &host_key)];
            runs::pack_cd(e, ctx, &files, &seed, &iso).map_err(said)?;
        } else {
            runs::seed_iso(e, ctx, m, &seed, &iso).map_err(said)?;
        }
        e.up(ctx, m).map_err(said)?;
        let ip = virt::ip4(virt::addr(m).guest);
        // (cloud-init's account may become root; the image has none that may, but takes root's key from the CD)
        let (user, sh) = if renewed { ("root", "sh -s") } else { (USER, "sudo -n sh -s") };
        let starts = ctx.with_timeout(STARTS);
        self.exec.wait_ready(&starts, &ip, user, &key).map_err(|e| match ctx.done() || !starts.done() {
            true => format!("the guest didn't start: {}", e.text),
            false => format!("the guest didn't respond within {} seconds. {SILENT}", STARTS.as_secs()),
        })?;
        let (out, err) = self.exec.run(ctx, &ip, user, &key, sh, Some(script(self.script).as_bytes()), 1 << 20);
        if err.is_some() || out.2 != 0 {
            let why = if out.1.trim().is_empty() { err.map(|e| e.text).unwrap_or(out.0) } else { out.1 };
            let end = why.trim_end().char_indices().rev().nth(SHOWN).map_or(0, |(i, _)| i);
            let why = crate::wine::record::clean(&why.trim_end().as_bytes()[end..], 2 * SHOWN);
            return Err(format!("couldn't install the apps in the guest: {why}"));
        }
        let by = Instant::now() + GOES_OFF;
        while e.running_domains(ctx).map_err(|e| e.text)?.contains(&virt::domain_name(m)) {
            if Instant::now() > by || ctx.done() {
                return Err("the guest didn't shut down".into());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Ok(())
    }

    /// The finished file at its place, and the word on it.
    fn take(&self, part: &str, dir: &str, base: &str) -> Result<Viewer, String> {
        let f = std::fs::File::open(part).map_err(|e| sys::go_path_error("open", part, &e))?;
        let sha256 = image::hash_open(&f).map_err(|e| sys::go_path_error("read", part, &e))?;
        let path = sys::join(&[dir, &format!("viewer-{}.qcow2", &sha256[..12])]);
        f.sync_all()
            .and_then(|()| sys::chmod(part, 0o644))
            .and_then(|()| std::fs::rename(part, &path))
            .map_err(|e| sys::go_path_error("rename", part, &e))?;
        let made = gotime::Time::now().utc().rfc3339_nano()[..10].to_string();
        let v = Viewer {
            format: FORMAT,
            types: TYPES.map(String::from).to_vec(),
            copies: COPIES.map(String::from).to_vec(),
            texts: TEXTS.map(String::from).to_vec(),
            image: manifest::Image { path: path.clone(), sha256 },
            made,
            base: base.into(),
        };
        v.save(self.file).map_err(|e| {
            let _ = std::fs::remove_file(&path);
            sys::go_path_error("write", self.file, &e)
        })?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::script_of;

    #[test]
    fn a_languages_script_is_known() {
        for (lang, script) in [
            ("", None),
            ("C.UTF-8", None),
            ("de_DE.UTF-8", None),
            ("ru_RU.UTF-8", Some("cyrl")),
            ("sr_RS@latin", None),
            ("uz_UZ@cyrillic", Some("cyrl")),
            ("ks_IN@devanagari", Some("deva")),
            ("zh_CN.UTF-8", Some("hans")),
            ("zh_TW.UTF-8", Some("hant")),
            ("pa_IN", Some("guru")),
            ("pa_PK", Some("arab")),
            ("ja_JP.UTF-8", Some("jpan")),
            ("bo_CN", Some("tibt")),
            ("crh_UA", None),
            ("crh_RU", Some("cyrl")),
        ] {
            assert_eq!(script_of(lang), script, "{lang}");
        }
    }
}
