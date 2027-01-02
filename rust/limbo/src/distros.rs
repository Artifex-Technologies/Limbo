//! The Linux distributions `limbo new` offers (LIM-72), and how the cloud image of one is fetched and checked. Fetched only when a
//! person asks for it, from the distribution's own server, over HTTPS. The signing keys are kept here in the code, taken from each
//! project's own pages on 2026-12-30; a key a server sends is never believed.
//!
//! An image is new every few days or weeks, so its checksum cannot be pinned as [`crate::pinned`] does: it is read from the
//! distribution's own list, and the list (Arch: the image) has to be signed with the key kept here. Debian signs neither, and what
//! uses the image says so. A download that breaks off is kept and goes on the next time; one that is wrong is deleted.

use crate::gojson::{self, Value};
use crate::{disk, image, pinned, sys};
use sha2::{Digest, Sha512};
use std::fs::File;
use std::io::{Read, Seek};
use std::process::{Command, Stdio};

const GPGV: &str = "/usr/bin/gpgv";
/// A list of checksums, or a signature, is never larger.
const MAX_TEXT: u64 = 1 << 20;
/// No distribution's cloud image is.
const MAX_IMAGE: u64 = 8 << 30;

/// The key a distribution signs with.
#[derive(Clone, Copy, Debug)]
pub struct Key {
    pub owner: &'static str,
    /// the fingerprint of the primary key, whose subkey may be the one that signs
    pub fingerprint: &'static str,
    ring: &'static [u8],
}

/// What is signed, and where the signature is.
#[derive(Clone, Copy, Debug)]
pub enum Signed {
    /// the list of checksums, in a file of its own
    List(&'static str, Key),
    /// the list of checksums, which carries its signature inside
    Inside(Key),
    /// the image itself, in a file of its own
    Image(&'static str, Key),
    /// Nothing: only the connection says who sent it. A file beside the image, in the list of checksums like it, says which build of
    /// the image this is.
    Nothing(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sum {
    Sha256,
    Sha512,
}

impl Sum {
    fn title(self) -> &'static str {
        match self {
            Sum::Sha256 => "SHA-256",
            Sum::Sha512 => "SHA-512",
        }
    }
    fn digits(self) -> usize {
        match self {
            Sum::Sha256 => 64,
            Sum::Sha512 => 128,
        }
    }
    fn of(self, f: &File) -> std::io::Result<String> {
        if self == Sum::Sha256 {
            return image::hash_open(f);
        }
        let mut h = Sha512::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut content = f.take(f.metadata()?.len());
        loop {
            match content.read(&mut buf) {
                Ok(0) => return Ok(sys::hex(&h.finalize())),
                Ok(n) => h.update(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// One choice.
#[derive(Clone, Copy, Debug)]
pub struct Distro {
    /// what a person types, and the guest's suggested name
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    /// where its files are, with the slash at the end
    pub folder: &'static str,
    pub file: &'static str,
    pub list: &'static str,
    pub sum: Sum,
    pub signed: Signed,
    /// what a window from the guest needs in it: waypipe, a terminal, and a font for that
    pub packages: [&'static str; 3],
    /// Its kernel starts only with a graphics adapter, which a guest has with `"display": true` (Debian's resets the machine without
    /// one, over and over: tried on 2026-12-30).
    pub display: bool,
}

pub const DISTROS: [Distro; 4] = [
    Distro {
        id: "arch",
        title: "Arch Linux",
        about: "always the newest apps",
        folder: "https://geo.mirror.pkgbuild.com/images/latest/",
        file: "Arch-Linux-x86_64-cloudimg.qcow2",
        list: "Arch-Linux-x86_64-cloudimg.qcow2.SHA256",
        sum: Sum::Sha256,
        signed: Signed::Image(
            "Arch-Linux-x86_64-cloudimg.qcow2.sig",
            Key {
                owner: "arch-boxes@archlinux.org",
                fingerprint: "1B9A16984A4E8CB448712D2AE0B78BF4326C6F8F",
                ring: include_bytes!("distro_keys/arch.pgp"),
            },
        ),
        packages: ["waypipe", "foot", "ttf-dejavu"],
        display: false,
    },
    Distro {
        id: "debian",
        title: "Debian 13",
        about: "small, and changes little for years",
        folder: "https://cloud.debian.org/images/cloud/trixie/latest/",
        file: "debian-13-genericcloud-amd64.qcow2",
        list: "SHA512SUMS",
        sum: Sum::Sha512,
        signed: Signed::Nothing("debian-13-genericcloud-amd64.json"),
        packages: ["waypipe", "foot", "fonts-dejavu-core"],
        display: true,
    },
    Distro {
        id: "fedora",
        title: "Fedora 45",
        about: "new apps, with a release every six months",
        folder: "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/",
        file: "Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2",
        list: "Fedora-Cloud-45-1.4-x86_64-CHECKSUM",
        sum: Sum::Sha256,
        signed: Signed::Inside(Key {
            owner: "fedora-45-primary@fedoraproject.org",
            fingerprint: "4F50A6114CD5C6976A7F1179655A4B02F577861E",
            ring: include_bytes!("distro_keys/fedora-45.pgp"),
        }),
        packages: ["waypipe", "foot", "dejavu-sans-mono-fonts"],
        display: false,
    },
    Distro {
        id: "ubuntu",
        title: "Ubuntu 26.04 LTS",
        about: "the one most instructions are written for",
        folder: "https://cloud-images.ubuntu.com/releases/26.04/release/",
        file: "ubuntu-26.04-server-cloudimg-amd64.img",
        list: "SHA256SUMS",
        sum: Sum::Sha256,
        signed: Signed::List(
            "SHA256SUMS.gpg",
            Key {
                owner: "cdimage@ubuntu.com",
                fingerprint: "D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81",
                ring: include_bytes!("distro_keys/ubuntu.pgp"),
            },
        ),
        packages: ["waypipe", "foot", "fonts-dejavu-core"],
        display: false,
    },
];

/// The image, whole and checked.
#[derive(Debug, PartialEq)]
pub struct Image {
    pub path: String,
    pub sha256: String,
    /// false: a copy that was there already is the right one
    pub fetched: bool,
    /// the day of the signature (YYYY-MM-DD); None: nobody signs it
    pub signed: Option<String>,
    /// which build it is, for an image that nobody signs
    pub build: Option<String>,
}

/// How files come from a server.
pub struct Web {
    /// what curl may speak: `=https`, but for the tests' own server
    proto: &'static str,
    /// curl's progress bar on the terminal
    bar: bool,
}

impl Web {
    pub fn new(bar: bool) -> Web {
        Web { proto: "=https", bar }
    }
}

/// curl's own answers that this acts on.
const CURL_NO_RANGES: i32 = 33;

impl Web {
    /// `url` onto the end of `out`, from its byte `from` on.
    fn get(&self, url: &str, out: &File, from: u64, most: u64) -> Result<(), (Option<i32>, String)> {
        let not = |e: std::io::Error| (None, sys::go_err(&e));
        let mut args = pinned::curl_args(self.proto, most.saturating_sub(from));
        // a large file over a slow line may take hours, but not without anything coming
        args.extend(["--speed-limit", "1000", "--speed-time", "60"].map(String::from));
        if from > 0 {
            args.extend(["--continue-at".into(), from.to_string()]);
        }
        args.push(if self.bar && most > MAX_TEXT { "--progress-bar" } else { "--silent" }.into());
        let st = Command::new(pinned::CURL_PATH)
            .args(args)
            .args(["--url", url])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::from(out.try_clone().map_err(not)?))
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| (None, format!("{}: {}", pinned::CURL_PATH, sys::go_err(&e))))?;
        if st.success() {
            return Ok(());
        }
        Err((st.code(), format!("curl: {st}")))
    }

    /// A small file, whole, as the new file `path`.
    fn small(&self, url: &str, path: &str) -> Result<(), String> {
        let f = new_file(path)?;
        self.get(url, &f, 0, MAX_TEXT).map_err(|(_, e)| format!("couldn't download {url} ({e})"))
    }
}

fn new_file(path: &str) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(path);
    let made = std::fs::OpenOptions::new().append(true).read(true).create_new(true).mode(0o600).open(path);
    made.map_err(|e| sys::go_path_error("open", path, &e))
}

/// What a distribution's list of checksums says.
struct Listed {
    want: String,
    /// the day the list was signed
    day: Option<String>,
    /// which build of the image it is, where nobody signs it (`20261217-2695`)
    build: Option<String>,
}

/// Debian's word on an image: `{"items": [{"data": {"info": {"version": "20261217-2695", ...` with the first item for the build itself.
fn build_of(text: &[u8]) -> Option<String> {
    let mut v = gojson::parse(text).ok()?;
    for step in ["items", "data", "info", "version"] {
        let Value::Object(members) = v else { return None };
        v = members.into_iter().find(|(k, _)| k == step)?.1;
        if let Value::Array(items) = v {
            v = items.into_iter().next()?;
        }
    }
    match v {
        Value::String(s) if build_no(&s).is_some() => Some(s),
        _ => None,
    }
}

/// A build's day and number.
fn build_no(s: &str) -> Option<(u32, u32)> {
    let (day, no) = s.split_once('-')?;
    let digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    (day.len() == 8 && digits(day) && digits(no)).then(|| Some((day.parse().ok()?, no.parse().ok()?)))?
}

/// The files of one fetch, gone when it ends.
struct Notes(String);

impl Notes {
    fn new(dir: &str) -> Result<Notes, String> {
        let path = sys::join(&[dir, &format!(".check-{}", sys::rand_hex(8))]);
        sys::go_mkdir_all(&path, 0o700)?;
        Ok(Notes(path))
    }
    fn at(&self, name: &str) -> String {
        sys::join(&[&self.0, name])
    }
}

impl Drop for Notes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The day of a good signature by `key`, and by nothing else: gpgv knows only the ring it is given. `files` is the signature
/// with what it is about, or the text that carries its own; that text, without anything unsigned around it, goes to `inside`.
fn signature(key: &Key, notes: &Notes, files: &[&str], inside: Option<&str>) -> Result<String, String> {
    let ring = notes.at("ring.pgp");
    sys::write_file(&ring, key.ring, 0o600).map_err(|e| sys::go_path_error("write", &ring, &e))?;
    let mut c = Command::new(GPGV);
    c.args(["--homedir", &notes.0, "--status-fd", "1", "--keyring", &ring]);
    if let Some(p) = inside {
        c.args(["--output", p]);
    }
    let out = c.args(files).env_clear().env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output();
    let out = out.map_err(|e| format!("{GPGV} (package gnupg): {}", sys::go_err(&e)))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let said = |what: &str| text.lines().filter_map(|l| l.strip_prefix("[GNUPG:] ")?.strip_prefix(what)?.strip_prefix(' ')).next();
    let who = format!("{} ({})", key.owner, key.fingerprint);
    if said("EXPKEYSIG").is_some() {
        return Err(format!("Limbo's copy of the key of {who} has expired. Update Limbo to get the new one"));
    }
    let valid: Vec<&str> = said("VALIDSIG").unwrap_or_default().split(' ').collect();
    // (fingerprint, day, ..., the primary key's fingerprint)
    match valid[..] {
        [_, day, .., primary] if out.status.success() && said("GOODSIG").is_some() && primary == key.fingerprint => Ok(day.into()),
        _ => Err(format!("it isn't signed by {who}")),
    }
}

/// The checksum that a list gives for `file`: `HASH  FILE`, `HASH *FILE` or `SHA256 (FILE) = HASH`. Two different ones are none.
fn listed(list: &str, file: &str, sum: Sum) -> Option<String> {
    let mut found: Option<String> = None;
    let tagged = format!("{} ({file}) = ", sum.title().replace('-', ""));
    for line in list.lines() {
        let line = line.trim_end();
        let hash = match line.strip_prefix(&tagged) {
            Some(h) => h,
            None => match line.split_once(' ') {
                Some((h, name)) if name.strip_prefix([' ', '*']) == Some(file) => h,
                _ => continue,
            },
        };
        let hash = hash.to_ascii_lowercase();
        if hash.len() != sum.digits() || !hash.bytes().all(|c| c.is_ascii_hexdigit()) || found.as_ref().is_some_and(|f| *f != hash) {
            return None;
        }
        found = Some(hash);
    }
    found
}

/// An image that nobody signs: its checksum may only change with its build. `seen` has those of the last one that was used here.
fn unchanged(seen: &str, build: &str, want: &str) -> Result<(), String> {
    let before = std::fs::read_to_string(seen).unwrap_or_default();
    let Some((b, sum)) = before.trim_end().split_once(' ') else { return Ok(()) };
    if sum == want || build_no(build) > build_no(b) {
        return Ok(());
    }
    Err(format!(
        "the image isn't the one you downloaded last time, and its build isn't newer ({b} then, {build} now). These images aren't signed, so this \
         can be a mistake by the distribution or someone else's image. Nothing was downloaded. If the distribution explains it, delete {seen} and try again"
    ))
}

impl Distro {
    pub fn find(id: &str) -> Option<&'static Distro> {
        DISTROS.iter().find(|d| d.id == id)
    }

    /// The image in `cache` (a folder of the person's own), or in `kept`, where Limbo has those of its guests: the one the
    /// distribution gives out now, fetched when neither has it. `say` gets what a person should know meanwhile.
    pub fn image(&self, cache: &str, kept: &str, web: &Web, say: &mut dyn FnMut(&str)) -> Result<Image, String> {
        let not = |e: String| format!("{}: {e}", self.title);
        crate::wine::prefix::ensure_dir(cache)?;
        let lock = sys::join(&[cache, ".lock"]);
        let _alone = sys::try_lock_file(&lock)
            .map_err(|e| sys::go_path_error("open", &lock, &e))?
            .ok_or_else(|| not("another limbo is downloading an image right now".into()))?;
        let notes = Notes::new(cache)?;
        let Listed { want, day: mut signed, build } = self.checksum(&notes, web).map_err(not)?;
        let seen = sys::join(&[cache, &format!("{}.seen", self.id)]);
        if let Some(build) = &build {
            unchanged(&seen, build, &want).map_err(not)?;
        }
        let remember = || match &build {
            Some(b) => crate::wine::prefix::write_file_atomic(&seen, format!("{b} {want}\n").as_bytes()),
            None => Ok(()),
        };
        let name = format!("{}-{}", self.id, &want[..12]);
        for dir in [kept, cache] {
            let path = sys::join(&[dir, &format!("{name}.qcow2")]);
            if std::fs::symlink_metadata(&path).is_ok() {
                match self.check(&path, &want, &notes) {
                    Ok((sha256, day)) => {
                        remember()?;
                        return Ok(Image { path, sha256, fetched: false, signed: day.or(signed), build });
                    }
                    Err(e) => say(&format!("Not using {path}: {e}")),
                }
            }
        }
        // parts and images of an earlier day are of no use any more
        for (old, _) in sys::read_dir_sorted(cache).unwrap_or_default() {
            let ours = old.strip_prefix(self.id).is_some_and(|r| r.starts_with('-') && (r.ends_with(".part") || r.ends_with(".qcow2")));
            if ours && old != format!("{name}.part") {
                let _ = std::fs::remove_file(sys::join(&[cache, &old]));
            }
        }
        let part = sys::join(&[cache, &format!("{name}.part")]);
        self.download(&part, &want, web, say).map_err(not)?;
        let (sha256, day) = self.check(&part, &want, &notes).map_err(|e| {
            let _ = std::fs::remove_file(&part);
            not(format!("{e}. The download was deleted, and nothing from it was used"))
        })?;
        signed = day.or(signed);
        let path = sys::join(&[cache, &format!("{name}.qcow2")]);
        std::fs::rename(&part, &path).map_err(|e| sys::go_path_error("rename", &part, &e))?;
        remember()?;
        Ok(Image { path, sha256, fetched: true, signed, build })
    }

    fn checksum(&self, notes: &Notes, web: &Web) -> Result<Listed, String> {
        let mut list = notes.at("list");
        web.small(&format!("{}{}", self.folder, self.list), &list)?;
        let bad = |e: String| format!("the list of checksums can't be trusted: {e}. Nothing was downloaded");
        let day = match &self.signed {
            Signed::List(sig, key) => {
                let sig_file = notes.at("list.sig");
                web.small(&format!("{}{sig}", self.folder), &sig_file)?;
                Some(signature(key, notes, &[&sig_file, &list], None).map_err(bad)?)
            }
            Signed::Inside(key) => {
                let inside = notes.at("list.signed");
                let day = signature(key, notes, &[&list], Some(&inside)).map_err(bad)?;
                list = inside;
                Some(day)
            }
            // (here already, so that a line that breaks now cannot cost the image)
            Signed::Image(sig, _) => {
                web.small(&format!("{}{sig}", self.folder), &notes.at("image.sig"))?;
                None
            }
            Signed::Nothing(about) => {
                web.small(&format!("{}{about}", self.folder), &notes.at("about"))?;
                None
            }
        };
        let text = std::fs::read(&list).map_err(|e| sys::go_path_error("read", &list, &e))?;
        let text = String::from_utf8_lossy(&text);
        let named = |file: &str| {
            listed(&text, file, self.sum)
                .ok_or_else(|| format!("the list of checksums {}{} doesn't have {file} in it", self.folder, self.list))
        };
        let build = match &self.signed {
            Signed::Nothing(about) => {
                let at = notes.at("about");
                let f = File::open(&at).map_err(|e| sys::go_path_error("open", &at, &e))?;
                if self.sum.of(&f).map_err(|e| sys::go_path_error("read", &at, &e))? != named(about)? {
                    return Err(bad(format!("{}{about} isn't the file it lists", self.folder)));
                }
                let text = std::fs::read(&at).map_err(|e| sys::go_path_error("read", &at, &e))?;
                Some(build_of(&text).ok_or_else(|| bad(format!("{}{about} doesn't say which build the image is", self.folder)))?)
            }
            _ => None,
        };
        Ok(Listed { want: named(self.file)?, day, build })
    }

    /// The whole image into `part`, going on where an earlier download broke off.
    fn download(&self, part: &str, want: &str, web: &Web, say: &mut dyn FnMut(&str)) -> Result<(), String> {
        let url = format!("{}{}", self.folder, self.file);
        let mut from = sys::open_plain(part, false).and_then(|f| f.metadata()).map_or(0, |m| m.len());
        // all of it came, but the end of the program came first
        if from > 0 && sys::open_plain(part, false).and_then(|f| self.sum.of(&f)).is_ok_and(|s| s == want) {
            return Ok(());
        }
        loop {
            let f = match from {
                0 => new_file(part)?,
                _ => std::fs::OpenOptions::new().append(true).open(part).map_err(|e| sys::go_path_error("open", part, &e))?,
            };
            say(&match from {
                0 => format!("Downloading {url}"),
                _ => format!("Downloading the rest of {url} ({} already downloaded)", crate::cli::text::size(from as i64)),
            });
            let r = web.get(&url, &f, from, MAX_IMAGE);
            let now = f.metadata().map_or(0, |m| m.len());
            match r {
                Ok(()) => return Ok(()),
                // the server cannot go on in the middle of a file
                Err((Some(CURL_NO_RANGES), _)) if from > 0 => from = 0,
                Err((_, e)) if now == 0 => return Err(format!("couldn't download the image ({e})")),
                Err((_, e)) => {
                    return Err(format!(
                        "the download was interrupted ({e}). The first {} are kept. To continue from there, run the same command again",
                        crate::cli::text::size(now as i64)
                    ))
                }
            }
        }
    }

    /// The file's SHA-256 when it is the image that is wanted, and the day it was signed when it is signed itself.
    fn check(&self, path: &str, want: &str, notes: &Notes) -> Result<(String, Option<String>), String> {
        let mut f = sys::open_plain(path, false).map_err(|e| sys::go_path_error("open", path, &e))?;
        let mut sum = |how: Sum| {
            f.rewind().map_err(|e| sys::go_path_error("seek", path, &e))?;
            how.of(&f).map_err(|e| sys::go_path_error("read", path, &e))
        };
        let got = sum(self.sum)?;
        if got != want {
            return Err(format!("the download isn't the image that the distribution lists: its {} is {got}, not {want}", self.sum.title()));
        }
        let day = match &self.signed {
            Signed::Image(_, key) => {
                let files = [&notes.at("image.sig"), path];
                Some(signature(key, notes, &files, None).map_err(|e| format!("the image can't be trusted: {e}"))?)
            }
            _ => None,
        };
        let sha256 = if self.sum == Sum::Sha256 { got } else { sum(Sum::Sha256)? };
        // an image that has part of its content in another file would show the guest that file of this computer
        if disk::virtual_size(path).is_err() {
            return Err("the download isn't a disk image (qcow2)".into());
        }
        if !disk::backing_file(path)?.is_empty() || disk::data_elsewhere(path)? {
            return Err("the image uses another file on your computer as a part of it".into());
        }
        Ok((sha256, day))
    }
}

/// A distribution of the tests' own: an HTTP server here, files signed with a key made for this (testdata/distros; its private half
/// was thrown away), and an image that is only a header with something behind it.
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Arc, Mutex};

    pub const KEY: Key = Key {
        owner: "test@limbo.invalid",
        fingerprint: "D98C0F2DFFDCEF527E54D3904F69D556EA53F345",
        ring: include_bytes!("../../../testdata/distros/test.pgp"),
    };
    pub const UNSIGNED: Signed = Signed::Nothing("about");
    pub const SHA256: &str = "9f678eb676265fde34d220d5f204b35d5788f402dab2e5eb1c646effdf56863b";
    pub const LIST: &[u8] = include_bytes!("../../../testdata/distros/list");
    pub const TAGGED: &[u8] = include_bytes!("../../../testdata/distros/tagged.asc");

    pub fn image() -> Vec<u8> {
        let mut b = b"QFI\xfb\x00\x00\x00\x03".to_vec();
        b.resize(24, 0);
        b.extend((3u64 << 30).to_be_bytes());
        b.extend((32..300_000u32).map(|i| if i >= 112 { ((i * 7 + i / 251) % 256) as u8 } else { 0 }));
        b
    }

    #[derive(Default)]
    pub struct Files {
        pub at: std::collections::BTreeMap<String, Vec<u8>>,
        /// the image's answers end after so many bytes, one after the other
        pub cuts: Vec<usize>,
        pub no_ranges: bool,
        /// each request's file, and from which byte on
        pub asked: Vec<(String, usize)>,
    }

    #[derive(Clone)]
    pub struct Server {
        pub files: Arc<Mutex<Files>>,
        folder: &'static str,
    }

    impl Server {
        pub fn start() -> Server {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let folder = format!("http://{}/", l.local_addr().unwrap()).leak();
            let files = Arc::new(Mutex::new(Files::default()));
            for (name, b) in [
                ("image.img", image()),
                ("image.sig", include_bytes!("../../../testdata/distros/image.sig").to_vec()),
                ("list", LIST.to_vec()),
                ("list.sig", include_bytes!("../../../testdata/distros/list.sig").to_vec()),
                ("else.sig", include_bytes!("../../../testdata/distros/else.sig").to_vec()),
                ("tagged", TAGGED.to_vec()),
            ] {
                files.lock().unwrap().at.insert(name.into(), b);
            }
            let of = files.clone();
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    let _ = answer(c, &of);
                }
            });
            let s = Server { files, folder };
            s.unsigned("20261201-7", SHA256);
            s
        }

        /// A distribution that signs nothing gives out this build now.
        pub fn unsigned(&self, build: &str, sha256: &str) {
            let about = format!(r#"{{"items":[{{"data":{{"info":{{"version":"{build}"}}}}}},{{"data":{{}}}}]}}"#);
            let sum = sys::hex(&sha2::Sha256::digest(about.as_bytes()));
            self.put("plain", format!("{sum}  about\n{sha256}  image.img\n").as_bytes());
            self.put("about", about.as_bytes());
        }

        pub fn distro(&self, signed: Signed) -> Distro {
            Distro {
                id: "arch",
                title: "Test Linux",
                about: "",
                folder: self.folder,
                file: "image.img",
                list: match signed {
                    Signed::Inside(_) => "tagged",
                    Signed::Nothing(_) => "plain",
                    _ => "list",
                },
                sum: Sum::Sha256,
                signed,
                packages: ["waypipe", "foot", "a-font"],
                display: false,
            }
        }

        pub fn put(&self, name: &str, b: &[u8]) {
            self.files.lock().unwrap().at.insert(name.into(), b.to_vec());
        }

        /// From which bytes on the image was asked for since the last look.
        pub fn asked(&self) -> Vec<usize> {
            let asked = std::mem::take(&mut self.files.lock().unwrap().asked);
            asked.into_iter().filter(|(f, _)| f == "image.img").map(|(_, from)| from).collect()
        }
    }

    pub fn web() -> Web {
        Web { proto: "=http", bar: false }
    }

    fn answer(mut c: std::net::TcpStream, files: &Mutex<Files>) -> std::io::Result<()> {
        let mut head = BufReader::new(c.try_clone()?).lines();
        let first = head.next().unwrap_or(Ok(String::new()))?;
        let name = first.split(' ').nth(1).unwrap_or_default().trim_start_matches('/').to_string();
        let mut from = 0;
        for l in head {
            let l = l?.to_ascii_lowercase();
            if let Some(r) = l.strip_prefix("range: bytes=") {
                from = r.trim_end_matches('-').parse().unwrap();
            }
            if l.is_empty() {
                break;
            }
        }
        let mut f = files.lock().unwrap();
        f.asked.push((name.clone(), from));
        let Some(b) = f.at.get(&name).cloned() else {
            return c.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        };
        let cut = if name == "image.img" && !f.cuts.is_empty() { f.cuts.remove(0) } else { usize::MAX };
        let (status, from) = if from > 0 && !f.no_ranges { ("206 Partial Content", from) } else { ("200 OK", 0) };
        let range = if from > 0 { format!("Content-Range: bytes {from}-{}/{}\r\n", b.len() - 1, b.len()) } else { String::new() };
        let rest = &b[from.min(b.len())..];
        c.write_all(format!("HTTP/1.1 {status}\r\n{range}Content-Length: {}\r\nConnection: close\r\n\r\n", rest.len()).as_bytes())?;
        c.write_all(&rest[..cut.min(rest.len())])
    }

    pub fn scratch(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("limbo-distros-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    struct Try {
        dir: String,
        s: Server,
    }

    impl Try {
        fn new(name: &str) -> Try {
            Try { dir: scratch(name), s: Server::start() }
        }
        fn go(&self, signed: Signed) -> Result<Image, String> {
            self.s.distro(signed).image(&format!("{}/cache", self.dir), &format!("{}/kept", self.dir), &web(), &mut |_| {})
        }
        /// What is left in the person's cache.
        fn left(&self) -> Vec<String> {
            let names = sys::read_dir_sorted(&format!("{}/cache", self.dir)).unwrap().into_iter().map(|(n, _)| n);
            names.filter(|n| n != ".lock" && n != "arch.seen").collect()
        }
    }

    impl Drop for Try {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const NAME: &str = "arch-9f678eb67626.qcow2";
    const PART: &str = "arch-9f678eb67626.part";
    const LIST_SIGNED: Signed = Signed::List("list.sig", KEY);

    #[test]
    fn an_image_is_taken_with_each_way_of_signing_and_said_when_there_is_none() {
        for (signed, day) in [
            (LIST_SIGNED, Some("2026-12-30")),
            (Signed::Inside(KEY), Some("2026-12-30")),
            (Signed::Image("image.sig", KEY), Some("2026-12-30")),
            (UNSIGNED, None),
        ] {
            let t = Try::new("ways");
            let i = t.go(signed).unwrap();
            assert_eq!((i.sha256.as_str(), i.fetched, i.signed.as_deref()), (SHA256, true, day), "{signed:?}");
            assert_eq!(std::fs::read(&i.path).unwrap(), image());
            assert_eq!(t.left(), [NAME]);
            // the second time nothing but the list is asked for
            t.s.asked();
            assert!(!t.go(signed).unwrap().fetched);
            assert!(t.s.asked().is_empty());
        }
    }

    #[test]
    fn nothing_is_fetched_when_the_list_is_not_signed_by_the_right_key() {
        let t = Try::new("list");
        let refused = |signed| {
            let e = t.go(signed).unwrap_err();
            assert!(e.contains("it isn't signed by test@limbo.invalid") && e.contains("Nothing was downloaded"), "{e}");
            assert!(t.s.asked().is_empty() && t.left().is_empty(), "{:?}", t.left());
        };
        // somebody else's signature, one of something else, none at all
        refused(Signed::List("else.sig", KEY));
        refused(Signed::List("image.sig", KEY));
        refused(Signed::List("list", KEY));
        // the right signature of another list
        t.s.put("list", &[LIST, b"\n"].concat());
        refused(LIST_SIGNED);
        // a good key that is not the one that was meant
        let other = Key { fingerprint: "0000000000000000000000000000000000000000", ..KEY };
        t.s.put("list", LIST);
        let e = t.go(Signed::List("list.sig", other)).unwrap_err();
        assert!(e.contains("isn't signed by"), "{e}");
        // a line of another list before the signed text does not count
        let forged = [format!("SHA256 (image.img) = {}\n", "a".repeat(64)).as_bytes(), TAGGED].concat();
        t.s.put("tagged", &forged);
        if let Ok(i) = t.go(Signed::Inside(KEY)) {
            assert_eq!(i.sha256, SHA256);
        }
        let changed = String::from_utf8_lossy(TAGGED).replace("300000 bytes", "300001 bytes");
        t.s.put("tagged", changed.as_bytes());
        assert!(t.go(Signed::Inside(KEY)).unwrap_err().contains("isn't signed by"));
    }

    #[test]
    fn a_wrong_image_is_deleted_and_said() {
        let t = Try::new("wrong");
        let mut b = image();
        b[200_000] ^= 1;
        t.s.put("image.img", &b);
        let e = t.go(LIST_SIGNED).unwrap_err();
        assert!(e.contains("isn't the image that the distribution lists") && e.contains("The download was deleted"), "{e}");
        assert!(t.left().is_empty());
        // the list agrees (nobody signs it), but the image's own signature does not
        t.s.put("image.img", &image());
        t.s.put("image.sig", include_bytes!("../../../testdata/distros/else.sig"));
        let e = t.go(Signed::Image("image.sig", KEY)).unwrap_err();
        assert!(e.contains("the image can't be trusted") && e.contains("The download was deleted"), "{e}");
        assert!(t.left().is_empty());
    }

    /// An image can name another file as a part of itself: the guest would read that file of this computer.
    #[test]
    fn an_image_that_points_to_another_file_is_refused() {
        let t = Try::new("backing");
        let mut b = image();
        b[8..16].copy_from_slice(&1000u64.to_be_bytes());
        b[16..20].copy_from_slice(&11u32.to_be_bytes());
        b[1000..1011].copy_from_slice(b"/etc/shadow");
        let mut data = image();
        data[79] = 1 << 2;
        for (b, why) in [(b, "uses another file"), (data, "uses another file"), (b"no disk at all".to_vec(), "isn't a disk image")] {
            t.s.put("image.img", &b);
            t.s.unsigned("20261201-7", &sys::hex(&sha2::Sha256::digest(&b)));
            let e = t.go(UNSIGNED).unwrap_err();
            assert!(e.contains(why), "{e}");
            assert!(t.left().is_empty());
        }
    }

    /// Nobody signs it, so what the last fetch brought is all there is to compare with.
    #[test]
    fn an_unsigned_image_changes_with_its_build_only() {
        let t = Try::new("seen");
        let seen = format!("{}/cache/arch.seen", t.dir);
        assert_eq!(t.go(UNSIGNED).unwrap().build.as_deref(), Some("20261201-7"));
        assert_eq!(std::fs::read_to_string(&seen).unwrap(), format!("20261201-7 {SHA256}\n"));
        let other = [image(), b"other".to_vec()].concat();
        let sum = sys::hex(&sha2::Sha256::digest(&other));
        t.s.put("image.img", &other);
        t.s.asked();
        for build in ["20261201-7", "20261201-6", "20261130-99"] {
            t.s.unsigned(build, &sum);
            let e = t.go(UNSIGNED).unwrap_err();
            assert!(e.contains("its build isn't newer (20261201-7 then") && e.contains(&seen) && t.s.asked().is_empty(), "{e}");
        }
        t.s.unsigned("20261201-10", &sum);
        assert_eq!(t.go(UNSIGNED).unwrap().sha256, sum);
        // the word on the build is in the list too, and has to be there
        t.s.put("about", br#"{"items":[{"data":{"info":{"version":"20270101-1"}}}]}"#);
        assert!(t.go(UNSIGNED).unwrap_err().contains("isn't the file it lists"));
        for none in ["latest", "20261201", "2026120-1", ""] {
            t.s.unsigned(none, &sum);
            assert!(t.go(UNSIGNED).unwrap_err().contains("doesn't say which build"), "{none}");
        }
    }

    #[test]
    fn a_download_that_broke_off_goes_on_from_there() {
        let t = Try::new("resume");
        t.s.files.lock().unwrap().cuts = vec![100_000, 50_000];
        let e = t.go(LIST_SIGNED).unwrap_err();
        assert!(e.contains("was interrupted") && e.contains("continue from there"), "{e}");
        assert_eq!(t.left(), [PART]);
        assert!(t.go(LIST_SIGNED).unwrap_err().contains("was interrupted"));
        assert!(t.go(LIST_SIGNED).unwrap().fetched);
        assert_eq!(t.s.asked(), [0, 100_000, 150_000]);
        assert_eq!(t.left(), [NAME]);
        // all of it came, and then the program was ended
        let at = |n: &str| format!("{}/cache/{n}", t.dir);
        std::fs::rename(at(NAME), at(PART)).unwrap();
        assert!(t.go(LIST_SIGNED).unwrap().fetched);
        assert!(t.s.asked().is_empty());
        // a server that cannot go on in the middle: from the start
        std::fs::write(at(PART), &image()[..1000]).unwrap();
        std::fs::remove_file(at(NAME)).unwrap();
        t.s.files.lock().unwrap().no_ranges = true;
        assert!(t.go(LIST_SIGNED).unwrap().fetched);
        assert_eq!(t.s.asked(), [1000, 0]);
    }

    #[test]
    fn what_an_earlier_day_left_goes_and_what_a_guest_uses_is_taken() {
        let t = Try::new("old");
        std::fs::create_dir_all(format!("{}/cache", t.dir)).unwrap();
        for n in ["arch-000000000000.part", "arch-000000000000.qcow2", "debian-000000000000.part"] {
            std::fs::write(format!("{}/cache/{n}", t.dir), "old").unwrap();
        }
        let i = t.go(LIST_SIGNED).unwrap();
        assert_eq!(t.left(), [NAME, "debian-000000000000.part"]);
        // Limbo's own copy is used, but not when it is another
        std::fs::create_dir_all(format!("{}/kept", t.dir)).unwrap();
        let kept = format!("{}/kept/{NAME}", t.dir);
        std::fs::rename(&i.path, &kept).unwrap();
        assert_eq!(t.go(LIST_SIGNED).unwrap().path, kept);
        std::fs::write(&kept, "damaged").unwrap();
        let i = t.go(LIST_SIGNED).unwrap();
        assert!(i.fetched && i.path.contains("/cache/"));
    }

    #[test]
    fn the_checksum_is_read_from_every_form_of_list() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let of = |list: &str| listed(list, "x.img", Sum::Sha256);
        assert_eq!(of(&format!("{b}  y.img\n{a}  x.img\n")), Some(a.clone()));
        assert_eq!(of(&format!("{a} *x.img\r\n")), Some(a.clone()));
        assert_eq!(of(&format!("SHA256 (x.img) = {}\n", a.to_uppercase())), Some(a.clone()));
        assert_eq!(of(&format!("{a}  x.img\n{a}  x.img\n")), Some(a.clone()));
        // two that differ, a part of a name, one that is no checksum
        for none in [format!("{a}  x.img\n{b}  x.img\n"), format!("{a}  old/x.img\n{a}  x.img.sig\n"), "abc  x.img\n".into(), String::new()]
        {
            assert_eq!(of(&none), None, "{none}");
        }
        assert_eq!(listed(&format!("{}  x.img\n", "c".repeat(128)), "x.img", Sum::Sha512), Some("c".repeat(128)));
    }

    /// The choices themselves: HTTPS only, names a guest can have, packages cloud-init takes, and a ring that holds the key it is for.
    #[test]
    fn every_distribution_is_whole() {
        for d in DISTROS {
            assert!(d.folder.starts_with("https://") && d.folder.ends_with('/'), "{}", d.id);
            assert!(crate::manifest::name_ok(&format!("{}-99", d.id)));
            assert!(d.packages.iter().all(|p| crate::provision::pkg_ok(p)));
            if let Signed::List(_, k) | Signed::Inside(k) | Signed::Image(_, k) = d.signed {
                let raw: Vec<u8> = (0..20).map(|i| u8::from_str_radix(&k.fingerprint[2 * i..2 * i + 2], 16).unwrap()).collect();
                assert!(k.ring.len() < 4096 && k.ring[0] & 0x80 != 0, "{}", d.id);
                // each ring names its own primary key (the issuer fingerprint in the key's signature on itself)
                assert!(k.ring.windows(20).any(|w| w == raw), "{}", d.id);
            }
        }
        assert_eq!(Distro::find("debian").unwrap().title, "Debian 13");
        assert!(Distro::find("windows").is_none());
    }
}
