//! DXVK and VKD3D-Proton in a prefix (LIM-9, my choice of 2026-12-02): Direct3D 8 to 11 and Direct3D 12 through Vulkan,
//! from the two projects' own releases on GitHub, each pinned here by version, address, size and SHA-256. The sums
//! were computed on 2026-12-02 from the downloaded archives (sha256sum) and equal the digests GitHub lists for the
//! assets; a new release is taken by changing these lines, never by itself.
//!
//! Nothing is fetched unless the person asks: `limbo wine-tools fetch` downloads an archive with curl, as the person,
//! outside every sandbox, into Limbo's own folder in their cache, and keeps it only when its size and SHA-256 are the
//! pinned ones. A run that asks for one (`--dxvk`, `--vkd3d-proton`, or a profile's `"dxvk"` / `"vkd3d_proton"`) checks
//! the archive's SHA-256 again, unpacks the DLLs it needs into a new folder (only folders and regular files, every name
//! inside the release's own folder, nothing through a link), and puts them into the prefix inside the prefix's own
//! sandbox, as the projects' setup scripts do: the 64-bit DLLs into system32, the 32-bit ones into syswow64 (a 32-bit
//! prefix: its system32), and a `native` DLL override for each.

use super::{prefix, Dirs, ARCH_WIN32, WINE_PATH};
use crate::gotext::quote;
use crate::sys;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::process::{Command, Stdio};

/// One pinned release.
#[derive(Debug)]
pub struct Release {
    /// its name on the command line and in the prefix's record
    pub name: &'static str,
    pub title: &'static str,
    /// what it does, for the person
    pub what: &'static str,
    pub version: &'static str,
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
    /// the archive's one top folder
    pub top: &'static str,
    /// its folders of 64-bit and of 32-bit DLLs
    pub dir64: &'static str,
    pub dir32: &'static str,
    pub dlls: &'static [&'static str],
}

pub const DXVK: Release = Release {
    name: "dxvk",
    title: "DXVK",
    what: "Direct3D 8 to 11 through Vulkan",
    version: "3.2",
    url: "https://github.com/doitsujin/dxvk/releases/download/v3.2/dxvk-3.2.tar.gz",
    size: 18_662_088,
    sha256: "17449ed21602377971289eb2984750699825ac1bac3bbfa2426b2bba0f355692",
    top: "dxvk-3.2",
    dir64: "x64",
    dir32: "x32",
    dlls: &["d3d8", "d3d9", "d3d10core", "d3d11", "dxgi"],
};

pub const VKD3D_PROTON: Release = Release {
    name: "vkd3d-proton",
    title: "VKD3D-Proton",
    what: "Direct3D 12 through Vulkan",
    version: "3.1",
    url: "https://github.com/HansKristian-Work/vkd3d-proton/releases/download/v3.1/vkd3d-proton-3.1.tar.zst",
    size: 5_665_978,
    sha256: "b85ea8219b71093a3924913dd7aae6172333dc0c069983ed510816d67f02120b",
    top: "vkd3d-proton-3.1",
    dir64: "x64",
    dir32: "x86",
    dlls: &["d3d12", "d3d12core"],
};

pub const RELEASES: [&Release; 2] = [&DXVK, &VKD3D_PROTON];

pub const CURL_PATH: &str = "/usr/bin/curl";
pub const GZIP_PATH: &str = "/usr/bin/gzip";
pub const ZSTD_PATH: &str = "/usr/bin/zstd";

/// Where the unpacked DLLs are inside the setup step's sandbox, read-only.
pub const MOUNT: &str = "/run/limbo-dx";

/// The most one file of an archive may hold, and all of them together.
const MAX_FILE: u64 = 64 << 20;
const MAX_TOTAL: u64 = 512 << 20;
const MAX_ENTRIES: usize = 10_000;
const BLOCK: usize = 512;

pub fn by_name(name: &str) -> Option<&'static Release> {
    RELEASES.into_iter().find(|r| r.name == name)
}

impl Release {
    /// The archive's file name: the address's last part.
    pub fn file(&self) -> &'static str {
        self.url.rsplit('/').next().unwrap_or(self.url)
    }

    fn label(&self) -> String {
        format!("{} {}", self.title, self.version)
    }
}

/// Limbo's own folder in the person's cache for fetched archives: beside the prefixes' caches but never one of them (a
/// prefix's name cannot start with a dot), so no sandbox sees it, and no share may overlap it (it is inside `cache`).
pub fn store(d: &Dirs) -> String {
    sys::join(&[&d.cache, ".tools"])
}

pub fn archive(d: &Dirs, rel: &Release) -> String {
    sys::join(&[&store(d), rel.file()])
}

/// The archive at `path`, opened without following a link, when it is a regular file of the pinned size and SHA-256;
/// read from its start.
pub fn verify(rel: &Release, path: &str) -> Result<File, String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("{}: {}", rel.label(), sys::go_path_error("open", path, &e)))?;
    let m = f.metadata().map_err(|e| format!("{}: {}", rel.label(), sys::go_path_error("stat", path, &e)))?;
    if !m.is_file() || m.len() != rel.size {
        return Err(format!("{}: {path} is not a file of the pinned {} bytes", rel.label(), rel.size));
    }
    let sum = crate::image::hash_open(&f).map_err(|e| format!("{}: {}", rel.label(), sys::go_path_error("read", path, &e)))?;
    if sum != rel.sha256 {
        return Err(format!("{}: {path} has SHA-256 {sum}, not the pinned {}", rel.label(), rel.sha256));
    }
    f.rewind().map_err(|e| format!("{}: {}", rel.label(), sys::go_path_error("seek", path, &e)))?;
    Ok(f)
}

/// What a fetch found or did.
#[derive(Debug, PartialEq)]
pub enum Fetched {
    /// the archive was there already, with the pinned SHA-256
    Present,
    Fetched,
}

/// Downloads an address into an open file. The real one is `curl`; tests give a local archive.
pub type Download<'a> = &'a dyn Fn(&str, &File) -> Result<(), String>;

/// `limbo wine-tools fetch`: the release's archive into the store, kept only when it is the pinned one; a download
/// that is not is deleted and refused.
pub fn fetch(rel: &Release, d: &Dirs, download: Download) -> Result<Fetched, String> {
    let dir = store(d);
    prefix::ensure_dir(&dir)?;
    let path = archive(d, rel);
    if verify(rel, &path).is_ok() {
        return Ok(Fetched::Present);
    }
    let (f, tmp) = sys::create_temp(&dir, ".fetch-*").map_err(|e| format!("open {dir}/.fetch-*: {}", sys::go_err(&e)))?;
    let r = download(rel.url, &f).and_then(|()| verify(rel, &tmp).map(drop));
    drop(f);
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{e}; nothing was kept"));
    }
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {tmp} {path}: {}", sys::go_err(&e))
    })?;
    Ok(Fetched::Fetched)
}

/// The real download: curl over HTTPS only (redirects too), its own settings file ignored (-q), no more than the pinned
/// size, into the open file.
pub fn curl(rel: &Release) -> impl Fn(&str, &File) -> Result<(), String> + '_ {
    move |url, out| {
        let out = out.try_clone().map_err(|e| sys::go_err(&e))?;
        let size = rel.size.to_string();
        let args = [
            "-q",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-redirs",
            "5",
            "--max-filesize",
            &size,
            "--connect-timeout",
            "30",
            "--max-time",
            "900",
            "--url",
            url,
        ];
        let st = Command::new(CURL_PATH)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("{}: {CURL_PATH}: {}", rel.label(), sys::go_err(&e)))?;
        if !st.success() {
            return Err(format!("{}: the download from {url} failed (curl: {st})", rel.label()));
        }
        Ok(())
    }
}

/// A new folder of Limbo's in the store for one unpacking (0700).
pub fn unpack_dir(d: &Dirs) -> Result<String, String> {
    let dir = store(d);
    prefix::ensure_dir(&dir)?;
    for _ in 0..100 {
        let p = sys::join(&[&dir, &format!(".unpack-{}", sys::rand_hex(6))]);
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(sys::go_path_error("mkdir", &p, &e)),
        }
    }
    Err(format!("mkdir {dir}/.unpack-*: no free name"))
}

/// A NUL-ended field of a tar header.
fn field(h: &[u8]) -> &[u8] {
    &h[..h.iter().position(|&b| b == 0).unwrap_or(h.len())]
}

/// A tar header's octal number (spaces and NULs around it); None for anything else, base-256 included.
fn octal(h: &[u8]) -> Option<u64> {
    let t = field(h);
    let t = std::str::from_utf8(t).ok()?.trim_matches(' ');
    if t.is_empty() || !t.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
        return None;
    }
    u64::from_str_radix(t, 8).ok()
}

/// An entry's name checked: relative, no empty, `.` or `..` part, inside the release's own folder.
fn entry_name(rel: &Release, raw: &str) -> Result<String, String> {
    let n = raw.strip_suffix('/').unwrap_or(raw);
    let why = if n.is_empty() || n.starts_with('/') {
        "not a relative name"
    } else if n.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        "a name with an empty, . or .. part"
    } else if n != rel.top && !n.starts_with(&format!("{}/", rel.top)) {
        "outside the release's own folder"
    } else {
        return Ok(n.to_string());
    };
    Err(format!("{}: the archive's entry {} is refused ({why}), so nothing of it is used", rel.label(), quote(raw)))
}

/// The release's DLLs from the verified archive into `dest` (an empty folder of Limbo's): `dest/DIR64/NAME.dll` and
/// `dest/DIR32/NAME.dll`. The archive goes through gzip or zstd as a stream and is refused whole at the first entry
/// that is not a folder or a regular file (a link, a device, a long-name or extended header) or whose name is not
/// inside the release's own folder; entries it does not need are read past, never written.
pub fn unpack(rel: &Release, archive: &File, dest: &str) -> Result<(), String> {
    let (prog, args): (&str, &[&str]) = if rel.file().ends_with(".tar.gz") {
        (GZIP_PATH, &["-dc"])
    } else if rel.file().ends_with(".tar.zst") {
        (ZSTD_PATH, &["-dcq"])
    } else {
        return Err(format!("{}: {} is neither .tar.gz nor .tar.zst", rel.label(), rel.file()));
    };
    let mut want = std::collections::BTreeMap::new();
    for dir in [rel.dir64, rel.dir32] {
        let p = sys::join(&[dest, dir]);
        std::fs::DirBuilder::new().mode(0o755).create(&p).map_err(|e| sys::go_path_error("mkdir", &p, &e))?;
        for dll in rel.dlls {
            want.insert(format!("{}/{dir}/{dll}.dll", rel.top), sys::join(&[&p, &format!("{dll}.dll")]));
        }
    }
    let input = archive.try_clone().map_err(|e| sys::go_err(&e))?;
    let mut child = Command::new(prog)
        .args(args)
        .env_clear()
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {prog}: {}", rel.label(), sys::go_err(&e)))?;
    let mut out = child.stdout.take().expect("piped");
    let read = entries(rel, &mut out, &mut want);
    // the rest of the stream (the end's padding), so the decompressor ends on its own
    let _ = std::io::copy(&mut out, &mut std::io::sink());
    drop(out);
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = (&mut e).take(4096).read_to_string(&mut err);
    }
    let st = child.wait().map_err(|e| sys::go_err(&e))?;
    read?;
    if !st.success() {
        return Err(format!("{}: {prog} could not read the archive ({st}): {}", rel.label(), err.trim()));
    }
    if let Some(missing) = want.keys().next() {
        return Err(format!("{}: the archive has no {missing}", rel.label()));
    }
    Ok(())
}

/// The tar stream's entries; each wanted file is written and taken off `want`.
fn entries(rel: &Release, r: &mut dyn Read, want: &mut std::collections::BTreeMap<String, String>) -> Result<(), String> {
    let short = || format!("{}: the archive ends before its end", rel.label());
    let (mut total, mut n) = (0u64, 0usize);
    loop {
        let mut h = [0u8; BLOCK];
        r.read_exact(&mut h).map_err(|_| short())?;
        if h.iter().all(|&b| b == 0) {
            return Ok(());
        }
        n += 1;
        if n > MAX_ENTRIES {
            return Err(format!("{}: the archive has more than {MAX_ENTRIES} entries", rel.label()));
        }
        let mut raw = field(&h[..100]).to_vec();
        // POSIX ustar: a name prefix (GNU's own format keeps other fields there)
        if &h[257..263] == b"ustar\0" {
            let pre = field(&h[345..500]);
            if !pre.is_empty() {
                raw = [pre, b"/", &raw].concat();
            }
        }
        let raw = String::from_utf8(raw).map_err(|_| format!("{}: an entry's name is not UTF-8, so nothing of it is used", rel.label()))?;
        let name = entry_name(rel, &raw)?;
        let size = octal(&h[124..136]).ok_or_else(|| format!("{}: the size of {} cannot be read", rel.label(), quote(&raw)))?;
        match h[156] {
            b'0' | 0 => {}
            b'5' if size == 0 => continue,
            t => {
                return Err(format!(
                    "{}: the archive's entry {} is refused (type {}: only folders and regular files are taken), so nothing of it is used",
                    rel.label(),
                    quote(&raw),
                    quote(&(t as char).to_string())
                ))
            }
        }
        total += size;
        if size > MAX_FILE || total > MAX_TOTAL {
            return Err(format!("{}: {} is larger than Limbo takes from an archive", rel.label(), quote(&raw)));
        }
        let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        let mut body = (&mut *r).take(size);
        let copied = match want.remove(&name) {
            Some(dest) => {
                // a new file in Limbo's new folder: never through a link, never over another
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o644)
                    .open(&dest)
                    .map_err(|e| sys::go_path_error("open", &dest, &e))?;
                std::io::copy(&mut body, &mut f).map_err(|e| sys::go_path_error("write", &dest, &e))?
            }
            None => std::io::copy(&mut body, &mut std::io::sink()).map_err(|_| short())?,
        };
        if copied != size || std::io::copy(&mut (&mut *r).take(pad), &mut std::io::sink()).ok() != Some(pad) {
            return Err(short());
        }
    }
}

/// The setup step inside the prefix's sandbox, with the unpacked DLLs read-only at MOUNT: each DLL into the prefix's
/// system folders, replacing what is there (never writing through a link left in its place), then a `native` override
/// for each, as the projects' setup scripts set them.
pub fn body(rel: &Release, arch: &str) -> String {
    let dirs: &[(&str, &str)] =
        if arch == ARCH_WIN32 { &[(rel.dir32, "system32")] } else { &[(rel.dir64, "system32"), (rel.dir32, "syswow64")] };
    let mut steps = vec![];
    for dll in rel.dlls {
        for (from, to) in dirs {
            steps.push(format!(
                "/usr/bin/cp --remove-destination -- {MOUNT}/{from}/{dll}.dll \"$WINEPREFIX/drive_c/windows/{to}/{dll}.dll\""
            ));
        }
    }
    for dll in rel.dlls {
        steps.push(format!("{WINE_PATH} reg add 'HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides' /v {dll} /d native /f >/dev/null 3<&-"));
    }
    steps.join(" && ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pinned releases name their own archive and folders.
    #[test]
    fn the_pins_are_whole() {
        for rel in RELEASES {
            assert!(rel.url.starts_with("https://github.com/") && rel.url.contains(&format!("/v{}/", rel.version)), "{rel:?}");
            assert_eq!(rel.file(), format!("{}{}", rel.top, &rel.file()[rel.top.len()..]));
            assert!(rel.sha256.len() == 64 && rel.sha256.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            assert_eq!(by_name(rel.name).map(|r| r.url), Some(rel.url));
        }
        assert!(by_name("wined3d").is_none());
    }

    /// Names: relative, inside the release's folder, no `.` or `..` part.
    #[test]
    fn entry_names_stay_inside() {
        for ok in ["dxvk-3.2/", "dxvk-3.2/x64/d3d11.dll", "dxvk-3.2/x32/"] {
            assert!(entry_name(&DXVK, ok).is_ok(), "{ok}");
        }
        for bad in ["", "/", "/etc/passwd", "../dxvk-3.2/x", "dxvk-3.2/../x", "dxvk-3.2/./x", "dxvk-3.2//x", "dxvk-3.20/x", "x64/d3d11.dll"]
        {
            assert!(entry_name(&DXVK, bad).is_err(), "{bad}");
        }
    }

    /// The setup step: system32 and syswow64 for a 64-bit prefix, system32 alone for a 32-bit one, an override each.
    #[test]
    fn the_setup_step_copies_and_overrides() {
        let b = body(&VKD3D_PROTON, "win64");
        assert!(b.contains(
            "/usr/bin/cp --remove-destination -- /run/limbo-dx/x64/d3d12.dll \"$WINEPREFIX/drive_c/windows/system32/d3d12.dll\""
        ));
        assert!(b.contains("/run/limbo-dx/x86/d3d12core.dll \"$WINEPREFIX/drive_c/windows/syswow64/d3d12core.dll\""));
        for dll in ["d3d12", "d3d12core"] {
            assert!(b.contains(&format!(
                "/usr/bin/wine reg add 'HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides' /v {dll} /d native /f >/dev/null 3<&-"
            )));
        }
        let b = body(&DXVK, "win32");
        assert!(b.contains("/run/limbo-dx/x32/d3d9.dll \"$WINEPREFIX/drive_c/windows/system32/d3d9.dll\""));
        assert!(!b.contains("syswow64") && !b.contains("/x64/"));
        assert_eq!(b.matches(" reg add ").count(), 5);
    }
}
