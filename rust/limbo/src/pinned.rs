//! What Limbo fetches when a person asks for it, and only then: files of other projects, each pinned here in the code by its
//! address, size and SHA-256 (DXVK and VKD3D-Proton, LIM-9; the VirtIO drivers for Windows, LIM-55). A new release is taken by
//! changing those lines, never by itself. A file is kept only when it is the pinned one, and looked at again whenever it is used.

use crate::sys;
use crate::wine::prefix;
use std::fs::File;
use std::io::Seek;
use std::process::{Command, Stdio};

/// One pinned file.
#[derive(Clone, Copy, Debug)]
pub struct Pinned {
    pub title: &'static str,
    pub version: &'static str,
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
}

pub const CURL_PATH: &str = "/usr/bin/curl";

/// How curl is always run: its own settings file ignored (-q), only `proto` (redirects too), and no more than `most` bytes.
pub fn curl_args(proto: &str, most: u64) -> Vec<String> {
    let fixed = ["-q", "--fail", "--location", "--show-error", "--proto", proto, "--proto-redir", proto, "--tlsv1.2", "--max-redirs", "5"];
    let mut args: Vec<String> = fixed.map(String::from).to_vec();
    args.extend(["--connect-timeout".into(), "30".into(), "--max-filesize".into(), most.to_string()]);
    args
}

/// What a fetch found or did.
#[derive(Debug, PartialEq)]
pub enum Fetched {
    /// the file was there already, with the pinned SHA-256
    Present,
    Fetched,
}

/// Downloads an address into an open file. The real one is `curl`; tests give a local file.
pub type Download<'a> = &'a dyn Fn(&str, &File) -> Result<(), String>;

impl Pinned {
    /// Its file name: the address's last part.
    pub fn file(&self) -> &'static str {
        self.url.rsplit('/').next().unwrap_or(self.url)
    }

    pub fn label(&self) -> String {
        format!("{} {}", self.title, self.version)
    }

    /// The file at `path`, opened without following a link, when it is a regular file of the pinned size and SHA-256;
    /// read from its start.
    pub fn verify(&self, path: &str) -> Result<File, String> {
        let mut f = sys::open_plain(path, false).map_err(|e| format!("{}: {}", self.label(), sys::go_path_error("open", path, &e)))?;
        let m = f.metadata().map_err(|e| format!("{}: {}", self.label(), sys::go_path_error("stat", path, &e)))?;
        if m.len() != self.size {
            return Err(format!("{}: {path} is not a file of the pinned {} bytes", self.label(), self.size));
        }
        let sum = crate::image::hash_open(&f).map_err(|e| format!("{}: {}", self.label(), sys::go_path_error("read", path, &e)))?;
        if sum != self.sha256 {
            return Err(format!("{}: {path} has SHA-256 {sum}, not the pinned {}", self.label(), self.sha256));
        }
        f.rewind().map_err(|e| format!("{}: {}", self.label(), sys::go_path_error("seek", path, &e)))?;
        Ok(f)
    }

    /// The file into Limbo's folder `dir`, kept only when it is the pinned one; a download that is not is deleted and refused.
    pub fn fetch(&self, dir: &str, download: Download) -> Result<Fetched, String> {
        prefix::ensure_dir(dir)?;
        let path = sys::join(&[dir, self.file()]);
        if self.verify(&path).is_ok() {
            return Ok(Fetched::Present);
        }
        let (f, tmp) = sys::create_temp(dir, ".fetch-*").map_err(|e| format!("open {dir}/.fetch-*: {}", sys::go_err(&e)))?;
        let r = download(self.url, &f).and_then(|()| self.verify(&tmp).map(drop));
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

    /// The most seconds a download may take: a quarter of an hour, and more for a file that needs it at 250 kB/s.
    fn seconds(&self) -> u64 {
        (self.size / 250_000).max(900)
    }

    /// The real download: curl over HTTPS only (redirects too), its own settings file ignored (-q), no more than the pinned
    /// size, into the open file.
    pub fn curl(&self) -> impl Fn(&str, &File) -> Result<(), String> + '_ {
        move |url, out| {
            let out = out.try_clone().map_err(|e| sys::go_err(&e))?;
            let mut args = curl_args("=https", self.size);
            args.extend(["--silent".into(), "--max-time".into(), self.seconds().to_string(), "--url".into(), url.into()]);
            let st = Command::new(CURL_PATH)
                .args(args)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::from(out))
                .stderr(Stdio::inherit())
                .status()
                .map_err(|e| format!("{}: {CURL_PATH}: {}", self.label(), sys::go_err(&e)))?;
            if !st.success() {
                return Err(format!("{}: the download from {url} failed (curl: {st})", self.label()));
            }
            Ok(())
        }
    }
}
