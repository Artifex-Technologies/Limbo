//! The VirtIO drivers for Windows (LIM-55). Windows has none of its own, so a guest with `"virtio": true` gets them while it is
//! installed: `limbo seed --virtio-win CD.iso` copies the two it needs, for the disk and for the network card, from the CD of the
//! virtio-win project to the seed CD, into the folder where Windows Setup looks for drivers on every drive before it looks for a
//! disk: `$WinPEDriver$` (Microsoft's KB 2686316). Setup loads them and puts them into the Windows it installs. No drive letter has
//! to be guessed, the big CD is in no guest, and nothing of this is fetched by a start.
//!
//! The CD is Fedora's build, pinned below: `limbo virtio-win fetch` downloads it, for the person who asks; or it is a CD of the
//! person's own, whose SHA-256 they name. Its sum is looked at whenever `limbo seed` uses it. The drivers are under the BSD
//! license and have Microsoft's signature (attestation), which Windows 10 and 11 ask for, with Secure Boot too.

use crate::cli::goexec;
use crate::pinned::Pinned;
use crate::{gotext, image, machine, sys};
use std::fs::File;
use std::os::fd::AsRawFd;

/// The newest stable release on 2026-12-25. Those from 0.1.285 on corrupted what Windows had paged out, until build 295 (the
/// project's issue 1614). The SHA-256 was computed from the download: the project publishes none for this file.
pub const VIRTIO_WIN: Pinned = Pinned {
    title: "virtio-win",
    version: "0.1.302",
    url: "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win-0.1.302.iso",
    size: 877_373_440,
    sha256: "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d",
};

/// Where Windows Setup looks for drivers, on every drive.
pub const FOLDER: &str = "$WinPEDriver$";

/// The disk's driver and the network card's, as each lies on the CD. Those for Windows 10 are the ones that every Windows from 10
/// on can load, the servers too; the network driver for Windows 11 asks the system for something that Windows 10 does not have.
/// (Two builds of one driver must not be there together: Setup may call the right one bad.)
const DRIVERS: [(&str, &[&str]); 2] =
    [("viostor", &["viostor.cat", "viostor.inf", "viostor.sys"]), ("NetKVM", &["netkvm.cat", "netkvm.inf", "netkvm.sys", "netkvmp.exe"])];
const FOR: &str = "w10/amd64";

/// The most that one of these files may hold. (All have to be in what [`machine::cd_virtio`] reads of a seed CD.)
const MAX_FILE: u64 = 512 << 10;

/// The CD with the drivers, open and proven: it has the SHA-256 that the person names, or else the pinned one.
pub fn open_cd(path: &str, sha256: &str) -> Result<File, String> {
    let named = !sha256.is_empty();
    if named && (sha256.len() != 64 || !sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))) {
        return Err("--virtio-win-sha256 must be 64 lowercase hex characters".into());
    }
    let f = sys::open_plain(path, true).map_err(|e| sys::go_path_error("open", path, &e))?;
    let sum = image::hash_open(&f).map_err(|e| sys::go_path_error("read", path, &e))?;
    if named && sum != sha256 {
        return Err(format!("{path} has SHA-256 {sum}, not the {sha256} that --virtio-win-sha256 names"));
    }
    if !named && sum != VIRTIO_WIN.sha256 {
        return Err(format!(
            "{path} has SHA-256 {sum}, so it isn't {}. Download that one again (limbo virtio-win fetch), or, if this is a CD of your \
             own that you trust, add its checksum: --virtio-win-sha256 {sum}",
            VIRTIO_WIN.label()
        ));
    }
    Ok(f)
}

/// Copies the drivers from the open CD into a new folder `dir`, as they are to lie on the seed CD.
pub fn copy(cd: &File, dir: &str) -> Result<(), String> {
    machine::make(dir)?;
    // xorriso opens the file that was proven, not its name
    let mut args: Vec<String> =
        ["-osirrox", "on", "-indev", &format!("stdio:/proc/{}/fd/{}", std::process::id(), cd.as_raw_fd())].map(String::from).into();
    let mut copies = vec![];
    for (driver, files) in DRIVERS {
        // (xorriso would make the folder as it is on the CD, and could not write into it)
        let folder = sys::join(&[dir, FOLDER, driver]);
        sys::go_mkdir_all(&folder, 0o700)?;
        for f in files {
            let to = sys::join(&[&folder, f]);
            args.extend(["-extract".into(), format!("/{driver}/{FOR}/{f}"), to.clone()]);
            copies.push(to);
        }
    }
    let (out, r) = goexec::combined_output("xorriso", &args);
    r.map_err(|e| format!("couldn't copy the drivers from the CD: xorriso: {e}: {}", gotext::lossy(&out)))?;
    for f in &copies {
        // (a CD can have links)
        let size = sys::open_plain(f, false).and_then(|f| f.metadata()).map_err(|e| sys::go_path_error("open", f, &e))?.len();
        if size == 0 || size > MAX_FILE {
            return Err(format!("{f} from the CD has {size} bytes, so it isn't a virtio-win driver"));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn scratch(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("limbo-virtio-{name}-{}-{}", std::process::id(), sys::rand_hex(4)));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    fn sum_of(path: &str) -> String {
        image::hash_open(&File::open(path).unwrap()).unwrap()
    }

    #[test]
    fn the_pin_is_whole() {
        let p = VIRTIO_WIN;
        assert!(p.url.starts_with("https://") && p.file() == format!("virtio-win-{}.iso", p.version), "{p:?}");
        assert!(p.sha256.len() == 64 && p.sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    }

    /// Only the pinned CD, or the one whose sum the person names, is opened, and what is no file is not waited for.
    #[test]
    fn a_cd_that_is_not_the_named_one_is_refused() {
        let d = scratch("open");
        let (cd, link, pipe) = (format!("{d}/own.iso"), format!("{d}/link.iso"), format!("{d}/pipe"));
        std::fs::write(&cd, "a CD of the person's own").unwrap();
        std::os::unix::fs::symlink(&cd, &link).unwrap();
        rustix::fs::mknodat(rustix::fs::CWD, &pipe, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
        let sum = sum_of(&cd);
        for path in [&cd, &link] {
            open_cd(path, &sum).unwrap();
            let e = open_cd(path, "").unwrap_err();
            assert!(e.contains("so it isn't virtio-win 0.1.302") && e.ends_with(&format!("--virtio-win-sha256 {sum}")), "{e}");
        }
        for bad in [sum.to_uppercase(), sum[1..].into(), format!("{sum}0")] {
            assert_eq!(open_cd(&cd, &bad).unwrap_err(), "--virtio-win-sha256 must be 64 lowercase hex characters");
        }
        std::fs::write(&cd, "a CD of the person's owN").unwrap();
        let e = open_cd(&cd, &sum).unwrap_err();
        assert!(e.contains(&format!("not the {sum} that --virtio-win-sha256 names")), "{e}");
        let t = Instant::now();
        assert!(open_cd(&pipe, &sum).is_err() && t.elapsed() < Duration::from_secs(20));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A CD like the project's, which `files` may change before it is made, and its sum; None where there is no xorriso.
    pub(crate) fn made(d: &str, files: impl Fn(&str)) -> Option<(String, String)> {
        let from = format!("{d}/from");
        let _ = std::fs::remove_dir_all(&from);
        for (driver, names) in DRIVERS {
            std::fs::create_dir_all(format!("{from}/{driver}/{FOR}")).unwrap();
            std::fs::create_dir_all(format!("{from}/{driver}/w11/amd64")).unwrap();
            for n in names {
                std::fs::write(format!("{from}/{driver}/{FOR}/{n}"), format!("{n} for all")).unwrap();
                std::fs::write(format!("{from}/{driver}/w11/amd64/{n}"), "for one").unwrap();
            }
        }
        std::fs::write(format!("{from}/virtio-win-guest-tools.exe"), "not wanted").unwrap();
        files(&from);
        let cd = format!("{d}/drivers.iso");
        let args = ["-as", "mkisofs", "-quiet", "-o", &cd, "-J", "-r", &from];
        let made = std::process::Command::new("xorriso").args(args).stderr(std::process::Stdio::null()).status();
        if made.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            eprintln!("skipped: no xorriso");
            return None;
        }
        let sum = sum_of(&cd);
        Some((cd, sum))
    }

    fn below(dir: &str) -> Vec<String> {
        let mut all = vec![];
        for (name, _) in sys::read_dir_sorted(dir).unwrap() {
            let p = format!("{dir}/{name}");
            if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                all.extend(below(&p));
            } else {
                all.push(p);
            }
        }
        all
    }

    /// Setup's folder gets the two drivers for every Windows and nothing else of the CD; a CD that has not both, or has something
    /// else under a driver's name, is refused.
    #[test]
    fn the_two_drivers_and_nothing_else_are_copied() {
        let d = scratch("copy");
        let to = format!("{d}/to");
        let copied = |(cd, sum): (String, String)| copy(&open_cd(&cd, &sum).unwrap(), &to);
        let Some(cd) = made(&d, |_| ()) else { return };
        copied(cd).unwrap();
        let got = below(&to);
        let want: Vec<String> = [
            "NetKVM/netkvm.cat",
            "NetKVM/netkvm.inf",
            "NetKVM/netkvm.sys",
            "NetKVM/netkvmp.exe",
            "viostor/viostor.cat",
            "viostor/viostor.inf",
            "viostor/viostor.sys",
        ]
        .map(|f| format!("{to}/$WinPEDriver$/{f}"))
        .into();
        assert_eq!(got, want);
        for f in &got {
            assert_eq!(std::fs::read_to_string(f).unwrap(), format!("{} for all", f.rsplit('/').next().unwrap()));
        }
        std::fs::remove_dir_all(&to).unwrap();

        let sys_file = |from: &str| format!("{from}/viostor/{FOR}/viostor.sys");
        let secret = format!("{d}/secret");
        std::fs::write(&secret, "of this computer").unwrap();
        type Change<'a> = &'a dyn Fn(&str);
        let cases: [(&str, Change); 4] = [
            ("couldn't copy the drivers", &|from| std::fs::remove_file(sys_file(from)).unwrap()),
            ("has 0 bytes", &|from| std::fs::write(sys_file(from), "").unwrap()),
            ("has 524289 bytes", &|from| std::fs::write(sys_file(from), vec![1; MAX_FILE as usize + 1]).unwrap()),
            ("viostor.sys", &|from| {
                std::fs::remove_file(sys_file(from)).unwrap();
                std::os::unix::fs::symlink(&secret, sys_file(from)).unwrap();
            }),
        ];
        for (want, change) in cases {
            let e = copied(made(&d, change).unwrap()).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
            std::fs::remove_dir_all(&to).unwrap();
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
