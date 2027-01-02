//! `limbo seed MANIFEST DIR [--iso F] [--virtio-win CD]` (cmd/limbo/main.go: seed, seedWindows, guestHostKey, newPassword): the guest's
//! host key pair made once in DIR, then a Linux guest's cloud-init files or a Windows guest's answer file and
//! first-logon script, and with --iso the CD that carries them (xorriso). Same output, errors and files as Go, except
//! that every file holding the guest's private key or password is owner-only, the CD included, and the CD holds only
//! the files written for it (LIM-34; Go packed the whole folder, the private key file too, into a CD made 0644).

use super::commands::{trim_space, Fail, Io};
use super::goexec;
use crate::manifest::{self, Manifest};
use crate::{gotext, license, provision, sys, virtio};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub(super) const HOST_KEY_FILE: &str = "ssh_host_ed25519_key";
const WINDOWS_PASSWORD_FILE: &str = "windows-password";

/// os.ReadFile with Go's error text.
fn read_file(p: &str) -> Result<Vec<u8>, (std::io::ErrorKind, String)> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).map_err(|e| (e.kind(), sys::go_path_error("open", p, &e)))?;
    let mut b = vec![];
    f.read_to_end(&mut b).map_err(|e| (e.kind(), sys::go_path_error("read", p, &e)))?;
    Ok(b)
}

/// os.WriteFile(p, b, 0600) with Go's error text, owner-only even where an older file had a looser mode: the mode is
/// set on the open file before anything is written (os.WriteFile gives its mode to a new file only).
fn write_private(p: &str, b: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| sys::go_path_error("open", p, &e))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| sys::go_path_error("chmod", p, &e))?;
    f.write_all(b).map_err(|e| sys::go_path_error("write", p, &e))
}

/// The reused private host key stays owner-only (ssh-keygen makes it 0600). A plain file other accounts could read is
/// made 0600 with a note, as they may have read the key already; a link or anything else is left as it is.
fn keep_private(p: &str, dir: &str, io: &mut Io) -> Result<(), Fail> {
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p) else {
        return Ok(());
    };
    let md = f.metadata().map_err(|e| Fail::Msg(sys::go_path_error("stat", p, &e)))?;
    let mode = md.permissions().mode() & 0o777;
    if !md.is_file() || mode & 0o077 == 0 {
        return Ok(());
    }
    f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        Fail::Msg(format!(
            "seed: other accounts can read {p} (mode {mode:04o}), and its mode couldn't be changed to 0600: {}",
            sys::go_err(&e)
        ))
    })?;
    let _ = writeln!(
        io.err,
        "note: other accounts could read {p} (mode {mode:04o}). Its mode is 0600 now. If someone might have read it, delete the \
         key pair in {dir} to get a new one, then update the pin"
    );
    Ok(())
}

/// strings.Fields on bytes: split around runs of Unicode white space (a byte that is not UTF-8 is not a space).
fn fields(b: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut start: Option<usize> = None;
    let mut i = 0;
    while i < b.len() {
        let (c, w) = (1..=4.min(b.len() - i))
            .find_map(|k| std::str::from_utf8(&b[i..i + k]).ok().and_then(|s| s.chars().next()).map(|c| (Some(c), k)))
            .unwrap_or((None, 1));
        let space = c.is_some_and(gotext::is_space);
        match (space, start) {
            (true, Some(s)) => {
                out.push(&b[s..i]);
                start = None;
            }
            (false, None) => start = Some(i),
            _ => {}
        }
        i += w;
    }
    if let Some(s) = start {
        out.push(&b[s..]);
    }
    out
}

/// guestHostKey: the pair made the first time (ssh-keygen) and reused after; (private, public trimmed).
fn guest_host_key(m: &Manifest, dir: &str, io: &mut Io) -> Result<Option<(Vec<u8>, Vec<u8>)>, Fail> {
    if m.os != manifest::OS_LINUX && m.os != manifest::OS_WINDOWS {
        return Ok(None);
    }
    let private_path = sys::join(&[dir, HOST_KEY_FILE]);
    if std::fs::symlink_metadata(&private_path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        let comment = format!("limbo-{}", m.name);
        let args: Vec<String> =
            ["-q", "-t", "ed25519", "-N", "", "-C", &comment, "-f", &private_path].iter().map(|s| s.to_string()).collect();
        let (out, r) = goexec::combined_output("ssh-keygen", &args);
        if let Err(e) = r {
            return Err(Fail::Msg(format!("ssh-keygen: {e}: {}", gotext::lossy(&out))));
        }
    }
    let pub_path = format!("{private_path}.pub");
    let (pb, ub) = (read_file(&private_path), read_file(&pub_path));
    let (pb, ub) = match (pb, ub) {
        (Ok(p), Ok(u)) => (p, u),
        (a, b) => {
            let t = |r: &Result<Vec<u8>, (std::io::ErrorKind, String)>| match r {
                Ok(_) => "<nil>".to_string(),
                Err((_, e)) => e.clone(),
            };
            return Err(Fail::Msg(format!("seed: couldn't read the guest's host key in {dir}: {} {}", t(&a), t(&b))));
        }
    };
    let public = trim_space(&ub).to_vec();
    let f = fields(&public);
    if f.len() < 2 {
        return Err(Fail::Msg(format!("seed: {private_path}.pub isn't a public key")));
    }
    let mut pin = f[0].to_vec();
    pin.push(b' ');
    pin.extend_from_slice(f[1]);
    let pinned = fields(m.provision.host_key.as_bytes());
    if pinned.is_empty() {
        let _ = writeln!(
            io.err,
            "pin: add this to {}'s manifest under \"provision\" (limbo launch needs it):\n  \"host_key\": {}",
            m.name,
            super::url::quote_bytes(&pin)
        );
    } else if pinned.len() < 2 || [pinned[0], b" ", pinned[1]].concat() != pin {
        return Err(Fail::Msg(format!(
            "seed: the manifest pins a different host key than {private_path}.pub. Correct provision.host_key, or delete the key \
             pair in {dir} to get a new one, then update the pin"
        )));
    }
    keep_private(&private_path, dir, io)?;
    Ok(Some((pb, public)))
}

/// The CD of the virtio-win project that `limbo seed` takes a Windows guest's drivers from, and its SHA-256 when it is not the
/// pinned one.
#[derive(Default)]
pub struct VirtioWin {
    pub cd: String,
    pub sha256: String,
}

pub fn seed(m: &Manifest, dir: &str, iso: &str, drivers: &VirtioWin, io: &mut Io) -> Result<(), Fail> {
    let drivers = drivers_cd(m, drivers)?;
    sys::go_mkdir_all(dir, 0o700)?;
    let hk = guest_host_key(m, dir, io)?;
    if m.os == manifest::OS_WINDOWS {
        return seed_windows(m, dir, iso, drivers, hk, io);
    }
    let s = provision::build_with_host_key(m, hk.as_ref().map(|(p, u)| (p.as_slice(), u.as_slice())))?;
    let mut files = vec![];
    for (name, body) in [("user-data", &s.user_data), ("meta-data", &s.meta_data)] {
        let p = sys::join(&[dir, name]);
        write_private(&p, body.as_bytes())?;
        files.push(p);
    }
    if iso.is_empty() {
        let _ = writeln!(io.out, "wrote {dir}/{{user-data,meta-data}}; to build the seed disk, add --iso PATH");
        return Ok(());
    }
    seed_cd(iso, &files, |f| xorriso(iso, "cidata", f))?;
    let _ = writeln!(io.out, "wrote seed disk {iso}");
    Ok(())
}

/// The seed CD at `iso` with exactly `files` on it, built by `pack`, owner-only from its first byte
/// (provision::private_cd): it carries the guest's private host key (and a Windows guest's password).
fn seed_cd(iso: &str, files: &[String], pack: impl FnOnce(&[String]) -> Result<(), Fail>) -> Result<(), Fail> {
    provision::private_cd(iso, || pack(files))
}

/// xorriso as mkisofs: each of `files` at the CD's root under its own name (of a folder, what is in it), and nothing else.
fn xorriso(iso: &str, label: &str, files: &[String]) -> Result<(), Fail> {
    let mut args: Vec<String> = ["-as", "mkisofs", "-o", iso, "-V", label, "-J", "-r"].iter().map(|s| s.to_string()).collect();
    args.extend(files.iter().cloned());
    let (out, r) = goexec::combined_output("xorriso", &args);
    r.map_err(|e| Fail::Msg(format!("xorriso: {e}: {}", gotext::lossy(&out))))
}

/// The open CD with the drivers, looked at before anything is written; None for a guest without VirtIO.
fn drivers_cd(m: &Manifest, from: &VirtioWin) -> Result<Option<File>, Fail> {
    let windows = m.os == manifest::OS_WINDOWS;
    match (windows, from.cd.is_empty()) {
        (true, false) => Ok(Some(virtio::open_cd(&from.cd, &from.sha256).map_err(|e| format!("seed: {e}"))?)),
        (true, true) if m.virtio => Err("seed: the manifest says \"virtio\": true, and Windows doesn't come with drivers for that. Add \
                                         them with --virtio-win CD (limbo virtio-win fetch downloads that CD and tells you where it is)"
            .into()),
        (false, false) => Err("seed: --virtio-win is only for Windows guests. Linux already has these drivers".into()),
        _ if !from.sha256.is_empty() => Err("seed: --virtio-win-sha256 only works with --virtio-win CD".into()),
        _ => Ok(None),
    }
}

fn seed_windows(
    m: &Manifest,
    dir: &str,
    iso: &str,
    drivers: Option<File>,
    hk: Option<(Vec<u8>, Vec<u8>)>,
    io: &mut Io,
) -> Result<(), Fail> {
    let pw_path = sys::join(&[dir, WINDOWS_PASSWORD_FILE]);
    let pw = match read_file(&pw_path) {
        Ok(b) => b,
        Err((std::io::ErrorKind::NotFound, _)) => {
            let pw = new_password().into_bytes();
            write_private(&pw_path, &[pw.as_slice(), b"\n"].concat())?;
            pw
        }
        Err((_, e)) => return Err(Fail::Msg(e)),
    };
    let assigned = if io.euid == 0 { assigned_key(&m.name) } else { Err("this needs an administrator: run it with sudo".into()) };
    let key = assigned.clone().unwrap_or_default();
    let o = provision::WindowsOptions { password: gotext::lossy(trim_space(&pw)), product_key: key, host_key: hk };
    // a new Windows gets the machine it asks for, also when the manifest does not name one yet (LIM-54)
    let mut m = m.clone();
    if m.machine.is_empty() {
        m.machine = manifest::MACHINE_UEFI_TPM.into();
        let _ = writeln!(
            io.err,
            "machine: add this to {}'s manifest (limbo up can't install from this CD without it):\n  \"machine\": {}",
            m.name,
            gotext::quote(&m.machine)
        );
    }
    if drivers.is_some() && !m.virtio {
        let _ = writeln!(
            io.err,
            "virtio: add this to {}'s manifest (limbo up can't install from this CD without it):\n  \"virtio\": true",
            m.name
        );
    }
    let mut files = provision::build_windows(&m, &o)?;
    files.sort_by(|a, b| a.0.cmp(&b.0)); // Go writes them sorted by name since 2026-11-11 (a map's order before)
    let cd = sys::join(&[dir, "cd"]);
    sys::go_mkdir_all(&cd, 0o700)?;
    let mut on_cd = vec![];
    for (name, body) in &files {
        let p = sys::join(&[&cd, name]);
        write_private(&p, body)?;
        on_cd.push(p);
    }
    // (a folder's name puts what is in it on the CD)
    let more = sys::join(&[dir, "cd-virtio"]);
    crate::machine::remove(&more)?;
    if let Some(cd) = &drivers {
        virtio::copy(cd, &more).map_err(|e| format!("seed: {e}"))?;
        on_cd.push(more);
    }
    let _ = writeln!(io.out, "{}", which_edition(&assigned));
    let _ = writeln!(io.out, "the local account {}'s password is in {pw_path} (limbo launch asks for it)", gotext::quote(&m.access.user));
    if iso.is_empty() {
        let _ = writeln!(io.out, "wrote {}; to build the seed CD, add --iso PATH", if drivers.is_some() { dir } else { &cd });
        return Ok(());
    }
    seed_cd(iso, &on_cd, |f| xorriso(iso, "LIMBOSEED", f))?;
    let _ = writeln!(io.out, "wrote seed CD {iso} (Windows Setup finds autounattend.xml on it)");
    Ok(())
}

/// The product key assigned to a guest in Limbo's store; empty when none is.
fn assigned_key(guest: &str) -> Result<String, String> {
    let st = license::Store::open(license::DEFAULT_DIR, true)?;
    let id = st.assigned_to(guest).map_err(|e| e.to_string())?;
    if id.is_empty() {
        return Ok(id);
    }
    st.reveal(&id).map_err(|e| e.to_string())
}

/// What Windows Setup will install. Without a key it no longer stops to ask for one (LIM-53), so that there is none, or that
/// nobody could look, has to be said here.
fn which_edition(key: &Result<String, String>) -> String {
    let first = "Windows Setup installs the first edition on its ISO, without a product key. On Microsoft's ordinary ISO that is \
                 Home, which doesn't have Remote Desktop, so limbo launch can't open it";
    match key {
        Ok(k) if !k.is_empty() => {
            "Windows installs the edition of the license that's assigned to this guest (its key is in the answer file)".into()
        }
        Ok(_) => format!("no license is assigned to this guest: {first}"),
        Err(why) => format!("couldn't check whether a license is assigned to this guest ({why}). Without one, {first}"),
    }
}

/// newPassword: 20 characters without look-alikes, at least one lower case letter, capital and digit.
fn new_password() -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"23456789";
    let all: Vec<u8> = [LOWER, UPPER, DIGITS].concat();
    let mut b = [0u8; 20];
    let _ = rustix::rand::getrandom(&mut b, rustix::rand::GetRandomFlags::empty());
    let mut out: Vec<u8> = b.iter().map(|&x| all[x as usize % all.len()]).collect();
    out[0] = LOWER[b[0] as usize % LOWER.len()];
    out[1] = UPPER[b[1] as usize % UPPER.len()];
    out[2] = DIGITS[b[2] as usize % DIGITS.len()];
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn scratch(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("limbo-seed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    fn mode(p: &str) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// LIM-34: the CD is a new file, owner-only before the first byte goes in (an older CD at the path, here 0644, is
    /// replaced, not reused; a link there is removed, not followed), gets exactly the files it is given, and a failed
    /// build leaves nothing.
    #[test]
    fn the_seed_cd_is_owner_only_from_its_first_byte() {
        let d = scratch("cd");
        let iso = format!("{d}/seed.iso");
        std::fs::write(&iso, "the old CD").unwrap();
        std::fs::set_permissions(&iso, std::fs::Permissions::from_mode(0o644)).unwrap();
        // a reader who opened the old CD earlier
        let mut held = std::fs::File::open(&iso).unwrap();
        let files = vec![format!("{d}/user-data"), format!("{d}/meta-data")];
        let mut given = vec![];
        seed_cd(&iso, &files, |f| {
            let md = std::fs::symlink_metadata(&iso).unwrap();
            assert!(md.is_file() && md.len() == 0, "an empty file");
            assert_eq!(md.permissions().mode() & 0o777, 0o600);
            given = f.to_vec();
            // what xorriso does with the file it is given
            std::fs::OpenOptions::new().write(true).open(&iso).unwrap().write_all(b"the new CD").unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(given, files);
        assert_eq!((mode(&iso), std::fs::read(&iso).unwrap()), (0o600, b"the new CD".to_vec()));
        // the new CD is another file: the old handle reads the old one, which is in no folder any more
        let mut was = String::new();
        std::io::Read::read_to_string(&mut held, &mut was).unwrap();
        assert_eq!((was.as_str(), held.metadata().unwrap().nlink()), ("the old CD", 0));

        let target = format!("{d}/elsewhere");
        std::fs::write(&target, "not to be touched").unwrap();
        std::fs::remove_file(&iso).unwrap();
        std::os::unix::fs::symlink(&target, &iso).unwrap();
        let err = seed_cd(&iso, &files, |_| Err(Fail::Msg("xorriso: exit status 5".into()))).unwrap_err();
        assert!(matches!(err, Fail::Msg(ref m) if m == "xorriso: exit status 5"));
        assert!(std::fs::symlink_metadata(&iso).is_err(), "no CD is left after a failed build");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "not to be touched");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// LIM-54: a Windows guest's manifest that names no machine gets a CD for the one Windows 11 asks for, and is told the line
    /// to add; one that names its machine gets that one's and no word.
    #[test]
    fn a_new_windows_is_seeded_for_the_machine_it_asks_for() {
        let d = scratch("windows");
        let public = format!("ssh-ed25519 {}", "A".repeat(68));
        write_private(&format!("{d}/{HOST_KEY_FILE}"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n").unwrap();
        std::fs::write(format!("{d}/{HOST_KEY_FILE}.pub"), &public).unwrap();
        for (machine, uefi) in [("", true), (r#","machine":"uefi-tpm""#, true), (r#","machine":"bios""#, false)] {
            let doc = format!(
                r#"{{"name":"win","os":"windows","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"A","exec":"a"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAkey","host_key":"{public}"}}{machine}}}"#,
                "a".repeat(64)
            );
            let (mut stdout, mut stderr) = (vec![], vec![]);
            let mut io = Io {
                env: &|_| String::new(),
                euid: 1000,
                stdin: &mut std::io::empty(),
                stdin_is_char_device: false,
                out: &mut stdout,
                err: &mut stderr,
            };
            seed(&manifest::parse(doc.as_bytes()).unwrap(), &d, "", &VirtioWin::default(), &mut io).unwrap();
            let answer = std::fs::read_to_string(format!("{d}/cd/autounattend.xml")).unwrap();
            assert_eq!((answer.contains("<Type>EFI</Type>"), answer.contains("LabConfig")), (uefi, !uefi), "{machine}");
            assert_eq!(crate::machine::cd_kind(&format!("{d}/cd/autounattend.xml")) == Some(manifest::MACHINE_UEFI_TPM), uefi);
            let said = String::from_utf8_lossy(&stderr).into_owned();
            assert_eq!(said.contains("add this to win's manifest"), machine.is_empty(), "{said}");
            assert_eq!(said.ends_with(":\n  \"machine\": \"uefi-tpm\"\n"), machine.is_empty(), "{said}");
            // (LIM-53) an ordinary account may not look for a license, and does not say that there is none
            let said = String::from_utf8_lossy(&stdout).into_owned();
            assert!(said.starts_with(&which_edition(&Err("this needs an administrator: run it with sudo".into()))), "{said}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `limbo seed` for a guest whose host key is there already: what it returned, and what it said to whom.
    fn seeded(d: &str, os: &str, more: &str, iso: &str, drivers: &VirtioWin) -> (Result<(), Fail>, String, String) {
        let public = format!("ssh-ed25519 {}", "A".repeat(68));
        let doc = format!(
            r#"{{"name":"win","os":"{os}","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"A","exec":"a"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAkey","host_key":"{public}"}}{more}}}"#,
            "a".repeat(64)
        );
        let (mut stdout, mut stderr) = (vec![], vec![]);
        let mut io = Io {
            env: &|_| String::new(),
            euid: 1000,
            stdin: &mut std::io::empty(),
            stdin_is_char_device: false,
            out: &mut stdout,
            err: &mut stderr,
        };
        let r = seed(&manifest::parse(doc.as_bytes()).unwrap(), &format!("{d}/out"), iso, drivers, &mut io);
        (r, String::from_utf8(stdout).unwrap(), String::from_utf8(stderr).unwrap())
    }

    /// LIM-55: drivers that a guest needs and does not get, or gets and cannot use, are said before anything is written.
    #[test]
    fn the_virtio_drivers_are_for_a_windows_that_uses_them() {
        let d = scratch("virtio-refused");
        std::fs::write(format!("{d}/other.iso"), "another CD").unwrap();
        let from = |cd: &str, sha256: &str| VirtioWin { cd: cd.into(), sha256: sha256.into() };
        let (none, other) = (from("", ""), from(&format!("{d}/other.iso"), ""));
        for (os, more, drivers, want) in [
            ("windows", r#","virtio":true"#, &none, "Windows doesn't come with drivers for that. Add them with --virtio-win CD"),
            ("windows", r#","virtio":true"#, &other, "so it isn't virtio-win 0.1.302"),
            ("linux", "", &other, "--virtio-win is only for Windows guests"),
            ("linux", "", &from("", &"0".repeat(64)), "--virtio-win-sha256 only works with --virtio-win CD"),
            ("windows", "", &from("", &"0".repeat(64)), "--virtio-win-sha256 only works with --virtio-win CD"),
        ] {
            let (Err(Fail::Msg(e)), out, _) = seeded(&d, os, more, "", drivers) else { panic!("{os} {more} was not refused") };
            assert!(e.starts_with("seed: ") && e.contains(want) && out.is_empty(), "{e}");
            assert!(!std::path::Path::new(&format!("{d}/out")).exists(), "{want}: something was written");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// LIM-55: the drivers lie on the seed CD where Windows Setup looks for them, and the CD is otherwise the one without them,
    /// answer file included. The next CD has them only if it is asked for them.
    #[test]
    fn the_seed_cd_has_the_drivers_only_when_asked() {
        let d = scratch("virtio");
        let Some((cd, sha256)) = virtio::tests::made(&d, |_| ()) else { return };
        let (out, iso) = (format!("{d}/out"), format!("{d}/seed.iso"));
        std::fs::create_dir(&out).unwrap();
        write_private(&format!("{out}/{HOST_KEY_FILE}"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n").unwrap();
        std::fs::write(format!("{out}/{HOST_KEY_FILE}.pub"), format!("ssh-ed25519 {}", "A".repeat(68))).unwrap();
        let drivers = VirtioWin { cd, sha256 };
        let files = || {
            let args = ["-osirrox", "on", "-indev", &iso, "-find", "/", "-type", "f"];
            let found = std::process::Command::new("xorriso").args(args).output().unwrap();
            let mut all: Vec<String> = String::from_utf8(found.stdout).unwrap().lines().map(|l| l.trim_matches('\'').into()).collect();
            all.sort();
            all
        };
        let answer = || std::fs::read_to_string(format!("{out}/cd/autounattend.xml")).unwrap();
        const ADD: &str = "without it):\n  \"virtio\": true\n";
        let machine = r#","machine":"uefi-tpm""#;

        let (r, _, said) = seeded(&d, "windows", machine, &iso, &VirtioWin::default());
        assert!(r.is_ok() && !said.contains("virtio"), "{said}");
        let (plain, answered) = (files(), answer());
        assert!(plain.contains(&"/autounattend.xml".to_string()), "{plain:?}");
        assert_eq!(crate::machine::cd_virtio(&iso), Some(false));

        for more in ["", r#","virtio":true"#] {
            let (r, _, said) = seeded(&d, "windows", &format!("{machine}{more}"), &iso, &drivers);
            assert!(r.is_ok() && said.ends_with(ADD) == more.is_empty(), "{said}");
            let (more, same): (Vec<String>, Vec<String>) = files().into_iter().partition(|f| f.starts_with("/$WinPEDriver$/"));
            assert!(same == plain && answer() == answered, "{same:?}");
            assert_eq!(more.len(), 7, "{more:?}");
            for f in ["viostor/viostor.inf", "viostor/viostor.sys", "NetKVM/netkvm.inf", "NetKVM/netkvm.sys"] {
                assert!(more.contains(&format!("/$WinPEDriver$/{f}")), "{more:?}");
            }
            assert_eq!((crate::machine::cd_virtio(&iso), mode(&iso)), (Some(true), 0o600));
            assert_eq!(crate::machine::cd_kind(&iso), Some(manifest::MACHINE_UEFI_TPM));
        }

        assert!(seeded(&d, "windows", machine, &iso, &VirtioWin::default()).0.is_ok());
        assert_eq!((files(), crate::machine::cd_virtio(&iso)), (plain, Some(false)));
        // (another CD says nothing about it)
        assert_eq!(crate::machine::cd_virtio(&drivers.cd), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// LIM-53: without a license, and where nobody could look for one, it is said what Setup installs: no edition is promised.
    #[test]
    fn the_edition_that_is_installed_is_said() {
        let with = which_edition(&Ok("AAAAA-BBBBB-CCCCC-DDDDD-EEEEE".into()));
        assert!(with.contains("the edition of the license") && !with.contains("AAAAA"), "{with}");
        let without = which_edition(&Ok(String::new()));
        assert!(
            without.starts_with("no license is assigned to this guest: Windows Setup installs the first edition on its ISO"),
            "{without}"
        );
        let not_looked = which_edition(&Err("this needs an administrator: run it with sudo".into()));
        assert!(not_looked.contains("(this needs an administrator: run it with sudo)"), "{not_looked}");
        for said in [without, not_looked] {
            assert!(said.contains("is Home") && said.contains("limbo launch can't open it") && !said.contains("evaluation"), "{said}");
        }
    }

    /// A record in the license store that cannot be read may be the guest's: nobody says then that none is assigned.
    #[test]
    fn a_damaged_license_record_is_no_answer() {
        let d = scratch("licenses");
        sys::chmod(&d, 0o700).unwrap();
        let st = license::Store::open(&d, false).unwrap();
        let ids = ["AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "FFFFF-GGGGG-HHHHH-JJJJJ-KKKKK"].map(|key| st.add("made up", key).unwrap().id);
        st.assign(&ids[0], "win").unwrap();
        let of = |guest: &str| st.assigned_to(guest).map_err(|e| e.to_string());
        assert_eq!((of("win"), of("other")), (Ok(ids[0].clone()), Ok(String::new())));
        std::fs::write(format!("{d}/{}.json", ids[1]), "{").unwrap();
        assert_eq!(of("win"), Ok(ids[0].clone()), "its own can be read");
        std::fs::write(format!("{d}/{}.json", ids[0]), "{").unwrap();
        let said = which_edition(&of("win"));
        assert!(
            said.contains("couldn't check whether a license is assigned to this guest (couldn't read the record of lic-")
                && said.contains("). Without one"),
            "{said}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// LIM-34 with the real xorriso (skipped where it is not installed): a Linux guest's CD holds user-data and
    /// meta-data only, never the key pair beside them, and is 0600; so are user-data (it holds the private key) and a
    /// reused private key that other accounts could read, with a note.
    #[test]
    fn the_linux_seed_cd_holds_only_the_cloud_init_files() {
        let Ok(xorriso) = goexec::look_path("xorriso") else {
            eprintln!("skipped: xorriso is not installed");
            return;
        };
        let d = scratch("linux");
        let out = format!("{d}/out");
        std::fs::create_dir_all(&out).unwrap();
        let public = format!("ssh-ed25519 {}", "A".repeat(68));
        let key = format!("{out}/{HOST_KEY_FILE}");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(format!("{key}.pub"), format!("{public} limbo-lab\n")).unwrap();
        let m = manifest::parse(
            format!(
                r#"{{"name":"lab","os":"linux","image":{{"path":"/images/base.qcow2","sha256":"{}"}},"access":{{"user":"analyst"}},"app":{{"name":"A","exec":"a"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAkey me@host","host_key":"{public}"}}}}"#,
                "a".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap();
        let iso = format!("{d}/seed.iso");
        let (mut stdout, mut stderr) = (vec![], vec![]);
        let mut io = Io {
            env: &|_| String::new(),
            euid: 1000,
            stdin: &mut std::io::empty(),
            stdin_is_char_device: false,
            out: &mut stdout,
            err: &mut stderr,
        };
        seed(&m, &out, &iso, &VirtioWin::default(), &mut io).unwrap();
        assert_eq!(String::from_utf8_lossy(&stdout), format!("wrote seed disk {iso}\n"));
        let err = String::from_utf8_lossy(&stderr).into_owned();
        assert!(err.starts_with(&format!("note: other accounts could read {key} (mode 0644). Its mode is 0600 now.")), "{err}");
        for p in [&iso, &key, &format!("{out}/user-data"), &format!("{out}/meta-data")] {
            assert_eq!(mode(p), 0o600, "{p}");
        }
        let listed =
            std::process::Command::new(&xorriso).args(["-indev", &iso, "-lsl", "/"]).stderr(std::process::Stdio::null()).output().unwrap();
        let names: Vec<String> = String::from_utf8_lossy(&listed.stdout)
            .lines()
            .filter_map(|l| l.rsplit_once(" '").map(|(_, n)| n.trim_end_matches('\'').to_string()))
            .collect();
        assert_eq!(names, ["meta-data", "user-data"]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
