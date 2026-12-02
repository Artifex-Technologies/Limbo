//! What a guest's disk files take and look like, without running anything (Go: internal/disk).

use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

/// The space a file takes on the host's disk (allocated blocks); 0 for a missing file or one that is not regular.
pub fn allocated(path: &str) -> i64 {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => m.blocks() as i64 * 512,
        _ => 0,
    }
}

pub const ERR_NOT_QCOW2: &str = "disk: not a qcow2 image";

fn open_nofollow(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)
}

/// The size the guest sees, from a qcow2 header. Never follows a link.
pub fn virtual_size(path: &str) -> Result<i64, String> {
    let mut f = open_nofollow(path).map_err(|e| crate::sys::go_path_error("open", path, &e))?;
    let mut h = [0u8; 32];
    if f.read_exact(&mut h).is_err() || &h[0..4] != b"QFI\xfb" {
        return Err(ERR_NOT_QCOW2.into());
    }
    Ok(u64::from_be_bytes(h[24..32].try_into().unwrap_or_default()) as i64)
}

/// The backing file a qcow2 header records ("" when none). Never follows a link.
pub fn backing_file(path: &str) -> Result<String, String> {
    let mut f = open_nofollow(path).map_err(|e| crate::sys::go_path_error("open", path, &e))?;
    let mut h = [0u8; 20];
    if f.read_exact(&mut h).is_err() || &h[0..4] != b"QFI\xfb" {
        return Err(ERR_NOT_QCOW2.into());
    }
    let off = u64::from_be_bytes(h[8..16].try_into().unwrap_or_default());
    let n = u32::from_be_bytes(h[16..20].try_into().unwrap_or_default());
    if off == 0 || n == 0 {
        return Ok(String::new());
    }
    if n > 1023 || off > 1 << 40 {
        return Err(ERR_NOT_QCOW2.into());
    }
    let mut name = vec![0u8; n as usize];
    if f.read_exact_at(&mut name, off).is_err() {
        return Err(ERR_NOT_QCOW2.into());
    }
    Ok(crate::gotext::lossy_owned(name))
}

/// A snapshot kept inside a qcow2 file (LIM-21): its name and when it was taken (seconds since 1970).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub name: String,
    pub taken: i64,
}

/// The most snapshot entries read from one file (qcow2 allows 65,536; Limbo keeps a few).
const MAX_SNAPSHOTS_READ: u32 = 1024;

/// The snapshots a qcow2 file holds, from its header's snapshot table, in the table's order. Never follows a link and
/// runs nothing: the table is read as the format describes it (each entry: L1 table offset and size, the id's and the
/// name's lengths, the date, the VM clock, the VM state's size, extra data, then the id and the name, padded to 8 bytes).
pub fn snapshots(path: &str) -> Result<Vec<Snapshot>, String> {
    let f = open_nofollow(path).map_err(|e| crate::sys::go_path_error("open", path, &e))?;
    let mut h = [0u8; 72];
    if f.read_exact_at(&mut h, 0).is_err() || &h[0..4] != b"QFI\xfb" {
        return Err(ERR_NOT_QCOW2.into());
    }
    let n = u32::from_be_bytes(h[60..64].try_into().unwrap_or_default());
    let mut at = u64::from_be_bytes(h[64..72].try_into().unwrap_or_default());
    if n == 0 {
        return Ok(vec![]);
    }
    if n > MAX_SNAPSHOTS_READ || at == 0 || at > 1 << 50 {
        return Err(ERR_NOT_QCOW2.into());
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let mut e = [0u8; 40];
        f.read_exact_at(&mut e, at).map_err(|_| ERR_NOT_QCOW2.to_string())?;
        let id_len = u16::from_be_bytes([e[12], e[13]]) as u64;
        let name_len = u16::from_be_bytes([e[14], e[15]]) as u64;
        let taken = u32::from_be_bytes(e[16..20].try_into().unwrap_or_default()) as i64;
        let extra = u32::from_be_bytes(e[36..40].try_into().unwrap_or_default()) as u64;
        if extra > 1024 {
            return Err(ERR_NOT_QCOW2.into());
        }
        let mut name = vec![0u8; name_len as usize];
        f.read_exact_at(&mut name, at + 40 + extra + id_len).map_err(|_| ERR_NOT_QCOW2.to_string())?;
        out.push(Snapshot { name: crate::gotext::lossy_owned(name), taken });
        at += (40 + extra + id_len + name_len).div_ceil(8) * 8;
    }
    Ok(out)
}

const MAX_WALK: usize = 100_000;

/// The allocated space of every regular file under `dir`, links not followed; a missing folder is 0.
pub fn usage(dir: &str) -> i64 {
    let mut total = 0i64;
    let mut n = 0usize;
    // Go's WalkDir visits the root too (it counts toward the bound)
    fn walk(p: &std::path::Path, total: &mut i64, n: &mut usize) -> bool {
        let Ok(rd) = std::fs::read_dir(p) else { return true };
        let mut ents: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        ents.sort_by_key(|e| e.file_name());
        for e in ents {
            *n += 1;
            if *n > MAX_WALK {
                return false;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_file() {
                *total += allocated(&e.path().to_string_lossy());
            } else if ft.is_dir() && !walk(&e.path(), total, n) {
                return false;
            }
        }
        true
    }
    let p = std::path::Path::new(dir);
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            n += 1;
            walk(p, &mut total, &mut n);
        }
        Ok(m) if m.is_file() => total += allocated(dir),
        _ => {}
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A qcow2 header (version 3) and a snapshot table at `at`, as qemu-img writes them; entries are (id, name, date,
    /// extra data length).
    fn qcow2(path: &std::path::Path, at: u64, entries: &[(&str, &str, u32, u32)]) {
        let mut f = vec![0u8; at as usize];
        f[0..4].copy_from_slice(b"QFI\xfb");
        f[4..8].copy_from_slice(&3u32.to_be_bytes());
        f[24..32].copy_from_slice(&(10u64 << 30).to_be_bytes());
        f[60..64].copy_from_slice(&(entries.len() as u32).to_be_bytes());
        f[64..72].copy_from_slice(&at.to_be_bytes());
        for (id, name, date, extra) in entries {
            let start = f.len();
            let mut e = vec![0u8; 40];
            e[12..14].copy_from_slice(&(id.len() as u16).to_be_bytes());
            e[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
            e[16..20].copy_from_slice(&date.to_be_bytes());
            e[36..40].copy_from_slice(&extra.to_be_bytes());
            f.extend(e);
            f.extend(vec![0xeeu8; *extra as usize]);
            f.extend(id.as_bytes());
            f.extend(name.as_bytes());
            while (f.len() - start) % 8 != 0 {
                f.push(0);
            }
        }
        std::fs::write(path, f).unwrap();
    }

    #[test]
    fn a_qcow2_files_snapshots_are_read_from_its_table() {
        let d = std::env::temp_dir().join(format!("limbo-disk-snap-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.qcow2");
        qcow2(&p, 4096, &[("1", "limbo-20261201T120000Z", 1_796_126_400, 24), ("2", "by-hand", 1_796_130_000, 16)]);
        let got = snapshots(p.to_str().unwrap()).unwrap();
        assert_eq!(
            got,
            [
                Snapshot { name: "limbo-20261201T120000Z".into(), taken: 1_796_126_400 },
                Snapshot { name: "by-hand".into(), taken: 1_796_130_000 }
            ]
        );
        qcow2(&p, 512, &[]);
        assert!(snapshots(p.to_str().unwrap()).unwrap().is_empty());
        // not qcow2, a table past the end, too many entries, a link
        std::fs::write(&p, b"not a disk").unwrap();
        assert_eq!(snapshots(p.to_str().unwrap()), Err(ERR_NOT_QCOW2.to_string()));
        qcow2(&p, 4096, &[("1", "x", 0, 0)]);
        let mut b = std::fs::read(&p).unwrap();
        b.truncate(4096 + 20);
        std::fs::write(&p, &b).unwrap();
        assert!(snapshots(p.to_str().unwrap()).is_err());
        b[60..64].copy_from_slice(&5000u32.to_be_bytes());
        std::fs::write(&p, &b).unwrap();
        assert!(snapshots(p.to_str().unwrap()).is_err());
        let link = d.join("link.qcow2");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(snapshots(link.to_str().unwrap()).is_err(), "never follows a link");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Against qemu-img itself, when it is installed: a snapshot it makes is read back by its name.
    #[test]
    fn qemu_imgs_own_snapshots_are_read() {
        let Ok(o) = std::process::Command::new("qemu-img").arg("--version").output() else { return };
        if !o.status.success() {
            return;
        }
        let d = std::env::temp_dir().join(format!("limbo-disk-qemu-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("b.qcow2");
        let ps = p.to_str().unwrap();
        let run = |a: &[&str]| assert!(std::process::Command::new("qemu-img").args(a).output().unwrap().status.success(), "{a:?}");
        run(&["create", "-q", "-f", "qcow2", ps, "64M"]);
        run(&["snapshot", "-c", "limbo-20261201T120000Z", ps]);
        run(&["snapshot", "-c", "second", ps]);
        let got: Vec<String> = snapshots(ps).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(got, ["limbo-20261201T120000Z", "second"]);
        run(&["snapshot", "-d", "limbo-20261201T120000Z", ps]);
        assert_eq!(snapshots(ps).unwrap().len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
