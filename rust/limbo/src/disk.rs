//! What a guest's disk files take and look like, without running anything (Go: internal/disk).

use crate::gojson::Obj;
use std::os::unix::fs::{FileExt, MetadataExt};

/// The space a file takes on the host's disk (allocated blocks); 0 for a missing file or one that is not regular.
pub fn allocated(path: &str) -> i64 {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => m.blocks() as i64 * 512,
        _ => 0,
    }
}

pub const ERR_NOT_QCOW2: &str = "disk: not a qcow2 image";

fn open_nofollow(path: &str) -> std::io::Result<std::fs::File> {
    crate::sys::open_plain(path, false)
}

/// The size the guest sees, from a qcow2 header. Never follows a link.
pub fn virtual_size(path: &str) -> Result<i64, String> {
    size_of(&open_nofollow(path).map_err(|e| crate::sys::go_path_error("open", path, &e))?)
}

/// [`virtual_size`] of an open file.
pub fn size_of(f: &std::fs::File) -> Result<i64, String> {
    let mut h = [0u8; 32];
    if f.read_exact_at(&mut h, 0).is_err() || &h[0..4] != b"QFI\xfb" {
        return Err(ERR_NOT_QCOW2.into());
    }
    Ok(u64::from_be_bytes(h[24..32].try_into().unwrap_or_default()) as i64)
}

/// The backing file a qcow2 header records ("" when none). Never follows a link.
pub fn backing_file(path: &str) -> Result<String, String> {
    backing_of(&open_nofollow(path).map_err(|e| crate::sys::go_path_error("open", path, &e))?)
}

/// [`backing_file`] of an open file.
pub fn backing_of(f: &std::fs::File) -> Result<String, String> {
    let mut h = [0u8; 20];
    if f.read_exact_at(&mut h, 0).is_err() || &h[0..4] != b"QFI\xfb" {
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

/// A qcow2 file for `qemu-img`, each of `files` on the next one: what lies below is given here and not by a header. `ends`: there is
/// nothing below the last one either; else its own header says what.
pub fn source(files: &[&str], ends: bool) -> String {
    let mut below = ends.then(|| "null".to_string());
    for p in files.iter().rev() {
        let one = Obj::new().str("driver", "qcow2").raw("file", &Obj::new().str("driver", "file").str("filename", p).end());
        below = Some(match below {
            Some(b) => one.raw("backing", &b).end(),
            None => one.end(),
        });
    }
    format!("json:{}", below.unwrap_or_default())
}

/// Whether a qcow2 file's content lies in another file, which its header names (an external data file). Never follows a link.
pub fn data_elsewhere(path: &str) -> Result<bool, String> {
    let f = open_nofollow(path).map_err(|e| crate::sys::go_path_error("open", path, &e))?;
    let mut h = [0u8; 80];
    // (the first version of the format has a shorter header, and none of this)
    let n = f.read_at(&mut h, 0).map_err(|e| crate::sys::go_path_error("read", path, &e))?;
    if n < 8 || &h[0..4] != b"QFI\xfb" {
        return Err(ERR_NOT_QCOW2.into());
    }
    Ok(u32::from_be_bytes(h[4..8].try_into().unwrap_or_default()) >= 3 && h[79] & 1 << 2 != 0)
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

/// What the start of a disk says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// nothing was ever written there
    Empty,
    /// partitioned for BIOS
    Mbr,
    /// partitioned for UEFI
    Gpt,
}

/// The most files of a backing chain looked through.
pub const MAX_BACKING: usize = 8;

/// The partition table a guest sees on its `own` disk, or on the image where it has none yet; None when that cannot be told: a
/// file that cannot be read, a kind of qcow2 this does not know (compressed there, encrypted, an extended table), other bytes.
/// Runs nothing, and opens plain files only. QEMU's account writes the guest's own disk, so the file below that one is `image`
/// whatever its header names; the image's header is followed only when `checked`: its checksum is the manifest's.
pub fn partition_table(own: Option<&str>, image: &str, checked: bool) -> Option<Table> {
    let first = first_sectors(own, image, checked)?;
    if &first[512..520] == b"EFI PART" {
        return Some(Table::Gpt);
    }
    // (a GPT has an MBR's signature and one entry too, for programs that know no GPT)
    let entries = first[446..510].chunks(16).any(|e| e[4] != 0);
    match (first.iter().all(|b| *b == 0), first[510..512] == [0x55, 0xaa] && entries) {
        (true, _) => Some(Table::Empty),
        (_, true) => Some(Table::Mbr),
        _ => None,
    }
}

/// The first two sectors of the disk in a qcow2 file, as its format describes them: the header names the first table, whose
/// first entry names the second, whose first entry names the data; what a file does not hold is in the one below it.
fn first_sectors(own: Option<&str>, image: &str, checked: bool) -> Option<[u8; 1024]> {
    const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;
    let mut path = own.unwrap_or(image).to_string();
    for n in 0..MAX_BACKING {
        let is_own = n == 0 && own.is_some();
        // (a base image may be reached through a link, as qemu follows it)
        let f = crate::sys::open_plain(&path, !is_own).ok()?;
        let mut h = [0u8; 80];
        f.read_exact_at(&mut h, 0).ok()?;
        let n32 = |at: usize| u32::from_be_bytes(h[at..at + 4].try_into().unwrap_or_default());
        let n64 = |at: usize| u64::from_be_bytes(h[at..at + 8].try_into().unwrap_or_default());
        let entry = |at: u64| {
            let mut e = [0u8; 8];
            f.read_exact_at(&mut e, at).ok().map(|_| u64::from_be_bytes(e))
        };
        // an external data file, extended entries (version 3), clusters smaller than what is wanted here
        let other = (n32(4) >= 3 && n64(72) & (1 << 2 | 1 << 4) != 0) || n32(20) < 10;
        if &h[0..4] != b"QFI\xfb" || n32(32) != 0 || other {
            return None;
        }
        let first = if n32(36) == 0 { 0 } else { entry(n64(40))? & OFFSET };
        let second = if first == 0 { 0 } else { entry(first)? };
        if second & 1 << 62 != 0 {
            return None;
        }
        let mut out = [0u8; 1024];
        if second & 1 != 0 {
            // reads as zeros, whatever is there or below
            return Some(out);
        }
        if second & OFFSET != 0 {
            // the file may end inside its last cluster: the rest reads as zeros
            let (mut n, at) = (0, second & OFFSET);
            while n < out.len() {
                match f.read_at(&mut out[n..], at + n as u64).ok()? {
                    0 => break,
                    k => n += k,
                }
            }
            return Some(out);
        }
        let below = backing_of(&f).ok()?;
        if below.is_empty() {
            return Some(out);
        }
        path = match below {
            _ if is_own => image.to_string(),
            _ if !checked => return None,
            b if b.starts_with('/') => b,
            b => crate::sys::join(&[&crate::sys::dir(&path), &b]),
        };
    }
    None
}

const MAX_WALK: usize = 100_000;

/// The allocated space of every regular file under `dir`, links not followed; a missing folder is 0. A guest puts as many folders into
/// each other in its outbox as it likes: none of them stays open here, takes room on the stack or has its whole path kept (LIM-61).
pub fn usage(dir: &str) -> i64 {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags};
    use std::rc::Rc;
    let Ok(at) = std::fs::symlink_metadata(dir) else { return 0 };
    if !at.is_dir() {
        return allocated(dir);
    }
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(top) = rustix::fs::open(dir, how, Mode::empty()) else { return 0 };
    // each folder is opened from the top one, never through a link and never out of it, so one that is exchanged for a link meanwhile
    // leads nowhere (LIM-65); what is in it is looked at from there
    let within = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    // (Go's WalkDir visits the root too: it counts toward the bound)
    let (mut total, mut n) = (0, 1);
    let mut folders = vec![(Rc::new(std::path::PathBuf::new()), std::ffi::OsString::from("."))];
    while let Some((above, name)) = folders.pop() {
        let folder = Rc::new(above.join(name));
        let Ok(open) = rustix::fs::openat2(&top, &*folder, how, Mode::empty(), within) else { continue };
        for e in Dir::read_from(&open).into_iter().flatten().flatten() {
            let name = e.file_name();
            if [&b"."[..], b".."].contains(&name.to_bytes()) {
                continue;
            }
            n += 1;
            if n > MAX_WALK {
                return total;
            }
            let Ok(st) = rustix::fs::statat(&open, name, AtFlags::SYMLINK_NOFOLLOW) else { continue };
            match FileType::from_raw_mode(st.st_mode) {
                FileType::RegularFile => total += st.st_blocks * 512,
                FileType::Directory => folders
                    .push((folder.clone(), <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name.to_bytes()).to_owned())),
                _ => {}
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is counted is what lies in the folder: not what a link in it leads to, also when a guest or a program puts one in a
    /// folder's place while it is counted (LIM-65).
    #[test]
    fn only_what_is_in_a_folder_is_counted() {
        let d = std::env::temp_dir().join(format!("limbo-usage-{}-{}", std::process::id(), crate::sys::rand_hex(6)));
        let p = |f: &str| d.join(f).to_string_lossy().into_owned();
        std::fs::create_dir_all(p("top/a/b")).unwrap();
        std::fs::create_dir_all(p("outside")).unwrap();
        std::fs::write(p("outside/large"), vec![1u8; 4 << 20]).unwrap();
        std::fs::write(p("top/one"), vec![1u8; 100_000]).unwrap();
        std::fs::write(p("top/a/b/two"), vec![1u8; 200_000]).unwrap();
        let all = allocated(&p("top/one")) + allocated(&p("top/a/b/two"));
        assert!(all >= 300_000);
        std::os::unix::fs::symlink(p("outside"), p("top/link")).unwrap();
        std::os::unix::fs::symlink(p("outside/large"), p("top/a/link")).unwrap();
        assert_eq!(usage(&p("top")), all);
        assert_eq!((usage(&p("none")), usage(&p("top/one"))), (0, allocated(&p("top/one"))));
        // names that are no text count as well
        let odd = std::path::Path::new(&p("top")).join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff\xfe"));
        std::fs::create_dir(&odd).unwrap();
        std::fs::write(odd.join("three"), vec![1u8; 50_000]).unwrap();
        let (before, all) = (all, usage(&p("top")));
        assert!(all >= before + 50_000);

        // top/a and a link to the folder outside change places, over and over
        std::os::unix::fs::symlink(p("outside"), p("swap")).unwrap();
        let over = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !over.load(std::sync::atomic::Ordering::Relaxed) {
                    let at = rustix::fs::CWD;
                    rustix::fs::renameat_with(at, p("swap"), at, p("top/a"), rustix::fs::RenameFlags::EXCHANGE).unwrap();
                }
            });
            let most = (0..20_000).map(|_| usage(&p("top"))).max().unwrap();
            over.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(most <= all, "{most} of {all}");
        });
        std::fs::remove_dir_all(&d).unwrap();
    }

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
    fn a_link_to_a_disk_is_not_followed() {
        let d = std::env::temp_dir().join(format!("limbo-disk-link-{}-{}", std::process::id(), crate::sys::rand_hex(6)));
        std::fs::create_dir_all(&d).unwrap();
        let (disk, link) = (d.join("a.qcow2"), d.join("link.qcow2"));
        qcow2(&disk, 512, &[]);
        std::os::unix::fs::symlink("a.qcow2", &link).unwrap();
        let of = |p: &std::path::Path| (virtual_size(p.to_str().unwrap()).ok(), backing_file(p.to_str().unwrap()).ok());
        assert_eq!((of(&disk), of(&link)), ((Some(10 << 30), Some(String::new())), (None, None)));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// LIM-61: the third version of the format can say that the content is in another file; neither that file nor a pipe is opened.
    #[test]
    fn a_disk_whose_content_is_elsewhere_is_told() {
        let d = std::env::temp_dir().join(format!("limbo-disk-data-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.qcow2");
        let of = |b: &[u8]| {
            std::fs::write(&p, b).unwrap();
            data_elsewhere(p.to_str().unwrap())
        };
        qcow2(&p, 512, &[]);
        let plain = std::fs::read(&p).unwrap();
        assert_eq!(of(&plain), Ok(false));
        // (the bit is the third of the features that a program must know; those beside it are others)
        for (bits, elsewhere) in [(0b100u8, true), (0b1011, false), (0b111, true)] {
            let mut b = plain.clone();
            b[79] = bits;
            assert_eq!(of(&b), Ok(elsewhere), "{bits:b}");
            // the second version has no such field: there is something else in that place, or the file ends before
            b[7] = 2;
            assert_eq!((of(&b), of(&b[..72])), (Ok(false), Ok(false)));
        }
        assert_eq!((of(b"QFI"), of(b"not a disk, whatever is in it")), (Err(ERR_NOT_QCOW2.into()), Err(ERR_NOT_QCOW2.into())));
        let pipe = d.join("pipe");
        rustix::fs::mknodat(rustix::fs::CWD, &pipe, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let p = pipe.to_str().unwrap();
            tx.send([data_elsewhere(p).is_err(), backing_file(p).is_err(), snapshots(p).is_err(), virtual_size(p).is_err()])
        });
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok([true; 4]));
        std::fs::remove_dir_all(&d).unwrap();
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

    /// LIM-54: what a guest's disk was installed for, from its own file or the image below it, on disks qemu-img makes.
    #[test]
    fn a_disks_partition_table_is_read_through_the_image_below_it() {
        if std::process::Command::new("qemu-img").arg("--version").output().is_err() {
            return;
        }
        let d = std::env::temp_dir().join(format!("limbo-disk-table-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = |n: &str| d.join(n).to_str().unwrap().to_string();
        let run = |a: &[&str]| {
            let o = std::process::Command::new("qemu-img").args(a).output().unwrap();
            assert!(o.status.success(), "{a:?}: {}", String::from_utf8_lossy(&o.stderr));
        };
        let sectors = |mbr: bool, gpt: bool| {
            let mut b = vec![0u8; 1 << 20];
            if mbr || gpt {
                b[446 + 4] = if gpt { 0xee } else { 7 };
                b[510..512].copy_from_slice(&[0x55, 0xaa]);
            }
            if gpt {
                b[512..520].copy_from_slice(b"EFI PART");
            }
            b
        };
        let mut odd = sectors(false, false);
        odd[0] = 1;
        // (the first sector alone does not make an empty disk, nor its mark alone a table)
        let (mut later, mut marked) = (sectors(false, false), sectors(false, false));
        later[600] = 1;
        marked[510..512].copy_from_slice(&[0x55, 0xaa]);
        let image = |n: &str| partition_table(None, &p(n), true);
        for (name, raw, want) in [
            ("mbr", sectors(true, false), Some(Table::Mbr)),
            ("gpt", sectors(false, true), Some(Table::Gpt)),
            ("zeros", sectors(false, false), Some(Table::Empty)),
            ("odd", odd, None),
            ("later", later, None),
            ("marked", marked, None),
        ] {
            std::fs::write(p("raw"), raw).unwrap();
            let (base, top, own) = (p(&format!("{name}.qcow2")), p(&format!("{name}-top")), p(&format!("{name}-own")));
            run(&["convert", "-f", "raw", "-O", "qcow2", &p("raw"), &base]);
            assert_eq!([true, false].map(|checked| partition_table(None, &base, checked)), [want; 2], "{name}");
            // an image that says itself what is below it (a name that is not absolute counts from the file that says it), once
            // its checksum was checked
            run(&["create", "-q", "-f", "qcow2", "-b", &format!("{name}.qcow2"), "-F", "qcow2", &top]);
            assert_eq!([true, false].map(|checked| partition_table(None, &top, checked)), [want, None], "{name}");
            run(&["create", "-q", "-f", "qcow2", "-b", &top, "-F", "qcow2", &own]);
            assert_eq!([true, false].map(|checked| partition_table(Some(&own), &top, checked)), [want, None], "{name}");
        }
        run(&["create", "-q", "-f", "qcow2", &p("new"), "64G"]);
        assert_eq!(image("new"), Some(Table::Empty));
        // below a guest's own disk is the manifest's image, whatever the disk itself names (QEMU's account writes it)
        for named in [p("mbr.qcow2"), p("missing"), "/dev/null".into()] {
            run(&["create", "-q", "-u", "-f", "qcow2", "-b", &named, "-F", "qcow2", &p("own"), "1G"]);
            assert_eq!(partition_table(Some(&p("own")), &p("gpt.qcow2"), true), Some(Table::Gpt), "{named}");
        }
        // (a link in that disk's place is not followed, one in the image's is)
        std::os::unix::fs::symlink("gpt.qcow2", p("link")).unwrap();
        assert_eq!((partition_table(Some(&p("link")), &p("gpt.qcow2"), true), image("link")), (None, Some(Table::Gpt)));
        // what is on the disk itself counts, not what is below it
        std::fs::write(p("raw"), sectors(true, false)).unwrap();
        run(&["convert", "-f", "raw", "-O", "qcow2", "-B", &p("gpt.qcow2"), "-F", "qcow2", &p("raw"), &p("over")]);
        assert_eq!(partition_table(Some(&p("over")), &p("gpt.qcow2"), true), Some(Table::Mbr));
        // what this does not know is no answer: compressed data, extended entries, tiny clusters, no qcow2, no file, a ring, and
        // what is no plain file, which is not waited for
        std::fs::write(p("raw"), sectors(false, true)).unwrap();
        run(&["convert", "-c", "-f", "raw", "-O", "qcow2", &p("raw"), &p("packed")]);
        run(&["convert", "-f", "raw", "-O", "qcow2", "-o", "extended_l2=on,cluster_size=128k", &p("raw"), &p("wide")]);
        run(&["convert", "-f", "raw", "-O", "qcow2", "-o", "cluster_size=512", &p("raw"), &p("tiny")]);
        run(&["create", "-q", "-f", "qcow2", "-u", "-b", "ring", "-F", "qcow2", &p("ring"), "1G"]);
        rustix::fs::mknodat(rustix::fs::CWD, p("pipe"), rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
        let _both = std::fs::OpenOptions::new().read(true).write(true).open(p("pipe")).unwrap();
        run(&["create", "-q", "-u", "-f", "qcow2", "-b", &p("pipe"), "-F", "qcow2", &p("on-pipe"), "1G"]);
        for name in ["packed", "wide", "tiny", "raw", "missing", "ring", "pipe", "on-pipe"] {
            assert_eq!(image(name), None, "{name}");
        }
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
