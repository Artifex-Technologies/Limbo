//! What a guest sees of a read-only shared folder that others than root have a say in (LIM-64).
//!
//! Libvirt starts virtiofsd as root, and root may read everything: a private file of somebody else's that lies in one's own folder, or
//! that is moved there while the guest runs, would be the guest's to read. So libvirt starts Limbo under the name [`SERVER`] for such
//! a folder. It lays a mount over a place of root's in a mount namespace of its own, on which nobody but the folder's own account has
//! an owner's rights and root has none (an idmapped mount, mount_setattr(2)), and goes on as virtiofsd, which shows that place. What
//! everybody may read is read as before. Virtiofsd stays root's process: as the account's own, that account could take hold of it, and
//! with it of the guest's memory.

use crate::sys::{self, Who};
use rustix::fs::FileType;
use rustix::mount::{mount_change, move_mount, open_tree, MountPropagationFlags, MoveMountFlags, OpenTreeFlags};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

/// What libvirt starts in virtiofsd's place: a link to limbo.
pub const SERVER: &str = "/usr/lib/limbo/virtiofsd";
/// Where the folder is laid, in this process's own mount namespace: a folder that every installed Limbo has, and that is root's.
const PLACE: &str = "/usr/lib/limbo";
const VIRTIOFSD: [&str; 2] = ["/usr/lib/virtiofsd", "/usr/libexec/virtiofsd"];
/// The number that belongs to nobody, for what is root's.
const NOBODY: u32 = 65534;

/// Limbo as virtiofsd. Comes back only when it cannot go on.
pub fn run(args: &[String]) -> i32 {
    use std::os::unix::process::CommandExt;
    let args = match shown(args, PLACE) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("limbo: the shared folder: {e}");
            return 1;
        }
    };
    let Some(exe) = VIRTIOFSD.iter().find(|p| std::path::Path::new(p).exists()) else {
        eprintln!("limbo: virtiofsd is not installed ({})", VIRTIOFSD.join(", "));
        return 1;
    };
    eprintln!("limbo: {exe}: {}", std::process::Command::new(exe).args(args).exec());
    1
}

/// Virtiofsd's arguments, with `place` for the folder in them once that is laid there; as they are where root alone decides what is in
/// the folder, and where they name none.
pub fn shown(args: &[String], place: &str) -> Result<Vec<String>, String> {
    let Some((n, before, dir, after)) = folder_in(args) else { return Ok(args.to_vec()) };
    let at_all = |e: io::Error| format!("{dir}: {}", sys::go_err(&e));
    if sys::way("", dir).map_err(at_all)?.who.is_none() {
        return Ok(args.to_vec());
    }
    // SAFETY: this process has one thread and shares nothing with another
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNS) }.map_err(|e| at_all(e.into()))?;
    mount_change("/", MountPropagationFlags::DOWNSTREAM | MountPropagationFlags::REC).map_err(|e| at_all(e.into()))?;
    // (looked for again: a folder of the namespace before cannot be laid anywhere in this one)
    let (way, at) = sys::find("", dir).map_err(at_all)?;
    let (Some(who), Some(at)) = (way.who, at.filter(|_| way.end == Some(FileType::Directory))) else {
        return Err(format!("{dir} was changed just now, or is no folder"));
    };
    if !lay(&at, who, place).map_err(at_all)? {
        eprintln!("limbo: {dir}: its file system knows no such mounts, so the guest sees all that is in it, whosever it is");
        return Ok(args.to_vec());
    }
    let mut args = args.to_vec();
    args[n] = format!("{before}{place}{after}");
    Ok(args)
}

/// Lays the folder over `place`, with an owner's rights for `who` alone. False: its file system does not know that. What is mounted
/// further down comes along where all of it does, and is not shown otherwise.
fn lay(at: &OwnedFd, who: Who, place: &str) -> io::Result<bool> {
    let ids = namespace(who)?;
    let copy = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC | OpenTreeFlags::AT_EMPTY_PATH;
    for (all, deep) in [(OpenTreeFlags::AT_RECURSIVE, libc::AT_RECURSIVE), (OpenTreeFlags::empty(), 0)] {
        let tree = open_tree(at, "", copy | all)?;
        match owners(&tree, &ids, deep) {
            Ok(()) => {
                let to = rustix::fs::open(place, rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC, rustix::fs::Mode::empty())?;
                move_mount(&tree, "", &to, "", MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH)?;
                return Ok(true);
            }
            // (EPERM: it is one already, as systemd-homed makes them)
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EPERM)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

fn owners(tree: &OwnedFd, ids: &File, deep: i32) -> io::Result<()> {
    let attr = libc::mount_attr { attr_set: libc::MOUNT_ATTR_IDMAP, attr_clr: 0, propagation: 0, userns_fd: ids.as_raw_fd() as u64 };
    // SAFETY: the kernel reads the path, which is empty, and as much of `attr` as its size says; both live until it has
    let r = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | deep,
            &raw const attr,
            size_of::<libc::mount_attr>(),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A user namespace that says whose files are whose: the way in which mount_setattr(2) takes that. It is held by a child until it is
/// open here.
fn namespace(who: Who) -> io::Result<File> {
    let (mut mine, its) = UnixStream::pair()?;
    // SAFETY: this process has one thread, and the child makes system calls alone
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: as above; the child ends here in any case
        unsafe {
            libc::close(mine.as_raw_fd());
            let mut b = [u8::from(libc::unshare(libc::CLONE_NEWUSER) == 0)];
            libc::write(its.as_raw_fd(), b.as_ptr().cast(), 1);
            // (until this process lets go)
            libc::read(its.as_raw_fd(), b.as_mut_ptr().cast(), 1);
            libc::_exit(0);
        }
    }
    drop(its);
    let made = (|| {
        let mut b = [0u8];
        mine.read_exact(&mut b)?;
        if b == [0] {
            return Err(io::Error::other("no user namespace could be made"));
        }
        let (uids, gids) = maps(who, last_id(&std::fs::read_to_string("/proc/self/gid_map")?));
        for (file, map) in [("uid_map", uids), ("gid_map", gids)] {
            // (the kernel takes the whole map in one write)
            File::options().write(true).open(format!("/proc/{pid}/{file}"))?.write_all(map.as_bytes())?;
        }
        File::open(format!("/proc/{pid}/ns/user"))
    })();
    drop(mine);
    // SAFETY: the child is this process's own
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    made
}

/// Whose number on the disk (first) is whose on the mount (second), and for how many from there on. An owner who is not in it has no
/// rights as such, and root none over their files. Every group is, or root could not read a file that the account gave to a group; but
/// root's own group is another there, since virtiofsd is in it.
fn maps(who: Who, last: u32) -> (String, String) {
    let owner = if let Who::Account(uid) = who { uid } else { NOBODY };
    let mut gids = vec![(0, NOBODY)];
    if let Who::Group(gid) = who {
        // the group that shares the folder is the one that virtiofsd is in
        gids.push((gid, 0));
    }
    let mut lines: Vec<String> = gids.iter().map(|(disk, mount)| format!("{disk} {mount} 1\n")).collect();
    let mut taken: Vec<u32> = gids.iter().flat_map(|&(disk, mount)| [disk, mount]).collect();
    taken.sort_unstable();
    let mut from = 0;
    for next in taken.into_iter().chain([last.saturating_add(1)]) {
        if next > from {
            lines.push(format!("{from} {from} {}\n", next - from));
        }
        from = from.max(next.saturating_add(1));
    }
    (format!("{owner} {owner} 1\n"), lines.concat())
}

/// The last number that this process's own user namespace knows without a gap from 0 on (user_namespaces(7)).
fn last_id(map: &str) -> u32 {
    let mut known: Vec<(u32, u32)> = map
        .lines()
        .filter_map(|l| {
            let n: Vec<u32> = l.split_whitespace().filter_map(|n| n.parse().ok()).collect();
            (n.len() == 3).then(|| (n[0], n[2]))
        })
        .collect();
    known.sort_unstable();
    known.into_iter().fold(0u32, |next, (from, count)| if from == next { next.saturating_add(count) } else { next }).saturating_sub(1)
}

/// The folder in virtiofsd's arguments: which one names it, and what stands before and after it there.
fn folder_in(args: &[String]) -> Option<(usize, &str, &str, &str)> {
    for (n, a) in args.iter().enumerate() {
        if a == "--shared-dir" {
            return args.get(n + 1).map(|dir| (n + 1, "", dir.as_str(), ""));
        }
        if let Some(dir) = a.strip_prefix("--shared-dir=") {
            return Some((n, "--shared-dir=", dir, ""));
        }
        // (the older way, with a comma after it)
        if let Some(i) = a.find("source=").filter(|&i| n > 0 && args[n - 1] == "-o" && (i == 0 || a[..i].ends_with(','))) {
            let from = i + "source=".len();
            let to = a[from..].find(',').map_or(a.len(), |i| from + i);
            return Some((n, &a[..from], &a[from..to], &a[to..]));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(a: &[&str]) -> Vec<String> {
        a.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_folder_is_found_in_the_arguments() {
        for (args, found) in [
            (&["--fd=5", "--shared-dir", "/a b", "--readonly"][..], Some((2, "", "/a b", ""))),
            (&["--shared-dir=/a", "--fd=5"], Some((0, "--shared-dir=", "/a", ""))),
            (&["--fd=5", "-o", "source=/a,cache=auto"], Some((2, "source=", "/a", ",cache=auto"))),
            (&["-o", "cache=auto,source=/a"], Some((1, "cache=auto,source=", "/a", ""))),
            (&["--print-capabilities"], None),
            (&["--shared-dir"], None),
        ] {
            assert_eq!(folder_in(&s(args)), found, "{args:?}");
        }
        // nothing is done for a folder of root's (here: of this test's own account), nor without one
        for args in [&["--print-capabilities"][..], &["--shared-dir", "/usr", "--readonly"]] {
            assert_eq!(shown(&s(args), "/none").unwrap(), args);
        }
    }

    #[test]
    fn nobody_but_the_folders_account_is_an_owner() {
        let last = u32::MAX - 1;
        assert_eq!(last_id("         0          0 4294967295\n"), last);
        assert_eq!(last_id("0 1000 1\n1 100000 65536\n"), 65536);
        assert_eq!((last_id("5 5 1\n"), last_id("")), (0, 0));
        let (uids, gids) = maps(Who::Account(1000), last);
        assert_eq!((uids.as_str(), gids.as_str()), ("1000 1000 1\n", "0 65534 1\n1 1 65533\n65535 65535 4294901760\n"));
        let (uids, gids) = maps(Who::Group(998), last);
        assert_eq!(uids, "65534 65534 1\n");
        assert_eq!(gids, "0 65534 1\n998 0 1\n1 1 997\n999 999 64535\n65535 65535 4294901760\n");
        assert_eq!(maps(Who::Everyone, 65536).1, "0 65534 1\n1 1 65533\n65535 65535 2\n");
    }
}
