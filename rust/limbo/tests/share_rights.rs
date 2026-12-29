//! LIM-64: what root, as virtiofsd is, can read of somebody's folder once Limbo has laid it out for a guest. It needs files of several
//! accounts and mounts, so it runs only where scripts/share-rights.sh starts it: as root of a user and mount namespace of its own, or as
//! root in a mount namespace of its own, on a disk in memory that goes with it. Elsewhere it returns at once.

use limbo::share::shown;
use rustix::mount::{mount, mount_bind_recursive, unmount, MountFlags, UnmountFlags};
use std::fs;
use std::os::unix::fs::{chown, MetadataExt};

const ME: u32 = 1000;
const OTHER: u32 = 2000;
const TEAM: u32 = 3000;

fn put(path: &str, uid: u32, gid: u32, mode: u32) {
    fs::write(path, "x").unwrap();
    limbo::sys::chmod(path, mode).unwrap();
    chown(path, Some(uid), Some(gid)).unwrap();
}

fn folder(path: &str, uid: u32, gid: u32, mode: u32) {
    fs::create_dir(path).unwrap();
    limbo::sys::chmod(path, mode).unwrap();
    chown(path, Some(uid), Some(gid)).unwrap();
}

/// What a guest would see of `dir`: in a thread, which has a mount namespace of its own from then on.
fn seen(dir: &str, look: impl Fn(&str) + Sync) {
    let args = ["--fd=5".to_string(), "--shared-dir".into(), dir.into(), "--readonly".into()];
    std::thread::scope(|s| {
        s.spawn(|| {
            let args = shown(&args, "/place").unwrap();
            assert_eq!((args.len(), args[0].as_str(), args[3].as_str()), (4, "--fd=5", "--readonly"));
            look(&args[2]);
        });
    });
    assert_eq!(fs::read_dir("/place").unwrap().count(), 0, "it is laid for that one process alone");
}

fn readable(path: String) -> bool {
    match fs::read(&path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => false,
        Err(e) => panic!("{path}: {e}"),
    }
}

#[test]
fn a_guest_sees_what_the_folders_account_may_read() {
    if std::env::var_os("LIMBO_SHARE_TEST").is_none() {
        return;
    }
    // the disk is the whole computer from here on: in a user namespace / belongs to an account that it does not know
    mount("limbo-test", "/mnt", "tmpfs", MountFlags::empty(), None).unwrap();
    limbo::sys::chmod("/mnt", 0o755).unwrap();
    fs::create_dir("/mnt/proc").unwrap();
    mount_bind_recursive("/proc", "/mnt/proc").unwrap();
    std::env::set_current_dir("/mnt").unwrap();
    // (the old / lands on top of the new one, and goes)
    rustix::process::pivot_root(".", ".").unwrap();
    unmount(".", UnmountFlags::DETACH).unwrap();
    std::env::set_current_dir("/").unwrap();
    folder("/place", 0, 0, 0o755);
    folder("/home", ME, ME, 0o700);
    folder("/home/share", ME, ME, 0o755);
    let files = [
        ("mine", ME, ME, 0o600, true),
        ("mine-of-a-group", ME, TEAM, 0o600, true),
        ("mine-of-roots-group", ME, 0, 0o600, true),
        ("others", OTHER, OTHER, 0o600, false),
        ("others-of-roots-group", OTHER, 0, 0o640, false),
        ("others-for-all", OTHER, OTHER, 0o644, true),
        ("roots", 0, 0, 0o600, false),
        ("roots-of-its-group", 0, 0, 0o640, false),
        ("roots-for-all", 0, 0, 0o644, true),
    ];
    for (name, uid, gid, mode, _) in files {
        put(&format!("/home/share/{name}"), uid, gid, mode);
    }
    folder("/home/share/their-folder", OTHER, OTHER, 0o700);
    put("/home/share/their-folder/file", OTHER, OTHER, 0o644);
    put("/home/later", OTHER, OTHER, 0o600);
    let inode = |p: &str| fs::metadata(p).map(|m| (m.dev(), m.ino())).unwrap();
    let shared = inode("/home/share");
    seen("/home/share", |at| {
        assert_eq!(at, "/place");
        assert_eq!(inode(at), shared, "what `up` compares with the folder that it looked at");
        for (name, _, _, _, may) in files {
            assert_eq!(readable(format!("{at}/{name}")), may, "{name}");
        }
        assert!(!readable(format!("{at}/their-folder/file")));
        // whose a file is, as the guest is told
        assert_eq!(fs::metadata(format!("{at}/mine-of-a-group")).map(|m| (m.uid(), m.gid())).unwrap(), (ME, TEAM));
        // one that comes while the guest runs
        fs::rename("/home/later", "/home/share/later").unwrap();
        assert!(!readable(format!("{at}/later")) && readable("/home/share/later".into()));
    });
    // somebody else's folder that got the name: what counts is who can give it that name
    folder("/home/named", OTHER, OTHER, 0o755);
    put("/home/named/private", OTHER, OTHER, 0o600);
    seen("/home/named", |at| assert!(!readable(format!("{at}/private"))));

    // a folder that root shares with a group: the group's files, and nobody's private ones
    folder("/team", 0, TEAM, 0o2775);
    for (name, uid, gid, mode, _) in files {
        put(&format!("/team/{name}"), uid, gid, mode);
    }
    put("/team/for-the-group", OTHER, TEAM, 0o640);
    seen("/team", |at| {
        for (name, may) in [("for-the-group", true), ("mine-of-a-group", false), ("mine", false), ("roots", false), ("roots-for-all", true)]
        {
            assert_eq!(readable(format!("{at}/{name}")), may, "{name}");
        }
        assert!(!readable(format!("{at}/others-of-roots-group")) && !readable(format!("{at}/roots-of-its-group")));
    });

    // root's own folder is as it was
    folder("/roots", 0, 0, 0o755);
    put("/roots/file", OTHER, OTHER, 0o600);
    seen("/roots", |at| {
        assert_eq!(at, "/roots");
        assert!(readable(format!("{at}/file")));
    });

    // a mount further down whose file system knows no such mounts is not shown, and the rest is as without it
    fs::create_dir("/home/share/proc").unwrap();
    mount_bind_recursive("/proc", "/home/share/proc").unwrap();
    seen("/home/share", |at| {
        assert_eq!(fs::read_dir(format!("{at}/proc")).unwrap().count(), 0);
        assert!(readable(format!("{at}/mine")) && !readable(format!("{at}/others")));
    });
}
