//! LIM-9: DXVK and VKD3D-Proton for `limbo wine`, without the network: a fetch keeps only an archive of the pinned size
//! and SHA-256 (a local archive stands in for the download), an archive is unpacked only when every entry is a folder or
//! a regular file inside the release's own folder, and the setup step puts the DLLs into the prefix's system folders
//! and writes a `native` override for each (a stand-in `wine` records what it is asked).

use limbo::pinned::{Fetched, Pinned};
use limbo::wine::dx::{self, Release};
use limbo::wine::{sandbox, Dirs, Options};
use std::cell::Cell;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn tempdir(what: &str) -> String {
    let p = std::env::temp_dir().join(format!("limbo-lim9-{what}-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    std::fs::create_dir_all(&p).unwrap();
    p.to_string_lossy().into_owned()
}

/// One ustar entry: its header (with its checksum) and its body padded to 512 bytes.
fn entry(name: &str, typ: u8, body: &[u8], link: &str) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    let mut put = |at: usize, v: &str| h[at..at + v.len()].copy_from_slice(v.as_bytes());
    put(100, "0000644");
    put(108, "0001750");
    put(116, "0001750");
    put(124, &format!("{:011o}", body.len()));
    put(136, "00000000000");
    put(148, "        ");
    put(157, link);
    put(257, "ustar\u{0}00");
    h[156] = typ;
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut v = h.to_vec();
    v.extend_from_slice(body);
    v.resize(v.len().div_ceil(512) * 512, 0);
    v
}

/// A whole archive through a compressor.
fn archive(entries: &[Vec<u8>], compressor: &str) -> Vec<u8> {
    let mut tar: Vec<u8> = entries.concat();
    tar.extend_from_slice(&[0u8; 1024]);
    compress(tar, compressor)
}

fn compress(tar: Vec<u8>, compressor: &str) -> Vec<u8> {
    let mut c = Command::new(compressor).arg("-c").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = c.stdin.take().unwrap();
    let feed = std::thread::spawn(move || stdin.write_all(&tar).unwrap());
    let out = c.wait_with_output().unwrap();
    feed.join().unwrap();
    assert!(out.status.success());
    out.stdout
}

/// A release like DXVK's, pinned to this archive.
fn release(top: &str, ext: &str, bytes: &[u8]) -> &'static Release {
    let f = std::env::temp_dir().join(format!("limbo-lim9-sum-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    std::fs::write(&f, bytes).unwrap();
    let sum = limbo::image::hash_open(&std::fs::File::open(&f).unwrap()).unwrap();
    let _ = std::fs::remove_file(&f);
    Box::leak(Box::new(Release {
        name: "dxvk",
        what: "Direct3D 8 to 11 through Vulkan",
        pin: Pinned {
            title: "DXVK",
            version: "9.9",
            url: leak(format!("https://example.invalid/{top}{ext}")),
            size: bytes.len() as u64,
            sha256: leak(sum),
        },
        top: leak(top.to_string()),
        dir64: "x64",
        dir32: "x32",
        dlls: &["d3d11", "dxgi"],
    }))
}

/// The good archive: the release's folders, its four DLLs and a file it does not need.
fn good(top: &str) -> Vec<Vec<u8>> {
    let mut v = vec![entry(&format!("{top}/"), b'5', b"", "")];
    for d in ["x32", "x64"] {
        v.push(entry(&format!("{top}/{d}/"), b'5', b"", ""));
        for dll in ["d3d11", "dxgi"] {
            v.push(entry(&format!("{top}/{d}/{dll}.dll"), b'0', format!("MZ {d} {dll}").as_bytes(), ""));
        }
    }
    v.push(entry(&format!("{top}/README.md"), b'0', b"not needed\n", ""));
    v
}

fn dirs(root: &str) -> Dirs {
    Dirs {
        root: format!("{root}/share/limbo/wine"),
        cache: format!("{root}/cache/limbo/wine"),
        config: format!("{root}/config/limbo/wine"),
        state: format!("{root}/state"),
    }
}

fn copy_of(bytes: &'static [u8]) -> impl Fn(&str, &std::fs::File) -> Result<(), String> {
    move |_, mut f: &std::fs::File| f.write_all(bytes).map_err(|e| e.to_string())
}

#[test]
fn a_fetch_keeps_only_the_pinned_archive() {
    let root = tempdir("fetch");
    let d = dirs(&root);
    let bytes: &'static [u8] = Box::leak(archive(&good("dxvk-9.9"), "/usr/bin/gzip").into_boxed_slice());
    let rel = release("dxvk-9.9", ".tar.gz", bytes);
    let calls = Cell::new(0);
    let fetch = |url: &str, f: &std::fs::File| {
        calls.set(calls.get() + 1);
        assert_eq!(url, rel.pin.url);
        copy_of(bytes)(url, f)
    };
    assert_eq!(rel.pin.fetch(&dx::store(&d), &fetch), Ok(Fetched::Fetched));
    assert_eq!(std::fs::read(dx::archive(&d, rel)).unwrap(), bytes);
    // there already, with its sum: nothing is downloaded again
    assert_eq!(rel.pin.fetch(&dx::store(&d), &fetch), Ok(Fetched::Present));
    assert_eq!(calls.get(), 1);
    let store = dx::store(&d);
    assert_eq!(std::fs::metadata(&store).unwrap().permissions().mode() & 0o777, 0o700);

    // a download with another SHA-256 (same size) or another size is refused and nothing of it is kept
    let mut other = bytes.to_vec();
    *other.last_mut().unwrap() ^= 1;
    let other: &'static [u8] = Box::leak(other.into_boxed_slice());
    let rel2 = release("dxvk-9.9", ".tar.gz", bytes);
    let rel2 = Box::leak(Box::new(Release { pin: Pinned { url: "https://example.invalid/other-9.9.tar.gz", ..rel2.pin }, ..clone(rel2) }));
    let e = rel2.pin.fetch(&dx::store(&d), &copy_of(other)).unwrap_err();
    assert!(
        e.contains("has SHA-256") && e.contains(&format!("not the pinned {}", rel2.pin.sha256)) && e.ends_with("Nothing was kept"),
        "{e}"
    );
    let e = rel2.pin.fetch(&dx::store(&d), &copy_of(&bytes[1..])).unwrap_err();
    assert!(e.contains("doesn't have the pinned size of"), "{e}");
    let e = rel2.pin.fetch(&dx::store(&d), &|_: &str, _: &std::fs::File| Err("the download failed".to_string())).unwrap_err();
    assert!(e.starts_with("the download failed"), "{e}");
    let left: Vec<String> = std::fs::read_dir(&store).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(left, ["dxvk-9.9.tar.gz"], "only the good archive is in the store");
    // a file in the archive's place that is not the pinned one is replaced by a good download, never used
    std::fs::write(dx::archive(&d, rel), b"tampered").unwrap();
    assert!(rel.pin.verify(&dx::archive(&d, rel)).is_err());
    assert_eq!(rel.pin.fetch(&dx::store(&d), &fetch), Ok(Fetched::Fetched));
    // and an archive's place that is a link is not followed
    std::fs::remove_file(dx::archive(&d, rel)).unwrap();
    std::os::unix::fs::symlink(format!("{root}/elsewhere"), dx::archive(&d, rel)).unwrap();
    std::fs::write(format!("{root}/elsewhere"), bytes).unwrap();
    assert!(rel.pin.verify(&dx::archive(&d, rel)).is_err(), "a link is not followed");
    let _ = std::fs::remove_dir_all(&root);
}

fn clone(r: &Release) -> Release {
    Release { ..*r }
}

#[test]
fn unpacking_takes_only_folders_and_files_inside_the_release() {
    let root = tempdir("unpack");
    let d = dirs(&root);
    let unpack = |entries: Vec<Vec<u8>>| -> (Result<(), String>, String) {
        let bytes = archive(&entries, "/usr/bin/gzip");
        let rel = release("dxvk-9.9", ".tar.gz", &bytes);
        let path = format!("{root}/a.tar.gz");
        std::fs::write(&path, &bytes).unwrap();
        let f = rel.pin.verify(&path).unwrap();
        let dest = dx::unpack_dir(&d).unwrap();
        (dx::unpack(rel, &f, &dest), dest)
    };

    let (r, dest) = unpack(good("dxvk-9.9"));
    r.unwrap();
    for (dir, dll) in [("x64", "d3d11"), ("x64", "dxgi"), ("x32", "d3d11"), ("x32", "dxgi")] {
        assert_eq!(std::fs::read_to_string(format!("{dest}/{dir}/{dll}.dll")).unwrap(), format!("MZ {dir} {dll}"));
    }
    assert!(std::fs::metadata(format!("{dest}/README.md")).is_err(), "what the release does not need is not written");

    // every entry that is not a folder or a regular file inside the release's folder refuses the whole archive
    let bad: Vec<(&str, Vec<u8>)> = vec![
        ("parent", entry("../evil.dll", b'0', b"x", "")),
        ("parent inside", entry("dxvk-9.9/../../evil.dll", b'0', b"x", "")),
        ("absolute", entry("/tmp/evil.dll", b'0', b"x", "")),
        ("outside the release", entry("other/x64/d3d11.dll", b'0', b"x", "")),
        ("dot", entry("dxvk-9.9/./x64/d3d11.dll", b'0', b"x", "")),
        ("symlink", entry("dxvk-9.9/x64/d3d11.dll", b'2', b"", "/etc/passwd")),
        ("hard link", entry("dxvk-9.9/x64/d3d11.dll", b'1', b"", "dxvk-9.9/x32/d3d11.dll")),
        ("device", entry("dxvk-9.9/x64/null", b'3', b"", "")),
        ("long name", entry("././@LongLink", b'L', b"../../evil.dll\0", "")),
        ("pax header", entry("dxvk-9.9/PaxHeader", b'x', b"20 path=../evil.dll\n", "")),
    ];
    for (what, e) in bad {
        // the bad entry first, then a good archive: nothing of it is used
        let mut entries = vec![e];
        entries.extend(good("dxvk-9.9"));
        let (r, dest) = unpack(entries);
        let err = r.unwrap_err();
        assert!(err.contains("isn't allowed") && err.ends_with("so nothing from the archive is used"), "{what}: {err}");
        assert!(std::fs::metadata(format!("{dest}/x64/d3d11.dll")).is_err(), "{what}: written anyway");
    }
    for p in [format!("{root}/evil.dll"), format!("{}/evil.dll", dx::store(&d)), format!("{root}/cache/evil.dll")] {
        assert!(std::fs::metadata(&p).is_err(), "{p} was written");
    }
    // a release folder without one of its DLLs is refused too
    let (r, _) = unpack(good("dxvk-9.9").into_iter().filter(|e| !e.starts_with(b"dxvk-9.9/x32/dxgi.dll")).collect());
    assert!(r.unwrap_err().contains("the archive has no dxvk-9.9/x32/dxgi.dll"));
    // an archive cut short inside a file it needs
    let mut tar = good("dxvk-9.9").concat();
    tar.truncate(3 * 512 + 100);
    let bytes = compress(tar, "/usr/bin/gzip");
    let rel = release("dxvk-9.9", ".tar.gz", &bytes);
    let path = format!("{root}/cut.tar.gz");
    std::fs::write(&path, &bytes).unwrap();
    let dest = dx::unpack_dir(&d).unwrap();
    let err = dx::unpack(rel, &rel.pin.verify(&path).unwrap(), &dest).unwrap_err();
    assert!(err.ends_with("the archive is incomplete"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

/// VKD3D-Proton's archives are zstd's.
#[test]
fn a_zstd_archive_is_read_too() {
    if std::fs::metadata(dx::ZSTD_PATH).is_err() {
        eprintln!("skipped: no {}", dx::ZSTD_PATH);
        return;
    }
    let root = tempdir("zstd");
    let d = dirs(&root);
    let bytes = archive(&good("vkd3d-proton-9.9"), dx::ZSTD_PATH);
    let rel = release("vkd3d-proton-9.9", ".tar.zst", &bytes);
    let path = format!("{root}/a.tar.zst");
    std::fs::write(&path, &bytes).unwrap();
    let dest = dx::unpack_dir(&d).unwrap();
    dx::unpack(rel, &rel.pin.verify(&path).unwrap(), &dest).unwrap();
    assert_eq!(std::fs::read_to_string(format!("{dest}/x32/dxgi.dll")).unwrap(), "MZ x32 dxgi");
    let _ = std::fs::remove_dir_all(&root);
}

/// The setup step's script, run with the unpacked folder in MOUNT's place and a stand-in `wine` in Wine's: the DLLs land
/// in system32 and syswow64 (a link left in a DLL's place is replaced, never written through), and an override is
/// asked for each.
#[test]
fn the_setup_step_writes_the_dlls_and_their_overrides() {
    let root = tempdir("setup");
    let d = dirs(&root);
    let bytes = archive(&good("dxvk-9.9"), "/usr/bin/gzip");
    let rel = release("dxvk-9.9", ".tar.gz", &bytes);
    let path = format!("{root}/a.tar.gz");
    std::fs::write(&path, &bytes).unwrap();
    let dest = dx::unpack_dir(&d).unwrap();
    dx::unpack(rel, &rel.pin.verify(&path).unwrap(), &dest).unwrap();

    let prefix = format!("{root}/prefix");
    for sys in ["system32", "syswow64"] {
        std::fs::create_dir_all(format!("{prefix}/drive_c/windows/{sys}")).unwrap();
        std::fs::write(format!("{prefix}/drive_c/windows/{sys}/dxgi.dll"), "Wine's own").unwrap();
    }
    // a program left a link in a DLL's place, to something outside the prefix
    let target = format!("{root}/outside.txt");
    std::fs::write(&target, "untouched").unwrap();
    std::os::unix::fs::symlink(&target, format!("{prefix}/drive_c/windows/system32/d3d11.dll")).unwrap();
    let wine = format!("{root}/wine");
    std::fs::write(&wine, format!("#!/usr/bin/sh\nprintf '%s\\n' \"$*\" >> {root}/wine.log\n")).unwrap();
    std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();

    let script = dx::body(rel, "win64").replace(dx::MOUNT, &dest).replace("/usr/bin/wine ", &format!("{wine} "));
    let out = Command::new("/usr/bin/sh").args(["-c", &script]).env_clear().env("WINEPREFIX", &prefix).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for (sys, from) in [("system32", "x64"), ("syswow64", "x32")] {
        for dll in ["d3d11", "dxgi"] {
            let p = format!("{prefix}/drive_c/windows/{sys}/{dll}.dll");
            assert!(std::fs::symlink_metadata(&p).unwrap().is_file(), "{p}");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("MZ {from} {dll}"), "{p}");
        }
    }
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    let log = std::fs::read_to_string(format!("{root}/wine.log")).unwrap();
    assert_eq!(
        log,
        "reg add HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides /v d3d11 /d native /f\n\
         reg add HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides /v dxgi /d native /f\n"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The step's sandbox sees the unpacked folder read-only at MOUNT, bound before the start folder; the run's own
/// sandbox does not.
#[test]
fn only_the_setup_steps_sandbox_sees_the_dlls() {
    let o = Options { prefix: "game".into(), network: "none".into(), ..Options::default() };
    let h = sandbox::Host { uid: 1000, gid: 1000, user: "u".into(), group: "u".into(), home: "/home/u".into(), ..Default::default() };
    let s = sandbox::build(&o, &h, &dirs("/home/u/.x")).unwrap();
    assert!(!s.args.iter().any(|a| a == dx::MOUNT));
    let with = s.with_ro_bind("/home/u/.x/cache/limbo/wine/.tools/.unpack-1", dx::MOUNT);
    let at = with.args.iter().position(|a| a == "--chdir").unwrap();
    assert_eq!(with.args[at - 3..at], ["--ro-bind", "/home/u/.x/cache/limbo/wine/.tools/.unpack-1", dx::MOUNT]);
    assert_eq!(with.args.len(), s.args.len() + 3);
}

/// A run asks for them on its command line or in its profile; it puts in what the prefix does not have at the pinned
/// version, only from a fetched archive (the dry run says which, and what a run without the archive would do).
#[test]
fn a_run_takes_them_only_from_a_fetch() {
    use limbo::wine::{merge, prefix, profile::parse_profile, run::Run, Flags};
    let on = |p: Option<&str>, f: Flags| {
        let p = p.map(|b| parse_profile(b.as_bytes()).unwrap());
        let o = merge("default", p.as_ref(), &f, "/", "/home/x").unwrap();
        (o.dxvk, o.vkd3d_proton)
    };
    assert_eq!(on(None, Flags::default()), (false, false), "off by default");
    assert_eq!(on(None, Flags { dxvk: true, ..Flags::default() }), (true, false));
    assert_eq!(on(Some(r#"{"vkd3d_proton":true}"#), Flags { dxvk: true, ..Flags::default() }), (true, true));
    assert!(parse_profile(br#"{"dxvk":"3.2"}"#).is_err());
    let example = parse_profile(include_bytes!("../../../examples/wine-profile.json")).unwrap();
    assert!(example.dxvk && !example.vkd3d_proton);

    let root = tempdir("dry");
    let d = dirs(&root);
    let dry = || {
        let o = Options { prefix: "game".into(), network: "none".into(), dxvk: true, vkd3d_proton: true, ..Options::default() };
        let home = format!("{root}/home");
        let h = sandbox::Host { uid: 1000, gid: 1000, user: "u".into(), group: "u".into(), home, ..Default::default() };
        let log_err = |e: &std::io::Error| e.to_string();
        let r = Run {
            options: o,
            host: h,
            dirs: d.clone(),
            program: "cmd".into(),
            args: vec![],
            cwd: "/".into(),
            via: "cli".into(),
            parent: vec![],
            profile: String::new(),
            profile_sha: String::new(),
            log: None,
            stop_grace: std::time::Duration::from_secs(1),
            log_err: &log_err,
        };
        let mut out = Vec::new();
        r.dry_run(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let t = dry();
    assert!(
        t.contains(
            "# DXVK 3.2 (Direct3D 8 to 11 through Vulkan) isn't downloaded yet, so the app wouldn't run. To download it: limbo wine-tools fetch dxvk\n"
        ),
        "{t}"
    );
    assert!(t.contains("# VKD3D-Proton 3.1 (Direct3D 12 through Vulkan) isn't downloaded yet"), "{t}");
    std::fs::create_dir_all(dx::store(&d)).unwrap();
    std::fs::write(dx::archive(&d, &dx::DXVK), b"checked when it is used").unwrap();
    let t = dry();
    assert!(
        t.contains(&format!(
            "# DXVK 3.2 (Direct3D 8 to 11 through Vulkan) would be installed in the prefix from {}, after a check against its pinned SHA-256 {}\n",
            dx::archive(&d, &dx::DXVK),
            dx::DXVK.pin.sha256
        )),
        "{t}"
    );
    // a prefix that has both at the pinned versions gets neither again
    let pfx = d.prefix("game");
    std::fs::create_dir_all(&pfx).unwrap();
    std::fs::write(format!("{pfx}/system.reg"), "WINE REGISTRY Version 2\n#arch=win64\n").unwrap();
    let rec = prefix::PrefixRecord {
        arch: "win64".into(),
        windows: "win10".into(),
        dxvk: "3.2".into(),
        vkd3d_proton: "3.1".into(),
        ..Default::default()
    };
    prefix::write_prefix_record(&d.record_file("game"), &rec).unwrap();
    let t = dry();
    assert!(!t.contains("DXVK") && !t.contains("VKD3D-Proton"), "{t}");
    // an older version in the record is replaced
    prefix::write_prefix_record(&d.record_file("game"), &prefix::PrefixRecord { dxvk: "3.1".into(), ..rec }).unwrap();
    assert!(dry().contains("# DXVK 3.2 (Direct3D 8 to 11 through Vulkan) would be installed in the prefix"));
    let _ = std::fs::remove_dir_all(&root);
}
