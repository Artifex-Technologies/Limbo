//! LIM-61: `limbo export` runs `qemu-img` as root on a disk that QEMU's account has written, and on an image in whose folder somebody else
//! may write. Two scripts stand in for virsh and qemu-img; this file has one test, because PATH is the whole program's.

use limbo::cli::act;
use limbo::cli::commands::{Fail, Io};
use limbo::{manifest, sys};
use sha2::Digest;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

fn qcow2(below: &str) -> Vec<u8> {
    let mut f = vec![0u8; 512];
    f[..8].copy_from_slice(b"QFI\xfb\0\0\0\x03");
    (f[15], f[19]) = (200, below.len() as u8);
    f[200..200 + below.len()].copy_from_slice(below.as_bytes());
    f
}

#[test]
fn nothing_is_converted_but_the_guests_disk_on_the_manifests_image() {
    let d = std::env::temp_dir().join(format!("limbo-export-{}-{}", std::process::id(), sys::rand_hex(6))).to_str().unwrap().to_string();
    for sub in ["bin", "state", "images"] {
        std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    // (before qemu-img opens anything, somebody puts another file in the place of the image: what it reads is told by what it writes)
    let img = r#"cd "${0%/*}"; echo "$*" >> asked; for out; do :; done; echo another > ../images/new; mv ../images/new ../images/base.qcow2
fd=$(expr "$*" : '.*"\(/dev/fd/[0-9]*\)"'); cat "$fd" > "$out""#;
    for (name, does) in [("virsh", "echo shut off"), ("qemu-img", img)] {
        std::fs::write(format!("{d}/bin/{name}"), format!("#!/bin/sh\n{does}\n")).unwrap();
        std::fs::set_permissions(format!("{d}/bin/{name}"), PermissionsExt::from_mode(0o755)).unwrap();
    }
    std::env::set_var("PATH", format!("{d}/bin:{}", std::env::var("PATH").unwrap()));
    let (image, own, thrown) =
        (format!("{d}/images/base.qcow2"), format!("{d}/state/lab.disk.qcow2"), format!("{d}/state/lab.overlay.qcow2"));
    let base = qcow2("");
    std::fs::write(&image, &base).unwrap();
    let sum = sys::hex(&sha2::Sha256::digest(&base));
    let export_as = |os: &str, sum: &str, disposable: bool, to: &str| {
        let m = format!(
            r#"{{"name":"lab","os":{os},"image":{{"path":"{image}","sha256":"{sum}"}},"disposable":{disposable},"access":{{"user":"analyst"}},"app":{{"name":"A","exec":"a"}}}}"#
        );
        let (mut stdin, mut out, mut err) = (std::io::empty(), vec![], vec![]);
        let mut io = Io { env: &|_| String::new(), euid: 1, stdin: &mut stdin, stdin_is_char_device: false, out: &mut out, err: &mut err };
        let r = act::export(&manifest::parse(m.as_bytes()).unwrap(), &format!("{d}/state"), &format!("{d}/{to}"), &mut io);
        match r {
            Ok(()) => Ok(String::from_utf8(out).unwrap()),
            Err(Fail::Msg(why)) => Err(why),
            Err(_) => Err("another error".into()),
        }
    };
    let export_of = |sum: &str, disposable: bool, to: &str| export_as(r#""linux""#, sum, disposable, to);
    let export = |disposable: bool, to: &str| export_of(&sum, disposable, to);
    let asked = || std::fs::read_to_string(format!("{d}/bin/asked")).unwrap_or_default();

    // the disk's own name for what lies below it is not used, nor the manifest's: the file that was proven is
    for (disposable, disk) in [(false, &own), (true, &thrown)] {
        std::fs::write(disk, qcow2(&image)).unwrap();
        std::fs::write(&image, &base).unwrap();
        let to = format!("whole-{disposable}");
        assert!(export(disposable, &to).unwrap().starts_with(&format!("wrote {d}/{to}\n")));
        let of = |f: &str| format!(r#""driver":"qcow2","file":{{"driver":"file","filename":"{f}"}}"#);
        let said = asked();
        let number: String = said.split_once("/dev/fd/").unwrap().1.chars().take_while(char::is_ascii_digit).collect();
        let below = of(&format!("/dev/fd/{number}"));
        assert_eq!(said, format!("convert -O qcow2 json:{{{},\"backing\":{{{below},\"backing\":null}}}} {d}/{to}\n", of(disk)));
        assert_eq!(std::fs::read(format!("{d}/{to}")).unwrap(), base);
        std::fs::remove_file(format!("{d}/bin/asked")).unwrap();
    }

    // a guest made from the image is told what the Windows on it needs to start (LIM-54, LIM-55)
    std::fs::write(&own, qcow2(&image)).unwrap();
    for (keys, last) in [
        (r#""windows""#, "}\n"),
        (r#""windows","virtio":true"#, "},\n  \"virtio\": true\n"),
        (r#""windows","machine":"uefi-tpm","virtio":true"#, "},\n  \"machine\": \"uefi-tpm\",\n  \"virtio\": true\n"),
    ] {
        std::fs::write(&image, &base).unwrap();
        let said = export_as(keys, &sum, false, "windows").unwrap();
        assert!(said.ends_with(&format!("\"sha256\": \"{sum}\"{last}")), "{said}");
        std::fs::remove_file(format!("{d}/windows")).unwrap();
    }
    std::fs::remove_file(format!("{d}/bin/asked")).unwrap();

    let mut elsewhere = qcow2(&image);
    elsewhere[79] = 1 << 2;
    for (disk, why) in [
        (elsewhere, "its content is in another file"),
        (qcow2("/etc/shadow"), "is based on \"/etc/shadow\", but its manifest names"),
        (qcow2("nbd:192.0.2.1:10809"), "is based on \"nbd:192.0.2.1:10809\", but its manifest names"),
    ] {
        std::fs::write(&own, disk).unwrap();
        let e = export(false, "bad").unwrap_err();
        assert!(e.contains(why) && asked().is_empty(), "{e}");
    }
    // nor is another image than the one the manifest means read, one that lies on a third where somebody can change that, or a pipe
    std::fs::write(&own, qcow2(&image)).unwrap();
    std::fs::write(&image, qcow2("/etc/shadow")).unwrap();
    let e = export(false, "bad").unwrap_err();
    assert!(e.starts_with("export: image: checksum mismatch") && asked().is_empty(), "{e}");
    std::fs::create_dir(format!("{d}/theirs")).unwrap();
    sys::chmod(format!("{d}/theirs"), 0o777).unwrap();
    std::fs::write(format!("{d}/theirs/below"), &base).unwrap();
    let on = qcow2(&format!("{d}/theirs/below"));
    std::fs::write(&image, &on).unwrap();
    let e = export_of(&sys::hex(&sha2::Sha256::digest(&on)), false, "bad").unwrap_err();
    assert!(e.contains(&format!("others than root can change {d}/theirs")) && asked().is_empty(), "{e}");
    std::fs::remove_file(&image).unwrap();
    rustix::fs::mknodat(rustix::fs::CWD, &image, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
    let t = Instant::now();
    let e = export(false, "bad").unwrap_err();
    assert!(e.contains("not a plain file") && asked().is_empty() && t.elapsed() < Duration::from_secs(20), "{e}");
    assert!(!std::path::Path::new(&format!("{d}/bad")).exists());
    std::fs::remove_dir_all(&d).unwrap();
}
