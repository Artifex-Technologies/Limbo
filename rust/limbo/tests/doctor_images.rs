//! LIM-59: `limbo doctor` lists the validation profiles without reading a base image whole. What nobody has checked is named as such; a
//! recorded check is enough, and with `--images` every image is read as it is for the daemon's list. No program is run.

#[allow(dead_code)]
mod common;
use limbo::engine::{Engine, FakeRunner};
use limbo::events::Recorder;
use limbo::image::Proofs;
use limbo::runs::{Manager, Ssh, CODE_IMAGE_MISMATCH, CODE_IMAGE_MISSING, CODE_IMAGE_UNREAD};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

#[test]
fn an_image_is_read_only_when_asked() {
    let d = std::env::temp_dir().join(format!("limbo-lim59-{}", std::process::id())).to_string_lossy().into_owned();
    for sub in ["", "/profiles", "/images"] {
        std::fs::create_dir_all(format!("{d}{sub}")).unwrap();
        // (a record counts only where nobody else may write)
        std::fs::set_permissions(format!("{d}{sub}"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let image = |name: &str| format!("{d}/images/{name}.qcow2");
    for name in ["right", "wrong"] {
        std::fs::write(image(name), common::image()).unwrap();
        std::fs::set_permissions(image(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let right = limbo::image::hash_open(&std::fs::File::open(image("right")).unwrap()).unwrap();
    for (name, sha) in [("right", right.clone()), ("wrong", "0".repeat(64)), ("gone", right.clone())] {
        let body = format!(
            r#"{{"manifest":{{"name":"template","os":"linux","disposable":true,"image":{{"path":"{}","sha256":"{sha}"}},"network":{{"mode":"none"}},"access":{{"user":"analyst"}},"app":{{"name":"x","exec":"true"}},"provision":{{"ssh_public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample analyst@host"}}}},"ssh_identity":"/etc/limbo/keys/agent","max_seconds":60}}"#,
            image(name)
        );
        std::fs::write(format!("{d}/profiles/{name}.json"), body).unwrap();
    }
    let proofs = || Arc::new(Proofs::new(&format!("{d}/proofs.json"), rustix::process::geteuid().as_raw()));
    let list = |read_images: bool| {
        let events = Arc::new(Recorder::default());
        let engine = Arc::new(Engine::new(Arc::new(FakeRunner::default()), events.clone(), &d));
        let mut m = Manager::new(&format!("{d}/profiles"), &d, engine, Arc::new(Ssh), events);
        (m.images, m.read_images) = (proofs(), read_images);
        let skipped: Vec<_> = m.skipped_all().into_iter().map(|s| (s.name, s.code, s.reason)).collect();
        (m.profiles(), skipped)
    };
    let named = |name: &str, code: &str, reason: &str| (name.to_string(), code.to_string(), reason.to_string());
    let gone = named("gone", CODE_IMAGE_MISSING, "the profile's base image is missing");

    // neither is read: the wrong one is not found out either
    let unread = |name: &str| named(name, CODE_IMAGE_UNREAD, &image(name));
    assert_eq!(list(false), (vec![], vec![gone.clone(), unread("right"), unread("wrong")]));
    // a start of the right one has recorded its check
    proofs().check(&image("right"), &right).1.unwrap();
    assert_eq!(list(false), (vec!["right".to_string()], vec![gone.clone(), unread("wrong")]));
    let wrong = named("wrong", CODE_IMAGE_MISMATCH, "the profile's base image does not match its recorded checksum");
    assert_eq!(list(true), (vec!["right".to_string()], vec![gone, wrong]));
    std::fs::remove_dir_all(&d).unwrap();
}
