//! The PKGBUILD advertises the runtime packages as optdepends so Limbo can ship without them (internal/deps's
//! packaging test, carried over when the Go code left): if `limbo setup` gains a package the PKGBUILD does not mention,
//! setup would install something the package never told anyone about. And none of them is a hard dependency.

#[test]
fn pkgbuild_optdepends_cover_every_required_package() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/arch");
    let text = std::fs::read_to_string(format!("{dir}/PKGBUILD")).unwrap();
    let start = text.find("\noptdepends=(").expect("no optdepends block in the PKGBUILD");
    let block = &text[start..start + text[start..].find("\n)").expect("the optdepends block ends")];
    let depends = text.lines().find(|l| l.starts_with("depends=(")).expect("no depends line in the PKGBUILD");
    for (cmd, pkg, _) in limbo::cli::setup::REQUIRED.into_iter().chain(limbo::machine::NEEDS) {
        assert!(block.contains(&format!("'{pkg}:")), "package {pkg:?} (needed for {cmd}) is missing from the PKGBUILD's optdepends");
        assert!(!depends.contains(&format!("'{pkg}'")), "{pkg:?} is a hard dependency; Limbo is meant to ship without its runtime");
    }
    assert!(std::path::Path::new(&format!("{dir}/limbo.install")).exists(), "the PKGBUILD references limbo.install");
    // the Go build is gone from the package: nothing builds or installs it
    assert!(
        !text.contains("$pkgdir/usr/lib/limbo/limbo-go")
            && !text.lines().any(|l| l.trim_start().starts_with("go "))
            && !text.contains("'go'"),
        "the PKGBUILD still builds or installs the Go limbo"
    );
}

/// LIM-69: Labyrinth OS's recipe had a list of its own, and the drop-in below was missing in it. There is one list now.
#[test]
fn the_recipe_takes_the_one_list_of_files() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/arch");
    let recipe = std::fs::read_to_string(format!("{dir}/PKGBUILD")).unwrap();
    let package = &recipe[recipe.find("\npackage() {\n").expect("package()")..];
    assert_eq!(package, "\npackage() {\n\tcd \"$srcdir/Limbo\"\n\t. packaging/arch/files.sh\n\tlimbo_files\n}\n");
}

/// LIM-25: Limbo's wine on PATH is limbo itself, linked; every command name the package links is one it answers to.
#[test]
fn the_wine_on_path_is_a_link_to_limbo() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging");
    let text = std::fs::read_to_string(format!("{dir}/arch/files.sh")).unwrap();
    assert!(text.contains("ln -s /usr/bin/limbo \"$pkgdir/usr/lib/limbo/bin/wine\""), "no link to limbo as wine");
    assert!(!std::path::Path::new(&format!("{dir}/wine/wine")).exists(), "the shell shim is back");
    let line = text.lines().find(|l| l.trim_start().starts_with("for name in wineboot")).expect("the links' loop");
    let names: Vec<&str> = line.trim_start().trim_start_matches("for name in ").trim_end_matches("; do").split(' ').collect();
    for n in &names {
        assert!(limbo::cli::wine::SHIM_NAMES.contains(n), "{n} is linked but limbo does not answer to it");
    }
    assert_eq!(names.len() + 2, limbo::cli::wine::SHIM_NAMES.len(), "linked: {names:?} (with wine; wine64 is not linked)");
}

/// LIM-67: QEMU's main loop can lose its wake-ups while it waits with io_uring, so the package has systemd refuse that to both
/// daemons that may start it, with the error on which QEMU waits another way (without one systemd would kill it).
#[test]
fn qemu_is_refused_io_uring_whichever_libvirt_daemon_starts_it() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/arch");
    let text = std::fs::read_to_string(format!("{dir}/limbo-qemu-io-uring.conf")).unwrap();
    let set: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(set, ["[Service]", "SystemCallFilter=~io_uring_setup", "SystemCallErrorNumber=EPERM"]);
    let recipe = std::fs::read_to_string(format!("{dir}/files.sh")).unwrap();
    let at = recipe.find("\tfor daemon in virtqemud libvirtd; do\n").expect("the loop over both daemons");
    let line = recipe[at..].lines().nth(1).unwrap().trim_start();
    assert_eq!(
        line,
        "install -Dm644 packaging/arch/limbo-qemu-io-uring.conf \"$pkgdir/usr/lib/systemd/system/$daemon.service.d/limbo-qemu-io-uring.conf\""
    );
}

/// LIM-44: the hook that runs `limbo after-update` comes with the package's one list of files, after systemd's own hooks, and only
/// for an update of limbo itself.
#[test]
fn the_service_starts_anew_after_an_update() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/arch");
    let text = std::fs::read_to_string(format!("{dir}/limbo-after-update.hook")).unwrap();
    let set: Vec<&str> = text.lines().filter(|l| !l.starts_with('#') && !l.starts_with("Description")).collect();
    let trigger = ["[Trigger]", "Type = Path", "Operation = Upgrade", "Target = usr/bin/limbo", ""];
    assert_eq!(set, [&trigger[..], &["[Action]", "When = PostTransaction", "Exec = /usr/bin/limbo after-update"]].concat());
    let files = std::fs::read_to_string(format!("{dir}/files.sh")).unwrap();
    let line = "limbo-after-update.hook \"$pkgdir/usr/share/libalpm/hooks/80-limbo-after-update.hook\"";
    assert!(files.contains(line), "the package does not hold it");
}

/// LIM-73: nothing on this computer looks at what a throwaway guest wrote, and such guests end before the memory goes to the disk.
#[test]
fn throwaway_guests_end_before_the_memory_is_written_to_the_disk() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/arch");
    let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).unwrap();
    let list = read("files.sh");
    assert!(list.contains("for sleep in hibernate hybrid-sleep suspend-then-hibernate; do"));
    // (udev must read it after 10-dm.rules, which says whose device it is, and before 13-dm-disk.rules, which looks into it)
    assert!(list.contains("limbo-layer.rules \"$pkgdir/usr/lib/udev/rules.d/11-dm-limbo-layer.rules\""));
    assert!(read("limbo-layer.rules").contains(&format!("\"CRYPT-PLAIN-{}*\"", limbo::layer::PREFIX)));
    let unit = read("limbo-end-throwaway.service");
    assert!(unit.contains("Before=systemd-hibernate.service systemd-hybrid-sleep.service systemd-suspend-then-hibernate.service\n"));
    // (no such guest starts while the folder is there, which is as long as the sleep)
    let folder = limbo::layer::SLEEPS.strip_prefix("/run/").unwrap();
    assert!(unit.contains(&format!("\nRuntimeDirectory={folder}\n")));
    assert!(unit.contains("\nRemainAfterExit=yes\n") && unit.contains("\nStopWhenUnneeded=yes\n"));
    // (a unit that failed would lose the folder at once, and the computer goes to sleep all the same)
    assert!(unit.contains("\nExecStart=-/usr/bin/limbo end-throwaway --wait\n"));
    assert!(read("limbo.install").contains("pre_remove() {"));
    let at_shutdown = read("limbo-throwaway.service");
    assert!(at_shutdown.contains("After=libvirt-guests.service ") && at_shutdown.contains(" virtqemud.service virtnetworkd.service "));
    assert!(at_shutdown.contains("\nExecStop=/usr/bin/limbo end-throwaway\nTimeoutStopSec=150\n"));
    assert!(list.contains("systemd/system/limbo-throwaway.service"));
    // (a restart of the daemon, after an update for one, ends no guest that a person started)
    let service = read("limbo.service");
    assert!(!service.contains("ExecStop") && service.contains(" limbo-throwaway.service\n"));
    assert!(service.contains("\nMemorySwapMax=0\nLimitCORE=0\n"));
    // LIM-73: longer than serve.rs waits for the guests of open files
    assert!(service.contains("\nTimeoutStopSec=90\n"));
}

/// LIM-82: pacman's message says that the software Limbo runs on is missing only where it is, after an install and after an update.
#[test]
fn the_package_speaks_of_missing_software_only_where_it_is_missing() {
    use std::os::unix::fs::PermissionsExt;
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/arch/limbo.install");
    let dir = std::env::temp_dir().join(format!("limbo-install-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // (with nothing else on PATH there is no systemctl that it could call)
    let says = |step: &str| {
        let out = std::process::Command::new("/bin/sh").args(["-c", ". \"$1\"; $2", "sh", file, step]).env("PATH", &dir).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    for step in ["post_install", "post_upgrade"] {
        let said = says(step);
        assert!(said.contains("(libvirt, QEMU, and others) isn't.") && said.contains("sudo limbo setup"), "{step}: {said}");
    }
    let virsh = dir.join("virsh");
    std::fs::write(&virsh, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&virsh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let said = ["post_install", "post_upgrade"].map(says);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(said.iter().all(|s| !s.contains("isn't")), "{said:?}");
}
