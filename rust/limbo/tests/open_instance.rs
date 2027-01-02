//! LIM-45: `limbo instance open NAME` and `limbo instance shortcut NAME` against a scripted user.sock. Only the paths
//! that start no program are run here (refusals, a failed start); which program `open` starts, with which arguments, is
//! checked by cli/open.rs's tests. The shortcut goes into a temporary XDG_DATA_HOME, never the real app list.

use limbo::cli::commands::{self, Fail, Io};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const WIN: &str = r#"{"name":"win11","kind":"instance","os":"windows","state":"stopped","running":false,"disposable":false,"display":true,"owner":"","hold":null}"#;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("limbo-lim45-{tag}-{}-{}", std::process::id(), limbo::sys::rand_hex(4)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A socket that answers each connection with the next (status line, body), and hands back each request's first line.
fn serve(sock: &Path, answers: Vec<(&'static str, String)>) -> std::thread::JoinHandle<Vec<String>> {
    let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        let mut seen = vec![];
        for (status, body) in answers {
            let (mut c, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = c.read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req).into_owned();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len =
                        text.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |v| v.trim().parse::<usize>().unwrap());
                    if req.len() >= end + 4 + len || n == 0 {
                        break;
                    }
                }
            }
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            c.write_all(answer.as_bytes()).unwrap();
            seen.push(String::from_utf8_lossy(&req).lines().next().unwrap_or_default().to_string());
        }
        seen
    })
}

fn run(sock: &Path, data: &Path, args: &[&str]) -> (Result<(), Fail>, String) {
    let data = data.to_str().unwrap().to_string();
    let env = move |k: &str| match k {
        "XDG_DATA_HOME" => data.clone(),
        "HOME" => "/nonexistent".to_string(),
        _ => String::new(),
    };
    let (mut stdin, mut out, mut err) = (std::io::empty(), Vec::new(), Vec::new());
    let mut io = Io { env: &env, euid: 1000, stdin: &mut stdin, stdin_is_char_device: false, out: &mut out, err: &mut err };
    let mut a: Vec<String> = vec!["--socket".into(), sock.to_str().unwrap().into()];
    a.extend(args.iter().map(|s| s.to_string()));
    let r = commands::run("instance", &a, &mut io).unwrap();
    (r, String::from_utf8(out).unwrap())
}

fn msg(r: Result<(), Fail>) -> String {
    match r {
        Err(Fail::Msg(m)) => m,
        other => panic!("not a message: {other:?}"),
    }
}

#[test]
fn a_shortcut_is_written_and_removed() {
    let dir = scratch("shortcut");
    let sock = dir.join("user.sock");
    let lab = r#"{"name":"lab","kind":"instance","os":"linux","running":false,"display":true,"hold":null}"#.to_string();
    let missing = r#"{"code":"not_found","error":"instance \"nope\" not found"}"#.to_string();
    let server = serve(
        &sock,
        vec![
            ("200 OK", WIN.into()),
            ("200 OK", lab.clone()),
            ("200 OK", lab.clone()),
            ("404 Not Found", missing),
            ("200 OK", WIN.replace(r#""display":true"#, r#""display":false"#)),
            ("200 OK", lab),
        ],
    );
    let apps = dir.join("data").join("applications");
    let (r, out) = run(&sock, &dir.join("data"), &["shortcut", "win11"]);
    assert!(r.is_ok() && out.contains("limbo-win11.desktop"), "{r:?} {out}");
    let e = std::fs::read_to_string(apps.join("limbo-win11.desktop")).unwrap();
    assert!(
        e.contains("\nName=Windows\n")
            && e.contains("\nExec=env LIMBO_NOTIFY=1 limbo instance open win11\n")
            && e.contains("Keywords=windows;"),
        "{e}"
    );

    let (r, _) = run(&sock, &dir.join("data"), &["shortcut", "lab"]);
    assert!(r.is_ok());
    let e = std::fs::read_to_string(apps.join("limbo-lab.desktop")).unwrap();
    assert!(e.contains("\nName=lab\n") && e.contains("\nKeywords=virtual machine;"), "{e}");
    let (r, _) = run(&sock, &dir.join("data"), &["shortcut", "lab", "--label", "Work\nTerminal=true"]);
    assert!(r.is_ok());
    let e = std::fs::read_to_string(apps.join("limbo-lab.desktop")).unwrap();
    assert!(e.contains("\nName=Work Terminal=true\n") && e.contains("\nTerminal=false\n"), "{e}");

    // a wrong name writes nothing
    let (r, _) = run(&sock, &dir.join("data"), &["shortcut", "nope"]);
    assert_eq!(msg(r), r#"instance "nope" not found"#);
    assert!(!apps.join("limbo-nope.desktop").exists());
    // nor does a guest without a screen: there would be nothing to open
    let (r, _) = run(&sock, &dir.join("data"), &["shortcut", "win11", "--label", "Other"]);
    assert!(msg(r).contains("has no screen to open"));
    assert!(std::fs::read_to_string(apps.join("limbo-win11.desktop")).unwrap().contains("\nName=Windows\n"));

    let (r, out) = run(&sock, &dir.join("data"), &["shortcut", "lab", "--remove"]);
    assert!(r.is_ok() && out.starts_with("Removed "), "{out}");
    assert!(!apps.join("limbo-lab.desktop").exists() && apps.join("limbo-win11.desktop").exists());
    let seen = server.join().unwrap();
    assert_eq!(
        seen,
        [
            "GET /v1/instances/win11 HTTP/1.1",
            "GET /v1/instances/lab HTTP/1.1",
            "GET /v1/instances/lab HTTP/1.1",
            "GET /v1/instances/nope HTTP/1.1",
            "GET /v1/instances/win11 HTTP/1.1",
            "GET /v1/instances/lab HTTP/1.1"
        ]
    );
    // a name that isn't a valid instance name never reaches the socket or the file system
    assert!(msg(run(&sock, &dir.join("data"), &["shortcut", "../x"]).0).contains("isn't a valid instance name"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A made-up compositor on `path`: it announces `global` and answers what follows. Hands back everything it was sent.
fn compositor(path: &Path, global: &'static str) -> std::thread::JoinHandle<Vec<u8>> {
    fn event(object: u32, body: &[u8]) -> Vec<u8> {
        [&object.to_ne_bytes()[..], &((8 + body.len() as u32) << 16).to_ne_bytes(), body].concat()
    }
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        let mut all = vec![0u8; 4096];
        let n = c.read(&mut all).unwrap();
        all.truncate(n);
        // the registry (2) tells its one global, and the first sync (3) is done
        let mut name = [global.as_bytes(), b"\0"].concat();
        let len = name.len() as u32;
        name.resize(name.len().next_multiple_of(4), 0);
        let told = [&7u32.to_ne_bytes()[..], &len.to_ne_bytes(), &name, &1u32.to_ne_bytes()].concat();
        c.write_all(&[event(2, &told), event(3, &[0; 4])].concat()).unwrap();
        // the last sync (6) comes after the context's names
        let last = [&1u32.to_ne_bytes()[..], &(12u32 << 16).to_ne_bytes(), &6u32.to_ne_bytes()].concat();
        let mut buf = [0u8; 4096];
        while !all.ends_with(&last) {
            match c.read(&mut buf).unwrap() {
                0 => return all,
                n => all.extend_from_slice(&buf[..n]),
            }
        }
        c.write_all(&event(6, &[0; 4])).unwrap();
        all
    })
}

/// LIM-74: the window of a guest comes through a socket that says whose it is, and through nothing else.
#[test]
fn a_guests_screen_opens_on_a_socket_with_its_name_and_color() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("marked");
    let (sock, bin, runtime) = (dir.join("user.sock"), dir.join("bin"), dir.join("run"));
    for d in [&bin, &runtime] {
        std::fs::create_dir(d).unwrap();
    }
    // a stand-in for the program: which displays it was given, and whether the socket is there
    let viewer = bin.join("virt-viewer");
    let said = dir.join("said");
    std::fs::write(
        &viewer,
        format!(
            "#!/bin/sh\necho \"$WAYLAND_DISPLAY|$GDK_BACKEND|${{DISPLAY-none}}\" > {0}\ntest -S \"$WAYLAND_DISPLAY\" && echo there >> {0}\nexit 0\n",
            said.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&viewer, std::fs::Permissions::from_mode(0o755)).unwrap();
    let running = r#"{"name":"lab","kind":"instance","os":"linux","running":true,"display":true,"color":"red","hold":null}"#;
    let server = serve(&sock, vec![("200 OK", running.into()), ("200 OK", running.into())]);
    let open = || {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_limbo-rs"))
            .args(["instance", "--socket", sock.to_str().unwrap(), "open", "lab"])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("HOME", "/nonexistent")
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("WAYLAND_DISPLAY", "wayland-1")
            .env("DISPLAY", ":7")
            .env_remove("GDK_BACKEND")
            .env_remove("LIMBO_NOTIFY")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        (std::fs::read_to_string(&said).unwrap(), String::from_utf8(out.stderr).unwrap())
    };

    let desktop = compositor(&runtime.join("wayland-1"), "wp_security_context_manager_v1");
    let (given, err) = open();
    let sent = desktop.join().unwrap();
    let has = |what: &str| sent.windows(what.len()).any(|w| w == what.as_bytes());
    assert!(has("io.github.artifex_technologies.limbo") && has("guest/lab/red\0"), "{}", String::from_utf8_lossy(&sent));
    let base = format!("{}/limbo-guests/lab-", runtime.display());
    assert!(given.starts_with(&base) && given.ends_with("/wayland-0|wayland|none\nthere\n"), "{given}");
    assert_eq!(err, "");
    assert_eq!(std::fs::read_dir(runtime.join("limbo-guests")).unwrap().count(), 0, "the socket goes with the window");

    // a desktop that cannot mark it: the window as before, and a line that says so
    std::fs::remove_file(runtime.join("wayland-1")).unwrap();
    let desktop = compositor(&runtime.join("wayland-1"), "wl_compositor");
    let (given, err) = open();
    drop(desktop);
    assert_eq!(given, "wayland-1||:7\n");
    assert!(err.contains("nothing marks lab's windows as a guest's"), "{err}");
    server.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn open_refuses_a_guest_without_a_screen_or_held() {
    let dir = scratch("open");
    let sock = dir.join("user.sock");
    let headless = WIN.replace(r#""display":true"#, r#""display":false"#);
    let held = WIN.replace(
        r#""hold":null"#,
        r#""hold":{"id":"q-1a2b3c4d","status":"open","level":"isolate","by":"heimdall","since":"2026-12-13T00:00:00Z"}"#,
    );
    let failed = r#"{"code":"start_failed","error":"start_failed: couldn't start \"win11\": no"}"#.to_string();
    let server = serve(&sock, vec![("200 OK", headless), ("200 OK", held), ("200 OK", WIN.into()), ("500 Internal Server Error", failed)]);
    let no = msg(run(&sock, &dir, &["open", "win11"]).0);
    assert!(no.contains(r#""display": true"#) && no.contains("sudo limbo instance add"), "{no}");
    let no = msg(run(&sock, &dir, &["open", "win11"]).0);
    assert_eq!(no, r#""win11" is held in quarantine. To see why: sudo limbo quarantine show q-1a2b3c4d"#);
    // a stopped instance is started first; a start that fails is the API's error, and nothing is opened
    assert_eq!(msg(run(&sock, &dir, &["open", "win11"]).0), r#"start_failed: couldn't start "win11": no"#);
    let seen = server.join().unwrap();
    assert_eq!(
        seen,
        [
            "GET /v1/instances/win11 HTTP/1.1",
            "GET /v1/instances/win11 HTTP/1.1",
            "GET /v1/instances/win11 HTTP/1.1",
            "POST /v1/instances/win11/start HTTP/1.1"
        ]
    );
    for args in [&["open", "win11", "--label", "x"][..], &["start", "win11", "--remove"]] {
        assert_eq!(msg(run(&sock, &dir, args).0), "--label and --remove only work with shortcut");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
