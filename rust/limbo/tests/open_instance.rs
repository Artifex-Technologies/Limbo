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
    // a name that is not an instance name never reaches the socket or the file system
    assert!(msg(run(&sock, &dir.join("data"), &["shortcut", "../x"]).0).contains("is not an instance name"));
    let _ = std::fs::remove_dir_all(&dir);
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
    let failed = r#"{"code":"start_failed","error":"instance \"win11\" did not start: no"}"#.to_string();
    let server = serve(&sock, vec![("200 OK", headless), ("200 OK", held), ("200 OK", WIN.into()), ("500 Internal Server Error", failed)]);
    let no = msg(run(&sock, &dir, &["open", "win11"]).0);
    assert!(no.contains(r#""display": true"#) && no.contains("sudo limbo instance add"), "{no}");
    let no = msg(run(&sock, &dir, &["open", "win11"]).0);
    assert_eq!(no, r#""win11" is held in quarantine: see sudo limbo quarantine show q-1a2b3c4d"#);
    // a stopped instance is started first; a start that fails is the API's error, and nothing is opened
    assert_eq!(msg(run(&sock, &dir, &["open", "win11"]).0), r#"instance "win11" did not start: no"#);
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
        assert_eq!(msg(run(&sock, &dir, args).0), "--label and --remove go with shortcut");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
