//! `limbo analyze` (cmd/limbo/analyze_cmd.go), line for line: one file copied into Limbo's inbox, a sample run asked
//! for on the admin socket, its result polled every 3 seconds and printed. Same arguments, output, errors, exit status,
//! requests and files as Go; rust/parity/cli-differential.py compares the two binaries on a scripted socket.

use super::client;
use super::commands::{decode_map, map_get, unmarshal_map, Fail, Io};
use super::flags::FlagSet;
use super::text::go_v;
use crate::gojson::{self, Value};
use crate::sys;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

/// What a sample run does when no command is given.
pub const DEFAULT_ANALYSIS: &str = "limbo-decompile triage sample; echo; echo '== functions'; limbo-decompile functions sample";

const USAGE: &str = "usage: limbo analyze [--profile P] [--timeout S] [--json] [--pcap OUT] FILE [COMMAND]";

/// os.CreateTemp(dir, prefix) with Go's names (the prefix, then a random uint32 in decimal) and error texts.
fn go_create_temp(dir: &str, prefix: &str) -> Result<(std::fs::File, String), String> {
    let dir = if dir.is_empty() {
        let t = std::env::var("TMPDIR").unwrap_or_default();
        if t.is_empty() {
            "/tmp".to_string()
        } else {
            t
        }
    } else {
        dir.to_string()
    };
    let prefix = if dir.ends_with('/') { format!("{dir}{prefix}") } else { format!("{dir}/{prefix}") };
    for _ in 0..10_000 {
        let mut r = [0u8; 4];
        rustix::rand::getrandom(&mut r, rustix::rand::GetRandomFlags::empty()).ok();
        let name = format!("{prefix}{}", u32::from_le_bytes(r));
        match std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&name) {
            Ok(f) => return Ok((f, name)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(sys::go_path_error("open", &name, &e)),
        }
    }
    Err(format!("createtemp {prefix}*: file already exists"))
}

pub fn run(args: &[String], io: &mut Io) -> Result<(), Fail> {
    let mut fs = FlagSet::new("analyze");
    fs.string("profile", "malware-analysis", "a sealed profile with allow_sample");
    fs.int("timeout", 900, "how many seconds the analysis may take (the profile's limit still applies)");
    fs.string("inbox", "/var/lib/limbo/inbox", "Limbo's inbox (the same as for limbo serve)");
    fs.string("socket", "/run/limbo/admin.sock", "the service's admin socket (administrators only)");
    fs.bool("json", false, "print the whole result as JSON");
    fs.string("pcap", "", "keep the guest's network traffic in this new file, for Wireshark");
    let mut stderr = vec![];
    let r = fs.parse(args, &mut stderr);
    let _ = io.err.write_all(&stderr);
    let pos = r.map_err(Fail::Msg)?;
    if pos.is_empty() || pos.len() > 2 {
        return Err(Fail::Msg(USAGE.into()));
    }
    let (profile, timeout, inbox, sock, as_json) =
        (fs.str("profile"), fs.num("timeout"), fs.str("inbox"), fs.str("socket"), fs.is_true("json"));
    let command = pos.get(1).cloned().unwrap_or_else(|| DEFAULT_ANALYSIS.to_string());
    let pcap = fs.str("pcap");
    let mut src = std::fs::File::open(&pos[0]).map_err(|e| Fail::Msg(sys::go_path_error("open", &pos[0], &e)))?;
    let (mut tmp, tmp_name) = go_create_temp(&inbox, ".incoming-")
        .map_err(|e| Fail::Msg(format!("couldn't use the inbox {inbox}: {e} (is limbo serve running, and did you use sudo?)")))?;
    // io.Copy(MultiWriter(tmp, h), LimitReader(src, 64 MiB + 1))
    let mut h = Sha256::new();
    let mut left: u64 = (64 << 20) + 1;
    let mut buf = vec![0u8; 32 << 10];
    let copied: Result<(), String> = loop {
        if left == 0 {
            break Ok(());
        }
        let want = buf.len().min(left as usize);
        match src.read(&mut buf[..want]) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                left -= n as u64;
                if let Err(e) = tmp.write_all(&buf[..n]) {
                    break Err(sys::go_path_error("write", &tmp_name, &e));
                }
                h.update(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(sys::go_path_error("read", &pos[0], &e)),
        }
    };
    drop(tmp);
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp_name);
        return Err(Fail::Msg(e));
    }
    let sum = sys::hex(&h.finalize());
    let name = format!("{sum}.sample");
    let fin = sys::join(&[&inbox, &name]);
    if let Err(e) = std::fs::rename(&tmp_name, &fin) {
        let _ = std::fs::remove_file(&tmp_name);
        return Err(Fail::Msg(format!("rename {tmp_name} {fin}: {}", sys::go_err(&e))));
    }
    // (a file that cannot be made is said before a guest is booted for it)
    let mut kept = if pcap.is_empty() { Ok(None) } else { new_pcap(io, &pcap).map(Some) };
    let r = match &mut kept {
        Ok(out) => ask(io, &sock, &profile, &command, &name, &sum, timeout, as_json, out.as_mut().map(|f| (&pcap[..], f))),
        Err(e) => Err(Fail::Msg(std::mem::take(e))),
    };
    let _ = std::fs::remove_file(&fin);
    if matches!(&kept, Ok(Some(f)) if f.metadata().is_ok_and(|m| m.len() == 0)) {
        let _ = std::fs::remove_file(&pcap);
    }
    r
}

fn new_pcap(io: &Io, path: &str) -> Result<std::fs::File, String> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| sys::go_path_error("open", path, &e))?;
    super::act::give_to_sudo_user(io, path);
    Ok(f)
}

/// The run's recording (docs/SAMPLES.md "Its traffic as a file") copied to the file asked for, and what it is; the copy is
/// checked against the hash in the audit log.
fn copy_pcap(res: &[(String, Value)], path: &str, out: &mut std::fs::File) -> Result<String, String> {
    let Some(Value::Object(c)) = map_get(res, "capture") else {
        return Err("the run has no recording of its traffic".into());
    };
    let get = |k: &str| match map_get(c, k) {
        Some(Value::String(s)) => s.as_str(),
        _ => "",
    };
    let file = get("file");
    let mut src = std::fs::File::open(file).map_err(|e| sys::go_path_error("open", file, &e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = src.read(&mut buf).map_err(|e| sys::go_path_error("read", file, &e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(|e| sys::go_path_error("write", path, &e))?;
    }
    let sum = sys::hex(&h.finalize());
    if sum != get("sha256") {
        return Err(format!("{path} isn't what was recorded (sha256 {sum}, expected {})", get("sha256")));
    }
    let mut said = format!(
        "limbo analyze: {path}: {} packets, sha256 {sum}; this is the guest's own data, untrusted: open it only in Wireshark",
        get("packets")
    );
    match get("ended") {
        "run_end" => {}
        "limit" => said.push_str(&format!(
            "\nlimbo analyze: the recording stopped at its size limit ({} bytes), so later packets aren't in it",
            get("bytes")
        )),
        why => said.push_str(&format!("\nlimbo analyze: the recording ended before the run did ({why})")),
    }
    if !matches!(get("dropped"), "" | "0") {
        said.push_str(&format!("\nlimbo analyze: {} packets came too fast to be recorded and are missing", get("dropped")));
    }
    Ok(said)
}

/// A sinkhole run's part of the result as text: what the guest asked for (network mode sinkhole, docs/SINKHOLE.md).
/// Every value came from the guest in part; it is shown as printable ASCII only, whatever the daemon sent.
pub fn sinkhole_text(sh: &[(String, Value)]) -> String {
    let field = |m: &[(String, Value)], k: &str| match map_get(m, k) {
        // the daemon sends them escaped already (a backslash stays); anything else is escaped here again
        Some(Value::String(s)) => {
            s.bytes().map(|c| if (0x20..=0x7e).contains(&c) { (c as char).to_string() } else { format!("\\x{c:02x}") }).collect()
        }
        _ => String::new(),
    };
    let mut out =
        String::from("\n== sinkhole: what the guest asked for (nothing left your computer; this is the guest's data, untrusted)\n");
    if let Some(Value::Object(t)) = map_get(sh, "totals") {
        out.push_str(&format!(
            "   {} DNS questions, {} TCP connections, {} UDP datagrams; {} not listed\n",
            field(t, "dns"),
            field(t, "tcp"),
            field(t, "udp"),
            field(t, "unrecorded")
        ));
    }
    if let Some(Value::Array(recs)) = map_get(sh, "records") {
        for r in recs {
            let Value::Object(r) = r else { continue };
            let line = match field(r, "kind").as_str() {
                "sinkhole.dns" => format!("dns  {} {}", field(r, "type"), field(r, "name")),
                _ => {
                    let mut l = format!("{}  {}:{}", field(r, "proto"), field(r, "dst"), field(r, "dport"));
                    for (k, label) in [("sni", "tls"), ("http", "http"), ("host", "host"), ("first", "first")] {
                        let v = field(r, k);
                        if !v.is_empty() {
                            l.push_str(&format!("  {label}={}", if v.len() > 120 { format!("{}...", &v[..120]) } else { v }));
                        }
                    }
                    l
                }
            };
            out.push_str("   ");
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn ask(
    io: &mut Io,
    sock: &str,
    profile: &str,
    command: &str,
    name: &str,
    sum: &str,
    timeout: i64,
    as_json: bool,
    pcap: Option<(&str, &mut std::fs::File)>,
) -> Result<(), Fail> {
    // json.Marshal of the map: keys sorted
    let body = format!(
        "{{{}\"command\":{},\"profile\":{},\"sample\":{},\"timeout_seconds\":{timeout}}}",
        if pcap.is_some() { "\"capture\":true," } else { "" },
        gojson::str_json(command),
        gojson::str_json(profile),
        gojson::str_json(name)
    );
    let url = client::request_url("/v1/sample-runs")?;
    let mut resp = client::send_typed(sock, "POST", url, Some(body.into_bytes()), Some("application/json"))?;
    let raw = resp.body.read_limited(usize::MAX);
    let started = decode_map(&raw).unwrap_or_default();
    let id = match map_get(&started, "id") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    if resp.head.code != 202 || id.is_empty() {
        let e = map_get(&started, "error").map_or("<nil>".to_string(), go_v);
        return Err(Fail::Msg(format!("couldn't start the analysis: {e}")));
    }
    let _ = writeln!(io.err, "limbo analyze: run {id} ({profile}, sha256 {sum}); starting a sealed guest...");
    // time.Duration(timeout+400) * time.Second, int64 nanoseconds that wrap
    let d = timeout.wrapping_add(400).wrapping_mul(1_000_000_000);
    let start = Instant::now();
    let in_time = |now: Instant| d > 0 && now.duration_since(start) < Duration::from_nanos(d as u64);
    while in_time(Instant::now()) {
        std::thread::sleep(Duration::from_secs(3));
        let url = client::request_url(&format!("/v1/runs/{id}"))?;
        let mut r = client::send_typed(sock, "GET", url, None, None)?;
        let raw = r.body.read_limited(1 << 20);
        let res = unmarshal_map(&raw).unwrap_or_default();
        if matches!(map_get(&res, "status"), Some(Value::String(s)) if s == "running") {
            continue;
        }
        let kept = pcap.map_or(Ok(()), |(path, out)| {
            // (half a copy is none: what is left empty is removed)
            let said = copy_pcap(&res, path, out).inspect_err(|_| drop(out.set_len(0)))?;
            let _ = writeln!(io.err, "{said}");
            Ok::<(), String>(())
        });
        if as_json {
            let _ = io.out.write_all(&raw);
            let _ = io.out.write_all(b"\n");
        } else {
            let stdout = map_get(&res, "stdout").map_or("<nil>".to_string(), go_v);
            let _ = io.out.write_all(stdout.as_bytes());
            // techniques the output's names are typical of, marked suggested (LIM-7); nothing when none
            let _ = io.out.write_all(crate::attackhints::text(&stdout).as_bytes());
            if let Some(Value::String(e)) = map_get(&res, "stderr") {
                if !e.is_empty() {
                    let _ = io.err.write_all(e.as_bytes());
                }
            }
            if let Some(Value::Object(sh)) = map_get(&res, "sinkhole") {
                let _ = io.out.write_all(sinkhole_text(sh).as_bytes());
            }
            if let Some(Value::String(e)) = map_get(&res, "error") {
                if !e.is_empty() {
                    return Err(Fail::Msg(e.clone()));
                }
            }
        }
        return kept.map_err(Fail::Msg);
    }
    Err(Fail::Msg("the run didn't finish in time".into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn sinkhole_text_is_printable() {
        let raw = "{\"totals\":{\"dns\":\"2\",\"tcp\":\"1\",\"udp\":\"0\",\"unrecorded\":\"0\"},\"records\":[{\"kind\":\"sinkhole.dns\",\"type\":\"A\",\"name\":\"c2.example\"},{\"kind\":\"sinkhole.connect\",\"proto\":\"tcp\",\"dst\":\"198.51.100.7\",\"dport\":\"443\",\"sni\":\"c2.example\\u001b[2J\\u202e\"}]}";
        let crate::gojson::Value::Object(m) = crate::gojson::parse(raw.as_bytes()).unwrap() else { panic!() };
        let t = super::sinkhole_text(&m);
        assert!(t.contains("   2 DNS questions, 1 TCP connections, 0 UDP datagrams; 0 not listed\n"), "{t}");
        assert!(t.contains("   dns  A c2.example\n"));
        assert!(t.contains("   tcp  198.51.100.7:443  tls=c2.example\\x1b[2J\\xe2\\x80\\xae\n"), "{t}");
        assert!(t.bytes().all(|c| c == b'\n' || (0x20..=0x7e).contains(&c)));
    }
}
