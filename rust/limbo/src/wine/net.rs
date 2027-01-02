//! The finer networks of a `limbo wine` sandbox (LIM-13, new since the Go build): `internet` (the internet, not this
//! computer's own networks or its loopback services) and `allow` (only the destinations a profile or `--allow` names).
//! Both are a user-mode network of the sandbox's own through pasta (passt), never the host's network namespace:
//!
//! - Limbo makes the sandbox's user and network namespace itself (`run.rs`'s spawn: the child unshares them before it
//!   becomes bwrap and waits), maps the person to root in that user namespace only, loads this module's nftables filter
//!   into the network namespace, then attaches pasta to it, and only then lets the child become bwrap. bwrap runs inside
//!   that namespace with `--uid`/`--gid`, so the program is the person again, in a user namespace of its own below the
//!   one that owns the filter: it holds no capability there, so it cannot change or remove the filter or the routes.
//! - pasta gives the namespace one interface (`eth0`, 10.0.2.15/24, gateway 10.0.2.2) and makes the program's
//!   connections from its own sockets on the host. It forwards no port into the namespace or out of it (`-t`, `-u`, `-T`,
//!   `-U none`: without that, a host loopback port would be reachable from the namespace's loopback), maps neither the
//!   gateway nor any other address to the host (`--no-map-gw`, `--map-guest-addr none`), and runs IPv4 only.
//! - The filter (output, policy drop) is what decides: the namespace's own loopback, then for `internet` the DNS address
//!   pasta forwards to the host's resolver (port 53 only), never the local and special address ranges nor any network
//!   of this computer's own interfaces (read when each sandbox starts), and the rest of IPv4; for `allow` only the
//!   listed addresses (and ports). Everything else, IPv6 included, is dropped.
//!
//! A name in an allowlist is resolved once, when the run starts, by Limbo through the host's resolver; the sandbox gets
//! no name server at all in that mode, only an /etc/hosts naming those addresses, so what it can look up is exactly what
//! it may reach. A name that resolves to anything but public IPv4 addresses is refused (give a local machine by its
//! address); an address given as such may be a local one (an explicit choice), never a loopback, link-local, multicast
//! or the sandbox's own network. Missing pasta or nft, a failed lookup, a filter that does not load: the run is refused,
//! it never falls back to another network.

use super::{NET_ALLOW, NET_INTERNET};
use crate::gotext::quote;
use crate::sys;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::time::{Duration, Instant};

pub const PASTA_PATH: &str = "/usr/bin/pasta";
pub const NFT_PATH: &str = "/usr/bin/nft";

/// The sandbox's side of pasta's network: its interface, address, gateway and (for `internet`) the DNS address pasta
/// forwards to the host's resolver.
pub const NS_IFNAME: &str = "eth0";
pub const NS_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
pub const NS_PREFIX: u8 = 24;
pub const NS_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
pub const NS_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// At most this many allowlist entries, and this many addresses kept for one name.
pub const MAX_ALLOW: usize = 64;
pub const MAX_ADDRS: usize = 16;

/// The modes that run through pasta.
pub fn user_mode(network: &str) -> bool {
    network == NET_INTERNET || network == NET_ALLOW
}

/// Never reached in `internet` mode: local by definition, or special (RFC 6890). The documentation ranges are not in it:
/// no real network uses them (a computer that does has them among its own networks, which are dropped as well).
pub const BLOCKED: [(Ipv4Addr, u8, &str); 11] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8, "this network"),
    (Ipv4Addr::new(10, 0, 0, 0), 8, "private"),
    (Ipv4Addr::new(100, 64, 0, 0), 10, "shared address space (carrier-grade NAT, mesh VPNs)"),
    (Ipv4Addr::new(127, 0, 0, 0), 8, "loopback"),
    (Ipv4Addr::new(169, 254, 0, 0), 16, "link-local"),
    (Ipv4Addr::new(172, 16, 0, 0), 12, "private"),
    (Ipv4Addr::new(192, 0, 0, 0), 24, "protocol assignments"),
    (Ipv4Addr::new(192, 168, 0, 0), 16, "private"),
    (Ipv4Addr::new(198, 18, 0, 0), 15, "benchmarking (some proxies' made-up addresses)"),
    (Ipv4Addr::new(224, 0, 0, 0), 4, "multicast"),
    (Ipv4Addr::new(240, 0, 0, 0), 4, "reserved and broadcast"),
];

/// One allowlist entry as given: `HOST[:PORT]`, HOST a name or an IPv4 address.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub given: String,
    pub host: String,
    pub port: Option<u16>,
}

/// An entry with its addresses: a name's as resolved when the run started (none yet in a dry run).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dest {
    pub given: String,
    /// the name, empty for an address given as such
    pub name: String,
    pub addrs: Vec<Ipv4Addr>,
    pub port: Option<u16>,
}

fn in_net(a: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    u32::from(a) & mask == u32::from(net) & mask
}

/// Why an address may not be given at all, even by itself: it would mean the sandbox's own loopback or network, or no
/// single machine.
fn never(a: Ipv4Addr) -> Option<&'static str> {
    if in_net(a, NS_ADDR, NS_PREFIX) {
        return Some("the sandbox's own network");
    }
    for (net, p, why) in BLOCKED {
        let local_only = matches!(why, "this network" | "loopback" | "link-local" | "multicast" | "reserved and broadcast");
        if local_only && in_net(a, net, p) {
            return Some(why);
        }
    }
    None
}

/// Why a name may not resolve to an address: anything but a public address (a special range or this computer's own
/// networks).
fn not_public(a: Ipv4Addr, host_nets: &[(Ipv4Addr, u8)]) -> Option<String> {
    if let Some(why) = never(a) {
        return Some(why.into());
    }
    for (net, p, why) in BLOCKED {
        if in_net(a, net, p) {
            return Some(why.into());
        }
    }
    host_nets.iter().any(|&(n, p)| in_net(a, n, p)).then(|| "one of your computer's own networks".into())
}

/// A host name as DNS allows it (letters, digits, hyphens; labels of 1 to 63; 253 at most), not all digits at the end (a
/// resolver would read "1.2.3" as an address).
fn valid_host_name(h: &str) -> bool {
    let labels: Vec<&str> = h.strip_suffix('.').unwrap_or(h).split('.').collect();
    h.len() <= 253
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && !labels.last().is_some_and(|l| l.bytes().all(|c| c.is_ascii_digit()))
}

/// parse_entry: `HOST[:PORT]`.
pub fn parse_entry(s: &str) -> Result<Entry, String> {
    let bad = |why: &str| Err(format!("wine: allow entry {} {why}", quote(s)));
    if s.is_empty() || s.len() > 260 {
        return bad("is empty or longer than 260 bytes");
    }
    if s.starts_with('[') || s.matches(':').count() > 1 {
        return bad("is an IPv6 address, and the sandbox's networks only have IPv4");
    }
    let (host, port) = match s.split_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(n) if n > 0 && p.bytes().all(|c| c.is_ascii_digit()) => (h, Some(n)),
            _ => return bad("needs a port from 1 to 65535 after its colon"),
        },
        None => (s, None),
    };
    if let Ok(a) = host.parse::<Ipv4Addr>() {
        if let Some(why) = never(a) {
            return bad(&format!("is a {why} address, which Limbo never allows"));
        }
    } else if !valid_host_name(host) {
        return bad("isn't a host name or an IPv4 address (no wildcards, no address ranges)");
    }
    Ok(Entry { given: s.into(), host: host.to_ascii_lowercase(), port })
}

/// parse_list: entries given as a list, each of them possibly comma-separated (`--allow a:443,b`); duplicates once.
pub fn parse_list<S: AsRef<str>>(items: &[S]) -> Result<Vec<Entry>, String> {
    let mut out: Vec<Entry> = vec![];
    for item in items {
        for e in item.as_ref().split(',') {
            let e = parse_entry(e.trim())?;
            if !out.iter().any(|o| o.host == e.host && o.port == e.port) {
                out.push(e);
            }
        }
    }
    if out.len() > MAX_ALLOW {
        return Err(format!("wine: more than {MAX_ALLOW} allow entries"));
    }
    Ok(out)
}

/// The host's resolver (getaddrinfo, as every program on it uses).
pub fn lookup(name: &str) -> std::io::Result<Vec<IpAddr>> {
    Ok((name, 0u16).to_socket_addrs()?.map(|a| a.ip()).collect())
}

/// resolve: each entry's addresses: an address as given, a name's IPv4 addresses (all public, else refused). Without a
/// lookup (the dry run), names keep no addresses.
pub fn resolve(
    entries: &[Entry],
    host_nets: &[(Ipv4Addr, u8)],
    lookup: Option<&dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>>,
) -> Result<Vec<Dest>, String> {
    let mut out = vec![];
    for e in entries {
        if let Ok(a) = e.host.parse::<Ipv4Addr>() {
            out.push(Dest { given: e.given.clone(), name: String::new(), addrs: vec![a], port: e.port });
            continue;
        }
        let mut d = Dest { given: e.given.clone(), name: e.host.clone(), addrs: vec![], port: e.port };
        if let Some(lookup) = lookup {
            let found = lookup(&e.host)
                .map_err(|err| format!("wine: allow entry {}: couldn't find the address of {}: {err}", quote(&e.given), e.host))?;
            let mut v4: Vec<Ipv4Addr> = found.iter().filter_map(|a| if let IpAddr::V4(a) = a { Some(*a) } else { None }).collect();
            v4.sort();
            v4.dedup();
            if v4.is_empty() {
                return Err(format!(
                    "wine: allow entry {}: {} has no IPv4 address (the sandbox's networks only have IPv4)",
                    quote(&e.given),
                    e.host
                ));
            }
            for a in &v4 {
                if let Some(why) = not_public(*a, host_nets) {
                    return Err(format!(
                        "wine: allow entry {}: {} has the address {a} ({why}), but a name can only stand for public addresses. For a local device, use its address",
                        quote(&e.given),
                        e.host
                    ));
                }
            }
            v4.truncate(MAX_ADDRS);
            d.addrs = v4;
        }
        out.push(d);
    }
    Ok(out)
}

/// host_networks: every IPv4 network of this computer's interfaces (address and prefix), now.
pub fn host_networks() -> Result<Vec<(Ipv4Addr, u8)>, String> {
    let mut out = vec![];
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list freed below with freeifaddrs; each entry is read only while the list lives
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(format!("wine: couldn't read your computer's own networks: {}", sys::go_err(&std::io::Error::last_os_error())));
        }
        let mut p = ifap;
        while !p.is_null() {
            let ifa = &*p;
            if !ifa.ifa_addr.is_null() && i32::from((*ifa.ifa_addr).sa_family) == libc::AF_INET {
                let a = Ipv4Addr::from(u32::from_be((*ifa.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr));
                let prefix = if ifa.ifa_netmask.is_null() {
                    32
                } else {
                    u32::from_be((*ifa.ifa_netmask.cast::<libc::sockaddr_in>()).sin_addr.s_addr).count_ones() as u8
                };
                let net = Ipv4Addr::from(if prefix == 0 { 0 } else { u32::from(a) & (u32::MAX << (32 - u32::from(prefix))) });
                if !out.contains(&(net, prefix)) {
                    out.push((net, prefix));
                }
            }
            p = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out.sort();
    Ok(out)
}

/// ruleset: the sandbox's filter, for `nft -f`. In `internet` mode `host_nets` are dropped with the special ranges; in
/// `allow` mode only the destinations pass (a name without addresses, in a dry run, is a comment).
pub fn ruleset(network: &str, dests: &[Dest], host_nets: &[(Ipv4Addr, u8)]) -> String {
    let mut r = String::from(
        "table inet limbo_wine {\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t\toifname \"lo\" accept\n",
    );
    if network == NET_INTERNET {
        for proto in ["udp", "tcp"] {
            r.push_str(&format!("\t\tip daddr {NS_DNS} {proto} dport 53 accept\n"));
        }
        for (net, p, _) in BLOCKED {
            r.push_str(&format!("\t\tip daddr {net}/{p} drop\n"));
        }
        for (net, p) in host_nets {
            r.push_str(&format!("\t\tip daddr {net}/{p} drop\n"));
        }
        r.push_str("\t\tmeta nfproto ipv4 accept\n");
    } else if network == NET_ALLOW {
        for d in dests {
            if d.addrs.is_empty() {
                r.push_str(&format!("\t\t# {}: its addresses, resolved when the run starts\n", d.given));
            }
            for a in &d.addrs {
                match d.port {
                    Some(port) => {
                        for proto in ["tcp", "udp"] {
                            r.push_str(&format!("\t\tip daddr {a} {proto} dport {port} accept\n"));
                        }
                    }
                    None => r.push_str(&format!("\t\tip daddr {a} accept\n")),
                }
            }
        }
    }
    r.push_str("\t}\n}\n");
    r
}

/// The sandbox's /etc/resolv.conf: pasta's DNS address for `internet`, none at all for `allow`.
pub fn resolv_conf(network: &str) -> String {
    if network == NET_INTERNET {
        format!("nameserver {NS_DNS}\n")
    } else {
        "# no name server: the names this sandbox may reach are in /etc/hosts\n".into()
    }
}

/// The sandbox's /etc/hosts: localhost, and for `allow` each name with the addresses it was resolved to.
pub fn hosts(dests: &[Dest]) -> String {
    let mut h = String::from("127.0.0.1\tlocalhost\n::1\tlocalhost\n");
    for d in dests.iter().filter(|d| !d.name.is_empty()) {
        for a in &d.addrs {
            h.push_str(&format!("{a}\t{}\n", d.name));
        }
    }
    h
}

/// pasta's command line, attached to the namespace of `pid`.
pub fn pasta_args(network: &str, pid: &str, pid_file: &str) -> Vec<String> {
    let mut a: Vec<String> = [
        "--quiet",
        "--config-net",
        "--ipv4-only",
        "--ns-ifname",
        NS_IFNAME,
        "--address",
        &NS_ADDR.to_string(),
        "--netmask",
        &NS_PREFIX.to_string(),
        "--gateway",
        &NS_GATEWAY.to_string(),
        "--no-map-gw",
        "--map-guest-addr",
        "none",
        "--tcp-ports",
        "none",
        "--udp-ports",
        "none",
        "--tcp-ns",
        "none",
        "--udp-ns",
        "none",
        "--no-dhcp",
        "--no-ndp",
        "--no-dhcpv6",
        "--no-ra",
        "--pid",
        pid_file,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if network == NET_INTERNET {
        a.extend(["--dns-forward".to_string(), NS_DNS.to_string()]);
    }
    a.push(pid.to_string());
    a
}

/// open: the network of the namespaces `pid` has just made (its user namespace maps the person to root): the maps, the
/// filter, then pasta. The child becomes bwrap only after this returns Ok.
pub fn open(pid: i32, network: &str, dests: &[Dest], pid_file: &str) -> Result<(), String> {
    let fail = |what: &str, e: String| format!("wine: couldn't set up the sandbox's network ({what}): {e}. Nothing was run");
    let (uid, gid) = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
    for (file, text) in [("setgroups", "deny".to_string()), ("uid_map", format!("0 {uid} 1\n")), ("gid_map", format!("0 {gid} 1\n"))] {
        let p = format!("/proc/{pid}/{file}");
        std::fs::write(&p, text).map_err(|e| fail("its user namespace", sys::go_path_error("write", &p, &e)))?;
    }
    let host_nets = host_networks()?;
    load_filter(pid, &ruleset(network, dests, &host_nets)).map_err(|e| fail("its filter", e))?;
    start_pasta(network, pid, pid_file).map_err(|e| fail("pasta", e))
}

/// load_filter: `nft -f -` inside the namespaces of `pid` (joined before nft starts, as root of that user namespace only).
fn load_filter(pid: i32, rules: &str) -> Result<(), String> {
    let open = |ns: &str| {
        let p = format!("/proc/{pid}/ns/{ns}");
        std::fs::File::open(&p).map_err(|e| sys::go_path_error("open", &p, &e))
    };
    let (user, net) = (open("user")?, open("net")?);
    let (ufd, nfd) = (user.as_raw_fd(), net.as_raw_fd());
    let mut cmd = std::process::Command::new(NFT_PATH);
    cmd.args(["-f", "-"]).env_clear().stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::piped());
    // SAFETY: setns between fork and exec in the single-threaded child, on descriptors that stay open until it runs
    unsafe {
        cmd.pre_exec(move || {
            if libc::setns(ufd, libc::CLONE_NEWUSER) != 0 || libc::setns(nfd, libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("{NFT_PATH}: {}", sys::go_err(&e)))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(rules.as_bytes()).map_err(|e| format!("{NFT_PATH}: {}", sys::go_err(&e)))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("{NFT_PATH}: {}", sys::go_err(&e)))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{NFT_PATH} failed ({}): {}", out.status, msg.trim()));
    }
    Ok(())
}

/// start_pasta: pasta, which forks into the background once the namespace's interface is up; its first process ends
/// then. Its messages go to this process's error output.
fn start_pasta(network: &str, pid: i32, pid_file: &str) -> Result<(), String> {
    let mut child = std::process::Command::new(PASTA_PATH)
        .args(pasta_args(network, &pid.to_string(), pid_file))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("{PASTA_PATH}: {}", sys::go_err(&e)))?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(st)) => return Err(format!("{PASTA_PATH} failed ({st}; its message is above)")),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{PASTA_PATH} didn't set up the network within 20 seconds"));
            }
            Err(e) => return Err(format!("{PASTA_PATH}: {}", sys::go_err(&e))),
        }
    }
}

/// stop_pasta: pasta ends by itself when the sandbox's first process does; this ends it if it has not (only a process
/// that is pasta), and removes its pid file.
pub fn stop_pasta(pid_file: &str) {
    if let Ok(text) = std::fs::read_to_string(pid_file) {
        if let Ok(pid) = text.trim().parse::<i32>() {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            if pid > 1 && comm.starts_with("pasta") {
                // SAFETY: a signal to the pasta this run started, checked by name just above
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
    }
    let _ = std::fs::remove_file(pid_file);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(v: &[(&str, u8)]) -> Vec<(Ipv4Addr, u8)> {
        v.iter().map(|(a, p)| (a.parse().unwrap(), *p)).collect()
    }

    #[test]
    fn entries_parse_strictly() {
        assert_eq!(
            parse_entry("Updates.Example.com:443").unwrap(),
            Entry { given: "Updates.Example.com:443".into(), host: "updates.example.com".into(), port: Some(443) }
        );
        assert_eq!(parse_entry("198.51.100.7").unwrap().port, None);
        assert_eq!(parse_entry("172.16.5.20:8080").unwrap().host, "172.16.5.20", "a local machine given by its address");
        for bad in [
            "",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:+80",
            "example.com:80:81",
            "[2001:db8::1]:443",
            "2001:db8::1",
            "*.example.com",
            "example.com/24",
            "198.51.100.0/24",
            "-bad.example",
            "a..b",
            "1.2.3",
            "127.0.0.1:11434",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "10.0.2.2",
            "10.0.2.3:53",
            "white space",
            &"a".repeat(64),
        ] {
            assert!(parse_entry(bad).is_err(), "{bad:?} must be refused");
        }
        let l = parse_list(&["a.example:443, b.example", "a.example:443", "198.51.100.7"]).unwrap();
        assert_eq!(l.iter().map(|e| e.given.as_str()).collect::<Vec<_>>(), ["a.example:443", "b.example", "198.51.100.7"]);
        let many: Vec<String> = (0..=MAX_ALLOW).map(|i| format!("h{i}.example")).collect();
        assert!(parse_list(&many).is_err());
    }

    #[test]
    fn names_resolve_to_public_addresses_only() {
        let host = nets(&[("192.0.2.0", 24)]);
        let entries = parse_list(&["good.example:443", "203.0.113.9"]).unwrap();
        let fake = |name: &str| -> std::io::Result<Vec<IpAddr>> {
            match name {
                "good.example" => {
                    Ok(vec!["198.51.100.20".parse().unwrap(), "2001:db8::20".parse().unwrap(), "198.51.100.10".parse().unwrap()])
                }
                "lan.example" => Ok(vec!["198.51.100.30".parse().unwrap(), "172.16.5.9".parse().unwrap()]),
                "mine.example" => Ok(vec!["192.0.2.77".parse().unwrap()]),
                "blocked.example" => Ok(vec!["0.0.0.0".parse().unwrap()]),
                "v6.example" => Ok(vec!["2001:db8::1".parse().unwrap()]),
                _ => Err(std::io::Error::other("no such host")),
            }
        };
        let d = resolve(&entries, &host, Some(&fake)).unwrap();
        assert_eq!(d[0].addrs, ["198.51.100.10".parse::<Ipv4Addr>().unwrap(), "198.51.100.20".parse().unwrap()]);
        assert_eq!((d[0].name.as_str(), d[0].port), ("good.example", Some(443)));
        assert_eq!((d[1].name.as_str(), d[1].addrs.len()), ("", 1));
        for (name, why) in [
            ("lan.example", "private"),
            ("mine.example", "your computer's own networks"),
            ("blocked.example", "this network"),
            ("v6.example", "no IPv4 address"),
            ("gone.example", "couldn't find the address of"),
        ] {
            let e = resolve(&parse_list(&[name]).unwrap(), &host, Some(&fake)).unwrap_err();
            assert!(e.contains(why), "{name}: {e}");
        }
        // the dry run resolves nothing
        let dry = resolve(&entries, &host, None).unwrap();
        assert!(dry[0].addrs.is_empty());
    }

    #[test]
    fn the_filter_drops_everything_but_what_the_mode_allows() {
        let host = nets(&[("192.0.2.0", 24), ("127.0.0.0", 8)]);
        let r = ruleset(NET_INTERNET, &[], &host);
        assert!(r.contains("policy drop;"), "{r}");
        let lines: Vec<&str> = r.lines().map(str::trim).collect();
        let at = |l: &str| lines.iter().position(|x| *x == l).unwrap_or_else(|| panic!("{l} missing from\n{r}"));
        // the DNS address passes before the private ranges drop it, the drops come before the accept of the rest
        assert!(at("ip daddr 10.0.2.3 udp dport 53 accept") < at("ip daddr 10.0.0.0/8 drop"));
        assert!(at("ip daddr 192.0.2.0/24 drop") < at("meta nfproto ipv4 accept"));
        for net in ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "224.0.0.0/4"] {
            assert!(at(&format!("ip daddr {net} drop")) < at("meta nfproto ipv4 accept"));
        }
        assert!(!r.contains("ip6"), "IPv6 has no accept: the policy drops it");

        let d = vec![
            Dest {
                given: "a.example:443".into(),
                name: "a.example".into(),
                addrs: vec!["198.51.100.10".parse().unwrap()],
                port: Some(443),
            },
            Dest { given: "203.0.113.9".into(), name: String::new(), addrs: vec!["203.0.113.9".parse().unwrap()], port: None },
            Dest { given: "later.example".into(), name: "later.example".into(), addrs: vec![], port: None },
        ];
        let r = ruleset(NET_ALLOW, &d, &host);
        let accepts: Vec<&str> = r.lines().map(str::trim).filter(|l| l.ends_with("accept")).collect();
        assert_eq!(
            accepts,
            [
                "oifname \"lo\" accept",
                "ip daddr 198.51.100.10 tcp dport 443 accept",
                "ip daddr 198.51.100.10 udp dport 443 accept",
                "ip daddr 203.0.113.9 accept"
            ]
        );
        assert!(r.contains("# later.example: its addresses, resolved when the run starts"));
        assert!(!r.contains("dport 53"), "no DNS in allow mode");
        assert_eq!(ruleset("none", &[], &host).lines().filter(|l| l.ends_with("accept")).count(), 1);
    }

    #[test]
    fn the_sandbox_learns_only_its_names() {
        assert_eq!(resolv_conf(NET_INTERNET), "nameserver 10.0.2.3\n");
        assert!(!resolv_conf(NET_ALLOW).contains("nameserver"));
        let d = vec![Dest {
            given: "a.example".into(),
            name: "a.example".into(),
            addrs: vec!["198.51.100.10".parse().unwrap(), "198.51.100.11".parse().unwrap()],
            port: None,
        }];
        assert_eq!(hosts(&d), "127.0.0.1\tlocalhost\n::1\tlocalhost\n198.51.100.10\ta.example\n198.51.100.11\ta.example\n");
    }

    #[test]
    fn pasta_forwards_no_port_and_maps_nothing_to_the_host() {
        let a = pasta_args(NET_INTERNET, "4321", "/state/.pasta-4321.pid");
        let s = a.join(" ");
        for need in [
            "--config-net",
            "--ipv4-only",
            "--no-map-gw",
            "--map-guest-addr none",
            "--tcp-ports none",
            "--udp-ports none",
            "--tcp-ns none",
            "--udp-ns none",
            "--ns-ifname eth0",
            "--address 10.0.2.15 --netmask 24 --gateway 10.0.2.2",
            "--dns-forward 10.0.2.3",
            "--pid /state/.pasta-4321.pid",
        ] {
            assert!(s.contains(need), "{need} missing: {s}");
        }
        assert_eq!(a.last().map(String::as_str), Some("4321"));
        assert!(!pasta_args(NET_ALLOW, "1", "p").iter().any(|x| x == "--dns-forward"), "no DNS in allow mode");
    }

    #[test]
    fn the_mode_comes_from_the_profile_or_one_flag() {
        use super::super::profile::parse_profile;
        use super::super::{merge, Flags, NET_NONE};
        let m = |p: Option<&str>, f: Flags| {
            let p = p.map(|t| parse_profile(t.as_bytes()).unwrap());
            merge("x", p.as_ref(), &f, "/", "/home/x")
        };
        let allow = |v: &[&str]| Flags { allow: v.iter().map(|s| s.to_string()).collect(), ..Flags::default() };
        assert_eq!(m(None, Flags::default()).unwrap().network, NET_NONE, "no network unless asked for");
        assert_eq!(m(Some(r#"{"network":"internet"}"#), Flags::default()).unwrap().network, NET_INTERNET);
        // --allow adds to a profile's allowlist, replaces another mode
        let o = m(Some(r#"{"network":"allow","allow":["a.example:443"]}"#), allow(&["198.51.100.7,a.example:443"])).unwrap();
        assert_eq!((o.network.as_str(), o.allow.as_slice()), (NET_ALLOW, &["a.example:443".to_string(), "198.51.100.7".into()][..]));
        let o = m(Some(r#"{"network":"internet"}"#), allow(&["198.51.100.7"])).unwrap();
        assert_eq!((o.network.as_str(), o.allow.as_slice()), (NET_ALLOW, &["198.51.100.7".to_string()][..]));
        let o = m(Some(r#"{"network":"allow","allow":["a.example"]}"#), Flags { internet: true, ..Flags::default() }).unwrap();
        assert!(o.network == NET_INTERNET && o.allow.is_empty());
        // one network option at most; bad entries refused on the command line too
        assert!(m(None, Flags { internet: true, network: true, ..Flags::default() }).is_err());
        assert!(m(None, Flags { internet: true, ..allow(&["a.example"]) }).is_err());
        for bad in ["127.0.0.1", ",", "a.example:0"] {
            assert!(m(None, allow(&[bad])).is_err(), "{bad}");
        }
        for bad in [
            r#"{"allow":["a.example"]}"#,
            r#"{"network":"internet","allow":["a.example"]}"#,
            r#"{"network":"allow"}"#,
            r#"{"network":"allow","allow":[]}"#,
            r#"{"network":"allow","allow":["*.example"]}"#,
            r#"{"network":"lan"}"#,
        ] {
            assert!(parse_profile(bad.as_bytes()).is_err(), "{bad} must be refused");
        }
        let p = parse_profile(br#"{"network":"allow","allow":["a.example:443","198.51.100.7"]}"#).unwrap();
        assert_eq!(p.allow.as_deref().map(<[String]>::len), Some(2));
    }

    #[test]
    fn this_computers_networks_are_read() {
        let n = host_networks().unwrap();
        assert!(n.iter().all(|&(net, p)| p <= 32 && in_net(net, net, p)));
    }
}
