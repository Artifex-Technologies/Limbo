//! LIM-57: a sample run's network traffic kept as a pcap file Wireshark opens (docs/SAMPLES.md "Its traffic as a file").
//! `limbo serve` listens on the guest's own bridge from before the guest starts until it is gone and writes what passes
//! there, both ways, as it is: nothing is taken apart on the host, and listening gives the guest no way out. Limbo's own
//! ssh connection into the guest is left out by a filter in the kernel (it carries the sample and would fill the file).
//!
//! What the file holds was chosen by the guest: untrusted, for a person to open in Wireshark, never read by Limbo again.
//! A file ends at [`LIMIT`] bytes and says so; the newest [`KEEP`] files stay, root's only, in `captures/` of the state
//! folder.

use crate::events::{self, Emitter};
use crate::gojson::Obj;
use crate::manifest::Manifest;
use crate::{detail, sys, virt, Detail};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest file, headers included.
pub const LIMIT: u64 = 64 << 20;
/// How many files stay.
pub const KEEP: usize = 16;
/// The longest part of one packet that is kept (Wireshark's own limit for Ethernet; the kernel hands over packets joined
/// to at most 64 KiB, so nothing real is cut).
const SNAP: usize = 262_144;
/// pcap's link type for Ethernet frames.
const ETHERNET: u32 = 1;
const PCAP_HEADER: usize = 24;
const RECORD_HEADER: usize = 16;
/// Packets that wait in the kernel while the disk is slow.
const QUEUE: libc::c_int = 8 << 20;

/// pcap's global header: little-endian, microseconds, Ethernet.
pub fn header() -> [u8; PCAP_HEADER] {
    let mut h = [0u8; PCAP_HEADER];
    h[0..4].copy_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    h[4..6].copy_from_slice(&2u16.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    h[16..20].copy_from_slice(&(SNAP as u32).to_le_bytes());
    h[20..24].copy_from_slice(&ETHERNET.to_le_bytes());
    h
}

/// One record's header: when (seconds, microseconds), how much of the packet is here, how long it was.
fn record_header(at: (i64, i64), here: usize, whole: usize) -> [u8; RECORD_HEADER] {
    let mut r = [0u8; RECORD_HEADER];
    for (i, v) in [at.0 as u32, at.1 as u32, here as u32, whole as u32].into_iter().enumerate() {
        r[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    r
}

/// The kernel's filter: everything but TCP between the gateway's address and port 22 of the guest's, which is Limbo's own
/// ssh connection. A guest's own connection to port 22 of the gateway is another, and is kept.
fn without_ssh(gateway: [u8; 4], guest: [u8; 4]) -> [libc::sock_filter; 20] {
    const HALF: u16 = 0x28;
    const BYTE: u16 = 0x30;
    const WORD: u16 = 0x20;
    const X_IS_IP_HEADER: u16 = 0xb1;
    const HALF_AFTER_X: u16 = 0x48;
    const EQUAL: u16 = 0x15;
    const ANY_BIT: u16 = 0x45;
    const JUMP: u16 = 0x05;
    const RETURN: u16 = 0x06;
    let (gw, vm) = (u32::from_be_bytes(gateway), u32::from_be_bytes(guest));
    let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    [
        op(HALF, 0, 0, 12), // 0: IPv4, or kept
        op(EQUAL, 0, 17, 0x0800),
        op(BYTE, 0, 0, 23), // 2: TCP, or kept
        op(EQUAL, 0, 15, 6),
        op(HALF, 0, 0, 20), // 4: a later fragment has no ports: kept
        op(ANY_BIT, 13, 0, 0x1fff),
        op(X_IS_IP_HEADER, 0, 0, 14),
        op(WORD, 0, 0, 26), // 7: who sent it
        op(EQUAL, 0, 4, gw),
        op(WORD, 0, 0, 30), // 9: the gateway, to the guest: the port it goes to
        op(EQUAL, 0, 8, vm),
        op(HALF_AFTER_X, 0, 0, 16),
        op(JUMP, 0, 0, 4),
        op(EQUAL, 0, 5, vm), // 13: the guest, to the gateway: the port it comes from
        op(WORD, 0, 0, 30),
        op(EQUAL, 0, 3, gw),
        op(HALF_AFTER_X, 0, 0, 14),
        op(EQUAL, 0, 1, 22), // 17
        op(RETURN, 0, 0, 0),
        op(RETURN, 0, 0, SNAP as u32), // 19: kept
    ]
}

fn option<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, v: &T) -> io::Result<()> {
    // SAFETY: v is a live value of the size given
    let r = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (v as *const T).cast(), std::mem::size_of::<T>() as libc::socklen_t) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn filtered(fd: &OwnedFd, gateway: [u8; 4], guest: [u8; 4]) -> io::Result<()> {
    let mut f = without_ssh(gateway, guest);
    // (the kernel copies the program during the call)
    option(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &libc::sock_fprog { len: f.len() as u16, filter: f.as_mut_ptr() })
}

/// A socket that is handed every packet of the bridge, both ways. It takes none before the filter is on.
fn listen(bridge: &str, gateway: [u8; 4], guest: [u8; 4]) -> io::Result<OwnedFd> {
    let name = std::ffi::CString::new(bridge)?;
    // SAFETY: a valid C string
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain system call; protocol 0 hands over nothing until bind names one
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor of our own, just made
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    filtered(&fd, gateway, guest)?;
    // (root may go past the computer's limit; elsewhere the queue is what the limit allows)
    if option(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &QUEUE).is_err() {
        let _ = option(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &QUEUE);
    }
    // SAFETY: all-zero is a valid value of both plain structs
    let (mut all, mut at): (libc::packet_mreq, libc::sockaddr_ll) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    // frames for a hardware address nobody has are the guest's too
    all.mr_ifindex = index as libc::c_int;
    all.mr_type = libc::PACKET_MR_PROMISC as u16;
    option(&fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &all)?;
    at.sll_family = libc::AF_PACKET as u16;
    at.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    at.sll_ifindex = index as libc::c_int;
    // SAFETY: at is a live sockaddr_ll of the size given
    if unsafe { libc::bind(fd.as_raw_fd(), (&raw const at).cast(), std::mem::size_of_val(&at) as libc::socklen_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// The next packet that waits: how long it was, how much of it is in `buf`, and when the kernel saw it.
fn next(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<(usize, usize, (i64, i64))> {
    let mut control = [0u64; 16];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: all-zero is a valid msghdr; its pointers are to live values that outlast the calls, and the control
    // messages are read as the CMSG macros say, only as far as the kernel filled them
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = libc::recvmsg(fd.as_raw_fd(), &mut m, libc::MSG_DONTWAIT | libc::MSG_TRUNC);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut at = None;
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_TIMESTAMPNS {
                let t: libc::timespec = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast());
                at = Some((t.tv_sec, t.tv_nsec / 1000));
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
        let whole = n as usize;
        let at = at.unwrap_or_else(|| {
            let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            (d.as_secs() as i64, d.subsec_micros() as i64)
        });
        Ok((whole, whole.min(buf.len()), at))
    }
}

/// Packets the kernel had no room to queue.
fn dropped(fd: &OwnedFd) -> u64 {
    let mut s = libc::tpacket_stats { tp_packets: 0, tp_drops: 0 };
    let mut n = std::mem::size_of_val(&s) as libc::socklen_t;
    // SAFETY: s is a live value of the size given
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_STATISTICS, (&raw mut s).cast(), &mut n) };
    if r == 0 {
        u64::from(s.tp_drops)
    } else {
        0
    }
}

/// The file being written: its hash and size are those of what was handed to the disk.
struct Pcap {
    out: io::BufWriter<std::fs::File>,
    hash: Sha256,
    bytes: u64,
}

impl Pcap {
    fn put(&mut self, b: &[u8]) -> io::Result<()> {
        self.out.write_all(b)?;
        self.hash.update(b);
        self.bytes += b.len() as u64;
        Ok(())
    }
}

/// Why a file ends where it ends.
const WITH_THE_RUN: &str = "run_end";
const AT_THE_LIMIT: &str = "limit";
const ON_AN_ERROR: &str = "error";

/// Reads until the run ends, the file is full or it cannot be written; then what `capture.stop` and the run's result say.
fn record(fd: OwnedFd, stop: OwnedFd, mut w: Pcap, file: &str, limit: u64, ev: &dyn Emitter, guest: &str) -> Detail {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut buf = vec![0u8; SNAP];
    let mut packets = 0u64;
    let mut over = false;
    let ended = loop {
        match next(&fd, &mut buf) {
            Ok((whole, here, at)) => {
                if w.bytes + (RECORD_HEADER + here) as u64 > limit {
                    let _ = ev.emit(events::CAPTURE_CAPPED, guest, detail([("limit", &limit.to_string())]));
                    break AT_THE_LIMIT.to_string();
                }
                if let Err(e) = w.put(&record_header(at, here, whole)).and_then(|()| w.put(&buf[..here])) {
                    break format!("{ON_AN_ERROR}: {}", sys::go_err(&e));
                }
                packets += 1;
            }
            // (what waited when the guest was gone is in the file now)
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && over => break WITH_THE_RUN.into(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut fds = [PollFd::new(&fd, PollFlags::IN), PollFd::new(&stop, PollFlags::IN)];
                match poll(&mut fds, None) {
                    Ok(_) | Err(rustix::io::Errno::INTR) => over = !fds[1].revents().is_empty(),
                    Err(e) => break format!("{ON_AN_ERROR}: {}", sys::go_err(&e.into())),
                }
            }
            // the bridge went with the guest's network: said once, and what waited is still handed over
            Err(e) if e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(libc::ENETDOWN) => {}
            Err(e) => break format!("{ON_AN_ERROR}: {}", sys::go_err(&e)),
        }
    };
    let lost = dropped(&fd);
    drop(fd);
    let saved = w.out.flush().and_then(|()| w.out.get_ref().sync_all());
    let ended = match saved {
        Err(e) if !ended.starts_with(ON_AN_ERROR) => format!("{ON_AN_ERROR}: {}", sys::go_err(&e)),
        _ => ended,
    };
    detail([
        ("file", file),
        ("sha256", &sys::hex(&w.hash.finalize())),
        ("bytes", &w.bytes.to_string()),
        ("packets", &packets.to_string()),
        ("dropped", &lost.to_string()),
        ("ended", &ended),
    ])
}

struct Running {
    stop: OwnedFd,
    thread: std::thread::JoinHandle<Detail>,
}

/// Opens the socket for a guest: its bridge, the gateway's address and the guest's.
pub type Open = Box<dyn Fn(&str, [u8; 4], [u8; 4]) -> io::Result<OwnedFd> + Send + Sync>;

/// The recordings of sample runs, in `limbo serve`.
pub struct Service {
    pub events: Arc<dyn Emitter>,
    pub dir: String,
    pub limit: u64,
    pub open: Open,
    wanted: Mutex<HashSet<String>>,
    running: Mutex<HashMap<String, Running>>,
}

fn name_of(guest: &str) -> String {
    format!("{guest}.pcap")
}

impl Service {
    pub fn new(events: Arc<dyn Emitter>, state_dir: &str) -> Service {
        Service {
            events,
            dir: sys::join(&[state_dir, "captures"]),
            limit: LIMIT,
            open: Box::new(listen),
            wanted: Mutex::default(),
            running: Mutex::default(),
        }
    }

    /// The files here that belong to runs, with this ending; the oldest first.
    fn files(&self, ending: &str) -> Vec<String> {
        let mut v: Vec<(SystemTime, String)> = sys::read_dir_sorted(&self.dir)
            .unwrap_or_default()
            .into_iter()
            .filter(|(n, t)| t.is_file() && n.strip_suffix(ending).is_some_and(crate::runs::run_id_ok))
            .filter_map(|(n, _)| {
                let p = sys::join(&[&self.dir, &n]);
                let t = std::fs::symlink_metadata(&p).and_then(|m| m.modified()).ok()?;
                Some((t, p))
            })
            .collect();
        v.sort();
        v.into_iter().map(|(_, p)| p).collect()
    }

    fn remove(&self, files: &[String], why: &str) {
        for f in files {
            // (one whose removal cannot be written down stays)
            if self.events.emit(events::CAPTURE_REMOVE, "", detail([("file", f), ("reason", why)])).is_ok() {
                let _ = std::fs::remove_file(f);
            }
        }
    }

    /// At the daemon's start: a file that the last one had not finished has no hash in the log, so it is no evidence.
    pub fn tidy(&self) {
        self.remove(&self.files(".pcap.part"), "unfinished");
    }

    /// The run of this name is to be recorded when its guest starts.
    pub fn want(&self, guest: &str) {
        self.wanted.lock().unwrap_or_else(|e| e.into_inner()).insert(guest.to_string());
    }

    /// Between the guest's network and the guest itself: starts the recording that was asked for, if one was.
    pub fn begin(&self, m: &Manifest) -> Result<(), String> {
        if !self.wanted.lock().unwrap_or_else(|e| e.into_inner()).remove(&m.name) {
            return Ok(());
        }
        let e = |what: &str, e: io::Error| format!("couldn't record the guest's traffic: {what}: {}", sys::go_err(&e));
        sys::mkdir_all(&self.dir, 0o700).map_err(|x| e("the folder for recordings", x))?;
        let old = self.files(".pcap");
        self.remove(&old[..old.len().saturating_sub(KEEP - 1)], "newer ones");
        let a = virt::addr(m);
        let bridge = virt::bridge_name(m);
        let fd = (self.open)(&bridge, a.gateway, a.guest).map_err(|x| e(&format!("listening on {bridge}"), x))?;
        option(&fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &1i32).map_err(|x| e("the packets' times", x))?;
        let stop = rustix::event::eventfd(0, rustix::event::EventfdFlags::CLOEXEC).map_err(|x| e("eventfd", x.into()))?;
        let theirs = stop.try_clone().map_err(|x| e("eventfd", x))?;
        let file = sys::join(&[&self.dir, &name_of(&m.name)]);
        self.events
            .emit(events::CAPTURE_START, &m.name, detail([("file", &file), ("limit", &self.limit.to_string())]))
            .map_err(|x| sys::go_err(&x))?;
        let part = format!("{file}.part");
        let f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part).map_err(|x| e(&part, x))?;
        let mut w = Pcap { out: io::BufWriter::with_capacity(64 << 10, f), hash: Sha256::new(), bytes: 0 };
        w.put(&header()).map_err(|x| e(&part, x))?;
        let (ev, guest, limit) = (self.events.clone(), m.name.clone(), self.limit);
        let thread = std::thread::Builder::new()
            .name("netcap".into())
            .stack_size(128 << 10)
            .spawn(move || {
                let mut d = record(fd, theirs, w, &file, limit, &*ev, &guest);
                if let Err(e) = std::fs::rename(&part, &file) {
                    d.insert("ended".into(), format!("{ON_AN_ERROR}: {}", sys::go_err(&e)));
                }
                let _ = ev.emit(events::CAPTURE_STOP, &guest, d.clone());
                d
            })
            .map_err(|x| e("its thread", x))?;
        self.running.lock().unwrap_or_else(|e| e.into_inner()).insert(m.name.clone(), Running { stop, thread });
        Ok(())
    }

    /// Ends the guest's recording, if it has one, and says what was kept, as the run's result shows it.
    pub fn take(&self, guest: &str) -> Option<String> {
        self.wanted.lock().unwrap_or_else(|e| e.into_inner()).remove(guest);
        let r = self.running.lock().unwrap_or_else(|e| e.into_inner()).remove(guest)?;
        let _ = rustix::io::write(&r.stop, &1u64.to_ne_bytes());
        r.thread.join().ok().map(|d| json(&d))
    }
}

fn json(d: &Detail) -> String {
    d.iter().fold(Obj::new(), |o, (k, v)| o.str(k, v)).end()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    const GW: [u8; 4] = [10, 213, 7, 1];
    const VM: [u8; 4] = [10, 213, 7, 2];

    /// An Ethernet frame with an IPv4 packet; `options` bytes of IP options before the ports.
    fn frame(from: [u8; 4], to: [u8; 4], proto: u8, ports: (u16, u16), options: usize, fragment: u16) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend([0x08, 0x00, 0x40 | (5 + options / 4) as u8, 0, 0, 0, 0, 0]);
        f.extend(fragment.to_be_bytes());
        f.extend([64, proto, 0, 0]);
        f.extend(from);
        f.extend(to);
        f.extend(vec![1u8; options]);
        f.extend(ports.0.to_be_bytes());
        f.extend(ports.1.to_be_bytes());
        f.extend([0; 16]);
        f
    }

    /// The program is run by the kernel, on a socket pair instead of a bridge.
    #[test]
    fn only_limbos_own_ssh_is_left_out() {
        let (a, b) = UnixDatagram::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let b = OwnedFd::from(b);
        filtered(&b, GW, VM).unwrap();
        let mut buf = vec![0u8; 2048];
        let mut kept = |f: &[u8]| {
            a.send(f).unwrap();
            match next(&b, &mut buf) {
                Ok((n, _, _)) => n == f.len(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
                Err(e) => panic!("{e}"),
            }
        };
        for options in [0, 8, 40] {
            assert!(!kept(&frame(GW, VM, 6, (40000, 22), options, 0)), "Limbo to the guest's sshd");
            assert!(!kept(&frame(VM, GW, 6, (22, 40000), options, 0)), "and its answers");
        }
        assert!(kept(&frame(VM, GW, 6, (40000, 22), 0, 0)), "the guest tries the host's port 22");
        assert!(kept(&frame(GW, VM, 6, (22, 40000), 0, 0)), "and is answered");
        assert!(kept(&frame(VM, [198, 51, 100, 7], 6, (22, 443), 0, 0)), "from port 22 to somewhere else");
        assert!(kept(&frame([198, 51, 100, 7], VM, 6, (443, 22), 0, 0)));
        assert!(kept(&frame(VM, GW, 17, (22, 53), 0, 0)), "UDP");
        assert!(kept(&frame(VM, GW, 6, (22, 40000), 0, 5)), "a later fragment");
        let mut v6 = frame(VM, GW, 6, (22, 40000), 0, 0);
        v6[12..14].copy_from_slice(&[0x86, 0xdd]);
        assert!(kept(&v6));
    }

    #[test]
    fn a_pcap_header_is_the_formats() {
        let h = header();
        assert_eq!(h[..8], [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        assert_eq!(h[16..], [0, 0, 4, 0, 1, 0, 0, 0]);
        assert_eq!(record_header((1, 2), 3, 4), [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
    }
}
