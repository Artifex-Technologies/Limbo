//! Guests' nftables tables that nobody but Limbo takes away (LIM-77, docs/HOST-FIREWALL.md "Limbo's own tables").
//!
//! `nft flush ruleset`, with which many a nftables.conf begins, removes every table of the computer, and a guest without its table
//! reaches the computer and the network at home. A table with an owner is left alone: the kernel lets nobody else change or remove it
//! while the netlink socket that took it is open. So `limbo serve` has a socket open for the table of each guest. When that is closed,
//! also because the service has crashed, the table stays (`flags persist`) and belongs to nobody, until the service takes it again.
//!
//! `nft` is a program of its own and so never the owner: to change a table, Limbo closes its socket, runs nft, and takes the table
//! again ([`Keeper::changing`]). `limbo down` in a terminal asks the service to let go first.
//!
//! A kernel or an nft that knows no `persist` leaves the tables as they always were. There, and for the moment that a table has no
//! owner, the service hears from the kernel that a guest's table is gone, and loads it again as it was.

use crate::engine::{self, Ctx, Engine};
use crate::flows::{align4, ne16, ne32};
use crate::manifest::Manifest;
use crate::{detail, events, policy, sys, virt};
use rustix::event::{eventfd, EventfdFlags};
use rustix::net::{netlink, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long the table of a guest stays without an owner for whoever asked for that, when nothing is heard of a change.
const LET_GO: Duration = Duration::from_secs(10);
/// When a table that could not be seen to is looked at again: someone else is starting or stopping the guest, or something failed.
const SOON: Duration = Duration::from_secs(1);
const LATER: Duration = Duration::from_secs(5);

/// How long the service has to answer whoever wants a table: a stop has ended the guest by then, and waits for no service that hangs.
const ASKED: Duration = Duration::from_secs(5);

/// This computer's kernel or nft has no tables that last.
static PLAIN: AtomicBool = AtomicBool::new(false);

pub fn plain() -> bool {
    PLAIN.load(Ordering::Relaxed)
}
pub fn set_plain() {
    PLAIN.store(true, Ordering::Relaxed);
}

/// nft failed because the table has another owner (or because it may change none at all).
pub fn has_owner(e: &str) -> bool {
    e.contains("Operation not permitted")
}

/// nft failed because it, or the kernel, does not know `persist` (Linux 6.9) or `destroy` (6.3): by its own message, and where that can
/// mean anything, by the line of the script that it shows below.
pub fn not_known(e: &str) -> bool {
    let mut lines = e.lines().peekable();
    while let Some(line) = lines.next() {
        let Some((_, said)) = line.split_once("Error: ") else { continue };
        let ours = lines.peek().is_some_and(|l| l.starts_with("destroy table ") || l.contains("flags persist;"));
        if ["unknown table option", "Operation not supported"].iter().any(|w| said.contains(w))
            || (ours && ["syntax error", "Invalid argument"].iter().any(|w| said.contains(w)))
        {
            return true;
        }
    }
    false
}

/// The socket of the service that this computer's guests belong to: that of `limbo serve --run-dir DIR` with LIMBO_RUN_DIR=DIR.
pub fn service() -> String {
    match std::env::var("LIMBO_RUN_DIR") {
        Ok(d) if !d.is_empty() => sys::join(&[&d, "admin.sock"]),
        _ => crate::cli::commands::ADMIN_SOCK.into(),
    }
}

/// Asks the service on `socket` to let go of the guest's table. An error says what to do about a service that does not.
pub fn ask_to_let_go(socket: &str, guest: &str) -> Result<(), String> {
    let path = format!("/v1/guests/{guest}/table/let-go");
    let why = match crate::cli::client::asked(socket, "POST", &path, ASKED) {
        Ok(200) => return Ok(()),
        Ok(code) => format!("it answered {code}"),
        Err(e) => e,
    };
    Err(format!(
        "Limbo's service keeps the guest's firewall table and didn't let go of it ({why}). Restarting the service fixes that (sudo \
        systemctl restart limbo)"
    ))
}

/// What came of taking a table.
pub enum Took {
    /// It is ours for as long as this socket is open.
    Ours(OwnedFd),
    Gone,
    /// It does not last: an older Limbo loaded it, or this kernel has no such tables.
    Plain,
}

/// The kernel, or a test's stand-in.
pub trait Kernel: Send + Sync {
    fn take(&self, table: &str) -> io::Result<Took>;
}

#[derive(Default)]
struct Table {
    ours: Option<OwnedFd>,
    /// let go of until then
    until: Option<Instant>,
    /// when the keeper loaded it with the rules of a hold
    held: Option<Instant>,
}

pub struct Keeper {
    kernel: Box<dyn Kernel>,
    tables: Mutex<HashMap<String, Arc<Mutex<Table>>>>,
    /// guests whose table could not be loaded, and what is to be done with their links for that
    links: Mutex<HashMap<String, Link>>,
    /// wakes the watcher when a table has no owner and nobody else says so
    wake: Option<OwnedFd>,
    /// the last failure told of each table, which comes again every few seconds
    told: Mutex<HashMap<String, String>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Link {
    /// it has its table again: Limbo took the link down, and so puts it up
    Up,
    /// its table could not be loaded; whether there is an event about the link
    Down { told: bool },
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

enum Seen {
    Ours,
    LetGo(Duration),
    Gone,
    Plain,
    Failed(io::Error),
}

impl Seen {
    /// The table is not there, or not as it should be.
    fn missing(&self) -> bool {
        matches!(self, Seen::Gone) || (matches!(self, Seen::Plain) && !plain())
    }
}

impl Keeper {
    pub fn new(kernel: Box<dyn Kernel>) -> Keeper {
        let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).ok();
        Keeper { kernel, tables: Mutex::default(), links: Mutex::default(), wake, told: Mutex::default() }
    }

    fn table(&self, name: &str) -> Arc<Mutex<Table>> {
        locked(&self.tables).entry(name.into()).or_default().clone()
    }

    fn tell(&self, table: &str, failure: String) {
        let mut told = locked(&self.told);
        if told.get(table) != Some(&failure) {
            eprintln!("limbo serve: {failure}");
            told.insert(table.into(), failure);
        }
    }

    fn wake(&self) {
        if let Some(fd) = &self.wake {
            let _ = rustix::io::write(fd, &1u64.to_ne_bytes());
        }
    }

    /// Runs what changes the table, which has no owner meanwhile, and takes what there is then. One at a time for each table.
    pub fn changing<T>(&self, name: &str, f: impl FnOnce() -> T) -> T {
        self.change(name, |held| {
            *held = None;
            f()
        })
    }

    fn change<T>(&self, name: &str, f: impl FnOnce(&mut Option<Instant>) -> T) -> T {
        let t = self.table(name);
        let mut t = locked(&t);
        let mut held = t.held;
        *t = Table::default();
        let r = f(&mut held);
        t.held = held;
        match self.kernel.take(name) {
            Ok(Took::Ours(fd)) => t.ours = Some(fd),
            Ok(_) => {}
            Err(_) => self.wake(),
        }
        r
    }

    /// For another process of Limbo, which changes the table now. False for a table that is not one of this service's.
    pub fn let_go(&self, name: &str) -> bool {
        let Some(t) = locked(&self.tables).get(name).cloned() else { return false };
        *locked(&t) = Table { until: Some(Instant::now() + LET_GO), ..Table::default() };
        self.wake();
        true
    }

    fn see(&self, name: &str) -> Seen {
        let t = self.table(name);
        let mut t = locked(&t);
        if t.ours.is_some() {
            return Seen::Ours;
        }
        if let Some(left) = t.until.and_then(|u| u.checked_duration_since(Instant::now())) {
            return Seen::LetGo(left);
        }
        t.until = None;
        match self.kernel.take(name) {
            Ok(Took::Ours(fd)) => {
                t.ours = Some(fd);
                Seen::Ours
            }
            Ok(Took::Gone) => Seen::Gone,
            Ok(Took::Plain) => Seen::Plain,
            Err(e) => Seen::Failed(e),
        }
    }

    /// Sees to every guest: first the tables of all, which needs no libvirt, and then the links of those that lost theirs. When to look
    /// again, if something is left to do.
    pub fn look(&self, eng: &Engine) -> Option<Duration> {
        [self.look_at_tables(eng), self.see_to_links(eng)].into_iter().flatten().min()
    }

    /// Takes the table of every guest, or loads it again.
    pub fn look_at_tables(&self, eng: &Engine) -> Option<Duration> {
        let guests = guests(&eng.state_dir);
        let names: HashSet<String> = guests.iter().map(policy::table_name).collect();
        // (one that is being changed has a second holder, or is not free)
        locked(&self.tables)
            .retain(|n, t| names.contains(n) || Arc::strong_count(t) > 1 || t.try_lock().map_or(true, |t| t.ours.is_some()));
        locked(&self.told).retain(|n, _| names.contains(n));
        locked(&self.links).retain(|g, _| guests.iter().any(|m| m.name == *g));
        guests.iter().filter_map(|m| self.see_to(eng, m)).min()
    }

    fn see_to(&self, eng: &Engine, m: &Manifest) -> Option<Duration> {
        let name = policy::table_name(m);
        match self.see(&name) {
            Seen::LetGo(left) => return Some(left),
            Seen::Failed(e) => {
                self.tell(&name, format!("couldn't look at the firewall table {name}: {}", sys::go_err(&e)));
                return Some(LATER);
            }
            seen if !seen.missing() && !self.let_out(eng, m) => return self.there(m),
            _ => {}
        }
        // whoever starts or stops the guest now sees to its table; after that, all of it is looked at anew
        let Some(_changing) = eng.changing_now(&m.name) else { return Some(SOON) };
        if !std::path::Path::new(&engine::manifest_path(&eng.state_dir, &m.name)).exists() {
            return None;
        }
        let gone = match self.see(&name) {
            Seen::Gone => true,
            Seen::Plain if !plain() => false,
            Seen::Ours | Seen::Plain if self.let_out(eng, m) => false,
            Seen::Ours | Seen::Plain => return self.there(m),
            Seen::LetGo(_) | Seen::Failed(_) => return Some(SOON),
        };
        if !runs(m) {
            locked(&self.links).remove(&m.name);
            return None;
        }
        self.load_again(eng, m, gone)
    }

    /// The guest's table was loaded with the rules of a hold that is over: its verdict was written down only after that.
    fn let_out(&self, eng: &Engine, m: &Manifest) -> bool {
        locked(&self.table(&policy::table_name(m))).held.is_some() && !held(eng, m)
    }

    /// The guest has its table. For a while after a hold's rules were loaded it wants to be looked at again.
    fn there(&self, m: &Manifest) -> Option<Duration> {
        let name = policy::table_name(m);
        locked(&self.told).remove(&name);
        if let Some(link) = locked(&self.links).get_mut(&m.name) {
            *link = Link::Up;
        }
        let loaded = locked(&self.table(&name)).held;
        loaded.is_some_and(|at| at.elapsed() < LET_GO).then_some(SOON)
    }

    /// Loads the table of a guest that runs: the one of its hold, if it is held. Without one, the guest gets no network at all.
    fn load_again(&self, eng: &Engine, m: &Manifest, mut gone: bool) -> Option<Duration> {
        let table = policy::table_name(m);
        let load = |shut: bool| -> Result<(), String> {
            let m = engine::load_guest(&eng.state_dir, &m.name)?;
            let rules = if shut { policy::nft_restrict(&m) } else { policy::nft_release(&m) }?;
            self.change(&table, |held| {
                eng.run_table(&Ctx::background(), &m, &rules).map_err(|e| e.text)?;
                *held = shut.then(Instant::now);
                Ok(())
            })
        };
        // (whoever holds it or lets it out writes that down at another moment than it changes the table)
        let mut shut = held(eng, m);
        let mut loaded = load(shut);
        while loaded.is_ok() && held(eng, m) != shut {
            shut = !shut;
            loaded = load(shut);
            // (the rules that are there now are not the right ones)
            gone |= loaded.is_err() && shut;
        }
        let rules = if shut { "hold" } else { "manifest" };
        match loaded {
            Ok(()) if !gone => {
                if matches!(self.see(&table), Seen::Plain) {
                    set_plain();
                }
                eprintln!("limbo serve: {table} was loaded again");
            }
            Ok(()) => {
                eprintln!("limbo serve: someone took {table} away, and it is loaded again (docs/HOST-FIREWALL.md)");
                let _ =
                    eng.events.emit(events::POLICY_RESTORE, &m.name, detail([("table", &table), ("rules", rules), ("result", "loaded")]));
            }
            // (the old table is still there)
            Err(e) if !gone => {
                let why = crate::wine::record::clean(e.as_bytes(), 300);
                self.tell(&table, format!("{table} exists, but couldn't be loaded again: {why}"));
                return Some(LATER);
            }
            Err(e) => {
                let mut links = locked(&self.links);
                if !matches!(links.get(&m.name), Some(Link::Down { .. })) {
                    links.insert(m.name.clone(), Link::Down { told: false });
                    drop(links);
                    let why = crate::wine::record::clean(e.as_bytes(), 300);
                    eprintln!("limbo serve: someone took {table} away, and it cannot be loaded, so {} loses its network: {why}", m.name);
                    let said = detail([("table", &table), ("rules", rules), ("result", "failed"), ("reason", &why)]);
                    let _ = eng.events.emit(events::POLICY_RESTORE, &m.name, said);
                }
                return Some(LATER);
            }
        }
        self.there(m)
    }

    /// Takes down the link of each guest that has no table, and puts it up again when it has. libvirt does that, for all at the same time,
    /// as it can be busy with one of them, and when it does not answer, the tables are looked at again first.
    fn see_to_links(&self, eng: &Engine) -> Option<Duration> {
        let ctx = Ctx::background().with_timeout(LATER);
        let links: Vec<(String, Link)> = locked(&self.links).iter().map(|(g, l)| (g.clone(), *l)).collect();
        std::thread::scope(|s| {
            for (guest, link) in links {
                let ctx = &ctx;
                s.spawn(move || self.see_to_link(eng, ctx, &Manifest { name: guest, ..Manifest::default() }, link));
            }
        });
        (!locked(&self.links).is_empty()).then_some(LATER)
    }

    fn see_to_link(&self, eng: &Engine, ctx: &Ctx, m: &Manifest, link: Link) {
        match link {
            Link::Up => {
                let settled = eng.link_again(ctx, m);
                let mut links = locked(&self.links);
                if settled && links.get(&m.name) == Some(&Link::Up) {
                    links.remove(&m.name);
                }
            }
            // (also when it was taken down before: someone may have put it up)
            Link::Down { told: true } => drop(eng.set_link_down(ctx, m)),
            Link::Down { told: false } => {
                let _ = eng.link_down(ctx, m);
                if let Some(Link::Down { told }) = locked(&self.links).get_mut(&m.name) {
                    *told = true;
                }
            }
        }
    }

    /// Looks whenever the kernel says that a guest's table came or went, or [`Self::wake`] is called. Never returns.
    pub fn watch(&self, eng: &Engine, notices: &OwnedFd) {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        let mut buf = vec![0u8; 1 << 16];
        let mut again = self.look(eng);
        let mut at = Instant::now();
        loop {
            let left = again.map(|d| d.saturating_sub(at.elapsed()));
            let wait = left.map(|d| Timespec { tv_sec: d.as_secs() as i64, tv_nsec: i64::from(d.subsec_nanos()) });
            let mut fds = vec![PollFd::new(notices, PollFlags::IN)];
            fds.extend(self.wake.as_ref().map(|w| PollFd::new(w, PollFlags::IN)));
            let _ = poll(&mut fds, wait.as_ref());
            let mut look = again.is_some_and(|d| at.elapsed() >= d);
            look |= self.wake.as_ref().is_some_and(|w| rustix::io::read(w, &mut [0u8; 8]).is_ok());
            loop {
                match rustix::net::recv(notices, &mut buf[..], RecvFlags::DONTWAIT) {
                    Ok((n, _)) => {
                        for (t, gone) in tables_in(&buf[..n.min(buf.len())]) {
                            if gone {
                                // whoever asked for it has removed it, or replaced it
                                locked(&self.table(&t)).until = None;
                            }
                            look = true;
                        }
                    }
                    Err(rustix::io::Errno::INTR) => {}
                    // the kernel had more to say than we were quick to read
                    Err(rustix::io::Errno::NOBUFS) => look = true,
                    Err(_) => break,
                }
            }
            if look {
                again = self.look(eng);
                at = Instant::now();
            }
        }
    }
}

/// The guest runs: its network device is there. (libvirt is not asked: guests go on while it is stopped or hangs.)
fn runs(m: &Manifest) -> bool {
    socket(0).is_ok_and(|fd| rustix::net::netdevice::name_to_index(fd, &virt::tap_name(m)).is_ok())
}

fn held(eng: &Engine, m: &Manifest) -> bool {
    eng.holds.as_ref().is_some_and(|h| h.holding(&m.name).is_some())
}

/// The guests that were started, by the copies of their manifests, and of each the name alone, by which its things go: also of one
/// whose copy nobody can read.
fn guests(state_dir: &str) -> Vec<Manifest> {
    let files = sys::read_dir_sorted(state_dir).unwrap_or_default();
    let names = files.iter().filter(|(_, t)| t.is_file()).filter_map(|(f, _)| f.strip_suffix(".manifest.json"));
    names.map(|g| Manifest { name: g.into(), ..Manifest::default() }).filter(|m| m.validate_name().is_ok()).collect()
}

// ---- netlink ----

const NFT: u16 = 10 << 8;
const NEW_TABLE: u16 = NFT;
const DEL_TABLE: u16 = NFT | 2;
const GET_CHAIN: u16 = NFT | 4;
const BATCH_BEGIN: u16 = 16;
const BATCH_END: u16 = 17;
const ERROR: u16 = 2;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const INET: u8 = 1;
/// NFTA_TABLE_NAME, NFTA_TABLE_FLAGS, NFTA_CHAIN_TABLE, NFTA_CHAIN_NAME
const TABLE_NAME: u16 = 1;
const TABLE_FLAGS: u16 = 2;
const CHAIN_TABLE: u16 = 1;
const CHAIN_NAME: u16 = 3;
/// NFT_TABLE_F_OWNER | NFT_TABLE_F_PERSIST
const OWNER_PERSIST: u32 = 2 | 4;
/// NFNLGRP_NFTABLES, as a mask
const NFTABLES_GROUP: u32 = 1 << (7 - 1);
/// A chain that every table of a guest has ([`policy::nft`]).
const A_CHAIN: &str = "input";

fn message(kind: u16, flags: u16, family: u8, id: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b.extend([family, 0]);
    b.extend(id.to_be_bytes());
    for (k, v) in attrs {
        b.extend((4 + v.len() as u16).to_ne_bytes());
        b.extend(k.to_ne_bytes());
        b.extend(*v);
        b.resize(align4(b.len()), 0);
    }
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&len.to_ne_bytes());
    b[4..6].copy_from_slice(&kind.to_ne_bytes());
    b[6..8].copy_from_slice(&flags.to_ne_bytes());
    b
}

/// One change of the ruleset, as a transaction.
fn change(kind: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let batch = |k| message(k, REQUEST, 0, NFT >> 8, &[]);
    [batch(BATCH_BEGIN), message(kind, REQUEST | ACK, INET, 0, attrs), batch(BATCH_END)].concat()
}

/// The messages of one read: their kinds and what comes after the header.
pub(crate) fn messages(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = vec![];
    while b.len() >= 16 {
        let len = ne32(&b[0..4]) as usize;
        if len < 16 || len > b.len() {
            break;
        }
        out.push((ne16(&b[4..6]), &b[16..len]));
        b = &b[align4(len).min(b.len())..];
    }
    out
}

/// The tables of guests that a read of the notices names, and whether each is gone.
fn tables_in(b: &[u8]) -> Vec<(String, bool)> {
    let mut out = vec![];
    for (kind, body) in messages(b) {
        if kind != NEW_TABLE && kind != DEL_TABLE {
            continue;
        }
        let mut a = body.get(4..).unwrap_or_default();
        while a.len() >= 4 {
            let len = ne16(&a[0..2]) as usize;
            if len < 4 || len > a.len() {
                break;
            }
            if ne16(&a[2..4]) == TABLE_NAME {
                let name = String::from_utf8_lossy(&a[4..len]).trim_end_matches('\0').to_string();
                if name.starts_with("limbo_") {
                    out.push((name, kind == DEL_TABLE));
                }
            }
            a = &a[align4(len).min(a.len())..];
        }
    }
    out
}

fn socket(groups: u32) -> io::Result<OwnedFd> {
    let fd = rustix::net::socket_with(AddressFamily::NETLINK, SocketType::RAW, SocketFlags::CLOEXEC, Some(netlink::NETFILTER))?;
    rustix::net::bind(&fd, &netlink::SocketAddrNetlink::new(0, groups))?;
    Ok(fd)
}

/// What the kernel says when any table of the computer changes.
pub fn notices() -> io::Result<OwnedFd> {
    socket(NFTABLES_GROUP)
}

/// Sends a request and reads its answer: the error, or none.
fn ask(fd: &OwnedFd, request: &[u8]) -> io::Result<()> {
    rustix::net::sendto(fd, request, SendFlags::empty(), &netlink::SocketAddrNetlink::new(0, 0))?;
    let mut buf = [0u8; 8192];
    let (n, _) = rustix::net::recv(fd, &mut buf[..], RecvFlags::empty())?;
    for (kind, body) in messages(&buf[..n.min(buf.len())]) {
        if kind == ERROR && body.len() >= 4 {
            let code = ne32(&body[0..4]) as i32;
            return if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(-code)) };
        }
    }
    Ok(())
}

/// The computer's own kernel.
pub struct Netlink;

impl Kernel for Netlink {
    fn take(&self, table: &str) -> io::Result<Took> {
        let name = format!("{table}\0");
        let chain = format!("{A_CHAIN}\0");
        let fd = socket(0)?;
        rustix::net::sockopt::set_socket_timeout(&fd, rustix::net::sockopt::Timeout::Recv, Some(Duration::from_secs(2)))?;
        let there = || {
            let attrs = [(CHAIN_TABLE, name.as_bytes()), (CHAIN_NAME, chain.as_bytes())];
            match ask(&fd, &message(GET_CHAIN, REQUEST, INET, 0, &attrs)) {
                Ok(()) => Ok(true),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
                Err(e) => Err(e),
            }
        };
        if !there()? {
            return Ok(Took::Gone);
        }
        match ask(&fd, &change(NEW_TABLE, &[(TABLE_NAME, name.as_bytes()), (TABLE_FLAGS, &OWNER_PERSIST.to_be_bytes())])) {
            Ok(()) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) => return Ok(Took::Plain),
            Err(e) => return Err(e),
        }
        // the kernel makes a table that is not there: an empty one, if it went just now
        if !there()? {
            ask(&fd, &change(DEL_TABLE, &[(TABLE_NAME, name.as_bytes())]))?;
            return Ok(Took::Gone);
        }
        Ok(Took::Ours(fd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CmdErr, Runner};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    const OWNED: &str = "nft: exit status 1: Error: Could not process rule: Operation not permitted";

    /// Refuses the first `.0` changes, and writes them all down.
    struct Nft(Mutex<usize>, Mutex<Vec<String>>, &'static str);

    impl Runner for Nft {
        fn run(&self, _: &Ctx, stdin: &str, name: &str, args: &[String]) -> Result<(), CmdErr> {
            if name != "nft" {
                return Ok(());
            }
            locked(&self.1).push(format!("{}\n{stdin}", args.join(" ")));
            let mut left = locked(&self.0);
            if *left == 0 {
                return Ok(());
            }
            *left -= 1;
            Err(CmdErr::new(self.2.into()))
        }
        fn output(&self, _: &Ctx, _: &str, _: &[String]) -> Result<String, CmdErr> {
            Ok(String::new())
        }
    }

    fn terminal(nft: &Arc<Nft>, socket: &str) -> (Engine, Manifest) {
        let mut e = Engine::new(nft.clone(), Arc::new(events::Recorder::default()), "/nonexistent");
        e.service = socket.into();
        let mut m = Manifest { name: "lab-1".into(), ..Manifest::default() };
        m.network.mode = crate::manifest::NET_NONE.into();
        (e, m)
    }

    #[test]
    fn another_process_asks_for_the_table_and_then_changes_it() {
        let dir = std::env::temp_dir().join(format!("limbo-let-go-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s").to_str().unwrap().to_string();
        let service = UnixListener::bind(&sock).unwrap();
        let asked = std::thread::spawn(move || {
            (0..2)
                .map(|_| {
                    let (mut c, _) = service.accept().unwrap();
                    let mut b = [0u8; 4096];
                    let n = c.read(&mut b).unwrap();
                    c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
                    String::from_utf8_lossy(&b[..n]).lines().next().unwrap().to_string()
                })
                .collect::<Vec<_>>()
        });
        // (twice: the service had it again in between)
        let nft = Arc::new(Nft(Mutex::new(2), Mutex::default(), OWNED));
        let (e, m) = terminal(&nft, &sock);
        e.restrict(&Ctx::background(), &m).unwrap();
        assert_eq!(asked.join().unwrap(), ["POST /v1/guests/lab-1/table/let-go HTTP/1.1"; 2]);
        let runs = locked(&nft.1).clone();
        assert!(runs.len() == 3 && runs.iter().all(|r| *r == runs[0]), "{runs:?}");
        assert!(runs[0].starts_with("-f -\ndestroy table inet limbo_lab_1\ntable inet limbo_lab_1 {\n  flags persist;\n"), "{}", runs[0]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_service_that_keeps_a_table_is_named() {
        let nft = Arc::new(Nft(Mutex::new(9), Mutex::default(), OWNED));
        let (e, m) = terminal(&nft, "/nonexistent/admin.sock");
        let said = e.restrict(&Ctx::background(), &m).unwrap_err().to_string();
        assert!(said.contains("Operation not permitted; Limbo's service keeps") && said.contains("sudo systemctl restart limbo"), "{said}");
        assert_eq!(locked(&nft.1).len(), 1);
    }

    #[test]
    fn what_nft_says_is_told_apart() {
        for old in [
            "nft: exit status 1: /dev/stdin:3:9-15: Error: syntax error, unexpected string\n  flags persist;\n        ^^^^^^^",
            "nft: exit status 1: /dev/stdin:1:1-7: Error: syntax error, unexpected string\ndestroy table inet limbo_x\n^^^^^^^",
            "nft: exit status 1: /dev/stdin:2:1-2: Error: Could not process rule: Operation not supported\ntable inet limbo_x {\n^^",
        ] {
            assert!(not_known(old) && !has_owner(old), "{old}");
        }
        for old in [
            "nft -f -: exit status 1: /dev/stdin:3:9-15: Error: unknown table option persist\n  flags persist;\n        ^^^^^^^",
            "nft -f -: exit status 1: /dev/stdin:1:1-32: Error: Could not process rule: Invalid argument\ndestroy table inet limbo_x\n^^^^",
        ] {
            assert!(not_known(old), "{old}");
        }
        // (the arguments, the line that it shows and the guest's name can have the words)
        for other in [
            "nft -c add table inet limbo_doctor { flags persist; }: exit status 1: Error: cache initialization failed: No such file",
            "nft -f -: exit status 1: /dev/stdin:9:5-9: Error: syntax error, unexpected string\n    iifname \"lb-persist\" bogus\n",
            "nft -f -: exit status 1: /dev/stdin:1:1-32: Error: Could not process rule: Cannot allocate memory\ndestroy table inet limbo_x\n",
            "nft -f -: exit status 1: /dev/stdin:9:5-9: Error: Could not process rule: No such file or directory\n log prefix \"limbo:persist:d\"",
        ] {
            assert!(!not_known(other), "{other}");
        }
        assert!(!not_known("Error: Could not process rule: Operation not permitted\ndestroy table inet limbo_x\n"));
        assert!(!not_known("Error: Could not process rule: No space left on device\n  chain input {\n"));
    }
}
