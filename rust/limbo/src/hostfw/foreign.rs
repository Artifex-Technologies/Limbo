//! A firewall that is neither Limbo's nor ufw, and keeps a guest from ever getting its address, or from getting out
//! (docs/HOST-FIREWALL.md): what `limbo doctor` says of it. An accept in a guest's own table does not override a drop in another one.
//!
//! It only reads: the ruleset, as nft prints it in JSON, is followed the way the kernel would take four packets: a guest's DHCP
//! request on its bridge, the answer to that, the first packet of a connection to a web server, and the server's answer. What they
//! look like is known; a rule that asks for something else (or that nft cannot show, as iptables' own matches) leaves it open, and
//! the line says so. A rule that may let the server's answer through is taken for one that does.

use crate::flows::{align4, ne16, ne32};
use crate::gojson::{self, Value};
use crate::wine::net::BLOCKED;
use std::collections::HashMap;

/// A chain that takes away what a guest needs.
#[derive(Debug, PartialEq)]
pub struct Block {
    /// As nft names it: `inet filter input`.
    pub chain: String,
    pub need: Need,
    /// A rule before it may let the packet through, which could not be told.
    pub unsure: bool,
}

/// What a chain keeps guests from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Need {
    /// Its request for an address does not come in.
    Address,
    /// The answer with the address does not go out to it.
    Answer,
    Internet,
}

/// What is known of this computer besides its rules.
#[derive(Clone, Copy, Default)]
pub struct Host<'a> {
    /// ufw is on. Its own chains are left out: Limbo opens each guest's bridge there. But for what goes out a person's own rules count,
    /// which come before Limbo's one.
    pub ufw: bool,
    /// libvirt opens iptables' INPUT, OUTPUT and FORWARD for each bridge ([`libvirt_by_iptables`]), so they are left out.
    pub by_iptables: bool,
    /// The interface to the internet ([`way_out`]).
    pub way_out: Option<&'a str>,
}

/// Every chain of `ruleset` (`nft -j -t list ruleset`) that takes a guest's DHCP request away, or what it sends to the internet, or
/// the answers to that.
pub fn blocks(ruleset: &[u8], host: Host) -> Result<Vec<Block>, String> {
    let all = gojson::parse(ruleset).map_err(|e| e.to_string())?;
    let Some(Value::Array(items)) = get(&all, "nftables") else { return Err("no ruleset in what nft printed".into()) };
    let mut rules: HashMap<Name, Vec<&[Value]>> = HashMap::new();
    let (mut bases, mut asleep) = (vec![], vec![]);
    for item in items {
        if let Some(t) = get(item, "table") {
            if get(t, "flags").is_some_and(|f| list(f).iter().any(|f| matches!(f, Value::String(s) if s == "dormant"))) {
                asleep.push((text(t, "family"), text(t, "name")));
            }
        } else if let Some(c) = get(item, "chain") {
            // chains for IPv6, ARP and network cards never see any of it, and nat's do not filter
            if text(c, "type") == "filter" && !harmless(text(c, "table")) {
                bases.push(((text(c, "family"), text(c, "table"), text(c, "name")), text(c, "hook"), text(c, "policy") == "drop"));
            }
        } else if let Some(r) = get(item, "rule") {
            if let Some(Value::Array(e)) = get(r, "expr") {
                rules.entry((text(r, "family"), text(r, "table"), text(r, "chain"))).or_default().push(e);
            }
        }
    }
    let mut out = vec![];
    for (name, hook, drops) in bases {
        let mut own = rules.get(&name).into_iter().flatten().flat_map(|r| r.iter());
        if asleep.contains(&(name.0, name.1)) || (host.by_iptables && matches!(name, ("ip", "filter", "INPUT" | "OUTPUT" | "FORWARD"))) {
            continue;
        }
        let (mut from, mut drops) = (name, drops);
        if host.ufw && own.any(|s| get(s, "jump").is_some_and(|j| text(j, "target").starts_with("ufw-"))) {
            if hook != "output" {
                continue;
            }
            // (it goes on to `ufw-user-output`; what ufw does by default comes after both, and after Limbo's rule)
            (from, drops) = ((name.0, name.1, "ufw-before-output"), false);
        }
        // whether the chain takes the packet away: not (None), surely (false), or perhaps (true: it is unsure)
        let takes = |way: Way, named: bool| {
            let packet = Packet { way, hook, bridge: name.0 == "bridge", named, way_out: host.way_out };
            if !packet.comes_to(name.0) {
                return None;
            }
            let mut walk = Walk { rules: &rules, packet, let_in: false, taken: false };
            match walk.chain(from, true, 0) {
                End::Accept => None,
                End::Falls if !drops => walk.taken.then_some(true),
                End::Drop | End::Falls => Some(walk.let_in),
            }
        };
        // an answer that may be let through is as good as let through: iptables' "ESTABLISHED" cannot be read
        let internet = |named| takes(Way::Back, named).filter(|unsure| !unsure).or(takes(Way::Out, named));
        // it is a matter of guests in general only if it stops the guest that a rule names, and those that none names
        let both = |a: Option<bool>, b: Option<bool>| a.zip(b).map(|(a, b)| a || b);
        for (need, unsure) in [
            (Need::Address, both(takes(Way::Ask, true), takes(Way::Ask, false))),
            (Need::Answer, both(takes(Way::Offer, true), takes(Way::Offer, false))),
            (Need::Internet, both(internet(true), internet(false))),
        ] {
            if let Some(unsure) = unsure {
                out.push(Block { chain: format!("{} {} {}", name.0, name.1, name.2), need, unsure });
            }
        }
    }
    Ok(out)
}

/// The interface over which this computer reaches the internet, if there is one now. The kernel is asked for the way; nothing is sent.
pub fn way_out() -> Option<String> {
    use rustix::net::{netdevice, netlink, sockopt, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
    // (protocol 0 is NETLINK_ROUTE)
    let fd = rustix::net::socket_with(AddressFamily::NETLINK, SocketType::RAW, SocketFlags::CLOEXEC, None).ok()?;
    sockopt::set_socket_timeout(&fd, sockopt::Timeout::Recv, Some(std::time::Duration::from_secs(2))).ok()?;
    // struct nlmsghdr, struct rtmsg, and one attribute: an address that belongs to nobody (RFC 5737)
    let mut ask = [&36u32.to_ne_bytes()[..], &libc::RTM_GETROUTE.to_ne_bytes(), &1u16.to_ne_bytes(), &[0; 8]].concat();
    ask.extend([libc::AF_INET as u8, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    ask.extend([&8u16.to_ne_bytes()[..], &libc::RTA_DST.to_ne_bytes(), &[192, 0, 2, 1]].concat());
    rustix::net::sendto(&fd, &ask, SendFlags::empty(), &netlink::SocketAddrNetlink::new(0, 0)).ok()?;
    let mut buf = [0u8; 8192];
    let (n, _) = rustix::net::recv(&fd, &mut buf[..], RecvFlags::empty()).ok()?;
    netdevice::index_to_name(&fd, leaves_by(&buf[..n.min(buf.len())])?).ok()
}

/// The number of the interface in the kernel's answer (RTM_NEWROUTE with RTA_OIF); an error has none, nor has a way that leads nowhere.
fn leaves_by(answer: &[u8]) -> Option<u32> {
    let (_, route) = crate::tables::messages(answer).into_iter().find(|(kind, _)| *kind == libc::RTM_NEWROUTE)?;
    let mut attrs = route.get(12..).filter(|_| route[7] == libc::RTN_UNICAST)?;
    while attrs.len() >= 4 {
        let len = ne16(attrs) as usize;
        let value = attrs.get(4..len)?;
        if ne16(&attrs[2..]) == libc::RTA_OIF {
            return (value.len() == 4).then(|| ne32(value));
        }
        attrs = attrs.get(align4(len)..)?;
    }
    None
}

/// Whether libvirt's networks are set (/etc/libvirt/network.conf) to open their bridges with iptables, in the chains INPUT and
/// FORWARD themselves, and not in a table of their own.
pub fn libvirt_by_iptables(conf: &str) -> bool {
    conf.lines()
        .filter_map(|l| l.split_once('='))
        .any(|(k, v)| k.trim() == "firewall_backend" && v.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']) == "iptables")
}

/// Tables that are no obstacle, whatever they say while no guest runs: Limbo's own, libvirt's, which speaks of each network by its
/// name, and firewalld's, where libvirt puts each bridge into the zone `libvirt`, which lets DHCP in and everything out.
fn harmless(table: &str) -> bool {
    table.starts_with("limbo_") || table == "libvirt_network" || table == "firewalld"
}

/// The packets that a guest cannot do without.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// Its DHCP request.
    Ask,
    /// The answer to that, from this computer.
    Offer,
    /// The first packet of a connection to a web server on the internet.
    Out,
    /// The server's answer.
    Back,
}

/// One of them, where a chain sees it.
#[derive(Clone, Copy)]
struct Packet<'a> {
    way: Way,
    hook: &'a str,
    /// The chain is for bridges, and sees the guest's tap; all others see the bridge.
    bridge: bool,
    /// The guest is one whose bridge a rule names in full, as `lb-work`.
    named: bool,
    way_out: Option<&'a str>,
}

impl Packet<'_> {
    fn dhcp(&self) -> bool {
        matches!(self.way, Way::Ask | Way::Offer)
    }

    /// Whether it comes to the chains of this family at its hook.
    fn comes_to(&self, family: &str) -> bool {
        match (self.way, family) {
            (Way::Ask, "ip" | "inet" | "bridge") | (Way::Out, "bridge") => matches!(self.hook, "prerouting" | "input"),
            (Way::Offer, "ip" | "inet" | "bridge") | (Way::Back, "bridge") => matches!(self.hook, "output" | "postrouting"),
            (Way::Out | Way::Back, "ip" | "inet") => matches!(self.hook, "prerouting" | "forward" | "postrouting"),
            _ => false,
        }
    }
}

/// Family, table and chain.
type Name<'a> = (&'a str, &'a str, &'a str);

/// How a chain ends for the packet.
#[derive(Clone, Copy, PartialEq)]
enum End {
    Accept,
    Drop,
    /// Nothing decided: on to the rule after the jump, or to the policy.
    Falls,
}

/// Whether a rule's condition is true of the packet.
#[derive(Clone, Copy, PartialEq)]
enum Is {
    Yes,
    No,
    Open,
}

impl Is {
    fn of(b: bool) -> Is {
        if b {
            Is::Yes
        } else {
            Is::No
        }
    }
    fn not(self) -> Is {
        match self {
            Is::Yes => Is::No,
            Is::No => Is::Yes,
            Is::Open => Is::Open,
        }
    }
    fn and(self, o: Is) -> Is {
        match (self, o) {
            (Is::No, _) | (_, Is::No) => Is::No,
            (Is::Yes, Is::Yes) => Is::Yes,
            _ => Is::Open,
        }
    }
    /// True of any of them.
    fn any(all: impl Iterator<Item = Is>) -> Is {
        all.fold(Is::No, |a, b| a.not().and(b.not()).not())
    }
}

/// The kernel follows no more jumps than this.
const DEEPEST: usize = 16;

struct Walk<'a> {
    rules: &'a HashMap<Name<'a>, Vec<&'a [Value]>>,
    packet: Packet<'a>,
    /// A rule may have let the packet through.
    let_in: bool,
    /// A rule takes the packet away, unless one before it has left the chain.
    taken: bool,
}

/// A verdict as nft has it: its name, and what goes with it.
type Verdict<'a> = (&'a str, &'a Value);

impl<'a> Walk<'a> {
    /// `sure`: that the packet comes here at all.
    fn chain(&mut self, name: Name<'a>, sure: bool, deep: usize) -> End {
        if deep > DEEPEST {
            return End::Falls;
        }
        // libvirt (and firewalld, when it works with iptables) lets a bridge through there when its network starts
        let opened: &[&str] = match self.packet.way {
            Way::Ask => &["LIBVIRT_INP", "INPUT_ZONES", "INPUT_dispatch"],
            Way::Offer => &["LIBVIRT_OUT"],
            Way::Out => &["LIBVIRT_FWO", "FORWARD_IN_ZONES", "FORWARD_dispatch"],
            Way::Back => &["LIBVIRT_FWI", "FORWARD_IN_ZONES", "FORWARD_dispatch"],
        };
        if (name.0, name.1) == ("ip", "filter") && opened.contains(&name.2) {
            return End::Accept;
        }
        let p = self.packet;
        // open once a rule may have left the chain
        let mut reached = Is::Yes;
        for rule in self.rules.get(&name).into_iter().flatten() {
            let mut is = Is::Yes;
            for s in rule.iter() {
                let Some((what, v)) = first(s) else { continue };
                // iptables' reverse path match before a "return" or "accept" is about packets that pass it
                let passes = what == "xt" && text(v, "name") == "rpfilter" && !p.dhcp();
                let passes = passes && rule.iter().filter_map(first).any(|(w, _)| matches!(w, "return" | "accept"));
                is = is.and(if passes { Is::Yes } else { condition(what, v, &p) });
                if is == Is::No {
                    break;
                }
                let verdicts = match what {
                    "vmap" => in_map(v, &p),
                    "xt" => match text(v, "name") {
                        "REJECT" | "DROP" => vec![(Is::Yes, ("drop", &Value::Null))],
                        "NFQUEUE" | "QUEUE" => vec![(Is::Yes, ("queue", &Value::Null))],
                        _ => continue,
                    },
                    "accept" | "drop" | "reject" | "queue" | "return" | "jump" | "goto" => vec![(Is::Yes, (what, v))],
                    _ => continue,
                };
                let before = reached;
                for (hit, verdict) in verdicts {
                    if let Some(end) = self.verdict(name, verdict, is.and(hit), before, &mut reached, sure, deep) {
                        return end;
                    }
                }
            }
        }
        End::Falls
    }

    /// One verdict of a rule whose conditions are `is`, `before` which the chain was `reached`: how the chain ends by it, if it surely does.
    #[allow(clippy::too_many_arguments)]
    fn verdict(&mut self, at: Name<'a>, v: Verdict<'a>, is: Is, before: Is, reached: &mut Is, sure: bool, deep: usize) -> Option<End> {
        let certain = is.and(before) == Is::Yes;
        let end = match v.0 {
            "accept" => End::Accept,
            "drop" | "reject" => End::Drop,
            // a program that is handed the packet decides, as a rule that cannot be read
            "queue" => {
                self.let_in = true;
                End::Falls
            }
            "return" => {
                *reached = Is::Open;
                return (is == Is::Yes).then_some(End::Falls);
            }
            "jump" | "goto" => {
                let end = self.chain((at.0, at.1, text(v.1, "target")), sure && is == Is::Yes, deep + 1);
                if v.0 == "goto" {
                    // (what the other chain surely ends does not come back here, nor to the policy)
                    if end == End::Falls {
                        *reached = Is::Open;
                    }
                    if certain || (is == Is::Yes && end == End::Falls) {
                        return Some(end);
                    }
                }
                end
            }
            _ => End::Falls,
        };
        match end {
            End::Falls => return None,
            _ if certain => return Some(end),
            End::Accept => self.let_in = true,
            End::Drop => self.taken |= sure && is == Is::Yes,
        }
        // no packet gets past this rule, though one before it may have left the chain
        (is == Is::Yes).then_some(End::Falls)
    }
}

/// Whether a rule goes on after this statement of it.
fn condition(what: &str, v: &Value, p: &Packet) -> Is {
    match what {
        "match" => matches(v, p),
        // the first packet is within a limit, and not over it; one with a name is not shown
        "limit" | "ct count" => match v {
            Value::Object(_) => Is::of(get(v, "inv") != Some(&Value::Bool(true))),
            _ => Is::Open,
        },
        "quota" => Is::Open,
        // what is asked for each member of a set, as a limit for each address
        "set" | "map" | "meter" => {
            get(v, "stmt").map_or(&[][..], list).iter().filter_map(first).fold(Is::Yes, |is, (w, v)| is.and(condition(w, v, p)))
        }
        // a match of iptables: nft shows no more than its name
        "xt" if text(v, "type") == "match" && text(v, "name") != "comment" => Is::Open,
        _ => Is::Yes,
    }
}

/// The verdicts that a verdict map may have for the packet, and whether it surely is that one.
fn in_map<'v>(v: &'v Value, p: &Packet) -> Vec<(Is, Verdict<'v>)> {
    let Some(key) = get(v, "key") else { return vec![] };
    if another_protocol(key, p) {
        return vec![];
    }
    let Some(Value::Array(set)) = get(v, "data").and_then(|d| get(d, "set")) else {
        // a map with a name comes without what is in it
        return vec![(Is::Open, ("accept", &Value::Null))];
    };
    let (mut out, mut rest, mut none) = (vec![], None, Is::Yes);
    for e in set {
        let [k, verdict] = list(e) else { continue };
        let Some(verdict) = first(verdict) else { continue };
        if matches!(k, Value::String(s) if s == "*") {
            rest = Some(verdict);
            continue;
        }
        match one(key, k, p) {
            Is::Yes => return vec![(Is::Yes, verdict)],
            Is::Open => {
                none = Is::Open;
                out.push((Is::Open, verdict));
            }
            Is::No => {}
        }
    }
    out.extend(rest.map(|v| (none, v)));
    out
}

/// A match statement: `left` is what is looked at, `right` what it is held against.
fn matches(m: &Value, p: &Packet) -> Is {
    let (Some(left), Some(right)) = (get(m, "left"), get(m, "right")) else { return Is::Open };
    if another_protocol(left, p) {
        return Is::No;
    }
    match text(m, "op") {
        // the reverse path check: a guest's address is its bridge's, and the answer comes in where the way out is
        "==" if !p.dhcp() && reverse_path(left) => match right {
            Value::Bool(found) => Is::of(*found),
            _ => Is::Open,
        },
        "==" | "in" => one(left, right, p),
        "!=" => one(left, right, p).not(),
        op => {
            let Some(n) = number(right) else { return Is::Open };
            let than = match op {
                "<" => n.checked_sub(1).map(|n| (0, n)),
                "<=" => Some((0, n)),
                ">" => n.checked_add(1).map(|n| (n, u32::MAX)),
                ">=" => Some((n, u32::MAX)),
                _ => return Is::Open,
            };
            than.map_or(Is::No, |than| fact(left, p).within(than))
        }
    }
}

/// `fib saddr . iif oif`, with or without the mark: whether there is a way back to where the packet comes from.
fn reverse_path(left: &Value) -> bool {
    get(left, "fib").is_some_and(|f| {
        let by = get(f, "flags").map_or(&[][..], list);
        text(f, "result") != "type" && by.iter().any(|f| matches!(f, Value::String(s) if s == "saddr"))
    })
}

/// Whether what `left` looks at is `right`: a value, a range, a prefix, or one of a set.
fn one(left: &Value, right: &Value, p: &Packet) -> Is {
    if let Some(v) = get(right, "elem").and_then(|e| get(e, "val")) {
        return one(left, v, p);
    }
    if let Value::Array(any) = get(right, "set").unwrap_or(right) {
        return Is::any(any.iter().map(|r| one(left, r, p)));
    }
    if let (Some(Value::Array(l)), Some(Value::Array(r))) = (get(left, "concat"), get(right, "concat")) {
        return l.iter().zip(r).fold(Is::of(l.len() == r.len()), |is, (l, r)| is.and(one(l, r, p)));
    }
    if matches!(right, Value::String(s) if s.starts_with('@')) {
        return Is::Open;
    }
    match fact(left, p) {
        Fact::Unknown => Is::Open,
        Fact::Ours(ours) => match right {
            Value::String(s) => Is::of(match s.strip_suffix('*') {
                Some(start) => start.starts_with(ours) || ours.starts_with(start),
                None => p.named && s.starts_with(ours),
            }),
            _ => Is::Open,
        },
        Fact::Named(name) => match right {
            Value::String(s) => Is::of(s.strip_suffix('*').map_or(s == name, |start| name.starts_with(start))),
            _ => Is::Open,
        },
        Fact::Words(w) => match (right, number(right)) {
            (Value::String(s), _) => Is::of(w.contains(&s.as_str())),
            (_, Some(n)) => Is::of(w.contains(&n.to_string().as_str())),
            _ => Is::Open,
        },
        numbers => {
            let these = get(right, "prefix").and_then(prefix).or(get(right, "range").and_then(range));
            these.or(number(right).map(|n| (n, n))).map_or(Is::Open, |these| numbers.within(these))
        }
    }
}

/// What the packet has where a rule looks.
enum Fact<'a> {
    /// The guest's side, by how its name begins.
    Ours(&'static str),
    /// The interface with this name.
    Named(&'a str),
    /// A number in this range, both ends in it.
    Between(u32, u32),
    /// Some address on the internet.
    Internet,
    /// Where the answer with the address goes: to the guest or to 255.255.255.255, as the request wants it.
    Asker,
    /// Any of these names.
    Words(&'static [&'static str]),
    Unknown,
}

impl Fact<'_> {
    /// Whether it is one of the numbers `from` to `to`.
    fn within(&self, (from, to): (u32, u32)) -> Is {
        match *self {
            Fact::Between(a, b) if from <= a && b <= to => Is::Yes,
            Fact::Between(a, b) if b < from || to < a => Is::No,
            Fact::Asker => {
                let [guest, all] = [GUESTS, Fact::Between(u32::MAX, u32::MAX)].map(|to_whom| to_whom.within((from, to)));
                if guest == all {
                    guest
                } else {
                    Is::Open
                }
            }
            Fact::Internet if from <= PUBLIC.0 && PUBLIC.1 <= to => Is::Yes,
            Fact::Internet if not_public(from, to) => Is::No,
            _ => Is::Open,
        }
    }
}

const fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

/// The first and the last address that can be on the internet.
const PUBLIC: (u32, u32) = (ip(1, 0, 0, 0), ip(223, 255, 255, 255));

/// Whether none of the addresses `from` to `to` is on the internet.
fn not_public(from: u32, to: u32) -> bool {
    from > PUBLIC.1 || BLOCKED.iter().map(|&(net, len, _)| network(net.into(), len.into())).any(|(a, b)| a <= from && to <= b)
}

/// Every guest's network is one of 10.213.0.0/16 ([`crate::virt`]).
const GUESTS: Fact = Fact::Between(ip(10, 213, 0, 0), ip(10, 213, 255, 255));

/// It looks into a header that the packet does not have. nft leaves out that such a rule first asks for the protocol, so its
/// condition is never true, "not port 22" neither.
fn another_protocol(left: &Value, p: &Packet) -> bool {
    const OTHERS: [&str; 11] = ["icmp", "icmpv6", "igmp", "ip6", "sctp", "dccp", "udplite", "esp", "ah", "comp", "arp"];
    let dhcp = p.dhcp();
    let other = if dhcp { "tcp" } else { "udp" };
    get(left, "payload").map(|l| text(l, "protocol")).is_some_and(|l| l == other || OTHERS.contains(&l))
        || (dhcp && get(left, "tcp option").is_some())
        || ["concat", "&", "|", "^", "<<", ">>"]
            .iter()
            .any(|k| get(left, k).is_some_and(|v| list(v).iter().any(|l| another_protocol(l, p))))
}

/// How a guest's bridge and its tap, a port of the bridge, are named ([`crate::virt::bridge_name`], [`crate::virt::tap_name`]).
const BRIDGE: &str = "lb-";
const TAP: &str = "vl-";
const IPV4: &[&str] = &["ip", "2048"];
/// Nothing is there, as no interface that it leaves by before the way is chosen.
const NONE: Fact = Fact::Words(&[]);

fn fact<'a>(left: &Value, p: &Packet<'a>) -> Fact<'a> {
    let (ask, out) = (p.way == Way::Ask, p.way == Way::Out);
    if let Some(m) = get(left, "meta") {
        let guest = Fact::Ours(if p.bridge { TAP } else { BRIDGE });
        let internet = p.way_out.map_or(Fact::Unknown, Fact::Named);
        return match (text(m, "key"), p.way) {
            ("iif" | "iifname", Way::Ask | Way::Out) => guest,
            ("ibrname", Way::Ask | Way::Out) | ("obrname", Way::Offer | Way::Back) => Fact::Ours(BRIDGE),
            ("iif" | "iifname", Way::Offer) => NONE,
            ("iif" | "iifname", Way::Back) if p.bridge => NONE,
            ("iif" | "iifname", Way::Back) => internet,
            ("oif" | "oifname", _) if matches!(p.hook, "prerouting" | "input") => NONE,
            ("oif" | "oifname", Way::Offer | Way::Back) => guest,
            ("oif" | "oifname", _) => internet,
            ("l4proto", _) => l4(p),
            ("nfproto", _) => Fact::Words(&["ipv4", "2"]),
            ("protocol", _) => Fact::Words(IPV4),
            ("pkttype", Way::Ask) => Fact::Words(&["broadcast"]),
            ("pkttype", Way::Out) => Fact::Words(&["host", "unicast"]),
            ("pkttype", Way::Back) if !p.bridge => Fact::Words(&["host", "unicast"]),
            _ => Fact::Unknown,
        };
    }
    // on its way in, a packet may not be known to conntrack yet, and an answer is still for this computer
    let early = !ask && p.hook == "prerouting";
    // on its way out it may have this computer's address already
    let late = p.hook == "postrouting";
    if let Some(c) = get(left, "ct") {
        return match text(c, "key") {
            _ if early || (p.bridge && !ask) => Fact::Unknown,
            "state" if p.way == Way::Back => Fact::Words(&["established"]),
            "state" => Fact::Words(&["new"]),
            "direction" if !ask => Fact::Words(if p.way == Way::Back { &["reply", "1"] } else { &["original", "0"] }),
            "status" if p.way == Way::Back => Fact::Unknown,
            "status" => NONE,
            _ => Fact::Unknown,
        };
    }
    if another_protocol(left, p) {
        return NONE;
    }
    if get(left, "fib").is_some_and(|f| text(f, "result") == "type") {
        return match p.way {
            // the kernel takes 255.255.255.255 and 0.0.0.0 both for broadcast
            Way::Ask => Fact::Words(&["broadcast"]),
            // (as `Fact::Asker`)
            Way::Offer => Fact::Unknown,
            _ if late || (early && !out) => Fact::Unknown,
            _ => Fact::Words(&["unicast"]),
        };
    }
    if let Some(l) = get(left, "payload") {
        const HIGH: Fact = Fact::Between(1024, 65535);
        const WEB: Fact = Fact::Between(443, 443);
        return match (text(l, "protocol"), text(l, "field"), p.way) {
            ("udp" | "th", "sport", Way::Ask) | ("udp" | "th", "dport", Way::Offer) => Fact::Between(68, 68),
            ("udp" | "th", "dport", Way::Ask) | ("udp" | "th", "sport", Way::Offer) => Fact::Between(67, 67),
            ("tcp" | "th", "sport", Way::Out) | ("tcp" | "th", "dport", Way::Back) => HIGH,
            ("tcp" | "th", "dport", Way::Out) | ("tcp" | "th", "sport", Way::Back) => WEB,
            ("ip", "protocol", _) => l4(p),
            ("ip", "saddr", Way::Ask) => Fact::Between(0, 0),
            ("ip", "daddr", Way::Ask) => Fact::Between(u32::MAX, u32::MAX),
            ("ip", "saddr", Way::Offer) => GUESTS,
            ("ip", "daddr", Way::Offer) => Fact::Asker,
            ("ip", "saddr", Way::Out) if !late => GUESTS,
            ("ip", "daddr", Way::Back) if !early => GUESTS,
            ("ip", "daddr", Way::Out) | ("ip", "saddr", Way::Back) => Fact::Internet,
            ("ether", "type", _) => Fact::Words(IPV4),
            _ => Fact::Unknown,
        };
    }
    Fact::Unknown
}

fn l4(p: &Packet) -> Fact<'static> {
    Fact::Words(if p.dhcp() { &["udp", "17"] } else { &["tcp", "6"] })
}

/// The first and the last of a range.
fn range(v: &Value) -> Option<(u32, u32)> {
    match v {
        Value::Array(r) if r.len() == 2 => Some((number(&r[0])?, number(&r[1])?)),
        _ => None,
    }
}

/// The first and the last address of a network.
fn prefix(v: &Value) -> Option<(u32, u32)> {
    Some(network(number(get(v, "addr")?)?, number(get(v, "len")?)?))
}

fn network(addr: u32, len: u32) -> (u32, u32) {
    let rest = u32::MAX.checked_shr(len).unwrap_or(0);
    (addr & !rest, addr | rest)
}

/// A number, or an IPv4 address as one.
fn number(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.parse().ok(),
        Value::String(s) => s.parse::<std::net::Ipv4Addr>().ok().map(u32::from),
        _ => None,
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

/// What nft writes as one thing or as a list of them.
fn list(v: &Value) -> &[Value] {
    match v {
        Value::Array(a) => a,
        one => std::slice::from_ref(one),
    }
}

/// A statement: its name, and what goes with it.
fn first(v: &Value) -> Option<(&str, &Value)> {
    match v {
        Value::Object(m) => m.first().map(|(k, v)| (k.as_str(), v)),
        _ => None,
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    match get(v, key) {
        Some(Value::String(s)) => s,
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/testdata/hostfw/{name}.json", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }
    const PLAIN: Host = Host { ufw: false, by_iptables: false, way_out: Some("wan0") };

    /// The chains that keep a guest from `need`, and whether that is unsure.
    fn chains(doc: &[u8], host: Host, need: Need) -> Vec<(String, bool)> {
        blocks(doc, host).unwrap().into_iter().filter(|b| b.need == need).map(|b| (b.chain, b.unsure)).collect()
    }
    fn is(name: &str, unsure: bool) -> Vec<(String, bool)> {
        vec![(name.to_string(), unsure)]
    }

    /// What nft prints of firewalls, each of which was asked for an address on a libvirt network like a guest's
    /// (testdata/hostfw/README.md): exactly those that kept it back are named.
    #[test]
    fn the_firewalls_that_keep_a_guest_from_its_address_are_named() {
        let all = |name: &str, ufw| chains(&read(name), Host { ufw, ..PLAIN }, Need::Address);
        assert_eq!(all("libvirt-alone", false), []);
        assert_eq!(all("arch", false), is("inet filter input", false));
        assert_eq!(all("arch-guest-runs", false), is("inet filter input", false));
        // what conntrack and multiport ask for is not in what nft prints
        assert_eq!(all("iptables", false), is("ip filter INPUT", true));
        assert_eq!(all("redhat", false), is("ip filter INPUT", true));
        assert_eq!(all("docker", false), []);
        assert_eq!(all("docker-mended", false), []);
        assert_eq!(all("by-hand", false), is("inet mine in", true));
        assert_eq!(all("firewalld", false), []);
        assert_eq!(all("ufw", true), []);
        assert_eq!(all("ufw", false), is("ip filter INPUT", true));
        assert_eq!(all("ufw-guest-runs", true), []);
        assert_eq!(all("ufw-guest-runs", false), []);
    }

    /// A firewall for what this computer itself sends: the answer with the address is not one to the request, as conntrack sees it.
    #[test]
    fn the_answer_with_the_address_has_to_go_out() {
        // (Limbo opens ufw for each guest, LIM-79: with it on, there is nothing to say)
        assert_eq!(chains(&read("ufw-deny-out"), PLAIN, Need::Answer), is("ip filter OUTPUT", true));
        assert_eq!(chains(&read("ufw-deny-out"), Host { ufw: true, ..PLAIN }, Need::Answer), []);
        // but for a person's own `ufw deny out to any`, which comes before that rule
        for name in ["ufw-own-deny-out", "ufw-own-deny-out-guest-runs"] {
            assert_eq!(chains(&read(name), Host { ufw: true, ..PLAIN }, Need::Answer), is("ip filter OUTPUT", true), "{name}");
            assert_eq!(chains(&read(name), Host { ufw: true, ..PLAIN }, Need::Address), [], "{name}");
        }
        for name in ["ufw", "libvirt-alone", "arch", "arch-guest-runs", "iptables", "redhat", "docker", "by-hand", "firewalld"] {
            assert_eq!(chains(&read(name), Host { ufw: name == "ufw", ..PLAIN }, Need::Answer), [], "{name}");
        }
        let on = |(family, hook, policy): (&str, &str, &str), rule: &str| {
            let doc = format!(
                r#"{{"nftables":[{{"chain":{{"family":"{family}","table":"filter","name":"OUTPUT","type":"filter","hook":"{hook}","policy":"{policy}"}}}},{{"rule":{{"family":"{family}","table":"filter","chain":"OUTPUT","expr":[{rule}]}}}}]}}"#
            );
            let n = |by_iptables| chains(doc.as_bytes(), Host { by_iptables, ..PLAIN }, Need::Answer).len();
            (n(false), n(true))
        };
        let accept = |m: String| format!(r#"{m},{{"accept":null}}"#);
        let port = |f: &str, n: u16| matching(&format!(r#"{{"payload":{{"protocol":"udp","field":"{f}"}}}}"#), "==", &n.to_string());
        let out = ("inet", "output", "drop");
        assert_eq!(on(out, &accept(port("dport", 68))), (0, 0));
        assert_eq!(on(out, &accept(port("sport", 67))), (0, 0));
        assert_eq!(on(out, &accept(port("dport", 67))), (1, 1));
        assert_eq!(on(out, &accept(meta("oifname", "==", "lb-*"))), (0, 0));
        assert_eq!(on(out, &accept(meta("iifname", "==", "lb-*"))), (1, 1));
        assert_eq!(on(out, &accept(state(r#"["established","related"]"#))), (1, 1));
        assert_eq!(on(("bridge", "output", "drop"), &accept(meta("oifname", "==", "vl-*"))), (0, 0));
        assert_eq!(on(("bridge", "postrouting", "drop"), &accept(meta("obrname", "==", "virbr0"))), (1, 1));
        // a VPN's switch that lets nothing out beside it
        let to = |op, net: &str| {
            let net = format!(r#"{{"prefix":{{"addr":"{net}","len":8}}}}"#);
            matching(r#"{"payload":{"protocol":"ip","field":"daddr"}}"#, op, &net)
        };
        let switch = |net| format!(r#"{},{},{{"drop":null}}"#, meta("oifname", "!=", "tun0"), to("!=", net));
        assert_eq!(on(("ip", "output", "accept"), &switch("192.0.0.0")), (1, 0));
        assert_eq!(on(("ip", "output", "accept"), &switch("10.0.0.0")), (0, 0));
        assert_eq!(on(out, &accept(to("==", "192.0.0.0"))), (1, 1));
        // libvirt opens iptables' own chain for each bridge, where it works with iptables
        assert_eq!(on(("ip", "output", "drop"), r#"{"counter":null}"#), (1, 0));
        assert_eq!(on(("ip", "output", "drop"), r#"{"jump":{"target":"LIBVIRT_OUT"}}"#), (0, 0));
    }

    /// The same firewalls, and whether a guest with an address reached a server behind the interface `wan0`.
    #[test]
    fn the_firewalls_that_keep_a_guest_from_getting_out_are_named() {
        let all = |name: &str, ufw| chains(&read(name), Host { ufw, ..PLAIN }, Need::Internet);
        assert_eq!(all("libvirt-alone", false), []);
        assert_eq!(all("arch", false), is("inet filter forward", false));
        assert_eq!(all("arch-guest-runs", false), is("inet filter forward", false));
        assert_eq!(all("iptables", false), is("ip filter FORWARD", false));
        assert_eq!(all("redhat", false), is("ip filter FORWARD", false));
        assert_eq!(all("docker", false), is("ip filter FORWARD", false));
        assert_eq!(all("docker-mended", false), []);
        assert_eq!(all("by-hand", false), []);
        assert_eq!(all("firewalld", false), []);
        assert_eq!(all("ufw", true), []);
        assert_eq!(all("ufw", false), is("ip filter FORWARD", true));
        assert_eq!(all("ufw-guest-runs", true), []);
    }

    /// One chain on input with policy drop and these rules.
    fn with(rules: &[&str]) -> Vec<(String, bool)> {
        policy("drop", rules)
    }
    fn policy(policy: &str, rules: &[&str]) -> Vec<(String, bool)> {
        let rules: Vec<String> = rules
            .iter()
            .map(|r| {
                let (chain, expr) = r.split_once(' ').unwrap();
                format!(r#",{{"rule":{{"family":"inet","table":"t","chain":"{chain}","expr":{expr}}}}}"#)
            })
            .collect();
        let doc = format!(
            r#"{{"nftables":[{{"chain":{{"family":"inet","table":"t","name":"in","type":"filter","hook":"input","prio":0,"policy":"{policy}"}}}}{}]}}"#,
            rules.concat()
        );
        chains(doc.as_bytes(), PLAIN, Need::Address)
    }
    fn matching(left: &str, op: &str, right: &str) -> String {
        format!(r#"{{"match":{{"op":"{op}","left":{left},"right":{right}}}}}"#)
    }

    #[test]
    fn a_rule_is_held_against_the_request() {
        let port = r#"{"payload":{"protocol":"udp","field":"dport"}}"#;
        let from = r#"{"payload":{"protocol":"ip","field":"saddr"}}"#;
        let on = r#"{"meta":{"key":"iifname"}}"#;
        let state = r#"{"ct":{"key":"state"}}"#;
        let tcp = r#"{"payload":{"protocol":"tcp","field":"dport"}}"#;
        let both = format!(r#"{{"concat":[{on},{port}]}}"#);
        let (lets_in, not, open) = (vec![], is("inet t in", false), is("inet t in", true));
        for (left, op, right, want) in [
            (port, "==", "67", &lets_in),
            (port, "==", "53", &not),
            (port, "!=", "53", &lets_in),
            (port, "==", r#"{"range":[60,70]}"#, &lets_in),
            (port, "==", r#"{"set":[53,{"range":[67,68]}]}"#, &lets_in),
            (port, "!=", r#"{"set":[53,67]}"#, &not),
            (port, "<", "1024", &lets_in),
            (port, ">=", "1024", &not),
            (port, "==", r#""@ports""#, &open),
            (port, "!=", r#""@ports""#, &open),
            (tcp, "==", "67", &not),
            (tcp, "!=", "22", &not),
            (from, "==", r#"{"prefix":{"addr":"0.0.0.0","len":0}}"#, &lets_in),
            (from, "==", r#"{"prefix":{"addr":"0.0.0.0","len":32}}"#, &lets_in),
            (from, "==", r#"{"prefix":{"addr":"10.213.0.0","len":16}}"#, &not),
            (from, "!=", r#""10.0.0.1""#, &lets_in),
            (on, "==", r#""lb-*""#, &lets_in),
            (on, "==", r#""lb-work""#, &lets_in),
            (on, "==", r#""l*""#, &lets_in),
            (on, "==", r#""lo""#, &not),
            (on, "==", r#""vl-iot""#, &not),
            (on, "==", r#""v*""#, &not),
            (on, "!=", r#""eth0""#, &lets_in),
            (on, "==", r#"{"set":["virbr*","lo"]}"#, &not),
            (state, "in", r#"["established","related"]"#, &not),
            (state, "==", r#"{"set":["established","new"]}"#, &lets_in),
            (r#"{"meta":{"key":"mark"}}"#, "==", "1", &open),
            (r#"{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"syn"]}"#, "==", r#""syn""#, &not),
            (
                r#"{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]}"#,
                "!=",
                r#"{"set":[{"concat":["10.0.0.1",22]}]}"#,
                &not,
            ),
            (r#"{"fib":{"result":"type","flags":["daddr"]}}"#, "==", r#""local""#, &not),
            (r#"{"fib":{"result":"type","flags":["daddr"]}}"#, "!=", r#""local""#, &lets_in),
            (r#"{"meta":{"key":"l4proto"}}"#, "==", r#"{"set":["tcp",17]}"#, &lets_in),
            (&both, "==", r#"{"set":[{"concat":["eth0",67]},{"concat":["lb-*",53]}]}"#, &not),
            (&both, "==", r#"{"set":[{"concat":["eth0",67]},{"elem":{"val":{"concat":["lb-*",67]},"comment":"x"}}]}"#, &lets_in),
        ] {
            let rule = format!(r#"in [{},{{"counter":null}},{{"accept":null}}]"#, matching(left, op, right));
            assert_eq!(&with(&[&rule]), want, "{left} {op} {right}");
        }
    }

    #[test]
    fn a_verdict_is_reached_the_way_the_kernel_does() {
        let (lets_in, not, open) = (vec![], is("inet t in", false), is("inet t in", true));
        let any = r#"[{"accept":null}]"#;
        assert_eq!(with(&[]), not);
        assert_eq!(with(&[&format!("in {any}")]), lets_in);
        assert_eq!(with(&[r#"in [{"drop":null}]"#, &format!("in {any}")]), not);
        assert_eq!(with(&[r#"in [{"jump":{"target":"a"}}]"#, &format!("a {any}")]), lets_in);
        // a goto that may be taken, to a chain that ends it for good
        let gone = format!(r#"in [{},{{"goto":{{"target":"a"}}}}]"#, r#"{"xt":{"type":"match","name":"set"}}"#);
        assert_eq!(with(&[&gone, r#"a [{"drop":null}]"#, &format!("in {any}")]), lets_in);
        // back from a jump, the rules after it count; after a goto, or a return, they do not
        assert_eq!(with(&[r#"in [{"jump":{"target":"a"}}]"#, r#"a [{"return":null}]"#, &format!("a {any}")]), not);
        assert_eq!(with(&[r#"in [{"jump":{"target":"a"}}]"#, &format!("in {any}")]), lets_in);
        assert_eq!(with(&[r#"in [{"goto":{"target":"a"}}]"#, &format!("in {any}")]), not);
        assert_eq!(with(&[r#"in [{"jump":{"target":"in"}}]"#]), not);
        // a rule that may leave the chain: what is after it is not certain
        let perhaps = r#"{"xt":{"type":"match","name":"addrtype"}}"#;
        let left = format!(r#"a [{perhaps},{{"return":null}}]"#);
        assert_eq!(with(&[r#"in [{"jump":{"target":"a"}}]"#, &left, r#"a [{"drop":null}]"#, &format!("in {any}")]), lets_in);
        assert_eq!(with(&[r#"in [{"jump":{"target":"a"}}]"#, &left, &format!("a {any}")]), open);
        assert_eq!(with(&[&format!(r#"in [{perhaps},{{"goto":{{"target":"a"}}}}]"#), &format!("in {any}")]), open);
        assert_eq!(policy("accept", &[&format!(r#"in [{perhaps},{{"return":null}}]"#), r#"in [{"drop":null}]"#]), open);
        assert_eq!(policy("accept", &[&format!(r#"in [{perhaps},{{"drop":null}}]"#)]), lets_in);
        assert_eq!(policy("accept", &[&format!(r#"in [{perhaps},{{"jump":{{"target":"a"}}}}]"#), &left, r#"a [{"drop":null}]"#]), lets_in);
        assert_eq!(policy("accept", &[r#"in [{"drop":null}]"#]), not);
        // nothing gets past a rule for everything, though one before it may have left the chain
        let back = [r#"in [{"jump":{"target":"a"}}]"#, &left, r#"a [{"return":null}]"#, r#"a [{"drop":null}]"#];
        assert_eq!((policy("accept", &back), with(&back)), (vec![], not.clone()));
        assert_eq!(policy("accept", &[r#"in [{"jump":{"target":"a"}}]"#, &left, &format!("a {any}"), r#"a [{"drop":null}]"#]), lets_in);
        // the first packet is within a limit, never over it
        assert_eq!(with(&[r#"in [{"limit":{"rate":5,"per":"second"}},{"accept":null}]"#]), lets_in);
        assert_eq!(with(&[r#"in [{"limit":{"rate":5,"per":"second","inv":true}},{"drop":null}]"#, &format!("in {any}")]), lets_in);
        for guard in [
            r#"{"set":{"op":"update","elem":1,"set":"@flood","stmt":[{"limit":{"rate":20,"per":"second","inv":true}}]}}"#,
            r#"{"meter":{"name":"flood","key":1,"stmt":{"limit":{"rate":20,"per":"second","inv":true}}}}"#,
            r#"{"ct count":{"val":100,"inv":true}}"#,
            r#"{"quota":{"val":1,"val_unit":"gbytes","inv":true}}"#,
            r#"{"limit":"by-name"}"#,
        ] {
            assert_eq!(policy("accept", &[&format!(r#"in [{guard},{{"drop":null}}]"#)]), lets_in, "{guard}");
        }
        assert_eq!(with(&[r#"in [{"set":{"op":"add","elem":1,"set":"@seen"}},{"accept":null}]"#]), lets_in);
        // a program that decides, and what only iptables can show
        assert_eq!(with(&[r#"in [{"queue":{"num":0}}]"#]), open);
        assert_eq!(with(&[r#"in [{"xt":{"type":"target","name":"NFQUEUE"}}]"#]), open);
        assert_eq!(with(&[r#"in [{"xt":{"type":"match","name":"mac"}},{"accept":null}]"#]), open);
        assert_eq!(with(&[r#"in [{"xt":{"type":"match","name":"comment"}},{"accept":null}]"#]), lets_in);
        assert_eq!(with(&[r#"in [{"xt":{"type":"target","name":"LOG"}}]"#, &format!("in {any}")]), lets_in);
        assert_eq!(with(&[r#"in [{"xt":{"type":"target","name":"REJECT"}}]"#, &format!("in {any}")]), not);
        // a drop that may be meant for something else does not hide the rule that lets it in
        assert_eq!(with(&[r#"in [{"xt":{"type":"match","name":"mac"}},{"drop":null}]"#, &format!("in {any}")]), lets_in);
        let map = |data: &str| format!(r#"in [{{"vmap":{{"key":{{"payload":{{"protocol":"udp","field":"dport"}}}},"data":{data}}}}}]"#);
        assert_eq!(with(&[&map(r#"{"set":[[53,{"drop":null}],[67,{"accept":null}]]}"#)]), lets_in);
        assert_eq!(with(&[&map(r#"{"set":[[67,{"jump":{"target":"a"}}]]}"#), &format!("a {any}")]), lets_in);
        assert_eq!(with(&[&map(r#"{"set":[[53,{"accept":null}]]}"#)]), not);
        assert_eq!(with(&[&map(r#""@m""#)]), open);
        // what the others do not have, and every verdict that may be meant
        assert_eq!(with(&[&map(r#"{"set":[[53,{"drop":null}],["*",{"accept":null}]]}"#)]), lets_in);
        assert_eq!(with(&[&map(r#"{"set":[["*",{"accept":null}],[67,{"drop":null}]]}"#)]), not);
        assert_eq!(policy("accept", &[&map(r#"{"set":[[53,{"accept":null}],["*",{"drop":null}]]}"#)]), not);
        let mark = |data: &str| format!(r#"in [{{"vmap":{{"key":{{"meta":{{"key":"mark"}}}},"data":{data}}}}}]"#);
        assert_eq!(with(&[&mark(r#"{"set":[[1,{"drop":null}],[2,{"accept":null}]]}"#)]), open);
        assert_eq!(with(&[&mark(r#"{"set":[[1,{"drop":null}],["*",{"accept":null}]]}"#)]), open);
        let tcp = r#"in [{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@m"}}]"#;
        assert_eq!(with(&[tcp]), not);
    }

    #[test]
    fn only_a_chain_that_sees_the_request_counts() {
        let one = |c: &str| {
            let doc = format!(r#"{{"nftables":[{{"metainfo":{{}}}},{{"chain":{{{c},"policy":"drop"}}}}]}}"#);
            chains(doc.as_bytes(), PLAIN, Need::Address).len()
        };
        assert_eq!(one(r#""family":"ip","table":"raw","name":"p","type":"filter","hook":"prerouting""#), 1);
        assert_eq!(one(r#""family":"inet","table":"t","name":"f","type":"filter","hook":"forward""#), 0);
        assert_eq!(one(r#""family":"ip6","table":"t","name":"i","type":"filter","hook":"input""#), 0);
        assert_eq!(one(r#""family":"inet","table":"limbo_a","name":"i","type":"filter","hook":"input""#), 0);
        // the frame passes a bridge's chains as well, on the guest's tap
        assert_eq!(one(r#""family":"bridge","table":"t","name":"i","type":"filter","hook":"input""#), 1);
        for bad in ["", "{}", "[]", "nonsense", r#"{"nftables":{}}"#] {
            assert!(blocks(bad.as_bytes(), PLAIN).is_err(), "{bad}");
        }
        assert_eq!(blocks(br#"{"nftables":[1,{"rule":{}},{"chain":3},{"rule":{"expr":[null,{}]}}]}"#, PLAIN), Ok(vec![]));
    }

    #[test]
    fn a_table_for_bridges_sees_the_guests_tap() {
        let n = |key: &str, name: &str| {
            let rule = matching(&format!(r#"{{"meta":{{"key":"{key}"}}}}"#), "==", &format!("\"{name}\""));
            let doc = format!(
                r#"{{"nftables":[{{"chain":{{"family":"bridge","table":"t","name":"i","type":"filter","hook":"input","policy":"drop"}}}},{{"rule":{{"family":"bridge","table":"t","chain":"i","expr":[{rule},{{"accept":null}}]}}}}]}}"#
            );
            chains(doc.as_bytes(), PLAIN, Need::Address).len()
        };
        assert_eq!((n("iifname", "vl-*"), n("ibrname", "lb-*"), n("iifname", "lb-*"), n("ibrname", "vl-*")), (0, 0, 1, 1));
    }

    /// libvirt opens each bridge itself where it, or firewalld, works with iptables.
    #[test]
    fn libvirts_own_way_in_counts() {
        let doc = |rules: &str| {
            let chain = r#"{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","policy":"drop"}"#;
            format!(r#"{{"nftables":[{{"chain":{chain}}}{rules}]}}"#)
        };
        let jump = |to: &str| {
            format!(
                r#",{{"rule":{{"family":"ip","table":"filter","chain":"INPUT","expr":[{{"counter":null}},{{"jump":{{"target":"{to}"}}}}]}}}}"#
            )
        };
        let n = |rules: &str, by_iptables| chains(doc(rules).as_bytes(), Host { by_iptables, ..PLAIN }, Need::Address).len();
        assert_eq!((n("", false), n("", true)), (1, 0));
        for (chain, named) in [("LIBVIRT_INP", 0), ("INPUT_ZONES", 0), ("INPUT_dispatch", 0), ("MINE", 1)] {
            assert_eq!(n(&jump(chain), false), named, "{chain}");
        }
        assert!(libvirt_by_iptables("# x\nfirewall_backend = \"iptables\" # old\n"));
        for other in ["", "#firewall_backend = \"iptables\"\n", "firewall_backend = \"nftables\"\n"] {
            assert!(!libvirt_by_iptables(other), "{other}");
        }
    }

    /// One chain of `family` at `hook` with these rules: how it keeps a guest from getting out.
    fn onward(way_out: Option<&str>, (family, hook, policy): (&str, &str, &str), rules: &[String]) -> Option<bool> {
        let rules: Vec<String> =
            rules.iter().map(|e| format!(r#",{{"rule":{{"family":"{family}","table":"t","chain":"f","expr":[{e}]}}}}"#)).collect();
        let doc = format!(
            r#"{{"nftables":[{{"chain":{{"family":"{family}","table":"t","name":"f","type":"filter","hook":"{hook}","policy":"{policy}"}}}}{}]}}"#,
            rules.concat()
        );
        let found = chains(doc.as_bytes(), Host { way_out, ..PLAIN }, Need::Internet);
        found.first().map(|(_, unsure)| *unsure)
    }
    fn meta(key: &str, op: &str, name: &str) -> String {
        matching(&format!(r#"{{"meta":{{"key":"{key}"}}}}"#), op, &format!("\"{name}\""))
    }
    fn state(states: &str) -> String {
        matching(r#"{"ct":{"key":"state"}}"#, "in", states)
    }

    #[test]
    fn a_guest_needs_the_way_out_and_the_way_back() {
        let drops = ("inet", "forward", "drop");
        let accept = |of: &str| format!(r#"{of},{{"accept":null}}"#);
        let out = accept(&meta("iifname", "==", "lb-*"));
        let back = accept(&format!("{},{}", meta("oifname", "==", "lb-*"), state(r#"["established","related"]"#)));
        let on = |rules: &[&String]| onward(Some("wan0"), drops, &rules.iter().map(|r| r.to_string()).collect::<Vec<_>>());
        assert_eq!(on(&[]), Some(false));
        assert_eq!(on(&[&out, &back]), None);
        assert_eq!((on(&[&out]), on(&[&back])), (Some(false), Some(false)));
        // iptables' match for the answers cannot be read: it is taken for what it says it is, and no more
        let xt = r#"{"xt":{"type":"match","name":"conntrack"}}"#;
        assert_eq!(on(&[&out, &accept(xt)]), None);
        assert_eq!(on(&[&accept(xt)]), Some(true));
        // a rule that names the way out as well, and one that names another
        let to = |name: &str| accept(&format!("{},{}", meta("iifname", "==", "lb-*"), meta("oifname", "==", name)));
        for (name, want) in [("wan0", None), ("wan*", None), ("wan1", Some(false)), ("docker0", Some(false))] {
            assert_eq!(on(&[&to(name), &back]), want, "{name}");
            // (a computer without a way out just now)
            let unknown = onward(None, drops, &[to(name), back.clone()]);
            assert_eq!(unknown, Some(true), "{name}");
        }
    }

    #[test]
    fn a_rule_is_held_against_what_a_guest_sends_and_gets() {
        let field = |protocol: &str, field: &str| format!(r#"{{"payload":{{"protocol":"{protocol}","field":"{field}"}}}}"#);
        let net = |addr: &str, len: u8| format!(r#"{{"prefix":{{"addr":"{addr}","len":{len}}}}}"#);
        let (saddr, daddr) = (field("ip", "saddr"), field("ip", "daddr"));
        let (sport, dport) = (field("tcp", "sport"), field("tcp", "dport"));
        let word = |s: &str| format!("\"{s}\"");
        let fib = r#"{"fib":{"result":"type","flags":["daddr"]}}"#.to_string();
        let key = |k: &str| format!(r#"{{"meta":{{"key":"{k}"}}}}"#);
        let ct = |k: &str| format!(r#"{{"ct":{{"key":"{k}"}}}}"#);
        // whether the rule is true of the guest's packet, and of the answer; None: that cannot be told
        let (yes, no, open) = (Some(true), Some(false), None);
        for (left, op, right, out, back) in [
            (&saddr, "==", net("10.213.0.0", 16), yes, no),
            (&saddr, "==", net("10.0.0.0", 8), yes, no),
            (&saddr, "==", net("10.213.7.0", 24), open, no),
            (&saddr, "==", net("192.168.0.0", 16), no, no),
            (&saddr, "==", net("0.0.0.0", 0), yes, yes),
            (&daddr, "==", net("10.213.0.0", 16), no, yes),
            (&daddr, "==", net("172.16.0.0", 12), no, no),
            (&daddr, "!=", net("192.168.0.0", 16), yes, yes),
            (&daddr, "==", net("224.0.0.0", 3), no, no),
            (&daddr, "==", net("5.0.0.0", 8), open, no),
            (&daddr, "==", word("9.9.9.9"), open, no),
            (&dport, "==", "443".into(), yes, no),
            (&dport, "==", r#"{"set":[80,443]}"#.into(), yes, no),
            (&dport, "==", "25".into(), no, no),
            (&dport, ">=", "1024".into(), no, yes),
            (&dport, "<=", "50000".into(), yes, open),
            (&dport, "<", "0".into(), no, no),
            (&dport, ">", "4294967295".into(), no, no),
            (&sport, "==", "443".into(), no, yes),
            (&sport, "==", r#"{"range":[1024,65535]}"#.into(), yes, no),
            (&field("udp", "dport"), "==", "443".into(), no, no),
            (&field("udp", "dport"), "!=", "53".into(), no, no),
            (&field("th", "dport"), "==", "443".into(), yes, no),
            (&field("ip", "protocol"), "==", word("tcp"), yes, yes),
            (&field("ip", "ttl"), "==", "1".into(), open, open),
            (&r#"{"tcp option":{"name":"maxseg"}}"#.into(), "==", "1".into(), open, open),
            (&key("l4proto"), "==", word("udp"), no, no),
            (&key("pkttype"), "==", word("broadcast"), no, no),
            (&key("iifname"), "==", word("wan0"), no, yes),
            (&key("iifname"), "!=", word("docker0"), yes, yes),
            (&key("oifname"), "==", word("wan0"), yes, no),
            (&key("mark"), "==", "1".into(), open, open),
            (&ct("state"), "in", word("new"), yes, no),
            (&ct("state"), "in", word("established"), no, yes),
            (&ct("direction"), "==", word("reply"), no, yes),
            (&ct("status"), "in", word("dnat"), no, open),
            (&fib, "==", word("local"), no, no),
            (&fib, "==", word("unicast"), yes, yes),
        ] {
            let packet = |way| Packet { way, hook: "forward", bridge: false, named: true, way_out: Some("wan0") };
            let told = |way| {
                let m = gojson::parse(format!(r#"{{"op":"{op}","left":{left},"right":{right}}}"#).as_bytes()).unwrap();
                match matches(&m, &packet(way)) {
                    Is::Yes => yes,
                    Is::No => no,
                    Is::Open => open,
                }
            };
            assert_eq!((told(Way::Out), told(Way::Back)), (out, back), "{left} {op} {right}");
        }
    }

    #[test]
    fn a_packet_is_followed_through_every_hook() {
        let drop = r#"{"drop":null}"#;
        let to = |at: (&str, &str, &str), rule: String| onward(Some("wan0"), at, &[rule]);
        let nets = |f: &str, right: &str| matching(&format!(r#"{{"payload":{{"protocol":"ip","field":"{f}"}}}}"#), "==", right);
        let ten = r#"{"prefix":{"addr":"10.0.0.0","len":8}}"#;
        assert_eq!(to(("inet", "forward", "accept"), format!("{},{drop}", nets("saddr", ten))), Some(false));
        assert_eq!(to(("inet", "prerouting", "accept"), format!("{},{drop}", nets("saddr", ten))), Some(false));
        // nft's manual: what is not for this computer
        let fib = |op, right| format!("{},{drop}", matching(r#"{"fib":{"result":"type","flags":["daddr","iif"]}}"#, op, right));
        assert_eq!(to(("inet", "prerouting", "accept"), fib("!=", r#"{"set":["local","broadcast","multicast"]}"#)), Some(false));
        assert_eq!(to(("inet", "prerouting", "accept"), fib("==", r#""local""#)), None);
        // spoofed addresses from outside; at the end, the guest's address may have been replaced already
        let spoofed = format!("{},{},{drop}", meta("iifname", "==", "wan0"), nets("saddr", ten));
        assert_eq!(to(("inet", "prerouting", "accept"), spoofed), None);
        assert_eq!(to(("ip", "postrouting", "accept"), format!("{},{drop}", nets("saddr", ten))), None);
        assert_eq!(to(("ip", "postrouting", "accept"), format!("{},{drop}", meta("oifname", "==", "wan0"))), Some(false));
        // an answer is for this computer at first, and conntrack may come later
        assert_eq!(to(("ip", "prerouting", "accept"), format!("{},{drop}", nets("daddr", ten))), None);
        assert_eq!(to(("ip", "prerouting", "accept"), format!("{},{drop}", state(r#""new""#))), None);
        // bridges: the guest's tap, on the way in and on the way back
        let (from, back) = (meta("iifname", "==", "vl-*"), meta("oifname", "==", "vl-*"));
        assert_eq!(to(("bridge", "input", "accept"), format!("{from},{drop}")), Some(false));
        assert_eq!(to(("bridge", "output", "accept"), format!("{back},{drop}")), Some(false));
        assert_eq!(to(("bridge", "output", "drop"), format!("{},{{\"accept\":null}}", meta("obrname", "==", "lb-*"))), None);
        // what comes to this computer itself, or from it, is not on its way through
        for (family, hook) in [("inet", "input"), ("inet", "output"), ("ip6", "forward"), ("bridge", "forward"), ("arp", "input")] {
            assert_eq!(to((family, hook, "drop"), String::new()), None, "{family} {hook}");
        }
    }

    /// Rules for one guest say nothing of the others: neither a drop for it, nor what is done with it before all others are let through.
    #[test]
    fn a_rule_for_one_guest_is_not_about_guests() {
        let rule = |name: &str, verdict: &str| format!(r#"{},{{"{verdict}":null}}"#, meta("iifname", "==", name));
        let on = |policy, rules: &[String]| onward(Some("wan0"), ("inet", "forward", policy), rules);
        let back = format!(r#"{},{{"accept":null}}"#, state(r#""established""#));
        assert_eq!(on("accept", &[rule("lb-iot", "drop")]), None);
        assert_eq!(on("accept", &[rule("lb-*", "drop")]), Some(false));
        assert_eq!(on("drop", &[back.clone(), rule("lb-iot", "drop"), rule("lb-*", "accept")]), None);
        let map = r#"{"vmap":{"key":{"meta":{"key":"iifname"}},"data":{"set":[["lb-iot",{"drop":null}],["lb-*",{"accept":null}]]}}}"#;
        assert_eq!(on("drop", &[back.clone(), map.into()]), None);
        // whoever let one guest through by its name knows how
        assert_eq!(on("drop", &[back.clone(), rule("lb-work", "accept")]), None);
        assert_eq!(on("drop", &[back, rule("virbr0", "accept")]), Some(false));
        assert_eq!(policy("accept", &[&format!("in [{}]", rule("lb-iot", "drop"))]), []);
    }

    /// A check of the way back, as NixOS has it in both kinds of rules: a guest's packets pass it, and the answers.
    #[test]
    fn a_reverse_path_check_is_passed() {
        let fib = |found: bool| matching(r#"{"fib":{"result":"oif","flags":["saddr","mark","iif"]}}"#, "==", &found.to_string());
        let (accept, drop) = (r#"{"accept":null}"#, r#"{"drop":null}"#);
        let at = |policy, rules: &[String]| onward(Some("wan0"), ("inet", "prerouting", policy), rules);
        assert_eq!(at("drop", &[format!("{},{accept}", fib(true))]), None);
        assert_eq!(at("drop", &[format!("{},{accept}", fib(false))]), Some(false));
        assert_eq!(at("accept", &[format!("{},{drop}", fib(false))]), None);
        let xt = r#"{"xt":{"type":"match","name":"rpfilter"}}"#;
        assert_eq!(at("accept", &[format!(r#"{xt},{{"return":null}}"#), drop.into()]), None);
        // (iptables' --invert is not shown)
        assert_eq!(at("accept", &[format!("{xt},{drop}")]), None);
    }

    #[test]
    fn the_way_out_is_read_from_the_kernels_answer() {
        let answer = |kind: u16, attrs: &[(u16, &[u8])]| {
            let mut b = vec![0u8; 28];
            b[16 + 7] = libc::RTN_UNICAST;
            for (k, v) in attrs {
                b.extend([&(4 + v.len() as u16).to_ne_bytes()[..], &k.to_ne_bytes(), v].concat());
                b.resize(align4(b.len()), 0);
            }
            let len = b.len() as u32;
            b[..4].copy_from_slice(&len.to_ne_bytes());
            b[4..6].copy_from_slice(&kind.to_ne_bytes());
            b
        };
        let (table, seven) = ((15, &254u32.to_ne_bytes()[..]), 7u32.to_ne_bytes());
        let good = answer(libc::RTM_NEWROUTE, &[table, (libc::RTA_OIF, &seven), (libc::RTA_PREFSRC, &[10, 0, 0, 2])]);
        assert_eq!(leaves_by(&good), Some(7));
        // no such attribute, a wrong one, an error (which begins with a number as well), and answers that were cut
        assert_eq!(leaves_by(&answer(libc::RTM_NEWROUTE, &[table])), None);
        assert_eq!(leaves_by(&answer(libc::RTM_NEWROUTE, &[(libc::RTA_OIF, &[7])])), None);
        assert_eq!(leaves_by(&answer(2, &[(libc::RTA_OIF, &seven)])), None);
        // (this computer's own address: over lo)
        let mut own = good.clone();
        own[16 + 7] = libc::RTN_LOCAL;
        assert_eq!(leaves_by(&own), None);
        for n in 0..good.len() {
            assert_eq!(leaves_by(&good[..n]), None, "{n}");
        }
        for len in 0..4u8 {
            let mut bad = answer(libc::RTM_NEWROUTE, &[table, (libc::RTA_OIF, &seven)]);
            bad[28..30].copy_from_slice(&u16::from(len).to_ne_bytes());
            assert_eq!(leaves_by(&bad), None);
        }
    }

    /// libvirt and firewalld let every bridge through there when its network starts, where they work with iptables.
    #[test]
    fn the_way_out_that_others_open_counts() {
        let doc = |to: &str| {
            format!(
                r#"{{"nftables":[{{"chain":{{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","policy":"drop"}}}}{to}]}}"#
            )
        };
        let jump = |to: &str| {
            format!(r#",{{"rule":{{"family":"ip","table":"filter","chain":"FORWARD","expr":[{{"jump":{{"target":"{to}"}}}}]}}}}"#)
        };
        let n = |doc: String, host| chains(doc.as_bytes(), host, Need::Internet).len();
        let libvirt = [jump("LIBVIRT_FWX"), jump("LIBVIRT_FWI"), jump("LIBVIRT_FWO")].concat();
        assert_eq!((n(doc(&libvirt), PLAIN), n(doc(&jump("LIBVIRT_FWO")), PLAIN)), (0, 1));
        assert_eq!((n(doc(&jump("FORWARD_dispatch")), PLAIN), n(doc(&jump("FORWARD_IN_ZONES")), PLAIN)), (0, 0));
        assert_eq!((n(doc(""), PLAIN), n(doc(""), Host { by_iptables: true, ..PLAIN })), (1, 0));
        let ufw = jump("ufw-before-forward");
        assert_eq!((n(doc(&ufw), PLAIN), n(doc(&ufw), Host { ufw: true, ..PLAIN })), (1, 0));
    }

    #[test]
    fn a_table_that_is_switched_off_drops_nothing() {
        let n = |flags: &str| {
            let doc = format!(
                r#"{{"nftables":[{{"table":{{"family":"inet","name":"t"{flags}}}}},{{"chain":{{"family":"inet","table":"t","name":"i","type":"filter","hook":"input","policy":"drop"}}}}]}}"#
            );
            chains(doc.as_bytes(), PLAIN, Need::Address).len()
        };
        assert_eq!((n(""), n(r#","flags":["dormant"]"#), n(r#","flags":"dormant""#), n(r#","flags":["owner"]"#)), (1, 0, 0, 1));
    }
}
