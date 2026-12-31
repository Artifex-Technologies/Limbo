//! A firewall that is neither Limbo's nor ufw, and keeps a guest from ever getting its address (docs/HOST-FIREWALL.md):
//! what `limbo doctor` says of it. An accept in a guest's own table does not override a drop in another one.
//!
//! It only reads: the ruleset, as nft prints it in JSON, is followed the way the kernel would take the one packet that
//! starts it all, a guest's DHCP request on its bridge. What that packet looks like is known in every detail; a rule that
//! asks for something else (or that nft cannot show, as iptables' own matches) leaves the answer open, and the line says so.

use crate::gojson::{self, Value};
use std::collections::HashMap;

/// A chain that takes a guest's DHCP request away.
#[derive(Debug, PartialEq)]
pub struct Block {
    /// As nft names it: `inet filter input`.
    pub chain: String,
    /// A rule before it may let the request in, which could not be told.
    pub unsure: bool,
}

/// Every chain of `ruleset` (`nft -j -t list ruleset`) that takes a guest's DHCP request away. With `ufw`, ufw's own chains are
/// left out: Limbo opens each guest's bridge there. So is iptables' INPUT with `by_iptables`: libvirt opens it there
/// ([`libvirt_by_iptables`]).
pub fn blocks(ruleset: &[u8], ufw: bool, by_iptables: bool) -> Result<Vec<Block>, String> {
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
            // chains for IPv6, ARP and network cards never see it, and nat's do not filter
            let sees = matches!(text(c, "family"), "ip" | "inet" | "bridge") && matches!(text(c, "hook"), "prerouting" | "input");
            if sees && text(c, "type") == "filter" && !harmless(text(c, "table")) {
                bases.push(((text(c, "family"), text(c, "table"), text(c, "name")), text(c, "policy") == "drop"));
            }
        } else if let Some(r) = get(item, "rule") {
            if let Some(Value::Array(e)) = get(r, "expr") {
                rules.entry((text(r, "family"), text(r, "table"), text(r, "chain"))).or_default().push(e);
            }
        }
    }
    let mut out = vec![];
    for (name, drops) in bases {
        let mut own = rules.get(&name).into_iter().flatten().flat_map(|r| r.iter());
        if asleep.contains(&(name.0, name.1))
            || (by_iptables && name == ("ip", "filter", "INPUT"))
            || (ufw && own.any(|s| get(s, "jump").is_some_and(|j| text(j, "target").starts_with("ufw-"))))
        {
            continue;
        }
        let mut walk = Walk { rules: &rules, let_in: false, taken: false };
        let unsure = match walk.chain(name, true, 0) {
            End::Accept => continue,
            End::Falls if !drops && !walk.taken => continue,
            End::Falls if !drops => true,
            End::Drop | End::Falls => walk.let_in,
        };
        out.push(Block { chain: format!("{} {} {}", name.0, name.1, name.2), unsure });
    }
    Ok(out)
}

/// Whether libvirt's networks are set (/etc/libvirt/network.conf) to open their bridges with iptables, in the chain INPUT itself,
/// and not in a table of their own.
pub fn libvirt_by_iptables(conf: &str) -> bool {
    conf.lines()
        .filter_map(|l| l.split_once('='))
        .any(|(k, v)| k.trim() == "firewall_backend" && v.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']) == "iptables")
}

/// Tables that are no obstacle, whatever they say while no guest runs: Limbo's own, and firewalld's, where libvirt puts each
/// bridge into the zone `libvirt`, which lets DHCP in.
fn harmless(table: &str) -> bool {
    table.starts_with("limbo_") || table == "firewalld"
}

/// Family, table and chain.
type Name<'a> = (&'a str, &'a str, &'a str);

/// How a chain ends for the request.
#[derive(Clone, Copy, PartialEq)]
enum End {
    Accept,
    Drop,
    /// Nothing decided: on to the rule after the jump, or to the policy.
    Falls,
}

/// Whether a rule's condition is true of the request.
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
    /// A rule may have let the request in.
    let_in: bool,
    /// A rule takes the request away, unless one before it has left the chain.
    taken: bool,
}

/// A verdict as nft has it: its name, and what goes with it.
type Verdict<'a> = (&'a str, &'a Value);

impl<'a> Walk<'a> {
    /// `sure`: that the request comes here at all.
    fn chain(&mut self, name: Name<'a>, sure: bool, deep: usize) -> End {
        // libvirt (and firewalld, when it works with iptables) lets a bridge in there when its network starts
        if deep > DEEPEST || matches!(name, ("ip", "filter", "LIBVIRT_INP" | "INPUT_ZONES")) {
            return if deep > DEEPEST { End::Falls } else { End::Accept };
        }
        let bridge = name.0 == "bridge";
        // open once a rule may have left the chain
        let mut reached = Is::Yes;
        for rule in self.rules.get(&name).into_iter().flatten() {
            let mut is = Is::Yes;
            for s in rule.iter() {
                let Some((what, v)) = first(s) else { continue };
                is = is.and(condition(what, v, bridge));
                if is == Is::No {
                    break;
                }
                let verdicts = match what {
                    "vmap" => in_map(v, bridge),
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
                return certain.then_some(End::Falls);
            }
            "jump" | "goto" => {
                let end = self.chain((at.0, at.1, text(v.1, "target")), sure && is == Is::Yes, deep + 1);
                if v.0 == "goto" {
                    *reached = Is::Open;
                    if certain {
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
        None
    }
}

/// Whether a rule goes on after this statement of it.
fn condition(what: &str, v: &Value, bridge: bool) -> Is {
    match what {
        "match" => matches(v, bridge),
        // the first packet is within a limit, and not over it; one with a name is not shown
        "limit" | "ct count" => match v {
            Value::Object(_) => Is::of(get(v, "inv") != Some(&Value::Bool(true))),
            _ => Is::Open,
        },
        "quota" => Is::Open,
        // what is asked for each member of a set, as a limit for each address
        "set" | "map" | "meter" => {
            get(v, "stmt").map_or(&[][..], list).iter().filter_map(first).fold(Is::Yes, |is, (w, v)| is.and(condition(w, v, bridge)))
        }
        // a match of iptables: nft shows no more than its name
        "xt" if text(v, "type") == "match" && text(v, "name") != "comment" => Is::Open,
        _ => Is::Yes,
    }
}

/// The verdicts that a verdict map may have for the request, and whether it surely is that one.
fn in_map(v: &Value, bridge: bool) -> Vec<(Is, Verdict<'_>)> {
    let Some(key) = get(v, "key") else { return vec![] };
    if another_protocol(key) {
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
        match one(key, k, bridge) {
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
fn matches(m: &Value, bridge: bool) -> Is {
    let (Some(left), Some(right)) = (get(m, "left"), get(m, "right")) else { return Is::Open };
    if another_protocol(left) {
        return Is::No;
    }
    match text(m, "op") {
        "==" | "in" => one(left, right, bridge),
        "!=" => one(left, right, bridge).not(),
        op => match (fact(left, bridge), number(right)) {
            (Fact::Number(a), Some(b)) => Is::of(match op {
                "<" => a < b,
                ">" => a > b,
                "<=" => a <= b,
                ">=" => a >= b,
                _ => return Is::Open,
            }),
            _ => Is::Open,
        },
    }
}

/// Whether what `left` looks at is `right`: a value, a range, a prefix, or one of a set.
fn one(left: &Value, right: &Value, bridge: bool) -> Is {
    if let Some(v) = get(right, "elem").and_then(|e| get(e, "val")) {
        return one(left, v, bridge);
    }
    if let Value::Array(any) = get(right, "set").unwrap_or(right) {
        return Is::any(any.iter().map(|r| one(left, r, bridge)));
    }
    if let (Some(Value::Array(l)), Some(Value::Array(r))) = (get(left, "concat"), get(right, "concat")) {
        return l.iter().zip(r).fold(Is::of(l.len() == r.len()), |is, (l, r)| is.and(one(l, r, bridge)));
    }
    if matches!(right, Value::String(s) if s.starts_with('@')) {
        return Is::Open;
    }
    match fact(left, bridge) {
        Fact::Unknown => Is::Open,
        Fact::Ours(ours) => match right {
            Value::String(s) => Is::of(match s.strip_suffix('*') {
                Some(start) => start.starts_with(ours) || ours.starts_with(start),
                None => s.starts_with(ours),
            }),
            _ => Is::Open,
        },
        Fact::Words(w) => match (right, number(right)) {
            (Value::String(s), _) => Is::of(w.contains(&s.as_str())),
            (_, Some(n)) => Is::of(w.contains(&n.to_string().as_str())),
            _ => Is::Open,
        },
        Fact::Number(n) => match (get(right, "prefix").and_then(prefix).or(get(right, "range").and_then(range)), number(right)) {
            (Some((a, b)), _) => Is::of((a..=b).contains(&n)),
            (_, Some(r)) => Is::of(n == r),
            _ => Is::Open,
        },
    }
}

/// What the request has where a rule looks.
enum Fact {
    /// The interface it comes in on, by how its name begins.
    Ours(&'static str),
    Number(u32),
    /// Any of these names.
    Words(&'static [&'static str]),
    Unknown,
}

/// It looks into a header that the request does not have. nft leaves out that such a rule first asks for the protocol, so its
/// condition is never true, "not port 22" neither.
fn another_protocol(left: &Value) -> bool {
    const OTHERS: [&str; 12] = ["tcp", "icmp", "icmpv6", "igmp", "ip6", "sctp", "dccp", "udplite", "esp", "ah", "comp", "arp"];
    get(left, "payload").is_some_and(|p| OTHERS.contains(&text(p, "protocol")))
        || get(left, "tcp option").is_some()
        || ["concat", "&", "|", "^", "<<", ">>"].iter().any(|k| get(left, k).is_some_and(|v| list(v).iter().any(another_protocol)))
}

/// How a guest's bridge and its tap, a port of the bridge, are named ([`crate::virt::bridge_name`], [`crate::virt::tap_name`]).
/// Tables of the family `bridge` see the tap (`bridge` here), all others the bridge.
const BRIDGE: &str = "lb-";
const TAP: &str = "vl-";
const IPV4: &[&str] = &["ip", "2048"];

fn fact(left: &Value, bridge: bool) -> Fact {
    if let Some(m) = get(left, "meta") {
        return match text(m, "key") {
            "iif" | "iifname" => Fact::Ours(if bridge { TAP } else { BRIDGE }),
            "ibrname" => Fact::Ours(BRIDGE),
            "l4proto" => Fact::Words(&["udp", "17"]),
            "nfproto" => Fact::Words(&["ipv4", "2"]),
            "protocol" => Fact::Words(IPV4),
            "pkttype" => Fact::Words(&["broadcast"]),
            _ => Fact::Unknown,
        };
    }
    if let Some(c) = get(left, "ct") {
        return match text(c, "key") {
            "state" => Fact::Words(&["new"]),
            "status" => Fact::Words(&[]),
            _ => Fact::Unknown,
        };
    }
    if another_protocol(left) {
        return Fact::Words(&[]);
    }
    // the kernel takes 255.255.255.255 and 0.0.0.0 both for broadcast
    if get(left, "fib").is_some_and(|f| text(f, "result") == "type") {
        return Fact::Words(&["broadcast"]);
    }
    if let Some(p) = get(left, "payload") {
        return match (text(p, "protocol"), text(p, "field")) {
            ("udp" | "th", "sport") => Fact::Number(68),
            ("udp" | "th", "dport") => Fact::Number(67),
            ("ip", "protocol") => Fact::Words(&["udp", "17"]),
            ("ip", "saddr") => Fact::Number(0),
            ("ip", "daddr") => Fact::Number(u32::MAX),
            ("ether", "type") => Fact::Words(IPV4),
            _ => Fact::Unknown,
        };
    }
    Fact::Unknown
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
    let (addr, len) = (number(get(v, "addr")?)?, number(get(v, "len")?)?);
    let rest = u32::MAX.checked_shr(len).unwrap_or(0);
    Some((addr & !rest, addr | rest))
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

    fn all(name: &str, ufw: bool) -> Vec<(String, bool)> {
        let b = std::fs::read(format!("{}/testdata/hostfw/{name}.json", env!("CARGO_MANIFEST_DIR"))).unwrap();
        blocks(&b, ufw, false).unwrap().into_iter().map(|b| (b.chain, b.unsure)).collect()
    }
    fn is(name: &str, unsure: bool) -> Vec<(String, bool)> {
        vec![(name.to_string(), unsure)]
    }

    /// What nft prints of firewalls, each of which was asked for an address on a libvirt network like a guest's
    /// (testdata/hostfw/README.md): exactly those that kept it back are named.
    #[test]
    fn the_firewalls_that_keep_a_guest_from_its_address_are_named() {
        assert_eq!(all("libvirt-alone", false), []);
        assert_eq!(all("arch", false), is("inet filter input", false));
        assert_eq!(all("arch-guest-runs", false), is("inet filter input", false));
        // what conntrack and multiport ask for is not in what nft prints
        assert_eq!(all("iptables", false), is("ip filter INPUT", true));
        assert_eq!(all("redhat", false), is("ip filter INPUT", true));
        assert_eq!(all("docker", false), []);
        assert_eq!(all("by-hand", false), is("inet mine in", true));
        assert_eq!(all("firewalld", false), []);
        assert_eq!(all("ufw", true), []);
        assert_eq!(all("ufw", false), is("ip filter INPUT", true));
        assert_eq!(all("ufw-guest-runs", true), []);
        assert_eq!(all("ufw-guest-runs", false), []);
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
        blocks(doc.as_bytes(), false, false).unwrap().into_iter().map(|b| (b.chain, b.unsure)).collect()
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
            blocks(doc.as_bytes(), false, false).unwrap().len()
        };
        assert_eq!(one(r#""family":"ip","table":"raw","name":"p","type":"filter","hook":"prerouting""#), 1);
        assert_eq!(one(r#""family":"inet","table":"t","name":"f","type":"filter","hook":"forward""#), 0);
        assert_eq!(one(r#""family":"ip6","table":"t","name":"i","type":"filter","hook":"input""#), 0);
        assert_eq!(one(r#""family":"inet","table":"limbo_a","name":"i","type":"filter","hook":"input""#), 0);
        // the frame passes a bridge's chains as well, on the guest's tap
        assert_eq!(one(r#""family":"bridge","table":"t","name":"i","type":"filter","hook":"input""#), 1);
        for bad in ["", "{}", "[]", "nonsense", r#"{"nftables":{}}"#] {
            assert!(blocks(bad.as_bytes(), false, false).is_err(), "{bad}");
        }
        assert_eq!(blocks(br#"{"nftables":[1,{"rule":{}},{"chain":3},{"rule":{"expr":[null,{}]}}]}"#, false, false), Ok(vec![]));
    }

    #[test]
    fn a_table_for_bridges_sees_the_guests_tap() {
        let n = |key: &str, name: &str| {
            let rule = matching(&format!(r#"{{"meta":{{"key":"{key}"}}}}"#), "==", &format!("\"{name}\""));
            let doc = format!(
                r#"{{"nftables":[{{"chain":{{"family":"bridge","table":"t","name":"i","type":"filter","hook":"input","policy":"drop"}}}},{{"rule":{{"family":"bridge","table":"t","chain":"i","expr":[{rule},{{"accept":null}}]}}}}]}}"#
            );
            blocks(doc.as_bytes(), false, false).unwrap().len()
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
        let n = |rules: &str, by_iptables| blocks(doc(rules).as_bytes(), false, by_iptables).unwrap().len();
        assert_eq!((n("", false), n("", true)), (1, 0));
        assert_eq!((n(&jump("LIBVIRT_INP"), false), n(&jump("INPUT_ZONES"), false), n(&jump("MINE"), false)), (0, 0, 1));
        assert!(libvirt_by_iptables("# x\nfirewall_backend = \"iptables\" # old\n"));
        for other in ["", "#firewall_backend = \"iptables\"\n", "firewall_backend = \"nftables\"\n"] {
            assert!(!libvirt_by_iptables(other), "{other}");
        }
    }

    #[test]
    fn a_table_that_is_switched_off_drops_nothing() {
        let n = |flags: &str| {
            let doc = format!(
                r#"{{"nftables":[{{"table":{{"family":"inet","name":"t"{flags}}}}},{{"chain":{{"family":"inet","table":"t","name":"i","type":"filter","hook":"input","policy":"drop"}}}}]}}"#
            );
            blocks(doc.as_bytes(), false, false).unwrap().len()
        };
        assert_eq!((n(""), n(r#","flags":["dormant"]"#), n(r#","flags":"dormant""#), n(r#","flags":["owner"]"#)), (1, 0, 0, 1));
    }
}
