//! Reading the Go fixtures (testdata/parity/*.json).

use serde_json::Value;

pub fn fixture(name: &str) -> Vec<Value> {
    let path = format!("{}/../../testdata/parity/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let b = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let v: Value = serde_json::from_slice(&b).unwrap_or_else(|e| panic!("{path}: {e}"));
    v["cases"].as_array().cloned().unwrap_or_default()
}

pub fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// The start of a qcow2 file for a disk of 10 GiB with nothing on it: a start reads the size of its image there (LIM-61).
#[allow(dead_code)] // (not every test needs it)
pub fn image() -> Vec<u8> {
    let mut f = vec![0u8; 512];
    f[..8].copy_from_slice(b"QFI\xfb\0\0\0\x03");
    f[24..32].copy_from_slice(&(10u64 << 30).to_be_bytes());
    f
}

/// The text for Go's fixtures, whose image was "abc": [`image`] has another checksum, and since LIM-61 `qemu-img` is not told to open it
/// (`create -u` with the size) and opens a guest's own disk alone.
#[allow(dead_code)] // (not every test needs it)
pub fn as_go_had_it(text: &str) -> String {
    let text = text.replace(&sum(&image()), &sum(b"abc")).replace(&*String::from_utf8_lossy(&image()), "abc");
    // (libvirt is told that nothing lies below the image)
    let text = text.replace("        <backingStore></backingStore>\n", "");
    let text = in_sockets(&text);
    // (its tables did not last, LIM-77)
    let text = text.replace("  flags persist;\n", "");
    // (a guest that keeps its disk keeps its UUID, LIM-60: Go's had another one at each start, which libvirt made up)
    let lines = text.split('\n').filter(|line| !line.starts_with("  <uuid>") && !line.starts_with("destroy table inet ")).map(|line| {
        let line = line.replace("qemu-img create -u -f qcow2 -b", "qemu-img create -f qcow2 -b").replace(".qcow2 10737418240", ".qcow2");
        let Some((before, disk)) =
            line.split_once("qemu-img resize json:{\"driver\":\"qcow2\",\"file\":{\"driver\":\"file\",\"filename\":\"")
        else {
            return line;
        };
        format!("{before}qemu-img resize -f qcow2 {}", disk.replacen("\"},\"backing\":null}", "", 1))
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// Go's own calls without the way in which it replaced a table: Limbo makes it anew with `destroy` (LIM-77).
#[allow(dead_code)] // (not every test needs it)
pub fn tables_made_anew(calls: &str) -> String {
    let lines: Vec<&str> = calls.split('\n').collect();
    let replaced = |i: usize| lines.get(i + 1).is_some_and(|l| l.strip_prefix("delete ") == Some(lines[i]));
    let kept = (0..lines.len()).filter(|&i| !replaced(i) && !(i > 0 && replaced(i - 1)));
    kept.map(|i| lines[i]).collect::<Vec<_>>().join("\n")
}

/// Whether a command (its program left out or not) is about ufw's rule for the answer to a guest's DHCP request, which Go did not have
/// (LIM-79).
#[allow(dead_code)] // (not every test needs it)
pub fn lets_the_address_out(command: &str) -> bool {
    command.contains("allow out on lb-") && command.contains(" to any port 68 proto udp")
}

/// A Windows guest's definition as Go wrote it: its processors were not the cores of one socket (LIM-69).
#[allow(dead_code)] // (not every test needs it)
pub fn in_sockets(definition: &str) -> String {
    let lines: Vec<&str> = definition.split('\n').filter(|line| !line.starts_with("    <topology sockets=\"1\" ")).collect();
    lines.join("\n").replace("<cpu mode=\"host-passthrough\">\n  </cpu>", "<cpu mode=\"host-passthrough\"></cpu>")
}

/// The other way round, for a manifest of the fixtures.
#[allow(dead_code)] // (not every test needs it)
pub fn on_our_image(manifest: &str) -> String {
    manifest.replace(&sum(b"abc"), &sum(&image()))
}

#[allow(dead_code)] // (not every test needs it)
fn sum(b: &[u8]) -> String {
    limbo::sys::hex(&<sha2::Sha256 as sha2::Digest>::digest(b))
}

/// Compares and collects differences, so one run reports all of them.
#[derive(Default)]
pub struct Diffs {
    pub n: usize,
    pub bad: Vec<String>,
    /// The fixture has texts that Limbo says in other words now (testdata/parity/reworded.json).
    pub reworded: bool,
}

/// What Limbo changed on purpose after the Go build left (docs/RUST_PORT.md "Changed since the Go build left"): Go's
/// text on the left is read as the right before comparing. Nothing else may differ.
pub const INTENDED: &[(&str, &str)] = &[
    // no guest has a channel for a guest agent (LIM-68, 2026-12-29)
    ("    <channel type=\"unix\">\n      <target type=\"virtio\" name=\"org.qemu.guest_agent.0\"></target>\n    </channel>\n", ""),
    // network mode sinkhole (2026-11-18, docs/SINKHOLE.md)
    ("must be none, allowlist or internet-only", "must be none, allowlist, internet-only, or sinkhole"),
    ("none, internet-only, or allowlist with at least one", "none, internet-only, sinkhole, or allowlist with at least one"),
    ("--network none|internet-only|allowlist ", "--network none|internet-only|sinkhole|allowlist "),
    (
        "set (root): none, internet-only, or allowlist (with --allow)",
        "set (root): none, internet-only, sinkhole, or allowlist (with --allow)",
    ),
    ("use a sealed profile with allow_sample (no network,", "use a sealed profile with allow_sample (network none or sinkhole,"),
    // limbo report --plain (LIM-23, 2026-11-25): the report's flag list names it
    (
        "    \twrite to this file instead of stdout\n  -since string",
        "    \twrite to this file instead of stdout\n  -plain\n    \tthe timeline in plain words, one sentence an event\n  -since string",
    ),
    // limbo settings defaults (LIM-22 and YGG-139, 2026-11-25): the settings command's usage names it
    ("limbo settings password on|off (root)\n", "limbo settings password on|off (root) | limbo settings defaults CPUS MEMORY_MB (root)\n"),
    // limbo instance snapshots (LIM-21, 2026-12-01): the instance command's usage and its --yes name them
    (
        "| free-space NAME [--yes] | add MANIFEST",
        "| free-space NAME [--yes] | snapshots NAME | snapshot NAME | restore NAME ID [--yes] | forget-snapshot NAME ID [--yes] | add MANIFEST",
    ),
    ("free-space: do not ask", "free-space, restore, forget-snapshot: do not ask"),
    // limbo instance start --no-network (LIM-37, 2026-12-02): the instance command's usage and flag list name it
    ("| start NAME | stop NAME |", "| start NAME [--no-network] | stop NAME |"),
    (
        "(with --allow); from the guest's next start\n  -owner string",
        "(with --allow); from the guest's next start\n  -no-network\n    \tstart: this start only, with no network at all (a member of \
         limbo-users needs no password for it, unless the guest gets devices or a shared folder it can write to)\n  -owner string",
    ),
    // limbo instance open and shortcut (LIM-45, 2026-12-13): the instance command's usage and flag list name them
    (
        "limbo instance list | show NAME | start NAME",
        "limbo instance list | show NAME | open NAME | shortcut NAME [--label TEXT] [--remove] | start NAME",
    ),
    (
        "(grows only)\n  -json\n    \tprint the server's JSON answer\n  -memory-mb int\n",
        "(grows only)\n  -json\n    \tprint the server's JSON answer\n  -label string\n    \tshortcut: its name in the app list (default: Windows for a Windows \
         guest, else the instance's name)\n  -memory-mb int\n",
    ),
    (
        "(default: the sudo user)\n  -shared-folder string\n",
        "(default: the sudo user)\n  -remove\n    \tshortcut: delete it instead\n  -shared-folder string\n",
    ),
    // limbo wine --evidence (LIM-13, 2026-12-01): the wine command's flag list names it
    (
        "in the program's environment (repeatable)\n  -headless\n",
        "in the program's environment (repeatable)\n  -evidence\n    \trecord what the program changed in its prefix (files added, \
         removed, changed; registry keys and values) in the run's folder\n  -headless\n",
    ),
    // limbo wine --internet and --allow (LIM-13, 2026-12-02): the flag list names them, and the network errors name the
    // four modes (a profile's and the sandbox's; raw, and escaped inside JSON)
    (
        "(Windows programs with Wine, inside a sandbox)\n  -arch string\n",
        "(Windows programs with Wine, inside a sandbox)\n  -allow value\n    \tHOST[:PORT],... a network of the sandbox's own through pasta that reaches only these (repeatable)\n  -arch string\n",
    ),
    (
        "    \tno display and no sound: console programs in the background\n  -network\n",
        "    \tno display and no sound: console programs in the background\n  -internet\n    \ta network of the sandbox's own through pasta: the internet, not this computer's networks or its local services\n  -network\n",
    ),
    (r#"network must be "none" or "host" (finer network rules are not built yet)"#, r#"network must be "none", "internet", "allow", or "host""#),
    (r#"network must be "none" or "host""#, r#"network must be "none", "internet", "allow", or "host""#),
    (
        r#"network must be \"none\" or \"host\" (finer network rules are not built yet)"#,
        r#"network must be \"none\", \"internet\", \"allow\", or \"host\""#,
    ),
    (r#"network must be \"none\" or \"host\""#, r#"network must be \"none\", \"internet\", \"allow\", or \"host\""#),
    // limbo wine --dxvk and --vkd3d-proton, and limbo wine-tools (LIM-9, 2026-12-02): the wine command's flag list names
    // them, and limbo's usage the fetch
    (
        "    \tprint the sandbox and the steps; change nothing\n  -env value\n",
        "    \tprint the sandbox and the steps; change nothing\n  -dxvk\n    \tDXVK (Direct3D 8 to 11 through Vulkan) in the prefix, \
         from the release limbo wine-tools fetch keeps\n  -env value\n",
    ),
    (
        "(processes, DLLs, network use, services) in the run's folder\n  -windows string\n",
        "(processes, DLLs, network use, services) in the run's folder\n  -vkd3d-proton\n    \tVKD3D-Proton (Direct3D 12 through \
         Vulkan) in the prefix, from the release limbo wine-tools fetch keeps\n  -windows string\n",
    ),
    ("| limbo wine [options] -- PROGRAM [ARGS]\n", "| limbo wine [options] -- PROGRAM [ARGS] | limbo wine-tools fetch [dxvk] [vkd3d-proton]\n"),
    // limbo virtio-win fetch (LIM-55, 2026-12-25): limbo's usage names it
    (
        "| limbo wine-tools fetch [dxvk] [vkd3d-proton]\n",
        "| limbo wine-tools fetch [dxvk] [vkd3d-proton] | limbo virtio-win fetch\n",
    ),
    // limbo's usage names limbo forget (LIM-34, 2026-12-22) limbo disks (LIM-71, 2026-12-30) and limbo new (LIM-72, the same day)
    ("| limbo passthrough ... | limbo analyze FILE", "| limbo passthrough ... | limbo forget NAME [--delete-disk] | limbo disks [remove FILE] | limbo analyze FILE"),
    ("<manifest> [args] | limbo serve | limbo quarantine", "<manifest> [args] | limbo new [DISTRIBUTION [NAME]] | limbo serve | limbo quarantine"),
    // limbo doctor reports pasta and nft (LIM-13, 2026-12-02): two lines after bubblewrap's, keyed on bubblewrap's line
    // and wine's after it (the CLI differential's doctor hosts have bubblewrap, pasta and nft, or none of the three)
    (
        "Wine run is in)\n  ok       wine\n",
        "Wine run is in)\n  ok       pasta (passt; the network of the sandbox's own for --internet and --allow)\n  ok       nft (the filter of \
         that network)\n  ok       wine\n",
    ),
    (
        "Wine run is in)\n  NOTE     Wine is not installed",
        "Wine run is in)\n  ok       pasta (passt; the network of the sandbox's own for --internet and --allow)\n  ok       nft (the filter of \
         that network)\n  NOTE     Wine is not installed",
    ),
    (
        "(sudo pacman -S bubblewrap)\n  ok       wine\n",
        "(sudo pacman -S bubblewrap)\n  NOTE     pasta (passt) is not installed: limbo wine --internet and --allow refuse to run without it (sudo \
         pacman -S passt)\n  NOTE     nft is not installed: limbo wine --internet and --allow refuse to run without it (sudo \
         pacman -S nftables)\n  ok       wine\n",
    ),
    (
        "(sudo pacman -S bubblewrap)\n  NOTE     Wine is not installed",
        "(sudo pacman -S bubblewrap)\n  NOTE     pasta (passt) is not installed: limbo wine --internet and --allow refuse to run without it (sudo \
         pacman -S passt)\n  NOTE     nft is not installed: limbo wine --internet and --allow refuse to run without it (sudo \
         pacman -S nftables)\n  NOTE     Wine is not installed",
    ),
];

/// The texts that Limbo says in other words than Go did (LIM-82): testdata/parity/reworded.json, each [Go's text, ours]. `{1}`,
/// `{2}` ... stand for what differs each time, which can be a text of the list itself, and never goes over the end of a line or of a
/// JSON string. rust/parity/reworded.py reads the same file in the same way for the differential runs.
fn entries() -> &'static [(String, String)] {
    static ENTRIES: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();
    ENTRIES.get_or_init(|| {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/parity/reworded.json");
        let list: Vec<(String, String)> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        // as it stands in a JSON document, and in one of Go's, with <, >, and & as \u00..
        let escaped = |s: &str| {
            let quoted = serde_json::to_string(s).unwrap();
            quoted[1..quoted.len() - 1].to_string()
        };
        let mut in_json: Vec<_> = list.iter().map(|(go, ours)| (escaped(go), escaped(ours))).collect();
        for c in ['<', '>', '&'] {
            let as_go = |s: &str| s.replace(c, &format!("\\u{:04x}", c as u32));
            let more: Vec<_> =
                in_json.iter().filter(|(go, ours)| go.contains(c) || ours.contains(c)).map(|(go, ours)| (as_go(go), as_go(ours))).collect();
            in_json.extend(more);
        }
        in_json.retain(|e| !list.contains(e));
        // (the one that says the most first: one sentence can begin with another one)
        let mut all: Vec<(String, String)> = list.into_iter().chain(in_json).collect();
        all.sort_by_key(|(go, _)| std::cmp::Reverse(pieces(go).0.concat().len()));
        all
    })
}

/// The pieces of an entry between its `{1}`, `{2}` ..., and those numbers.
fn pieces(mut text: &str) -> (Vec<&str>, Vec<u8>) {
    let (mut between, mut numbers) = (vec![], vec![]);
    while let Some(at) = text.as_bytes().windows(3).position(|w| w[0] == b'{' && w[1].is_ascii_digit() && w[2] == b'}') {
        between.push(&text[..at]);
        numbers.push(text.as_bytes()[at + 1]);
        text = &text[at + 3..];
    }
    between.push(text);
    (between, numbers)
}

/// Go's text with every text of the list as Limbo says it now.
fn in_our_words(text: &str) -> String {
    let list: Vec<_> = entries().iter().map(|(go, ours)| (pieces(go), pieces(ours))).filter(|(go, _)| text.contains(go.0[0])).collect();
    let (mut out, mut rest) = (String::new(), text);
    'text: while let Some(c) = rest.chars().next() {
        for ((go, go_numbers), (ours, our_numbers)) in &list {
            let Some(mut after) = rest.strip_prefix(go[0]) else { continue };
            let mut values = vec![];
            for piece in &go[1..] {
                let Some((value, more)) = after.split_once(piece).filter(|(value, _)| !value.contains('\n') && !value.contains("\",\""))
                else {
                    break;
                };
                values.push(value);
                after = more;
            }
            if values.len() != go_numbers.len() {
                continue;
            }
            out.push_str(ours[0]);
            for (number, piece) in our_numbers.iter().zip(&ours[1..]) {
                out.push_str(&in_our_words(values[go_numbers.iter().position(|n| n == number).unwrap()]));
                out.push_str(piece);
            }
            rest = after;
            continue 'text;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// "WHAT. Remedy: what to do", as Go put the two together, is two plain sentences here (LIM-83).
fn in_two_sentences(text: &str) -> String {
    let mut parts = text.split(". Remedy: ");
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |all, remedy| format!("{all}. {}", limbo::capital(remedy)))
}

impl Diffs {
    pub fn eq(&mut self, what: &str, got: &str, want: &str) {
        let mut want = want.to_string();
        for (go, now) in INTENDED {
            want = want.replace(go, now);
        }
        if self.reworded {
            want = in_two_sentences(&in_our_words(&want));
        }
        let want = want.as_str();
        self.n += 1;
        if got != want {
            // the first difference with some context, so a long document stays readable
            let at = got.bytes().zip(want.bytes()).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
            let win = |s: &str| {
                let mut a = at.saturating_sub(60);
                while !s.is_char_boundary(a) {
                    a -= 1;
                }
                let mut b = (at + 60).min(s.len());
                while !s.is_char_boundary(b) {
                    b -= 1;
                }
                s[a..b].to_string()
            };
            let what: String = what.chars().take(160).collect();
            self.bad.push(format!("{what}\n  at byte {at}\n  got:  {:?}\n  want: {:?}", win(got), win(want)));
        }
    }
    pub fn done(self, name: &str) {
        if !self.bad.is_empty() {
            let shown: Vec<&String> = self.bad.iter().take(25).collect();
            panic!(
                "{name}: {} of {} comparisons differ from Go:\n{}",
                self.bad.len(),
                self.n,
                shown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n")
            );
        }
        eprintln!("{name}: {} comparisons, all equal to Go", self.n);
    }
}
