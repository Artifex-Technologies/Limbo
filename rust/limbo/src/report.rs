//! The audit log and the quarantine records as a Markdown report (Go: internal/report). Everything that came from a
//! guest, or from a model reading guest data, is escaped here: control characters removed, Markdown and table syntax
//! neutralised, advisories inside a fence their text cannot close.

use crate::events::{self, Event};
use crate::gotext;
use crate::gotime::Time;
use crate::quarantine::{self, Record};
use std::collections::BTreeMap;
use std::fmt::Write;

/// Everything a report is built from.
pub struct Input {
    pub events: Vec<Event>,
    /// Unreadable log lines, reported so a damaged log is not silent.
    pub skipped: usize,
    pub records: Vec<Record>,
    /// Only this guest, when set.
    pub guest: String,
    /// Only what happened on or after this, when not zero.
    pub since: Time,
    pub now: Time,
    /// `--plain` (LIM-23): the timeline in plain words (words.rs) instead of each event's name and details.
    pub words: bool,
}

/// The report as Markdown.
pub fn render(inp: &Input) -> String {
    let evs = filter_events(inp);
    let recs = filter_records(inp);
    let mut b = String::new();
    macro_rules! w {
        ($($a:tt)*) => {{
            let _ = write!(b, $($a)*);
            b.push('\n');
        }};
    }
    w!("# Limbo activity report");
    w!("");
    w!("Generated {}.", inp.now.utc().rfc3339());
    let scope = if inp.guest.is_empty() { "all guests".to_string() } else { format!("guest `{}`", md(&inp.guest)) };
    let period = if inp.since.is_zero() { "the whole log".to_string() } else { format!("since {}", inp.since.utc().rfc3339()) };
    w!("Scope: {scope}, {period}.");
    if inp.skipped > 0 {
        w!("");
        w!(
            "> **{} line(s) in the event log couldn't be read and aren't included here.** The log might be damaged, or something else wrote to it.",
            inp.skipped
        );
    }

    let c = count(&evs, &recs);
    w!("");
    w!("## Summary");
    w!("");
    w!("| | |");
    w!("| --- | --- |");
    w!("| Guests started | {} |", c.starts);
    w!("| Validation runs | {} ({} completed, {} failed, {} timed out) |", c.runs, c.run_done, c.run_failed, c.run_timeout);
    w!("| Quarantines | {} ({} open, {} safe, {} dangerous, {} closed) |", recs.len(), c.open, c.safe, c.dangerous, c.closed);
    w!("| Starts blocked (license gate or quarantine) | {} |", c.gate);
    w!("| Image checksum rejections | {} |", c.image_rejected);
    if c.open > 0 {
        w!("");
        w!("> **{} quarantine(s) are still open and waiting for a person's verdict.**", c.open);
    }

    w!("");
    w!("## Quarantines");
    if recs.is_empty() {
        w!("");
        w!("None in this period.");
    }
    for r in &recs {
        w!("");
        w!("### {} \u{2014} guest `{}` \u{2014} {}", md(&r.id), md(&r.guest), gotext::to_upper(&r.status));
        w!("");
        w!("- Opened: {} by `{}`", r.opened.utc().rfc3339(), md(&r.source));
        w!("- Hold level: {}", md(&r.level));
        w!("- Reason: {}", md(&r.reason));
        if let Some(ev) = &r.evidence {
            for (k, v) in ev {
                w!("- Evidence `{}`: {}", md(k), md(v));
            }
        }
        match &r.verdict {
            Some(v) => w!("- **Verdict: {}** by {} at {}. Note: {}", md(&v.value), md(&v.by), v.time.utc().rfc3339(), md(&v.note)),
            None => w!("- **No verdict yet.** A person has to decide."),
        }
        for a in r.advisory.iter().flatten() {
            w!("");
            w!(
                "Advisory from `{}` at {}. **Untrusted**: an automated opinion based on data from the guest, shown for information only. It didn't change this record.",
                md(&a.source),
                a.time.utc().rfc3339()
            );
            w!("");
            w!("{}", fence(&a.text));
        }
    }

    w!("");
    w!("## Validation runs");
    let runs = run_rows(&evs);
    if runs.is_empty() {
        w!("");
        w!("None in this period.");
    } else {
        w!("");
        w!("| Run | Started | Result | Command (first 80 bytes) |");
        w!("| --- | --- | --- | --- |");
        for r in &runs {
            w!("| {} | {} | {} | `{}` |", md(&r.id), r.started, md(&r.result), md(&clip(r.command.as_bytes(), 80)));
        }
    }

    w!("");
    w!("## Integrity and policy events");
    let mut notable = 0;
    for e in &evs {
        if matches!(
            e.kind.as_str(),
            events::IMAGE_REJECTED
                | events::GATE_BLOCKED
                | events::POLICY_RESTRICT
                | events::POLICY_RELEASE
                | events::POLICY_RESTORE
                | events::LINK_DOWN
                | events::LINK_UP
        ) {
            if notable == 0 {
                w!("");
                w!("| Time | Guest | Event | Detail |");
                w!("| --- | --- | --- | --- |");
            }
            notable += 1;
            w!("| {} | {} | {} | {} |", e.time.utc().rfc3339(), md(&e.guest), md(&e.kind), md(&detail(e)));
        }
    }
    if notable == 0 {
        w!("");
        w!("None in this period.");
    }

    // network mode sinkhole (2026-11-18): only when there is something to show, so other reports stay as they were
    let sink: Vec<&&Event> = evs
        .iter()
        .filter(|e| matches!(e.kind.as_str(), events::SINKHOLE_DNS | events::SINKHOLE_CONNECT | events::SINKHOLE_CAPPED))
        .collect();
    if !sink.is_empty() {
        w!("");
        w!("## Sinkhole");
        w!("");
        w!("What guests in network mode sinkhole asked for. None of it left your computer. **Untrusted**: the guest chose these names and bytes. They're shown escaped.");
        w!("");
        w!("| Time | Guest | Asked for | What it sent |");
        w!("| --- | --- | --- | --- |");
        for e in sink {
            let g = |k: &str| e.get(k).unwrap_or("").to_string();
            let (asked, sent) = match e.kind.as_str() {
                events::SINKHOLE_DNS => (format!("DNS {} {} ({})", g("type"), g("name"), g("proto")), String::new()),
                events::SINKHOLE_CAPPED => (format!("more than {} records: the rest were only counted", g("limit")), String::new()),
                _ => {
                    let dst = if g("dst").is_empty() { "?".to_string() } else { g("dst") };
                    let mut sent = vec![];
                    for (k, label) in [("sni", "TLS name"), ("http", "HTTP"), ("host", "Host"), ("first", "first bytes")] {
                        if !g(k).is_empty() {
                            sent.push(format!("{label}: {}", g(k)));
                        }
                    }
                    (format!("{} {dst}:{}", g("proto"), g("dport")), sent.join("; "))
                }
            };
            w!(
                "| {} | {} | {} | {} |",
                e.time.utc().rfc3339(),
                md(&e.guest),
                md(&clip(asked.as_bytes(), 160)),
                md(&clip(sent.as_bytes(), 200))
            );
        }
    }

    // sample runs whose traffic was kept (LIM-57): only when there are any
    let kept: Vec<&&Event> = evs.iter().filter(|e| e.kind == events::CAPTURE_STOP).collect();
    if !kept.is_empty() {
        w!("");
        w!("## Recorded traffic");
        w!("");
        w!(
            "Network traffic of sample runs, as files for Wireshark. **Untrusted**: the guest chose what's in them. Limbo keeps the newest {}.",
            crate::netcap::KEEP
        );
        w!("");
        w!("| Time | Guest | File | Packets | SHA-256 | Whole |");
        w!("| --- | --- | --- | --- | --- | --- |");
        for e in kept {
            let g = |k: &str| e.get(k).unwrap_or("?").to_string();
            let whole = match (g("ended").as_str(), g("dropped").as_str()) {
                ("run_end", "0") => "yes".to_string(),
                ("run_end", n) => format!("{n} packets missing"),
                ("limit", _) => "no: it reached its size limit".into(),
                (why, _) => format!("no: {why}"),
            };
            let row = [g("file"), g("packets"), g("sha256"), whole].map(|v| md(&clip(v.as_bytes(), 160)));
            w!("| {} | {} | {} |", e.time.utc().rfc3339(), md(&e.guest), row.join(" | "));
        }
    }

    w!("");
    w!("## Timeline");
    if evs.is_empty() {
        w!("");
        w!("No events in this period.");
    } else {
        w!("");
        if inp.words {
            w!("| Time | What happened |");
            w!("| --- | --- |");
            for e in &evs {
                let said = crate::words::sentence(e).unwrap_or_else(|| format!("{} {}", e.kind, String::from_utf8_lossy(&detail(e))));
                w!("| {} | {} |", e.time.utc().rfc3339(), md(&clip(said.as_bytes(), 240)));
            }
        } else {
            w!("| Time | Guest | Event | Detail |");
            w!("| --- | --- | --- | --- |");
            for e in &evs {
                w!("| {} | {} | {} | {} |", e.time.utc().rfc3339(), md(&e.guest), md(&e.kind), md(&clip(&detail(e), 160)));
            }
        }
    }
    b
}

#[derive(Default)]
struct Tally {
    starts: usize,
    runs: usize,
    run_done: usize,
    run_failed: usize,
    run_timeout: usize,
    gate: usize,
    image_rejected: usize,
    open: usize,
    safe: usize,
    dangerous: usize,
    closed: usize,
}

fn count(evs: &[&Event], recs: &[&Record]) -> Tally {
    let mut t = Tally::default();
    for e in evs {
        match e.kind.as_str() {
            events::GUEST_START => t.starts += 1,
            events::RUN_START => t.runs += 1,
            events::RUN_END => match e.get("status").unwrap_or("") {
                "done" => t.run_done += 1,
                "timeout" => t.run_timeout += 1,
                _ => t.run_failed += 1,
            },
            events::GATE_BLOCKED => t.gate += 1,
            events::IMAGE_REJECTED => t.image_rejected += 1,
            _ => {}
        }
    }
    for r in recs {
        match r.status.as_str() {
            quarantine::STATUS_OPEN => t.open += 1,
            quarantine::STATUS_SAFE => t.safe += 1,
            quarantine::STATUS_DANGEROUS => t.dangerous += 1,
            quarantine::STATUS_CLOSED => t.closed += 1,
            _ => {}
        }
    }
    t
}

struct RunRow {
    id: String,
    started: String,
    result: String,
    command: String,
}

fn run_rows(evs: &[&Event]) -> Vec<RunRow> {
    let mut idx: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows: Vec<RunRow> = vec![];
    for e in evs {
        match e.kind.as_str() {
            events::RUN_START => {
                idx.insert(&e.guest, rows.len());
                rows.push(RunRow {
                    id: e.guest.clone(),
                    started: e.time.utc().rfc3339(),
                    result: "unfinished".into(),
                    command: e.get("command").unwrap_or("").into(),
                });
            }
            events::RUN_END => {
                if let Some(&i) = idx.get(e.guest.as_str()) {
                    rows[i].result = e.get("status").unwrap_or("").into();
                    if let Some(code) = e.get("exit_code") {
                        rows[i].result += &format!(" (exit {code})");
                    }
                }
            }
            _ => {}
        }
    }
    rows
}

fn filter_events(inp: &Input) -> Vec<&Event> {
    let mut out: Vec<&Event> = inp
        .events
        .iter()
        .filter(|e| (inp.guest.is_empty() || e.guest == inp.guest) && (inp.since.is_zero() || !e.time.before(&inp.since)))
        .collect();
    out.sort_by_key(|e| e.time); // stable, as Go's SliceStable
    out
}

fn filter_records(inp: &Input) -> Vec<&Record> {
    let mut out: Vec<&Record> = inp
        .records
        .iter()
        .filter(|r| (inp.guest.is_empty() || r.guest == inp.guest) && (inp.since.is_zero() || !r.opened.before(&inp.since)))
        .collect();
    out.sort_by_key(|r| r.opened);
    out
}

/// "k=v k=v", keys sorted.
fn detail(e: &Event) -> Vec<u8> {
    let parts: Vec<String> = e.detail.iter().flatten().map(|(k, v)| format!("{k}={v}")).collect();
    parts.join(" ").into_bytes()
}

/// At most n bytes, then "…" (a character cut in two stays cut, as in Go).
fn clip(s: &[u8], n: usize) -> Vec<u8> {
    if s.len() <= n {
        return s.to_vec();
    }
    let mut out = s[..n].to_vec();
    out.extend_from_slice("\u{2026}".as_bytes());
    out
}

trait Text {
    fn text(&self) -> String;
}
impl Text for str {
    fn text(&self) -> String {
        self.to_string()
    }
}
impl Text for String {
    fn text(&self) -> String {
        self.clone()
    }
}
impl Text for Vec<u8> {
    fn text(&self) -> String {
        gotext::lossy(self)
    }
}

fn invisible(c: char) -> bool {
    matches!(c as u32, 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069)
}

/// Untrusted text made safe for a Markdown line or table cell.
fn md<T: Text + ?Sized>(t: &T) -> String {
    let mut b = String::new();
    for r in t.text().chars() {
        match r {
            '\n' | '\r' | '\t' => b.push(' '),
            c if gotext::is_control(c) || invisible(c) => {}
            c if "\\`*_[]<>#!|~".contains(c) => {
                b.push('\\');
                b.push(c);
            }
            c => b.push(c),
        }
    }
    b
}

/// Text in a code block whose fence is longer than any run of backticks inside it.
fn fence(s: &str) -> String {
    let mut clean = String::new();
    let (mut longest, mut run) = (0, 0);
    for r in s.chars() {
        if gotext::is_control(r) && r != '\n' || invisible(r) {
            continue;
        }
        clean.push(r);
        if r == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let f = "`".repeat(3.max(longest + 1));
    format!("{f}text\n{}\n{f}", clean.trim_end_matches('\n'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str, d: &[(&str, &str)]) -> Event {
        Event {
            time: Time::default(),
            kind: kind.into(),
            guest: "r0000beef".into(),
            detail: Some(d.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()),
        }
    }

    #[test]
    fn sinkhole_section_only_when_there_is_one_and_escaped() {
        let mut inp = Input {
            events: vec![ev("guest.start", &[])],
            skipped: 0,
            records: vec![],
            guest: String::new(),
            since: Time::default(),
            now: Time::default(),
            words: false,
        };
        assert!(!render(&inp).contains("## Sinkhole"));
        inp.events.push(ev("sinkhole.dns", &[("name", "callhome.example"), ("type", "A"), ("proto", "udp")]));
        inp.events.push(ev(
            "sinkhole.connect",
            &[("proto", "tcp"), ("dst", "198.51.100.7"), ("dport", "80"), ("http", "GET /|x HTTP/1.1"), ("first", "`</td>")],
        ));
        let r = render(&inp);
        assert!(r.contains("## Sinkhole"));
        assert!(r.contains("| DNS A callhome.example (udp) |"));
        assert!(r.contains("tcp 198.51.100.7:80 | HTTP: GET /\\|x HTTP/1.1; first bytes: \\`\\</td\\> |"), "{r}");
    }

    #[test]
    fn recorded_traffic_only_when_there_is_some() {
        let stop = |ended: &str, dropped: &str| {
            let kv = [("file", "/s/captures/r0000beef.pcap"), ("packets", "9"), ("sha256", "ab"), ("ended", ended), ("dropped", dropped)];
            let events = vec![ev("guest.start", &[]), ev("capture.stop", &kv)];
            Input { events, skipped: 0, records: vec![], guest: String::new(), since: Time::default(), now: Time::default(), words: false }
        };
        let r = render(&stop("run_end", "0"));
        assert!(r.contains("## Recorded traffic") && r.contains("**Untrusted**"), "{r}");
        assert!(r.contains(" | 9 | ab | yes |"), "{r}");
        assert!(render(&stop("run_end", "3")).contains(" | 9 | ab | 3 packets missing |"));
        assert!(render(&stop("limit", "0")).contains("no: it reached its size limit |"));
        let mut none = stop("run_end", "0");
        none.events.pop();
        assert!(!render(&none).contains("## Recorded traffic"));
    }

    /// LIM-23: with --plain the timeline says each event in a sentence, the guest's own words escaped as everywhere.
    #[test]
    fn the_timeline_in_plain_words() {
        let inp = Input {
            events: vec![
                ev("guest.start", &[]),
                ev("sinkhole.dns", &[("name", "call|home*.example"), ("type", "A"), ("proto", "udp")]),
                ev("made.up", &[("x", "1")]),
            ],
            skipped: 0,
            records: vec![],
            guest: String::new(),
            since: Time::default(),
            now: Time::default(),
            words: true,
        };
        let r = render(&inp);
        assert!(r.contains("| Time | What happened |"), "{r}");
        assert!(r.contains("Guest r0000beef started."), "{r}");
        assert!(r.contains("asked for the name call\\|home\\*.example (A). The guest chose that name."), "{r}");
        assert!(r.contains("made.up x=1"), "{r}");
        assert!(!r.contains("| Time | Guest | Event | Detail |"));
    }

    /// LIM-7: a sample run's suggested ATT&CK techniques, in the timeline's details and in plain words.
    #[test]
    fn a_sample_runs_suggested_techniques() {
        let end = ev("run.end", &[("status", "done"), ("exit_code", "0"), ("suggested", "T1055,T1055.008")]);
        let mut inp = Input {
            events: vec![end],
            skipped: 0,
            records: vec![],
            guest: String::new(),
            since: Time::default(),
            now: Time::default(),
            words: false,
        };
        let r = render(&inp);
        assert!(r.contains("suggested=T1055,T1055.008"), "{r}");
        inp.words = true;
        let r = render(&inp);
        assert!(r.contains("suggest the ATT&CK techniques T1055, T1055.008 (not verified)"), "{r}");
    }
}
