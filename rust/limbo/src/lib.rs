//! Limbo's always-on daemon (`limbo serve`) in Rust. The Go packages it replaces are named in each module; the Go code
//! stays the reference, and its behaviour is pinned by the fixtures in testdata/parity (docs/RUST_PORT.md).
#![allow(clippy::type_complexity, clippy::too_many_arguments, clippy::collapsible_match)]

pub mod gojson;
pub mod gotext;
pub mod gotime;
pub mod osuser;
pub mod sys;
pub mod tables;
pub mod tz;

pub mod events;
pub mod manifest;
pub mod quarantine;
pub mod report;
pub mod settings;

pub mod disk;
pub mod distros;
pub mod hostfw;
pub mod machine;
pub mod pinned;
pub mod policy;
pub mod provision;
pub mod virt;
pub mod virtio;

pub mod engine;
pub mod exchange;
pub mod hostpolicy;
pub mod image;
pub mod instances;
pub mod launch;
pub mod layer;
pub mod license;
pub mod marks;
pub mod netcap;
pub mod runs;
pub mod share;
pub mod sinkhole;

pub mod flowmem;
pub mod flows;
pub mod usbcap;
pub mod wine;

pub mod api;
pub mod attackhints;
pub mod cli;
pub mod harmless;
pub mod http;
pub mod serve;
pub mod viewer;
pub mod views;
pub mod words;

pub mod fuzzing;

/// A refusal with a stable code, a plain message, a one-line remedy and (when it has one) the HTTP status it maps to:
/// Go's runs.Error, instances.Error, exchange.Error, api.apiError and api.badRequest in one shape.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub status: Option<u16>,
    pub code: String,
    pub message: String,
    pub remedy: String,
    /// The fixed sentence a skipped profile shows (runs only).
    pub short: String,
}

impl Refusal {
    pub fn new(status: Option<u16>, code: &str, remedy: &str, message: String) -> Refusal {
        Refusal { status, code: code.into(), message, remedy: remedy.into(), short: String::new() }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, and_then(&self.message, &self.remedy))
    }
}

/// What happened and what to do about it, as the two sentences that a person reads.
pub fn and_then(what: &str, remedy: &str) -> String {
    if remedy.is_empty() {
        what.into()
    } else {
        format!("{what}. {}", capital(remedy))
    }
}

/// The text with its first letter as a capital one.
pub fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// The audit log's detail: strings only, written with sorted keys (Go's map order in JSON).
pub type Detail = std::collections::BTreeMap<String, String>;

/// Builds a [`Detail`] from pairs.
pub fn detail<const N: usize>(pairs: [(&str, &str); N]) -> Detail {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}
