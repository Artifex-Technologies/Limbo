//! The Go CLI's socket-client commands (quarantine, settings, instance, license, exchange), ported (docs/RUST_PORT.md
//! step 6): the pieces their output is made of (`flags`, `tabw`, `text`, pinned by `testdata/parity/cli.json`), the
//! HTTP client over the unix socket (`url`, `client`, pinned by `testdata/parity/cliclient.json`), and the commands
//! themselves (`commands`, compared with the Go binary by rust/parity/cli-differential.py).

pub mod act;
pub mod after_update;
pub mod analyze;
pub mod capture;
pub mod client;
pub mod commands;
pub mod disks;
pub mod end_throwaway;
pub mod flags;
pub mod forget;
pub mod goexec;
pub mod harmless;
pub mod image;
pub mod local;
pub mod net;
pub mod new;
pub mod open;
pub mod passthrough;
pub mod seed;
pub mod setup;
pub mod tabw;
pub mod text;
pub mod url;
pub mod view;
pub mod viewer;
pub mod wine;
