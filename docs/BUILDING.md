# Building, testing and measuring Limbo

```
(cd rust && cargo build --release --locked)  # rust/target/release/limbo-rs is limbo (the package installs it as /usr/bin/limbo)
(cd rust && cargo test --locked)
```

## What is verified

**Status: working for Linux guests, verified against real guests; Windows was
installed and run for real on a guest with a BIOS only, not yet on one with UEFI
and a TPM.** Linux guests boot under libvirt/KVM with
per-guest firewalls that were tested from inside the guest; quarantine, human
verdicts, validation runs and the Heimdall/Sarina integrations were tested with a
real daemon, real sockets, real unprivileged users and real systemd units. See
[ARCHITECTURE.md](ARCHITECTURE.md) section 12 for exactly what is and
is not verified.

## How it is tested

Every change to the Rust code runs the `rust` workflow: formatting, clippy, the tests, and the
differential runs, in which the Rust daemon and CLI and the last Go limbo get the same socket traffic and must answer the
same; it also puts a sinkhole guest's real firewall tables in a throwaway network namespace to show an analysis network
reaches nothing else, and audits the dependencies. The method and the numbers are in [RUST_PORT.md](RUST_PORT.md);
the real-guest tests are the `scripts/integration-*.sh` runs that [ARCHITECTURE.md](ARCHITECTURE.md) section 12
describes.

## Why Rust: measured

Old: the Go limbo of `86a479f`, the last commit with the Go sources (`rust/parity/go-limbo.sh` builds it, `CGO_ENABLED=0`).
New: the Rust release build. Same computer, measured 2026-11-25; change is new against old, so a minus is a gain.

**The daemon** (`limbo serve`), both in the daemon differential's namespaces with the same fake tools, the same 109
requests (validation and sample runs among them) and the same NFLOG traffic (`rust/parity/daemon-differential.py`; it
compares every answer, event, host command and state file, and found no difference):

| | Go | Rust | Change |
| --- | --- | --- | --- |
| memory after start (RSS / PSS) | 13.5 / 13.5 MB | 3.7 / 1.6 MB | −73 % / −88 % |
| memory after the requests (RSS / PSS) | 19.5 / 19.4 MB | 4.6 / 2.4 MB | −76 % / −88 % |
| threads | 9 | 1 | |
| idle (5 s here, 60 s on 2026-11-10): CPU, context switches | 0, 0 | 0, 0 | both sleep until a socket or NFLOG wakes them |

On my PC the installed daemon has stayed at about 4 MB resident and one thread after hours of use (the Go one grew to 18.8 MB).

**The command line**, on commands that need no daemon and no root (`rust/parity/measure-cli.py`: a small C launcher reports
wall time, CPU and peak RSS from `wait4`; 30 runs each, alternating, at nice 19; the median, p10-p90 in brackets; the floor,
`/usr/bin/true`, is 0.43 ms and 1.7 MB; the outputs are the same):

| Command | Go | Rust | Change | peak RSS Go → Rust |
| --- | --- | --- | --- | --- |
| no arguments (the usage) | 1.94 ms (1.71-2.09) | 0.60 ms (0.57-0.68) | −69 % | 10.7 → 2.8 MB |
| `validate` a manifest | 2.16 ms (1.99-2.40) | 0.71 ms (0.67-0.75) | −67 % | 10.9 → 3.8 MB |
| `plan` a manifest (domain XML, firewall rules) | 2.25 ms (1.90-2.41) | 0.75 ms (0.69-0.78) | −67 % | 10.9 → 4.0 MB |
| `doctor` (starts the tools it checks) | 5.16 ms (4.88-5.44) | 3.52 ms (3.36-3.66) | −32 % | 10.7 → 3.8 MB |

Most of a short Go command's time is starting the Go runtime. **Size:** 9.0 MB stripped for Go, 2.6 MB for Rust, the one
binary with the daemon and every command (Wine's sandbox, the network capture and the passthrough checks included).

**What the port found in the old code** (docs/RUST_PORT.md): `license.Check` and `limbo seed` depended on Go's map order
(which file a failed check named, what a failed write left behind), and a restart of the daemon lifted the passthrough
block (`RuntimeDirectory=limbo` empties /run/limbo; the marker now lives in the state folder and names its boot). Each was
fixed in Go and Rust alike. The differential runs also caught the port's own first-build mistakes before the switch (runs
of bad bytes in guest output, a killed command's exit, a command's end noticed only every 25 ms, now a pidfd). What
differs on purpose, and every proof: [RUST_PORT.md](RUST_PORT.md).

## Version

`VERSION` is Limbo's own version; its number goes up once a week if something in it changed. Its package is `limbo-git` `VERSION-<build number>`. How the numbers work and how to make a release: [Labyrinth_OS docs/VERSIONING.md](https://github.com/Artifex-Technologies/Labyrinth_OS/blob/main/docs/VERSIONING.md).
