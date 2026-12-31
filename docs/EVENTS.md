# Limbo event log (contract with Heimdall)

Path: `<state-dir>/events.jsonl` (default `~/.local/state/limbo/`; under
`limbo serve`, `/var/lib/limbo/state/`). Append-only, one JSON object per line,
synced after every write. Heimdall reads it and must never write to it.

Permissions under `limbo serve`: mode `0640`, group `limbo-heimdall`, with the
state directory traversable (`x`) but not listable, so Heimdall can open the file
by its exact path and read nothing else. Everything else under the state
directory (quarantine records, manifest copies, evidence) stays root-only.

```json
{"time":"2026-10-04T12:00:00Z","kind":"guest.start","guest":"analysis","detail":{"k":"v"}}
```

`detail` is a flat map of strings. Adding a kind or a detail key is
backwards compatible; renaming or removing either is a contract change and needs
`CONTRACT:` in the commit message plus a matching change in Heimdall.

## Guest lifecycle

| kind | when | detail |
| --- | --- | --- |
| `image.verified` | base image checksum matched | `sha256`, `check` (since 2026-11-09: `full` when the image was hashed in full, `record` when a root-owned proof of an earlier full hash vouched for the unchanged file; see "Base image proofs" below) |
| `image.rejected` | checksum mismatch, or a missing or unreadable image; nothing else was touched | `reason` |
| `gate.blocked` | Windows guest lacked ISO/license, or its machine does not fit its disk, its seed CD or this computer, or one with UEFI and a TPM was left behind (both LIM-54, since 2026-12-23), or its disk or its seed CD is for the other kind of disk than its manifest (`virtio`, LIM-55, since 2026-12-25), or the guest runs already, or libvirt did not say who runs (LIM-62, since 2026-12-24; that the daemon refuses to start an instance for one of these two reasons is only in its answer, unless the guest was started between the daemon's look and its own start), or a file or folder that its manifest names is not of the right kind, or is where others than root choose it (LIM-61, since 2026-12-24), or the guest is quarantined | `reason` |
| `guest.define` | before network/domain definition | `os`, `network` |
| `policy.apply` | before the firewall table loads | `table` |
| `guest.start` | before the guest is started | — |
| `app.launch` | before the display client starts | `app` |
| `guest.stop` | before teardown | — |
| `guest.forget` | `limbo forget` (LIM-34, since 2026-12-22): before what a guest started by hand left is deleted | `files` (each path in quotes, a space between), `user` (who ran sudo) |
| `image.fetch` | `limbo new` (LIM-72, since 2026-12-30) or `limbo viewer setup` (LIM-73), in the log of the person who runs it: a distribution's image was fetched and is the right one, was there already, or what came was refused | `distribution`, `url`, `result` (`fetched`, `already_here` or `refused`), `sha256`, `signed` (the day of the signature, or `no`), `build` (Debian's build number), `reason` (when refused) |
| `viewer.image` | the image that files are opened in was made or made anew, or could not be (LIM-73, since 2026-12-30) | `result` (`made` or `failed`), `base`, `sha256` (when made), `reason` (when failed) |
| `view.open` | `limbo view` (LIM-73, since 2026-12-30) or `limbo harmless` (LIM-75; twice with `--text`, LIM-80), which the service cannot tell apart: before the guest that a file is opened in is started; the file's name is not in it, and the service does not know it | `network` (`none` or `internet-only`), `by` (the account that asked, also with the password) |
| `view.close` | that guest and all of it are gone, or could not be taken down; also when `limbo serve` finds one at its start that a crash left | `result` (`gone` or `failed`), `reason` (when failed) |
| `disk.remove` | `limbo disks remove` (LIM-71, since 2026-12-30): before a disk or base image that nobody uses is deleted; the guest is the disk's by its name, empty for a base image | `path`, `what` (`base image`, `guest's disk` or `throwaway disk`), `bytes` (what that frees), `user` (who ran sudo) |
| `policy.remove` | after the firewall table is removed | — |

Events are written *before* the action they describe, so a crash mid-action
still leaves the intent on record.

### Base image proofs (2026-11-09; docs/ARCHITECTURE.md section 12.1)

A base image is hashed in full once; later starts skip the hash while the file provably has not changed
(`image.verified` with `check` = `record`). `limbo image verify`, run weekly by `limbo-image-verify.timer`, hashes every
proven image in full again. When one no longer hashes to what it was proven to have, it is refused (no start skips the
hash for it again; a start hashes it against its manifest, which refuses it) and the check writes:

| kind | when | detail |
| --- | --- | --- |
| `image.rejected` | the weekly check found a proven image changed (once per finding, not every week) | `reason` (a sentence naming the path), `during` = `weekly check`, `path`, `sha256` (what it was proven to have, which manifests ask for), `found` (what it hashes to now), `stat` (`unchanged`: its inode, size and times are what they were, so it changed without a trace in its metadata: damage on the disk or a write below the filesystem; `changed`: it was rewritten or replaced) |

`guest` is empty: an image is not a guest, and no guest was started. Additive: the kind exists (Heimdall's `limbo-guest`
detector raises a critical finding on it, with the reason) and the detail keys are new. Every value is a string.

## Quarantine and validation runs (docs/QUARANTINE.md)

Every event written by the API server carries `principal` (`admin`, `control`
or `agent`, i.e. which socket was used) and `peer` (`uid=N pid=N`, from
`SO_PEERCRED`) in `detail`. Socket permissions are the access control; these
fields are the evidence of who used them.

| kind | when | detail |
| --- | --- | --- |
| `quarantine.open` | a guest was put under quarantine | `id`, `level`, `reason`, `source` |
| `quarantine.raise` | a level was raised or a hold re-asserted | `id`, `level` |
| `quarantine.advisory` | an opinion (e.g. Sarina's) was attached; changes nothing | `id`, `source` |
| `quarantine.verdict` | a human's decision, or closing a dangerous record | `id`, `verdict` (`safe`/`dangerous`/`closed`), `by`, `note` |
| `policy.restrict` | the guest's firewall was replaced with deny-all | `table` |
| `policy.release` | the manifest's firewall was restored (a `safe` verdict) | `table` |
| `policy.restore` | somebody else took away the firewall table of a guest that runs, as with `nft flush ruleset` (LIM-77, docs/HOST-FIREWALL.md "Limbo's own tables") | `table`, `rules` (`manifest`, or `hold` for a guest that is held), `result`: `loaded` (it is back), or `failed` with a `reason` (it is tried again every 5 seconds, and `link.down` follows: the guest has no network until then) |
| `link.down` / `link.up` | the guest's virtual link was cut / restored | `interface` |
| `run.start` | a validation run began (guest name is the run id) | `profile`, `command_sha256`, `command` (first 200 bytes); `share_dir` when the guest shares a host folder read-only (LIM-28). Only `profile` for a guest with `one_time_key` (LIM-73): a command or a hash can say which file it was |
| `run.end` | a validation run finished | `status`, `exit_code`, `code` (when not a plain result), `teardown` (`failed` if cleanup did not finish), `suggested` (a sample run that ran: the ATT&CK technique IDs that names in its output are typical of, comma-separated, from Limbo's own table and never the output's text; not verified) |
| `run.error` | a run was refused, failed, timed out, or an orphan was reaped at startup (guest is the run id, or the profile name for a refusal) | `code` (a stable code from docs/INTEGRATION-FAILURES.md), `during` (`startup reap` only) |

**Heimdall treats `policy.restrict` / `policy.release` as informational.** In
particular `policy.release` after a `safe` verdict is not a "policy applied
twice" anomaly. A `quarantine.verdict` is written *before* it takes effect and a
verdict that cannot be logged does not happen.
`policy.restore` is different: between the flush and `loaded` the guest was held to nothing, neither its manifest nor a hold. That is worth
an alert. While `limbo serve` runs that is some milliseconds; if the table went while the service was off, it is the time until it started.

## Guest network (package flows)

Written by `limbo serve` from what the guests' firewalls log (NFLOG group 7213, rate-limited
in the kernel). Only `limbo serve` writes them; a guest started from the command line while
serve is not running produces none. Every value is a string. Destinations are addresses
the guest chose: data, not names to look up.

| kind | when | detail |
| --- | --- | --- |
| `net.flow` | the first time a guest opens a connection to a destination (allowed by its policy) | `proto` (`tcp`/`udp`/`icmp`/...), `dst`, `dport` (when the protocol has ports), `icmp_type` (ICMP), `verdict` = `allowed`, `scope` (`internet`, `lan`, ...) |
| `net.blocked` | the first time a guest is refused a destination | as `net.flow`, with `verdict` = `dropped` and `scope` one of `host` (addressed to the host itself), `lan` (private, link-local or CGNAT ranges: the LAN and other guests), `loopback`, `ipv6`, `internet` (allowlist mode), `other` |
| `net.anomaly` | a guest's refusals look like probing | `reason` (below), `proto`, `dst`, `dport`, `count` (times since the last report); for `scan` also `window_seconds`, `threshold` |
| `net.capped` | a guest used its budget of 256 distinct `net.flow`/`net.blocked` events; further ones are not written (anomalies still are) | `limit` |

"The first time" outlasts a restart of `limbo serve` for the same guest (`flows-seen.json` in the state folder, keyed by the
guest's manifest): a restarted daemon does not report a guest's known destinations again; a guest made again under the same
name starts afresh.

`net.anomaly` reasons, each reported at most once per guest per 10 minutes:

- `host_probe`: TCP or UDP to the host itself, except DNS to the guest's own gateway (a guest
  in `none` or `allowlist` mode asks for DNS it does not get; that is a refusal, not a probe). The gateway is
  known from the record of the guest's start; without one that this version can read it counts as a probe.
- `lan_probe`: anything to private, link-local, CGNAT or loopback addresses (the LAN, the router,
  other guests).
- `scan`: 20 distinct refused destinations (address and port) within a minute.
- `ipv6`: IPv6 sent off the guest's link (a guest has no IPv6; link-local chatter does not count).

"First time" is per guest while `limbo serve` runs; it is forgotten when the guest is torn
down (the name may be reused) and when serve restarts. Heimdall may raise a finding on
`net.anomaly` and restrict the guest through `control.sock`; Limbo itself only reports. Since 2026-11-07 `net.anomaly`
carries `scope` too (`host`, `lan`, `loopback`, `internet` or `other`, as `net.blocked` does), so a reader need not work it
out from `reason`.

## Network mode sinkhole (docs/SINKHOLE.md, since 2026-11-18)

Written by `limbo serve` for a guest in network mode `sinkhole` (only serve runs one), from what the guest's responder
saw. All additive: new kinds, every value a string. `guest` is the guest's name (a run's id for sample and validation
runs). **Every value the guest chose (`name`, `first`, `sni`, `http`, `host`) is untrusted**: printable ASCII only, any
other byte written as `\xNN` and a backslash doubled, and bounded (`name` 1,024 characters, `first` at most 512 raw bytes,
so 2,048 characters escaped). `dst` is a dotted IPv4 address and `dport`, `bytes`, `ms_first`, `ms` are decimal numbers, or
the key is absent. A key with nothing to say is left out.

| kind | when | detail |
| --- | --- | --- |
| `sinkhole.start` | before the guest's responder starts (after its network exists, before its table loads and the guest starts; again at a daemon start for a sinkhole guest still running) | `addr` (the gateway address it binds), `dns_port`, `tcp_port`, `udp_port`, `account` (`limbo-sinkhole`) |
| `sinkhole.dns` | the first time a guest asks for a name and type | `proto` (`udp`/`tcp`), `name`, `type` (`A`, `AAAA`, `TXT`, ..., or `TYPEn`), `answer` (the gateway address, for A and ANY; absent otherwise) |
| `sinkhole.connect` | each TCP connection, and the first UDP datagram to each port | `proto` (`tcp`/`udp`), `dst` (TCP only: the address the guest connected to), `dport`, `bytes` (read: at most 4,096 for TCP; a datagram's full length), `first` (its first bytes), `sni` (a TLS ClientHello's server name), `http` (an HTTP request line), `host` (its Host header), `reply` (TCP: `http-200` or `none`), `ms_first` (TCP: milliseconds until its first byte), `ms` (TCP: how long it was open). Without `first` and `http` for a guest with `one_time_key` (LIM-73) |
| `sinkhole.capped` | the guest used its budget of 256 `sinkhole.dns`/`sinkhole.connect` records; the rest are counted in `sinkhole.stop`, not written | `limit` |
| `sinkhole.stop` | after the responder ended (the guest's teardown) | `addr`, `dns`, `tcp`, `udp` (everything seen), `recorded`, `unrecorded` (over the budget, or connections refused while 32 were open) |

A guest in mode `sinkhole` writes no `net.flow` for what it sends: nothing is forwarded, and what it sends to the sinkhole is
these records instead. What its table refuses (ICMP, other IP protocols, IPv6) is `net.blocked` as for any guest. A held
sinkhole guest gets mode `none`'s table like any other, so it reaches nothing, the sinkhole included, until it is released.

## A sample run's traffic as a file (docs/SAMPLES.md, since 2026-12-29)

Written by `limbo serve` for a sample run that was asked to keep its traffic. All additive: new kinds, every value a string. The
file's content is the guest's, untrusted; the values here are Limbo's own.

| kind | when | detail |
| --- | --- | --- |
| `capture.start` | before the recording starts (after the guest's network exists, before the guest starts) | `file`, `limit` (bytes) |
| `capture.capped` | the file reached its largest size: the recording stopped, the run goes on | `limit` |
| `capture.stop` | the file is finished (after the guest's teardown) | `file`, `sha256`, `bytes`, `packets`, `dropped` (packets that came too fast), `ended` (`run_end`, `limit`, or `error: ...`) |
| `capture.remove` | before a file is removed: more than 16 of them, or one that an ended daemon had not finished | `file`, `reason` |

## The Settings page (docs/SETTINGS_PAGE.md)

Written by the API server; each carries `principal` (`admin` or `user`) and `peer`.
Informational for Heimdall: none of them loosens a guest Heimdall holds (those
requests are refused before anything is written).

| kind | when | detail |
| --- | --- | --- |
| `instance.request` | a person asked to start or stop a registered instance (engine events follow) | `action`; a start without network (LIM-37) adds `network` (`none`), and one a member of `limbo-users` made while the password switch is on also `password` (`not asked: no network`) and `user` (the account's name, beside `peer`'s uid) |
| `instance.change` | a person changed an instance's settings, or freed its disk | `changed` (comma-separated keys, or `free_space`); `color`: the one chosen, or `auto` (LIM-74) |
| `instance.add` / `instance.remove` | root registered or removed an instance | `owner` / `delete_disk` |
| `settings.change` | root turned the password switch on or off, or set a new instance's defaults (written before it takes effect; not saved if it cannot be written) | `ask_password`; or `default_cpus` and `default_memory_mb` (0: Limbo's own) |
| `license.add` / `license.remove` / `license.reveal` / `license.assign` / `license.unassign` | a Windows license was stored, removed, shown in full, or (un)assigned | `id` (never the key) |

## Files leaving a guest (package exchange)

| kind | when | detail |
| --- | --- | --- |
| `exchange.file` | a file left a guest's outbox, scanned clean by ClamAV (written before it is handed out; not handed out if it cannot be written) | `path` (from the guest: untrusted, control characters replaced, 200 chars), `sha256`, `size`, `scan` |
| `exchange.held` | ClamAV knew the file: it was moved to `/var/lib/limbo/state/exchange-held/<sha256>` (root-only) and not handed out | `path`, `sha256`, `size`, `signature` |
| `exchange.fail` | the file could not be scanned, so it stayed in the outbox | `path`, `sha256`, `size`, `reason` |

Heimdall may treat `exchange.held` as a finding (the sha256 names the held copy root can
take into Heimdall's immunity quarantine). Nothing in Heimdall consumes these yet.

## The Wine backend (package wine, docs/ARCHITECTURE.md section 13)

Written by `limbo wine`, which runs as the person, into the person's own log
(`~/.local/state/limbo/events.jsonl`, or `--state-dir`), not the daemon's. `guest` is
`wine:<prefix>` (`wine` when a refusal comes before a prefix is known); no virtual machine can
have that name. Every event carries `prefix`, `program` (as given: untrusted, control characters
replaced, 200 bytes), `via` (`cli`, or `path` for Limbo's `wine` on PATH) and, for `via=path`,
`parent` (the calling program's name, such as `winetricks`).

| kind | when | detail |
| --- | --- | --- |
| `wine.setup` | before a prefix is made, its Windows version set, or DXVK or VKD3D-Proton put into it (LIM-9) | `run`, `step` (`create`, `windows`, `dxvk` or `vkd3d-proton`), `arch` (create), `windows`; for `dxvk` and `vkd3d-proton` `version` and `sha256` (the archive's pinned sum) |
| `virtio-win.fetch` | `limbo virtio-win fetch` (LIM-55): the pinned CD with the VirtIO drivers for Windows fetched, found already there, or refused | as `wine.fetch` |
| `wine.fetch` | `limbo wine-tools fetch` (LIM-9): one release's archive fetched, found already there, or refused | `name`, `version`, `url`, `sha256` (pinned), `path`, `result` (`fetched`, `already_here` or `refused`), `reason` (refused) |
| `wine.start` | before a program's sandbox starts (a run that cannot be logged does not happen) | `run`, `record` (the run's `run.json`), `network` (`none`, `internet`, `allow` or `host`), `allow` (network `allow`'s entries as given, comma-separated), `gpu` (`on`/`off`), `display` (`wayland,x11`, `wayland`, `x11` or `none`), `audio` (`pulse`, `pipewire` or `none`), `share` and `share_rw` (comma-separated paths, `%` and `,` escaped as `%25`/`%2C`), `sha256` (when the program names a host file), `trace` (`on` when traced), `evidence` (`on` when the prefix is compared before and after the run, `--evidence`) |
| `wine.stop` | after the sandbox ended, or a prefix's setup failed | `run`, `record`, `exit_code`, `seconds`, `status` (`exited`, `stopped`, `sandbox_failed`, `setup_failed`), `stopped` (the signal limbo stopped it on), `during`=`setup` and `step` for a setup failure |
| `wine.refused` | `limbo wine` refused to run: as root, without bubblewrap or Wine, a share it will not give, a program outside the sandbox, a busy prefix, a `WINEPREFIX` outside Limbo's prefixes, network `internet` or `allow` without pasta or nft, an allowlist name that does not resolve to public IPv4 addresses | `reason` |

The run record (`record`) is JSON with the run's whole story: profile and its SHA-256, program,
arguments, the program file's SHA-256, times, status, exit status and what the sandbox was
allowed; with `evidence=on`, its `evidence` names the run's `evidence.json`: what the program
changed in its prefix (files, registry keys and values), written by the program and labelled
`untrusted` (docs/ARCHITECTURE.md section 13). Heimdall's `limbo-guest` detector, when its `limbo_event_log` names this log, looks up
`wine.start`'s `sha256` in its immunity store: a program whose content it holds as malware (or
as a suspect) is an alert (Heimdall docs/CONTRACTS.md, HEI-10). The other kinds are not alerts.

There is no guest agent, so no guest-agent health events.
