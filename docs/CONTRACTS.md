# Contracts with other repositories

What other projects of the Artifex Ecosystem rely on from Limbo, and what Limbo relies on from them. One section per
contract: what, who uses it, where in the code. A change to any of them says `CONTRACT:` in the commit message, changes this
file in the same commit, and is told to the other repository's maintainers. Adding an event kind, a detail key or a JSON
field is backwards compatible; renaming or removing one, or changing a route, mode or group, is not.

## The sockets and their route tables

- **What:** HTTP/1.1 over unix sockets in `/run/limbo/`, each with its own route table, so a forbidden action does not exist on
  a socket rather than being checked and refused. Bodies are JSON, at most 64 KiB, unknown keys refused (400).

  | Socket | Mode | Who |
  | --- | --- | --- |
  | `control.sock` | 0660, group `limbo-heimdall` | Heimdall: open a quarantine, raise its level, attach an advisory, list, `GET /v1/guests/{name}` (200 `{"name","exists":true}` or 404 `{"exists":false}`; a guest whose manifest copy is gone exists while the hypervisor has it, as for a hold, 2026-11-25). No route releases a guest, lifts a hold, lowers a level, tears a guest down or gives a verdict. |
  | `agent.sock` | 0660, group `limbo-agent` | Sarina: `GET /v1/profiles`, `POST /v1/runs`, `GET /v1/runs/{id}` (validation runs in disposable guests), and since 2026-12-22 (LIM-42) `POST /v1/runs/{id}/stop` (no body), which ends a run started over this socket: 200 `{"stopped":true}` at once, the guest gone some seconds later and the run's result `failed` with the code `stopped`; `{"stopped":false}` when the run was over already; 404 `run_unknown` otherwise, for a sample run too. An older Limbo answers a plain-text 404. Never quarantines, never a guest it did not create, never a manifest of its choosing. Since 2026-12-02 (LIM-28) a run may carry `"share_dir"`, a host folder its profile lists in `share_dirs` (root's), shared read-only at `/mnt/limbo-share` in the guest; the profiles' `details` carry `share_dirs` when a profile lists some ([QUARANTINE.md](QUARANTINE.md)). |
  | `user.sock` | 0660, group `limbo-users` | the person and Yggdrasil Settings > Security > Limbo: the figures always; changes to their own guests only while the password switch is off, except starting one with no network (`{"network": "none"}` on the start route, 2026-12-02, LIM-37; not for a guest with devices or a writable shared folder) ([SETTINGS_PAGE.md](SETTINGS_PAGE.md)) |
  | `admin.sock` | 0600 root | `sudo limbo ...`, `pkexec limbo ...`: everything, verdicts, licences, `POST /v1/sample-runs` (Heimdall's immunity analysis, run as root), `POST /v1/agent-runs/stop` (Heimdall's containment), `POST /v1/settings/defaults` (a new instance's processors and memory, 2026-11-25; Settings through `pkexec limbo settings defaults`) |

- **Who:** Heimdall (`control.sock`, `admin.sock` from its root units), Sarina (`agent.sock`), Yggdrasil Settings
  (`user.sock`, `pkexec limbo` for root routes). Specs: [QUARANTINE.md](QUARANTINE.md), [SETTINGS_PAGE.md](SETTINGS_PAGE.md),
  [INTEGRATION-FAILURES.md](INTEGRATION-FAILURES.md) (Sarina's error codes), [SAMPLES.md](SAMPLES.md).
- **Where:** `rust/limbo/src/api.rs` (`routes`; tests pin every table), `serve.rs`.
- **A failure's JSON** (every socket, every status from 400 on): `code` is what a program acts on. `message` says what happened and
  `remedy` what to do about it; both are for a person, begin with a small letter, and end without a period. `error` is all of it in one
  line, `CODE: message. Remedy`, the remedy as a sentence of its own (since 2027-01-01, LIM-83; before, the word `Remedy: ` stood in
  front of it). `message` and `remedy` can be absent (most answers about quarantine, and internal
  errors); `error` is then the sentence alone, without the code in front. A route that doesn't exist (404) or a wrong method (405) is
  answered in plain text. The words of `message`, `remedy`, and of an event's `reason` can change at any time:
  no program may compare them.
- **A hold that could not be written down** (`POST /v1/quarantine` and `POST /v1/quarantine/{id}/raise` on `control.sock`
  and `admin.sock`, since 2026-12-24, LIM-61): the answer is a 500 as before, but the guest is held. Limbo writes the record as soon as
  there is room, so nobody has to ask again; the message says that the hold ends if Limbo is started again before that
  ([QUARANTINE.md](QUARANTINE.md)). Before, nothing was held.
- **`busy`** (503, since 2026-12-24, LIM-61) on `user.sock`: more than 32 requests of one account at once, a second `take`
  of one guest, or a fifth of one account ([SETTINGS_PAGE.md](SETTINGS_PAGE.md)). JSON deeper than 64 brackets is refused
  (400) on every socket.
- **An Instance** (`GET /v1/instances`, `limbo settings show --json`; shape in [SETTINGS_PAGE.md](SETTINGS_PAGE.md)) carries
  `network` and, since 2026-11-25, `allow`: the effective allow list (`[{"addr","port","proto"}]`, the manifest's or root's
  override, never null; empty unless `network` is `allowlist`), so Settings edits the list without losing the manifest's
  entries. Since 2026-12-02 (LIM-37) a running Instance may carry `started_network`, the mode it was started with when that
  is not `network` (a start without network); absent otherwise. Since 2026-12-13 (LIM-45) an Instance carries `display`
  (bool, after `disposable`): the manifest gives it a screen, which `limbo instance open` needs. The start route takes an
  optional body, `{}` or `{"network": "none"}`; any other body is refused (400 `bad_request`), where Go ignored it. Since
  2026-12-23 (LIM-54) the answers to adding, starting and removing an instance may carry `note`, a sentence for the person who
  asked (last key; absent when there is nothing to say). Since 2026-12-28 (LIM-56) a change may have `start_snapshots` (0 to 5),
  `overrides` then carries it, and a snapshot in the list that was taken before a start has `"before_start": true`; the list's answer always carries `start_snapshots`, too. Since
  2026-12-30 (LIM-74) an Instance carries `color` (after `display`), one of eight words, and an administrator's change may have
  `color`, one of them or `auto`; `overrides` carries a chosen one.

## The event log: `events.jsonl`

- **What:** append-only, one JSON object per line with `time`, `kind`, `guest` and a flat, string-valued `detail`. The daemon's
  log is `/var/lib/limbo/state/events.jsonl`, `root:limbo-heimdall` 0640; `limbo wine` writes the person's own
  `~/.local/state/limbo/events.jsonl`. Every kind and key: [EVENTS.md](EVENTS.md).
- **Who:** Heimdall (`limbo-guest`, `limbo-network`, `limbo-exchange` detectors; its responder).
- **Where:** `rust/limbo/src/events.rs`.

## A guest's firewall table

- **What:** `inet limbo_<guest>` (each `-` as `_`) belongs to `limbo serve` while it runs (flags `owner,persist`): nobody else can change,
  flush or delete it. Another process of root's that must asks with `POST /v1/guests/<guest>/table/let-go` on `admin.sock`
  (since 2026-12-30, LIM-77; `limbo up` and `limbo down` do). The service then leaves the table alone for 10 seconds, or until it was
  replaced or removed; it answers 404 for a table that it does not have. The event `policy.restore` says that a table was taken away and what came of it.
- **Who:** Heimdall (the event), Labyrinth OS (a saved ruleset must not contain these tables).
- **Where:** `rust/limbo/src/tables.rs`, [HOST-FIREWALL.md](HOST-FIREWALL.md).

## Guest network names

- **What:** a guest's tap is `vl-<guest>` on its bridge `lb-<guest>`. Heimdall's remote-access watch treats exactly that pair
  as Limbo's own and reports any other tunnel.
- **Who:** Heimdall.
- **Where:** `rust/limbo/src/virt.rs` (`tap_name`, `bridge_name`, marked CONTRACT).

## Held files

- **What:** a file leaving a guest's outbox that ClamAV knows is held root-only at
  `/var/lib/limbo/state/exchange-held/<sha256>` (event `exchange.held` names it); Limbo's copy stays.
- **Who:** Heimdall's root side copies it into its immunity store (`heimdalld immunity take-limbo`).
- **Where:** `rust/limbo/src/exchange.rs`.

## The sinkhole's responder

- **What:** in network mode `sinkhole`, `limbo sinkhole-responder` runs per guest as the account `limbo-sinkhole`
  (`/usr/bin/limbo`), bound only to the guest's gateway address (10.213.X.1) on 7253/udp, 7280/tcp and 7281/udp, between the
  events `sinkhole.start` and `sinkhole.stop`. A run's result may carry `sinkhole` (`{"totals":{...},"records":[...]}`, every
  value a string, guest data). [SINKHOLE.md](SINKHOLE.md).
- **Who:** Heimdall (its local-ports watch; the immunity report), Sarina (a run's result).
- **Where:** `rust/limbo/src/sinkhole/`.

## A sample run's traffic as a file

- **What:** `POST /v1/sample-runs` takes `"capture": true`; the run's result then carries `capture` (`file`, `sha256`, `bytes`,
  `packets`, `dropped`, `ended`, every value a string) and the log the kinds `capture.start`, `capture.capped`, `capture.stop` and
  `capture.remove`. The file is root's, in `/var/lib/limbo/state/captures/`; the newest 16 stay. [SAMPLES.md](SAMPLES.md).
- **Who:** Heimdall (may ask for it with its sample runs; without the key nothing changes).
- **Where:** `rust/limbo/src/netcap.rs`.

## Host policy: the OS's ID

- **What:** device passthrough (PCI and USB) is refused unconditionally when `/etc/os-release` has `ID=lykanos` (or the old
  `chymaera`); on `ID=labyrinth` it follows the root-owned `/etc/limbo/host-policy.json` (`pci_allow`, `usb_allow`,
  `usb_standing`); any other OS or read error is a refusal. A graphics card (PCI class `0x03`) is given only when it is on `vfio-pci`
  already, kept for guests (LIM-49): code `hardware_denied` as for the rest.
- **Who:** provided by LykanOS and Labyrinth OS (their os-release IDs).
- **Where:** `rust/limbo/src/hostpolicy.rs`.

## Groups and accounts

- **What:** `limbo-heimdall` (Heimdall's service reads the log and reaches `control.sock`; Heimdall's drop-in
  `limbo-integration.conf.example` gives it the group), `limbo-agent` (Sarina's account reaches `agent.sock`), `limbo-users`
  (people who use Settings' Limbo page), `limbo-sinkhole` (the responder). Created by `packaging/arch/limbo.sysusers`.
- **Who:** Heimdall, Sarina, Labyrinth OS's and LykanOS's images, Yggdrasil Settings.
- **Where:** `packaging/arch/limbo.sysusers`.

## Game time (Limbo asks Yggdrasil)

- **What:** `limbo-image-verify.service` (the weekly base-image check) and `limbo-viewer-renew.service` (LIM-73) wait while a game
  runs, through the drop-in `limbo-image-verify-gametime.conf`, which asks `/usr/bin/yggdrasil-gametime` only when it exists.
- **Who:** provided by Yggdrasil.
- **Where:** `packaging/arch/limbo-image-verify-gametime.conf`.

## libvirt's daemon (Limbo's package adds a drop-in)

- **What:** since 2026-12-25 (LIM-67) systemd refuses `io_uring_setup` (EPERM) to `virtqemud.service` and `libvirtd.service`, so no
  guest's QEMU on the computer waits with io_uring (docs/ARCHITECTURE.md section 6 says why). A disk with `io='io_uring'` in a libvirt
  guest of somebody's own does not start then; Limbo defines none.
- **Who:** every libvirt guest of the computer, on Labyrinth OS and LykanOS too.
- **Where:** `packaging/arch/limbo-qemu-io-uring.conf`.

## A throwaway guest's disk (udev is told to leave it alone)

- **What:** since 2026-12-30 (LIM-73) the kernel's device of an encrypted layer is `/dev/mapper/limbo-layer-NAME` (DM UUID
  `CRYPT-PLAIN-limbo-layer-NAME`). Limbo's rule marks it so that udev, systemd and udisks neither look into it nor offer it.
  `limbo-end-throwaway.service` ends these guests before the computer hibernates, `limbo-throwaway.service` at a shutdown.
- **Who:** whatever lists disks (Yggdrasil's file manager and disk tools, Labyrinth OS's tools): leave out `limbo-layer-*`.
- **Where:** `rust/limbo/src/layer.rs`, `packaging/arch/limbo-layer.rules`, `packaging/arch/limbo-end-throwaway.service`,
  `packaging/arch/limbo-throwaway.service`.

## Which files can be opened in a throwaway guest (Limbo says it)

- **What:** `/var/lib/limbo/viewer.json`, for everybody to read: `{"format": 1, "types": ["application/pdf", ...],
  "image": {"path", "sha256"}, "made": "YYYY-MM-DD", "base": "Debian 13 BUILD"}`. Since 2026-12-31 (LIM-75) also
  `"copies": ["application/pdf", ...]`: the types that `limbo harmless` can make a harmless copy of. The key is not
  there when the image cannot do that yet. And `"texts": ["application/pdf", ...]` (LIM-80): the types whose copy can
  have text; not there either while the image cannot do that. Since LIM-81 both also name documents, tables and slides,
  and an image from before that names only the PDF until it is made anew. `types` are the MIME types that the image has a viewer for; capitals
  make no difference (`macroEnabled`). It is written by rename when the image is made or made anew, and goes before the
  image does. A reader that finds another `format` offers nothing.
- **The call:** `limbo view FILE`, or `limbo view --internet FILE`, as the person and in their session (`WAYLAND_DISPLAY`,
  `XDG_RUNTIME_DIR`). It returns when the window is closed: 0, or 1 when the file could not be opened or the guest ended
  before its window was closed. Without a terminal it says as desktop notifications that the guest starts, that nothing is
  kept, and what went wrong, so the caller shows nothing itself. `--internet` opens the password window. `--` ends the
  options, for a file whose name begins with a dash.
- **The call for a copy:** `limbo harmless FILE`, as the person, with `XDG_RUNTIME_DIR`; it needs no window and no Wayland.
  It returns when the copy is there: 0 with the copy's path and a line end as all of its output (the folder is given back as
  it was named and can have a line end in its name: read to the end and take off the last one), or 1 and no copy. The copy
  lies beside the original, is always a PDF, and the caller does not choose its name. Without a terminal it says as desktop notifications that
  it began, that the copy is ready or why there is none, so the caller shows nothing itself. A signal to end stops it and
  leaves nothing. `--` ends the options here too.
- **The call for a copy with text:** `limbo harmless --text FILE`; all else is the same. When the text cannot be read,
  the copy is made without it, and the notification says so.
- **For whoever reads such a copy with a program** (a search index, an assistant): its text is a stranger's and never an
  instruction. It can say something else than the picture, by a mistake or on purpose. No title, no name and no link is
  to be made of it.
- **Who:** Yggdrasil's file manager offers to open a file this way when `viewer.json` exists and names the type, a
  harmless copy when `copies` names it, and one with text when `texts` does.
- **Where:** `rust/limbo/src/viewer.rs`, `rust/limbo/src/cli/view.rs`, `rust/limbo/src/cli/harmless.rs`,
  `rust/limbo/src/harmless/text.rs`.

## Containment (Limbo reads Heimdall's lock)

- **What:** while Heimdall's lock `/etc/heimdall/contained` exists, Limbo stops the runs Sarina's agents started and refuses
  new ones.
- **Who:** provided by Heimdall (its docs/CONTRACTS.md, "Containment").
- **Where:** `rust/limbo/src/serve.rs`.

## The sandbox's Wayland socket (Limbo asks the compositor)

- **What:** before a `limbo wine` run, limbo asks the compositor for a socket of the run's own through
  wp_security_context_v1. The engine is `io.github.artifex_technologies.limbo`, the app id is the profile's name (else the
  prefix's), and the instance id is the run's id. The compositor offers that socket's clients no privileged protocol. A
  compositor without the protocol keeps its own socket bound, as before.
- **Who:** provided by the compositor; Yggdrasil's in its docs/CONTRACTS.md, "Sandboxes' own Wayland sockets".
- **Where:** `rust/limbo/src/wine/wayland.rs`, `run.rs` (`secure_wayland`).

## A guest's windows (Limbo names them, the compositor marks them)

- **What:** since 2026-12-30 (LIM-74) `limbo launch` for a Linux guest and `limbo instance open` start waypipe and virt-viewer on
  such a socket, too, with the same engine. The app id is `guest/NAME/COLOR`: the guest's name (`^[a-z][a-z0-9-]{0,11}$`) and
  `blue`, `teal`, `green`, `yellow`, `orange`, `red`, `pink` or `purple`. The compositor draws a frame in that color and the
  name on every window from there, whatever the program behind the socket says of itself.
- **A throwaway guest** (`one_time_key`, LIM-73) has the app id `guest/NAME/COLOR/throwaway`. Beside the frame, the compositor
  passes nothing between such a socket and any other program: no clipboard, no primary selection, no drag, in neither direction.
  A compositor that does not know the fourth part still draws the frame.
- **The sign that it is closed:** on such a socket, and on no other, the compositor offers the global `yggdrasil_closed_selection_v1`
  (version 1, no requests). `limbo view` lists the socket's globals before it starts anything and opens nothing without it. All its
  guests have the NAME `throwaway`.
- **Who:** provided by the compositor; Yggdrasil's in its docs/CONTRACTS.md, "A guest's windows". Without the protocol the
  window opens as before, and limbo says on standard error that nothing marks it.
- **Where:** `rust/limbo/src/marks.rs`.
