# Quarantine, verdicts and validation runs

**Status: implemented and verified** with a real daemon, real sockets, real
unprivileged users, real guests and real systemd units (see
`scripts/integration-*.sh` and ARCHITECTURE.md section 12). Not verified: a real
model producing good advisories, and anything on Windows guests.

Owner's requirements (2026-10-04):

1. Heimdall may **cut a guest's network** when it sees something wrong.
2. A **human must approve** marking the quarantined item safe or dangerous.
3. **Sarina** gives an extra opinion on quarantined items.
4. Sarina may use Limbo to **validate updates and installations** (and to
   troubleshoot) before the real system is touched.

## The rule that shapes everything: restrict-only vs. loosen

An automated actor may make a guest *more* restricted. Only a human may make it
*less* restricted. This is enforced by **which socket a caller can reach**, not
by trusting the caller to behave, so a compromised Heimdall or a prompt-injected
Sarina still cannot release anything.

`limbo serve` (root) listens on three unix sockets under `/run/limbo/`:

| Socket | Mode / group | Caller | May do | May **not** do |
| --- | --- | --- | --- | --- |
| `admin.sock` | `0600` root | the human (`limbo quarantine ...`, via sudo) | everything below, plus **verdicts**, clear, destroy | — |
| `control.sock` | `0660` group `limbo-heimdall` | Heimdall | open a quarantine, raise its level, attach an advisory, list; ask whether a guest still exists (`GET /v1/guests/{name}`: 200 `{"name","exists":true}` or 404 `{"exists":false}`; read-only, 2026-11-07; see "A guest without its manifest copy") | verdicts, lowering a level, releasing, starting/stopping guests |
| `agent.sock` | `0660` group `limbo-agent` | Sarina | start validation runs, read their results, stop them, list validation profiles | touch quarantines, touch any guest not created by a run, choose a manifest |

The server records the peer's uid/pid (`SO_PEERCRED`) in the audit log for every
request. Socket permissions are the access control; the peer record is evidence.

## A guest without its manifest copy

`limbo up` leaves a copy of the guest's manifest in the state folder, and Limbo finds a guest by name through it. If that
copy is removed while the guest runs, a hold by name still applies (2026-11-25): a hold only restricts, and what it
needs comes from the name alone (the firewall table `limbo_NAME`, the bridge `lb-NAME`, the tap `vl-NAME`, the domain
`limbo-NAME`), so Limbo asks the hypervisor whether it still has the guest (`virsh dominfo`) and holds it if so. The same
answer goes to `GET /v1/guests/{name}`, which Heimdall asks just before a hold. A release cannot work that way: it
restores the network the guest had, which only the copy says, so a "safe" verdict on such a guest lifts nothing and the
guest stays held until it is torn down. A name the hypervisor does not have is refused as before (404).

## Quarantine lifecycle

```
            Heimdall: POST /v1/quarantine
  (none) ───────────────────────────────▶ OPEN (level = restrict | isolate)
                                            │  Heimdall may raise level, attach advisories
                       human: verdict safe  │  human: verdict dangerous
                  ┌─────────────────────────┴───────────────────────┐
                  ▼                                                 ▼
         SAFE: restrictions lifted,                    DANGEROUS: stays isolated,
         original policy re-applied                    cannot be `up`ed again; overlay
                                                       kept as evidence on teardown
                                                                    │ human: clear
                                                                    ▼
                                                                  CLOSED
```

Levels, in increasing strength (a level can only go up while OPEN):

- **restrict** — replace the guest's firewall table with the deny-all ruleset
  (the same one mode `none` uses) and keep it. The guest keeps running; the host
  can still reach it to investigate; nothing leaves it. Also repairs the case
  where the policy was missing or removed.
- **isolate** — restrict, plus take the guest's virtual link **down**
  (`virsh domif-setlink`). Independent of the firewall, so it holds even if nft
  is tampered with. The host can no longer reach the guest either.

Both are applied although something could not be written (since 2026-12-24, LIM-61). When the record of the hold has no room
on the disk, which a guest can fill, the guest is held and the answer is an error (500 `internal`): "couldn't save
the hold (no space left on device), so it ends when Limbo is restarted, unless there's room for it before that. Free up some
disk space. Right now, NAME is held". Limbo writes the record as soon as there is room (it looks every 5 seconds), and nobody has to ask
again. It does not start such a guest while it runs; until the record is written, `limbo up` as root does not know of the
hold. Isolate closes the firewall and takes the link down, the one although
the other or the event log failed. `"applied": false` with an `error` names each step that failed.

Heimdall's automatic response is **restrict** (cheap, reversible, keeps the
guest inspectable). Going to isolate is allowed on the control socket but is
policy, not default.

A quarantined or dangerous guest **cannot be started**: `limbo up` consults the
store first.

## Advisories (Sarina's second opinion)

After Heimdall opens a quarantine it may ask Sarina for an opinion and attach the
answer to the record. An advisory is **untrusted text**: it is derived from
evidence that came out of a guest, so it can carry injected instructions. It is
capped in size, stripped of control characters, labelled with its source, shown
to the human next to the evidence, and **never changes state**. Only the human's
verdict does.

## Validation runs (Sarina validating updates)

`agent.sock` lets Sarina run a command in a **disposable** guest and read what
happened, so an update can be tried somewhere that does not matter.

- `GET /v1/profiles` returns the profile names and, as `details`, each profile's
  network mode, whether it grants sudo, and its command time cap. Read-only: it lets a
  caller plan (a profile with no sudo cannot run `pacman`) without being able to change
  anything. It also returns `skipped`, an array (empty, never null) saying why each
  profile file that exists is not offered: `{"name","code","reason","remedy"}` with
  `code` one of `profile_invalid`, `image_missing`, `image_mismatch`. `name` is empty
  unless the file name is a valid profile name; `reason` is one fixed sentence with no
  host path or raw parser text. Capped at 20 sorted by name, then a final
  `{"name":"","code":"more","reason":"N more profiles were skipped","remedy":"run limbo doctor, or see Limbo's log: journalctl -u limbo"}`.
  Each failure is logged once to the events log (`run.error`, `during=profile scan`).
- Sarina names a **validation profile**, not a manifest. Profiles are written by
  the human into `/etc/limbo/validation/<name>.json` (a manifest plus the ssh
  identity to use). A profile must be `disposable: true` or it is rejected.
  Sarina therefore cannot choose the network mode, the image, shares or devices.
- Each run gets a throwaway guest name, a fresh overlay and its own network, and
  is torn down when it ends, whatever the outcome.
- Timeout and output size are capped server-side. `POST /v1/runs/{id}/stop` ends a run before that, for a caller whose own
  user broke off: only a run started over this socket, never a sample run of root's.
- The result (exit status, truncated stdout/stderr, duration) is evidence for
  Sarina to reason over and for a human to approve the real update. **Sarina
  never applies the real update through this path.** A run proves the update
  behaved in the sandbox, nothing more.
- Runs are audit-logged (`run.start`, `run.end`, with a hash of the command). Every failure carries a stable code (`profile_unknown`, `boot_timeout`, `command_timeout`, ...) and a remedy hint, and a failed *command* is never an error: see `docs/INTEGRATION-FAILURES.md`.

## Sarina's advisory session has no tools

Heimdall asks Sarina's service for the advisory with `tool_allowlist: []`: the
session has **no tools at all**, and Heimdall refuses to send evidence unless the
service reports `tools: 0`. This is stricter than "no shell, no write" on
purpose. Sarina's `allow_shell` / `allow_write` flags only *deny at call time*;
the model is still offered every tool, and the first version of this integration
relied on them. The chain test, which records what Sarina's real service sends
its model, showed the advisory model was offered about 70 tools (`web_fetch`,
`memory_add`, `config_set` ...). A hostile guest could have steered it into
writing attacker text into Sarina's long-term memory. Fixed in Sarina (the
allowlist) and in Heimdall (the verification); the chain test now asserts the model
is offered `tools: []`.

## Setting up a validation profile

A profile is a manifest plus the ssh identity to use, in a directory only root can
write (`limbo serve` refuses to load profiles from anywhere else):

```
/etc/limbo/validation/arch-update.json     # see examples/validation-profile.json
/etc/limbo/keys/validation                 # private key (root-only); public key is in the manifest
```

It must have `"disposable": true`. Choose the network deliberately: `none` proves
nothing about an update that needs to download, `allowlist` with just the mirrors
is the usual choice (note that allowlist mode gives the guest no DNS, so list IP
addresses, or use `internet-only` if you accept the wider access). `sinkhole`
(docs/SINKHOLE.md) suits a run that must reach nothing but whose attempts are
worth seeing: every name resolves to the guest's gateway and every connection is
logged there, nothing leaves the host.

Set `"access": {"user": "analyst", "sudo": true}` for a profile that vets system
updates: `pacman` needs root and runs execute as an unprivileged user, so without
`sudo` the very thing validation exists for cannot run. It is off by default and
opt-in per profile; the guest is disposable, but root inside it can reach more of the
virtual hardware than an unprivileged user, so do not enable it on guests that open
untrusted files. `max_seconds` caps the **command's** runtime; booting the guest has its
own separate budget, so a caller asking for a 10 second command does not have its guest
killed mid-boot (a real model did exactly that before this was fixed). Then, from Sarina's side:

```
sarina limbo-profiles
sarina limbo-validate arch-update pacman -Syu --noconfirm
```

The run boots a fresh guest from the profile's image, runs the command as the
profile's unprivileged user, returns exit code and (capped, untrusted) output, and
destroys the guest. If it passes, Sarina reports that to the human, who decides
about the real update.

## What this deliberately does not do

- It does not let Heimdall or Sarina release, un-quarantine, or pick a verdict.
- It does not trust Sarina's text. A hostile guest that can influence what
  Sarina reads can influence what Sarina *says*; the design assumes it will.
- It does not claim a validation run predicts the real system. It uses whatever
  image the profile points at; fidelity to the host is the human's choice.

## Runs that carry files (agent bundles)

Sarina's agent forge writes small programs and needs to run them in a guest. A run request may carry `"bundle"`: a standard-base64 tar of
source files, at most 40 KiB before encoding, or as much as the profile's `"max_bundle_bytes"` says, up to 1 MiB (since
2026-12-01, LIM-29: an app rebuild with many images needs more; a profile above 1 MiB is refused as broken). The request on the
agent socket may then be up to 1.5 MiB (`POST /v1/runs` only; every other request keeps its 64 KiB). It is accepted only by
a profile whose human author set `"allow_bundle": true`
(default off; see `examples/agent-profile.json`: no network, no sudo). Limbo unpacks it in a fresh `~/agent` in the guest (no owners,
no permissions that were not asked for, paths that climb out are refused by tar) and runs the command from inside that folder. The
run's audit entry records the bundle's size and sha256. What comes back is the command's output, capped, as for every run; the
image must already contain the interpreters the agents need, because the guest has no network to install them.

## Runs that share a host folder (LIM-28, 2026-12-02)

A bundle carries at most 1 MiB of files Sarina sends; reproducing a whole repository someone else wrote needs the
repository itself. A run may therefore name a host folder to share into its guest **read-only**, when the profile lists
it. The list is the profile's `"share_dirs"` (absolute, clean paths, not `/`, at most 32), and profiles live in the
root-only `/etc/limbo/validation`, so only root decides which folders can be shared; Sarina's agents cannot add one.

```json
{"manifest": {...}, "ssh_identity": "/etc/limbo/keys/agent", "max_seconds": 300, "share_dirs": ["/srv/limbo/repos"]}
```

The request names the folder in `"share_dir"`: `{"profile": "repos", "command": "make -C \"$LIMBO_SHARE_DIR\" test",
"share_dir": "/srv/limbo/repos/foo"}`. Limbo shares it only when:

- it is a listed folder or a folder inside one (root lists a folder of repositories once; a run picks one of them);
- it is an absolute, clean path (no `.` or `..` part, no doubled or trailing slash, no control character, at most 1024
  bytes);
- every part of its path, `/` included, is a folder (never a link) owned by root that nobody else may change (not writable
  by group or others, or sticky as `/tmp` is). So nobody but root can put another folder or a link in its place between
  the check and the moment the guest's virtiofs opens it. The files inside may be anyone's; virtiofs keeps the guest
  inside the folder.

The folder is shared the way an instance's read-only shared folder is: a virtiofs share with libvirt's `<readonly/>`
(tag `limbo-exchange`). cloud-init mounts it at `/mnt/limbo-share` (read-only, nosuid, nodev) before the command runs,
and the command finds the path in `LIMBO_SHARE_DIR`; when it is not mounted read-only, the command does not run (exit
status 125, saying so on stderr). The guest's user reads what the host's file modes let others read. With a bundle, the
bundle is unpacked as before, in the guest's own `~/agent`; the shared folder stays read-only, so a build copies what it
needs out of it first. `run.start` names the folder (`share_dir`). A profile that lists folders cannot shape a
sample run (it is no sealed profile), and one whose manifest has a shared folder of its own cannot list any (a guest
has one shared folder). A refusal never repeats the path: `bad_request` when the folder is not listed, not a clean
path or does not exist; `profile_invalid` when a part of its path is a link, not root's, or writable by others.
`GET /v1/profiles` shows each profile's `share_dirs` (only when it lists some).
