# Limbo's commands

`limbo help` lists them all. The short version of what Limbo is: the [README](../README.md).

## Guests, quarantine, disks

```
limbo doctor                                 # what is installed, what is missing
sudo limbo setup                             # installs libvirt, QEMU, UEFI and a TPM for Windows guests, ... (Limbo ships without them)
limbo new                                    # a Linux guest in one go: choose Arch, Debian, Fedora or Ubuntu; image checked
limbo viewer setup                           # the image that files of strangers are opened in, made on this computer
limbo view FILE                              # opens a stranger's file in a guest that is gone when its window is closed
limbo view --internet FILE                   # the same with the internet, for the password each time
limbo harmless FILE                          # a copy of a stranger's PDF or document beside it: pictures of its pages, drawn in such a guest
limbo harmless --text FILE                   # the same, and its text can be searched: a second guest reads the pictures
limbo launch NAME                            # a terminal in that guest, as a window on this desktop
limbo plan examples/analysis-linux.json      # safe anywhere: prints what `up` would apply
sudo limbo up examples/analysis-linux.json   # Linux host with libvirt + nftables
limbo address examples/analysis-linux.json   # its address (given at up)
limbo launch --check examples/analysis-linux.json   # every launch check, no window (needs provision.host_key: see limbo seed)
limbo launch examples/analysis-linux.json
sudo limbo down examples/analysis-linux.json
sudo limbo forget NAME                       # after down: deletes what that guest left (seed CD, console log, record); asks first

sudo limbo serve                             # the control API (quarantine, validation runs)
sudo limbo quarantine list                   # what is held, and why
sudo limbo quarantine show ID                # evidence and advisories (labelled untrusted)
sudo limbo quarantine verdict ID safe|dangerous --note "..."   # only a human can
limbo report --since 7d --out report.md      # Markdown evidence report

limbo settings show                          # the Settings page's figures (members of limbo-users; docs/SETTINGS_PAGE.md)
limbo instance start|stop|set NAME ...       # needs the password unless "Ask for my password" is off
limbo instance start NAME --no-network       # never needs it: no network this start (not with devices or a writable share)
sudo limbo instance set NAME --color red    # the frame around its windows on Yggdrasil's desktop (auto: goes by the name, as at first)
limbo instance set NAME --start-snapshots 3  # a snapshot before each start, the newest three kept (off: none, as at first)
limbo instance open NAME                     # a guest with "display": true in a window (started first; closing it leaves it running)
limbo instance shortcut NAME [--label TEXT]  # put that in the app list ("Windows" for a Windows guest); --remove takes it out
sudo limbo settings password on|off          # that switch
limbo exchange take GUEST FILE DEST          # a file out of a guest's outbox, scanned by ClamAV first
sudo limbo net watch                         # guests' connections and refusals, live (serve logs them as net.* events)
sudo limbo disks                             # the disks, base images and CDs that Limbo keeps: size, who uses each, what can go
sudo limbo disks remove FILE                 # deletes one that nobody uses; asks first
sudo limbo image list                        # base images that were checked in full: a start skips the check while nothing changed
sudo limbo image verify                      # checks each of them in full again (weekly by limbo-image-verify.timer); one that changed isn't trusted any longer
limbo virtio-win fetch                       # the pinned CD of VirtIO drivers for Windows, checked by SHA-256; only when asked
limbo seed --virtio-win CD.iso --iso SEED.iso WIN.json DIR   # a new Windows guest with VirtIO's faster disk and network card
```

## Sample runs

[SAMPLES.md](SAMPLES.md): one hostile file analysed in a sealed guest (no route out, no sudo, no shared
folder) for Heimdall's quarantine, `sudo limbo analyze FILE`. Its network is the **sinkhole**
([SINKHOLE.md](SINKHOLE.md)): every name resolves to the guest's own gateway and every connection lands on a logging
responder there, so a sample that calls home reaches a log on this computer, never the internet. While Heimdall has contained Sarina, her agents' runs are refused and
stopped.

## Windows programs with Wine: `limbo wine`

Windows programs, games included, run with Wine on the desktop, each prefix inside its own bubblewrap sandbox, and
Wine runs only through Limbo (Steam's Proton stays with Steam). By default the sandbox has the system read-only, the
display (Wayland and X11), sound and the graphics card (Vulkan layers such as Kairos load), a private home holding only
the prefix, and **no network and none of your files**; everything else is an explicit flag or profile setting.
Details, and exactly what is shared: [ARCHITECTURE.md](ARCHITECTURE.md) section 13.

```
limbo wine -- notepad                                    # prefix "default": ~/.local/share/limbo/wine/default
limbo wine --prefix game --share ~/Downloads/Installers -- ~/Downloads/Installers/setup.exe
limbo wine --prefix game --share-rw ~/Games/Foo --internet -- 'C:\Program Files\Foo\Foo.exe'   # the internet, not the LAN
limbo wine --prefix tool --allow updates.example.com:443 -- 'C:\Tool\tool.exe'   # only that destination
limbo wine --prefix game --share-rw ~/Games/Foo --network -- 'C:\Program Files\Foo\Foo.exe'   # the host's whole network
limbo wine --headless --trace --prefix tools --share ~/Tools -- ~/Tools/scan.exe   # no display or sound; a behaviour trace
limbo wine --evidence --prefix game --share ~/Downloads/Installers -- ~/Downloads/Installers/setup.exe   # what it changed
limbo wine --windows win7 --prefix old -- 'C:\Old\old.exe'   # new prefixes are 64-bit and report Windows 10
limbo wine-tools fetch                                   # the pinned DXVK and VKD3D-Proton releases, checked by SHA-256
limbo wine --prefix game --dxvk --vkd3d-proton -- 'C:\Games\Foo\Foo.exe'   # Direct3D through Vulkan in that prefix
limbo wine --dry-run -- notepad                          # the whole sandbox, changing nothing
sudo ln -s /usr/lib/limbo/bin/wine /usr/local/bin/wine   # then anything that runs `wine` lands in the sandbox
```

Per-prefix settings live in `~/.config/limbo/wine/NAME.json` ([`examples/wine-profile.json`](../examples/wine-profile.json)).
`--internet` and `--allow` give the sandbox a network of its own through pasta (passt) with Limbo's own filter: the
internet but not this computer's networks or its local services, or only the listed destinations; without pasta or nft
those runs are refused (`limbo doctor` says whether both are there). Every run is logged (`wine.start`/`wine.stop` in `~/.local/state/limbo/events.jsonl`) with a `run.json` record;
`--evidence` adds what the program changed in its prefix (files added, removed and changed, registry keys and values). Files
nobody trusts go to `limbo analyze` (a sealed VM), not here.

## What a guest may do, and who decides

- Guests: **Linux** (built first, no license needed) and **Windows**
  (license-gated, see below). No macOS — Limbo is a Linux project, and Apple's
  license only allows macOS VMs on Apple hardware.
- CAD/3D workloads are deferred.
- Deny-by-default network, filesystem, clipboard and devices, configured per app.
- **Quarantine.** Heimdall watches Limbo's audit log and, when a guest runs outside
  its safety rules, asks Limbo to cut its network. Heimdall can only *restrict*:
  the socket it uses has no route to release a guest. A **human** gives the
  verdict (safe or dangerous). Sarina adds an advisory opinion that is untrusted
  and changes nothing. Details: [QUARANTINE.md](QUARANTINE.md).
- **Validation runs.** Sarina can run a command in a disposable guest to try an
  update or install before the real system is touched, using a profile a human
  wrote. A passing run is evidence, never permission.
- **Reports.** `limbo report` turns the audit log and quarantine records into a
  Markdown document, with everything from a guest escaped. With `--plain` its timeline says each event in a sentence
  ("Guest lab was blocked from reaching 192.0.2.10 port 22 (tcp, lan).") instead of its name and details: one sentence for every kind
  in docs/EVENTS.md (`rust/limbo/src/words.rs`, a test reads the list).

## Windows license

Nothing in this repo downloads, bundles or installs Windows. The Windows
backend is written to require a user-supplied ISO and license; without them it
does nothing, and its code is marked unverified until it has run for real.
