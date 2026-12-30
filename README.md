<p align="center"><img src="docs/icon.png" width="112" alt="Limbo icon"></p>

<h1 align="center">Limbo</h1>

<p align="center">Runs what you do not trust in a place of its own: Windows programs, unknown files, and whole Linux and Windows<br>
machines, each cut off from your files and your network until you allow more.</p>

<p align="center">
  <a href="#start-here">Start here</a> ·
  <a href="docs/COMMANDS.md">Every command</a> ·
  <a href="docs/ARCHITECTURE.md">How it works</a> ·
  <a href="docs/BUILDING.md">Build it</a>
</p>

<p align="center">
  <a href="https://github.com/Artifex-Technologies/Limbo/actions/workflows/rust.yml"><img src="https://github.com/Artifex-Technologies/Limbo/actions/workflows/rust.yml/badge.svg" alt="rust"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-blue.svg" alt="License"></a>
</p>

<p align="center"><img src="docs/pictures/limbo.png" width="860" alt="Settings, Security, Limbo: it is running, the space it uses, and whether changes ask for the password"></p>

Limbo comes with every Labyrinth OS installation. **A guest has only what you give it:** network, files, clipboard, and devices are
off unless its description names them, and `limbo new` asks before a new machine may use the internet.

## Start here

| You want to | Do this |
| --- | --- |
| Run a Windows program | `limbo wine --share ~/Downloads/Installers -- ~/Downloads/Installers/setup.exe` |
| Get a Linux machine to try things in | `limbo new`, then `limbo launch NAME` |
| Have a suspicious file examined | `sudo limbo analyze FILE`, once the [analysis guest](docs/SAMPLES.md) is set up |
| See and change your guests | Settings > Security > Limbo |
| Know what is missing on this computer | `limbo doctor` |

Virtual machines need libvirt and QEMU. Limbo ships without them; `sudo limbo setup` installs them.

## What it does

- **Windows programs without Windows.** Wine runs in a sandbox that has the screen, sound, and graphics card, and of your files only what
  you share.
- **Whole machines, one command.** Arch, Debian, Fedora, or Ubuntu, from an image that is checked first.
- **A sealed room for hostile files.** Every name and every connection leads to a responder on this computer, never to the internet.
- **Quarantine.** [Heimdall](https://github.com/Artifex-Technologies/Heimdall) can cut off a guest that misbehaves. Only a person
  lets it out again.
- **Dress rehearsals.** An update or a command can be tried in a throwaway guest before the real system is touched.
- **Reports.** What the guests did, in sentences, as a document to keep or hand on.

<p align="center"><img src="docs/pictures/guests.png" width="860" alt="Settings, Limbo: two guests with their network choices, a test run held by Heimdall, and a Windows license"></p>
<p align="center"><sub>Each guest has its own network: none, listed addresses, or the internet without your home network.</sub></p>

## What works, and what is not proven yet

- **Linux guests:** work, tested with real guests and from inside them. Their windows were tried on a test screen so far.
- **Windows guests:** installed and run on a guest with a BIOS. One with UEFI and a TPM is not proven yet. You bring your own Windows
  and its license: Limbo never downloads or bundles either.
- **Windows programs with Wine:** work, games included. Steam's own Proton stays with Steam.
- **macOS guests:** none, and none planned.

The details, part by part: [what is verified](docs/ARCHITECTURE.md#12-implementation-status) and the
[known limitations](docs/ARCHITECTURE.md#known-limitations).

## More

| | |
| --- | --- |
| Hostile files | [Sample runs](docs/SAMPLES.md) and the [sinkhole](docs/SINKHOLE.md) they talk to |
| When a guest misbehaves | [Quarantine](docs/QUARANTINE.md), and the [events](docs/EVENTS.md) Limbo writes |
| Your firewall and Limbo's | [Host firewall](docs/HOST-FIREWALL.md) |
| For other programs | [Contracts](docs/CONTRACTS.md) and the [Settings page's protocol](docs/SETTINGS_PAGE.md) |
| Whose ideas it uses | [References](docs/REFERENCES.md) |

<details>
<summary><b>The Artifex Ecosystem</b></summary>

| Repository | What it is |
| --- | --- |
| [Labyrinth_OS](https://github.com/Artifex-Technologies/Labyrinth_OS) | privacy- and security-first Linux distribution (CachyOS-based), made for gaming too |
| [LykanOS](https://github.com/Artifex-Technologies/LykanOS) | the security edition, built on the same desktop and tools |
| [Yggdrasil](https://github.com/Artifex-Technologies/Yggdrasil) | the desktop environment both systems use (panel, Settings, Agora, Minos, the compositor) |
| [Sarina](https://github.com/Artifex-Technologies/Sarina) | optional local AI assistant that runs on this computer |
| [Heimdall](https://github.com/Artifex-Technologies/Heimdall) | the security agent: watches the computer, its network and Sarina |
| [Limbo](https://github.com/Artifex-Technologies/Limbo) | **this repository**: disposable sandboxes for apps, Windows programs and untrusted files |
| [Kairos](https://github.com/Artifex-Technologies/Kairos) | frame generation for games (a Vulkan layer) |
| [Argus_App](https://github.com/Artifex-Technologies/Argus_App) | desktop console for the Flipper Zero (a qFlipper fork) |
| [Argus_Firmware](https://github.com/Artifex-Technologies/Argus_Firmware) | Flipper Zero firmware fork |
| [Daedalus_CAD](https://github.com/Artifex-Technologies/Daedalus_CAD) | 3D modelling and CAD (SketchUp-style) |
| [Icarus](https://github.com/Artifex-Technologies/Icarus) | vehicle diagnostics and tuning |

</details>
