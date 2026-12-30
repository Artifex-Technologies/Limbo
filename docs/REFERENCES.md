# References

Each is a design reference, not a dependency. Limbo borrows ideas and writes its
own implementations; no code is copied (Bottles and Prism are GPL-3.0; Limbo is
MPL-2.0, so nothing may be copied from them). What is adopted is recorded here.

| Project | What it is | What Limbo takes from it |
| --- | --- | --- |
| [Bottles](https://github.com/bottlesdevs/Bottles) | Wine prefix manager | One prefix per app with its own settings (`limbo wine` profiles, built 2026-11-08); no runner or dependency management |
| [Prism Launcher](https://github.com/PrismLauncher/PrismLauncher) | Minecraft launcher | UX model: one isolated instance per app, library-style GUI |
| [Wine](https://github.com/wine-mirror/wine) | Windows API layer | The backend for Windows programs on the desktop (`limbo wine`), always inside bubblewrap; run as a separate program |
| [bubblewrap](https://github.com/containers/bubblewrap) | Unprivileged sandbox | The Wine backend's sandbox, run as a separate program (LGPL-2.0-or-later; nothing copied) |
| [DXVK](https://github.com/doitsujin/dxvk) and [VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton) | Direct3D 8 to 11 and 12 through Vulkan, for Wine | Their release archives, pinned by version and SHA-256 and fetched only by `limbo wine-tools fetch`; their DLLs are put into a prefix as their setup instructions and script say (system32, syswow64, `native` overrides); Limbo's own steps, their script is not run (zlib/libpng and LGPL-2.1; nothing copied into Limbo) |
| [virtio-win](https://github.com/virtio-win/virtio-win-pkg-scripts) | Signed VirtIO drivers for Windows guests | Its CD, pinned by version and SHA-256 and fetched only by `limbo virtio-win fetch`; `limbo seed` copies the disk's and the network card's drivers from it to a guest's seed CD (BSD 3-clause; nothing copied into Limbo) |
| [passt/pasta](https://passt.top) | User-mode networking for network namespaces | The `internet` and `allow` networks of `limbo wine`: pasta gives the sandbox's own namespace its connection, Limbo's nftables filter inside decides; run as a separate program (GPL-2.0-or-later; nothing copied) |
| [Flatpak](https://github.com/flatpak/flatpak) | Desktop app sandbox on bubblewrap | Ideas only: how a desktop app's sandbox reaches the display, sound and graphics card (Wayland/X11/PulseAudio sockets, a rewritten X authority) |
| [macos-parallels-build-vms](https://github.com/paullalonde/macos-parallels-build-vms) | Scripted macOS VM builds on Parallels | How unattended guest builds are structured; translated to Windows/Linux on libvirt, nothing macOS- or Parallels-specific |
| [VirtualBox](https://github.com/VirtualBox/virtualbox) | Hypervisor | Compared against and not chosen; KVM/libvirt is the target |
| [WinApps](https://github.com/winapps-org/winapps) | Windows apps on Linux via RDP RemoteApp | The seamless-window mechanism for Windows guests |
| Parallels (Coherence mode) | Commercial; not open | The experience Limbo aims to match |
| [Heimdall](https://github.com/Artifex-Technologies/Heimdall) | Security daemon (sibling repo) | Consumes Limbo's event log; proposes quarantine |

Reference claims in the docs come from prior knowledge until Milestone 0
verifies them against current source.
