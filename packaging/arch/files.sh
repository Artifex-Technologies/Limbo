# What Limbo's package holds: this recipe and Labyrinth OS's (limbo-git, built from a checkout) both read it, so that neither misses a
# file. `limbo_files` is called in the top folder of the built source, with makepkg's $pkgdir and $pkgname.
limbo_files() {
	install -Dm755 rust/target/release/limbo-rs "$pkgdir/usr/bin/limbo"
	install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
	install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
	install -Dm644 docs/COMMANDS.md "$pkgdir/usr/share/doc/$pkgname/COMMANDS.md"
	install -Dm644 docs/QUARANTINE.md "$pkgdir/usr/share/doc/$pkgname/QUARANTINE.md"
	install -Dm644 docs/EVENTS.md "$pkgdir/usr/share/doc/$pkgname/EVENTS.md"
	install -Dm644 docs/HOST-FIREWALL.md "$pkgdir/usr/share/doc/$pkgname/HOST-FIREWALL.md"
	install -Dm644 docs/SINKHOLE.md "$pkgdir/usr/share/doc/$pkgname/SINKHOLE.md"
	install -Dm644 packaging/arch/limbo.service "$pkgdir/usr/lib/systemd/system/limbo.service"
	install -Dm644 packaging/arch/limbo-after-update.hook "$pkgdir/usr/share/libalpm/hooks/80-limbo-after-update.hook"
	install -Dm644 packaging/arch/limbo.sysusers "$pkgdir/usr/lib/sysusers.d/limbo.conf"
	# Throwaway guests with a key for one start only (docs/ARCHITECTURE.md): ended before the memory is written to the disk, and what
	# they write to theirs is looked at by nothing on this computer.
	install -Dm644 packaging/arch/limbo-end-throwaway.service "$pkgdir/usr/lib/systemd/system/limbo-end-throwaway.service"
	install -Dm644 packaging/arch/limbo-throwaway.service "$pkgdir/usr/lib/systemd/system/limbo-throwaway.service"
	install -Dm644 packaging/arch/limbo-layer.rules "$pkgdir/usr/lib/udev/rules.d/11-dm-limbo-layer.rules"
	for sleep in hibernate hybrid-sleep suspend-then-hibernate; do
		install -dm755 "$pkgdir/usr/lib/systemd/system/systemd-$sleep.service.wants"
		ln -s ../limbo-end-throwaway.service "$pkgdir/usr/lib/systemd/system/systemd-$sleep.service.wants/limbo-end-throwaway.service"
	done
	# The weekly full re-check of base images proven by a full hash (limbo image verify; docs/ARCHITECTURE.md
	# "Base images: hashed once, proven after"). Enabled here; it does nothing until a start has proven an image.
	# The drop-in lets Yggdrasil's game time hold it during a game, and runs it as usual where game time is absent.
	install -Dm644 packaging/arch/limbo-image-verify.service "$pkgdir/usr/lib/systemd/system/limbo-image-verify.service"
	install -Dm644 packaging/arch/limbo-image-verify.timer "$pkgdir/usr/lib/systemd/system/limbo-image-verify.timer"
	install -Dm644 packaging/arch/limbo-image-verify-gametime.conf \
		"$pkgdir/usr/lib/systemd/system/limbo-image-verify.service.d/gametime.conf"
	# QEMU is not to wait with io_uring (the file says why): for the daemon that starts it, whichever of the two is used
	for daemon in virtqemud libvirtd; do
		install -Dm644 packaging/arch/limbo-qemu-io-uring.conf "$pkgdir/usr/lib/systemd/system/$daemon.service.d/limbo-qemu-io-uring.conf"
	done
	install -dm755 "$pkgdir/usr/lib/systemd/system/timers.target.wants"
	ln -s ../limbo-image-verify.timer "$pkgdir/usr/lib/systemd/system/timers.target.wants/limbo-image-verify.timer"
	# The image that limbo view opens files in is made anew when it is 30 days old: no start of that during a game, and its guest is in a
	# slice of its own that comes after everything else. Nothing runs before somebody has set it up.
	install -Dm644 packaging/arch/limbochores.slice "$pkgdir/usr/lib/systemd/system/limbochores.slice"
	install -Dm644 packaging/arch/limbo-viewer-renew.service "$pkgdir/usr/lib/systemd/system/limbo-viewer-renew.service"
	install -Dm644 packaging/arch/limbo-viewer-renew.timer "$pkgdir/usr/lib/systemd/system/limbo-viewer-renew.timer"
	install -Dm644 packaging/arch/limbo-image-verify-gametime.conf \
		"$pkgdir/usr/lib/systemd/system/limbo-viewer-renew.service.d/gametime.conf"
	ln -s ../limbo-viewer-renew.timer "$pkgdir/usr/lib/systemd/system/timers.target.wants/limbo-viewer-renew.timer"
	install -Dm644 examples/validation-profile.json "$pkgdir/usr/share/doc/$pkgname/examples/validation-profile.json"
	install -Dm644 examples/analysis-linux.json "$pkgdir/usr/share/doc/$pkgname/examples/analysis-linux.json"
	install -Dm644 examples/wine-profile.json "$pkgdir/usr/share/doc/$pkgname/examples/wine-profile.json"
	install -Dm644 examples/malware-analysis.json "$pkgdir/usr/share/doc/$pkgname/examples/malware-analysis.json"
	install -Dm644 examples/app-vetting.json "$pkgdir/usr/share/doc/$pkgname/examples/app-vetting.json"

	# Limbo's wine: programs that run `wine` from PATH land in Limbo's sandbox. Not on PATH by itself (nothing here
	# changes what /usr/bin/wine is); a person links it from a folder before /usr/bin:
	#   sudo ln -s /usr/lib/limbo/bin/wine /usr/local/bin/wine
	# It is limbo itself, which started as wine runs `limbo wine --shim`; Wine's other command names (the ones Wine
	# installs as links to its loader) are links to it, and run the matching program inside the sandbox.
	install -dm755 "$pkgdir/usr/lib/limbo/bin"
	# libvirt starts limbo under this name for a read-only shared folder that is somebody's own (rust/limbo/src/share.rs)
	ln -s /usr/bin/limbo "$pkgdir/usr/lib/limbo/virtiofsd"
	ln -s /usr/bin/limbo "$pkgdir/usr/lib/limbo/bin/wine"
	for name in wineboot winecfg wineconsole winedbg winefile winemine winepath msiexec notepad regedit regsvr32; do
		ln -s wine "$pkgdir/usr/lib/limbo/bin/$name"
	done

	# Validation profiles define what a validation run may do, so the directory
	# is root-only writable (limbo serve refuses to load profiles from anywhere
	# else). Keys for those profiles live in a root-only directory.
	install -dm755 "$pkgdir/etc/limbo/validation"
	install -dm700 "$pkgdir/etc/limbo/keys"
}
