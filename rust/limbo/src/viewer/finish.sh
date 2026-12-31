# The last part of build.sh, after its files are in place.
systemctl -q daemon-reload
systemctl -q enable limbo-enter.service systemd-networkd.service ssh.service
for u in apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer e2scrub_all.timer fstrim.timer man-db.timer sshd-keygen.service; do
	systemctl -q disable --now $u 2>/dev/null || true
done
systemctl -q mask systemd-networkd-wait-online.service systemd-timesyncd.service ldconfig.service e2scrub_reap.service 2>/dev/null || true
echo throwaway > /etc/hostname
sed -i 's/^127\.0\.1\.1.*//' /etc/hosts
echo '127.0.1.1 throwaway' >> /etc/hosts
printf 'GRUB_TIMEOUT=0\nGRUB_CMDLINE_LINUX_DEFAULT=quiet\n' > /etc/default/grub.d/90_limbo.cfg
update-grub 2>/dev/null
# nothing of this guest's own goes into those that come from it: keys, name, seed of its random numbers, logs
systemctl stop systemd-random-seed.service
rm -rf /etc/sudoers.d/90-cloud-init-users /etc/ssh/ssh_host_* /etc/netplan/*.yaml /root/.ssh /home/limbo/.ssh /var/lib/cloud \
	/var/lib/systemd/random-seed /var/lib/dhcp/* /var/log/journal/* /var/log/*.log /var/log/apt /root/.bash_history
: > /etc/machine-id
umount /var/cache/apt/archives /var/lib/apt/lists
rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin
sync
fstrim -a
systemd-run -q --on-active=1 systemctl poweroff
