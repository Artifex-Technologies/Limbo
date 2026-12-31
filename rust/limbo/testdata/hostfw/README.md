# What nft prints of firewalls

`nft -j -t list ruleset`, taken 2026-12-30 in a container (nftables 1.1.7, libvirt 12.10.0, firewalld 2.5.2, ufw, iptables-nft) without
handles, comments and the tables for IPv6. In the same container a DHCP request was sent on two libvirt networks like a guest's
(`<forward mode="nat"/>`, and none), so what each firewall does to it is measured:

| File | The firewall | Address |
|---|---|---|
| `libvirt-alone.json` | none; what libvirt itself adds while guests run | yes |
| `arch.json`, `arch-guest-runs.json` | Arch's `/etc/nftables.conf`, without and with a network up | no |
| `iptables.json` | `iptables -P INPUT DROP`, with ssh, what is answered (conntrack) and two ports (multiport) let in | no |
| `redhat.json` | rules as old Red Hats had them, set by hand with iptables: policy accept, and a last rule that rejects | no |
| `docker.json` | rules as Docker sets them, by hand with iptables (no Docker ran): only forwarding is dropped | yes |
| `by-hand.json` | a hand-written one, with sets, verdict maps, a concatenation, `goto` | no |
| `firewalld.json` | firewalld before a guest runs; libvirt then puts the bridge into its zone `libvirt` | yes |
| `ufw.json`, `ufw-guest-runs.json` | ufw, without and with the one rule for DHCP of those Limbo adds for a guest | no, yes |
