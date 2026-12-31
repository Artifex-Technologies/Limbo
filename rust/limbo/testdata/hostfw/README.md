# What nft prints of firewalls

`nft -j -t list ruleset`, taken 2026-12-30 in a container (nftables 1.1.7, libvirt 12.10.0, firewalld 2.5.2, ufw, iptables-nft) without
handles, comments and the tables for IPv6 (Docker's two and `ufw-deny-out.json`: the day after, with them). In the same container a DHCP request was sent on
two libvirt networks like a guest's (`<forward mode="nat"/>`, and none), and from the first of them, with an address set by hand, a
connection to a server behind the interface `wan0`, so what each firewall does to a guest is measured:

| File | The firewall | Address | Out |
|---|---|---|---|
| `libvirt-alone.json` | none; what libvirt itself adds while guests run | yes | yes |
| `arch.json`, `arch-guest-runs.json` | Arch's `/etc/nftables.conf`, without and with a network up | no | no |
| `iptables.json` | `iptables -P INPUT DROP`, with ssh, what is answered (conntrack) and two ports (multiport) let in; `FORWARD` drops | no | no |
| `redhat.json` | rules as old Red Hats had them, set by hand with iptables: policy accept, and a last rule that rejects | no | no |
| `docker.json` | Docker 29.10.2, which switched IP forwarding on itself | yes | no |
| `docker-mended.json` | the same, with the two rules of docs/HOST-FIREWALL.md in `DOCKER-USER` | yes | yes |
| `by-hand.json` | a hand-written one, with sets, verdict maps, a concatenation, `goto` | no | yes |
| `firewalld.json` | firewalld before a guest runs; libvirt then puts the bridge into its zone `libvirt` | yes | yes |
| `ufw-deny-out.json` | ufw after `ufw default deny outgoing`, before a guest runs; Limbo's rule `allow out` for a guest (LIM-79) lets the DHCP answer out | no | no (yes with Limbo's `ufw route allow`) |
| `ufw-own-deny-out.json`, `ufw-own-deny-out-guest-runs.json` | ufw after a person's own `ufw deny out to any`, without and with Limbo's rules for a guest's address, which come after it | no | not tried |
| `ufw.json`, `ufw-guest-runs.json` | ufw, without and with the one rule for DHCP of those Limbo adds for a guest | no, yes | no, no (yes with Limbo's `ufw route allow`) |
