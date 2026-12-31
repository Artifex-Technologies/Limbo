# Host firewalls

Limbo's per-guest nftables table (package `policy`) hooks at priority -10 and only drops or accepts
inside itself. An `accept` there ends that table; it does not override a `drop` in another table. So a
host whose firewall drops by default never lets the guest's DHCP request reach the host's dnsmasq, and
the guest never gets an address.

## UFW (supported)

UFW sets `input` and `forward` policy to drop. When UFW is installed and `ENABLED=yes` in
`/etc/ufw/ufw.conf`, `limbo up` loads the guest's own table first and then opens the guest's bridge
(`lb-NAME`) in UFW (`internal/hostfw`):

    ufw allow in on lb-NAME to any port 67 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 53 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 53 proto tcp   comment limbo
    ufw route allow in on lb-NAME                      comment limbo

A guest in network mode `sinkhole` (docs/SINKHOLE.md) gets DHCP and its responder's ports instead, which is what UFW sees
once the guest's table has redirected a packet, and no route rule (nothing from it is forwarded):

    ufw allow in on lb-NAME to any port 67 proto udp     comment limbo
    ufw allow in on lb-NAME to any port 7253 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 7281 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 7280 proto tcp   comment limbo

`limbo down` (and a failed `up`) removes them (`ufw --force delete ...`, and
`ufw --force route delete ...` for the route rule). This widens nothing: Limbo's table runs before
UFW's and its drops are final, so what a guest can do is still exactly what its manifest says. If Limbo
is killed mid-run the rules stay; list them with `ufw status numbered` (they carry the comment `limbo`).

Verified on Labyrinth OS (UFW enabled) with real guests: `scripts/integration-linux-guest.sh`, 43 of 43.

## firewalld (nothing to do)

libvirt puts the bridge of every network it starts into firewalld's zone `libvirt`, which lets DHCP and DNS in and the guest's
connections out. Limbo's guests are on such networks, so they get their address and reach what their manifest allows.

## Other firewalls

A hand-written nftables or iptables policy that drops what comes in, such as Arch's own `/etc/nftables.conf`, keeps every guest
from getting an address: `limbo up` still succeeds, and the guest just never answers. `sudo limbo doctor` names the chain that does
it:

    NOTE     host firewall        inet filter input keeps guests from getting an address: let udp 67 and 53 in from lb-*, ...

It follows a guest's DHCP request through the rules as nft lists them, and changes nothing. Where a rule cannot be read that way
(iptables' own matches, sets and maps with a name, a program that decides) it says `seems to keep`. It does not see the rules of the
old `iptables-legacy`, and only root can read any of them. Where libvirt is set to work with iptables (`firewall_backend` in
`/etc/libvirt/network.conf`), it opens the chain `INPUT` for each bridge itself, so that chain is not named.

In Arch's file, these rules are what guests need. The first three go into the chain `input`, before its line `pkttype host limit
rate 5/second counter reject ...` (after it, a guest's DNS is refused), the last two into `forward`:

    iifname "lb-*" udp dport { 53, 67 } accept
    iifname "lb-*" tcp dport 53 accept
    iifname "lb-*" ct status dnat accept

    iifname "lb-*" accept
    oifname "lb-*" ct state established,related accept

The third is for guests in mode `sinkhole`, whose packets arrive at the responder's ports. As with UFW the rules widen nothing:
Limbo's table runs first, and its drops are final.

**Load a file that begins with `flush ruleset` only while no guest runs**, and the same goes for `nft flush ruleset` by hand. It takes
away every table, also the ones that hold a running guest to its manifest, and Limbo does not notice. libvirt's table goes too, and
libvirt does not make it again: a guest then fails to start (`insert rule ip libvirt_network guest_output`, `No such file or
directory`) until `sudo systemctl restart virtnetworkd`. Arch's own file replaces only its own table.

Docker lets the request in, but where it switched IP forwarding on itself, it also sets the policy of iptables' chain `FORWARD` to
drop ([Docker's documentation](https://docs.docker.com/engine/network/firewall-iptables/)): a guest then has its address and no way
out, and doctor does not say so. It is let through with `iptables -I DOCKER-USER -i lb-+ -j ACCEPT` and
`iptables -I DOCKER-USER -o lb-+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`.
