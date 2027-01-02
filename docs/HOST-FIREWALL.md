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
    ufw allow out on lb-NAME to any port 68 proto udp  comment limbo
    ufw allow in on lb-NAME to any port 53 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 53 proto tcp   comment limbo
    ufw route allow in on lb-NAME                      comment limbo

A guest in network mode `sinkhole` (docs/SINKHOLE.md) gets DHCP and its responder's ports instead, which is what UFW sees
once the guest's table has redirected a packet, and no route rule (nothing from it is forwarded):

    ufw allow in on lb-NAME to any port 67 proto udp     comment limbo
    ufw allow out on lb-NAME to any port 68 proto udp    comment limbo
    ufw allow in on lb-NAME to any port 7253 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 7281 proto udp   comment limbo
    ufw allow in on lb-NAME to any port 7280 proto tcp   comment limbo

`limbo down` (and a failed `up`) removes them (`ufw --force delete ...`, and
`ufw --force route delete ...` for the route rule). This widens nothing: Limbo's table runs before
UFW's and its drops are final, so what a guest can do is still exactly what its manifest says. If Limbo
is killed mid-run the rules stay; list them with `ufw status numbered` (they carry the comment `limbo`).

Verified on Labyrinth OS (UFW enabled) with real guests: `scripts/integration-linux-guest.sh`, 43 of 43.

The rule `allow out` lets the answer with the guest's address through where UFW denies what goes out as well (`ufw default deny
outgoing`); elsewhere it changes nothing. It is for that answer alone: what this computer itself sends to a guest, such as the ssh of
`limbo launch` and of a run, stays denied there until you allow it (`ufw allow out on lb-+ to any port 22 proto tcp`).

UFW goes by the first rule that fits, and your own come before Limbo's. After a `ufw deny out to any` no guest gets an address, and
`sudo limbo doctor` says so (see below). This lets it out to every guest: `ufw insert 1 allow out on lb-+ to any port 68 proto udp`.

## firewalld (nothing to do)

libvirt puts the bridge of every network it starts into firewalld's zone `libvirt`, which lets DHCP and DNS in and the guest's
connections out. Limbo's guests are on such networks, so they get their address and reach what their manifest allows.

## Other firewalls

A hand-written nftables or iptables policy that drops what comes in, such as Arch's own `/etc/nftables.conf`, keeps every guest
from getting an address: `limbo up` still succeeds, and the guest just never answers. One that drops what is forwarded leaves a guest
with an address and no way out. `sudo limbo doctor` names the chains that do one or the other:

    NOTE     host firewall        inet filter input keeps guests from getting an address: allow UDP 67 and 53 in from lb-* ...
    NOTE     host firewall        inet filter output keeps guests from getting an address: allow UDP 68 out to lb-* ...
    NOTE     host firewall        inet filter forward keeps guests from reaching the internet: allow forwarded traffic from lb-* ...

It follows four packets through the rules as nft lists them, and changes nothing: a guest's DHCP request, the answer to it (which
conntrack does not count as `established`), the first packet of a connection to a web server (TCP port 443, over the interface that
this computer itself uses), and the server's answer. A rule that cannot be read that way is one with iptables' own matches, with a set
or a map that has a name, with a program that decides, or one that asks for what doctor does not know of the packet, as its mark or
the user who sends it:

- When it may let the packet through before the chain drops it, the line says `seems to keep`.
- When it may drop the packet itself, it is passed over: there is no line for it.
- When only the server's answer hangs on it, as on iptables' `ESTABLISHED`, it is taken for one that lets the answer through.

A chain that lets one guest through by the full name of its bridge (`lb-work`) is not named, though it stops the others; `lb-*` is for
all of them. The last line matters only for guests that may reach something: one in network mode `none` or `sinkhole` has no way out
anyway. Doctor does not see the rules of the old `iptables-legacy`, and only root can read any of them. Where libvirt is set to work
with iptables (`firewall_backend` in `/etc/libvirt/network.conf`), it opens the chains `INPUT`, `OUTPUT` and `FORWARD` for each bridge
itself, so they are not named.

In Arch's file, these rules are what guests need. The first three go into the chain `input`, before its line `pkttype host limit
rate 5/second counter reject ...` (after it, a guest's DNS is refused), the last two into `forward`:

    iifname "lb-*" udp dport { 53, 67 } accept
    iifname "lb-*" tcp dport 53 accept
    iifname "lb-*" ct status dnat accept

    iifname "lb-*" accept
    oifname "lb-*" ct state established,related accept

The third is for guests in mode `sinkhole`, whose packets arrive at the responder's ports. As with UFW the rules widen nothing:
Limbo's table runs first, and its drops are final.

A file that begins with `flush ruleset`, and `nft flush ruleset` by hand, leave Limbo's tables as they are (see the end of this page).
libvirt's own table goes, though, and libvirt does not make it again: a guest that may reach the internet does not until
`sudo systemctl restart virtnetworkd`, and no guest starts (`insert rule ip libvirt_network guest_output`, `No such file or
directory`). Arch's own file replaces only its own table.

Docker lets the request in, but where it switched IP forwarding on itself, it also sets the policy of iptables' chain `FORWARD` to
drop ([Docker's documentation](https://docs.docker.com/engine/network/firewall-iptables/)): a guest then has its address and no way
out, beside firewalld as well, whose zone does not override it. With UFW, Limbo's rule for the guest lets it through. Otherwise
`iptables -I DOCKER-USER -i lb-+ -j ACCEPT` and
`iptables -I DOCKER-USER -o lb-+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` do.

## Limbo's own tables

The table that holds a guest to its manifest is `inet limbo_NAME` (each `-` of the name as `_`). While `limbo serve` runs, each has an
owner, the service, and the kernel lets nobody else change or remove it, root's `nft` included:

- `nft flush ruleset` removes everything else and leaves it. `nft delete table inet limbo_NAME` answers `Operation not permitted`.
  `nft list ruleset` shows it, with `flags owner,persist`.
- A file that names such a table, as one saved with `nft list ruleset > FILE` while a guest ran, is refused as a whole while that guest
  runs. Take Limbo's tables out of it.
- When the service stops, is updated or crashes, the tables stay, without an owner. The service takes them again when it starts, before
  it does anything else, and those that a version before this one had loaded as well.
- `limbo up` and `limbo down` in a terminal ask the service to let go of the one table that they change. A service that hangs does not
  keep a guest running: `limbo down` ends the guest first, waits 5 seconds for the service, and then says that the table stayed. For a
  service that was started with `--run-dir DIR` they need `LIMBO_RUN_DIR=DIR`.

A table without an owner can still be taken away: while the service is off, or in the few milliseconds in which Limbo replaces one. The
service hears that from the kernel, or finds it when it starts, and loads the table of a guest that runs again, as it was last: a guest
that is held stays held. In the tests that took about 10 milliseconds. The event `policy.restore` ([EVENTS.md](EVENTS.md)) says so. If
the table cannot be loaded, the guest's network link goes down until it can (or, if the service ends before that, until the guest's next
start). When the rules of a hold cannot be loaded, the link goes down as well, and stays down until the guest is released.

This needs Linux 6.9 or later and an `nft` that knows `persist`: Arch's 1.1.7 and Debian 13's 1.1.3 do, Debian 12's 1.0.6 and Ubuntu
24.04's 1.0.9 do not. Without them the tables have no owner, a flush takes them away, and the service loads them again as above. `sudo limbo doctor` has a line about it then:

    NOTE     guests' firewall     can be removed by other software, for example with nft flush ruleset. Limbo loads it again right away. ...

`sh scripts/netns-tables.sh` tries all this with the real kernel, in a namespace of its own.
