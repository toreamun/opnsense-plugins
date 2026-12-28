# ISPs that check the source MAC (IP + MAC binding)

Some ISPs only forward traffic when the packet's source MAC matches the MAC the DHCP lease is
bound to. Orange France is one ([issue #110](https://github.com/toreamun/opnsense-plugins/issues/110));
it is also what carrier gear calls strict IP Source Guard (IP + MAC). On such a line this
plugin keeps the lease alive, but **traffic from the CARP VIP does not work** out of the box.
Most ISPs do not do this; if traffic works through the VIP today, you are not affected.

A different kind of line shows the same symptom but needs the opposite fix: one that allows
only **one MAC per port** (cable modems with MaxCPE=1, some fiber lines). That case is covered in
[Lines that allow only one MAC per port](#lines-that-allow-only-one-mac-per-port-cable-maxcpe1).

Since 1.19.0 the plugin has an option for this, **Send from the lease MAC while master**
(experimental, see [The plugin option](#the-plugin-option-experimental)). One user has confirmed
it on an Orange France line, failover included. The older manual workaround
has been tested on a test bench, and one user ran it for a while on a cable line.

## What happens and why

The keeper holds the lease on the CARP virtual MAC (`00:00:5e:00:01:<vhid>`, the vhid in
hex), so the ISP binds the leased address to that MAC. FreeBSD CARP, however, sends traffic
from a CARP VIP with the interface's **own** MAC. Only CARP advertisements and the keeper's
own DHCP and ARP packets are sent from the virtual MAC. CARP's ARP replies for the VIP name
the virtual MAC as the sender inside the ARP packet, so the gateway maps the VIP to it, but
the frame itself comes from the node's own MAC. That is how FreeBSD CARP works for any VIP,
static or DHCP; there is no CARP option to change it.

An ISP that binds IP to MAC therefore drops everything the master sends from the VIP. Traffic
towards the VIP still arrives (the ISP sends it to the virtual MAC, which the master
receives), but the master's replies are dropped like everything else it sends from the VIP.

The plugin option makes the master send from the virtual MAC without changing the NIC's MAC
(below). Changing the NIC's MAC on every CARP transition, as the manual workaround does, is
risky in ways a lease keeper cannot control (see its risks further down).

## How to recognise it

- The keeper reports the lease as held, on both the Status page and in the log.
- Packets **to** the VIP arrive (a WAN capture shows them), but nothing **from** the VIP
  gets through, not even the replies to a ping from outside: no internet through the VIP.
- A packet capture on the WAN shows your outgoing packets with the right source IP but the
  node's own MAC, and no replies.
- Setting the virtual MAC on the master's WAN interface by hand makes traffic work at once.

## Do not set the virtual MAC on both nodes

This applies to a line that binds the lease to a MAC. On such a line the backup's own MAC is
harmless (it has another address), so there is no reason to share the virtual MAC, and
sharing it costs: setting the virtual MAC as the WAN MAC on **both** nodes (Interfaces, WAN,
MAC address) looks like the simple fix, but every frame the backup sends on the WAN (gateway
monitoring, ARP) then teaches the switch that the virtual MAC is on the backup's port.
Traffic for the master goes to the backup until the master sends again. Do not do this on a
line that binds IP to MAC. (A line that allows only one MAC per port is the opposite case:
see the next section.)

Setting it on the **primary only** works while the primary is master. After a failover the
backup has no internet through the VIP, and the primary, now backup but still on the virtual
MAC, pulls the virtual MAC to its own switch port whenever it sends. Unicast DHCP replies to
the new master can then go astray. If you keep the virtual MAC on the primary, clear it
whenever the primary is backup, for example during maintenance.

## Lines that allow only one MAC per port (cable, MaxCPE=1)

Some lines allow a single device MAC on the subscriber port. On cable, the DOCSIS modem
learns the first CPE MAC it sees after it registers, never replaces or ages it out, and
discards frames from any other MAC until it is reset; some fiber lines enforce the same
rule in the ISP's gear or the ONT
([issue #106](https://github.com/toreamun/opnsense-plugins/issues/106)). The lease works
(the keeper's DHCP comes from the virtual MAC), but the master's traffic, which leaves from
its own MAC, is dropped; and a frame from the backup's own MAC is a second MAC too. On such a
line the rule is the opposite of the section above: **both nodes must present the same MAC**,
so that there is never a second one.

- The nodes' own WAN addresses must be static, as in the
  [single-IP setup](single-ip-wan-carp.md) (its private node addresses). A WAN set to DHCP
  would run OPNsense's own DHCP client from the shared MAC on both nodes: two clients
  competing for the one lease, and the backup's DHCP frames moving the shared MAC to its
  switch port. Switch the WAN to static first.
- Set the CARP virtual MAC (`00:00:5e:00:01:<vhid in hex>`) as the **MAC address** of the
  WAN interface on **both** nodes (Interfaces, WAN). OPNsense applies it on every configure,
  boot and link-up, so it stays.
- Run plugin version 1.14 or later: the backup then sends no DHCP on the WAN until it becomes
  master, so the shared MAC is quiet from the backup's side.
- Keep the backup quiet otherwise: disable gateway monitoring on the WAN gateway (or accept
  that each monitor packet from the backup briefly moves the shared MAC to the backup's
  switch port, until the master's next frame, at most a second with CARP advertisements), and
  leave IPv6 off on the WAN unless you need it.
- Use multicast CARP: leave the VIP's peer address empty. With the shared MAC a unicast
  advertisement is addressed to the MAC it is sent from, so a switch should not forward it to
  the other node, and both nodes become master. This follows from how a switch works; we have
  not tested it.
- Check the network card on the WAN. Some Intel cards drop received frames that carry their
  own MAC as the source, see [below](#network-cards-that-drop-the-peers-advertisements).
- Leave MAC learning on in the switch between the nodes and the modem. In one setup, turning
  it off on that VLAN caused intermittent packet loss
  ([issue #142](https://github.com/toreamun/opnsense-plugins/issues/142)).
- After a modem reboot the first MAC it learns wins. With the same MAC on both nodes that is
  always the right one.
- Do not use the MAC swap script below on such a line: while a node is backup it would send
  from its own MAC, which is exactly what the modem must never see.

### What was observed

The first report (a Comcast/Xfinity cable line with MaxCPE=1, by @mumblepins, whose
write-up this section is based on) compared three WAN configurations on the same line:

| WAN configuration | Source MACs on the port | Lease | Replies |
|---|---|---|---|
| CARP VIP, interface on its own MAC | virtual (DHCP) and own (traffic) | yes | no |
| Plain DHCP, no VIP, own MAC | own only | yes | yes |
| CARP VIP, interface set to the virtual MAC | virtual only | yes | yes |

Nothing in the first case tells you why: no NAK, no ICMP, no log line, just no replies.
With the virtual MAC on both nodes the line also held through a live failover: the switch
relearned the shared MAC on the new master's port and a TCP connection in progress to an
external host continued. That run was not instrumented for MAC table churn or sustained
load, so a brief flap is not ruled out, only not seen. The second report (a fiber line, both
nodes on one switch together with the ONT, multicast CARP, plugin 1.18.0) confirms traffic,
failover and failback with nothing to reset on the ISP side: only the switch relearns the
shared MAC. The backup there sends nothing on the WAN but an occasional ARP for the
gateway. The third report (a Spectrum cable line with a DOCSIS modem and MaxCPE=1, the
single-IP setup, plugin 1.18.1) holds with the virtual MAC on both nodes: traffic, and
a restart of the modem. (Failover during upgrades was seen earlier, with the MAC swap script below.) After a modem power cycle, pings
from the firewall and from a LAN client resumed as soon as the modem was back online, on
the same lease. Clients that took minutes longer were waiting on the DNS resolver
(Unbound) catching up with the WAN change, not on the line. A device with a different MAC
gets nothing from that modem until it is restarted, the mark of one MAC per port. The MAC
swap script below had also seemed to work there, most likely because the master's frames happened to reach the modem first (not measured); that is timing, not something to rely on. While it
starts, this modem hands out its own 30-second lease (192.168.100.10 from 192.168.100.1);
since 1.18.4 the keeper ignores such a lease instead of following the VIP onto it (#132).

### Network cards that drop the peer's advertisements

CARP advertisements always leave from the virtual MAC. With that MAC also set on the backup's
WAN interface, the master's advertisements arrive there with the backup's own MAC as the
source. FreeBSD accepts them (unless the WAN is a bridge), but some Intel cards drop such
frames before FreeBSD sees them. Intel calls this source pruning:

- E810 (`ice`): the FreeBSD driver
  [turns it on](https://github.com/opnsense/src/blob/26.7.10/sys/dev/ice/ice_lib.c#L520-L521).
- X710, XL710 and X722 (`ixl`): on by default in the card, according to
  [the Linux driver](https://github.com/torvalds/linux/commit/64615b5418ba). The same loss is
  [reported for VRRP](https://inbox.dpdk.org/dev/bug-648-3@http.bugs.dpdk.org%2F/) on X710.

We found no setting in FreeBSD to turn it off. The sign is that both nodes are master while
they have the same MAC, and that it stops when the MAC is removed from the backup. To check,
run `tcpdump -eni <wan> proto 112` on the backup while both are master: if only its own
advertisements show, the master's were lost in the card or on the way there.

If it is the card, there are two ways out:

- **Use a WAN port with another chip** on both nodes. An Intel i350 worked in the case below.
- **On Proxmox, let the host own the port** instead of passing it through to the VM. This is
  confirmed for the X722 only. Do it on both hosts, one at a time, starting with the backup:
  1. Put the port in a bridge on the host, with no IP address and no DHCP there, and give
     OPNsense a virtio NIC on that bridge. The interface gets a new name in OPNsense
     (`vtnet` instead of `ixl`), so assign the WAN to it, and check that the static address
     and the virtual MAC are still set there.
  2. Turn source pruning off on the host, for the physical port and not the bridge:
     `ethtool --set-priv-flags <port> disable-source-pruning on`. It is a setting of the
     Linux driver for the X710, XL710 and X722 (`i40e`). Changing it resets the port, which
     can interrupt traffic briefly.
  3. Check with the `tcpdump` above that the backup sees the master's advertisements, and
     that only one node is master.
  4. Make the setting permanent, for example as a `post-up` line for the port in
     `/etc/network/interfaces`, and repeat the check after a reboot of the host. `ethtool`
     settings are normally lost in a reboot. With such a line the setting held through a
     reboot of both hosts in the case below.

This was found by @Fmt662 on a cable line with MaxCPE=1
([issue #142](https://github.com/toreamun/opnsense-plugins/issues/142)). With the X722 passed
through to OPNsense, each node saw only its own advertisements and both became master. With an
i350 on both nodes, each saw the other's. With the X722 owned by Proxmox and source pruning
off, CARP on the WAN works, and a failover loses one or two pings. For the E810 we only have
the driver source, not a report.

## The plugin option (experimental)

For a line that binds IP to MAC only (not for one MAC per port, see above). **Experimental**
means: it works on the test bench and one user has confirmed it on a real line (Orange France,
1.19.0, WAN on a VLAN in virtual machines, switched over with CARP maintenance mode), it is off
unless you turn it on, and we would like to hear what you see
([issue #131](https://github.com/toreamun/opnsense-plugins/issues/131)).

**What it does.** Turn on **Send from the lease MAC while master (experimental)** on the
keeper (Interfaces, Virtual IPs DHCP, Settings, the keeper's dialog in advanced mode) on
both nodes. While a
node is the CARP master of the keeper's VIP, every frame its WAN interface sends leaves from
the keeper's lease MAC, the CARP virtual MAC. The rewrite is done in the kernel by netgraph
(`ng_ether` and `ng_patch`) between the interface and the network; the interface's own MAC
setting is not changed, so a backup sends from its own MAC as before. The keeper builds the
rewrite when its node becomes master and removes it when it becomes backup. Three guards
remove it where the keeper cannot, from what is in the kernel, whatever the settings say now:

- the CARP event hook, on every change away from master on that interface, even when the
  keeper is not running, disabled or deleted;
- stopping the service: every rewrite goes, and the keeper rebuilds it when it starts on
  the master. So an **Apply** on the Settings page, a service restart or a plugin upgrade on
  the master leaves a few seconds in which its traffic goes out from its own MAC, and the
  ISP drops it until the keeper has rebuilt the rewrite;
- removing the plugin.

The guards go by what the node looks like, on every interface, not only a keeper's: a
`ng_patch` node named `vmac_<interface>`, or an unnamed one attached with its `in` hook to
an interface's `upper` hook (or `out` to `lower`). If you use `ng_patch` for something of
your own, name the node something else and it is left alone.

**Requirements.** Saving the keeper checks the first three; the keeper itself checks the
ones marked "while it runs" too, and the Status page then says why it does not rewrite:

- A static address on the WAN for the node itself, as in the
  [single-IP setup](single-ip-wan-carp.md), for IPv4 and for IPv6 if it has one. With DHCP,
  PPPoE, PPTP or L2TP (or DHCPv6 or SLAAC) on the WAN the node's own traffic would also leave
  from the lease MAC while master, and the ISP would drop it. While it runs, the keeper
  stops rewriting when an IPv4 DHCP client starts on the interface (not for IPv6).
- No Client MAC override on the keeper (also while it runs).
- Only this keeper's CARP VIP on that interface: any other CARP VIP there would send from
  this MAC too. Also while it runs: the keeper stops rewriting when ifconfig shows another
  CARP group on the interface, and the backup's Status page says so too, before a failover.
- No NetFlow capture on that interface: it uses the same netgraph hooks. Only the keeper
  checks this, while it runs.
- The same plugin version on both nodes before you turn it on; HA sync carries the setting.
  A node on an older version never rewrites. Nothing checks this.
- Remove the manual MAC swap script (below) and clear the interface's MAC field first. The
  option and the script must never both be active. Nothing checks this either.

Everything the WAN interface sends is rewritten while master, not only the VIP's traffic:
IPv6 neighbour discovery, LLDP and 802.1X frames too.

**What the Status page shows.** Under the lease MAC, when the option is on: **active** on
the master, **not while backup** on the backup, or a warning with the reason it is not
active, or cannot be verified (for example "a DHCP client runs on this interface"). A
rewrite that is not active, or cannot be verified, on the master raises the system status
banner after five minutes, as does, on any node, one that could not be removed (an
**Apply** on the Settings page tries every removal again). The keeper's log has a line for
every build and removal, and the system log one for every removal by the CARP event hook or
the service stop.

**Check it.** On the master, `ngctl show vmac_<WAN_IF>:` (a `.` in the interface name
becomes `_`) shows a node of type `patch` connected to `lower` and `upper`; on the backup
the node does not exist. A WAN capture on
the master shows your traffic leaving from the virtual MAC.

**Turn it off.** Untick the option, save and press **Apply**: the rewrite is removed.
Disabling or deleting the keeper and applying removes it too. Turn the option off before you
go back to an older version. Versions 1.18.5 and 1.18.6 still act on the setting but have
no field to turn it off; 1.18.4 and earlier leave an active rewrite in place until you
remove it with `ngctl shutdown vmac_<WAN_IF>:` or reboot.

**What has been tested.** On the test pair of OPNsense 26.7 virtual machines with virtio
NICs, with frames captured per node: with the option on, no frame left the master from its
own MAC; failover in both directions moved the rewrite with the role, also with the
master's keeper killed; a keeper disabled on the master and applied, and the option turned
off, removed it; and removing the package on the master removed it. A prototype of the same netgraph graph, in the
design tests, also ran on a VLAN WAN. On OPNsense 26.1 the
option did the same, but in one of ten role changes the old master went on sending from the lease
MAC for 0.6 s after the new one had started. Not tested: physical NICs at gigabit speed, lagg,
netmap IPS, and how long the new master sends
from its own MAC after a failover, an Apply or an upgrade before its keeper has built the
rewrite.

**When it is no longer experimental.** When two or three more users have run it on a real line
for some months, the speed and the CPU load are measured on physical NICs, and it has been tried
on a lagg and with Suricata in IPS mode. If you run it, tell us how it went, also when all is well.

## Manual workaround: swap the MAC on CARP transitions (unsupported)

Use [the plugin option](#the-plugin-option-experimental) instead where you can; never both.
For a line that binds IP to MAC only (not for one MAC per port, see above). A small script,
run by OPNsense on every CARP transition, gives the WAN interface the virtual MAC while the
node is master and its own MAC otherwise. It is **not part of the plugin and not
supported**: test it on your hardware before you rely on it.

### Risks you take on

- **Only with static node addresses on the WAN.** While a node is master and on the virtual
  MAC, its own WAN address also sends from the virtual MAC. A node's own DHCP lease on the
  WAN is bound to its own MAC and breaks while that node is master. Use the workaround only
  when the nodes' own WAN addresses are static, for example the private node IPs of the
  [single-IP setup](single-ip-wan-carp.md). Untested otherwise.
- **One CARP VIP per WAN interface.** An interface has one MAC, so the script handles one
  vhid. Traffic from a second CARP VIP on the same interface would leave from the first one's
  virtual MAC.
- **On a NIC, OPNsense sets the MAC back** whenever it configures the WAN interface: an
  apply on the interface page, a boot, and every link-up event. With the MAC field empty it
  puts back the NIC's own MAC. An apply re-adds the CARP VIP, so CARP events follow and the
  script runs again (on the test bench this ended with the right MAC); a link-up event is
  not known to do that, so the master can be left on its own MAC with its traffic dropped
  until the script runs again. That is why the install below also runs it every minute. A
  VLAN interface keeps the MAC the script gave it: OPNsense does not reset a VLAN's MAC.
- **Changing a MAC can reset the NIC.** On some drivers a MAC change resets the NIC and drops
  the link for seconds. On such a NIC the workaround cannot hold the virtual MAC at all: the
  link-up makes OPNsense set the MAC back (above), the next run changes it again, and with
  the every-minute run that is a link flap every minute, with CARP failing over each time.
  If you see repeated CARP transitions or link changes after installing, remove the script
  and the cron job. On the test bench (virtio NIC) the change was instant, and a user on a
  VLAN in a virtual machine reported that traffic came back at once after swapping by hand.
- **Both nodes on the virtual MAC:** at a failover the old master gives the MAC up and the
  new master takes it. On the test bench the overlap was between a few milliseconds and
  about 150 ms with the `00-` name, and about 6 s with a later name. If the script fails on the node that loses master, the overlap
  lasts until the script runs again, and traffic for the master goes astray. If both nodes
  become master at once (they lose each other's CARP advertisements), both send from the
  virtual MAC until one returns to backup.
- **lagg and shared VLAN parents:** a MAC change on a lagg can renegotiate LACP. With the
  VIP on the lagg itself, set `OWN_MAC` by hand: `ifconfig` shows `hwaddr 00:00:00:00:00:00`
  for a lagg, so the script cannot detect the own MAC there and refuses to act in either
  role (the master then stays on its own MAC until `OWN_MAC` is set). A VLAN on a
  lagg takes the lagg's current MAC and needs no `OWN_MAC`. On a VLAN, check that other
  VLANs on the same parent are not affected on your NIC.
- **IPv6 and other protocols** on the WAN also leave from the virtual MAC on the master. The
  IPv6 link-local address keeps the node's own MAC embedded in it. Untested beyond IPv4.

### Install

On **both** nodes:

1. Leave the **MAC address** field of the WAN interface empty (Interfaces, WAN) and apply.
   OPNsense applies that field whenever it configures the interface, so a virtual MAC set
   there would come back on the backup too. On a VLAN, clearing the field does not change
   the MAC that is set now: check with `ifconfig <WAN_IF>`, and if it still shows the
   virtual MAC, set the own MAC back by hand (`ifconfig <WAN_IF> ether <own MAC>`, the parent
   interface's MAC for a VLAN) or reboot.
2. As root, create `/usr/local/etc/rc.syshook.d/carp/00-carp-vmac` with the content below
   and make it executable (`chmod 755`). Keep the `00-` prefix: OPNsense runs these hooks
   in name order, and with a later name both nodes sent from the virtual MAC for about 6 s
   on the test bench. Keep only that one file of yours in the directory: OPNsense runs every
   file in it, a backup copy too. Set:
   - `WAN_IF`: the interface the CARP VIP is on, as `ifconfig` names it.
   - `VHID`: the vhid of that CARP VIP.
   - `OWN_MAC`: this node's own MAC on that interface (it differs per node). Leave it empty
     to let the script detect it: on a VLAN it takes the parent interface's current MAC,
     and empty is the safest choice there. If it cannot tell the own MAC from the virtual
     one, it logs that and does nothing, as master too, so a node never adopts the virtual
     MAC without a known way back. If you set it (needed on a lagg), read it with
     `ifconfig` while the interface still has its own MAC.
3. Run the script once by hand.
4. Run it every minute too. On a NIC this is needed (OPNsense sets the MAC back, see the
   risks); on a VLAN it is optional, but it bounds how long a missed or failed change lasts
   (a failed change is not retried until the next run). The script does nothing when the
   MAC is already right. Create
   `/usr/local/opnsense/service/conf/actions.d/actions_carpvmac.conf`:

   ```ini
   [run]
   command:/usr/local/etc/rc.syshook.d/carp/00-carp-vmac
   parameters:
   type:script
   message:checking the CARP virtual MAC on the WAN
   description:Check the CARP virtual MAC on the WAN
   ```

   Run `service configd restart`, then `configctl carpvmac run` to check that it works.
   Then, in System, Settings, Cron, add a job with minute `*` (every minute) and the
   command **Check the CARP virtual MAC on the WAN**.

Neither file is synced by HA, and a reinstall or a configuration restore does not bring them
back: create them again after either.

```sh
#!/bin/sh

# Unsupported workaround for ISPs that drop traffic whose source MAC is not the
# MAC the DHCP lease is bound to: give the WAN interface the CARP virtual MAC
# while this node is CARP master, and its own MAC otherwise. Install steps and
# risks: docs/isp-mac-binding.md in os-carp-vip-dhcp.
#
# The script ignores its arguments and reads the current role itself, so any
# run (a CARP event, cron or by hand) corrects the MAC.

WAN_IF="vlan01"   # ifconfig name of the interface the CARP VIP is on
VHID="8"          # vhid of that CARP VIP, in decimal
OWN_MAC=""        # this node's own MAC on WAN_IF; empty = detect (see the guide)

log() { logger -t carp-vmac "$*"; }

# One run at a time: several CARP events can arrive together.
if [ -z "${CARP_VMAC_LOCKED}" ]; then
    CARP_VMAC_LOCKED=1 lockf -k -t 30 /var/run/carp-vmac.lock /bin/sh "$0" "$@" ||
        log "could not run (lock held for 30 s, or the run failed: exit $?); nothing changed"
    exit 0
fi

# Problems are logged and end with exit 0, so OPNsense does not report the hook
# as failed. A VHID that is not on WAN_IF (0, 300, "08") fails the CARP check.
case "${VHID}" in
    '' | *[!0-9]*) log "VHID must be a number; nothing changed"; exit 0 ;;
esac
OWN_MAC=$(echo "${OWN_MAC}" | tr 'A-F' 'a-f')   # ifconfig prints lower case
if [ -n "${OWN_MAC}" ] && ! echo "${OWN_MAC}" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'; then
    log "OWN_MAC is not a MAC address; nothing changed"; exit 0
fi
if ! ifconfig "${WAN_IF}" >/dev/null 2>&1; then
    log "interface ${WAN_IF} not found; nothing changed"; exit 0
fi
if ! ifconfig "${WAN_IF}" | grep -q "carp: [A-Z]* vhid ${VHID} "; then
    log "no CARP vhid ${VHID} on ${WAN_IF}; nothing changed"; exit 0
fi
VMAC=$(printf '00:00:5e:00:01:%02x' "${VHID}")

# The first word of the line: an interface description may contain these words.
mac_line() { ifconfig "$1" | awk -v k="$2" '$1 == k {print $2; exit}'; }

own_mac() {
    [ -n "${OWN_MAC}" ] && { echo "${OWN_MAC}"; return; }
    # A VLAN has the MAC its parent interface has now (a MAC set on the parent
    # in OPNsense included). A NIC whose MAC was changed lists its burnt-in
    # address as hwaddr; without hwaddr, ether is its own.
    parent=$(ifconfig "${WAN_IF}" | sed -n 's/.*parent interface: \([^ ]*\).*/\1/p')
    if [ -n "${parent}" ]; then
        mac_line "${parent}" ether
        return
    fi
    mac=$(mac_line "${WAN_IF}" hwaddr)
    [ -z "${mac}" ] && mac=$(mac_line "${WAN_IF}" ether)
    echo "${mac}"
}

# Never change the MAC without a known way back, in either role: a lagg's
# all-zero hwaddr, or an interface already on the virtual MAC with no parent.
own=$(own_mac)
case "${own}" in
    '' | "${VMAC}" | 00:00:00:00:00:00)
        log "cannot tell the own MAC of ${WAN_IF}; set OWN_MAC in $0"; exit 0 ;;
esac

# Set the MAC, then read the role again: it may have changed meanwhile.
for _ in 1 2 3; do
    current=$(mac_line "${WAN_IF}" ether)
    if ifconfig "${WAN_IF}" | grep -q "carp: MASTER vhid ${VHID} "; then
        want="${VMAC}"
    else
        want="${own}"
    fi
    [ "${current}" = "${want}" ] && exit 0
    if ! ifconfig "${WAN_IF}" ether "${want}"; then
        log "failed to set ${WAN_IF} to ${want}"; exit 0
    fi
    log "${WAN_IF} now sends from ${want} (was ${current})"
done
log "the CARP role kept changing; the next run sets the MAC"
exit 0
```

### Check it

- On the master, `ifconfig <WAN_IF>` shows the virtual MAC as `ether`; on the backup, its own.
- Traffic through the VIP works on the master.
- Fail over (for example with CARP maintenance mode on the master) and check both again.
- Watch the system log for `carp-vmac` lines, and for CARP transitions or link changes that
  you did not cause. Not every change reached the log on the test bench, so trust `ifconfig`
  over the log. The cron job writes its "checking" line to the configd log every minute.

### Remove it

Delete the script, the action file and the cron job on both nodes, then set each WAN
interface back to its own MAC (`ifconfig <WAN_IF> ether <own MAC>`, or reboot).

## What has been tested

On a test pair of OPNsense 26.7 (FreeBSD 15.1) virtual machines, with the CARP VIP on a virtio
NIC and frames captured per node, so each frame is attributed to the node that sent it:

- The master sends all its WAN traffic from the virtual MAC and the backup only from its own
  MAC; traffic from the VIP works on the master.
- Failover in both directions: the old master's last frame from the virtual MAC and the new
  master's first came between a few milliseconds and about 150 ms apart, over several
  runs. Changing the MAC caused no CARP transitions of its own.
- A reboot of the master, and OPNsense reconfiguring the WAN interface (which itself caused a
  failover), ended with the right MAC on each node.
- `configctl interface reconfigure wan` on a virtio NIC set the MAC back to the NIC's own; a
  VLAN interface showed no `hwaddr` after a MAC change, so OPNsense leaves its MAC as it is.
  On OPNsense 26.7 a lagg shows `hwaddr 00:00:00:00:00:00`.
- With the master's MAC set back by hand and no CARP event, `configctl carpvmac run` (the
  action the cron job runs) gave it the virtual MAC again. The cron job itself was not run.
- With the script named `60-carp-vmac` instead of `00-carp-vmac`, the swap came about 6 s
  late, and both nodes sent from the virtual MAC for that long.
- Three runs started at once on each node finished cleanly (they are serialised). An invalid
  `VHID` or `OWN_MAC`, an upper-case `OWN_MAC`, an all-zero `OWN_MAC` (on the backup and on
  the master) and an interface description containing the word "ether" changed nothing
  they should not.

Not tested: physical NICs, a real link-up event, lagg, the CARP swap on a VLAN interface (a
user on a VLAN in a virtual machine reported that swapping the MAC by hand works at once),
OPNsense 26.1, and a real ISP that checks the MAC.
