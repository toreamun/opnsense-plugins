# CARP failover on a WAN with a single ISP-assigned IP

This guide builds a two-node OPNsense HA pair on a WAN where the ISP hands out **one**
DHCP address, the classic "single-IP" obstacle to CARP on the WAN side. The
[os-carp-vip-dhcp](../README.md) plugin keeps that single public lease alive on a
[virtual CARP MAC](#t-vmac), so the address floats between the nodes on failover.

> **Status: field-validated.** The full topology runs on a live single-IP DHCP WAN,
> including a real CARP failover, on top of an isolated two-node lab and a real CGNAT WAN.
> It is one deployment so far, not yet exercised across many ISP/CPE combinations.
> [Section 10](#s10) lists what is validated piece by piece. One design was rejected on the
> way: an automatic gateway-group tier flip for the backup's internet is failover-unsafe
> ([section 7.1](#s7-1)); use the built-in backup-egress feature or the on-demand toggle instead.

All addresses below are **examples, substitute your own.** The per-node WAN IPs are
**link-local** (`169.254.0.0/16`); the other private ranges (SYNC, internal) are
[RFC 1918](https://datatracker.ietf.org/doc/html/rfc1918); the public side uses an
arbitrary, good-looking address (`123.123.123.123`) purely for illustration.

> **In a hurry?** Jump to **[Implementation steps](#s6)**
> for the click-by-click setup; the sections before it explain *why* it works.

---

## Terms

<details>
<summary><b>CARP vocabulary used in this guide</b> (expand if <code>advskew</code>, <code>pfsync</code> or <code>demotion counter</code> are new to you)</summary>

| Term | Meaning |
|------|---------|
| <a id="t-carp"></a>**CARP** | Common Address Redundancy Protocol - floats a virtual IP between two nodes on a shared segment ([`carp(4)`](https://man.freebsd.org/cgi/man.cgi?query=carp&sektion=4)) |
| <a id="t-vip"></a>**VIP** | Virtual IP - the floating address a CARP group owns and answers on |
| <a id="t-vhid"></a>**vhid** | Virtual Host ID - identifies a CARP group on the segment and sets its virtual MAC `00:00:5e:00:01:{vhid}` |
| <a id="t-vmac"></a>**virtual MAC** | The CARP-derived MAC `00:00:5e:00:01:{vhid}` the master answers the VIP's ARP with; identical on both nodes, so the address floats on failover without the gateway relearning it |
| <a id="t-advbase"></a>**advbase** | CARP advertisement base interval - the seconds between a node's CARP advertisements |
| <a id="t-advskew"></a>**advskew** | Skew added to `advbase` to set a node's CARP advertisement interval; the lowest wins the election (preferred master) |
| <a id="t-pass"></a>**`pass`** | The CARP passphrase that authenticates advertisements. `carp(4)`/ifconfig call it `pass`; the OPNsense GUI labels the same field "Password" |
| <a id="t-preempt"></a>**preempt** | The FreeBSD CARP sysctl `net.inet.carp.preempt` (`1` = on, the OPNsense default) - not a per-VIP GUI field - that lets a recovered node with the lower `advskew` take the master role back |
| <a id="t-demotion"></a>**demotion counter** | FreeBSD CARP counter (`net.inet.carp.demotion`) added to `advskew`; raised when an interface goes down (by `net.inet.carp.ifdown_demotion_factor`, default 240) or `pfsync` is mid-sync, to hand the role to the peer |
| <a id="t-pfsync"></a>**pfsync** | Kernel protocol that replicates firewall connection state between the two nodes |
| <a id="t-dpinger"></a>**dpinger** | OPNsense's gateway-monitoring daemon |
| <a id="t-sync"></a>**SYNC** | The dedicated inter-node link carrying `pfsync` + config-sync |
| <a id="t-linklocal"></a>**link-local** | `169.254.0.0/16` addresses ([RFC 3927](https://datatracker.ietf.org/doc/html/rfc3927)) - valid only on the local segment, never routed (see [IP and CARP plan](#s6-1)) |
| <a id="t-l2"></a>**L2 (Layer 2)** | The switched Ethernet segment (data-link layer, one broadcast domain) the two nodes share; CARP elects and fails over within it, with no router in between |

</details>

---

## 1 Goal and problem

**Goal:** seamless firewall failover (hot-warm HA) without depending on the ISP
handing out more than one IP.

**The problem:** classic CARP on a WAN wants **three** IPs on the WAN segment:

| IP | Role |
|----|------|
| Node A's own | Source for CARP advertisements + node A's own WAN access |
| Node B's own | Same, for node B |
| Floating [VIP](#t-vip) | The address services answer on / NAT out of |

Most ISPs give you **one** DHCP address (here: gateway `123.123.123.1`, one leased
public IP). That leaves you two short. This document works around that.

> **A small *static* block (e.g. a `/30`) has the same shortage.** A `/30` gives two
> usable IPs - still one short of three. The topology below applies unchanged, with
> one simplification: a static public IP needs no lease-keeping, so you **skip the
> DHCP/plugin part** ([section 3](#s3) step 2 / [section 6.3](#s6-3) step 4) and simply assign the public address to
> the CARP VIP (or bind it as an IP-alias VIP to the CARP VIP). Everything else -
> the per-node WAN IPs for CARP, and the backup's own-internet handling ([section 7](#s7)) - is
> identical. The plugin is only needed when that single public address is
> handed out by **DHCP**.

---

<a id="s2"></a>

## 2 CARP mechanics (from [`carp(4)`](https://man.freebsd.org/cgi/man.cgi?query=carp&sektion=4), FreeBSD + OpenBSD)

The facts that drive the design:

- **Failover needs only a shared [Layer 2 (L2)](#t-l2) segment.** The master is elected via advertisements -
  link-local IP multicast (`224.0.0.18`, proto 112) that never leaves the segment -
  carrying `vhid`, `advbase`, `advskew` and a crypto checksum over the VIP prefixes +
  `pass`. Nodes need no routing between them, just a shared segment and each other's
  presence.
- **`advskew` / `preempt`:** lowest `advskew` becomes master; `preempt=1` lets the
  intended master take the role back.
- **Auto-demotion:** FreeBSD raises the CARP **demotion counter** (added to `advskew`
  when computing the advertisement interval) when a vhid's interface goes down
  (`net.inet.carp.ifdown_demotion_factor=240`) or `pfsync` is mid-sync, so the master demotes itself and
  the backup takes over.
- **Virtual MAC** `00:00:5e:00:01:{vhid}`: the master answers ARP for the VIP with
  this address.
- **Backup state suppresses the VIP.** A vhid address in `BACKUP` state is not active
  on the interface, so the backup has no address in the VIP's subnet and **no
  connected route to the ISP gateway**. This, not source-address selection, is the
  real reason the backup's gateway monitor fails and why the backup has no internet of
  its own ([section 7](#s7)). It is *not* a safe trigger for automatic gateway switching ([section 7.1](#s7-1)).
- **Important:** OpenBSD's warning that the carp device must share a subnet with
  the CARP VIP applies **only to `balancing` mode**. In ordinary master/backup,
  **a non-routable node IP (link-local or RFC 1918) plus a public VIP in a different subnet works fine** -
  that is exactly what we exploit.

---

<a id="s3"></a>

## 3 Core idea

1. **A WAN-front switch** gives both nodes access to the same WAN segment - the physical
   prerequisite everything else builds on. Any ordinary switch works - it just has to keep
   both nodes and the ISP hand-off in one L2 broadcast domain; managed or unmanaged,
   L2-only or L3-capable (as long as you don't route this segment).
2. **The CARP VIP owns the single public IP**, obtained over DHCP on the **virtual
   CARP MAC** (`00:00:5e:00:01:{vhid}`) via the
   [os-carp-vip-dhcp](../README.md) plugin. The lease follows the master on
   failover.
3. **Each node is assigned a small link-local static IP** (`169.254.x`) on the WAN
   interface - set by hand, not via DHCP - used only for CARP advertisements + node
   identity. The ISP
   never *routes* it; the CARP advertisements are link-local multicast (`224.0.0.18`)
   that stays on the WAN segment. (The ISP's on-segment access gear does still see the
   *master's* physical MAC as the source of its traffic and of its ARP replies for the
   VIP, plus the virtual MAC, which CARP advertisements and the keeper's DHCP use; the
   backup stays silent on the WAN until it takes over, when that physical MAC flips to it.
   See [ISPs that check the source MAC](isp-mac-binding.md) for lines that bind the lease
   to a MAC or allow only one MAC per port.)
   Because that range is not RFC 1918, the outbound `internal to VIP` SNAT catch-all never
   matches the node IP as a *source*, so it needs no no-NAT-for-CARP carve-out - one rule
   fewer ([IP and CARP plan](#s6-1)). (Egress still leaves via the VIP: that SNAT's *target* is set
   explicitly to the VIP, not the interface's link-local primary - which is unroutable -
   see [section 6.3](#s6-3) step 8.)
4. **The default route stays pinned to the ISP gateway** (via the VIP) on both nodes,
   so a promoted backup routes out the instant it owns the VIP - failover needs no
   routing change. (This is the baseline; [section 7](#s7) has the role-driven alternative,
   where the master owns the default and the backup gets internet via the master.) In backup state a node has no internet of its own; if it must
   self-update, it borrows the master's path over [SYNC](#t-sync) **on demand** ([section 7](#s7)), never via
   automatic gateway switching (failover-unsafe, [section 7.1](#s7-1)).

<details>
<summary><b>Direct VIP vs. IP-alias - why the public address sits straight on the CARP VIP</b></summary>

The leased public address *is* the CARP VIP's own address (the "direct" model). On a
follow the plugin rewrites the VIP and re-applies it **add-before-remove**, so the vhid
never loses its address on that node. Point Source NAT and any address-dependent rule
at the plugin-managed **firewall Host alias** rather than a hardcoded IP - the plugin
updates the alias content live on a follow, so rules track the address; it reloads the filter
and keeps the states. *(A CARP advertisement's HMAC covers the VIP addresses (not their prefix length), so during a
follow the two nodes briefly advertise different addresses; if they adopted the new address more than ~3 s
apart the backup could stop validating the master's adverts and promote - a transient
**dual-master** (lab-confirmed). A backup listens for the master's DHCP ACK on the shared chaddr and
follows in the same exchange. When the server answers the master alone, the backup cannot hear it and
follows only after it has briefly become master ([finding](findings.md#two-addresses-for-three-seconds-give-two-masters)).)*

An alternative binds the public address as an **IP-alias VIP on top of a CARP VIP that
carries a stable private *election* address** (same vhid, hence the same virtual MAC, so they
fail over together). It gives textbook same-subnet CARP, but adds a second VIP, needs
a ≥`/29` private WAN block, and changes **nothing** at L2 - inbound is answered with
the virtual MAC and egress uses the physical MAC either way (lab-verified). It is a
matter of taste, not a functional win, and the plugin's follow logic targets the
direct model - so **direct is the default**; reach for the alias form only if you
specifically want the election address in the node-IP subnet.

</details>

---

## 4 Topology

```mermaid
flowchart TB
    ISP["ISP<br/>gw 123.123.123.1 - one DHCP IP"]

    subgraph WANL2["WAN segment (L2)"]
        WANSW["WAN-front switch<br/>(any switch, one L2 domain)"]
    end
    ISP --> WANSW

    subgraph NA["Node A - master by default"]
        AW["WAN if<br/>link-local 169.254.255.<b>1</b>/29<br/>+ CARP VIP 123.123.123.123 (vhid 9)<br/>DHCP via virtual MAC (plugin)"]
        AS["SYNC if 10.2.2.<b>1</b>/30"]
    end

    subgraph NB["Node B - backup by default"]
        BW["WAN if<br/>link-local 169.254.255.<b>2</b>/29<br/>+ CARP VIP 123.123.123.123 (vhid 9)"]
        BS["SYNC if 10.2.2.<b>2</b>/30"]
    end

    WANSW --> AW
    WANSW --> BW
    AS <-->|"pfsync + config-sync + transit"| BS

    subgraph INT["Internal (LAN / VLANs)"]
        LANSW["Internal switch<br/>per-VLAN LAN CARP VIPs"]
    end
    AW --- LANSW
    BW --- LANSW

    classDef isp fill:#ffe8cc,stroke:#e69f00,color:#5c3d00
    classDef sw fill:#e9ecef,stroke:#868e96,color:#343a40
    classDef master fill:#cfe6f5,stroke:#0072b2,color:#00344f
    classDef backup fill:#f4e1ec,stroke:#cc79a7,color:#5c2547
    classDef sync fill:#fbf7c4,stroke:#b8a900,color:#524a00
    classDef internal fill:#cceee2,stroke:#009e73,color:#00402e
    class ISP isp
    class WANSW sw
    class AW master
    class BW backup
    class AS,BS sync
    class LANSW internal
```

> Node A/B's link-local WAN IPs (`169.254.255.1/2`) are for CARP only. All real
> outbound traffic is NAT'd out of the VIP `123.123.123.123`.

---

## 5 Failover flow

```mermaid
sequenceDiagram
    participant ISP as ISP
    participant A as Node A (master)
    participant B as Node B (backup)

    Note over A,B: Steady state
    A->>ISP: master holds the VIP's DHCP lease (virtual MAC)
    A->>B: CARP advertisements (advskew 0) + pfsync
    B-->>A: (optional) borrows internet via SYNC, on demand

    Note over A: Node A dies (HW/crash)
    A--xB: advertisements stop
    Note over B: advertisement timeout, B becomes MASTER
    B->>ISP: takes over the VIP's lease + gratuitous ARP
    Note over B: default already points at WAN_ISP, VIP now active, route works at once (no routing change)
    B->>ISP: traffic straight out the VIP

    Note over A: Node A recovers (preempt=1)
    A->>B: advertisements with advskew 0 (lower)
    Note over A: A takes master back, B returns to backup
```

> **The failover speed is something _we_ set, not the ISP.** CARP declares a master
> dead after ~3 missed advertisements, so with `advbase 1` the switch is ~1-3 s
> (lower `advbase` = faster, at the cost of more advertisement chatter). The ISP
> only has to relearn the virtual MAC on the new port (from the CARP advertisements), which is
> near-instant. This covers the *failover* relearn: the virtual MAC is identical on
> both nodes, so the gateway's ARP entry stays valid and only the switch relearns the
> port. A separate, steady-state hazard - the gateway letting the VIP's ARP entry
> **expire** and never re-querying it - is independent of failover and is covered in
> [section 9](#s9).
>
> **Lab-validated, and exercised on real ISPs.** The failover itself has run on real
> WANs: the VIP followed the master on a CGNAT WAN, and on a live single-IP WAN a real
> CARP failover promoted the backup, which served immediately ([section 10](#s10)). The
> connection-level details here are the lab findings - a client's TCP connection carried
> data both **before and after** a mid-connection cable-pull (`pfsync` had synced the
> state; outbound NAT to the VIP keeps it portable across nodes, so the promoted node
> continued the same connection), and the switch relearns the virtual MAC from the new
> master's CARP advertisements with no special switch config ([section 9](#s9) has the lab caveat
> on faithful failure injection).

---

<a id="s6"></a>

## 6 Implementation steps (OPNsense GUI)

*Addresses in this section (`169.254.255.x` node WAN, `10.2.2.x` SYNC, `123.123.123.x` public)
are examples, substitute your own.*

**At a glance**, the whole build (details in [6.3](#s6-3)):

| # | Do | Where |
|---|----|-------|
| - | Install the plugin on both nodes, while they have internet | shell |
| 0 | Confirm the ISP leases to the CARP virtual MAC (pre-flight below) | Interfaces ‣ [WAN] or a `DISCOVER` probe |
| A | Define the aliases `wan_carp_vip` and `snat_internal` ([6.2](#s6-2)) | Firewall ‣ Aliases |
| 1 | Put a switch between the ISP hand-off and both nodes' WAN ports | hardware |
| 2 | Give each node's WAN a static **link-local** IP (`169.254.255.1/29`, `.2/29`) | Interfaces ‣ [WAN] |
| 3 | Create the CARP VIP (vhid, password, advskew 0 / 100) | Interfaces ‣ Virtual IPs |
| 4 | Add a plugin keeper on that VIP, lease policy Follow dynamic address, alias `wan_carp_vip` | Interfaces ‣ Virtual IPs DHCP |
| 5 | SYNC interface, pfsync + config sync incl. **CARP-VIP DHCP lease keepers** | System ‣ High Availability |
| 6 | Add gateway `WAN_ISP` (**Far Gateway**, **Upstream**), delete the old `<WANIF>_DHCP` one | System ‣ Gateways |
| 7 | No gateway group for the default route | System ‣ Gateways ‣ Group |
| 8 | Source NAT: internal nets to **`wan_carp_vip`** (translation target = the alias) | Firewall ‣ NAT ‣ Source NAT |
| 9 | Allow `SYNC net -> any` | Firewall ‣ Rules ‣ SYNC |
| 10 | Verify (`pfctl`, `tcpdump -T carp`, a failover) | shell |

> **Interface pages:** _Interfaces ‣ [WAN]_ is the classic per-interface page. From 26.7.6 the
> same settings are also under _Interfaces ‣ Assignments_ (edit the interface row). There
> **Save** only queues a change and **Apply** activates it; a reboot before Apply discards it.

> **NAT menu:** the steps below use **Source NAT** (_Firewall ‣ NAT ‣ Source NAT_). From
> 26.1.11 its rules work only in the mode **Hybrid** or **Manual**, and not in *Automatic*, the
> default. The older **Outbound** page is in the menu only on a firewall that still
> has legacy rules, or from 26.7 the plugin for them. See also OPNsense's CARP how-to,
> [Setup Source NAT](https://docs.opnsense.org/manual/how-tos/carp.html#setup-source-nat).

> **Pre-flight: confirm the ISP serves the virtual MAC (do this *first*).** The whole
> design hinges on the ISP leasing the public address to the CARP virtual MAC
> (`00:00:5e:00:01:{vhid}`), not only to your interface's burned-in MAC. Some ISPs bind
> the single lease to the first MAC they see and **NAK a `REQUEST` from any other MAC and
> stay silent to its `DISCOVER`** - then this design cannot work as-is and you need a
> fixed-MAC-plus-CARP-gated approach instead. Check it while the WAN is still on DHCP; it
> needs no static cutover, so the reboot in [section 9](#s9) *First cutover* (a
> DHCP-to-static issue) does not apply here. Two ways:
>
> - **Simplest (all GUI):** temporarily set the WAN interface's **MAC address** to the
>   virtual MAC under _Interfaces ‣ [WAN]_, Apply, and see whether it pulls the public
>   lease. The interface stays DHCP (no reboot trap), and this runs the full exchange on
>   the virtual MAC - conclusive, but it *takes* a lease, so on a MAC-binding line expect
>   a brief WAN blip and a possible cooldown ([section 9](#s9) *First cutover*) on revert
>   (clear the MAC field + Apply).
> - **Non-disturbing:** send a `DISCOVER`-only probe from a **throwaway** locally-administered
>   MAC (not the real virtual MAC, so a lease-binding ISP cannot associate the probe with
>   your VIP; the question it answers is "does this line lease to a second MAC at all") and
>   watch the reply in _Interfaces ‣ Diagnostics ‣ Packet Capture_ (or
>   `tcpdump -ni <wan> 'udp port 67 or udp port 68 or (vlan 0 and (udp port 67 or udp port 68))'`):
>   an `OFFER` to the probe MAC = good; silence, also after several tries, suggests a MAC-bound line. Keep the `vlan 0` half of
>   the filter: some upstreams send replies 802.1Q priority-tagged, and a bare port
>   filter silently misses those. A `DISCOVER` takes no lease, so it leaves the live line
>   untouched. (OPNsense's `dhclient` has **no `-r`/release** flag; for a maximally clean
>   test free the current lease with a `DHCPRELEASE` sent another way.) See [section 9](#s9)
>   *DHCP behaviour* and [section 10](#s10).
>
> **Both checks test the lease only, not forwarding, and a line that allows only one MAC per
> port (cable with MaxCPE=1, some fiber lines) can mislead them either way.** Such a line keeps
> the first CPE MAC it learns until it is reset. The throwaway probe is a second MAC on the wire, so it may get
> silence that looks like lease binding when the line is in fact workable; and the GUI check
> may only pull the lease after a modem reset, because the modem still holds the interface's
> real MAC. Conversely, a check that passes proves nothing about forwarding: once the VIP and
> real traffic are up, the interface's own MAC is a second MAC too, and the line breaks with
> a normal lease, the interface up and nothing replying. For that kind of line, see
> [lines that allow only one MAC per port](isp-mac-binding.md#lines-that-allow-only-one-mac-per-port-cable-maxcpe1).

<a id="s6-1"></a>

### 6.1 IP and CARP plan (example values)

| Element | Value | Synced? | Note |
|---------|-------|---------|------|
| WAN public VIP | `123.123.123.123/24` (vhid 9) | No (per-node, [why](#sync-vips)) | Obtained via DHCP on virtual MAC `00:00:5e:00:01:09` |
| WAN gateway (ISP) | `123.123.123.1` | - | On-link via the VIP's /24 |
| Node A WAN (link-local) | `169.254.255.1/29` | No (per-node) | CARP advertisement source only; never egresses |
| Node B WAN (link-local) | `169.254.255.2/29` | No (per-node) | - |
| SYNC subnet | `10.2.2.0/30` | - | pfsync + config-sync + transit |
| Node A SYNC | `10.2.2.1` | No (per-node) | - |
| Node B SYNC | `10.2.2.2` | No (per-node) | - |
| `advskew` A / B | `0` / `100` | No (per-node) | A is intended master, `preempt=1` |
| `pass` | shared secret | No (same value on both) | Authenticates advertisements on the shared segment |

> `vhid 9` gives virtual MAC `00:00:5e:00:01:09` (last MAC byte = vhid in hex). In
> production pick an unusual vhid - see [vhid collision](#s9)
> about shared ISP L2.

> **The VIP is not a network you choose:** it is whatever address the ISP leases on the
> virtual MAC, so it always sits in the ISP gateway's subnet. The `/24` here is
> illustrative; the real mask is the ISP's. With the lease policy **Follow dynamic address**, the plugin follows a
> changed lease, including a cross-subnet renumber: it adopts the new address and, from
> the DHCP ACK's subnet mask and gateway, updates the VIP prefix and the WAN gateway too,
> so outbound keeps working (the same as a plain DHCP interface). It also does this when
> only the mask or the gateway changes and the address stays, after an immediate second
> renew has confirmed the difference. The gateway it moves is the
> one IPv4 gateway on the VIP's interface; with several, the
> gateway moves only with a change of address, and only the last router the ISP named. With
> another keeper's VIP on the interface it never moves: when an address
> change brings another gateway than the last one the ISP named, a warning in the log asks you
> to check it by hand. A new gateway must lie inside the lease's subnet (when the lease has a mask). A VIP set to `/32`
> keeps its prefix (in this single-IP design the VIP needs the ISP's mask, so do not use
> `/32` here). If the ACK carries no subnet mask it leaves the prefix and gateway
> alone and, when the router changed, logs a warning to fix them by hand. Changing the VIP prefix re-adds the CARP
> address, which costs a short CARP failover (a few seconds on the test bench).

> **Why link-local for the node IPs.** Link-local (`169.254.0.0/16`,
> [RFC 3927](https://datatracker.ietf.org/doc/html/rfc3927)) is valid only on the local
> wire and is never routed off it - ideal for node IPs that only carry CARP on the WAN
> segment. Assign any address in that range statically; a block inside `169.254.255.0/24`
> stays clear of `169.254.1.0`-`169.254.254.255` (the range OS auto-configuration draws
> from), so nothing ever auto-assigns into yours - and avoid the block's network and
> broadcast (`.0`/`.7` in a `/29`). Because these IPs only source CARP advertisements and
> never egress, keeping them link-local means the outbound catch-all NAT
> ([section 6.3](#s6-3) step 8) never matches them, so this setup needs **no
> no-NAT-for-CARP rule** and no extra alias. Verified on OPNsense 26.7: **Block bogon
> networks** (`blockbogons`) does **not** block `169.254.0.0/16` (negated in the bogons
> table), and **Block private networks** (`blockpriv`) was off on this interface, so the
> GUI accepts a static link-local WAN
> IP and CARP elects and fails over normally. (Caveat: since the catch-all matches RFC
> 1918 and not link-local, traffic the backup *sources from its own link-local WAN IP*
> is not NAT'd - in practice only the WAN gateway probe, which is meant to fail on the
> backup anyway.)
>
> **Alternative - RFC 1918 node IPs** (e.g. `10.1.1.0/30`) work too, at the cost of extra
> configuration: being RFC 1918 they are caught by the outbound catch-all, which would
> rewrite the *source* of your CARP advertisements and break the election. You then need a
> `wan_carp_nodes` alias and a no-NAT-for-CARP rule ([section 6.3](#s6-3) step 8). Link-local avoids both.

<a id="s6-2"></a>

### 6.2 Define aliases first, they make every later rule simpler

Set these up under _Firewall ‣ Aliases_ before writing any rule. Referring to names
instead of raw addresses keeps the ruleset readable, and for the VIP it lets the public
address change without touching a single rule.

| Alias | Type | Content | Used by |
|-------|------|---------|---------|
| `wan_carp_vip` | Host | *(plugin-managed, the live public VIP)* | Source-NAT target; any rule that must follow the WAN address |
| `snat_internal` | Network | your LAN/VLAN subnets (or the RFC 1918 ranges) | The single "internal to VIP" source-NAT rule |

> **`wan_carp_vip` is created and owned by the plugin:** give the keeper a **Sync firewall alias** name
> and it ensures a Host alias of that name exists and keeps its content equal to the live
> VIP, updated on every lease change. **You may pre-create the Host alias yourself** (handy if
> you want to reference it in rules before the keeper runs): on start the plugin **adopts** a
> matching pre-existing alias - it must be type **Host** - stamps its marker, and drives the
> content from then on. As that overwrites the alias, naming one that somebody else made
> takes the privilege **Firewall: Alias: Edit**. Point Source NAT (and anything address-dependent)
> at it and those rules follow the address; the plugin reloads
> the filter and keeps the states. **Do not hand-edit
> it.** Editing the alias out-of-band does not reach the live pf table until a full
> `filter reload` (a plain `refresh_aliases` leaves the table stale), and the plugin
> reconciles it back anyway. Let the plugin drive it. (Likewise, disabling the keeper's
> *service* does not release the alias; the reconcile keys on the keeper's **Enabled**
> box, so un-tick **Enabled** to hand the alias back.)

<a id="s6-3"></a>

### 6.3 Steps

**Install the plugin on both nodes before you start**
([how](../../../README.md#getting-started)): the install command needs internet, and the node
has none from step 2 until step 8 is done. Note the gateway and the subnet mask of the current
lease as well (_Interfaces ‣ Overview_); steps 3 and 6 need them.

Work through these on **node A** first; confirm it holds the lease and reaches the
internet, then repeat the per-node parts on **node B**: steps 2 and
3, with the address and mask the VIP has on node A *by then* (the keeper may have changed
them). Config-synced items (aliases, NAT, the gateway, the keeper) only need doing once.

> **You can stop after node A and add HA later.** One node is already a complete single-IP
> firewall: the CARP VIP simply stays master, the plugin keeps the lease, and NAT works.
> Steps 1-4 and 6-8 stand alone; the SYNC bits (**steps 5 and 9**, plus config-sync) and
> node B's per-node setup come in only when you add the peer. Standing node A up alone
> first lets you validate the DHCP-on-a-virtual-MAC part before layering on HA.

1. **WAN-front switch** physically between the ISP hand-off and both nodes' WAN ports.
2. **WAN interface per node:** static **link-local** IP (`169.254.255.1/29` on A,
   `.2/29` on B; an RFC 1918 range works too but needs the no-NAT-for-CARP rule, [section 6.1](#s6-1)).
   Because this interface is **static** (the public address lives on the VIP, not here),
   OPNsense does **not** auto-create a gateway the way it does for a DHCP WAN - you add
   `WAN_ISP` by hand in step 6. The ISP gateway (`123.123.123.1`) is **not** in this
   subnet, so mark it **Far Gateway**, otherwise OPNsense rejects the off-subnet gateway.
   On-link reachability to `.1` comes from the VIP's public `/24` on the same interface.
   If this WAN was on DHCP, **reboot the node after the change**: its old DHCP client can go
   on running and take the lease again, and the keeper then gets no answer
   ([section 9](#s9), *First cutover*).
3. **CARP VIP** `123.123.123.123/24`, vhid 9, `pass`, advskew 0/100, under
   _Interfaces ‣ Virtual IPs_ (OPNsense how-to:
   [Setup Virtual IPs](https://docs.opnsense.org/manual/how-tos/carp.html#setup-virtual-ips)).
   **You don't need to know the final public address:** seed the VIP with your current
   WAN's public IP (the Interfaces overview shows it), or any routable placeholder if the
   line is fresh. Not a private one: the keeper refuses to follow between private and
   public addresses, as a guard against a spoofed DHCP answer.
   **The mask is the ISP's**, the one of the old lease; if you do not know it, start with
   `/24`; the keeper normally corrects it from the lease, so look at the VIP afterwards. The how-to says to use the mask of the parent
   interface. Here that is the link-local `/29`, so do not. Do not use `/32` either: the
   keeper never changes that. With the lease policy **Follow dynamic address** (step 4) the keeper DHCPs on the
   virtual MAC and rewrites the VIP - address, prefix and gateway - to whatever the ISP
   actually hands out ([section 6.1](#s6-1)).
4. **Plugin** [os-carp-vip-dhcp](../../../README.md#getting-started): a keeper on the VIP with the **IPv4 lease
   policy** **Follow dynamic address** (the default), and set its **Sync firewall alias** to `wan_carp_vip` ([section 6.2](#s6-2)). Only the CARP master
   sources the virtual MAC: the backup stays passive (it holds no lease of its own and
   transmits no DHCP) until it is promoted, so the two nodes never flap the virtual MAC on
   the shared WAN switch. On failover the new master acquires the lease at once and nudges
   the gateway, so failover stays CARP-speed (except the first failover after the ISP
   changed the subnet mask, or after an upgrade that corrected the master's prefix: the new master then corrects its VIP prefix, which re-adds the
   CARP address, a few seconds more). (This holds once **both** nodes run this
   version or later; during a rolling upgrade a not-yet-upgraded backup still sources the
   MAC, so upgrade the node that is currently CARP **backup** first.) Leave **Client MAC
   override (chaddr)** blank: the keeper uses the CARP virtual MAC
   automatically, which is what the lease and the ISP binding need: CARP's ARP replies
   name that MAC as the VIP's address. Only set it for an ISP reservation on a fixed
   *different* MAC, and never to this node's own NIC MAC (that binds the lease to one MAC
   while CARP's ARP replies still name the CARP MAC for the VIP, so an IP-source-guard ISP
   blackholes the gateway).

   **Keep the client identity the ISP already knows.** Some ISPs identify a DHCP client by
   option 61 (Client Identifier), not by the MAC. A normal OPNsense WAN sends option 61 as
   hardware type 1 + the interface MAC. If you ran the pre-flight with the WAN MAC set to the
   virtual MAC, the ISP now knows that identity. The keeper's **Client identifier** (advanced
   mode) decides which identity the keeper uses:

   - **Default** (new keepers): type 1 + the virtual MAC, the same as a normal WAN sends when
     its MAC is the virtual MAC. Leave it like this in a default setup.
   - If the **Hostname field on the WAN interface** was set (_Interfaces ‣ [WAN]_, DHCP client
     section; not the system hostname), the normal WAN sent that text as the client identifier
     instead (not if it used the advanced DHCP settings: there only a `dhcp-client-identifier`
     line sets it). Put the same text in the keeper's **DHCP hostname**, set **Client identifier** to
     **From Send Options**, and add the line `dhcp-client-identifier "the same text"` to
     **Send Options**.
   - Only if normal WAN DHCP keeps running on the same interface next to the keeper (one ISP
     address for the node, one for the VIP), the keeper needs a *different* identity, or the
     ISP sees the two as one client.

   A different identity is not an error, but an ISP that uses option 61 treats the keeper as
   a new device while it still holds the old lease (see [section 9.2](#s9) *First cutover*).
   It may refuse the keeper until that lease runs out, or offer it a *different* address.
   With **Follow dynamic address**, the keeper then follows that address and moves the VIP
   to it; with **Enforce reservation** it refuses it and keeps asking. The keeper logs the
   client identifier it sends in its startup line (the status page shows the configured one
   under the lease MAC). The log shows an identity problem as a NAK to the first REQUEST,
   then either "ISP gave ... -- following" (Follow) or an "IP mismatch" that names a
   different client identity as a possible cause (Enforce). Run the same plugin version on
   **both** nodes: a node on an older version reads the keeper settings differently and can
   present a different identity. Upgrade both nodes before you create a keeper or change
   its identity, and do not downgrade one node while it is in use.

   <p align="center"><img src="img/settings-advanced.png" alt="Keeper dialog in advanced mode: Follow on, Sync firewall alias wan_carp_vip, Own default route by CARP role off, Client MAC override blank" width="700"><br>
   <sub><i>The keeper, advanced mode on: Follow on, alias <code>wan_carp_vip</code>, Client MAC override blank. <b>Own default route by CARP role</b> stays off in the baseline design (<a href="#s7">section 7</a>).</i></sub></p>
5. **SYNC interface:** `10.2.2.1/30` / `.2/30`; pfsync + XMLRPC config-sync, under
   _System ‣ High Availability_ (OPNsense how-to:
   [Setup pfSync and HA sync](https://docs.opnsense.org/manual/how-tos/carp.html#setup-pfsync-and-ha-sync-xmlrpc)).
   Tick **CARP-VIP DHCP lease keepers** under _Services to synchronize_ so the keeper config
   replicates, and the aliases, NAT and gateways (_Static Routes_) for steps 6 and 8; the CARP VIP on the WAN stays per-node (see the note below). OPNsense syncs on demand, not on save:
   after every later keeper change on the master, go to _System ‣ High Availability ‣
   Status_ and press the keeper's **Synchronize and Restart** button, which copies the
   config to the backup and restarts that keeper with it. **Synchronize and reconfigure
   all** also works but restarts every service on the backup, and it does not start a
   keeper you have just added (start it from its own row after the sync). If you
   schedule the cron job **HA update and reconfigure backup** on the master
   (_System ‣ Settings ‣ Cron_), it copies the config, re-renders the templates on the
   backup and restarts its services, the keepers included, so keeper changes reach the
   backup by the next run at the latest. It runs only while every CARP interface on the
   master is MASTER (OPNsense
   [HA documentation](https://docs.opnsense.org/manual/hacarp.html)). The restart is
   harmless on a backup keeper: it holds no lease.
   <a id="sync-vips"></a>

   > **Syncing virtual IPs.** OPNsense's how-to has you tick **Virtual IPs** among the
   > services. That copies every CARP VIP to the other node, with its address, mask and
   > password, and with 100 added to the skew (254 at most). For a VIP the keeper follows, the address is not
   > only yours to set: if the node you sync from has an old address, the sync puts it on the
   > other node, and if that one is master, it loses the address it has a lease on. So keep
   > this VIP out before you sync anything (starting a service on the other node from the HA
   > Status page also syncs): tick **No XMLRPC Sync** on it, on **both** nodes. (With the tick on
   > the first node only, the next sync deletes the VIP on the other one.) The other VIPs, such
   > as the LAN's, can then be synced as usual.

6. **Gateway:** add `WAN_ISP` (`123.123.123.1`, on the WAN interface, **Far Gateway**,
   see step 2) under _System ‣ Gateways_ and mark it **Upstream Gateway** so it is the
   system default. There is no "pick the default" dropdown on 26.7: the default is the
   upstream gateway with the best **priority**
   ([Gateways manual](https://docs.opnsense.org/manual/gateways.html)). Leave **Allow
   default gateway switching** OFF and, for a single-uplink pair, gateway monitoring off
   ([section 7.1](#s7-1), [section 9](#s9)) - there is nothing to switch to. You do **not** need a `PEER_SYNC` gateway
   object; the optional backup path ([section 7.2](#s7-2)) routes straight to the peer's SYNC IP.
   <p align="center"><img src="img/gateway-far-down.png" alt="Edit Gateway: Upstream Gateway, Far Gateway, Disable Gateway Monitoring and Mark Gateway as Down ticked" width="700"><br>
   <sub><i>The WAN gateway (named <code>WAN_TN_GW</code> here, <code>WAN_ISP</code> in the text): Upstream, Far Gateway, monitoring off. <b>Mark Gateway as Down</b> is ticked because this pair runs the role-driven design (<a href="#s8">section 8</a>); leave it unticked in the baseline design.</i></sub></p>

   > **Gotcha - the leftover DHCP gateway after a DHCP-to-static WAN.** This design turns the
   > WAN interface from DHCP to static (the public address lives on the VIP, not here). Two
   > things can then quietly leave the node with **no default route**, even while it is CARP
   > master and owns the VIP:
   >
   > 1. OPNsense does **not** remove the gateway that belonged to the old DHCP interface
   >    (named `<WANIF>_DHCP`). It can linger, still flagged as the default gateway but now
   >    with an empty address, so no IPv4 default route installs. Delete it under
   >    _System ‣ Gateways_ after the cutover.
   > 2. Since OPNsense 24.1, gateways live in an MVC model that the legacy config is
   >    migrated into **once**; afterwards the model is authoritative. Create `WAN_ISP`
   >    through the GUI so it lands in the model. A gateway written only into the legacy
   >    `<gateways>` section afterwards (by hand, or via a restored/templated config) is not
   >    loaded.
   >
   > Symptom: the node owns the VIP as CARP master but has no default route or egress, and
   > `configctl interface gateways list` does not list `WAN_ISP`.
7. **No gateway group for the default route.** The single upstream `WAN_ISP` from step 6
   *is* the system default; keeping it pinned there is what makes failover seamless. Do
   **not** point the default at a `[WAN_ISP, PEER_SYNC]` group with switching - it is
   failover-unsafe ([section 7.1](#s7-1)). A gateway group still has its place for *policy-routed transit*
   traffic, just not for the firewall's own default route.
8. **Source NAT** (_Firewall ‣ NAT ‣ Source NAT_, mode **Hybrid**, or **Manual** if you
   want to own every rule). This is ordinary OPNsense outbound NAT - nothing
   plugin-specific; the CARP how-to covers the same ground
   ([Setup Source NAT](https://docs.opnsense.org/manual/how-tos/carp.html#setup-source-nat)).
   Bind the rules to the **WAN interface** (the rule's **Interface** field). If your two nodes number the WAN
   under different config-keys (e.g. a physical+VM pair, [section 9](#s9)), bind instead to a `WAN`
   **interface group** whose members include both keys (e.g. `opt3,wan`), so the one
   synced rule resolves on both. Where a rule translates to the VIP, set the
   **Translate Source IP** field (*Translation / target* on the legacy Outbound page; it
   otherwise defaults to *Interface address*) to the `wan_carp_vip` alias.
   1. **internal to VIP** (the catch-all): source `snat_internal` (your LAN/VLAN subnets,
      or simply the RFC 1918 ranges), destination any, **Translate Source IP**
      **`wan_carp_vip`**. One rule replaces per-subnet rules and follows the lease via the
      alias; if its source range covers the SYNC net it also NATs the backup's borrowed
      traffic ([section 7.3](#s7-3)), so no separate backup-transit rule is needed.
   2. **backup transit** *(optional)*: only if the catch-all above does not cover the SYNC
      net - source the SYNC net to any, **Translate Source IP** `wan_carp_vip`.
   > **RFC 1918 node IPs only:** add a **no-NAT-for-CARP** rule *above* the catch-all -
   > source the node range (`wan_carp_nodes`), destination `224.0.0.18`, **Do not NAT** -
   > else the catch-all rewrites your CARP advertisements' source and breaks the election.
   > Link-local node IPs ([section 6.1](#s6-1), the default here) do not need this rule.

   > **Why the alias, not "Interface address":** the WAN interface's *primary* address is
   > the link-local node IP, so translating to "Interface address" would NAT to `169.254.x`,
   > unroutable. `wan_carp_vip` is the public address. (Cosmetic GUI quirk: a Do-not-NAT
   > rule still shows "Interface address" in the *Translate* column; that field is
   > ignored when Do-not-NAT is ticked; it renders as `no nat` in pf.)

   <p align="center"><img src="img/snat-rule.png" alt="Source NAT rule: interface WAN, source alias snat_internal, Translate Source IP wan_carp_vip" width="700"><br>
   <sub><i>The catch-all Source NAT rule: source <code>snat_internal</code>, <b>Translate Source IP</b> = the plugin-managed <code>wan_carp_vip</code> alias.</i></sub></p>

9. **Firewall (SYNC):** allow `SYNC net -> any`, kept tight (pkg/NTP/DNS).
10. **Verify:**
    - _Interfaces ‣ Virtual IPs DHCP ‣ Status_: Lease is **held** on the master and **standby**
      on the backup. If not, see [If it does not work](../../../README.md#if-it-does-not-work).
    - `ifconfig -g WAN` on **both** nodes: it lists that node's real WAN device, so the
      group-bound NAT resolves on each ([section 9](#s9)).
    - `pfctl -sn | grep -E 'no nat|nat on|wan_carp'`: the catch-all `-> <wan_carp_vip>`
      rule is bound to the WAN interface, and (with RFC 1918 node IPs) the
      `no nat … to 224.0.0.18` rule sits **above** it.
    - `pfctl -t wan_carp_vip -T show`: the alias table holds the live *public* address
      (not a stale or private one).
    - `tcpdump -T carp` on the WAN (advertisements), a failover test (down the master
      NIC), the promoted node keeping its pinned `WAN_ISP` default and NATing out the VIP,
      and the VIP lease following the master.

---

<a id="s7"></a>

## 7 The backup's own internet (optional, and *not* via gateway switching)

Two supported designs for the default route; both fail over seamlessly, they differ in
what the backup node can do on its own:

| Design | Default route | Backup's own internet | Pick it when |
|--------|---------------|-----------------------|--------------|
| **Baseline** (`Own default route by CARP role` = off) | pinned to `WAN_ISP` on both nodes, never moves | none by default; borrow the master's on demand ([7.2](#s7-2)) | you want the fewest moving parts, and the backup rarely needs to reach out itself |
| **Role-driven** (`enforce` + `force_down`, [section 8](#s8)) | only the CARP master holding the lease has one; fail-stop | via the master, with the optional built-in **backup egress** (off by default, [backup-egress.md](backup-egress.md)) | you want the backup online for updates/monitoring, or a dynamic router redistributes your default |

Never use an auto-switching gateway group for the default: it lags the CARP event and
blackholes a promoted node ([7.1](#s7-1)).

Giving the backup its own internet is a *convenience* (self-`pkg`/NTP), not an HA
requirement. Both nodes share **one** physical WAN uplink, so a backup
monitoring that same line buys nothing (if the WAN is down, it is down for both); the
backup can skip its own internet entirely and pull `pkg`/NTP/DNS/config from the master
over SYNC.

The reason it has none by default: the default route on **both** nodes points at the ISP
gateway (`WAN_ISP`, reached via the VIP) and never moves. Because `WAN_ISP` is the sole
upstream and gateway switching is off ([section 6.3](#s6-3) step 6), OPNsense installs that default
on both nodes and never withdraws it; the backup just holds it **dormant** - unusable
only because the VIP, its on-link path to the gateway, is suppressed in backup state
([section 2](#s2)). That is exactly what makes failover seamless: a promoted backup **already**
has the right default route installed, and the moment CARP brings the VIP up on it, that
route starts working - **no routing reconfiguration on role change.**

> **Own default route by CARP role** (the keeper's `defaultRouteMode` setting): `off` is
> this baseline, and the rest of this section applies unchanged. `enforce` hands ownership
> of the default to the keeper per CARP role ([section 8](#s8)); the built-in **backup-egress**
> feature then gives the backup seamless internet via the master, the productized version of
> the manual toggle in [section 7.2](#s7-2) ([backup-egress.md](backup-egress.md)). `observe`
> only logs what either would do, with no routing-table change.

```mermaid
flowchart LR
    subgraph BK["Backup state"]
        B1["Default route = WAN_ISP<br/>installed, far gateway"] --> B2["VIP suppressed in backup state<br/>gateway not reachable on-link<br/>no internet of its own"]
    end
    subgraph MS["Promoted to master"]
        M1["VIP activates"] --> M2["same default route now works<br/>straight out the VIP"]
    end
    B2 -.->|"CARP promotes this node"| M1

    classDef backup fill:#f4e1ec,stroke:#cc79a7,color:#5c2547
    classDef ok fill:#cfe6f5,stroke:#0072b2,color:#00344f
    class B1,B2 backup
    class M1,M2 ok
```

If you *do* want the backup online independently (e.g. to run `pkg` on it directly),
give it internet **on demand** or through a **role-change hook** - never through
automatic gateway switching. See also OPNsense's CARP how-to,
[Backup node cannot reach internet](https://docs.opnsense.org/manual/how-tos/carp.html#backup-node-cannot-reach-internet).

<a id="s7-1"></a>

### 7.1 Why not an automatic gateway-group tier-flip

The tempting design is a gateway group `WAN_HA = [WAN_ISP tier 1, PEER_SYNC tier 2]`
set as the default with **Allow default gateway switching** on
(_System ‣ Settings ‣ General_). In *steady state* it even looks right: the backup's
`WAN_ISP` monitor is DOWN (VIP suppressed, [section 2](#s2)) so the backup uses tier 2 (out via the
master over SYNC), while the master uses tier 1. That part works.

**It is failover-unsafe.** Switching is driven by *[dpinger](#t-dpinger) monitor transitions*, which
lag (a detection interval plus an up-confirmation), and **OPNsense's native gateway switching
has no CARP role-change hook** to re-evaluate routing on promotion (the plugin's keeper does,
by CARP role, see [section 8](#s8); core gateway groups do not). When the backup is promoted, its default stays on
tier 2 - pointing over SYNC at the node that just died - until dpinger independently
notices `WAN_ISP` has come UP. During that window the new master, and everything behind
it, **blackholes.** Compounding it:

- FreeBSD keeps a **single** default route (no Linux-style cost-weighted multi-default
  with instant failover); switching *replaces* the one default, it does not pre-stage a
  backup one.
- Per the OPNsense manual, "local generated traffic will only use the current default
  gateway which will not change without [gateway switching]"
  ([MultiWAN how-to](https://docs.opnsense.org/manual/how-tos/multiwan.html)).
- A gateway group cannot be the system default directly; it steers routing only through
  firewall **policy rules**, which do not cover the firewall's *own* traffic (same
  how-to).

This is not hypothetical - in testing, the site stayed dark until the monitor caught up.

<a id="s7-2"></a>

### 7.2 On-demand backup internet (manual)

To bring the backup online for a maintenance window, temporarily point its default at
the peer's SYNC IP, and revert **before** any failover:

```sh
# ON  - backup borrows the master's internet over SYNC (run from node B)
route -nq change -inet default 10.2.2.1        # peer (master) SYNC IP
# OFF - restore the configured WAN_ISP default
configctl interface routes configure
```

It is transient by design: a config reload re-installs the `WAN_ISP` default, so run it
only for the window and revert first. Because it never touches gateway monitoring, it
cannot blackhole a failover the way [section 7.1](#s7-1) does.

A **role-change hook** that flips routing on the CARP transition itself (not on
dpinger) is the correct basis for a *seamless* always-on backup path. The plugin now ships
exactly that as the built-in **backup-egress** feature ([backup-egress.md](backup-egress.md);
under `defaultRouteMode = enforce`; `observe` is a dry-run preview). The manual toggle above is its no-feature, one-shot
equivalent (`ON` ≡ the backup branch, `OFF` ≡ the master branch).

<a id="s7-3"></a>

### 7.3 What the master needs to terminate the backup's borrowed traffic

For either the on-demand toggle or a hook, the master forwards and NATs the backup's
SYNC-sourced traffic out the VIP:

| Element | Rule |
|---------|------|
| Source NAT | covered by the **catch-all `internal to VIP` rule ([section 6.3](#s6-3) step 8)** when its source range includes the SYNC net - no separate rule needed |
| Firewall (SYNC) | allow `SYNC net -> any` (see [section 6.3](#s6-3) step 9) |
| Return | arrives at the VIP (master), routed back to the backup's SYNC IP (`10.2.2.2`) on-link |

---

<a id="s8"></a>

## 8 Own default route by CARP role (`defaultRouteMode`)

The baseline above pins the default to `WAN_ISP` on both nodes and never moves it
([section 7](#s7)): failover is seamless because the promoted node already holds the
route and only its on-link path (the VIP) changes. That is the default
(`defaultRouteMode = off`), and everything above applies unchanged.

`enforce` is an opt-in alternative for when you want exactly one node to hold a default
at a time. In the GUI this is the keeper's **Own default route by CARP role** field (the
keeper dialog's Gateway configuration section); `defaultRouteMode` is its name in the config
and the log. The keeper then owns the IPv4 default route (`0.0.0.0/0`) as a function of its
CARP role and whether it holds a lease: **only the CARP master that actually holds a
lease keeps a default in the FIB; every other state has none.** The failure mode is
therefore a *withdrawn* default, never a black-holed one, a node that cannot route stops
presenting a default rather than presenting one that does not work.

This is pure FreeBSD `route`, with no dynamic-routing dependency. It is useful on its own
(it keeps the FIB honest per role), and it composes with a dynamic router if you happen
to run one: a node that has withdrawn its default automatically stops advertising one
(for example via FRR `redistribute kernel`), so the withdrawal propagates with no extra
wiring. FRR is not required by the plugin.

### The three modes

- **`off`** (default): inert. The keeper never touches the FIB, and the baseline design
  above holds.
- **`observe`**: a dry run. The keeper logs the install or withdraw it *would* perform,
  but never writes the FIB. Use it to confirm the decisions look right before switching
  to `enforce`.
- **`enforce`**: the keeper installs the default when master (with an atomic `route
  change`, then reads the FIB back to confirm) and withdraws it otherwise.

Only one keeper may run `enforce` (a model validation enforces this): two keepers both
trying to own the single `0.0.0.0/0` would fight over it.

<a id="more-than-one-wan"></a>

> **More than one WAN.** `enforce` is made for one WAN. The keeper does not check who set the
> default it finds, so with a second line, such as LTE as a backup:
>
> - While this WAN has a lease and the node is master, the default stays on this WAN, also when
>   the line is dead behind a valid lease.
> - When the lease is lost, the keeper removes any IPv4 default, also one that OPNsense has set
>   through the other WAN. The other line does not take over the default route.
>
> If the second line must take over the default by itself, leave this field off. This concerns
> only the default route: firewall rules that send traffic to a gateway or a gateway group do not
> use it.

<p align="center"><img src="img/settings-enforce.png" alt="Keeper dialog in advanced mode: Own default route by CARP role set to Enforce, Backup egress on, route form /1-split" width="700"><br>
<sub><i>The WAN keeper in the role-driven design: <b>Own default route by CARP role</b> = Enforce, <b>Backup egress</b> on with the <code>/1</code>-split form and an internal CARP VIP as the gateway.</i></sub></p>

### The gateway, and `force_down`

`enforce` raises a choice about the OPNsense WAN gateway object, because OPNsense has its
own default-route logic (`getDefaultGW`) that installs `0.0.0.0/0` via the first usable
gateway. The keeper does **not** use that gateway object: it takes the default's next hop
from the lease's own gateway (DHCP option 3) alone. If a lease carries no usable option-3
gateway, `enforce` installs no default at all (the fail-stop state above) rather than
substituting another address. So the object only matters to OPNsense's own routing and to
gateway monitoring. Two ways to run it:

- **Keep the gateway and mark it down (`force_down`).** The recommended pairing. In the
  GUI: _System ‣ Gateways_, edit the WAN gateway, tick **Mark Gateway as Down**.
  `getDefaultGW` skips a `force_down` gateway unconditionally, so OPNsense installs no
  default and the keeper owns it cleanly, while `dpinger` keeps monitoring the WAN path
  (RTT, loss, status, alerts) if you left monitoring on. The cost is cosmetic: the gateway reads as down even
  though it is fine. Without `force_down`, `enforce` still converges (the keeper
  re-withdraws on its next reconcile), but each OPNsense routing reconfigure reasserts
  the default on a backup for up to one reconcile interval, a short window in which a
  redistributing router would advertise it. `force_down` removes that window.
- **Remove the gateway entirely.** With no WAN gateway defined, OPNsense installs no
  default at all, the keeper owns it, and no `force_down` is needed. Simpler, but you
  lose `dpinger`'s WAN monitoring, and with it the reachability signal a future liveness
  gate would want.

### Rolling it out on a live HA pair

Order matters, and the FIB-touching steps should be done on a node while it is the
**backup**, or at the console, never on the node currently carrying traffic:

1. On the current **backup**: mark the WAN gateway down (**Mark Gateway as Down**,
   `force_down`) if you are keeping it, then set the WAN keeper's **Own default route by
   CARP role** to `observe` and check the log shows the decisions you expect (withdraw as
   backup). Switch it to `enforce`; the backup withdraws the default it could not use anyway.
   Do not save `force_down` on the node that is currently master: OPNsense then no longer
   puts its default back if it is lost, while no keeper owns it yet.
2. Fail over (for example put the master in persistent CARP maintenance mode) so the node
   you just configured becomes master; confirm it installs the default and traffic flows.
3. Repeat step 1 on the other node, which is now the backup, then leave maintenance mode so
   the preferred master takes the role back.
4. If you redistribute the default into a dynamic router, migrate the master's
   origination from an unconditional advertisement to a FIB-following one (for example
   FRR `default-originate` to `redistribute kernel`) **last**: doing it earlier can make
   an upstream peer prefer the backup during the change.

### Still open

- A **liveness gate** for the "link up, ISP dead" case, where the master holds a stale
  lease over a dead upstream and keeps a default that black-holes. `enforce` today keys
  only on CARP role and lease-held, not on upstream reachability; the gate is a separate
  follow-up.
- A **faster reaction** to an OPNsense default reassert, to close the short window above
  without depending on `force_down`, if that independence is wanted.

---

<a id="s9"></a>

## 9 Open questions and risks

Most of these are edge cases - a WAN where the ISP isolates you per VLAN/port (the common fiber case) hits only a few. Skim for the ones your line actually has.

### 9.1 Shared / untrusted WAN L2 (moot if the ISP isolates you per VLAN/port)

- **`vhid` collision on a shared ISP L2:** if the ISP really shares L2 with other
  customers, `00:00:5e:00:01:{vhid}` could collide with another customer's
  VRRP/CARP. **Most fiber ISPs isolate customers per VLAN/port** (you only see gw
  `.1`), so safe. **Verify** with `tcpdump -T carp` + `arp -an` on the WAN before
  trusting it. Use an unusual `vhid` + a `pass` regardless.
- **The CARP `pass` secures the *election*, not the *segment*.** The `pass` (a SHA-1
  HMAC) stops a stranger from injecting CARP advertisements to hijack the VIP - but it
  does nothing about a hostile on-segment neighbour **ARP-spoofing** the VIP or the
  gateway directly - a **general untrusted-shared-L2 exposure** that a plain, non-CARP
  firewall on the same segment shares equally. CARP does not *create* that risk; it only
  *adds* the election as one more thing to authenticate. On a genuinely shared L2 you
  can additionally set CARP to **unicast** (`ifconfig <if> vhid <n> … peer <peer-node-IP>`;
  FreeBSD 14 [`carp(4)`](https://man.freebsd.org/cgi/man.cgi?query=carp&sektion=4)) so advertisements go only to the peer instead of flooding the
  segment - hardening the election against on-segment observation/injection. Do not use it when both nodes have the same MAC on the
  WAN ([why](isp-mac-binding.md)). Caveats: it
  is a setting of its own on each node (**Peer (ipv4)** on the VIP), it
  disables CARP's TTL verification, and it still does **not** stop ARP-spoofing. So unicast hardens CARP; it does not make an untrusted shared
  L2 safe - and most fiber ISPs isolate per VLAN/port anyway (previous bullet), where it
  is moot.
- **`blockpriv`/`blockbogons` vs. CARP advertisements - should be fine:** a peer's
  advertisements arrive on the WAN with the node's non-routable link-local source IP
  (`169.254.x`; not blocked here, see [section 6.1](#s6-1)). OPNsense installs a global `quick` rule (roughly the
  form below) that lets CARP past all blocks:
  ```text
  pass quick inet proto carp from any to 224.0.0.18
  ```
  `quick` is evaluated *before* `blockpriv`/`blockbogons`/default-deny, and it is
  interface-independent (`from any`), so it covers the WAN. Confirm with
  `pfctl -sr | grep carp` after the VIPs are set. (Observed on a working CGNAT
  two-node setup; **not** yet confirmed in this exact single-IP topology.)
- **Follow trusts the DHCP ACK, which a shared-L2 neighbour can forge:** on a genuinely
  shared segment an attacker who reads the CARP adverts (to derive the virtual MAC) can
  send a spoofed ACK and drive the VIP to an address of their choosing (throttled to one
  move per 60 s). During a T2 **REBIND** the expected-server check is intentionally
  relaxed (any server may answer - legitimate DHCP), and a backup takes the master's ACK
  from any server, widening the window. This is the
  same untrusted-shared-L2 exposure as the ARP-spoofing bullet above, and moot where the
  ISP isolates you per VLAN/port. On a shared L2, pin the address (lease policy **Enforce reservation**) or use a
  strict upstream.

### 9.2 DHCP, the lease, and the cutover

- **DHCP behaviour (test before committing):** does the ISP hand a lease to the
  virtual MAC, and does it restrict you to one active MAC? Some ISPs will happily
  lease a second address to a second MAC (in which case you do **not** need this
  single-IP design at all - just give each node its own lease). Others bind one lease
  per line. **Test safely** with a DHCP `DISCOVER`-only probe before committing - a
  `DISCOVER` does not take a lease, so it does not disturb the live line. (Verified on
  a fiber ISP: a small crafted `DISCOVER` from a throwaway MAC drew a normal `OFFER`
  with no effect on the live lease. Use a **throwaway** locally-administered MAC, not
  the real virtual MAC, so a lease-binding ISP cannot associate the probe with your
  VIP.)
- **First cutover from a live DHCP WAN - two one-time traps** (a steady-state failover
  hits neither). *(1)* Switching the WAN to static and pressing Apply does **not** stop
  the running `dhclient` - it is [`daemon(8)`](https://man.freebsd.org/cgi/man.cgi?query=daemon&sektion=8)-supervised, so a plain `kill` is restarted
  and it re-grabs the old lease; **reboot** into the static config to clear it. *(2)* A
  MAC-binding ISP may hold the address on the *old* MAC for a few minutes and stay silent
  to the virtual MAC's `DISCOVER` (**ISP-dependent** - check with the probe above), so
  release the lease, wait the cooldown out, *then* start the keeper. Failover reuses the
  *same* virtual MAC, so neither trap recurs. *(3)* An ISP that identifies clients by
  option 61 (Client Identifier) sees a new device if the keeper's client identifier differs from what
  the WAN sent before, and may stay silent until the old lease runs out, or hand out a
  different address (which a keeper with Follow dynamic address adopts as the new VIP). A new
  keeper sends type 1 + the virtual MAC (Client identifier Default), which matches a normal OPNsense WAN in a default setup;
  see step 4 in [section 6.3](#s6-3) for the WAN Hostname case.
- **Changing the client identifier of an existing keeper:** upgrading keeps what a keeper
  sent: a client-id of `mac` becomes **Default**, an empty one **None**, and a text one a
  `dhcp-client-identifier` line in **Send Options** with **From Send Options**. Most have no
  reason to change. To switch anyway (for example to be able to go back to a normal WAN
  DHCP later without a wait): pick a quiet time and check the lease time on the status page
  (an ISP that holds the old lease can refuse the new identity until it runs out, or offer a
  different address). Decide what you want if it does: with **Follow dynamic address** the
  keeper moves the VIP to the new address (a renumber); set the lease policy to **Enforce
  reservation** for the switch (and back afterwards) if you would rather wait and keep the
  address. Make sure **both** nodes run the same plugin version; set **Client identifier** to
  **Default** on the master and save; sync the backup with the keeper's **Synchronize and
  Restart** button (the backup must have the same identity before any failover); then
  restart the keeper on the master. Check the keeper's startup log line (what the running
  keeper sends), or `tcpdump -vvni <wan> port 67` for `Client-ID (61), length 7: ether`
  followed by the keeper's MAC (the virtual MAC `00:00:5e:00:01:xx`, where `xx` is the vhid
  in hex, or the chaddr override if one is set). Going back is the same with **None**.
- **Follow tracks an ISP renumber, including cross-subnet:** the keeper rewrites the CARP
  VIP to the new address (after checking it is sane, in the same routability class, and
  from the expected server; a backup takes the master's answer from any server). It also compares every lease's subnet mask and gateway with
  the VIP's prefix and the WAN gateway, also when the address stays the same, and updates
  them and reapplies routing when they differ, so outbound keeps working - parity with a
  plain DHCP interface. The gateway it moves is the one IPv4 gateway on the VIP's
  interface (with several, only the last router the ISP named, and only with a change of
  address; with another keeper's VIP on the interface, none); a new gateway must lie inside the
  lease's subnet. A VIP set to `/32` keeps its prefix. A change of prefix costs a short CARP failover, because the CARP address is
  re-added. The one gap:
  if the ACK carries **no subnet mask**, it leaves the prefix and gateway alone (a `/32`
  VIP can still get a new gateway) and, when the router
  changed, logs a warning to fix them by hand. (**Enforce reservation** pins the address and does none of this.)
- **Identical client identifier across nodes:** if the server keys on option 61 (Client
  Identifier) instead of `chaddr` and the two nodes present different ones, they can get
  *different* addresses. With **Default** both nodes derive it from the same virtual MAC; a
  Send Options value is kept identical by config-sync, as long as the backup is synced
  before a failover.

### 9.3 Failover and routing

- **Gateway-monitor noise on the backup (dpinger):** if you leave monitoring enabled on
  `WAN_ISP`, the backup logs it as DOWN - the VIP, and with it the on-link path to the
  gateway, is suppressed in backup state ([section 2](#s2)). It is cosmetic; nothing in this design
  depends on it (the default route is pinned, [section 7](#s7)). For a single shared uplink there is
  nothing to fail over *to*, so you can **disable gateway monitoring on `WAN_ISP`** to
  silence it.
- **Do not drive the default route from an auto-switching gateway group** - it lags the
  CARP event and blackholes a promoted backup until dpinger catches up (field-observed);
  full reasoning in [section 7.1](#s7-1).
- **Failover transient:** connection states not covered by pfsync are lost across
  the switch.
- **Gateway that never re-ARPs the VIP (steady-state blackhole) - verify this:** some ISP
  gateways ignore gratuitous ARP and never re-query an expired ARP entry, so return
  traffic to the VIP blackholes minutes after the last refresh even with a stable master
  (it bit a real fiber deployment; the tell is that everything works right after a CARP or
  DHCP event, then dies ~15-20 min later). The plugin's **ARP nudge** (on by default) keeps
  the entry fresh - leave it enabled for this topology, and lower its interval toward the
  30 s floor for gear with a very short ARP timeout. Full detail in the README's *ARP
  nudge* section.

### 9.4 The HA pair (plumbing)

- **What "fail over on loss" protects against:** a fault in *one* node while its WAN link
  is up: a keeper that crashed, hung or was stopped, a WAN NIC, driver or capture that does
  not work, a configuration error, or a node that presents a different client identity. A
  link that goes down needs no keeper: CARP demotes that node by itself. The option does
  not help when the fault is upstream (the ISP's DHCP server is down, or the reservation
  is gone): both nodes send from the same MAC and client identity, so the peer gets the
  same answer. A demotion raises the CARP demotion counter, which moves *every* VIP of the
  node, not only the WAN VIP. **Known fault:** OPNsense asks for the keeper's verdict only at
  boot, so today the option does not demote a node when the lease is lost or the keeper stops,
  and a node can stay demoted after a reboot
  ([finding](findings.md#fail-over-on-loss-is-never-triggered)). Leave it off until that is fixed.
- **Stopping the service is not the same as disabling a keeper:** disabling/removing a
  keeper and pressing Apply drops it from `keeper.conf`, so the CARP eligibility hook
  ignores it - no demotion. Stopping the whole *service*, by contrast, freezes the
  heartbeats; a keeper with **Enforce reservation and fail over on loss** then reads as failed once its
  heartbeat is ten minutes old, and the node would demote if OPNsense asked (see the known
  fault above). A keeper that hangs is treated the same way. To take a node out of rotation on
  purpose, use CARP maintenance mode; to pause a keeper **without** a failover, disable the
  keeper - don't stop the service.
- **When nodes reboot:** a reboot of one node is an ordinary failover. If it was the
  master, the backup takes over within seconds and its keeper takes the lease; the
  rebooting node comes back as backup and stays quiet. With preemption on, the preferred
  master takes the role back once its `pfsync` demotion at boot is released, and the
  role may change back and forth briefly while that settles. When **both** nodes boot at
  once (a power cut), whichever comes up first finds no master, becomes master on its own
  ("master timed out" in the system log) and holds the lease until the preferred master is
  up; expect the same short settling then, and at most a few seconds of interruption. The
  keepers follow CARP and need nothing from you. If the roles keep changing after that,
  look at the link that carries the CARP advertisements between the nodes, not at the
  plugin.
- **SYNC-link failure while both WAN ports stay up:** CARP advertisements still cross the
  WAN segment, so **the master keeps its role - no spurious failover or ping-pong**
  (lab-confirmed: `pfsync` demotion penalizes only the *out-of-sync* node - a backup
  rejoining over the dead link went demotion 240 to 480 and stayed backup; the master was
  untouched). What you lose is state replication (a *later* failover then drops the
  unsynced connections) and, in this design, the backup's own internet (which rides the
  SYNC path - a convenience, see [section 7](#s7)). Keep SYNC on a reliable dedicated link anyway.
- **Match the interface assignments on both nodes.** The OPNsense CARP how-to warns to
  keep assignments identical across the pair
  ([HA setup notes](https://docs.opnsense.org/manual/how-tos/carp.html)); mismatched ones
  give "mixed master/backup" VIPs and hurt state sync. (The WAN's CARP VIP here is
  **per-node**, not config-synced, so each node's VIP stays bound to its own WAN interface -
  that alone sidesteps the mixed-VIP trap.) A **physical master + VM backup** pair cannot be fully
  identical: the WAN NIC differs (`igc…` vs `vtnet…`), which bites in two distinct ways -
  - **State sync:** `pfsync` keys states on the **real device name**, so states anchored
    on the differing WAN device do not sync. LAN/VLAN interfaces named identically on both
    still do, and client sessions anchor on the LAN side, so failover survival holds for
    LAN-originated flows. Confirm with `pfctl -ss | wc -l` on both (the backup should hold
    a large fraction of the master's count).
  - **NAT binding:** NAT rules and interface groups reference the interface by its
    **config-key** (`opt3`, `wan`, …), which config-sync carries verbatim. If the two keys
    differ, a rule bound to one node's key does **not** bind on the other, so the outbound
    `internal to VIP` NAT is **silently dead on the backup once promoted** (the firewall's
    own traffic still egresses, masking it). Bind that NAT to an **interface group** whose
    members include both keys (e.g. `opt3,wan`), and verify `ifconfig -g WAN` lists the
    real WAN device on **both** nodes.

### 9.5 Scope and testing

- **IPv6 does not fail over** (IPv4-DHCP design; a DHCPv6-PD prefix will not float with the
  VIP, so IPv6 on the surviving node breaks until it re-acquires) - plan v6 HA separately;
  see the README's scope notes and OPNsense's
  [Configuring CARP for IPv6](https://docs.opnsense.org/manual/how-tos/carp.html#configuring-carp-for-ipv6).
- **Lab failure modes to watch:** return-path routing for the backup's SYNC-sourced
  traffic, dpinger flapping during role changes, and whether the ISP's DHCP server
  tolerates the virtual MAC.
- **Faithful failure injection (virtual labs):** to test failover, drop the **link** -
  pull the cable, down the host-side tap, or stop the VM. Running `ifconfig down`
  *inside* the guest is **not** equivalent: on a virtual switch the host tap stays up,
  so the bridge never flushes its MAC table and traffic to the virtual MAC keeps going
  to the dead node's port. That is a test artifact, not a design flaw - a real link/
  node failure drops the port and the switch relearns immediately. Likewise, do not
  pin the virtual MAC with a static FDB entry while testing; let the switch learn it.

---

<a id="s10"></a>

## 10 What is validated vs. still open

Three environments were used: an isolated two-node **Proxmox lab** for the failover
machinery, a **real CGNAT WAN** for the DHCP part, and a **live single-IP DHCP WAN** for
the integrated field run.

| Piece | Status |
|-------|--------|
| Keeping a DHCP lease alive on a CARP virtual MAC (this plugin) | **Confirmed on a real CGNAT WAN** - two-node setup |
| A DHCP-assigned VIP address following the master (lease on a fresh virtual MAC, VIP routable) | **Confirmed on a real CGNAT WAN** |
| A `DISCOVER`-only probe leaves the live lease untouched | **Confirmed on a real fiber ISP** - throwaway-MAC `DISCOVER` drew an `OFFER`, no lease change |
| ARP nudge keeps a non-re-ARPing gateway from blackholing the VIP | **Confirmed on a real fiber ISP** - it was required there; on by default (see README) |
| Link-local (`169.254.x`) per-node WAN IPs (the default here) as CARP source | **Validated on OPNsense 26.7** - `blockbogons` does not block link-local (negated in the bogons table), the GUI accepts a static link-local WAN IP, and CARP elected and failed over normally; no no-NAT-for-CARP rule needed ([section 6.1](#s6-1)) |
| RFC 1918 per-node WAN IPs (the alternative, needs the extra no-NAT rule) | **Lab-validated** - CARP elected master/backup correctly with private `/30` node IPs and a public VIP in a different subnet |
| Backup's gateway monitor = DOWN, master's = UP | **Lab-validated** - mechanism is CARP backup-state VIP suppression, **not** dpinger's source address. It explains why the backup has no internet of its own; it is **not** a safe trigger for an automatic default switch ([section 7.1](#s7-1)) |
| A client's TCP connection survives a master failover (`pfsync` + NAT to VIP) | **Lab-validated** - bytes flowed on the same connection before *and* after a mid-connection cable-pull. Note the physical+VM caveat: WAN-device-anchored states do not sync, LAN-anchored ones do ([section 9](#s9)) |
| The switch relearns the VIP's MAC on failover | **Lab-validated** - the bridge relearns from the new master's frames from the virtual MAC (CARP advertisements); no special switch config, extra bridge, or NIC driver needed |
| Default pinned to `WAN_ISP`, giving seamless failover with no routing switch | **Field-validated** - the promoted node routed straight out the VIP the moment it took the VIP; no gateway switching involved ([section 7](#s7)) |
| Own default route by CARP role (`defaultRouteMode = enforce`), fail-stop | **Field-validated on a live single-IP pair** - both nodes made fail-stop (`force_down` + `enforce` + FIB-following origination), and a controlled failover moved the default in ~20-50 ms with the WAN up throughout ([section 8](#s8)) |
| Built-in backup egress (backup routes its own internet via the master, role-driven `/1`-split) | **Field-deployed on a live single-IP pair** - running with `defaultRouteMode = enforce` + `/1`-split; the role-driven install/withdraw (and no egress loop on promotion) was validated on a two-node bench ([backup-egress.md](backup-egress.md)) |
| ~~Automatic gateway-group tier flip for the backup's default route~~ | **Rejected - failover-unsafe ([section 7.1](#s7-1)).** Switching lags the CARP event, so a promoted backup blackholes until dpinger catches up (field-observed). Default stays pinned to `WAN_ISP`; give the backup internet via the built-in backup-egress feature ([backup-egress.md](backup-egress.md)) or the on-demand toggle ([section 7.2](#s7-2)) instead |
| Outbound NAT on an interface group across a physical/VM pair's divergent WAN keys | **Field-validated failure + fix** - a group bound to only one node's key left the backup's outbound NAT silently dead once promoted; setting the group members to *both* keys (`opt3,wan`) fixed it, and `ifconfig -g WAN` then lists the real device on both ([section 9](#s9)) |
| `pfsync` state sync across a physical (`igc`) + VM (`vtnet`) pair | **Field-observed working** - the backup held ~60% of the master's state count; states on identically-named LAN/VLAN interfaces sync, WAN-device-anchored states do not ([section 9](#s9)). A mid-connection failover on this exact pair has not been separately retested |
| The full single-IP topology as one integrated system, on a live one-IP line | **Field-run** on a live single-IP DHCP WAN, including a real CARP failover - a single deployment, not yet exercised long-haul across many ISP/CPE combinations |

If you run the full topology - especially the backup's own-internet path - please open
an issue with what worked and what did not.
