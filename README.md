# os-carp-vip-dhcp

> **Give a CARP virtual IP its own DHCP lease - so a shared, failover service IP works on a DHCP-assigned WAN.**

[![OPNsense plugin](https://img.shields.io/badge/OPNsense-plugin-d94f00)](https://opnsense.org/)
[![License: BSD-2-Clause](https://img.shields.io/badge/license-BSD--2--Clause-blue)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/toreamun/opnsense-plugins?style=flat&logo=github&label=Star)](https://github.com/toreamun/opnsense-plugins)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-donate-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/toreamun)

On a **DHCP-assigned WAN**, the ISP only routes an address while it holds a **live DHCP lease** bound to a MAC. A plain CARP virtual IP is *static* - it never gets a lease, so it never receives traffic. That is why OPNsense HA "just works" on a static WAN and falls apart on a DHCP one.

This plugin closes that gap. A small daemon keeps a DHCP lease alive **for the CARP VIP's virtual MAC**, so the ISP routes the VIP to that MAC, native OPNsense CARP handles ARP and failover as usual, and the shared IP works - and fails over between two nodes - on a dynamic line. It works whether the ISP hands out several addresses or [only one](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md).

> [!TIP]
> **Only one IP address from your ISP?** That works too. One floating CARP VIP holds the single lease, each node uses a private WAN address for CARP, and the backup can reach the internet through the master. Field-validated on a live single-IP line, including a real failover. Start with the [Single-IP WAN guide](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md).

<p align="center">
  <img src="net/os-carp-vip-dhcp/docs/img/status.png" alt="Status page: the CARP VIP holding its DHCP lease as CARP master, with the ARP nudge confirmed by the gateway" width="900"><br>
  <sub><i>The Status page - the VIP holding its lease as CARP <b>master</b>, with gateway reachability confirmed (green check).</i></sub>
</p>

## Is this for you?

You need it if **both** are true:

- ✅ You run (or want to run) an **HA pair** - two OPNsense nodes sharing an IP via **CARP**.
- ✅ The WAN is addressed by the **ISP's DHCP** (not static, not PPPoE).

And, as for any CARP setup, both nodes' WAN ports must share one L2 segment with the ISP hand-off (a switch in front of the pair).

Both DHCP shapes are supported:

- **Several concurrent leases** (one per node's WAN + one for the VIP): the straightforward setup. Tested on a plain public-DHCP WAN and behind CGNAT.
- **Only one ISP address**: a single floating VIP holds the lease while each node uses a private WAN IP for CARP. Field-validated on a live single-IP line, including a real failover. Full design in the [Single-IP WAN guide](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md). What we have learnt from real lines and from the test bench, and why things are as they are, is in [Findings](net/os-carp-vip-dhcp/docs/findings.md).

> **Known limitation: ISPs that check the source MAC.** A few ISPs (for example Orange France) only forward traffic whose source MAC is the MAC the lease is bound to. FreeBSD CARP sends VIP traffic from the node's own MAC, so on such a line the lease works but traffic sent from the VIP is dropped. An experimental option makes the master send from the lease MAC; see **[ISPs that check the source MAC](net/os-carp-vip-dhcp/docs/isp-mac-binding.md)**. The opposite case, a line that allows only one MAC per port (cable with MaxCPE=1, some fiber lines), needs the virtual MAC on both nodes instead; the same guide says how.

> **What it has run on.** Mostly OPNsense as virtual machines on Proxmox: our test bench and our own lines. Users have reported a few other setups; what we know about network cards is in [the MAC guide](net/os-carp-vip-dhcp/docs/isp-mac-binding.md#network-cards-that-drop-the-peers-advertisements). We have **no experience with VMware, Hyper-V or other hypervisors**. CARP and this plugin send from a MAC that is not the network card's own, and a virtual switch may have to be told to allow that. If you run it on something else, please [tell us how it went](https://github.com/toreamun/opnsense-plugins/issues).

If your WAN is static or PPPoE, you don't need this plugin. It requires OPNsense 26.1.3 or newer and is pure Python over the standard library, so there is nothing else to install.

## Getting started

Six steps; only the install command needs a root shell, the rest is GUI. Start with one node; add the second (step 6) when the first one holds its lease.

1. **Create a CARP VirtualIP** on the WAN under **Interfaces ‣ Virtual IPs** (OPNsense's [CARP how-to: Setup Virtual IPs](https://docs.opnsense.org/manual/how-tos/carp.html#setup-virtual-ips)). IPv4 only. You don't need to know the leased address yet: enter your current public WAN address, or a placeholder of the same kind as the addresses your ISP hands out (public, or carrier-grade NAT 100.64.0.0/10); with the lease policy **Follow dynamic address** (the default) the keeper rewrites it to whatever the ISP leases. A private placeholder such as 192.168.x.x does not work on a public line: the keeper refuses to follow between private and public addresses (it logs "refusing to follow ... across the private/public boundary"), as a guard against a spoofed DHCP answer. Set the VIP's **subnet mask** to the one your ISP uses (**Interfaces ‣ Overview** shows it while the WAN is on DHCP). If you do not know it, start with /24: with that policy the keeper normally corrects it from the lease; look at the VIP afterwards. Do not use /32: the keeper takes that for deliberate and leaves it. With a wrong mask everything on the Status page can be green while no traffic gets out. The plugin points at an existing CARP VIP, so the keeper's VIP dropdown is empty until you do this.
2. **Install** the latest signed release:
   ```sh
   fetch -o - https://raw.githubusercontent.com/toreamun/opnsense-plugins/main/install.sh | sh
   ```
   The script resolves the latest release, verifies the maintainer signature on its checksum manifest, and installs the package. Prefer to establish trust yourself? Use the verified [manual install](#manual-install) or [build from source](#build-from-source) below.
3. **Add a keeper** under **Interfaces ‣ Virtual IPs DHCP**: pick the CARP VIP, tick **Enabled**, save and apply. The defaults are right for most lines: it follows a dynamic address, keeps the gateway's ARP fresh, and runs on both nodes for seamless failover.
4. **Point your traffic at the VIP.** Keeping the lease alive is half the job; your NAT must *use* the failover-capable address. Under **Firewall ‣ NAT ‣ Source NAT**, translate outbound traffic to the **CARP VIP** (a rule left on the node's own WAN address does not fail over). Set the page's **mode** to **Hybrid**: from OPNsense 26.1.11 the rule is ignored in *Automatic*, the default. On a **dynamic** address, set **Sync firewall alias** on the keeper and translate to that alias instead of a literal IP, so NAT follows the address automatically. See OPNsense's [CARP how-to: Setup Source NAT](https://docs.opnsense.org/manual/how-tos/carp.html#setup-source-nat) and *Following a dynamic address* below.
5. **Check the Status page** (or the dashboard widget). Working looks like the screenshot above: **Lease** says **held**, **CARP status** is **MASTER**, and the **ARP nudge** column shows a **green check** (the gateway answers the nudge). On the backup node, Lease shows **standby**: a backup sends no DHCP, holds no lease of its own and takes the lease over when it is promoted. CARP status is **BACKUP**, and ARP nudge shows **never** (or the age of its last nudge as master) with no check mark, since only the master nudges. That is all expected. A persistent problem raises a **dashboard banner**, so a silent failure on the spare cannot go unnoticed. Something else? See [If it does not work](#if-it-does-not-work).
6. **Add the second node.** Install the plugin there too, and create the same CARP VIP: same VHID and password, a higher **Advskew** (100, say), and the address and mask the VIP has on the first node *now* (the keeper may have changed them). Keep this VIP out of the config sync *before* the next one runs: tick **No XMLRPC Sync** on it on **both** nodes ([why](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md#sync-vips)). Then, with OPNsense's [config sync](https://docs.opnsense.org/manual/how-tos/carp.html#setup-pfsync-and-ha-sync-xmlrpc) set up on the first node, tick **CARP-VIP DHCP lease keepers** under **System ‣ High Availability ‣ Settings**, along with the aliases, NAT and gateways (**Static Routes**) that the second node needs for this WAN, and press **Synchronize and reconfigure all** under **System ‣ High Availability ‣ Status**. That restarts the services on the second node, but not a keeper that is new there: start it from its own row on the same page. Its Status page should then show Lease **standby**. Check its gateway and Source NAT before you try a failover.

- **Update:** re-run the same install command. It always fetches the latest signed release and reinstalls in place; settings are preserved. To pin a release, append its tag from the [releases page](https://github.com/toreamun/opnsense-plugins/releases):
  ```sh
  fetch -o - https://raw.githubusercontent.com/toreamun/opnsense-plugins/main/install.sh | sh -s -- os-carp-vip-dhcp vX.Y.Z
  ```
- **Uninstall:** `pkg delete os-carp-vip-dhcp` stops the daemons and removes the package and its runtime files. The keeper settings stay in `config.xml` (so a reinstall finds them again) and the keeper logs are kept.
- **Help and feedback:** [open an issue](https://github.com/toreamun/opnsense-plugins/issues). Questions and "it works on my line" are as welcome as bugs. The keeper log (**Interfaces ‣ Virtual IPs DHCP ‣ Log**) and your ISP/line type help, but open one anyway if you do not have them. Report security issues privately as described in [SECURITY.md](SECURITY.md).

> **Trust note on the one-liner.** The bootstrap script runs as root before it can verify itself (trust-on-first-use over GitHub TLS; the signature check it performs lives inside the as-yet-unverified script). The [manual install](#manual-install) path verifies everything before anything runs.

## If it does not work

Start on **Interfaces ‣ Virtual IPs DHCP ‣ Status**, on the node that is CARP master. The **Log** page says more; set its **Level** to **Debug (all)** to see the replies, timeouts and retries. An ordinary renewal is logged only there, so a quiet log is a good sign.

| What you see | Likely cause | What to do |
|---|---|---|
| **No keepers configured**, though you added one | The keeper is not enabled or not applied, or this node has no CARP VIP with the keeper's address | Tick **Enabled**, save and **Apply**. If you changed the VIP's address by hand, select the VIP again in the keeper first. On the second node, check that the CARP VIP exists with the same address as on the first |
| Service **stopped**, or a red **Heartbeat age** | The keeper does not run, or it hangs. The rest of the row may be out of date | Start or restart it with the buttons at the top of the page. If it does not stay up, look in the log for the reason |
| Lease **not held**, and the log repeats `DHCP acquire (DISCOVER/REQUEST) failed` | The keeper gets no lease from the ISP | See [No answer from the ISP](#no-answer-from-the-isp) |
| Lease **not held**, and the log says `refusing to follow ... across the private/public boundary` | The VIP has a private address and the ISP gives a public one, or the other way round | Give the VIP an address of the kind the ISP hands out, on both nodes. Then select it again in the keeper, save and **Apply** |
| Lease **mismatch** | The lease policy is one of the **Enforce** choices, and the ISP gave another address than the VIP has | If the address is reserved for you, check that the keeper has the MAC and the **Client identifier** that the ISP reserved it for. If you have no reservation, choose **Follow dynamic address**; the VIP then gets the new address |
| Lease **configuration error** | The keeper cannot use one of its settings and sends no DHCP | The ERROR line in the log says which |
| Lease **held**, but no internet through the VIP | The VIP's subnet mask is not the ISP's, Source NAT does not use the VIP, or the node has no default route | Check all three. If they are right, the ISP may [check the source MAC](net/os-carp-vip-dhcp/docs/isp-mac-binding.md#how-to-recognise-it) |
| Internet works, then stops after some minutes though the lease is **held** | The ISP's gateway has forgotten which MAC the VIP has | Keep the **ARP nudge** on (it is by default). If it is on, press the lightning button in its column when the internet stops. If that helps, set a shorter **ARP nudge interval** |
| Lease **VIP missing**, or CARP status **-** | The VIP is not on the interface with the VHID the keeper knows: the VHID was changed later, CARP is turned off on this node, or OPNsense has lost the VIP | Press **Apply** on the plugin's Settings page after a change of VHID, on both nodes. Look at **Interfaces ‣ Virtual IPs ‣ Status**. If CARP is on and the VHID is right, press **Apply** under **Interfaces ‣ Virtual IPs** |
| **MASTER** on both nodes | They do not accept each other's CARP advertisements | Check that the VIP has the same address, VHID and password on both nodes, and that the switch passes multicast between them. If both have the virtual MAC on the WAN, see [network cards that drop the peer's advertisements](net/os-carp-vip-dhcp/docs/isp-mac-binding.md#network-cards-that-drop-the-peers-advertisements) |
| VLAN priority **not applied** | The keeper sends DHCP without the priority, and the ISP may ignore it | Hold the pointer over the warning: it says what to do |
| Lease **standby** on the backup | Nothing is wrong: a backup sends no DHCP | - |

### No answer from the ISP

Set the log to **Debug (all)** and see how far the exchange gets. `no DHCP OFFER` means that no usable answer came. (If the log also says `ignoring a temporary lease`, the lease was shorter than the keeper accepts. A modem can give such leases while it starts, so wait a few minutes. If it goes on, your ISP may use very short leases: see **Ignore leases shorter than** in the keeper.) The usual causes:

1. **The old lease is in the way.** Many lines give one address only. If you changed the WAN from DHCP to static, its old DHCP client can go on running and keep the lease; a reboot stops it. Some ISPs also hold the address on the old MAC, from some minutes up to the length of the lease. The keeper goes on trying.
2. **The ISP wants more than a MAC.** If your WAN needed a VLAN priority, a hostname, a client identifier or other DHCP options, the keeper needs them too. With the basic DHCP settings of the WAN, a hostname was also sent as the client identifier; the help text of **DHCP hostname** says how to do the same in the keeper.
3. **The line accepts one MAC only.** See [lines that allow only one MAC per port](net/os-carp-vip-dhcp/docs/isp-mac-binding.md#lines-that-allow-only-one-mac-per-port-cable-maxcpe1).
4. **Something on the way drops the frames.** The keeper normally sends from the CARP virtual MAC, and a hypervisor or a switch may only let through the MAC it knows. Most of our testing has been on Proxmox; if you use something else, tell us how it went.

A `DHCPNAK` in the log means that the server hears the keeper and refuses the address it asks for. One at the start is normal when the VIP has a placeholder address: the keeper then asks for a new one. If the refusals go on and no lease follows, it is usually for the ISP to solve.

Still stuck, or not sure? [Open an issue](https://github.com/toreamun/opnsense-plugins/issues) with the plugin version (at the bottom of the Status page), your ISP and line type, and the log if you have it. The log holds your public address and MAC addresses, so look through it first and mask what you like. Of the options in **Send Options** it shows the codes and lengths, not the values, except a client identifier that is a MAC address.

## Where it lives in the GUI

Everything is under **Interfaces ‣ Virtual IPs DHCP**:

| Page | What you get |
|---|---|
| **Settings** | add / edit / enable keepers |
| **Status** | live per-keeper state - lease, CARP role, heartbeat, ARP-nudge age + gateway reachability |
| **Log** | the keeper log (searchable, with a level filter) |

A **"CARP-VIP DHCP" dashboard widget** shows one row per keeper for an at-a-glance view. Access is granted by the **"WebCfg - Interfaces: Virtual IPs DHCP"** privilege.

<p align="center">
  <img src="net/os-carp-vip-dhcp/docs/img/settings.png" alt="Add or edit a keeper: pick a CARP VIP, follow-mode, and an optional firewall alias" width="560">
  &nbsp;&nbsp;
  <img src="net/os-carp-vip-dhcp/docs/img/widget.png" alt="Dashboard widget: one compact row per keeper" width="300"><br>
  <sub><i>Adding a keeper (left) and the dashboard widget (right).</i></sub>
</p>

## How it works

A small root daemon keeps a DHCP lease alive for a chosen `chaddr` - the CARP virtual MAC (`00:00:5e:00:01:<vhid>`, last octet = the vhid in hex) of an existing CARP VIP. Standard `dhclient` can't do this because it ties the DHCP `chaddr` to the interface's hardware MAC; the daemon decouples them via a raw `/dev/bpf` socket.

Once the ISP routes the VIP address to that MAC, native OPNsense CARP answers ARP and egresses data as usual - so the VIP becomes failover-capable on a DHCP interface. The daemon references an existing CARP VirtualIP (deriving interface, vhid-to-chaddr and IP), follows the lease (RENEW at T1, from T2 REBIND and DISCOVER by turns, re-DORA - a full Discover-Offer-Request-Ack - at expiry; the VIP stays on the interface when a lease expires, as it is part of the configuration), and runs on **both** nodes: the master holds and renews the lease, the backup stays silent on the WAN (its DHCP would move the virtual MAC to its own switch port) and takes the lease over the moment CARP promotes it. Because the lease lives on the CARP **virtual** MAC, a failover invalidates nothing upstream: the same MAC simply starts answering from the new master.

## Single-IP WAN (only one public IP)

Only *one* public IP on the WAN? You still get CARP failover:

- each node takes a small **private** static WAN IP (used only for CARP advertisements + node identity);
- **one floating CARP VIP** holds the single public lease - this plugin keeps it alive on the virtual MAC;
- outbound NAT translates to the VIP, so failover needs no routing change.

For the default route there are two designs, both documented. The **baseline** keeps the default pinned to the ISP gateway on both nodes; the backup has no internet of its own until it is promoted, and borrows the master's path on demand when it needs updates. The **role-driven** design lets the master **own the default route by CARP role** (enforce) and gives the backup automatic internet through the master via the built-in **backup egress** feature; pick it when you want the backup online, or when a dynamic router redistributes your default. Neither uses an auto-switching gateway group, which lags failover and blackholes a promoted node.

This is the mental model, not a setup checklist: single-IP needs the private node IPs, the SYNC link and the NAT wired correctly, and the ISP has to lease to the virtual MAC (there is a safe pre-flight test). The click-by-click recipe, IP plan, failover flow and validation status are in **➜ [Single-IP WAN failover](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md)**.

## Going further

<details>
<summary><b>Options &amp; behaviour</b></summary>

All per-keeper; sensible defaults mean most setups only pick a CARP VIP and enable.

- **IPv4 lease policy**: what the keeper does with the address the server gives. **Follow dynamic address** *(default)*: a different address than the configured VIP is adopted and the CARP VIP is rewritten to match, so the VIP stays online on a dynamic line. **Enforce reservation**: for a fixed reservation; a different address raises a mismatch alarm instead. The alarm stays until the server hands out the reserved address again, or until the node is CARP backup. **Enforce reservation and fail over on loss**: as Enforce, and the node also demotes itself (hands the VIP to the peer) when the keeper stops holding the correct lease, while the mismatch alarm stands, or while the keeper has a configuration error (then on the backup too, as it could not take the lease). **Known fault:** OPNsense asks for this only at boot, so today a lost lease does not demote the node; leave this policy off ([finding](net/os-carp-vip-dhcp/docs/findings.md#fail-over-on-loss-is-never-triggered)). It helps against a fault in one node, not against one at the ISP, and a demotion moves every CARP VIP of the node. A following keeper adopts a new address instead of losing its lease, which is why failover on loss comes only with Enforce.
- **Sync firewall alias** *(optional)*: name a Host alias and the plugin keeps it set to the VIP's current address, so Source NAT and rules pointed at the alias follow a dynamic address. See *Following a dynamic address*.
- **Ignore leases shorter than** *(advanced, default 60 seconds)*: a lease shorter than this is treated as temporary and ignored, so it never moves the VIP or becomes the VIP's lease, and the keeper keeps asking for a real one. A cable modem hands out such a stop-gap lease (192.168.100.x from 192.168.100.1, typically 20 to 30 seconds) while it starts; without this the VIP could end up on it. 0 turns it off; lower it only if your ISP really hands out leases shorter than a minute.
- **ARP nudge** *(default on)*: keeps the upstream gateway's ARP entry for the VIP fresh and listens for the reply as a reachability signal. See *ARP nudge &amp; reachability*.
- **DHCP hostname** and **Client identifier** *(Client identifier: advanced)*: the hostname sets option 12 (Host Name) for servers that only lease to a known name. Client identifier sets option 61 (Client Identifier). **Default** (new keepers) sends hardware type 1 + the keeper's MAC, the same *form* a normal OPNsense WAN sends (type 1 + its MAC). So if the WAN already ran on the CARP virtual MAC (the guide's pre-flight), an ISP that identifies clients by option 61 sees the same client when the keeper takes over. **None** sends no option 61. **From Send Options** sends the `dhcp-client-identifier` line from Send Options instead, for an ISP that wants a text or other value. On a server that keys the lease on the **client identifier** (not the chaddr), **both HA nodes must present the *same* one**: a divergent one gets them different addresses and breaks the shared VIP. Default is identical on both nodes by design; a Send Options value is kept identical by HA config-sync. See the [single-IP guide](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md) (step 4 in section 6.3, and section 9.2) for the WAN Hostname case and for changing the client identifier of an existing keeper.
- **Send Options / Request Options** *(advanced)*: extra DHCP options some ISPs require, with the option names and value syntax of the interface page, one per line: `name value` to send, `name` to request. Values are text in double quotes, or colon-separated hex for the options that take it (`option-N` and a few named ones). An ISP recipe for a normal WAN, such as the [OPNsense guide for Orange FR](https://docs.opnsense.org/manual/how-tos/orange_fr_fttp.html), needs two adaptations: put each comma-separated item on its own line, and set **Client identifier** to **From Send Options** when the recipe sends a `dhcp-client-identifier`. The vendor class (option 60, Vendor Class Identifier) is an ordinary `dhcp-class-identifier` line. Send Options can hold a credential, so the keeper reads them from its config file (readable only by root and the wheel group) rather than its command line (which any local user can list); like the interface's own DHCP settings, they are stored in plain text in config.xml, its backups and HA sync. Send Options go in every request and renewal; a release carries only the client identifier. Request Options are asked for in their order, before the options the keeper always needs, never replacing them. The status page and the log show option codes and lengths, never the values. A setting the keeper cannot use stops its DHCP and the system status banner says so, instead of sending a wrong identity. **Upgrade both HA nodes before you use these fields:** a node on an older plugin version does not know them and, after a failover, would send DHCP without them.
- **Use VLAN priority** *(default Disabled)*: the 802.1p priority (PCP) some ISPs require on DHCP, the same choice as on the interface page. The keeper sets it on everything it sends: DHCP, including renewals and release, and ARP nudges. Best Effort (0) works like Disabled: frames keep the priority of the VLAN device. On an interface that is not a VLAN, frames get a priority tag with VLAN ID 0. It needs the tunable `net.link.vlan.mtag_pcp` at 1 (the default); the status page warns if it is 0, and the system status banner shows when the priority could not be set.
- **Own default route by CARP role** *(default off)*: one keeper owns the IPv4 default route as a function of CARP role and lease, so a failover moves the default with the role instead of leaving a backup black-holing traffic. Modes **observe** (log only) and **enforce**. See *Owning the default route by CARP role* below.
- **Backup egress (internet while not master)** *(advanced, default off; needs the default-route mode above set to observe/enforce)*: once the master owns the default route, the backup has no WAN route of its own, so its own traffic (updates, NTP, DNS, remote access) has nowhere to go. This routes the backup's egress to the master via a leak-safe /1-split (or a configured prefix list) and withdraws it on promotion to master. See the [backup egress guide](net/os-carp-vip-dhcp/docs/backup-egress.md).
- **Send from the lease MAC while master** *(advanced, experimental, default off)*: for ISPs that only forward traffic from the MAC the lease is bound to (strict IP + MAC source guard). While a node is CARP master, everything its WAN interface sends leaves from the keeper's lease MAC, rewritten in the kernel by netgraph; a backup sends from its own MAC. Needs a static WAN address on the node itself, no other CARP VIP and no NetFlow capture on that interface, and no Client MAC override; the save or the keeper refuses most of these, and the Status page says why. An Apply, a service restart or a plugin upgrade on the master removes and rebuilds the rewrite, so for a few seconds the master sends from its own MAC. **Upgrade both HA nodes before you turn it on:** a node on an older version never rewrites. See [the plugin option](net/os-carp-vip-dhcp/docs/isp-mac-binding.md#the-plugin-option-experimental).
- **HA config sync** *(optional)*: replicate the keeper config to the peer (System ‣ High Availability ‣ Settings), so you configure once on the master. Safe: the config is node-agnostic. OPNsense syncs on demand, not on save: after a keeper change, press the keeper's *Synchronize and Restart* button under System ‣ High Availability ‣ Status, which copies the config and restarts the peer's keeper with it. If you schedule the cron job *HA update and reconfigure backup* on the master, it copies the config and restarts the peer's services, the keepers included, so keeper changes reach the peer by the next run at the latest (it runs only while every CARP interface on the master is MASTER; see the [OPNsense HA documentation](https://docs.opnsense.org/manual/hacarp.html)).
- **Self-healing & health banner:** the daemon never exits on a transient fault (it keeps its heartbeat fresh so CARP doesn't falsely demote the node), and a GUI banner warns if any enabled keeper stops holding its lease - closing the silent-failure gap on a redundant spare.

</details>

<details>
<summary><b>ARP nudge &amp; reachability</b></summary>

Some ISP gateways/BNGs ignore gratuitous ARP and **never re-ARP an expired entry**. The symptom: traffic to the VIP works right after a CARP event or DHCP exchange, then **silently blackholes** minutes later. A DHCP RENEW doesn't refresh such a gateway's ARP cache, but a received ARP *request* does.

- **The nudge:** a periodic ARP *request* from the VIP (source = leased IP + CARP MAC) for the gateway. Default 120 s - comfortably under the ARP timeout of typical *and* shorter-lived gateway caches, at one negligible broadcast per interval. Lower it toward the 30 s floor for gear with a very short ARP timeout. Sent **only while CARP master** (never from a backup). Set 0 to disable.
- **On becoming master** (failover or a link flap re-electing CARP): an immediate nudge **and** an early lease RENEW, within ~1 s of the kernel CARP transition - neither waits for its timer.
- **Manual nudge:** the ⚡ button on the Status page (shown on the master), or `kill -USR1` on the daemon.
- **Reachability:** the keeper watches for the gateway's ARP **reply**; the Status page/widget show a green check when confirmed. If the gateway stops answering **while the lease is held** - the silent return-path blackhole this whole feature guards against - a **dashboard banner** is raised (it is otherwise invisible: CARP still masters and the lease is still held). No promiscuous mode is needed - the master already accepts the VIP MAC. A NIC that filters non-primary unicast can enable the advanced **"Listen in promiscuous mode"** fallback *(default off; it warns when on)*.

</details>

<details>
<summary><b>Following a dynamic address (NAT, aliases, inbound, HA)</b></summary>

When the lease policy is **Follow dynamic address** (default) and the server assigns a different address, the plugin rewrites the CARP VirtualIP to the new address. Both HA nodes present the same MAC and the same client identifier, so to the server they are one client with one lease. They do not always take a new address at the same moment, and both can be master for a while meanwhile; see the [finding](net/os-carp-vip-dhcp/docs/findings.md#two-addresses-for-three-seconds-give-two-masters).

**Make NAT and rules follow** - the plugin rewrites the *VIP address*, not your rules:

1. In the keeper, set **Sync firewall alias** to a name (e.g. `wan_carp_vip`). The plugin creates a Host alias of that name (or adopts a Host alias of that name you pre-created) and keeps it equal to the VIP's current address.
2. Point your **Source NAT** translation address - and any rule that must follow - at that **alias** instead of a literal IP. On a follow, the plugin updates the alias and reapplies the filter (state-preserving), so rules track the new address.

The alias is created/updated automatically and never deleted (it may be referenced elsewhere).

A follow also runs the system's **newwanip hooks** for the VIP's interface, so consumers such as dynamic DNS and WireGuard are told about the new address. A GIF or GRE tunnel from the VIP gets the new address too; the far end must be told of it by other means. An OpenVPN or IPsec server bound to the VIP's *address* keeps the old one: bind it to all addresses, or change it by hand after a change of address.

Connections that use the old address, or the old gateway, are dropped, as OPNsense does itself on a new WAN address. They would never get an answer again.

**Inbound is different:** a **port-forward cannot follow** a dynamic address - the upstream only routes inbound to the address it has reserved. Follow dynamic address keeps *outbound* online; inbound services need a stable reserved address.

A **cross-subnet** renumber is handled too: the plugin compares every lease's subnet mask and gateway with the VIP's prefix and the WAN gateway (the one IPv4 gateway on the VIP's interface), also when the address stays the same, updates them when they differ, and reapplies routing. At the same address a difference is first confirmed by an immediate second renew (seconds later when it succeeds, otherwise at the next renew), so a single odd answer changes nothing and a server that alternates its answer at every renew never confirms; a slower change back and forth is limited to one update a minute. With several IPv4 gateways on that interface, the gateway moves only together with a change of address, and only the one that was the previous lease's router. With another keeper's VIP on that interface it never moves: check it by hand after a renumbering. A new gateway must lie inside the lease's subnet (when the lease carries a mask). A VIP set to **/32** keeps its prefix (it is a deliberate host address; only the gateway follows). A change of prefix re-adds the CARP address and so costs a short CARP failover. The CARP backup holds no lease, so it corrects its own prefix and gateway when it is promoted, which costs a second short failover then. Do not sync the gateways or virtual IPs from a node that has not corrected yet (System > High Availability): that would put the old values back on the master. The one gap left is an ACK **without** a subnet mask: then the prefix and gateway stay, and when the router changed the keeper logs a loud warning to fix the interface prefix and System > Gateways by hand.

**HA note:** firewall aliases are covered by OPNsense HA config sync, so an alias update propagates to the backup too. The CARP VIP itself is best *not* synced: a sync overwrites the VIP's address on the other node, see the [note on syncing virtual IPs](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md#sync-vips).

</details>

<details>
<summary><b>Owning the default route by CARP role</b></summary>

On a single-IP CARP WAN, a backup node that still holds (or advertises) a default route can black-hole traffic - it has no live lease of its own, so its default leads nowhere useful. This option makes **one** keeper own the IPv4 default route (`0.0.0.0/0`) as a strict function of CARP role and lease, so the failure mode is a *withdrawn* default (fail-stop), never a black-holed one.

- **The rule:** the CARP **master** that holds this keeper's lease keeps a default via the **lease gateway** (DHCP option 3); every other state - backup, or master without a lease - keeps **none**. It is level-triggered and idempotent (it reconciles on each role/lease change and converges), and a failover moves the default with the role within ~1 s because it reacts to the CARP transition, not a slow poll.
- **Modes:** **off** *(default)* does nothing. **observe** logs the decision it *would* make without writing the routing table - run this first to watch the behaviour on your own box. **enforce** actually installs and withdraws the default.
- **With os-frr:** the default lives in the kernel FIB, so `redistribute kernel` makes the advertised default follow the CARP role for free - the backup stops advertising `0/0` instead of advertising a route it cannot honour. It also works **without** FRR (it just keeps the backup route-honest locally); the keeper makes no FRR calls.
- **Made for one WAN:** with **enforce**, the keeper removes any IPv4 default route when its lease is lost, also one through a second line, and keeps the default on this WAN while the node is master with a valid lease. If a second WAN must take over by itself, leave this off; see [More than one WAN](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md#more-than-one-wan).
- **Only one keeper may enforce** - there is a single default route, so two enforcing keepers would fight over it (the settings page rejects a second one). Others may still run in **observe**.
- **Pair with `force_down`:** OPNsense installs its own default from the WAN gateway unconditionally, which would fight the keeper. Mark the WAN gateway down (System ‣ Gateways, **Mark Gateway as Down**) so OPNsense installs no default and the keeper owns it cleanly. On a static single-IP WAN this changes only the default-route decision; gateway monitoring (RTT/loss) still runs. Roll it out gently: **observe** first, then **enforce** with `force_down`.

Part of the [Single-IP WAN failover](net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md) picture.

</details>

<details>
<summary><b>Playing nicely with ISP access-network security</b></summary>

Carrier access gear (BNG / access switches / OLTs) polices subscribers with mechanisms that key off the DHCP exchange. The plugin's strategy - a real lease held on the CARP virtual MAC, plus an ARP nudge that repeats exactly that binding - is designed to satisfy each:

| ISP mechanism | What it does | How the plugin cooperates |
|---|---|---|
| **DHCP snooping** | builds the trusted IP↔MAC table from DHCP seen on the port | the lease is acquired/renewed through the subscriber port with `chaddr` = CARP MAC, matching what CARP presents |
| **Dynamic ARP Inspection** | drops ARP whose (IP, MAC) ≠ the snooped binding | the nudge's sender is exactly (leased IP, CARP MAC) - it passes |
| **Gratuitous-ARP filtering** | ignores unsolicited ARP (drops CARP's own gratuitous ARP) | the nudge is a normal ARP **request**, which the gateway must process to answer - the one path such gear learns from |
| **No re-ARP on expiry** | gateway never re-ARPs; an expired entry blackholes traffic | the periodic nudge keeps the entry permanently fresh; becoming master nudges immediately |
| **IP Source Guard** (IP-only) | drops source IPs not in the binding table | the leased VIP is in the table - fine |
| **IP Source Guard** (strict IP+MAC) | also requires the source MAC to match | ⚠️ **generic FreeBSD-CARP behaviour, not specific to this plugin:** FreeBSD sends *any* CARP VIP's data from the interface's *physical* MAC (a plain static-IP CARP VIP behaves the same), so strict IP+MAC IPSG drops it: ARP works and packets *to* the VIP arrive, but nothing *sent from* it gets through, not even ping replies. The experimental option **Send from the lease MAC while master** makes the master send from the lease MAC; see [ISPs that check the source MAC](net/os-carp-vip-dhcp/docs/isp-mac-binding.md) for it, the symptoms, why setting the MAC by hand backfires in an HA pair, and the older manual workaround that swaps the MAC on CARP transitions |
| **SAVI** (RFC 7513) | the standardized form of snooping + source guard: binds each source IP to a *binding anchor* (the attachment port, or port + MAC) learned from the DHCP exchange, then drops data and ARP whose source has no live binding on that anchor | on the usual topology both HA nodes sit behind the **one subscriber port**, so the anchor, MAC and IP stay constant across failover, no anchor move, no rebind, no drop. The binding's lifetime tracks the **lease**, so the VIP passes source-guard filtering only while a live lease backs it, which is precisely what the keeper maintains; holding an address locally past its lease would not pass |
| **Client identity checks** | leases only to a known vendor class/client identifier/hostname | per-keeper DHCP hostname, Client identifier and Send Options |
| **Per-subscriber MAC/session limits** | limits source MACs / DHCP sessions on the port | budget for each node's physical MAC **plus** the CARP MAC. A strict *one-MAC-per-port* line (cable modems with MaxCPE=1, some fiber lines) needs the **same MAC on both nodes**: set the CARP virtual MAC as the WAN MAC on both nodes and run 1.14 or later (quiet backup), see [lines that allow only one MAC per port](net/os-carp-vip-dhcp/docs/isp-mac-binding.md#lines-that-allow-only-one-mac-per-port-cable-maxcpe1); confirmed on a cable and a fiber line, through failovers ([#106](https://github.com/toreamun/opnsense-plugins/issues/106)) |

**When the access gateway refuses a MAC.** The BNG can decline a client MAC with nothing wrong on your side: subscriber management enforces per-line host/lease caps, and a stuck or corrupted per-subscriber session (for instance after an upstream access-network fault) can occupy the slot. The signature is distinctive: a REQUEST for the known address gets a **NAK**, a DISCOVER gets **silence**, yet another MAC leases fine on the same line. The keeper's INIT-REBOOT-first startup surfaces exactly this in the log as *reachable but refused*: the NAK round-trip proves the server hears the MAC and is saying no, so the line is not dead and the client is not broken. Seen in a real ISP incident: when the log shows this pattern, the fix lives in the ISP's subscriber management, not in local configuration. The keeper keeps retrying and binds automatically once the line re-admits the MAC.

</details>

<details>
<summary><b>Scope, caveats &amp; design notes</b></summary>

- **IPv4 DHCP only.** DHCPv6 / IPv6 Neighbor Discovery are out of scope. The v6 side (e.g. a DHCPv6-PD prefix) does **not** float with the VIP, so after an IPv4 failover expect broken/asymmetric IPv6 on the surviving node until it re-acquires - plan v6 HA separately.
- WAN is the typical - not required - placement.
- Requires **root** (raw L2/BPF socket). Runs on a raw `/dev/bpf` descriptor with no third-party dependency (pure Python stdlib).
- **Shared-L2 exposure:** follow mode trusts the DHCP ACK, so on a genuinely shared segment a neighbour who can read the CARP adverts could forge one to relocate the VIP (the same untrusted-shared-L2 risk a plain firewall shares). Moot where the ISP isolates you per VLAN/port; pin the address (lease policy Enforce reservation) on a shared L2 otherwise.

*Deliberately not included:* DHCP option 82 (inserted by the ISP, not the client); RFC 5227 address-conflict detection/arbitration (a rogue host claiming the VIP is beyond a subscriber device's control); DAI rate-limit pacing (one nudge / 120 s is orders of magnitude under any limit).

</details>

## Installing without the one-liner

<a id="manual-install"></a>

<details>
<summary><b>Manual install (verified, step by step)</b></summary>

`pkg add` does not verify a standalone package, so each release also ships a signed checksum manifest (`SHA256SUMS` + `SHA256SUMS.sig`). As **root**, download the plugin `.pkg`, `SHA256SUMS` and `SHA256SUMS.sig` from the [latest release](https://github.com/toreamun/opnsense-plugins/releases/latest) into an empty directory, then:

```sh
# 1. Fetch the maintainer's public key (one-time).
fetch -o release.pub https://raw.githubusercontent.com/toreamun/opnsense-plugins/main/keys/release.pub

# 2. Verify the checksum manifest was signed by that key.
openssl base64 -d -in SHA256SUMS.sig -out SHA256SUMS.sig.bin
openssl dgst -sha256 -verify release.pub -signature SHA256SUMS.sig.bin SHA256SUMS   # -> Verified OK

# 3. Verify the package matches the signed manifest (format-agnostic: match by hash).
for p in *.pkg; do grep -q "$(sha256 -q "$p")" SHA256SUMS && echo "$p: OK" || echo "$p: MISMATCH"; done

# 4. Install the plugin.
pkg add ./os-carp-vip-dhcp-*.pkg
```

`Verified OK` proves the manifest was signed with the maintainer key, and the hash match proves each `.pkg` is the one in the signed manifest. The package has no compiled code and is marked for any FreeBSD version, so one build works on every supported OPNsense.

</details>

<a id="build-from-source"></a>

<details>
<summary><b>Build from source (run the latest, or don't rely on a release)</b></summary>

For testers who want the latest `main` (e.g. an unreleased fix) or anyone who would rather build inspected source than trust the signed release. The plugin has no compiled code - "build" just packages the files - but it uses the OPNsense plugin build tooling, so run it on an OPNsense box (or an OPNsense build VM).

```sh
# 1. Clone (this is the "download" - main for latest, or check out a tag).
git clone https://github.com/toreamun/opnsense-plugins
cd opnsense-plugins            # inspect the source you're about to run

# 2. Fetch the official plugins tree with the build tooling (once, as root). It installs git.
opnsense-code plugins

# 3. Build + install, as root: packages net/os-carp-vip-dhcp and pkg-adds it.
./build.sh --install
```

`./build.sh` on its own only builds `./dist/<pkg>.pkg` (no install) - use that to build on a separate box and copy just the `.pkg` to a hardened firewall (keeping the build toolchain off it). Settings survive a reinstall; re-run the one-line `install.sh` any time to return to signed releases.

</details>

## Upgrading from an old version

- **From 1.17 or earlier:** the upgrade moves the former vendor class and text client-id fields into Send Options (`dhcp-class-identifier` and `dhcp-client-identifier` lines, with Client identifier From Send Options for the latter). The keeper sends the same option values as before; only their order in the packet can change. **Upgrade both HA nodes before the next HA config sync** (the nightly *HA update and reconfigure backup* job runs one too): a node on 1.17 or earlier that receives the new settings does not know the lease policy or the Client identifier, so its keeper enforces the reservation instead of following and sends no vendor class or client identifier. The other way round is safe: a node on this version keeps using settings synced from an older node as they were.
- **From a version before 1.18.3:** the master corrects a VIP prefix or WAN gateway that differs from its lease soon after the upgrade (the restart takes the lease again, and a second renew confirms it), and the backup at its next promotion. A new prefix costs a short CARP failover (each node corrects once). If you set them on purpose, check them first: a `/32` VIP keeps its prefix, and the Enforce lease policies change neither. Setting the backup's prefix and gateway by hand before the upgrade is harmless and saves the second failover.

## Related projects

- **[os-ha-helpers](https://github.com/kawaconnect/os-ha-helpers)** by KawaConnect: the rest of an HA pair around the keeper, built for pairs with several WANs. Routing that picks the WAN by gateway priority and, on the master, by which gateway answers a ping; internet for the backup node; services that run on the master only; an Unbound restart on takeover; Tailscale route handover. It installs this package unchanged. Use either its routing or the keeper's own (*Own default route by CARP role* and *Backup egress*), not both.

## Project status

This is an independent plugin by [@toreamun](https://github.com/toreamun), not (yet) part of OPNsense. **If enough people find it useful, I intend to propose it for the official OPNsense community plugins** - ⭐ [star the repo](https://github.com/toreamun/opnsense-plugins) if you'd like to see that happen, and open an issue with what worked and what did not on your ISP. Sources live in [`net/os-carp-vip-dhcp/`](net/os-carp-vip-dhcp/); the repo mirrors the [opnsense/plugins](https://github.com/opnsense/plugins) ports-tree layout so it builds with the standard tooling.

## For maintainers

- **Building & releasing:** see **[RELEASE.md](RELEASE.md)** for the build, sign, tag and publish process and the review gates each release passes. Packages must be built **on an OPNsense box** - GitHub Actions has no OPNsense/FreeBSD runner.
- **Python:** 3.13, the Python of OPNsense 26.1.3 and newer. [.python-version](.python-version) names it; CI installs that version, and a test keeps pyright's, pylint's and ruff's target to it.
- **Linting:** Python is PEP 8, max line length 120 (`flake8`, config in [setup.cfg](setup.cfg)), plus the bug-finding rule families flake8 lacks (`ruff`, config in [ruff.toml](ruff.toml)); PHP is PSR-12 (`phpcs`) and is analysed with PHPStan against OPNsense's own code (config in [phpstan.neon](phpstan.neon)); JavaScript, also the scripts in the pages, is checked with `eslint` (config in [eslint.config.mjs](eslint.config.mjs)); Markdown is checked with `markdownlint` (rules in [.markdownlint.yaml](.markdownlint.yaml)). Run everything locally with [pre-commit](.pre-commit-config.yaml) (`pre-commit install && pre-commit run --all-files`); CI ([.github/workflows/lint.yml](.github/workflows/lint.yml)) runs those plus pylint, pyright, PHPStan, eslint, pytest, shellcheck and xmllint on every push and PR. The versions of the Python tools are in [.github/requirements.txt](.github/requirements.txt).

### How the parts fit together

```text
Settings page / API -> config.xml
Apply    -> /usr/local/etc/carpvipdhcp/keeper.conf (one line per keeper that can run)
         -> rc.d/carpvipdhcp restart -> daemon(8) per keeper -> lease_keeper.py

keeper   -> /var/run/carpvipdhcp-<id>.hb    status.py (Status page, widget), CarpVipDhcpStatus.php
                                            (banner), rc.carp_service_status.d (demotion)
         -> /var/log/carpvipdhcp-<id>.log   logparse.py (Log page)
         -> follow_update.php               a new address, prefix or gateway: config.xml, the VIP,
                                            routing, keeper.conf, then the keeper is replaced
CARP     -> rc.syshook.d/carp               removes the source-MAC rewrite when no longer master, and
                                            wakes the keepers
```

`<id>` is the address with `_` for the dots. The map of the keeper itself is in `leasekeeper/__init__.py`. A change of the format of `keeper.conf` or of the heartbeat has readers in Python, shell and PHP; the head of the template and `tests/test_heartbeat_readers.py` name them.

### Running the tests

```sh
pytest net/os-carp-vip-dhcp/tests
(for t in net/os-carp-vip-dhcp/tests/php/test_*.php; do php "$t" || exit 1; done)
```

The tests of the pages need `node`. Those of the template and in `tests/php/core/` need a checkout of [opnsense/core](https://github.com/opnsense/core) in `OPNSENSE_CORE`; pytest skips its own without one. `rc.d` runs under FreeBSD's `rc.subr` only on a real OPNsense.

## License

BSD-2-Clause. See [LICENSE](LICENSE).
