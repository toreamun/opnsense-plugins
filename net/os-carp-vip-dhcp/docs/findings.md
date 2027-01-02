# Findings: what we have seen, and why things are as they are

This is the plugin's memory. It records what users' lines, our own nodes, the test bench and
the source of FreeBSD and OPNsense have taught us, and what we did about it. Read the part you
are about to change before you change it: many choices here look odd until you know what they
are an answer to.

It does not repeat the guides. How to set something up is in the
[single-IP guide](single-ip-wan-carp.md), the guide for
[ISPs that check the source MAC](isp-mac-binding.md) and [backup egress](backup-egress.md). How
the DHCP client compares with the RFCs, row by row, is in the [RFC matrix](rfc-matrix.md). What
the keeper does in each state is in the [duty matrix](../../../REVIEW-MATRIX.md).

## How to read and extend it

Each finding has the same fields:

- **Seen**: what was observed, on what kind of line or setup, with version and date.
- **Shows**: what we take from it.
- **Did**: what we changed or decided, and why. Also what we chose not to do.
- **Where**: the code, the tests, the matrix rows, the release.
- **Certainty**: what was measured, and what is only reasoning. A first reading that turned out
  wrong is kept here, because it often explains older code and comments.
- **Open**: what we still do not know or have not built. Left out when there is nothing.

The overview names where a finding comes from:

- **field**: a user's line or network, from a public issue;
- **production**: our own HA pairs on real ISP lines;
- **bench**: isolated OPNsense virtual machines with our own DHCP server;
- **source**: read in the source or documentation of FreeBSD, OPNsense or an RFC.

### Before a change

Find the part you are changing in this table, read those findings, and name them in the pull
request. If the change goes against one, say why it is right now, and update it.

| You change | Read |
|---|---|
| What the keeper sends, when, or to whom | [ISP lines and DHCP servers](#isp-lines-and-dhcp-servers), [The DHCP client](#the-dhcp-client) |
| Which replies it accepts, or how it follows a new address | [A cable modem](#a-cable-modem-hands-out-its-own-lease-while-it-starts), [Another subnet](#an-isp-moves-a-line-to-another-subnet), [Two addresses](#two-addresses-for-three-seconds-give-two-masters), [What a follow has to do](#what-a-follow-has-to-do-besides-moving-the-address) |
| What a backup does | [A backup that sends DHCP](#a-backup-that-sends-dhcp-takes-the-masters-traffic), [CARP and the pair](#carp-and-the-pair) |
| MAC addresses, capture or ARP | [MAC addresses, switches and network cards](#mac-addresses-switches-and-network-cards), [ARP entries that expire](#some-gateways-never-ask-again-when-the-arp-entry-expires) |
| Demotion or the CARP hooks | [CARP and the pair](#carp-and-the-pair) |
| Default route or backup egress | [Routes and gateways](#routes-and-gateways) |
| Settings, templates, configd actions, service scripts or the package | [OPNsense, configd and packages](#opnsense-configd-and-packages) |

### Before a test

- Plan the test from the same findings. Each describes a line, a server or a fault that was
  real: the test should have the ones the change can affect, not only the case it was made for.
- Read [Test bench](#test-bench) first: what makes a green run worthless, and what the bench
  cannot show at all.
- A fault that is fixed gets a test that failed before the fix, and the finding names it.
- Afterwards, write down what surprised you, also when everything passed.

### Upkeep

- [RELEASE.md](../../../RELEASE.md) has this as a review gate of its own.
- An issue is not closed, and a bench surprise is not left, before it has an entry here or a
  line in an existing one.
- A change of behaviour that rests on a finding updates the finding, and the matrix rows it
  names, in the same pull request.
- Never turn a guess into a fact. If a later observation overrules an entry, correct the entry
  and say what was believed before.
- No real addresses, MAC addresses, logins or host names. DHCP options can hold a login
  (option 90, 60, 61): write the code and the length, never the value.

`tests/test_doc_references.py` checks that the code, tests and matrix rows named here exist,
that every finding has its fields and is in the overview, that an open one says what is open,
and that no address has slipped in. It cannot check that the text is still true.

## Overview

**Open** means that something is not known, not built or not released; the entry says what.
**Settled** entries can still have a smaller open point.

| Finding | From | Status |
|---|---|---|
| **ISP lines and DHCP servers** | | |
| [Orange France does not answer our broadcast renewals](#orange-france-does-not-answer-our-broadcast-renewals) | field, bench | settled |
| [Other ISPs do answer a broadcast renewal](#other-isps-do-answer-a-broadcast-renewal) | production | settled |
| [Orange France needs VLAN priority 6 and identity options](#orange-france-needs-vlan-priority-6-and-identity-options) | field | settled |
| [Changing the client identifier makes you a new client](#changing-the-client-identifier-makes-you-a-new-client) | field, bench | settled |
| [A cable modem hands out its own lease while it starts](#a-cable-modem-hands-out-its-own-lease-while-it-starts) | field | settled |
| [An ISP can refuse one MAC and serve another](#an-isp-can-refuse-one-mac-and-serve-another) | production | settled |
| [Some gateways never ask again when the ARP entry expires](#some-gateways-never-ask-again-when-the-arp-entry-expires) | field | settled |
| [Some networks tag their DHCP replies with VLAN 0](#some-networks-tag-their-dhcp-replies-with-vlan-0) | field, bench | settled |
| [An ISP moves a line to another subnet](#an-isp-moves-a-line-to-another-subnet) | field, production, bench | settled |
| [A server may shorten the lease and repeat its answer](#a-server-may-shorten-the-lease-and-repeat-its-answer) | production | settled |
| [Starlink kept the IPv6 prefix through a new MAC and DUID](#starlink-kept-the-ipv6-prefix-through-a-new-mac-and-duid) | field | open |
| **MAC addresses, switches and network cards** | | |
| [FreeBSD sends a VIP's traffic from the node's own MAC](#freebsd-sends-a-vips-traffic-from-the-nodes-own-mac) | bench, source | settled |
| [Orange France drops traffic from any other MAC than the lease's](#orange-france-drops-traffic-from-any-other-mac-than-the-leases) | field | settled |
| [Some lines accept only one MAC per port](#some-lines-accept-only-one-mac-per-port) | field, source | settled |
| [A lease test before the VIP is up proves too little](#a-lease-test-before-the-vip-is-up-proves-too-little) | field | settled |
| [A backup that sends DHCP takes the master's traffic](#a-backup-that-sends-dhcp-takes-the-masters-traffic) | field | settled |
| [Some Intel cards drop the peer's CARP advertisements](#some-intel-cards-drop-the-peers-carp-advertisements) | field, source | settled |
| [MAC learning must be on in the switch](#mac-learning-must-be-on-in-the-switch) | field, bench | settled |
| [Unicast CARP cannot work with a shared MAC](#unicast-carp-cannot-work-with-a-shared-mac) | source | not tested |
| [The netgraph rewrite: what the bench taught us](#the-netgraph-rewrite-what-the-bench-taught-us) | bench | experimental |
| [An interface that is made again leaves the keeper deaf](#an-interface-that-is-made-again-leaves-the-keeper-deaf) | source | settled |
| [The new master announces the VIP from its own MAC](#the-new-master-announces-the-vip-from-its-own-mac) | bench | settled |
| **The DHCP client** | | |
| [Why we do not use dhclient](#why-we-do-not-use-dhclient) | source | settled |
| [Broadcast renewals rested on a premise nobody had tested](#broadcast-renewals-rested-on-a-premise-nobody-had-tested) | source, bench | open |
| [The lease was given up at T2](#the-lease-was-given-up-at-t2) | field, source | settled |
| [A short backup spell made the keeper give up a valid lease](#a-short-backup-spell-made-the-keeper-give-up-a-valid-lease) | source | open |
| [The lease clock must be a clock](#the-lease-clock-must-be-a-clock) | field, source, bench | settled |
| [Of two answers the last one won](#of-two-answers-the-last-one-won) | source | settled |
| [A time without a date read as no renewal](#a-time-without-a-date-read-as-no-renewal) | field | settled |
| [dhclient's pauses between renewals have no fixed limit](#dhclients-pauses-between-renewals-have-no-fixed-limit) | source | settled |
| [A long outage overflows the secs field](#a-long-outage-overflows-the-secs-field) | source, bench | settled |
| [Ask for every option you need](#ask-for-every-option-you-need) | source | settled |
| [INIT-REBOOT first after a start](#init-reboot-first-after-a-start) | production | settled |
| [The link coming back is the best signal there is](#the-link-coming-back-is-the-best-signal-there-is) | production, bench | settled |
| [We do not check whether the address is in use](#we-do-not-check-whether-the-address-is-in-use) | source, bench | settled |
| [The address stays after the lease has expired](#the-address-stays-after-the-lease-has-expired) | field, source | settled |
| [RELEASE goes out in a broadcast frame](#release-goes-out-in-a-broadcast-frame) | source | settled |
| [VLAN priority must be set on our own socket](#vlan-priority-must-be-set-on-our-own-socket) | bench, source | settled |
| [DHCP options are credentials](#dhcp-options-are-credentials) | field, source | settled |
| **CARP and the pair** | | |
| [Two addresses for three seconds give two masters](#two-addresses-for-three-seconds-give-two-masters) | bench | open |
| [Fail over on loss is never triggered](#fail-over-on-loss-is-never-triggered) | bench, source | settled |
| [Failover does not help against the ISP](#failover-does-not-help-against-the-isp) | source | settled |
| [The demotion counter is global and additive](#the-demotion-counter-is-global-and-additive) | field, bench | settled |
| [The first node up after a power cut is right to lead](#the-first-node-up-after-a-power-cut-is-right-to-lead) | production, bench | settled |
| [Losing the SYNC link does not swap the roles](#losing-the-sync-link-does-not-swap-the-roles) | bench | settled |
| [A changed VHID leaves both keepers passive](#a-changed-vhid-leaves-both-keepers-passive) | bench | settled |
| [Losing the WAN link acts through the CARP role](#losing-the-wan-link-acts-through-the-carp-role) | bench | settled |
| [How fast a failover is](#how-fast-a-failover-is) | production | settled |
| **Routes and gateways** | | |
| [Both nodes had a default route](#both-nodes-had-a-default-route) | production, source | settled |
| [A gateway group is too slow for the backup's default](#a-gateway-group-is-too-slow-for-the-backups-default) | field, production | settled |
| [A restart must not take the master's route away](#a-restart-must-not-take-the-masters-route-away) | production, bench | settled |
| [FRR and the kernel can disagree about the default route](#frr-and-the-kernel-can-disagree-about-the-default-route) | production, bench | open |
| [The once-a-minute re-assert loses no packets](#the-once-a-minute-re-assert-loses-no-packets) | bench | settled |
| [Enforce was built for one WAN](#enforce-was-built-for-one-wan) | field, source | open |
| [A new master without a lease has no default route in Enforce](#a-new-master-without-a-lease-has-no-default-route-in-enforce) | bench | settled |
| [A backup can reach the internet through a CARP VIP](#a-backup-can-reach-the-internet-through-a-carp-vip) | production, bench | settled |
| **OPNsense, configd and packages** | | |
| [Saving on the master changes nothing on the backup](#saving-on-the-master-changes-nothing-on-the-backup) | field, source | settled |
| [Syncing the virtual IPs overwrites the address on the other node](#syncing-the-virtual-ips-overwrites-the-address-on-the-other-node) | source | settled |
| [A WAN that gets its own address can lose the VIP](#a-wan-that-gets-its-own-address-can-lose-the-vip) | bench, source | settled |
| [Config sync does not migrate settings](#config-sync-does-not-migrate-settings) | source | settled |
| [One invalid value stops every keeper's migration](#one-invalid-value-stops-every-keepers-migration) | source | settled |
| [What configd does and does not do](#what-configd-does-and-does-not-do) | bench, source | settled |
| [What a follow has to do besides moving the address](#what-a-follow-has-to-do-besides-moving-the-address) | bench, production, source | open |
| [Our errors can take down OPNsense's own pages](#our-errors-can-take-down-opnsenses-own-pages) | source | settled |
| [Core does not check every right for us](#core-does-not-check-every-right-for-us) | source | settled |
| [A keeper must be found by what it is, not by its pidfile](#a-keeper-must-be-found-by-what-it-is-not-by-its-pidfile) | bench | settled |
| [A keeper's last heartbeat can be from another run](#a-keepers-last-heartbeat-can-be-from-another-run) | source | open |
| [A fault at the start left the keeper's log empty](#a-fault-at-the-start-left-the-keepers-log-empty) | bench, source | open |
| [Packages and FreeBSD versions](#packages-and-freebsd-versions) | bench, source | settled |
| **Test bench** | | |
| [A green run can prove nothing](#a-green-run-can-prove-nothing) | bench | settled |
| [What the bench cannot show](#what-the-bench-cannot-show) | bench | settled |

---

## ISP lines and DHCP servers

### Orange France does not answer our broadcast renewals

- **Seen**: a line with a 3-day lease (259200 s; the server's T1 differs from lease to lease,
  71826 to 87563 s, and its T2 is 207360 s), DHCP through a relay, the server outside the lease's
  subnet. Reported by @xontik in [#110](https://github.com/toreamun/opnsense-plugins/issues/110)
  and [#128](https://github.com/toreamun/opnsense-plugins/issues/128):

  | When (2026) | Version | What happened |
  |---|---|---|
  | October, twice | 1.18.0 | REBIND unanswered for hours and the gateway silent; the WAN failed over to LTE. After a restart INIT-REBOOT went unanswered, then DISCOVER got the same address, 17 s after the start |
  | 26 October to 24 November | dhclient | the stock client on the same line: no outage from a lease that was not renewed. No log was kept. (An 8-hour outage in the period came from several adapters with the virtual MAC) |
  | 1 December | 1.19.0 | REBIND unanswered. After a restart INIT-REBOOT unanswered (twice) and the first two DISCOVERs too; bound 27 s after the start |
  | 17 December | 1.19.1 | the first T1 of a fresh lease: RENEW unanswered three times, then REBIND too, while the gateway answered every ARP request |
  | 19 December | 1.19.1 | after 34 hours of silence the keeper gave up the lease, 40 minutes after its T2; DISCOVER was answered in 0.2 s, and the user noticed nothing. The log posted masks the address |
  | 25 December | an older one, then 1.21.0-rc.1 | REBIND unanswered on the master up to the upgrade (15:42:02). Eight seconds later the upgraded backup, now the master, had the same address, and the upgraded first node at 15:44:05. The log posted does not show which request was answered, or the older version |
  | 25 and 26 December | 1.21.0-rc.1 | two failovers, one each way: each time the new master's RENEW was answered when sent to the server. Then the first ordinary renewal, at 22:00:09 the next day: answered in the same way, 85536 s after the second failover (22:14:33), which is the T1 the server gave |

- **Shows**: no answer to a broadcast REQUEST for the address in use reaches the keeper on this
  line, even when all else is well. It does answer DISCOVER, normally at once, but not always the
  first one. So one unanswered DISCOVER proves nothing either. On 25 December the unanswered and
  the answered request were seconds apart, so the line and the server worked: it is the kind of
  request that matters.
- **Did**:
  - 1.19.1: the ARP nudge also runs during REBIND. It was the user's own capture that showed it
    did not.
  - 1.19.1: REBIND ends on the clock. Before, it lasted almost twice as long as it should, with
    this lease about 15 to 20 hours past the expiry (estimated from the code).
  - 1.19.3: the lease clock, `secs` and the log of a failed renewal.
  - 1.21.0: RENEW goes straight to the server first, as `dhclient` does,
    with one broadcast in each round. From T2 the keeper alternates REBIND and DISCOVER and keeps
    the lease until it expires.
- **Where**: `renewal.py:_ask_until_expiry`, `dhcpclient.py:renew`; `test_unicast_renew.py`,
  `test_lease_until_expiry.py`; rows REN-1, REN-2, RBD-1 and RCV-10.
- **Certainty**: that no reply reached the keeper is in the user's logs. **Why** is not proven;
  there is no capture of a renewal that failed. Our first reading, that the ISP had dropped the
  session, was a guess. It does not fit 17 December, when the gateway answered all the time. For
  October and 1 December there is another possible part: a server that no longer knows a lease
  must stay silent on INIT-REBOOT (RFC 2131 section 4.3.2), and because of the overlong REBIND the
  lease may already have run out. The logs do not show when it was obtained. On the bench, a
  server that drops broadcast REQUESTs gives the same pattern, and a direct RENEW cures it. That
  does not prove that Orange is such a server.
  That Orange answers a **direct** RENEW is confirmed by the user's logs, after a failover and at an
  ordinary T1. The ACK had `giaddr` set, so there is a relay in between. That a broadcast renewal
  would have been ignored at the same moment is not shown.

### Other ISPs do answer a broadcast renewal

- **Seen**: our own pair has a line with a 300 s lease and the server on the local segment.
  Broadcast renewals have been answered there since July 2026. On 25 December 2026 it answered
  direct ones as well: 12 of 12 in half an hour with 1.21.0-rc.1. The first answer came after 5 ms,
  straight to the lease's MAC and not as a broadcast.
- **Shows**: which form an ISP answers depends on the ISP. A keeper that only sent direct renewals
  could break lines that work today.
- **Did**: the direct RENEW of 1.21.0 keeps one broadcast in every round for this reason. Up to
  1.20.0 every REQUEST is a broadcast.
- **Where**: row REN-1.
- **Certainty**: the broadcast renewals are measured in the keeper's log, the first direct
  one also in a packet capture. The server there is the gateway itself, so the line says nothing about a
  server behind a relay. The Orange line above has one, and answers.

### Orange France needs VLAN priority 6 and identity options

- **Seen**: VLAN 832 with 802.1p priority 6, and options 60, 61, 77 and 90. With them the line
  leases to the CARP virtual MAC with option 61 = type 1 + that MAC. The ISP box's own MAC was not
  needed. The keeper's capture matched the native client's option by option
  ([#110](https://github.com/toreamun/opnsense-plugins/issues/110)).
- **Shows**: what an ISP wants beside the MAC varies a lot, so the settings must be general. The
  first byte of option 77 is a length that happens to look like text (`+` is 43), so values must
  be kept byte for byte.
- **Did**: 1.17.0 added the VLAN priority, 1.18.0 Send Options and Request Options with the option
  names and value syntax of OPNsense's own page, one option on each line. 1.17.1 sets TOS and TTL
  as `dhclient` does; no ISP is known to care.
- **Where**: `DhcpOptions.php`, `capture_bpf.py:_set_vlan_pcp`; row WIRE-4.
- **Certainty**: confirmed by the user on the line. Which of the options Orange insists on was not
  tested one by one.

### Changing the client identifier makes you a new client

- **Seen**: @jdelforno moved a line that allows one device from OPNsense's own DHCP to the keeper,
  with the same MAC, and was refused for about two hours
  ([#105](https://github.com/toreamun/opnsense-plugins/issues/105)). FreeBSD's `dhclient` sends
  option 61 (type 1 + MAC) unless another identifier is set; the keeper then sent none. On a cable
  line two requests from the same MAC, one with and one without option 61, got two different
  addresses ([#131](https://github.com/toreamun/opnsense-plugins/issues/131)). On the bench, Kea
  offered another address after a change of identifier, and Follow adopted it.
- **Shows**: when option 61 is sent, it is the identity, not the MAC (RFC 2131 section 4.2). Both
  nodes must send the same one.
- **Did**: since 1.15.0 a new keeper sends type 1 + its MAC. Existing keepers were **not**
  changed, on purpose: the change itself would cause the wait. The keeper's Hostname field sets
  only option 12. OPNsense's also sends it as option 61, except when the interface uses the
  advanced DHCP settings.
- **Where**: `CarpVipDhcp.xml:clientIdentifier`, `identity.py:_client_id_bytes`; [single-IP
  guide, 9.2](single-ip-wan-carp.md#s9).
- **Certainty**: measured.

### A cable modem hands out its own lease while it starts

- **Seen**: a DOCSIS modem on a Spectrum line answered DHCP itself until it was online:
  192.168.100.10 from 192.168.100.1, lease 30 s. The keeper moved the VIP there from a private
  placeholder, and then refused the ISP's public address as a change of address class (@Antiarch5,
  [#132](https://github.com/toreamun/opnsense-plugins/issues/132)). With a valid public lease it
  just waited the modem out.
- **Shows**: the guard against a spoofed ACK did what it was written for, but nobody had thought
  of the modem. A placeholder address must be of the kind the ISP hands out.
- **Did**: 1.18.4 ignores leases shorter than 60 s (a setting; 0 turns it off). A general rule,
  not a special case for 192.168.100.1. The guard between private and public was not loosened.
- **Where**: `dhcpclient.py:is_temporary`, `constants.py:MIN_LEASE_TIME_DEFAULT`,
  `util.py:same_routability_class`; row RCV-9.
- **Certainty**: the sequence is from the user's log. That no ISP gives real leases under a minute
  is an assumption; the shortest we have seen is 250 s, on our own line with 300 s leases.
- **Open**: a modem that hands out a very *long* lease would hold the keeper until its T1, half of
  that time, or until a restart or a promotion. One such modem is described on another project's
  forum. Not handled, because an infinite lease is legal.

### An ISP can refuse one MAC and serve another

- **Seen**: July 2026, a fiber line where the node's own MAC and the virtual MAC each had a lease.
  After a fault at the ISP the virtual MAC got no answer to DISCOVER and a NAK to a REQUEST for
  its old address. The node's own MAC worked all the time. A reboot, a restart, a RELEASE and a
  power cycle of the ONT changed nothing.
- **Shows**: the NAK proved that the server heard us and said no. Silence alone cannot tell a
  refusal from a dead line. Nothing we tried on the customer's side reset it.
- **Did**: INIT-REBOOT goes first after a start (1.8.0), because it brings out that NAK. A NAK,
  and a reply that comes out of turn, is logged with its fields (the latter at most every ten
  minutes). The README describes the pattern, so a user can take it to the ISP. We decided against
  removing the VIP while there is no lease: it would not have helped, because a DISCOVER without
  the address was ignored too.
- **Where**: `dhcpclient.py:init_reboot`, `wire.py:fmt_reply`; rows IRB-1 to IRB-5.
- **Certainty**: the replies were measured. The cause inside the ISP is not known, and neither is
  what ended it.

### Some gateways never ask again when the ARP entry expires

- **Seen**: a fiber ISP whose gateway ignored gratuitous ARP and did not send an ARP request when
  its entry for the VIP expired. Traffic worked after a failover or a new lease and died 15 to 20
  minutes later. A plain renewal did not refresh the entry; a received ARP request did.
- **Shows**: a valid lease is not enough. The VIP's traffic leaves with the node's own MAC, so
  nothing else tells the gateway about the virtual MAC.
- **Did**: the ARP nudge, on by default. It is a *request* for the gateway, which the gateway has
  to process to answer, and not gratuitous ARP, which such equipment filters. Only the master
  sends it, or the traffic would go to the backup. The default went from 240 to 120 s because some
  equipment is said to forget sooner; that is not measured.
- **Where**: `policy.py:maybe_nudge`; `test_nudge.py::test_nudge_gated_to_carp_master`; row
  WIRE-1.
- **Certainty**: measured on one ISP.

### Some networks tag their DHCP replies with VLAN 0

- **Seen**: the requests went out, but the replies came with an 802.1Q tag with VLAN 0 (priority
  only). The keeper logged "no DHCP OFFER" until the lease ran out
  ([#94](https://github.com/toreamun/opnsense-plugins/issues/94)).
- **Shows**: we read raw frames, so we must do what the kernel does for its own clients. It is
  easy to misread: a plain port filter in `tcpdump` does not match these frames either.
- **Did**: 1.13.6 accepts one tag with VLAN 0 and nothing else tagged.
- **Where**: `wire.py:CAPTURE_FILTER`;
  `test_codec.py::test_ether_payload_strips_only_a_priority_tag`; row RCV-15.
- **Certainty**: measured in the field and reproduced on the bench.

### An ISP moves a line to another subnet

- **Seen**: @radman3362's ISP moved the line between networks
  ([#39](https://github.com/toreamun/opnsense-plugins/issues/39)), and so did our own ISP in July
  2026. @Hamermans tested four cases where only a part changed: another mask with the same router,
  a change at RENEW with the same address, a new address with a new router, and a change while the
  node was backup ([#122](https://github.com/toreamun/opnsense-plugins/issues/122)).
- **Shows**: the address, the mask and the router change independently. Our code compared the
  router with that of the *previous lease*, which a restarted or promoted node does not have.
- **Did**: with Follow on, every lease is compared with what is *configured* (1.18.3). A
  difference at the same address is confirmed by a second renewal first, because a changed prefix
  re-adds the CARP address and costs a short failover. 1.18.1 also looks for the gateway where
  OPNsense has kept it since 24.1; it had looked in the old place only. After 1.22.1 the prefix
  follows also when the address has moved already and only the prefix is left; until then such an
  update gave up.
- **Where**: `policy.py:reconcile_network`, `follow_update.php`; `test_lease_prefix.py`.
- **Certainty**: measured in the field, on our own line and on the bench.
- **Open**: an ACK without a mask leaves prefix and gateway alone in the settings (a `/32` VIP can
  still get a new gateway), while the default route in Enforce follows the router of the lease at
  once. It is only warned about when the router changed. Two servers that disagree about the mask
  could move the network back and forth; never seen. The second renewal stops it when they take
  turns, not when each answers twice.

### A server may shorten the lease and repeat its answer

- **Seen**: December 2026, our 300 s line. After a failover the ACK to an early renewal gave 250
  and 260 s, and the next ordinary one 300 s. One REQUEST drew four identical ACKs.
- **Shows**: use the time in each ACK, never the usual length. A reply nobody waits for is not by
  itself a sign of a fault.
- **Did**: nothing needed.
- **Where**: `lease.py:renewal_times`; row RCV-22.
- **Certainty**: measured. Whether the server sent four or the LAGG multiplied them is unknown.

### Starlink kept the IPv6 prefix through a new MAC and DUID

- **Seen**: the same /56 after a new DUID, a new MAC and a reboot of the dish, and both nodes
  renewed the same prefix at the same time with different identities. T1 75 s, T2 120 s, valid 300
  s; IPv4 is behind CGNAT (@whezzel,
  [#92](https://github.com/toreamun/opnsense-plugins/issues/92)).
- **Shows**: the prefix did not depend on the MAC, and changing the DUID did not change it. What
  it is tied to is not known; the dish is a guess. The address the WAN made for itself (SLAAC) did
  follow the MAC. A DHCPv6 identity shared by the nodes, our plan, may not be needed here. Other
  ISPs do tie the prefix to the DUID.
- **Did**: nothing built. IPv6 is still out of scope.
- **Certainty**: one user, within about ten minutes. Not tried after a long break.
- **Open**: anyone who builds IPv6 failover beside the plugin should know, from reading OPNsense's
  source: the DUID is not synced between the nodes, the default IAID follows the order of the
  interfaces in the configuration, and a new prefix renumbers every interface that tracks the WAN.

---

## MAC addresses, switches and network cards

### FreeBSD sends a VIP's traffic from the node's own MAC

- **Seen**: only CARP advertisements (and IPv6 neighbour advertisements) leave from the virtual
  MAC. All other traffic from the VIP leaves from the interface's own MAC, also with a static VIP
  and without this plugin. `carp_output` in FreeBSD's `ip_carp.c` shows it, and so do captures.
- **Shows**: the ISP sees two MACs. Most do not care. The next findings are about those that do.
- **Did**: we looked for a way to change it. No CARP setting does, VRRPv3 mode included. A pf
  `ether` rule does not survive OPNsense's filter reload. Changing the card's MAC on each
  transition resets a physical link and can start a new failover; it is published only as an
  unsupported script. An `ipfw` variant worked on the bench but was dropped, because its failure
  is a dead WAN on a node that is still master. What remains is the netgraph option below.
- **Where**: [ISPs that check the source MAC](isp-mac-binding.md); row WIRE-3.
- **Certainty**: measured and read in the source.

### Orange France drops traffic from any other MAC than the lease's

- **Seen**: after a failover the new master held the lease and sent with the right source address,
  but no reply came. When the user gave it the virtual MAC, traffic was back at once
  ([#110](https://github.com/toreamun/opnsense-plugins/issues/110)). With the option of 1.19.0 on
  both nodes, the promoted backup got the lease *and* traffic
  ([#131](https://github.com/toreamun/opnsense-plugins/issues/131), 24 November 2026).
- **Shows**: "lease held" and "traffic works" are two things; the status page can be green while
  nothing sent from the VIP arrives. On such a line the virtual MAC must **not** be set on both
  nodes. The same user had an 8-hour outage when several adapters used it.
- **Did**: **Send from the lease MAC while master**, experimental and off by default. We had first
  decided to build nothing (21 October), because of the `ipfw` variant's risk. The netgraph
  variant fails safely: without it the node sends from its own MAC, as before.
- **Where**: `vmac.py`, `VmacEgressRules.php`; [the plugin
  option](isp-mac-binding.md#the-plugin-option-experimental).
- **Certainty**: confirmed by one user on a VLAN interface in virtual machines, switching over
  with CARP maintenance mode. That Orange checks IP and MAC together is inferred from it.

### Some lines accept only one MAC per port

- **Seen**: three lines that accept one MAC and work when **both** nodes have the virtual MAC on
  the WAN; on the first two the lease worked without it, but no replies came: Comcast cable
  (@mumblepins), TDS fiber (@altmannj)
  ([#106](https://github.com/toreamun/opnsense-plugins/issues/106)) and Spectrum cable
  (@Antiarch5, [#131](https://github.com/toreamun/opnsense-plugins/issues/131)). Failover works on
  the first two with nothing to reset. The Spectrum user failed over with the MAC swap script, and
  then went over to the shared MAC, which held through a restart of the modem; the minutes that
  some clients needed after it were the DNS resolver, not the line. On the Spectrum line another
  device got nothing until the modem was restarted.
- **Shows**: a cable modem keeps the first MAC it hears until it is reset (DOCSIS specification).
  So the backup's own MAC must never reach it. This is the *opposite* of the advice for Orange,
  and no single setting suits both.
- **Did**: a section of its own in the guide. The MAC swap script and the option above must not be
  used there.
- **Where**: [Lines that allow only one MAC per
  port](isp-mac-binding.md#lines-that-allow-only-one-mac-per-port-cable-maxcpe1).
- **Certainty**: measured by three users. It was first thought to be a cable matter; the TDS line
  is fiber. The script had seemed to work at Spectrum, most likely because the master's frames
  reached the modem first (not measured).

### A lease test before the VIP is up proves too little

- **Seen**: the guide's pre-flight test passed on a line that later dropped all traffic from the
  VIP ([#106](https://github.com/toreamun/opnsense-plugins/issues/106)).
- **Shows**: the test runs with one MAC on the line. It proves that the line leases to that MAC,
  not that it forwards for two.
- **Did**: said so in the guide.
- **Where**: [single-IP guide, section 6](single-ip-wan-carp.md#s6).
- **Certainty**: measured on one line.
- **Open**: the status page could test it: the gateway answers ARP, but a ping from the VIP gets
  no reply. Not built.

### A backup that sends DHCP takes the master's traffic

- **Seen**: the virtual MAC moved to the backup's port in the switch's own table at every T1, and
  the WAN stopped until it moved back. A config sync made it worse, because the backup's keeper
  started over (@jdelforno, [#99](https://github.com/toreamun/opnsense-plugins/issues/99)).
- **Shows**: ordinary MAC learning is enough; it needs no ISP. Any frame from the shared MAC on
  the backup hurts. Until then we had thought of warm leases on both nodes as the point of the
  plugin.
- **Did**: since 1.14.0 a backup's keeper sends no DHCP and no ARP nudge, and there is no setting
  for it. (A node that cannot read its role does send DHCP.) It was never needed: both nodes are
  one client with one lease. The price is that a backup does not know how old the lease is
  ([#102](https://github.com/toreamun/opnsense-plugins/issues/102), closed because it renews at
  once when promoted).
- **Where**: `keeper.py:_passive_backup_step`;
  `test_keeper_loop.py::test_backup_takes_passive_path_and_never_transmits`; row WIRE-8.
- **Certainty**: measured by the user in the switch.
- **Open**: a promoted node does not know if its lease ran out long ago, and tries to renew it for at
  least T2 - T1 before it starts over (row REN-6). A node older than 1.14 still sends as backup, so
  upgrade the backup first.

### Some Intel cards drop the peer's CARP advertisements

- **Seen**: with the virtual MAC on both nodes and Intel X722 ports passed through to OPNsense,
  each node saw only its own advertisements, and both became master. With Intel i350 ports it
  worked. It also worked with the X722 owned by the Proxmox host, a virtio card in OPNsense, and
  source pruning turned off on the host; with a `post-up` line that survives reboots (@Fmt662,
  [#142](https://github.com/toreamun/opnsense-plugins/issues/142)).
- **Shows**: the card discards received frames that carry its own MAC as the source, before
  FreeBSD sees them. We found no way to turn it off in FreeBSD.
- **Did**: the guide says how to recognise it and gives two ways out.
- **Where**: [Network cards that drop the peer's
  advertisements](isp-mac-binding.md#network-cards-that-drop-the-peers-advertisements).
- **Certainty**: the X722 was measured by the user. X710, XL710 and E810 are only read in driver
  source.

### MAC learning must be on in the switch

- **Seen**: the same user had calls that dropped with **Enforce** and seemed fine with
  **Observe**. The cause was in the switch: MAC learning had been turned off on the WAN VLAN
  during an earlier test ([#142](https://github.com/toreamun/opnsense-plugins/issues/142)).
- **Shows**: with a shared MAC the switch must be able to learn which port is the master's. Also:
  a setting that seems to turn a fault on and off is not proof that it is the cause. We had
  suspected Enforce, and tested it before we answered.
- **Did**: told in the issue; see [the re-assert
  finding](#the-once-a-minute-re-assert-loses-no-packets) for the bench run.
- **Where**: [ISPs that check the source
  MAC](isp-mac-binding.md#network-cards-that-drop-the-peers-advertisements).
- **Certainty**: the user's own finding. Why Observe seemed better is not explained.

### Unicast CARP cannot work with a shared MAC

- **Seen**: with a peer address on the VIP, the advertisement is sent to the peer's MAC. If both
  nodes have the same MAC, that is also the sender's.
- **Shows**: a normal switch never forwards such a frame to the other port, so both nodes become
  master. Use multicast (an empty peer address).
- **Did**: a requirement in the guide for lines with one MAC per port.
- **Certainty**: reasoning about how a switch works. We have **not** tested it. The user in
  [#142](https://github.com/toreamun/opnsense-plugins/issues/142) saw unicast fail, but with a
  card that also dropped multicast.

### The netgraph rewrite: what the bench taught us

- **Seen** (October and November 2026, virtio cards, FreeBSD 15.1):
  - The first command decides what an interrupted build costs. With the `in` hook first the node
    loses the master role and the peer takes over. With `out` first it stays master with a dead
    WAN.
  - A master that hears its own advertisement gives up the role at once. That is what happens if a
    hook is removed instead of the whole node being shut down.
  - NetFlow capture uses the same two netgraph hooks, so the two cannot share an interface.
  - `ng_ether` is loaded only where something else uses it. One production box had misled us.
  - All frames are rewritten, those of other CARP groups on the interface included. The plugin
    therefore refuses an interface with more than one group.
  - December 2026, OPNsense 26.1.11, in one of ten role changes: the rewrite was removed on the
    old master about a second after the change. Its own DNS queries still went out from the
    lease's MAC and drew the switch port back to it, so about 0.4 s of a ping to the VIP was lost. The CARP
    hook, which removes it first as a rule, had not logged the removal; the keeper did it.
- **Shows**: a failover is a better failure than a deaf master.
- **Did**: `in` first, all in one `ngctl` session, removal by shutting the node down, and refusals
  with a reason. A service stop removes the rewrite also on a master: a few seconds from the own
  MAC are better than a rewrite left behind on a backup.
- **Where**: `vmac.py:_build_script`; `test_vmac.py::test_build_script_is_order_b_in_one_session`.
- **Certainty**: measured with a prototype and with the plugin. The switch-over times of a few
  milliseconds were measured with the prototype only. Why the removal was late on 26.1 is a
  reading of the captures.
- **Open**: why the hook came late or not at all in that role change. Not tested on physical cards at gigabit speed, with lagg, or with Suricata in IPS
  mode. The rewrite turns checksum and segmentation offload off on that interface while it is
  active (read in the source); OPNsense has them off by default.

### An interface that is made again leaves the keeper deaf

- **Seen**: read in a review, December 2026. When an interface is removed and made again under a
  running keeper (a network card that is detached and comes back, a VLAN on top of it), FreeBSD
  detaches the capture and its next read fails with ENXIO (`bpfdetach` and `bpfread` in `bpf.c`).
  A link that only goes down and up does not do this. OPNsense does not restart the keeper then.
- **Shows**: the keeper looked at its capture only before it sent DHCP. A master's ARP nudges
  failed until T1, which can be hours away, and a master demoted while it waited for T1 did not
  hear the new master's ACK.
- **Did**: from 1.21.0 every upkeep round, about every 30 s, restarts a capture that has died.
  A capture that cannot start fails without an exception and leaves no descriptor behind.
- **Where**: `keeper.py:_maintenance_tick`, `capture_bpf.py:_read_loop`;
  `test_keeper_capture.py::test_a_capture_that_dies_between_renewals_is_restarted_in_the_upkeep`;
  row WIRE-7.
- **Certainty**: the deaf keeper is read in the source of FreeBSD and OPNsense, and no user has
  reported it. The bench could not show it: when the WAN card is detached and comes back, the node
  also loses the CARP role, and the promotion after that restarts the capture in older versions too.
  That was seen in two ways of bringing the card back, on 25 December 2026. The change matters when
  a capture dies and no promotion follows: on a node that stays master, or stays backup (1.20.0 did
  neither). A unit test covers it.

### The new master announces the VIP from its own MAC

- **Seen**: at a failover on the bench the promoted node sent one gratuitous ARP for the VIP with
  its own MAC as the Ethernet source. CARP advertisements show only the virtual MAC, so a node
  cannot learn the peer's own MAC by listening.
- **Shows**: a normal failover looks just like someone else using our address.
- **Did**: the detector for address conflicts was removed in 1.5.0 and must not come back in that
  form. It would need the peer's MAC from the configuration.
- **Where**: rows WIRE-2, WIRE-3 and SEL-6.
- **Certainty**: measured once (July 2026). A later run saw no such frame, but did not prove that
  a failover had taken place.

---

## The DHCP client

### Why we do not use dhclient

- **Seen**: FreeBSD's `dhclient` has no setting for the client's hardware address. It always uses
  the interface's own MAC. Only option 61 can be set.
- **Shows**: it cannot hold a lease for the CARP virtual MAC unless the interface itself has that
  MAC.
- **Did**: a DHCP client of our own, first with scapy, since 1.13.0 only straight on `/dev/bpf` (a
  choice since 1.9.0). The price is that every detail of the RFC must be earned one by one, which
  is why the [RFC matrix](rfc-matrix.md) exists.
- **Certainty**: read in the manual pages of FreeBSD 14.3.

### Broadcast renewals rested on a premise nobody had tested

- **Seen**: RFC 2131 (section 4.4.5) and `dhclient` send RENEW straight to the server. We sent it
  as a broadcast "by design", so that the reply would be a broadcast too. That made sense in
  version 1.0, when both nodes sent. It lost its reason when the backup went quiet, and nobody
  noticed. The RFC also says that the reply to a renewal goes straight to the client whatever the
  broadcast flag says, when no relay is involved (section 4.1).
- **Shows**: "deviates by design" is only worth something with a tested premise. It took
  [#128](https://github.com/toreamun/opnsense-plugins/issues/128) to find it.
- **Did**: the RFC matrix has a column for the premise and one for its test. A direct RENEW is
  written and tested on the bench: with a server that ignores broadcasts, with one that ignores
  direct requests, through a router, and with a server that is away at T1. It is in 1.21.0,
  and a real line that never answered the broadcast ones answers it.
- **Where**: `dhcpclient.py:renew`; `test_unicast_renew.py`; rows REN-1, REN-2 and DSC-2.
- **Certainty**: the bench part is measured: a server that drops broadcast renewals costs the old
  code the lease, and the new code renews at once.
- **Open**: a direct reply reaches only the master's switch port, so a backup does not hear a
  change of address given in it. A server may send such a reply to a broadcast renewal too. See
  [Two addresses for three seconds](#two-addresses-for-three-seconds-give-two-masters).

### The lease was given up at T2

- **Seen**: the keeper gives the lease up at T2, with an eighth of it left when the server sets no
  T2 of its own; on the Orange line 14 hours. The log said "lease expired".
- **Shows**: a server that is away for a while costs the lease earlier than it must. RFC 2131
  keeps it until it expires. On the Orange line the early DISCOVER happened to be what helped.
- **Did**: 1.20.0 says in the log what happened. Decided on 23 December 2026 and in 1.21.0:
  keep the lease until it expires, alternate REBIND and DISCOVER from T2, and
  forget the old lease only when a new one is confirmed. An early DISCOVER *instead* of the lease was
  rejected: a master without a lease loses its default route in Enforce if the first DISCOVER does
  not bring a new one.
- **Where**: `renewal.py:_retry_plan`, `renewal.py:_ask_until_expiry`;
  `test_lease_until_expiry.py`; rows RBD-1, TMR-5 and TMR-8.
- **Certainty**: measured on the bench. No real line has shown a lease kept past T2 yet.

### A short backup spell made the keeper give up a valid lease

- **Seen**: simulated in a review of the renewal code, December 2026. A backup does not see the
  master renew, so it forgot how old its lease was, and after a promotion it asked for T2 - T1
  from then. With the server away, a role change of 40 seconds made it give up an hour's lease 30
  minutes early. Older than 1.20.0, but hidden while the lease was given up at T2 anyway.
- **Shows**: not knowing the age is not knowing nothing. The expiry from the node's own last ACK
  still holds as the earliest one, as the master's renewals normally move it later. (A server can
  shorten a lease, see [above](#a-server-may-shorten-the-lease-and-repeat-its-answer); the keeper
  then asks for that much longer.)
- **Did**: from 1.21.0 the keeper gives such a lease up at that expiry or T2 - T1 after the
  promotion, whichever is later.
- **Where**: `lease.py:forget_age`, `renewal.py:_retry_plan`;
  `test_lease_timing.py::test_a_backup_spell_does_not_shorten_the_lease`; rows REN-6 and TMR-5.
- **Certainty**: simulated and unit tested; not seen on a real line.
- **Open**: the other way is kept as it was: after a spell near or past the expiry the lease is
  still tried for T2 - T1, as the master may have renewed it.

### The lease clock must be a clock

- **Seen**: up to 1.19.2 the keeper counted its own sleeps. The work between them added up, always
  to the late side: on the Orange line T2 came 40 minutes late with 1.19.1. A clock set back by
  NTP could hold the wait for a reply for as long as the step. A virtual machine that had been
  paused could go on renewing a dead lease.
- **Shows**: a lease needs a point in time from its own REQUEST, on a clock that only goes
  forward.
- **Did**: 1.19.3 counts from the first REQUEST on the monotonic clock. A keeper woken after T2
  makes one REBIND attempt (up to three REQUESTs); woken after the expiry it sends only DISCOVER.
  1.21.0 counts the ARP nudge's interval and the wait between two link returns the same way: a
  wall clock set back two hours stopped the nudges for two hours.
- **Where**: `lease.py:deadlines`;
  `test_lease_timing.py::test_t1_is_counted_from_the_request_that_obtained_the_lease`; rows TMR-2,
  TMR-4 and TMR-5.
- **Certainty**: measured on the bench; the nudges with a fake clock.
- **Open**: the limit on how often a follow may run still uses the wall clock, as it has to
  outlive a restart; a time ahead of now is ignored. The lease of a followed address is counted
  from when it was taken over, not from its REQUEST.

### Of two answers the last one won

- **Seen**: found in a review. The keeper had room for one unread reply. When two servers answer
  the same broadcast REQUEST, one with an ACK and the other with a NAK, and one read of the
  capture has both, the keeper saw only the NAK and dropped a lease that had just been extended.
  In the other order the ACK hid the NAK; now that NAK counts, as in `dhclient`. A late OFFER could hide an ACK the same way, which cost
  a new REQUEST after 4 s.
- **Shows**: a broadcast can have several answers, and their order carries meaning. `dhclient`
  takes them one by one, and a NAK that comes when it is bound again is discarded.
- **Did**: from 1.21.0 the replies are queued and taken in order; the first that fits counts. A
  reply that is in before the wait begins is read at once, and not up to a second later. A reply
  to the exchange before, or one read after the lease ran out, is not taken.
- **Where**: `exchange.py:_next_reply`;
  `test_reply_queue.py::test_an_ack_with_a_nak_right_behind_it_keeps_the_lease`; rows RCV-8 and
  RCV-22.
- **Certainty**: shown with a test; no user has reported it.

### A time without a date read as no renewal

- **Seen**: @xontik had a lease of three days. The log said "expires ~15:44" at 15:44, and then
  nothing: a renewal that changes nothing is logged at debug level only. It read as if the keeper
  did not renew ([#128](https://github.com/toreamun/opnsense-plugins/issues/128)). When an acquire
  failed, the log did not say if the server was silent or had offered an address.
- **Shows**: the INFO log is what a user has, so it must say what comes next.
- **Did**: from 1.21.0 a time on another day has its date, the lines about a new lease also say
  when it is renewed, and a failed acquire says what was sent and heard.
- **Where**: `util.py:clock_at`, `keeper.py:_lease_times_text`, `lease.py:summary`.
- **Certainty**: the user's log.

### dhclient's pauses between renewals have no fixed limit

- **Seen**: simulated from its source (26.7.10): the median pause is 13 s on a 300 s lease and 37
  s on a 3-day one, but the longest are 90 s and 17.6 hours. On a 300 s lease, 19 % of the runs
  never sent a broadcast at all before the lease ran out. The RFC's own rule (half the time left,
  at least 60 s) gives a 300 s lease three requests in all. The keeper's constant pace gives about
  15000 on an unanswered 3-day lease with the default timers, and up to 21000 with Orange's.
- **Shows**: neither is a model for us. `dhclient` leaves too much to chance on short leases, the
  RFC rule is too sparse for them, and our own pace is far too dense on long ones.
- **Did**: decided on 23 December 2026 and in 1.21.0: pauses of about 10,
  20, 40, 80 and 160 s, then at most 5 minutes, never more than half the time left.
- **Where**: `renewal.py:_RetryPauses`, `constants.py:RETRY_PAUSE_MAX`; rows TMR-6 and TMR-7.
- **Certainty**: calculated and simulated, never captured from a real `dhclient`.

### A long outage overflows the secs field

- **Seen**: a counter of seconds since the first request passes 65535 after 18.2 hours. The wait
  between T1 and T2 on a 3-day lease is 27 hours with the default timers, and more on the Orange
  line.
- **Shows**: written the obvious way, the fix for a constant `secs` would have stopped all sending
  late in a long outage.
- **Did**: 1.19.3 counts and stops at 65535, as `dhclient` does.
- **Where**: `test_codec.py::test_bootp_request_carries_secs`; row FR-6.
- **Certainty**: calculated. The counting itself was measured on the wire.

### Ask for every option you need

- **Seen**: until 1.6.1 the keeper sent no parameter request list. Many servers return only what
  is asked for (RFC 2132 section 9.8), and a follow needs both mask and router.
- **Shows**: without the list a follow can silently become "address only".
- **Did**: the keeper always asks for its own options. Request Options *adds* to them, while in
  OPNsense's own page a new line replaces the list.
- **Where**: `constants.py:OWN_REQUEST_CODES`; row OPT-2.
- **Certainty**: reasoning; we know of no server that did it to us.

### INIT-REBOOT first after a start

- **Seen**: one broadcast REQUEST for the known address brings the lease back in milliseconds on
  our lines, also when the plugin was upgraded on a running master: 0 of 60 pings lost.
- **Shows**: a restart need not cost the lease or the route, and no lease file is needed.
- **Did**: one short try (two REQUESTs), then DISCOVER, since 1.8.0. It also shows a refusal, see
  [An ISP can refuse one MAC](#an-isp-can-refuse-one-mac-and-serve-another).
- **Where**: `dhcpclient.py:init_reboot`; rows IRB-1 to IRB-5 and TMR-14.
- **Certainty**: measured. Orange does not always answer it, which costs about 10 s at a start.

### The link coming back is the best signal there is

- **Seen**: after an ONT power cycle OPNsense's own client had its address at once, while the
  keeper sat in a pause of up to 300 s
  ([#45](https://github.com/toreamun/opnsense-plugins/issues/45)).
- **Shows**: a long pause without looking at the link is an outage of its own.
- **Did**: 1.7.0: the pause grows to 45 s (give or take a quarter), and without a lease the keeper
  looks at the link every 3 s. Polling and not an event: OPNsense has no plugin hook for link up,
  and its events need not name the interface the keeper uses, such as a VLAN on the port that went
  down. The keeper tries at once when the link returns. If that fails, the pause starts again from
  its shortest and not from zero, because the link is up some seconds before the line answers.
- **Where**: `keeper.py:_take_link_return`, `constants.py:REDORA_BACKOFF_MAX`;
  `test_keeper_loop.py::test_take_link_return_edge`; row WIRE-6.
- **Certainty**: measured; about 6 s to a new lease on the bench.

### We do not check whether the address is in use

- **Seen**: RFC 2131 wants a client to test an offered address and to DECLINE it if someone
  answers.
- **Shows**: here someone *does* answer: the CARP master. A DECLINE would destroy our own lease.
- **Did**: left out on purpose.
- **Where**: rows SEL-6 and DCL-1. `dhclient`'s own script does no check either.
- **Certainty**: reasoning, supported by [the announcement seen on the
  bench](#the-new-master-announces-the-vip-from-its-own-mac).

### The address stays after the lease has expired

- **Seen**: an outage of an ISP's DHCP server was ridden out because the VIP stayed and traffic
  still flowed. RFC 2131 (section 4.4.5) says that a client must stop using the address.
- **Shows**: to remove it turns a dead DHCP server into a dead WAN, and removing a CARP address
  also disturbs the pair.
- **Did**: kept, decided again on 23 December 2026. In Enforce a node without a lease does give up
  its default route.
- **Where**: rows TMR-8 and TMR-13.
- **Certainty**: one field outage, thinly recorded. On a line that filters on leases, holding the
  address does not help.
- **Open**: if the ISP gives the address to another customer meanwhile, both use it.

### RELEASE goes out in a broadcast frame

- **Seen**: the IP destination is the server (everyone, if the ACK did not name it), the Ethernet
  destination is everyone. A server behind a router may never get it.
- **Shows**: it matters little: in service the keeper sends RELEASE only when a lease policy that
  enforces the reservation refuses another address. An ordinary stop sends none, on purpose, so
  that the lease is still there after a restart.
- **Did**: kept, decided on 23 December 2026. Take it up again if someone reports that the server
  keeps offering the wrong address.
- **Where**: `dhcpclient.py:release`; row REL-2.
- **Certainty**: read in the code. What routers do with it is not known.

### VLAN priority must be set on our own socket

- **Seen** (bench, FreeBSD 14.3): our frames go past the firewall, so a pf rule that sets the
  priority does not touch them. One call on the capture device covers all we send. With the
  tunable `net.link.vlan.mtag_pcp` at 0 the kernel drops the priority without an error. On an
  interface that is not a VLAN the frame gets a VLAN 0 tag. The tag does not show in a capture on
  the VLAN interface, only on its parent.
- **Shows**: a wrong tunable looks just like an ISP fault.
- **Did**: 1.17.0 sets it, and the status page warns about the tunable. If the call fails, the
  keeper goes on without priority and raises a warning, because stopping would cost the master its
  route.
- **Where**: `capture_bpf.py:_set_vlan_pcp`, `status.py:vlan_mtag_pcp`; row WIRE-4.
- **Certainty**: measured.

### DHCP options are credentials

- **Seen**: Orange's option 90 is made from the user's login. Other ISPs put a login in option 61.
  Values given to the daemon as arguments were visible to every local user in the process list.
- **Shows**: treat every option value as a password.
- **Did**: 1.16.0 reads them from a file that only root and the `wheel` group can read. The
  keeper's log and the status page show the code and the length. A capture file from a user can
  hold them too, so ask for the text output without options.
- **Where**: `keeperconf.py`, `DhcpOptions.php`.
- **Certainty**: measured.

---

## CARP and the pair

### Two addresses for three seconds give two masters

- **Seen**: on the bench the backup promoted itself about 3.3 s after the two nodes began to hold
  different addresses for the VIP.
- **Shows**: the check value in a CARP advertisement covers the VIP's address. The nodes must
  change it at nearly the same time. The first version's claim, that they need no contact, was
  wrong.
- **Did**: a backup listens for the master's ACK and follows in the same exchange, if it hears the
  ACK and the checks for a follow accept it.
- **Where**: `keeper.py:_on_dhcp_reply`, `policy.py:process_peer_ack`; [single-IP guide, section
  3](single-ip-wan-carp.md); row RCV-16.
- **Certainty**: the 3 seconds are measured.
- **Open**: up to 1.20.0 this does **not** work for a backup that has never held the lease since
  its keeper started, which is the normal state of a backup. The keeper compares with its own
  lease and has none. Measured on two nodes, 23 December 2026: it heard the ACK, did not follow,
  became master with the old address after 2.5 s, asked for itself and had the new one after 3.4 s.
  1.21.0 compares with the configured address: the nodes then disagreed for
  0.12 s. When the server answers the master alone, the backup cannot hear it, and they disagree for
  3.3 s with the fix and 3.5 s without. We accept that: the new address was in service on a master
  after 3.7 to 3.8 s in all four runs, because CARP starts over when the address changes. The
  alternatives (a broadcast renewal first, or a channel between the nodes) cost more than they
  give. One run of each case. A backup that has been master refused the ACK when the ISP moved the
  line to another DHCP server as well: it compared with the server it remembered. Simulated, both
  nodes were master for 4.5 s when the new server refused the old address, and 23.5 s when it
  answered only a DISCOVER. From 1.21.0 a backup takes the master's ACK from any server, and both
  are 0 s; the checks of the address itself still apply. The price is a server that gives the new
  address in its answer to a RENEW: the master refuses that until its REBIND, and both nodes are
  master for 8 s instead of 4.5, as already with a backup that never had the lease.

### Fail over on loss is never triggered

- **Seen**: bench, 22 December 2026: a master without a lease was marked for demotion and the
  plugin's CARP hook said so, but nothing happened. When OPNsense's own script was run by hand,
  the node was demoted. After a reboot the hook ran before the keeper had started, and the node
  stayed demoted.
- **Shows**: OPNsense runs these hooks only at boot. A service must ask for a new check itself,
  and the plugin never did. The lease policy **Enforce reservation and fail over on loss**
  had therefore never done what its name said, from 1.0 on. All it did was harm after a reboot.
- **Did**: removed the policy and the hook in 1.22.0. A keeper that had it enforces. The upgrade
  takes back a demotion the hook had left. A repair would have needed a brake: with the ISP down,
  both nodes would lose the lease in turn and hand the role back and forth, by our reckoning about
  once a minute. It would also have needed something outside the keeper to ask for the check, as
  one that hangs cannot. And it helps only against a fault in one node (the next finding).
- **Where**: `+POST_INSTALL.post`, `LegacyKeeperFields.php:leasePolicy`;
  `test_package_scripts.py`, `test_migration.php`, `test_settings.php`; row TMR-8.
- **Certainty**: measured. We had read the documentation as if OPNsense called the hook regularly.

### Failover does not help against the ISP

- **Seen**: both nodes use the same MAC and identity, so the server sees one client.
- **Shows**: if the server is down or refuses us, the peer gets the same answer. A failover helps
  when *one node* is broken while its link is up. A link that the node *sees* go down needs no
  help from us. With a switch between the node and the ONT, physical or virtual, the node does not
  see it, and CARP does not move
  ([#110](https://github.com/toreamun/opnsense-plugins/issues/110)).
- **Did**: that is one reason why the policy above was removed and not repaired.
- **Where**: [single-IP guide, 9.4](single-ip-wan-carp.md#s9).
- **Certainty**: reasoning.

### The demotion counter is global and additive

- **Seen**: one user's node had `net.inet.carp.demotion` at -240, after a demotion had been undone
  twice. On the bench, writing 0 changed nothing, because the value is *added*. pfsync adds 240
  for a while after a start.
- **Shows**: a demotion counts for every VIP of the node, not only the WAN's. A direct write
  drifts. A failover test in the first minutes after a boot says little.
- **Did**: the plugin never writes the counter. The status page
  shows the value, and from 1.22.0 it warns when the value is below zero.
- **Where**: `status.py`, `status.volt` (`demotionCell`).
- **Certainty**: measured.
- **Open**: OPNsense's own script reads the counter
  as bits, and takes such a value to mean that the service demotion is set: with all services well
  it then lowers the counter further (read in the source, not tried).

### The first node up after a power cut is right to lead

- **Seen**: it looked as if a rebooted backup had taken the lease from a working master. Both
  nodes had restarted, and the backup was up three minutes before the other. On the bench a backup
  that boots beside a working master sends nothing.
- **Shows**: compare both nodes' boot times before you suspect CARP.
- **Did**: a guard that waits after boot was considered and rejected: it would have delayed the
  lease in just this case.
- **Where**: [single-IP guide, 9.4](single-ip-wan-carp.md#s9).
- **Certainty**: measured.

### Losing the SYNC link does not swap the roles

- **Seen**: a backup that came back over a dead SYNC link was demoted further and stayed backup.
  The master was not touched.
- **Shows**: pfsync punishes only the node that is out of sync. What you lose is the connections
  in the *next* failover.
- **Did**: no setting for it. An earlier warning in the guide was corrected.
- **Certainty**: measured on the bench.

### A changed VHID leaves both keepers passive

- **Seen**: the keeper gets its VHID when the settings are applied. If the VHID of the CARP VIP is
  changed in OPNsense and Apply is not pressed on the plugin's page, the keeper looks for a VHID
  that is gone and takes the answer as "not master".
- **Shows**: "not there" and "backup" are two answers. Neither node renews, and nothing warns. A
  new VHID is also a new MAC, and so, with the default client identifier, a new client to the ISP.
- **Did**: from 1.22.0 the banner says to press Apply when it has lasted five minutes, also for an
  enabled keeper that `keeper.conf` does not have. To apply it automatically was
  rejected (it would change the identity unasked, and at different times on the two nodes), and so
  was to treat it as an unknown role (both nodes would send).
- **Where**: `KeeperHealth.php:unapplied`, `carp.py:CarpVipWatch`; `test_keeper_health.php`,
  `test_status_banner.php`.
- **Certainty**: measured on the bench: the VHID changed without Apply, the VIP taken off, and CARP
  turned off with OPNsense's own button, which also takes the VIP off.

### Losing the WAN link acts through the CARP role

- **Seen**: with the link down the keeper logged "backup" and was quiet. With the link up it was
  master after about 3 s and had a lease about 10 s after the link.
- **Shows**: with CARP a link that goes down moves the role first. The keeper's own handling of
  "no link while master" is seldom reached. Our test had assumed the opposite and failed for that
  reason.
- **Did**: nothing in the code. The test now proves its starting point.
- **Where**: row WIRE-6.
- **Certainty**: measured on the bench.

### How fast a failover is

- **Seen**: our 300 s line, December 2026: the new master had an ACK about 55 ms and its default
  route about 80 ms after the promotion, and no ping was lost, at one ping every 4 to 5 s. @Fmt662
  loses one or two pings. With an LTE backup in a gateway group, @xontik's traffic stays on LTE
  until OPNsense marks the WAN gateway as up again.
- **Shows**: on a line that answers at once, DHCP is not what a failover waits for. In Enforce the
  default route needs a lease. A node that has held it before puts the route back at once; one
  that has not waits for a lease first; where the ISP is slow, as on 1 December in [the Orange
  case](#orange-france-does-not-answer-our-broadcast-renewals), that is half a minute. With a
  gateway group it waits for the monitoring.
- **Did**: nothing needed.
- **Where**: `keeper.py:_on_carp_promote`; [single-IP guide, section
  10](single-ip-wan-carp.md#s10).
- **Certainty**: measured, but a break of less than a few seconds would not have shown in our
  pings.

---

## Routes and gateways

### Both nodes had a default route

- **Seen**: July 2026, our own pair: the backup had a default route it could not use and announced
  it with BGP. The network chose the right node only by an accident in how the two routes were
  made. OPNsense installs a default route through the first usable gateway, also when that gateway
  is not marked as default. Of the gateway's own settings only **Mark Gateway as Down** or
  disabling it stops that.
- **Shows**: gateways are synced and equal on both nodes, so they cannot say "only the master".
- **Did**: 1.11.0 lets the keeper own the default route by role and lease. The rule is that a
  missing default is better than a wrong one.
- **Where**: `route.py:DefaultRouteReconciler`; [single-IP guide, section
  8](single-ip-wan-carp.md#s8).
- **Certainty**: measured.
- **Open**: if the nodes cannot see each other, both are master, and both have a default if both
  have a lease. Marking the gateway as down does not remove a default that is already there: we
  saw it on our backup, and OPNsense's source says the same (`system_routing_configure` skips a
  family without a usable gateway). It is only not put back if it is lost. The guide said until
  December 2026 that a live master would lose it.

### A gateway group is too slow for the backup's default

- **Seen**: a maintenance test: the gateway group did not switch the promoted node's default route
  until the gateway monitoring had caught up, and the site was without internet.
- **Shows**: monitoring always lags behind the CARP event.
- **Did**: rejected in the guide. Backup egress was built instead.
- **Where**: [single-IP guide, 7.1](single-ip-wan-carp.md#s7-1).
- **Certainty**: measured, without numbers.

### A restart must not take the master's route away

- **Seen**: **Observe** on our own pair showed that each planned restart of the keeper would
  delete the master's default route and put it back seconds later. The first fix covered two of
  three places, and it still happened. On the bench, `route change` replaced a route without a
  gap, and left the old one alone when the new gateway could not be reached.
- **Shows**: Observe is worth running first. Look for *every* place where a pattern occurs.
- **Did**: at start and stop only a node that is not master, or cannot read its role, removes the
  route (1.11.2). Changes use `route change`, and the result is read back from the table. The
  price: if the service is stopped for good on a master, the route stays.
- **Where**: `route.py:withdraw_unless_master`.
- **Certainty**: measured, and read in the kernel source.

### FRR and the kernel can disagree about the default route

- **Seen**, in both directions, on our own pair:
  - After a short WAN outage FRR had lost the default the kernel still had, and stopped announcing
    it. `route change` to the same gateway made FRR see it again; reloading FRR did not.
  - After a node had been master for under two minutes, FRR kept a default the kernel had deleted,
    and went on announcing it. Only a full stop and start of FRR helped.
- **Shows**: a correct routing table on the node does not prove that the network knows.
- **Did**: for the first case the default is set again at each promotion and otherwise once a
  minute (1.13.7).
- **Where**: `route.py:_resync_default`, `constants.py:DEFAULT_ROUTE_RESYNC_INTERVAL`;
  `test_route.py::test_request_resync_resyncs_owned_default`.
- **Certainty**: both were measured, the first also reproduced on the bench. The cause of the
  second is not known.
- **Open**: the second case. Backup egress made it harmless for us, at the price of one extra hop.

### The once-a-minute re-assert loses no packets

- **Seen**: bench, 19 December 2026, 1.19.2: ten minutes in **Enforce** with 11 re-asserts and
  five in **Observe**, with UDP every 20 ms and a TCP session, from the firewall and from a LAN
  client: 0 of 90000 packets lost, no TCP stall over 200 ms.
- **Shows**: it was a fair suspect in
  [#142](https://github.com/toreamun/opnsense-plugins/issues/142), being the only visible
  difference between the two modes, and it was innocent.
- **Did**: no change.
- **Certainty**: measured on virtio cards at a low rate.

### Enforce was built for one WAN

- **Seen**: @hieronymousch runs Verizon fiber and LTE with a keeper on each, and reports that
  basic connectivity and internet for the backup work; failover was still to be tested. Asked for
  priorities between them, we read the code: with Enforce on the fiber, LTE does not take over the
  default route. If the line is dead but the lease is valid, the route stays. If the lease is
  lost, the keeper removes whatever default route there is, also one through LTE
  ([#143](https://github.com/toreamun/opnsense-plugins/issues/143)).
- **Shows**: Enforce fits a single WAN with one address. With a gateway group, leave it off.
- **Did**: said so in the guide.
- **Where**: `route.py:_withdraw`; [single-IP guide, section 8](single-ip-wan-carp.md#s8).
- **Certainty**: read in the code, not tested with two lines.
- **Open**: whether to build priorities waits for how the user wants it to work. The code has a
  place for a check that the line is alive, but no such check.

### A new master without a lease has no default route in Enforce

- **Seen**: bench, OPNsense 26.7, with the DHCP server silent. The role moved to a node that held no
  lease of its own: it had the VIP but no default route for the whole 90 seconds of silence
  (25 December 2026 and 1 January 2027). A keeper restarted on the master kept the default route
  for a minute, then gave up getting the lease back and removed it (1 January 2027). In both cases
  the route was back within seconds of the server's return.
- **Shows**: Enforce installs a route only for a lease the node holds itself, and a keeper that
  starts does not know how long the earlier lease was good for.
- **Did**: kept, decided on 1 January 2027. To use the gateway from the configuration meanwhile
  would announce a route on a guess: the lease may have run out or been refused, and no time limit
  has a good reason behind it. The guide says not to restart the keeper while the server is away.
- **Where**: `route.py:reconcile`, `keeper.py:_maintain_step`;
  [single-IP guide, section 8](single-ip-wan-carp.md#s8).
- **Certainty**: measured, twice for the role change and once for the restart.

### A backup can reach the internet through a CARP VIP

- **Seen**: with two half routes (`0.0.0.0/1` and `128.0.0.0/1`) through the LAN's CARP VIP our
  backup had internet without loss. The pair was not announced with BGP, and Enforce left it
  alone.
- **Shows**: a VIP means "whoever is master", so it follows a failover by itself. A peer's own
  address does not: config sync gives both nodes the same value, which on one of them is its own.
- **Did**: backup egress (1.12.0). It touches only routes with its own next hop, because a full
  tunnel VPN uses the same two routes. A gateway that is the node's own address is refused.
- **Where**: `backup_egress.py:_gateway_is_own`; [backup egress](backup-egress.md).
- **Certainty**: measured on our pair and on the bench.
- **Open**: in [#142](https://github.com/toreamun/opnsense-plugins/issues/142) the log said "this
  node's own address" for a gateway that the user says is a CARP VIP. A node that is backup on the
  WAN but master on the LAN says that, as the code looks only at where the kernel would send the
  packet. Whether that was the case there is not known. An upgrade of the plugin takes the
  backup's own internet away for about two seconds.

---

## OPNsense, configd and packages

### Saving on the master changes nothing on the backup

- **Seen**: a MAC override cleared on the master was gone from the backup's page, but the backup's
  keeper went on using it (@jdelforno,
  [#95](https://github.com/toreamun/opnsense-plugins/issues/95)).
- **Shows**: saving on the master does nothing on the backup. OPNsense copies the settings only
  from System, High Availability, Status, or with the cron job "HA update and reconfigure backup",
  and those restart the keepers they know of. So a keeper that restarts on the backup every night
  is normal.
- **Did**: the documentation, which had promised more. We first answered that a save is synced,
  and that the cron job does *not* restart keepers. Both were wrong, and were corrected after
  reading the source and watching a pair.
- **Where**: `src/etc/inc/plugins.inc.d/carpvipdhcp.inc`; [single-IP guide,
  6.3](single-ip-wan-carp.md#s6-3).
- **Certainty**: measured and read in the source.
- **Open**: "Synchronize and reconfigure all" does not start a keeper that is *new*: OPNsense
  fetches the list of services before it syncs. The cron job fetches it afterwards. Shown with
  OPNsense's own code in three versions, with configd replaced by a recorder; not with two nodes.

### Syncing the virtual IPs overwrites the address on the other node

- **Seen**: our own documents said both that the CARP VIP is synced and that it is not.
- **Shows**: OPNsense can do either. With **Virtual IPs** ticked it copies every CARP VIP, with
  address, mask and password, and adds 100 to the skew (254 at most). It finds the VIP to replace by interface
  and VHID, so an old address on the sending node replaces a newer one that the other node has a
  lease on. **No XMLRPC Sync** on the VIP keeps it out, but only when set on both nodes: with it
  on the sender alone, the VIP is deleted on the other node.
- **Did**: one answer in the documents: keep the followed VIP out of the sync.
- **Where**: OPNsense's `rc.filter_synchronize` and its XMLRPC receiver; [single-IP guide,
  6.3](single-ip-wan-carp.md#sync-vips).
- **Certainty**: read in OPNsense's source (26.1.3 and the development version), not tried on a pair.

### A WAN that gets its own address can lose the VIP

- **Seen**: bench, 25 and 26 December 2026. The WAN interface was a DHCP client too, and had no
  address of its own until OPNsense's client got one. Our keeper was stopped. The VIP went away
  in the same moment as the WAN got its address, was back after 0.8 seconds on 26.1 and 0.6 on 26.7,
  and the node was master again after four. On 26.7, with CARP switched off
  (`net.inet.carp.allow=0`), it went away in the same way and did not come back when CARP was switched
  on again 47 seconds later. On 28 December, on 26.7 with no keeper at all, it did not come back either
  when `configd` was down as the address came: it was still gone a minute after `configd` had started.
- **Shows**: OPNsense's `dhclient-script` sets the address with `ifconfig <if> inet <address>`,
  without `alias`. That replaces the first address on the interface, which is the VIP when the WAN
  has none of its own. `rc.newwanip` then sets the virtual IPs up again, but
  `interface_carp_configure` skips them while CARP is off, and `rc.newwanip` does not run when
  `configd` is not there to start it. Without the VIP the node cannot be master, and the keeper sends
  no DHCP.
- **Did**: from 1.22.0 the keeper logs a VIP that has been off the interface for ten seconds, and the
  Status page, the widget and the banner say it. Before, the node looked like a healthy backup. The
  plugin does not put the VIP back. A bench test had started the DHCP server while CARP was off, and
  its keeper never got a lease: it now switches CARP on first. Two others wait until the WAN has its
  address, one of them because it restarts `configd` itself.
- **Where**: OPNsense's `dhclient-script`, `rc.newwanip` and `interfaces.inc`.
- **Certainty**: each case measured once. That `ifconfig` without `alias` is
  what removes the VIP is read in the script and fits the time to the second; it was not tried by
  itself.

### Config sync does not migrate settings

- **Seen**: OPNsense migrates a plugin's settings when the package is installed, not after a sync.
- **Shows**: a node on the new version can get settings in the old form from its peer. Before the
  latest fix, one harmless save there could reset the lease policy and client identifier of every
  keeper.
- **Did**: upgrade both nodes before you save or sync. From 1.21.0 the model
  reads the old form each time it loads.
- **Where**: `LegacyKeeperFields.php`; `test_legacy_fields.php`, `test_migration.php`.
- **Certainty**: shown with OPNsense's own code, not with a real sync.

### One invalid value stops every keeper's migration

- **Seen**: OPNsense saves the whole model at once, with validation.
- **Shows**: a value that was allowed before must be allowed in the new form, or nothing is
  migrated.
- **Did**: Send Options allows all characters the old fields did, `/` included. That is wider than
  OPNsense's own rule.
- **Where**: `LegacyKeeperFields.php`, `DhcpOptions.php`; `test_legacy_fields.php`.
- **Certainty**: read in the source.

### What configd does and does not do

- **Seen**, one by one:
  - It refuses a call whose arguments do not match the places the action has for them. Every
    follow to another subnet failed on this in 1.6.0, and our test missed it because it called the
    script directly.
  - An action without `allowed_groups` is open to every local user, and runs as root.
  - It empties a file before it writes it, and takes the file's mode from the *directory*.
  - It reads `config.xml` again only when the time stamp has moved by a whole second. A template
    rendered right after a save can come out old.
  - It reads the list of actions only when it starts.
  - It runs a script beside what goes on in the GUI. The alias sync read the settings, changed them
    and saved, and what somebody saved in between was gone. It now takes OPNsense's own lock
    before it reads. A follow did the same, and takes the lock too after 1.22.1.
  - OPNsense empties `config.xml` before it writes it. Who reads the file without a shared lock can
    get half of it: a follow said that its change was not saved, while the GUI was saving.
  - It ignores a `template:` line in an action. We had several that did nothing.
  - It hides why a script failed. The script must write the reason to the system log itself.
- **Shows**: test through configd, not around it.
- **Did**: every action that changes something names who may use it (1.20.0). The mode is set on
  the directory. A keeper that does not find its record tries again. A follow checks that the new
  file has the new address before it restarts the keeper.
- **Where**: `src/opnsense/service/conf/actions.d/actions_carpvipdhcp.conf`, `follow_update.php`,
  `keeperconf.py`; `test_configd_actions.py`.
- **Certainty**: the first three were measured, the others read in the source.

### What a follow has to do besides moving the address

- **Seen**, each at the price of a failed follow on the bench or in service:
  - `mwexec()` does not exist in a script on its own on OPNsense 26.1.
  - A restart by the old keeper id starts nothing once the settings have the new one.
  - A child process inherits open files. The new keeper inherited the lock, and every later follow
    was skipped.
  - `refresh_aliases` loads what was last written, so a full filter reload is needed.
  - The whole `rc.newwanip` also sets up the interface's VIPs, routes and filter again; we run
    only its plugin hooks.
  - The kernel removes the default route with the old address when the VIP is the only address in
    the gateway's subnet, as in our guide. With the gateway unchanged we did not set it again, and
    the firewall had no way out. So from 1.0 to 1.21.0. A WAN with its own address there kept it.
  - The firewall rules keep the old gateway's address when no alias changes, and a client that
    never stops sending keeps the old address for ever. OPNsense reloads the rules and drops the
    connections.
  - OPNsense fills an alias's table in the background after a filter reload. A connection dropped
    before that came back with the old address, and stayed.
  - A failed save was not noticed until the VIP had been taken off the interface. OPNsense says
    that all went well also when the file cannot be written, so we read it back.
  - A keeper that did not start stayed down after the cause was gone. One more try after five
    seconds was not enough, so the start is now tried again for two minutes.
  - A GIF or GRE tunnel from the VIP kept the old local address and sent nothing
    ([#171](https://github.com/toreamun/opnsense-plugins/issues/171)). OPNsense sets both up again
    at an address change. The far end still has to be told the new address.
  - Of two keepers that got a new address at once, the second gave up and asked again after two
    minutes. It cannot only wait: it had read the settings before that, and saving them would undo
    what the first one saved. So it reads them again. And the alias sync saves the settings too,
    so the first one is not done before that.
- **Shows**: OPNsense does much around an address change that nobody sees. Look at the routes after
  *every* kind of follow, not only after the one that changes the gateway.
- **Did**: each has its own step in the script.
- **Where**: `follow_update.php`; `test_follow.py`.
- **Certainty**: measured on 26.1.11 and 26.7.6, except `refresh_aliases` and what `rc.newwanip`
  does (read in the source).
- **Open**:
  - Only the older kind of OpenVPN and IPsec set-up listens to the hook `vpn`, which we do not run.
    It helps a server bound to the interface, not one bound to the VIP's address: that address is
    in its own settings (measured for OpenVPN). WireGuard is told, through `newwanip`.
  - The script does not check that the VIP really has the new address afterwards. It notices when
    the command that sets it fails, but OPNsense's command does not report every failure.

### Our errors can take down OPNsense's own pages

- **Seen**: OPNsense asks every plugin for its services and its status without protecting itself.
  An exception in ours stops the whole list, OPNsense's own entries included.
- **Shows**: these two places must catch everything. Classes can be missing for a moment during an
  upgrade.
- **Did**: the service list is guarded in 1.20.0, the status banner from 1.21.0.
- **Where**: `src/etc/inc/plugins.inc.d/carpvipdhcp.inc`, `CarpVipDhcpStatus.php`;
  `test_services.php`, `test_status_banner.php`.
- **Certainty**: shown in PHP, never seen on a node.

### Core does not check every right for us

- **Seen**: two cases, both found by reading the code. A user whose access is read-only could clear
  the logs and press Apply: OPNsense 26.1.3 checks that right only for its own settings, and our
  other controllers did not. And a user who may not edit aliases could name an existing Host alias
  in a keeper; the alias sync, which runs as root, then overwrote it.
- **Shows**: what a page starts as root must be judged by what it does, not by who may open the
  page. The right to use the plugin is not the right to change the rest of the firewall.
- **Did**: from 1.21.0 our controllers check the read-only right themselves,
  until every supported release does it. Naming an alias that the plugin did not make, or enabling
  a keeper that does, takes the privilege *Firewall: Alias: Edit*. Other settings of a keeper that
  already has one can still be saved.
- **Where**: `DeniesReadOnlyUser.php`, `SettingsController.php:aliasRefusal`, `SyncedAlias.php`;
  `test_read_only.php`, `test_alias_right.php`.
- **Certainty**: tested with OPNsense's own access control in three versions, not in a browser.

### A keeper must be found by what it is, not by its pidfile

- **Seen**: a pidfile with `0` made a dead keeper look alive, because `kill -0 0` asks about the
  caller's own process group. While `daemon(8)` waits to start a keeper again, its title still
  shows the old process number, and a restart just then could give two. A process of any user can
  take the title of a keeper, and one that did kept the real one from starting.
- **Shows**: check that a process is ours, and root's, before you count it or signal it. The
  signals we use end a program that does not know them.
- **Did**: one rule for this, in the shell and in Python (1.20.0).
- **Where**: `src/etc/rc.d/carpvipdhcp`, `keeperconf.sh`; `test_rcd.py`, `test_pidfiles.py`.
- **Certainty**: measured on the bench; the two keepers only in a simulation.

### A keeper's last heartbeat can be from another run

- **Seen**: the heartbeat file outlives a stop. After a restart where the new keeper could not
  start its capture, the Status page and the widget would show the lease of the run before as
  held, for up to ten minutes. A backup that never got going was shown as standby for good. And
  the gateway of a keeper that was stopped could be shown as reachable.
  Measured 29 December 2026: on three nodes with UFS, the pid file of `daemon(8)` had a time 7 to
  20 s after the start, so the keeper's first heartbeats looked older than the keeper. `daemon(8)`
  keeps that file open. The keeper's own pid file had the right time, and so had both on ZFS.
- **Shows**: a reader of the file must know when the keeper started, and what no heartbeat means.
- **Did**: from 1.21.0 the banner and `status.py` both compare the heartbeat with
  the start. `status.py` alone judges the lease and the gateway, and the page and the widget show
  its answer. Each used to judge by itself, and they differed: a backup with another address than
  the VIP's was a warning on the page and standby in the widget.
- **Where**: `status.py:heartbeat_fields`, `lease_state` and `gateway_reply`,
  `CarpVipDhcpStatus.php:heartbeatProblem`;
  `test_status.py`, `test_status_page.py`, `test_status_banner.php`.
- **Certainty**: the file times were measured; the rest is read in the source and shown in tests.
- **Open**: when a keeper crashes and `daemon(8)` starts it again, the start
  time stays the old one, so its last heartbeat still counts, for ten minutes at most.
  And on UFS a keeper's first heartbeats can look older than the keeper, until the next one. Both
  are left as they are: they pass by themselves. The keeper's own pid file is no way out alone,
  as it is new after every crash and would hide a keeper that crashes over and over.

### A fault at the start left the keeper's log empty

- **Seen**: found in a review. With one damaged byte in `keeper.conf` the keeper stopped at once,
  was started again every five seconds, and wrote nothing in its log.
- **Shows**: `daemon -f` sends stderr to `/dev/null`, so a Python traceback is lost there. Only what
  the keeper writes to its own log can be found afterwards.
- **Did**: from 1.22.0 an unexpected fault is logged with its traceback before the keeper stops. The
  exit status is the same, and `daemon(8)` still tries again.
- **Where**: the end of `lease_keeper.py`;
  `test_main.py::test_an_unexpected_fault_at_the_start_is_in_the_keepers_log`.
- **Certainty**: tried on the bench with a damaged file. The fault was in the log at each of five
  attempts, and the keeper got going by itself when the file was whole again.
- **Open**: a fault while Python loads the program's files comes before the log is opened, and is
  still lost.

### Packages and FreeBSD versions

- **Seen**: 1.18.4 to 1.19.3 carried the FreeBSD version of the machine that built them. On
  OPNsense 26.1 (FreeBSD 14) `pkg add` refused 1.19.3. `install.sh` forces the installation and
  was not affected. `pkg upgrade` stops the keepers before the new files are there; `install.sh`
  leaves them running until the end. Up to 1.21.0-rc.3 an uninstall left the folder `leasekeeper`
  behind with Python's bytecode in it.

  On OPNsense 26.1.11, going back from 1.20.0 to 1.19.3 with `pkg add -f` crashes `pkg` 2.3.1 (in
  `backup_file_if_needed`, `libpkg/pkg_add.c`). The files are then of one version and the package
  database of the other, and the keeper is not restarted. It crashes when a file in the package is on the disk and
  belongs to no package. `pkg add -f` leaves such files: it does not remove the ones that the new
  version no longer has. 26.7 has `pkg` 2.8.4, where the way back worked.

  When the modules of `leasekeeper` moved into `dhcp/` and `host/`, a bench test on 26.7 found the old
  ones still there after `pkg add -f`, and 15 files left after the uninstall.
  With the old modules removed at installation, the way back worked on 26.1 too. Up again after that
  crashed there: the older version leaves `dhcp/` and `host/` behind.
- **Shows**: a package of scripts only must not name a FreeBSD version. And the way back is a path
  of its own, to be tested on both series: from one version to the next up to 1.21.0-rc.1 no
  upgrade meets the crash, but going back does, and so does the upgrade after that.
- **Did**: it does not any more (1.20.0). `install.sh` stops before it changes anything if Python
  is too old for the latest release (a pinned one is not checked). The notes of 1.20.0 tell how to
  go back on 26.1: remove the package and the plugin's two folders first. The installation removes
  the modules that have moved. A module that is moved or removed later must be added there.
  Since then `install.sh` removes the files of the new and the old package that no package owns,
  before and after it installs, and says which. If the installation fails or is stopped, those it
  removed before it are put back. A plain `pkg add -f` still leaves them, so the installation also
  removes the script that asked `pkg` for the version up to 1.21.0. The Status page now reads it from
  `/usr/local/opnsense/version/carp-vip-dhcp`, which every plugin package brings, and not from `pkg`.
  After an interrupted installation it shows the version of the files, not of the package database.
- **Where**: `Makefile`, `install.sh`, `+POST_INSTALL.post`, `+PRE_DEINSTALL.post`,
  `StatusController.php`; `test_install_script.py`, `test_package_scripts.py`, `test_status_controller.php`.
- **Certainty**: measured, with a backtrace of the crash. The upgrades between versions were
  compared by their lists of files; 1.19.3 to 1.20.0 was also run.

---

## Test bench

### A green run can prove nothing

- **Seen**: a script that copied one file and so tested old code; a DHCP server left over from the
  test before; filter rules that never loaded, so nothing was blocked; a starting state that was
  never reached; a clone without the default route both real nodes had; a second node left on by
  the test before, which took the master role (that run failed, for no fault in the code). A
  failover test on 26.1 failed once and passed the next time: it had probably turned the firewall
  off before the node had finished starting.
- **Shows**: a test must prove its premise first: the right code, the right state, and that the
  fault was really there. Then *read the log*. The fault that later renewal rounds were sent as
  broadcasts only was found that way, after three code reviews had missed it.
- **Did**: the scripts deploy everything, stop when a premise fails, and count what they block.
- **Certainty**: all of them happened.

### What the bench cannot show

- **Seen**: CARP itself puts the bench's network card in promiscuous mode. Two nodes send from the
  same MAC, so a capture on the shared bridge cannot say who sent a frame.
- **Shows**: that a direct reply reaches the keeper on the bench does not prove it for a card that
  filters on the MAC. Capture on each node's own port. ISPs with relays, physical cards and
  switches can only be learnt from users, which is why the issues matter so much.
- **Did**: the option to listen in promiscuous mode is kept for such cards. Up to 1.20.0 it is
  called **ARP listen in promiscuous mode** and works only while the ARP nudge is on. From 1.21.0
  it is **Listen in promiscuous mode** and no longer needs the nudge, since
  the server's answer to a direct RENEW needs it too.
- **Where**: `capture_bpf.py:_configure`; row RCV-10.
- **Certainty**: measured.
