"""The CARP-VIP DHCP lease keeper, split into focused modules.

The daemon entry point is ../lease_keeper.py (invoked by the rc.d service); it
wires up and runs the Keeper defined here. Modules, leaf-first:

  constants   -- protocol codes, timing tunables, phase/message-type tables
  util        -- pure helpers (MAC/IP/mask, jitter, atomic write, clock)

dhcp/, the conversation with the DHCP server:
  wire        -- neutral BootpFrame/ArpFrame, DhcpReply/OutboundDhcpMessage, reply parse/format/build
  codec       -- raw wire encode/decode + the embedded BPF filter
  capture     -- the Capture protocol (the single-backend seam)
  capture_bpf -- the raw /dev/bpf capture backend
  identity    -- the client-id, vendor class and host name
  lease       -- the binding and its clock, and the tally of a renewal round
  nexthop     -- the ARP question for the way to the server
  exchange    -- the messages of one exchange and the wait for their replies
  dhcpclient  -- the RFC 2131 client (DORA/renew/release)

host/, this firewall's own state, read and changed with its commands:
  syscmd      -- every command line the plugin runs
  ifparse, routeparse -- the text of ifconfig, route and netstat in, values out
  carp        -- the CARP role of this node
  route       -- the default route a keeper owns by role
  backup_egress -- the way out for a backup without a default route
  vmac        -- the source-MAC rewrite

and the keeper, which brings the two together:
  signals     -- the signal flags
  heartbeat   -- the heartbeat line
  policy      -- ArpNudge + FollowPolicy
  renewal     -- one pass over a held lease: when to renew, retry and give up
  keeper      -- Keeper orchestration

dhcp/ and host/ use constants and util, and never each other or the keeper
(tests/test_package_layout.py).
"""

# Single source of truth for the plugin version: the Makefile derives
# PLUGIN_VERSION from this line (so the package version and the daemon's own
# reported version can never drift). Keep the assignment on one line as
# __version__ = "X.Y.Z" so the Makefile's sed can read it.
__version__ = "1.21.0"
