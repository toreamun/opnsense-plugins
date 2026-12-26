"""Send from the lease MAC while CARP master (experimental, opt-in; #131).

FreeBSD CARP sends a VIP's traffic from the node's own MAC. An ISP that forwards only
traffic whose source MAC is the MAC the lease is bound to (strict IP source guard, for
example Orange France, #110) leases the VIP fine and then drops everything it sends.
This module puts a netgraph node on the WAN interface while the node is CARP master:

    ether <e>: upper  ->  patch vmac_<e>  ->  ether <e>: lower

ng_patch overwrites bytes 6 to 11 of every frame the kernel sends (the Ethernet source)
with the keeper's lease MAC. Nothing on the interface changes; the backup is untouched.

Failure mode: the behaviour of today (frames leave from the own MAC). The graph is torn
down by three independent guards: this module (every role tick), the CARP syshook (any
state but MASTER, on that interface) and rc.d stop (everything of ours, rebuilt at start);
the two in the shell side decide from netgraph alone, never from keeper.conf. An unknown CARP role never builds and
tears down only after UNREADABLE_ROLE_STRIKE_LIMIT consecutive unreadable probes, the
fail-closed rule route.py uses for the default route.

Inert when off: a disabled VmacEgress runs no command from reconcile() or at keeper
shutdown and reports no status; only main()'s startup call removes a leftover node of
ours (one `kldstat` and, when ng_patch is loaded at all, an `ngctl show` of our name and
of the interface's hooks), which is how a graph goes away after the option was switched off.

One interface has one upper hook, so one rewrite: a keeper whose interface also carries
another keeper's CARP VIP, or any other CARP group, refuses the option (that traffic
would send from this MAC too), and an off keeper there leaves the node alone at startup
(it may be the other keeper's).

Ours, here and in the shell side (vmac.sh, +POST_DEINSTALL): the patch node named
vmac_<e>, and an unnamed patch node on <e>'s hooks with our build's signature (its "in"
hook on upper, or its "out" hook on lower; an interrupted build leaves one on upper, where
it returns every frame). An unnamed patch node hooked any other way is not ours: it holds
the hooks like any other node.

Concurrency: main loop thread only (Keeper._role_tick, the _maintain_step gate, the
process boundaries). Never kldload or build from the capture thread or a signal handler.
Design and decisions: the testbench design notes, section 11.7.
"""
import logging
import os
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import NamedTuple

from ..constants import LOGGER_NAME, RECONCILE_LOG_INTERVAL
from ..util import MAC_RE, RateLimit, process_exists, read_pid
from .ifparse import carp_roles
from .route import UNREADABLE_ROLE_STRIKE_LIMIT, UnreadableRoleStrikes, pick_log
from .syscmd import ifconfig, kldload_module, kldstat_module, ngctl


LOG = logging.getLogger(LOGGER_NAME)

_KERNEL_MODULES = ("ng_ether", "ng_patch")
_NODE_PREFIX = "vmac_"
_NODE_NAME_MAX = 31                       # NG_NODESIZ (32) less the terminating NUL
_DHCLIENT_PIDFILE = "/var/run/dhclient.{}.pid"
_UNREMOVED_MARKER = "/var/run/carpvipdhcp-vmac.left.{}"   # a removal not confirmed (here or vmac.sh)
_HOOK_IN = "in"                           # patch hook fed by the ether node's upper
_HOOK_OUT = "out"                         # patch hook that feeds the ether node's lower
_ETHER_HOOKS = ("upper", "lower")         # the ether node's hooks the graph takes
_UNNAMED = "<unnamed>"                    # how ngctl show names a peer without a name
_HOOK_SIGNATURE = {"upper": _HOOK_IN, "lower": _HOOK_OUT}  # our patch hook on each ether hook
_ENOENT_TEXT = "No such file or directory"  # ngctl's text (exit 71) for a node that is not there
BUILD_RETRY_INTERVAL = 60                 # s between build attempts after a failed one


class VmacState(StrEnum):
    """The heartbeat token `vmac=<state[:reason]>` (no spaces). BUILT and NATIVE are the
    two healthy states (master rewriting, backup native); UNKNOWN is the unreadable-role
    episode. Every other value says why the rewrite is not active."""
    BUILT = "built"
    NATIVE = "native"
    UNKNOWN = "unknown"
    NO_VHID = "refused:no-vhid"
    BAD_VHID = "refused:bad-vhid"
    MAC_OVERRIDE = "refused:mac-override"
    BAD_MAC = "refused:bad-mac"
    SHARED_IFACE = "refused:shared-iface"
    DHCP_WAN = "refused:dhcp-wan"
    OTHER_CARP = "refused:other-carp"
    NO_ETHER_NODE = "refused:no-ether-node"
    HOOKS_TAKEN = "refused:hooks-taken"
    FOREIGN_NODE = "refused:foreign-node"
    KLDLOAD_FAILED = "failed:kldload"
    BUILD_FAILED = "failed:build"
    READBACK_FAILED = "failed:readback"
    TEARDOWN_FAILED = "failed:teardown"
    NGCTL_UNAVAILABLE = "unavailable:ngctl"


# What each state means for the operator, appended to the line that enters it.
_STATE_EXPLANATIONS = {
    VmacState.NO_VHID: "the keeper has no CARP vhid, so there is no master to gate on",
    VmacState.BAD_VHID: "the CARP vhid is not a number from 1 to 255",
    VmacState.MAC_OVERRIDE: "a Client MAC override is set (not supported with this option)",
    VmacState.BAD_MAC: "the lease MAC is not a valid MAC address",
    VmacState.SHARED_IFACE: "another keeper's CARP VIP is on this interface; it would send from "
                            "this MAC too, and an interface has room for one rewrite",
    VmacState.DHCP_WAN: "a DHCP client runs on the interface; the node's own traffic would "
                        "also leave from the lease MAC (the option needs a static WAN address)",
    VmacState.OTHER_CARP: "another CARP group is on the interface; its traffic would also leave "
                          "from the lease MAC",
    VmacState.NO_ETHER_NODE: "the interface has no netgraph ether node (not an Ethernet interface)",
    VmacState.HOOKS_TAKEN: "another netgraph node holds the interface's hooks",
    VmacState.FOREIGN_NODE: "a node of another type already uses the name",
    VmacState.KLDLOAD_FAILED: "the kernel modules ng_ether and ng_patch could not load",
    VmacState.BUILD_FAILED: "the netgraph build failed",
    VmacState.READBACK_FAILED: "the built graph did not read back as wanted; removed",
    VmacState.TEARDOWN_FAILED: "the rewrite could not be removed and may still be active; retrying every tick",
    VmacState.NGCTL_UNAVAILABLE: "ngctl could not run",
}
_HEALTHY = (VmacState.BUILT, VmacState.NATIVE)

# Logged as ERROR, the rest as WARNING.
_ERROR_STATES = (VmacState.BUILD_FAILED, VmacState.READBACK_FAILED, VmacState.TEARDOWN_FAILED)


class _Presence(StrEnum):
    """What `ngctl show vmac_<e>:` found. ABSENT is the quiet backup's steady state;
    MISMATCHED is any patch node of ours that is not exactly the wanted graph (one hook, a
    wrong peer, a wrong config); FOREIGN is a node of another type under our name;
    UNREADABLE means ngctl could not run or failed otherwise (no action either way)."""
    ABSENT = "absent"
    BUILT = "built"
    MISMATCHED = "mismatched"
    FOREIGN = "foreign"
    UNREADABLE = "unreadable"


_OURS = (_Presence.BUILT, _Presence.MISMATCHED)   # a patch node of ours that a teardown removes


class _Peer(NamedTuple):
    """One hook row of `ngctl show`: the node across the hook."""
    name: str
    type: str
    hook: str


class _ShowReply(NamedTuple):
    """`ngctl show` parsed: the node's type, {local hook: _Peer}, {local hook: the
    peer's netgraph ID} and the node's own ID (8 hex digits, as `ngctl shutdown [id]:`
    takes them; "" when the header has none)."""
    type: str
    hooks: dict[str, _Peer]
    peer_ids: dict[str, str]
    id: str = ""


def ether_node(iface):
    """The netgraph name of an interface's ether node: the ifnet name with `.` as `_`."""
    return iface.replace(".", "_")


def vmac_node(iface):
    """Our patch node's name on `iface` (kept under the 31-character name limit)."""
    return (_NODE_PREFIX + ether_node(iface))[:_NODE_NAME_MAX]


def carp_vmac(vhid):
    """The CARP virtual MAC of `vhid` (00:00:5e:00:01:<vhid>)."""
    return f"00:00:5e:00:01:{int(vhid):02x}"


def _patch_ops(mac):
    """The two ng_patch SET operations for `mac`, as (offset, length, mode, value): bytes
    6 to 9 and 10 to 11 of the frame (the Ethernet source), values in network order."""
    raw = bytes.fromhex(re.sub(r"[:-]", "", mac))
    return ((6, 4, 1, int.from_bytes(raw[0:4], "big")),
            (10, 2, 1, int.from_bytes(raw[4:6], "big")))


def _setconfig_arg(mac):
    """The `setconfig` argument for `mac`. getconfig prints the values back in decimal
    and drops zero fields, so the read-back compares parsed integers, never text."""
    ops = " ".join(f"{{ mode={mode} value=0x{value:0{length * 2}x} length={length} offset={offset} }}"
                   for offset, length, mode, value in _patch_ops(mac))
    return f"{{ count=2 csum_flags=0 relative_offset=0 ops=[ {ops} ] }}"


def _build_script(iface, mac):
    """The one `ngctl -f-` session that builds the graph. Order B: the patch node goes on
    `upper` first (a frame sent in between is returned to the stack, counted nowhere),
    then `lower`, then the config. No setdlt, never rmhook. One session on stdin, never
    four spawns: a gap between mkpeer and connect is a window for a returned frame."""
    e, node = ether_node(iface), vmac_node(iface)
    return (f"mkpeer {e}: patch upper {_HOOK_IN}\n"
            f"name {e}:upper {node}\n"
            f"connect {e}: {node}: lower {_HOOK_OUT}\n"
            f"msg {node}: setconfig {_setconfig_arg(mac)}\n")


_HEADER_RE = re.compile(r"Name:\s+(\S+)\s+Type:\s+(\S+)(?:\s+ID:\s+([0-9A-Fa-f]+))?")
_INT_FIELD_RE = re.compile(r"(\w+)=(0x[0-9A-Fa-f]+|-?\d+)")
_OPS_RE = re.compile(r"ops=\[(.*)\]", re.DOTALL)      # the ops list of a getconfig reply
_BRACED_RE = re.compile(r"\{([^{}]*)\}")         # one { ... } operation in that list


def _parse_show(text):
    """`ngctl show` text -> _ShowReply, or None without a Name/Type header. Hook rows follow
    the dashed separator line and have five columns (local, peer name, peer type, peer
    id, peer hook)."""
    header = _HEADER_RE.search(text or "")
    if header is None:
        return None
    hooks, ids, rows = {}, {}, False
    for line in text.splitlines():
        if line.strip().startswith("---"):
            rows = True
            continue
        parts = line.split()
        if rows and len(parts) == 5:
            local_hook, peer_name, peer_type, peer_id, peer_hook = parts
            hooks[local_hook] = _Peer(peer_name, peer_type, peer_hook)
            ids[local_hook] = peer_id
    return _ShowReply(header.group(2), hooks, ids, header.group(3) or "")


def _parse_int_fields(text):
    return {k: int(v, 0) for k, v in _INT_FIELD_RE.findall(text)}


def _parse_getconfig(text):
    """getconfig text -> (count, csum_flags, relative_offset, sorted ops), or None when
    it has no ops list. A zero field is not printed, so a missing one reads as 0."""
    m = _OPS_RE.search(text or "")
    if m is None:
        return None
    head = _parse_int_fields(text[:m.start()])
    ops = sorted((f.get("offset", 0), f.get("length", 0), f.get("mode", 0), f.get("value", 0))
                 for f in map(_parse_int_fields, _BRACED_RE.findall(m.group(1))))
    return head.get("count", 0), head.get("csum_flags", 0), head.get("relative_offset", 0), tuple(ops)


def _parse_dropped(text):
    """The Dropped counter of getstats text (a zero counter is not printed)."""
    return _parse_int_fields(text or "").get("Dropped", 0)


def _is_enoent(res):
    """True when an ngctl result failed because the node is not there."""
    return res.returncode != 0 and _ENOENT_TEXT in (res.stderr or "") + (res.stdout or "")


def _patch_module_loaded():
    """True when ng_patch is in the kernel, so a patch node of ours can exist at all.
    Asked with kldstat, which changes nothing (an ngctl call can load ng_socket)."""
    res = kldstat_module("ng_patch")
    return res is not None and res.returncode == 0


def _dhclient_running(iface):
    """True when OPNsense's DHCP client runs on `iface`: its pid file names a live
    process. The lease files under /var/db are no signal (stale ones remain)."""
    try:
        pid = read_pid(_DHCLIENT_PIDFILE.format(iface))
    except OSError:
        return True        # there but unreadable: no proof the client is gone
    return pid is not None and process_exists(pid)


_CARP_UNREADABLE = object()   # _other_carp_vhid: ifconfig could not be read


def _other_carp_vhid(iface, vhid):
    """Another CARP vhid on `iface` (its traffic would also leave from the lease MAC),
    None when there is none, _CARP_UNREADABLE when ifconfig could not be read (never
    taken for none: a master then handles it as an unreadable role)."""
    out = ifconfig(iface)
    if out is None:
        return _CARP_UNREADABLE
    return min((v for v in carp_roles(out) if v != str(vhid)), default=None)


def _clear_marker(node, fail_log):
    """Clear the marker for `node`: a confirmed build, a confirmed absence or a confirmed
    teardown by this keeper settles what the marker warns about. A marker that cannot be
    removed keeps the status warning, so the reason is logged, through the `fail_log`
    RateLimit: a healthy state clears the marker on every tick."""
    try:
        os.remove(_UNREMOVED_MARKER.format(node))
    except FileNotFoundError:
        pass
    except OSError as err:
        fail_log.emit(LOG.warning, "vmac egress: could not clear the marker for %s: %s", node, err)


def _set_marker(node, fail_log):
    """Leave the marker for `node` (the same file vmac.sh leaves): a teardown this keeper
    could not confirm stays raised in the system status after the keeper is gone (a
    keeper removed by a per-keeper restart has no heartbeat the status reads)."""
    try:
        with open(_UNREMOVED_MARKER.format(node), "a", encoding="ascii"):
            pass
    except OSError as err:
        # Without it the status does not warn that the rewrite may still be active.
        fail_log.emit(LOG.warning, "vmac egress: could not leave the marker for %s: %s", node, err)


def _static_refusal(chaddr, vhid, shared_iface):
    """Why the configuration itself rules the option out, or None."""
    if not vhid:
        return VmacState.NO_VHID
    try:
        vmac = carp_vmac(vhid)
    except ValueError:
        return VmacState.BAD_VHID
    if not 1 <= int(vhid) <= 255:
        return VmacState.BAD_VHID
    if not MAC_RE.match(chaddr):
        return VmacState.BAD_MAC
    if chaddr.replace("-", ":") != vmac:
        # A Client MAC override is refused. Rewriting to the CARP virtual MAC would
        # send the VIP's traffic from a MAC the ISP never leased to; rewriting to the
        # override would make CARP's ARP replies carry the virtual MAC inside and the
        # override outside (gear with dynamic ARP inspection may drop them) and send the
        # CARP advertisements from the override. If ever needed: rewrite to the override
        # after a bench round that checks both.
        return VmacState.MAC_OVERRIDE
    return VmacState.SHARED_IFACE if shared_iface else None


@dataclass(frozen=True)
class _Target:
    """The fixed wiring: interface, node names, the rewrite MAC, whether another keeper
    shares the interface, and any reason the configuration rules the option out."""
    iface: str
    vhid: str
    ether_node: str
    vmac_node: str
    mac: str
    shared_iface: bool
    static_refusal: "VmacState | None"


@dataclass
class _VmacWarnGates:
    """Warn-once flags, each re-armed when its condition clears (like backup_egress._BackupWarnGates)."""
    mismatched: bool = False        # our node was not the wanted graph (re-armed once built)
    drops_warned: bool = False  # ng_patch Dropped rose while built (re-armed on a rebuild)
    teardown_failed: bool = False  # a shutdown left the node (re-armed by a successful one)


@dataclass
class _Runtime:
    """Main-loop state of one VmacEgress."""
    state: VmacState = VmacState.NATIVE
    last_logged_state: "VmacState | None" = None  # the last state logged: an UNKNOWN blip does not re-log
    modules_loaded: bool = False          # kldload succeeded once (then latched)
    warn_gates: _VmacWarnGates = field(default_factory=_VmacWarnGates)
    last_dropped: int = 0                 # the last Dropped count seen while built
    hooks_owner: str = ""                 # who holds the hooks, for the refused:hooks-taken line
    build_failure: "VmacState | None" = None  # a build failed with this: wait BUILD_RETRY_INTERVAL


@dataclass
class _MarkerLogs:
    """The throttles of the two marker failures, apart so one cannot hide the other: a
    healthy state clears the marker every tick, a failed teardown leaves it every tick."""
    clear_fail_log: RateLimit = field(default_factory=lambda: RateLimit(RECONCILE_LOG_INTERVAL))
    set_fail_log: RateLimit = field(default_factory=lambda: RateLimit(RECONCILE_LOG_INTERVAL))


# A read of the interface's ether node that found no such node (no hooks to hold).
_NO_ETHER = _ShowReply("", {}, {})


class VmacEgress:
    """The source-MAC rewrite for one keeper (see the module docstring). reconcile() is
    level-triggered and idempotent; status() is the heartbeat token (None when off)."""

    def __init__(self, iface, chaddr, vhid, *, enabled=False, shared_iface=False):
        mac = (chaddr or "").lower()
        self.enabled = enabled
        self._target = _Target(iface, str(vhid or ""), ether_node(iface), vmac_node(iface), mac, shared_iface,
                               _static_refusal(mac, vhid, shared_iface))
        self._runtime = _Runtime()
        self._unreadable_role = UnreadableRoleStrikes(UNREADABLE_ROLE_STRIKE_LIMIT)
        self._steady_log = RateLimit(RECONCILE_LOG_INTERVAL)
        self._marker_logs = _MarkerLogs()
        self._build_retry = RateLimit(BUILD_RETRY_INTERVAL)  # re-armed by each failed build

    def status(self):
        """The heartbeat token value, or None when the feature is off (no token)."""
        return str(self._runtime.state) if self.enabled else None

    # ---- the decision ----

    def reconcile(self, master):
        """Converge the graph on the CARP role: True builds (or confirms), False tears
        down, None (unreadable) never builds and tears down only after the strikes. Off
        is fully inert. A restart of this keeper alone on a master never rebuilds: the
        first tick reads the graph as built and only confirms (a stop of all keepers, as
        at an Apply, removes it in rc.d stop and the next start rebuilds). An interrupted
        build's unnamed node on the hooks is removed on every tick, whatever else is
        refused (left on upper it returns every frame). Another CARP group on the
        interface is refused on both roles, so a backup shows it before a failover; when
        that cannot be read, a master handles it as an unreadable role (never builds),
        and a backup stands down as always."""
        if not self.enabled:
            return
        if master is None:
            self._on_unreadable_role()
            return
        other = self._read_other_carp_vhid(master)
        if other is _CARP_UNREADABLE:
            self._on_unreadable_role()
            return
        self._unreadable_role.reset()
        presence = self._node_presence()
        if presence is _Presence.UNREADABLE:
            # Our name cannot be read; a backup still reaches a wired node of ours by its hooks.
            if master is False and self._our_hooks(self._read_ether()):
                self._teardown("not master")
            self._set_state(VmacState.NGCTL_UNAVAILABLE)
            return

        refusal = self._target.static_refusal or self._ensure_modules_loaded()
        ether = self._read_ether()
        if self._has_interrupted_build(ether):
            LOG.warning("vmac egress on %s: removing an unnamed patch node an interrupted "
                        "build left on %s", self._target.iface, self._target.ether_node)
            if not self._teardown("an interrupted build's leftover"):
                self._set_state(VmacState.TEARDOWN_FAILED)
                return

            # Confirmed: nothing of ours is left (a node of another type under our name stays).
            presence = _Presence.FOREIGN if presence is _Presence.FOREIGN else _Presence.ABSENT
            ether = self._read_ether()

        if presence is _Presence.FOREIGN:
            self._set_state(VmacState.FOREIGN_NODE, f"({self._target.vmac_node}: never touched)")
            return
        refusal = refusal or self._runtime_refusal(presence, ether, other)
        if not master or refusal is not None:
            self._stand_down(presence, refusal, ether)
        else:
            self._build_or_confirm(presence)

    def _read_other_carp_vhid(self, master):
        """Another CARP vhid on the interface, or None. _CARP_UNREADABLE only on a
        master: a backup stands down whatever is there, and a config that is refused
        anyway is not probed."""
        if self._target.static_refusal is not None:
            return None
        other = _other_carp_vhid(self._target.iface, self._target.vhid)
        return None if other is _CARP_UNREADABLE and not master else other

    def _runtime_refusal(self, presence, ether, other_carp_vhid):
        """What rules the rewrite out right now, or None: the interface's hooks held by
        another node (not asked of a built graph, which holds them), a DHCP client on
        the interface, another CARP group there."""
        refusal = None if presence is _Presence.BUILT else self._hooks_refusal(ether)
        if refusal is None and _dhclient_running(self._target.iface):
            refusal = VmacState.DHCP_WAN
        if refusal is None and other_carp_vhid is not None:
            refusal = VmacState.OTHER_CARP
        return refusal

    def _stand_down(self, presence, refusal, ether):
        """Not master, or refused: no rewrite. A teardown that could not be confirmed is
        reported as such, never as native (the node may still be rewriting). Nothing of
        ours by name or on the hooks (both read) clears a marker a guard left when it
        could not read: a refused state is not a healthy one, and would keep it."""
        if presence in _OURS:
            if not self._teardown("not master" if refusal is None else str(refusal)):
                self._set_state(VmacState.TEARDOWN_FAILED)   # never "native" while it may still rewrite
                return
        elif self._our_hooks(ether) == {}:
            _clear_marker(self._target.vmac_node, self._marker_logs.clear_fail_log)
        self._set_state(refusal or VmacState.NATIVE)

    def _build_or_confirm(self, presence):
        """Master, not refused: confirm a built graph, else (re)build it."""
        if presence is _Presence.BUILT:
            self._confirm_built()
            return
        if presence is _Presence.MISMATCHED:
            if not self._runtime.warn_gates.mismatched:
                self._runtime.warn_gates.mismatched = True
                LOG.warning("vmac egress on %s: %s is not the wanted graph -- rebuilding",
                            self._target.iface, self._target.vmac_node)
            if not self._teardown("not the wanted graph"):
                self._set_state(VmacState.TEARDOWN_FAILED)
                return
        if self._runtime.build_failure is not None and not self._build_retry.take()[0]:
            # Each attempt puts a node on upper for a moment: not every tick. The token keeps
            # saying why the rewrite is not active (after an unknown or backup spell too).
            self._set_state(self._runtime.build_failure)
            return
        self._build()

    def teardown_unless_master(self, probe, *, remove_leftover=False):
        """Process-boundary twin of route.withdraw_unless_master (keeper start in main()
        and keeper shutdown): keep the graph only on a confirmed master, tear it down on
        False or None. Off, it does nothing unless `remove_leftover` (main()'s startup call):
        then it removes a leftover node of ours without probing the role (how the graph
        goes away after the option was switched off), skipped when ng_patch is not loaded
        or another keeper shares the interface (the node may be that keeper's).

        Trade-off (as for the default route): a keeper stopped for good while its node
        is still master keeps the rewrite with nothing managing it, until the next CARP
        event (the syshook) or rc.d stop. Telling a stop from a restart here would need a
        fragile signal, and a restart of this keeper alone must not open a window of
        own-MAC frames (rc.d stop of all keepers removes the rewrite whatever this
        keeps). Nothing of ours there, with both sides read, clears a stale marker."""
        if not self.enabled:
            if not remove_leftover or self._target.shared_iface or not _patch_module_loaded():
                return
        elif self._keeps_at_boundary(probe):
            return
        needs = self._needs_teardown()
        if needs:
            self._teardown("not master at a keeper start or stop" if self.enabled else "option off")
        elif needs is False:
            _clear_marker(self._target.vmac_node, self._marker_logs.clear_fail_log)

    def _keeps_at_boundary(self, probe):
        """At a process boundary the graph stays only on a confirmed master of a config
        the option can serve, and not while a DHCP client runs on the interface (that
        refusal: the keeper may not reach its main loop soon, for example while the
        capture keeps failing to start, so the guard cannot wait for the first tick)."""
        return (self._target.static_refusal is None and not _dhclient_running(self._target.iface)
                and probe() is True and _other_carp_vhid(self._target.iface, self._target.vhid) is None)

    # ---- states ----

    def _on_unreadable_role(self):
        """Unreadable role: never build; after the strikes, tear down an existing graph
        (fail closed), warning once per episode. The token says unknown meanwhile."""
        self._runtime.state = VmacState.UNKNOWN
        if not self._unreadable_role.record_strike():
            return
        if self._needs_teardown():
            if self._unreadable_role.take_warning():
                LOG.warning("vmac egress on %s: CARP role unreadable for %d probes -- removing "
                            "the source MAC rewrite (fail closed)", self._target.iface, self._unreadable_role.strikes)
            self._teardown("CARP role unreadable")

    def _needs_teardown(self):
        """True when a patch node of ours is there: found by name, or on the interface's
        hooks (an unnamed one, or ours when our name cannot be read). False when both
        were read and hold none; None when that could not be read."""
        presence = self._node_presence()
        if presence in _OURS:
            return True
        held = self._our_hooks(self._read_ether())
        if held:
            return True
        return None if presence is _Presence.UNREADABLE or held is None else False

    def _ensure_modules_loaded(self):
        """Load ng_ether and ng_patch once (latched); KLDLOAD_FAILED while they do not load."""
        if not self._runtime.modules_loaded:
            loaded = [kldload_module(m) for m in _KERNEL_MODULES]
            if any(r is None or r.returncode != 0 for r in loaded):
                return VmacState.KLDLOAD_FAILED
            self._runtime.modules_loaded = True
        return None

    def _hooks_refusal(self, ether):
        """The interface's ether node must exist and its upper and lower hooks must be
        free, ours or an interrupted build's (cleaned before this check): NetFlow
        capture holds the same hooks."""
        if ether is None:
            return VmacState.NGCTL_UNAVAILABLE
        if ether is _NO_ETHER:
            return VmacState.NO_ETHER_NODE
        for hook in _ETHER_HOOKS:
            peer = ether.hooks.get(hook)
            if peer is None or self._is_ours(hook, peer):
                continue
            self._runtime.hooks_owner = f"{peer.name} ({peer.type})"
            return VmacState.HOOKS_TAKEN
        return None

    def _set_state(self, state, detail=""):
        """Record the token; log a change of state once (ERROR for a failed build, read-
        back or teardown, WARNING into another problem, INFO into a healthy state). An
        unchanged healthy state repeats at DEBUG at most once per RECONCILE_LOG_INTERVAL
        (pick_log); an unchanged problem state is not logged again."""
        self._runtime.state = state
        changed = state != self._runtime.last_logged_state
        self._runtime.last_logged_state = state

        if state in _HEALTHY:
            _clear_marker(self._target.vmac_node, self._marker_logs.clear_fail_log)
            what = "rewriting the source MAC to " + self._target.mac if state is VmacState.BUILT else "native"
            pick_log(changed, self._steady_log)("vmac egress on %s: %s", self._target.iface, what)
            return
        if not changed:
            return
        if state is VmacState.HOOKS_TAKEN:
            # NetFlow capture is the one known holder (ng_netflow on the same hooks).
            detail = (f"{self._runtime.hooks_owner}; if that is NetFlow capture, disable it on this "
                      "interface or leave this option off")
        log = LOG.error if state in _ERROR_STATES else LOG.warning
        log("vmac egress on %s not active (%s): %s %s", self._target.iface, state,
            _STATE_EXPLANATIONS.get(state, ""), detail)

    # ---- graph operations ----

    def _node_presence(self):
        """Classify our node (see _Presence). BUILT needs exactly the two wanted hook
        rows and a getconfig equal to the wanted ops. Only "no such node" is ABSENT: any
        other ngctl failure is UNREADABLE, so a transient error never triggers a build
        over a working graph."""
        res = ngctl("show", f"{self._target.vmac_node}:")
        if res is None:
            return _Presence.UNREADABLE
        if res.returncode != 0:
            return _Presence.ABSENT if _is_enoent(res) else _Presence.UNREADABLE
        shown = _parse_show(res.stdout)
        if shown is None:
            return _Presence.UNREADABLE   # exit 0 but no header: never taken for a verdict
        if shown.type != "patch":
            return _Presence.FOREIGN
        want = {_HOOK_IN: _Peer(self._target.ether_node, "ether", "upper"),
                _HOOK_OUT: _Peer(self._target.ether_node, "ether", "lower")}
        if shown.hooks != want or self._target.static_refusal is not None:
            return _Presence.MISMATCHED   # (a refused config is never "built": it is torn down)
        return self._config_presence()

    def _config_presence(self):
        """BUILT when getconfig equals the wanted ops, MISMATCHED when it differs (a stale
        config, such as an earlier lease MAC), UNREADABLE when ngctl failed."""
        cfg = ngctl("msg", f"{self._target.vmac_node}:", "getconfig")
        if cfg is None or cfg.returncode != 0:
            return _Presence.UNREADABLE
        wanted = (2, 0, 0, tuple(sorted(_patch_ops(self._target.mac))))
        return _Presence.BUILT if _parse_getconfig(cfg.stdout) == wanted else _Presence.MISMATCHED

    def _read_ether(self):
        """The interface's ether node: _ShowReply when read, _NO_ETHER when there is no such
        node, None when it could not be read (never mistaken for clean hooks)."""
        res = ngctl("show", f"{self._target.ether_node}:")
        if res is None or (res.returncode != 0 and not _is_enoent(res)):
            return None
        if res.returncode != 0:
            return _NO_ETHER
        return _parse_show(res.stdout)    # None when exit 0 but unparseable: unreadable

    def _is_ours(self, hook, peer):
        """True when the node on the ether node's `hook` is ours (see the module
        docstring): the patch node under our name, or an unnamed patch node with our
        build's signature on that hook."""
        return peer.type == "patch" and (
            peer.name == self._target.vmac_node or (peer.name == _UNNAMED and peer.hook == _HOOK_SIGNATURE[hook]))

    def _our_hooks(self, ether):
        """{hook: peer name} of the hooks a patch node of ours holds: what a teardown may
        shut down by ID (never another type of node, never an unnamed one hooked another
        way). None when the ether node could not be read."""
        if ether is None:
            return None
        return {hook: peer.name for hook in _ETHER_HOOKS
                if (peer := ether.hooks.get(hook)) is not None and self._is_ours(hook, peer)}

    def _has_interrupted_build(self, ether):
        """True when an unnamed patch node sits on the interface's hooks (an interrupted
        build in this or an earlier process): `ngctl show` of our name cannot see it."""
        return _UNNAMED in (self._our_hooks(ether) or {}).values()

    def _build(self):
        """Build in one session, read back, and tear down at once on any failure (never
        leave a one-hook node). A build that did not finish (ngctl timed out or could not
        run: run() returns None for both) may have attached the node to upper already, so
        it is torn down too."""
        res = ngctl("-f", "-", stdin=_build_script(self._target.iface, self._target.mac))
        if res is None or res.returncode != 0:
            detail = ("ngctl did not finish" if res is None
                      else (res.stderr or res.stdout or "").strip() or f"exit {res.returncode}")
            self._on_build_failed(VmacState.BUILD_FAILED, detail)
            return
        if self._node_presence() is not _Presence.BUILT:
            self._on_build_failed(VmacState.READBACK_FAILED)
            return
        LOG.info("vmac egress on %s: built %s (in -> %s.upper, out -> %s.lower), source MAC %s",
                 self._target.iface, self._target.vmac_node, self._target.ether_node, self._target.ether_node,
                 self._target.mac)
        self._runtime.last_dropped = 0
        self._runtime.warn_gates = _VmacWarnGates()
        self._runtime.build_failure = None

        auto = ngctl("msg", f"{self._target.ether_node}:", "getautosrc")
        if auto is not None:
            LOG.debug("vmac egress on %s: %s getautosrc: %s (want 0)", self._target.iface,
                      self._target.ether_node, " ".join(auto.stdout.split()[-1:]))
        self._set_state(VmacState.BUILT)

    def _on_build_failed(self, state, detail=""):
        """A failed build or read-back: tear down at once (never leave a one-hook node),
        report a teardown that could not be confirmed as such, and wait the retry
        interval before the next attempt."""
        self._build_retry.reset()
        removed = self._teardown(f"a failed {state.partition(':')[2]}")
        self._runtime.build_failure = state if removed else VmacState.TEARDOWN_FAILED
        self._set_state(self._runtime.build_failure, detail)

    def _confirm_built(self):
        """A built graph: confirm, and warn once when Dropped rises (memory pressure in
        ng_patch, not a half-built graph: do not rebuild)."""
        self._runtime.warn_gates.mismatched = False
        stats = ngctl("msg", f"{self._target.vmac_node}:", "getstats")
        if stats is not None and stats.returncode == 0:
            dropped = _parse_dropped(stats.stdout)
            if dropped > self._runtime.last_dropped and not self._runtime.warn_gates.drops_warned:
                self._runtime.warn_gates.drops_warned = True
                LOG.warning("vmac egress on %s: ng_patch dropped %d frames (memory pressure); "
                            "the graph is kept", self._target.iface, dropped)
            self._runtime.last_dropped = dropped
        self._set_state(VmacState.BUILT)

    def _own_patch_id(self):
        """The netgraph ID of the patch node under our name, or None (no such node, of
        another type, or unreadable: the hooks still reach a wired one)."""
        res = ngctl("show", f"{self._target.vmac_node}:")
        if res is None or res.returncode != 0:
            return None
        shown = _parse_show(res.stdout)
        return shown.id if shown is not None and shown.type == "patch" and shown.id else None

    def _teardown(self, reason):
        """Remove the rewrite and confirm it is gone; True when confirmed. Shuts down, by
        the netgraph ID a read saw (a name or hook path could reach a node that took it
        since), our node when it is a patch node (never a node of another type under our
        name) and any patch node of ours on the interface's hooks. Confirmed means our
        name holds no patch node of ours AND the hooks were read and hold none: unreadable
        hooks are not confirmation. A confirmed teardown clears the marker (also on paths
        that never reach a healthy state: off at startup, a refusal); a failed one leaves
        it. Always safe to retry; a failure is retried on the next tick,
        warned once until one works."""
        own = self._own_patch_id()
        shut = own is not None
        if shut:
            ngctl("shutdown", f"[{own}]:")
        ether = self._read_ether()
        if ether is not None:
            for hook in self._our_hooks(ether) or {}:
                shut = True
                ngctl("shutdown", f"[{ether.peer_ids[hook]}]:")

        held = self._our_hooks(self._read_ether())
        if self._node_presence() in (_Presence.ABSENT, _Presence.FOREIGN) and held == {}:
            self._runtime.warn_gates.teardown_failed = False
            _clear_marker(self._target.vmac_node, self._marker_logs.clear_fail_log)
            if shut:   # nothing was there: nothing to report
                LOG.info("vmac egress on %s: removed %s (%s)", self._target.iface, self._target.vmac_node, reason)
            return True

        _set_marker(self._target.vmac_node, self._marker_logs.set_fail_log)
        if not self._runtime.warn_gates.teardown_failed:
            self._runtime.warn_gates.teardown_failed = True
            LOG.warning("vmac egress on %s: %s still present after shutdown (%s) -- retrying "
                        "every tick", self._target.iface, self._target.vmac_node, reason)
        return False
