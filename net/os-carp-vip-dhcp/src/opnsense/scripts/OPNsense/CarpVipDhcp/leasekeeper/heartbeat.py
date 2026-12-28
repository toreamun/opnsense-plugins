"""The heartbeat file: one status line the keeper rewrites about every
HEARTBEAT_REFRESH_INTERVAL seconds (plus the tick's own work) while it holds a lease or
holds as a passive backup, and at each attempt while it acquires (a gap of up to
an acquire plus its backoff, well inside the CARP hook's HEARTBEAT_STALE_SECS of 600 s).

This module owns its format; the readers are status.py (_HEARTBEAT_TOKEN_PARSERS), the system
status banner (CarpVipDhcpStatus.php) and the CARP eligibility hook
(rc.carp_service_status.d), so a token added or changed here
must be added or changed there too; tests/test_heartbeat_readers.py feeds them what
this module writes and fails when a reader looks for a token it does not write.

    <epoch> bound=<ip|-> lease=<s> t1=<s> t2=<s> src=<server|derived>
            [master=<0|1>] demote_now=<0|1> [nudge=<epoch> arpok=<epoch> [gw=<ip>]]
            [pcperr=<errno name>] [cfgerr=1] [novip=1] [vmac=<state[:reason]>]
    <epoch> MISMATCH got=<ip> want=<ip>
"""
import logging
from typing import NamedTuple

from .constants import LOGGER_NAME
from .util import atomic_write


LOG = logging.getLogger(LOGGER_NAME)


class Heartbeat(NamedTuple):
    """What one heartbeat line reports; heartbeat_line() renders it."""
    written_at: float
    bound_ip: str | None     # the held address, None while unbound
    lease: int
    t1: int
    t2: int
    src: str                 # where T1/T2 come from (server or derived)
    master: bool | None      # the CARP role, None until a probe has read it
    demote_now: bool
    nudge: tuple[float, float, str | None] | None  # (last nudge, last ARP reply, gateway) when on
    vlan_pcp_error: str | None   # why the VLAN priority could not be set
    has_config_error: bool
    vip_missing: bool = False    # the interface does not have the CARP VIP
    vmac: str | None = None  # the source-MAC rewrite state, None when that option is off


def heartbeat_line(hb: Heartbeat) -> str:
    """The heartbeat line for hb. Token by token:

    master: the CARP role, omitted only for a vhid keeper until a probe has read it.
        Lease-holding is judged only on the master (a passive backup nudges nothing
        and holds no lease): the banner reads this token; the CARP eligibility hook
        gets the same rule through demote_now and reads master= only for a daemon
        from before 1.14. status.py takes the live role from ifconfig instead.
    demote_now=1: tells the CARP eligibility hook (when demote is set) to demote this
        node: it is the master and has not held the lease past the grace.
    nudge/arpok: epoch of the last nudge sent and of the gateway's last ARP reply
        (0 = never), and gw the nudge target when known; only while the nudge is on.
    pcperr: the VLAN priority could not be set, so frames go out without it.
    cfgerr=1: a configuration error stops all DHCP; the reason is in the log.
        The banner shows cfgerr and pcperr first, on both nodes.
    novip=1: the CARP VIP is not on the interface, so this node cannot take over
        (carp.CarpVipWatch). The role alone looks like a healthy backup's.
    vmac: the source-MAC rewrite (vmac.VmacState: built, native, unknown, or why it is
        not active, such as refused:hooks-taken); only while that option is on."""
    line = f"{int(hb.written_at)} bound={hb.bound_ip or '-'} lease={hb.lease} t1={hb.t1} t2={hb.t2} src={hb.src}"
    if hb.master is not None:
        line += f" master={1 if hb.master else 0}"
    line += f" demote_now={1 if hb.demote_now else 0}"
    if hb.nudge is not None:
        last_nudge_at, last_reply_at, gw = hb.nudge
        line += f" nudge={int(last_nudge_at)} arpok={int(last_reply_at)}"
        if gw:
            line += f" gw={gw}"
    if hb.vlan_pcp_error:
        line += f" pcperr={hb.vlan_pcp_error}"
    if hb.has_config_error:
        line += " cfgerr=1"
    if hb.vip_missing:
        line += " novip=1"
    if hb.vmac:
        line += f" vmac={hb.vmac}"
    return line + "\n"


def mismatch_line(now: float, got: str, want: str) -> str:
    """The heartbeat line for an ISP address that differs from the VIP."""
    return f"{int(now)} MISMATCH got={got} want={want}\n"


def write_heartbeat(path: "str | None", content: str) -> None:
    """Write the heartbeat file atomically (no-op without a path). A failure is
    logged: the heartbeat drives CARP gating, so it must not fail silently."""
    if not path:
        return
    try:
        atomic_write(path, content)
    except OSError as e:
        LOG.warning("heartbeat write failed (%s): %s", path, e)
