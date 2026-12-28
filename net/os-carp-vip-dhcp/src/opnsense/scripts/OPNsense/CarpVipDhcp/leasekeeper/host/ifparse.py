"""Parse ifconfig(8) output text.

The counterpart to syscmd, which *runs* ifconfig: this module *reads* its text, so every reader
(carp.py and vmac.py for the CARP line, keeper.py for the carrier status, status.py for the CARP
roles) interprets it the same way. Pure text in, values out; no IO.
"""
import ipaddress
import itertools
import re
from enum import StrEnum


# One regex owns the CARP line shape ("carp: <ROLE> vhid <N> ..."). The role is a
# complete whitespace-bounded token (\S+, so the lossless contract holds even for a
# token with non-word characters). The vhid is the whole number followed by (?!\S) --
# whitespace or end of text -- so vhid 149 matches neither 14, 1490, nor a malformed
# "149x" / "149-foo" (a bare \b would still accept a trailing non-word char like '-').
_CARP_LINE = re.compile(r"carp:\s+(\S+)\s+vhid\s+(\d+)(?!\S)")

# An IPv4 address with its vhid: "inet A.B.C.D netmask ... vhid <N>".
_CARP_ADDRESS = re.compile(r"\binet\s+(\S+)\s[^\n]*\bvhid\s+(\d+)(?!\S)")

# One interface's part of a whole `ifconfig`: its header line and the indented lines under it.
_IFACE_BLOCK = re.compile(r"^(\S+): flags(.*?)(?=^\S|\Z)", re.MULTILINE | re.DOTALL)
_STATUS_ACTIVE = "status: active"    # carrier up
_STATUS_PREFIX = "status: "          # a status line is present at all (up or down)


class CarpRole(StrEnum):
    """The CARP states ifconfig(8) reports. StrEnum (like constants.Phase) so a
    member is its own ifconfig token."""
    MASTER = "MASTER"
    BACKUP = "BACKUP"
    INIT = "INIT"


def carp_roles(ifconfig_text):
    """Map vhid (str) -> role token (str) for every CARP line in `ifconfig_text`
    (empty dict when the text is None/empty). The role token is passed through
    verbatim -- an unrecognised state is kept, not dropped, so the status view
    never loses a VIP (CarpRole names the three states carp(4) actually emits)."""
    if not ifconfig_text:
        return {}
    return {vhid: role for role, vhid in _CARP_LINE.findall(ifconfig_text)}


def carp_roles_by_iface(ifconfig_text):
    """Map (interface, vhid) -> role token over a whole `ifconfig`: a vhid is unique per
    interface only, so two interfaces may use the same one in different roles."""
    return {(iface, vhid): role
            for iface, block in _IFACE_BLOCK.findall(ifconfig_text or "")
            for vhid, role in carp_roles(block).items()}


def is_carp_master(ifconfig_text, vhid):
    """True/False whether `vhid` is CARP MASTER in `ifconfig_text`, or None when
    the text is missing (probe failed) -- distinct from present-but-not-master
    (False). vhid is matched exactly, so 199 never reads as 19 or 1990."""
    if ifconfig_text is None:
        return None
    return carp_roles(ifconfig_text).get(str(vhid)) == CarpRole.MASTER


def has_carp_vip(ifconfig_text, address, vhid):
    """Whether `address` is on the interface with `vhid`. The CARP line alone does not say it:
    another VIP, an IPv6 one say, can share the vhid."""
    return (address, str(vhid)) in _CARP_ADDRESS.findall(ifconfig_text)


def carrier_up(ifconfig_text):
    """Interface carrier from `ifconfig_text`: True on 'status: active', False on
    a present-but-inactive status line, None when it cannot be read (text missing,
    or the NIC reports no status line at all)."""
    if ifconfig_text is None:
        return None
    if _STATUS_ACTIVE in ifconfig_text:
        return True
    if _STATUS_PREFIX in ifconfig_text:
        return False
    return None


def iface_ipv4_cidr(ifconfig_text):
    """(address, bits) of the first IPv4 in `ifconfig -f inet:cidr <iface> inet`
    text ('inet A.B.C.D/NN ...'), or None when the text is missing or has no valid inet
    address with a prefix length.

    The caller (syscmd.iface_ipv4) always requests `-f inet:cidr`,
    so the address carries its prefix length inline -- no hex netmask (0xMMMMMMMM) to
    convert. Text without a /NN (an ifconfig that did not honour -f) returns None, and
    the caller defers."""
    if not ifconfig_text:
        return None
    for tok, following in itertools.pairwise(ifconfig_text.split()):
        if tok == "inet":
            addr, slash, bits_text = following.partition("/")
            if not slash:
                return None            # not the -f inet:cidr form -> no prefix length
            try:
                bits = int(bits_text)
                ipaddress.IPv4Address(addr)   # IPv4 only: reject an inet6 slipping through
            except ValueError:
                return None
            return (addr, bits) if 0 <= bits <= 32 else None
    return None
