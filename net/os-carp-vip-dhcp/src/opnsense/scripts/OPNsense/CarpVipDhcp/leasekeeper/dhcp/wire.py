"""Backend-neutral wire layer: the frame types the capture backend decodes
into, plus the reply parse/format/build helpers and the static capture filter.

These carry no client state; the stateful protocol sequences live in
dhcpclient. The option (name, value) vocabulary used here is the keeper's own
internal vocabulary (codec maps it to the numeric DHCP option codes on the wire).
"""
import logging
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any, NamedTuple

from ..constants import (
    DHCP_CLIENT_PORT,
    DHCP_SERVER_PORT,
    ETHER_BROADCAST,
    LOGGER_NAME,
    OWN_REQUEST_CODES,
    DhcpOptName,
    mtype_name,  # pyright: ignore[reportUnknownVariableType]
)


LOG = logging.getLogger(LOGGER_NAME)

# The C0 control characters and DEL: a newline would forge a log line, an escape
# sequence would drive the terminal that reads the log.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

# A decoded reply option value: an address (str), a number (int) or raw bytes.
type ReceivedOptionValue = int | str | bytes

# A received option entry: (name, value), or a bare marker such as "end".
type ReceivedOption = tuple[str, ReceivedOptionValue] | str

# An outbound option value: an address, text, raw bytes, a code list (PRL), or None (not sent).
type OutboundOptionValue = str | bytes | Sequence[int] | None

# An outbound option entry: (name, value), a raw (code, bytes) Send Option, or the "end" marker.
type OutboundOption = tuple[str, OutboundOptionValue] | tuple[int, bytes] | str


class DhcpReply(NamedTuple):
    """A parsed DHCP reply, snapshotted from the capture thread.

    `message` (option 56) is the server's optional text, mainly a NAK reason;
    `subnet_mask` (option 1) drives the cross-subnet follow; `giaddr` (BOOTP
    header) is the relay agent, None when the server is directly attached;
    `xid` names the exchange it answers. The trailing four default so shorter constructions stay valid."""
    mtype: int | None
    yiaddr: str | None
    server_id: str | None
    lease_time: int | None
    t1: int | None
    t2: int | None
    router: str | None
    message: bytes | str | None = None
    subnet_mask: str | None = None
    giaddr: str | None = None
    xid: int | None = None


class BootpFrame(NamedTuple):
    """A received BOOTP/DHCP frame in backend-neutral shape: the capture
    backend decodes raw bytes to this before the keeper sees it. `chaddr` is
    raw bytes; `options` is a list of (name, value) tuples in the keeper's own
    option vocabulary (the names in codec's _OPT_ENCODERS/_OPT_DECODERS), which
    parse_reply reads regardless of backend."""
    op: int
    xid: int
    yiaddr: str
    chaddr: bytes
    giaddr: str | None
    options: list[ReceivedOption]


class ArpFrame(NamedTuple):
    """A received ARP frame (the capture filter already narrows ARP to replies,
    but op still travels so the handler re-checks rather than trusting it).
    `sender_mac` is the address inside the ARP payload, not the Ethernet source: a
    router with a virtual MAC (VRRP, CARP) answers with it from its own port's MAC."""
    op: int
    sender_ip: str
    target_ip: str
    sender_mac: str = ""


class OutboundDhcpMessage(NamedTuple):
    """One outbound DHCP client message in backend-neutral shape: the fields
    that go on the wire (Ethernet src/dst, IP src/dst, the BOOTP
    chaddr/xid/ciaddr/flags, and the option list). DhcpClient builds it; the
    capture backend encodes it to raw bytes. The send-side counterpart to the
    received BootpFrame."""
    eth_src: str
    ip_src: str
    ip_dst: str
    chaddr: bytes
    xid: int
    ciaddr: str
    flags: int
    options: list[OutboundOption]
    secs: int = 0      # BOOTP 'secs': seconds since the exchange began (0 in a RELEASE)
    eth_dst: str = ETHER_BROADCAST


# Static BPF capture filter: DHCP (broadcast OFFER/ACK) + ARP replies to our nudge
# (arp[6:2]=2). A boundary, not an optimization -- it keeps everything else (incl. the
# segment's broadcast who-has flood) out of the Python parser.
_DHCP_ARP_CLAUSE = f"(udp and (port {DHCP_SERVER_PORT} or port {DHCP_CLIENT_PORT})) or (arp and arp[6:2] = 2)"

# The same clauses are repeated under `vlan 0` so an 802.1Q priority-tagged frame
# (VID 0, see codec.decode_ether) is accepted like its untagged twin. libpcap's
# `vlan` keyword shifts the offsets of everything after it by the 4-byte tag, so
# the untagged clauses must come first.
CAPTURE_FILTER = f"{_DHCP_ARP_CLAUSE} or (vlan 0 and ({_DHCP_ARP_CLAUSE}))"


def sanitize_message(msg: bytes | str | None) -> str:
    """DHCP option-56 server text (usually a NAK reason) as a sanitized str, or
    "" when absent. Option 56 may arrive as bytes or str depending on the server.

    The text is attacker-controlled (any host on the segment can race a NAK with
    a matching xid) and is written to the log, so strip control characters --
    newlines that would forge log lines and terminal escape sequences -- before
    it goes anywhere. Printable content is preserved."""
    if isinstance(msg, bytes):
        msg = msg.decode(errors="replace")
    if not msg:
        return ""
    return _CONTROL_CHARS.sub("?", str(msg)).strip()


def fmt_reply(rx: DhcpReply) -> str:
    """One readable line decoding a received first-party DHCP reply. Logged at
    DEBUG (the keeper's default level), so every reply's fields (type, addresses,
    timers, gateway, mask, relay, server text) show in the log without a capture."""
    txt = sanitize_message(rx.message)
    mtype = mtype_name(rx.mtype)
    msg = f" msg={txt!r}" if txt else ""
    return (f"{mtype} yiaddr={rx.yiaddr or '-'} server={rx.server_id or '-'} "
            f"giaddr={rx.giaddr or 'none'} lease={'-' if rx.lease_time is None else rx.lease_time} "
            f"t1={'-' if rx.t1 is None else rx.t1} t2={'-' if rx.t2 is None else rx.t2} "
            f"gw={rx.router or '-'} mask={rx.subnet_mask or '-'}{msg}")


def _zero_ip_to_none(addr: str | None) -> str | None:
    """A BOOTP address field of 0.0.0.0 (or unset) means 'no address'; map it to
    None so it is falsy, not the truthy string "0.0.0.0"."""
    return None if addr in (None, "0.0.0.0", 0) else addr


def parse_reply(frame: BootpFrame) -> DhcpReply:
    """Snapshot only the handful of DHCP options the keeper acts on from a
    BootpFrame into a DhcpReply; the rest of the reply's option data --
    untrusted, from whatever answered on the wire -- is left untouched.

    message (opt 56) is the server's text (e.g. a NAK reason); subnet_mask
    (opt 1) drives the cross-subnet follow."""
    # Last value wins per name (as the old assignment chain did). A comprehension
    # rather than dict(frame.options) so a multi-value option that decodes to a
    # 3+-tuple is still read by its first value (o[1]) instead of raising.
    opts: dict[str, Any] = {o[0]: o[1] for o in frame.options if isinstance(o, tuple)}

    # An unset BOOTP address is 0.0.0.0 on the wire; normalize both to None so a
    # relay-less reply (giaddr) and a "no address" reply (yiaddr on a NAK, or a
    # broken/rogue reply) read as absent rather than as a truthy "0.0.0.0" -- in
    # particular so the yiaddr-derived "bound" signal can never latch onto 0.0.0.0.
    gi = _zero_ip_to_none(frame.giaddr)   # relay agent; absent = directly attached
    yi = _zero_ip_to_none(frame.yiaddr)
    return DhcpReply(
        mtype=opts.get(DhcpOptName.MESSAGE_TYPE), yiaddr=yi,
        server_id=opts.get(DhcpOptName.SERVER_ID), lease_time=opts.get(DhcpOptName.LEASE_TIME),
        t1=opts.get(DhcpOptName.RENEWAL_TIME), t2=opts.get(DhcpOptName.REBINDING_TIME),
        router=opts.get(DhcpOptName.ROUTER), message=opts.get(DhcpOptName.MESSAGE),
        subnet_mask=opts.get(DhcpOptName.SUBNET_MASK), giaddr=gi, xid=frame.xid)


def build_param_req_list(request_codes: Iterable[int] = ()) -> list[int]:
    """The Parameter Request List (option 55): the operator's Request Options in
    their order, then the codes the keeper itself needs (OWN_REQUEST_CODES) that
    are not already there, so the server always returns the mask/router/timers
    the keeper acts on. With no Request Options it is OWN_REQUEST_CODES."""
    return list(dict.fromkeys([*request_codes, *OWN_REQUEST_CODES]))


def build_outbound_options(mtype: str, extra_opts: Iterable[OutboundOption], id_opts: Iterable[tuple[str, str | bytes]],
                           send_opts: Iterable[tuple[int, bytes]] = (),
                           param_req_list: Sequence[int] | None = None) -> list[OutboundOption]:
    """The DHCP option list for a message: type, the Parameter Request List
    (see build_param_req_list; None is the keeper's own), the identity options, the
    operator's Send Options as raw (code, bytes) tuples, then the per-message
    extras."""
    param_req_list = OWN_REQUEST_CODES if param_req_list is None else param_req_list
    return [(DhcpOptName.MESSAGE_TYPE, mtype), (DhcpOptName.PARAM_REQ_LIST, param_req_list),
            *id_opts, *send_opts, *extra_opts, "end"]


def deliver_guarded(handler: Callable[[Any], object] | None, frame: ArpFrame | BootpFrame | None) -> None:
    """Run a keeper frame callback under its own guard: a failure in there is
    a handler bug, not a parse error, and must neither kill the capture
    thread nor be mislabelled as malformed input. Lives in this low wire layer
    (which the capture backend imports) rather than in capture.py, so the
    backend's imports stay acyclic (and a second backend could reuse it)."""
    if frame is None:
        return
    try:
        handler(frame)  # pyright: ignore[reportOptionalCall]
    except Exception:  # pylint: disable=broad-exception-caught
        # A handler bug, not malformed input (parse errors never reach here): make
        # it visible at the default log view, with a traceback to fix it, rather
        # than hiding it at DEBUG. We still swallow it so one bad frame cannot kill
        # the capture thread.
        LOG.warning("frame handler error -- dropping this frame", exc_info=True)
