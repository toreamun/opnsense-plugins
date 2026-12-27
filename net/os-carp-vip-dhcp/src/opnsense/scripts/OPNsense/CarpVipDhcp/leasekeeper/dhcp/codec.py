"""Raw wire codec and the embedded BPF filter for the bpf capture backend.

Hand encoders/decoders for exactly the frames the keeper exchanges (no packet
library), plus the /dev/bpf ioctl constants, the precompiled classic-BPF filter
and the capture-buffer walk. The decoders parse untrusted WAN input: every
access is bounds-checked and a malformed frame decodes to None (dropped).
"""
import contextlib
import ipaddress
import struct
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Any

from ..constants import (
    ETHER_ZERO,
    MAX_REQUEST_BYTES,
    RESERVED_SEND_CODES,
    ArpOp,
    BootpOp,
    DhcpOptCode,
    DhcpOptName,
    MsgType,
    SendMsgType,
)
from ..util import mac_to_bytes  # pyright: ignore[reportUnknownVariableType]
from .wire import (
    ArpFrame,
    BootpFrame,
    OutboundOption,
    ReceivedOption,
    ReceivedOptionValue,
    build_outbound_options,
    build_param_req_list,
)


# ---- raw wire codec (bpf backend) ----
# Hand encoders/decoders for exactly the frames the keeper exchanges, so the
# bpf backend needs no packet library. The decoders parse untrusted WAN input:
# every access is bounds-checked and a malformed frame decodes to None
# (dropped) rather than raising.

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100      # IEEE 802.1Q tag (TPID); VID 0 = priority-tagged, no VLAN membership
QINQ_TPIDS = frozenset((0x88A8, 0x9100))   # 802.1ad / legacy QinQ: stacked tags, never priority-only
ETHER_HDR_LEN = 14           # Ethernet II header: 6 dst + 6 src + 2 ethertype
ETHERTYPE_OFFSET = 12        # the ethertype field sits at bytes 12-13 (end of the header)
VLAN_TAG_LEN = 4             # an 802.1Q tag: TPID (2) + TCI (2), inserted after the source MAC
VLAN_VID_MASK = 0x0FFF       # the VID bits of the TCI (the upper 4 are PCP priority + DEI)
ETHER_MIN_FRAME_LEN = 60     # minimum Ethernet frame (without FCS); short ARP frames are padded
DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"  # RFC 2131 options magic cookie
BOOTP_HDR_LEN = 236          # fixed BOOTP header before the magic cookie
BOOTP_MIN_MSG_LEN = 300      # RFC 1542 4.1 minimum BOOTP message; reference clients pad to it
IPPROTO_UDP = 17

# IP header TOS and TTL as FreeBSD dhclient sets them on every DHCP packet it sends,
# broadcast and unicast alike (assemble_udp_ip_header in sbin/dhclient/packet.c), so
# the keeper's frames match the native WAN DHCP client an ISP sees.
IPV4_TOS = 0x10              # IPTOS_LOWDELAY
IPV4_TTL = 128
IPV4_HDR_LEN = 20             # fixed IPv4 header we build (no options)
UDP_HDR_LEN = 8             # UDP header (src/dst port, length, checksum)

# The DHCP message types the keeper SENDS, keyed by the option name the outbound
# option lists carry (a SendMsgType, which IS the lowercased MsgType name). Keyed
# by that send type -> its wire code (the MsgType value); only these three are sent.
_MTYPE_CODES = {t: MsgType[t.name] for t in SendMsgType}


def _ip4_bytes(ip: str | None) -> bytes:
    """Dotted-quad string (None -> 0.0.0.0) -> 4 raw bytes."""
    return ipaddress.IPv4Address(ip or "0.0.0.0").packed


def _ip4_str(raw: bytes) -> str:
    """4 raw bytes -> dotted-quad string."""
    return str(ipaddress.IPv4Address(bytes(raw)))


def _text_opt_bytes(v: str | bytes) -> bytes:
    """Text-ish option value -> bytes (client-id arrives pre-encoded)."""
    return v if isinstance(v, bytes) else str(v).encode()


# Outbound option encoders: option name -> (wire code, value encoder) for
# exactly the options the keeper sends (build_outbound_options uses these names; a received
# frame's BootpFrame.options carries the names _OPT_DECODERS gives).
_OPT_ENCODERS: dict[str, tuple[DhcpOptCode, Callable[[Any], bytes]]] = {
    DhcpOptName.MESSAGE_TYPE: (DhcpOptCode.MESSAGE_TYPE, lambda v: bytes([_MTYPE_CODES[v]])),
    DhcpOptName.PARAM_REQ_LIST: (DhcpOptCode.PARAM_REQ_LIST, bytes),  # list of option codes
    DhcpOptName.REQUESTED_ADDR: (DhcpOptCode.REQUESTED_ADDR, _ip4_bytes),
    DhcpOptName.SERVER_ID: (DhcpOptCode.SERVER_ID, _ip4_bytes),
    DhcpOptName.HOSTNAME: (DhcpOptCode.HOSTNAME, _text_opt_bytes),
    DhcpOptName.VENDOR_CLASS_ID: (DhcpOptCode.VENDOR_CLASS_ID, _text_opt_bytes),
    DhcpOptName.CLIENT_ID: (DhcpOptCode.CLIENT_ID, _text_opt_bytes),
}


def _encode_dhcp_options(options: Iterable[OutboundOption]) -> bytes:
    """An option list (name/value tuples + "end") -> the raw options field.
    A tuple whose name is an int is a raw (code, bytes) option, sent as is (the
    operator's Send Options). Options with a None value are dropped (a broadcast
    RELEASE carries no server-id); the end option is always appended."""
    code: int
    raw: bytes
    out = bytearray()
    for o in options:
        if not isinstance(o, tuple) or o[1] is None:
            continue   # the "end" marker (appended below) or a valueless option
        if isinstance(o[0], int):
            code, raw = o  # pyright: ignore[reportAssignmentType]
        else:
            code, encode = _OPT_ENCODERS[o[0]]
            raw = encode(o[1])
        out += bytes([code, len(raw)]) + raw
    out.append(DhcpOptCode.END)
    return bytes(out)


def encode_bootp_request(chaddr: bytes, xid: int, ciaddr: str, flags: int,  # pylint: disable=too-many-arguments
                         options: Iterable[OutboundOption], *, secs: int = 0) -> bytes:
    """A BOOTREQUEST payload: fixed BOOTP header + cookie + options, padded to
    the RFC 1542 minimum message size (some servers drop shorter ones). secs is
    clamped to the 16-bit field here, so a long exchange can never make the pack
    raise and stop the sends."""
    # BOOTP header, network byte order: op/htype/hlen/hops as 4 u8 (4B), xid as
    # u32 (I), secs and flags as u16 each (HH). htype=1 (Ethernet), hlen=6 (MAC
    # length), hops=0.
    hdr = struct.pack("!4BIHH", BootpOp.REQUEST, 1, 6, 0, xid, max(0, min(int(secs), 0xFFFF)), flags)
    hdr += _ip4_bytes(ciaddr) + b"\x00" * 12                 # ciaddr, then yiaddr/siaddr/giaddr zero
    hdr += chaddr.ljust(16, b"\x00")[:16]                    # chaddr field (16 bytes)
    hdr += b"\x00" * 192                                     # sname (64) + file (128), unused
    payload = hdr + DHCP_MAGIC_COOKIE + _encode_dhcp_options(options)
    return payload.ljust(BOOTP_MIN_MSG_LEN, b"\x00")


def outbound_option_problem(id_opts: Iterable[tuple[str, str | bytes]],
                            send_opts: Iterable[tuple[int, bytes]]) -> "str | None":
    """Why the keeper's own options cannot go out as they are, or None: an
    identity option (vendor class, client-id, hostname) or a Send Option over 255
    bytes, a reserved code, or a code given twice (also against an identity
    option). The model refuses all of these on save, so this only catches a
    hand-edited config or one synced from another version. Messages name codes
    and sizes, never values."""
    seen: set[int] = set()
    for name, value in id_opts:
        code, encode = _OPT_ENCODERS[name]
        if (size := len(encode(value))) > 255:
            return f"option {code} is {size} bytes (1-255)"
        seen.add(code)
    for code, value in send_opts:
        if code in RESERVED_SEND_CODES:
            return f"Send Options carry reserved option {code}"
        if code in seen:
            return f"Send Options set option {code} twice, or a field of the keeper already sends it"
        if not 0 < len(value) < 256:
            return f"Send Options give option {code} {len(value)} bytes (1-255)"
        seen.add(code)
    return None


def largest_request_bytes(id_opts: Iterable[tuple[str, str | bytes]], send_opts: Iterable[tuple[int, bytes]],
                          request_codes: Iterable[int]) -> int:
    """The IP datagram size of the keeper's largest request: a REQUEST that
    carries every option it can (requested address and server identifier too)."""
    extra = [(DhcpOptName.REQUESTED_ADDR, "0.0.0.0"), (DhcpOptName.SERVER_ID, "0.0.0.0")]
    options = build_outbound_options(SendMsgType.REQUEST, extra, id_opts, send_opts,
                                     build_param_req_list(request_codes))
    return IPV4_HDR_LEN + UDP_HDR_LEN + len(encode_bootp_request(b"\x00" * 6, 0, "0.0.0.0", 0, options))


def request_options_report(id_opts: Sequence[tuple[str, str | bytes]], send_opts: Sequence[tuple[int, bytes]],
                           request_codes: Iterable[int]) -> "tuple[str | None, int]":
    """(configuration problem or None, largest request size): an unusable request
    option (outbound_option_problem), or a request too large for one frame. The
    size is only measured for usable options (an option over 255 bytes cannot
    even be encoded) and is 0 otherwise."""
    problem = outbound_option_problem(id_opts, send_opts)
    if problem is not None:
        return problem, 0
    size = largest_request_bytes(id_opts, send_opts, request_codes)
    if size > MAX_REQUEST_BYTES:
        return f"the DHCP request is {size} bytes, more than one {MAX_REQUEST_BYTES}-byte frame", size
    return None, size


def _inet_checksum(data: bytes) -> int:
    """RFC 1071 ones-complement sum over 16-bit words (odd length zero-padded)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def encode_ipv4_udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    """An IPv4+UDP datagram around payload, checksums computed. A UDP checksum
    of 0 means "none sent", so a sum that works out to 0 transmits as 0xFFFF
    (RFC 768)."""
    udp_len = UDP_HDR_LEN + len(payload)

    # UDP checksum pseudo-header (RFC 768): src+dst IPs, then a zero byte, the
    # protocol number and the UDP length -- u8/u8/u16 (BBH).
    pseudo = _ip4_bytes(src) + _ip4_bytes(dst) + struct.pack("!BBH", 0, IPPROTO_UDP, udp_len)

    # UDP header: src port, dst port, length, checksum -- four u16 (4H). Built
    # once with a zero checksum to sum over, then rebuilt with the real one.
    udp_fmt = "!4H"
    udp_hdr = struct.pack(udp_fmt, sport, dport, udp_len, 0)
    cksum = _inet_checksum(pseudo + udp_hdr + payload) or 0xFFFF
    udp_hdr = struct.pack(udp_fmt, sport, dport, udp_len, cksum)

    # IPv4 header, u8/u8/u16*3/u8/u8/u16 (BBHHHBBH): version/ihl, tos, total
    # length, id, flags/frag, ttl, proto, checksum (zeroed here, patched below).
    ip_hdr = (struct.pack("!BBHHHBBH", 0x45, IPV4_TOS, IPV4_HDR_LEN + udp_len, 0, 0, IPV4_TTL, IPPROTO_UDP, 0)
              + _ip4_bytes(src) + _ip4_bytes(dst))
    ip_hdr = ip_hdr[:10] + _inet_checksum(ip_hdr).to_bytes(2, "big") + ip_hdr[12:]
    return ip_hdr + udp_hdr + payload


def encode_ether(dst: str, src: str, ethertype: int, payload: bytes) -> bytes:
    """An Ethernet II frame."""
    return mac_to_bytes(dst) + mac_to_bytes(src) + ethertype.to_bytes(2, "big") + payload


# The fixed Ethernet/IPv4 ARP header prefix (htype/ptype/hlen/plen), shared by
# the encoder and the decoder so the two cannot drift.
_ARP_ETH_IPV4_PREFIX = struct.pack("!HHBB", 1, ETHERTYPE_IPV4, 6, 4)
ARP_PKT_LEN = 28             # a full Ethernet/IPv4 ARP packet (6-byte prefix + op + 2 MACs + 2 IPs)


def encode_arp_request(sender_mac: str, sender_ip: str, target_ip: str) -> bytes:
    """An ARP who-has target_ip tell sender_ip from sender_mac (the nudge
    frame; the shaping rationale lives at the ArpNudge call site)."""
    return (_ARP_ETH_IPV4_PREFIX + struct.pack("!H", ArpOp.REQUEST)
            + mac_to_bytes(sender_mac) + _ip4_bytes(sender_ip) + mac_to_bytes(ETHER_ZERO) + _ip4_bytes(target_ip))


def _u32(v: bytes) -> int:
    """4-byte big-endian option value -> int (a shorter value is malformed)."""
    if len(v) < 4:
        raise ValueError("short integer option")
    return int.from_bytes(v[:4], "big")


def _first_ip(v: bytes) -> str:
    """First IPv4 address in an option value (option 3 may list several)."""
    if len(v) < 4:
        raise ValueError("short address option")
    return _ip4_str(v[:4])


# Inbound option decoders: wire code -> (option name, value decoder) for
# exactly the options parse_reply acts on; everything else is skipped unread
# (untrusted input, narrow surface).
_OPT_DECODERS: dict[int, tuple[DhcpOptName, Callable[[bytes], ReceivedOptionValue]]] = {
    DhcpOptCode.SUBNET_MASK: (DhcpOptName.SUBNET_MASK, _first_ip),
    DhcpOptCode.ROUTER: (DhcpOptName.ROUTER, _first_ip),
    DhcpOptCode.LEASE_TIME: (DhcpOptName.LEASE_TIME, _u32),
    DhcpOptCode.MESSAGE_TYPE: (DhcpOptName.MESSAGE_TYPE, lambda v: v[0]),
    DhcpOptCode.SERVER_ID: (DhcpOptName.SERVER_ID, _first_ip),
    DhcpOptCode.MESSAGE: (DhcpOptName.MESSAGE, bytes),
    DhcpOptCode.RENEWAL_TIME: (DhcpOptName.RENEWAL_TIME, _u32),
    DhcpOptCode.REBINDING_TIME: (DhcpOptName.REBINDING_TIME, _u32),
}


def _decode_dhcp_options(data: bytes) -> list[ReceivedOption]:
    """Bounds-checked TLV walk over the options field of an untrusted reply.
    Unknown options are skipped without decoding; any truncation ends the walk
    with what was parsed so far. Never raises on malformed input.

    Option overload (option 52), where a server continues its options into the
    BOOTP sname/file fields, is deliberately NOT handled: the keeper's parameter
    request list is its own six codes plus whatever Request Options the operator
    adds, so a reply normally fits the options field with room to spare and no
    server the keeper talks to is expected to overload."""
    options: list[ReceivedOption] = []
    pos = 0
    while pos < len(data):
        code = data[pos]
        if code == DhcpOptCode.PAD:     # a single padding byte, no length/value
            pos += 1
            continue
        if code == DhcpOptCode.END:     # explicit end of options
            break
        if pos + 2 > len(data):         # the length byte itself is missing
            break
        length = data[pos + 1]
        value = data[pos + 2:pos + 2 + length]
        if len(value) < length:         # the value runs past the end of the buffer
            break

        decoder = _OPT_DECODERS.get(code)
        if decoder is not None:
            name, decode_value = decoder

            # A malformed value in a known option is skipped; the walk goes on.
            with contextlib.suppress(ValueError, IndexError):
                options.append((name, decode_value(value)))
        pos += 2 + length
    return options


def decode_arp(pkt: bytes) -> "ArpFrame | None":
    """Raw ARP payload -> ArpFrame, or None unless it is a well-formed
    Ethernet/IPv4 ARP."""
    if len(pkt) < ARP_PKT_LEN or not pkt.startswith(_ARP_ETH_IPV4_PREFIX):
        return None

    # ARP field offsets: op 6:8, sender-MAC (sha) 8:14, sender-IP (spa) 14:18, target-IP (tpa) 24:28.
    return ArpFrame(int.from_bytes(pkt[6:8], "big"), _ip4_str(pkt[14:18]), _ip4_str(pkt[24:28]),
                    sender_mac=pkt[8:14].hex(":"))


def decode_ipv4_bootp(pkt: bytes) -> "BootpFrame | None":
    """Raw IPv4 payload of an Ethernet frame -> BootpFrame, or None unless it
    is an unfragmented UDP datagram carrying a plausible BOOTP message with
    the DHCP cookie. Every bound is checked (untrusted WAN input)."""
    if len(pkt) < IPV4_HDR_LEN or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    total = int.from_bytes(pkt[2:4], "big")
    if ihl < IPV4_HDR_LEN or total < ihl + UDP_HDR_LEN or len(pkt) < ihl + UDP_HDR_LEN:
        return None
    is_udp = pkt[9] == IPPROTO_UDP
    is_unfragmented = (int.from_bytes(pkt[6:8], "big") & 0x3FFF) == 0   # no MF bit, no frag offset
    if not (is_udp and is_unfragmented):
        return None

    # Bound the BOOTP slice by the UDP length too, not just the IP total: a
    # datagram whose UDP length is shorter than the IP payload would otherwise
    # let trailing bytes be parsed as DHCP options. Trust the smallest of the
    # three lengths (untrusted input); a UDP length shorter than its own header
    # is malformed.
    udp_len = int.from_bytes(pkt[ihl + 4:ihl + 6], "big")
    if udp_len < UDP_HDR_LEN:
        return None
    end = min(total, ihl + udp_len, len(pkt))
    bootp = pkt[ihl + UDP_HDR_LEN:end]              # UDP payload, minus any link padding
    if not bootp.startswith(DHCP_MAGIC_COOKIE, BOOTP_HDR_LEN):  # also too short to hold it
        return None

    # The options walk only pays off for server replies; on a shared segment
    # the filter also passes other clients' broadcast BOOTREQUESTs, which the
    # keeper drops on op anyway -- skip their TLV walk in this hot path.
    op = bootp[0]
    return BootpFrame(op=op,
                      xid=int.from_bytes(bootp[4:8], "big"),
                      yiaddr=_ip4_str(bootp[16:20]),
                      chaddr=bytes(bootp[28:44]),
                      giaddr=_ip4_str(bootp[24:28]),
                      options=(_decode_dhcp_options(bootp[BOOTP_HDR_LEN + len(DHCP_MAGIC_COOKIE):])
                               if op == BootpOp.REPLY else []))


def decode_ether(frame: bytes) -> "tuple[int, bytes] | None":
    """Split a captured Ethernet frame into (ethertype, payload), or None for
    a runt frame or a rejected tag.

    An 802.1Q priority tag -- TPID 0x8100 with VID 0, priority-only with no
    VLAN membership -- is stripped so the frame decodes exactly like its
    untagged twin (some access networks send DHCP replies that way, and the
    kernel's own IP stack treats VID 0 as untagged too). Every other tag is
    rejected: a non-zero VID is another VLAN's traffic, a QinQ TPID a stacked
    tag. The capture filter excludes most of these already; the decoder
    re-checks rather than trusting it, as everywhere else."""
    if len(frame) < ETHER_HDR_LEN:
        return None
    ethertype = int.from_bytes(frame[ETHERTYPE_OFFSET:ETHER_HDR_LEN], "big")
    if ethertype in QINQ_TPIDS:
        return None
    if ethertype != ETHERTYPE_VLAN:
        return ethertype, frame[ETHER_HDR_LEN:]
    if len(frame) < ETHER_HDR_LEN + VLAN_TAG_LEN:
        return None
    tci, inner_ethertype = struct.unpack_from("!HH", frame, ETHER_HDR_LEN)   # the TPID sat in the ethertype slot
    if tci & VLAN_VID_MASK:
        return None
    return inner_ethertype, frame[ETHER_HDR_LEN + VLAN_TAG_LEN:]


# ---- /dev/bpf plumbing (bpf backend) ----
# FreeBSD ioctl codes for the LP64 platforms OPNsense ships on (amd64/aarch64),
# precomputed from net/bpf.h so no C headers are needed at runtime.
BIOCGBLEN = 0x40044266       # _IOR('B', 102, u_int): kernel capture buffer size
BIOCSETF = 0x80104267        # _IOW('B', 103, struct bpf_program): attach the filter
BIOCPROMISC = 0x20004269     # _IO('B', 105): promiscuous mode
BIOCGDLT = 0x4004426A        # _IOR('B', 106, u_int): the interface's data-link type
BIOCSETIF = 0x8020426C       # _IOW('B', 108, struct ifreq): bind to the interface
BIOCIMMEDIATE = 0x80044270   # _IOW('B', 112, u_int): deliver per packet, not per full buffer
BIOCSHDRCMPLT = 0x80044275   # _IOW('B', 117, u_int): we supply the Ethernet source MAC
BIOCSETVLANPCP = 0x80044285  # _IOW('B', 133, u_int): 802.1p priority on written frames
DLT_EN10MB = 1               # Ethernet: the only link type this codec's offsets assume
BPF_ALIGNMENT = 8            # capture records align to sizeof(long)
BPF_HDR_FIXED_LEN = 26       # bh_tstamp(16) + bh_caplen(4) + bh_datalen(4) + bh_hdrlen(2)

# CAPTURE_FILTER (wire.py) compiled to classic-BPF opcodes, embedded so the
# daemon needs no runtime filter compiler. MUST stay in lockstep with that
# constant; regenerate on any FreeBSD/OPNsense host, from this package's parent
# directory, with the filter string read out of the module:
#   tcpdump -i <ethernet-iface> -dd "$(python3 -c 'from leasekeeper.dhcp.wire import CAPTURE_FILTER as f; print(f)')"
# which today is
#   (udp and (port 67 or port 68)) or (arp and arp[6:2] = 2)
#     or (vlan 0 and ((udp and (port 67 or port 68)) or (arp and arp[6:2] = 2)))
# Without touching an interface, `tcpdump -r <any EN10MB pcap> -dd '<filter>'`
# gives the same program with the file's snap length in the accept return; put
# the live default 262144 back.
# The trailing comment on each row is the `tcpdump -d` mnemonic so the table can
# be audited by eye against the filter string without a FreeBSD box; jump
# targets are absolute instruction indices (tcpdump's relative jt/jf + here+1).
# A bench test (testbench repo) asserts `tcpdump -ddd CAPTURE_FILTER` still
# equals this table, turning the lockstep requirement into an enforced invariant.
#
# Rows 00-22 are the untagged frame (ethertype at [12], payload from [14]);
# rows 23-51 repeat the same tests for an 802.1Q-tagged frame with VID 0
# (TCI at [14], inner ethertype at [16], payload from [18]) -- libpcap's
# `vlan` primitive accepts the 802.1Q, 802.1ad and QinQ TPIDs, and `vlan 0`
# drops any frame with VID bits set, so only priority tags get through
# (decode_ether then narrows the decoder to the 0x8100 TPID).
CAPTURE_FILTER_BPF = (
    (0x28, 0, 0, 0x0000000C),   # 00 ldh  [12]                 ; ethertype
    (0x15, 0, 10, 0x00000800),  # 01 jeq  #0x800  -> 02, ->12  ; IPv4?
    (0x30, 0, 0, 0x00000017),   # 02 ldb  [23]                 ; IPv4 proto
    (0x15, 0, 49, 0x00000011),  # 03 jeq  #17     -> 04, ->53  ; UDP?
    (0x28, 0, 0, 0x00000014),   # 04 ldh  [20]                 ; flags+frag
    (0x45, 47, 0, 0x00001FFF),  # 05 jset #0x1fff ->53, -> 06  ; fragment? drop
    (0xB1, 0, 0, 0x0000000E),   # 06 ldxb 4*([14]&0xf)         ; X = IP hdr len
    (0x48, 0, 0, 0x0000000E),   # 07 ldh  [x+14]               ; UDP src port
    (0x15, 43, 0, 0x00000043),  # 08 jeq  #67     ->52, -> 09  ; sport 67? accept
    (0x15, 42, 0, 0x00000044),  # 09 jeq  #68     ->52, -> 10  ; sport 68? accept
    (0x48, 0, 0, 0x00000010),   # 10 ldh  [x+16]               ; UDP dst port
    (0x15, 40, 36, 0x00000043),  # 11 jeq  #67     ->52, ->48   ; dport 67? accept
    (0x15, 0, 7, 0x000086DD),   # 12 jeq  #0x86dd -> 13, ->20  ; IPv6? (else ARP / tag)
    (0x30, 0, 0, 0x00000014),   # 13 ldb  [20]                 ; IPv6 next header
    (0x15, 0, 38, 0x00000011),  # 14 jeq  #17     -> 15, ->53  ; UDP?
    (0x28, 0, 0, 0x00000036),   # 15 ldh  [54]                 ; UDP src port (14+40)
    (0x15, 35, 0, 0x00000043),  # 16 jeq  #67     ->52, -> 17  ; sport 67? accept
    (0x15, 34, 0, 0x00000044),  # 17 jeq  #68     ->52, -> 18  ; sport 68? accept
    (0x28, 0, 0, 0x00000038),   # 18 ldh  [56]                 ; UDP dst port
    (0x15, 32, 28, 0x00000043),  # 19 jeq  #67     ->52, ->48   ; dport 67? accept
    (0x15, 0, 2, 0x00000806),   # 20 jeq  #0x806  -> 21, ->23  ; ARP? (else tag)
    (0x28, 0, 0, 0x00000014),   # 21 ldh  [20]                 ; ARP opcode
    (0x15, 29, 30, 0x00000002),  # 22 jeq  #2      ->52, ->53   ; is-at reply?
    (0x15, 2, 0, 0x00008100),   # 23 jeq  #0x8100 ->26, -> 24  ; 802.1Q TPID?
    (0x15, 1, 0, 0x000088A8),   # 24 jeq  #0x88a8 ->26, -> 25  ; 802.1ad TPID?
    (0x15, 0, 27, 0x00009100),  # 25 jeq  #0x9100 ->26, ->53   ; QinQ TPID? else drop
    (0x28, 0, 0, 0x0000000E),   # 26 ldh  [14]                 ; TCI (PCP/DEI/VID)
    (0x45, 25, 0, 0x00000FFF),  # 27 jset #0xfff  ->53, -> 28  ; VID != 0? drop
    (0x28, 0, 0, 0x00000010),   # 28 ldh  [16]                 ; inner ethertype
    (0x15, 0, 10, 0x00000800),  # 29 jeq  #0x800  -> 30, ->40  ; IPv4?
    (0x30, 0, 0, 0x0000001B),   # 30 ldb  [27]                 ; IPv4 proto
    (0x15, 0, 21, 0x00000011),  # 31 jeq  #17     -> 32, ->53  ; UDP?
    (0x28, 0, 0, 0x00000018),   # 32 ldh  [24]                 ; flags+frag
    (0x45, 19, 0, 0x00001FFF),  # 33 jset #0x1fff ->53, -> 34  ; fragment? drop
    (0xB1, 0, 0, 0x00000012),   # 34 ldxb 4*([18]&0xf)         ; X = IP hdr len
    (0x48, 0, 0, 0x00000012),   # 35 ldh  [x+18]               ; UDP src port
    (0x15, 15, 0, 0x00000043),  # 36 jeq  #67     ->52, -> 37  ; sport 67? accept
    (0x15, 14, 0, 0x00000044),  # 37 jeq  #68     ->52, -> 38  ; sport 68? accept
    (0x48, 0, 0, 0x00000014),   # 38 ldh  [x+20]               ; UDP dst port
    (0x15, 12, 8, 0x00000043),  # 39 jeq  #67     ->52, ->48   ; dport 67? accept
    (0x15, 0, 8, 0x000086DD),   # 40 jeq  #0x86dd -> 41, ->49  ; IPv6? (else ARP)
    (0x30, 0, 0, 0x00000018),   # 41 ldb  [24]                 ; IPv6 next header
    (0x15, 0, 10, 0x00000011),  # 42 jeq  #17     -> 43, ->53  ; UDP?
    (0x28, 0, 0, 0x0000003A),   # 43 ldh  [58]                 ; UDP src port (18+40)
    (0x15, 7, 0, 0x00000043),   # 44 jeq  #67     ->52, -> 45  ; sport 67? accept
    (0x15, 6, 0, 0x00000044),   # 45 jeq  #68     ->52, -> 46  ; sport 68? accept
    (0x28, 0, 0, 0x0000003C),   # 46 ldh  [60]                 ; UDP dst port
    (0x15, 4, 0, 0x00000043),   # 47 jeq  #67     ->52, ->48   ; dport 67? accept
    (0x15, 3, 4, 0x00000044),   # 48 jeq  #68     ->52, ->53   ; dport 68? accept (shared tail)
    (0x15, 0, 3, 0x00000806),   # 49 jeq  #0x806  -> 50, ->53  ; ARP?
    (0x28, 0, 0, 0x00000018),   # 50 ldh  [24]                 ; ARP opcode
    (0x15, 0, 1, 0x00000002),   # 51 jeq  #2      ->52, ->53   ; is-at reply?
    (0x6, 0, 0, 0x00040000),    # 52 ret  #262144              ; ACCEPT (snap len)
    (0x6, 0, 0, 0x00000000),    # 53 ret  #0                   ; DROP
)


def _bpf_align(nbytes: int) -> int:
    """Round a record length up to the BPF record alignment (sizeof(long))."""
    return (nbytes + BPF_ALIGNMENT - 1) & ~(BPF_ALIGNMENT - 1)


def bpf_frames(data: bytes) -> Iterator[bytes]:
    """Yield each captured Ethernet frame from a raw BPF read buffer.

    One read(2) can return several packets back to back, each prefixed by a
    struct bpf_hdr and padded to the record alignment. bh_tstamp occupies the
    first 16 bytes; bh_caplen, bh_datalen and bh_hdrlen follow. A record whose
    header or length is inconsistent ends the walk rather than risk misparsing
    the rest of the buffer (it is only as trustworthy as the kernel handed it
    over)."""
    pos = 0
    while pos + BPF_HDR_FIXED_LEN <= len(data):
        # bh_caplen (u_int), bh_datalen (u_int), bh_hdrlen (u_short), in host
        # byte order, immediately after the 16-byte bh_tstamp.
        caplen, _datalen, hdrlen = struct.unpack_from("=IIH", data, pos + 16)
        record_end = pos + hdrlen + caplen
        if hdrlen < BPF_HDR_FIXED_LEN or record_end > len(data):
            break
        yield data[pos + hdrlen:record_end]
        pos += _bpf_align(hdrlen + caplen)
