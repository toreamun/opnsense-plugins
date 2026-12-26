"""What the DHCP client knows of its lease: the binding, what one renewal round sent and got
back, and the lease still held while a new one is asked for. Data only; the client
(dhcpclient.py) changes it."""
from dataclasses import dataclass
from typing import NamedTuple

from .constants import ACK, FALLBACK_LEASE_TIME, NAK, OFFER


@dataclass
class Lease:  # pylint: disable=too-many-instance-attributes
    """The held DHCP binding: address, granting server, timing, and the
    routing facts (options 3/1) the Parameter Request List asks for. Only an ACK
    changes it, never an OFFER. yiaddr None = unbound; forget_binding() clears
    yiaddr and the lease's clock, so the other fields survive as hints (logging, the
    ARP-nudge target) until the next bind."""
    yiaddr: str | None = None
    server_id: str | None = None
    lease_time: int = FALLBACK_LEASE_TIME
    server_t1: int | None = None   # server-provided renewal time (DHCP opt 58)
    server_t2: int | None = None   # server-provided rebinding time (DHCP opt 59)
    last_router: str | None = None   # the last opt-3 gateway any lease gave (kept across leases)
    last_mask_bits: int | None = None  # subnet prefix length from opt 1

    # The opt-3 gateway of the CURRENT lease, for the route reconciler: unlike the
    # sticky `last_router` above (kept as a nudge/logging hint), this is None when the
    # lease in hand did not itself supply a router, so a new lease that omits it is
    # never routed via the previous lease's (possibly wrong-subnet) gateway.
    lease_router: str | None = None

    # The mask (opt 1) of the CURRENT lease by the same rule: what is on-link to it.
    lease_mask_bits: int | None = None

    # The mask (opt 1) and router (opt 3) of the LAST ACK only, None when that ACK
    # omitted them: the network check compares these, so an ACK without the options
    # cannot confirm a change the retained fields above still carry.
    ack_mask_bits: int | None = None
    ack_router: str | None = None

    # Monotonic time of the REQUEST the lease is counted from (RFC 2131 4.4.5: "The
    # client records the local time at which the DHCPREQUEST message is sent"); None
    # when the age is unknown (no lease yet, or a backup spell: see Keeper).
    acquired_at: float | None = None

    # With an unknown age: the expiry (monotonic) the lease had by its own last ACK. The
    # peer's renewals since then normally move it later, so it is the earliest one. Read
    # only while acquired_at is None.
    earliest_expiry_at: float | None = None


@dataclass
class RoundTally:  # pylint: disable=too-many-instance-attributes
    """What one renewal round (from the RENEW at T1, on through REBIND, to an ACK, a
    NAK or the lease given up) or one acquire sent and got back, for the lines an INFO
    log shows when it does not succeed at once.

    The capture thread counts replies while the main thread reads summary(): plain
    integer fields, no container that grows, so a read never meets a change in
    size. A count that a race loses is one reply less in a log line."""
    active: bool = False       # a renewal round: from the RENEW until an ACK is taken or the lease is dropped
    requests: int = 0          # REQUESTs sent
    unicast_requests: int = 0  # how many of them went to the server itself
    discovers: int = 0         # DISCOVERs sent while the lease was still held (see rediscover)
    send_failures: int = 0     # REQUESTs and DISCOVERs the capture backend could not send
    unanswered_requests: int = 0  # REQUESTs whose wait got no reply
    acks: int = 0              # replies with our xid, by message type
    naks: int = 0
    offers: int = 0
    other_replies: int = 0
    temporary_leases: int = 0  # stop-gap leases, dropped (see DhcpClient.is_temporary)
    other_xid_replies: int = 0  # replies to our MAC with another xid

    def count_reply(self, mtype, temporary=False):
        """Count one reply with our xid; a temporary lease apart, as it is no answer."""
        if temporary:
            self.temporary_leases += 1
        elif mtype == ACK:
            self.acks += 1
        elif mtype == NAK:
            self.naks += 1
        elif mtype == OFFER:
            self.offers += 1
        else:
            self.other_replies += 1

    def summary(self):
        """'3 REQUESTs, no reply' / '4 REQUESTs, 1 NAK; 2 with another xid' / '5 DISCOVERs, 1 OFFER'."""
        sent = []
        if self.requests or not self.discovers:
            to_server = f" ({self.unicast_requests} to the server)" if self.unicast_requests else ""
            sent.append(f"{self.requests} REQUEST{'' if self.requests == 1 else 's'}{to_server}")
        if self.discovers:
            sent.append(f"{self.discovers} DISCOVER{'' if self.discovers == 1 else 's'}")
        got = ", ".join(f"{n} {name}" for n, name in
                        ((self.offers, "OFFER"), (self.acks, "ACK"), (self.naks, "NAK"), (self.other_replies, "other"),
                         (self.temporary_leases,
                          "temporary lease" if self.temporary_leases == 1 else "temporary leases"))
                        if n)
        notes = []
        if self.send_failures:
            notes.append(f"{self.send_failures} send{'' if self.send_failures == 1 else 's'} failed")
        if self.other_xid_replies:
            notes.append(f"{self.other_xid_replies} with another xid")
        return f"{' and '.join(sent)}, {got or 'no reply'}" + "".join(f"; {note}" for note in notes)


class HeldLease(NamedTuple):
    """The lease still held while the client asks for a new one (DhcpClient.rediscover)."""
    until: float               # nothing is sent after this (monotonic): its expiry, or the end of the retry window
    may_change_address: bool   # whether an OFFER of another address is worth a REQUEST
