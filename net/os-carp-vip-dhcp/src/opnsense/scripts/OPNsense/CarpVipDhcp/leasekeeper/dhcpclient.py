"""The held lease (Lease) and the RFC 2131 client (DORA / INIT-REBOOT / renew /
rebind / release) with its send/await machinery. Owns the binding but not the
packet capture: sends go through the injected capture backend and xid-matched
replies arrive via feed().
"""
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import NamedTuple

from .constants import (
    ACK,
    ACQUIRE_BACKOFF_MAX,
    ACQUIRE_REPLY_TIMEOUT,
    BROADCAST_FLAG,
    BUG_TRACEBACK_LOG_INTERVAL,
    CLIENT_ID_MAC,
    DORA_ATTEMPTS_PER_STEP,
    ETHER_BROADCAST,
    FALLBACK_LEASE_TIME,
    HTYPE_ETHERNET,
    INIT_REBOOT_ATTEMPTS,
    IPV4_BROADCAST,
    LEASE_TIME_FLOOR,
    LOGGER_NAME,
    MIN_T1,
    NAK,
    NEXT_HOP_ARP_TIMEOUT,
    OFFER,
    RENEW_ATTEMPTS,
    RENEW_REPLY_TIMEOUT,
    RENEW_UNICAST_ATTEMPTS,
    REPLY_LOG_INTERVAL,
    SEND_RETRY_DELAY,
    T1_FACTOR,
    T1_T2_MIN_GAP,
    T2_FACTOR,
    ArpOp,
    DhcpOptCode,
    DhcpOptName,
    Phase,
    SendMsgType,
    TimingSource,
    mtype_name,
)
from .util import (
    RateLimit,
    in_subnet,
    is_bug,
    jittered,
    mac_to_bytes,
    mask_to_bits,
    new_xid,
    plausible_host_ipv4,
    plausible_next_hop_mac,
    usable_gateway,
)
from .wire import (
    DhcpReply,
    OutboundDhcpMessage,
    build_outbound_options,
    build_param_req_list,
    fmt_reply,
    sanitize_message,
)


LOG = logging.getLogger(LOGGER_NAME)


def _client_id_bytes(client_id, chaddr):
    """The option 61 value for a client-id setting. CLIENT_ID_MAC (any case) gives
    hardware type 1 followed by the 6 bytes of chaddr, the form FreeBSD dhclient
    sends by default, so both HA nodes (same chaddr) present the same identity.
    Any other value is sent as its text bytes, without a type byte, as dhclient
    sends a configured text identifier. RFC 2132 section 9.14 defines the option
    (type + identifier, at least 2 octets); servers compare it as opaque bytes,
    so any change of value is a different client to them."""
    if client_id.strip().lower() == CLIENT_ID_MAC:
        return bytes([HTYPE_ETHERNET]) + mac_to_bytes(chaddr)
    return client_id.encode()


def fmt_client_id(raw):
    """A readable form of an option 61 value for the log and the status page: the
    type-1 MAC form, "none" when no client-id is sent, and for any other value only
    its kind and length. Some ISPs put a credential in the client-id, so its text is
    never shown."""
    if raw is None:
        return "none"
    if len(raw) == 7 and raw[0] == HTYPE_ETHERNET:
        return f"type 1 + {raw[1:].hex(':')}"
    return f"text, {len(raw)} bytes"


def fmt_send_option(code, length):
    """One Send Option for a log line or the status page: its code and byte
    count, never the value (some ISPs put a credential in it)."""
    return f"{code} ({length} byte{'' if length == 1 else 's'})"


def identity_options(vendor_class, client_id, hostname, chaddr):
    """Optional DHCP identity options (empty -> not sent), added to every
    DISCOVER/REQUEST/RENEW so the server sees a consistent client identity.
    ISP interplay: satisfies servers that only lease to a known vendor-class
    (opt 60), client-id (61) or hostname (12) -- the "client identity checks"
    row of the README's ISP-security section. A server that keys the lease on
    option 61 (RFC 2131 section 4.2) treats a different client-id as a different
    client, even on the same chaddr."""
    id_opts = []
    if vendor_class:
        id_opts.append((DhcpOptName.VENDOR_CLASS_ID, vendor_class))
    if client_id:
        id_opts.append((DhcpOptName.CLIENT_ID, _client_id_bytes(client_id, chaddr)))
    if hostname:
        id_opts.append((DhcpOptName.HOSTNAME, hostname))
    return id_opts


@dataclass
class Lease:  # pylint: disable=too-many-instance-attributes
    """The held DHCP binding: address, granting server, timing, and the
    routing facts (options 3/1) the Parameter Request List asks for. During
    a DORA it briefly holds the unconfirmed OFFER candidate; otherwise it is
    the held (or last-held) binding. yiaddr None = unbound; forget_binding() clears
    yiaddr and acquired_at, so the other fields survive as hints (logging, the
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


@dataclass
class RenewalRound:  # pylint: disable=too-many-instance-attributes
    """What one renewal round (from the RENEW at T1, on through REBIND, to an ACK, a
    NAK or the lease given up) sent and got back, for the lines an INFO log shows
    about a renewal that does not succeed at once. Counted only while `active`.

    The capture thread counts replies while the main thread reads summary(): plain
    integer fields, no container that grows, so a read never meets a change in
    size. A count that a race loses is one reply less in a log line."""
    active: bool = False       # from the RENEW until an ACK is taken or the lease is dropped
    requests: int = 0          # REQUESTs sent
    unicast_requests: int = 0  # how many of them went to the server itself
    send_failures: int = 0     # REQUESTs the capture backend could not send
    unanswered_requests: int = 0  # REQUESTs whose wait got no reply
    acks: int = 0              # replies with our xid, by message type
    naks: int = 0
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
        else:
            self.other_replies += 1

    def summary(self):
        """'3 REQUESTs, no reply' / '4 REQUESTs, 1 NAK; 2 with another xid'."""
        sent = f"{self.requests} REQUEST{'' if self.requests == 1 else 's'}"
        if self.unicast_requests:
            sent += f" ({self.unicast_requests} to the server)"
        got = ", ".join(f"{n} {name}" for n, name in
                        ((self.acks, "ACK"), (self.naks, "NAK"), (self.other_replies, "other"),
                         (self.temporary_leases,
                          "temporary lease" if self.temporary_leases == 1 else "temporary leases"))
                        if n)
        notes = []
        if self.send_failures:
            notes.append(f"{self.send_failures} send{'' if self.send_failures == 1 else 's'} failed")
        if self.other_xid_replies:
            notes.append(f"{self.other_xid_replies} with another xid")
        return f"{sent}, {got or 'no reply'}" + "".join(f"; {note}" for note in notes)


class UnicastRoute(NamedTuple):
    """Where a RENEW to the leasing server itself goes: the server's address and the
    MAC of the next hop towards it (the server on-link, else the router)."""
    server_ip: str
    mac: str


@dataclass(frozen=True)
class ClientOptions:
    """What the client adds to its requests: the identity options (vendor class,
    client-id, hostname; see identity_options), the operator's Send Options as
    raw (code, bytes) and the Request Options codes that lead the Parameter
    Request List (see wire.build_param_req_list). Also what it accepts: min_lease_time, the
    shortest lease (the server's option 51) it takes as an answer; a shorter one is
    temporary and dropped (see DhcpClient.feed and is_temporary). 0 = off."""
    id_opts: tuple
    send_opts: tuple = ()
    request_codes: tuple = ()
    min_lease_time: int = 0


@dataclass(frozen=True)
class DhcpHooks:
    """The policy hooks the caller injects into DhcpClient, grouped so the
    follow/keeper policy (not the protocol engine) owns them: is_stopping aborts
    a sequence mid-flight, is_backup (True only on a confirmed CARP backup) ends it
    before its next send, ensure_capture guarantees the capture is live before a
    send, and on_changed_address(got, rx, phase, release_on_enforce) -> bool
    adjudicates an ACK whose address differs from the expected one."""
    is_stopping: Callable[[], bool]
    is_backup: Callable[[], bool]
    ensure_capture: Callable[[], None]
    on_changed_address: Callable[[str | None, DhcpReply, Phase, bool], bool]


class DhcpClient:  # pylint: disable=too-many-instance-attributes
    """RFC 2131 client for one chaddr: owns the held binding (a Lease)
    and the stateful protocol sequences
    (INIT-REBOOT / DORA / RENEW / REBIND / RELEASE) with their send/await
    machinery. It does NOT own the packet capture: sends travel through the
    injected capture backend, and the capture owner hands xid-matched replies
    to feed(). Policy stays with the caller through the injected DhcpHooks
    (is_stopping / is_backup / ensure_capture / on_changed_address; see that type)."""

    def __init__(self, capture, chaddr, eth_src, options: ClientOptions, *, hooks: DhcpHooks):
        self._capture = capture
        self.chaddr = chaddr
        self.chaddr_bytes = mac_to_bytes(chaddr)
        self.eth_src = eth_src

        # Optional DHCP request options (empty -> not sent); added to every
        # DISCOVER/REQUEST/RENEW/REBIND (a RELEASE carries only the client-id,
        # see release()) so the server sees a consistent client identity: RFC 2131
        # sections 2 and 4.2 require a client that sends a client-id to send the
        # same one in all subsequent messages.
        self._id_opts = list(options.id_opts)

        # The operator's Send Options as raw (code, bytes): in DISCOVER, REQUEST,
        # RENEW and REBIND; RELEASE carries only an option 61 among them (RFC 2131
        # table 5, see release() and client_id).
        self._send_opts = list(options.send_opts)

        # The Parameter Request List: Request Options first, then the keeper's own.
        self._param_req_list = build_param_req_list(options.request_codes)

        self._is_stopping = hooks.is_stopping
        self._is_backup = hooks.is_backup
        self._ensure_capture = hooks.ensure_capture
        self._on_changed_address = hooks.on_changed_address

        self._min_lease_time = options.min_lease_time   # 0 = off; see is_temporary
        self._temporary_logged = False   # logged once until a real lease is absorbed
        self._logged_unordered_timers = None  # the (lease, T1, T2) last reported as out of order
        self._no_lease_time_logged = False  # an ACK without a usable option 51, logged once
        self.renewal_round = RenewalRound()  # the current renewal round (see renew())
        self._bug_trace_log = RateLimit(BUG_TRACEBACK_LOG_INTERVAL)
        self._awaiting_reply = False     # a request is out and its reply wait has not ended
        self._answered = False           # the last request sent got its reply

        # The two INFO reply lines (see feed) are throttled apart, so one cannot hide the
        # other; capture thread only.
        self._late_log = RateLimit(REPLY_LOG_INTERVAL)
        self._retry_log = RateLimit(REPLY_LOG_INTERVAL)
        self._no_address_log = RateLimit(REPLY_LOG_INTERVAL)

        # The next hop's MAC, asked for with ARP before a unicast RENEW: the (sender,
        # target) addresses the reply must have while the question is open, else None.
        # The answer carries its question: a reply that the capture thread took to an
        # earlier one may be stored late.
        self._arp_question = None
        self._arp_answer = None               # (question, MAC)
        self._arp_answered = threading.Event()
        self._renew_answered_unicast = None   # how the last RENEW was answered (None = not yet)

        # BOOTP 'secs' (RFC 1542 3.2, RFC 2131 3.1): monotonic start of the exchange,
        # the value the last DISCOVER carried, and a value pinned for REQUESTING.
        self._exchange_started_at = None
        self._discover_secs = 0
        self._pinned_secs = None

        self.xid = new_xid()
        self.binding = Lease()         # the held (or last-held) DHCP binding
        self._acquire_started = False  # the first acquire tries INIT-REBOOT before a full DISCOVER
        self.acquired_by = Phase.DORA  # the exchange of the last acquire that got a lease
        self.ended_as_backup = False   # the last acquire ended because this node is a backup
        self.acks_accepted = 0         # ACKs adopted as lease state (a refused address is not)

        self._rx = None                # latest DhcpReply snapshot (set via feed(), capture thread)
        self._reply_ready = threading.Event()

    def send_options_summary(self):
        """The Send Options by code and byte count ("60 (5 bytes), 90 (70 bytes)"),
        never their values; "" when there are none."""
        return ", ".join(fmt_send_option(code, len(value)) for code, value in self._send_opts)

    @property
    def client_id(self):
        """The option 61 bytes this client sends, from the client-id field or else
        from Send Options, or None when it sends none. RELEASE carries this one, so
        it always matches the requests that obtained the lease."""
        sources = [v for n, v in self._id_opts if n == DhcpOptName.CLIENT_ID]
        sources += [v for code, v in self._send_opts if code == DhcpOptCode.CLIENT_ID]
        return next(iter(sources), None)

    def feed(self, rx):
        """Hand a first-party (xid-matched) DhcpReply to the waiting sequence.
        Called on the capture thread; it logs the reply (see below), counts it into
        the active renewal round, and hands it over with a lone ref-assign plus
        the event set. A temporary lease (see is_temporary) is no answer and is
        dropped here, so it never replaces a real answer still waiting to be read.

        Logged at DEBUG, except two replies an INFO log must show (throttled, as the
        xid is in every broadcast frame): one that comes when no request is waiting
        for it and the last request got no reply (a late reply, or one to a request
        that was never sent), and one that comes after an unanswered REQUEST of the
        renewal round. A second reply to an answered request (two servers, a relay
        that duplicates) is no late reply and stays at DEBUG."""
        renewal = self.renewal_round
        late = not self._awaiting_reply and not self._answered
        if late or (self._awaiting_reply and renewal.active and renewal.unanswered_requests):
            ok, suppressed = (self._late_log if late else self._retry_log).take()
            if ok:
                more = f" ({suppressed} more suppressed)" if suppressed else ""
                LOG.info("DHCP reply%s: %s%s", " with no request waiting (late?)" if late else "",
                         fmt_reply(rx), more)
        else:
            LOG.debug("DHCP reply: %s", fmt_reply(rx))

        temporary = self.is_temporary(rx)
        if renewal.active:
            renewal.count_reply(rx.mtype, temporary)
        if temporary:
            return
        self._rx = rx
        self._reply_ready.set()

    def on_arp_reply(self, frame):
        """Take the next hop's MAC from the reply to this client's own open question (see
        _unicast_route); any other ARP reply is none of its business. Capture thread."""
        question = (frame.sender_ip, frame.target_ip)
        if frame.op != ArpOp.REPLY or question != self._arp_question:
            return
        if not plausible_next_hop_mac(frame.sender_mac, self.chaddr):
            return
        self._arp_answer = (question, frame.sender_mac)
        self._arp_answered.set()

    def _should_log_traceback(self, err):
        """exc_info for the log line of a failed send: True for a bug (see is_bug), at
        most once per BUG_TRACEBACK_LOG_INTERVAL for this client (an OSError uses none of it).
        Every failed send keeps its own line; a bug in the encoder fails the same way
        on each attempt, so its traceback is not repeated."""
        return is_bug(err) and self._bug_trace_log.take()[0]

    def _send_expecting_reply(self, mtype, extra_opts, ciaddr="0.0.0.0", route=None):
        # ciaddr is set for RENEW/REBIND (the client already owns the address). route (a
        # UnicastRoute) sends to that server; None broadcasts.
        self._answered = False
        self._awaiting_reply = True  # until the reply wait ends (see feed)
        try:
            self._transmit(mtype, extra_opts, ciaddr, route)
        except BaseException:
            self._awaiting_reply = False  # nothing went out, so no reply is being waited for
            raise

    def _transmit(self, mtype, extra_opts, ciaddr, route):
        """Encode and send one client message (see _send_expecting_reply). A broadcast one
        asks for a broadcast reply; one to the server does not, as in dhclient: RFC 2131
        4.1 has the server answer to ciaddr."""
        self._capture.send_dhcp(OutboundDhcpMessage(
            eth_src=self.eth_src, eth_dst=route.mac if route else ETHER_BROADCAST,
            ip_src=ciaddr, ip_dst=route.server_ip if route else IPV4_BROADCAST,
            chaddr=self.chaddr_bytes, xid=self.xid, ciaddr=ciaddr, flags=0 if route else BROADCAST_FLAG,
            options=build_outbound_options(mtype, extra_opts, self._id_opts, self._send_opts, self._param_req_list),
            secs=self._stamp_secs(mtype)))

    def _stamp_secs(self, mtype):
        """The BOOTP 'secs' of the next send, as dhclient sets it: the seconds since
        the first message of the exchange (0 in that one), at most 65535. The REQUEST
        in REQUESTING repeats the last DISCOVER's value (RFC 2131 3.1 MUST); a
        renewal round counts on from T1 through rebinding (see renew())."""
        if self._pinned_secs is not None:
            return self._pinned_secs
        now = time.monotonic()
        if self._exchange_started_at is None:
            self._exchange_started_at = now
        secs = min(max(0, int(now - self._exchange_started_at)), 0xFFFF)
        if mtype == SendMsgType.DISCOVER:
            self._discover_secs = secs
        return secs

    def _must_end_exchange(self, phase):
        """Asked right before every send of an exchange (after _ensure_capture, which can
        take a second): True on a stop, or once this node is a confirmed CARP backup. The
        role can change during the reply waits, and a backup that keeps retrying sends from
        the MAC the new master now uses. An unreadable role does not end the exchange."""
        if self._is_stopping():
            return True
        if not self._is_backup():
            return self._is_stopping()   # again: the probe takes time too
        LOG.info("CARP backup now -- no further DHCP %s attempts", phase)
        self.ended_as_backup = True
        return True

    def _pause(self, secs):
        """Wait out the pause between two attempts of an exchange, on the monotonic
        clock in steps of at most a second, and end it on a stop: SIGTERM does not cut
        time.sleep short (Python resumes it after the handler), and the backoff runs to
        ACQUIRE_BACKOFF_MAX. The next attempt's _must_end_exchange then ends the exchange; a
        demotion waits for that check, which probes the CARP role, once per attempt."""
        end = time.monotonic() + secs
        while (left := end - time.monotonic()) > 0 and not self._is_stopping():
            time.sleep(min(1.0, left))

    def _wait_for_dhcp_reply(self, want_mtype, timeout, phase, for_addr=None) -> DhcpReply | None:
        """Wait up to timeout for a reply of message-type `want_mtype`. Returns the
        DhcpReply on a match OR on a DHCPNAK (the caller checks rx.mtype == NAK
        to tell them apart -- a NAK ends the attempt, a match proceeds), or None
        on timeout. Returning the snapshot avoids re-reading self._rx (set by the
        capture thread) after the wait. phase / for_addr give the NAK log the
        operator's actual context (which exchange, which address was refused)."""
        rx = None
        try:
            rx = self._poll_for_reply(want_mtype, timeout, phase, for_addr)
            return rx
        finally:
            # In this order: a duplicate reply that comes as the wait ends finds the
            # request answered (see feed).
            self._answered = rx is not None
            self._awaiting_reply = False

    def _poll_for_reply(self, want_mtype, timeout, phase, for_addr):
        """The body of _wait_for_dhcp_reply. On the monotonic clock: a wall clock that
        steps (an NTP step after boot) must not stretch or cut the wait."""
        end = time.monotonic() + timeout
        while time.monotonic() < end and not self._is_stopping():
            self._reply_ready.clear()
            self._reply_ready.wait(min(1.0, max(0.05, end - time.monotonic())))

            rx = self._rx
            if rx and rx.mtype == want_mtype and not self._lacks_address(rx, phase):
                return rx
            if rx and rx.mtype == NAK:
                # Surface the server's option-56 text (why it refused) if present;
                # it is the operator's main clue for a rejected renew.
                txt = sanitize_message(rx.message)
                reason = f" -- {txt}" if txt else ""

                # A NAK to INIT-REBOOT means the server refuses the known address. Besides
                # a lost reservation, a server that keys on the client-id does this while
                # it holds the address for a different client identity.
                hint = (" (if the client-id was changed, the server may hold this address for "
                        "the old identity until that lease runs out)") if phase == Phase.INIT_REBOOT else ""
                LOG.warning("DHCPNAK in %s for %s (server %s, xid 0x%08x%s)%s%s",
                            phase, for_addr or "an unspecified address",
                            rx.server_id or "unknown", self.xid,
                            f" via relay {rx.giaddr}" if rx.giaddr else "", reason, hint)
                return rx
        return None

    def _lacks_address(self, rx, phase):
        """True for an OFFER or ACK that gives no address (yiaddr 0) in an exchange that
        asks for one: RFC 2131 table 3 has the address there, so it is no lease, and the
        wait goes on. In RENEW and REBIND ciaddr names the lease, and the answer is about
        that address whatever yiaddr says."""
        if rx.yiaddr or phase in (Phase.RENEW, Phase.REBIND):
            return False
        self._no_address_log.emit(LOG.info, "ignoring a DHCP %s without an address from %s",
                                  mtype_name(rx.mtype), rx.server_id or "unknown")
        return True

    def is_temporary(self, rx):
        """True when rx offers a lease shorter than the minimum lease time: a stop-gap
        lease (a cable modem hands one out from 192.168.100.1 while it starts), which
        must never move the VIP or become the VIP's lease. Judged on the server's own
        option 51, before the LEASE_TIME_FLOOR floor; a NAK, or a reply without option 51,
        is not temporary. Logged once until a real lease is absorbed."""
        if (rx.mtype == NAK or not self._min_lease_time or rx.lease_time is None
                or rx.lease_time >= self._min_lease_time):
            return False
        if not self._temporary_logged:
            self._temporary_logged = True
            LOG.info("ignoring a temporary lease: %s from %s for %ss, shorter than the "
                     "minimum of %ss (Ignore leases shorter than) -- waiting for a real lease",
                     rx.yiaddr, rx.server_id or "unknown", rx.lease_time, self._min_lease_time)
        return True

    def _absorb_ack(self, rx, fallback_lease_time, fresh_bind=False, sent_at=None):
        """Adopt lease timing, gateway (opt 3) and subnet mask (opt 1) from an ACK
        -- the one place that knows which DhcpReply fields carry lease state.
        gateway + mask are what the Parameter Request List asks for; keep them for
        logging + the cross-subnet follow decision. The lease time is floored at
        LEASE_TIME_FLOOR so a server (or a spoofed ACK) offering a 1-second lease cannot
        drive the renew loop into a tight broadcast/CPU spin. fresh_bind: this ACK
        is a new binding (a DORA/adopt), not a renew of the held lease.

        The server identifier comes from every ACK, a renewal ACK included, as in
        dhclient: RFC 2131 4.1 sends unicast requests to the server named in the
        last ACK, and a RELEASE, the nudge's fallback target and the follow
        policy's expected server all read it. An ACK without one, or with one that
        is no usable host address, keeps the previous server. sent_at: when the
        first REQUEST of the exchange that drew this ACK went out (the lease is
        counted from it); None for an ACK we did not ask for, counted from now."""
        self.binding.acquired_at = time.monotonic() if sent_at is None else sent_at
        self.renewal_round.active = False  # an ACK taken ends a renewal round
        self._temporary_logged = False   # a real lease: log the next temporary one again
        self.acks_accepted += 1
        if rx.server_id and plausible_host_ipv4(rx.server_id):
            self.binding.server_id = rx.server_id

        # An ACK without a usable option 51 (missing, or shorter than its 4 octets and
        # so skipped by the decoder) gets a default lease, as dhclient does (its default
        # is 43200 s, ours FALLBACK_LEASE_TIME; a renewal keeps the held length); a lease time
        # of 0 is a value, not a missing one, and goes to the floor like any short one.
        if rx.lease_time is None:
            if not self._no_lease_time_logged:
                self._no_lease_time_logged = True
                LOG.info("ACK without a usable lease time (option 51 missing or malformed) "
                         "-- assuming %ss", fallback_lease_time)
        else:
            self._no_lease_time_logged = False

        lease = fallback_lease_time if rx.lease_time is None else rx.lease_time
        self.binding.lease_time = max(lease, LEASE_TIME_FLOOR)
        self.binding.server_t1, self.binding.server_t2 = rx.t1, rx.t2
        self.binding.last_router = rx.router or self.binding.last_router
        ack_mask_bits = mask_to_bits(rx.subnet_mask)
        self.binding.last_mask_bits = ack_mask_bits or self.binding.last_mask_bits
        self.binding.ack_mask_bits, self.binding.ack_router = ack_mask_bits, rx.router

        # lease_router tracks the CURRENT lease's own gateway (see the field). A
        # fresh bind takes it verbatim from this ACK (None if the ACK omits opt 3,
        # so no default is installed via a stale gateway); a renew of the same
        # address keeps the current lease's gateway unless the ACK refreshes it.
        if fresh_bind:
            self.binding.lease_router, self.binding.lease_mask_bits = rx.router, ack_mask_bits
        else:
            self.binding.lease_router = rx.router or self.binding.lease_router
            self.binding.lease_mask_bits = ack_mask_bits or self.binding.lease_mask_bits

    def adopt(self, rx, sent_at=None):
        """Bind to the address in rx: the ACK that completes a DORA, or a
        validated changed address the caller's follow policy accepted (the
        on_changed_address hook calls this, so the lease state stays owned here
        while the decision stays with the caller). The server refreshes from
        the ACK's server-id in _absorb_ack."""
        self.binding.yiaddr = rx.yiaddr
        self._absorb_ack(rx, FALLBACK_LEASE_TIME, fresh_bind=True, sent_at=sent_at)

    def forget_binding(self):
        """Forget the held binding WITHOUT a RELEASE (on-time lease expiry, or a
        grant the policy refused to keep): yiaddr clears so the next cycle
        re-acquires via DISCOVER; server/router stay as hints for logging and
        the caller's nudge target."""
        self.binding.yiaddr = None
        self.binding.acquired_at = None
        self.renewal_round.active = False  # a dropped lease ends a renewal round

    def acquire(self, request_ip):
        """Get a lease. The first acquire after (re)start tries INIT-REBOOT (a
        direct REQUEST for our known address) before a full DISCOVER; after that,
        the normal DORA. INIT-REBOOT is one exchange and surfaces a NAK when the
        server is reachable but refuses the address.

        Startup-only (the `_acquire_started` latch): a genuine on-time lease expiry
        re-acquires via DISCOVER (RFC 2131 4.4.5), NOT INIT-REBOOT. We do not track
        lease expiry across a restart -- the server arbitrates the requested address
        (ACK if still ours, NAK/silence -> fall back to DISCOVER).

        ended_as_backup tells the caller that a False came from a demotion, not from the
        server: the exchange stopped before a send because this node is a CARP backup."""
        self.ended_as_backup = False

        if not self._acquire_started:
            self._acquire_started = True
            if request_ip:
                if self.init_reboot(request_ip):
                    self.acquired_by = Phase.INIT_REBOOT
                    return True
                LOG.info("INIT-REBOOT did not bind %s -- falling back to %s", request_ip, Phase.DORA)

        if not self.dora(request_ip):
            return False

        self.acquired_by = Phase.DORA
        return True

    def dora(self, request_ip=None):
        """Acquire a lease via the DHCP DORA handshake: the SELECTING phase
        (DISCOVER until an OFFER arrives) then the REQUESTING phase (REQUEST
        the offer until the ACK lands). Returns True once BOUND, False on
        failure/NAK."""
        self.xid = new_xid()
        self._exchange_started_at, self._pinned_secs = None, None
        if self._discover(request_ip):
            self._pinned_secs = self._discover_secs
            try:
                if self._request_offer(request_ip):
                    return True
            finally:
                self._pinned_secs = None

        # A failed DORA (NAK / timeout after an OFFER) must not leave the
        # unconfirmed offered address in binding.yiaddr: _discover parks it there
        # so _request_offer can REQUEST it, but _maintain_step reads a set yiaddr
        # as "bound" and would then renew -- and the route reconciler install a
        # default for -- a lease we never actually got. Clear it so we re-acquire.
        self.binding.yiaddr = None
        return False

    def _discover(self, request_ip):
        """SELECTING: broadcast DISCOVER until a server OFFERs; record the
        offered address and server. False on NAK/timeout/stop."""
        extra = [(DhcpOptName.REQUESTED_ADDR, request_ip)] if request_ip else []
        for attempt in range(1, DORA_ATTEMPTS_PER_STEP + 1):
            self._ensure_capture()
            if self._must_end_exchange(Phase.DORA):
                return False
            self._rx = None
            try:
                self._send_expecting_reply(SendMsgType.DISCOVER, extra)
            except Exception as e:  # pylint: disable=broad-exception-caught
                LOG.warning("DHCP DISCOVER send failed (attempt %d, xid 0x%08x): %s",
                            attempt, self.xid, e, exc_info=self._should_log_traceback(e))
                self._pause(SEND_RETRY_DELAY)
                continue

            rx = self._wait_for_dhcp_reply(OFFER, ACQUIRE_REPLY_TIMEOUT, Phase.DORA, request_ip)
            if rx and rx.mtype == NAK:
                return False
            if rx:
                self.binding.yiaddr, self.binding.server_id = rx.yiaddr, rx.server_id
                return True

            # DEBUG (not INFO): a single missed OFFER is routine; the acquire's
            # overall failure is summarised once by the run loop. xid included so
            # the exchange can be matched against a packet capture.
            LOG.debug("no DHCP OFFER (attempt %d, xid 0x%08x)", attempt, self.xid)
            self._pause(min(jittered(2 ** attempt), ACQUIRE_BACKOFF_MAX))
        return False

    def _request_offer(self, request_ip):
        """REQUESTING: REQUEST the offered address until the ACK lands and we
        are BOUND. False on NAK/timeout/stop; an ACK for a different address
        goes through the on_changed_address policy hook."""
        sent_at = None   # the lease counts from the first REQUEST (RFC 2131 4.4.5)
        for attempt in range(1, DORA_ATTEMPTS_PER_STEP + 1):
            self._ensure_capture()   # an interface flap between OFFER and here would leave us deaf
            if self._must_end_exchange(Phase.DORA):
                return False
            self._rx = None
            sent_at = time.monotonic() if sent_at is None else sent_at
            try:
                self._send_expecting_reply(
                    SendMsgType.REQUEST,
                    [(DhcpOptName.SERVER_ID, self.binding.server_id),
                     (DhcpOptName.REQUESTED_ADDR, self.binding.yiaddr)],
                )
            except Exception as e:  # pylint: disable=broad-exception-caught
                LOG.warning("DHCP REQUEST send failed (attempt %d, xid 0x%08x): %s",
                            attempt, self.xid, e, exc_info=self._should_log_traceback(e))
                self._pause(SEND_RETRY_DELAY)
                continue

            rx = self._wait_for_dhcp_reply(ACK, ACQUIRE_REPLY_TIMEOUT, Phase.DORA, self.binding.yiaddr)
            if rx and rx.mtype == NAK:
                return False   # NAK -> back to INIT; the run loop re-acquires (DISCOVER)
            if rx:
                got = rx.yiaddr
                if request_ip and got != request_ip:
                    return self._on_changed_address(got, rx, Phase.DORA, True)
                self.adopt(rx, sent_at=sent_at)
                return True
            LOG.debug("no DHCP ACK from %s for %s (attempt %d, xid 0x%08x)",
                      self.binding.server_id, self.binding.yiaddr, attempt, self.xid)
            self._pause(min(jittered(2 ** attempt), ACQUIRE_BACKOFF_MAX))
        return False

    # init_reboot() and renew() share _request_offer's REQUEST->ACK shape: they are
    # the RFC 2131 REBOOTING and RENEWING/REBINDING states next to REQUESTING.
    # They stay separate linear loops on purpose -- the three differ on nine
    # axes (options, ciaddr, attempts, timeout, backoff, send-failure policy,
    # expected address, changed-address phase, bind action), so a shared
    # parametrized engine would turn each into config that is harder to audit
    # against the RFC than the plain loop it replaces.
    def init_reboot(self, request_ip):
        """INIT-REBOOT (RFC 2131 4.3.2): we already know the address we want
        (request_ip), so REQUEST it directly instead of a full DISCOVER -- one
        exchange, and a server that is reachable but refuses the address answers
        with a NAK (a DISCOVER it may just ignore), surfacing 'reachable but
        refused' in the log. server_id MUST NOT be set and ciaddr stays 0 (we do
        not own the address on the interface). Returns True once BOUND, False on
        NAK/timeout so the caller falls back to a full DORA."""
        if not request_ip:
            return False

        self.xid = new_xid()
        self._exchange_started_at = None
        extra = [(DhcpOptName.REQUESTED_ADDR, request_ip)]
        sent_at = None
        for attempt in range(1, INIT_REBOOT_ATTEMPTS + 1):
            self._ensure_capture()
            if self._must_end_exchange(Phase.INIT_REBOOT):
                return False
            self._rx = None
            sent_at = time.monotonic() if sent_at is None else sent_at
            try:
                self._send_expecting_reply(SendMsgType.REQUEST, extra)
            except Exception as e:  # pylint: disable=broad-exception-caught
                LOG.warning("DHCP INIT-REBOOT send failed (attempt %d, xid 0x%08x): %s",
                            attempt, self.xid, e, exc_info=self._should_log_traceback(e))
                self._pause(SEND_RETRY_DELAY)
                continue

            rx = self._wait_for_dhcp_reply(ACK, ACQUIRE_REPLY_TIMEOUT, Phase.INIT_REBOOT, request_ip)
            if rx and rx.mtype == NAK:
                return False   # server refused our known address -> full DISCOVER
            if rx:
                got = rx.yiaddr
                if got != request_ip:
                    return self._on_changed_address(got, rx, Phase.INIT_REBOOT, True)
                self.adopt(rx, sent_at=sent_at)
                return True
            LOG.debug("no DHCP ACK to INIT-REBOOT for %s (attempt %d, xid 0x%08x)",
                      request_ip, attempt, self.xid)
            if attempt < INIT_REBOOT_ATTEMPTS:  # no backoff after the last try -- fall to DORA at once
                self._pause(min(jittered(2 ** attempt), ACQUIRE_BACKOFF_MAX))
        return False

    # One return per protocol gate (unbound/stop/send-fail/NAK/changed/ok);
    # folding them into an attempt-helper trades readable gates for plumbing.
    def renew(self, rebind=False):  # pylint: disable=too-many-return-statements
        """REQUEST an extension of the held lease. Returns True on a fresh ACK,
        False on NAK/timeout/unbound (the caller escalates: RENEW -> REBIND ->
        re-acquire). When the lease's expiry is known, no REQUEST goes out and no
        reply is waited for past it: its ciaddr would name a lease that has run out."""
        # RENEWING/REBINDING (RFC 2131 4.3.2): ciaddr identifies the lease, so
        # server_id AND requested_addr MUST NOT be set in either state. Until T2 a round goes
        # to the leasing server itself (RFC 2131 4.4.5), and its last attempt is broadcast:
        # some lines answer only the one, some only the other. From T2 on everything is
        # broadcast. `rebind`, a retry after a failed round, does not change the way: it can
        # come long before T2. It relaxes (via the `phase` it sets) the expected-server
        # check in the caller's on_changed_address hook, since at T2 any server may
        # legitimately answer.
        yiaddr = self.binding.yiaddr
        if not yiaddr:
            return False   # nothing bound -> nothing to renew
        phase = Phase.REBIND if rebind else Phase.RENEW
        if not rebind:
            self.begin_renewal()

        deadlines = self.deadlines()
        expiry_at = deadlines[2] if deadlines is not None else None
        sent_at = None
        unicast_route = self._unicast_route(yiaddr, deadlines)
        for attempt in range(1, RENEW_ATTEMPTS + 1):
            self._ensure_capture()
            if self._must_end_exchange(phase):
                self.renewal_round.active = False  # a stop or a backup spell ends the round
                return False
            if expiry_at is not None and time.monotonic() >= expiry_at:
                LOG.debug("DHCP %s of %s: the lease has expired -- no further REQUEST", phase, yiaddr)
                return False
            self._rx = None
            sent_at = time.monotonic() if sent_at is None else sent_at
            route = self._attempt_route(attempt, unicast_route, deadlines)
            try:
                # RENEW/REBIND carry no extra options -- ciaddr identifies the lease.
                self._send_expecting_reply(SendMsgType.REQUEST, [], ciaddr=yiaddr, route=route)
                self.renewal_round.requests += 1
                self.renewal_round.unicast_requests += route is not None
            except Exception as e:  # pylint: disable=broad-exception-caught
                self.renewal_round.send_failures += 1
                LOG.warning("DHCP %s send failed (xid 0x%08x, ciaddr %s): %s",
                            phase, self.xid, yiaddr, e, exc_info=self._should_log_traceback(e))
                return False

            wait = RENEW_REPLY_TIMEOUT if expiry_at is None else min(RENEW_REPLY_TIMEOUT, expiry_at - time.monotonic())
            rx = self._wait_for_dhcp_reply(ACK, max(0.0, wait), phase, yiaddr)
            if rx and rx.mtype == NAK:
                # DHCPNAK: the server revoked the lease. RFC 2131 4.4.5 says go back
                # to INIT (re-DISCOVER), not keep REBINDing an address it refused, so
                # forget the binding here; the caller withdraws any owned default and
                # re-acquires. forget_binding() keeps the server/router hints for the re-DORA.
                self.forget_binding()
                return False
            if rx:
                self._log_answered_way(phase, route)
                got = rx.yiaddr
                if got and got != self.binding.yiaddr:
                    # Some dynamic servers change the address at renewal (ACK with a
                    # new yiaddr) instead of NAKing. Route it through the same
                    # follow-or-enforce-reservation decision (and hardening) as the initial DORA.
                    return self._on_changed_address(got, rx, phase, False)
                self._absorb_ack(rx, self.binding.lease_time, sent_at=sent_at)
                return True
            self.renewal_round.unanswered_requests += 1

            # DEBUG: a single missed renew ACK is routine; the run loop escalates
            # RENEW -> REBIND -> expiry and logs those outcomes.
            LOG.debug("no DHCP ACK to %s of %s (attempt %d, xid 0x%08x)",
                      phase, yiaddr, attempt, self.xid)
        return False

    @staticmethod
    def _past_t2(deadlines):
        """Whether the lease's T2 has passed: from then on RFC 2131 4.4.5 asks any server,
        by broadcast. False when the lease's age is unknown."""
        return deadlines is not None and time.monotonic() >= deadlines[1]

    def _attempt_route(self, attempt, unicast_route, deadlines):
        """The way this attempt goes: to the server for the first ones before T2, else None
        (broadcast)."""
        if attempt > RENEW_UNICAST_ATTEMPTS or self._past_t2(deadlines):
            return None
        return unicast_route

    def _unicast_route(self, yiaddr, deadlines):
        """The way to the leasing server for a renewal, or None to broadcast it: past T2, no
        server or next hop known, or a next hop that does not tell its MAC. Asked for with
        ARP at each renewal, so a router replaced since the last one is never sent to.
        Nothing is asked on a stop, past T2 or as a backup, whose frames would move the
        shared MAC."""
        server_ip, next_hop = self.binding.server_id, self._next_hop(yiaddr)
        if server_ip is None or next_hop is None:
            return None
        self._ensure_capture()

        # The role first: its probe takes time, in which a stop or T2 can come.
        if self._is_backup() or self._is_stopping() or self._past_t2(deadlines):
            return None

        question = (next_hop, yiaddr)
        self._arp_answer = None
        self._arp_answered.clear()
        self._arp_question = question
        try:
            self._capture.send_arp_request(self.chaddr, yiaddr, next_hop)
            self._arp_answered.wait(NEXT_HOP_ARP_TIMEOUT)
        except Exception as e:  # pylint: disable=broad-exception-caught
            LOG.warning("ARP request for %s failed -- the RENEW is broadcast: %s",
                        next_hop, e, exc_info=self._should_log_traceback(e))
        finally:
            self._arp_question = None

        answered, mac = self._arp_answer or (None, None)
        if answered != question or mac is None:
            LOG.debug("no ARP reply from %s, the way to the server %s -- the RENEW is broadcast",
                      next_hop, server_ip)
            return None
        return UnicastRoute(server_ip, mac)

    def _next_hop(self, yiaddr):
        """The address a frame to the leasing server is handed to: the server itself when
        this lease's own mask puts it on-link, else this lease's own router (never one
        remembered from an earlier lease). None when neither is known."""
        binding = self.binding
        if not binding.server_id or not plausible_host_ipv4(binding.server_id) or binding.server_id == yiaddr:
            return None
        if binding.lease_mask_bits and in_subnet(binding.server_id, yiaddr, binding.lease_mask_bits):
            return binding.server_id
        router = binding.lease_router
        return router if router and usable_gateway(router, yiaddr, binding.lease_mask_bits) else None

    def _log_answered_way(self, phase, route):
        """Say which kind of REQUEST the server answered, as it tells what the line accepts:
        at INFO the first time and when it changes, else at DEBUG. Nothing where only
        broadcast was possible: that tells nothing."""
        sent_to_server = self.renewal_round.unicast_requests
        if not sent_to_server:
            return
        unicast = route is not None
        level = logging.DEBUG if unicast == self._renew_answered_unicast else logging.INFO
        self._renew_answered_unicast = unicast

        if route is not None:
            LOG.log(level, "DHCP %s answered when sent to the server %s (via %s)", phase, route.server_ip, route.mac)
        else:
            LOG.log(level, "DHCP %s answered after a broadcast (no reply yet to %d sent to the server)",
                    phase, sent_to_server)

    def begin_renewal(self):
        """Start a renewal round: its BOOTP 'secs' count from here, on through rebinding,
        and its counts start at zero. renew() starts one for a RENEW; a caller that goes
        straight to REBIND (a lease already past T2) starts it first."""
        self._exchange_started_at = None
        self.renewal_round = RenewalRound(active=True)

    def release(self, yiaddr=None, server_id=None):
        """RELEASE a lease -- the held one by default, or an explicit
        (yiaddr, server_id) pair (an enforced reservation releases an address it was
        granted but refuses to keep)."""
        if yiaddr is None:
            yiaddr, server_id = self.binding.yiaddr, self.binding.server_id
        if not yiaddr:
            return

        # The client-id is the only identity option a RELEASE carries: RFC 2131
        # table 5 (section 4.4.1) allows it but forbids vendor class, hostname and
        # the parameter request list, and section 2 requires the same client-id as
        # in the messages that obtained the lease, or a server that keys on option
        # 61 cannot match the release to that lease.
        options = [(DhcpOptName.MESSAGE_TYPE, SendMsgType.RELEASE), (DhcpOptName.SERVER_ID, server_id)]
        if (client_id := self.client_id) is not None:
            options.append((DhcpOptName.CLIENT_ID, client_id))
        options.append("end")

        try:
            # No broadcast flag: RELEASE expects no reply to capture.
            self._capture.send_dhcp(OutboundDhcpMessage(
                eth_src=self.eth_src, ip_src=yiaddr, ip_dst=server_id or IPV4_BROADCAST,
                chaddr=self.chaddr_bytes, xid=self.xid, ciaddr=yiaddr, flags=0, options=options))
            LOG.info("DHCP RELEASE of %s sent (server %s)", yiaddr, server_id or "broadcast")
        except Exception as e:  # pylint: disable=broad-exception-caught
            LOG.warning("DHCP RELEASE of %s failed (server %s): %s",
                        yiaddr, server_id or "broadcast", e, exc_info=self._should_log_traceback(e))

    def deadlines(self):
        """(t1_at, t2_at, expiry_at) on the monotonic clock, counted from the REQUEST
        the lease came from, or None when the lease's age is unknown."""
        start = self.binding.acquired_at
        if start is None:
            return None
        t1, t2, _src = self.renewal_times()
        return start + t1, start + t2, start + max(1, self.binding.lease_time)

    def seconds_to_deadlines(self):
        """(T1, T2, expiry) as seconds from now: on the lease clock when the age is
        known, else the plain durations, as if the lease started now."""
        deadlines = self.deadlines()
        if deadlines is None:
            t1, t2, _src = self.renewal_times()
            return t1, t2, max(1, self.binding.lease_time)
        now = time.monotonic()
        return tuple(at - now for at in deadlines)

    def renewal_times(self):
        """Effective renew (T1) / rebind (T2) seconds and where they came from.

        RFC 2131 4.4.5: T1 MUST be earlier than T2, and T2 earlier than the
        expiry. A timer the server left out (option 58/59) is 0.5 / 0.875 of the
        lease, and so are both when the pair is not ordered. The heartbeat asks
        every 30 s, so a rejected pair is logged only when it, or the lease,
        differs from the last one rejected.
        The MIN_T1 floor and the T1_T2_MIN_GAP gap stay where they fit inside
        the lease, so a tiny or hostile T1 cannot spin the renewals.
        """
        lease = max(1, self.binding.lease_time)
        server_t1, server_t2 = self.binding.server_t1, self.binding.server_t2
        t1 = server_t1 or int(lease * T1_FACTOR)
        t2 = server_t2 or int(lease * T2_FACTOR)
        src = TimingSource.SERVER if (server_t1 or server_t2) else TimingSource.DERIVED

        if src == TimingSource.SERVER and not 0 < t1 < t2 < lease:
            if self._logged_unordered_timers != (lease, server_t1, server_t2):
                self._logged_unordered_timers = (lease, server_t1, server_t2)
                LOG.info("server renew timers T1=%s T2=%s are not inside the %ss lease in order "
                         "-- using 0.5 / 0.875 of the lease", server_t1, server_t2, lease)
            t1, t2, src = int(lease * T1_FACTOR), int(lease * T2_FACTOR), TimingSource.DERIVED

        if max(MIN_T1, t1) < lease - 1:
            t1 = max(MIN_T1, t1)
        if t1 + T1_T2_MIN_GAP < lease:
            t2 = max(t2, t1 + T1_T2_MIN_GAP)
        t2 = min(t2, lease - 1)
        if not 0 < t1 < t2 < lease:   # only a lease of a few seconds, set directly
            t1 = max(1, lease // 2)
            t2 = max(t1 + 1, min(int(lease * T2_FACTOR), lease - 1))
        return t1, t2, src
