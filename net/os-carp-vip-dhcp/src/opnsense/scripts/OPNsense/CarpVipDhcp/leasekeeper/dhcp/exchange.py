"""One exchange with the DHCP servers at a time: what every message of the client has in common, and the
replies to the last one. The main thread sends and waits; the capture thread hands the replies in."""
import logging
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from typing import NamedTuple

from ..constants import (
    BROADCAST_FLAG,
    ETHER_BROADCAST,
    IPV4_BROADCAST,
    LOGGER_NAME,
    NAK,
    REPLY_LOG_INTERVAL,
    REPLY_QUEUE_MAX,
    DhcpOptCode,
    DhcpOptName,
    Phase,
    SendMsgType,
    mtype_name,
)
from ..util import RateLimit, mac_to_bytes, new_xid
from .identity import fmt_send_option
from .wire import (
    DhcpReply,
    OutboundDhcpMessage,
    build_outbound_options,
    build_param_req_list,
    sanitize_message,
)


LOG = logging.getLogger(LOGGER_NAME)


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


class Exchange:  # pylint: disable=too-many-instance-attributes
    """The xid, the BOOTP secs and the unread replies of the exchange under way. It knows nothing of
    leases or CARP roles: what to ask, how often, and what an answer means is DhcpClient's."""

    def __init__(self, capture, chaddr, eth_src, options: ClientOptions, *, is_stopping):
        self._capture = capture
        self.chaddr_bytes = mac_to_bytes(chaddr)
        self._eth_src = eth_src
        self._is_stopping = is_stopping

        # Optional DHCP request options (empty -> not sent); added to every
        # DISCOVER/REQUEST/RENEW/REBIND (a RELEASE carries only the client-id,
        # see send_release()) so the server sees a consistent client identity: RFC 2131
        # sections 2 and 4.2 require a client that sends a client-id to send the
        # same one in all subsequent messages.
        self._id_opts = list(options.id_opts)

        # The operator's Send Options as raw (code, bytes): in DISCOVER, REQUEST,
        # RENEW and REBIND; RELEASE carries only an option 61 among them (RFC 2131
        # table 5, see send_release() and client_id).
        self._send_opts = list(options.send_opts)

        # The Parameter Request List: Request Options first, then the keeper's own.
        self._param_req_list = build_param_req_list(options.request_codes)

        self.awaiting_reply = False  # a request is out and its reply wait has not ended
        self.answered = False        # the last request sent got its reply
        self._no_address_log = RateLimit(REPLY_LOG_INTERVAL)

        # BOOTP 'secs' (RFC 1542 3.2, RFC 2131 3.1): monotonic start of the exchange,
        # the value the last DISCOVER carried, and a value pinned for REQUESTING.
        self._started_at = None
        self._discover_secs = 0
        self._pinned_secs = None

        self.xid = new_xid()
        self._replies: deque[DhcpReply] = deque()   # unread, in order (take() adds, on the capture thread)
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

    def begin(self):
        """Start an exchange of its own: a new xid, and secs from 0."""
        self.new_xid()
        self.restart_secs()

    def new_xid(self):
        """From here on only replies to later messages count; secs run on."""
        self.xid = new_xid()

    def restart_secs(self):
        """The next message has secs 0."""
        self._started_at = None

    @contextmanager
    def secs_kept(self):
        """What is sent in here has secs of its own; those of the exchange around it run on after."""
        started_at = self._started_at
        try:
            yield
        finally:
            self._started_at = started_at

    @contextmanager
    def secs_of_the_discover(self):
        """What is sent in here repeats the secs of the last DISCOVER (RFC 2131 3.1 MUST)."""
        self._pinned_secs = self._discover_secs
        try:
            yield
        finally:
            self._pinned_secs = None

    def send(self, mtype, extra_opts, ciaddr="0.0.0.0", route=None):
        """Send one message that asks for a reply. ciaddr is set for RENEW and REBIND, where the
        client already owns the address. route (a UnicastRoute) sends to that server; None
        broadcasts."""
        self.answered = False
        self.awaiting_reply = True  # until the reply wait ends (see DhcpClient.feed)
        try:
            self._transmit(mtype, extra_opts, ciaddr, route)
        except BaseException:
            self.awaiting_reply = False  # nothing went out, so no reply is being waited for
            raise

    def _transmit(self, mtype, extra_opts, ciaddr, route):
        """Encode and send one client message (see send). A broadcast one asks for a broadcast
        reply; one to the server does not, as in dhclient: RFC 2131 4.1 has the server answer
        to ciaddr."""
        self._capture.send_dhcp(OutboundDhcpMessage(
            eth_src=self._eth_src, eth_dst=route.mac if route else ETHER_BROADCAST,
            ip_src=ciaddr, ip_dst=route.server_ip if route else IPV4_BROADCAST,
            chaddr=self.chaddr_bytes, xid=self.xid, ciaddr=ciaddr, flags=0 if route else BROADCAST_FLAG,
            options=build_outbound_options(mtype, extra_opts, self._id_opts, self._send_opts, self._param_req_list),
            secs=self._stamp_secs(mtype)))

    def _stamp_secs(self, mtype):
        """The BOOTP 'secs' of the next send, as dhclient sets it: the seconds since
        the first message of the exchange (0 in that one), at most 65535. The REQUEST
        in REQUESTING repeats the last DISCOVER's value (RFC 2131 3.1 MUST); a
        renewal round counts on from T1 through rebinding (see DhcpClient.begin_renewal)."""
        if self._pinned_secs is not None:
            return self._pinned_secs
        now = time.monotonic()
        if self._started_at is None:
            self._started_at = now
        secs = min(max(0, int(now - self._started_at)), 0xFFFF)
        if mtype == SendMsgType.DISCOVER:
            self._discover_secs = secs
        return secs

    def send_release(self, yiaddr, server_id):
        """Send a RELEASE of yiaddr to its server, or by broadcast when server_id is None. No reply comes."""
        # The client-id is the only identity option a RELEASE carries: RFC 2131
        # table 5 (section 4.4.1) allows it but forbids vendor class, hostname and
        # the parameter request list, and section 2 requires the same client-id as
        # in the messages that obtained the lease, or a server that keys on option
        # 61 cannot match the release to that lease.
        options = [(DhcpOptName.MESSAGE_TYPE, SendMsgType.RELEASE), (DhcpOptName.SERVER_ID, server_id)]
        if (client_id := self.client_id) is not None:
            options.append((DhcpOptName.CLIENT_ID, client_id))
        options.append("end")

        # No broadcast flag: RELEASE expects no reply to capture.
        self._capture.send_dhcp(OutboundDhcpMessage(
            eth_src=self._eth_src, ip_src=yiaddr, ip_dst=server_id or IPV4_BROADCAST,
            chaddr=self.chaddr_bytes, xid=self.xid, ciaddr=yiaddr, flags=0, options=options))

    def drop_replies(self):
        """Forget what is unread, before the next send."""
        self._replies.clear()

    def take(self, rx):
        """Queue a reply for wait_for_reply. Capture thread."""
        if len(self._replies) < REPLY_QUEUE_MAX:   # any host on the segment can answer a broadcast xid
            self._replies.append(rx)
        self._reply_ready.set()

    def wait_for_reply(self, want_mtype, timeout, phase, for_addr=None) -> DhcpReply | None:
        """Wait up to timeout for a reply of message-type `want_mtype`. Returns the
        DhcpReply on a match OR on a DHCPNAK (the caller checks rx.mtype == NAK
        to tell them apart -- a NAK ends the attempt, a match proceeds), or None
        on timeout. Of several replies the first that fits counts, and the rest
        is dropped before the next send. phase / for_addr give the NAK log the
        operator's actual context (which exchange, which address was refused)."""
        rx = None
        try:
            rx = self._poll_for_reply(want_mtype, timeout, phase, for_addr)
            return rx
        finally:
            # In this order: a duplicate reply that comes as the wait ends finds the
            # request answered (see DhcpClient.feed).
            self.answered = rx is not None
            self.awaiting_reply = False

    def _poll_for_reply(self, want_mtype, timeout, phase, for_addr):
        """The body of wait_for_reply. On the monotonic clock: a wall clock that
        steps (an NTP step after boot) must not stretch or cut the wait."""
        end = time.monotonic() + timeout
        while (rx := self._next_reply(end)) is not None:
            if rx.mtype == want_mtype and not self._lacks_address(rx, phase):
                return rx
            if rx.mtype == NAK:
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

    def _next_reply(self, end) -> DhcpReply | None:
        """The next queued reply to this exchange, waited for until `end` (monotonic); None
        then, or on a stop: the lease can have run out there. The queue is read before each
        wait and the event cleared after it, so a reply in between is never slept over."""
        while (left := end - time.monotonic()) > 0 and not self._is_stopping():
            if not self._replies:
                self._reply_ready.wait(min(1.0, left))
                self._reply_ready.clear()
                continue

            # A reply to the exchange before can come after the queue was cleared: the
            # capture thread compares the xid before it parses the frame.
            rx = self._replies.popleft()
            if rx.xid in (None, self.xid):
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
