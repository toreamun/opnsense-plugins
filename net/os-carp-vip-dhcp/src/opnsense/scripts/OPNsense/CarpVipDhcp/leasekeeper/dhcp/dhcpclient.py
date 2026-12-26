"""The RFC 2131 client (DORA / INIT-REBOOT / renew /
rebind / release) with its send/await machinery. Owns the binding (lease.py) but not the
packet capture: sends go through the injected capture backend and xid-matched
replies arrive via feed().
"""
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from ..constants import (
    ACK,
    ACQUIRE_BACKOFF_MAX,
    ACQUIRE_REPLY_TIMEOUT,
    BUG_TRACEBACK_LOG_INTERVAL,
    DORA_ATTEMPTS_PER_STEP,
    FALLBACK_LEASE_TIME,
    INIT_REBOOT_ATTEMPTS,
    LEASE_TIME_FLOOR,
    LOGGER_NAME,
    NAK,
    OFFER,
    REBIND_PROGRESS_LOG_INTERVAL,
    REDISCOVER_ATTEMPTS,
    RENEW_ATTEMPTS,
    RENEW_REPLY_TIMEOUT,
    RENEW_UNICAST_ATTEMPTS,
    REPLY_LOG_INTERVAL,
    SEND_RETRY_DELAY,
    DhcpOptName,
    Phase,
    SendMsgType,
)
from ..util import RateLimit, is_bug, jittered, mask_to_bits, plausible_host_ipv4
from .exchange import ClientOptions, Exchange, UnicastRoute
from .lease import HeldLease, Lease, RoundTally
from .nexthop import NextHopQuery
from .wire import fmt_reply


LOG = logging.getLogger(LOGGER_NAME)


@dataclass(frozen=True)
class DhcpHooks:
    """The policy hooks the caller injects into DhcpClient, grouped so the
    follow/keeper policy (not the protocol engine) owns them: is_stopping aborts
    a sequence mid-flight, is_backup (True only on a confirmed CARP backup) ends it
    before its next send, ensure_capture guarantees the capture is live before a
    send, and on_changed_address(got, rx, phase, release_on_enforce) -> bool
    adjudicates an ACK whose address differs from the expected one. After a DISCOVER it
    also gets expected_server, the one whose OFFER was requested: that need not be the
    server of the lease still held. sent_at is when the lease of an accepted address counts
    from (see DhcpClient.adopt)."""
    is_stopping: Callable[[], bool]
    is_backup: Callable[[], bool]
    ensure_capture: Callable[[], None]
    on_changed_address: Callable[..., bool]


class DhcpClient:  # pylint: disable=too-many-instance-attributes
    """RFC 2131 client for one chaddr: owns the held binding (a Lease)
    and the stateful protocol sequences
    (INIT-REBOOT / DORA / RENEW / REBIND / RELEASE) with their send/await
    machinery (exchange). It does NOT own the packet capture: sends travel through the
    injected capture backend, and the capture owner hands xid-matched replies
    to feed(). Policy stays with the caller through the injected DhcpHooks
    (is_stopping / is_backup / ensure_capture / on_changed_address; see that type)."""

    def __init__(self, capture, chaddr, eth_src, options: ClientOptions, *, hooks: DhcpHooks):
        self.chaddr = chaddr
        self.exchange = Exchange(capture, chaddr, eth_src, options, is_stopping=hooks.is_stopping)

        self._is_stopping = hooks.is_stopping
        self._is_backup = hooks.is_backup
        self._ensure_capture = hooks.ensure_capture
        self._on_changed_address = hooks.on_changed_address

        self._min_lease_time = options.min_lease_time   # 0 = off; see is_temporary
        self._temporary_logged = False   # logged once until a real lease is absorbed
        self._no_lease_time_logged = False  # an ACK without a usable option 51, logged once
        self.renewal_round = RoundTally()  # the current renewal round (see renew())
        self.acquire_round = RoundTally()  # the current or last acquire (see acquire())
        self._bug_trace_log = RateLimit(BUG_TRACEBACK_LOG_INTERVAL)

        # The two INFO reply lines (see feed) are throttled apart, so one cannot hide the
        # other; capture thread only.
        self._late_log = RateLimit(REPLY_LOG_INTERVAL)
        self._retry_log = RateLimit(REPLY_LOG_INTERVAL)
        self._other_offer_log = RateLimit(REBIND_PROGRESS_LOG_INTERVAL)   # see _discover; main thread only

        self.next_hop_query = NextHopQuery(capture, chaddr)   # asked before a unicast RENEW
        self._renew_answered_unicast = None   # how the last RENEW was answered (None = not yet)

        self.binding = Lease()         # the held (or last-held) DHCP binding
        self._acquire_started = False  # the first acquire tries INIT-REBOOT before a full DISCOVER
        self.acquired_by = Phase.DORA  # the exchange of the last acquire that got a lease
        self.ended_as_backup = False   # the last acquire ended because this node is a backup
        self.acks_accepted = 0         # ACKs adopted as lease state (a refused address is not)

    def feed(self, rx):
        """Hand a first-party (xid-matched) DhcpReply to the waiting sequence.
        Called on the capture thread; it logs the reply (see below), counts it into
        the active renewal round or else the acquire, and queues it: two servers can answer
        one broadcast, and an ACK must not be lost to the NAK behind it. A temporary lease
        (see is_temporary) is no answer and is dropped here.

        Logged at DEBUG, except two replies an INFO log must show (throttled, as the
        xid is in every broadcast frame): one that comes when no request is waiting
        for it and the last request got no reply (a late reply, or one to a request
        that was never sent), and one that comes after an unanswered REQUEST of the
        renewal round. A second reply to an answered request (two servers, a relay
        that duplicates) is no late reply and stays at DEBUG."""
        renewal = self.renewal_round
        late = not self.exchange.awaiting_reply and not self.exchange.answered
        if late or (self.exchange.awaiting_reply and renewal.active and renewal.unanswered_requests):
            ok, suppressed = (self._late_log if late else self._retry_log).take()
            if ok:
                more = f" ({suppressed} more suppressed)" if suppressed else ""
                LOG.info("DHCP reply%s: %s%s", " with no request waiting (late?)" if late else "",
                         fmt_reply(rx), more)
        else:
            LOG.debug("DHCP reply: %s", fmt_reply(rx))

        temporary = self.is_temporary(rx)
        (renewal if renewal.active else self.acquire_round).count_reply(rx.mtype, temporary)

        if not temporary:
            self.exchange.take(rx)

    def _should_log_traceback(self, err):
        """exc_info for the log line of a failed send: True for a bug (see is_bug), at
        most once per BUG_TRACEBACK_LOG_INTERVAL for this client (an OSError uses none of it).
        Every failed send keeps its own line; a bug in the encoder fails the same way
        on each attempt, so its traceback is not repeated."""
        return is_bug(err) and self._bug_trace_log.take()[0]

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
        self.binding.earliest_expiry_at = None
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
        self.acquire_round = RoundTally()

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
        return self._discover_and_request(request_ip)

    def rediscover(self, may_change_address, until):
        """Ask for a new lease with DISCOVER while the old one is still held: some lines
        answer that and no renewal. The binding changes only when an ACK is adopted, so an
        unanswered DISCOVER, an unconfirmed OFFER and a NAK all leave the lease as it was.
        The renewal round goes on afterwards with the secs it had. True once
        bound anew. may_change_address: without it an OFFER of another address is passed
        over, as its ACK would be refused. until: see HeldLease."""
        held = HeldLease(until, may_change_address)
        with self.exchange.secs_kept():
            return self._discover_and_request(self.binding.yiaddr, held)

    def _discover_and_request(self, request_ip, held=None):
        """One exchange of its own (xid, secs): DISCOVER, then the REQUEST for the OFFER.
        `held` (a HeldLease) when a lease is still held, else None. The OFFER is no lease
        and never touches the binding: a set yiaddr reads as bound."""
        self.exchange.begin()
        offer = self._discover(request_ip, held)
        if offer is None:
            return False

        with self.exchange.secs_of_the_discover():
            return self._request_offer(offer, request_ip, held)

    def _selecting_attempts(self, held):
        """The attempts of a DISCOVER or its REQUEST, 1 and up: fewer while a lease is held,
        as its upkeep waits meanwhile, and none that would start after held.until."""
        for attempt in range(1, (REDISCOVER_ATTEMPTS if held else DORA_ATTEMPTS_PER_STEP) + 1):
            self._ensure_capture()   # an interface flap leaves us deaf; first, as a restart takes a second
            if held and time.monotonic() >= held.until:
                return
            yield attempt

    def _back_off(self, attempt, held):
        """The pause after an unanswered DISCOVER or REQUEST. While a lease is held none
        comes after the last attempt, as the renewal loop has its own pause there, and none
        goes past held.until."""
        if held and attempt == REDISCOVER_ATTEMPTS:
            return
        pause = min(jittered(2 ** attempt), ACQUIRE_BACKOFF_MAX)
        if held:
            pause = min(pause, held.until - time.monotonic())
        self._pause(pause)

    def _discover(self, request_ip, held=None):
        """SELECTING: broadcast DISCOVER until a server OFFERs. Returns the OFFER, or None
        on NAK/timeout/stop."""
        extra = [(DhcpOptName.REQUESTED_ADDR, request_ip)] if request_ip else []
        tally = self.renewal_round if held else self.acquire_round
        for attempt in self._selecting_attempts(held):
            if self._must_end_exchange(Phase.DORA):
                return None
            self.exchange.drop_replies()
            try:
                self.exchange.send(SendMsgType.DISCOVER, extra)
                tally.discovers += 1
            except Exception as e:  # pylint: disable=broad-exception-caught
                tally.send_failures += 1
                LOG.warning("DHCP DISCOVER send failed (attempt %d, xid 0x%08x): %s",
                            attempt, self.exchange.xid, e, exc_info=self._should_log_traceback(e))
                self._pause(SEND_RETRY_DELAY)
                continue

            rx = self.exchange.wait_for_reply(OFFER, ACQUIRE_REPLY_TIMEOUT, Phase.DORA, request_ip)
            if rx and rx.mtype == NAK:
                return None
            if rx and held and not held.may_change_address and rx.yiaddr != request_ip:
                self._other_offer_log.emit(LOG.info, "server %s offers %s while the lease of %s still runs -- "
                                           "not taken", rx.server_id or "unknown", rx.yiaddr, request_ip)
                return None
            if rx:
                return rx

            # DEBUG (not INFO): a single missed OFFER is routine; the acquire's
            # overall failure is summarised once by the run loop. xid included so
            # the exchange can be matched against a packet capture.
            LOG.debug("no DHCP OFFER (attempt %d, xid 0x%08x)", attempt, self.exchange.xid)
            self._back_off(attempt, held)
        return None

    def _request_offer(self, offer, request_ip, held=None):
        """REQUESTING: REQUEST the offered address until the ACK lands and we
        are BOUND. False on NAK/timeout/stop; an ACK for a different address
        goes through the on_changed_address policy hook."""
        sent_at = None   # the lease counts from the first REQUEST (RFC 2131 4.4.5)
        tally = self.renewal_round if held else self.acquire_round
        for attempt in self._selecting_attempts(held):
            if self._must_end_exchange(Phase.DORA):
                return False
            self.exchange.drop_replies()
            sent_at = time.monotonic() if sent_at is None else sent_at
            try:
                self.exchange.send(
                    SendMsgType.REQUEST,
                    [(DhcpOptName.SERVER_ID, offer.server_id),
                     (DhcpOptName.REQUESTED_ADDR, offer.yiaddr)],
                )
                tally.requests += 1
            except Exception as e:  # pylint: disable=broad-exception-caught
                tally.send_failures += 1
                LOG.warning("DHCP REQUEST send failed (attempt %d, xid 0x%08x): %s",
                            attempt, self.exchange.xid, e, exc_info=self._should_log_traceback(e))
                self._pause(SEND_RETRY_DELAY)
                continue

            rx = self.exchange.wait_for_reply(ACK, ACQUIRE_REPLY_TIMEOUT, Phase.DORA, offer.yiaddr)
            if rx and rx.mtype == NAK:
                return False   # NAK -> back to INIT; the run loop re-acquires (DISCOVER)
            if rx:
                if not (rx.server_id and plausible_host_ipv4(rx.server_id)):
                    rx = rx._replace(server_id=offer.server_id)   # the REQUEST named it, so it answered
                got = rx.yiaddr
                if request_ip and got != request_ip:
                    return self._on_changed_address(got, rx, Phase.DORA, True, expected_server=offer.server_id,
                                                    sent_at=sent_at)
                self.adopt(rx, sent_at=sent_at)
                return True
            LOG.debug("no DHCP ACK from %s for %s (attempt %d, xid 0x%08x)",
                      offer.server_id, offer.yiaddr, attempt, self.exchange.xid)
            self._back_off(attempt, held)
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

        self.exchange.begin()
        extra = [(DhcpOptName.REQUESTED_ADDR, request_ip)]
        sent_at = None
        for attempt in range(1, INIT_REBOOT_ATTEMPTS + 1):
            self._ensure_capture()
            if self._must_end_exchange(Phase.INIT_REBOOT):
                return False
            self.exchange.drop_replies()
            sent_at = time.monotonic() if sent_at is None else sent_at
            try:
                self.exchange.send(SendMsgType.REQUEST, extra)
                self.acquire_round.requests += 1
            except Exception as e:  # pylint: disable=broad-exception-caught
                self.acquire_round.send_failures += 1
                LOG.warning("DHCP INIT-REBOOT send failed (attempt %d, xid 0x%08x): %s",
                            attempt, self.exchange.xid, e, exc_info=self._should_log_traceback(e))
                self._pause(SEND_RETRY_DELAY)
                continue

            rx = self.exchange.wait_for_reply(ACK, ACQUIRE_REPLY_TIMEOUT, Phase.INIT_REBOOT, request_ip)
            if rx and rx.mtype == NAK:
                return False   # server refused our known address -> full DISCOVER
            if rx:
                got = rx.yiaddr
                if got != request_ip:
                    return self._on_changed_address(got, rx, Phase.INIT_REBOOT, True, sent_at=sent_at)
                self.adopt(rx, sent_at=sent_at)
                return True
            LOG.debug("no DHCP ACK to INIT-REBOOT for %s (attempt %d, xid 0x%08x)",
                      request_ip, attempt, self.exchange.xid)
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

        # One xid per call: the lease is counted from the first REQUEST here, so an ACK to an
        # earlier call, minutes ago, must not pass for an answer to this one.
        self.exchange.new_xid()

        deadlines = self.binding.deadlines()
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
            self.exchange.drop_replies()
            sent_at = time.monotonic() if sent_at is None else sent_at
            route = self._attempt_route(attempt, unicast_route, deadlines)
            try:
                # RENEW/REBIND carry no extra options -- ciaddr identifies the lease.
                self.exchange.send(SendMsgType.REQUEST, [], ciaddr=yiaddr, route=route)
                self.renewal_round.requests += 1
                self.renewal_round.unicast_requests += route is not None
            except Exception as e:  # pylint: disable=broad-exception-caught
                self.renewal_round.send_failures += 1
                LOG.warning("DHCP %s send failed (xid 0x%08x, ciaddr %s): %s",
                            phase, self.exchange.xid, yiaddr, e, exc_info=self._should_log_traceback(e))
                return False

            wait = RENEW_REPLY_TIMEOUT if expiry_at is None else min(RENEW_REPLY_TIMEOUT, expiry_at - time.monotonic())
            rx = self.exchange.wait_for_reply(ACK, max(0.0, wait), phase, yiaddr)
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
                    return self._on_changed_address(got, rx, phase, False, sent_at=sent_at)
                self._absorb_ack(rx, self.binding.lease_time, sent_at=sent_at)
                return True
            self.renewal_round.unanswered_requests += 1

            # DEBUG: a single missed renew ACK is routine; the run loop escalates
            # RENEW -> REBIND -> expiry and logs those outcomes.
            LOG.debug("no DHCP ACK to %s of %s (attempt %d, xid 0x%08x)",
                      phase, yiaddr, attempt, self.exchange.xid)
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
        server_ip, next_hop = self.binding.server_id, self.binding.next_hop()
        if server_ip is None or next_hop is None:
            return None
        self._ensure_capture()

        # The role first: its probe takes time, in which a stop or T2 can come.
        if self._is_backup() or self._is_stopping() or self._past_t2(deadlines):
            return None

        try:
            mac = self.next_hop_query.ask(yiaddr, next_hop)
        except Exception as e:  # pylint: disable=broad-exception-caught
            LOG.warning("ARP request for %s failed -- the RENEW is broadcast: %s",
                        next_hop, e, exc_info=self._should_log_traceback(e))
            return None

        if mac is None:
            LOG.debug("no ARP reply from %s, the way to the server %s -- the RENEW is broadcast",
                      next_hop, server_ip)
            return None
        return UnicastRoute(server_ip, mac)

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
        self.exchange.restart_secs()
        self.renewal_round = RoundTally(active=True)

    def release(self, yiaddr=None, server_id=None):
        """RELEASE a lease -- the held one by default, or an explicit
        (yiaddr, server_id) pair (an enforced reservation releases an address it was
        granted but refuses to keep). Never from a CARP backup: its lease is the
        master's, as the two share the MAC."""
        if yiaddr is None:
            yiaddr, server_id = self.binding.yiaddr, self.binding.server_id
        if not yiaddr:
            return
        if self._is_backup():
            LOG.info("CARP backup now -- no DHCP RELEASE of %s", yiaddr)
            return

        try:
            self.exchange.send_release(yiaddr, server_id)
            LOG.info("DHCP RELEASE of %s sent (server %s)", yiaddr, server_id or "broadcast")
        except Exception as e:  # pylint: disable=broad-exception-caught
            LOG.warning("DHCP RELEASE of %s failed (server %s): %s",
                        yiaddr, server_id or "broadcast", e, exc_info=self._should_log_traceback(e))
