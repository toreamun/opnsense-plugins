"""Two cooperating components: ArpNudge (keep the upstream gateway's ARP entry
for the leased address fresh, CARP-master-gated) and FollowPolicy (decide what
to do when the server grants a different address than the VIP -- follow and
rewrite the VIP, or alarm and refuse).
"""
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .constants import (
    ARP_NUDGE_INTERVAL_MIN,
    FOLLOW_FAIL_LOG_INTERVAL,
    FOLLOW_RETRY_DEADLINE,
    LOGGER_NAME,
    MIN_FOLLOW_INTERVAL,
    POLICY_PROBLEM_LOG_INTERVAL,
    ArpOp,
    Phase,
)
from .util import (
    UNSET,
    RateLimit,
    atomic_write,
    fs_safe,
    in_subnet,
    is_bug,
    mask_to_bits,
    plausible_host_ipv4,
    same_routability_class,
    usable_gateway,
)


LOG = logging.getLogger(LOGGER_NAME)

# UNSET marks "CARP-master value not supplied by the caller": the maintain loop
# passes the role it already probed this tick, but None is itself a valid probe
# result (probe failed), so the sentinel means "probe it yourself". Shared via
# util so the identity check is the same object everywhere (see util.UNSET).


class ArpNudge:  # pylint: disable=too-many-instance-attributes
    """Keep the upstream gateway's ARP entry for the leased address fresh, for
    gateways that ignore gratuitous ARP and never re-ARP an expired entry (see
    the README's "ARP nudge" section). Owns the nudge pacing and the gateway
    reachability stamp; the caller supplies the current lease binding
    (yiaddr, gateway) per call and a CARP-role probe at construction -- never
    nudge from a backup (it would steal the VIP's traffic), so anything but a
    confirmed MASTER fails closed (the next interval retries)."""

    def __init__(self, capture, chaddr, interval, probe_master):
        self._capture = capture
        self.chaddr = chaddr

        # Interval floor so a typo cannot flood the segment; 0 = disabled.
        self.interval = max(ARP_NUDGE_INTERVAL_MIN, interval) if interval else 0
        self._probe_master = probe_master   # callable -> True/False/None (None = probe failed)

        self.last_nudge_at = 0.0       # epoch of the last sent nudge (0 = never), for the status page
        self._next_due_at = 0.0        # monotonic: a step of the wall clock must not stop the nudges

        # Reachability: the capture thread stamps last_reply_at when the gateway answers
        # a nudge (a lone atomic float write); the status page surfaces its age.
        self.last_reply_at = 0.0       # epoch of the gateway's last ARP reply (0 = none)
        self._last_logged_target = None       # last nudge target we logged (log again on change)
        self._warned_no_target = False  # warned once about a missing nudge target

        # Throttle a failing send so a persistent fault stays periodically visible
        # (with a suppressed count) instead of spamming or latching fully silent.
        self._nudge_fail_log = RateLimit(POLICY_PROBLEM_LOG_INTERVAL)

    def maybe_nudge(self, yiaddr, nudge_target, force=False, master=UNSET):
        """Refresh the gateway's ARP entry for yiaddr by broadcasting an ARP
        request from (yiaddr, chaddr). No-op unless enabled, bound, due (or
        forced) and CARP master. `master` lets a caller that already probed the
        CARP role this tick pass it in (avoiding a duplicate ifconfig); omitted,
        the nudge probes via its own hook."""
        if not self.interval or not yiaddr:
            return
        if not force and time.monotonic() < self._next_due_at:
            return
        if master is UNSET:
            master = self._probe_master()
        if master is not True:
            return

        if not nudge_target:
            # Enabled but no target: without this warning the nudge would be a
            # silent no-op and the operator would believe they are protected.
            if not self._warned_no_target:
                LOG.warning("ARP nudge enabled but no gateway known "
                            "(no DHCP router option or server-id) -- cannot nudge")
                self._warned_no_target = True
            return

        try:
            # This frame is shaped to satisfy three ISP access-network guards at
            # once (README "Playing nicely" section):
            #   * op=1 (a REQUEST, not a gratuitous announcement) -- gear that
            #     filters unsolicited/gratuitous ARP still processes a request,
            #     which is what refreshes the entry;
            #   * sender (sender_ip=leased IP, sender_mac=chaddr=CARP MAC) is exactly the
            #     DHCP-snooped IP<->MAC binding, so Dynamic ARP Inspection passes it;
            #   * sending it at all exists for gateways that never re-ARP an
            #     expired entry ("secured ARP") and would otherwise blackhole the
            #     VIP. Only the CARP master sends it (gated above).
            self._capture.send_arp_request(self.chaddr, yiaddr, nudge_target)
            self.last_nudge_at = time.time()
            self._next_due_at = time.monotonic() + self.interval

            # Log the first nudge (and any target change) at INFO so the default log
            # shows the nudge is active; routine repeats at DEBUG (they fire oftener
            # than DHCP renews). Whether the gateway actually answered is surfaced by
            # age on the status page (via last_reply_at -> the heartbeat's arpok=).
            if nudge_target != self._last_logged_target:
                LOG.info("ARP nudge active: who-has %s tell %s (src %s) every %ds",
                         nudge_target, yiaddr, self.chaddr, self.interval)
                self._last_logged_target = nudge_target
            else:
                LOG.debug("ARP nudge sent: who-has %s tell %s", nudge_target, yiaddr)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # A persistently failing send stays periodically visible (throttled with
            # a suppressed count), not spammed every interval nor latched silent.
            self._nudge_fail_log.emit(LOG.warning, "ARP nudge failed (target %s): %s", nudge_target, e,
                                      exc_info=is_bug(e))

    def on_arp_reply(self, frame, yiaddr, nudge_target):
        """Stamp last_reply_at when the nudge target answers our nudge -- a reachability
        signal the status page surfaces by age. Only the reply to OUR who-has
        counts: op=2 (is-at), sender = the nudge target gateway, target = our
        leased IP. Runs on the capture thread; the stamp is a lone atomic write.
        Advisory only (an on-segment attacker could forge or withhold it);
        nothing here feeds lease/CARP/follow decisions."""
        if frame.op != ArpOp.REPLY:            # is-at reply; requests are filtered out in BPF
            return
        if not nudge_target or not yiaddr:
            return
        if frame.sender_ip == nudge_target and frame.target_ip == yiaddr:
            self.last_reply_at = time.time()
            LOG.debug("ARP reply from %s (is-at) for %s", nudge_target, yiaddr)


@dataclass
class _FollowAttempt:
    """The in-flight follow (the current VIP rewrite the watchdog may re-drive):
    the address we asked configd to move TO, the address we moved FROM, when we
    last dispatched it (the retry deadline), and any gateway/prefix args."""
    new_ip: str | None = None      # last address we asked configd to follow to
    old_ip: str | None = None        # address we followed FROM (for the retry watchdog)
    last_dispatch_attempt_at: float = 0.0  # when we last dispatched follow_update (retry deadline)
    net_args: list[str] = field(default_factory=list)  # [old_gw, new_gw, bits] ("-" = NO_CHANGE), or []
    redrives: int = 0                # watchdog re-drives of a network-only update


# follow_update marks a part of its gateway/prefix tail that does not change with
# "-": configctl drops an empty argument, which would shift the ones after it.
NO_CHANGE = "-"

# The widest VIP prefix a lease may set: a wider mask (a forged or broken ACK) would
# put a connected route over a large part of IPv4 on the WAN.
MIN_VIP_BITS = 8

# How often the watchdog re-drives a network-only update before it gives up.
NET_REDRIVE_LIMIT = 3


@dataclass(frozen=True)
class NetConfig:
    """What the configuration says about the VIP's network (from keeper.conf):
    its prefix length and the one IPv4 gateway on its interface. None when the
    configuration does not tell (an older template, no single gateway, or another
    keeper's VIP on the interface). A follow then falls back to the last router
    the ISP named, unless another keeper uses the interface (shared_iface): the gateway is
    that keeper's too, so it is left alone."""
    bits: int | None = None
    gateway: str | None = None
    shared_iface: bool = False


@dataclass(frozen=True)
class FollowHooks:
    """FollowPolicy's injected side-effect seams, grouped so the system coupling
    stays out of this decision module: on_refused_address(got, want) records an address the
    server granted that is not the target (the heartbeat's MISMATCH line),
    dispatch_follow_update(old, new, net_args) drives the configd CARP-VIP rewrite, and
    request_renew() asks for an early renew (to confirm a changed network). Their return values
    are ignored (fire-and-forget)."""
    on_refused_address: Callable[[str, str], None]
    dispatch_follow_update: Callable[[str, str, list[str]], None]
    request_renew: Callable[[], None]


class FollowPolicy:  # pylint: disable=too-many-instance-attributes
    """Decides what happens when the server grants a DIFFERENT address than
    the target this keeper exists to hold. In follow mode: validate the new
    address (plausibility, routability class, expected server), throttle
    against flap/spoof storms, drive the configd VIP rewrite and adopt it
    into the DHCP client. Otherwise (enforce reservation): alarm, and for a
    fresh grant (DORA, INIT-REBOOT) release it and stay unbound; a renewal
    keeps the lease it holds. Owns the target address
    (rewritten on a successful follow), the persisted follow throttle, the
    apply-retry watchdog, the peer-ACK observation handoff, and the check of
    each lease's prefix and gateway against the configuration (reconcile_network)."""

    def __init__(self, target, follow_enabled, dhcp, *, hooks: FollowHooks, net: NetConfig = NetConfig()):
        self.target = target           # the address this keeper is meant to hold
        self.follow_enabled = follow_enabled
        self._net = net                # configured prefix + gateway, the lease's reference

        # A refused change repeats (a network update's on every renew, a follow's on every
        # DORA or peer ACK): log each rate-limited, at the nudge-failure cadence, separately
        # so one cannot silence the other.
        self._net_problem_log = RateLimit(POLICY_PROBLEM_LOG_INTERVAL)
        self._follow_problem_log = RateLimit(POLICY_PROBLEM_LOG_INTERVAL)

        # (address, bits, router) of a lease whose network differs from the configuration, waiting
        # for a second lease (an early renew) to confirm it before anything changes.
        self._net_candidate = None

        if follow_enabled and net.bits is None:
            # Not an error (an older template, or a VIP without a prefix), but the
            # prefix then does not follow the lease: say so once.
            LOG.info("the VIP's prefix is not in keeper.conf -- it will not follow the lease's subnet mask")

        self._dhcp = dhcp
        self._publish_mismatch = hooks.on_refused_address
        self._dispatch_follow_update = hooks.dispatch_follow_update  # configd CARP-VIP rewrite; see FollowHooks
        self._request_renew = hooks.request_renew  # early renew, to confirm a changed network

        self._attempt = _FollowAttempt()   # the in-flight follow (watchdog re-drive state)

        # A failed launch is logged at most once per window; the attempts are not held
        # back. A re-drive comes at most once per FOLLOW_RETRY_DEADLINE, failed or not,
        # so its "re-driving" line needs no throttle of its own.
        self._request_fail_log = RateLimit(FOLLOW_FAIL_LOG_INTERVAL)
        self._retry_fail_log = RateLimit(FOLLOW_FAIL_LOG_INTERVAL)

        # Throttle state, keyed by chaddr so it survives the follow-induced
        # restart (the target-keyed runtime paths change on every follow).
        self._follow_time_file = f"/var/run/carpvipdhcp-follow-{fs_safe(dhcp.chaddr)}"

        # A changed ISP address first seen in the PEER's ACK (both HA nodes run
        # an identical keeper on the same shared chaddr). The capture thread
        # records it via observe_peer_ack() -- a lone atomic ref-assign -- and the main
        # thread consumes it in process_peer_ack().
        self._observed_peer_ack = None

    def _read_last_follow_time(self):
        """Epoch of this chaddr's last follow (persisted so the throttle survives
        the follow-induced restart). 0 if never / unreadable."""
        try:
            with open(self._follow_time_file, encoding="utf-8") as f:
                return float(f.read().strip())
        except FileNotFoundError:
            return 0.0          # never followed yet -- the normal first-run case
        except (OSError, ValueError) as e:
            # A present-but-corrupt/unreadable state file returns 0.0, which
            # disarms the MIN_FOLLOW_INTERVAL spoof-storm throttle on the next
            # changed-address ACK -- a security-relevant fail-open, so warn (it is
            # rare: only a corrupt state file, only on a changed-address ACK).
            LOG.warning("follow-throttle state %s unreadable (%s) -- treating as never "
                        "followed (throttle disarmed until the next follow)", self._follow_time_file, e)
            return 0.0

    def _record_follow_time(self):
        try:
            atomic_write(self._follow_time_file, str(int(time.time())))
        except OSError as e:
            LOG.warning("could not persist follow timestamp: %s", e)

    def on_changed_address(self, got, rx, phase, release_on_enforce,  # pylint: disable=too-many-arguments
                           *, expected_server=None, sent_at=None):
        """An ACK arrived whose address differs from the one we hold/request.

        In follow mode: validate the address (sane, same routability class, from
        the expected server), throttle against flap/spoof storms, then adopt it
        (rewrite the CARP VIP). Otherwise (enforce reservation): alarm on the mismatch.
        Returns True if we are now bound to `got`, False if the caller should
        re-acquire. expected_server: the server the ACK must come from, when that is not
        the held lease's (the OFFER's, after a DISCOVER). sent_at: when the first REQUEST
        that drew the ACK went out; None for the peer's.
        """
        if not self.follow_enabled:
            self._refuse_mismatch(got, rx, phase, release_on_enforce)
            return False

        what = f"follow {self.target} -> {got}"
        return (self._followable(got, rx, phase, what, expected_server)
                and self._follow_to(got, rx, phase, what, sent_at))

    def _followable(self, got, rx, phase, log_label, expected_server=None):
        """True if an ACK for `got` may move the VIP: a plausible address of the
        target's routability class, not from another server than the one that
        leased it (checked when both are known, and not at REBIND, where any server
        may answer), and not inside the follow throttle. Each refusal is logged."""
        if not plausible_host_ipv4(got):
            LOG.error("%s: ACK yiaddr %r from server %s implausible -- not following",
                      phase, got, rx.server_id)
            return False

        if not same_routability_class(self.target, got):
            LOG.error("%s: refusing to follow %s -> %s across the private/public boundary "
                      "(from %s: the VIP has a placeholder of the wrong kind, or the ACK is spoofed)",
                      phase, self.target, got, rx.server_id)
            return False

        leased_from = expected_server or self._dhcp.binding.server_id
        if phase != Phase.REBIND and rx.server_id and leased_from and rx.server_id != leased_from:
            LOG.error("%s: ACK from unexpected server %s (leased from %s) -- not following",
                      phase, rx.server_id, leased_from)
            return False

        return not self._throttled(phase, log_label)

    def _follow_to(self, got, rx, phase, log_label, sent_at):
        """Dispatch the follow to `got` and adopt it. True once dispatched (or
        already asked for); False when the dispatch could not be launched, with the
        target, the binding and the throttle left as they were, so the next ACK for
        `got` re-drives it."""
        LOG.warning("ISP gave %s (VIP was %s) at %s -- following: updating the CARP VIP",
                    got, self.target, phase)

        # Follow the lease's prefix and gateway too, so outbound keeps working --
        # parity with what a plain DHCP interface does.
        self._attempt.net_args = self._net_args(log_label, got, mask_to_bits(rx.subnet_mask), rx.router,
                                                old_router=self._dhcp.binding.last_router)

        # _request_follow reads target as the old address, so remember it
        # (for the retry watchdog) and fire before overwriting target.
        self._attempt.old_ip = self.target
        if not self._request_follow(got):
            # The dispatch could not even be launched (e.g. fork/exec failure).
            # Do NOT advance the target, adopt the binding, or arm the throttle
            # below: leaving all three untouched means the next renewal ACK for
            # `got` re-enters here and re-drives the follow promptly. The
            # throttle is only for real, dispatched follows (a spoof/flap
            # storm), so a never-dispatched attempt must not delay its own
            # retry. Advancing would strand the daemon on `got` with the CARP
            # VIP config still on the old address and no way to re-fire.
            return False

        # A real follow was dispatched: arm the spoof-storm throttle now (only
        # on success -- arming before the dispatch would make a failed launch
        # throttle its own retry). Persisted so it survives the follow-induced
        # restart.
        self._record_follow_time()
        self.target = got
        self._net_candidate = None     # the follow carries the network args itself
        self._dhcp.adopt(rx, sent_at=sent_at)
        return True

    def _refuse_mismatch(self, got, rx, phase, release_on_enforce):
        """Enforce reservation: the server gave another address than the target. Alarm,
        publish the mismatch and, when asked, release the refused grant. A lease held
        meanwhile is not touched."""
        # A fixed reservation must always return the target. A server that
        # keys on the client-id (option 61) also hands out another address while it
        # still holds the target for a different client identity, for example after
        # the client-id was changed, so name that cause next to the reservation one.
        LOG.error("%s: IP mismatch -- server %s gave %s, requested %s (reservation problem, or "
                  "the server still holds %s for another client identity, e.g. after a client-id "
                  "change, until that lease runs out)",
                  phase, rx.server_id, got, self.target, self.target)
        self._publish_mismatch(got, self.target)
        if release_on_enforce:
            self._dhcp.release(got, rx.server_id)

    def _net_change(self, address, bits, router, old_router=None):
        """Compare a lease (its address, subnet mask as bits, opt 1, and router, opt 3)
        with the VIP's network; pure, no logging. Returns (ref_gw, move_gw, lease_bits,
        move_bits, problem). The reference is the configuration (NetConfig). Without a
        configured gateway, the last router the ISP named (old_router) is the only gateway
        the plugin can show it owns, and no gateway moves on an interface another keeper
        uses too; without a configured prefix the prefix moves only with the gateway, as before. A
        gateway move needs the lease's mask, and the new gateway must lie inside the
        lease's own subnet: otherwise it could end up off-link, or a forged ACK could
        point outbound traffic anywhere. `problem` says why the change was refused;
        then nothing changes. A /32 VIP is a
        deliberate host address (the nodes reach the gateway through their own
        addresses), so its prefix is never changed and its gateway may move without
        a mask."""
        host_vip = self._net.bits == 32

        shared = self._net.shared_iface
        ref_gw = self._net.gateway if plausible_host_ipv4(self._net.gateway) else old_router
        move_gw = bool(not shared and router and ref_gw and router != ref_gw)
        lease_bits = None if host_vip else bits
        move_bits = bool(lease_bits) and self._net.bits is not None and lease_bits != self._net.bits

        # The gateways the VIP's network must reach: the one it will have, and on a shared
        # interface both the one that stays and the one the ISP names (enforce routes to it).
        gateways = [gw for gw in ((ref_gw, router) if shared else (router or ref_gw,)) if gw]
        outside = [gw for gw in gateways if bits and not in_subnet(gw, address, bits)]
        unusable = [gw for gw in gateways if not usable_gateway(gw, address, bits)]

        problem = None
        if move_gw and not bits and not host_vip:
            problem = "the ACK carried no subnet mask"
        elif (move_gw or move_bits) and outside:
            problem = f"the gateway {outside[0]} would be outside the lease's subnet {address}/{bits}"
        elif (move_gw or move_bits) and lease_bits and lease_bits < MIN_VIP_BITS:
            problem = f"the subnet mask /{lease_bits} is implausibly wide (below /{MIN_VIP_BITS})"
        elif (move_gw or move_bits) and unusable:
            # Also for a prefix-only change: the kept gateway may become the new
            # subnet's network or broadcast address.
            problem = f"the gateway {unusable[0]} is not a usable router for {address}/{bits}"
        if problem:
            return ref_gw, False, lease_bits, False, problem
        return ref_gw, move_gw, lease_bits, move_bits, None

    def _net_args(self, log_label, address, bits, router, old_router=None):
        """follow_update's [old_gw, new_gw, bits] tail for a lease whose subnet mask or
        router differs from the VIP's network (see _net_change), or [] when nothing
        needs to change or the change is refused. A refusal is logged, rate-limited
        (every renew, DORA or peer ACK repeats it)."""
        ref_gw, move_gw, lease_bits, move_bits, problem = self._net_change(address, bits, router, old_router)
        if problem:
            # A network update is for the address we hold; a follow is for another one.
            limit = self._net_problem_log if address == self.target else self._follow_problem_log
            limit.emit(
                LOG.error, "%s: the lease's network (/%s via %s) is not applied: %s -- the gateway and the "
                "prefix stay; fix the interface prefix + System->Gateways by hand", log_label, bits, router, problem)
            return []
        if self._net.shared_iface and router and old_router and router != old_router:
            LOG.warning("%s also changes the gateway (%s -> %s), but another keeper uses this interface "
                        "-- the gateway stays; check System->Gateways by hand", log_label, old_router, router)
        if move_gw:
            subnet = f", subnet /{lease_bits}" if lease_bits else ""
            LOG.warning("%s also moves the gateway (%s -> %s)%s -- following across the subnet",
                        log_label, ref_gw, router, subnet)
            return [ref_gw, router, str(lease_bits) if lease_bits else NO_CHANGE]
        if move_bits:
            LOG.warning("%s also changes the VIP prefix /%d -> /%d (the lease's subnet mask)",
                        log_label, self._net.bits, lease_bits)
            return [NO_CHANGE, NO_CHANGE, str(lease_bits)]
        return []

    def _throttled(self, phase, log_label):
        """True (and say so) while the last follow is under MIN_FOLLOW_INTERVAL old:
        the spoof/flap-storm damper shared by a follow and a network update."""
        waited = time.time() - self._read_last_follow_time()

        # The stamp is wall-clock time (it must survive the restart a follow causes). A
        # stamp in the future means the clock was set back since: read it as the interval
        # having passed, or every follow would wait until the clock caught up with it.
        # That lets one follow through, and the follow stamps the file again.
        if 0 <= waited < MIN_FOLLOW_INTERVAL:
            LOG.warning("%s: %s throttled (%.0fs < %ds) -- deferring", phase, log_label, waited, MIN_FOLLOW_INTERVAL)
            return True
        return False

    def reconcile_network(self, phase, bits, router):
        """A lease for the address we already hold (a DORA, renew or rebind): when its
        subnet mask or router no longer match the VIP's network, correct the prefix
        and gateway without moving the address. Follow mode only.

        A change is confirmed before anything is touched: the first lease that shows
        it asks for an early renew, and only a second lease with the same mask and
        router applies it (seconds later, or at the next renew if the early one
        fails). A lease that disagrees replaces the
        candidate without another early renew, so a server that alternates its
        answers never confirms. The confirmed update is throttled like a follow and
        asked once: the follow_update restart brings a keeper that reads the
        corrected configuration, and the watchdog re-drives a request that never
        landed (a few times). A backup holds no lease, so it corrects its network
        when it is promoted (a VIP prefix that differs between the nodes does not
        disturb CARP)."""
        if not self.follow_enabled or not self.target:
            return
        if self._attempt.new_ip:
            # A follow (or this check) already asked follow_update, which carries the
            # same network args; the watchdog owns its retry. Overwriting the attempt
            # here would point that retry at the wrong old address.
            return
        what = f"{phase}: lease {self.target}"
        _, move_gw, _, move_bits, problem = self._net_change(self.target, bits, router)
        if not (move_gw or move_bits):
            # Nothing to change, or a refused change (_net_change then moves nothing):
            # either way no candidate stands (a refused lease disagrees with the one before).
            self._net_candidate = None
            if problem:
                self._net_args(what, self.target, bits, router)   # logs why
            return

        seen = (self.target, bits, router)
        if self._net_candidate != seen:
            if self._net_candidate is None:
                LOG.info("%s: lease %s has /%s via %s, unlike the configuration -- renewing "
                         "at once to confirm", phase, self.target, bits, router)
                self._request_renew()
            self._net_candidate = seen
            return

        # Confirmed. Throttled: keep the candidate, so the next lease applies it at once.
        if self._throttled(phase, f"network update for {self.target}"):
            return
        self._net_candidate = None
        self._attempt.net_args = self._net_args(what, self.target, bits, router)
        self._attempt.old_ip = self.target
        if self._request_follow(self.target):
            self._record_follow_time()

    def _request_follow(self, new_ip):
        """Ask configd to rewrite the CARP VIP (and this keeper's reference) from
        the target to new_ip -- or, for a network-only update from reconcile_network,
        to the same address with the gateway/prefix args -- then reconfigure.
        Fire-and-forget: the resulting service restart replaces this daemon with
        one bound to the new address.
        Returns True once the request was dispatched (or was already asked for),
        False if the dispatch failed -- launch failure or any other exception from
        the dispatch hook -- in which case the caller defers without advancing the
        target, so the next renewal re-drives (see on_changed_address)."""
        if new_ip == self._attempt.new_ip:
            return True   # already asked for this address
        try:
            self._dispatch_and_arm_retry(self.target, new_ip)

            # Only mark as handled once the request was actually dispatched, so a
            # dispatch that could not be launched is retried, not latched.
            self._attempt.new_ip = new_ip
            LOG.info("requested CARP VIP update %s -> %s", self.target, new_ip)
            return True
        except Exception as e:  # pylint: disable=broad-exception-caught
            self._request_fail_log.emit(LOG.error, "follow_update request failed: %s -- deferring to the next renewal",
                                        e, exc_info=is_bug(e))
            return False

    def _dispatch_and_arm_retry(self, old_ip, new_ip):
        """Dispatch the follow_update side effect (old -> new, plus any
        gateway/prefix args) through the injected hook and stamp the retry
        deadline. Separate from _request_follow so the watchdog can re-drive a
        stalled follow without tripping the new_ip equality guard."""
        # net_args: see _FollowAttempt and NO_CHANGE.
        self._dispatch_follow_update(old_ip, new_ip, self._attempt.net_args)
        self._attempt.last_dispatch_attempt_at = time.monotonic()  # a wall-clock step is no time passing

    def redrive_stalled_follow(self):
        """Re-drive a follow that never took effect. After a successful follow,
        follow_update restarts this daemon within a few seconds; if we are still
        alive well past FOLLOW_RETRY_DEADLINE, its apply failed or stalled, so
        re-dispatch it (idempotent: it reconverges whether the config already
        moved or not, and its rc.d stop <old-id> / start <new-id> eventually replaces us)."""
        att = self._attempt
        if not (self.follow_enabled and att.new_ip and att.old_ip):
            return
        if time.monotonic() - att.last_dispatch_attempt_at < FOLLOW_RETRY_DEADLINE:
            return
        if att.old_ip == att.new_ip:
            # A network-only update that keeps failing (e.g. the gateway is not in
            # the config) would otherwise be re-driven forever: give up after a few
            # tries, and let a later lease ask again.
            att.redrives += 1
            tail = " ".join(att.net_args)
            if att.redrives > NET_REDRIVE_LIMIT:
                LOG.error("network update for %s (%s) not applied after %d tries -- giving up "
                          "until the next lease; the system log may say why (carpvipdhcp, configd)", att.new_ip,
                          tail, NET_REDRIVE_LIMIT + 1)
                self._attempt = _FollowAttempt()
                return
            LOG.warning("network update for %s (%s) not applied within %ds -- re-driving",
                        att.new_ip, tail, FOLLOW_RETRY_DEADLINE)
        else:
            LOG.warning("follow %s -> %s not applied within %ds -- re-driving",
                        att.old_ip, att.new_ip, FOLLOW_RETRY_DEADLINE)

        try:
            self._dispatch_and_arm_retry(att.old_ip, att.new_ip)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # A launch that failed is a retry too: the next one waits out the deadline,
            # or a network update would spend its re-drives tick by tick.
            att.last_dispatch_attempt_at = time.monotonic()
            self._retry_fail_log.emit(LOG.error, "follow_update retry failed: %s", e, exc_info=is_bug(e))

    def observe_peer_ack(self, rx):
        """Record a peer-ACK observation (capture thread; a lone ref-assign);
        the main loop consumes it in process_peer_ack().

        The read-then-clear in process_peer_ack is not atomic against this store,
        so a peer ACK landing in that narrow window can be dropped. Accepted:
        the next peer ACK or our own renewal re-detects the change, and the 1s
        maintain tick keeps polling -- convergence is delayed, never lost."""
        self._observed_peer_ack = rx

    def process_peer_ack(self, is_backup=False):
        """Adopt an address change first seen in the PEER's DHCP ACK (same shared
        chaddr) without waiting for our own renewal timer. The capture thread only
        records the observation; the follow itself runs here on the main thread,
        through the same hardening/throttle as a first-party ACK. This collapses
        the follow window that would otherwise leave the two nodes advertising
        different VIP addresses long enough for the backup to promote (transient
        dual-master; see docs/single-ip-wan-carp.md section 3).

        A backup takes the ACK from any server, whether it has held the lease or not: the
        server it remembers from its own time as master can be gone. (The master refuses a
        new server's ACK to its RENEW and takes it at the REBIND some 10 s later; the backup
        is then the early one.) On a master another node's ACK is unexpected, so its server
        is checked."""
        rx = self._observed_peer_ack
        if rx is None:
            return
        self._observed_peer_ack = None

        # The same address is not acted on: a backup corrects its network from its own
        # lease when it is promoted (a sniffed ACK for the address we hold does not
        # change the prefix or gateway).
        if not self.follow_enabled or not rx.yiaddr or rx.yiaddr in (self._dhcp.binding.yiaddr, self.target):
            return
        LOG.info("observed peer DHCP ACK for %s (the VIP is %s) -- following early to converge",
                 rx.yiaddr, self.target)
        self.on_changed_address(rx.yiaddr, rx, Phase.PEER_ACK, release_on_enforce=False,
                                expected_server=rx.server_id if is_backup else None)
