"""The pass over a held lease: wait until T1, RENEW, then keep asking until the lease
expires: with REBIND, and from T2 with DISCOVER by turns, as some lines answer only that.
Run by the keeper's maintain loop whenever it holds a lease and the node is
not a confirmed CARP backup; returns to it on the first transition (a renewed lease, a
NAK, a demotion, a stop, the lease expired).

The pass drives the DhcpClient and reads the RoleWatcher directly. Everything else it
needs from the keeper (the stop flag, the interruptible sleep, the maintenance tick, the
role tick and what happens around a renewed lease) comes in RenewalHooks, which the
keeper builds from its own methods for each pass: a test that replaced one of those on
the keeper is seen by the next pass.
"""
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import NamedTuple

from .constants import (
    HEARTBEAT_REFRESH_INTERVAL,
    LOGGER_NAME,
    REBIND_PROGRESS_LOG_INTERVAL,
    RETRY_PAUSE_MAX,
    RETRY_PAUSE_MIN,
    Phase,
)
from .dhcp.dhcpclient import DhcpClient
from .host.carp import RoleWatcher
from .util import clock_at, jittered


LOG = logging.getLogger(LOGGER_NAME)


@dataclass(frozen=True)
class RenewalHooks:
    """What the pass needs from the keeper. is_stopping() is read each time it is called:
    a signal can set the flag between any two steps of the pass."""
    is_stopping: Callable[[], bool]
    wait_and_serve: Callable[[float], bool]           # the interruptible sleep; False on a stop
    maintenance_tick: Callable[..., object]  # the maintenance tick (its result is not used here)
    role_tick: Callable[[], object]          # poll the CARP role and commit a change
    lease_facts: Callable[[], tuple]         # what a renew may change, before it
    on_lease_extended: Callable[[Phase, tuple], None]  # an exchange landed a lease
    may_change_address: Callable[[], bool]   # whether a lease of another address can be taken (follow mode)


class _RetryPlan(NamedTuple):
    """The moments that steer the retries after an unanswered RENEW (monotonic)."""
    discover_from: float   # from here on DISCOVER takes turns with REBIND
    give_up_at: float      # the lease is dropped


class _RetryPauses:
    """The pauses between unanswered rounds: RETRY_PAUSE_MIN, doubled for each round up to
    RETRY_PAUSE_MAX, so a server that is away is asked often at first and not hammered for
    hours. Jittered, as other clients of the same server lost it at the same time."""

    def __init__(self):
        self._next = RETRY_PAUSE_MIN

    def restart(self):
        """Begin at the shortest pause again."""
        self._next = RETRY_PAUSE_MIN

    def take(self, left):
        """The next pause, with `left` seconds to the moment it must not pass (T2, or the
        expiry). RFC 2131 4.4.5 waits half of what is left; never longer than that here,
        nor shorter than the shortest pause while there is time for it."""
        pause = max(RETRY_PAUSE_MIN, min(jittered(self._next), RETRY_PAUSE_MAX, left / 2))
        self._next = min(self._next * 2, RETRY_PAUSE_MAX)
        return min(pause, left)


class BoundLeasePass:  # pylint: disable=too-few-public-methods  # one entry point, run()
    """One pass over a held lease (see the module docstring). Built for each pass, so
    its state (whether the T1 wait was cut short by an early renew) starts fresh."""

    def __init__(self, dhcp: DhcpClient, role: RoleWatcher, hooks: RenewalHooks):
        self._dhcp = dhcp
        self._role = role
        self._hooks = hooks
        self._early_renew = False     # the T1 wait was cut short by an early renew

    def _wait_for_t1(self, secs):
        """Sleep up to secs while holding a lease, rewriting the heartbeat every
        HEARTBEAT_REFRESH_INTERVAL so a healthy keeper never looks stale (leases can be hours and
        the Status page and the banner only see heartbeat freshness). Returns False early
        on stop, and when the sleep took a lease of its own (a follow): `secs` was
        the old lease's T1, and the caller's next pass times the new one. The wait
        runs to a deadline taken once, so neither the time each tick takes nor a
        sleep that a wake-up cuts short moves it."""
        deadline = time.monotonic() + secs
        acks = self._dhcp.acks_accepted
        while time.monotonic() < deadline and not self._hooks.is_stopping():
            if self._role.take_renew():
                # Return as if T1 elapsed: the caller renews right away, which
                # re-teaches upstream DHCP-snooping state after a master change.
                self._early_renew = True
                return not self._hooks.is_stopping()

            if not self._hooks.wait_and_serve(min(HEARTBEAT_REFRESH_INTERVAL, deadline - time.monotonic())):
                return False
            if self._dhcp.acks_accepted != acks:
                return False

            self._hooks.maintenance_tick()
        return not self._hooks.is_stopping()

    def run(self):
        """Maintain a held lease: wait until T1 then RENEW; on failure keep asking until
        it expires, then re-acquire. Returns to _maintain_step (and its loop) on
        the first meaningful transition. A demotion to backup during either wait
        stops transmitting -- the next _maintain_step then handles the node
        passively."""
        binding = self._dhcp.binding

        # Maintain: wait until T1, then RENEW; bail early on stop. T1 and T2 are moments
        # on the lease clock (Lease.deadlines, counted from the REQUEST the lease
        # came from); with an unknown age (a backup spell, a binding set directly) they
        # count from now, as before.
        t1, t2, src = self._dhcp.binding.renewal_times()
        t1_in, t2_in, _expiry_in = self._dhcp.binding.seconds_to_deadlines()

        # DEBUG: the plan repeats every cycle for a stable lease (so does a steady "RENEW ok";
        # a change in gateway, prefix, server or server T1/T2, or a REBIND, logs at INFO).
        LOG.debug("DHCP lease %ds; renew at T1=%ds (~%s), rebind by T2=%ds (~%s) (timing source: %s)",
                  binding.lease_time, t1, clock_at(t1_in), t2, clock_at(t2_in), src)

        # A pending early renew (a promotion, a network-change check) is taken before the
        # wait: with T1 already past on the lease clock, the wait loop would not run. Not
        # on a stop: the latch stays, and the wait returns at once.
        self._early_renew = not self._hooks.is_stopping() and self._role.take_renew()
        if not self._early_renew and not self._wait_for_t1(max(0.0, t1_in)):
            return

        # Demoted during the wait: a renew now would move the shared vMAC; stay passive.
        if self._role.last_known_master is False:
            return
        try:
            self._renew_or_rebind()
        finally:
            # However the renewal ended (an ACK, a NAK, a demotion seen at any point, a
            # stop, the lease given up), its round is over: later replies are not its.
            self._dhcp.renewal_round.active = False

    def _renew_or_rebind(self):
        """RENEW, or REBIND at once when T2 has already passed, then the retry loop.
        The lease clock is read here, after the T1 wait: a lease adopted during the
        wait (a follow) has a clock of its own. A lease found past its expiry (a
        stalled loop) is dropped without a send: nothing more goes out for it."""
        t1, t2, _src = self._dhcp.binding.renewal_times()
        deadlines = self._dhcp.binding.deadlines()
        now = time.monotonic()
        if deadlines is not None and now >= deadlines.expiry_at:
            LOG.error("DHCP lease expired before its renewal began (the loop woke %ds after the "
                      "expiry) -- re-acquiring (back to %s)", now - deadlines.expiry_at, Phase.DORA)
            self._dhcp.forget_binding()
            return
        plan = self._retry_plan(deadlines, t2 - t1)   # before the RENEW: its time counts too
        prior = self._hooks.lease_facts()   # snapshot to report what a renew changed

        if deadlines is not None and now >= deadlines.t2_at:
            # Past T2 (a stalled loop), still valid until the expiry: REBIND at once.
            # RENEW first would spend an exchange the lease may not have left.
            self._dhcp.begin_renewal()
            LOG.warning("DHCP lease of %s is past T2 (the loop woke late) -- %s at once; it "
                        "expires ~%s", self._dhcp.binding.yiaddr, Phase.REBIND, clock_at(deadlines.expiry_at - now))
        else:
            if self._dhcp.renew():
                self._hooks.on_lease_extended(Phase.RENEW, prior)
                return
            if self._unanswered_exchange_ends_pass(Phase.RENEW):
                return
            LOG.warning("DHCP %s failed %s (%s) -- %s", Phase.RENEW,
                        "on the early renew" if self._early_renew else "at T1", self._dhcp.renewal_round.summary(),
                        self._describe(plan))

        self._ask_until_expiry(plan, prior, deadlines)

    def _ask_until_expiry(self, plan, prior_facts, deadlines):
        """REBIND, and from plan.discover_from DISCOVER by turns with it, until
        plan.give_up_at; then drop the lease and re-acquire. The lease is kept meanwhile.
        Returns early on a new lease (also one taken during a pause: a follow), a NAK to a
        REBIND, a demotion or a stop."""
        any_server = time.monotonic() >= plan.discover_from
        at_once = any_server and deadlines is not None   # woken past T2: no pause first
        discover_next = deadlines is None                # an unanswered REQUEST came just before
        pauses = _RetryPauses()
        progress_at = time.monotonic() + REBIND_PROGRESS_LOG_INTERVAL
        while (now := time.monotonic()) < plan.give_up_at:
            if not any_server and now >= plan.discover_from:
                any_server = discover_next = True   # the round that ended ran past T2
                pauses.restart()
            limit = plan.give_up_at if any_server else plan.discover_from
            pause = 0.0 if at_once else pauses.take(limit - now)
            at_once = False
            if not self._pause_with_upkeep(pause, plan.give_up_at, pauses):
                return
            if time.monotonic() >= plan.give_up_at:
                break

            if not any_server and time.monotonic() >= plan.discover_from:
                any_server = True      # T2: a new way to ask, so ask often again
                pauses.restart()
            phase = Phase.DORA if any_server and discover_next else Phase.REBIND
            discover_next = any_server and not discover_next
            if self._ask(phase, plan.give_up_at):
                self._hooks.on_lease_extended(phase, prior_facts)
                return
            if self._unanswered_exchange_ends_pass(phase):
                return
            progress_at = self._log_progress(progress_at, plan.give_up_at)

        if self._hooks.is_stopping():
            return   # a stop is not an expiry
        LOG.error("%s (%s since the renewal began) -- re-acquiring (back to %s)",
                  "DHCP lease expired" if deadlines is not None else
                  "DHCP lease given up at the end of its retry window, its expiry unknown",
                  self._dhcp.renewal_round.summary(), Phase.DORA)
        self._dhcp.forget_binding()

    def _ask(self, phase, give_up_at):
        """One exchange for the held lease: True once an ACK is taken."""
        if phase == Phase.DORA:
            return self._dhcp.rediscover(self._hooks.may_change_address(), give_up_at)
        return self._dhcp.renew(rebind=True)

    def _pause_with_upkeep(self, secs, give_up_at, pauses):
        """Wait `secs` between two rounds, in steps of at most HEARTBEAT_REFRESH_INTERVAL
        with the shared maintenance tick after each (minus the "lease healthy" pulse): a
        pause can last minutes, and the heartbeat and the ARP nudge are due in it. An early
        renew asked for meanwhile (a promotion) ends it. False when the pass is over: a
        stop, a demotion, or a lease taken during the sleep (a follow from the peer's ACK),
        whose clock the next pass runs."""
        end = time.monotonic() + secs
        acks = self._dhcp.acks_accepted
        while not self._hooks.is_stopping():
            left = end - time.monotonic()
            slept = left <= 0 or self._hooks.wait_and_serve(min(HEARTBEAT_REFRESH_INTERVAL, left))
            if not slept or self._dhcp.acks_accepted != acks:
                return False
            if time.monotonic() >= give_up_at:
                return True   # before the tick: no ARP nudge for a lease at its end

            self._hooks.maintenance_tick(pulse=False)
            if self._role.last_known_master is False:
                return False  # demoted (a failed probe keeps the last known role): stop transmitting
            if self._role.take_renew():
                pauses.restart()
                return True
            if time.monotonic() >= end:
                return True
        return False

    def _log_progress(self, progress_at, give_up_at):
        """While the renewal goes unanswered, an INFO log otherwise shows nothing between
        "failed at T1" and the line that drops the lease: once `progress_at` has passed, say
        what was sent and what came back. Returns when the next such line is due."""
        now = time.monotonic()
        if now < progress_at:
            return progress_at
        LOG.info("DHCP renewal of %s still unanswered (%s) -- the lease is kept until ~%s",
                 self._dhcp.binding.yiaddr, self._dhcp.renewal_round.summary(), clock_at(give_up_at - now))
        return now + REBIND_PROGRESS_LOG_INTERVAL

    def _retry_plan(self, deadlines, window_secs):
        """How long to keep asking when a RENEW goes unanswered. On the lease clock: until the
        expiry, with DISCOVER from T2 on. With an unknown age (a backup spell) the lease can
        have run out already and its T2 says nothing: for `window_secs` (T2 - T1) from now, or
        until the expiry the lease had before the spell when that is later, with DISCOVER from
        the start. A moment, never a sum of sleeps: each unanswered exchange takes time too."""
        if deadlines is not None:
            return _RetryPlan(discover_from=deadlines.t2_at, give_up_at=deadlines.expiry_at)
        now = time.monotonic()
        give_up_at = now + window_secs
        earliest_expiry_at = self._dhcp.binding.earliest_expiry_at

        if earliest_expiry_at is not None:
            give_up_at = max(give_up_at, earliest_expiry_at)
        return _RetryPlan(discover_from=now, give_up_at=give_up_at)

    @staticmethod
    def _describe(plan):
        """The plan as the end of the "RENEW failed" line."""
        now = time.monotonic()
        if now >= plan.give_up_at:
            return "no time left to retry"
        until = f"until ~{clock_at(plan.give_up_at - now)}"
        if now >= plan.discover_from:
            return f"trying {Phase.REBIND} and DISCOVER by turns {until}"
        return f"trying {Phase.REBIND}, from ~{clock_at(plan.discover_from - now)} DISCOVER too, {until}"

    def _unanswered_exchange_ends_pass(self, phase):
        """After an exchange without an ACK: True on a NAK to a RENEW or REBIND (the lease is
        revoked), a stop or a demotion. _role_tick commits the demotion, so a promotion right after it
        arms an early renew instead of a whole new T1 wait on this old lease."""
        if not self._dhcp.binding.yiaddr:   # renew() drew a NAK and forgot the binding
            self._log_lease_revoked(phase)
            return True
        self._hooks.role_tick()
        return self._hooks.is_stopping() or self._role.last_known_master is False

    def _log_lease_revoked(self, phase):
        """A RENEW or REBIND (the Phase) drew a DHCPNAK: renew() has already
        forgotten the binding (RFC 2131 4.4.5 -> INIT, not keep REBINDing a refused
        address), so the next _maintain_step entry takes the unbound path, which
        withdraws any default we owned unless a new acquire binds with a usable
        gateway; just log the revoke here."""
        LOG.warning("DHCP %s got NAK -- lease revoked, re-acquiring", phase)
