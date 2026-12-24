"""The pass over a held lease: wait until T1, RENEW, REBIND until T2, then give the
lease up. Run by the keeper's maintain loop whenever it holds a lease and the node is
not a confirmed CARP backup; returns to it on the first transition (a renewed lease, a
NAK, a demotion, a stop, the lease given up).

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

from .constants import (
    HEARTBEAT_REFRESH_INTERVAL,
    LOGGER_NAME,
    REBIND_PROGRESS_LOG_INTERVAL,
    REBIND_RETRY_INTERVAL,
    Phase,
)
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
    on_lease_extended: Callable[[str, tuple], None]  # a RENEW or REBIND landed a lease


class BoundLeasePass:  # pylint: disable=too-few-public-methods  # one entry point, run()
    """One pass over a held lease (see the module docstring). Built for each pass, so
    its state (whether the T1 wait was cut short by an early renew) starts fresh."""

    def __init__(self, dhcp, role, hooks: RenewalHooks):
        self._dhcp = dhcp
        self._role = role
        self._hooks = hooks
        self._early_renew = False     # the T1 wait was cut short by an early renew

    def _wait_for_t1(self, secs):
        """Sleep up to secs while holding a lease, rewriting the heartbeat every
        HEARTBEAT_REFRESH_INTERVAL so a healthy keeper never looks stale (leases can be hours and
        the CARP demotion hook only sees heartbeat freshness). Returns False early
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
        """Maintain a held lease: wait until T1 then RENEW; on failure REBIND until
        T2, then expire and re-acquire. Returns to _maintain_step (and its loop) on
        the first meaningful transition. A demotion to backup during either wait
        stops transmitting -- the next _maintain_step then handles the node
        passively."""
        binding = self._dhcp.binding

        # Maintain: wait until T1, then RENEW; bail early on stop. T1 and T2 are moments
        # on the lease clock (DhcpClient.deadlines, counted from the REQUEST the lease
        # came from); with an unknown age (a backup spell, a binding set directly) they
        # count from now, as before.
        t1, t2, src = self._dhcp.renewal_times()
        t1_in, t2_in, _expiry_in = self._dhcp.seconds_to_deadlines()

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
        """RENEW, or REBIND at once when T2 has already passed, then the REBIND loop.
        The lease clock is read here, after the T1 wait: a lease adopted during the
        wait (a follow) has a clock of its own. A lease found past its expiry (a
        stalled loop) is dropped without a send: nothing more goes out for it."""
        t1, t2, _src = self._dhcp.renewal_times()
        deadlines = self._dhcp.deadlines()
        now = time.monotonic()
        if deadlines is not None and now >= deadlines[2]:
            LOG.error("DHCP lease expired before its renewal began (the loop woke %ds after the "
                      "expiry) -- re-acquiring (back to %s)", now - deadlines[2], Phase.DORA)
            self._dhcp.forget_binding()
            return
        rebind_deadline = self._rebind_deadline(deadlines, t2 - t1)
        prior = self._hooks.lease_facts()   # snapshot to report what a renew changed

        if deadlines is not None and now >= rebind_deadline:
            # Past T2 (a stalled loop), still valid until the expiry: REBIND at once.
            # (With an unknown age the window runs from now and cannot have passed.)
            # RENEW first would spend an exchange the lease may not have left.
            self._dhcp.begin_renewal()
            LOG.warning("DHCP lease of %s is past T2 (the loop woke late) -- one %s before it "
                        "expires (~%s)", self._dhcp.binding.yiaddr, Phase.REBIND, clock_at(deadlines[2] - now))
        else:
            if self._dhcp.renew():
                self._hooks.on_lease_extended(Phase.RENEW, prior)
                return
            if self._unanswered_exchange_ends_pass(Phase.RENEW):
                return
            LOG.warning("DHCP %s failed %s (%s) -- %s", Phase.RENEW,
                        "on the early renew" if self._early_renew else "at T1", self._dhcp.renewal_round.summary(),
                        self._rebind_plan(rebind_deadline, deadlines))

        self._rebind(rebind_deadline, prior, deadlines)

    def _rebind(self, rebind_deadline, prior_facts, deadlines):
        """REBIND until rebind_deadline, then expire and re-acquire. At least one REBIND
        is attempted while the lease is still valid, also when the window closed before the
        first one (a stalled loop). Returns early on an extended lease, a lease taken
        during its sleep (a follow), a NAK, a demotion or a stop."""
        rebinds = 0
        progress_at = time.monotonic() + REBIND_PROGRESS_LOG_INTERVAL
        acks = self._dhcp.acks_accepted
        while not self._hooks.is_stopping():
            remaining = rebind_deadline - time.monotonic()

            # Jittered: both nodes have identical lease timers and would otherwise
            # REBIND in lockstep. The deadline is re-checked after the sleep, so a
            # step that overshoots it sends no further REBIND.
            if remaining > 0 and not self._hooks.wait_and_serve(jittered(min(REBIND_RETRY_INTERVAL, remaining))):
                break
            if self._dhcp.acks_accepted != acks:
                # The sleep took a lease of its own (a follow from the peer's ACK): this
                # loop's deadlines are the old lease's. The next pass runs the new one.
                return
            if self._rebind_window_closed(rebind_deadline, rebinds, deadlines):
                break   # before the tick: no ARP nudge for a lease at its end

            # Still holding the lease, for hours on a long one: the same upkeep as
            # _wait_for_t1 through the one shared tick, minus the "lease healthy" pulse.
            self._hooks.maintenance_tick(pulse=False)
            if self._role.last_known_master is False:
                return   # demoted (a failed probe keeps the last known role): stop transmitting
            if self._rebind_window_closed(rebind_deadline, rebinds, deadlines):
                break
            rebinds += 1
            if self._dhcp.renew(rebind=True):
                self._hooks.on_lease_extended(Phase.REBIND, prior_facts)
                return
            if self._unanswered_exchange_ends_pass(Phase.REBIND):
                return
            progress_at = self._log_rebind_progress(progress_at, rebind_deadline)

        if self._hooks.is_stopping():
            return   # the lease is still valid: a stop is not an expiry
        LOG.error("%s (%s since the renewal began) -- re-acquiring (back to %s)",
                  self._give_up_reason(deadlines), self._dhcp.renewal_round.summary(), Phase.DORA)
        self._dhcp.forget_binding()

    @staticmethod
    def _give_up_reason(deadlines):
        """The head of the line that gives the lease up. The REBIND window usually closes
        at T2, with part of the lease left: "expired" only when it has, on its clock."""
        if deadlines is None:
            return "DHCP lease given up at the end of its REBIND window, its expiry unknown"
        left = deadlines[2] - time.monotonic()
        if left <= 0:
            return "DHCP lease expired"
        return f"DHCP lease given up at the end of its REBIND window, {int(left)}s before it expires"

    @staticmethod
    def _rebind_window_closed(rebind_deadline, rebind_attempts, deadlines):
        """Whether the REBIND loop is done: its deadline has passed, unless no REBIND has
        been attempted yet and the lease is still valid on its clock (one is owed)."""
        now = time.monotonic()
        if now < rebind_deadline:
            return False
        return not (rebind_attempts == 0 and deadlines is not None and now < deadlines[2])

    @staticmethod
    def _rebind_plan(rebind_deadline, deadlines):
        """The REBIND part of the "RENEW failed" line."""
        now = time.monotonic()
        if now < rebind_deadline:
            return f"trying {Phase.REBIND} until ~{clock_at(rebind_deadline - now)}"
        if deadlines is not None and now < deadlines[2]:
            return f"T2 has passed: one {Phase.REBIND} before the lease expires"
        return "no time left to rebind"

    def _log_rebind_progress(self, progress_at, rebind_deadline):
        """While REBIND goes unanswered, an INFO log otherwise shows nothing between
        "failed at T1" and the line that gives the lease up: once `progress_at` has passed, say what was sent
        and what came back. Returns when the next such line is due."""
        now = time.monotonic()
        if now < progress_at:
            return progress_at
        LOG.info("DHCP %s of %s still unanswered since the RENEW (%s) -- giving up at ~%s",
                 Phase.REBIND, self._dhcp.binding.yiaddr, self._dhcp.renewal_round.summary(),
                 clock_at(rebind_deadline - now))
        return now + REBIND_PROGRESS_LOG_INTERVAL

    def _rebind_deadline(self, deadlines, window_secs):
        """When REBIND stops and the lease is given up: the lease's T2 on its clock.
        After an early renew, or with an unknown age, it is `window_secs` (T2 - T1) of time
        from now, as before, but never past the expiry when that is known: nothing is
        sent for a lease that has run out. Never a sum of sleeps: each unanswered
        exchange takes time too, which stretched the window past expiry."""
        if deadlines and not self._early_renew:
            return deadlines[1]
        deadline = time.monotonic() + window_secs
        return deadline if deadlines is None else min(deadline, deadlines[2])

    def _unanswered_exchange_ends_pass(self, phase):
        """After a RENEW or REBIND without an ACK: True on a NAK (the lease is revoked), a
        stop or a demotion. _role_tick commits the demotion, so a promotion right after it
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
