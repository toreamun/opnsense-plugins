"""The signal-driven request flags: the async-signal-safe handshake between the signal handlers and
the maintain loop. See SignalFlags for the protocol and its invariant.
"""
from dataclasses import dataclass


@dataclass
class SignalFlags:
    """The only shared state a signal handler may write.

    A signal handler runs on the MAIN thread, between bytecodes; the one safe thing it does is set
    one of these booleans to True (one bytecode, so never torn). The maintain loop drains each edge
    flag with take_*() and polls the stop flag via `stopping`. The fields are private, so the rule
    "a handler only ever sets True, the loop only ever clears" is structural: this is what makes
    the path correct WITHOUT a lock. Do NOT let a handler do more (no I/O, no mutation of the
    binding / lease / role), and do NOT set a flag from another thread: either reintroduces
    re-entrancy and consistency bugs. A new signal-driven request is another private bool plus a
    request_*/take_* pair, never work in the handler.
    """
    _stop: bool = False           # SIGINT / SIGTERM
    _nudge: bool = False          # SIGUSR1
    _role_recheck: bool = False   # SIGUSR2 (CARP transition, from rc.syshook.d/carp)

    # -- handler side: set True (idempotent, async-signal-safe: one bytecode) --
    def request_stop(self):
        """Ask the loop to exit (SIGINT/SIGTERM handler)."""
        self._stop = True

    def request_nudge(self):
        """Ask for an immediate ARP nudge (SIGUSR1 handler)."""
        self._nudge = True

    def request_role_recheck(self):
        """Ask for a CARP-role re-check (SIGUSR2 handler)."""
        self._role_recheck = True

    # -- main-loop side --
    # take_*() reads-then-clears and is NOT masked against signal delivery: a signal landing between
    # the read and the store can be erased by the store. No lock is needed because each edge has a
    # periodic fallback (the next per-tick role poll for SIGUSR2, the periodic ARP nudge for
    # SIGUSR1), so a lost edge costs at most one poll interval, never a missed state change. That
    # interval is longer than a tick only inside a blocking DhcpClient.renew()/init_reboot()
    # exchange, which services only the stop and is_backup callbacks (no send after a demotion);
    # the CARP edge is reconciled when the call returns, so failover convergence is delayed by at
    # most one renew/rebind attempt there, not lost.
    @property
    def stopping(self):
        """Terminal stop flag; polled (never cleared) by every loop/sleep guard."""
        return self._stop

    def take_nudge(self):
        """Whether an immediate ARP nudge was requested; clears it (loop only)."""
        pending, self._nudge = self._nudge, False
        return pending

    def take_role_recheck(self):
        """Whether a CARP-role re-check was requested; clears it (loop only)."""
        pending, self._role_recheck = self._role_recheck, False
        return pending
