"""The signal-driven request flags (SignalFlags), in their own small module so the
async-signal-safe handshake between the signal handlers and the maintain loop lives
in one self-contained place. See the class for the protocol and its invariant.
"""
from dataclasses import dataclass


@dataclass
class SignalFlags:
    """The only shared state a signal handler may write, behind a tiny protocol
    that makes the safe usage the only usage.

    A signal handler (request_stop / request_nudge / request_role_recheck) runs
    on the MAIN thread, between bytecodes; the single safe thing it does is flip
    one of these booleans to True -- one bytecode, hence atomic w.r.t. signal
    delivery (never torn), and independent of the others. The maintain loop
    drains each edge flag with take_*() (check-and-clear in one place) and polls
    the terminal stop flag via `stopping`. The fields are private and reached
    only through these methods so the rule "a handler only ever sets True, the
    loop only ever clears" is structural, not a comment a later edit can quietly
    break: this is what makes the path correct WITHOUT a lock. Do NOT let a
    handler do more (no I/O, no mutation of the binding / lease / role), and do
    NOT set a flag from another thread -- either reintroduces re-entrancy and
    consistency bugs. Add a new signal-driven request as another private bool
    plus a request_*/take_* pair, never by doing work in the handler.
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
    # take_*() reads-then-clears and is NOT masked against signal delivery: a
    # signal landing between the read and the store can be erased by the store,
    # dropping that one edge. This needs no lock or signal masking because each
    # edge has a periodic fallback -- a dropped CARP re-check (SIGUSR2) is caught
    # by the next per-tick role poll, and the periodic ARP nudge keeps reachability
    # fresh regardless of a dropped manual nudge (SIGUSR1) -- so a lost edge costs
    # at most one poll interval of latency, never a missed state change.
    # The one stretch where that interval is longer than a tick is inside a
    # blocking DhcpClient.renew()/init_reboot() exchange, which services only the stop and
    # is_backup callbacks (no send after a demotion); the CARP edge itself is
    # reconciled when the call returns
    # (the renew/rebind-success arms and the REBIND loop all reconcile), so failover
    # convergence is delayed by at most one renew/rebind attempt there, not lost.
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
