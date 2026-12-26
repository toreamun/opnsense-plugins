"""Default-route ownership keyed on CARP role.

The keeper owns the IPv4 WAN default route (0.0.0.0/0) as a function of its CARP
role and whether it currently holds a DHCP lease: only the CARP-master node that
actually holds a lease keeps a default in the FIB; every other state has none. A
node with no default advertises none (via os-frr redistribute kernel), so the
failure mode is a withdrawn default, never a black-holed one. See
docs/single-ip-wan-carp.md.

DefaultRouteReconciler here owns the 0/0 decision; the optional backup-egress
route set has its own reconciler, BackupEgressReconciler in backup_egress.py
(docs/backup-egress.md). The two share only helpers defined here (the /sbin/route
exec helpers, pick_log and the mode enum); the one cross-cutting sequence -- clean
the backup set BEFORE withdrawing 0/0 at a process boundary -- lives in the
module-level withdraw_unless_master().

Concurrency: reconcile() must be called only from the keeper's main loop thread:
from Keeper._reconcile_routes (the per-tick poll, the bound loop head, the
unbound arm and the SIGUSR2 CARP edge) and from withdraw_unless_master (the
fail-stop non-master withdraw at startup and on shutdown). Signal handlers and the capture thread never
touch the FIB -- they only set flags / hand off observations, exactly as the
lease path does. So there is no in-process route race; the only shared mutable
state is the kernel FIB, and cross-process / cross-subsystem contention is
handled outside this module (a single managing keeper, and force_down so
OPNsense does not also manage the default). Every route operation is idempotent
and error-tolerant, so a redundant add/delete -- or a burst of coalesced signals
collapsed onto one boolean flag -- converges quietly rather than raising.
"""
import logging
from enum import StrEnum

from ..constants import DEFAULT_ROUTE_RESYNC_INTERVAL, LOGGER_NAME, RECONCILE_LOG_INTERVAL
from ..util import UNSET, RateLimit, plausible_host_ipv4
from .syscmd import route_command, route_get


LOG = logging.getLogger(LOGGER_NAME)


def _log_nothing(*_args, **_kwargs):
    """A log-callable that discards its call: what pick_log returns for a throttled
    steady-state repeat, so a suppressed heartbeat is a no-op with the same
    call shape as LOG.debug/LOG.info."""


class DefaultRouteMode(StrEnum):
    """Per-keeper default-route mode (the values the model's defaultRouteMode
    field carries). StrEnum (like constants.Phase) so a member both is its config
    string and compares by value -- the value flows in from the model verbatim.
    off: inert (default). observe: log what it would do, no FIB write. enforce:
    actually install/withdraw."""
    OFF = "off"
    OBSERVE = "observe"
    ENFORCE = "enforce"

    @classmethod
    def coerce(cls, value):
        """The mode for a config string, falling back to OFF (inert) with a warning
        for any unrecognised value -- so a hand-edited config never activates an
        unintended mode nor crash-loops the supervised daemon."""
        try:
            return cls(value)
        except ValueError:
            LOG.warning("unknown default-route mode %r -- treating as off", value)
            return cls.OFF


class RouteCommand(StrEnum):
    """The `/sbin/route` commands we issue (route(8) calls add/delete/get
    'commands'). StrEnum so a member drops straight into the argv list and logs
    as its bare value (a plain Enum would render 'RouteCommand.ADD' and need
    .value)."""
    ADD = "add"
    CHANGE = "change"
    DELETE = "delete"
    GET = "get"


# The IPv4 default. IPv6 is out of scope: no v6 BGP fw<->pve, so no v6 default
# leak to gate.
_DEFAULT_DEST = "default"

# UNSET (shared, from util) marks "no desired state recorded yet". The first
# reconcile then reads as a change, so the entry state (owning / no default /
# would-install / ...) is logged once at INFO -- the mode-entry heartbeat -- and
# every unchanged repeat after it drops to DEBUG, keeping steady state out of the
# default INFO view.

# Consecutive unreadable CARP-role probes tolerated while we still hold a
# default before we withdraw it. An unreadable probe (ifconfig failed) is
# fail-safe on the INSTALL side (do nothing) but must fail *closed* on the
# WITHDRAW side, or a former master with a flaky ifconfig keeps advertising a
# default it should have dropped. A genuine role loss reads as False within a
# tick; only a stuck probe reaches this ceiling.
UNREADABLE_ROLE_STRIKE_LIMIT = 3


# ---- /sbin/route helpers (stateless; wrap syscmd.route_command; shared by both reconcilers) ----

def run_route(command, dest, gateway=None):
    """Issue a `/sbin/route` command (best effort); return the CompletedProcess (or
    None if it could not be launched). The install/withdraw callers confirm the
    resulting FIB state and ignore this, so a non-zero exit -- an idempotent no-op or
    a real failure alike -- is only debug-logged and left for that confirm to judge,
    rather than guessed from route(8)'s wording here. The return is for a caller whose
    FIB read-back cannot distinguish success (see _resync_default), which checks the exit
    status instead."""
    res = route_command(command, dest, gateway)
    if res is not None and res.returncode != 0:
        LOG.debug("route %s %s exit %d: %s", command, dest, res.returncode,
                  (res.stderr or "").strip())
    return res


def pick_log(changed, steady_log):
    """Pick the log callable for a desired-state confirmation. A state change
    logs at INFO the first time the state is entered, and re-arms the throttle
    so the identical DEBUG repeat does not fire on the very next tick. An
    unchanged repeat logs at DEBUG at most once per RECONCILE_LOG_INTERVAL
    (proof the reconciler is alive and its decision); the ticks in between are
    dropped, so a steady node does not fill the log file with a per-tick
    line and churn the rotation. `steady_log` is the deciding reconciler's own
    throttle -- the 0/0 and backup-egress decisions pass separate ones so the two
    do not interfere."""
    if changed:
        steady_log.reset()
        return LOG.info
    ok, _ = steady_log.take()
    return LOG.debug if ok else _log_nothing


def withdraw_unless_master(default_reconciler, backup_reconciler, probe):
    """Drop an owned default UNLESS this node is the CARP master, cleaning the
    backup-egress set first. `probe` is a callable() -> bool|None returning the
    CARP-master role; it runs only once the mode would act, so off never spawns it.
    A confirmed master KEEPS its default (a keeper restart -- a config change or an
    upgrade -- must not tear it down and flap 0/0; the maintain loop re-adopts it).
    A backup or an unreadable role (False / None) withdraws, fail-closed, so a stale
    default is never left for FRR to keep advertising with nothing managing it.

    Run at the two process boundaries: main()'s startup fail-stop (on throwaway
    reconcilers, before the Keeper / capture backend exist and ahead of any
    arg/backend early-exit that would skip Keeper.run()) and Keeper.run()'s
    graceful shutdown. off is a no-op; observe logs a would-withdraw without
    touching the FIB; enforce actually withdraws. The caller gates on a CARP vhid.

    Ordering: the backup-egress set is cleaned BEFORE the 0/0 withdraw so a stopped
    keeper leaves no route a later master would loop through (withdraw_backup_egress
    no-ops when the feature is disabled and cleans only what it owns; see it for why).
    This is the one sequence that spans the two reconcilers, so it lives here rather
    than in either object.

    Trade-off: a GENUINE permanent stop (an operator disabling the plugin) on a
    node that is still CARP master keeps the default in the FIB with nothing
    managing it after -- the state this withdraw otherwise prevents. That window
    is narrow (the node is still master, so the default is at least
    static-correct) and telling it apart from a restart would need a fragile
    stop-vs-restart signal, so it is accepted."""
    if not default_reconciler.enabled:
        return    # off is fully inert: no FIB read/write, no probe.
    backup_reconciler.withdraw_backup_egress()

    if probe() is True:
        return
    default_reconciler.reconcile(master=False, bound=False, gateway=None)


class UnreadableRoleStrikes:
    """Fail-closed state for consecutive unreadable CARP-role probes while a lease is
    held (see DefaultRouteReconciler._on_unreadable_role). record_strike() counts one
    unreadable probe and returns whether the strike limit is now reached; take_warning() is the
    rising edge for the once-per-episode fail-closed warning. The two are separate on
    purpose: the caller calls take_warning() only once it actually withdraws (past its
    own FIB-read guard), so a tick that reaches the limit but cannot act yet does not
    consume the episode's one warning. reset() ends the episode when the role reads
    definite again. The caller owns the withdraw action; this owns only the decision.
    Single-thread use."""

    def __init__(self, limit):
        self._limit = limit
        self._strikes = 0
        self._warned = False

    def reset(self):
        """Role readable again: clear the strike count and re-arm the warn-once."""
        self._strikes = 0
        self._warned = False

    def record_strike(self):
        """Count one unreadable probe; return True once the strike limit is reached."""
        self._strikes += 1
        return self._strikes >= self._limit

    def take_warning(self):
        """True at most once per unreadable episode -- the rising edge for the
        fail-closed warning. Consumed only when the caller actually acts, so it stays
        tied to a real withdraw rather than to merely reaching the strike limit."""
        if self._warned:
            return False
        self._warned = True
        return True

    @property
    def strikes(self):
        """The current consecutive-unreadable count (for the warning message)."""
        return self._strikes


class _ResyncGate:
    """Decides when the reconciler re-asserts an already-correct default (see
    DefaultRouteReconciler._resync_default). request() marks an immediate re-assert (a CARP
    promotion); take_due() is True on a requested tick or once the periodic interval has
    elapsed. A request re-arms the periodic gate, so a promotion does not also open it
    for a back-to-back second re-assert. Armed (not open) at construction, so the first
    owned tick is a pure confirm. Single-thread use (the reconciler's main loop)."""

    def __init__(self, interval):
        self._requested = False
        self._periodic_gate = RateLimit(interval)
        self._periodic_gate.reset()  # arm: the first periodic re-assert waits a full interval

    def request(self):
        """Ask for one re-assert on the next owned tick (a CARP promotion)."""
        self._requested = True

    def take_due(self):
        """True when a re-assert should fire now. A pending request (consumed here)
        takes priority and re-arms the gate; otherwise the self-advancing gate fires
        at most once per interval."""
        if self._requested:
            self._requested = False
            self._periodic_gate.reset()
            return True
        ready, _ = self._periodic_gate.take()
        return ready


class DefaultRouteReconciler:
    """Reconciles the IPv4 default route against (CARP role, lease-held,
    gateway). Level-triggered and idempotent: reconcile() may be called as often
    as the loop likes (edge or poll) and converges to the desired state,
    emitting a route change only when the FIB actually differs -- with one
    deliberate exception, the requested/periodic re-assert (see _resync_default), which
    idempotently re-issues an already-correct default so a redistributing router
    re-learns one it dropped.

    All methods run on the keeper's main loop thread only; the class holds no
    lock because nothing else in the keeper mutates routes."""

    def __init__(self, mode: "str | DefaultRouteMode" = DefaultRouteMode.OFF, *,
                 unreadable_role_strike_limit=UNREADABLE_ROLE_STRIKE_LIMIT,
                 liveness_probe=None):
        # The keeper passes an already-coerced DefaultRouteMode; a plain string (a
        # test, a direct caller) is coerced here too, treating any unrecognised value
        # as inert OFF (never guess an active mode). Set-once: exposed read-only via `mode`.
        self._mode = DefaultRouteMode.coerce(mode)

        if unreadable_role_strike_limit < 1:
            raise ValueError("unreadable_role_strike_limit must be >= 1")

        # Fail-closed-on-unreadable-role decision (strikes + warn-once); see _on_unreadable_role.
        self._unreadable_role = UnreadableRoleStrikes(unreadable_role_strike_limit)

        # liveness_probe: optional callable() -> bool|None gating the INSTALL side
        # (the split-brain guard). None (no callable) or a None result means "no
        # opinion" and never blocks; only an explicit False blocks. It must be
        # debounced by the caller -- a single transient miss must not read False,
        # or a healthy master would flap its default. (The gate itself is an open
        # follow-up, docs/single-ip-wan-carp.md "Still open"; the keeper passes none.)
        self._liveness_probe = liveness_probe
        self._liveness_fail_log = RateLimit(RECONCILE_LOG_INTERVAL)

        # Last (want, gateway) we logged, so a steady desired state is confirmed
        # once at INFO then repeats at DEBUG (see pick_log / UNSET).
        self._last_desired = UNSET

        # Throttle for the unchanged steady-state DEBUG heartbeat, so a quiet
        # backup/master does not log its (identical) decision every tick and churn
        # the log rotation. A change re-arms it (see pick_log).
        self._steady_log = RateLimit(RECONCILE_LOG_INTERVAL)

        # Zebra-resync decision (see _resync_default / request_resync): a CARP promotion
        # drives an immediate re-assert, and a periodic gate bounds the residual case
        # (a flap that did not move the CARP role) to one interval.
        self._resync_gate = _ResyncGate(DEFAULT_ROUTE_RESYNC_INTERVAL)

    @property
    def mode(self):
        """The active mode, set once at construction (coerced/validated)."""
        return self._mode

    @property
    def enabled(self):
        """True in observe/enforce (off is inert); see DefaultRouteMode."""
        return self._mode in (DefaultRouteMode.OBSERVE, DefaultRouteMode.ENFORCE)

    def request_resync(self):
        """Ask the next reconcile that owns the default to re-assert it once (see
        _resync_default), even if the FIB already matches. The keeper calls this on a CARP
        promotion -- the moment a redistributing router is most likely to have
        dropped the kernel default, because the interface flap that drove the CARP
        transition is exactly what desyncs it. Safe in any mode: only an enforce
        reconcile that actually owns the default acts on it; off/observe never write,
        so the flag is inert there."""
        self._resync_gate.request()

    def reconcile(self, master, bound, gateway):
        """Drive the FIB default toward the desired state for the current
        (master, bound, gateway). Call from the main loop thread only.

        master: True / False, or None when the CARP probe itself failed.
        bound:     True iff a lease is currently held (binding.yiaddr set). This
                   is the lease-held signal; do NOT infer it from `gateway`,
                   which can linger non-None after a lease loss (forget_binding() keeps
                   the router fields).
        gateway:   the current lease's own gateway (binding.lease_router), used
                   as the route's gateway and only when bound.
        """
        if not self.enabled:
            return

        # A live binding plus a sane, non-zero unicast gateway is a usable lease
        # (the guard rejects a 0.0.0.0 / malformed option-3, and a stale gateway
        # lingering past a lease loss -- see the bound/gateway contract above).
        # Role-independent: without a usable lease there is nothing to be master OF,
        # so the default must go regardless of the CARP role.
        holds_lease = bound and plausible_host_ipv4(gateway)

        # Role unreadable AND a lease is held: we might still legitimately be
        # master, so tolerate a bounded number of unreadable probes (fail-safe on
        # install, fail-closed on withdraw) rather than flapping the default on a
        # transient ifconfig failure. Every other state -- role readable, or no
        # usable lease -- is decided normally below, so an unreadable role on an
        # unbound node withdraws at once instead of holding for the strike limit.
        if master is None and holds_lease:
            self._on_unreadable_role()
            return
        self._unreadable_role.reset()  # not in an unreadable-while-bound episode -> re-arm

        want_default = (master is True) and holds_lease

        blocked = want_default and self._liveness_blocks()
        if blocked:
            # Master with a lease but liveness is explicitly not confirmed
            # (possible split-brain / dead WAN with a stale lease): do not keep a
            # default we may be unable to honour. Fall through to the withdraw arm,
            # tagged so the log says why (not a plain CARP role loss).
            want_default = False

        fib_gateway = self._read_fib_default_gateway()

        # Confirm the desired state once per change at INFO, then quietly at DEBUG:
        # a steady master ("owning default via X") or backup ("no default held")
        # states its ownership at the default log view without per-tick spam, and
        # observe's would-install/would-withdraw stops repeating every tick.
        desired = (want_default, gateway if want_default else None)
        changed = desired != self._last_desired
        self._last_desired = desired

        if want_default:
            if fib_gateway == gateway:
                self._confirm_default_owned(changed, gateway)  # already correct -- no route change
                self._resync_default_when_due(gateway)
            else:
                self._install(changed, gateway, replacing=fib_gateway)
        else:
            reason = self._no_default_reason(blocked, master, holds_lease, bound)

            # A route-get failure (for any reason) also reads as None here, so we
            # skip the withdraw. Treating an unreadable table as "absent" is a
            # deliberate trade-off: an empty table -- the common quiet state on a
            # backup -- is the overwhelming case, route(8)'s empty-table wording
            # varies by platform/version, and warning on every empty read would be
            # noise. The genuine stuck case (a default present while route get
            # fails) is rare (get and delete share one routing socket) and
            # self-corrects: the reconcile re-reads every tick, and once the read
            # succeeds the withdraw runs and confirms the FIB. A bounded delay
            # beats a per-tick false alarm.
            if fib_gateway is None:
                self._confirm_no_default(changed, reason)  # already absent
            else:
                self._withdraw(changed, fib_gateway, reason)

    def _resync_default_when_due(self, gateway):
        """Already-correct FIB, but a redistributing router may have dropped the route
        from its own RIB on an interface flap: re-assert it (idempotently) when a resync
        is due, so 0/0 keeps being advertised. Default-route mode enforce only."""
        if self._mode != DefaultRouteMode.ENFORCE or not self._resync_gate.take_due():
            return

        if not self._resync_default(gateway):
            # The change did not run; keep the desync on the books so the next tick
            # retries rather than waiting out the periodic gate.
            self._resync_gate.request()

    @staticmethod
    def _no_default_reason(liveness_blocked, master, has_usable_lease, bound):
        """Why the desired state is 'no default' -- the informative half of the
        backup/no-lease/liveness heartbeat and of a withdraw."""
        if liveness_blocked:
            return "liveness not confirmed (possible split-brain / dead WAN)"
        if not has_usable_lease:
            # `bound` separates a genuinely absent lease from a held lease whose ACK
            # carried no usable option-3 gateway: both yield no default, but the log
            # must not tell an operator holding a lease that there is none.
            return "lease has no usable gateway" if bound else "no lease held"
        if master is not True:
            return "CARP backup"
        return "not owned"

    def _confirm_default_owned(self, changed, gateway):
        """Steady-state master heartbeat: the FIB default already matches the lease
        gateway, so there is nothing to install -- state ownership positively
        instead of returning silently."""
        if self._mode == DefaultRouteMode.OBSERVE:
            pick_log(changed, self._steady_log)("[observe] default already via %s -- would own", gateway)
        else:
            pick_log(changed, self._steady_log)("owning default via %s", gateway)

    def _confirm_no_default(self, changed, reason):
        """Steady-state no-default heartbeat: there is correctly no default to
        hold (backup / no lease / liveness-gated)."""
        if self._mode == DefaultRouteMode.OBSERVE:
            pick_log(changed, self._steady_log)("[observe] no default held (%s) -- as wanted", reason)
        else:
            pick_log(changed, self._steady_log)("no default held (%s)", reason)

    def _on_unreadable_role(self):
        """An unreadable (master is None) probe: do not install when unsure,
        but after a bounded number of consecutive unknown probes, withdraw any
        default we still hold so a former master stops advertising once its role
        can no longer be confirmed. The warning fires once per unreadable episode
        (re-armed when the role reads definite again), not every tick."""
        if not self._unreadable_role.record_strike():
            return
        have = self._read_fib_default_gateway()
        if have is None:
            return

        # take the warn-once ONLY now that we are actually withdrawing (past the
        # FIB-read guard), so a limit-hit tick that could not act does not swallow it.
        first_time = self._unreadable_role.take_warning()
        if first_time:
            LOG.warning("CARP role unreadable for %d checks -- failing closed on "
                        "the default", self._unreadable_role.strikes)
        self._withdraw(first_time, have, "CARP role unreadable")

    def _liveness_blocks(self):
        """True only when the liveness probe is present and returns an explicit
        False. A missing probe or a None result never blocks."""
        if self._liveness_probe is None:
            return False
        try:
            return self._liveness_probe() is False
        except Exception:  # pylint: disable=broad-exception-caught
            # A broken liveness probe must not block routing, nor break unseen.
            self._liveness_fail_log.emit(LOG.warning, "liveness probe failed -- not blocking the default route",
                                         exc_info=True)
            return False

    # ---- FIB operations (idempotent, error-tolerant, main-loop only) ----

    def _install(self, changed, gateway, replacing=None):
        if self._mode == DefaultRouteMode.OBSERVE:
            pick_log(changed, self._steady_log)("[observe] would install default via %s%s", gateway,
                                                "" if replacing is None else f" (replacing {replacing})")
            return

        # Replace atomically with `route change`, not delete-then-add. A bench
        # check on FreeBSD 14.3 confirmed both halves: `route change` to an on-link
        # gateway swaps in place (no momentary no-default gap for FRR
        # redistribute-kernel to flap on), and to an off-link gateway it fails
        # ("Invalid argument") and leaves the old default intact -- so a still-usable
        # default is never torn down for one we cannot install (e.g. a cross-subnet
        # lease whose new gateway is not on-link until the interface moves). A first
        # install (no prior default) uses `add`: `change` requires the route to
        # exist. Then CONFIRM the FIB reached the desired state -- reading the result
        # back is wording-independent, unlike parsing route(8)'s exit/stderr, and a
        # rejected change simply reads back as the old gateway (surfaced below).
        verb = RouteCommand.ADD if replacing is None else RouteCommand.CHANGE
        run_route(verb, _DEFAULT_DEST, gateway)

        have = self._read_fib_default_gateway()
        if have == gateway:
            LOG.info("installed default via %s%s", gateway,
                     "" if replacing is None else f" (was {replacing})")
        else:
            LOG.error("failed to install default via %s (the FIB default is now %s)",
                      gateway, have or "absent")

    def _withdraw(self, changed, current_gateway, reason):
        if self._mode == DefaultRouteMode.OBSERVE:
            pick_log(changed, self._steady_log)("[observe] would withdraw default (currently via %s) -- %s",
                                                current_gateway, reason)
            return
        run_route(RouteCommand.DELETE, _DEFAULT_DEST)

        # Confirm the FIB, not the exit code: a silently failed delete would leave
        # a backup advertising a black-hole default -- the one outcome this feature
        # exists to prevent -- so surface it at ERROR. The level-triggered
        # reconcile retries the withdraw next tick.
        if self._read_fib_default_gateway() is None:
            LOG.info("withdrew default (was via %s) -- %s", current_gateway, reason)
        else:
            LOG.error("failed to withdraw default (still via %s) -- this node keeps "
                      "advertising it", current_gateway)

    def _resync_default(self, gateway):
        """Re-issue the owned default via `route change` even though the FIB already
        matches, so a redistributing router (FRR/zebra) re-learns a kernel default it
        can silently drop: when the WAN interface flaps (link down/up) the kernel FIB
        keeps the default but zebra loses it from its RIB, so `redistribute kernel`
        stops advertising 0/0 while the route is still installed -- a black hole
        upstream even though the FIB is correct. A bench repro on FreeBSD 14.3
        confirmed both halves: an interface flap desyncs zebra from the FIB, and a
        `route change` to the same gateway re-syncs it (0/0 returns to BGP). `route
        change` is atomic (no no-default gap) and idempotent at the redistribution
        level (no 0/0 flap when already in sync), so it is safe on a CARP promotion
        and as a throttled steady-state net. Pure FreeBSD route op with no FRR call,
        so a node running no redistributing router is unaffected. Returns True iff the
        `route change` was issued (exit 0); the caller re-requests on False so a failed
        resync is retried on the next tick rather than lost until the periodic gate."""
        # Check the command's exit status, NOT a FIB read-back: _resync_default runs only
        # when the FIB default already equals `gateway`, so re-reading it confirms
        # nothing about whether the `route change` actually ran. A non-zero exit (a
        # stuck routing socket, or the route vanished so change hits "not in table")
        # means the RTM_CHANGE that re-syncs zebra was never issued -- surface it, or
        # the resync silently no-ops and the black hole persists.
        res = run_route(RouteCommand.CHANGE, _DEFAULT_DEST, gateway)
        if res is not None and res.returncode == 0:
            LOG.debug("re-asserted default via %s (route-plane resync)", gateway)
            return True
        detail = "could not run route" if res is None else f"exit {res.returncode}"
        LOG.error("default resync via %s failed (%s) -- retrying next tick; redistribution "
                  "may stay stale until it succeeds", gateway, detail)
        return False

    def _read_fib_default_gateway(self):
        """Current IPv4 default gateway, or None when there is no default. Any
        `route get` failure (an empty table exits non-zero) reads as 'no default'
        -- the common, quiet steady state on a backup -- rather than an error; a
        genuinely stuck route op is surfaced by the install/withdraw confirm, not
        by second-guessing this read."""
        fields = route_get(_DEFAULT_DEST)
        if fields is None:
            return None
        return fields.get("gateway") or None
