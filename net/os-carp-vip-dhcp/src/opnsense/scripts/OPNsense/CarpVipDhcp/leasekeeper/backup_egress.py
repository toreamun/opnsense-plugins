"""Backup egress: while a node is the CARP backup (no WAN default), route its own
internet traffic to the master (docs/backup-egress.md).

BackupEgressReconciler owns the backup-egress route set, apart from the 0/0
decision in route.py, whose /sbin/route exec helpers it shares; the clean-up of
this set before a withdraw of 0/0 at a process boundary is
route.withdraw_unless_master(). Like the 0/0 reconciler it runs only on the
keeper's main loop thread (see route.py)."""
import ipaddress
import logging
from dataclasses import dataclass
from enum import StrEnum

from .constants import LOGGER_NAME, RECONCILE_HEARTBEAT_INTERVAL
from .ifprobe import iface_ipv4
from .route import _AF_INET, _NUMERIC, _ROUTE, DefaultRouteMode, RouteCommand, _log_at, _route
from .syscmd import run
from .util import _UNSET, _RateLimit

LOG = logging.getLogger(LOGGER_NAME)


class BackupEgressForm(StrEnum):
    """The route form the backup installs for its own egress (docs/backup-egress.md).
    split: 0.0.0.0/1 + 128.0.0.0/1 -- full internet, but not the default, so it never
    redistributes as a default nor collides with enforce (the recommended default, and
    the fail-safe fallback for an unrecognised value). prefixes: a curated list of
    specific destinations. (A plain 0.0.0.0/0 is deliberately not offered: it can only
    run under observe/enforce, and enforce owns 0/0, so it could never install.)"""
    SPLIT = "split"
    PREFIXES = "prefixes"

    @classmethod
    def coerce(cls, value):
        """The form for a config string, falling back to SPLIT (leak-safe) with a
        warning for any unrecognised value -- so a hand-edited config never
        crash-loops the supervised daemon."""
        try:
            return cls(value)
        except ValueError:
            LOG.warning("unknown backup-egress form %r -- treating as split", value)
            return cls.SPLIT


class _BackupState(StrEnum):
    """The backup-egress desired state for a tick: present (install the set via the
    gateway), absent (this node is master -- remove any managed route), or unresolved
    (the gateway could not be worked out -- leave the FIB alone). Recorded per tick so
    a change re-arms the heartbeat, like the 0/0 decision's _last_desired."""
    PRESENT = "present"
    ABSENT = "absent"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class BackupEgressConfig:
    """Config for the optional backup-egress feature: while a node is the CARP backup
    (no WAN default) route its own internet traffic to the master. Flows in from the
    model via argparse. Disabled by default; the reconciler is a no-op unless enabled.
    gateway: a stable next hop (a CARP VIP or a fallback-WAN gateway); when blank the
    peer is derived from `interface` (the other host of a point-to-point /30 or /31)."""
    enabled: bool = False
    form: BackupEgressForm = BackupEgressForm.SPLIT
    gateway: "str | None" = None
    interface: "str | None" = None
    prefixes: "tuple[str, ...]" = ()


@dataclass
class _WarnGates:
    """The backup reconciler's rising-edge one-shot warn flags, each re-armed when
    its condition clears so a node that sits as backup for a long time does not
    churn the log with a repeated warning."""
    unresolved: bool = False       # the backup gateway could not be resolved
    fib_unreadable: bool = False   # netstat could not read the routing table
    collision: bool = False        # a backup prefix is present via a foreign next hop


_NETSTAT = "/usr/bin/netstat"
_IFCONFIG = "/sbin/ifconfig"

# The /1-split: two half-internet routes that together cover 0.0.0.0/0 but are each
# more specific than it (so they win over any default) and are not the default (so
# redistribute kernel's exact-0/0 route-map never picks them up, and enforce, which
# only manages 0/0, ignores them). See docs/backup-egress.md.
_SPLIT_PREFIXES = ("0.0.0.0/1", "128.0.0.0/1")
_DEFAULT_NET = ipaddress.ip_network("0.0.0.0/0")

# Point-to-point prefix lengths a backup-egress peer can be derived from unambiguously.
_PTP_PREFIXLENS = (30, 31)


class BackupEgressReconciler:
    """Reconciles the optional backup-egress route set (docs/backup-egress.md):
    while a node is the CARP backup (no WAN default) it routes its own internet
    traffic to the master via a leak-safe /1-split (or configured prefixes), and
    removes that set while it is master (the inverse of the 0/0 the default-route
    reconciler manages). Level-triggered and idempotent, main-loop thread only.

    Ownership, not shape, decides what it touches: the /1-split is also the classic
    full-tunnel-VPN pair, so a foreign next hop is never overwritten or removed."""

    def __init__(self, mode: "str | DefaultRouteMode" = DefaultRouteMode.OFF, *,
                 backup_egress: "BackupEgressConfig | None" = None):
        # mode is coerced (as in DefaultRouteReconciler) so an unrecognised value is
        # inert OFF; the backup set only acts under observe/enforce.
        self._mode = DefaultRouteMode.coerce(mode)
        self._cfg = backup_egress or BackupEgressConfig()
        self._last_backup_desired = _UNSET
        self._backup_heartbeat = _RateLimit(RECONCILE_HEARTBEAT_INTERVAL)
        self._valid_prefixes = None            # cached validated prefixes (warn-once via the cache)
        self._backup_installed_gws = set()     # gateways our prefixes are confirmed at (ownership)
        self._warn = _WarnGates()              # rising-edge one-shot warn flags

    @property
    def enabled(self):
        """True when the backup-egress feature is active (mode observe/enforce AND the
        feature enabled). Lets the caller decide whether the unbound path must probe the
        real CARP role for backup egress (the 0/0 withdraw there uses a fictional role)."""
        return (self._mode in (DefaultRouteMode.OBSERVE, DefaultRouteMode.ENFORCE)
                and self._cfg.enabled)

    def withdraw_backup_egress(self):
        """Remove the backup-egress routes (the /1-split plus any configured prefixes) at a
        process boundary, so a stopped keeper leaves none that a later master would loop
        through. A no-op unless the feature is enabled: the /1-split (0.0.0.0/1 +
        128.0.0.0/1) is also the classic full-tunnel-VPN split, so a keeper that never
        managed backup egress must not delete a /1 it does not own -- routes are cleaned by
        ownership, not by matching a shape. observe logs, enforce deletes. Unlike the
        reconcile loop there is no next tick to retry, so an unconfirmable removal is
        surfaced loudly here rather than left to a silent re-check.

        Accepted limit: a /1 left by a crashed predecessor whose feature (or mode) is then
        disabled before restart is not cleaned, because it can no longer be told apart from
        an unrelated VPN /1. That narrow crash-then-disable case needs manual cleanup (or
        the deferred persisted-ownership follow-up); see docs/backup-egress.md."""
        if not self.enabled:
            return
        self._backup_remove(self._backup_removal_set(), changed=True, reason="keeper stopping")
        if self._mode == DefaultRouteMode.ENFORCE and self._fib_routes() is None:
            LOG.warning("backup egress: could not clean up at shutdown (routing table "
                        "unreadable) -- a leftover /1 would loop egress if this node is master")

    def reconcile_backup_egress(self, is_master):
        """Keep the backup-egress route set present while this node is the CARP
        backup and absent while it is master (the inverse of the 0/0 it manages).
        Call from the same tick as the default-route reconcile, after it. A no-op
        unless the feature is enabled and the mode is observe/enforce (off is inert).
        is_master None (an unreadable role) touches nothing, like the 0/0 side."""
        if not self.enabled or is_master is None:
            return
        if is_master:
            self._warn.unresolved = False   # re-arm so a returning backup re-warns once
            desired = (_BackupState.ABSENT, None)
        else:
            gateway = self._resolve_backup_gateway()
            desired = ((_BackupState.PRESENT, gateway) if gateway
                       else (_BackupState.UNRESOLVED, None))
        changed = desired != self._last_backup_desired
        self._last_backup_desired = desired
        state, gateway = desired
        if state is _BackupState.PRESENT:
            self._backup_install(self._backup_route_set(), gateway, changed)
        elif state is _BackupState.ABSENT:
            # Remove the UNION of every form's prefixes, not just the current one, so a
            # form change that orphaned an old set (e.g. split -> prefixes) is cleaned
            # up here too -- a leftover /1 on the master would loop all egress.
            self._backup_remove(self._backup_removal_set(), changed)

        # UNRESOLVED: the gateway could not be worked out (warned, rising-edge); leave
        # the FIB as-is rather than tearing down a possibly-good route.

    # ---- backup-egress route sets (cached: form/prefixes/mode are set-once) ----

    def _backup_route_set(self):
        """The prefixes to install for the configured form. SPLIT (and any unrecognised
        form) is the leak-safe /1-split; PREFIXES is the validated configured list."""
        if self._cfg.form == BackupEgressForm.PREFIXES:
            return self._backup_prefixes()
        return _SPLIT_PREFIXES

    def _backup_removal_set(self):
        """The /1-split plus the CURRENT configured prefixes -- the set removed on the
        master. This covers a form change (split <-> prefixes; the /1-split is always
        included) but NOT a prefixes-LIST change across an ungraceful exit: a prefix
        dropped from the config while a crashed predecessor still had it installed is not
        known here and would orphan (a black-hole for that one prefix, not egress-wide).
        A graceful restart removes the old set at shutdown; only crash-then-list-change
        leaves it. Persisting the managed set is deferred (see docs/backup-egress.md)."""
        return tuple(dict.fromkeys(_SPLIT_PREFIXES + self._backup_prefixes()))

    def _backup_prefixes(self):
        """The validated configured prefixes, cached so the drop warnings (invalid
        prefix, 0.0.0.0/0 under enforce, empty prefixes list) each fire once."""
        if self._valid_prefixes is None:
            valid = []
            for prefix in self._cfg.prefixes:
                try:
                    net = ipaddress.ip_network(prefix, strict=False)
                except ValueError:
                    LOG.warning("backup egress: ignoring invalid prefix %r", prefix)
                    continue
                if net.version != 4:   # the FIB ops are IPv4-only (netstat/route -inet)
                    LOG.warning("backup egress: ignoring non-IPv4 prefix %r (IPv4 only)", prefix)
                    continue
                if self._mode == DefaultRouteMode.ENFORCE and net == _DEFAULT_NET:
                    LOG.warning("backup egress: 0.0.0.0/0 is owned by enforce and cannot be "
                                "a backup-egress route -- ignoring it (use the /1-split)")
                    continue
                valid.append(prefix)
            if self._cfg.form == BackupEgressForm.PREFIXES and not valid:
                LOG.warning("backup egress: form is 'prefixes' but no valid prefixes are set")
            self._valid_prefixes = tuple(valid)
        return self._valid_prefixes

    # ---- gateway resolution ----

    def _resolve_backup_gateway(self):
        """The next hop for the backup-egress route: the configured stable gateway (a
        CARP VIP or a fallback-WAN gateway), or, when blank, the derived point-to-point
        peer of the configured interface. None (warned, rising-edge) when it cannot be
        worked out; a successful resolve re-arms the warning."""
        gateway = self._backup_gateway()
        self._warn.unresolved = gateway is None
        return gateway

    def _backup_gateway(self):
        cfg = self._cfg
        if cfg.gateway:
            own = self._gateway_is_own(cfg.gateway)   # True / False / None (could not check)
            if own is None:
                self._warn_unresolved("backup egress: could not verify gateway %s (route get "
                                      "failed) -- deferring rather than routing via a maybe-own "
                                      "address", cfg.gateway)
                return None
            if own:
                self._warn_unresolved("backup egress: gateway %s is this node's own address "
                                      "(config-sync trap) -- not routing via self", cfg.gateway)
                return None
            return cfg.gateway
        if not cfg.interface:
            self._warn_unresolved("backup egress: no gateway set and no interface to derive "
                                  "one from")
            return None
        return self._derive_peer(cfg.interface)

    def _warn_unresolved(self, fmt, *args):
        """Log a gateway-resolution failure at most once per unresolved episode: a node
        can sit as backup for a long time, so the message must not churn the log."""
        if not self._warn.unresolved:
            LOG.warning(fmt, *args)

    def _gateway_is_own(self, gateway):
        """Tri-state: True if `gateway` is this node's own address (FreeBSD routes a local
        address via lo0), False if it is not, None if the check could not run (route get
        failed). Catches the config-sync trap of an explicit peer unicast that is correct
        on the peer but equals this node's own IP. A CARP VIP this node is backup for is
        not active locally, so it resolves via the real interface, not lo0 -- the
        recommended VIP gateway is not caught. Never cached: a transient route-get failure
        must not permanently disable the guard, so the caller defers on None and re-checks."""
        res = run([_ROUTE, _NUMERIC, RouteCommand.GET, _AF_INET, gateway])
        if res is None or res.returncode != 0:
            return None   # could not determine -> caller defers rather than routing blind
        for line in res.stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("interface:"):
                return stripped.split(":", 1)[1].strip() == "lo0"
        return False

    def _derive_peer(self, iface):
        """The other host of a point-to-point (/30 or /31) subnet on `iface` = the
        peer/master. None (warned) on a non-point-to-point interface or an unreadable
        address, so we never guess a peer."""
        info = self._iface_ipv4(iface)
        if info is None:
            self._warn_unresolved("backup egress: cannot read an IPv4 address on %s", iface)
            return None
        own, prefixlen = info
        if prefixlen not in _PTP_PREFIXLENS:
            self._warn_unresolved("backup egress: %s is /%d, not a point-to-point /30 or /31 "
                                  "-- the peer is not unique, set an explicit gateway",
                                  iface, prefixlen)
            return None
        net = ipaddress.ip_network(f"{own}/{prefixlen}", strict=False)

        # The peer is the other host of the /30 or /31 (the one that is not us).
        return next((str(host) for host in net.hosts() if str(host) != own), None)

    def _iface_ipv4(self, iface):
        """(address, prefixlen) of the first IPv4 on `iface`, or None. Runs
        `ifconfig -f inet:cidr <iface> inet` so the address prints as A.B.C.D/NN
        (a direct prefix length) instead of the default hex netmask (0xffffff00),
        which ifprobe.iface_ipv4 then parses."""
        res = run([_IFCONFIG, "-f", "inet:cidr", iface, "inet"])
        if res is None or res.returncode != 0:
            return None
        return iface_ipv4(res.stdout)

    # ---- backup-egress FIB operations (idempotent, fail-safe on an unreadable table) ----

    def _backup_owned_gateways(self):
        """Gateway strings that mark a backup-egress route as managed by THIS feature: the
        configured explicit gateway (stable across role and restart) plus every gateway our
        prefixes are currently confirmed present at this session. A FIB entry for one of our
        prefixes is ours -- safe to change or remove -- only when its next hop is one of
        these; any other next hop is a foreign route (a full-tunnel VPN's /1, a static or
        connected route) we must never touch. Empty when nothing is known (e.g. a derived
        peer on a fresh master), which makes cleanup best-effort there rather than risk
        clobbering an unrelated route."""
        gateways = set(self._backup_installed_gws)
        if self._cfg.gateway:
            gateways.add(self._cfg.gateway)
        return gateways

    def _note_backup_collisions(self, prefixes, gateway):
        """Warn (rising-edge) that a backup-egress prefix already has a foreign next hop, so
        the operator sees it; re-arm the gate once a pass is collision-free. `gateway` is our
        intended next hop on install; None on the master-side removal, where an unattributable
        /1 might actually be our own stale leftover looping this node's egress."""
        if not prefixes:
            self._warn.collision = False
            return
        if not self._warn.collision:
            if gateway is None:
                LOG.warning("backup egress: %s present via a next hop this node does not own "
                            "-- leaving it untouched; if it is a stale backup-egress route this "
                            "node is now looping its own egress (clean it up, or set an explicit "
                            "backup-egress gateway so ownership survives a restart)",
                            " ".join(prefixes))
            else:
                LOG.warning("backup egress: %s already routed via another next hop (not %s) -- "
                            "leaving it untouched (not managed by this feature)",
                            " ".join(prefixes), gateway)
            self._warn.collision = True

    def _classify_backup_prefixes(self, route_set, gateway, have):
        """Split the desired prefixes against the current FIB `have` into (pending,
        collisions): pending are absent or present via a gateway we already own (ADD/CHANGE
        toward `gateway`); collisions are present via a foreign next hop we must never
        overwrite. A prefix already correct via `gateway` needs neither."""
        owned = self._backup_owned_gateways() | {gateway}
        pending, collisions = [], []
        for prefix in route_set:
            cur = have.get(self._net(prefix))
            if cur == gateway:
                continue                       # already ours and correct
            if cur is None or cur in owned:
                pending.append(prefix)         # absent -> ADD; our own stale gateway -> CHANGE
            else:
                collisions.append(prefix)      # foreign next hop -> never overwrite
        return pending, collisions

    def _prune_backup_ownership(self, state, route_set):
        """Keep only owned gateways still hosting one of our prefixes in `state`, so a route
        that was removed or migrated does not leave its old next hop retained as owned --
        which would let a later CHANGE overwrite an unrelated route that reappears via it."""
        self._backup_installed_gws = {
            gw for gw in self._backup_installed_gws
            if any(state.get(self._net(p)) == gw for p in route_set)
        }

    def _record_backup_ownership(self, gateway, state, route_set):
        """Fold in the just-resolved `gateway`, then prune to gateways still hosting one of
        our prefixes. Never speculative -- a failed change keeps the still-present old next
        hop owned (so promotion still removes it), while a succeeded change retires it."""
        self._backup_installed_gws.add(gateway)
        self._prune_backup_ownership(state, route_set)

    def _backup_install(self, route_set, gateway, changed):
        if not route_set:
            return
        if self._mode == DefaultRouteMode.OBSERVE:
            _log_at(changed, self._backup_heartbeat)(
                "[observe] would route backup egress via %s (%s)", gateway, " ".join(route_set))
            return
        have = self._fib_routes()
        if have is None:
            # netstat unreadable (already warned in _fib_routes); defer rather than
            # blind-add, which would miss a needed change / stale-gateway correction.
            return
        pending, collisions = self._classify_backup_prefixes(route_set, gateway, have)
        self._note_backup_collisions(collisions, gateway)
        state = have
        if pending:
            for prefix in pending:
                verb = RouteCommand.ADD if have.get(self._net(prefix)) is None else RouteCommand.CHANGE
                _route(verb, prefix, gateway)
            state = self._fib_routes()
            if state is None:
                return   # writes issued but cannot confirm (already warned); re-check next tick
        self._record_backup_ownership(gateway, state, route_set)
        if not pending:
            if not collisions:
                _log_at(changed, self._backup_heartbeat)(
                    "backup egress via %s (%s)", gateway, " ".join(route_set))
            return
        missing = [p for p in pending if state.get(self._net(p)) != gateway]
        if not missing:
            LOG.info("backup egress routed via %s (%s)", gateway, " ".join(pending))
        else:
            LOG.error("backup egress: failed to route %s via %s", " ".join(missing), gateway)

    def _backup_remove(self, removal_set, changed, reason="now master"):
        # `reason` distinguishes callers so the log does not assert a role change that
        # did not happen: the reconcile master path uses the default, the shutdown
        # boundary passes "keeper stopping".
        if self._mode == DefaultRouteMode.OBSERVE:
            _log_at(changed, self._backup_heartbeat)(
                "[observe] would remove backup egress (%s)", " ".join(removal_set))
            return
        have = self._fib_routes()
        if have is None:
            # Unreadable table: ownership cannot be verified, and the /1-split is also a
            # full-tunnel-VPN pair, so a blind delete could tear down an unrelated route.
            # Skip (already warned in _fib_routes); the next readable tick removes ours.
            return
        owned = self._backup_owned_gateways()
        present, collisions = [], []
        for prefix in removal_set:
            cur = have.get(self._net(prefix))
            if cur is None:
                continue                       # not in the table
            if cur in owned:
                present.append(prefix)         # our next hop -> safe to remove
            else:
                collisions.append(prefix)      # foreign next hop -> leave it
        self._note_backup_collisions(collisions, None)
        if not present:
            self._prune_backup_ownership(have, removal_set)   # nothing of ours here -> drop stale gws
            _log_at(changed, self._backup_heartbeat)("no backup egress (%s)", reason)
            return
        for prefix in present:
            _route(RouteCommand.DELETE, prefix)
        now = self._fib_routes()
        if now is None:
            return   # deletes issued but cannot confirm (already warned); re-check next tick
        self._prune_backup_ownership(now, removal_set)        # removed routes -> retire their gws
        still_present = [p for p in present if now.get(self._net(p)) in owned]
        if not still_present:
            LOG.info("removed backup egress -- %s", reason)
        else:
            LOG.error("backup egress: failed to remove %s -- this node would loop its egress",
                      " ".join(still_present))

    def _fib_routes(self):
        """{network: gateway} for the IPv4 FIB from one `netstat -rn` pass, or None when
        the table cannot be read -- callers must not mistake an unreadable table for 'no
        routes' and skip the master-side removal. A bare host address parses as /32;
        header and default rows that are not a network are skipped.

        Parses the plain-text table on purpose: the destination/gateway column layout of
        `netstat -rn` has been stable for decades, whereas netstat's libxo(3) JSON key
        names are explicitly NOT a stable API across FreeBSD releases -- so the text is
        the more robust substrate for this one parse, not the less."""
        res = run([_NETSTAT, "-rn", "-f", "inet"])
        if res is None or res.returncode != 0:
            if not self._warn.fib_unreadable:   # once per unreadable episode (re-armed below)
                # Neutral wording: on install this defers the write, but on the master
                # removal path the deletes ARE issued and only the confirm is deferred.
                LOG.warning("backup egress: cannot read the routing table (netstat) -- route "
                            "state cannot be confirmed until it is readable")
                self._warn.fib_unreadable = True
            return None
        self._warn.fib_unreadable = False
        routes = {}
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                net = ipaddress.ip_network(parts[0], strict=False)
            except ValueError:
                continue
            routes.setdefault(net, parts[1])
        return routes

    @staticmethod
    def _net(prefix):
        """Parse a (pre-validated) prefix string to a network, for FIB comparison."""
        return ipaddress.ip_network(prefix, strict=False)
