"""The CARP-role state machine for one keeper (RoleWatcher): the master/backup role, the early-renew
latch and the demote-on-lease-loss grace clock. The probe, the promotion side effects and the
role-change hook are injected, so it has no capture / route / nudge dependencies. Also the
CARP-master decision helpers: carp_master_from_text on ifconfig text, and probe_carp_master, which
runs the ifconfig probe itself.
"""
import logging
import time
from collections.abc import Callable

from ..constants import CARP_VIP_MISSING_GRACE, DEMOTE_GRACE, LOGGER_NAME
from ..util import UNSET
from .ifparse import CarpRole, has_carp_vip, is_carp_master
from .syscmd import ifconfig


LOG = logging.getLogger(LOGGER_NAME)


class RoleWatcher:
    """Owns this keeper's CARP-role state: `last_known_master` (True/False, or None until the
    first definite probe), the early-renew latch (`renew_pending`/`take_renew`/
    `request_renew`/`cancel_renew`), and the unbound-as-master grace clock
    (`update_demote_due`). Transitions are driven by `poll()`."""

    def __init__(self, vhid, probe: "Callable[[], bool | None]",
                 on_promote: "Callable[[], None]", on_change: "Callable[[], None]"):
        self._vhid = vhid
        self._probe = probe            # the keeper's CARP-master probe (late-bound; None = probe failed)

        # Promotion side effects (force ARP nudge + request default-route resync). poll()
        # calls it BEFORE committing last_known_master, so a promotion whose side effects raise
        # is seen (and retried) on the next poll. on_change runs after either transition,
        # once the role is committed (the keeper publishes its heartbeat with it).
        self._on_promote = on_promote
        self._on_change = on_change

        # None until the first definite probe (a vhid keeper is unknown until then); a
        # no-vhid keeper has no CARP role to watch and is the permanent sole master.
        self.last_known_master: bool | None = None if vhid else True

        # Private, so a caller cannot bypass the role gate or shift the grace epoch by writing them.
        self._early_renew_armed = False
        self._unbound_master_since = None

    def poll(self, master=UNSET):
        """Watch for a backup->master transition (called on the heartbeat cadence).
        Becoming master arms an early lease renew and fires the promotion hook
        (immediate ARP nudge + route resync): the failover -- or the link flap that
        re-elected CARP -- may just have disturbed the upstream gateway's ARP entry and
        the access node's DHCP-snooping binding, so neither should wait out its normal
        timer. Either transition then fires on_change (the keeper publishes its heartbeat
        at once). `master` lets the maintain loop pass the role it already probed this tick."""
        if not self._vhid:
            return
        if master is UNSET:
            master = self._probe()
        if master is None:
            return
        prev = self.last_known_master
        if prev is None:
            # First definite role after an unknown initial probe (a transient ifconfig
            # failure at startup): announce it so the log does not stay stuck at
            # "unknown", but take no failover action -- this is the initial
            # determination, not a promotion or demotion.
            LOG.info("CARP role for vhid %s: %s", self._vhid, CarpRole.MASTER if master else CarpRole.BACKUP)
            self.last_known_master = bool(master)
            return
        if master and prev is False:
            LOG.info("became CARP master for vhid %s -- immediate ARP nudge and early lease renew",
                     self._vhid)
            self._early_renew_armed = True
            self._on_promote()
        elif not master and prev:
            # The symmetric event: without it, "why did the nudges stop?" needs ifconfig instead of
            # the log. A pending early-renew latch is left as-is: it is inert on a backup (see
            # renew_pending, a backup must not renew) and the next promotion re-arms it.
            LOG.info("lost CARP master for vhid %s -- ARP nudges pause on this node", self._vhid)

        self.last_known_master = bool(master)  # a definite role here: UNSET was probed, None returned above
        if self.last_known_master != prev:
            self._on_change()

    def poll_is_backup(self):
        """Poll now; True when this node is a confirmed backup. The DHCP exchange asks it
        before every send. It commits the role, so a probe that fails next cannot undo a
        demotion. It is not the keeper's _role_tick, which also reconciles the routes and
        the MAC rewrite: work for between the exchanges, not between two sends."""
        self.poll()
        return self.last_known_master is False

    def seed_initial_role(self):
        """Announce the CARP role once at startup and seed last_known_master, so the role is in
        the log immediately instead of only on the next transition (a keeper that starts
        master and stays master would otherwise never state it). Seed only a DEFINITE
        result: an unknown (a transient startup ifconfig failure) is left unseeded so
        poll() announces the first definite role rather than the log staying 'unknown'."""
        if not self._vhid:
            return
        master = self._probe()
        role = "unknown" if master is None else (CarpRole.MASTER if master else CarpRole.BACKUP)
        LOG.info("initial CARP role for vhid %s: %s", self._vhid, role)
        if master is not None:
            self.last_known_master = master

    def renew_pending(self):
        """Whether the early-renew latch is live: armed by a promotion AND this node is
        not a confirmed backup. Role-gating the read makes the latch inert on a backup
        with no by-hand clear, so a demotion that never consumed it cannot later fire a
        renew from the shared vMAC; an unknown role stays live (the transmit fail-safe)."""
        return self._early_renew_armed and self.last_known_master is not False

    def take_renew(self):
        """Consume the early-renew latch once: the hold loop renews immediately instead
        of waiting out T1. A no-op (and no clear) on a confirmed backup -- see
        renew_pending()."""
        if self.renew_pending():
            self._early_renew_armed = False
            return True
        return False

    def request_renew(self):
        """Arm the early renew (as a promotion does): the hold loop renews at once, e.g.
        to confirm a lease whose network differs from the configuration. Inert on a
        confirmed backup, like the promotion latch (see renew_pending())."""
        self._early_renew_armed = True

    def cancel_renew(self):
        """Drop a pending early renew: a fresh DORA supersedes it (the node just bound,
        so it need not also renew immediately)."""
        self._early_renew_armed = False

    def update_demote_due(self, now, bound):
        """Whether a demote=1 keeper should now be demoted: it is the CARP master but has
        been unable to hold the requested lease (`bound` is False) for longer than
        DEMOTE_GRACE. A just-promoted master's normal acquire DORA falls inside the grace,
        so it is not demoted mid-acquire; a passive backup (never master) and a healthy
        bound master never qualify. Level-based: the unbound-as-master epoch is set on the
        first master-and-lease-less tick and cleared the moment the node binds or leaves
        master (so a promote->demote flap resets the clock, and a probe glitch does not,
        since last_known_master keeps its last definite role). Published unconditionally -- the
        daemon does not know the demote flag (it lives only in keeperconf for the hook),
        so the hook's own demote=1 gate decides which keepers act on this token."""
        if self.last_known_master is True and not bound:
            if self._unbound_master_since is None:
                self._unbound_master_since = now
            return now - self._unbound_master_since > DEMOTE_GRACE
        self._unbound_master_since = None
        return False


class CarpVipWatch:   # pylint: disable=too-few-public-methods
    """Notices when the interface no longer has this keeper's CARP VIP. The role is then "not
    master", as on a healthy backup, so the keeper is silent and nothing else tells the two
    apart. It judges only; the role and what the keeper sends do not depend on it."""

    def __init__(self, iface, address, vhid):
        self._iface = iface
        self._address = address
        self._vhid = vhid
        self._absent_since = None
        self.missing = False

    def note(self, ifconfig_text):
        """Take in one ifconfig of the interface; None (it failed) says nothing of the VIP."""
        if not self._address or not self._vhid or ifconfig_text is None:
            return
        if has_carp_vip(ifconfig_text, self._address, self._vhid):
            if self.missing:
                LOG.info("the CARP VIP %s (vhid %s) is on %s again", self._address, self._vhid, self._iface)
            self.missing, self._absent_since = False, None
            return

        now = time.monotonic()
        if self._absent_since is None:
            self._absent_since = now
        if not self.missing and now - self._absent_since >= CARP_VIP_MISSING_GRACE:
            self.missing = True
            LOG.warning("the CARP VIP %s (vhid %s) is not on %s -- this node cannot take over. Is CARP turned off "
                        "on it? If the vhid was changed, press Apply on the plugin's Settings page; otherwise press "
                        "Apply under Interfaces: Virtual IPs", self._address, self._vhid, self._iface)


def carp_master_from_text(ifconfig_text, vhid):
    """CARP-master decision from ifconfig text: True/False for the vhid, None when the text is
    missing (probe failed), True when no vhid (a keeper with no vhid has nothing to gate on)."""
    if not vhid:
        return True
    return is_carp_master(ifconfig_text, vhid)


def probe_carp_master(iface, vhid):
    """CARP-master role for `vhid` on `iface` (True/False, None on probe failure). Needs no Keeper,
    so the daemon entry point can gate its startup default withdraw on the role before one exists."""
    return carp_master_from_text(ifconfig(iface), vhid)
