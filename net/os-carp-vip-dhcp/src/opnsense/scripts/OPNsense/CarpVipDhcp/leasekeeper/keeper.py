"""Keeper orchestration: owns the capture backend (feeding DHCP replies to
DhcpClient, ARP replies to ArpNudge and peer-ACK observations to FollowPolicy),
the heartbeat, the acquire pacing and the signal-driven operator actions, and
drives the CARP-role state machine (RoleWatcher) and the default-route ownership.
"""
import contextlib
import logging
import select
import socket
import time
from dataclasses import dataclass
from enum import Enum

from . import __version__
from .constants import (
    ACK,
    CAPTURE_RETRY_DELAY,
    CAPTURE_WARMUP,
    HEARTBEAT_REFRESH_INTERVAL,
    LEASE_PULSE_INTERVAL,
    LINK_KICK_DEBOUNCE,
    LINK_POLL_INTERVAL,
    LOGGER_NAME,
    LOOP_ERROR_BACKOFF,
    REDORA_BACKOFF_MAX,
    REDORA_BACKOFF_MIN,
    RFC2131_SAFE_REQUEST_BYTES,
    BootpOp,
    ExitCode,
    Phase,
)
from .dhcp.capture import Capture
from .dhcp.capture_bpf import BpfCapture
from .dhcp.codec import request_options_report
from .dhcp.dhcpclient import DhcpClient, DhcpHooks
from .dhcp.exchange import ClientOptions
from .dhcp.identity import fmt_client_id, identity_options
from .dhcp.wire import parse_reply
from .heartbeat import Heartbeat, heartbeat_line, mismatch_line, write_heartbeat
from .host.backup_egress import BackupEgressReconciler
from .host.carp import RoleWatcher, carp_master_from_text
from .host.ifparse import carrier_up
from .host.route import DefaultRouteMode, DefaultRouteReconciler, withdraw_unless_master
from .host.syscmd import configctl_follow_update, ifconfig
from .host.vmac import VmacEgress
from .policy import ArpNudge, FollowHooks, FollowPolicy, NetConfig
from .renewal import BoundLeasePass, RenewalHooks
from .signals import SignalFlags
from .util import UNSET, RateLimit, clock_at, jittered, plausible_host_ipv4


LOG = logging.getLogger(LOGGER_NAME)


class _UnboundWait(Enum):
    """What _acquire_step asks _maintain_step to wait for after an attempt that did not
    bind (None: no wait). A plain Enum: it never meets a string."""
    CARRIER_WAIT = "hold"  # no carrier: wait for the link, no backoff growth
    BACKOFF = "backoff"    # the acquire failed: jittered, doubling re-DORA backoff


# UNSET (shared, from util) marks "CARP-master value not supplied": the maintain
# loop probes the role once per tick and shares it, but None is a valid probe
# result, so the sentinel means "probe it now".


@dataclass(frozen=True)
class _Config:
    """The keeper's fixed identity/config, set once from the constructor and
    never mutated -- so a frozen dataclass."""
    iface: str
    chaddr: str
    eth_src: str
    heartbeat_path: "str | None"
    release_on_exit: bool
    vhid: "str | None"
    vlan_pcp: int


@dataclass
class _LinkState:
    """WAN-carrier state for the unbound link-return fast path (main-loop only).
    up: last carrier seen (None = not probed). ifconfig_failed: gate to log an
    ifconfig probe failure once per episode. last_kick_at: when the last
    link-return kick was (debounce, monotonic; None = never). returned: set by _wait_and_serve on a
    carrier return while unbound."""
    up: "bool | None" = None
    ifconfig_failed: bool = False
    last_kick_at: "float | None" = None
    returned: bool = False


class Keeper:  # pylint: disable=too-many-instance-attributes
    """Orchestration around the components: owns the capture backend (feeding
    DHCP replies to DhcpClient, ARP replies to ArpNudge and peer-ACK
    observations to FollowPolicy), the heartbeat, the acquire pacing (backoff +
    link-return fast path) and the signal-driven operator actions. The lease lives
    in DhcpClient; the changed-address decision and target address in FollowPolicy;
    the CARP-role state machine (last_known_master, the early-renew latch, the demote grace)
    in RoleWatcher."""

    # Composition root: where the parsed CLI/config surface becomes live
    # collaborators, so it names every tunable once. Folding the args into a
    # config object would only relocate that surface (_Config/DhcpHooks/
    # FollowHooks already group them downstream), so the count is inherent here.
    def __init__(self, iface, chaddr, request_ip=None,  # pylint: disable=too-many-arguments,too-many-locals
                 eth_src=None, *,
                 heartbeat_path=None, release_on_exit=False, vhid=None,
                 follow_enabled=False, vendor_class=None, client_id=None, hostname=None,
                 arp_nudge_interval=0, arp_listen_promisc=False, vlan_pcp=0,
                 send_opts=(), request_codes=(), config_error=None,
                 default_route_mode=DefaultRouteMode.OFF, backup_egress_config=None, vip_bits=None, wan_gateway=None,
                 shared_iface=False, min_lease_time=0, vmac_egress=None):
        # Fixed identity/config, immutable once set (see _Config).
        self._cfg = _Config(
            iface=iface,
            chaddr=chaddr.lower(),
            eth_src=(eth_src or chaddr).lower(),
            heartbeat_path=heartbeat_path,
            release_on_exit=release_on_exit,
            vhid=str(vhid) if vhid else None,
            vlan_pcp=vlan_pcp)

        # Capture backend component: owns the capture socket/thread and the
        # wire codec on both directions, and hands decoded neutral frames
        # back (DHCP replies and ARP replies, routed below). Promiscuous
        # capture is off by default; the rationale lives in lease_keeper.py's
        # module docstring (its security posture section).
        # It serves the frames sent to the CARP vMAC alone, on a NIC that drops those: the
        # ARP replies (to the nudge and to a renewal's question) and the ACK to a RENEW
        # sent to the server itself. So it holds with the nudge off too.
        self._capture: Capture = BpfCapture(
            iface, bool(arp_listen_promisc), self._on_dhcp_reply, self._on_arp_reply, vlan_pcp)

        # ARP nudge component: owns the pacing and reachability state; the
        # keeper supplies the lease binding per nudge (_maybe_arp_nudge) and the
        # CARP-role probe (via the _master_probe_hook shim).
        self._nudge = ArpNudge(self._capture, self._cfg.chaddr, arp_nudge_interval, self._master_probe_hook)

        # The only shared state a signal handler may write (invariant on the type).
        self._signals = SignalFlags()

        # CARP-role state machine: owns last_known_master, the early-renew latch and the
        # demote-on-lease-loss grace. The raw probe, the promotion side effects
        # (nudge + route resync) and the role-change hook (publish the heartbeat at
        # once) are injected late-bound, so a test can still stub
        # _probe_carp_master and the route/nudge collaborators need not exist yet.
        self._role = RoleWatcher(self._cfg.vhid,
                                 probe=self._master_probe_hook,
                                 on_promote=self._on_carp_promote,
                                 on_change=self._publish_heartbeat)

        # Main-loop-only state (set by the loop itself, never by a handler):
        self._pulse_log = RateLimit(LEASE_PULSE_INTERVAL)  # throttles the "lease healthy" INFO

        # DHCP client component: owns the lease state and the protocol sequences;
        # the keeper owns the capture (feeding it xid-matched replies) and the
        # policy hooks.
        id_opts = identity_options(vendor_class, client_id, hostname, self._cfg.chaddr)
        self._dhcp = DhcpClient(
            self._capture, self._cfg.chaddr, self._cfg.eth_src,
            ClientOptions(tuple(id_opts), tuple(send_opts), tuple(request_codes),
                          min_lease_time=min_lease_time),
            hooks=DhcpHooks(
                is_stopping=lambda: self._signals.stopping,
                is_backup=self._role.poll_is_backup,
                ensure_capture=self._ensure_capture,
                on_changed_address=self._on_changed_address))

        # A configuration error stops all DHCP (_config_error_step); logged here.
        problem, size = request_options_report(id_opts, send_opts, request_codes)
        self._config_error = config_error or problem

        # (got, want, acks_accepted) of a refused address, kept in the heartbeat (_publish_mismatch).
        self._mismatch = None

        if self._config_error is not None:
            LOG.error("configuration error: %s -- the keeper sends no DHCP until the keeper "
                      "settings are fixed", self._config_error)
        elif size > RFC2131_SAFE_REQUEST_BYTES:
            LOG.warning("the DHCP request is %d bytes, larger than the %d that RFC 2131 guarantees; "
                        "most servers accept it", size, RFC2131_SAFE_REQUEST_BYTES)

        # Lease policy component (follow, or enforce the reservation): owns the target address and the
        # follow bookkeeping; drives the client via adopt()/release()/forget_binding().
        self._follow_policy = FollowPolicy(
            request_ip, follow_enabled, self._dhcp,
            hooks=FollowHooks(on_refused_address=self._publish_mismatch,
                              dispatch_follow_update=self._dispatch_follow_update,
                              request_renew=self._role.request_renew),
            net=NetConfig(vip_bits, wan_gateway or None, shared_iface))

        # Default-route ownership component (opt-in via defaultRouteMode): owns
        # the IPv4 default route as a function of (CARP role, lease-held, lease
        # gateway) -- off/observe/enforce, where off and observe never touch the
        # FIB. Driven from the main loop only, on the CARP-role cadence
        # (_reconcile_routes). liveness_probe is left unset for now: the
        # split-brain install-gate is a deliberate follow-up that needs a
        # debounced carrier signal (a single transient ifconfig miss must not
        # flap the default); see docs/single-ip-wan-carp.md.
        # Coerce the mode once and hand the same value to both reconcilers so an
        # unrecognised mode string warns once, not twice.
        mode = DefaultRouteMode.coerce(default_route_mode)
        self._default_reconciler = DefaultRouteReconciler(mode)
        self._backup_reconciler = BackupEgressReconciler(mode, config=backup_egress_config)

        # Source-MAC rewrite while master (experimental; vmac.py), built by main(). Inert when off.
        self._vmac_egress = (vmac_egress if vmac_egress is not None
                             else VmacEgress(iface, self._cfg.chaddr, self._cfg.vhid))

        self._redora_backoff = REDORA_BACKOFF_MIN

        # Link-return fast path (only while UNBOUND): a carrier down->up edge
        # resets the backoff and re-DORAs at once, like dhclient's link-up ->
        # state_reboot. Its carrier state is grouped in _LinkState.
        self._link = _LinkState()

        # Wake pipe for the maintain-loop sleep: _wait_and_serve selects on
        # the read end, and _wake_loop() writes one byte to make it return at
        # once instead of waiting out the 1s tick. Woken from two places: the
        # capture thread on an observed peer ACK (so the follow fires in
        # milliseconds), and the operator signal handlers (SIGTERM/USR1/USR2) so
        # stop/nudge/carp-recheck act at once. A socketpair (not os.pipe) so
        # select() works on every platform, incl. the test host; os.write on the
        # fd is async-signal-safe, unlike threading.Event.set().
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)

    # ---- capture (resilient) ----
    def _ensure_capture(self):
        if not self._capture.is_alive():
            LOG.warning("DHCP-reply capture down on %s -- (re)starting", self._cfg.iface)
            if not self._capture.start():
                # The backend already logged why at ERROR; make the persistent
                # case explicit so the preceding "(re)starting" is not read as
                # success -- until the capture recovers, every exchange times out.
                LOG.error("DHCP-reply capture restart failed -- exchanges will "
                          "time out until it recovers")
            else:
                # Positive trace so a flap-and-recover is not silent (only failures
                # were logged before, so a recovery left no evidence).
                LOG.info("DHCP-reply capture restarted on %s", self._cfg.iface)
            time.sleep(1)

    def _on_arp_reply(self, frame):
        """An ARP reply from the capture: an answer to our nudge, or to the question for the next
        hop of a renewal under way. Each component does its own matching."""
        self._dhcp.next_hop_query.on_arp_reply(frame)
        self._nudge.on_arp_reply(frame, self._dhcp.binding.yiaddr, self._nudge_target())

    def _chaddr_matches(self, frame):
        """True if the reply's BOOTP client hardware address is our chaddr (the
        CARP virtual MAC). Used to accept the PEER's ACK on the shared chaddr:
        the peer node runs an identical keeper on the very same chaddr."""
        # The BOOTP chaddr field is 16 bytes; compare only the 6-byte MAC.
        return frame.chaddr[:6] == self._dhcp.exchange.chaddr_bytes

    def _on_dhcp_reply(self, frame):
        # Runs on the capture thread under the backend's handler guard
        # (deliver_guarded), so an unexpected failure here is logged and dropped there.
        if frame.op != BootpOp.REPLY:
            return

        # First-party path: a reply to OUR exchange under way, which has a random xid of its
        # own. Replies are matched on xid (and, for the peer path below, chaddr) only.
        # RFC 6842 section 3 has servers echo option 61 and clients discard a reply
        # whose client-id differs from their own; the keeper does not decode or
        # compare the echoed client-id (an xid mismatch already rejects a reply to
        # another exchange, and a server that alters the echo would otherwise
        # block the lease entirely).
        if frame.xid == self._dhcp.exchange.xid:
            self._dhcp.feed(parse_reply(frame))
            return

        # A reply to our MAC with another xid is not ours to use, but one that comes
        # during a renewal that fails is a clue: the failure lines count it.
        if self._dhcp.renewal_round.active and self._chaddr_matches(frame):
            self._dhcp.renewal_round.other_xid_replies += 1

        # Not our xid. In follow mode, still watch for the PEER's ACK: both HA
        # nodes run an identical keeper on the SAME chaddr (the CARP virtual
        # MAC), so the peer's ACK reveals a changed ISP address one exchange
        # sooner than our own renewal timer -- closing the window where the
        # two nodes hold different VIP prefixes long enough for CARP to
        # dual-master (see docs/single-ip-wan-carp.md, section 3). This is a
        # deliberately narrow relaxation of the xid trust gate: it requires
        # our chaddr and an ACK for a plausible, different address, and it
        # only RECORDS the observation (one atomic ref write) for the main
        # thread -- which routes it through the same follow hardening
        # (sane / same-class / expected-server / throttle) as a first-party
        # ACK and never acts on the capture thread.
        #
        # Compared with the VIP's address too: a node that has been backup since it
        # started holds no lease of its own, and is the one that must follow.
        vip = self._follow_policy.target
        if not self._follow_policy.follow_enabled or not vip or not self._chaddr_matches(frame):
            return
        rx = parse_reply(frame)

        # plausible_host_ipv4 here is only a cheap pre-filter to suppress a spurious
        # main-loop wake for an obviously-bogus peer ACK; it is NOT the
        # authoritative check. FollowPolicy re-validates plausibility (plus
        # class / expected-server / throttle) when it consumes the observation.
        # A temporary lease (a cable modem's own, see DhcpClient.is_temporary) is no
        # observation, as it is no answer to our own exchanges.
        if (rx.mtype == ACK and rx.yiaddr and rx.yiaddr not in (self._dhcp.binding.yiaddr, vip)
                and plausible_host_ipv4(rx.yiaddr) and not self._dhcp.is_temporary(rx)):
            self._follow_policy.observe_peer_ack(rx)
            self._wake_loop()   # wake the maintain-loop sleep now, don't wait for the tick

    # ---- heartbeat / status file ----

    def _publish_heartbeat(self):
        """Rewrite the heartbeat file from the current state (format: heartbeat.py).
        A refused address (enforce reservation) stays as the MISMATCH line until a later ACK is
        adopted or the node is a confirmed backup; see _publish_mismatch."""
        if self._mismatch is not None:
            got, want, acks = self._mismatch
            if self._dhcp.acks_accepted == acks and self._role.last_known_master is not False:
                write_heartbeat(self._cfg.heartbeat_path, mismatch_line(time.time(), got, want))
                return
            self._mismatch = None

        t1, t2, src = self._dhcp.binding.renewal_times()
        now = time.time()
        nudge = None
        if self._nudge.interval:
            nudge = (self._nudge.last_nudge_at, self._nudge.last_reply_at, self._nudge_target())
        write_heartbeat(self._cfg.heartbeat_path, heartbeat_line(Heartbeat(
            written_at=now, bound_ip=self._held_address(), lease=self._dhcp.binding.lease_time,
            t1=t1, t2=t2, src=src, master=self._role.last_known_master,
            demote_now=self._update_demote_due(time.monotonic()),
            nudge=nudge, vlan_pcp_error=self._capture.vlan_pcp_error,
            has_config_error=self._config_error is not None, vmac=self._vmac_egress.status())))

    def _update_demote_due(self, now):
        """The demote_now heartbeat token: bridges the current binding (a lease is held)
        to the RoleWatcher, which owns the master-and-lease-less grace. `now` is the
        monotonic clock: a step of the wall clock neither ends nor extends the grace."""
        return self._role.update_demote_due(now, self._dhcp.binding.yiaddr is not None)

    def _on_carp_promote(self):
        """Promotion side effects, injected into RoleWatcher: re-teach the gateway's ARP
        entry at once and have the next owned reconcile re-assert the default route (the
        interface flap that drove the promotion desyncs a redistributing router's kernel
        default -- see route.DefaultRouteReconciler)."""
        self._maybe_arp_nudge(force=True, master=True)
        self._default_reconciler.request_resync()

    def _held_address(self):
        """The lease address to report as held (heartbeat, log), or None on a confirmed
        CARP backup. A backup sends no DHCP and does not learn the master's renewals,
        so a binding kept from an earlier spell as master only ages: it stays as the
        takeover hint (routes, nudge and renew on promotion), never reported as held."""
        if self._role.last_known_master is False:
            return None
        return self._dhcp.binding.yiaddr

    def _publish_mismatch(self, got, want):
        """The server handed another address than the enforced reservation: the CARP
        hook and the status banner read MISMATCH from the heartbeat file, so it stays
        there through every later heartbeat until an ACK is adopted. When the reservation is enforced an
        adopted ACK is one for the requested address (another goes through here), so
        that ACK is the proof the server is right again; holding the requested address
        is not (a RENEW handed another address keeps the held lease). It also ends when
        the node is a confirmed backup: a backup sends no DHCP and could never replace
        it, so it would stay ineligible until the keeper restarts, and the demotion the
        mismatch asked for has happened."""
        self._mismatch = (got, want, self._dhcp.acks_accepted)
        write_heartbeat(self._cfg.heartbeat_path, mismatch_line(time.time(), got, want))

    def _on_changed_address(self, *args, **kwargs):
        """DhcpClient's changed-address hook -> the FollowPolicy decision. A
        shim because the client is constructed before the policy exists."""
        return self._follow_policy.on_changed_address(*args, **kwargs)

    def _dispatch_follow_update(self, old_ip, new_ip, net_args):
        """FollowPolicy's injected side-effect seam: dispatch the configd
        follow_update action (the CARP-VIP rewrite). The one place the follow
        path touches a system binary lives here in the orchestration layer, not
        in the decision module. Fire-and-forget: the resulting service restart
        replaces this daemon with one bound to the new address."""
        # net_args: [old_gw, new_gw, bits], "-" = unchanged part; empty = address only.
        # Fire-and-forget: this configctl triggers a service restart that replaces this
        # very daemon, so we must not wait on it. A launch failure is NOT swallowed -- it
        # raises, so FollowPolicy catches it, leaves the target unadvanced, and defers
        # the follow to the next renewal.
        configctl_follow_update(old_ip, new_ip, net_args)

    # ---- CARP role (master probe, transitions) ----

    def _read_ifconfig(self) -> "str | None":
        """Captured `ifconfig <iface>` text, or None if the probe failed. Shared by
        the CARP-role probe and the carrier check so the ifconfig invocation, decode
        and error policy live in exactly one place.

        A persistent probe failure silently degrades both callers (the CARP
        nudge fails closed, the transition poll skips), so warn once per failure
        episode -- otherwise a wrong --iface or a broken ifconfig looks identical
        to a healthy backup in the log."""
        out = ifconfig(self._cfg.iface)
        if out is None:
            if not self._link.ifconfig_failed:
                LOG.warning("ifconfig %s probe failed -- CARP role and carrier "
                            "state unknown until it recovers", self._cfg.iface)
                self._link.ifconfig_failed = True
            return None
        if self._link.ifconfig_failed:
            LOG.info("ifconfig %s probe recovered", self._cfg.iface)
            self._link.ifconfig_failed = False
        return out

    def _probe_carp_master(self) -> "bool | None":
        """Raw CARP-role probe for our vhid: True/False from ifconfig, None when
        the probe itself fails; no vhid configured -> True (nothing to gate on).
        Callers apply their own policy on a None probe -- the ARP nudge fails closed
        (no nudge unless a confirmed MASTER); the CARP-transition poll just skips.
        Uses the warn-once _read_ifconfig(), unlike the standalone probe_carp_master()."""
        return carp_master_from_text(self._read_ifconfig(), self._cfg.vhid)

    def _master_probe_hook(self) -> "bool | None":
        """The CARP-role probe as a callable hook, late-bound through the attribute so a
        test can stub _probe_carp_master. Shared by ArpNudge's probe_master hook and the
        RoleWatcher probe injection."""
        return self._probe_carp_master()

    def _iface_link_up(self) -> "bool | None":
        """Interface carrier from ifconfig: True on 'status: active', False on a
        present-but-inactive status (no carrier / no link), None when it cannot be
        read (probe failed, or the NIC reports no status line). Used by the
        unbound link-return fast path and the acquire carrier gate; a None
        result never disturbs the backoff and never holds an acquire. Parsing
        lives in ifparse.carrier_up; _read_ifconfig supplies the warn-once text."""
        return carrier_up(self._read_ifconfig())

    def _take_link_return(self):
        """While UNBOUND, detect a carrier down->up edge so the keeper re-DORAs at
        once instead of waiting out the backoff (mirrors dhclient link-up ->
        state_reboot). Returns True only on a *seen-down* -> up transition, debounced
        against a flapping link. An initial unknown->up is NOT a trigger (we were
        already up), so this never fires spuriously at startup."""
        up = self._iface_link_up()
        if up is None:
            return False
        prev = self._link.up
        self._link.up = up
        if up and prev is False:
            now = time.monotonic()
            last = self._link.last_kick_at
            if last is not None and now - last < LINK_KICK_DEBOUNCE:
                return False
            self._link.last_kick_at = now
            return True
        return False

    def _reconcile_routes(self, master=UNSET, *, reprobe_for_backup_egress=False):
        """Drive the IPv4 default route toward its CARP-role-owned desired state
        (install 0/0 via the lease gateway only while master AND holding a lease;
        withdraw it otherwise -- see leasekeeper/host/route.py). Level-triggered and
        idempotent, so it can ride every point that changes the inputs -- the
        per-tick role probe, the bound loop head (which also covers the first pass
        after a successful acquire), the unbound arm after an acquire that did not
        bind, and the SIGUSR2 CARP edge -- converging without having to catch every
        transition. The fail-stop withdraws at startup and on shutdown go through
        route.withdraw_unless_master instead. No-op unless a
        vhid is configured (no CARP role to key on) and the mode is
        observe/enforce. `master` reuses the tick's probe when the caller has it.

        Passes bound=yiaddr-is-set and gateway=binding.lease_router (the CURRENT
        lease's own opt-3 gateway, not the sticky binding.last_router hint), so a new
        lease that omits option 3 never installs a default via a stale gateway;
        reconcile() owns the contract for why bound must not be inferred from it."""
        if not self._cfg.vhid or not self._default_reconciler.enabled:
            return
        if master is UNSET:
            master = self._probe_carp_master()
        binding = self._dhcp.binding
        self._default_reconciler.reconcile(master, binding.yiaddr is not None, binding.lease_router)

        # Backup egress needs the REAL CARP role: the unbound path drives the 0/0
        # withdraw with a fictional master=False (role-independent for 0/0), which would
        # wrongly install a backup route on a master-without-lease. reprobe_for_backup_egress
        # re-probes there so that edge is decided on the true role.
        backup_master = self._probe_carp_master() if reprobe_for_backup_egress else master
        self._backup_reconciler.reconcile_backup_egress(backup_master)

    def _role_tick(self, master=UNSET):
        """One shared CARP-role probe driving both the role poll and the
        default-route reconcile, so a heartbeat tick, the SIGUSR2 edge and the
        REBIND loop never spawn two ifconfigs or let the poll and the reconcile
        drift apart. Returns the probed role for any further per-tick use (the ARP
        nudge). Pass an already-probed role to skip the ifconfig. When it probes the
        role itself it also reconciles the vMAC egress rewrite with that raw probe (a
        role passed in skips this: its gate already did). The default-route step runs
        either way and reconciles the backup egress routes too."""
        probed = master is UNSET
        if probed:
            master = self._probe_carp_master()
        self._role.poll(master)
        if probed:   # a role passed in is the gate's substitute; the gate reconciled the raw probe
            self._vmac_egress.reconcile(master)
        self._reconcile_routes(master)
        return master

    def _lease_facts(self):
        """The lease facts a renew might meaningfully change (captured before
        renewing, for the changed-vs-steady RENEW log): the opt-3 gateway, the opt-1 prefix,
        the server identifier and the server T1/T2. The lease length is deliberately excluded -- many servers jitter
        option 51 by a second or two each renew, which would force every renew to INFO."""
        binding = self._dhcp.binding
        return (binding.lease_router, binding.last_mask_bits, binding.server_id, binding.server_t1, binding.server_t2)

    def _lease_change_summary(self, prior_facts):
        """A short 'what changed' summary of the current binding against `prior_facts`, or
        '' when nothing an operator cares about moved (the routine steady renew).
        Keyed on the gateway and prefix (routing), the server and the server T1/T2, not the jittery
        lease length; see _lease_facts. The current lease length is still shown in
        the renew line itself, just not treated as a change."""
        old_gw, old_bits, old_server, old_t1, old_t2 = prior_facts
        binding = self._dhcp.binding
        parts = []
        if binding.lease_router != old_gw:
            parts.append(f"gw {old_gw or 'none'}->{binding.lease_router or 'none'}")
        if binding.last_mask_bits != old_bits:
            parts.append(f"mask /{old_bits or '?'}->/{binding.last_mask_bits or '?'}")
        if binding.server_id != old_server:
            parts.append(f"server {old_server or 'none'}->{binding.server_id or 'none'}")
        if (binding.server_t1, binding.server_t2) != (old_t1, old_t2):
            parts.append("renew timers changed")
        return ", ".join(parts)

    def _on_lease_extended(self, phase, prior_facts):
        """A RENEW, a REBIND or a DISCOVER while the lease was held (the Phase) landed a
        fresh lease: refresh the heartbeat
        and force an ARP nudge. A steady RENEW that changed nothing logs at DEBUG so
        a short lease does not fill the log between events; a RENEW that changed the
        gateway, prefix or renew timers -- and every REBIND or DORA (recovery from a failed renew is
        notable) -- logs at INFO stating what changed. The default route is
        reconciled by the loop-head reconcile on the next _maintain_step entry (a
        renewed lease can carry a new option-3 gateway), so it is not repeated here."""
        binding = self._dhcp.binding
        changes = self._lease_change_summary(prior_facts)
        if phase == Phase.RENEW and not changes:
            LOG.debug("DHCP RENEW ok %s (%s)", binding.yiaddr, self._lease_times_text())
        else:
            suffix = f" [{changes}]" if changes else ""
            LOG.info("DHCP %s ok %s (%s)%s", phase, binding.yiaddr, self._lease_times_text(), suffix)

        self._publish_heartbeat()
        self._maybe_arp_nudge(force=True)
        self._follow_policy.reconcile_network(phase, binding.ack_mask_bits, binding.ack_router)

    # ---- ARP nudge ----

    def _nudge_target(self):
        """The gateway whose ARP cache the nudge maintains: DHCP option 3 from
        the most recent ACK that carried one (possibly an earlier lease's), falling
        back to the leasing server's address."""
        return self._dhcp.binding.last_router or self._dhcp.binding.server_id

    def _maybe_arp_nudge(self, force=False, master=UNSET):
        """Hand the current lease binding (leased address, nudge target) to the
        ArpNudge component; it owns the pacing, the master gate and the send.
        `master` (when the maintain loop already probed the CARP role this tick)
        is passed through so the nudge does not spawn a second ifconfig; other
        callers omit it and the nudge probes on its own."""
        yiaddr, gateway = self._dhcp.binding.yiaddr, self._nudge_target()
        if master is UNSET:
            self._nudge.maybe_nudge(yiaddr, gateway, force=force)
        else:
            self._nudge.maybe_nudge(yiaddr, gateway, force=force, master=master)

    # ---- operator/signal API (signal handlers set a flag only -- see the
    # SignalFlags invariant for why that rule is load-bearing; the
    # loop wakes via the wake socket -- from the capture thread through
    # _wake_loop, and from signal delivery through signal.set_wakeup_fd(
    # wake_fileno) wired in main(), which is async-signal-safe C-level machinery) ----

    def wake_fileno(self):
        """The wake socket's write-end fd, for signal.set_wakeup_fd() so any
        delivered signal wakes the maintain-loop sleep at once."""
        return self._wake_w.fileno()

    def close(self):
        """Release the wake socketpair. The entry point calls this in its finally
        AFTER signal.set_wakeup_fd(-1), so the C-level signal writer can never
        target this fd once it is closed -- a signal in the shutdown window would
        otherwise write to a closed (or, astronomically, a reused) fd."""
        self._wake_r.close()
        self._wake_w.close()

    def _wake_loop(self):
        """Wake the maintain-loop sleep by sending one byte to the wake socket.
        Called from the capture thread (a normal thread) on a peer-ACK
        observation; socket.send works on every platform. The operator SIGNAL
        path does not call this (socket.send is not async-signal-safe) -- it
        relies on set_wakeup_fd instead. A full buffer just drops the byte, the
        loop still wakes on its 1s tick."""
        with contextlib.suppress(OSError):   # BlockingIOError (a full buffer) among them
            self._wake_w.send(b"\x00")

    def request_stop(self):
        """Ask the daemon to exit (SIGINT/SIGTERM). Flag only; set_wakeup_fd
        wakes the loop so it exits at once."""
        self._signals.request_stop()

    def request_nudge(self):
        """Request an immediate ARP nudge (SIGUSR1 / configd action). Flag only;
        no network I/O in signal context."""
        self._signals.request_nudge()

    def request_role_recheck(self):
        """Re-check the CARP role now (SIGUSR2 from the CARP syshook) instead of
        waiting for the next ~30s poll. Flag only."""
        self._signals.request_role_recheck()

    # ---- main loop / sleeps ----

    def _sleep_unless_stopped(self, secs):
        slept = 0
        while slept < secs and not self._signals.stopping:
            time.sleep(1)
            slept += 1
        return slept

    def _wait_and_serve(self, secs, poll_link=True):
        """Sleep up to secs (1s steps). Return False early on stop. Also services an
        operator-requested immediate nudge (SIGUSR1) and a CARP-transition re-check
        (SIGUSR2) so both act within a second instead of at the next heartbeat tick.
        poll_link=False skips the unbound carrier poll for the passive-backup hold,
        which cannot act on a link-return (it never acquires while backup).

        Counted in seconds on the monotonic clock, not in passes: a wake-up ends one
        pass early, and a flood of them (a neighbour on the WAN segment can send
        peer-ACK-shaped frames) must neither cut the sleep short nor, through the
        callers' loops, run their maintenance tick once per handful of wake-ups."""
        end = time.monotonic() + secs
        next_link_poll = time.monotonic()
        while time.monotonic() < end and not self._signals.stopping:
            if self._signals.take_role_recheck():
                # A CARP transition just fired (kernel -> devd -> rc.syshook.d/carp
                # -> SIGUSR2); re-check the role now so a backup->master keeper
                # nudges + renews immediately instead of at the next ~30s poll, and
                # re-own the default route on the same edge (a failover flips which
                # node installs 0/0). One shared CARP probe feeds both, as the tick does.
                self._role_tick()
                if self._role.renew_pending():
                    # That transition was a promotion (backup->master): return so
                    # _maintain_step re-runs and the transmit flow acquires/renews at
                    # once, rather than the newly-promoted node waiting out this sleep
                    # (a lease-less backup cannot route until it has a lease).
                    return not self._signals.stopping

            if self._signals.take_nudge():
                # Operator actions are rare and intentional -- always log them,
                # unlike the periodic nudges (whose freshness the status page
                # already shows without flooding the log every interval).
                LOG.info("manual ARP nudge requested (SIGUSR1)")
                self._maybe_arp_nudge(force=True)
                self._publish_heartbeat()  # publish the new nudge age right away for the status page

            # A pending peer-ACK observation follows now (rationale + the
            # dual-master window it closes: FollowPolicy.process_peer_ack).
            self._follow_policy.process_peer_ack(is_backup=self._role.last_known_master is False)

            # Link-return fast path: only while UNBOUND (and not the passive-backup
            # hold, which cannot act on it), poll carrier every few seconds; a
            # down->up edge means the WAN just came back, so stop waiting and let
            # _maintain_step re-DORA immediately (the bound path skips this).
            if poll_link and self._dhcp.binding.yiaddr is None and time.monotonic() >= next_link_poll:
                next_link_poll = time.monotonic() + LINK_POLL_INTERVAL
                if self._take_link_return():
                    self._link.returned = True
                    return not self._signals.stopping

            # Event-driven sleep: return at once when the wake socket is written
            # (a fresh observation or an operator signal), otherwise time out
            # after ~1s to run the periodic checks.
            ready, _, _ = select.select([self._wake_r], [], [], max(0.0, min(1.0, end - time.monotonic())))
            if ready:
                with contextlib.suppress(OSError):   # BlockingIOError: already drained
                    self._wake_r.recv(4096)   # drain the wake byte(s)
        return not self._signals.stopping

    def _maintenance_tick(self, master=UNSET, pulse=True):
        """One round of steady-state upkeep, shared by every wait that holds the
        keeper between DHCP transmits: the T1 wait and the REBIND loop of a held lease
        (renewal.py), the passive-backup hold and the config-error hold.
        Refresh the heartbeat, restart a capture that died (an interface removed and made
        again; the nudge and a backup listening for the master's ACK need it long before
        the next DHCP send), re-drive a stalled follow, poll the CARP role +
        reconcile the default route (via _role_tick), log the health pulse, and run
        the ARP nudge. Transmits NO DHCP -- the caller owns when (and whether) to
        renew. Pass an already-probed role to skip the ifconfig; pulse=False skips
        the "lease healthy" line (the REBIND loop's lease is not healthy). Returns
        the role, so a caller can stop transmitting on a demotion."""
        self._publish_heartbeat()
        self._ensure_capture()
        self._follow_policy.redrive_stalled_follow()  # re-drive a follow whose apply stalled

        # One CARP-role probe per tick, shared by the role poll, the route
        # reconcile (both via _role_tick) and the nudge below.
        master = self._role_tick(master)
        if pulse:
            self._maybe_log_pulse()  # ~1/h "lease healthy", after the role poll: silent on a backup
        self._maybe_arp_nudge(master=master)
        return master

    def _maybe_log_pulse(self):
        """A throttled (~1/h) 'lease healthy' INFO. A keeper holding a steady lease
        logs nothing at INFO between renews (routine renews are DEBUG), so this
        periodic line shows it is alive without per-tick spam. Silent on a backup,
        which holds no lease (_held_address)."""
        held = self._held_address()
        if not held:
            return
        ok, _ = self._pulse_log.take()
        if ok:
            LOG.info("lease healthy: %s on %s (lease %ss)", held, self._cfg.iface, self._dhcp.binding.lease_time)

    def run(self):
        """The daemon main loop: capture up, then maintain the lease until
        stopped. Never raises; returns the process exit code.

        The startup fail-stop withdraw (a crashed predecessor's stale default) runs
        in main() before the backend preflight, so it happens even when a backend/arg
        early-exit means run() is never reached; the shutdown withdraw below is the
        graceful counterpart. Both go through withdraw_unless_master (kept on a
        master, so a keeper restart does not flap 0/0)."""
        # Start the packet capture, retrying forever: a keeper must self-heal, not
        # die, if the interface is briefly unavailable at startup.
        while not self._signals.stopping and not self._capture.start():
            LOG.warning("capture start failed -- retrying in %ds", CAPTURE_RETRY_DELAY)
            self._sleep_unless_stopped(CAPTURE_RETRY_DELAY)

        # eth-src matters for L2 debugging but only when it differs from the chaddr.
        ethsrc = f", eth-src {self._cfg.eth_src}" if self._cfg.eth_src != self._cfg.chaddr else ""

        # The VLAN priority only when set (Disabled and 0 send none of their own), and
        # the Send Options by code and length only (a value may hold a credential).
        extras = ""
        if self._cfg.vlan_pcp:
            extras += f", VLAN priority {self._cfg.vlan_pcp}"
        if send_summary := self._dhcp.exchange.send_options_summary():
            extras += f", send options {send_summary}"

        # The client-id is the ISP-visible identity when the server keys on option 61,
        # so state it here instead of leaving it to a packet capture.
        LOG.info("lease-keeper %s up on %s (vhid %s, default-route %s): "
                 "CARP MAC %s%s, client-id %s%s, requesting %s",
                 __version__, self._cfg.iface, self._cfg.vhid or "none", self._default_reconciler.mode,
                 self._cfg.chaddr, ethsrc, fmt_client_id(self._dhcp.exchange.client_id), extras,
                 self._follow_policy.target or "any")
        self._role.seed_initial_role()
        time.sleep(CAPTURE_WARMUP)

        while not self._signals.stopping:
            # The keeper must NEVER die on a bad DHCP state: catch any unexpected
            # error, keep the heartbeat fresh so CARP does not falsely demote us,
            # and retry after a short backoff.
            try:
                self._maintain_step()
            except Exception:  # pylint: disable=broad-exception-caught
                LOG.exception("unexpected error in main loop -- recovering")
                try:
                    self._publish_heartbeat()
                except Exception:  # pylint: disable=broad-exception-caught
                    # write_heartbeat logs its own OSError: what reaches here is a bug in
                    # building the line, logged once per pass like the error above.
                    LOG.warning("heartbeat not rewritten after the error above", exc_info=True)
                self._sleep_unless_stopped(LOOP_ERROR_BACKOFF)

        # shutdown: relinquish an owned default unless we are the CARP master, so a
        # keeper restart on a master does not flap 0/0 (the rationale and the accepted
        # trade-off live in withdraw_unless_master).
        withdraw_unless_master(self._default_reconciler, self._backup_reconciler, self._probe_carp_master)
        self._vmac_egress.teardown_unless_master(self._probe_carp_master)
        if self._cfg.release_on_exit:
            self._dhcp.release()
        self._capture.stop()
        LOG.info("stopped (lease-keeper %s)", __version__)
        return ExitCode.OK

    def claim_once(self):
        """--once mode: claim, report, release -- a wiring test, not service
        mode. Lives on the keeper so it uses the components directly instead of
        the entry point reaching into private attributes. A configuration error
        (already logged) sends nothing."""
        if self._config_error is not None:
            return ExitCode.CONFIG_ERROR
        if not self._capture.start():
            return ExitCode.CAPTURE_UNAVAILABLE
        time.sleep(CAPTURE_WARMUP)
        ok = self._dhcp.dora(self._follow_policy.target)
        LOG.info("DHCP claim %s -> %s", self._cfg.chaddr, self._dhcp.binding.yiaddr if ok else "FAIL")
        if ok:
            self._dhcp.release()
        self._capture.stop()
        return ExitCode.OK if ok else ExitCode.NOT_BOUND

    def _passive_backup_step(self):
        """A CARP backup transmits nothing on the WAN: its own DHCP renewals would
        source the shared CARP virtual MAC, move it to this node's switch port and
        flap the master's return path. So it just holds whatever binding it has and
        does the same steady upkeep as a master waiting out T1 (heartbeat, capture, role
        poll, default route + backup egress, and follow convergence via the sleep's
        process_peer_ack), minus the renew. On promotion the sleep breaks and the
        _maintain_step gate reopens: a backup still keeping the binding from an
        earlier spell as master (the takeover hint, not reported as held; see
        _held_address) routes at once, a lease-less one after a single DORA.
        _maintain_step has already committed the backup role at its gate, so this
        tick's heartbeat reflects master=0/demote_now=0. A backup does not see the
        master renew the shared lease, so the age of the binding it keeps becomes
        unknown here (see Lease.forget_age)."""
        self._dhcp.binding.forget_age()
        self._maintenance_tick(master=False)
        self._wait_and_serve(HEARTBEAT_REFRESH_INTERVAL, poll_link=False)

    def _config_error_step(self, master):
        """A keeper with a configuration error sends no DHCP, on either node: it
        keeps only its upkeep (the heartbeat with the cfgerr token, the CARP role,
        the default route), so the banner shows the cause. It holds no lease, so a
        master withdraws its default as on any lost lease."""
        self._maintenance_tick(master=master)
        self._wait_and_serve(HEARTBEAT_REFRESH_INTERVAL, poll_link=False)

    def _maintain_step(self):
        """One iteration of the maintain loop. Returns to run() (which loops again)
        on every state transition; any exception it raises is caught by run() and
        retried, so a transient fault can never terminate the keeper."""
        # A CARP backup must not transmit DHCP (see _passive_backup_step). Skip the
        # transmit flow only when DEFINITELY the backup: a probe glitch (None) falls
        # back to the last known role, and a still-unknown role transmits (fail-safe,
        # so a real master never stops renewing). no-vhid probes True and transmits.
        # `probed` is the raw reading (None on a glitch); `role` substitutes the last
        # known role for it.
        probed = self._probe_carp_master()
        role = probed if probed is not None else self._role.last_known_master

        # Commit the role before dispatching, so a transition first seen at THIS gate
        # (a missed or coalesced SIGUSR2) is acted on now instead of being lost until
        # the node next binds. self._role.poll fires the promotion side effects (the
        # early-renew latch, the failover nudge, the route resync) and updates the role
        # so this step's heartbeat, demote_now and the transmit gate all key
        # off the true role (a demotion needs no side effect here: the early-renew latch
        # is role-gated inert, see RoleWatcher.renew_pending). A long _acquire_step never returns
        # to the loop head to do this, so an unbound promoted master would otherwise
        # keep publishing master=0 and could not fail-stop. Reuses the probed role (no
        # extra ifconfig); a None/unknown role is a no-op (the transmit fail-safe below).
        self._role.poll(role)
        self._vmac_egress.reconcile(probed)   # before a blocking acquire; the RAW probe (None stays unknown)

        if self._config_error is not None:
            self._config_error_step(role)
            return
        if role is False:
            self._passive_backup_step()
            return

        binding = self._dhcp.binding
        if not binding.yiaddr:
            # Unbound: (re)acquire FIRST, then withdraw only if that did not bind. A
            # keeper restart re-adopts its still-valid lease here (INIT-REBOOT, a few
            # ms), so a master keeps its inherited default -- no 0/0 flap -- instead of
            # tearing it down and reinstalling. Only when the acquire cannot bind (a
            # lost lease, or a dead WAN) do we withdraw, so a node that cannot
            # route stops advertising 0/0. Role-independent for the 0/0 (no ifconfig probe
            # for it; backup egress, when enabled, probes the real role -- see below).
            #
            # Before that (possibly long: a DORA can take half a minute) acquire, settle backup egress on
            # the REAL CARP role: a routed backup promoted to master while unbound must shed
            # its /1 before it blocks, or that /1 loops the new master's egress for the whole
            # acquire; a still-backup keeps its route. The 0/0 deliberately stays after the
            # acquire (the no-flap restart path above). A promotion that lands mid-acquire is
            # caught by the post-acquire reconcile on the next iteration.
            if self._backup_reconciler.enabled:
                # Reuse the role the top-of-step gate already probed (this arm only
                # runs for a master/unknown role; a backup never reaches it).
                self._backup_reconciler.reconcile_backup_egress(role)

            wait = self._acquire_step()
            if not binding.yiaddr:
                # master=False is the fictional role for the role-independent 0/0
                # withdraw; backup egress needs the true role (a master-without-lease
                # must not get a backup route), so probe when the feature is enabled.
                # Before the wait, not after it: a node that cannot route stops
                # advertising 0/0 as soon as the acquire fails, not a re-acquire backoff
                # later (10-45 s, with +/-25% jitter).
                self._reconcile_routes(
                    master=False, reprobe_for_backup_egress=self._backup_reconciler.enabled)

            self._apply_unbound_wait(wait)
            return

        # Bound: own the default by CARP role, here at the loop head (reusing the
        # role the top-of-step gate already probed). _maintain_step is re-entered
        # after every transition (a just-acquired lease, a renew that changed the
        # gateway, a NAK, an expiry), so this single reconcile tracks them all; only
        # the long blocking waits below (which do not return to the loop head) add
        # their own periodic reconcile.
        self._reconcile_routes(role)

        # Wait out T1 and RENEW; on failure keep asking until the lease expires (renewal.py).
        self._bound_lease_pass().run()

    def _bound_lease_pass(self):
        """A pass over the held lease (renewal.BoundLeasePass), its hooks bound to this
        keeper's methods now: a test that replaced one of them is seen by this pass."""
        return BoundLeasePass(self._dhcp, self._role, RenewalHooks(
            is_stopping=lambda: self._signals.stopping,
            wait_and_serve=self._wait_and_serve,
            maintenance_tick=self._maintenance_tick,
            role_tick=self._role_tick,
            lease_facts=self._lease_facts,
            on_lease_extended=self._on_lease_extended,
            may_change_address=lambda: self._follow_policy.follow_enabled))

    def _wait_for_link_return(self, secs):
        """Sleep up to secs while UNBOUND, watching for the WAN carrier to
        return. Returns True (and resets the re-DORA backoff) if the link-return
        fast path fired during the sleep, so the caller re-acquires at once
        instead of waiting out the backoff (matches native dhclient)."""
        self._link.returned = False
        self._wait_and_serve(secs)
        if self._link.returned:
            LOG.info("WAN link returned while unbound -- re-acquiring now")
            self._redora_backoff = REDORA_BACKOFF_MIN
            return True
        return False

    def _lease_times_text(self):
        """'lease=600s, renews ~12:05, expires ~12:10' for the lease just taken."""
        renews_in, _rebinds_in, expires_in = self._dhcp.binding.seconds_to_deadlines()
        return (f"lease={self._dhcp.binding.lease_time}s, renews ~{clock_at(renews_in)}, "
                f"expires ~{clock_at(expires_in)}")

    def _acquire_step(self) -> "_UnboundWait | None":
        """The unbound arm of the maintain loop: hold while there is no carrier,
        otherwise try one acquire. Returns the wait that should follow before the next
        attempt (an _UnboundWait or None); the caller runs it with
        _apply_unbound_wait after it has withdrawn the default of a node left unbound."""
        self._ensure_capture()  # a dead capture would silently fail every DORA
        self._publish_heartbeat()  # active but not holding yet -> publish bound=-

        # (The default-route withdraw for the unbound state is in _maintain_step,
        # after this attempt and before its wait.)

        # No point broadcasting DISCOVERs on a dead link (native dhclient
        # does not either): wait for the carrier instead of burning DORA
        # attempts. The unbound sleep polls the link and the link-return
        # fast path resumes within seconds of it coming back. Fail open:
        # only a confirmed "no carrier" (False) holds the acquire; an
        # unreadable probe (None) never blocks it.
        if self._iface_link_up() is False:
            if self._link.up is not False:   # log once per down-episode
                LOG.info("no carrier on %s -- waiting for the link before the DHCP acquire",
                         self._cfg.iface)
            self._link.up = False
            return _UnboundWait.CARRIER_WAIT

        binding = self._dhcp.binding
        if self._dhcp.acquire(self._follow_policy.target):
            self._link.up = True   # a completed DORA proves carrier
            LOG.info("DHCP BOUND %s (%s, server=%s, gw=%s, mask=%s)",
                     binding.yiaddr, self._lease_times_text(), binding.server_id, binding.lease_router or "?",
                     f"/{binding.last_mask_bits}" if binding.last_mask_bits else "none")
            self._publish_heartbeat()
            self._maybe_arp_nudge(force=True)

            # A fresh lease supersedes a pending "renew asap" (e.g. a promotion that landed while
            # unbound): clear it first; the network check may re-arm it to confirm a change.
            self._role.cancel_renew()
            self._follow_policy.reconcile_network(self._dhcp.acquired_by, binding.ack_mask_bits, binding.ack_router)
            self._redora_backoff = REDORA_BACKOFF_MIN

            # Owning the default is the loop-head reconcile on the next _maintain_step
            # entry (now bound): _acquire_step returns straight to run(), which
            # re-enters at once, so the install is immediate without a call here.
            return None

        # A stop, or a demotion seen before a send (logged by the client), ended the
        # exchange: no failure and no backoff. The next loop pass exits, or takes the
        # passive backup path.
        if self._signals.stopping or self._dhcp.ended_as_backup:
            return None
        LOG.warning("DHCP acquire (DISCOVER/REQUEST) failed: %s -- retrying in %ds",
                    self._dhcp.acquire_round.summary(), self._redora_backoff)
        return _UnboundWait.BACKOFF

    def _apply_unbound_wait(self, wait: "_UnboundWait | None") -> None:
        """The wait _acquire_step asked for: the carrier hold (REDORA_BACKOFF_MIN), or the jittered
        re-DORA backoff, doubled up to REDORA_BACKOFF_MAX unless the link-return fast path cut it
        short. Both end early when the carrier comes back."""
        if wait is _UnboundWait.CARRIER_WAIT:
            self._wait_for_link_return(REDORA_BACKOFF_MIN)
        elif wait is _UnboundWait.BACKOFF:
            carrier_returned = self._wait_for_link_return(jittered(self._redora_backoff))
            if not carrier_returned:
                self._redora_backoff = min(self._redora_backoff * 2, REDORA_BACKOFF_MAX)
