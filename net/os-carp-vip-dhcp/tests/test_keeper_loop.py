"""The keeper's maintain loop around the lease: the role gate, acquire and its backoff,
carrier and link return, the passive backup, the default-route and vmac wiring,
signals in the sleep and shutdown."""
# pylint: disable=protected-access, missing-function-docstring
import itertools
import sys
import types

import pytest
from conftest import CHADDR, CHADDR_STR, no_jitter
from fakes import GW as RGW
from fakes import FakeRoute
from keeper_helpers import (
    _dhcp_frame,
    _fake_clock,
    _follow_keeper,
    _ifc,
    _keeper,
    _nudge_keeper,
    _RecordingReconciler,
    _RecordingVmac,
    _reply,
    no_pauses,
)


def test_redora_max_bounded(lk):
    # the re-DORA backoff cap stays bounded so worst-case re-acquire lag is small.
    assert lk.REDORA_BACKOFF_MIN <= lk.REDORA_BACKOFF_MAX <= 60


def _link_keeper(lk):
    return _keeper(lk)


def test_iface_link_up_parsing(lk, monkeypatch):
    k = _link_keeper(lk)
    _ifc(monkeypatch, lk, "igc1: flags=...\n\tstatus: active\n")
    assert k._iface_link_up() is True
    _ifc(monkeypatch, lk, "igc1: flags=...\n\tstatus: no carrier\n")
    assert k._iface_link_up() is False
    _ifc(monkeypatch, lk, "igc1: flags=...\n\t(no status line)\n")
    assert k._iface_link_up() is None

    def boom(*a, **kw):
        raise OSError("iface gone")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    assert k._iface_link_up() is None


def test_take_link_return_edge(lk):
    k = _link_keeper(lk)
    seq = []
    k._iface_link_up = lambda: seq.pop(0)

    # initial unknown -> up is NOT a trigger (we were already up)
    seq[:] = [True]
    assert k._take_link_return() is False
    assert k._link.up is True

    # up -> up: no trigger
    seq[:] = [True]
    assert k._take_link_return() is False

    # up -> down: recorded, no trigger
    seq[:] = [False]
    assert k._take_link_return() is False
    assert k._link.up is False

    # down -> up: TRIGGER
    seq[:] = [True]
    assert k._take_link_return() is True

    # unreadable carrier never disturbs state
    k._iface_link_up = lambda: None
    assert k._take_link_return() is False


def _gate_keeper(lk, carrier):
    """Unbound keeper with a stubbed carrier probe and recorded acquire calls."""
    k = _keeper(lk)
    k._ensure_capture = lambda: None
    k.acquired = []
    k._dhcp.acquire = lambda rip: (k.acquired.append(rip), False)[1]
    k._iface_link_up = lambda: carrier
    k._probe_carp_master = lambda: True      # no vhid: master, without a real ifconfig
    k._wait_and_serve = lambda secs: True
    return k


def test_maintain_holds_acquire_without_carrier(lk, caplog):
    k = _gate_keeper(lk, carrier=False)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
        k._maintain_step()
    assert k.acquired == []                  # no DISCOVER burned on a dead link
    assert k._link.up is False

    # one INFO per down-episode, not per loop pass
    waits = [r for r in caplog.records if "no carrier" in r.getMessage()]
    assert len(waits) == 1


def test_maintain_acquire_fails_open_on_unreadable_carrier(lk):
    k = _gate_keeper(lk, carrier=None)
    k._maintain_step()
    assert k.acquired == ["100.64.4.7"]      # None never blocks the acquire


def test_maintain_acquires_with_carrier(lk):
    k = _gate_keeper(lk, carrier=True)
    k._maintain_step()
    assert k.acquired == ["100.64.4.7"]


def _failing_acquire_keeper(lk, monkeypatch, carrier=True):
    """Unbound keeper (unknown role, enforce) whose acquire never binds; records the
    0/0 reconciles and the unbound waits in one ordered event list."""
    no_jitter(monkeypatch)
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    k.events = []
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    rec.reconcile = lambda master, bound, gateway: k.events.append(("route", master, bound))
    k._probe_carp_master = lambda: None
    k._ensure_capture = lambda: None
    k._iface_link_up = lambda: carrier
    k._dhcp.acquire = lambda rip: False
    k._wait_for_link_return = lambda secs: (k.events.append(("wait", secs)), False)[1]
    k._dhcp.binding.yiaddr = None
    k._dhcp.binding.lease_router = "100.64.4.1"
    return k


@pytest.mark.parametrize("carrier", [True, False])
def test_an_acquire_that_does_not_bind_withdraws_the_default_before_it_waits(lk, monkeypatch, carrier):
    # A master that lost its lease must stop advertising 0/0 as soon as the acquire fails
    # (or is held for a dead link), not after the 10-45 s wait that follows it.
    k = _failing_acquire_keeper(lk, monkeypatch, carrier)
    k._maintain_step()
    assert k.events == [("route", False, False), ("wait", lk.REDORA_BACKOFF_MIN)]


def test_the_reacquire_backoff_doubles_to_its_cap_through_the_loop(lk, monkeypatch):
    # Each failed acquire waits, then doubles the wait up to REDORA_BACKOFF_MAX; a bind resets it.
    k = _failing_acquire_keeper(lk, monkeypatch)
    for _ in range(6):
        k._maintain_step()
    waits = [e[1] for e in k.events if e[0] == "wait"]

    expect, w = [], lk.REDORA_BACKOFF_MIN
    for _ in range(6):
        expect.append(w)
        w = min(w * 2, lk.REDORA_BACKOFF_MAX)
    assert waits == expect and waits[-1] == lk.REDORA_BACKOFF_MAX > lk.REDORA_BACKOFF_MIN


def test_a_stop_during_the_acquire_is_no_failure_and_starts_no_backoff(lk, monkeypatch, caplog):
    k = _failing_acquire_keeper(lk, monkeypatch)
    k._dhcp.acquire = lambda rip: (k._signals.request_stop(), False)[1]   # SIGTERM mid-DORA
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert not [r for r in caplog.records if "failed" in r.getMessage()]
    assert not [e for e in k.events if e[0] == "wait"]


def test_a_demotion_during_the_acquire_is_no_failure_and_starts_no_backoff(lk, monkeypatch, caplog):
    # The real exchange: the node is a confirmed backup by the time the DISCOVER would go
    # out, so the exchange ends without a send. That is not a failed acquire: no WARNING,
    # no backoff, and the next loop pass takes the passive backup path.
    k = _failing_acquire_keeper(lk, monkeypatch)
    del k._dhcp.acquire                                   # the real acquire again
    k._dhcp._acquire_started = True                       # straight to DORA
    k._dhcp._is_backup = lambda: True
    k._dhcp._ensure_capture = lambda: None
    sent = []
    k._dhcp.exchange.send = lambda *a, **kw: sent.append(a)

    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert not sent
    assert not [r for r in caplog.records if r.levelname == "WARNING"]
    assert not [e for e in k.events if e[0] == "wait"]
    assert k._redora_backoff == lk.REDORA_BACKOFF_MIN


def test_a_later_acquire_the_server_leaves_unanswered_is_a_failure_again(lk, monkeypatch, caplog):
    # The "ended as a backup" mark belongs to one acquire: after a promotion, an
    # unanswered DORA is a failure again, with its WARNING and backoff.
    k = _failing_acquire_keeper(lk, monkeypatch)
    del k._dhcp.acquire
    k._dhcp._acquire_started = True
    k._dhcp._ensure_capture = lambda: None
    k._dhcp.exchange.send = lambda *a, **kw: None
    k._dhcp.exchange.wait_for_reply = lambda *a, **kw: None     # the server stays silent
    no_pauses(monkeypatch, lk)                               # the DORA's own retry pauses
    k._dhcp._is_backup = lambda: True

    k._maintain_step()                                       # ended as a backup
    k._dhcp._is_backup = lambda: False                       # promoted again
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    (failed,) = [m for r in caplog.records if "acquire (DISCOVER/REQUEST) failed" in (m := r.getMessage())]
    assert failed == ("DHCP acquire (DISCOVER/REQUEST) failed: 5 DISCOVERs, no reply -- "
                      f"retrying in {lk.REDORA_BACKOFF_MIN}s")
    assert [e for e in k.events if e[0] == "wait"] == [("wait", lk.REDORA_BACKOFF_MIN)]


def test_bound_marks_carrier_up(lk):
    # A completed DORA proves carrier: the last-carrier-state invariant stays
    # honest so the next down-episode always logs its hold line.
    k = _gate_keeper(lk, carrier=True)
    k._link.up = False                       # stale from an earlier down-episode
    k._dhcp.acquire = lambda rip: True
    k._maintain_step()
    assert k._link.up is True


def test_carrier_wait_resumes_via_link_return(lk, caplog):
    k = _gate_keeper(lk, carrier=False)
    k._redora_backoff = 40

    def sleep_with_return(_secs):
        k._link.returned = True              # what the fast path sets on the edge
        return True
    k._wait_and_serve = sleep_with_return

    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert any("re-acquiring now" in r.getMessage() for r in caplog.records)
    assert k._redora_backoff == lk.REDORA_BACKOFF_MIN  # backoff reset for the immediate retry


def test_take_link_return_debounce(lk, monkeypatch):
    k = _link_keeper(lk)
    monkeypatch.setattr(lk.time, "monotonic", lambda: 1000.0)
    k._iface_link_up = lambda: True
    k._link.up = False   # pretend we saw the link go down

    assert k._take_link_return() is True   # first down->up fires (there was no kick before)
    k._link.up = False   # another down at the same instant
    assert k._take_link_return() is False  # debounced (now - last_kick_at = 0 < LINK_KICK_DEBOUNCE)


def test_a_wall_clock_set_back_does_not_hold_a_link_return(lk, monkeypatch):
    k = _link_keeper(lk)
    clock = {"wall": 1_800_000_000.0, "mono": 3.0}    # 3 s after a boot: the first one counts too
    monkeypatch.setattr(lk.time, "time", lambda: clock["wall"])
    monkeypatch.setattr(lk.time, "monotonic", lambda: clock["mono"])
    k._iface_link_up = lambda: True

    k._link.up = False
    assert k._take_link_return() is True
    clock["wall"] -= 7200
    clock["mono"] += lk.LINK_KICK_DEBOUNCE
    k._link.up = False
    assert k._take_link_return() is True


def test_on_dhcp_reply_captures_option56_message(lk):
    keeper = _keeper(lk)
    frame = _dhcp_frame(lk, keeper._dhcp.exchange.xid, [("message-type", lk.NAK), ("server_id", "100.64.4.1"),
                                                        ("message", "pool exhausted"), "end"])
    keeper._on_dhcp_reply(frame)
    assert keeper._dhcp.exchange._replies[-1].message == "pool exhausted"


@pytest.mark.parametrize("message, expect", [
    ("lease not available", "lease not available"),   # option-56 text surfaced
    (b"bad chaddr", "bad chaddr"),   # a bytes reason is decoded
    (None, "DHCPNAK in"),   # no reason -> the NAK is still logged (with phase/address context)
])
def test_dhcpnak_logs_reason(lk, caplog, message, expect):
    keeper = _keeper(lk)
    keeper._dhcp.exchange._replies.append(_reply(lk, lk.NAK, lease=None, message=message))
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert keeper._dhcp.exchange.wait_for_reply(lk.ACK, 0.2, "DORA").mtype == lk.NAK
    assert any(expect in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("phase, hinted", [("INIT-REBOOT", True), ("DORA", False), ("RENEW", False)])
def test_dhcpnak_in_reboot_names_the_client_identity_cause(lk, caplog, phase, hinted):
    # A NAK to INIT-REBOOT is what a server keyed on option 61 sends after a client-id
    # change; the hint belongs there only, not on every NAK.
    keeper = _keeper(lk)
    keeper._dhcp.exchange._replies.append(_reply(lk, lk.NAK, lease=None, message="requested address not available"))
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._dhcp.exchange.wait_for_reply(lk.ACK, 0.2, phase)
    assert any("client-id was changed" in r.getMessage() for r in caplog.records) is hinted


def test_wake_fileno_is_the_nonblocking_write_end(lk):
    """set_wakeup_fd (wired in main()) needs the socket's write end and requires
    a non-blocking fd. Guard both: the wrong end would drop delivered signals to
    the 1s tick, and a blocking fd would make main() raise at startup."""
    keeper = _keeper(lk)
    assert keeper.wake_fileno() == keeper._wake_w.fileno()
    assert keeper._wake_w.getblocking() is False


def test_close_releases_the_wake_socket(lk):
    # run() no longer closes the wake socket; the entry point calls close() AFTER
    # set_wakeup_fd(-1) so a shutdown-window signal can never hit a closed fd.
    keeper = _keeper(lk)
    keeper.close()
    with pytest.raises(OSError):
        keeper._wake_w.send(b"\x00")   # write end is closed


def test_id_opts_empty_by_default(lk):
    keeper = _keeper(lk)
    assert keeper._dhcp.exchange._id_opts == []


def test_id_opts_built_from_args(lk):
    keeper = _keeper(lk, vendor_class="MSFT 5.0", client_id="keeper-1", hostname="vip")
    assert ("vendor_class_id", "MSFT 5.0") in keeper._dhcp.exchange._id_opts
    assert ("client_id", b"keeper-1") in keeper._dhcp.exchange._id_opts
    assert ("hostname", "vip") in keeper._dhcp.exchange._id_opts


@pytest.mark.parametrize("setting", ["mac", "MAC", " Mac "])
def test_client_id_mac_sends_type1_plus_chaddr(lk, setting):
    # "mac" = hardware type 1 + the chaddr (the dhclient default form), any case.
    keeper = _keeper(lk, client_id=setting)
    assert keeper._dhcp.exchange.client_id == b"\x01" + CHADDR


def test_client_id_mac_uses_chaddr_not_eth_src(lk):
    # A separate frame source MAC must not leak into the identity: option 61 mirrors
    # chaddr, which is what the server keys the lease on.
    keeper = _keeper(lk, client_id="mac", eth_src="02:11:22:33:44:55")
    assert keeper._dhcp.exchange.client_id == b"\x01" + CHADDR


def test_client_id_text_is_sent_as_text(lk):
    # A value that only contains "mac" is still text, as is a MAC typed by hand.
    assert _keeper(lk, client_id="macbook")._dhcp.exchange.client_id == b"macbook"
    assert _keeper(lk, client_id=CHADDR_STR)._dhcp.exchange.client_id == CHADDR_STR.encode()


def test_client_id_absent_when_empty(lk):
    assert _keeper(lk, client_id="")._dhcp.exchange.client_id is None
    assert _keeper(lk)._dhcp.exchange.client_id is None


def test_client_id_mac_on_the_wire(lk):
    # Option 61, length 7, type 1, then the 6 MAC bytes: the bytes a server compares.
    keeper = _keeper(lk, client_id="mac")
    raw = lk._encode_dhcp_options([(lk.DhcpOptName.CLIENT_ID, keeper._dhcp.exchange.client_id)])
    assert raw == bytes([61, 7, 1]) + CHADDR + bytes([255])


def _release_options(keeper):
    # A capture stand-in that keeps every OutboundDhcpMessage, to inspect the options sent.
    sent = []
    keeper._dhcp.exchange._capture = types.SimpleNamespace(send_dhcp=sent.append)
    keeper._dhcp.release("100.64.4.7", "100.64.4.1")
    assert len(sent) == 1
    return [o for o in sent[0].options if isinstance(o, tuple)]


def test_release_carries_the_client_id(lk):
    # RFC 2131: the same client-id as the messages that got the lease, or a server
    # keyed on option 61 cannot match the RELEASE to it.
    keeper = _keeper(lk, client_id="mac", vendor_class="acme", hostname="fw1")
    opts = _release_options(keeper)
    assert (lk.DhcpOptName.CLIENT_ID, b"\x01" + CHADDR) in opts

    # Table 5: vendor class and hostname MUST NOT be in a RELEASE.
    names = [n for n, _ in opts]
    assert lk.DhcpOptName.VENDOR_CLASS_ID not in names
    assert lk.DhcpOptName.HOSTNAME not in names


def test_release_without_client_id_sends_none(lk):
    names = [n for n, _ in _release_options(_keeper(lk))]
    assert lk.DhcpOptName.CLIENT_ID not in names


def test_ifconfig_probe_failure_warns_once_then_logs_recovery(lk, monkeypatch, caplog):
    # A persistent ifconfig failure silently disables the nudge and the
    # transition poll, so it must be visible -- but logged once per episode,
    # not on every 30s probe.
    keeper = _keeper(lk, vhid=199)
    calls = {"fail": True}

    def flaky(*_a, **_k):
        if calls["fail"]:
            raise OSError("ifconfig unavailable")
        return types.SimpleNamespace(returncode=0, stdout="\tcarp: MASTER vhid 199 advbase 1\n\tstatus: active\n")
    monkeypatch.setattr(lk.subprocess, "run", flaky)

    with caplog.at_level("INFO", logger="lease-keeper"):
        assert keeper._read_ifconfig() is None      # first failure
        assert keeper._read_ifconfig() is None      # still failing
        warns = [r for r in caplog.records if "probe failed" in r.getMessage()]
        assert len(warns) == 1                 # once per episode, not per call

        calls["fail"] = False
        assert keeper._read_ifconfig() is not None  # recovered
        assert any("probe recovered" in r.getMessage() for r in caplog.records)


class _RecordingBackup:  # pylint: disable=too-few-public-methods
    """Stand-in for BackupEgressReconciler that records reconcile_backup_egress()
    args, so the keeper-side backup-egress wiring can be asserted the same way."""
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.backup_egress_calls = []

    def reconcile_backup_egress(self, master):
        self.backup_egress_calls.append(master)


# ---- default-route ownership wiring (keeper <-> DefaultRouteReconciler) ----


def test_default_route_mode_off_is_inert(lk):
    # The default keeper is mode=off: the reconciler reports itself disabled and
    # the keeper never calls it (no CARP probe, no FIB write).
    k = _keeper(lk, vhid=254)
    assert k._default_reconciler.enabled is False

    k._default_reconciler = _RecordingReconciler(enabled=False)
    k._probe_carp_master = lambda: True
    k._reconcile_routes()
    assert not k._default_reconciler.calls


def test_default_route_forwards_role_bound_gateway(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup()
    k._default_reconciler = rec
    k._backup_reconciler = brec
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"

    k._reconcile_routes(master=True)
    assert rec.calls == [(True, True, "100.64.4.1")]

    # the same tick also drives the backup-egress reconcile with the CARP role.
    assert brec.backup_egress_calls == [True]


def test_backup_egress_uses_real_role_on_unbound_path(lk, monkeypatch):
    # the unbound path drives the 0/0 withdraw with a fictional master=False; backup
    # egress must get the REAL role so a CARP master-without-lease is not handed a
    # backup route (which would black-hole/loop the master's own egress).
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup()
    k._default_reconciler = rec
    k._backup_reconciler = brec
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)     # actually CARP master

    k._reconcile_routes(master=False, reprobe_for_backup_egress=True)
    assert rec.calls[0][0] is False                                # 0/0 got the fiction
    assert brec.backup_egress_calls == [True]                      # backup egress got the true role


def test_backup_egress_reconciled_before_blocking_acquire_when_unbound(lk, monkeypatch):
    # A routed backup promoted to master while unbound must shed its /1 BEFORE the (possibly
    # long) acquire blocks, or the /1 loops the new master's egress for the whole acquire.
    # So the unbound path reconciles backup egress with the real CARP role ahead of acquire.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup()
    k._default_reconciler = rec
    k._backup_reconciler = brec
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)     # promoted to master
    order = []
    monkeypatch.setattr(brec, "reconcile_backup_egress", lambda m: order.append(("backup", m)))
    monkeypatch.setattr(k, "_acquire_step", lambda: order.append(("acquire", None)))
    k._dhcp.binding.yiaddr = None                                 # unbound

    k._maintain_step()
    assert order[:2] == [("backup", True), ("acquire", None)]     # real role, before the block


def test_backup_egress_no_pre_acquire_reconcile_when_disabled(lk, monkeypatch):
    # quiet-backup probes the CARP role once at the top of _maintain_step to gate
    # transmit; with backup egress OFF the unbound path adds no FURTHER probe and no
    # pre-acquire backup-egress reconcile before the (possibly long) acquire.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup(enabled=False)         # feature off
    k._default_reconciler = rec
    k._backup_reconciler = brec
    order = []
    monkeypatch.setattr(k, "_probe_carp_master", lambda: (order.append("probe"), True)[1])
    monkeypatch.setattr(brec, "reconcile_backup_egress", lambda m: order.append(("backup", m)))
    monkeypatch.setattr(k, "_acquire_step", lambda: order.append("acquire"))
    k._dhcp.binding.yiaddr = None                  # unbound

    k._maintain_step()
    assert "acquire" in order
    before = order[:order.index("acquire")]
    assert before == ["probe"]                     # only the one role-gate probe, no backup reconcile


def test_backup_takes_passive_path_and_never_transmits(lk, monkeypatch):
    # A CARP backup must not acquire (unbound) or renew (bound): its transmits would
    # source the shared vMAC and flap the segment. _maintain_step routes to the
    # passive hold instead, whether the backup currently holds a binding or not.
    k = _keeper(lk, vhid=254, default_route_mode="off")
    monkeypatch.setattr(k, "_probe_carp_master", lambda: False)   # CARP backup
    calls = []
    monkeypatch.setattr(k, "_acquire_step", lambda: calls.append("acquire"))
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: calls.append("renew") or True)
    monkeypatch.setattr(k, "_passive_backup_step", lambda: calls.append("passive"))
    k._dhcp.binding.yiaddr = None                  # unbound backup

    k._maintain_step()
    assert calls == ["passive"]

    calls.clear()
    k._dhcp.binding.yiaddr = "100.64.4.7"          # kept from a spell as master (the takeover hint)
    k._maintain_step()
    assert calls == ["passive"]


def test_passive_backup_step_does_upkeep_without_transmit(lk, monkeypatch):
    # The passive hold refreshes the heartbeat / role / route (one maintenance tick
    # with the real backup role) and sleeps, but transmits no DHCP.
    k = _keeper(lk, vhid=254)
    calls = []
    monkeypatch.setattr(k, "_maintenance_tick", lambda master=None: calls.append(("tick", master)))
    monkeypatch.setattr(k, "_wait_and_serve", lambda *a, **kw: calls.append("sleep") or True)
    monkeypatch.setattr(k, "_acquire_step", lambda: calls.append("acquire"))
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: calls.append("renew"))

    k._passive_backup_step()
    assert calls == [("tick", False), "sleep"]     # tick with the backup role, then sleep, no transmit


def test_default_route_bound_keyed_on_yiaddr_not_router(lk):
    # lease_router lingers after a lease loss (forget_binding() keeps it); bound
    # must be keyed on yiaddr, so a lost lease (yiaddr None, gateway still set)
    # reconciles as unbound and the reconciler withdraws.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._dhcp.binding.yiaddr = None
    k._dhcp.binding.lease_router = "100.64.4.1"    # lingering gateway from the lost lease

    k._reconcile_routes(master=True)
    assert rec.calls == [(True, False, "100.64.4.1")]


def test_default_route_needs_vhid(lk):
    # No vhid -> no CARP role to key on -> reconcile is a no-op even in enforce.
    k = _keeper(lk, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True

    k._reconcile_routes(master=True)
    assert not rec.calls


# ---- the reconcile is driven from every call-site (startup, bound tick, unbound
# acquire arm, SIGUSR2 edge, post-acquire, and shutdown) ----


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_sigusr2_edge_drives_default_route_reconcile(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    probes = {"n": 0}

    def probe():
        probes["n"] += 1
        return True
    k._probe_carp_master = probe
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"

    k._signals.request_role_recheck()          # what the CARP syshook's SIGUSR2 sets
    k._wait_and_serve(1)
    assert rec.calls == [(True, True, "100.64.4.1")]   # reconciled on the failover edge
    assert probes["n"] == 1                             # one shared probe feeds poll + reconcile


def test_unbound_withdraws_when_acquire_does_not_bind(lk):
    # Unbound and the (re)acquire did not bind (a lost lease, or a dead WAN: mode-D):
    # withdraw, so a node that cannot route stops advertising 0/0. Role-independent.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec

    # Pin the CARP probe: the real one forks ifconfig, whose output (and so the
    # role) depends on the runner. None = unknown role, which reaches the same
    # role-independent acquire arm this test exercises on every OS.
    k._probe_carp_master = lambda: None
    k._acquire_step = lambda: None             # the acquire does not bind
    k._dhcp.binding.yiaddr = None              # unbound
    k._dhcp.binding.lease_router = "100.64.4.1"

    k._maintain_step()
    assert rec.calls == [(False, False, "100.64.4.1")]   # withdrew after the failed acquire


def test_unbound_keeps_default_when_acquire_binds(lk):
    # A keeper restart re-adopts its still-valid lease in the acquire (INIT-REBOOT),
    # so the unbound branch must NOT withdraw first -- the inherited default stays, no
    # 0/0 flap. This is the whole point: acquire-then-withdraw-only-if-still-unbound.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec

    # Pin the CARP probe: the real one forks ifconfig, whose output (and so the
    # role) depends on the runner. None = unknown role, which reaches the same
    # role-independent acquire arm this test exercises on every OS.
    k._probe_carp_master = lambda: None

    def fake_acquire():
        k._dhcp.binding.yiaddr = "100.64.4.7"   # the acquire re-adopts the lease
    k._acquire_step = fake_acquire
    k._dhcp.binding.yiaddr = None
    k._dhcp.binding.lease_router = "100.64.4.1"

    k._maintain_step()
    assert not rec.calls                         # no withdraw: the re-acquire kept it


def _run_to_shutdown(lk, monkeypatch, *, master, initial):
    # Run a stopped enforcing keeper straight to its shutdown path (real reconciler
    # over a FakeRoute) with the CARP role stubbed; return the FakeRoute so the caller
    # asserts whether the shutdown withdrew the default.
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    fake = FakeRoute(initial=initial)
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    k = _keeper(lk, vhid=254, default_route_mode="enforce")   # a real DefaultRouteReconciler
    k._probe_carp_master = lambda: master
    k._capture.start = lambda: True
    k._capture.stop = lambda: None

    k._signals.request_stop()          # exit at once -> straight to the shutdown path
    assert k.run() == 0
    k.close()                          # mirror the entry point: close the wake socket after run()
    return fake


@pytest.mark.parametrize("master, expect_delete", [
    (False, True),   # non-master relinquishes its default (not left in the FIB for FRR)
    (True, False),   # master keeps it across a restart (else redistribute-kernel flaps 0/0)
])
def test_shutdown_withdraws_default_only_when_not_master(lk, monkeypatch, master, expect_delete):
    fake = _run_to_shutdown(lk, monkeypatch, master=master, initial=RGW)
    if expect_delete:
        assert "delete" in fake.verbs and fake.gw is None
    else:
        assert fake.gw == RGW and "delete" not in fake.verbs


@pytest.mark.parametrize("mode, probe_return, expect_delete", [
    ("enforce", False, True),   # non-master: withdraw a crashed predecessor's default
    ("enforce", True, False),   # master: keep it (probe ran, no FIB write)
    ("off", None, False),       # off: inert, and the probe is never even spawned
])
def test_withdraw_unless_master_fail_stop(lk, monkeypatch, mode, probe_return, expect_delete):
    # The startup fail-stop (module withdraw_unless_master, no Keeper/capture): a
    # non-master withdraws, a master keeps, and off short-circuits on `enabled` before
    # touching the FIB or even calling the CARP probe.
    fake = FakeRoute(initial=RGW)
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    probed = []

    def probe():
        probed.append(1)
        return probe_return
    lk.withdraw_unless_master(lk.DefaultRouteReconciler(mode),
                              lk.BackupEgressReconciler(mode), probe)
    assert bool(probed) is (mode != "off")   # off never spawns the probe
    if expect_delete:
        assert "delete" in fake.verbs and fake.gw is None
    else:
        assert fake.gw == RGW and not fake.calls


def test_a_demotion_seen_by_an_exchange_outlives_a_failed_probe(lk, monkeypatch):
    # The keeper remembers the demotion the exchange saw. A probe that fails right after
    # it must not let INIT-REBOOT fall through to a DISCOVER.
    k = _keeper(lk, vhid=254)
    k._publish_heartbeat = lambda: None
    roles = iter([True, False])                         # then unreadable
    k._probe_carp_master = lambda: next(roles, None)
    sent = []
    monkeypatch.setattr(k._dhcp, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k._dhcp.exchange, "send", lambda mtype, *_a, **_kw: sent.append(mtype))
    monkeypatch.setattr(k._dhcp.exchange, "wait_for_reply", lambda *_a, **_kw: None)
    no_pauses(monkeypatch, lk)

    assert k._dhcp.acquire("100.64.4.7") is False
    assert len(sent) == 1
    assert k._role.last_known_master is False


def test_lease_changes_reports_gateway_and_timers_not_lease(lk):
    # a gateway or server-timer change is reported (and promotes the renew to INFO);
    # a lease-length change is deliberately not, so server option-51 jitter stays quiet.
    k = _keeper(lk)
    b = k._dhcp.binding
    b.lease_time, b.lease_router, b.server_t1, b.server_t2 = 300, "100.64.4.1", None, None
    prior = k._lease_facts()

    b.lease_time, b.lease_router, b.server_t1 = 600, "100.64.4.9", 250   # all three move
    changes = k._lease_change_summary(prior)
    assert "gw 100.64.4.1->100.64.4.9" in changes and "renew timers changed" in changes
    assert "lease" not in changes    # the lease-length change is intentionally not reported


def test_keeper_passes_the_minimum_lease_time_to_its_client(lk):
    assert _keeper(lk)._dhcp._min_lease_time == 0                       # library default: off
    assert _keeper(lk, min_lease_time=60)._dhcp._min_lease_time == 60


# ---- the source-MAC rewrite's wiring (vmac.py): the three hook points, the token, the flag ----


def test_keeper_takes_its_vmac_egress_and_defaults_to_an_inert_one(lk):
    given = lk.VmacEgress("eth0", CHADDR_STR, "254", enabled=True)
    assert _keeper(lk, vhid=254, vmac_egress=given)._vmac_egress is given
    assert given._target.static_refusal is None               # the CARP vMAC of vhid 254

    off = _keeper(lk, vhid=254)
    assert off._vmac_egress.enabled is False and off._vmac_egress.status() is None


def test_maintain_gate_reconciles_on_the_raw_probe_before_a_blocking_acquire(lk, monkeypatch):
    # A probe glitch (None) substitutes the last known role for the transmit gate, but
    # the rewrite gets the RAW None: an unknown role must never build.
    keeper = _keeper(lk, vhid=254)
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = None
    order = []
    keeper._vmac_egress = _RecordingVmac(order)
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: None)
    monkeypatch.setattr(keeper, "_acquire_step", lambda: order.append(("acquire",)))
    monkeypatch.setattr(keeper, "_reconcile_routes", lambda *a, **kw: None)

    keeper._maintain_step()
    assert order[0] == ("vmac", None) and ("acquire",) in order


@pytest.mark.parametrize("master", [True, False, None])
def test_shutdown_hands_the_rewrite_to_teardown_unless_master(lk, monkeypatch, master):
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(lk.subprocess, "run", FakeRoute().run)
    k = _keeper(lk, vhid=254)
    order = []
    k._vmac_egress = _RecordingVmac(order)
    k._probe_carp_master = lambda: master
    k._capture.start = lambda: True
    k._capture.stop = lambda: None

    k._signals.request_stop()
    assert k.run() == 0
    k.close()
    assert order == [("teardown", master, False)]            # not the startup leftover sweep


def test_lease_changes_reports_a_changed_server(lk):
    k = _keeper(lk)
    k._dhcp.binding.server_id = "100.64.4.1"
    prior = k._lease_facts()
    k._dhcp.binding.server_id = "100.64.4.2"
    assert "server 100.64.4.1->100.64.4.2" in k._lease_change_summary(prior)


def test_wake_ups_do_not_shorten_an_interruptible_sleep(lk, monkeypatch):
    # Each wake-up (a peer-ACK observation, a signal) ends one select() early; a flood of
    # them must not count as seconds, or the hold loop's tick runs once per 30 wake-ups.
    k = _nudge_keeper(lk, arp_nudge_interval=30, vhid=254, default_route_mode="off")
    clock = _fake_clock(monkeypatch)
    keeper_mod = sys.modules["leasekeeper.keeper"]

    def woken(_r, _w, _x, _timeout):   # every select() ends after 10 ms, as a wake-up ends it
        clock["now"] += 0.01
        return [], [], []
    monkeypatch.setattr(keeper_mod.select, "select", woken)

    start = clock["now"]
    assert k._wait_and_serve(30) is True
    assert clock["now"] - start >= 30


def test_a_heartbeat_that_fails_after_a_main_loop_error_is_logged(lk, monkeypatch, caplog):
    # After an unexpected main-loop error the keeper rewrites the heartbeat so CARP
    # does not demote it. The write logs its own OSError; what else fails there is a
    # bug in building the line, and it must reach the log, not vanish.
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(lk.subprocess, "run", FakeRoute().run)
    k = _keeper(lk)
    k._probe_carp_master = lambda: True
    k._capture.start = lambda: True
    k._capture.stop = lambda: None
    failing = {"hb": False}

    def broken_step():
        k._signals.request_stop()       # one pass, then shut down
        failing["hb"] = True
        raise RuntimeError("bad DHCP state")

    def broken_hb():
        if failing["hb"]:
            failing["hb"] = False
            raise TypeError("heartbeat bug")
    k._maintain_step = broken_step
    k._publish_heartbeat = broken_hb

    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert k.run() == 0
    k.close()

    (line,) = [r for r in caplog.records if "heartbeat not rewritten" in r.getMessage()]
    assert line.exc_info and "heartbeat bug" in str(line.exc_info[1])


@pytest.mark.parametrize("reboot_binds, phase", [(True, "INIT-REBOOT"), (False, "DORA")])
def test_the_network_check_after_an_acquire_names_the_exchange_that_got_the_lease(lk, monkeypatch, tmp_path,
                                                                                  reboot_binds, phase):
    keeper = _follow_keeper(lk, tmp_path)
    phases = []

    def bind(_request_ip):
        keeper._dhcp.binding.yiaddr = keeper._follow_policy.target
        return True

    monkeypatch.setattr(keeper._dhcp, "init_reboot", bind if reboot_binds else lambda _ip: False)
    monkeypatch.setattr(keeper._dhcp, "dora", bind)
    monkeypatch.setattr(keeper, "_ensure_capture", lambda: None)
    monkeypatch.setattr(keeper, "_iface_link_up", lambda: True)
    monkeypatch.setattr(keeper._follow_policy, "reconcile_network", lambda phase, *_args: phases.append(phase))
    keeper._acquire_step()
    keeper._acquire_step()   # INIT-REBOOT is for the first acquire only
    assert phases == [phase, "DORA"]


def test_an_error_that_stays_is_retried_after_a_pause(lk, monkeypatch):
    # Without the pause the loop would take the whole CPU and fill the log.
    clock = _fake_clock(monkeypatch)
    monkeypatch.setattr(lk.subprocess, "run", FakeRoute().run)
    k = _keeper(lk)
    k._probe_carp_master = lambda: True
    k._capture.start = lambda: True
    k._capture.stop = lambda: None
    tries = []

    def broken_step():
        tries.append(clock["now"])

        if len(tries) == 3:
            k._signals.request_stop()
        raise RuntimeError("stays broken")
    k._maintain_step = broken_step
    assert k.run() == 0
    k.close()

    assert [later - earlier for earlier, later in itertools.pairwise(tries)] == [lk.LOOP_ERROR_BACKOFF] * 2


def test_waiting_for_the_carrier_leaves_the_backoff_as_it_was(lk):
    k = _gate_keeper(lk, carrier=False)
    k._redora_backoff = 40
    waits = []
    k._wait_and_serve = lambda secs: (waits.append(secs), True)[1]
    for _ in range(3):
        k._maintain_step()
    assert waits == [lk.REDORA_BACKOFF_MIN] * 3
    assert k._redora_backoff == 40


def test_a_capture_that_does_not_start_is_tried_again(lk, monkeypatch):
    clock = _fake_clock(monkeypatch)
    monkeypatch.setattr(lk.subprocess, "run", FakeRoute().run)
    k = _keeper(lk)
    k._probe_carp_master = lambda: True
    k._capture.stop = lambda: None
    tries = []

    def start():
        tries.append(clock["now"])
        return len(tries) == 3
    k._capture.start = start
    k._maintain_step = k._signals.request_stop
    assert k.run() == 0
    k.close()

    assert [later - earlier for earlier, later in itertools.pairwise(tries)] == [lk.CAPTURE_RETRY_DELAY] * 2


@pytest.mark.parametrize("release_on_exit", [False, True])
def test_a_stop_releases_the_lease_only_when_asked_to(lk, monkeypatch, release_on_exit):
    # The other node takes the lease over: a RELEASE at an ordinary stop gives it away.
    monkeypatch.setattr(lk.subprocess, "run", FakeRoute().run)
    k = _keeper(lk, release_on_exit=release_on_exit)
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._probe_carp_master = lambda: True
    k._capture.stop = lambda: None
    released = []
    k._dhcp.release = lambda: released.append(True)
    k._signals.request_stop()
    monkeypatch.setattr(lk.time, "sleep", lambda *_a: None)
    assert k.run() == 0
    k.close()

    assert released == [True] * release_on_exit
