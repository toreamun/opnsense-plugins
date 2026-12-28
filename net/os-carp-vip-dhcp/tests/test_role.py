"""The CARP role: the probe, RoleWatcher, the initial role and what a promotion or a
demotion sets off."""
# pylint: disable=protected-access, missing-function-docstring
import time

import pytest
from keeper_helpers import (
    _ifc,
    _keeper,
    _nudge_keeper,
    _RecordingReconciler,
    _RecordingVmac,
    _reply,
    _unanswered_client,
)
from leasekeeper.host import carp
from leasekeeper.host.carp import RoleWatcher


def test_probe_carp_master_true_without_vhid(lk, monkeypatch):
    # No vhid means nothing to gate on: master, even when the ifconfig probe fails.
    def boom(*a, **k):
        raise OSError("ifconfig unavailable")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    keeper = _keeper(lk)
    assert keeper._probe_carp_master() is True


def test_role_watcher_retries_a_failed_promotion_and_reports_changes():
    # A promotion whose side effects raise is not committed, so the next poll fires it
    # again; on_change runs once per committed transition, never on the first role.
    calls = []

    def promote():
        calls.append("promote")
        if calls.count("promote") == 1:
            raise RuntimeError("side effect failed")

    role = RoleWatcher(254, probe=lambda: None, on_promote=promote, on_change=lambda: calls.append("change"))
    role.poll(False)                                  # first definite role
    with pytest.raises(RuntimeError):
        role.poll(True)
    assert role.last_known_master is False            # not committed, so retried
    role.poll(True)
    role.poll(True)                                   # no transition, no hook
    role.poll(False)
    assert calls == ["promote", "promote", "change", "change"]


def test_maintain_step_gate_commits_promotion_when_sigusr2_missed(lk, monkeypatch):
    # A promotion whose SIGUSR2 wake was missed/coalesced must still be committed at
    # the role gate: last_known_master flips to True and the early-renew latch is set, rather
    # than the node running the transmit path while last_known_master stays False (which would
    # keep the heartbeat at master=0 and block the enforce-mode fail-stop).
    keeper = _keeper(lk, vhid=149)
    keeper._role.last_known_master = False
    keeper._dhcp.binding.yiaddr = None
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: True)         # promoted, SIGUSR2 missed
    monkeypatch.setattr(keeper, "_acquire_step", lambda: None)              # don't actually DORA
    monkeypatch.setattr(keeper, "_reconcile_routes", lambda *a, **kw: None)

    keeper._maintain_step()
    assert keeper._role.last_known_master is True
    assert keeper._role._early_renew_armed is True


def test_master_transition_renews_early_and_nudges(lk):
    keeper = _nudge_keeper(lk, vhid=149)
    states = iter([True, False, True, True, True])
    keeper._probe_carp_master = lambda: next(states)
    keeper._role.poll()   # master from the start -> no transition
    assert keeper._role._early_renew_armed is False
    assert keeper._nudge.last_nudge_at == 0.0
    keeper._role.poll()   # backup -> remembers the role
    keeper._role.poll()   # backup -> master (the forced nudge probes again)
    assert keeper._role._early_renew_armed is True
    first = keeper._nudge.last_nudge_at
    assert first > 0
    keeper._role.poll()   # still master -> nothing new
    assert keeper._nudge.last_nudge_at == first


def test_promotion_requests_default_route_resync(lk):
    # Becoming CARP master asks the reconciler to re-assert the default (the zebra
    # resync after the interface flap that drove the promotion), and only on the
    # backup->master edge, not on every steady master tick.
    keeper = _nudge_keeper(lk, vhid=149)
    rec = _RecordingReconciler()
    keeper._default_reconciler = rec
    states = iter([False, True, True])
    keeper._probe_carp_master = lambda: next(states)
    keeper._role.poll()   # backup -> seeds role, no promotion
    assert rec.resync_requests == 0
    keeper._role.poll()   # backup -> master: promotion -> resync requested once
    assert rec.resync_requests == 1
    keeper._role.poll()   # still master -> no new request
    assert rec.resync_requests == 1


def test_losing_master_is_logged(lk, caplog):
    keeper = _nudge_keeper(lk, vhid=149)
    states = iter([True, False])
    keeper._probe_carp_master = lambda: next(states)
    with caplog.at_level("INFO", logger="lease-keeper"):
        keeper._role.poll()         # master
        keeper._role.poll()         # master -> backup
    assert any("lost CARP master" in r.getMessage() for r in caplog.records)
    assert keeper._role._early_renew_armed is False  # losing master triggers nothing else


def test_sigusr2_flag_rechecks_carp_role_within_a_second(lk):
    keeper = _nudge_keeper(lk, vhid=149)
    calls = {"n": 0}

    def probe():   # backup on the first probe, master after
        calls["n"] += 1
        return calls["n"] > 1
    keeper._probe_carp_master = probe
    keeper._role.poll()   # first observation: records backup
    assert keeper._role._early_renew_armed is False

    keeper._signals.request_role_recheck()       # what the SIGUSR2 handler sets on a CARP event
    keeper._wait_and_serve(1)   # services the flag -> re-check -> transition
    assert keeper._signals.take_role_recheck() is False   # loop already drained it
    assert keeper._role._early_renew_armed is True  # backup->master: renew early
    assert keeper._nudge.last_nudge_at > 0      # and nudge immediately


def test_probe_glitch_falls_back_to_last_known_role(lk, monkeypatch):
    # A probe returning None (transient ifconfig failure) uses the last known role:
    # a known-backup stays passive, but an as-yet-unknown role transmits (a real
    # master must never stop renewing over a probe glitch).
    k = _keeper(lk, vhid=254, default_route_mode="off")
    monkeypatch.setattr(k, "_probe_carp_master", lambda: None)    # probe glitch
    calls = []
    monkeypatch.setattr(k, "_acquire_step", lambda: calls.append("acquire"))
    monkeypatch.setattr(k, "_passive_backup_step", lambda: calls.append("passive"))
    k._dhcp.binding.yiaddr = None

    k._role.last_known_master = False                   # last known: backup -> stay passive
    k._maintain_step()
    assert calls == ["passive"]

    calls.clear()
    k._role.last_known_master = None                    # role never determined -> transmit (safe)
    k._maintain_step()
    assert calls == ["acquire"]


def test_promotion_wakes_passive_sleep(lk, monkeypatch):
    # A CARP promotion during a sleep returns _wait_and_serve early (via the
    # _early_renew_armed the role recheck sets), so a promoted passive backup starts its
    # acquire/renew at once instead of waiting out HEARTBEAT_REFRESH_INTERVAL.
    k = _keeper(lk, vhid=254)
    k._signals.request_role_recheck()              # SIGUSR2 pending (CARP transition)

    def role_tick(*_a, **_kw):
        # What RoleWatcher.poll does on a promotion: arm the early-renew latch and record
        # the new role.
        k._role._early_renew_armed = True
        k._role.last_known_master = True
        return True

    monkeypatch.setattr(k, "_role_tick", role_tick)
    start = time.monotonic()
    ret = k._wait_and_serve(30)               # would sleep 30s without the early return
    assert ret is True
    assert time.monotonic() - start < 5            # returned promptly, not after 30s


def test_carp_master_decision_from_ifconfig_text(lk):
    # The pure decision: MASTER for the vhid -> True, BACKUP/absent -> False, missing
    # text (probe failed) -> None, no vhid -> True (nothing to gate on).
    m = "\tcarp: MASTER vhid 149 advbase 1 advskew 0\n"
    b = "\tcarp: BACKUP vhid 149 advbase 1 advskew 100\n"
    assert lk.carp_master_from_text(m, "149") is True
    assert lk.carp_master_from_text(b, "149") is False
    assert lk.carp_master_from_text("", "149") is False        # no carp line at all
    assert lk.carp_master_from_text(None, "149") is None        # ifconfig probe failed
    assert lk.carp_master_from_text(m, None) is True            # no vhid -> nothing to gate on


def test_carp_master_vhid_is_word_bounded(lk):
    # ifparse captures the whole vhid number, so 149 never reads as 14 or 1490.
    assert lk.carp_master_from_text("carp: MASTER vhid 14 advbase 1\n", "149") is False
    assert lk.carp_master_from_text("carp: MASTER vhid 1490 advbase 1\n", "149") is False


def test_carp_master_standalone_probes_via_ifconfig(lk, monkeypatch):
    # probe_carp_master(iface, vhid) runs ifconfig itself (no Keeper) and applies the same
    # decision; a probe failure reads as None.
    _ifc(monkeypatch, lk, "\tcarp: MASTER vhid 149 advbase 1 advskew 0\n")
    assert lk.probe_carp_master("igb1", "149") is True

    def boom(*_a, **_k):
        raise OSError("no ifconfig")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    assert lk.probe_carp_master("igb1", "149") is None


@pytest.mark.parametrize("exchange", ["renew", "dora", "init_reboot"])
def test_role_is_read_after_a_capture_restart(lk, monkeypatch, exchange):
    # Restarting a dead capture takes about a second, in which the role can change: the
    # role must be read after it, right before the send.
    role = {"backup": False}
    c, sent = _unanswered_client(lk, monkeypatch, [True])
    c._is_backup = lambda: role["backup"]
    c._ensure_capture = lambda: role.update(backup=True)
    if exchange == "renew":
        c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
        assert c.renew() is False
    else:
        assert getattr(c, exchange)("100.64.4.7") is False
    assert not sent


def test_stop_during_the_role_probe_sends_nothing(lk, monkeypatch):
    # The probe runs ifconfig: a stop that arrives meanwhile counts before the send.
    stop = {"now": False}
    c, sent = _unanswered_client(lk, monkeypatch, [True])
    c._is_stopping = lambda: stop["now"]
    c._is_backup = lambda: bool(stop.update(now=True))
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))

    assert c.renew() is False
    assert not sent


def test_an_unreadable_role_does_not_stop_the_keepers_exchange(lk):
    k = _keeper(lk, vhid=254)
    k._publish_heartbeat = lambda: None
    k._probe_carp_master = lambda: None
    assert k._dhcp._is_backup() is False                # unknown so far: fail-safe, send
    k._probe_carp_master = lambda: True
    assert k._dhcp._is_backup() is False


def test_seed_initial_role_announces_and_seeds(lk, caplog):
    k = _keeper(lk, vhid=254)
    k._probe_carp_master = lambda: True
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.seed_initial_role()
    assert k._role.last_known_master is True  # seeded so the first poll does not log a spurious transition
    assert any("initial CARP role for vhid 254: MASTER" in r.getMessage() for r in caplog.records)


def test_seed_initial_role_skips_without_vhid(lk, caplog):
    k = _keeper(lk)   # no vhid
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.seed_initial_role()
    assert not any("initial CARP role" in r.getMessage() for r in caplog.records)


def test_initial_unknown_carp_role_is_resolved_on_first_poll(lk, caplog):
    # a transient ifconfig failure at startup gives "unknown"; it must not seed
    # last_known_master, so the first definite poll announces the role instead of the log
    # staying stuck at "unknown".
    k = _keeper(lk, vhid=254)
    k._probe_carp_master = lambda: None
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.seed_initial_role()
    assert k._role.last_known_master is None
    assert any("initial CARP role for vhid 254: unknown" in r.getMessage() for r in caplog.records)

    caplog.clear()
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.poll(master=True)          # role becomes definite -> announced, no failover action
    assert k._role.last_known_master is True
    assert any("CARP role for vhid 254: MASTER" in r.getMessage() for r in caplog.records)
    assert not k._role._early_renew_armed              # initial determination, not a promotion


def test_role_tick_reconciles_the_rewrite_on_its_own_probe_only(lk):
    keeper = _keeper(lk, vhid=254)
    order = []
    keeper._vmac_egress = _RecordingVmac(order)
    probes = iter([True, None])
    keeper._probe_carp_master = lambda: next(probes)
    keeper._role.poll = lambda m=None: order.append(("poll", m))
    keeper._reconcile_routes = lambda *a, **k: order.append(("route",))

    keeper._role_tick()
    keeper._role_tick()
    keeper._role_tick(master=True)     # a role passed in: the gate already reconciled

    assert order == [("poll", True), ("vmac", True), ("route",),
                     ("poll", None), ("vmac", None), ("route",),
                     ("poll", True), ("route",)]


@pytest.mark.parametrize("step", ["config_error", "passive_backup"])
def test_a_substituted_role_never_reaches_the_rewrite(lk, monkeypatch, step):
    # The config-error and passive-backup steps tick with the gate's SUBSTITUTED role
    # (last_known_master). The rewrite must see only the raw None from the gate, or a master
    # with a config error would build on an unknown role and never collect its strikes.
    keeper = _keeper(lk, vhid=254)
    keeper._role.last_known_master = step == "config_error"
    if step == "config_error":
        keeper._config_error = "bad option"
    order = []
    keeper._vmac_egress = _RecordingVmac(order)
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: None)
    monkeypatch.setattr(keeper, "_wait_and_serve", lambda *a, **k: None)
    monkeypatch.setattr(keeper, "_reconcile_routes", lambda *a, **kw: None)

    keeper._maintain_step()
    assert order == [("vmac", None)]


# ---- a CARP VIP that is not on the interface ----

_WITH_VIP = "vtnet0: flags=8943<UP>\n\tinet 192.0.2.10 vhid 7\n\tcarp: BACKUP vhid 7 advbase 1 advskew 0\n"
_WITHOUT_VIP = "vtnet0: flags=8943<UP>\n\tinet 192.0.2.77 netmask 0xffffff00\n"
_ONLY_ITS_VHID = "vtnet0: flags=8943<UP>\n\tinet6 2001:db8::10 prefixlen 64 vhid 7\n\tcarp: MASTER vhid 7\n"


def _watch(monkeypatch, caplog, looks, vhid="7"):
    """[(missing, levels logged)] after each (seconds since the start, ifconfig text)."""
    clock = [0.0]
    monkeypatch.setattr(carp.time, "monotonic", lambda: clock[0])
    watch = carp.CarpVipWatch("vtnet0", "192.0.2.10", vhid)
    seen = []
    for clock[0], text in looks:
        caplog.clear()
        with caplog.at_level("INFO", logger="lease-keeper"):
            watch.note(text)
        seen.append((watch.missing, [r.levelname for r in caplog.records]))
    return seen


def test_a_vip_that_is_gone_is_said_once_and_so_is_its_return(monkeypatch, caplog):
    # A backup is silent too, so without this nothing tells the two apart.
    assert _watch(monkeypatch, caplog, [
        (0, _WITH_VIP), (30, _WITHOUT_VIP), (60, _WITHOUT_VIP), (90, _WITHOUT_VIP), (120, _WITH_VIP),
    ]) == [(False, []), (False, []), (True, ["WARNING"]), (True, []), (False, ["INFO"])]


def test_a_vip_that_is_set_up_again_is_no_fault(monkeypatch, caplog):
    # OPNsense takes the VIP off and puts it back within a second when the WAN gets an address.
    looks = [(0, _WITHOUT_VIP), (1, _WITHOUT_VIP), (2, _WITH_VIP), (30, _WITHOUT_VIP), (31, _WITH_VIP)]
    assert _watch(monkeypatch, caplog, looks) == [(False, [])] * 5


def test_another_vip_with_the_same_vhid_is_not_the_vip(monkeypatch, caplog):
    assert _watch(monkeypatch, caplog, [(0, _ONLY_ITS_VHID), (60, _ONLY_ITS_VHID)])[-1] == (True, ["WARNING"])


def test_an_ifconfig_that_fails_says_nothing_of_the_vip(monkeypatch, caplog):
    looks = [(0, None), (60, None), (90, _WITHOUT_VIP), (120, None), (150, _WITHOUT_VIP)]
    assert [missing for missing, _ in _watch(monkeypatch, caplog, looks)] == [False, False, False, False, True]


def test_another_vhid_on_the_interface_is_not_ours_and_no_vhid_has_no_vip(monkeypatch, caplog):
    looks = [(0, _WITH_VIP), (60, _WITH_VIP)]
    assert _watch(monkeypatch, caplog, looks, vhid="8")[-1] == (True, ["WARNING"])
    assert _watch(monkeypatch, caplog, looks, vhid="")[-1] == (False, [])
