"""The ARP nudge toward the gateway: interval, gating on the role, failures."""
# pylint: disable=protected-access, missing-function-docstring
import types

import pytest
from conftest import CHADDR_STR
from keeper_helpers import _keeper, _nudge_keeper, _rebind_window_keeper


def test_arp_nudge_component_direct(lk):
    # ArpNudge alone (no Keeper): interval floor at construction, the injected
    # master probe gates every send, and the reachability stamp starts at 0.
    role = {"master": True}
    sent = []
    capture = types.SimpleNamespace(send_arp_request=lambda *a: sent.append(a))
    n = lk.ArpNudge(capture, CHADDR_STR, 1, lambda: role["master"])
    assert n.interval == lk.ARP_NUDGE_INTERVAL_MIN  # floored: a typo cannot flood the segment
    assert n.last_reply_at == 0.0

    n.maybe_nudge("100.64.4.7", "100.64.4.1")
    first = n.last_nudge_at
    assert first > 0   # master + due -> sent

    # the who-has goes out from (chaddr, leased IP) toward the gateway
    assert sent == [(CHADDR_STR, "100.64.4.7", "100.64.4.1")]

    role["master"] = False
    n.maybe_nudge("100.64.4.7", "100.64.4.1", force=True)
    assert n.last_nudge_at == first  # backup: never nudge, even forced


def test_nudge_off_by_default(lk):
    keeper = _keeper(lk)
    assert keeper._nudge.interval == 0
    keeper._maybe_arp_nudge(force=True)  # must be a no-op, not an error
    assert keeper._nudge.last_nudge_at == 0.0


def test_maybe_nudge_uses_supplied_master_skipping_probe(lk):
    # When the maintain loop passes the CARP role it already probed this tick,
    # the nudge uses that value and does NOT consult its own probe hook -- the
    # sharing that avoids a duplicate ifconfig spawn per bound tick.
    probed = []
    sent = []
    capture = types.SimpleNamespace(send_arp_request=lambda *a: sent.append(a))
    n = lk.ArpNudge(capture, CHADDR_STR, 1, lambda: probed.append(1) or False)

    n.maybe_nudge("100.64.4.7", "100.64.4.1", master=True)   # supplied True wins over the (False) hook
    assert sent and not probed          # sent, and the hook was never called

    n._next_due_at = 0.0
    n.maybe_nudge("100.64.4.7", "100.64.4.1", master=None)   # probe-failed value -> no nudge, still no hook
    assert len(sent) == 1 and not probed


def test_nudge_interval_floor(lk):
    keeper = _keeper(lk, arp_nudge_interval=1)
    assert keeper._nudge.interval == lk.ARP_NUDGE_INTERVAL_MIN


def test_nudge_respects_interval_and_force(lk):
    keeper = _nudge_keeper(lk)
    sent = []   # counted, not timed: two readings of the clock may be equal
    keeper._nudge._capture = types.SimpleNamespace(send_arp_request=lambda *a: sent.append(a))
    keeper._maybe_arp_nudge()
    assert len(sent) == 1
    keeper._maybe_arp_nudge()  # within the interval -> skipped
    assert len(sent) == 1
    keeper._maybe_arp_nudge(force=True)  # forced (BOUND/RENEW/REBIND) -> sent
    assert len(sent) == 2


def test_nudge_requires_gateway_and_lease(lk):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.server_id = None   # no router option and no server_id -> no target
    keeper._maybe_arp_nudge(force=True)
    assert keeper._nudge.last_nudge_at == 0.0

    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = None   # not bound -> no source address
    keeper._maybe_arp_nudge(force=True)
    assert keeper._nudge.last_nudge_at == 0.0


def test_nudge_works_from_router_option_alone(lk):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.server_id = None
    keeper._dhcp.binding.last_router = "100.64.4.254"   # DHCP option 3 alone is a valid target
    keeper._maybe_arp_nudge(force=True)
    assert keeper._nudge.last_nudge_at > 0


def test_nudge_gated_to_carp_master(lk):
    keeper = _nudge_keeper(lk, vhid=199)
    keeper._probe_carp_master = lambda: False
    keeper._maybe_arp_nudge(force=True)
    assert keeper._nudge.last_nudge_at == 0.0  # never nudge from a CARP backup


def test_probe_failure_skips_nudge(lk, monkeypatch):
    # A failed probe reports None, and the nudge fails closed on anything but
    # a confirmed MASTER.
    keeper = _keeper(lk, vhid=199, arp_nudge_interval=240)
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.binding.server_id = "100.64.4.1"

    def boom(*a, **k):
        raise OSError("ifconfig unavailable")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    assert keeper._probe_carp_master() is None
    keeper._maybe_arp_nudge(force=True)
    assert keeper._nudge.last_nudge_at == 0.0


def test_master_transition_renews_even_with_nudge_off(lk):
    keeper = _nudge_keeper(lk, arp_nudge_interval=0, vhid=199)
    states = iter([False, True])
    keeper._probe_carp_master = lambda: next(states)
    keeper._role.poll()
    keeper._role.poll()
    assert keeper._role._early_renew_armed is True  # the early renew is not tied to the nudge
    assert keeper._nudge.last_nudge_at == 0.0  # but no nudge was sent


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_sigusr1_flag_services_nudge_within_a_second(lk, caplog):
    keeper = _nudge_keeper(lk)
    keeper._signals.request_nudge()   # what the SIGUSR1 handler sets
    with caplog.at_level("INFO", logger="lease-keeper"):
        keeper._wait_and_serve(1)
    assert keeper._signals.take_nudge() is False   # loop already drained it
    assert keeper._nudge.last_nudge_at > 0

    # Operator-triggered nudges must be visible in the log (the README says so).
    assert any("manual ARP nudge" in r.getMessage() for r in caplog.records)


def test_nudge_missing_gateway_warns_once(lk, caplog):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.server_id = None   # enabled + bound, but no target
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._maybe_arp_nudge(force=True)
        keeper._maybe_arp_nudge(force=True)
    warnings = [r for r in caplog.records if "no gateway known" in r.getMessage()]
    assert len(warnings) == 1        # warned, but only once


def test_passive_backup_sends_no_nudge(lk, monkeypatch):
    # Safety property, end-to-end through the real _maintenance_tick: a passive
    # backup nudges nothing. An ARP nudge is a gratuitous ARP from the shared vMAC
    # -- the exact transmit this change removes -- so the backup role gate must
    # suppress it even with the nudge feature enabled.
    k = _nudge_keeper(lk, arp_nudge_interval=240)
    sends = []
    monkeypatch.setattr(k._nudge._capture, "send_arp_request", lambda *a, **kw: sends.append(a))
    monkeypatch.setattr(k, "_wait_and_serve", lambda *a, **kw: True)
    monkeypatch.setattr(k, "_reconcile_routes", lambda *a, **kw: None)

    k._passive_backup_step()
    assert not sends


def test_rebind_sends_no_nudge_once_the_window_has_ended(lk, monkeypatch):
    # A last sleep that ends on the deadline must not run the tick: when T2 is clamped
    # to the lease length, that tick's due nudge would ARP for an address at its expiry.
    # 50 s window, 9 s per unanswered exchange, 10 s steps: the last sleep is 3 s and
    # ends exactly on the deadline, with a nudge due (the previous one 31 s earlier).
    k, clock, sends, _rebinds = _rebind_window_keeper(lk, monkeypatch, window=50)
    t1_at = clock["now"]
    k._maintain_step()
    assert sends                                            # it did nudge inside the window
    assert all(at < t1_at + 50 for at in sends)


def test_rebind_loop_sends_no_nudge_after_a_demotion(lk, monkeypatch):
    # A demotion seen by the REBIND tick stops the loop, and that tick's nudge is
    # gated on the role it just read: a backup never sends from the shared MAC.
    k, _clock, sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=60)
    roles = iter([True])                                # master at the step's gate ...
    k._probe_carp_master = lambda: next(roles, False)   # ... backup from the first REBIND tick
    k._maintain_step()
    assert not rebinds                                  # the T1 RENEW only, no REBIND after it
    assert not sends


def _nudge(lk, send):
    capture = types.SimpleNamespace(send_arp_request=send)
    return lk.ArpNudge(capture, CHADDR_STR, lk.ARP_NUDGE_INTERVAL_MIN, lambda: True)


def test_nudge_send_failure_warns_are_throttled(lk, monkeypatch, caplog):
    # a persistently failing send warns at most once per POLICY_PROBLEM_LOG_INTERVAL
    # (not per tick, not latched-silent-forever), and re-fires once the window
    # passes so the fault stays visible.
    def boom(*_a):
        raise OSError("send failed")
    now = {"t": 9000.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    n = _nudge(lk, boom)

    with caplog.at_level("WARNING", logger="lease-keeper"):
        n.maybe_nudge("100.64.4.7", "100.64.4.1")         # first failure -> WARNING
        n._next_due_at = 0.0
        n.maybe_nudge("100.64.4.7", "100.64.4.1")         # within the window -> throttled
        assert len([r for r in caplog.records if "ARP nudge failed" in r.getMessage()]) == 1
        now["t"] += lk.POLICY_PROBLEM_LOG_INTERVAL + 1
        n._next_due_at = 0.0
        n.maybe_nudge("100.64.4.7", "100.64.4.1")         # window passed -> warns again

    assert len([r for r in caplog.records if "ARP nudge failed" in r.getMessage()]) == 2


@pytest.mark.parametrize("failure", [(TypeError("a bug"), True), (OSError("send failed"), False)])
def test_a_failed_nudge_send_shows_a_traceback_only_for_a_bug(lk, caplog, failure):
    # The nudge keeps running past any failure, but a bug must not read like a send
    # that the network refused: it carries its traceback, an expected OSError does not.
    error, traceback = failure

    def fail(*_a):
        raise error
    n = _nudge(lk, fail)

    with caplog.at_level("WARNING", logger="lease-keeper"):
        n.maybe_nudge("100.64.4.7", "100.64.4.1")

    (line,) = [r for r in caplog.records if "ARP nudge failed" in r.getMessage()]
    assert bool(line.exc_info) is traceback


def test_a_wall_clock_set_back_does_not_stop_the_nudges(lk, monkeypatch):
    # ntpd's first step after a boot can be hours back.
    keeper = _nudge_keeper(lk)
    clock = {"wall": 1_800_000_000.0, "mono": 500.0}
    monkeypatch.setattr(lk.time, "time", lambda: clock["wall"])
    monkeypatch.setattr(lk.time, "monotonic", lambda: clock["mono"])
    sent = []
    keeper._nudge._capture = types.SimpleNamespace(send_arp_request=lambda *a: sent.append(a))

    keeper._maybe_arp_nudge()
    clock["wall"] -= 7200
    keeper._maybe_arp_nudge()
    assert len(sent) == 1, "not due yet"

    clock["mono"] += keeper._nudge.interval
    keeper._maybe_arp_nudge()
    assert len(sent) == 2
    assert keeper._nudge.last_nudge_at == clock["wall"], "the status page's stamp is wall time"
