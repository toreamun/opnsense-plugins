"""A master holding a lease: the T1 wait, RENEW, the REBIND window, a late wake and the
lines a renewal logs. The lease's timers and clock are in test_lease_timing.py."""
# pylint: disable=protected-access, missing-function-docstring
import itertools
import logging
import sys
import time

import pytest
from keeper_helpers import (
    _TICK,
    _clock_keeper,
    _fake_clock,
    _keeper,
    _messages,
    _nudge_keeper,
    _peer_ack,
    _rebind_window_keeper,
    _RecordingReconciler,
    _reply,
)
from leasekeeper.keeper import _UnboundWait


def test_hold_returns_early_for_asap_renew(lk):
    keeper = _nudge_keeper(lk)
    keeper._role._early_renew_armed = True
    start = time.time()
    assert keeper._bound_lease_pass()._wait_for_t1(60) is True   # returns as if T1 elapsed -> caller renews
    assert time.time() - start < 2
    assert keeper._role._early_renew_armed is False


def test_demotion_during_t1_wait_skips_renew(lk, monkeypatch):
    # Losing master during the T1 wait must not renew now (that transmit would flap
    # the segment); the next _maintain_step handles the node passively.
    k = _keeper(lk, vhid=254, default_route_mode="off")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)    # master at the top gate

    def hold(_pass, _secs):
        k._role.last_known_master = False               # demoted during the wait
        return True

    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", hold)
    renews = []
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: renews.append(1) or True)

    k._maintain_step()
    assert not renews


def test_demotion_during_rebind_stops_transmit(lk, monkeypatch):
    # A demotion mid-REBIND stops transmitting: the T1 renew attempt is made while
    # still master, but once the role poll reads backup the loop returns before the
    # rebind renew.
    k = _keeper(lk, vhid=254, default_route_mode="off")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._role.last_known_master = True
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _secs: True)     # T1 elapsed, still master
    monkeypatch.setattr(k._dhcp.binding, "renewal_times", lambda: (1, 4, "server"))

    def sleep(*_a, **_kw):
        k._probe_carp_master = lambda: False                      # demoted during REBIND
        return True
    monkeypatch.setattr(k, "_wait_and_serve", sleep)
    renews = []
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: renews.append(kw.get("rebind", False)) or False)

    k._maintain_step()
    assert renews == [False]                       # only the T1 attempt; no rebind renew after demotion


def test_acquire_cancels_a_pending_renew(lk, monkeypatch):
    # A fresh DORA supersedes a pending early renew (e.g. from a promotion that
    # landed while unbound), so _acquire_step clears it; otherwise the bound path
    # would immediately renew the just-acquired lease -- a redundant vMAC transmit.
    k = _keeper(lk, vhid=254)
    k._role._early_renew_armed = True
    monkeypatch.setattr(k, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", lambda *a, **kw: True)   # DORA succeeds
    monkeypatch.setattr(k, "_maybe_arp_nudge", lambda *a, **kw: None)

    k._acquire_step()
    assert k._role._early_renew_armed is False


def test_the_bound_line_names_the_gateway_of_the_lease_just_taken(lk, monkeypatch, caplog):
    # A new lease without option 3 has no gateway of its own; the line must not show the
    # previous lease's router, which the binding keeps across leases (last_router) as a
    # hint for the nudge and follow.
    k = _keeper(lk, vhid=254)
    k._dhcp.binding.last_router = "192.0.2.1"          # from the lease before

    def acquire(*_a, **_kw):
        b = k._dhcp.binding
        b.yiaddr, b.server_id, b.lease_router = "192.0.2.10", "192.0.2.2", None
        b.acquired_at = time.monotonic()
        return True

    monkeypatch.setattr(k, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", acquire)
    monkeypatch.setattr(k, "_maybe_arp_nudge", lambda *a, **kw: None)
    caplog.set_level(logging.INFO)

    k._acquire_step()
    bound = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DHCP BOUND")]
    assert len(bound) == 1 and "gw=?" in bound[0] and "192.0.2.1," not in bound[0]


def test_the_bound_line_names_the_address_gateway_and_prefix_of_the_lease(lk, monkeypatch, caplog):
    k = _keeper(lk, vhid=254)

    def acquire(*_a, **_kw):
        b = k._dhcp.binding
        b.yiaddr, b.server_id, b.lease_router, b.last_mask_bits = "192.0.2.10", "192.0.2.2", "192.0.2.1", 24
        b.acquired_at = time.monotonic()
        return True

    monkeypatch.setattr(k, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", acquire)
    monkeypatch.setattr(k, "_maybe_arp_nudge", lambda *a, **kw: None)
    caplog.set_level(logging.INFO)

    k._acquire_step()
    (bound,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DHCP BOUND")]
    assert bound.startswith("DHCP BOUND 192.0.2.10 ")
    assert "server=192.0.2.2, gw=192.0.2.1, mask=/24)" in bound


def test_the_bound_line_says_when_the_lease_is_renewed_and_when_it_ends(lk, monkeypatch, caplog):
    # A lease of three days ends at the time of day it began: without a date that reads as now.
    k = _keeper(lk, vhid=254)
    noon = time.mktime((2026, 12, 25, 12, 0, 0, 0, 0, -1))
    monkeypatch.setattr(time, "time", lambda: noon)
    monkeypatch.setattr(time, "monotonic", lambda: 5000.0)

    def acquire(*_a, **_kw):
        b = k._dhcp.binding
        b.yiaddr, b.lease_time, b.acquired_at = "192.0.2.10", 259200, 5000.0
        return True

    monkeypatch.setattr(k, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", acquire)
    monkeypatch.setattr(k, "_maybe_arp_nudge", lambda *a, **kw: None)
    caplog.set_level(logging.INFO)

    k._acquire_step()
    (bound,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DHCP BOUND")]
    assert "(lease=259200s, renews ~27 Dec 00:00, expires ~28 Dec 12:00, server=" in bound


def test_acquire_step_asks_for_the_wait_that_fits(lk, monkeypatch):
    # No carrier: hold for the link (no backoff growth). A failed DORA: back off.
    k = _keeper(lk, vhid=254)
    monkeypatch.setattr(k, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: False)
    assert k._acquire_step() is _UnboundWait.CARRIER_WAIT

    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", lambda *a, **kw: False)
    assert k._acquire_step() is _UnboundWait.BACKOFF


def test_demotion_makes_a_pending_renew_inert(lk):
    # A demotion must not let a pending early renew fire (a backup must not renew).
    # The latch is role-gated rather than cleared by hand: after a demotion it reads as
    # not-pending (and the hold loop will not consume it), so it cannot wake the passive
    # sleep or renew from the shared vMAC; a later promotion re-arms it.
    k = _keeper(lk, vhid=254)
    k._role.last_known_master = True         # currently master
    k._role._early_renew_armed = True         # a renew was pending

    k._role.poll(False)            # CARP demotes us to backup
    assert k._role.last_known_master is False
    assert k._role._early_renew_armed is True  # deliberately LEFT set (not hand-cleared)...
    assert k._role.renew_pending() is False  # ...but role-gated inert while backup...
    assert k._role.take_renew() is False     # ...and the hold loop will not consume it


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_wait_for_t1_tick_drives_default_route_reconcile(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True
    k._wait_and_serve = lambda _s: True   # one chunk, no real sleep
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"

    k._bound_lease_pass()._wait_for_t1(1)
    assert (True, True, "100.64.4.1") in rec.calls


def test_maintain_step_head_installs_when_bound(lk, monkeypatch):
    # Once bound, the loop head installs the default by role. A fresh acquire's
    # immediacy comes from run() re-entering _maintain_step at once after the bind,
    # so no separate per-acquire reconcile is needed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True
    k._dhcp.binding.renewal_times = lambda: (0, 100, "test")

    # stop right after the head reconcile
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _s: False)
    k._dhcp.binding.yiaddr = "100.64.4.7"      # bound (as if the acquire just completed)
    k._dhcp.binding.lease_router = "100.64.4.1"

    k._maintain_step()
    assert rec.calls == [(True, True, "100.64.4.1")]   # installed by role at the head


def test_rebind_loop_drives_default_route_reconcile(lk, monkeypatch):
    # The retry loop (after a failed RENEW) reconciles the default per iteration too --
    # the periodic fallback the T1 wait has -- so a failover during
    # that degraded window converges even if its SIGUSR2 edge is missed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None

    # skip the T1 wait (its own reconcile too)
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _s: True)
    clock = _fake_clock(monkeypatch)
    k._wait_and_serve = lambda secs: clock.update(now=clock["now"] + secs) or True   # one pause, no real sleep
    k._dhcp.binding.acquired_at = clock["now"]
    k._dhcp.binding.renewal_times = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._dhcp.renew = lambda rebind=False: bool(rebind)  # RENEW fails; first REBIND attempt succeeds

    k._maintain_step()
    assert (True, True, "100.64.4.1") in rec.calls   # reconciled inside the REBIND loop


def test_rebind_loop_keeps_nudging_the_gateway(lk, monkeypatch):
    # #128: the REBIND loop (T1..T2, hours on a long lease) ran the heartbeat and the
    # role poll but never the ARP nudge, so a master stuck in REBIND sent no periodic
    # nudges at all; only the manual button reached the gateway. The loop now runs the
    # shared maintenance tick: nudges go out at the configured interval, no faster.
    k, _clock, sends, _rebinds = _rebind_window_keeper(lk, monkeypatch, window=120)
    k._maintain_step()
    assert len(sends) >= 3                                     # ~every 30 s over 120 s
    assert all(b - a >= 30 for a, b in itertools.pairwise(sends))  # paced, not per step


def test_rebind_window_is_wall_time_not_the_sum_of_sleeps(lk, monkeypatch):
    # Each unanswered exchange takes time too. Counting only the sleeps stretched the
    # T1..T2 window to nearly twice its length, past the lease's expiry, and with the
    # nudge running there, ARP for an address that was no longer ours.
    k, clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=200)
    t1_at = clock["now"]
    k._maintain_step()
    assert rebinds                                          # it did REBIND
    assert all(at < t1_at + 200 for at in rebinds)          # never after the window
    assert k._dhcp.binding.yiaddr is None                   # and gave the lease up at its end
    assert clock["now"] <= t1_at + 200 + 18                 # at most one exchange in flight


def test_a_lease_taken_during_the_rebind_ends_the_rebind_of_the_old_one(lk, monkeypatch):
    # The REBIND loop's sleep can adopt a lease of its own (follow mode: the peer's ACK,
    # observed, FollowPolicy.process_peer_ack). The loop must not then give that new lease
    # up at the old lease's deadline, nor keep rebinding as if the old one were running out.
    k, clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=60)
    adopted = []

    def sleep(secs, **_kw):          # as _wait_and_serve: the observation is taken in it
        clock["now"] += secs
        if not adopted:
            adopted.append(1)
            k._dhcp.adopt(_reply(lk, lk.ACK, "100.64.4.60", lease=3600))
        return True
    monkeypatch.setattr(k, "_wait_and_serve", sleep)

    k._maintain_step()
    assert adopted
    assert k._dhcp.binding.yiaddr == "100.64.4.60"          # kept, not expired
    assert not rebinds                                       # no REBIND after the new lease


def test_rebind_stops_on_a_committed_demotion_despite_a_failed_probe(lk, monkeypatch):
    # SIGUSR2 during the REBIND sleep commits the demotion (last_known_master=False); if the
    # tick's own probe then fails (None), the loop must keep the last known role, as
    # the _maintain_step gate does, and not REBIND from the backup.
    k, _clock, sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=60)
    k._probe_carp_master = lambda: True                 # master at the step's gate

    def sleep(_secs, **_kw):
        k._role.poll(False)                             # the SIGUSR2 re-check saw backup
        k._probe_carp_master = lambda: None             # ... then the next probe fails
        return True
    monkeypatch.setattr(k, "_wait_and_serve", sleep)

    k._maintain_step()
    assert not rebinds
    assert not sends


def test_stop_during_rebind_is_not_an_expiry(lk, monkeypatch, caplog):
    # A keeper stopped (or restarted) while in REBIND logged "DHCP lease expired" and
    # dropped a lease that was still valid, which misled the reader of the log (#128).
    k, _clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=200)

    def sleep(_secs, **_kw):
        k._signals.request_stop()
        return False
    monkeypatch.setattr(k, "_wait_and_serve", sleep)

    with caplog.at_level(logging.DEBUG):
        k._maintain_step()
    assert not rebinds
    assert "expired" not in caplog.text
    assert k._dhcp.binding.yiaddr is not None


def test_stop_during_the_t1_renew_starts_no_rebind(lk, monkeypatch, caplog):
    # The stop cuts the RENEW exchange short: it did not fail, and no REBIND follows.
    k, _clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=200)

    def renew(rebind=False):
        if rebind:
            rebinds.append(1)
        k._signals.request_stop()
        return False
    monkeypatch.setattr(k._dhcp, "renew", renew)

    with caplog.at_level(logging.DEBUG):
        k._maintain_step()
    assert not rebinds
    assert "trying REBIND" not in caplog.text
    assert "expired" not in caplog.text
    assert k._dhcp.binding.yiaddr is not None


def test_demotion_during_the_t1_renew_starts_no_rebind(lk, monkeypatch, caplog):
    # Same for a demotion: the maintain loop takes the passive path at once.
    k, _clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=200)
    k._probe_carp_master = lambda: True

    def renew(rebind=False):
        if rebind:
            rebinds.append(1)
        k._probe_carp_master = lambda: False
        return False
    monkeypatch.setattr(k._dhcp, "renew", renew)

    with caplog.at_level(logging.DEBUG):
        k._maintain_step()
    assert not rebinds
    assert "trying REBIND" not in caplog.text
    assert k._dhcp.binding.yiaddr is not None       # kept for the next promotion


def test_brief_demotion_during_the_t1_renew_still_renews_soon(lk, monkeypatch):
    # Backup for one probe, then master again: the demotion must be committed, so the
    # return to master arms the early renew. Otherwise the loop would wait out a whole
    # new T1 on a lease that is already at T1, and the lease could run out.
    k, _clock, _sends, _rebinds = _rebind_window_keeper(lk, monkeypatch, window=200)
    roles = iter([True, False])             # the step's gate, then after the RENEW
    k._probe_carp_master = lambda: next(roles, True)

    k._maintain_step()
    assert k._role.last_known_master is False

    k._role.poll()                          # master again
    assert k._role.renew_pending()


def test_renew_nak_leaves_binding_for_head_to_withdraw(lk, monkeypatch):
    # A DHCPNAK at T1 forgets the binding and must NOT enter the REBIND loop still
    # advertising the default; the next _maintain_step is then unbound and its loop
    # head withdraws.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _s: True)
    k._acquire_step = lambda: None              # isolate the head on the unbound re-entry
    k._dhcp.binding.renewal_times = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    rebinds = {"n": 0}

    def fake_renew(rebind=False):
        if rebind:
            rebinds["n"] += 1
            return False
        k._dhcp.forget_binding()   # a NAK forgets the binding
        return False
    k._dhcp.renew = fake_renew

    k._maintain_step()                          # bound: head installs, then RENEW NAK
    assert k._dhcp.binding.yiaddr is None        # NAK cleared it
    assert rebinds["n"] == 0                      # never entered the REBIND loop

    k._maintain_step()                          # unbound: head withdraws
    assert (False, False, "100.64.4.1") in rec.calls


def test_rebind_nak_leaves_binding_for_head_to_withdraw(lk, monkeypatch):
    # A NAK during the REBIND window likewise forgets the binding; the next
    # _maintain_step is unbound and its loop head withdraws, rather than spinning
    # REBIND to the expiry with the default still installed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _s: True)
    clock = _fake_clock(monkeypatch)
    k._wait_and_serve = lambda secs: clock.update(now=clock["now"] + secs) or True
    k._dhcp.binding.acquired_at = clock["now"]
    k._acquire_step = lambda: None              # isolate the head on the unbound re-entry
    k._dhcp.binding.renewal_times = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"

    def fake_renew(rebind=False):
        if not rebind:
            return False       # RENEW at T1 times out -> enter the REBIND loop
        k._dhcp.forget_binding()       # the first REBIND attempt gets a NAK
        return False
    k._dhcp.renew = fake_renew

    k._maintain_step()                          # bound -> REBIND -> NAK forgets the binding
    assert k._dhcp.binding.yiaddr is None

    k._maintain_step()                          # unbound: head withdraws
    assert (False, False, "100.64.4.1") in rec.calls


def test_renew_changed_gateway_reconciled_by_next_head(lk, monkeypatch):
    # A renew that carries a new option-3 gateway is picked up by the loop-head
    # reconcile on the next _maintain_step entry (run() re-enters at once), so a
    # gateway change hits the FIB promptly, not only at the next per-tick poll.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._default_reconciler = rec
    k._probe_carp_master = lambda: True
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _s: True)
    k._dhcp.binding.renewal_times = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"

    def fake_renew(_rebind=False):
        k._dhcp.binding.lease_router = "100.64.4.9"   # the renewal carries a new gateway
        return True
    k._dhcp.renew = fake_renew

    k._maintain_step()   # head reconciles the OLD gw; renew then changes it to NEW
    k._maintain_step()   # head reconciles the NEW gw
    assert (True, True, "100.64.4.9") in rec.calls


def test_renew_unchanged_is_debug_changed_is_info_with_delta(lk, caplog):
    # a steady renew (nothing changed) drops to DEBUG so a short lease does not fill
    # the log; a renew that moves the gateway logs at INFO stating what changed.
    k = _keeper(lk)
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None
    b = k._dhcp.binding
    b.yiaddr, b.lease_time, b.lease_router = "100.64.4.7", 300, "100.64.4.1"
    b.server_t1 = b.server_t2 = None
    prior = k._lease_facts()

    with caplog.at_level("DEBUG", logger="lease-keeper"):
        k._on_lease_extended(lk.Phase.RENEW, prior)     # unchanged -> DEBUG
        b.lease_router = "100.64.4.9"                   # the renewal carries a new gateway
        k._on_lease_extended(lk.Phase.RENEW, prior)     # changed -> INFO

    renew_lines = [r for r in caplog.records if "RENEW ok" in r.getMessage()]
    assert [r.levelname for r in renew_lines] == ["DEBUG", "INFO"]
    assert any("gw 100.64.4.1->100.64.4.9" in r.getMessage() for r in renew_lines)


def test_rebind_always_logs_info(lk, caplog):
    # a REBIND is recovery from a failed renew -- notable even if nothing changed.
    k = _keeper(lk)
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None
    b = k._dhcp.binding
    b.yiaddr, b.lease_time, b.lease_router = "100.64.4.7", 300, "100.64.4.1"
    prior = k._lease_facts()

    with caplog.at_level("DEBUG", logger="lease-keeper"):
        k._on_lease_extended(lk.Phase.REBIND, prior)
    rebind = [r for r in caplog.records if "REBIND ok" in r.getMessage()]
    assert [r.levelname for r in rebind] == ["INFO"]


def test_renew_lease_length_change_stays_debug(lk, caplog):
    # the lease length is deliberately not compared (servers jitter option 51 by a
    # second or two each renew; a live ISP oscillated 295<->296), so a renew that
    # changes only the lease length stays at DEBUG with no "[lease ...]" delta --
    # neither the 1s wobble nor even a large change promotes it to INFO.
    k = _keeper(lk)
    k._publish_heartbeat = lambda: None
    k._maybe_arp_nudge = lambda *_a, **_k: None
    b = k._dhcp.binding
    b.yiaddr, b.lease_router, b.server_t1, b.server_t2 = "100.64.4.7", "100.64.4.1", None, None
    b.lease_time = 296
    prior = k._lease_facts()

    b.lease_time = 295                                   # a 1-second wobble
    assert k._lease_change_summary(prior) == ""
    b.lease_time = 600                                   # even a large lease change
    assert k._lease_change_summary(prior) == ""          # is still not a "change"

    with caplog.at_level("DEBUG", logger="lease-keeper"):
        k._on_lease_extended(lk.Phase.RENEW, prior)
    renew = [r for r in caplog.records if "RENEW ok" in r.getMessage()]
    assert [r.levelname for r in renew] == ["DEBUG"]
    assert "->" not in renew[0].getMessage()             # no spurious [lease ...] delta


def _record_rebinds(k):
    """k.rebinds: the rebind flag of every renew() call (False: RENEW, True: REBIND)."""
    k.rebinds = []
    renew = k._dhcp.renew
    k._dhcp.renew = lambda rebind=False: k.rebinds.append(rebind) or renew(rebind=rebind)


# ---- A renewal that starts late, and the counts of a renewal round ----
# A main loop that wakes after T2 (a hung ifconfig, a paused VM) still holds a valid
# lease until it expires: it goes straight to REBIND and sends at least one before it
# gives the lease up, also when the stall comes inside the REBIND loop. Once the lease
# has expired nothing more is sent for it, and the REBIND window never runs past the
# expiry. The counts of a renewal round are read on the main
# thread while the capture thread adds to them, are taken only while the round is open,
# and count a REQUEST only when it was sent.


def test_a_late_wake_past_t2_rebinds_at_once_and_until_the_lease_expires(lk, monkeypatch, caplog):
    # Lease 600 s: T2 at 525 s, expiry at 600 s. The loop wakes at 540 s.
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 540
    _record_rebinds(k)

    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert k.rebinds and all(k.rebinds)              # straight to REBIND, no RENEW first
    assert k.exchanges[0] <= k.t0 + 540 + _TICK
    assert k.exchanges[0] < k.t0 + 600
    assert k._dhcp.binding.yiaddr is None
    assert len(_messages(caplog, "past T2", logging.WARNING)) == 1
    assert _messages(caplog, "DHCP lease expired", logging.ERROR)


def test_a_late_wake_on_a_short_lease_still_rebinds_before_the_expiry(lk, monkeypatch):
    # Lease 60 s: T2 at 52 s. Woken at 55 s, a RENEW first (9 s) would leave no REBIND.
    k, clock = _clock_keeper(lk, monkeypatch, lease=60)
    clock["now"] = k.t0 + 55
    _record_rebinds(k)
    k._maintain_step()
    assert k.rebinds == [True] and k.exchanges[0] < k.t0 + 60


def test_a_stall_inside_the_rebind_loop_still_gets_one_rebind(lk, monkeypatch):
    # The RENEW at T1 (300 s) fails; the first REBIND sleep stalls until 560 s, past T2
    # (525 s) but before the expiry (600 s). One REBIND goes out before the lease is dropped.
    k, clock = _clock_keeper(lk, monkeypatch)
    stalled = []

    def stall():
        if k.exchanges and not stalled:
            stalled.append(True)
            clock["now"] = k.t0 + 560
    k.on_sleep = stall

    k._maintain_step()
    assert len(k.exchanges) == 2
    assert k.t0 + 560 <= k.exchanges[1] < k.t0 + 600
    assert k._dhcp.binding.yiaddr is None


def test_a_late_wake_past_t2_is_extended_by_its_rebind(lk, monkeypatch):
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 540
    k.replies.append(k.ack)                          # the REBIND is answered
    k.on_sleep = k._signals.request_stop
    _record_rebinds(k)

    k._maintain_step()
    assert k.rebinds == [True] and k._dhcp.binding.yiaddr == "100.64.4.7"
    assert not k._dhcp.renewal_round.active


def test_a_demotion_during_the_late_rebind_keeps_the_lease_and_sends_nothing(lk, monkeypatch, caplog):
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 540
    k._probe_carp_master = lambda: len(k.exchanges) < 1   # a backup from the REBIND on
    _record_rebinds(k)

    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert k.rebinds == [True]
    assert k.requests == [k.t0]                            # the REBIND sent nothing
    assert k._dhcp.binding.yiaddr == "100.64.4.7"          # kept for the next promotion
    assert not _messages(caplog, "DHCP lease expired", logging.ERROR)
    assert not _messages(caplog, "DHCP lease given up", logging.ERROR)


def test_a_wake_after_the_expiry_sends_nothing_for_the_dead_lease(lk, monkeypatch, caplog):
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 610
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert k.exchanges == [] and k.requests == [k.t0]
    assert k._dhcp.binding.yiaddr is None
    assert len(_messages(caplog, "DHCP lease expired", logging.ERROR)) == 1


def test_an_early_renew_never_rebinds_past_the_expiry(lk, monkeypatch):
    # A known lease clock and an armed early renew at 500 s: the retries end at the expiry,
    # 600 s, however long after the renew that is.
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 500
    k._role.request_renew()

    k._maintain_step()
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT
    assert len(k.exchanges) >= 2
    assert all(at < k.t0 + 600 for at in k.exchanges)
    assert k._dhcp.binding.yiaddr is None and clock["now"] < k.t0 + 600 + exchange + _TICK


def _record_forgets(k, clock):
    """k.forgot_at: the clock time of each forget_binding() call."""
    k.forgot_at = []
    forget_binding = k._dhcp.forget_binding
    k._dhcp.forget_binding = lambda: k.forgot_at.append(clock["now"]) or forget_binding()


def test_no_request_and_no_reply_wait_runs_past_the_expiry_on_a_late_wake(lk, monkeypatch):
    # Lease 60 s, woken at 57 s: after the 2 s tick the owed REBIND starts at 59 s, but its
    # retries (3 s apart) would carry the ciaddr of a lease that ran out at 60 s.
    k, clock = _clock_keeper(lk, monkeypatch, lease=60)
    clock["now"] = k.t0 + 57
    _record_forgets(k, clock)

    k._maintain_step()
    assert len(k.exchanges) == 1 and len(k.requests) == 2   # the one REBIND, one REQUEST
    assert all(at < k.t0 + 60 for at in k.requests)
    assert k.forgot_at and k.forgot_at[0] <= k.t0 + 60 + _TICK   # its reply wait ended at the expiry


def test_no_request_of_an_early_renew_goes_out_past_the_expiry(lk, monkeypatch):
    # Lease 600 s, an early renew armed at 595 s: three REQUESTs 3 s apart would reach 601 s.
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 595
    k._role.request_renew()

    k._maintain_step()
    assert len(k.requests) >= 2
    assert all(at < k.t0 + 600 for at in k.requests)
    assert k._dhcp.binding.yiaddr is None


def test_a_renewal_of_a_lease_of_unknown_age_sends_all_its_attempts(lk, monkeypatch):
    # After a backup spell the lease's age is unknown: no expiry to stop at, so the
    # exchange runs its full RENEW_ATTEMPTS as before.
    k, _clock = _clock_keeper(lk, monkeypatch)
    k._dhcp.binding.acquired_at = None
    assert k._dhcp.renew() is False
    assert len(k.requests) == 1 + lk.RENEW_ATTEMPTS


def test_an_unbound_sleep_ends_when_the_link_returns(lk, monkeypatch):
    # Unbound, the sleep polls the carrier every LINK_POLL_INTERVAL seconds and ends at a
    # down->up edge so the keeper re-acquires at once; the passive-backup hold does not poll.
    k = _nudge_keeper(lk, arp_nudge_interval=30, vhid=254, default_route_mode="off")
    clock = _fake_clock(monkeypatch)
    keeper_mod = sys.modules["leasekeeper.keeper"]

    def one_second(_r, _w, _x, timeout):
        clock["now"] += timeout
        return [], [], []
    monkeypatch.setattr(keeper_mod.select, "select", one_second)
    k._dhcp.binding.yiaddr = None
    polls = []

    def returned():
        polls.append(clock["now"])
        return len(polls) == 3
    monkeypatch.setattr(k, "_take_link_return", returned)

    start = clock["now"]
    assert k._wait_and_serve(60) is True
    assert k._link.returned is True
    assert [round(at - start) for at in polls] == [0, lk.LINK_POLL_INTERVAL, 2 * lk.LINK_POLL_INTERVAL]

    polls.clear()
    k._link.returned = False
    assert k._wait_and_serve(10, poll_link=False) is True
    assert not polls and k._link.returned is False


def test_a_rebind_window_follows_a_lease_adopted_during_the_t1_wait(lk, monkeypatch):
    # A follow adopts a new lease 100 s into the T1 wait: the REBIND window ends at the
    # new lease's T2 (625 s), not the old one's (525 s).
    k, clock = _clock_keeper(lk, monkeypatch)
    moved = []

    def adopt():
        if clock["now"] >= k.t0 + 100 and not moved:
            moved.append(True)
            k._dhcp.binding.acquired_at = k.t0 + 100
    k.on_sleep = adopt

    k._maintain_step()
    assert k._dhcp.binding.yiaddr is None
    assert clock["now"] >= k.t0 + 625


def test_a_demotion_seen_after_the_renew_ends_its_round(lk, monkeypatch):
    # All three REQUESTs go out as master; the demotion is seen after the exchange.
    k, _clock = _clock_keeper(lk, monkeypatch)
    k._probe_carp_master = lambda: len(k.requests) < 1 + lk.RENEW_ATTEMPTS
    k._maintain_step()
    assert len(k.requests) == 1 + lk.RENEW_ATTEMPTS
    assert k._dhcp.binding.yiaddr == "100.64.4.7"
    assert not k._dhcp.renewal_round.active


def test_a_stop_is_not_answered_with_a_pending_early_renew(lk, monkeypatch):
    # A promotion armed the early renew; the stop came first. Nothing is sent.
    k, _clock = _clock_keeper(lk, monkeypatch)
    k._role.request_renew()
    k._signals.request_stop()
    k._maintain_step()
    assert k.exchanges == [] and k.requests == [k.t0]
    assert k._role.renew_pending()                   # kept for after a restart of the step


def test_an_early_renew_that_fails_says_so_rather_than_t1(lk, monkeypatch, caplog):
    k, _clock = _clock_keeper(lk, monkeypatch)
    k._role.request_renew()
    k.on_sleep = k._signals.request_stop

    with caplog.at_level("WARNING", logger="lease-keeper"):
        k._maintain_step()
    failed = _messages(caplog, "RENEW failed", logging.WARNING)
    assert len(failed) == 1 and "early" in failed[0] and "at T1" not in failed[0]


def test_round_summary_counts_replies_by_kind(lk):
    r = lk.RoundTally()
    r.requests = 3
    for mtype in (lk.ACK, lk.NAK, lk.OFFER, lk.ACK):
        r.count_reply(mtype)
    assert r.summary() == "3 REQUESTs, 1 OFFER, 2 ACK, 1 NAK"


def test_replies_outside_a_renewal_round_are_not_counted(lk, monkeypatch):
    k, _clock = _clock_keeper(lk, monkeypatch)
    before = k._dhcp.renewal_round.summary()
    k._dhcp.feed(_reply(lk, lk.OFFER, "100.64.4.7"))
    k._on_dhcp_reply(_peer_ack(lk, "100.64.4.7", xid=k._dhcp.exchange.xid ^ 1))
    assert k._dhcp.renewal_round.summary() == before
