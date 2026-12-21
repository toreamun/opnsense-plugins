"""A master holding a lease: the T1 wait, RENEW, the REBIND window, the lease clock,
a late wake and the lines a renewal logs."""
# pylint: disable=protected-access, missing-function-docstring
import logging
import re
import sys
import time
import types

import pytest

from keeper_helpers import (
    _RecordingReconciler, _ScriptedEvent, _TICK, _client, _clock_keeper, _fake_clock, _keeper, _messages,
    _nudge_keeper, _peer_ack, _rebind_window_keeper, _reply)


def test_hold_returns_early_for_asap_renew(lk):
    keeper = _nudge_keeper(lk)
    keeper._role._renew_asap = True
    start = time.time()
    assert keeper._bound_lease_pass().hold_lease(60) is True   # returns as if T1 elapsed -> caller renews
    assert time.time() - start < 2
    assert keeper._role._renew_asap is False


def test_demotion_during_t1_wait_skips_renew(lk, monkeypatch):
    # Losing master during the T1 wait must not renew now (that transmit would flap
    # the segment); the next _maintain_step handles the node passively.
    k = _keeper(lk, vhid=254, default_route_mode="off")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)    # master at the top gate

    def hold(_pass, _secs):
        k._role.was_master = False                      # demoted during the wait
        return True

    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", hold)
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
    k._role.was_master = True
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)
    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", lambda _pass, _secs: True)     # T1 elapsed, still master
    monkeypatch.setattr(k._dhcp, "timing", lambda: (1, 4, "server"))

    def sleep(*_a, **_kw):
        k._probe_carp_master = lambda: False                      # demoted during REBIND
        return True
    monkeypatch.setattr(k, "_sleep_interruptible", sleep)
    renews = []
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: renews.append(kw.get("rebind", False)) or False)
    k._maintain_step()
    assert renews == [False]                       # only the T1 attempt; no rebind renew after demotion


def test_acquire_clears_renew_asap(lk, monkeypatch):
    # A fresh DORA supersedes a pending renew-asap (e.g. from a promotion that
    # landed while unbound), so _acquire_step clears it; otherwise the bound path
    # would immediately renew the just-acquired lease -- a redundant vMAC transmit.
    k = _keeper(lk, vhid=254)
    k._role._renew_asap = True
    monkeypatch.setattr(k, "_ensure_sniffer", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", lambda *a, **kw: True)   # DORA succeeds
    monkeypatch.setattr(k, "_arp_nudge", lambda *a, **kw: None)
    k._acquire_step()
    assert k._role._renew_asap is False


def test_demotion_makes_renew_asap_inert(lk):
    # A demotion must not let a pending early renew fire (a backup must not renew).
    # The latch is role-gated rather than cleared by hand: after a demotion it reads as
    # not-pending (and the hold loop will not consume it), so it cannot wake the passive
    # sleep or renew from the shared vMAC; a later promotion re-arms it.
    k = _keeper(lk, vhid=254)
    k._role.was_master = True                # currently master
    k._role._renew_asap = True                # a renew was pending
    k._role.poll(False)            # CARP demotes us to backup
    assert k._role.was_master is False
    assert k._role._renew_asap is True        # deliberately LEFT set (not hand-cleared)...
    assert k._role.renew_pending() is False  # ...but role-gated inert while backup...
    assert k._role.take_renew() is False     # ...and the hold loop will not consume it


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_hold_lease_tick_drives_default_route_reconcile(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._sleep_interruptible = lambda _s: True   # one chunk, no real sleep
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._bound_lease_pass().hold_lease(1)
    assert (True, True, "100.64.4.1") in rec.calls


def test_maintain_step_head_installs_when_bound(lk, monkeypatch):
    # Once bound, the loop head installs the default by role. A fresh acquire's
    # immediacy comes from run() re-entering _maintain_step at once after the bind,
    # so no separate per-acquire reconcile is needed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._dhcp.timing = lambda: (0, 100, "test")

    # stop right after the head reconcile
    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", lambda _pass, _s: False)
    k._dhcp.binding.yiaddr = "100.64.4.7"      # bound (as if the acquire just completed)
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._maintain_step()
    assert rec.calls == [(True, True, "100.64.4.1")]   # installed by role at the head


def test_rebind_loop_drives_default_route_reconcile(lk, monkeypatch):
    # The REBIND loop (T1..T2, after a failed RENEW) reconciles the default per
    # iteration too -- the periodic fallback the T1 wait has -- so a failover during
    # that degraded window converges even if its SIGUSR2 edge is missed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None

    # skip the T1 wait (its own reconcile too)
    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", lambda _pass, _s: True)
    k._sleep_interruptible = lambda _s: True     # one REBIND step, no real sleep
    k._dhcp.timing = lambda: (0, 100, "test")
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
    assert all(b - a >= 30 for a, b in zip(sends, sends[1:]))  # paced, not per step


def test_rebind_window_is_wall_time_not_the_sum_of_sleeps(lk, monkeypatch):
    # Each unanswered exchange takes time too. Counting only the sleeps stretched the
    # T1..T2 window to nearly twice its length, past the lease's expiry, and with the
    # nudge running there, ARP for an address that was no longer ours.
    k, clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=200)
    t1_at = clock["now"]
    k._maintain_step()
    assert rebinds                                          # it did REBIND
    assert all(at < t1_at + 200 for at in rebinds)          # never after T2
    assert k._dhcp.binding.yiaddr is None                   # and gave the lease up at T2
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT
    assert clock["now"] <= t1_at + 200 + exchange           # at most one exchange in flight


def test_a_lease_taken_during_the_rebind_ends_the_rebind_of_the_old_one(lk, monkeypatch):
    # The REBIND loop's sleep can adopt a lease of its own (follow mode: the peer's ACK,
    # observed, FollowPolicy.check_observed). The loop must not then give that new lease
    # up at the old lease's deadline, nor keep rebinding as if the old one were running out.
    k, clock, _sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=60)
    adopted = []

    def sleep(secs, **_kw):          # as _sleep_interruptible: the observation is taken in it
        clock["now"] += secs
        if not adopted:
            adopted.append(1)
            k._dhcp.adopt(_reply(lk, lk.ACK, "100.64.4.60", lease=3600))
        return True
    monkeypatch.setattr(k, "_sleep_interruptible", sleep)
    k._maintain_step()
    assert adopted
    assert k._dhcp.binding.yiaddr == "100.64.4.60"          # kept, not expired
    assert not rebinds                                       # no REBIND after the new lease


def test_rebind_stops_on_a_committed_demotion_despite_a_failed_probe(lk, monkeypatch):
    # SIGUSR2 during the REBIND sleep commits the demotion (was_master=False); if the
    # tick's own probe then fails (None), the loop must keep the last known role, as
    # the _maintain_step gate does, and not REBIND from the backup.
    k, _clock, sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=60)
    k._probe_carp_master = lambda: True                 # master at the step's gate

    def sleep(_secs, **_kw):
        k._role.poll(False)                             # the SIGUSR2 re-check saw backup
        k._probe_carp_master = lambda: None             # ... then the next probe fails
        return True
    monkeypatch.setattr(k, "_sleep_interruptible", sleep)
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
    monkeypatch.setattr(k, "_sleep_interruptible", sleep)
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
    assert k._role.was_master is False
    k._role.poll()                          # master again
    assert k._role.renew_pending()


def test_renew_nak_leaves_binding_for_head_to_withdraw(lk, monkeypatch):
    # A DHCPNAK at T1 forgets the binding and must NOT enter the REBIND loop still
    # advertising the default; the next _maintain_step is then unbound and its loop
    # head withdraws.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", lambda _pass, _s: True)
    k._acquire_step = lambda: None              # isolate the head on the unbound re-entry
    k._dhcp.timing = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    rebinds = {"n": 0}

    def fake_renew(rebind=False):
        if rebind:
            rebinds["n"] += 1
            return False
        k._dhcp.expire()   # a NAK forgets the binding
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
    # REBIND to T2 with the default still installed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", lambda _pass, _s: True)
    k._sleep_interruptible = lambda _s: True
    k._acquire_step = lambda: None              # isolate the head on the unbound re-entry
    k._dhcp.timing = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"

    def fake_renew(rebind=False):
        if not rebind:
            return False       # RENEW at T1 times out -> enter the REBIND loop
        k._dhcp.expire()       # the first REBIND attempt gets a NAK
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
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    monkeypatch.setattr(lk.BoundLeasePass, "hold_lease", lambda _pass, _s: True)
    k._dhcp.timing = lambda: (0, 100, "test")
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
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    b = k._dhcp.binding
    b.yiaddr, b.lease_secs, b.lease_router = "100.64.4.7", 300, "100.64.4.1"
    b.t1_server = b.t2_server = None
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
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    b = k._dhcp.binding
    b.yiaddr, b.lease_secs, b.lease_router = "100.64.4.7", 300, "100.64.4.1"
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
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    b = k._dhcp.binding
    b.yiaddr, b.lease_router, b.t1_server, b.t2_server = "100.64.4.7", "100.64.4.1", None, None
    b.lease_secs = 296
    prior = k._lease_facts()
    b.lease_secs = 295                                   # a 1-second wobble
    assert k._lease_changes(prior) == ""
    b.lease_secs = 600                                   # even a large lease change
    assert k._lease_changes(prior) == ""                 # is still not a "change"
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        k._on_lease_extended(lk.Phase.RENEW, prior)
    renew = [r for r in caplog.records if "RENEW ok" in r.getMessage()]
    assert [r.levelname for r in renew] == ["DEBUG"]
    assert "->" not in renew[0].getMessage()             # no spurious [lease ...] delta


def _timed_client(lk, lease, t1=None, t2=None):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=lease, t1=t1, t2=t2))
    return c


# ---- T1 comes before T2, and T2 before the lease runs out ----
# RFC 2131 4.4.5 (matrix row TMR-2): "T1 MUST be earlier than T2, which, in turn,
# MUST be earlier than the time at which the client's lease will expire." dhclient
# caps the server's values to its defaults. The keeper follows an ordered pair from
# the server and falls back to 0.5 / 0.875 of the lease for a pair that is not.


@pytest.mark.parametrize("lease, t1, t2, expected", [
    (60, 50, 55, (50, 55, "server")),             # no room for the 15 s margin: the pair stands
    (3600, 3600, 3600, (1800, 3150, "derived")),  # both at the expiry
    (600, 400, 300, (300, 525, "derived")),       # T2 before T1
    (600, 590, None, (300, 525, "derived")),      # T1 alone, later than the derived T2
])
def test_timing_keeps_t1_before_t2_before_expiry(lk, lease, t1, t2, expected):
    c = _timed_client(lk, lease, t1, t2)
    got_t1, got_t2, src = c.timing()
    assert 0 < got_t1 < got_t2 < lease
    assert (got_t1, got_t2, str(src)) == expected


def test_timing_is_ordered_for_every_lease_and_server_timer(lk):
    unordered = []
    for lease in (60, 61, 75, 90, 120, 300, 600, 1800, 3600, 7200):
        values = (None, 0, 1, 10, 29, 30, 31, lease // 2, lease - 16, lease - 15, lease - 1,
                  lease, lease + 1, 2 * lease)
        for t1 in values:
            for t2 in values:
                got_t1, got_t2, _src = _timed_client(lk, lease, t1, t2).timing()
                if not 0 < got_t1 < got_t2 < lease:
                    unordered.append((lease, t1, t2, got_t1, got_t2))
    assert not unordered, f"{len(unordered)} unordered, e.g. (lease, t1, t2, got t1, got t2) = {unordered[:5]}"


def test_unordered_server_timers_are_reported_once(lk, caplog):
    # The heartbeat asks for the timing every 30 s: one line per lease, not one per call.
    def rejected():
        return [r for r in caplog.records
                if r.levelno == logging.INFO and "timers" in r.getMessage() and "3600" in r.getMessage()]

    with caplog.at_level("INFO", logger="lease-keeper"):
        ordered = _timed_client(lk, 3600, 600, 1200)
        for _ in range(3):
            ordered.timing()
        assert not rejected()                  # a usable pair is not reported
        c = _timed_client(lk, 3600, 3600, 3600)
        for _ in range(3):
            c.timing()
    assert len(rejected()) == 1


def test_short_server_t1_is_floored_at_30_seconds(lk):
    # guard: passes today. The premise of the kept floors: an ordered pair with a tiny
    # T1 is raised to MIN_T1, and T2 keeps REBIND_MARGIN behind it, so a server (or a
    # spoofed ACK) cannot drive the renewals into a tight broadcast loop.
    want = (lk.MIN_T1, lk.MIN_T1 + lk.REBIND_MARGIN, lk.TimingSource.SERVER)
    assert _timed_client(lk, 600, 10, 20).timing() == want


# ---- The lease runs from the REQUEST that obtained it ----
# RFC 2131 4.4.5 (matrix row TMR-4): "The client records the local time at which the
# DHCPREQUEST message is sent for computation of the lease expiration time", and 4.4.1
# counts the expiry from that time. T1 and T2 are moments on that clock, so the time
# the upkeep between two waits takes, a wait that is woken early and an ACK that comes
# to a retransmission must not move them. dhclient counts from the ACK instead.


def test_t1_is_counted_from_the_request_that_obtained_the_lease(lk, monkeypatch):
    # Lease 600 s, so T1 is 300 s after the REQUEST. Counting the wait in rounds started
    # it at the ACK and added every tick's own time: ten ticks of 2 s made it 322 s.
    k, _clock = _clock_keeper(lk, monkeypatch)
    k.replies.append(k.ack)
    k._maintain_step()
    assert k.t0 + 300 <= k.requests[1] <= k.t0 + 300 + _TICK


def test_a_lease_taken_during_the_t1_wait_is_timed_on_its_own_clock(lk, monkeypatch):
    # The T1 wait can adopt a lease of its own (follow mode: the peer's ACK, observed in
    # the sleep). The wait must not run on to the old lease's T1: a shorter new lease
    # would have run out by then and be given up without a single RENEW.
    k, clock = _clock_keeper(lk, monkeypatch)              # lease 600 s: old T1 at 300 s
    adopted = []

    def adopt_once():
        if not adopted:
            adopted.append(clock["now"])
            k._dhcp.adopt(_reply(lk, lk.ACK, "100.64.4.60", lease=120))   # runs out at +120 s
    k.on_sleep = adopt_once
    k._maintain_step()
    assert adopted
    assert k._dhcp.binding.yiaddr == "100.64.4.60"          # kept, not given up
    assert clock["now"] < adopted[0] + 60                    # back before the new lease's T1


def test_the_lease_is_given_up_at_t2_counted_from_the_request(lk, monkeypatch):
    # No renewal is answered. T2 is 525 s after the REQUEST that obtained the lease, not
    # T2 - T1 after whenever the T1 wait happened to end.
    k, clock = _clock_keeper(lk, monkeypatch)
    k._maintain_step()
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT
    assert len(k.exchanges) > 1                                  # it did REBIND
    assert all(at < k.t0 + 525 for at in k.exchanges)            # never after T2
    assert k._dhcp.binding.yiaddr is None                        # and gave the lease up
    assert clock["now"] <= k.t0 + 525 + exchange + _TICK         # at most one exchange in flight


def test_a_renewed_lease_is_counted_from_the_first_request_of_the_exchange(lk, monkeypatch):
    # The ACK comes to the third REQUEST. All three carry one xid, so the ACK cannot be
    # tied to one of them, and the lease is counted from the first: never longer than
    # the server's own count.
    k, _clock = _clock_keeper(lk, monkeypatch)
    k.replies += [None, None, k.ack]
    k._maintain_step()
    first = k.requests[1]
    assert k.requests[1:] == [first, first + 3, first + 6]
    k.replies.append(k.ack)
    k._maintain_step()
    assert first + 300 <= k.requests[4] <= first + 300 + _TICK


def test_a_wake_up_during_the_t1_wait_does_not_shorten_it(lk, monkeypatch):
    # The wait's own loop runs here, on a select that takes its timeout on the fake
    # clock. Ten wake-ups (an observed ACK, an operator signal) return at once, and
    # each used to count as a whole second of the wait.
    k, clock = _clock_keeper(lk, monkeypatch, real_sleep=True, tick=0)
    wakes = {"left": 10}

    def fake_select(rlist, _w, _x, timeout):
        if wakes["left"]:
            wakes["left"] -= 1
            k._wake_w.send(b"\x00")
            return rlist, [], []
        clock["now"] += timeout
        return [], [], []
    monkeypatch.setattr(sys.modules["leasekeeper.keeper"], "select", types.SimpleNamespace(select=fake_select))
    k.replies.append(k.ack)
    k._maintain_step()
    assert not wakes["left"]
    assert k.t0 + 300 <= k.requests[1] <= k.t0 + 301


def test_an_answered_early_renew_restarts_the_lease_clock(lk, monkeypatch):
    # RFC 2131 4.4.5 lets a client renew before T1 (matrix row REN-6), as the keeper
    # does on a promotion. An answered one is a new lease: its T1 counts from that REQUEST.
    k, clock = _clock_keeper(lk, monkeypatch)

    def promote_after_100s():
        if clock["now"] >= k.t0 + 100 and len(k.requests) == 1:
            k._role.request_renew()
    k.on_sleep = promote_after_100s
    k.replies.append(k.ack)
    k._maintain_step()
    early = k.requests[1]
    assert early < k.t0 + 200                        # well before T1
    k.replies.append(k.ack)
    k._maintain_step()
    assert early + 300 <= k.requests[2] <= early + 300 + _TICK


def test_renew_line_shows_the_expiry_from_the_lease_clock(lk, monkeypatch, caplog):
    # The first REQUEST goes out at hh:mm:57 and the ACK comes 6 s later, in the next
    # minute. The lease ends 600 s after the REQUEST, not 600 s after the log line.
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] += 57 - clock["now"] % 60
    first = clock["now"]
    k.replies += [None, None, k.ack]
    prior = k._lease_facts()
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        assert k._dhcp.renew()
        k._on_lease_extended(lk.Phase.RENEW, prior)
    line = next(r.getMessage() for r in caplog.records if "RENEW ok" in r.getMessage())
    assert f"expires ~{time.strftime('%H:%M', time.localtime(first + 600))}" in line


def test_an_unanswered_early_renew_keeps_todays_retry_window(lk, monkeypatch):
    # guard: passes today. An early renew that gets no answer is retried for T2 - T1
    # (225 s) from that renew and the lease is then given up, although its own T2 is
    # later. Kept as it is on purpose: when the lease is given up is not changed here.
    k, clock = _clock_keeper(lk, monkeypatch)
    k._role.request_renew()
    early = clock["now"]
    k._maintain_step()
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT
    assert k.exchanges[0] == early
    assert len(k.exchanges) > 1
    assert all(at < early + 225 for at in k.exchanges)
    assert k._dhcp.binding.yiaddr is None
    assert early + 225 <= clock["now"] <= early + 225 + exchange + _TICK
    assert clock["now"] < k.t0 + 525                 # before the lease's own T2


def _backup_until(k, clock, until):
    """Hold the keeper as a confirmed CARP backup until `until`, then promote it and run
    the step that sees the promotion. Returns the time of the promotion."""
    k._probe_carp_master = lambda: False
    while clock["now"] < until:
        k._maintain_step()
    assert k.requests == [k.t0]                      # a backup sends nothing
    k._probe_carp_master = lambda: True
    promoted = clock["now"]
    k._maintain_step()
    return promoted


def test_a_backup_spell_makes_the_lease_age_unknown(lk, monkeypatch):
    # guard: passes today. A backup does not see the master's renewals of the shared
    # address, so its own clock says only that the lease was valid at least that long.
    # Promoted 400 s in, its unanswered early renew is retried for the usual T2 - T1,
    # past the T2 of the lease it bound itself (525 s), not cut off there.
    k, clock = _clock_keeper(lk, monkeypatch)
    promoted = _backup_until(k, clock, k.t0 + 400)
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT
    assert k.exchanges[0] == promoted
    assert k.exchanges[-1] > k.t0 + 525
    assert promoted + 225 <= clock["now"] <= promoted + 225 + exchange + _TICK
    assert k._dhcp.binding.yiaddr is None


def test_a_promoted_node_with_an_old_binding_renews_at_once(lk, monkeypatch, caplog):
    # guard: passes today. Backup for longer than the whole lease: on promotion the
    # kept binding is renewed at once and retried for the usual window, and the lease
    # is given up only when that window is out (matrix rows TMR-5 and REN-6).
    k, clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        promoted = _backup_until(k, clock, k.t0 + 1000)
    assert k.exchanges[0] == promoted
    assert len(k.exchanges) > 1
    given_up = [r.created for r in caplog.records if "lease given up" in r.getMessage()]
    assert len(given_up) == 1 and given_up[0] >= promoted + 225


def test_an_infinite_lease_has_a_usable_clock(lk, monkeypatch):
    # guard: passes today. RFC 2131 3.3 (matrix row TMR-15): a lease time of 0xffffffff
    # is infinity. Its timers are ordered and the T1 wait starts without raising.
    k, _clock = _clock_keeper(lk, monkeypatch, lease=0xffffffff)
    t1, t2, _src = k._dhcp.timing()
    assert 0 < t1 < t2 < 0xffffffff
    k.on_sleep = k._signals.request_stop
    k._maintain_step()
    assert k.requests == [k.t0] and k._dhcp.binding.yiaddr == "100.64.4.7"


def test_the_failure_lines_count_requests_and_replies(lk, monkeypatch, caplog):
    # Nothing answers from T1 to T2. Both lines say how much was sent into the silence.
    k, _clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        k._maintain_step()
    failed = _messages(caplog, "failed at T1", logging.WARNING)
    given_up = _messages(caplog, "DHCP lease given up", logging.ERROR)
    assert len(failed) == 1 and len(given_up) == 1
    assert re.search(rf"\({lk.RENEW_ATTEMPTS} REQUESTs, no reply\)", failed[0])
    assert re.search(rf"\({len(k.requests) - 1} REQUESTs, no reply since", given_up[0])


def test_a_lease_given_up_at_t2_is_not_logged_as_expired(lk, monkeypatch, caplog):
    # Lease 600 s, nothing answers: REBIND ends at T2 (525 s) and the lease is given up
    # with about 75 s of it left. The line said "DHCP lease expired" for a lease that
    # was still valid; it says what happened and how much was left.
    k, clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        k._maintain_step()
    assert k._dhcp.binding.yiaddr is None
    left = k.t0 + 600 - clock["now"]
    assert 0 < left <= 75
    assert not _messages(caplog, "lease expired", logging.ERROR)
    [line] = _messages(caplog, "given up", logging.ERROR)
    assert line.startswith("DHCP lease given up at the end of its REBIND window, "
                           f"{int(left)}s before it expires (")
    assert line.endswith(f"since the renewal began) -- re-acquiring (back to {lk.Phase.DORA})")


def test_a_lease_of_unknown_age_given_up_says_its_expiry_is_unknown(lk, monkeypatch, caplog):
    # Backup past the whole lease: its age is forgotten, so when the window from the
    # promotion closes the keeper cannot say whether the lease has expired.
    k, clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        _backup_until(k, clock, k.t0 + 1000)
    assert k._dhcp.binding.yiaddr is None
    assert not _messages(caplog, "lease expired", logging.ERROR)
    [line] = _messages(caplog, "given up", logging.ERROR)
    assert line.startswith("DHCP lease given up at the end of its REBIND window, its expiry unknown (")


def test_a_rebind_window_cut_at_the_expiry_ends_as_an_expiry(lk, monkeypatch, caplog):
    # An early renew at 560 s: its window is cut at the expiry (600 s), and when it
    # closes the lease has run out: that line still says "expired".
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 560
    k._role.request_renew()
    with caplog.at_level("ERROR", logger="lease-keeper"):
        k._maintain_step()
    assert clock["now"] >= k.t0 + 600
    assert not _messages(caplog, "given up", logging.ERROR)
    assert len(_messages(caplog, "DHCP lease expired (", logging.ERROR)) == 1


def test_rebind_reports_progress_at_info_at_most_every_15_minutes(lk, monkeypatch, caplog):
    # A 4 hour lease: T1 at 2 h, T2 at 3.5 h, and 90 minutes of unanswered REBINDs in
    # between. One line every 15 minutes tells an INFO log that the keeper is still
    # trying, without one line per exchange.
    k, _clock = _clock_keeper(lk, monkeypatch, lease=14400)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    progress = [r for r in caplog.records if r.levelno == logging.INFO and "REBIND" in r.getMessage()]
    assert 4 <= len(progress) <= 6
    assert all(b.created - a.created >= 900 for a, b in zip(progress, progress[1:]))
    assert all("REQUEST" in r.getMessage() and "no reply" in r.getMessage() for r in progress)


def test_a_reply_for_our_mac_with_another_xid_is_counted_during_a_renewal(lk, monkeypatch, caplog):
    # A reply to our MAC that carries another xid is not ours to use (RFC 2131 4.4.5,
    # matrix row REN-5), but one that arrives during a renewal that fails is a clue.
    k, _clock = _clock_keeper(lk, monkeypatch)
    wait = k._dhcp._wait_for_dhcp_reply
    fed = []

    def wait_with_a_foreign_reply(*args):
        if not fed:
            fed.append(True)
            k._on_dhcp_reply(_peer_ack(lk, "100.64.4.7", xid=k._dhcp.xid ^ 1))
        return wait(*args)
    k._dhcp._wait_for_dhcp_reply = wait_with_a_foreign_reply
    k.on_sleep = lambda: k.exchanges and k._signals.request_stop()   # stop after the T1 renewal
    with caplog.at_level("WARNING", logger="lease-keeper"):
        k._maintain_step()
    failed = _messages(caplog, "failed at T1", logging.WARNING)
    assert len(failed) == 1 and re.search(r"; 1 with another xid\)", failed[0])


def test_a_steady_renew_stays_out_of_the_info_log(lk, monkeypatch, caplog):
    # guard: passes today. A renewal answered at its first REQUEST, with nothing changed,
    # leaves no line at INFO or above. The client's own reply wait runs here, so the
    # reply goes through feed() while its REQUEST is waiting for it.
    k, clock = _clock_keeper(lk, monkeypatch)
    del k._dhcp._wait_for_dhcp_reply
    k._dhcp._reply_ready = _ScriptedEvent(clock, on_wait=lambda: k._dhcp.feed(k.ack))
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert len(k.requests) == 2 and k._dhcp.binding.yiaddr == "100.64.4.7"
    assert not [r.getMessage() for r in caplog.records
                if r.levelno >= logging.INFO and ("RENEW" in r.getMessage() or "DHCP reply" in r.getMessage())]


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


def test_a_late_wake_past_t2_still_sends_one_rebind_before_the_lease_is_given_up(lk, monkeypatch, caplog):
    # Lease 600 s: T2 at 525 s, expiry at 600 s. The loop wakes at 540 s.
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 540
    _record_rebinds(k)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert k.rebinds == [True]                       # straight to one REBIND, no RENEW first
    assert k.exchanges[0] < k.t0 + 600
    assert k._dhcp.binding.yiaddr is None
    assert len(_messages(caplog, "past T2", logging.WARNING)) == 1
    assert _messages(caplog, "DHCP lease given up", logging.ERROR)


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
    assert not k._dhcp.round.active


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
    # A known lease clock and an armed early renew at 560 s: the old window (T2 - T1 =
    # 225 s from the renew) would run to 785 s; it ends at the expiry, 600 s.
    k, clock = _clock_keeper(lk, monkeypatch)
    clock["now"] = k.t0 + 560
    k._role.request_renew()
    k._maintain_step()
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT
    assert len(k.exchanges) >= 2
    assert all(at < k.t0 + 600 for at in k.exchanges)
    assert k._dhcp.binding.yiaddr is None and clock["now"] < k.t0 + 600 + exchange + _TICK


def _record_expire(k, clock):
    """k.expired_at: the clock at every expire() of the binding."""
    k.expired_at = []
    expire = k._dhcp.expire
    k._dhcp.expire = lambda: k.expired_at.append(clock["now"]) or expire()


def test_no_request_and_no_reply_wait_runs_past_the_expiry_on_a_late_wake(lk, monkeypatch):
    # Lease 60 s, woken at 57 s: after the 2 s tick the owed REBIND starts at 59 s, but its
    # retries (3 s apart) would carry the ciaddr of a lease that ran out at 60 s.
    k, clock = _clock_keeper(lk, monkeypatch, lease=60)
    clock["now"] = k.t0 + 57
    _record_expire(k, clock)
    k._maintain_step()
    assert len(k.exchanges) == 1 and len(k.requests) == 2   # the one REBIND, one REQUEST
    assert all(at < k.t0 + 60 for at in k.requests)
    assert k.expired_at and k.expired_at[0] <= k.t0 + 60 + _TICK   # its reply wait ended at the expiry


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
    # Unbound, the sleep polls the carrier every LINK_POLL_STEP seconds and ends at a
    # down->up edge so the keeper re-acquires at once; the passive-backup hold does not poll.
    k = _nudge_keeper(lk, arp_nudge=30, vhid=254, default_route_mode="off")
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
    monkeypatch.setattr(k, "_check_link_returned", returned)
    start = clock["now"]
    assert k._sleep_interruptible(60) is True
    assert k._link.returned is True
    assert [round(at - start) for at in polls] == [0, lk.LINK_POLL_STEP, 2 * lk.LINK_POLL_STEP]

    polls.clear()
    k._link.returned = False
    assert k._sleep_interruptible(10, poll_link=False) is True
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
    assert not k._dhcp.round.active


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
    r = lk.RenewalRound()
    r.requests = 3
    for mtype in (lk.ACK, lk.NAK, lk.OFFER, lk.ACK):
        r.count_reply(mtype)
    assert r.summary() == "3 REQUESTs, 2 ACK, 1 NAK, 1 other"


def test_replies_outside_a_renewal_round_are_not_counted(lk, monkeypatch):
    k, _clock = _clock_keeper(lk, monkeypatch)
    before = k._dhcp.round.summary()
    k._dhcp.feed(_reply(lk, lk.OFFER, "100.64.4.7"))
    k._on_dhcp_reply(_peer_ack(lk, "100.64.4.7", xid=k._dhcp.xid ^ 1))
    assert k._dhcp.round.summary() == before
