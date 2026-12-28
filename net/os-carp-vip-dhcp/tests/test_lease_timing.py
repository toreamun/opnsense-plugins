"""The lease's timers: T1 before T2 before the lease runs out (whatever the server
sends), and the lease clock running from the REQUEST that obtained the lease."""
# pylint: disable=protected-access, missing-function-docstring
import itertools
import logging
import re
import sys
import time
import types

import pytest
from keeper_helpers import _TICK, _client, _clock_keeper, _messages, _peer_ack, _reply, _ScriptedEvent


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
    (1800, None, None, (900, 1575, "derived")),
    (1800, 600, 1200, (600, 1200, "server")),
    (60, 50, 55, (50, 55, "server")),             # no room for the 15 s margin: the pair stands
    (3600, 3600, 3600, (1800, 3150, "derived")),  # both at the expiry
    (600, 400, 300, (300, 525, "derived")),       # T2 before T1
    (600, 590, None, (300, 525, "derived")),      # T1 alone, later than the derived T2
])
def test_timing_keeps_t1_before_t2_before_expiry(lk, lease, t1, t2, expected):
    c = _timed_client(lk, lease, t1, t2)
    got_t1, got_t2, src = c.binding.renewal_times()
    assert 0 < got_t1 < got_t2 < lease
    assert (got_t1, got_t2, f"{src}") == expected    # the words status.py reads in the heartbeat's src=


def test_timing_is_ordered_for_every_lease_and_server_timer(lk):
    unordered = []
    for lease in (60, 61, 75, 90, 120, 300, 600, 1800, 3600, 7200):
        values = (None, 0, 1, 10, 29, 30, 31, lease // 2, lease - 16, lease - 15, lease - 1,
                  lease, lease + 1, 2 * lease)
        for t1 in values:
            for t2 in values:
                got_t1, got_t2, _src = _timed_client(lk, lease, t1, t2).binding.renewal_times()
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
            ordered.binding.renewal_times()
        assert not rejected()                  # a usable pair is not reported

        c = _timed_client(lk, 3600, 3600, 3600)
        for _ in range(3):
            c.binding.renewal_times()
    assert len(rejected()) == 1


def test_short_server_t1_is_floored_at_30_seconds(lk):
    # guard: passes today. The premise of the kept floors: an ordered pair with a tiny
    # T1 is raised to MIN_T1, and T2 keeps T1_T2_MIN_GAP behind it, so a server (or a
    # spoofed ACK) cannot drive the renewals into a tight broadcast loop.
    want = (lk.MIN_T1, lk.MIN_T1 + lk.T1_T2_MIN_GAP, lk.TimingSource.SERVER)
    assert _timed_client(lk, 600, 10, 20).binding.renewal_times() == want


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


def test_the_lease_expires_counted_from_the_request(lk, monkeypatch):
    # No renewal is answered. The expiry is 600 s after the REQUEST that obtained the lease,
    # not a time after whenever the T1 wait happened to end.
    k, clock = _clock_keeper(lk, monkeypatch)
    k._maintain_step()
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT
    assert len(k.exchanges) > 1                                  # it did REBIND
    assert all(at < k.t0 + 600 for at in k.exchanges)            # never after the expiry
    assert k._dhcp.binding.yiaddr is None                        # and dropped the lease
    assert k.t0 + 600 <= clock["now"] <= k.t0 + 600 + exchange + _TICK   # at most one exchange in flight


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


def test_an_unanswered_early_renew_does_not_shorten_the_lease(lk, monkeypatch):
    # An early renew that gets no answer says nothing about the lease, whose clock is known:
    # it is retried and the lease is kept until its own expiry.
    k, clock = _clock_keeper(lk, monkeypatch)
    k._role.request_renew()
    early = clock["now"]

    k._maintain_step()
    assert k.exchanges[0] == early
    assert len(k.exchanges) > 1
    assert k._dhcp.binding.yiaddr is None
    assert clock["now"] >= k.t0 + 600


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
    exchange = lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT
    assert k.exchanges[0] == promoted
    assert k.exchanges[-1] > k.t0 + 525
    assert promoted + 225 <= clock["now"] <= promoted + 225 + exchange + _TICK
    assert k._dhcp.binding.yiaddr is None


def test_a_backup_spell_does_not_shorten_the_lease(lk, monkeypatch):
    # A backup does not see the master renew, but its own ACK still says how long the lease
    # runs at least. Promoted 400 s into an hour's lease while the server is silent, the
    # keeper asks until the expiry of that ACK, not for the T2 - T1 from the promotion (1350 s) alone.
    k, clock = _clock_keeper(lk, monkeypatch, lease=3600)
    promoted = _backup_until(k, clock, k.t0 + 400)
    assert k.exchanges[0] == promoted
    assert k._dhcp.binding.yiaddr is None
    assert k.t0 + 3600 <= clock["now"] <= k.t0 + 3600 + lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT + _TICK


def test_a_second_backup_spell_in_the_same_outage_does_not_shorten_the_lease(lk, monkeypatch):
    # Demoted again before any answer: the lease's age was unknown already, its expiry is not.
    k, clock = _clock_keeper(lk, monkeypatch, lease=3600)
    first = k.t0 + 400

    def demoted_later():
        if clock["now"] > first:
            k._probe_carp_master = lambda: not first + 300 <= clock["now"] < first + 700
    k.on_sleep = demoted_later
    _backup_until(k, clock, first)
    assert k._dhcp.binding.yiaddr == "100.64.4.7" and first + 300 <= clock["now"] < first + 700

    while k._dhcp.binding.yiaddr:
        k._maintain_step()
    assert clock["now"] >= k.t0 + 3600


def test_an_answered_renewal_replaces_the_expiry_kept_from_a_backup_spell(lk, monkeypatch):
    # The server shortens the lease to 600 s in the ACK after the promotion: the next spell
    # goes by that lease, not by the hour the first one had.
    k, clock = _clock_keeper(lk, monkeypatch, lease=3600)
    k.replies.append(_reply(lk, lk.ACK, "100.64.4.7", lease=600))
    renewed = _backup_until(k, clock, k.t0 + 400)

    k.requests[1:] = []
    promoted = _backup_until(k, clock, renewed + 100)
    assert k._dhcp.binding.yiaddr is None
    assert promoted + 225 < renewed + 600 <= clock["now"]
    assert clock["now"] <= renewed + 600 + lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT + _TICK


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
    t1, t2, _src = k._dhcp.binding.renewal_times()
    assert 0 < t1 < t2 < 0xffffffff

    k.on_sleep = k._signals.request_stop
    k._maintain_step()
    assert k.requests == [k.t0] and k._dhcp.binding.yiaddr == "100.64.4.7"


def test_the_failure_lines_count_requests_and_replies(lk, monkeypatch, caplog):
    # Nothing answers from T1 to the expiry. Both lines say how much was sent into the silence.
    k, _clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        k._maintain_step()
    failed = _messages(caplog, "failed at T1", logging.WARNING)
    given_up = _messages(caplog, "DHCP lease expired", logging.ERROR)
    assert len(failed) == 1 and len(given_up) == 1
    assert re.search(rf"\({lk.RENEW_ATTEMPTS} REQUESTs, no reply\)", failed[0])
    count = re.search(r"\((\d+) REQUESTs and (\d+) DISCOVERs, no reply since", given_up[0])
    assert count and int(count[1]) + int(count[2]) == len(k.requests) - 1 and int(count[1]) > lk.RENEW_ATTEMPTS


def test_a_lease_of_unknown_age_given_up_says_its_expiry_is_unknown(lk, monkeypatch, caplog):
    # Backup past the whole lease: its age is forgotten, so when the window from the
    # promotion closes the keeper cannot say whether the lease has expired.
    k, clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        _backup_until(k, clock, k.t0 + 1000)
    assert k._dhcp.binding.yiaddr is None
    assert not _messages(caplog, "lease expired", logging.ERROR)
    [line] = _messages(caplog, "given up", logging.ERROR)
    assert line.startswith("DHCP lease given up at the end of its retry window, its expiry unknown (")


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
    # A 4 hour lease: T1 at 2 h, and two hours of unanswered renewals to the expiry. One
    # line every 15 minutes tells an INFO log that the keeper is still trying, without one
    # line per exchange.
    k, _clock = _clock_keeper(lk, monkeypatch, lease=14400)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    progress = [r for r in caplog.records if r.levelno == logging.INFO and "still unanswered" in r.getMessage()]
    assert 6 <= len(progress) <= 8
    assert all(b.created - a.created >= 900 for a, b in itertools.pairwise(progress))
    assert all("REQUEST" in r.getMessage() and "no reply" in r.getMessage() for r in progress)


def test_a_reply_for_our_mac_with_another_xid_is_counted_during_a_renewal(lk, monkeypatch, caplog):
    # A reply to our MAC that carries another xid is not ours to use (RFC 2131 4.4.5,
    # matrix row REN-5), but one that arrives during a renewal that fails is a clue.
    k, _clock = _clock_keeper(lk, monkeypatch)
    wait = k._dhcp.exchange.wait_for_reply
    fed = []

    def wait_with_a_foreign_reply(*args):
        if not fed:
            fed.append(True)
            k._on_dhcp_reply(_peer_ack(lk, "100.64.4.7", xid=k._dhcp.exchange.xid ^ 1))
        return wait(*args)
    k._dhcp.exchange.wait_for_reply = wait_with_a_foreign_reply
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
    del k._dhcp.exchange.wait_for_reply
    k._dhcp.exchange._reply_ready = _ScriptedEvent(clock, on_wait=lambda: k._dhcp.feed(k.ack))

    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert len(k.requests) == 2 and k._dhcp.binding.yiaddr == "100.64.4.7"
    assert not [r.getMessage() for r in caplog.records
                if r.levelno >= logging.INFO and ("RENEW" in r.getMessage() or "DHCP reply" in r.getMessage())]
