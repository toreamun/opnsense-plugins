"""A lease that nobody renews is kept until it runs out. From T2 the keeper asks in two ways
by turns: REBIND for the lease it holds, and DISCOVER, as a line can answer only the second
(#128). Nothing but a confirmed lease replaces the held one. The pauses between the rounds
grow, and the upkeep of a held lease goes on in them."""
# pylint: disable=protected-access,missing-function-docstring
import itertools
import logging

import pytest
from keeper_helpers import _clock_keeper, _follow_keeper, _messages, _peer_ack, _reply, _woken


ADDR, OTHER, SERVER = "100.64.4.7", "100.64.4.60", "100.64.4.1"
LONG = 259200      # three days: T1 129600, T2 226800


def _line(lk, monkeypatch, answer=lambda _kind, _now: None, *, follow=True, **kwargs):
    """A bound master whose line is `answer(kind, now)`: what comes back to a frame of that
    kind sent at that second of the lease, or None. k.sent has (second, kind, message) of every
    frame, k.dropped when a lease was forgotten, k.ticks when each maintenance tick ran."""
    k, clock = _clock_keeper(lk, monkeypatch, **kwargs)
    k._follow_policy.follow_enabled = follow
    k.sent, k.dropped, k.ticks, k.followed, k.mismatches = [], [], [], [], []
    k._follow_policy._request_follow = lambda ip: k.followed.append(ip) or True
    k._follow_policy._record_follow_time = lambda: None
    k._follow_policy._read_last_follow_time = lambda: 0.0
    k._follow_policy._publish_mismatch = lambda got, want: k.mismatches.append((got, want))

    def now():
        return clock["now"] - k.t0

    def send(msg):
        mtype = dict(o for o in msg.options if isinstance(o, tuple))["message-type"]
        kind = {lk.SendMsgType.DISCOVER: "DISCOVER", lk.SendMsgType.RELEASE: "RELEASE"}.get(
            mtype, "REBIND" if msg.ciaddr != "0.0.0.0" else "REQUEST")
        k.sent.append((now(), kind, msg))
    k._capture.send_dhcp = send

    def wait(_want, timeout, *_a):
        at, kind, _msg = k.sent[-1]
        reply = answer(kind, at)
        if reply is None:
            clock["now"] += timeout
        return reply
    k._dhcp._wait_for_dhcp_reply = wait

    forget, tick = k._dhcp.forget_binding, k._maintenance_tick
    monkeypatch.setattr(k._dhcp, "forget_binding", lambda: k.dropped.append(now()) or forget())
    monkeypatch.setattr(k, "_maintenance_tick", lambda *a, **kw: k.ticks.append(now()) or tick(*a, **kw))
    return k, clock


def _rounds(k, gap=9):
    """The exchanges in k.sent as (start, end, kind): frames of one kind with less than `gap`
    seconds between them are one exchange."""
    rounds = []
    for at, kind, _msg in k.sent:
        if rounds and rounds[-1][2] == kind and at - rounds[-1][1] < gap:
            rounds[-1] = (rounds[-1][0], at, kind)
        else:
            rounds.append((at, at, kind))
    return rounds


def _offers(lk, address, *,  # pylint: disable=too-many-arguments
            ack=True, acked=None, server=SERVER, lease=600):
    """A line that is silent to renewals and answers DISCOVER with an offer of `address`, and
    the REQUEST for it with an ACK, a NAK (ack=False) or silence (ack=None)."""
    def answer(kind, _now):
        if kind == "DISCOVER":
            return _reply(lk, lk.OFFER, address, server=server, lease=lease)
        if kind == "REQUEST" and ack is not None:
            granted = (acked or address) if ack else None
            return _reply(lk, lk.ACK if ack else lk.NAK, granted, server=server, lease=lease)
        return None
    return answer


# ---- kept until it runs out ----

def test_an_unanswered_lease_is_kept_until_it_expires(lk, monkeypatch, caplog):
    k, _clock = _line(lk, monkeypatch)                    # 600 s: T2 525
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        k._maintain_step()
    assert len(k.dropped) == 1 and k.dropped[0] >= 600
    assert _messages(caplog, "DHCP lease expired", logging.ERROR)
    assert not _messages(caplog, "given up", logging.ERROR)


def test_no_request_for_the_lease_goes_out_after_it_expired(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch)
    k._maintain_step()
    assert all(at < 600 for at, kind, _msg in k.sent if kind == "REBIND")


def test_an_unanswered_early_renew_does_not_cost_the_lease(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch)
    k._role.request_renew()
    k._maintain_step()
    assert k.dropped[0] >= 600
    assert all(kind == "REBIND" for at, kind, _msg in k.sent if at < 525)


# ---- two ways to ask, from T2 ----

def test_from_t2_rebind_and_discover_take_turns(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, lease=LONG)
    k._maintain_step()
    kinds = [(at, kind) for at, _end, kind in _rounds(k)]
    assert all(kind == "REBIND" for at, kind in kinds if at < 226800)
    after = [kind for at, kind in kinds if at >= 226800]
    assert after[:2] == ["REBIND", "DISCOVER"]
    assert all(a != b for a, b in itertools.pairwise(after)) and len(after) > 100


def test_a_discover_that_is_answered_renews_the_lease_without_dropping_it(lk, monkeypatch, caplog):
    k, clock = _line(lk, monkeypatch, _offers(lk, ADDR, server="100.64.4.9"))
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        k._maintain_step()
    binding = k._dhcp.binding
    assert not k.dropped and binding.yiaddr == ADDR and binding.server_id == "100.64.4.9"
    at, _kind, _msg = next(frame for frame in k.sent if frame[1] == "REQUEST")
    assert binding.acquired_at - k.t0 == at              # timed from its own REQUEST
    assert clock["now"] - k.t0 < 600 and not k._dhcp.renewal_round.active
    assert _messages(caplog, f"DHCP DORA ok {ADDR}")


def test_the_discover_asks_for_the_held_address(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch)
    k._maintain_step()
    discovers = [msg for _at, kind, msg in k.sent if kind == "DISCOVER"]
    assert discovers and all(("requested_addr", ADDR) in msg.options and msg.ciaddr == "0.0.0.0" for msg in discovers)


def test_a_discover_round_sends_more_than_one(lk, monkeypatch):
    # The line in #128 once left the first two DISCOVERs unanswered and answered the third.
    seen = []

    def answer(kind, now):
        if kind == "DISCOVER":
            seen.append(now)
            return _reply(lk, lk.OFFER, ADDR, lease=600) if len(seen) == 3 else None
        return _reply(lk, lk.ACK, ADDR, lease=600) if kind == "REQUEST" else None
    k, _clock = _line(lk, monkeypatch, answer)
    k._maintain_step()
    assert len(seen) == 3 and seen[2] - seen[0] < 20
    assert not k.dropped and k._dhcp.binding.yiaddr == ADDR


@pytest.mark.parametrize("ack", [False, None], ids=["nak", "silence"])
def test_an_offer_that_is_not_confirmed_leaves_the_lease_alone(lk, monkeypatch, ack):
    k, _clock = _line(lk, monkeypatch, _offers(lk, ADDR, ack=ack, server="100.64.4.9"), lease=LONG)
    states = []
    tick = k._maintenance_tick
    monkeypatch.setattr(k, "_maintenance_tick", lambda *a, **kw: states.append(
        (k._dhcp.binding.yiaddr, k._dhcp.binding.server_id, k._dhcp.binding.lease_time)) or tick(*a, **kw))
    k._maintain_step()
    assert set(states) == {(ADDR, SERVER, LONG)}
    assert k.dropped[0] >= LONG


def test_a_failed_discover_does_not_disturb_the_renewal_round(lk, monkeypatch):
    # The secs of the REBINDs count on from the RENEW, across the DISCOVERs, whose secs are
    # their own.
    k, _clock = _line(lk, monkeypatch, lease=LONG)
    k._maintain_step()
    rebinds = [msg for _at, kind, msg in k.sent if kind == "REBIND"]
    discovers = [msg for _at, kind, msg in k.sent if kind == "DISCOVER"]
    assert all(a.secs <= b.secs for a, b in itertools.pairwise(rebinds)) and rebinds[-1].secs == 65535
    assert discovers[0].secs == 0


def test_each_round_has_an_xid_of_its_own(lk, monkeypatch):
    # The lease is counted from the first REQUEST of its round. With one xid over all rounds an
    # ACK that comes minutes late would answer a later round, and the lease would seem longer
    # than the server's.
    k, _clock = _line(lk, monkeypatch, lease=LONG)
    k._maintain_step()
    xids = [{msg.xid for at, _kind, msg in k.sent if start <= at <= end} for start, end, _kind in _rounds(k)]
    assert all(len(xid) == 1 for xid in xids)
    assert len(set().union(*xids)) == len(xids) > 100


def test_the_failure_line_counts_the_discovers_that_were_not_sent(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch)
    send = k._dhcp._send_expecting_reply

    def failing(mtype, *args, **kwargs):
        if mtype == lk.SendMsgType.DISCOVER:
            raise OSError("no buffer space")
        return send(mtype, *args, **kwargs)

    k._dhcp._send_expecting_reply = failing
    seen = []
    monkeypatch.setattr(lk.RenewalRound, "summary", lambda self: seen.append(self.send_failures) or "")
    k._maintain_step()
    assert seen[-1] > 0


def test_the_failure_line_counts_the_discovers(lk, monkeypatch, caplog):
    k, _clock = _line(lk, monkeypatch)
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        k._maintain_step()
    [line] = _messages(caplog, "DHCP lease expired", logging.ERROR)
    sent = sum(kind == "DISCOVER" for _at, kind, _msg in k.sent)
    assert sent and f"{sent} DISCOVERs" in line


# ---- another address ----

@pytest.mark.parametrize("server", [SERVER, "100.64.4.9"], ids=["same server", "another server"])
def test_in_follow_mode_a_confirmed_other_address_replaces_the_lease(lk, monkeypatch, server):
    # Any server may answer a DISCOVER, so the ACK is held against the one that made the
    # offer, not the one that gave the old lease.
    k, _clock = _line(lk, monkeypatch, _offers(lk, OTHER, server=server))
    k._maintain_step()
    assert k.followed == [OTHER] and k._dhcp.binding.yiaddr == OTHER and not k.dropped
    requested = next(at for at, kind, _msg in k.sent if kind == "REQUEST")
    assert k._dhcp.binding.acquired_at - k.t0 == requested     # timed from its REQUEST, not the ACK


@pytest.mark.parametrize("ack", [False, None], ids=["nak", "silence"])
def test_in_follow_mode_an_unconfirmed_other_address_changes_nothing(lk, monkeypatch, ack):
    k, _clock = _line(lk, monkeypatch, _offers(lk, OTHER, ack=ack))
    k._maintain_step()
    assert not k.followed and len(k.dropped) == 1 and k.dropped[0] >= 600


def test_a_refused_follow_keeps_the_lease(lk, monkeypatch):
    # A public address for a private one: never an ordinary move (same_routability_class).
    k, _clock = _line(lk, monkeypatch, _offers(lk, "8.8.8.8", server="8.8.4.4"))
    k._maintain_step()
    assert not k.followed and k.dropped[0] >= 600


def test_with_an_enforced_reservation_another_address_is_not_asked_for(lk, monkeypatch, caplog):
    # Its REQUEST would end in a mismatch alarm and a RELEASE while the right lease still runs.
    k, _clock = _line(lk, monkeypatch, _offers(lk, OTHER), follow=False)
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        k._maintain_step()
    assert not {kind for _at, kind, _msg in k.sent} & {"REQUEST", "RELEASE"}
    assert not k.mismatches and k.dropped[0] >= 600
    assert len(_messages(caplog, f"offers {OTHER}")) == 1


def test_with_an_enforced_reservation_an_ack_for_another_address_keeps_the_lease(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, _offers(lk, ADDR, acked=OTHER), follow=False)
    k._maintain_step()
    assert k.mismatches and k.dropped[0] >= 600


def test_a_lease_of_another_address_is_counted_from_its_request(lk, monkeypatch):
    # The ACK comes to the second REQUEST, and the lease runs from the first at the latest.
    acks = [None, _reply(lk, lk.ACK, OTHER, lease=600)]
    k, _clock = _line(lk, monkeypatch, lambda kind, _now: acks.pop(0) if kind == "REBIND" and acks else None)
    k._maintain_step()
    assert k._dhcp.binding.yiaddr == OTHER
    assert k._dhcp.binding.acquired_at - k.t0 == k.sent[0][0]


# ---- the pauses ----

def _pauses(k, start, end):
    rounds = [r for r in _rounds(k) if start <= r[0] < end]
    return [b[0] - a[1] for a, b in itertools.pairwise(rounds)]


def test_the_pauses_grow_to_five_minutes(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, lease=LONG, tick=0)
    k._maintain_step()
    pauses = _pauses(k, 129600, 226000)

    # Measured from the last send, so each has its 3 s reply wait on top.
    assert pauses[:6] == [13, 23, 43, 83, 163, 303]
    assert set(pauses[6:]) == {303}


def test_the_pauses_start_over_at_t2_and_the_first_round_comes_right_then(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, lease=LONG, tick=0)
    k._maintain_step()
    rounds = [r for r in _rounds(k) if r[0] >= 226800 - 1]
    assert rounds[0][0] == pytest.approx(226800, abs=1) and rounds[0][2] == "REBIND"
    assert rounds[1][0] - rounds[0][1] == 13


def test_no_pause_is_longer_than_half_the_time_left(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, lease=3600, tick=0)      # T1 1800, T2 3150
    k._maintain_step()
    for start, limit in ((1800, 3150), (3150, 3600)):
        rounds = [r for r in _rounds(k) if start <= r[0] < limit]
        for (_s, end, kind), following in itertools.pairwise(rounds):
            wait = 3 if kind == "REBIND" else 4
            left = limit - (end + wait)
            assert following[0] - (end + wait) <= max(10, left / 2) + 0.01
        assert len(rounds) >= 5


def test_a_pause_is_never_shorter_than_ten_seconds_while_there_is_time(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, lease=LONG, tick=0)
    monkeypatch.setattr("random.uniform", lambda low, _high: low)
    k._maintain_step()
    assert min(_pauses(k, 129600, 226000)) >= 10 + 3


def test_a_round_that_runs_past_t2_counts_as_the_one_at_t2(lk, monkeypatch):
    # 300 s: T2 262. The REBIND that starts at 260 s ends at 269 s: a second one at once would
    # only take the time of the first DISCOVER.
    k, _clock = _line(lk, monkeypatch, lease=300)
    k._maintain_step()
    rounds = _rounds(k)
    crossing = next(n for n, (start, end, _kind) in enumerate(rounds) if start < 262 < end + 3)
    start, end, _kind = rounds[crossing]
    assert sum(start <= at <= end for at, _k, _m in k.sent) == lk.RENEW_ATTEMPTS
    assert rounds[crossing + 1][2] == "DISCOVER"
    assert rounds[crossing + 1][0] - rounds[crossing][1] >= 13


def test_the_upkeep_goes_on_in_a_long_pause(lk, monkeypatch):
    # The CARP hook and the banner judge the heartbeat's age, and a gateway forgets the VIP:
    # a pause of minutes must not stop what is due every half minute.
    k, _clock = _line(lk, monkeypatch, lease=LONG)
    k._maintain_step()
    busy = [t for t in k.ticks if t >= 129600]
    assert max(b - a for a, b in itertools.pairwise(busy)) <= 65     # a pause step, or one exchange


def test_a_promotion_ends_a_long_pause(lk, monkeypatch):
    k, clock = _line(lk, monkeypatch, lease=LONG)
    asked = []

    def ask_once():
        if clock["now"] - k.t0 > 150000 and not asked:
            asked.append(clock["now"] - k.t0)
            k._role.request_renew()
    k.on_sleep = ask_once
    k._maintain_step()
    following = next(at for at, _kind, _msg in k.sent if at >= asked[0])
    assert following - asked[0] <= 5


def test_a_demotion_in_a_pause_ends_the_pass_and_keeps_the_lease(lk, monkeypatch):
    k, _clock = _line(lk, monkeypatch, lease=LONG)
    tick = k._maintenance_tick

    def demoted(*args, **kwargs):
        if k.ticks and k.ticks[-1] > 227000:
            k._role.poll(False)
        return tick(*args, **kwargs)
    monkeypatch.setattr(k, "_maintenance_tick", demoted)
    k._maintain_step()
    assert not k.dropped and k._dhcp.binding.yiaddr == ADDR
    assert k.sent[-1][0] < 227000 + 400


# ---- a lease whose age is unknown ----

def test_a_promoted_node_does_not_wait_for_t2_to_discover(lk, monkeypatch):
    # A binding kept from an earlier spell as master can have run out long ago, and its T2
    # says nothing. The first round that goes unanswered is followed by a DISCOVER.
    k, _clock = _line(lk, monkeypatch, _offers(lk, ADDR), lease=LONG)
    k._dhcp.binding.acquired_at = None
    k._role.request_renew()
    k._maintain_step()
    assert [kind for _s, _e, kind in _rounds(k)] == ["REBIND", "DISCOVER", "REQUEST"]
    assert k.sent[-1][0] < 60 and not k.dropped


@pytest.mark.parametrize("lease, window", [(600, 225), (60, 22)])
def test_the_window_of_a_lease_of_unknown_age_starts_at_the_early_renew(lk, monkeypatch, lease, window):
    k, clock = _line(lk, monkeypatch, lease=lease, tick=0)
    k._dhcp.binding.acquired_at = None
    k._role.request_renew()
    start = clock["now"] - k.t0
    k._maintain_step()
    assert k.dropped and all(at < start + window for at, _kind, _msg in k.sent)


# ---- a backup without a lease of its own ----

def test_a_backup_that_never_held_the_lease_follows_the_masters_ack(lk, tmp_path):
    # The usual state of a backup: since 1.14 it sends no DHCP, so it has no binding.
    k = _follow_keeper(lk, tmp_path)
    k._dhcp.xid, k._dhcp.binding.yiaddr, k._dhcp.binding.server_id = 0x11111111, None, None
    k._on_dhcp_reply(_peer_ack(lk, OTHER))
    assert _woken(k)
    k._follow_policy.process_peer_ack()
    assert k.fired == [OTHER]


def test_a_backup_restarts_a_capture_that_died(lk, monkeypatch):
    # It hears of the master's new address through the capture only.
    k, _clock = _line(lk, monkeypatch)
    started = []
    monkeypatch.setattr(k._capture, "is_alive", lambda: bool(started))
    monkeypatch.setattr(k._capture, "start", lambda: started.append(1) or True)
    k._probe_carp_master = lambda: False
    k._maintain_step()
    assert started and not k.sent


@pytest.mark.parametrize("known", [None, "100.64.4.1"])
@pytest.mark.parametrize("address", [ADDR, OTHER])
def test_an_ack_without_a_server_is_from_the_one_that_offered(lk, monkeypatch, known, address):
    def answer(kind, _now):
        if kind == "DISCOVER":
            return _reply(lk, lk.OFFER, address, server="100.64.4.9")
        return _reply(lk, lk.ACK, address, server=None)
    k, _clock = _line(lk, monkeypatch, answer)
    k._dhcp.forget_binding()
    k._dhcp.binding.server_id = known
    assert k._dhcp.dora(ADDR)
    assert (k._dhcp.binding.yiaddr, k._dhcp.binding.server_id) == (address, "100.64.4.9")


def test_a_capture_restart_does_not_push_a_discover_past_the_expiry(lk, monkeypatch):
    k, clock = _line(lk, monkeypatch, tick=0)

    def restart():
        clock["now"] += 1
    k._dhcp._ensure_capture = restart
    k._dhcp.rediscover(True, clock["now"] + 0.5)
    assert not k.sent


@pytest.mark.parametrize("backup, sent", [(True, []), (False, ["RELEASE"])])
def test_a_backup_sends_no_release(lk, monkeypatch, backup, sent):
    # Its lease is the master's: the two share the MAC, and the server would give it up.
    k, _clock = _line(lk, monkeypatch)
    k._dhcp._is_backup = lambda: backup
    k._dhcp.release()
    assert [kind for _at, kind, _msg in k.sent] == sent


@pytest.mark.parametrize("address, kwargs", [(ADDR, {}), (OTHER, {"chaddr": b"\xaa\xbb\xcc\xdd\xee\xff"}),
                                             ("8.8.8.8", {})], ids=["the VIP's own", "wrong MAC", "public"])
def test_a_backup_without_a_lease_ignores_what_it_should(lk, tmp_path, address, kwargs):
    k = _follow_keeper(lk, tmp_path)
    k._dhcp.xid, k._dhcp.binding.yiaddr, k._dhcp.binding.server_id = 0x11111111, None, None
    k._on_dhcp_reply(_peer_ack(lk, address, **kwargs))
    assert not (_woken(k) and address == ADDR)      # the VIP's own address is no reason to wake
    k._follow_policy.process_peer_ack()
    assert not k.fired


def test_a_discover_round_does_not_pause_past_the_expiry(lk, monkeypatch):
    # Nothing is asked for the old lease then, and the re-acquire should start at once.
    k, clock = _line(lk, monkeypatch, tick=0)
    k._dhcp.binding.acquired_at = clock["now"] - 597     # it expires in 3 s
    assert k._dhcp.rediscover(True, k._dhcp.deadlines()[2]) is False
    assert clock["now"] == k._dhcp.binding.acquired_at + 597 + 4      # one reply wait, no pause
