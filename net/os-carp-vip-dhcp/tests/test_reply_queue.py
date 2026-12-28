"""The replies to one exchange: several at once, early, late or to another exchange, and
what a failed acquire says it heard."""
# pylint: disable=protected-access, missing-function-docstring
import pytest
from keeper_helpers import _dhcp_frame, _keeper, _reply, _wire_client


def test_an_ack_with_a_nak_right_behind_it_keeps_the_lease(lk, monkeypatch):
    # Two servers answer the broadcast REBIND, and one read of the capture has both replies.
    # The first one counts, as in dhclient: a NAK to a client that is bound again is discarded.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))

    def both():
        c.feed(_reply(lk, lk.ACK, "100.64.4.7", lease=900))
        c.feed(_reply(lk, lk.NAK, server="100.64.4.9", lease=None))
    c.exchange._reply_ready.on_wait = both

    assert c.renew(rebind=True) is True
    assert (c.binding.yiaddr, c.binding.lease_time) == ("100.64.4.7", 900)


def test_a_nak_with_an_ack_right_behind_it_ends_the_lease(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))

    def both():
        c.feed(_reply(lk, lk.NAK, lease=None))
        c.feed(_reply(lk, lk.ACK, "100.64.4.7"))
    c.exchange._reply_ready.on_wait = both

    assert c.renew(rebind=True) is False
    assert c.binding.yiaddr is None


def test_a_discover_does_not_take_an_offer_left_from_before(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.exchange._replies.append(_reply(lk, lk.OFFER, "100.64.4.7"))
    assert c.dora("100.64.4.7") is False
    assert set(c.kinds) == {lk.MsgType.DISCOVER}


def test_a_stop_ends_the_wait_for_a_reply_within_a_second(lk, monkeypatch):
    c, clock = _wire_client(lk, monkeypatch, real_wait=True)
    start = clock["now"]
    monkeypatch.setattr(c.exchange, "_is_stopping", lambda: clock["now"] > start)
    assert c.exchange.wait_for_reply(lk.OFFER, 30, lk.Phase.DORA) is None
    assert clock["now"] - start <= 1


def test_a_late_offer_does_not_hide_the_ack(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    offer = _reply(lk, lk.OFFER, "100.64.4.7")

    answers = [[offer], [_reply(lk, lk.ACK, "100.64.4.7"), _reply(lk, lk.OFFER, "100.64.4.8", server="100.64.4.9")]]

    def answer():
        for rx in answers.pop(0) if answers else ():
            c.feed(rx)
    c.exchange._reply_ready.on_wait = answer

    assert c.dora("100.64.4.7") is True
    assert len(c.frames) == 2, "one DISCOVER and one REQUEST"


def test_a_reply_that_is_in_before_the_wait_is_read_at_once(lk, monkeypatch):
    c, clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    write = c.exchange._capture._write

    def write_and_answer(frame):
        write(frame)
        c.feed(_reply(lk, lk.ACK, "100.64.4.7"))
    c.exchange._capture._write = write_and_answer

    started = clock["now"]
    assert c.renew() is True
    assert clock["now"] == started


@pytest.mark.parametrize("answers, heard", [
    ((), "2 REQUESTs and 5 DISCOVERs, no reply"),
    (("OFFER",), "7 REQUESTs and 1 DISCOVER, 1 OFFER"),
])
def test_a_failed_acquire_says_what_it_heard(lk, monkeypatch, answers, heard):
    # Silence and an OFFER that is never confirmed send the reader to different places.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)

    def answer():
        if answers and c.kinds[-1] == lk.MsgType.DISCOVER:
            c.feed(_reply(lk, lk.OFFER, "100.64.4.7"))
    c.exchange._reply_ready.on_wait = answer

    assert c.acquire("100.64.4.7") is False
    assert c.acquire_round.summary() == heard


def test_an_acquire_counts_from_its_own_start(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    assert c.acquire("100.64.4.7") is False
    assert c.acquire("100.64.4.7") is False
    assert c.acquire_round.summary() == "5 DISCOVERs, no reply"


def test_an_ack_after_the_lease_has_run_out_is_not_taken(lk, monkeypatch):
    # The send itself takes the lease past its end, and the ACK is in when it returns.
    c, clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=600))
    clock["now"] = c.binding.deadlines().expiry_at - 0.1

    def slow_write(_frame):
        clock["now"] += 0.2
        c.feed(_reply(lk, lk.ACK, "100.64.4.7"))
    c.exchange._capture._write = slow_write

    assert c.renew(rebind=True) is False


def test_a_reply_to_the_exchange_before_is_not_taken(lk, monkeypatch):
    # The capture thread had compared the xid when the next exchange began.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    late = _reply(lk, lk.NAK, lease=None)._replace(xid=c.exchange.xid)
    replies = [late]
    c.exchange._reply_ready.on_wait = lambda: replies and c.feed(replies.pop())

    assert c.renew() is False
    assert c.binding.yiaddr == "100.64.4.7", "a NAK to the exchange before does not end the lease"


def test_a_reply_names_the_exchange_it_answers(lk):
    keeper = _keeper(lk)
    keeper._on_dhcp_reply(_dhcp_frame(lk, keeper._dhcp.exchange.xid, [(lk.DhcpOptCode.MESSAGE_TYPE, lk.NAK)]))
    assert keeper._dhcp.exchange._replies[-1].xid == keeper._dhcp.exchange.xid


def test_a_flood_of_replies_does_not_push_out_the_first(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))

    def flood():
        c.feed(_reply(lk, lk.ACK, "100.64.4.7"))
        for _ in range(200):
            c.feed(_reply(lk, lk.NAK, lease=None))
    c.exchange._reply_ready.on_wait = flood

    assert c.renew(rebind=True) is True
    assert len(c.exchange._replies) < 200
