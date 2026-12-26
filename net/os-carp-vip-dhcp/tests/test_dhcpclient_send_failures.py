"""A DHCP send that fails: every attempt keeps its line, a bug in the keeper shows
its traceback (once per BUG_TRACEBACK_LOG_INTERVAL), an OSError from the network does not."""
# pylint: disable=protected-access, missing-function-docstring

import pytest
from keeper_helpers import _reply, _wire_client


# ---- A failed send: a traceback for a bug, one line for the network ----
# Every exchange goes on past a send that fails, so a bug in the encoder would
# otherwise read like a socket error, attempt after attempt, with nothing to find
# it by. An OSError is what a refused write raises; anything else is a bug. The
# traceback is shown once per BUG_TRACEBACK_LOG_INTERVAL: the attempts repeat it.

def _discover(_lk, c):
    c.acquire(None)


def _init_reboot(_lk, c):
    c.init_reboot("100.64.4.7")


def _selecting_request(lk, c):
    c.replies = [_reply(lk, lk.OFFER, "100.64.4.7")]
    c.acquire(None)


def _renew(lk, c):
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    c.renew()


def _release(lk, c):
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    c.release()


# (exchange, frames that go out before the writes start to fail)
@pytest.mark.parametrize("exchange", [
    (_discover, 0), (_init_reboot, 0), (_selecting_request, 1), (_renew, 0), (_release, 0)])
@pytest.mark.parametrize("failure", [(TypeError("a bug"), True), (OSError("bpf write failed"), False)])
def test_a_failed_send_shows_a_traceback_only_for_a_bug(lk, monkeypatch, caplog, exchange, failure):
    run_exchange, sent_before_failing = exchange
    error, traceback = failure
    c, _clock = _wire_client(lk, monkeypatch)
    sent = []

    def write(frame):
        if len(sent) >= sent_before_failing:
            raise error
        sent.append(frame)
    c.exchange._capture._write = write

    with caplog.at_level("WARNING", logger="lease-keeper"):
        run_exchange(lk, c)

    # Every failed attempt is still logged; a bug carries its traceback once per
    # window, not on each of the retried attempts.
    failed = [r for r in caplog.records if "send failed" in r.getMessage() or "RELEASE of" in r.getMessage()]
    assert failed
    assert sum(bool(r.exc_info) for r in failed) == (1 if traceback else 0)


def test_a_bug_in_the_sends_shows_its_traceback_again_after_the_window(lk, monkeypatch, caplog):
    c, clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))

    def bug(_frame):
        raise TypeError("a bug")
    c.exchange._capture._write = bug

    with caplog.at_level("WARNING", logger="lease-keeper"):
        c.renew()
        c.renew()                                     # inside the window: no second traceback
        clock["now"] += lk.BUG_TRACEBACK_LOG_INTERVAL + 1
        c.renew()

    failed = [r for r in caplog.records if "send failed" in r.getMessage()]
    assert [bool(r.exc_info) for r in failed] == [True, False, True]


def test_a_network_error_does_not_use_up_the_traceback_of_a_later_bug(lk, monkeypatch, caplog):
    c, _clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    errors = [OSError("bpf write failed"), TypeError("a bug")]

    def write(_frame):
        raise errors.pop(0)
    c.exchange._capture._write = write

    with caplog.at_level("WARNING", logger="lease-keeper"):
        c.renew()
        c.renew()

    failed = [r for r in caplog.records if "send failed" in r.getMessage()]
    assert [bool(r.exc_info) for r in failed] == [False, True]


def test_every_failed_attempt_keeps_its_line(lk, monkeypatch, caplog):
    c, _clock = _wire_client(lk, monkeypatch)

    def bug(_frame):
        raise TypeError("a bug")
    c.exchange._capture._write = bug

    with caplog.at_level("WARNING", logger="lease-keeper"):
        c.acquire(None)

    attempts = [r for r in caplog.records if "DISCOVER send failed" in r.getMessage()]
    assert len(attempts) == lk.DORA_ATTEMPTS_PER_STEP
