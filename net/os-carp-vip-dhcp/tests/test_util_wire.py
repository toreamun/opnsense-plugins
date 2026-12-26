"""Small pure helpers: address checks, formatting, the rate limiter."""
# pylint: disable=protected-access, missing-function-docstring
import time

import pytest
from keeper_helpers import _reply
from leasekeeper import util
from leasekeeper.dhcp import wire


def test_sane_ipv4(lk):
    assert lk.plausible_host_ipv4("100.64.4.7")
    assert lk.plausible_host_ipv4("8.8.8.8")
    for bad in ("0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "nonsense"):
        assert not lk.plausible_host_ipv4(bad)


def test_localish_and_class(lk):
    assert lk._is_non_public("100.64.4.7")    # CGNAT (RFC 6598)
    assert lk._is_non_public("192.168.1.1")   # RFC 1918
    assert not lk._is_non_public("8.8.8.8")   # public
    assert lk.same_routability_class("100.64.4.7", "100.64.4.60")
    assert not lk.same_routability_class("100.64.4.7", "8.8.8.8")


def test_fs_safe(lk):
    assert lk.fs_safe("00:00:5e:00:01:fe") == "00_00_5e_00_01_fe"
    assert lk.fs_safe("100.64.4.7") == "100_64_4_7"


def test_msg_text_scrubs_control_chars(lk):
    # Option-56 text is attacker-controlled and hits the log: newlines and
    # escape sequences are neutralized, printable content is kept.
    assert lk.sanitize_message(b"no leases") == "no leases"
    assert lk.sanitize_message(b"line1\nJul 1 forged") == "line1?Jul 1 forged"
    assert lk.sanitize_message(b"\x1b[2Jwipe") == "?[2Jwipe"
    assert lk.sanitize_message(b"") == ""


def test_fmt_reply_readable(lk):
    off = _reply(lk, 2, "100.64.4.74", lease=120, t1=60, t2=105, router="100.64.4.1", mask="255.255.255.0")
    s = lk.fmt_reply(off)
    assert "OFFER" in s and "yiaddr=100.64.4.74" in s and "server=100.64.4.1" in s
    assert "giaddr=none" in s          # directly attached: no relay in path

    nak = _reply(lk, 6, lease=None, message=b"no free leases", giaddr="100.64.4.9")
    s2 = lk.fmt_reply(nak)
    assert "NAK" in s2 and "giaddr=100.64.4.9" in s2 and "no free leases" in s2


# ---- logging: rate limiter, renew gating, nudge liveness, lease pulse ----


def test_rate_limit_throttles_and_reports_suppressed(lk, monkeypatch):
    now = {"t": 1000.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    rl = lk.RateLimit(10)
    assert rl.take() == (True, 0)     # first call always allowed
    assert rl.take() == (False, 0)    # inside the window -> suppressed
    assert rl.take() == (False, 0)

    now["t"] = 1011.0                  # past the interval
    assert rl.take() == (True, 2)     # allowed again, reporting the two it hid


@pytest.mark.parametrize("router, bits, usable", [
    ("192.0.2.1", 24, True), ("192.0.2.10", 24, False), ("127.0.0.1", 24, False), ("192.0.2.1", None, True),
    ("192.0.2.8", 30, False), ("192.0.2.11", 30, False), ("192.0.2.9", 30, True),     # network, broadcast, host
    ("192.0.2.11", 31, True), ("192.0.2.11", 32, True), ("192.0.2.1", 99, True),
])
def test_which_router_can_be_the_gateway(router, bits, usable):
    assert util.usable_gateway(router, "192.0.2.10", bits) is usable


def test_a_frame_handler_that_fails_does_not_end_the_capture_thread(lk, caplog):
    def broken(_frame):
        raise RuntimeError("handler bug")
    with caplog.at_level("WARNING", logger="lease-keeper"):
        wire.deliver_guarded(broken, lk.BootpFrame(lk.BootpOp.REPLY, 1, "192.0.2.10", b"", "0.0.0.0", []))
    (line,) = caplog.records
    assert line.exc_info and "handler bug" in str(line.exc_info[1])


@pytest.mark.parametrize("offset, shown", [
    (600, "23:50"),
    (3600, "26 Dec 00:40"),
    (-86400, "24 Dec 23:40"),
])
def test_a_moment_on_another_day_has_its_date(monkeypatch, offset, shown):
    now = time.mktime((2026, 12, 25, 23, 40, 0, 0, 0, -1))
    monkeypatch.setattr(time, "time", lambda: now)
    assert util.clock_at(offset) == shown
