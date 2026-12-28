"""The keeper's capture callbacks: ARP replies, the capture filter and restart."""
# pylint: disable=protected-access, missing-function-docstring
import time
import types

import pytest
from keeper_helpers import _keeper, _nudge_keeper
from leasekeeper import util


# ---- ARP-reply listening (reachability confirmation) ----


def test_arp_reply_ignores_unrelated(lk):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.last_router = "100.64.4.254"
    keeper._on_arp_reply(lk.ArpFrame(2, "100.64.4.9", "100.64.4.7"))     # wrong sender
    keeper._on_arp_reply(lk.ArpFrame(2, "100.64.4.254", "100.64.4.99"))  # wrong target IP
    keeper._on_arp_reply(lk.ArpFrame(1, "100.64.4.254", "100.64.4.7"))   # a request, not a reply
    assert keeper._nudge.last_reply_at == 0.0


def test_arp_reply_stamps_reachability_and_logs(lk, caplog):
    # A matching is-at reply from the nudge target, dispatched through the
    # capture callback, stamps the reachability epoch and logs at DEBUG.
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.last_router = "100.64.4.1"
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        keeper._on_arp_reply(lk.ArpFrame(2, "100.64.4.1", "100.64.4.7"))
    assert keeper._nudge.last_reply_at > 0
    assert any("ARP reply from 100.64.4.1" in r.getMessage() for r in caplog.records)


def test_capture_filter_is_static(lk):
    # A fixed BPF boundary: DHCP + ARP replies (nudge reachability), no lease
    # dependence; the clauses repeat under `vlan 0` (802.1Q priority-tagged
    # replies), untagged first because libpcap's `vlan` shifts every later offset.
    assert lk.CAPTURE_FILTER == ("(udp and (port 67 or port 68)) or (arp and arp[6:2] = 2)"
                                 " or (vlan 0 and ((udp and (port 67 or port 68)) or (arp and arp[6:2] = 2)))")


def test_promisc_honoured_when_nudge_enabled(lk):
    # With the ARP nudge enabled, the opt-in promiscuous flag reaches the capture backend.
    keeper = _keeper(lk, arp_listen_promisc=True, arp_nudge_interval=240)
    assert keeper._capture.promisc is True


def test_ensure_capture_logs_when_restart_fails(lk, monkeypatch, caplog):
    # A restart that does not take must not read as success (the "(re)starting"
    # warning precedes it): the persistent-failure ERROR makes it explicit.
    keeper = _keeper(lk)
    keeper._capture = types.SimpleNamespace(is_alive=lambda: False, start=lambda: False)
    monkeypatch.setattr(lk.time, "sleep", lambda *_a: None)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._ensure_capture()
    assert any("capture restart failed" in r.getMessage() for r in caplog.records)


def test_a_capture_that_stays_down_is_not_logged_at_every_try(lk, monkeypatch, caplog):
    # An interface that is gone is tried again about every 30 s, for as long as it is gone.
    keeper = _keeper(lk)
    works = []
    keeper._capture = types.SimpleNamespace(is_alive=lambda: False, start=lambda: bool(works))
    monkeypatch.setattr(lk.time, "sleep", lambda *_a: None)

    def lines(tries):
        caplog.clear()
        with caplog.at_level("INFO", logger="lease-keeper"):
            for _ in range(tries):
                keeper._ensure_capture()
        return [r.levelname for r in caplog.records]

    now = time.monotonic()
    assert lines(5) == ["WARNING", "ERROR"]
    monkeypatch.setattr(util.time, "monotonic", lambda: now + 301)
    assert lines(5) == ["WARNING", "ERROR"]   # it is still said now and then
    works.append(True)
    assert lines(1) == ["INFO"]
    works.clear()
    assert lines(1) == ["WARNING", "ERROR"]   # a new fault is said at once


@pytest.mark.parametrize("master, frames", [(True, ["start", "nudge"]), (False, ["start"])])
def test_a_capture_that_dies_between_renewals_is_restarted_in_the_upkeep(lk, monkeypatch, master, frames):
    # An interface that is removed and made again ends the capture, and the next DHCP send can
    # be hours away: until then no nudge gets out, and a node demoted while it waits for T1
    # does not hear the new master.
    keeper = _nudge_keeper(lk, arp_nudge_interval=30, vhid=254, default_route_mode="off")
    monkeypatch.setattr(lk.time, "sleep", lambda *_a: None)
    done = []
    monkeypatch.setattr(keeper._capture, "is_alive", lambda: "start" in done)
    monkeypatch.setattr(keeper._capture, "start", lambda: done.append("start") or True)
    monkeypatch.setattr(keeper._capture, "send_arp_request", lambda *_a: done.append("nudge"))

    keeper._maintenance_tick(master=master)
    assert done == frames
