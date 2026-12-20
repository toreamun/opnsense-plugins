"""Unit tests for the lease_keeper daemon's pure helpers and follow decision.

Tests reach into private state/methods by design, and use comments over
per-test docstrings."""
# pylint: disable=protected-access, missing-function-docstring, too-many-lines
import errno
import logging
import os
import re
import select
import struct
import sys
import threading
import time
import types

import pytest

from conftest import CHADDR, CHADDR_STR, no_jitter
from fakes import FakeRoute, GW as RGW


def _woken(keeper):
    """True if the keeper's wake socket has a pending byte (the loop would
    return at once). Non-destructive peek via select."""
    return bool(select.select([keeper._wake_r], [], [], 0)[0])


def test_sane_ipv4(lk):
    assert lk._sane_ipv4("100.64.4.7")
    assert lk._sane_ipv4("8.8.8.8")
    for bad in ("0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "nonsense"):
        assert not lk._sane_ipv4(bad)


def test_localish_and_class(lk):
    assert lk._is_localish("100.64.4.7")      # CGNAT (RFC 6598)
    assert lk._is_localish("192.168.1.1")     # RFC 1918
    assert not lk._is_localish("8.8.8.8")     # public
    assert lk._same_ip_class("100.64.4.7", "100.64.4.60")
    assert not lk._same_ip_class("100.64.4.7", "8.8.8.8")


def test_fs_safe(lk):
    assert lk._fs_safe("00:00:5e:00:01:fe") == "00_00_5e_00_01_fe"
    assert lk._fs_safe("100.64.4.7") == "100_64_4_7"


def _client(lk, id_opts=None, on_changed=None, min_lease_time=0, is_backup=None):
    """A bare DhcpClient with stub hooks and a captured send list -- the
    protocol tests need no Keeper and no capture backend."""
    c = lk.DhcpClient(None, CHADDR_STR, CHADDR_STR,
                      lk.ClientOptions(tuple(id_opts or []), min_lease_time=min_lease_time),
                      hooks=lk.DhcpHooks(
                          should_stop=lambda: False,
                          is_backup=is_backup or (lambda: False),
                          ensure_sniffer=lambda: None,
                          on_changed_address=on_changed or (lambda *a: False)))
    c.sent = []
    c._send_dhcp = lambda mtype, extra, ciaddr="0.0.0.0": c.sent.append((mtype, extra, ciaddr))
    return c


def test_timing_derived(lk):
    c = _client(lk)
    c.binding.lease_secs = 1800
    assert c.timing() == (900, 1575, lk.TimingSource.DERIVED)


def test_timing_honours_server(lk):
    c = _client(lk)
    c.binding.lease_secs = 1800
    c.binding.t1_server = 600
    c.binding.t2_server = 1200
    assert c.timing() == (600, 1200, lk.TimingSource.SERVER)


def test_timing_source_tokens_are_wire_stable(lk):
    # The heartbeat 'src=' token and log label: the StrEnum must format to the
    # exact wire strings status.py parses (server/derived), not "TimingSource.X".
    assert f"{lk.TimingSource.SERVER}" == "server"
    assert f"{lk.TimingSource.DERIVED}" == "derived"


def test_redora_max_bounded(lk):
    # the re-DORA backoff cap stays bounded so worst-case re-acquire lag is small.
    assert lk.REDORA_MIN <= lk.REDORA_MAX <= 60


def test_dhcpreply_giaddr_defaults_none(lk):
    # the new giaddr field defaults, so shorter DhcpReply constructions stay valid.
    rx = _reply(lk, 5, "1.2.3.4", server="1.2.3.1")
    assert rx.giaddr is None


def test_reboot_request_shape_and_bind(lk):
    c = _client(lk)
    c._wait_for_dhcp_reply = lambda want, timeout, *a: _reply(lk, lk.ACK, "100.64.4.7")
    assert c.reboot("100.64.4.7") is True
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.server == "100.64.4.1"
    mtype, extra, ciaddr = c.sent[0]
    assert mtype == "request" and ciaddr == "0.0.0.0"          # INIT-REBOOT: ciaddr stays 0
    assert ("requested_addr", "100.64.4.7") in extra           # option 50 = our known address
    assert not any(o[0] == "server_id" for o in extra if isinstance(o, tuple))  # RFC 4.3.2: no server-id


def test_reboot_nak_falls_through(lk):
    c = _client(lk)
    c._wait_for_dhcp_reply = lambda want, timeout, *a: _reply(lk, lk.NAK, server=None, lease=None)
    assert c.reboot("100.64.4.7") is False
    assert c.binding.yiaddr is None


def test_reboot_skipped_without_request_ip(lk):
    c = _client(lk)
    assert c.reboot(None) is False  # no known address -> nothing to reboot-request


def test_acquire_reboot_first_then_dora(lk):
    c = _client(lk)
    calls = []
    c.reboot = lambda rip: (calls.append("reboot"), False)[1]
    c.dora = lambda rip=None: (calls.append("dora"), True)[1]
    assert c.acquire("100.64.4.7") is True
    assert calls == ["reboot", "dora"]      # first acquire: INIT-REBOOT then DISCOVER fallback
    calls.clear()
    assert c.acquire("100.64.4.7") is True
    assert calls == ["dora"]   # subsequent acquires: DISCOVER only


def test_absorb_reply_floors_lease(lk):
    # A tiny (or spoofed) opt-51 must not drive a tight renew spin: the accepted
    # lease is floored at MIN_LEASE, while a normal lease passes through.
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=1))
    assert c.binding.lease_secs == lk.MIN_LEASE
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=3600))
    assert c.binding.lease_secs == 3600


def test_msg_text_scrubs_control_chars(lk):
    # Option-56 text is attacker-controlled and hits the log: newlines and
    # escape sequences are neutralized, printable content is kept.
    assert lk._msg_text(b"no leases") == "no leases"
    assert lk._msg_text(b"line1\nJul 1 forged") == "line1?Jul 1 forged"
    assert lk._msg_text(b"\x1b[2Jwipe") == "?[2Jwipe"
    assert lk._msg_text(b"") == ""


def test_adopt_binds_and_refreshes_server(lk):
    c = _client(lk)
    c.binding.server = "100.64.4.1"   # from the OFFER
    ack = _reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.2", router="100.64.4.1", mask="255.255.255.0")
    c.adopt(ack)
    assert c.binding.yiaddr == "100.64.4.7"
    assert c.binding.server == "100.64.4.2"          # ACK's server-id wins...
    assert c.binding.lease_secs == 1800 and c.binding.mask_bits == 24
    c.adopt(_reply(lk, lk.ACK, "100.64.4.8", server=None, lease=900))
    assert c.binding.server == "100.64.4.2"          # ...and is kept when the ACK has none


def test_expire_unbinds_but_keeps_hints(lk):
    c = _client(lk)
    c.binding.yiaddr, c.binding.server, c.binding.router = "100.64.4.7", "100.64.4.1", "100.64.4.254"
    c.expire()
    assert c.binding.yiaddr is None   # unbound -> the run loop re-acquires
    assert c.binding.server == "100.64.4.1" and c.binding.router == "100.64.4.254"   # hints survive


def test_renew_requires_binding(lk):
    c = _client(lk)
    assert c.renew() is False    # unbound -> nothing to renew
    assert c.sent == []          # and nothing went on the wire


def test_feed_wakes_the_waiting_sequence(lk):
    c = _client(lk)
    rx = _reply(lk, lk.ACK, "100.64.4.7")
    c.feed(rx)
    assert c._rx is rx
    assert c._reply_ready.is_set()        # the waiting _wait_for_dhcp_reply returns at once


def test_fmt_reply_readable(lk):
    off = _reply(lk, 2, "100.64.4.74", lease=120, t1=60, t2=105, router="100.64.4.1", mask="255.255.255.0")
    s = lk._fmt_reply(off)
    assert "OFFER" in s and "yiaddr=100.64.4.74" in s and "server=100.64.4.1" in s
    assert "giaddr=none" in s          # directly attached: no relay in path
    nak = _reply(lk, 6, lease=None, message=b"no free leases", giaddr="100.64.4.9")
    s2 = lk._fmt_reply(nak)
    assert "NAK" in s2 and "giaddr=100.64.4.9" in s2 and "no free leases" in s2


def _keeper(lk, **kw):
    """A Keeper on the canonical test identity (iface/vMAC/VIP), hbfile off."""
    kw.setdefault("hbfile", None)
    return lk.Keeper("eth0", CHADDR_STR, "100.64.4.7", **kw)


def _link_keeper(lk):
    return _keeper(lk)


def _ifc(monkeypatch, lk, text):
    # Stub the shared syscmd.run (via subprocess.run) with one ifconfig text output.
    monkeypatch.setattr(lk.subprocess, "run",
                        lambda *a, **kw: types.SimpleNamespace(returncode=0, stdout=text))


def test_iface_link_up_parsing(lk, monkeypatch):
    k = _link_keeper(lk)
    _ifc(monkeypatch, lk, "igc1: flags=...\n\tstatus: active\n")
    assert k._iface_link_up() is True
    _ifc(monkeypatch, lk, "igc1: flags=...\n\tstatus: no carrier\n")
    assert k._iface_link_up() is False
    _ifc(monkeypatch, lk, "igc1: flags=...\n\t(no status line)\n")
    assert k._iface_link_up() is None

    def boom(*a, **kw):
        raise OSError("iface gone")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    assert k._iface_link_up() is None


def test_check_link_returned_edge(lk):
    k = _link_keeper(lk)
    seq = []
    k._iface_link_up = lambda: seq.pop(0)
    # initial unknown -> up is NOT a trigger (we were already up)
    seq[:] = [True]
    assert k._check_link_returned() is False
    assert k._link.up is True
    # up -> up: no trigger
    seq[:] = [True]
    assert k._check_link_returned() is False
    # up -> down: recorded, no trigger
    seq[:] = [False]
    assert k._check_link_returned() is False
    assert k._link.up is False
    # down -> up: TRIGGER
    seq[:] = [True]
    assert k._check_link_returned() is True
    # unreadable carrier never disturbs state
    k._iface_link_up = lambda: None
    assert k._check_link_returned() is False


def _gate_keeper(lk, carrier):
    """Unbound keeper with a stubbed carrier probe and recorded acquire calls."""
    k = _keeper(lk)
    k._ensure_sniffer = lambda: None
    k.acquired = []
    k._dhcp.acquire = lambda rip: (k.acquired.append(rip), False)[1]
    k._iface_link_up = lambda: carrier
    k._probe_carp_master = lambda: True      # no vhid: master, without a real ifconfig
    k._sleep_interruptible = lambda secs: True
    return k


def test_maintain_holds_acquire_without_carrier(lk, caplog):
    k = _gate_keeper(lk, carrier=False)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
        k._maintain_step()
    assert k.acquired == []                  # no DISCOVER burned on a dead link
    assert k._link.up is False
    # one INFO per down-episode, not per loop pass
    waits = [r for r in caplog.records if "no carrier" in r.getMessage()]
    assert len(waits) == 1


def test_maintain_acquire_fails_open_on_unreadable_carrier(lk):
    k = _gate_keeper(lk, carrier=None)
    k._maintain_step()
    assert k.acquired == ["100.64.4.7"]      # None never blocks the acquire


def test_maintain_acquires_with_carrier(lk):
    k = _gate_keeper(lk, carrier=True)
    k._maintain_step()
    assert k.acquired == ["100.64.4.7"]


def _failing_acquire_keeper(lk, monkeypatch, carrier=True):
    """Unbound keeper (unknown role, enforce) whose acquire never binds; records the
    0/0 reconciles and the unbound waits in one ordered event list."""
    no_jitter(monkeypatch)
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    k.events = []
    rec = _RecordingReconciler()
    k._defroute = rec
    rec.reconcile = lambda is_master, bound, gateway: k.events.append(("route", is_master, bound))
    k._probe_carp_master = lambda: None
    k._ensure_sniffer = lambda: None
    k._iface_link_up = lambda: carrier
    k._dhcp.acquire = lambda rip: False
    k._wait_unbound = lambda secs: (k.events.append(("wait", secs)), False)[1]
    k._dhcp.binding.yiaddr = None
    k._dhcp.binding.lease_router = "100.64.4.1"
    return k


@pytest.mark.parametrize("carrier", [True, False])
def test_an_acquire_that_does_not_bind_withdraws_the_default_before_it_waits(lk, monkeypatch, carrier):
    # A master that lost its lease must stop advertising 0/0 as soon as the acquire fails
    # (or is held for a dead link), not after the 10-45 s wait that follows it.
    k = _failing_acquire_keeper(lk, monkeypatch, carrier)
    k._maintain_step()
    assert k.events == [("route", False, False), ("wait", lk.REDORA_MIN)]


def test_the_reacquire_backoff_doubles_to_its_cap_through_the_loop(lk, monkeypatch):
    # Each failed acquire waits, then doubles the wait up to REDORA_MAX; a bind resets it.
    k = _failing_acquire_keeper(lk, monkeypatch)
    for _ in range(6):
        k._maintain_step()
    waits = [e[1] for e in k.events if e[0] == "wait"]
    expect, w = [], lk.REDORA_MIN
    for _ in range(6):
        expect.append(w)
        w = min(w * 2, lk.REDORA_MAX)
    assert waits == expect and waits[-1] == lk.REDORA_MAX > lk.REDORA_MIN


def test_a_stop_during_the_acquire_is_no_failure_and_starts_no_backoff(lk, monkeypatch, caplog):
    k = _failing_acquire_keeper(lk, monkeypatch)
    k._dhcp.acquire = lambda rip: (k._signals.request_stop(), False)[1]   # SIGTERM mid-DORA
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert not [r for r in caplog.records if "failed" in r.getMessage()]
    assert not [e for e in k.events if e[0] == "wait"]


def test_a_demotion_during_the_acquire_is_no_failure_and_starts_no_backoff(lk, monkeypatch, caplog):
    # The real exchange: the node is a confirmed backup by the time the DISCOVER would go
    # out, so the exchange ends without a send. That is not a failed acquire: no WARNING,
    # no backoff, and the next loop pass takes the passive backup path.
    k = _failing_acquire_keeper(lk, monkeypatch)
    del k._dhcp.acquire                                   # the real acquire again
    k._dhcp._tried_reboot = True                          # straight to DORA
    k._dhcp._is_backup = lambda: True
    k._dhcp._ensure_sniffer = lambda: None
    sent = []
    k._dhcp._send_dhcp = lambda *a, **kw: sent.append(a)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert not sent
    assert not [r for r in caplog.records if r.levelname == "WARNING"]
    assert not [e for e in k.events if e[0] == "wait"]
    assert k.redora_wait == lk.REDORA_MIN


def test_a_later_acquire_the_server_leaves_unanswered_is_a_failure_again(lk, monkeypatch, caplog):
    # The "ended as a backup" mark belongs to one acquire: after a promotion, an
    # unanswered DORA is a failure again, with its WARNING and backoff.
    k = _failing_acquire_keeper(lk, monkeypatch)
    del k._dhcp.acquire
    k._dhcp._tried_reboot = True
    k._dhcp._ensure_sniffer = lambda: None
    k._dhcp._send_dhcp = lambda *a, **kw: None
    k._dhcp._wait_for_dhcp_reply = lambda *a, **kw: None     # the server stays silent
    monkeypatch.setattr(time, "sleep", lambda secs: None)    # the DORA's own retry pauses
    k._dhcp._is_backup = lambda: True
    k._maintain_step()                                       # ended as a backup
    k._dhcp._is_backup = lambda: False                       # promoted again
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert [r for r in caplog.records if "acquire (DISCOVER/REQUEST) failed" in r.getMessage()]
    assert [e for e in k.events if e[0] == "wait"] == [("wait", lk.REDORA_MIN)]


def test_bound_marks_carrier_up(lk):
    # A completed DORA proves carrier: the last-carrier-state invariant stays
    # honest so the next down-episode always logs its hold line.
    k = _gate_keeper(lk, carrier=True)
    k._link.up = False                       # stale from an earlier down-episode
    k._dhcp.acquire = lambda rip: True
    k._maintain_step()
    assert k._link.up is True


def test_carrier_wait_resumes_via_link_return(lk, caplog):
    k = _gate_keeper(lk, carrier=False)
    k.redora_wait = 40

    def sleep_with_return(_secs):
        k._link.returned = True              # what the fast path sets on the edge
        return True
    k._sleep_interruptible = sleep_with_return
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maintain_step()
    assert any("re-acquiring now" in r.getMessage() for r in caplog.records)
    assert k.redora_wait == lk.REDORA_MIN    # backoff reset for the immediate retry


def test_check_link_returned_debounce(lk, monkeypatch):
    k = _link_keeper(lk)
    monkeypatch.setattr(lk.time, "time", lambda: 1000.0)
    k._iface_link_up = lambda: True
    k._link.up = False   # pretend we saw the link go down
    assert k._check_link_returned() is True   # first down->up fires (kick_at was 0.0)
    k._link.up = False   # another down at the same instant
    assert k._check_link_returned() is False  # debounced (now - kick_at = 0 < LINK_KICK_DEBOUNCE)


def _follow_keeper(lk, tmp_path, **kw):
    keeper = _keeper(lk, follow=True, **kw)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper.fired = []

    # Record the dispatched address and report success (True), matching the real
    # _follow_update's bool contract that on_changed_address now branches on.
    def _rec_follow_update(ip):
        keeper.fired.append(ip)
        return True
    keeper._follow._follow_update = _rec_follow_update
    keeper._follow._hb_mismatch = lambda got, want: None
    keeper._dhcp.release = lambda *a: None
    return keeper


def _reply(lk, mtype, yiaddr: "str | None" = None, *,  # pylint: disable=too-many-arguments
           server: "str | None" = "100.64.4.1", lease: "int | None" = 1800,
           t1: "int | None" = None, t2: "int | None" = None, router: "str | None" = None,
           message: "bytes | str | None" = None, mask: "str | None" = None, giaddr: "str | None" = None):
    # Keyword builder for DhcpReply so call sites name the field they set instead
    # of padding positional Nones (the NamedTuple order is mtype, yiaddr, server,
    # lease, t1, t2, router, message, subnet_mask, giaddr).
    return lk.DhcpReply(mtype, yiaddr, server, lease, t1, t2, router, message, mask, giaddr)


def _ack(lk, yiaddr, server="100.64.4.1"):
    return _reply(lk, lk.ACK, yiaddr, server=server)


def _dhcp_frame(lk, xid, options, *, yiaddr="100.64.4.7",  # pylint: disable=too-many-arguments
                chaddr=CHADDR, op=None, giaddr="0.0.0.0"):
    """A backend-neutral BootpFrame as the capture backend would hand it
    to the keeper."""
    return lk.BootpFrame(lk.BootpOp.REPLY if op is None else op, xid, yiaddr, chaddr, giaddr, options)


def test_parse_reply_extracts_fields_and_relay(lk):
    # The pure wire decoder pulls the acted-on options into a DhcpReply and maps
    # the relay giaddr (0.0.0.0 -> None when directly attached).
    frame = _dhcp_frame(lk, 0x1234, [("message-type", lk.ACK), ("server_id", "100.64.4.1"),
                                     ("lease_time", 1800), ("router", "100.64.4.1"),
                                     ("subnet_mask", "255.255.255.0"), "end"],
                        yiaddr="100.64.4.7", giaddr="100.64.4.9")
    rx = lk._parse_reply(frame)
    assert rx.mtype == lk.ACK and rx.yiaddr == "100.64.4.7"
    assert rx.server_id == "100.64.4.1" and rx.lease == 1800
    assert rx.router == "100.64.4.1" and rx.subnet_mask == "255.255.255.0"
    assert rx.giaddr == "100.64.4.9"           # relay in path
    directly_attached = _dhcp_frame(lk, 0x1234, [("message-type", lk.ACK), "end"], giaddr="0.0.0.0")
    assert lk._parse_reply(directly_attached).giaddr is None


def test_on_dhcp_reply_captures_option56_message(lk):
    keeper = _keeper(lk)
    frame = _dhcp_frame(lk, keeper._dhcp.xid, [("message-type", lk.NAK), ("server_id", "100.64.4.1"),
                                               ("message", "pool exhausted"), "end"])
    keeper._on_dhcp_reply(frame)
    assert keeper._dhcp._rx.message == "pool exhausted"


@pytest.mark.parametrize("message, expect", [
    ("lease not available", "lease not available"),   # option-56 text surfaced
    (b"bad chaddr", "bad chaddr"),   # a bytes reason is decoded
    (None, "DHCPNAK in"),   # no reason -> the NAK is still logged (with phase/address context)
])
def test_dhcpnak_logs_reason(lk, caplog, message, expect):
    keeper = _keeper(lk)
    keeper._dhcp._rx = _reply(lk, lk.NAK, lease=None, message=message)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert keeper._dhcp._wait_for_dhcp_reply(lk.ACK, 0.2, "DORA").mtype == lk.NAK
    assert any(expect in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("phase, hinted", [("REBOOT", True), ("DORA", False), ("RENEW", False)])
def test_dhcpnak_in_reboot_names_the_client_identity_cause(lk, caplog, phase, hinted):
    # A NAK to INIT-REBOOT is what a server keyed on option 61 sends after a client-id
    # change; the hint belongs there only, not on every NAK.
    keeper = _keeper(lk)
    keeper._dhcp._rx = _reply(lk, lk.NAK, lease=None, message="requested address not available")
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._dhcp._wait_for_dhcp_reply(lk.ACK, 0.2, phase)
    assert any("client-id was changed" in r.getMessage() for r in caplog.records) is hinted


def test_follow_accepts_same_class(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True
    assert keeper.fired == ["100.64.4.60"]
    assert keeper._follow.target == "100.64.4.60"


def test_follow_rejects_wrong_server(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    reply = _ack(lk, "100.64.4.60", server="100.64.4.9")
    assert keeper._follow.on_changed_address("100.64.4.60", reply, "DORA", True) is False
    assert keeper.fired == []


def test_follow_rejects_cross_class(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow.on_changed_address("8.8.8.8", _ack(lk, "8.8.8.8"), "DORA", True) is False
    assert keeper.fired == []


def test_follow_throttled_within_interval(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True
    # A second follow inside MIN_FOLLOW_INTERVAL is deferred.
    assert keeper._follow.on_changed_address("100.64.4.61", _ack(lk, "100.64.4.61"), "DORA", True) is False


def test_enforce_mismatch_refused(lk, caplog):
    keeper = _keeper(lk, follow=False)
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    released = []
    keeper._dhcp.release = lambda *a: released.append(a)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        assert keeper._follow.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is False
    assert released == [("100.64.4.60", "100.64.4.1")]  # the refused grant is released...
    assert keeper._dhcp.binding.yiaddr is None   # ...and not held (run loop re-acquires)
    # Not only a reservation problem: a server keyed on option 61 also offers another
    # address while it holds the target for a different client identity.
    msg = " ".join(r.getMessage() for r in caplog.records)
    assert "IP mismatch" in msg and "another client identity" in msg


def _mismatched_keeper(lk, tmp_path, master=True):
    """An enforce keeper whose DORA was just handed another address (refused)."""
    hb = tmp_path / "hb"
    keeper = _keeper(lk, follow=False, hbfile=str(hb))
    keeper._role.was_master = master
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.release = lambda *a: None
    keeper._follow.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True)
    return keeper, hb


@pytest.mark.parametrize("master", [True, None])
def test_a_refused_address_stays_in_the_heartbeat_until_an_ack_replaces_it(lk, tmp_path, master):
    # The CARP hook and the status banner read MISMATCH from the heartbeat file. Every
    # later heartbeat (the next acquire step, the tick) must keep it there, not only the
    # one written at the refusal, on a master and while the role is not yet known.
    keeper, hb = _mismatched_keeper(lk, tmp_path, master)
    for _ in range(3):
        keeper._hb()
        assert hb.read_text().split()[1:] == ["MISMATCH", "got=100.64.4.60", "want=100.64.4.7"]


def test_a_mismatch_ends_when_the_node_is_a_confirmed_backup(lk, tmp_path):
    # An enforce backup sends no DHCP and does not act on the peer's ACKs, so it could
    # never replace the mark: kept, it would leave the node ineligible until the keeper
    # restarts, and a later real loss on the master would find no eligible peer. The
    # demotion the mismatch asked for has happened; the master's keeper reports the rest.
    keeper, hb = _mismatched_keeper(lk, tmp_path)
    keeper._role.was_master = False
    keeper._hb()
    assert "MISMATCH" not in hb.read_text()
    keeper._role.was_master = True                  # promoted again: not marked until refused again
    keeper._hb()
    assert "MISMATCH" not in hb.read_text()


def test_an_ack_for_the_requested_address_clears_the_mismatch(lk, tmp_path):
    keeper, hb = _mismatched_keeper(lk, tmp_path)
    keeper._dhcp.adopt(_ack(lk, "100.64.4.7"))      # the reservation is right again
    keeper._hb()
    assert "MISMATCH" not in hb.read_text()
    assert "bound=100.64.4.7" in hb.read_text()


def test_a_renewal_handed_another_address_keeps_the_mismatch_while_the_lease_is_held(lk, tmp_path):
    # A RENEW answered with another address keeps the held lease (no release): holding
    # the requested address is no proof the server is right again; only a later ACK is.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, follow=False, hbfile=str(hb))
    keeper._role.was_master = True
    keeper._dhcp.adopt(_ack(lk, "100.64.4.7"))
    keeper._follow.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "RENEW", False)
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"
    keeper._hb()
    assert "MISMATCH" in hb.read_text()


# ---- observed peer ACK: converge follow from the peer's exchange (single-ip s.3) ----

def _observe_keeper(lk, tmp_path):
    # Same fixture as _follow_keeper (server / yiaddr / _state_file / fired +
    # _follow_update stubs), plus a known in-flight xid so a peer ACK (different
    # xid) takes the observed path.
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.xid = 0x11111111
    return keeper


def _peer_ack(lk, yiaddr, xid=0x22222222, server="100.64.4.1",
              chaddr=CHADDR):
    """A DHCP ACK on our shared chaddr but a DIFFERENT xid -- i.e. the peer's."""
    return _dhcp_frame(lk, xid, [("message-type", lk.ACK), ("server_id", server),
                                 ("lease_time", 1800), "end"], yiaddr=yiaddr, chaddr=chaddr)


def test_observed_peer_ack_records_change_and_wakes(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    assert not _woken(keeper)
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))
    assert keeper._follow._observed is not None
    assert keeper._follow._observed.yiaddr == "100.64.4.60"
    assert keeper._dhcp._rx is None          # the first-party slot is untouched
    assert _woken(keeper)       # ...and the maintain-loop sleep is woken at once


@pytest.mark.parametrize("frame_factory", [
    lambda lk: _peer_ack(lk, "100.64.4.7"),                                       # same address -> no change
    lambda lk: _peer_ack(lk, "100.64.4.60", chaddr=b"\xaa\xbb\xcc\xdd\xee\xff"),  # not our chaddr
    lambda lk: _dhcp_frame(lk, 0x22222222,
                           [("message-type", lk.OFFER), ("server_id", "100.64.4.1"), "end"],
                           yiaddr="100.64.4.60"),                                 # not an ACK
], ids=["same-address", "wrong-chaddr", "non-ack"])
def test_observed_peer_ack_ignored(lk, tmp_path, frame_factory):
    # A peer ACK carrying no follow-worthy change (same address / not our chaddr / not an
    # ACK) is dropped: no observation recorded and the maintain loop is not woken.
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(frame_factory(lk))
    assert keeper._follow._observed is None and not _woken(keeper)


def test_observed_ignored_when_not_follow(lk):
    keeper = _keeper(lk, follow=False)
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.xid = 0x11111111
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))
    assert keeper._follow._observed is None


def test_own_xid_reply_uses_first_party_path(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(_dhcp_frame(lk, keeper._dhcp.xid,
                                      [("message-type", lk.ACK), ("server_id", "100.64.4.1"), "end"],
                                      yiaddr="100.64.4.60"))
    assert keeper._follow._observed is None   # not the observed path
    assert keeper._dhcp._rx is not None and keeper._dhcp._rx.yiaddr == "100.64.4.60"


def test_observed_latest_wins(lk, tmp_path):
    # Two peer ACKs in quick succession (the sniffer overwrites _observed):
    # the handler acts on the LATEST address -- the older one is superseded (the
    # shared lease is now the newer address), so dropping it is correct.
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.61"))
    assert keeper._follow._observed.yiaddr == "100.64.4.61"
    keeper._follow.check_observed()
    assert keeper.fired == ["100.64.4.61"]
    assert keeper._follow._observed is None


def test_observed_same_address_after_follow_is_dropped(lk, tmp_path):
    # After we've followed to the new address, a lingering observation for that
    # same address is a no-op (the == binding.yiaddr guard), never a double-follow.
    keeper = _observe_keeper(lk, tmp_path)
    keeper._dhcp.binding.yiaddr = "100.64.4.61"   # we already hold the new address
    keeper._follow._observed = _ack(lk, "100.64.4.61")
    keeper._follow.check_observed()
    assert keeper.fired == []   # no redundant follow
    assert keeper._follow._observed is None


def test_check_observed_drives_hardened_follow(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._follow._observed = _ack(lk, "100.64.4.60")
    keeper._follow.check_observed()
    assert keeper.fired == ["100.64.4.60"]
    assert keeper._follow.target == "100.64.4.60"
    assert keeper._follow._observed is None


def test_check_observed_rejects_wrong_server(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._follow._observed = _ack(lk, "100.64.4.60", server="100.64.4.9")  # not our server
    keeper._follow.check_observed()
    assert keeper.fired == []          # same hardening as a first-party ACK


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_observed_serviced_by_maintain_loop(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._follow._observed = _ack(lk, "100.64.4.60")
    keeper._wake_loop()   # as the sniffer would -> loop returns at once
    keeper._sleep_interruptible(1)
    assert keeper.fired == ["100.64.4.60"]
    assert not _woken(keeper)   # the wake byte was drained -> the loop paces at 1s again


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_peer_ack_wakes_and_is_serviced_end_to_end(lk, tmp_path):
    """The whole self-pipe chain in one go: a peer ACK arriving on the capture
    thread records the observation AND wakes the loop, the next
    _sleep_interruptible services the follow, and the wake byte is drained so
    the loop does not then busy-spin (a leftover byte would make every
    subsequent select return at once)."""
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))   # real observe + real _wake_loop
    assert _woken(keeper)                    # the capture thread woke the loop
    keeper._sleep_interruptible(1)
    assert keeper.fired == ["100.64.4.60"]   # ...and the loop serviced the follow
    assert not _woken(keeper)                # ...and drained the wake byte


def test_wake_fileno_is_the_nonblocking_write_end(lk):
    """set_wakeup_fd (wired in main()) needs the socket's write end and requires
    a non-blocking fd. Guard both: the wrong end would drop delivered signals to
    the 1s tick, and a blocking fd would make main() raise at startup."""
    keeper = _keeper(lk)
    assert keeper.wake_fileno() == keeper._wake_w.fileno()
    assert keeper._wake_w.getblocking() is False


def test_close_releases_the_wake_socket(lk):
    # run() no longer closes the wake socket; the entry point calls close() AFTER
    # set_wakeup_fd(-1) so a shutdown-window signal can never hit a closed fd.
    keeper = _keeper(lk)
    keeper.close()
    with pytest.raises(OSError):
        keeper._wake_w.send(b"\x00")   # write end is closed


def _stub_main(monkeypatch, keeper_cls, *argv_extra, iface_args=True):
    """Wire lease_keeper.main() for a spy test on a non-FreeBSD host: a fake Keeper,
    a runnable capture backend, no-op signal wiring (with the POSIX-only SIGUSR
    numbers faked in), and a synthetic argv (with --iface/--chaddr unless iface_args is
    False). Returns the module so the caller can also spy set_wakeup_fd."""
    import lease_keeper  # noqa: E402  # pylint: disable=import-outside-toplevel
    monkeypatch.setattr(lease_keeper, "_setup_logging", lambda _logfile: None)
    monkeypatch.setattr(lease_keeper, "Keeper", keeper_cls)
    monkeypatch.setattr(lease_keeper.BpfCapture, "unavailable_reason", staticmethod(lambda: None))
    # No ng_patch in a non-FreeBSD kernel: what kldstat would answer, without running it.
    monkeypatch.setattr(sys.modules["leasekeeper.vmac"], "_patch_module_loaded", lambda: False)
    monkeypatch.setattr(lease_keeper.signal, "signal", lambda *_a: None)
    monkeypatch.setattr(lease_keeper.signal, "SIGUSR1", 30, raising=False)
    monkeypatch.setattr(lease_keeper.signal, "SIGUSR2", 31, raising=False)
    ident = ["--iface", "eth0", "--chaddr", CHADDR_STR] if iface_args else []
    monkeypatch.setattr("sys.argv", [
        "lease_keeper", *ident, "--pidfile", "", "--hbfile", "", "--logfile", "", *argv_extra])
    return lease_keeper


def test_main_run_unregisters_wakeup_fd_before_close(monkeypatch):
    # The shutdown ordering (set_wakeup_fd(-1) BEFORE keeper.close()) must hold, or a
    # signal in the window would hit a closed wake fd. Pin the whole sequence so a
    # future move of either finally cannot silently reintroduce that race.
    events = []

    class _FakeKeeper:
        def __init__(self, *_a, **_k):
            pass

        def wake_fileno(self):
            return 7

        def run(self):
            events.append("run")
            return 0

        def close(self):
            events.append("close")

    lease_keeper = _stub_main(monkeypatch, _FakeKeeper)
    monkeypatch.setattr(lease_keeper.signal, "set_wakeup_fd", lambda fd: events.append(f"wakeupfd={fd}"))
    assert lease_keeper.main() == 0
    assert events == ["wakeupfd=7", "run", "wakeupfd=-1", "close"]


def test_main_once_closes_keeper_without_arming_wakeup_fd(monkeypatch):
    # --once must also close the keeper (its wake socketpair opened in __init__),
    # even though it never arms set_wakeup_fd -- else a repeated in-process
    # main(--once) leaks two fds per call.
    events = []
    armed = []

    class _FakeKeeper:
        def __init__(self, *_a, **_k):
            pass

        def claim_once(self):
            events.append("claim_once")
            return 0

        def close(self):
            events.append("close")

    lease_keeper = _stub_main(monkeypatch, _FakeKeeper, "--once")
    monkeypatch.setattr(lease_keeper.signal, "set_wakeup_fd", armed.append)
    assert lease_keeper.main() == 0
    assert events == ["claim_once", "close"]   # closed after the one-shot claim
    assert not armed                           # --once never armed the signal wakeup fd


_CONF_LINE = ("request=100.64.4.7|iface=vtnet0|chaddr=00:00:5e:00:01:fe|demote=0|vhid=254|"
              "follow=1|cidmode=default|hostname=fw1|arpnudge=120|"
              "arplistenpromisc=0|defaultroutemode=enforce|backupegress=1|backupegressform=split|"
              "backupegressgateway=10.0.0.1|backupegressinterface=|backupegressprefixes=|vlanpcp=6")


def _spy_main(monkeypatch, *argv, iface_args=False):
    """lease_keeper wired by _stub_main with a spy Keeper and no route(8) or wakeup-fd
    side effects; returns (module, built) where built receives the Keeper's args and
    kwargs (stays empty when it was never built)."""
    built = {}

    class _SpyKeeper:
        def __init__(self, *a, **k):
            built["args"], built["kwargs"] = a, k

        def wake_fileno(self):
            return 7

        def run(self):
            return 0

        def close(self):
            pass

    class _SpyVmac:   # the startup teardown_unless_master: no ngctl
        def __init__(self, *a, **k):
            built["vmac"] = {"args": a, "kwargs": k, "self": self}

        def teardown_unless_master(self, probe, **k):
            built["vmac"]["teardown"] = (probe, k)

        def status(self):
            return None

    lease_keeper = _stub_main(monkeypatch, _SpyKeeper, *argv, iface_args=iface_args)
    monkeypatch.setattr(lease_keeper, "withdraw_unless_master", lambda *_a: None)   # no route(8)
    monkeypatch.setattr(lease_keeper, "VmacEgress", _SpyVmac)
    monkeypatch.setattr(lease_keeper.signal, "set_wakeup_fd", lambda _fd: None)
    return lease_keeper, built


def _conf_main(monkeypatch, tmp_path, conf_text, *argv):
    """Run lease_keeper.main() the way rc.d starts it (--conf, no settings on the
    command line) with a spy Keeper; returns (exit code, built as in _spy_main)."""
    conf = tmp_path / "keeper.conf"
    conf.write_text(conf_text)
    lease_keeper, built = _spy_main(monkeypatch, "--conf", str(conf), *argv)
    return lease_keeper.main(), built


def test_main_reads_its_settings_from_keeper_conf(monkeypatch, tmp_path):
    # rc.d passes only the id: every setting, the DHCP identity included, comes from the
    # keeper's own keeper.conf record, so none of it is on the command line (ps).
    rc, built = _conf_main(monkeypatch, tmp_path, "# header\n" + _CONF_LINE + "\n",
                           "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["args"][:3] == ("vtnet0", "00:00:5e:00:01:fe", "100.64.4.7")
    k = built["kwargs"]
    assert (k["vhid"], k["follow"], k["arp_nudge"], k["arp_listen_promisc"]) == ("254", True, 120, False)
    assert (k["vendor_class"], k["client_id"], k["hostname"]) == (None, "mac", "fw1")
    assert k["default_route_mode"] == "enforce"
    assert k["backup_egress"].enabled and k["backup_egress"].gateway == "10.0.0.1"
    assert k["backup_egress"].interface is None and k["backup_egress"].prefixes == ()
    assert k["vlan_pcp"] == 6


def test_main_dhcp_options_from_keeper_conf(monkeypatch, tmp_path):
    # The model writes Send Options as code:hex and Request Options as codes.
    line = _CONF_LINE + "|sendopts=60:7361676d,90:0102|reqopts=119,6"
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    k = built["kwargs"]
    assert k["send_opts"] == [(60, b"sagm"), (90, b"\x01\x02")]
    assert k["request_codes"] == [119, 6]
    assert k["config_error"] is None


@pytest.mark.parametrize("field", ["sendopts=60", "sendopts=60:zz", "sendopts=0:01",
                                   "sendopts=300:01", "reqopts=1,x", "reqopts=0"])
def test_main_unusable_dhcp_options_are_a_config_error(monkeypatch, tmp_path, field):
    # A hand-edited or foreign keeper.conf: the keeper still starts (no crash loop)
    # with a configuration error, so it sends no DHCP and the banner says why.
    rc, built = _conf_main(monkeypatch, tmp_path, f"{_CONF_LINE}|{field}", "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["kwargs"]["config_error"].startswith("keeper.conf DHCP options unusable")
    assert built["kwargs"]["send_opts"] == [] and built["kwargs"]["request_codes"] == []


@pytest.mark.parametrize("case", [
    ("", 0, False), ("0", 0, False), ("7", 7, False),
    ("8", 0, True), ("-1", 0, True), ("six", 0, True)])
def test_main_vlan_priority_from_keeper_conf(monkeypatch, tmp_path, caplog, case):
    # case = (vlanpcp value, the priority the keeper gets, whether it warns). Blank is
    # Disabled; a value outside 0-7 (only reachable via a hand-edited config.xml)
    # sets no priority, with a warning, instead of crash-looping.
    value, expected, warns = case
    line = _CONF_LINE.replace("vlanpcp=6", f"vlanpcp={value}")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["kwargs"]["vlan_pcp"] == expected
    assert ("invalid VLAN priority" in caplog.text) == warns


@pytest.mark.parametrize("case", [
    ("vipbits=21|wangw=100.64.4.1", 21, "100.64.4.1", False),
    ("vipbits=|wangw=", None, None, False),            # no VIP prefix / no single gateway
    ("", None, None, False),                           # an older template without the keys
    ("vipbits=33|wangw=100.64.4.1", None, "100.64.4.1", True),
    ("vipbits=x|wangw=", None, None, True)])
def test_main_vip_network_from_keeper_conf(monkeypatch, tmp_path, caplog, case):
    # case = (fields, vip_bits, wan_gateway, whether it warns). An invalid prefix
    # (only via a hand-edited config.xml) is dropped with a warning: the prefix is then
    # not followed, instead of argparse exiting into a crash loop.
    fields, bits, gateway, warns = case
    line = _CONF_LINE + (f"|{fields}" if fields else "")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["kwargs"]["vip_bits"] == bits and built["kwargs"]["wan_gateway"] == gateway
    assert ("invalid VIP prefix length" in caplog.text) == warns


def test_keeper_hands_the_vip_network_to_the_follow_policy(lk):
    # An empty wangw reaches the policy as "no configured gateway".
    assert _keeper(lk, follow=True, vip_bits=24, wan_gateway="")._follow._net == lk.NetConfig(24, None)
    assert _keeper(lk, follow=True)._follow._net == lk.NetConfig()


def test_main_command_line_wins_over_keeper_conf(monkeypatch, tmp_path):
    # A manual run can override one setting without editing keeper.conf.
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE, "--keeper-id", "100_64_4_7",
                           "--client-id=other", "--arp-nudge", "30", "--vlan-pcp", "3")
    assert rc == 0
    assert built["kwargs"]["client_id"] == "other" and built["kwargs"]["arp_nudge"] == 30
    assert built["kwargs"]["vlan_pcp"] == 3
    assert built["kwargs"]["hostname"] == "fw1"   # the rest still from the record


def test_main_empty_and_zero_fields_mean_not_set(monkeypatch, tmp_path):
    # An empty value means "not set" (the option keeps its default) and a flag is on
    # only for "1".
    line = "request=100.64.4.7|iface=vtnet0|chaddr=00:00:5e:00:01:fe|follow=0|cidmode=|arpnudge="
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    k = built["kwargs"]
    assert (k["follow"], k["client_id"], k["arp_nudge"]) == (False, None, 0)
    assert k["default_route_mode"] == "off" and not k["backup_egress"].enabled


@pytest.mark.parametrize("flag_key, read", [
    ("follow", lambda k: k["follow"]),
    ("arplistenpromisc", lambda k: k["arp_listen_promisc"]),
    ("backupegress", lambda k: k["backup_egress"].enabled),
])
def test_main_flag_field_turns_its_flag_on(monkeypatch, tmp_path, flag_key, read):
    base = "request=100.64.4.7|iface=vtnet0|chaddr=00:00:5e:00:01:fe|defaultroutemode=enforce"
    rc, built = _conf_main(monkeypatch, tmp_path, f"{base}|{flag_key}=0", "--keeper-id", "100_64_4_7")
    assert rc == 0 and read(built["kwargs"]) is False
    rc, built = _conf_main(monkeypatch, tmp_path, f"{base}|{flag_key}=1", "--keeper-id", "100_64_4_7")
    assert rc == 0 and read(built["kwargs"]) is True


def test_daemon_reads_every_keeper_conf_key():
    # The daemon's key map is the only place a keeper.conf field becomes a setting: a
    # key the template emits but the map lacks would be ignored silently. "demote" is
    # read only by the CARP status hook.
    import lease_keeper  # noqa: E402  # pylint: disable=import-outside-toplevel
    template = os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "service",
                            "templates", "OPNsense", "CarpVipDhcp", "keeper.conf")
    with open(template, encoding="utf-8") as f:
        emitted = set(re.findall(r"(\w+)=\{\{", f.read()))
    assert {"request", "cidmode", "demote"} <= emitted      # the regex itself still matches
    assert set(lease_keeper._CONF_VALUES) | set(lease_keeper._CONF_FLAGS) | {"demote"} == emitted


@pytest.mark.parametrize("conf_text", ["", "# only a comment\n",
                                       _CONF_LINE.replace("100.64.4.7", "100.64.4.8"), None])
def test_main_missing_record_exits_for_a_retry(monkeypatch, tmp_path, conf_text):
    # configd rewrites keeper.conf by truncating it first, so a respawn can find the
    # file empty (or, None here, absent): exit with the dedicated code (daemon(8)
    # restarts the child) and build nothing.
    conf = tmp_path / "keeper.conf"
    if conf_text is not None:
        conf.write_text(conf_text)
    lease_keeper, built = _spy_main(monkeypatch, "--conf", str(conf), "--keeper-id", "100_64_4_7")
    with pytest.raises(SystemExit) as exc:
        lease_keeper.main()
    assert exc.value.code == lease_keeper.EXIT_NO_RECORD
    assert not built


@pytest.mark.parametrize("argv", [("--conf", "keeper.conf"), ("--keeper-id", "100_64_4_7")])
def test_main_conf_and_keeper_id_go_together(monkeypatch, argv):
    lease_keeper, built = _spy_main(monkeypatch, *argv)
    with pytest.raises(SystemExit) as exc:
        lease_keeper.main()
    assert exc.value.code == 2 and not built


def test_main_invalid_mode_in_conf_falls_back_with_a_warning(monkeypatch, tmp_path, caplog):
    line = _CONF_LINE.replace("defaultroutemode=enforce", "defaultroutemode=bogus").replace(
        "backupegressform=split", "backupegressform=bogus")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["kwargs"]["default_route_mode"] == "off"
    assert built["kwargs"]["backup_egress"].form == "split"
    assert "unknown default-route mode 'bogus'" in caplog.text
    assert "unknown backup-egress form 'bogus'" in caplog.text


def test_main_runs_with_an_older_supervisors_full_command_line(monkeypatch):
    # A daemon(8) supervisor started by an older version respawns this script with
    # every setting on its command line (and --capture-backend); until the upgrade
    # restarts it, that must still run with the same settings.
    lease_keeper, built = _spy_main(
        monkeypatch, "--request", "100.64.4.7", "--vhid", "254", "--follow",
        "--client-id=user@isp", "--arp-nudge", "120", "--default-route-mode=enforce",
        "--backup-egress", "--backup-egress-form=prefixes", "--backup-egress-prefixes", "1.0.0.0/8",
        "--capture-backend", "bpf", iface_args=True)
    assert lease_keeper.main() == 0
    k = built["kwargs"]
    assert (k["vhid"], k["follow"], k["client_id"], k["arp_nudge"]) == ("254", True, "user@isp", 120)
    assert k["default_route_mode"] == "enforce"
    assert k["backup_egress"].form == "prefixes" and k["backup_egress"].prefixes == ("1.0.0.0/8",)


def test_main_invalid_arp_nudge_in_conf_turns_the_nudge_off(monkeypatch, tmp_path, caplog):
    # Only reachable via a hand-edited config.xml: fall back to off with a warning
    # rather than crash-loop the supervised daemon.
    line = _CONF_LINE.replace("arpnudge=120", "arpnudge=soon")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["kwargs"]["arp_nudge"] == 0
    assert "invalid ARP nudge interval" in caplog.text


def test_main_without_conf_still_needs_iface_and_chaddr(monkeypatch):
    # Manual runs without --conf keep the old CLI; with no interface/chaddr at all the
    # daemon refuses to start.
    lease_keeper, built = _spy_main(monkeypatch)
    with pytest.raises(SystemExit) as exc:
        lease_keeper.main()
    assert exc.value.code == 2 and not built


def test_read_loop_uses_its_own_buflen_arg(lk, monkeypatch):
    # The bpf read size is the reader thread's own arg, not shared instance state, so
    # a concurrent restart cannot rebind it under an old reader. Guard it: os.read is
    # called with the arg buflen (reintroducing self._buflen would fail this).
    cap = lk.BpfCapture("eth0", False, lambda _f: None, lambda _f: None)
    reads = []
    monkeypatch.setattr(select, "select", lambda r, _w, _x: ([r[0]], [], []))   # bpf fd readable

    def _fake_read(_fd, n):
        reads.append(n)
        raise OSError("stop the loop after one read")
    monkeypatch.setattr(os, "read", _fake_read)
    monkeypatch.setattr(os, "close", lambda _fd: None)   # fd / wake_reader are fakes here
    stop = types.SimpleNamespace(is_set=lambda: False)
    cap._read_loop(fd=11, wake_reader=12, stop_event=stop, buflen=9000)
    assert reads == [9000]


def _bpf_ioctls(lk, monkeypatch, fail_req=None):
    """Patch capture_bpf's fcntl with an ioctl recorder; returns the list of
    (request, argument) calls. fail_req raises EINVAL for that request."""
    from leasekeeper import capture_bpf  # pylint: disable=import-outside-toplevel
    calls = []

    def _ioctl(_fd, req, arg=None):
        calls.append((req, arg))
        if req == fail_req:
            raise OSError(errno.EINVAL, "Invalid argument")
        if req == lk.BIOCGDLT:
            return struct.pack("I", lk.DLT_EN10MB)
        if req == lk.BIOCGBLEN:
            return struct.pack("I", 4096)
        return 0
    monkeypatch.setattr(capture_bpf, "fcntl", types.SimpleNamespace(ioctl=_ioctl))
    return calls


def test_bpf_sets_the_vlan_priority_on_each_descriptor(lk, monkeypatch):
    calls = _bpf_ioctls(lk, monkeypatch)
    cap = lk.BpfCapture("vlan832", False, lambda _f: None, lambda _f: None, vlan_pcp=6)
    assert cap._configure(5) == 4096
    assert (lk.BIOCSETVLANPCP, struct.pack("I", 6)) in calls
    assert cap.vlan_pcp_error is None


def test_bpf_vlan_priority_zero_sets_nothing(lk, monkeypatch):
    # 0 (Disabled and Best Effort) leaves the priority to the VLAN device, like
    # bpf's own default.
    calls = _bpf_ioctls(lk, monkeypatch)
    cap = lk.BpfCapture("vlan832", False, lambda _f: None, lambda _f: None, vlan_pcp=0)
    cap._configure(5)
    assert lk.BIOCSETVLANPCP not in [req for req, _arg in calls]


def test_bpf_vlan_priority_failure_keeps_the_capture(lk, monkeypatch, caplog):
    # An environment error must not stop DHCP: send without the priority, log it
    # and publish it for the banner; a later descriptor that takes it clears it.
    _bpf_ioctls(lk, monkeypatch, fail_req=lk.BIOCSETVLANPCP)
    cap = lk.BpfCapture("vlan832", False, lambda _f: None, lambda _f: None, vlan_pcp=6)
    assert cap._configure(5) == 4096
    assert cap.vlan_pcp_error == "EINVAL"
    assert "VLAN priority 6 not set on vlan832" in caplog.text
    _bpf_ioctls(lk, monkeypatch)    # the next descriptor takes the priority
    cap._configure(6)
    assert cap.vlan_pcp_error is None


def test_id_opts_empty_by_default(lk):
    keeper = _keeper(lk)
    assert keeper._dhcp._id_opts == []


def test_id_opts_built_from_args(lk):
    keeper = _keeper(lk, vendor_class="MSFT 5.0", client_id="keeper-1", hostname="vip")
    assert ("vendor_class_id", "MSFT 5.0") in keeper._dhcp._id_opts
    assert ("client_id", b"keeper-1") in keeper._dhcp._id_opts
    assert ("hostname", "vip") in keeper._dhcp._id_opts


@pytest.mark.parametrize("setting", ["mac", "MAC", " Mac "])
def test_client_id_mac_sends_type1_plus_chaddr(lk, setting):
    # "mac" = hardware type 1 + the chaddr (the dhclient default form), any case.
    keeper = _keeper(lk, client_id=setting)
    assert keeper._dhcp.client_id == b"\x01" + CHADDR


def test_client_id_mac_follows_the_chaddr_override(lk):
    # The keeper's chaddr IS the override when one is set (the template passes it as
    # --chaddr), so "mac" must follow it, never the NIC's own MAC.
    override = "02:aa:bb:cc:dd:ee"
    keeper = lk.Keeper("eth0", override, "100.64.4.7", hbfile=None, client_id="mac")
    assert keeper._dhcp.client_id == b"\x01" + bytes.fromhex("02aabbccddee")


def test_client_id_mac_uses_chaddr_not_eth_src(lk):
    # A separate frame source MAC must not leak into the identity: option 61 mirrors
    # chaddr, which is what the server keys the lease on.
    keeper = _keeper(lk, client_id="mac", eth_src="02:11:22:33:44:55")
    assert keeper._dhcp.client_id == b"\x01" + CHADDR


def test_client_id_text_is_sent_as_text(lk):
    # A value that only contains "mac" is still text, as is a MAC typed by hand.
    assert _keeper(lk, client_id="macbook")._dhcp.client_id == b"macbook"
    assert _keeper(lk, client_id=CHADDR_STR)._dhcp.client_id == CHADDR_STR.encode()


def test_client_id_absent_when_empty(lk):
    assert _keeper(lk, client_id="")._dhcp.client_id is None
    assert _keeper(lk)._dhcp.client_id is None


def test_client_id_mac_on_the_wire(lk):
    # Option 61, length 7, type 1, then the 6 MAC bytes: the bytes a server compares.
    keeper = _keeper(lk, client_id="mac")
    raw = lk._encode_dhcp_options([(lk.DhcpOptName.CLIENT_ID, keeper._dhcp.client_id)])
    assert raw == bytes([61, 7, 1]) + CHADDR + bytes([255])


def _release_options(keeper):
    # A capture stand-in that keeps every DhcpSend, to inspect the options sent.
    sent = []
    keeper._dhcp._capture = types.SimpleNamespace(send_dhcp=sent.append)
    keeper._dhcp.release("100.64.4.7", "100.64.4.1")
    assert len(sent) == 1
    return [o for o in sent[0].options if isinstance(o, tuple)]


def test_release_carries_the_client_id(lk):
    # RFC 2131: the same client-id as the messages that got the lease, or a server
    # keyed on option 61 cannot match the RELEASE to it.
    keeper = _keeper(lk, client_id="mac", vendor_class="acme", hostname="fw1")
    opts = _release_options(keeper)
    assert (lk.DhcpOptName.CLIENT_ID, b"\x01" + CHADDR) in opts
    # Table 5: vendor class and hostname MUST NOT be in a RELEASE.
    names = [n for n, _ in opts]
    assert lk.DhcpOptName.VENDOR_CLASS_ID not in names
    assert lk.DhcpOptName.HOSTNAME not in names


def test_release_without_client_id_sends_none(lk):
    names = [n for n, _ in _release_options(_keeper(lk))]
    assert lk.DhcpOptName.CLIENT_ID not in names


def test_fmt_client_id(lk):
    assert lk._fmt_client_id(None) == "none"
    assert lk._fmt_client_id(b"\x01" + CHADDR) == "type 1 + " + CHADDR_STR
    assert lk._fmt_client_id(b"keeper-1") == "text, 8 bytes"   # value never shown


def test_model_client_identifier_choices_match_the_daemon():
    # The model's Client identifier choices (and its default for new keepers) must be
    # exactly the cidmode values the daemon knows, or a keeper would start with a
    # configuration error instead of its identity.
    import lease_keeper  # noqa: E402  # pylint: disable=import-outside-toplevel
    model = os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "mvc", "app",
                         "models", "OPNsense", "CarpVipDhcp", "CarpVipDhcp.xml")
    with open(model, encoding="utf-8") as f:
        text = f.read()
    field = re.search(r'<clientIdentifier type="OptionField">(.*?)</clientIdentifier>', text, re.S)
    assert field is not None
    default = re.search(r"<Default>([^<]*)</Default>", field.group(1))
    assert default is not None and default.group(1) == "default"
    choices = re.findall(r"<(\w+)>[^<]*</\1>", field.group(1).split("<OptionValues>")[1])
    assert tuple(choices) == lease_keeper.keeperconf.CLIENT_ID_MODES


@pytest.mark.parametrize("mode, sendopts, want", [         # want: (client-id, error)
    ("default", "", ("mac", None)),                      # type 1 + chaddr, as "mac" was
    ("none", "", (None, None)),
    ("options", "61:0100005e000108", (None, None)),      # 61 comes from Send Options
    ("options", "", (None, "no option 61 there")),        # fail safe: never a wrong identity
    ("none", "61:0100005e000108", (None, "option 61 in Send Options")),   # as the model refuses
    ("bogus", "", (None, "unknown Client identifier choice")),
])
def test_main_client_identifier_choice(monkeypatch, tmp_path, mode, sendopts, want):
    want_client_id, want_error = want
    line = _CONF_LINE.replace("cidmode=default", f"cidmode={mode}") + f"|sendopts={sendopts}"
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["kwargs"]["client_id"] == want_client_id
    error = built["kwargs"]["config_error"]
    assert (error is None) if want_error is None else (want_error in error)


def test_main_reads_an_unmigrated_record_as_before(monkeypatch, tmp_path):
    # A keeper.conf rendered from a config not migrated to model 1.4.0 (or by the
    # 1.17 template) keeps its identity: vendorclass and clientid as they were.
    line = _CONF_LINE.replace("cidmode=default", "vendorclass=MSFT 5.0|clientid=mac")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    k = built["kwargs"]
    assert (k["vendor_class"], k["client_id"], k["config_error"]) == ("MSFT 5.0", "mac", None)
    line = _CONF_LINE.replace("cidmode=default", "vendorclass=|clientid=")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["kwargs"]["client_id"] is None    # empty: no option 61, as in 1.17


_AGREEMENT_RECORDS = [
    "cidmode=default", "cidmode=none", "cidmode=options", "cidmode=bogus", "",
    "cidmode=options|sendopts=61:4b65657065722d31", "cidmode=none|sendopts=61:4b65657065722d31",
    "cidmode=default|sendopts=61:4b65657065722d31", "cidmode=default|sendopts=52:01",
    "cidmode=default|sendopts=zz", "vendorclass=acme|clientid=mac", "vendorclass=|clientid=Keeper-1",
    "vendorclass=acme|clientid=mac|sendopts=60:6162", "clientid=mac|sendopts=61:6162",
]


def _daemon_identity(kwargs):
    """(configuration error or None, option 61 bytes or None) for a keeper the daemon
    built: its own configuration error, else the option check it runs at start
    (keeper.dhcp_options_check), and the 61 it then sends (as DhcpClient.client_id:
    the identity field's, else the one in Send Options)."""
    # pylint: disable=import-outside-toplevel
    from leasekeeper.codec import option_problem
    from leasekeeper.constants import DhcpOpt, DhcpOptName
    from leasekeeper.dhcpclient import _identity_options
    id_opts = _identity_options(kwargs["vendor_class"], kwargs["client_id"], kwargs["hostname"],
                                "00:00:5e:00:01:fe")
    problem = kwargs["config_error"] or option_problem(id_opts, kwargs["send_opts"])
    sent = next((v for n, v in id_opts if n == DhcpOptName.CLIENT_ID), None) or next(
        (v for code, v in kwargs["send_opts"] if code == DhcpOpt.CLIENT_ID), None)
    return problem, sent


@pytest.mark.parametrize("fields", _AGREEMENT_RECORDS)
def test_status_page_agrees_with_the_daemon(monkeypatch, tmp_path, fields):
    # The status page shows "invalid" for exactly what the daemon refuses, "none"
    # when it sends no option 61, and otherwise the option 61 it sends.
    import status  # noqa: E402  # pylint: disable=import-outside-toplevel
    from leasekeeper.dhcpclient import _fmt_client_id  # pylint: disable=import-outside-toplevel
    base = "request=100.64.4.7|iface=vtnet0|chaddr=00:00:5e:00:01:fe|vhid=254|hostname=fw1"
    line = f"{base}|{fields}" if fields else base
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    rec = dict(field.split("=", 1) for field in line.split("|"))
    problem, sent = _daemon_identity(built["kwargs"])
    if problem is not None:
        assert status.client_id_label(rec) == "invalid" and status.send_options_label(rec) == "invalid"
    else:
        assert status.client_id_label(rec) == _fmt_client_id(sent)
        assert status.send_options_label(rec) != "invalid"


def test_main_explicit_client_id_wins_over_the_choice(monkeypatch, tmp_path):
    # A manual run or an older supervisor's command line still sets the client-id.
    line = _CONF_LINE.replace("cidmode=default", "cidmode=none")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7", "--client-id=isp-login")
    assert rc == 0 and built["kwargs"]["client_id"] == "isp-login"


class _FakeCapture:
    """A no-op capture for tests that drive the keeper's send paths (nudge/DORA) without a
    real /dev/bpf socket: the send methods just succeed, so the ArpNudge stamps its clock."""
    def __init__(self, *_a, **_k):
        self.promisc = False
        self.vlan_pcp_error = None

    def start(self):
        return True

    def stop(self):
        pass

    def alive(self):
        return True

    def send_arp_request(self, *_a):
        pass

    def send_dhcp(self, _msg):
        pass


def _nudge_keeper(lk, arp_nudge=240, hbfile=None, **kwargs):
    keeper = _keeper(lk, hbfile=hbfile, arp_nudge=arp_nudge, **kwargs)
    # No-op send so the nudge succeeds without a real bpf fd. The ArpNudge holds its own
    # capture reference (bound at construction), so swap both.
    keeper._capture = keeper._nudge._capture = _FakeCapture()
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._probe_carp_master = lambda: True   # the real probe needs ifconfig
    return keeper


def test_arp_nudge_component_direct(lk):
    # ArpNudge alone (no Keeper): interval floor at construction, the injected
    # master probe gates every send, and the reachability stamp starts at 0.
    role = {"master": True}
    sent = []
    capture = types.SimpleNamespace(send_arp_request=lambda *a: sent.append(a))
    n = lk.ArpNudge(capture, CHADDR_STR, 1, lambda: role["master"])
    assert n.interval == lk.ARP_NUDGE_MIN     # floored: a typo cannot flood the segment
    assert n.last_reply == 0.0

    n.maybe_nudge("100.64.4.7", "100.64.4.1")
    first = n.last_nudge
    assert first > 0   # master + due -> sent
    # the who-has goes out from (chaddr, leased IP) toward the gateway
    assert sent == [(CHADDR_STR, "100.64.4.7", "100.64.4.1")]

    role["master"] = False
    n.maybe_nudge("100.64.4.7", "100.64.4.1", force=True)
    assert n.last_nudge == first   # backup: never nudge, even forced


def test_nudge_off_by_default(lk):
    keeper = _keeper(lk)
    assert keeper._nudge.interval == 0
    keeper._arp_nudge(force=True)   # must be a no-op, not an error
    assert keeper._nudge.last_nudge == 0.0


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
    n.last_nudge = 0.0
    n.maybe_nudge("100.64.4.7", "100.64.4.1", master=None)   # probe-failed value -> no nudge, still no hook
    assert len(sent) == 1 and not probed


def test_backend_unavailable_reason_contract(lk, monkeypatch):
    # bpf: a reason when fcntl is missing (non-POSIX), None when present.
    monkeypatch.setattr("leasekeeper.capture_bpf.fcntl", None)
    assert lk.BpfCapture.unavailable_reason() is not None
    monkeypatch.setattr("leasekeeper.capture_bpf.fcntl", object())
    assert lk.BpfCapture.unavailable_reason() is None


def test_dispatch_follow_update_builds_configctl_command(lk, monkeypatch):
    # The injected follow dispatch (moved out of FollowPolicy into the keeper)
    # builds the configd command: old + new, plus the cross-subnet gw args.
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    keeper = _keeper(lk)
    keeper._dispatch_follow_update("100.64.4.7", "100.64.4.60", [])
    keeper._dispatch_follow_update("100.64.4.7", "203.0.113.9", ["100.64.4.1", "203.0.113.1", "24"])
    assert calls[0] == ["/usr/local/sbin/configctl", "-d", "carpvipdhcp", "follow_update",
                        "100.64.4.7", "100.64.4.60"]
    assert calls[1][-3:] == ["100.64.4.1", "203.0.113.1", "24"]   # gw args appended


def test_follow_deferred_when_dispatch_launch_fails(lk, tmp_path, monkeypatch):
    # END-TO-END through the REAL seam (keeper._dispatch_follow_update ->
    # syscmd.spawn -> subprocess.Popen): if configctl cannot even be launched, the
    # follow must be DEFERRED, not lost. The daemon must not advance the target or
    # adopt the binding, or it would strand itself on the new address with the CARP
    # VIP config still on the old one and no way to re-fire. The next renewal (with
    # a working launch) then completes the follow. This is the outcome the whole
    # spawn-raises contract exists for -- not just that _dispatch_follow_update
    # propagates the OSError, but that FollowPolicy turns it into a retry.
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")   # REAL throttle, tmp-backed
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"

    launched = []

    def boom(cmd, *_a, **_k):
        launched.append(cmd)
        raise OSError("fork/exec failed")
    monkeypatch.setattr(lk.subprocess, "Popen", boom)

    assert keeper._follow.on_changed_address(
        "100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is False   # deferred
    assert launched                                        # the real Popen seam was reached
    assert keeper._follow.target == "100.64.4.7"           # target NOT advanced
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"     # binding NOT adopted
    assert keeper._follow._attempt.followed_ip is None     # not latched -> watchdog stays inert
    # The failed dispatch must NOT arm the follow throttle, or it would delay its
    # own retry by MIN_FOLLOW_INTERVAL. With the real throttle in place, the
    # immediate retry below only completes if the throttle was left disarmed.
    assert keeper._follow._last_follow_time() == 0.0

    ok = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: ok.append(cmd))
    assert keeper._follow.on_changed_address(
        "100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True    # prompt retry completes it
    assert ok and ok[0][4:6] == ["100.64.4.7", "100.64.4.60"]   # dispatched old -> new
    assert keeper._follow.target == "100.64.4.60"          # now advanced
    assert keeper._dhcp.binding.yiaddr == "100.64.4.60"
    assert keeper._follow._last_follow_time() > 0.0        # a real follow DID arm the throttle


def test_watchdog_redrives_stalled_follow(lk, tmp_path, monkeypatch):
    # The second re-drive mechanism: a follow that WAS dispatched but whose service
    # restart never replaced us (still alive past FOLLOW_RETRY_DEADLINE) is
    # re-dispatched through the real seam. Guarded by followed_ip + follow_from.
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    att = keeper._follow._attempt
    att.follow_from = "100.64.4.7"
    att.followed_ip = "100.64.4.60"
    att.fired_at = time.monotonic() - lk.FOLLOW_RETRY_DEADLINE - 1   # past the retry deadline
    keeper._follow.watchdog()
    assert calls and calls[0][:4] == ["/usr/local/sbin/configctl", "-d", "carpvipdhcp", "follow_update"]
    assert calls[0][4:6] == ["100.64.4.7", "100.64.4.60"]   # re-driven old -> new


def test_watchdog_waits_within_deadline(lk, tmp_path, monkeypatch):
    # A dispatched follow that is still WITHIN FOLLOW_RETRY_DEADLINE must be left
    # alone: re-driving early would restart the daemon every maintain tick. This is
    # the negative of test_watchdog_redrives_stalled_follow.
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    att = keeper._follow._attempt
    att.follow_from = "100.64.4.7"
    att.followed_ip = "100.64.4.60"
    att.fired_at = time.monotonic()                        # just fired -> inside the deadline
    keeper._follow.watchdog()
    assert not calls                                       # no premature re-drive


def test_watchdog_inert_without_dispatched_follow(lk, tmp_path, monkeypatch):
    # The guard: with no dispatched follow in flight (fresh _attempt, followed_ip
    # None -- e.g. after a launch failure), the watchdog must not fire anything.
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    keeper._follow.watchdog()                              # fresh _attempt
    assert not calls


def test_follow_update_idempotent_for_same_address(lk, tmp_path, monkeypatch):
    # _follow_update's guard: once we have asked configd for an address, asking
    # again returns True WITHOUT a second dispatch/restart (the watchdog owns retry
    # via _fire_follow_update, which bypasses this guard).
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    keeper._follow.target = "100.64.4.7"
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    assert keeper._follow._follow_update("100.64.4.60") is True   # dispatched once
    assert len(calls) == 1
    assert keeper._follow._follow_update("100.64.4.60") is True   # already asked -> no 2nd dispatch
    assert len(calls) == 1


def test_nudge_interval_floor(lk):
    keeper = _keeper(lk, arp_nudge=1)
    assert keeper._nudge.interval == lk.ARP_NUDGE_MIN


def test_nudge_respects_interval_and_force(lk):
    keeper = _nudge_keeper(lk)
    keeper._arp_nudge()
    first = keeper._nudge.last_nudge
    assert first > 0
    keeper._arp_nudge()   # within the interval -> skipped
    assert keeper._nudge.last_nudge == first
    keeper._arp_nudge(force=True)   # forced (BOUND/RENEW/REBIND) -> sent
    assert keeper._nudge.last_nudge > first


def test_nudge_requires_gateway_and_lease(lk):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.server = None   # no router option and no server_id -> no target
    keeper._arp_nudge(force=True)
    assert keeper._nudge.last_nudge == 0.0
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = None   # not bound -> no source address
    keeper._arp_nudge(force=True)
    assert keeper._nudge.last_nudge == 0.0


def test_nudge_works_from_router_option_alone(lk):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.server = None
    keeper._dhcp.binding.router = "100.64.4.254"   # DHCP option 3 alone is a valid target
    keeper._arp_nudge(force=True)
    assert keeper._nudge.last_nudge > 0


def test_nudge_gated_to_carp_master(lk):
    keeper = _nudge_keeper(lk, vhid=199)
    keeper._probe_carp_master = lambda: False
    keeper._arp_nudge(force=True)
    assert keeper._nudge.last_nudge == 0.0   # never nudge from a CARP backup


def test_probe_carp_master_true_without_vhid(lk, monkeypatch):
    # No vhid means nothing to gate on: master, even when the ifconfig probe fails.
    def boom(*a, **k):
        raise OSError("ifconfig unavailable")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    keeper = _keeper(lk)
    assert keeper._probe_carp_master() is True


def test_probe_failure_skips_nudge(lk, monkeypatch):
    # A failed probe reports None, and the nudge fails closed on anything but
    # a confirmed MASTER.
    keeper = _keeper(lk, vhid=199, arp_nudge=240)
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.binding.server = "100.64.4.1"

    def boom(*a, **k):
        raise OSError("ifconfig unavailable")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    assert keeper._probe_carp_master() is None
    keeper._arp_nudge(force=True)
    assert keeper._nudge.last_nudge == 0.0


def test_ifconfig_probe_failure_warns_once_then_logs_recovery(lk, monkeypatch, caplog):
    # A persistent ifconfig failure silently disables the nudge and the
    # transition poll, so it must be visible -- but logged once per episode,
    # not on every 30s probe.
    keeper = _keeper(lk, vhid=199)
    calls = {"fail": True}

    def flaky(*_a, **_k):
        if calls["fail"]:
            raise OSError("ifconfig unavailable")
        return types.SimpleNamespace(returncode=0, stdout="\tcarp: MASTER vhid 199 advbase 1\n\tstatus: active\n")
    monkeypatch.setattr(lk.subprocess, "run", flaky)

    with caplog.at_level("INFO", logger="lease-keeper"):
        assert keeper._ifconfig() is None      # first failure
        assert keeper._ifconfig() is None      # still failing
        warns = [r for r in caplog.records if "probe failed" in r.getMessage()]
        assert len(warns) == 1                 # once per episode, not per call
        calls["fail"] = False
        assert keeper._ifconfig() is not None  # recovered
        assert any("probe recovered" in r.getMessage() for r in caplog.records)


def test_hb_nudge_tokens_present(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, hbfile=str(hb))
    keeper._dhcp.binding.router = "100.64.4.1"
    keeper._nudge.last_nudge = 1783350000.0
    keeper._nudge.last_reply = 1783350050.0
    keeper._hb()
    content = hb.read_text()
    assert " nudge=1783350000" in content
    assert " arpok=1783350050" in content
    assert " gw=100.64.4.1" in content


def test_hb_nudge_zeros_when_never_and_no_target(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, hbfile=str(hb))
    keeper._dhcp.binding.server = None   # enabled, but no target and nothing sent yet
    keeper._hb()
    content = hb.read_text()
    assert " nudge=0" in content
    assert " arpok=0" in content
    assert "gw=" not in content


def test_hb_no_nudge_tokens_when_off(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, arp_nudge=0, hbfile=str(hb))
    keeper._hb()
    content = hb.read_text()
    assert "nudge=" not in content
    assert "arpok=" not in content


def test_hb_pcperr_token_only_when_the_vlan_priority_failed(lk, tmp_path):
    # The system status banner shows the cause (pcperr) before the lease symptom.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, hbfile=str(hb))
    keeper._hb()
    assert "pcperr=" not in hb.read_text()
    keeper._capture.vlan_pcp_error = "EINVAL"
    keeper._hb()
    assert " pcperr=EINVAL" in hb.read_text()


def test_hb_master_token_reflects_carp_role(lk, tmp_path):
    # The status banner judges a stale arpok only on the master (master=1), so the
    # heartbeat must carry the current CARP role.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, vhid=199, hbfile=str(hb))
    keeper._was_master = True
    keeper._hb()
    assert " master=1" in hb.read_text()
    keeper._was_master = False
    keeper._hb()
    assert " master=0" in hb.read_text()


def test_role_watcher_retries_a_failed_promotion_and_reports_changes():
    # A promotion whose side effects raise is not committed, so the next poll fires it
    # again; on_change runs once per committed transition, never on the first role.
    from leasekeeper.carp import RoleWatcher  # pylint: disable=import-outside-toplevel
    calls = []

    def promote():
        calls.append("promote")
        if calls.count("promote") == 1:
            raise RuntimeError("side effect failed")

    role = RoleWatcher(254, probe=lambda: None, on_promote=promote, on_change=lambda: calls.append("change"))
    role.poll(False)                                  # first definite role
    with pytest.raises(RuntimeError):
        role.poll(True)
    assert role.was_master is False                   # not committed, so retried
    role.poll(True)
    role.poll(True)                                   # no transition, no hook
    role.poll(False)
    assert calls == ["promote", "promote", "change", "change"]


def _hb_fields(hb):
    """The heartbeat's key=value tokens as a dict."""
    return dict(tok.split("=", 1) for tok in hb.read_text().split()[1:] if "=" in tok)


@pytest.mark.parametrize("was_master, bound", [(False, "-"), (True, "100.64.4.7"), (None, "100.64.4.7")])
def test_hb_bound_only_off_a_backup(lk, tmp_path, was_master, bound):
    # A backup keeps a binding from a spell as master as its takeover hint, but holds
    # no lease (no renew, no learning the master's renewals), so it reports bound=-
    # and the status page shows standby. A master, or a role not known yet, reports it.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, hbfile=str(hb))
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._was_master = was_master
    keeper._hb()
    assert _hb_fields(hb)["bound"] == bound
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"       # the hint itself is kept


def test_hb_published_on_every_role_change(lk, monkeypatch, tmp_path):
    # The field case through the role tick: a demotion and a promotion each publish
    # the heartbeat at once (no waiting for the next refresh or renew), and the kept
    # binding is reported again as soon as the node is master.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, hbfile=str(hb))
    monkeypatch.setattr(keeper, "_reconcile_default_route", lambda *a, **kw: None)
    monkeypatch.setattr(keeper, "_arp_nudge", lambda *a, **kw: None)
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._role_tick(True)                          # initial role: nothing to publish
    assert not hb.exists()
    keeper._role_tick(False)
    assert (_hb_fields(hb)["bound"], _hb_fields(hb)["master"]) == ("-", "0")
    keeper._role_tick(True)
    assert (_hb_fields(hb)["bound"], _hb_fields(hb)["master"]) == ("100.64.4.7", "1")


def test_hb_no_master_token_before_first_probe(lk, tmp_path):
    # A vhid keeper's role is unknown until the first CARP probe; the token is then
    # omitted and the banner reads that as "not confirmed master", not judging arpok.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, vhid=199, hbfile=str(hb))
    assert keeper._was_master is None
    keeper._hb()
    assert "master=" not in hb.read_text()


def test_hb_master_token_true_without_vhid(lk, tmp_path):
    # A no-vhid keeper is the sole (non-CARP) master and still nudges, so its arpok
    # is a real signal the banner must judge: the role is seeded True and emitted.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, hbfile=str(hb))   # _keeper builds with no vhid
    assert keeper._was_master is True
    keeper._hb()
    assert " master=1" in hb.read_text()


def test_hb_demote_ok_only_for_lease_less_master_past_grace(lk, tmp_path):
    # demote_ok drives the CARP hook's demote=1 decision: set only for a master that
    # has stayed lease-less past DEMOTE_GRACE, never for a backup or a bound master,
    # and a just-promoted master is spared during its acquire grace.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, hbfile=str(hb))

    # A passive backup that holds no lease is never demote-worthy.
    keeper._was_master = False
    keeper._dhcp.binding.yiaddr = None
    keeper._hb()
    assert " demote_ok=0" in hb.read_text()
    assert keeper._unbound_master_since is None

    # A just-promoted, still-acquiring master: lease-less but inside the grace.
    keeper._was_master = True
    keeper._hb()
    assert " demote_ok=0" in hb.read_text()
    assert keeper._unbound_master_since is not None

    # Still a lease-less master, now past the grace -> demote-worthy.
    keeper._unbound_master_since -= lk.DEMOTE_GRACE + 5
    keeper._hb()
    assert " demote_ok=1" in hb.read_text()

    # It finally binds -> the episode clears and it is no longer demote-worthy.
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._hb()
    assert " demote_ok=0" in hb.read_text()
    assert keeper._unbound_master_since is None


def test_hb_demote_ok_resets_when_master_lost_within_grace(lk, tmp_path):
    # A promote->demote flap must reset the clock: a node demoted back to backup is
    # not demote-worthy even though its unbound-master episode was already past grace.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, hbfile=str(hb))
    keeper._was_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._hb()
    keeper._unbound_master_since -= lk.DEMOTE_GRACE + 5   # would demote as master...
    keeper._was_master = False                            # ...but it lost master first
    keeper._hb()
    assert " demote_ok=0" in hb.read_text()
    assert keeper._unbound_master_since is None


def test_hb_demote_ok_zero_for_unknown_role(lk, tmp_path):
    # Before the first CARP probe the role is unknown (None); a lease-less node with
    # an unknown role must never be judged demote-worthy (fail-safe direction).
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, hbfile=str(hb))
    assert keeper._was_master is None
    keeper._dhcp.binding.yiaddr = None
    keeper._hb()
    assert " demote_ok=0" in hb.read_text()
    assert keeper._unbound_master_since is None


def test_demote_ok_grace_boundary_is_exclusive(lk):
    # The grace is exclusive (> DEMOTE_GRACE): exactly at the grace is still not
    # demote-worthy, one instant past it is. Drives _demote_ok directly so the clock
    # is controlled rather than racing real time across two _hb calls.
    keeper = _keeper(lk, vhid=199)
    keeper._was_master = True
    keeper._dhcp.binding.yiaddr = None
    t0 = 1000.0
    assert keeper._demote_ok(t0) is False                          # episode opens, within grace
    assert keeper._demote_ok(t0 + lk.DEMOTE_GRACE) is False        # exactly at the grace: excluded
    assert keeper._demote_ok(t0 + lk.DEMOTE_GRACE + 0.001) is True  # just past: demote-worthy


def test_maintain_step_demotion_publishes_backup_role_not_stale_demote_ok(lk, tmp_path, monkeypatch):
    # A lease-less master demoted to backup, first observed at _maintain_step's role
    # gate, must publish master=0/demote_ok=0 in that step's heartbeat, not a stale
    # master=1/demote_ok=1 carried over from the pre-demotion role (which would read as
    # a backup asking the CARP hook to demote it). The gate commits the role first.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, hbfile=str(hb))
    keeper._was_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._unbound_master_since = time.monotonic() - (lk.DEMOTE_GRACE + 5)   # was demote-worthy as master
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: False)     # CARP just demoted us
    monkeypatch.setattr(keeper, "_sleep_interruptible", lambda *a, **kw: True)
    keeper._maintain_step()
    content = hb.read_text()
    assert " master=0" in content
    assert " demote_ok=0" in content
    assert keeper._was_master is False
    assert keeper._unbound_master_since is None


def test_maintain_step_gate_commits_promotion_when_sigusr2_missed(lk, monkeypatch):
    # A promotion whose SIGUSR2 wake was missed/coalesced must still be committed at
    # the role gate: _was_master flips to True and the early-renew latch is set, rather
    # than the node running the transmit path while _was_master stays False (which would
    # keep the heartbeat at master=0 and block the enforce-mode fail-stop).
    keeper = _keeper(lk, vhid=199)
    keeper._was_master = False
    keeper._dhcp.binding.yiaddr = None
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: True)         # promoted, SIGUSR2 missed
    monkeypatch.setattr(keeper, "_acquire_step", lambda: None)              # don't actually DORA
    monkeypatch.setattr(keeper, "_reconcile_default_route", lambda *a, **kw: None)
    keeper._maintain_step()
    assert keeper._was_master is True
    assert keeper._renew_asap is True


def test_master_transition_renews_early_and_nudges(lk):
    keeper = _nudge_keeper(lk, vhid=199)
    states = iter([True, False, True, True, True])
    keeper._probe_carp_master = lambda: next(states)
    keeper._role.poll()   # master from the start -> no transition
    assert keeper._renew_asap is False
    assert keeper._nudge.last_nudge == 0.0
    keeper._role.poll()   # backup -> remembers the role
    keeper._role.poll()   # backup -> master (the forced nudge probes again)
    assert keeper._renew_asap is True
    first = keeper._nudge.last_nudge
    assert first > 0
    keeper._role.poll()   # still master -> nothing new
    assert keeper._nudge.last_nudge == first


def test_promotion_requests_default_route_resync(lk):
    # Becoming CARP master asks the reconciler to re-assert the default (the zebra
    # resync after the interface flap that drove the promotion), and only on the
    # backup->master edge, not on every steady master tick.
    keeper = _nudge_keeper(lk, vhid=199)
    rec = _RecordingReconciler()
    keeper._defroute = rec
    states = iter([False, True, True])
    keeper._probe_carp_master = lambda: next(states)
    keeper._role.poll()   # backup -> seeds role, no promotion
    assert rec.resync_requests == 0
    keeper._role.poll()   # backup -> master: promotion -> resync requested once
    assert rec.resync_requests == 1
    keeper._role.poll()   # still master -> no new request
    assert rec.resync_requests == 1


def test_losing_master_is_logged(lk, caplog):
    keeper = _nudge_keeper(lk, vhid=199)
    states = iter([True, False])
    keeper._probe_carp_master = lambda: next(states)
    with caplog.at_level("INFO", logger="lease-keeper"):
        keeper._role.poll()         # master
        keeper._role.poll()         # master -> backup
    assert any("lost CARP master" in r.getMessage() for r in caplog.records)
    assert keeper._renew_asap is False   # losing master triggers nothing else


def test_master_transition_renews_even_with_nudge_off(lk):
    keeper = _nudge_keeper(lk, arp_nudge=0, vhid=199)
    states = iter([False, True])
    keeper._probe_carp_master = lambda: next(states)
    keeper._role.poll()
    keeper._role.poll()
    assert keeper._renew_asap is True    # the early renew is not tied to the nudge
    assert keeper._nudge.last_nudge == 0.0     # but no nudge was sent


def test_hold_returns_early_for_asap_renew(lk):
    keeper = _nudge_keeper(lk)
    keeper._renew_asap = True
    start = time.time()
    assert keeper._hold_lease(60) is True   # returns as if T1 elapsed -> caller renews
    assert time.time() - start < 2
    assert keeper._renew_asap is False


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_sigusr1_flag_services_nudge_within_a_second(lk, caplog):
    keeper = _nudge_keeper(lk)
    keeper._signals.request_nudge()   # what the SIGUSR1 handler sets
    with caplog.at_level("INFO", logger="lease-keeper"):
        keeper._sleep_interruptible(1)
    assert keeper._signals.take_nudge() is False   # loop already drained it
    assert keeper._nudge.last_nudge > 0
    # Operator-triggered nudges must be visible in the log (the README says so).
    assert any("manual ARP nudge" in r.getMessage() for r in caplog.records)


def test_sigusr2_flag_rechecks_carp_role_within_a_second(lk):
    keeper = _nudge_keeper(lk, vhid=199)
    calls = {"n": 0}

    def probe():   # backup on the first probe, master after
        calls["n"] += 1
        return calls["n"] > 1
    keeper._probe_carp_master = probe
    keeper._role.poll()   # first observation: records backup
    assert keeper._renew_asap is False
    keeper._signals.request_recheck_role()       # what the SIGUSR2 handler sets on a CARP event
    keeper._sleep_interruptible(1)   # services the flag -> re-check -> transition
    assert keeper._signals.take_recheck_role() is False   # loop already drained it
    assert keeper._renew_asap is True     # backup->master: renew early
    assert keeper._nudge.last_nudge > 0         # and nudge immediately


def test_nudge_missing_gateway_warns_once(lk, caplog):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.server = None   # enabled + bound, but no target
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._arp_nudge(force=True)
        keeper._arp_nudge(force=True)
    warnings = [r for r in caplog.records if "no gateway known" in r.getMessage()]
    assert len(warnings) == 1        # warned, but only once


# ---- ARP-reply listening (reachability confirmation) ----

def test_arp_reply_ignores_unrelated(lk):
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.router = "100.64.4.254"
    keeper._on_arp_reply(lk.ArpFrame(2, "100.64.4.9", "100.64.4.7"))     # wrong sender
    keeper._on_arp_reply(lk.ArpFrame(2, "100.64.4.254", "100.64.4.99"))  # wrong target IP
    keeper._on_arp_reply(lk.ArpFrame(1, "100.64.4.254", "100.64.4.7"))   # a request, not a reply
    assert keeper._nudge.last_reply == 0.0


def test_arp_reply_stamps_reachability_and_logs(lk, caplog):
    # A matching is-at reply from the nudge target, dispatched through the
    # capture callback, stamps the reachability epoch and logs at DEBUG.
    keeper = _nudge_keeper(lk)
    keeper._dhcp.binding.router = "100.64.4.1"
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        keeper._on_arp_reply(lk.ArpFrame(2, "100.64.4.1", "100.64.4.7"))
    assert keeper._nudge.last_reply > 0
    assert any("ARP reply from 100.64.4.1" in r.getMessage() for r in caplog.records)


def test_sniffer_filter_is_static(lk):
    # A fixed BPF boundary: DHCP + ARP replies (nudge reachability), no lease
    # dependence; the clauses repeat under `vlan 0` (802.1Q priority-tagged
    # replies), untagged first because libpcap's `vlan` shifts every later offset.
    assert lk.SNIFFER_FILTER == ("(udp and (port 67 or port 68)) or (arp and arp[6:2] = 2)"
                                 " or (vlan 0 and ((udp and (port 67 or port 68)) or (arp and arp[6:2] = 2)))")


def test_promisc_honoured_when_nudge_enabled(lk):
    # With the ARP nudge enabled, the opt-in promiscuous flag reaches the capture backend.
    keeper = _keeper(lk, arp_listen_promisc=True, arp_nudge=240)
    assert keeper._capture.promisc is True


def test_promisc_ignored_when_nudge_disabled(lk, caplog):
    # Promiscuous capture only serves the ARP nudge reply; with the nudge disabled it is
    # ignored rather than needlessly receiving all segment traffic, so a stale promisc flag
    # (hidden in the GUI when the nudge is 0) has no runtime effect.
    with caplog.at_level("INFO", logger="lease-keeper"):
        keeper = _keeper(lk, arp_listen_promisc=True, arp_nudge=0)
    assert keeper._capture.promisc is False
    assert any("ARP nudge is disabled" in r.getMessage() for r in caplog.records)


def test_ensure_sniffer_logs_when_restart_fails(lk, monkeypatch, caplog):
    # A restart that does not take must not read as success (the "(re)starting"
    # warning precedes it): the persistent-failure ERROR makes it explicit.
    keeper = _keeper(lk)
    keeper._capture = types.SimpleNamespace(alive=lambda: False, start=lambda: False)
    monkeypatch.setattr(lk.time, "sleep", lambda *_a: None)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._ensure_sniffer()
    assert any("capture restart failed" in r.getMessage() for r in caplog.records)


# ---- capture backend ----

def test_keeper_uses_bpf_capture(lk):
    # The raw /dev/bpf backend is the sole capture backend the keeper wires up.
    assert isinstance(_keeper(lk)._capture, lk.BpfCapture)


def test_enum_args_accept_unknown_value_without_argparse_rejection():
    # The two enum args deliberately carry NO argparse `choices`: a bad value must
    # PARSE (main() coerces it to a safe default), not exit 2 -- which daemon(8) -r
    # would turn into a crash loop. This pins the contract the coerce tests assume,
    # so a future re-add of choices= (which those tests would not catch) fails here.
    import lease_keeper  # pylint: disable=import-outside-toplevel
    a = lease_keeper._build_arg_parser().parse_args(
        ["--iface", "eth0", "--chaddr", CHADDR_STR, "--request", "100.64.4.7",
         "--default-route-mode", "bogus", "--backup-egress-form", "bogus"])
    assert a.default_route_mode == "bogus"
    assert a.backup_egress_form == "bogus"


# ---- follow across a changed gateway (cross-subnet renumber) ----

def _ack_gw(lk, yiaddr, router, server="100.64.4.1", mask=None):
    return _reply(lk, lk.ACK, yiaddr, server=server, router=router, mask=mask)


def test_follow_across_subnet_with_mask(lk, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.router = "100.64.4.1"
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert keeper._follow.on_changed_address(
            "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1", mask="255.255.255.0"),
            "DORA", True) is True
    # gateway + prefix are handed to follow_update so outbound follows the new subnet
    assert keeper._follow._attempt.gw_args == ["100.64.4.1", "100.64.5.1", "24"]
    assert any("following across the subnet" in r.getMessage() for r in caplog.records)


def test_follow_gateway_change_without_mask_warns(lk, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.router = "100.64.4.1"
    with caplog.at_level("ERROR", logger="lease-keeper"):   # no mask in the ACK
        keeper._follow.on_changed_address(
            "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1"), "DORA", True)
    # without a mask we can't set the prefix: address-only follow + a fix-by-hand warning
    assert keeper._follow._attempt.gw_args == []
    assert any("carried no subnet mask" in r.getMessage() for r in caplog.records)


def test_follow_no_gateway_change_no_extra_args(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.router = "100.64.4.1"
    keeper._follow.on_changed_address(          # same gateway -> no cross-subnet extras
        "100.64.4.60", _ack_gw(lk, "100.64.4.60", "100.64.4.1"), "DORA", True)
    assert keeper._follow._attempt.gw_args == []


def test_follow_update_repoints_the_gateway_in_the_gateways_model():
    """OPNsense 24.x and later keep the gateways in the Gateways model
    (OPNsense/Gateways/gateway_item), not in the legacy gateways/gateway_item list:
    a cross-subnet follow must repoint the gateway there (it did not, so the move was
    only a warning in the configd log), and still handle a legacy configuration."""
    php = os.path.join(
        os.path.dirname(__file__), "..", "src", "opnsense", "scripts",
        "OPNsense", "CarpVipDhcp", "follow_update.php")
    with open(php, encoding="utf-8") as fh:
        code = re.sub(r"/\*.*?\*/|//[^\n]*", "", fh.read(), flags=re.S)
    assert "$repoint($config['OPNsense']['Gateways']['gateway_item'])" in code
    assert "$repoint($config['gateways']['gateway_item'])" in code
    # an explicit monitor address on the old gateway moves with it, and a gateway that
    # is already on the new address (a retry, HA sync) still gets routing reapplied
    assert code.count("['monitor'] = $new_gw") == 2   # on a repoint, and on an already-moved gateway
    assert "if ($gw_changed || $gw_current) {" in code


# ---- the lease's prefix and gateway against the configured ones (issue #122) ----

def _net_keeper(lk, tmp_path, vip_bits=24, wan_gateway="100.64.4.1"):
    """A following keeper that knows the VIP's configured prefix and gateway (through
    the real Keeper -> NetConfig wiring)."""
    return _follow_keeper(lk, tmp_path, vip_bits=vip_bits, wan_gateway=wan_gateway)


def _confirmed(keeper, phase, bits, router):
    """The same lease twice: the first shows the change (and asks for an early renew),
    the second -- the renew's answer -- confirms it."""
    keeper._follow.check_network(phase, bits, router)
    keeper._follow.check_network(phase, bits, router)


def test_network_change_is_confirmed_by_an_early_renew_first(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    renews = []
    keeper._follow._renew = lambda: renews.append(1)
    keeper._follow.check_network("RENEW", 21, "100.64.4.1")
    assert keeper.fired == [] and renews == [1]          # nothing changed yet; renew asked
    keeper._follow.check_network("RENEW", 21, "100.64.4.1")
    assert keeper.fired == ["100.64.4.7"] and renews == [1]


def test_alternating_server_answers_never_confirm(lk, tmp_path):
    # A server that alternates its mask (two DHCP servers, a broken one) must not fail
    # CARP over at every renew: a disagreeing answer replaces the candidate, and only
    # the first sighting asks for an early renew.
    keeper = _net_keeper(lk, tmp_path)
    renews = []
    keeper._follow._renew = lambda: renews.append(1)
    for bits in (21, 22, 21, 22, 21):
        keeper._follow.check_network("RENEW", bits, "100.64.4.1")
    assert keeper.fired == [] and renews == [1]


def test_a_throttled_confirmation_is_applied_by_the_next_lease(lk, tmp_path):
    # A confirmed change that meets the throttle (a follow just happened) keeps its
    # candidate, so the next lease applies it without asking for another renew.
    keeper = _net_keeper(lk, tmp_path)
    renews = []
    keeper._follow._renew = lambda: renews.append(1)
    keeper._follow._record_follow()
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")              # confirmed, but throttled
    assert keeper.fired == [] and renews == [1]
    with open(keeper._follow._state_file, "w", encoding="utf-8") as f:
        f.write(str(int(time.time()) - lk.MIN_FOLLOW_INTERVAL - 1))
    keeper._follow.check_network("RENEW", 21, "100.64.4.1")   # the next lease
    assert keeper.fired == ["100.64.4.7"] and renews == [1]


def test_a_clean_lease_drops_the_candidate(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    keeper._follow.check_network("RENEW", 21, "100.64.4.1")   # candidate
    keeper._follow.check_network("RENEW", 24, "100.64.4.1")   # the server went back
    keeper._follow.check_network("RENEW", 21, "100.64.4.1")   # a new first sighting
    assert keeper.fired == []


def test_keeper_wires_the_confirm_renew_to_the_role_watcher(lk):
    keeper = _keeper(lk, follow=True)
    keeper._follow._renew()
    assert keeper._role._renew_asap is True


def test_follow_new_address_same_router_new_mask_moves_the_prefix(lk, tmp_path):
    # #122 case 2: the address moves, the router stays, the mask changes: the prefix
    # must follow even though the gateway does not.
    keeper = _net_keeper(lk, tmp_path)
    keeper._dhcp.binding.router = "100.64.4.1"
    assert keeper._follow.on_changed_address(
        "100.64.4.60", _ack_gw(lk, "100.64.4.60", "100.64.4.1", mask="255.255.248.0"),
        "DORA", True) is True
    assert keeper._follow._attempt.gw_args == ["-", "-", "21"]


def test_follow_without_old_router_uses_the_configured_gateway(lk, tmp_path):
    # #122 case 4: a node with no previous lease (a promoted backup, or right after a
    # restart) still moves the gateway, against the configured one.
    keeper = _net_keeper(lk, tmp_path)
    keeper._dhcp.binding.router = None
    keeper._follow.on_changed_address(
        "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1", mask="255.255.255.0"),
        "DORA", True)
    assert keeper._follow._attempt.gw_args == ["100.64.4.1", "100.64.5.1", "24"]


def test_follow_configured_gateway_wins_over_the_old_router(lk, tmp_path):
    # The configuration is what follow_update changes, so it is the reference.
    keeper = _net_keeper(lk, tmp_path, wan_gateway="100.64.4.254")
    keeper._dhcp.binding.router = "100.64.4.1"
    keeper._follow.on_changed_address(
        "100.64.4.60", _ack_gw(lk, "100.64.4.60", "100.64.4.1", mask="255.255.255.0"),
        "DORA", True)
    assert keeper._follow._attempt.gw_args == ["100.64.4.254", "100.64.4.1", "24"]


def test_follow_without_configured_network_keeps_the_old_rule(lk, tmp_path):
    # No vipbits/wangw (an older template, or several gateways): the gateway moves
    # only from the previous lease's router, and a mask alone changes nothing.
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.router = "100.64.4.1"
    keeper._follow.on_changed_address(
        "100.64.4.60", _ack_gw(lk, "100.64.4.60", "100.64.4.1", mask="255.255.248.0"),
        "DORA", True)
    assert keeper._follow._attempt.gw_args == []


def test_check_network_renew_with_a_new_mask_corrects_the_prefix(lk, tmp_path, caplog):
    # #122 case 1: same address, the renew brings another mask: correct the prefix
    # without moving the address.
    keeper = _net_keeper(lk, tmp_path)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        _confirmed(keeper, "RENEW", 21, "100.64.4.1")
    assert keeper.fired == ["100.64.4.7"]
    assert keeper._follow._attempt.gw_args == ["-", "-", "21"]
    assert keeper._follow._attempt.follow_from == "100.64.4.7"
    assert any("VIP prefix /24 -> /21" in r.getMessage() for r in caplog.records)


def test_check_network_renew_with_a_new_router_moves_the_gateway(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    _confirmed(keeper, "RENEW", 24, "100.64.4.254")
    assert keeper._follow._attempt.gw_args == ["100.64.4.1", "100.64.4.254", "24"]


def test_check_network_steady_lease_does_nothing(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    _confirmed(keeper, "RENEW", 24, "100.64.4.1")
    _confirmed(keeper, "RENEW", None, None)   # an ACK without opt 1/3
    assert keeper.fired == []


def test_check_network_gateway_without_mask_is_left_alone(lk, tmp_path, caplog):
    keeper = _net_keeper(lk, tmp_path)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._follow.check_network("RENEW", None, "100.64.5.1")
    assert keeper.fired == []
    assert any("carried no subnet mask" in r.getMessage() for r in caplog.records)


def test_check_network_only_in_follow_mode(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    keeper._follow.follow = False
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")
    assert keeper.fired == []


def test_check_network_leaves_an_in_flight_follow_alone(lk, tmp_path):
    # Right after a follow at DORA the configuration still has the old prefix; the
    # follow already carries the network args, so the check must not overwrite the
    # attempt (its watchdog retry needs the original old address).
    keeper = _net_keeper(lk, tmp_path)
    keeper._follow._attempt.followed_ip = "100.64.4.60"
    keeper._follow._attempt.follow_from = "100.64.4.7"
    _confirmed(keeper, "DORA", 21, "100.64.4.1")
    assert keeper.fired == []
    assert keeper._follow._attempt.follow_from == "100.64.4.7"


def test_check_network_is_throttled_like_a_follow(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    keeper._follow._record_follow()            # a follow just happened
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")
    assert keeper.fired == []


def test_host_vip_prefix_is_never_changed(lk, tmp_path):
    # A /32 VIP is deliberate (the nodes reach the gateway through their own
    # addresses): a different lease mask leaves it alone.
    keeper = _net_keeper(lk, tmp_path, vip_bits=32)
    _confirmed(keeper, "RENEW", 24, "100.64.4.1")
    assert keeper.fired == []


def test_host_vip_gateway_still_moves_without_touching_the_prefix(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path, vip_bits=32)
    _confirmed(keeper, "RENEW", None, "100.64.4.254")   # no mask needed for /32
    assert keeper._follow._attempt.gw_args == ["100.64.4.1", "100.64.4.254", "-"]


def _peer_ack_net(lk, yiaddr, mask, router, server="100.64.4.1"):
    """A peer ACK (different xid) on our chaddr that carries a mask and a router."""
    return _dhcp_frame(lk, 0x22222222, [("message-type", lk.ACK), ("server_id", server),
                                        ("lease_time", 1800), ("subnet_mask", mask),
                                        ("router", router), "end"], yiaddr=yiaddr)


def _dispatch_keeper(lk, tmp_path, fail=False):
    """A network keeper with the real _follow_update; the configd dispatch is recorded
    (or raises), so the once-per-change latch and the throttle are exercised."""
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    keeper._dhcp.binding.server = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._follow._net = lk.NetConfig(24, "100.64.4.1")
    keeper.calls = []

    def _dispatch(old, new, args):
        keeper.calls.append((old, new, list(args)))
        if fail:
            raise OSError("no configctl")
    keeper._follow._dispatch = _dispatch
    return keeper


def test_network_update_is_dispatched_once_and_arms_the_throttle(lk, tmp_path):
    keeper = _dispatch_keeper(lk, tmp_path)
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")             # the next renews, same change
    assert keeper.calls == [("100.64.4.7", "100.64.4.7", ["-", "-", "21"])]
    assert time.time() - keeper._follow._last_follow_time() < 5


def test_failed_network_dispatch_does_not_arm_the_throttle(lk, tmp_path):
    keeper = _dispatch_keeper(lk, tmp_path, fail=True)
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")
    assert len(keeper.calls) == 1                          # the dispatch was attempted...
    assert keeper._follow._attempt.followed_ip is None    # ...and not latched
    assert keeper._follow._last_follow_time() == 0.0      # the next lease may try again


def test_network_update_redrives_are_capped(lk, tmp_path, caplog):
    # A network-only update that never lands (e.g. the gateway is not in the config)
    # is re-driven a few times, then dropped so a later lease can ask again.
    keeper = _dispatch_keeper(lk, tmp_path)
    _confirmed(keeper, "RENEW", 21, "100.64.4.1")
    with caplog.at_level("WARNING", logger="lease-keeper"):
        for _ in range(lk.NET_REDRIVE_LIMIT + 1):
            keeper._follow._attempt.fired_at -= lk.FOLLOW_RETRY_DEADLINE + 1
            keeper._follow.watchdog()
    assert len(keeper.calls) == 1 + lk.NET_REDRIVE_LIMIT
    assert keeper._follow._attempt.followed_ip is None
    assert any("giving up" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("router", ["100.64.4.7", "100.64.4.0", "100.64.4.255", "0.0.0.0"],
                         ids=["the-vip-itself", "network", "broadcast", "unspecified"])
def test_unusable_gateway_is_refused(lk, tmp_path, router):
    keeper = _net_keeper(lk, tmp_path)
    _confirmed(keeper, "RENEW", 24, router)
    assert keeper.fired == []


@pytest.mark.parametrize("mask,fires", [("254.0.0.0", False), ("255.0.0.0", True)], ids=["/7", "/8"])
def test_min_vip_bits_boundary(lk, tmp_path, mask, fires):
    keeper = _net_keeper(lk, tmp_path, wan_gateway="100.0.0.1")
    _confirmed(keeper, "RENEW", lk._mask_to_bits(mask), "100.0.0.1")
    assert (keeper.fired == ["100.64.4.7"]) == fires


def test_follow_with_a_refused_gateway_still_moves_the_address(lk, tmp_path):
    keeper = _net_keeper(lk, tmp_path)
    assert keeper._follow.on_changed_address(
        "100.64.5.60", _ack_gw(lk, "100.64.5.60", "192.0.2.1", mask="255.255.255.0"), "DORA", True)
    assert keeper.fired == ["100.64.5.60"] and keeper._follow._attempt.gw_args == []


def test_an_ack_without_the_options_cannot_confirm(lk, tmp_path):
    # The binding keeps the last mask and router when an ACK omits them; the check uses
    # the current ACK's own options, so an ACK without them confirms nothing.
    k = _keeper(lk, vhid=254, follow=True, vip_bits=24, wan_gateway="100.64.4.1")
    k._follow._state_file = str(tmp_path / "follow_state")
    calls = []
    k._follow._dispatch = lambda old, new, args: calls.append((old, new, list(args)))
    k._arp_nudge = lambda *a, **kw: None
    rx = _reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1", mask="255.255.248.0")
    k._dhcp._absorb_reply(rx, 1800, fresh_bind=True)
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._on_lease_extended(lk.Phase.RENEW, k._lease_facts())   # /21: a candidate
    k._dhcp._absorb_reply(_reply(lk, lk.ACK, "100.64.4.7"), 1800)   # no opt 1 or 3
    assert k._dhcp.binding.mask_bits == 21                   # retained...
    k._on_lease_extended(lk.Phase.RENEW, k._lease_facts())
    assert not calls                                           # ...but it confirms nothing


def test_prefix_change_that_makes_the_gateway_the_broadcast_address_is_refused(lk, tmp_path):
    # VIP /23 with its gateway at .255 of the lower /24: a /24 lease would make that
    # gateway the broadcast address, so the prefix change is refused.
    keeper = _net_keeper(lk, tmp_path, vip_bits=23, wan_gateway="100.64.4.255")
    _confirmed(keeper, "RENEW", 24, "100.64.4.255")
    assert keeper.fired == []


def test_a_same_address_peer_ack_never_changes_the_network(lk, tmp_path):
    # A sniffed packet must not rewrite the configuration: a peer ACK for our own
    # address with another mask is neither recorded nor acted on (a backup corrects
    # its network from its own lease when it is promoted).
    keeper = _net_keeper(lk, tmp_path)
    keeper._dhcp.xid = 0x11111111
    keeper._on_dhcp_reply(_peer_ack_net(lk, "100.64.4.7", "255.255.248.0", "100.64.4.1"))
    assert keeper._follow._observed is None and not _woken(keeper)
    keeper._follow.observe(_ack_gw(lk, "100.64.4.7", "100.64.4.254", mask="255.255.248.0"))
    keeper._follow.check_observed()
    assert keeper.fired == []


@pytest.mark.parametrize("mask", ["128.0.0.0", "255.255.255.252"],
                         ids=["implausibly-wide", "gateway-off-link"])
def test_implausible_prefix_change_is_refused(lk, tmp_path, mask):
    # A forged or broken ACK must not set the VIP to /1 (a connected route over half of
    # IPv4) or to a mask that leaves the gateway off-link.
    keeper = _net_keeper(lk, tmp_path)
    _confirmed(keeper, "RENEW", lk._mask_to_bits(mask), "100.64.4.1")
    assert keeper.fired == []


def test_gateway_outside_the_lease_subnet_is_refused(lk, tmp_path, caplog):
    keeper = _net_keeper(lk, tmp_path)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        _confirmed(keeper, "RENEW", 24, "192.0.2.1")
    assert keeper.fired == []
    assert any("outside the lease's subnet" in r.getMessage() for r in caplog.records)


def test_refused_network_change_is_logged_rate_limited(lk, tmp_path, caplog):
    keeper = _net_keeper(lk, tmp_path)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        for _ in range(3):
            keeper._follow.check_network("RENEW", None, "100.64.5.1")
    assert sum("carried no subnet mask" in r.getMessage() for r in caplog.records) == 1


def test_renew_with_new_mask_logs_it_and_checks_the_network(lk, tmp_path, caplog):
    # The keeper wiring: a renew that changes the mask is logged as a change (it used
    # to be silent) and handed to the network check.
    keeper = _net_keeper(lk, tmp_path)
    seen = []
    keeper._follow.check_network = lambda phase, bits, router: seen.append((phase, bits, router))
    keeper._dhcp.binding.lease_router = "100.64.4.1"
    keeper._dhcp.binding.mask_bits = 24
    prior = keeper._lease_facts()
    keeper._dhcp.binding.mask_bits = keeper._dhcp.binding.ack_bits = 21
    keeper._dhcp.binding.ack_router = "100.64.4.1"
    with caplog.at_level("INFO", logger="lease-keeper"):
        keeper._on_lease_extended(lk.Phase.RENEW, prior)
    assert seen == [(lk.Phase.RENEW, 21, "100.64.4.1")]
    assert any("mask /24->/21" in r.getMessage() for r in caplog.records)


def test_unchanged_marker_agrees_between_daemon_and_follow_update(lk):
    """The daemon marks an unchanged part of the gateway/prefix tail with NO_CHANGE
    and follow_update.php must read it (and an empty string) as unchanged: the two
    sides have no common source, and a mismatch would turn "-" into a bad gateway."""
    php = os.path.join(
        os.path.dirname(__file__), "..", "src", "opnsense", "scripts",
        "OPNsense", "CarpVipDhcp", "follow_update.php")
    with open(php, encoding="utf-8") as fh:
        code = re.sub(r"/\*.*?\*/|//[^\n]*", "", fh.read(), flags=re.S)
    assert lk.NO_CHANGE == "-"
    assert "$argv[$i] !== '' && $argv[$i] !== '-'" in code


def test_dispatch_sends_no_empty_arguments(lk, monkeypatch):
    # configctl drops an empty argument, which would shift the prefix into the
    # gateway's place; an unchanged part travels as "-".
    keeper = _keeper(lk, follow=True)
    cmds = []
    monkeypatch.setattr(f"{type(keeper).__module__}.spawn", cmds.append)
    keeper._dispatch_follow_update("100.64.4.7", "100.64.4.7", ["-", "-", "21"])
    assert all(arg != "" for arg in cmds[0])
    assert cmds[0][-3:] == ["-", "-", "21"]


def test_follow_update_fires_newwanip_hooks():
    """A follow must run the newwanip plugin hooks for the VIP's interface
    (dynamic DNS, VPN endpoints learn the new address -- the parity promise),
    and must NOT invoke rc.newwanip, which would re-run interface_configure
    and disturb a dhcp-configured WAN's native lease."""
    php = os.path.join(
        os.path.dirname(__file__), "..", "src", "opnsense", "scripts",
        "OPNsense", "CarpVipDhcp", "follow_update.php")
    with open(php, encoding="utf-8") as fh:
        src = fh.read()
    assert "plugins_configure('newwanip'" in src
    code = re.sub(r"/\*.*?\*/|//[^\n]*", "", src, flags=re.S)   # comments may discuss it
    assert "rc.newwanip" not in code


def test_follow_update_action_arity():
    """The configd [follow_update] action must accept as many params as the
    daemon can send: _fire_follow_update passes old_ip + new_ip plus
    _attempt.gw_args ([old_gw, new_gw, bits] on a cross-subnet move) = 5. configd
    raises "Parameter mismatch" when more args than %s tokens are passed, so a
    narrower template would silently break every cross-subnet follow via
    configctl (a boundary the direct-call tests above never cross)."""
    conf = os.path.join(
        os.path.dirname(__file__), "..", "src", "opnsense", "service",
        "conf", "actions.d", "actions_carpvipdhcp.conf")
    params = None
    in_section = False
    with open(conf, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                in_section = line == "[follow_update]"
            elif in_section and line.startswith("parameters:"):
                params = line.split(":", 1)[1]
                break
    assert params is not None, "[follow_update] action or its parameters line is missing"
    assert params.count("%s") >= 5, "follow_update template narrower than the daemon's 5-arg call"


# ---- RFC 2131/2132 compliance ----

def test_dhcp_options_include_param_req_list(lk):
    # Every DISCOVER/REQUEST must carry the Parameter Request List (RFC 2132 §9.8)
    # so the server returns the subnet mask (1) + router (3) follow-mode needs.
    opts = lk._dhcp_options("discover", [("requested_addr", "100.64.4.7")], [])
    assert opts[0] == ("message-type", "discover")
    assert ("param_req_list", lk.PARAM_REQ_LIST) in opts
    assert 1 in lk.PARAM_REQ_LIST and 3 in lk.PARAM_REQ_LIST
    assert ("requested_addr", "100.64.4.7") in opts
    assert opts[-1] == "end"


def test_absorb_reply_captures_gw_and_mask(lk):
    # The PRL asks for opt 3 (router) + opt 1 (mask); _absorb_reply keeps both so
    # the BOUND log can surface them (and follow mode can use the mask).
    c = _client(lk)
    rx = _reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1", mask="255.255.255.0")
    c._absorb_reply(rx, lk.DEFAULT_LEASE)
    assert c.binding.router == "100.64.4.1"
    assert c.binding.mask_bits == 24


def test_renew_omits_server_id_and_requested_addr(lk):
    # RFC 2131 §4.3.2: a RENEWING/REBINDING REQUEST MUST NOT carry server_id or
    # requested_addr, and ciaddr MUST be the client's address.
    c = _client(lk)
    c.binding.server, c.binding.yiaddr, c.binding.lease_secs = "100.64.4.1", "100.64.4.7", 1800
    c._wait_for_dhcp_reply = lambda want, timeout, *a: _reply(lk, lk.ACK, c.binding.yiaddr, server=c.binding.server)
    assert c.renew() is True   # RENEW (T1)
    assert c.renew(rebind=True) is True  # REBIND (T2)
    assert c.sent, "renew sent nothing"
    for mtype, extra, ciaddr in c.sent:
        assert mtype == "request"
        assert ciaddr == "100.64.4.7"          # ciaddr MUST be the client's address
        # assert on the ACTUAL assembled option list, not the stubbed extras
        # (which are always empty here) -- so a regression that re-added
        # server_id to renew's opts would fail this.
        wire = [o for o in lk._dhcp_options(mtype, extra, c._id_opts) if isinstance(o, tuple)]
        assert all(o[0] != "server_id" for o in wire)
        assert all(o[0] != "requested_addr" for o in wire)


def test_backoff_jitter(lk):
    # RFC 2131 §4.1 randomized backoff: the jittered delay stays within +/-25% of
    # the base and is not constant, so two shared-chaddr nodes de-synchronize.
    vals = [lk._jittered(8) for _ in range(200)]
    assert all(6.0 <= v <= 10.0 for v in vals)   # 8 * [0.75, 1.25]
    assert len(set(vals)) > 1


# ---- default-route ownership wiring (keeper <-> DefaultRouteReconciler) ----

class _RecordingReconciler:
    """Stand-in for DefaultRouteReconciler that records reconcile() args and
    request_resync() calls, so the keeper-side 0/0 wiring can be asserted without a
    real route(8) probe."""
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.calls = []
        self.resync_requests = 0

    def reconcile(self, is_master, bound, gateway):
        self.calls.append((is_master, bound, gateway))

    def request_resync(self):
        self.resync_requests += 1


class _RecordingBackup:  # pylint: disable=too-few-public-methods
    """Stand-in for BackupEgressReconciler that records reconcile_backup_egress()
    args, so the keeper-side backup-egress wiring can be asserted the same way."""
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.backup_egress_calls = []

    def reconcile_backup_egress(self, is_master):
        self.backup_egress_calls.append(is_master)


def test_default_route_mode_off_is_inert(lk):
    # The default keeper is mode=off: the reconciler reports itself disabled and
    # the keeper never calls it (no CARP probe, no FIB write).
    k = _keeper(lk, vhid=254)
    assert k._defroute.enabled is False
    k._defroute = _RecordingReconciler(enabled=False)
    k._probe_carp_master = lambda: True
    k._reconcile_default_route()
    assert not k._defroute.calls


def test_default_route_forwards_role_bound_gateway(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup()
    k._defroute = rec
    k._backup = brec
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._reconcile_default_route(master=True)
    assert rec.calls == [(True, True, "100.64.4.1")]
    # the same tick also drives the backup-egress reconcile with the CARP role.
    assert brec.backup_egress_calls == [True]


def test_backup_egress_uses_real_role_on_unbound_path(lk, monkeypatch):
    # the unbound path drives the 0/0 withdraw with a fictional master=False; backup
    # egress must get the REAL role so a CARP master-without-lease is not handed a
    # backup route (which would black-hole/loop the master's own egress).
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup()
    k._defroute = rec
    k._backup = brec
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)     # actually CARP master
    k._reconcile_default_route(master=False, probe_for_backup=True)
    assert rec.calls[0][0] is False                                # 0/0 got the fiction
    assert brec.backup_egress_calls == [True]                      # backup egress got the true role


def test_backup_egress_reconciled_before_blocking_acquire_when_unbound(lk, monkeypatch):
    # A routed backup promoted to master while unbound must shed its /1 BEFORE the (possibly
    # long) acquire blocks, or the /1 loops the new master's egress for the whole acquire.
    # So the unbound path reconciles backup egress with the real CARP role ahead of acquire.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup()
    k._defroute = rec
    k._backup = brec
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)     # promoted to master
    order = []
    monkeypatch.setattr(brec, "reconcile_backup_egress", lambda m: order.append(("backup", m)))
    monkeypatch.setattr(k, "_acquire_step", lambda: order.append(("acquire", None)))
    k._dhcp.binding.yiaddr = None                                 # unbound
    k._maintain_step()
    assert order[:2] == [("backup", True), ("acquire", None)]     # real role, before the block


def test_backup_egress_no_pre_acquire_reconcile_when_disabled(lk, monkeypatch):
    # quiet-backup probes the CARP role once at the top of _maintain_step to gate
    # transmit; with backup egress OFF the unbound path adds no FURTHER probe and no
    # pre-acquire backup-egress reconcile before the (possibly long) acquire.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    brec = _RecordingBackup(enabled=False)         # feature off
    k._defroute = rec
    k._backup = brec
    order = []
    monkeypatch.setattr(k, "_probe_carp_master", lambda: (order.append("probe"), True)[1])
    monkeypatch.setattr(brec, "reconcile_backup_egress", lambda m: order.append(("backup", m)))
    monkeypatch.setattr(k, "_acquire_step", lambda: order.append("acquire"))
    k._dhcp.binding.yiaddr = None                  # unbound
    k._maintain_step()
    assert "acquire" in order
    before = order[:order.index("acquire")]
    assert before == ["probe"]                     # only the one role-gate probe, no backup reconcile


def test_backup_takes_passive_path_and_never_transmits(lk, monkeypatch):
    # A CARP backup must not acquire (unbound) or renew (bound): its transmits would
    # source the shared vMAC and flap the segment. _maintain_step routes to the
    # passive hold instead, whether the backup currently holds a binding or not.
    k = _keeper(lk, vhid=254, default_route_mode="off")
    monkeypatch.setattr(k, "_probe_carp_master", lambda: False)   # CARP backup
    calls = []
    monkeypatch.setattr(k, "_acquire_step", lambda: calls.append("acquire"))
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: calls.append("renew") or True)
    monkeypatch.setattr(k, "_passive_backup_step", lambda: calls.append("passive"))
    k._dhcp.binding.yiaddr = None                  # unbound backup
    k._maintain_step()
    assert calls == ["passive"]
    calls.clear()
    k._dhcp.binding.yiaddr = "100.64.4.7"          # kept from a spell as master (the takeover hint)
    k._maintain_step()
    assert calls == ["passive"]


def test_passive_backup_step_does_upkeep_without_transmit(lk, monkeypatch):
    # The passive hold refreshes the heartbeat / role / route (one maintenance tick
    # with the real backup role) and sleeps, but transmits no DHCP.
    k = _keeper(lk, vhid=254)
    calls = []
    monkeypatch.setattr(k, "_maintenance_tick", lambda master=None: calls.append(("tick", master)))
    monkeypatch.setattr(k, "_sleep_interruptible", lambda *a, **kw: calls.append("sleep") or True)
    monkeypatch.setattr(k, "_acquire_step", lambda: calls.append("acquire"))
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: calls.append("renew"))
    k._passive_backup_step()
    assert calls == [("tick", False), "sleep"]     # tick with the backup role, then sleep, no transmit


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
    k._was_master = False                          # last known: backup -> stay passive
    k._maintain_step()
    assert calls == ["passive"]
    calls.clear()
    k._was_master = None                           # role never determined -> transmit (safe)
    k._maintain_step()
    assert calls == ["acquire"]


def test_demotion_during_t1_wait_skips_renew(lk, monkeypatch):
    # Losing master during the T1 wait must not renew now (that transmit would flap
    # the segment); the next _maintain_step handles the node passively.
    k = _keeper(lk, vhid=254, default_route_mode="off")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)    # master at the top gate

    def hold(_secs):
        k._was_master = False                      # demoted during the wait
        return True

    monkeypatch.setattr(k, "_hold_lease", hold)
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
    k._was_master = True
    monkeypatch.setattr(k, "_probe_carp_master", lambda: True)
    monkeypatch.setattr(k, "_hold_lease", lambda _secs: True)     # T1 elapsed, still master
    monkeypatch.setattr(k._dhcp, "timing", lambda: (1, 4, "server"))

    def sleep(*_a, **_kw):
        k._probe_carp_master = lambda: False                      # demoted during REBIND
        return True
    monkeypatch.setattr(k, "_sleep_interruptible", sleep)
    renews = []
    monkeypatch.setattr(k._dhcp, "renew", lambda *a, **kw: renews.append(kw.get("rebind", False)) or False)
    k._maintain_step()
    assert renews == [False]                       # only the T1 attempt; no rebind renew after demotion


def test_promotion_wakes_passive_sleep(lk, monkeypatch):
    # A CARP promotion during a sleep returns _sleep_interruptible early (via the
    # _renew_asap the role recheck sets), so a promoted passive backup starts its
    # acquire/renew at once instead of waiting out HB_REFRESH.
    k = _keeper(lk, vhid=254)
    k._signals.request_recheck_role()              # SIGUSR2 pending (CARP transition)

    def role_tick(*_a, **_kw):
        # Model the became-master branch of _poll_carp_role faithfully: it both arms
        # the early-renew latch AND commits _was_master=True. Committing the role is
        # what makes _renew_pending() live via the role gate (rather than leaning on
        # the unknown-role fail-safe), so this exercises a real promotion.
        k._renew_asap = True
        k._was_master = True
        return True

    monkeypatch.setattr(k, "_role_tick", role_tick)
    start = time.monotonic()
    ret = k._sleep_interruptible(30)               # would sleep 30s without the early return
    assert ret is True
    assert time.monotonic() - start < 5            # returned promptly, not after 30s


def test_acquire_clears_renew_asap(lk, monkeypatch):
    # A fresh DORA supersedes a pending renew-asap (e.g. from a promotion that
    # landed while unbound), so _acquire_step clears it; otherwise the bound path
    # would immediately renew the just-acquired lease -- a redundant vMAC transmit.
    k = _keeper(lk, vhid=254)
    k._renew_asap = True
    monkeypatch.setattr(k, "_ensure_sniffer", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k._dhcp, "acquire", lambda *a, **kw: True)   # DORA succeeds
    monkeypatch.setattr(k, "_arp_nudge", lambda *a, **kw: None)
    k._acquire_step()
    assert k._renew_asap is False


def test_acquire_with_a_changed_network_keeps_the_confirm_renew(lk, monkeypatch, tmp_path):
    # The DORA path clears a pending renew first and only then checks the network, so a
    # lease whose network differs leaves the confirming early renew armed (swapping the
    # two lines would silently drop the confirmation).
    k = _keeper(lk, vhid=254, follow=True, vip_bits=24, wan_gateway="100.64.4.1")
    k._follow._state_file = str(tmp_path / "follow_state")
    k._renew_asap = True
    monkeypatch.setattr(k, "_ensure_sniffer", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k, "_arp_nudge", lambda *a, **kw: None)

    def _acquire(*_a, **_kw):
        k._dhcp.binding.yiaddr, k._dhcp.binding.mask_bits = "100.64.4.7", 21
        k._dhcp.binding.lease_router = "100.64.4.1"
        k._dhcp.binding.ack_bits, k._dhcp.binding.ack_router = 21, "100.64.4.1"
        return True
    monkeypatch.setattr(k._dhcp, "acquire", _acquire)
    k._acquire_step()
    assert k._renew_asap is True
    assert k._follow._net_candidate == ("100.64.4.7", 21, "100.64.4.1")


def test_confirm_renew_makes_the_hold_loop_renew_at_once(lk, monkeypatch, tmp_path):
    # End to end through the keeper: a renew that shows a new mask arms the early renew,
    # the hold loop returns at once (no wait for T1), and the next lease confirms.
    k = _keeper(lk, vhid=254, follow=True, vip_bits=24, wan_gateway="100.64.4.1")
    k._follow._state_file = str(tmp_path / "follow_state")
    k._role.was_master = True
    k._dhcp.binding.yiaddr, k._dhcp.binding.mask_bits = "100.64.4.7", 21
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._dhcp.binding.ack_bits, k._dhcp.binding.ack_router = 21, "100.64.4.1"
    calls = []
    k._follow._dispatch = lambda old, new, args: calls.append((old, new, list(args)))
    monkeypatch.setattr(k, "_arp_nudge", lambda *a, **kw: None)
    slept = []
    monkeypatch.setattr(k, "_sleep_interruptible", lambda secs: slept.append(secs) or True)
    k._on_lease_extended(lk.Phase.RENEW, k._lease_facts())   # first sighting: renew asked
    assert not calls and k._hold_lease(3600) is True and not slept
    k._on_lease_extended(lk.Phase.RENEW, k._lease_facts())   # the early renew's answer
    assert calls == [("100.64.4.7", "100.64.4.7", ["-", "-", "21"])]


def test_demotion_makes_renew_asap_inert(lk):
    # A demotion must not let a pending early renew fire (a backup must not renew).
    # The latch is role-gated rather than cleared by hand: after a demotion it reads as
    # not-pending (and the hold loop will not consume it), so it cannot wake the passive
    # sleep or renew from the shared vMAC; a later promotion re-arms it.
    k = _keeper(lk, vhid=254)
    k._was_master = True                # currently master
    k._renew_asap = True                # a renew was pending
    k._role.poll(False)            # CARP demotes us to backup
    assert k._was_master is False
    assert k._renew_asap is True        # deliberately LEFT set (not hand-cleared)...
    assert k._role.renew_pending() is False  # ...but role-gated inert while backup...
    assert k._role.take_renew() is False     # ...and the hold loop will not consume it


def test_passive_backup_sends_no_nudge(lk, monkeypatch):
    # Safety property, end-to-end through the real _maintenance_tick: a passive
    # backup nudges nothing. An ARP nudge is a gratuitous ARP from the shared vMAC
    # -- the exact transmit this change removes -- so the backup role gate must
    # suppress it even with the nudge feature enabled.
    k = _nudge_keeper(lk, arp_nudge=240)
    sends = []
    monkeypatch.setattr(k._nudge._capture, "send_arp_request", lambda *a, **kw: sends.append(a))
    monkeypatch.setattr(k, "_sleep_interruptible", lambda *a, **kw: True)
    monkeypatch.setattr(k, "_reconcile_default_route", lambda *a, **kw: None)
    k._passive_backup_step()
    assert not sends


def test_default_route_bound_keyed_on_yiaddr_not_router(lk):
    # lease_router lingers after a lease loss (expire() clears only yiaddr); bound
    # must be keyed on yiaddr, so a lost lease (yiaddr None, gateway still set)
    # reconciles as unbound and the reconciler withdraws.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._dhcp.binding.yiaddr = None
    k._dhcp.binding.lease_router = "100.64.4.1"    # lingering gateway from the lost lease
    k._reconcile_default_route(master=True)
    assert rec.calls == [(True, False, "100.64.4.1")]


def test_default_route_probes_role_when_not_supplied(lk):
    k = _keeper(lk, vhid=254, default_route_mode="observe")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: False
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._reconcile_default_route()             # no master arg -> probe it
    assert rec.calls == [(False, True, "100.64.4.1")]


def test_default_route_needs_vhid(lk):
    # No vhid -> no CARP role to key on -> reconcile is a no-op even in enforce.
    k = _keeper(lk, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._reconcile_default_route(master=True)
    assert not rec.calls


# ---- the reconcile is driven from every call-site (startup, bound tick, unbound
# acquire arm, SIGUSR2 edge, post-acquire, and shutdown) ----

@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_sigusr2_edge_drives_default_route_reconcile(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    probes = {"n": 0}

    def probe():
        probes["n"] += 1
        return True
    k._probe_carp_master = probe
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._signals.request_recheck_role()          # what the CARP syshook's SIGUSR2 sets
    k._sleep_interruptible(1)
    assert rec.calls == [(True, True, "100.64.4.1")]   # reconciled on the failover edge
    assert probes["n"] == 1                             # one shared probe feeds poll + reconcile


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_hold_lease_tick_drives_default_route_reconcile(lk):
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._sleep_interruptible = lambda _s: True   # one chunk, no real sleep
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._hold_lease(1)
    assert (True, True, "100.64.4.1") in rec.calls


def test_unbound_withdraws_when_acquire_does_not_bind(lk):
    # Unbound and the (re)acquire did not bind (a lost lease, or a dead WAN: mode-D):
    # withdraw, so a node that cannot route stops advertising 0/0. Role-independent.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    # Pin the CARP probe: the real one forks ifconfig, whose output (and so the
    # role) depends on the runner. None = unknown role, which reaches the same
    # role-independent acquire arm this test exercises on every OS.
    k._probe_carp_master = lambda: None
    k._acquire_step = lambda: None             # the acquire does not bind
    k._dhcp.binding.yiaddr = None              # unbound
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._maintain_step()
    assert rec.calls == [(False, False, "100.64.4.1")]   # withdrew after the failed acquire


def test_unbound_keeps_default_when_acquire_binds(lk):
    # A keeper restart re-adopts its still-valid lease in the acquire (INIT-REBOOT),
    # so the unbound branch must NOT withdraw first -- the inherited default stays, no
    # 0/0 flap. This is the whole point: acquire-then-withdraw-only-if-still-unbound.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    # Pin the CARP probe: the real one forks ifconfig, whose output (and so the
    # role) depends on the runner. None = unknown role, which reaches the same
    # role-independent acquire arm this test exercises on every OS.
    k._probe_carp_master = lambda: None

    def fake_acquire():
        k._dhcp.binding.yiaddr = "100.64.4.7"   # the acquire re-adopts the lease
    k._acquire_step = fake_acquire
    k._dhcp.binding.yiaddr = None
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._maintain_step()
    assert not rec.calls                         # no withdraw: the re-acquire kept it


def test_maintain_step_head_installs_when_bound(lk):
    # Once bound, the loop head installs the default by role. A fresh acquire's
    # immediacy comes from run() re-entering _maintain_step at once after the bind,
    # so no separate per-acquire reconcile is needed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._dhcp.timing = lambda: (0, 100, "test")
    k._hold_lease = lambda _s: False           # stop right after the head reconcile
    k._dhcp.binding.yiaddr = "100.64.4.7"      # bound (as if the acquire just completed)
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._maintain_step()
    assert rec.calls == [(True, True, "100.64.4.1")]   # installed by role at the head


def _run_to_shutdown(lk, monkeypatch, *, master, initial):
    # Run a stopped enforcing keeper straight to its shutdown path (real reconciler
    # over a FakeRoute) with the CARP role stubbed; return the FakeRoute so the caller
    # asserts whether the shutdown withdrew the default.
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    fake = FakeRoute(initial=initial)
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    k = _keeper(lk, vhid=254, default_route_mode="enforce")   # a real DefaultRouteReconciler
    k._probe_carp_master = lambda: master
    k._capture.start = lambda: True
    k._capture.stop = lambda: None
    k._signals.request_stop()          # exit at once -> straight to the shutdown path
    assert k.run() == 0
    k.close()                          # mirror the entry point: close the wake socket after run()
    return fake


@pytest.mark.parametrize("master, expect_delete", [
    (False, True),   # non-master relinquishes its default (not left in the FIB for FRR)
    (True, False),   # master keeps it across a restart (else redistribute-kernel flaps 0/0)
])
def test_shutdown_withdraws_default_only_when_not_master(lk, monkeypatch, master, expect_delete):
    fake = _run_to_shutdown(lk, monkeypatch, master=master, initial=RGW)
    if expect_delete:
        assert "delete" in fake.verbs and fake.gw is None
    else:
        assert fake.gw == RGW and "delete" not in fake.verbs


@pytest.mark.parametrize("mode, probe_return, expect_delete", [
    ("enforce", False, True),   # non-master: withdraw a crashed predecessor's default
    ("enforce", True, False),   # master: keep it (probe ran, no FIB write)
    ("off", None, False),       # off: inert, and the probe is never even spawned
])
def test_withdraw_unless_master_fail_stop(lk, monkeypatch, mode, probe_return, expect_delete):
    # The startup fail-stop (module withdraw_unless_master, no Keeper/capture): a
    # non-master withdraws, a master keeps, and off short-circuits on `enabled` before
    # touching the FIB or even calling the CARP probe.
    fake = FakeRoute(initial=RGW)
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    probed = []

    def probe():
        probed.append(1)
        return probe_return
    lk.withdraw_unless_master(lk.DefaultRouteReconciler(mode),
                              lk.BackupEgressReconciler(mode), probe)
    assert bool(probed) is (mode != "off")   # off never spawns the probe
    if expect_delete:
        assert "delete" in fake.verbs and fake.gw is None
    else:
        assert fake.gw == RGW and not fake.calls


def test_split_prefixes_accepts_commas_and_whitespace():
    # the model mask and docs allow both separators; a space-separated list must not
    # collapse into one invalid token (which would install neither route).
    import lease_keeper  # noqa: E402  # pylint: disable=import-outside-toplevel
    both = ("192.0.2.0/24", "198.51.100.0/24")
    assert lease_keeper._split_prefixes("192.0.2.0/24 198.51.100.0/24") == both   # spaces
    assert lease_keeper._split_prefixes("192.0.2.0/24,198.51.100.0/24") == both   # commas
    assert lease_keeper._split_prefixes("192.0.2.0/24, 198.51.100.0/24") == both  # mixed
    assert not lease_keeper._split_prefixes("") and not lease_keeper._split_prefixes(None)


def test_carp_master_decision_from_ifconfig_text(lk):
    # The pure decision: MASTER for the vhid -> True, BACKUP/absent -> False, missing
    # text (probe failed) -> None, no vhid -> True (nothing to gate on).
    m = "\tcarp: MASTER vhid 199 advbase 1 advskew 0\n"
    b = "\tcarp: BACKUP vhid 199 advbase 1 advskew 100\n"
    assert lk._carp_master(m, "199") is True
    assert lk._carp_master(b, "199") is False
    assert lk._carp_master("", "199") is False        # no carp line at all
    assert lk._carp_master(None, "199") is None        # ifconfig probe failed
    assert lk._carp_master(m, None) is True            # no vhid -> nothing to gate on


def test_carp_master_vhid_is_word_bounded(lk):
    # ifprobe captures the whole vhid number, so 199 never reads as 19 or 1990.
    assert lk._carp_master("carp: MASTER vhid 19 advbase 1\n", "199") is False
    assert lk._carp_master("carp: MASTER vhid 1990 advbase 1\n", "199") is False


def test_carp_master_standalone_probes_via_ifconfig(lk, monkeypatch):
    # carp_master(iface, vhid) runs ifconfig itself (no Keeper) and applies the same
    # decision; a probe failure reads as None.
    _ifc(monkeypatch, lk, "\tcarp: MASTER vhid 199 advbase 1 advskew 0\n")
    assert lk.carp_master("lagg1", "199") is True

    def boom(*_a, **_k):
        raise OSError("no ifconfig")
    monkeypatch.setattr(lk.subprocess, "run", boom)
    assert lk.carp_master("lagg1", "199") is None


def test_duplicate_start_guards_before_any_withdraw(monkeypatch):
    # Regression: the startup fail-stop withdraw must run AFTER the single-instance
    # guard, so a duplicate start (pidfile held by the live owner) exits "already
    # running" WITHOUT deleting the owner's live default. Assert the guard fires and
    # no withdraw happens before it.
    import lease_keeper  # noqa: E402  # pylint: disable=import-outside-toplevel
    calls = []

    def fake_guard(_path):
        calls.append("guard")
        raise SystemExit(4)   # another live instance holds the pidfile
    monkeypatch.setattr(lease_keeper, "_setup_logging", lambda _logfile: None)
    monkeypatch.setattr(lease_keeper, "acquire_pidfile", fake_guard)
    monkeypatch.setattr(lease_keeper, "withdraw_unless_master",
                        lambda _d, _b, _probe: calls.append("withdraw"))
    monkeypatch.setattr("sys.argv", [
        "lease_keeper", "--iface", "eth0", "--chaddr", CHADDR_STR, "--request",
        "100.64.4.7", "--vhid", "254", "--default-route-mode", "enforce"])
    with pytest.raises(SystemExit):
        lease_keeper.main()
    assert calls == ["guard"]   # guarded first; the live default was never touched


def test_lease_router_reset_on_fresh_bind_without_option3(lk):
    # A new lease that omits option 3 must not inherit the previous lease's gateway
    # (the route reconciler installs from lease_router; a stale value would route
    # the new lease via the old, possibly wrong-subnet, gateway).
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    assert c.binding.lease_router == "100.64.4.1"
    c.adopt(_reply(lk, lk.ACK, "100.64.5.7", server="100.64.5.1"))  # new addr, no opt 3
    assert c.binding.lease_router is None      # reset -> reconciler withdraws, does not install stale
    assert c.binding.router == "100.64.4.1"    # the sticky nudge/log hint is untouched


def test_lease_router_kept_across_option3_less_renew(lk):
    # A RENEW of the SAME lease that omits option 3 keeps the current gateway.
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    c._absorb_reply(_reply(lk, lk.ACK, "100.64.4.7"), 1800)
    assert c.binding.lease_router == "100.64.4.1"


def test_failed_dora_clears_unconfirmed_offer(lk):
    # A NAK after the OFFER must not leave the offered address in yiaddr: the
    # maintain loop reads a set yiaddr as bound and would then renew -- and the
    # route reconciler install a default for -- a lease that was never confirmed.
    c = _client(lk)
    c._ensure_sniffer = lambda: None
    replies = iter([
        _reply(lk, lk.OFFER, "100.64.4.7", router="100.64.4.1"),  # OFFER
        _reply(lk, lk.NAK, lease=None),                     # REQUEST -> NAK
    ])
    c._wait_for_dhcp_reply = lambda want, timeout, *a: next(replies, None)
    assert c.dora("100.64.4.7") is False
    assert c.binding.yiaddr is None   # cleared -> re-acquire, never a phantom bound


def test_failed_dora_after_offer_timeout_clears_yiaddr(lk, monkeypatch):
    # The timeout branch (OFFER received, then no ACK at all) reaches the same
    # unconfirmed-offer clear as the NAK branch via a different control path, so
    # a REQUEST that simply times out cannot leave a phantom bound yiaddr either.
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    c = _client(lk)
    c._ensure_sniffer = lambda: None
    calls = {"n": 0}

    def reply(_want, _timeout, *_a):
        calls["n"] += 1
        # the first wait is the DISCOVER's OFFER; every REQUEST wait after it times out
        if calls["n"] == 1:
            return _reply(lk, lk.OFFER, "100.64.4.7", router="100.64.4.1")
        return None
    c._wait_for_dhcp_reply = reply
    assert c.dora("100.64.4.7") is False
    assert c.binding.yiaddr is None


def test_renew_keeps_lease_router_when_ack_omits_option3(lk):
    # renew() must absorb with fresh_bind=False, so a RENEW of the SAME lease whose
    # ACK omits option 3 keeps the current gateway. A regression to fresh_bind=True
    # would clear lease_router mid-lease -> reconcile sees gateway None -> withdraws
    # the default under a still-healthy master. Drives renew(), not _absorb_reply.
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    assert c.binding.lease_router == "100.64.4.1"
    c._ensure_sniffer = lambda: None
    c._wait_for_dhcp_reply = lambda _want, _timeout, *a: _reply(lk, lk.ACK, "100.64.4.7")   # same lease, no opt 3
    assert c.renew() is True
    assert c.binding.lease_router == "100.64.4.1"


def test_parse_reply_normalizes_zero_yiaddr_to_none(lk):
    # A 0.0.0.0 yiaddr (a NAK, or a broken/rogue reply) decodes to None like giaddr,
    # so a truthy "0.0.0.0" can never be read as a held lease ("bound").
    frame = _dhcp_frame(lk, 0x1234, [("message-type", lk.NAK), "end"], yiaddr="0.0.0.0")
    assert lk._parse_reply(frame).yiaddr is None


def test_rebind_loop_drives_default_route_reconcile(lk):
    # The REBIND loop (T1..T2, after a failed RENEW) reconciles the default per
    # iteration too -- the periodic fallback _hold_lease has -- so a failover during
    # that degraded window converges even if its SIGUSR2 edge is missed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    k._hold_lease = lambda _s: True             # skip the T1 wait (its own reconcile too)
    k._sleep_interruptible = lambda _s: True     # one REBIND step, no real sleep
    k._dhcp.timing = lambda: (0, 100, "test")
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._dhcp.renew = lambda rebind=False: bool(rebind)  # RENEW fails; first REBIND attempt succeeds
    k._maintain_step()
    assert (True, True, "100.64.4.1") in rec.calls   # reconciled inside the REBIND loop


def _rebind_window_keeper(lk, monkeypatch, window=60):
    # A master whose T1 RENEW fails and whose every REBIND goes unanswered (an ISP
    # that ignores them, #128), driven through the real loop on a fake clock that
    # moves for the sleeps AND for each unanswered exchange (RENEW_ATTEMPTS x
    # RENEW_TIMEOUT), as on a real line. Jitter off, so the cadence is exact.
    k = _nudge_keeper(lk, arp_nudge=30, vhid=254, default_route_mode="off")
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(time, "time", lambda: clock["now"])
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])
    no_jitter(monkeypatch)
    sends, rebinds = [], []
    monkeypatch.setattr(k._nudge._capture, "send_arp_request",
                        lambda *a, **kw: sends.append(clock["now"]))

    def sleep(secs, **_kw):
        clock["now"] += secs
        return True

    def renew(rebind=False):
        if rebind:
            rebinds.append(clock["now"])
        clock["now"] += lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT   # no answer to any attempt
        return False
    monkeypatch.setattr(k, "_sleep_interruptible", sleep)
    monkeypatch.setattr(k, "_hold_lease", lambda _secs: True)   # T1 reached
    monkeypatch.setattr(k._dhcp, "timing", lambda: (0, window, "test"))
    monkeypatch.setattr(k._dhcp, "renew", renew)
    return k, clock, sends, rebinds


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


def test_rebind_loop_runs_the_follow_watchdog_but_no_healthy_pulse(lk, monkeypatch):
    # The same shared tick re-drives a stalled follow during REBIND, but does not log
    # "lease healthy": a lease that nobody renews is not healthy.
    k, _clock, _sends, _rebinds = _rebind_window_keeper(lk, monkeypatch, window=40)
    watchdog, pulses = [], []
    monkeypatch.setattr(k._follow, "watchdog", lambda: watchdog.append(1))
    monkeypatch.setattr(k, "_maybe_pulse", lambda: pulses.append(1))
    k._maintain_step()
    assert watchdog                                         # ran inside the REBIND loop
    assert not pulses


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


def test_rebind_loop_sends_no_nudge_after_a_demotion(lk, monkeypatch):
    # A demotion seen by the REBIND tick stops the loop, and that tick's nudge is
    # gated on the role it just read: a backup never sends from the shared MAC.
    k, _clock, sends, rebinds = _rebind_window_keeper(lk, monkeypatch, window=60)
    roles = iter([True])                                # master at the step's gate ...
    k._probe_carp_master = lambda: next(roles, False)   # ... backup from the first REBIND tick
    k._maintain_step()
    assert not rebinds                                  # the T1 RENEW only, no REBIND after it
    assert not sends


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


def _unanswered_client(lk, monkeypatch, roles):
    # A client whose server never answers; `roles` is what the CARP probe says before
    # each attempt that asks, the last value repeating. Returns it and what it sent.
    roles = list(roles)
    c = _client(lk, is_backup=lambda: (roles.pop(0) if len(roles) > 1 else roles[0]) is False)
    sent = []
    monkeypatch.setattr(c, "_send_dhcp", lambda mtype, *_a, **_kw: sent.append(mtype))
    monkeypatch.setattr(c, "_wait_for_dhcp_reply", lambda *_a, **_kw: None)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    return c, sent


@pytest.mark.parametrize("exchange", ["renew", "rebind", "dora", "reboot"])
def test_exchange_stops_sending_after_a_demotion(lk, monkeypatch, exchange):
    # Every exchange retries on silence. A node demoted in the middle sent the rest of
    # its attempts from the MAC that the new master now uses.
    def run(roles):
        c, sent = _unanswered_client(lk, monkeypatch, roles)
        if exchange in ("renew", "rebind"):
            c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
            assert c.renew(rebind=exchange == "rebind") is False
            assert c.binding.yiaddr == "100.64.4.7"     # the lease is not revoked
        else:
            assert getattr(c, exchange)("100.64.4.7") is False
        return len(sent)

    attempts = {"renew": lk.RENEW_ATTEMPTS, "rebind": lk.RENEW_ATTEMPTS,
                "dora": lk.DORA_ATTEMPTS, "reboot": lk.REBOOT_ATTEMPTS}[exchange]
    assert run([True]) == attempts          # master: every attempt
    assert run([None]) == attempts          # an unreadable role does not stop it
    assert run([True, False]) == 1          # demoted during the first wait: no second send
    assert run([False]) == 0                # already backup: nothing at all


def test_demotion_during_init_reboot_sends_no_discover(lk, monkeypatch):
    # A cut-short INIT-REBOOT must not fall through to a DISCOVER.
    c, sent = _unanswered_client(lk, monkeypatch, [True, False])
    assert c.acquire("100.64.4.7") is False
    assert len(sent) == 1


def test_demotion_between_offer_and_request_sends_no_request(lk, monkeypatch):
    # The DISCOVER phase can take half a minute, so the first REQUEST checks too.
    c, sent = _unanswered_client(lk, monkeypatch, [True, False])
    monkeypatch.setattr(c, "_wait_for_dhcp_reply",
                        lambda *_a, **_kw: _reply(lk, lk.OFFER, "100.64.4.7"))
    assert c.dora("100.64.4.7") is False
    assert len(sent) == 1                   # the DISCOVER only
    assert c.binding.yiaddr is None         # the offer is not taken for a lease


@pytest.mark.parametrize("exchange", ["renew", "dora", "reboot"])
def test_role_is_read_after_a_capture_restart(lk, monkeypatch, exchange):
    # Restarting a dead capture takes about a second, in which the role can change: the
    # role must be read after it, right before the send.
    role = {"backup": False}
    c, sent = _unanswered_client(lk, monkeypatch, [True])
    c._is_backup = lambda: role["backup"]
    c._ensure_sniffer = lambda: role.update(backup=True)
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
    c._should_stop = lambda: stop["now"]
    c._is_backup = lambda: bool(stop.update(now=True))
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    assert c.renew() is False
    assert not sent


def test_a_demotion_seen_by_an_exchange_outlives_a_failed_probe(lk, monkeypatch):
    # The keeper remembers the demotion the exchange saw. A probe that fails right after
    # it must not let INIT-REBOOT fall through to a DISCOVER.
    k = _keeper(lk, vhid=254)
    k._hb = lambda: None
    roles = iter([True, False])                         # then unreadable
    k._probe_carp_master = lambda: next(roles, None)
    sent = []
    monkeypatch.setattr(k._dhcp, "_ensure_sniffer", lambda: None)
    monkeypatch.setattr(k._dhcp, "_send_dhcp", lambda mtype, *_a, **_kw: sent.append(mtype))
    monkeypatch.setattr(k._dhcp, "_wait_for_dhcp_reply", lambda *_a, **_kw: None)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    assert k._dhcp.acquire("100.64.4.7") is False
    assert len(sent) == 1
    assert k._role.was_master is False


def test_an_unreadable_role_does_not_stop_the_keepers_exchange(lk):
    k = _keeper(lk, vhid=254)
    k._hb = lambda: None
    k._probe_carp_master = lambda: None
    assert k._dhcp._is_backup() is False                # unknown so far: fail-safe, send
    k._probe_carp_master = lambda: True
    assert k._dhcp._is_backup() is False


def test_renew_nak_forgets_binding(lk):
    # A DHCPNAK on renew revokes the lease (RFC 2131 4.4.5 -> INIT): the binding is
    # forgotten so the caller withdraws the default and re-acquires, rather than
    # REBINDing an address the server refused. Hints stay for the re-DORA (expire()).
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    c._ensure_sniffer = lambda: None
    c._wait_for_dhcp_reply = lambda _want, _timeout, *a: _reply(lk, lk.NAK, lease=None)
    assert c.renew() is False
    assert c.binding.yiaddr is None          # forgotten -> reconcile withdraws, next step re-acquires
    assert c.binding.server == "100.64.4.1"  # hint kept


def test_renew_nak_leaves_binding_for_head_to_withdraw(lk):
    # A DHCPNAK at T1 forgets the binding and must NOT enter the REBIND loop still
    # advertising the default; the next _maintain_step is then unbound and its loop
    # head withdraws.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    k._hold_lease = lambda _s: True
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


def test_rebind_nak_leaves_binding_for_head_to_withdraw(lk):
    # A NAK during the REBIND window likewise forgets the binding; the next
    # _maintain_step is unbound and its loop head withdraws, rather than spinning
    # REBIND to T2 with the default still installed.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    k._hold_lease = lambda _s: True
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


def test_renew_changed_gateway_reconciled_by_next_head(lk):
    # A renew that carries a new option-3 gateway is picked up by the loop-head
    # reconcile on the next _maintain_step entry (run() re-enters at once), so a
    # gateway change hits the FIB promptly, not only at the next per-tick poll.
    k = _keeper(lk, vhid=254, default_route_mode="enforce")
    rec = _RecordingReconciler()
    k._defroute = rec
    k._probe_carp_master = lambda: True
    k._hb = lambda: None
    k._arp_nudge = lambda *_a, **_k: None
    k._hold_lease = lambda _s: True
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


# ---- logging: rate limiter, renew gating, nudge liveness, lease pulse ----

def test_rate_limit_throttles_and_reports_suppressed(lk, monkeypatch):
    now = {"t": 1000.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    rl = lk._RateLimit(10)
    assert rl.ready() == (True, 0)     # first call always allowed
    assert rl.ready() == (False, 0)    # inside the window -> suppressed
    assert rl.ready() == (False, 0)
    now["t"] = 1011.0                  # past the interval
    assert rl.ready() == (True, 2)     # allowed again, reporting the two it hid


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


def _nudge(lk, send):
    capture = types.SimpleNamespace(send_arp_request=send)
    return lk.ArpNudge(capture, CHADDR_STR, lk.ARP_NUDGE_MIN, lambda: True)


def test_nudge_send_failure_warns_are_throttled(lk, monkeypatch, caplog):
    # a persistently failing send warns at most once per NUDGE_FAIL_LOG_INTERVAL
    # (not per tick, not latched-silent-forever), and re-fires once the window
    # passes so the fault stays visible.
    def boom(*_a):
        raise OSError("send failed")
    now = {"t": 9000.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    n = _nudge(lk, boom)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        n.maybe_nudge("100.64.4.7", "100.64.4.1")         # first failure -> WARNING
        n.last_nudge = 0.0
        n.maybe_nudge("100.64.4.7", "100.64.4.1")         # within the window -> throttled
        assert len([r for r in caplog.records if "ARP nudge failed" in r.getMessage()]) == 1
        now["t"] += lk.NUDGE_FAIL_LOG_INTERVAL + 1
        n.last_nudge = 0.0
        n.maybe_nudge("100.64.4.7", "100.64.4.1")         # window passed -> warns again
    assert len([r for r in caplog.records if "ARP nudge failed" in r.getMessage()]) == 2


def test_lease_healthy_pulse_is_throttled(lk, monkeypatch, caplog):
    k = _keeper(lk)
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_secs = 300
    now = {"t": 5000.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maybe_pulse()                              # first -> emits
        k._maybe_pulse()                              # within the hour -> suppressed
        now["t"] += lk.LEASE_PULSE_INTERVAL + 1
        k._maybe_pulse()                              # past the interval -> emits again
    assert len([r for r in caplog.records if "lease healthy" in r.getMessage()]) == 2


def test_lease_healthy_pulse_silent_when_unbound(lk, monkeypatch, caplog):
    k = _keeper(lk)
    k._dhcp.binding.yiaddr = None
    monkeypatch.setattr(lk.time, "monotonic", lambda: 5000.0)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maybe_pulse()
    assert not [r for r in caplog.records if "lease healthy" in r.getMessage()]


@pytest.mark.parametrize("was_master, logged", [(False, False), (True, True), (None, True)])
def test_lease_healthy_pulse_silent_on_a_backup(lk, monkeypatch, caplog, was_master, logged):
    # A backup's binding is only the takeover hint, so it logs no "lease healthy".
    k = _keeper(lk, vhid=254)
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._was_master = was_master
    monkeypatch.setattr(lk.time, "monotonic", lambda: 5000.0)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maybe_pulse()
    assert bool([r for r in caplog.records if "lease healthy" in r.getMessage()]) is logged


def test_parse_error_storm_collapses_to_one_debug_line(lk, monkeypatch, caplog):
    # a storm of malformed frames must collapse to one throttled DEBUG line that
    # reports how many it hid, not one line per frame (log-churn / spoof-storm guard).
    def boom(*_a):
        raise ValueError("boom")
    monkeypatch.setattr("leasekeeper.capture_bpf._decode_arp", boom)
    now = {"t": 100.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    cap = lk.BpfCapture("eth0", False, lambda f: None, lambda f: None)
    frame = b"\x00" * 12 + b"\x08\x06" + b"\x00" * 30   # ARP ethertype, long enough to dispatch
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        for _ in range(5):
            cap._dispatch(frame)
        assert len([r for r in caplog.records if "bpf frame parse error" in r.getMessage()]) == 1
        now["t"] += lk.PARSE_ERROR_LOG_INTERVAL + 1
        cap._dispatch(frame)
    lines = [r for r in caplog.records if "bpf frame parse error" in r.getMessage()]
    assert len(lines) == 2
    assert "more suppressed" in lines[1].getMessage()   # the suffix reports the hidden count


def test_log_initial_carp_role_announces_and_seeds(lk, caplog):
    k = _keeper(lk, vhid=254)
    k._probe_carp_master = lambda: True
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.log_initial()
    assert k._was_master is True    # seeded so the first poll does not log a spurious transition
    assert any("initial CARP role for vhid 254: MASTER" in r.getMessage() for r in caplog.records)


def test_log_initial_carp_role_skips_without_vhid(lk, caplog):
    k = _keeper(lk)   # no vhid
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.log_initial()
    assert not any("initial CARP role" in r.getMessage() for r in caplog.records)


def test_initial_unknown_carp_role_is_resolved_on_first_poll(lk, caplog):
    # a transient ifconfig failure at startup gives "unknown"; it must not seed
    # _was_master, so the first definite poll announces the role instead of the log
    # staying stuck at "unknown".
    k = _keeper(lk, vhid=254)
    k._probe_carp_master = lambda: None
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.log_initial()
    assert k._was_master is None
    assert any("initial CARP role for vhid 254: unknown" in r.getMessage() for r in caplog.records)
    caplog.clear()
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._role.poll(master=True)          # role becomes definite -> announced, no failover action
    assert k._was_master is True
    assert any("CARP role for vhid 254: MASTER" in r.getMessage() for r in caplog.records)
    assert not k._renew_asap                     # initial determination, not a promotion


def test_lease_changes_reports_gateway_and_timers_not_lease(lk):
    # a gateway or server-timer change is reported (and promotes the renew to INFO);
    # a lease-length change is deliberately not, so server option-51 jitter stays quiet.
    k = _keeper(lk)
    b = k._dhcp.binding
    b.lease_secs, b.lease_router, b.t1_server, b.t2_server = 300, "100.64.4.1", None, None
    prior = k._lease_facts()
    b.lease_secs, b.lease_router, b.t1_server = 600, "100.64.4.9", 250   # all three move
    changes = k._lease_changes(prior)
    assert "gw 100.64.4.1->100.64.4.9" in changes and "renew timers changed" in changes
    assert "lease" not in changes    # the lease-length change is intentionally not reported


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


# ---- temporary leases (#132): a lease shorter than the minimum is no answer ----

_BOOTSTRAP = {"server": "192.168.100.1", "lease": 30, "router": "192.168.100.1",
              "mask": "255.255.255.0"}   # a cable modem's own lease while it starts


@pytest.mark.parametrize("lease, minimum, temporary", [
    (30, 60, True),      # the modem's bootstrap lease
    (59, 60, True),
    (60, 60, False),     # exactly the minimum is a real lease
    (300, 60, False),
    (None, 60, False),   # no option 51: the server did not say, so not temporary
    (30, 0, False),      # 0 turns the rule off
])
def test_temporary_lease_is_judged_on_the_server_value(lk, lease, minimum, temporary):
    # The server's own option 51, not the MIN_LEASE floor (a 30 s offer is floored to
    # 60 s once absorbed, so the floored value could never be "shorter than 60").
    c = _client(lk, min_lease_time=minimum)
    rx = _reply(lk, lk.OFFER, "192.168.100.10", **{**_BOOTSTRAP, "lease": lease})
    c.feed(rx)
    got = c._wait_for_dhcp_reply(lk.OFFER, 0.2, "DORA")
    assert got is (None if temporary else rx)


def test_temporary_lease_never_touches_the_binding_and_a_nak_still_counts(lk):
    c = _client(lk, min_lease_time=60)
    c.feed(_reply(lk, lk.ACK, "192.168.100.10", **_BOOTSTRAP))
    assert c._wait_for_dhcp_reply(lk.ACK, 0.2, "DORA") is None
    assert c.binding.yiaddr is None and c.binding.server is None   # 192.168.100.1 never kept
    c.feed(_reply(lk, lk.NAK, server="100.64.4.1", lease=None))
    assert c._wait_for_dhcp_reply(lk.ACK, 0.2, "DORA").mtype == lk.NAK   # a NAK is still an answer


def test_temporary_lease_is_logged_once_until_a_real_lease(lk, caplog):
    c = _client(lk, min_lease_time=60)
    temp = _reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP)
    with caplog.at_level("INFO", logger="lease-keeper"):
        for _ in range(3):
            c.feed(temp)
            c._wait_for_dhcp_reply(lk.OFFER, 0.1, "DORA")
        assert caplog.text.count("ignoring a temporary lease") == 1
        assert "192.168.100.10 from 192.168.100.1 for 30s" in caplog.text
        c._absorb_reply(_reply(lk, lk.ACK, "100.64.4.7", lease=1800), lk.DEFAULT_LEASE)
        c.feed(temp)
        c._wait_for_dhcp_reply(lk.OFFER, 0.1, "DORA")
    assert caplog.text.count("ignoring a temporary lease") == 2   # a new episode logs again


def _answering_client(lk, monkeypatch, answers, **kw):
    """A client whose every send is answered at once by the next reply in `answers`
    (None = silence), through the real _wait_for_dhcp_reply; timeouts and backoff
    shortened so a full DORA runs in well under a second."""
    monkeypatch.setattr("leasekeeper.dhcpclient.REPLY_TIMEOUT", 0.05)
    monkeypatch.setattr("leasekeeper.dhcpclient.RENEW_TIMEOUT", 0.05)
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    c = _client(lk, **kw)
    replies = iter(answers)

    def send(mtype, extra, ciaddr="0.0.0.0"):
        c.sent.append((mtype, extra, ciaddr))
        rx = next(replies, None)
        if rx is not None:
            c.feed(rx)
    c._send_dhcp = send
    return c


_REAL = {"server": "100.64.4.1", "lease": 1800, "router": "100.64.4.1", "mask": "255.255.255.0"}


def _temp_ack(lk):
    return _reply(lk, lk.ACK, "192.168.100.10", **_BOOTSTRAP)


def test_dora_with_only_temporary_offers_keeps_nothing(lk, monkeypatch):
    # The modem answers every DISCOVER with its bootstrap lease: nothing is kept, the
    # acquire just fails (and the keeper retries later).
    temp = _reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP)
    c = _answering_client(lk, monkeypatch, [temp] * 10, min_lease_time=60)
    assert c.dora("192.168.1.50") is False
    assert c.binding.yiaddr is None and c.binding.server is None


def test_a_temporary_ack_to_the_request_is_never_followed(lk, monkeypatch):
    # A real OFFER, then the modem ACKs the REQUEST with its own lease: without the rule
    # that different address goes to on_changed_address (the #132 follow).
    changed = []
    c = _answering_client(lk, monkeypatch,
                          [_reply(lk, lk.OFFER, "100.64.4.7", **_REAL)] + [_temp_ack(lk)] * 20,
                          min_lease_time=60, on_changed=lambda *a: changed.append(a) or True)
    assert c.dora("100.64.4.7") is False
    assert not changed
    assert c.binding.yiaddr is None and c.binding.server == "100.64.4.1"   # the offerer, not the modem


@pytest.mark.parametrize("rebind", [False, True])
def test_a_temporary_ack_for_another_address_at_renewal_is_never_followed(lk, monkeypatch, rebind):
    changed = []
    c = _answering_client(lk, monkeypatch, [_temp_ack(lk)] * 5, min_lease_time=60,
                          on_changed=lambda *a: changed.append(a) or True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", **_REAL))
    assert c.renew(rebind=rebind) is False
    assert not changed
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.lease_secs == 1800
    assert c.binding.server == "100.64.4.1"


def test_init_reboot_skips_temporary_acks_and_binds_the_real_lease(lk, monkeypatch):
    # Power cut: firewall and modem start together. INIT-REBOOT gets only the modem's
    # ACKs (one per attempt), falls back to DISCOVER, and binds the ISP's lease.
    changed = []
    c = _answering_client(lk, monkeypatch, [_temp_ack(lk)] * lk.REBOOT_ATTEMPTS + [
        _reply(lk, lk.OFFER, "100.64.4.7", **_REAL), _reply(lk, lk.ACK, "100.64.4.7", **_REAL)],
        min_lease_time=60, on_changed=lambda *a: changed.append(a) or True)
    assert c.acquire("100.64.4.7") is True
    assert not changed
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.server == "100.64.4.1"


def test_init_reboot_with_only_temporary_acks_keeps_nothing(lk, monkeypatch):
    changed = []
    c = _answering_client(lk, monkeypatch, [_temp_ack(lk)] * 20, min_lease_time=60,
                          on_changed=lambda *a: changed.append(a) or True)
    assert c.acquire("100.64.4.7") is False
    assert not changed
    assert c.binding.yiaddr is None and c.binding.server is None


def test_a_temporary_reply_never_replaces_a_real_one_waiting_to_be_read(lk):
    # The ISP answers first and the modem right after, both before the waiting thread
    # reads the reply: the real answer must still be the one returned.
    c = _client(lk, min_lease_time=60)
    real = _reply(lk, lk.OFFER, "100.64.4.7", **_REAL)
    c.feed(real)
    c.feed(_reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP))
    assert c._wait_for_dhcp_reply(lk.OFFER, 0.5, "DORA") is real


def test_a_real_lease_later_in_the_same_wait_is_taken(lk):
    c = _client(lk, min_lease_time=60)
    c.feed(_reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP))
    real = _reply(lk, lk.OFFER, "100.64.4.7", **_REAL)
    timer = threading.Timer(0.05, c.feed, [real])
    timer.start()
    try:
        assert c._wait_for_dhcp_reply(lk.OFFER, 2.0, "DORA") is real
    finally:
        timer.cancel()


@pytest.mark.parametrize("minimum, observed", [(60, False), (0, True)])
def test_a_temporary_peer_ack_is_no_observation(lk, tmp_path, minimum, observed):
    # The peer's exchange on our shared chaddr: the modem's lease is not recorded for a
    # follow (0 = rule off: it is, as before).
    keeper = _follow_keeper(lk, tmp_path, min_lease_time=minimum)
    keeper._dhcp.xid = 0x11111111
    keeper._on_dhcp_reply(_dhcp_frame(lk, 0x22222222, [
        ("message-type", lk.ACK), ("server_id", "192.168.100.1"), ("lease_time", 30), "end"],
        yiaddr="192.168.100.10"))
    assert (keeper._follow._observed is not None) is observed
    assert _woken(keeper) is observed


def test_dora_binds_the_real_lease_after_a_temporary_one(lk, monkeypatch):
    c = _answering_client(lk, monkeypatch, [
        _reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP),   # DISCOVER 1: the modem
        _reply(lk, lk.OFFER, "100.64.4.7", **_REAL),            # DISCOVER 2: the ISP
        _reply(lk, lk.ACK, "100.64.4.7", **_REAL),              # REQUEST
    ], min_lease_time=60)
    assert c.dora("100.64.4.7") is True
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.server == "100.64.4.1"


def test_a_temporary_ack_to_a_renew_keeps_the_held_lease(lk, monkeypatch):
    c = _answering_client(lk, monkeypatch, [_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1",
                                                   lease=30)] * 3, min_lease_time=60)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1", lease=1800))
    assert c.renew() is False                          # treated as no answer...
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.lease_secs == 1800   # ...the lease stands


def test_keeper_passes_the_minimum_lease_time_to_its_client(lk):
    assert _keeper(lk)._dhcp._min_lease_time == 0                       # library default: off
    assert _keeper(lk, min_lease_time=60)._dhcp._min_lease_time == 60


@pytest.mark.parametrize("case", [
    ("|minlease=30", 30, False),
    ("|minlease=0", 0, False),
    ("", 60, False),                 # an older template without the key: the default
    ("|minlease=", 60, False),       # empty = not set
    ("|minlease=5000", 60, True),    # out of range (only via a hand-edited config.xml)
    ("|minlease=-5", 60, True),
    ("|minlease=soon", 60, True)])
def test_main_min_lease_time_from_keeper_conf(monkeypatch, tmp_path, caplog, case):
    # case = (fields, the minimum the keeper gets, whether it warns).
    fields, expected, warns = case
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE + fields, "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["kwargs"]["min_lease_time"] == expected
    assert ("invalid minimum lease time" in caplog.text) == warns
    assert ("the default of 60s applies" in caplog.text) == warns


# ---- option E wiring (vmac.py): the three hook points, the token, the flag ----

class _RecordingVmac:
    """A VmacEgress stand-in that records what the keeper asks of it."""

    def __init__(self, order=None):
        self.order = order if order is not None else []
        self.enabled = True

    def reconcile(self, is_master):
        self.order.append(("vmac", is_master))

    def teardown_unless_master(self, probe, *, leftover=False):
        self.order.append(("teardown", probe(), leftover))

    def status(self):
        return "built"


def test_keeper_takes_its_vmac_egress_and_defaults_to_an_inert_one(lk):
    given = lk.VmacEgress("eth0", CHADDR_STR, "254", enabled=True)
    assert _keeper(lk, vhid=254, vmac=given)._vmac is given
    assert given._t.static_refusal is None                    # the CARP vMAC of vhid 254
    off = _keeper(lk, vhid=254)
    assert off._vmac.enabled is False and off._vmac.status() is None


def test_role_tick_reconciles_the_rewrite_on_its_own_probe_only(lk):
    keeper = _keeper(lk, vhid=254)
    order = []
    keeper._vmac = _RecordingVmac(order)
    probes = iter([True, None])
    keeper._probe_carp_master = lambda: next(probes)
    keeper._role.poll = lambda m=None: order.append(("poll", m))
    keeper._reconcile_default_route = lambda *a, **k: order.append(("route",))
    keeper._role_tick()
    keeper._role_tick()
    keeper._role_tick(master=True)     # a role passed in: the gate already reconciled
    assert order == [("poll", True), ("vmac", True), ("route",),
                     ("poll", None), ("vmac", None), ("route",),
                     ("poll", True), ("route",)]


def test_maintain_gate_reconciles_on_the_raw_probe_before_a_blocking_acquire(lk, monkeypatch):
    # A probe glitch (None) substitutes the last known role for the transmit gate, but
    # the rewrite gets the RAW None: an unknown role must never build.
    keeper = _keeper(lk, vhid=254)
    keeper._was_master = True
    keeper._dhcp.binding.yiaddr = None
    order = []
    keeper._vmac = _RecordingVmac(order)
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: None)
    monkeypatch.setattr(keeper, "_acquire_step", lambda: order.append(("acquire",)))
    monkeypatch.setattr(keeper, "_reconcile_default_route", lambda *a, **kw: None)
    keeper._maintain_step()
    assert order[0] == ("vmac", None) and ("acquire",) in order


@pytest.mark.parametrize("step", ["config_error", "passive_backup"])
def test_a_substituted_role_never_reaches_the_rewrite(lk, monkeypatch, step):
    # The config-error and passive-backup steps tick with the gate's SUBSTITUTED role
    # (was_master). The rewrite must see only the raw None from the gate, or a master
    # with a config error would build on an unknown role and never collect its strikes.
    keeper = _keeper(lk, vhid=254)
    keeper._was_master = step == "config_error"
    if step == "config_error":
        keeper._config_error = "bad option"
    order = []
    keeper._vmac = _RecordingVmac(order)
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: None)
    monkeypatch.setattr(keeper, "_sleep_interruptible", lambda *a, **k: None)
    monkeypatch.setattr(keeper, "_reconcile_default_route", lambda *a, **kw: None)
    keeper._maintain_step()
    assert order == [("vmac", None)]


@pytest.mark.parametrize("master", [True, False, None])
def test_shutdown_hands_the_rewrite_to_teardown_unless_master(lk, monkeypatch, master):
    monkeypatch.setattr(lk.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(lk.subprocess, "run", FakeRoute().run)
    k = _keeper(lk, vhid=254)
    order = []
    k._vmac = _RecordingVmac(order)
    k._probe_carp_master = lambda: master
    k._capture.start = lambda: True
    k._capture.stop = lambda: None
    k._signals.request_stop()
    assert k.run() == 0
    k.close()
    assert order == [("teardown", master, False)]            # not the startup leftover sweep


def test_heartbeat_carries_the_vmac_token_only_while_the_option_is_on(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, hbfile=str(hb))
    keeper._hb()
    assert "vmac=" not in hb.read_text()
    keeper._vmac = _RecordingVmac()
    keeper._hb()
    assert hb.read_text().rstrip().endswith(" vmac=built")


def test_heartbeat_line_renders_the_vmac_token(lk):
    base = {"now": 1, "bound": "100.64.4.7", "lease": 60, "t1": 30, "t2": 52, "src": "server",
            "master": True, "demote_ok": False, "nudge": None, "pcperr": None, "config_error": False}
    assert lk.heartbeat_line(lk.Heartbeat(**base)).rstrip().endswith("demote_ok=0")
    line = lk.heartbeat_line(lk.Heartbeat(**base, vmac="refused:hooks-taken"))
    assert line.rstrip().endswith(" vmac=refused:hooks-taken")


@pytest.mark.parametrize("fields, enabled", [("|vmacegress=1", True), ("|vmacegress=0", False), ("", False)])
def test_main_vmac_egress_from_keeper_conf_and_the_startup_sweep(monkeypatch, tmp_path, fields, enabled):
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE + fields, "--keeper-id", "100_64_4_7")
    assert rc == 0
    # One VmacEgress on the keeper's identity: the startup fail-stop runs its leftover
    # sweep (kept on a master; off removes only a leftover node), then the Keeper gets it.
    assert built["vmac"]["args"] == ("vtnet0", "00:00:5e:00:01:fe", "254")
    assert built["vmac"]["kwargs"] == {"enabled": enabled, "shared_iface": False}
    assert built["kwargs"]["vmac"] is built["vmac"]["self"]
    _probe, kw = built["vmac"]["teardown"]
    assert kw == {"leftover": True}


def test_main_sees_another_keeper_on_the_same_interface(monkeypatch, tmp_path):
    other = _CONF_LINE.replace("request=100.64.4.7", "request=100.64.9.9").replace("vhid=254", "vhid=7")
    elsewhere = other.replace("iface=vtnet0", "iface=vtnet1")
    for lines, shared in (([_CONF_LINE], False), ([_CONF_LINE, other], True), ([_CONF_LINE, elsewhere], False)):
        rc, built = _conf_main(monkeypatch, tmp_path, "\n".join(lines) + "\n", "--keeper-id", "100_64_4_7")
        assert rc == 0 and built["vmac"]["kwargs"]["shared_iface"] is shared


def test_main_runs_the_vmac_startup_sweep_without_a_vhid(monkeypatch, tmp_path):
    # The route fail-stop needs a vhid; the vmac sweep does not (a predecessor's node may
    # be there). Not for --once.
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE.replace("vhid=254", "vhid="),
                           "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["vmac"]["teardown"][1] == {"leftover": True}


# ---- The server identifier follows the server that last extended the lease ----
# RFC 2131 4.1: a client MUST use the address in the 'server identifier' option for
# any unicast request to the server, and dhclient takes it from every ACK, a renewal
# ACK included. A RELEASE, the nudge's fallback target and the follow policy's
# expected-server check all read binding.server.

def _renewed_by(lk, client, server, yiaddr="100.64.4.7", rebind=False):
    client._wait_for_dhcp_reply = lambda *a: _reply(lk, lk.ACK, yiaddr, server=server)
    return client.renew(rebind=rebind)


@pytest.mark.parametrize("rebind", [False, True])
def test_renewal_ack_refreshes_the_server_identifier(lk, rebind):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, "100.64.4.2", rebind=rebind)
    assert c.binding.server == "100.64.4.2"


def test_renewal_ack_without_server_identifier_keeps_the_server(lk):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, None)
    assert c.binding.server == "100.64.4.1"


@pytest.mark.parametrize("bad", ["0.0.0.0", "255.255.255.255", "224.0.0.1", "127.0.0.1"])
def test_an_unusable_server_identifier_is_not_taken(lk, bad):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, bad)
    assert c.binding.server == "100.64.4.1"
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server=bad))
    assert c.binding.server == "100.64.4.1"


def test_release_goes_to_the_server_that_last_extended_the_lease(lk):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, "100.64.4.2")
    sent = []
    c._capture = types.SimpleNamespace(send_dhcp=sent.append)
    c.release()
    assert sent[0].ip_dst == "100.64.4.2"
    assert (lk.DhcpOptName.SERVER_ID, "100.64.4.2") in sent[0].options


def test_changed_address_from_the_server_that_last_renewed_is_followed(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    dhcp = keeper._dhcp
    dhcp._send_dhcp = lambda *a, **k: None
    dhcp._ensure_sniffer = lambda: None   # no real capture: its failed start waits in real time
    assert _renewed_by(lk, dhcp, "100.64.4.2")            # the ISP moved the lease to .2
    _renewed_by(lk, dhcp, "100.64.4.2", yiaddr="100.64.4.8")
    assert keeper.fired == ["100.64.4.8"]


def test_lease_changes_reports_a_changed_server(lk):
    k = _keeper(lk)
    k._dhcp.binding.server = "100.64.4.1"
    prior = k._lease_facts()
    k._dhcp.binding.server = "100.64.4.2"
    assert "server 100.64.4.1->100.64.4.2" in k._lease_changes(prior)


# ---- T1 comes before T2, and T2 before the lease runs out ----
# RFC 2131 4.4.5 (matrix row TMR-2): "T1 MUST be earlier than T2, which, in turn,
# MUST be earlier than the time at which the client's lease will expire." dhclient
# caps the server's values to its defaults. The keeper follows an ordered pair from
# the server and falls back to 0.5 / 0.875 of the lease for a pair that is not.

def _timed_client(lk, lease, t1=None, t2=None):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=lease, t1=t1, t2=t2))
    return c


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


# ---- The 'secs' field counts the seconds of the exchange ----
# RFC 1542 3.2 (matrix row FR-6): a client SHOULD NOT send a 'secs' that is the same
# in every BOOTREQUEST. RFC 2131 3.1 (SEL-3): the REQUEST in SELECTING MUST carry the
# 'secs' of the original DISCOVER. RFC 2131 table 5: 0 in a RELEASE. dhclient sends
# the seconds since the first message of the exchange, at most 65535, counts on from
# T1 through rebinding, and repeats the DISCOVER's value in the REQUEST. The tests
# read the field from the encoded frame (BOOTP header offset 8), as a server does.

_BOOTP_AT = 14 + 20 + 8    # Ethernet + IPv4 + UDP headers ahead of the BOOTP header


def _fake_clock(monkeypatch, start=1_000_000.0):
    """One clock for time.time, time.monotonic and time.sleep: a sleep moves it, and a
    test moves it for whatever else takes time (clock["now"] += secs)."""
    clock = {"now": start}
    monkeypatch.setattr(time, "time", lambda: clock["now"])
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])

    def sleep(secs):
        clock["now"] += secs
    monkeypatch.setattr(time, "sleep", sleep)
    return clock


class _ScriptedEvent:
    """Stands in for the client's reply event, so the client's own reply wait runs on
    the fake clock: wait() first calls on_wait (where a test feeds a reply), and when
    nothing was fed it takes its timeout on the clock."""

    def __init__(self, clock, on_wait=lambda: None):
        self._clock, self._set, self.on_wait = clock, False, on_wait

    def clear(self):
        self._set = False

    def set(self):
        self._set = True

    def is_set(self):
        return self._set

    def wait(self, timeout=None):
        self.on_wait()
        if not self._set:
            self._clock["now"] += timeout
        return self._set


def _wire_client(lk, monkeypatch, replies=(), real_wait=False):
    """A DhcpClient whose own _send_dhcp runs and whose frames are encoded by the real
    capture backend and kept in c.frames (c.kinds has each message type). Reply waits
    come from `replies`, in order; a wait with no reply left, or a None, takes its whole
    timeout on the fake clock. real_wait: the client's own reply wait runs instead, on a
    _ScriptedEvent (c._reply_ready)."""
    clock = _fake_clock(monkeypatch)
    no_jitter(monkeypatch)
    c = _client(lk)
    capture = lk.BpfCapture("eth0", False, lambda _f: None, lambda _f: None)
    c.frames, c.kinds, c.replies = [], [], list(replies)
    capture._write = c.frames.append
    c._capture = capture
    del c._send_dhcp                       # _client's recorder; the class's method is back
    send = c._send_dhcp

    def send_dhcp(mtype, extra, ciaddr="0.0.0.0"):
        c.kinds.append(mtype)
        send(mtype, extra, ciaddr)

    def wait(_want, timeout, *_a):
        rx = c.replies.pop(0) if c.replies else None
        if rx is None:
            clock["now"] += timeout
        return rx
    c._send_dhcp = send_dhcp
    if real_wait:
        c._reply_ready = _ScriptedEvent(clock)
    else:
        c._wait_for_dhcp_reply = wait
    return c, clock


def _secs(frames):
    return [struct.unpack("!H", f[_BOOTP_AT + 8:_BOOTP_AT + 10])[0] for f in frames]


def test_selecting_request_repeats_the_secs_of_the_discover(lk, monkeypatch):
    offer, ack = _reply(lk, lk.OFFER, "100.64.4.7"), _reply(lk, lk.ACK, "100.64.4.7")
    c, _clock = _wire_client(lk, monkeypatch, [None, offer, None, ack])
    assert c.dora("100.64.4.7")
    request, discover = lk.SendMsgType.REQUEST, lk.SendMsgType.DISCOVER
    assert c.kinds == [discover, discover, request, request]
    first, second, req1, req2 = _secs(c.frames)
    assert first == 0
    assert second == lk.REPLY_TIMEOUT + 2      # the unanswered wait, then the 2 s backoff
    assert (req1, req2) == (second, second)    # also the retransmitted REQUEST, 6 s later


def test_renewal_secs_counts_from_the_first_request_of_the_round(lk, monkeypatch):
    c, clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    assert c.renew() is False                  # three REQUESTs, none answered
    assert _secs(c.frames) == [0, 3, 6]
    clock["now"] += 10
    assert c.renew(rebind=True) is False       # the round goes on through rebinding
    assert _secs(c.frames[3:]) == [19, 22, 25]
    clock["now"] += 10
    c.replies.append(_reply(lk, lk.ACK, "100.64.4.7"))
    assert c.renew(rebind=True) is True
    assert _secs(c.frames[6:]) == [38]
    clock["now"] += 900
    assert c.renew() is False                  # the next round starts at 0 again
    assert _secs(c.frames[7:]) == [0, 3, 6]


def test_secs_is_capped_at_65535_late_in_a_long_rebind(lk, monkeypatch, caplog):
    # T1..T2 of a 72 hour lease is 27 hours, and the field holds 18.2 hours. A value
    # that no longer fits must not stop the REQUESTs from going out.
    c, clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=72 * 3600))
    assert c.renew() is False
    clock["now"] += 70000
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert c.renew(rebind=True) is False
    assert "send failed" not in caplog.text
    assert _secs(c.frames[3:]) == [65535, 65535, 65535]


def test_init_reboot_secs_counts_from_its_first_request(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch)
    assert c.reboot("100.64.4.7") is False     # two REQUESTs, none answered
    assert _secs(c.frames) == [0, lk.REPLY_TIMEOUT + 2]


def test_release_carries_secs_zero(lk, monkeypatch):
    # guard: passes today. RFC 2131 table 5 (matrix row REL-5): 'secs' is 0 in a
    # RELEASE, also one sent in the middle of a renewal round.
    c, clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    assert c.renew() is False
    clock["now"] += 20
    c.release()
    assert len(c.frames) == 4 and _secs(c.frames[3:]) == [0]


# ---- The lease runs from the REQUEST that obtained it ----
# RFC 2131 4.4.5 (matrix row TMR-4): "The client records the local time at which the
# DHCPREQUEST message is sent for computation of the lease expiration time", and 4.4.1
# counts the expiry from that time. T1 and T2 are moments on that clock, so the time
# the upkeep between two waits takes, a wait that is woken early and an ACK that comes
# to a retransmission must not move them. dhclient counts from the ACK instead.

_TICK = 2      # seconds one maintenance tick takes on the fake clock


def _clock_keeper(lk, monkeypatch, lease=600, real_sleep=False, tick=_TICK):
    """A master on a fake clock, bound through a real INIT-REBOOT exchange: the REQUEST
    goes out at k.t0 and the ACK comes 2 s later. k.requests has the time of every
    REQUEST, k.exchanges the start of every renew() call, and k.replies feeds the reply
    waits in order (none left, or a None: the wait takes its whole timeout). Each
    maintenance tick takes `tick` seconds, as the ifconfig and route checks do on a
    real node."""
    k = _nudge_keeper(lk, arp_nudge=30, vhid=254, default_route_mode="off")
    clock = _fake_clock(monkeypatch)
    no_jitter(monkeypatch)
    dhcp = k._dhcp
    k.requests, k.exchanges, k.replies, k.on_sleep = [], [], [], lambda: None
    k.ack = _reply(lk, lk.ACK, "100.64.4.7", lease=lease)
    dhcp._capture = k._capture             # the no-op capture: the client's own send path runs
    send = dhcp._send_dhcp

    def send_dhcp(*args, **kwargs):
        k.requests.append(clock["now"])
        send(*args, **kwargs)
    dhcp._send_dhcp = send_dhcp

    def wait(_want, timeout, *_a):
        rx = k.replies.pop(0) if k.replies else None
        if rx is None:
            clock["now"] += timeout
        return rx
    dhcp._wait_for_dhcp_reply = wait
    renew = dhcp.renew

    def recorded_renew(rebind=False):
        k.exchanges.append(clock["now"])
        return renew(rebind=rebind)
    dhcp.renew = recorded_renew

    def sleep(secs, **_kw):
        clock["now"] += secs
        k.on_sleep()
        return not k._signals.stopping

    def maintenance_tick(master=True, **_kw):
        clock["now"] += tick
        return master
    if not real_sleep:
        monkeypatch.setattr(k, "_sleep_interruptible", sleep)
    monkeypatch.setattr(k, "_maintenance_tick", maintenance_tick)

    dhcp.binding.yiaddr = None
    k.t0 = clock["now"]
    k.replies.append(k.ack)
    assert dhcp.reboot("100.64.4.7")
    clock["now"] += 2                      # the ACK took 2 s
    return k, clock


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
    # kept binding is renewed at once and retried for the usual window, and "lease
    # expired" comes only when that window is out (matrix rows TMR-5 and REN-6).
    k, clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("ERROR", logger="lease-keeper"):
        promoted = _backup_until(k, clock, k.t0 + 1000)
    assert k.exchanges[0] == promoted
    assert len(k.exchanges) > 1
    expired = [r.created for r in caplog.records if "lease expired" in r.getMessage()]
    assert len(expired) == 1 and expired[0] >= promoted + 225


def test_an_infinite_lease_has_a_usable_clock(lk, monkeypatch):
    # guard: passes today. RFC 2131 3.3 (matrix row TMR-15): a lease time of 0xffffffff
    # is infinity. Its timers are ordered and the T1 wait starts without raising.
    k, _clock = _clock_keeper(lk, monkeypatch, lease=0xffffffff)
    t1, t2, _src = k._dhcp.timing()
    assert 0 < t1 < t2 < 0xffffffff
    k.on_sleep = k._signals.request_stop
    k._maintain_step()
    assert k.requests == [k.t0] and k._dhcp.binding.yiaddr == "100.64.4.7"


# ---- A lease time of zero, and an ACK without a usable lease time ----
# RFC 2132 9.2 gives option 51 four octets. A shorter one is skipped by the decoder
# and the ACK is then treated like one without the option, as dhclient does (matrix
# rows RCV-24 and TMR-1): the lease gets the default time, and the log says so. A
# well-formed option with the value 0 is not a missing one: it is raised to the
# 60 s floor, as in dhclient, instead of becoming an hour.

def test_a_zero_lease_time_is_floored_not_replaced_by_the_default(lk):
    c = _client(lk, min_lease_time=0)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=0))
    assert c.binding.lease_secs == lk.MIN_LEASE


def test_an_ack_without_a_usable_lease_time_says_so_once(lk, caplog):
    def told():
        return [r.getMessage() for r in caplog.records
                if r.levelno == logging.INFO and "without a usable lease time" in r.getMessage()]

    with caplog.at_level("INFO", logger="lease-keeper"):
        c = _client(lk)
        c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=1800))
        c.timing()
        assert not told()                      # an ACK with a lease time: nothing to say
        c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=None))
        c.timing()
        c.timing()
    assert len(told()) == 1 and f"assuming {lk.DEFAULT_LEASE}s" in told()[0]


@pytest.mark.parametrize("length", [1, 2, 3])
def test_an_ack_with_a_malformed_lease_time_still_gets_an_expiry(lk, length):
    # guard: passes today. From the raw option bytes to the binding: the short option
    # 51 is read as absent, the rest of the ACK is used, and the lease gets the default
    # time with ordered timers, never a lease without an end.
    raw = (bytes([53, 1, lk.ACK, 54, 4, 100, 64, 4, 1, 51, length]) + b"\x00\x01\x51"[:length]
           + bytes([58, 4, 0, 0, 0, 0, 255]))
    rx = lk._parse_reply(_dhcp_frame(lk, 0x1234, lk._decode_dhcp_options(raw)))
    assert (rx.mtype, rx.server_id, rx.lease) == (lk.ACK, "100.64.4.1", None)
    c = _client(lk)
    c.adopt(rx)
    assert c.binding.lease_secs == lk.DEFAULT_LEASE
    t1, t2, _src = c.timing()
    assert 0 < t1 < t2 < c.binding.lease_secs


# ---- What happened to a renewal shows at INFO ----
# No RFC row. A routine renewal answered at the first REQUEST stays at DEBUG, so a
# short lease does not fill the log. What a log pasted into an issue has to show is
# the rest: a reply that came when no request was waiting for it, a reply that came
# only after an unanswered REQUEST, and, in the lines about a failed renewal and a
# lost lease, how many REQUESTs went out and what came back. A reply line can be
# provoked from the segment (the xid is in every broadcast frame), so it is throttled.

def _messages(caplog, text, level=logging.INFO):
    return [r.getMessage() for r in caplog.records if r.levelno == level and text in r.getMessage()]


def test_a_late_reply_with_no_request_waiting_is_logged_at_info(lk, caplog):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    with caplog.at_level("INFO", logger="lease-keeper"):
        c.feed(_reply(lk, lk.ACK, "100.64.4.7", lease=900))
    late = _messages(caplog, "no request waiting")
    assert len(late) == 1 and "ACK" in late[0] and "lease=900" in late[0]


def test_a_reply_after_an_unanswered_request_is_logged_at_info(lk, monkeypatch, caplog):
    # The first REQUEST gets no answer in its 3 s; the ACK comes to the second.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7", lease=900)
    c._reply_ready.on_wait = lambda: len(c.frames) == 2 and c._rx is None and c.feed(ack)
    with caplog.at_level("INFO", logger="lease-keeper"):
        assert c.renew() is True
    assert len(c.frames) == 2
    replies = _messages(caplog, "DHCP reply")
    assert len(replies) == 1 and "ACK" in replies[0] and "lease=900" in replies[0]
    assert "no request waiting" not in replies[0]


def test_late_reply_lines_are_rate_limited(lk, monkeypatch, caplog):
    clock = _fake_clock(monkeypatch)
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    with caplog.at_level("INFO", logger="lease-keeper"):
        for _ in range(50):
            c.feed(_reply(lk, lk.ACK, "100.64.4.7"))
        assert len(_messages(caplog, "no request waiting")) == 1
        clock["now"] += 3600
        c.feed(_reply(lk, lk.ACK, "100.64.4.7"))
    late = _messages(caplog, "no request waiting")
    assert len(late) == 2 and "49 more suppressed" in late[1]


def test_a_late_reply_does_not_silence_the_reply_after_a_retry(lk, monkeypatch, caplog):
    # The two INFO reply lines are throttled apart: a stray late reply must not hide,
    # for ten minutes, the reply that answers a renewal only after a retry.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7", lease=900)
    with caplog.at_level("INFO", logger="lease-keeper"):
        c.feed(_reply(lk, lk.ACK, "100.64.4.7"))     # late: nothing outstanding
        c._reply_ready.on_wait = lambda: len(c.frames) == 2 and c._rx is None and c.feed(ack)
        assert c.renew() is True
    assert len(_messages(caplog, "no request waiting")) == 1
    after_retry = [m for m in _messages(caplog, "DHCP reply") if "no request waiting" not in m]
    assert len(after_retry) == 1 and "lease=900" in after_retry[0]


def test_the_failure_lines_count_requests_and_replies(lk, monkeypatch, caplog):
    # Nothing answers from T1 to T2. Both lines say how much was sent into the silence.
    k, _clock = _clock_keeper(lk, monkeypatch)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        k._maintain_step()
    failed = _messages(caplog, "failed at T1", logging.WARNING)
    expired = _messages(caplog, "DHCP lease expired", logging.ERROR)
    assert len(failed) == 1 and len(expired) == 1
    assert re.search(rf"\({lk.RENEW_ATTEMPTS} REQUESTs, no reply\)", failed[0])
    assert re.search(rf"\({len(k.requests) - 1} REQUESTs, no reply since", expired[0])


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


# ---- A renewal that starts late, and the counts of a renewal round ----
# A main loop that wakes after T2 (a hung ifconfig, a paused VM) still holds a valid
# lease until it expires: it goes straight to REBIND and sends at least one before it
# gives the lease up, also when the stall comes inside the REBIND loop. Once the lease
# has expired nothing more is sent for it, and the REBIND window never runs past the
# expiry. The counts of a renewal round are read on the main
# thread while the capture thread adds to them, are taken only while the round is open,
# and count a REQUEST only when it was sent.

def _record_rebinds(k):
    """k.rebinds: the rebind flag of every renew() call (False: RENEW, True: REBIND)."""
    k.rebinds = []
    renew = k._dhcp.renew
    k._dhcp.renew = lambda rebind=False: k.rebinds.append(rebind) or renew(rebind=rebind)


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


def test_a_renewal_cut_short_ends_its_round(lk, monkeypatch):
    # A renewal ended by a stop or a confirmed backup ends the round: the master's ACKs
    # on the shared MAC during the backup spell are not counted.
    c, _clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    c._is_backup = lambda: True
    assert c.renew() is False
    assert not c.round.active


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


def test_a_temporary_lease_is_counted_as_such_not_as_an_ack(lk):
    # A cable modem's stop-gap lease is dropped (see is_temporary); counted as an ACK, a
    # failed renewal would read as answered.
    c = _client(lk, min_lease_time=60)
    c.round = lk.RenewalRound(active=True)
    for _ in range(2):
        c.feed(_reply(lk, lk.ACK, "192.168.100.10", lease=30))
    c.feed(_reply(lk, lk.ACK, "100.64.4.7", lease=900))
    assert c.round.summary() == "0 REQUESTs, 1 ACK, 2 temporary leases"


def test_round_summary_is_safe_while_the_capture_thread_counts(lk):
    # summary() runs on the main thread while feed() counts on the capture thread.
    c = _client(lk)
    c.round = lk.RenewalRound(active=True)
    kinds = [lk.ACK, lk.NAK, lk.OFFER, 99, 98, 97]
    stop = threading.Event()

    def capture():
        while not stop.is_set():
            c.round = lk.RenewalRound(active=True)
            for mtype in kinds:
                c.feed(_reply(lk, mtype, "100.64.4.7"))
    t = threading.Thread(target=capture, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            assert re.match(r"\d+ REQUESTs?, ", c.round.summary())
    finally:
        stop.set()
        t.join()


def test_a_request_that_was_not_sent_is_counted_as_a_send_failure(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))

    def broken(_frame):
        raise OSError("bpf write failed")
    c._capture._write = broken
    assert c.renew() is False
    assert c.round.requests == 0 and c.round.send_failures == 1
    assert c.round.summary() == "0 REQUESTs, no reply; 1 send failed"


def test_a_reply_after_a_failed_send_is_logged_at_info(lk, monkeypatch, caplog):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7")
    c._reply_ready.on_wait = lambda: c._rx is None and c.feed(ack)
    assert c.renew() is True                         # answered: nothing outstanding

    def broken(_frame):
        raise OSError("bpf write failed")
    c._capture._write = broken
    assert c.renew() is False
    with caplog.at_level("INFO", logger="lease-keeper"):
        c.feed(_reply(lk, lk.ACK, "100.64.4.7", lease=900))
    assert len(_messages(caplog, "no request waiting")) == 1


def test_a_second_reply_to_an_answered_request_stays_at_debug(lk, monkeypatch, caplog):
    # Two servers answer a broadcast REQUEST, or a relay duplicates the reply: the second
    # is no late reply, and a routine renewal stays out of the INFO log.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7")
    c._reply_ready.on_wait = lambda: c._rx is None and c.feed(ack)
    c._late_log = c._retry_log = lk._RateLimit(0)   # every line the throttles would let through
    with caplog.at_level("INFO", logger="lease-keeper"):
        assert c.renew() is True
        c.feed(ack)
    assert not _messages(caplog, "DHCP reply")


def test_replies_after_a_round_that_needed_a_retry_stay_at_debug(lk, monkeypatch, caplog):
    # The round ends with its ACK: the retry it needed does not lift later replies to INFO.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7")
    c._reply_ready.on_wait = lambda: len(c.frames) == 2 and c._rx is None and c.feed(ack)
    assert c.renew() is True
    c._reply_ready.on_wait = lambda: c._rx is None and c.feed(ack)
    c._late_log = c._retry_log = lk._RateLimit(0)   # every line the throttles would let through
    with caplog.at_level("INFO", logger="lease-keeper"):
        c.feed(ack)                                  # a duplicate of the round's ACK
        assert c.renew() is True                     # the next round, answered at once
    assert not _messages(caplog, "DHCP reply")


def test_replies_outside_a_renewal_round_are_not_counted(lk, monkeypatch):
    k, _clock = _clock_keeper(lk, monkeypatch)
    before = k._dhcp.round.summary()
    k._dhcp.feed(_reply(lk, lk.OFFER, "100.64.4.7"))
    k._on_dhcp_reply(_peer_ack(lk, "100.64.4.7", xid=k._dhcp.xid ^ 1))
    assert k._dhcp.round.summary() == before


# ---- Clocks: the reply wait and the interruptible sleep count real time ----

def test_the_reply_wait_runs_on_the_monotonic_clock(lk, monkeypatch):
    # A wall clock stepped back (an NTP step after boot) must not stretch the 3 s wait.
    c, clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    monkeypatch.setattr(time, "time", lambda: 1_000_000.0 - 3600)   # frozen, an hour back
    waits = []

    def count():
        waits.append(1)
        if len(waits) > 100:
            raise AssertionError("the reply wait did not end")
    c._reply_ready.on_wait = count
    started = clock["now"]
    assert c.renew() is False
    assert clock["now"] - started <= lk.RENEW_ATTEMPTS * lk.RENEW_TIMEOUT + 1


def test_wake_ups_do_not_shorten_an_interruptible_sleep(lk, monkeypatch):
    # Each wake-up (a peer-ACK observation, a signal) ends one select() early; a flood of
    # them must not count as seconds, or the hold loop's tick runs once per 30 wake-ups.
    k = _nudge_keeper(lk, arp_nudge=30, vhid=254, default_route_mode="off")
    clock = _fake_clock(monkeypatch)
    keeper_mod = sys.modules["leasekeeper.keeper"]

    def woken(_r, _w, _x, _timeout):   # every select() ends after 10 ms, as a wake-up ends it
        clock["now"] += 0.01
        return [], [], []
    monkeypatch.setattr(keeper_mod.select, "select", woken)
    start = clock["now"]
    assert k._sleep_interruptible(30) is True
    assert clock["now"] - start >= 30


# ---- a step of the wall clock (NTP, an RTC set at boot) moves no internal deadline ----

def _wall_clock(monkeypatch):
    """Put time.time under the test's control: the wall clock is `.now`, stepped by the
    test; the monotonic clock keeps running as it does."""
    wall = types.SimpleNamespace(now=1_800_000_000.0)
    monkeypatch.setattr(time, "time", lambda: wall.now)
    return wall


def test_a_wall_clock_step_forward_does_not_end_the_demote_grace(lk, tmp_path, monkeypatch):
    # A master that has just lost its lease (or was just promoted) is inside the acquire
    # grace. The wall clock stepping forward (NTP after boot) must not end that grace: the
    # hook would demote a master in the middle of a normal acquire.
    wall = _wall_clock(monkeypatch)
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, hbfile=str(hb))
    keeper._was_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._hb()
    wall.now += 3600
    keeper._hb()
    assert " demote_ok=0" in hb.read_text()


def test_a_wall_clock_step_back_does_not_extend_the_demote_grace(lk, tmp_path, monkeypatch):
    wall = _wall_clock(monkeypatch)
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, hbfile=str(hb))
    keeper._was_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._hb()
    keeper._unbound_master_since -= lk.DEMOTE_GRACE + 5   # the grace has passed...
    wall.now -= 3600                                      # ...and the clock was set back
    keeper._hb()
    assert " demote_ok=1" in hb.read_text()


def test_a_wall_clock_step_forward_does_not_redrive_a_follow_early(lk, tmp_path, monkeypatch):
    # The watchdog re-drives a follow whose restart has not come FOLLOW_RETRY_DEADLINE after
    # it was fired; a clock step is no time passing.
    wall = _wall_clock(monkeypatch)
    keeper = _keeper(lk, follow=True)
    keeper._follow._state_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    keeper._follow._attempt.gw_args = []
    keeper._follow._attempt.follow_from = "100.64.4.7"
    keeper._follow._attempt.followed_ip = "100.64.4.60"
    keeper._follow._fire_follow_update("100.64.4.7", "100.64.4.60")
    fired = len(calls)
    wall.now += 3600
    keeper._follow.watchdog()
    assert len(calls) == fired                            # not re-driven


def test_a_wall_clock_set_back_does_not_hold_the_follow_throttle(lk, tmp_path, monkeypatch):
    # The throttle's stamp is wall-clock time in a file, so it survives the restart a
    # follow causes. Set back by a day, the clock would throttle every follow for that
    # day; a stamp in the future reads as the interval having passed (one follow, which
    # stamps the file again).
    wall = _wall_clock(monkeypatch)
    keeper = _follow_keeper(lk, tmp_path)
    keeper._follow._record_follow()
    wall.now -= 86400
    assert keeper._follow._throttled("RENEW", "follow") is False
