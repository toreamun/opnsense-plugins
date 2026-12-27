"""DhcpClient on its own: the exchanges, their timing and 'secs', renewal rounds,
temporary leases, the server identifier and the client identifier on the wire."""
# pylint: disable=protected-access, missing-function-docstring
import logging
import re
import struct
import threading
import time
import types

import pytest
from conftest import CHADDR, CHADDR_STR
from keeper_helpers import (
    _BOOTSTRAP,
    _REAL,
    _answering_client,
    _client,
    _dhcp_frame,
    _fake_clock,
    _messages,
    _renewed_by,
    _reply,
    _temp_ack,
    _unanswered_client,
    _wire_client,
    no_pauses,
)


def test_timing_derived(lk):
    c = _client(lk)
    c.binding.lease_time = 1800
    assert c.binding.renewal_times() == (900, 1575, lk.TimingSource.DERIVED)


def test_timing_honours_server(lk):
    c = _client(lk)
    c.binding.lease_time = 1800
    c.binding.server_t1 = 600
    c.binding.server_t2 = 1200
    assert c.binding.renewal_times() == (600, 1200, lk.TimingSource.SERVER)


def test_timing_source_tokens_are_wire_stable(lk):
    # The heartbeat 'src=' token and log label: the StrEnum must format to the
    # exact wire strings status.py parses (server/derived), not "TimingSource.X".
    assert f"{lk.TimingSource.SERVER}" == "server"
    assert f"{lk.TimingSource.DERIVED}" == "derived"


def test_dhcpreply_giaddr_defaults_none(lk):
    # the new giaddr field defaults, so shorter DhcpReply constructions stay valid.
    rx = _reply(lk, 5, "1.2.3.4", server="1.2.3.1")
    assert rx.giaddr is None


def test_reboot_request_shape_and_bind(lk):
    c = _client(lk)
    c.exchange.wait_for_reply = lambda want, timeout, *a: _reply(lk, lk.ACK, "100.64.4.7")
    assert c.init_reboot("100.64.4.7") is True
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.server_id == "100.64.4.1"

    mtype, extra, ciaddr = c.sent[0]
    assert mtype == "request" and ciaddr == "0.0.0.0"          # INIT-REBOOT: ciaddr stays 0
    assert ("requested_addr", "100.64.4.7") in extra           # option 50 = our known address
    assert not any(o[0] == "server_id" for o in extra if isinstance(o, tuple))  # RFC 4.3.2: no server-id


def test_reboot_nak_falls_through(lk):
    c = _client(lk)
    c.exchange.wait_for_reply = lambda want, timeout, *a: _reply(lk, lk.NAK, server=None, lease=None)
    assert c.init_reboot("100.64.4.7") is False
    assert c.binding.yiaddr is None


@pytest.mark.parametrize("exchange", ["init-reboot", "offer", "request"])
def test_an_answer_without_an_address_is_no_lease(lk, monkeypatch, exchange):
    # RFC 2131 table 3: yiaddr is the address offered or assigned. Without one there is
    # no lease in the answer; the wait goes on, and the next attempt gets a real one.
    empty_offer, empty_ack = _reply(lk, lk.OFFER, None), _reply(lk, lk.ACK, None)
    offer, ack = _reply(lk, lk.OFFER, "100.64.4.7"), _reply(lk, lk.ACK, "100.64.4.7")
    answers = {"init-reboot": [empty_ack, ack], "offer": [empty_offer, offer, ack],
               "request": [offer, empty_ack, ack]}[exchange]
    c = _answering_client(lk, monkeypatch, answers)
    assert (c.init_reboot if exchange == "init-reboot" else c.dora)("100.64.4.7") is True
    assert c.binding.yiaddr == "100.64.4.7"
    assert [mtype for mtype, *_ in c.sent] == {
        "init-reboot": ["request", "request"], "offer": ["discover", "discover", "request"],
        "request": ["discover", "request", "request"]}[exchange]


def test_only_answers_without_an_address_leave_nothing_bound(lk, monkeypatch, caplog):
    c = _answering_client(lk, monkeypatch, [_reply(lk, lk.ACK, None)] * lk.INIT_REBOOT_ATTEMPTS)
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        assert c.init_reboot("100.64.4.7") is False
    assert c.binding.yiaddr is None
    assert len(_messages(caplog, "without an address")) == 1


@pytest.mark.parametrize("rebind", [False, True])
def test_a_renewal_ack_without_an_address_extends_the_held_lease(lk, monkeypatch, rebind):
    # ciaddr named the lease, so the answer is about it.
    c = _answering_client(lk, monkeypatch, [_reply(lk, lk.ACK, None)])
    c.binding.yiaddr = "100.64.4.7"
    assert c.renew(rebind=rebind) is True
    assert c.binding.yiaddr == "100.64.4.7"


@pytest.mark.parametrize("decision", [True, False])
def test_an_init_reboot_ack_for_another_address_returns_the_follow_decision(lk, decision):
    # follow (True: now bound to the new address) or enforce (False: re-acquire) --
    # the caller must get that answer, not fall through to a DORA after a follow.
    # The grant is a fresh one, so an enforced reservation must release it.
    c = _client(lk)
    ack = _reply(lk, lk.ACK, "100.64.4.60")
    c.exchange.wait_for_reply = lambda want, timeout, *a: ack
    asked = []
    c._on_changed_address = lambda *args, **kwargs: asked.append((args, kwargs)) or decision
    assert c.init_reboot("100.64.4.7") is decision
    assert len(asked) == 1
    args, kwargs = asked[0]
    assert args == ("100.64.4.60", ack, lk.Phase.INIT_REBOOT, True) and kwargs["sent_at"] is not None


@pytest.mark.parametrize("decision", [True, False])
def test_a_dora_ack_for_another_address_returns_the_follow_decision(lk, decision):
    c = _client(lk)
    offer = _reply(lk, lk.OFFER, "100.64.4.60", server="100.64.4.1")
    ack = _reply(lk, lk.ACK, "100.64.4.60")
    c.exchange.wait_for_reply = lambda want, timeout, *a: ack
    asked = []
    c._on_changed_address = lambda *args, **kwargs: asked.append((args, kwargs)) or decision
    assert c._request_offer(offer, "100.64.4.7") is decision
    assert len(asked) == 1
    args, kwargs = asked[0]
    assert args == ("100.64.4.60", ack, lk.Phase.DORA, True)
    assert kwargs["expected_server"] == "100.64.4.1" and kwargs["sent_at"] is not None


def test_reboot_skipped_without_request_ip(lk):
    c = _client(lk)
    assert c.init_reboot(None) is False  # no known address -> nothing to reboot-request


def test_acquire_reboot_first_then_dora(lk):
    c = _client(lk)
    calls = []
    c.init_reboot = lambda rip: (calls.append("reboot"), False)[1]
    c.dora = lambda rip=None: (calls.append("dora"), True)[1]
    assert c.acquire("100.64.4.7") is True
    assert calls == ["reboot", "dora"]      # first acquire: INIT-REBOOT then DISCOVER fallback

    calls.clear()
    assert c.acquire("100.64.4.7") is True
    assert calls == ["dora"]   # subsequent acquires: DISCOVER only


def test_a_failed_acquire_leaves_the_exchange_that_got_the_lease(lk):
    c = _client(lk)
    c.init_reboot = lambda _ip: True
    assert c.acquire("100.64.4.7") is True
    assert c.acquired_by == lk.Phase.INIT_REBOOT

    c.dora = lambda _ip=None: False
    assert c.acquire("100.64.4.7") is False
    assert c.acquired_by == lk.Phase.INIT_REBOOT

    c.dora = lambda _ip=None: True
    assert c.acquire("100.64.4.7") is True
    assert c.acquired_by == lk.Phase.DORA


def test_absorb_reply_floors_lease(lk):
    # A tiny (or spoofed) opt-51 must not drive a tight renew spin: the accepted
    # lease is floored at LEASE_TIME_FLOOR, while a normal lease passes through.
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=1))
    assert c.binding.lease_time == lk.LEASE_TIME_FLOOR
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=3600))
    assert c.binding.lease_time == 3600


def test_adopt_binds_and_refreshes_server(lk):
    c = _client(lk)
    c.binding.server_id = "100.64.4.1"   # from the OFFER
    ack = _reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.2", router="100.64.4.1", mask="255.255.255.0")

    c.adopt(ack)
    assert c.binding.yiaddr == "100.64.4.7"
    assert c.binding.server_id == "100.64.4.2"          # ACK's server-id wins...
    assert c.binding.lease_time == 1800 and c.binding.last_mask_bits == 24

    c.adopt(_reply(lk, lk.ACK, "100.64.4.8", server=None, lease=900))
    assert c.binding.server_id == "100.64.4.2"          # ...and is kept when the ACK has none


def test_expire_unbinds_but_keeps_hints(lk):
    c = _client(lk)
    c.binding.yiaddr, c.binding.server_id, c.binding.last_router = "100.64.4.7", "100.64.4.1", "100.64.4.254"
    c.forget_binding()
    assert c.binding.yiaddr is None   # unbound -> the run loop re-acquires
    assert c.binding.server_id == "100.64.4.1" and c.binding.last_router == "100.64.4.254"   # hints survive


def test_renew_requires_binding(lk):
    c = _client(lk)
    assert c.renew() is False    # unbound -> nothing to renew
    assert c.sent == []          # and nothing went on the wire


def test_feed_wakes_the_waiting_sequence(lk):
    c = _client(lk)
    rx = _reply(lk, lk.ACK, "100.64.4.7")
    c.feed(rx)
    assert list(c.exchange._replies) == [rx]
    assert c.exchange._reply_ready.is_set()        # the waiting wait_for_reply returns at once


def test_parse_reply_extracts_fields_and_relay(lk):
    # The pure wire decoder pulls the acted-on options into a DhcpReply and maps
    # the relay giaddr (0.0.0.0 -> None when directly attached).
    frame = _dhcp_frame(lk, 0x1234, [("message-type", lk.ACK), ("server_id", "100.64.4.1"),
                                     ("lease_time", 1800), ("router", "100.64.4.1"),
                                     ("subnet_mask", "255.255.255.0"), "end"],
                        yiaddr="100.64.4.7", giaddr="100.64.4.9")
    rx = lk.parse_reply(frame)
    assert rx.mtype == lk.ACK and rx.yiaddr == "100.64.4.7"
    assert rx.server_id == "100.64.4.1" and rx.lease_time == 1800
    assert rx.router == "100.64.4.1" and rx.subnet_mask == "255.255.255.0"
    assert rx.giaddr == "100.64.4.9"           # relay in path

    directly_attached = _dhcp_frame(lk, 0x1234, [("message-type", lk.ACK), "end"], giaddr="0.0.0.0")
    assert lk.parse_reply(directly_attached).giaddr is None


def test_client_id_mac_follows_the_chaddr_override(lk):
    # The keeper's chaddr IS the override when one is set (the template passes it as
    # --chaddr), so "mac" must follow it, never the NIC's own MAC.
    override = "02:aa:bb:cc:dd:ee"
    keeper = lk.Keeper("eth0", override, "100.64.4.7", heartbeat_path=None, client_id="mac")
    assert keeper._dhcp.exchange.client_id == b"\x01" + bytes.fromhex("02aabbccddee")


def test_fmt_client_id(lk):
    assert lk.fmt_client_id(None) == "none"
    assert lk.fmt_client_id(b"\x01" + CHADDR) == "type 1 + " + CHADDR_STR
    assert lk.fmt_client_id(b"keeper-1") == "text, 8 bytes"   # value never shown


# ---- RFC 2131/2132 compliance ----


def test_dhcp_options_include_param_req_list(lk):
    # Every DISCOVER/REQUEST must carry the Parameter Request List (RFC 2132 §9.8)
    # so the server returns the subnet mask (1) + router (3) follow-mode needs.
    opts = lk.build_outbound_options("discover", [("requested_addr", "100.64.4.7")], [])
    assert opts[0] == ("message-type", "discover")
    assert ("param_req_list", lk.OWN_REQUEST_CODES) in opts
    assert 1 in lk.OWN_REQUEST_CODES and 3 in lk.OWN_REQUEST_CODES
    assert ("requested_addr", "100.64.4.7") in opts
    assert opts[-1] == "end"


def test_absorb_reply_captures_gw_and_mask(lk):
    # The PRL asks for opt 3 (router) + opt 1 (mask); _absorb_ack keeps both: the
    # router as the sticky hint for the nudge and follow, the mask for follow mode.
    c = _client(lk)
    rx = _reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1", mask="255.255.255.0")
    c._absorb_ack(rx, lk.FALLBACK_LEASE_TIME)
    assert c.binding.last_router == "100.64.4.1"
    assert c.binding.last_mask_bits == 24


def test_renew_omits_server_id_and_requested_addr(lk):
    # RFC 2131 §4.3.2: a RENEWING/REBINDING REQUEST MUST NOT carry server_id or
    # requested_addr, and ciaddr MUST be the client's address.
    c = _client(lk)
    c.binding.server_id, c.binding.yiaddr, c.binding.lease_time = "100.64.4.1", "100.64.4.7", 1800
    c.exchange.wait_for_reply = lambda *_a: _reply(lk, lk.ACK, c.binding.yiaddr, server=c.binding.server_id)

    assert c.renew() is True   # RENEW (T1)
    assert c.renew(rebind=True) is True  # REBIND (T2)
    assert c.sent, "renew sent nothing"
    for mtype, extra, ciaddr in c.sent:
        assert mtype == "request"
        assert ciaddr == "100.64.4.7"          # ciaddr MUST be the client's address

        # assert on the ACTUAL assembled option list, not the stubbed extras
        # (which are always empty here) -- so a regression that re-added
        # server_id to renew's opts would fail this.
        wire = [o for o in lk.build_outbound_options(mtype, extra, c.exchange._id_opts) if isinstance(o, tuple)]
        assert all(o[0] != "server_id" for o in wire)
        assert all(o[0] != "requested_addr" for o in wire)


def test_backoff_jitter(lk):
    # RFC 2131 §4.1 randomized backoff: the jittered delay stays within +/-25% of
    # the base and is not constant, so two shared-chaddr nodes de-synchronize.
    vals = [lk.jittered(8) for _ in range(200)]
    assert all(6.0 <= v <= 10.0 for v in vals)   # 8 * [0.75, 1.25]
    assert len(set(vals)) > 1


def test_lease_router_reset_on_fresh_bind_without_option3(lk):
    # A new lease that omits option 3 must not inherit the previous lease's gateway
    # (the route reconciler installs from lease_router; a stale value would route
    # the new lease via the old, possibly wrong-subnet, gateway).
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    assert c.binding.lease_router == "100.64.4.1"

    c.adopt(_reply(lk, lk.ACK, "100.64.5.7", server="100.64.5.1"))  # new addr, no opt 3
    assert c.binding.lease_router is None      # reset -> reconciler withdraws, does not install stale
    assert c.binding.last_router == "100.64.4.1"    # the sticky nudge/log hint is untouched


def test_lease_router_kept_across_option3_less_renew(lk):
    # A RENEW of the SAME lease that omits option 3 keeps the current gateway.
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    c._absorb_ack(_reply(lk, lk.ACK, "100.64.4.7"), 1800)
    assert c.binding.lease_router == "100.64.4.1"


def test_failed_dora_clears_unconfirmed_offer(lk):
    # A NAK after the OFFER must not leave the offered address in yiaddr: the
    # maintain loop reads a set yiaddr as bound and would then renew -- and the
    # route reconciler install a default for -- a lease that was never confirmed.
    c = _client(lk)
    c._ensure_capture = lambda: None
    replies = iter([
        _reply(lk, lk.OFFER, "100.64.4.7", router="100.64.4.1"),  # OFFER
        _reply(lk, lk.NAK, lease=None),                     # REQUEST -> NAK
    ])
    c.exchange.wait_for_reply = lambda want, timeout, *a: next(replies, None)

    assert c.dora("100.64.4.7") is False
    assert c.binding.yiaddr is None   # cleared -> re-acquire, never a phantom bound


def test_failed_dora_after_offer_timeout_clears_yiaddr(lk, monkeypatch):
    # The timeout branch (OFFER received, then no ACK at all) reaches the same
    # unconfirmed-offer clear as the NAK branch via a different control path, so
    # a REQUEST that simply times out cannot leave a phantom bound yiaddr either.
    no_pauses(monkeypatch, lk)
    c = _client(lk)
    c._ensure_capture = lambda: None
    calls = {"n": 0}

    def reply(_want, _timeout, *_a):
        calls["n"] += 1

        # the first wait is the DISCOVER's OFFER; every REQUEST wait after it times out
        if calls["n"] == 1:
            return _reply(lk, lk.OFFER, "100.64.4.7", router="100.64.4.1")
        return None
    c.exchange.wait_for_reply = reply

    assert c.dora("100.64.4.7") is False
    assert c.binding.yiaddr is None


def test_renew_keeps_lease_router_when_ack_omits_option3(lk):
    # renew() must absorb with fresh_bind=False, so a RENEW of the SAME lease whose
    # ACK omits option 3 keeps the current gateway. A regression to fresh_bind=True
    # would clear lease_router mid-lease -> reconcile sees gateway None -> withdraws
    # the default under a still-healthy master. Drives renew(), not _absorb_ack.
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    assert c.binding.lease_router == "100.64.4.1"

    c._ensure_capture = lambda: None
    c.exchange.wait_for_reply = lambda _want, _timeout, *a: _reply(lk, lk.ACK, "100.64.4.7")   # same lease, no opt 3
    assert c.renew() is True
    assert c.binding.lease_router == "100.64.4.1"


def test_parse_reply_normalizes_zero_yiaddr_to_none(lk):
    # A 0.0.0.0 yiaddr (a NAK, or a broken/rogue reply) decodes to None like giaddr,
    # so a truthy "0.0.0.0" can never be read as a held lease ("bound").
    frame = _dhcp_frame(lk, 0x1234, [("message-type", lk.NAK), "end"], yiaddr="0.0.0.0")
    assert lk.parse_reply(frame).yiaddr is None


@pytest.mark.parametrize("exchange", ["renew", "rebind", "dora", "init_reboot"])
def test_exchange_stops_sending_after_a_demotion(lk, monkeypatch, exchange):
    # Every exchange retries on silence. A node demoted in the middle sent the rest of
    # its attempts from the MAC that the new master now uses.
    def run(roles):
        c, sent = _unanswered_client(lk, monkeypatch, roles)
        if exchange in ("renew", "rebind"):
            c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
            assert c.renew(rebind=exchange == "rebind") is False
            assert c.binding.yiaddr == "100.64.4.7"     # the lease is not revoked
        else:
            assert getattr(c, exchange)("100.64.4.7") is False
        return len(sent)

    attempts = {"renew": lk.RENEW_ATTEMPTS, "rebind": lk.RENEW_ATTEMPTS,
                "dora": lk.DORA_ATTEMPTS_PER_STEP, "init_reboot": lk.INIT_REBOOT_ATTEMPTS}[exchange]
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
    monkeypatch.setattr(c.exchange, "wait_for_reply",
                        lambda *_a, **_kw: _reply(lk, lk.OFFER, "100.64.4.7"))
    assert c.dora("100.64.4.7") is False
    assert len(sent) == 1                   # the DISCOVER only
    assert c.binding.yiaddr is None         # the offer is not taken for a lease


def test_renew_nak_forgets_binding(lk):
    # A DHCPNAK on renew revokes the lease (RFC 2131 4.4.5 -> INIT): the binding is
    # forgotten so the caller withdraws the default and re-acquires, rather than
    # REBINDing an address the server refused. Hints stay for the re-DORA (forget_binding()).
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", router="100.64.4.1"))
    c._ensure_capture = lambda: None
    c.exchange.wait_for_reply = lambda _want, _timeout, *a: _reply(lk, lk.NAK, lease=None)

    assert c.renew() is False
    assert c.binding.yiaddr is None          # forgotten -> reconcile withdraws, next step re-acquires
    assert c.binding.server_id == "100.64.4.1"  # hint kept


# ---- temporary leases (#132): a lease shorter than the minimum is no answer ----


@pytest.mark.parametrize("lease, minimum, temporary", [
    (30, 60, True),      # the modem's bootstrap lease
    (59, 60, True),
    (60, 60, False),     # exactly the minimum is a real lease
    (300, 60, False),
    (None, 60, False),   # no option 51: the server did not say, so not temporary
    (30, 0, False),      # 0 turns the rule off
])
def test_temporary_lease_is_judged_on_the_server_value(lk, lease, minimum, temporary):
    # The server's own option 51, not the LEASE_TIME_FLOOR floor (a 30 s offer is floored to
    # 60 s once absorbed, so the floored value could never be "shorter than 60").
    c = _client(lk, min_lease_time=minimum)
    rx = _reply(lk, lk.OFFER, "192.168.100.10", **{**_BOOTSTRAP, "lease": lease})
    c.feed(rx)
    got = c.exchange.wait_for_reply(lk.OFFER, 0.2, "DORA")
    assert got is (None if temporary else rx)


def test_temporary_lease_never_touches_the_binding_and_a_nak_still_counts(lk):
    c = _client(lk, min_lease_time=60)
    c.feed(_reply(lk, lk.ACK, "192.168.100.10", **_BOOTSTRAP))
    assert c.exchange.wait_for_reply(lk.ACK, 0.2, "DORA") is None
    assert c.binding.yiaddr is None and c.binding.server_id is None   # 192.168.100.1 never kept

    c.feed(_reply(lk, lk.NAK, server="100.64.4.1", lease=None))
    assert c.exchange.wait_for_reply(lk.ACK, 0.2, "DORA").mtype == lk.NAK   # a NAK is still an answer


def test_temporary_lease_is_logged_once_until_a_real_lease(lk, caplog):
    c = _client(lk, min_lease_time=60)
    temp = _reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP)
    with caplog.at_level("INFO", logger="lease-keeper"):
        for _ in range(3):
            c.feed(temp)
            c.exchange.wait_for_reply(lk.OFFER, 0.1, "DORA")
        assert caplog.text.count("ignoring a temporary lease") == 1
        assert "192.168.100.10 from 192.168.100.1 for 30s" in caplog.text

        c._absorb_ack(_reply(lk, lk.ACK, "100.64.4.7", lease=1800), lk.FALLBACK_LEASE_TIME)
        c.feed(temp)
        c.exchange.wait_for_reply(lk.OFFER, 0.1, "DORA")
    assert caplog.text.count("ignoring a temporary lease") == 2   # a new episode logs again


def test_dora_with_only_temporary_offers_keeps_nothing(lk, monkeypatch):
    # The modem answers every DISCOVER with its bootstrap lease: nothing is kept, the
    # acquire just fails (and the keeper retries later).
    temp = _reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP)
    c = _answering_client(lk, monkeypatch, [temp] * 10, min_lease_time=60)
    assert c.dora("192.168.1.50") is False
    assert c.binding.yiaddr is None and c.binding.server_id is None


def test_init_reboot_skips_temporary_acks_and_binds_the_real_lease(lk, monkeypatch):
    # Power cut: firewall and modem start together. INIT-REBOOT gets only the modem's
    # ACKs (one per attempt), falls back to DISCOVER, and binds the ISP's lease.
    changed = []
    c = _answering_client(lk, monkeypatch, [_temp_ack(lk)] * lk.INIT_REBOOT_ATTEMPTS + [
        _reply(lk, lk.OFFER, "100.64.4.7", **_REAL), _reply(lk, lk.ACK, "100.64.4.7", **_REAL)],
        min_lease_time=60, on_changed=lambda *a: changed.append(a) or True)
    assert c.acquire("100.64.4.7") is True
    assert not changed
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.server_id == "100.64.4.1"


def test_init_reboot_with_only_temporary_acks_keeps_nothing(lk, monkeypatch):
    changed = []
    c = _answering_client(lk, monkeypatch, [_temp_ack(lk)] * 20, min_lease_time=60,
                          on_changed=lambda *a: changed.append(a) or True)
    assert c.acquire("100.64.4.7") is False
    assert not changed
    assert c.binding.yiaddr is None and c.binding.server_id is None


def test_a_temporary_reply_never_replaces_a_real_one_waiting_to_be_read(lk):
    # The ISP answers first and the modem right after, both before the waiting thread
    # reads the reply: the real answer must still be the one returned.
    c = _client(lk, min_lease_time=60)
    real = _reply(lk, lk.OFFER, "100.64.4.7", **_REAL)
    c.feed(real)
    c.feed(_reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP))
    assert c.exchange.wait_for_reply(lk.OFFER, 0.5, "DORA") is real


def test_a_real_lease_later_in_the_same_wait_is_taken(lk):
    c = _client(lk, min_lease_time=60)
    c.feed(_reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP))
    real = _reply(lk, lk.OFFER, "100.64.4.7", **_REAL)
    timer = threading.Timer(0.05, c.feed, [real])
    timer.start()
    try:
        assert c.exchange.wait_for_reply(lk.OFFER, 2.0, "DORA") is real
    finally:
        timer.cancel()


def test_dora_binds_the_real_lease_after_a_temporary_one(lk, monkeypatch):
    c = _answering_client(lk, monkeypatch, [
        _reply(lk, lk.OFFER, "192.168.100.10", **_BOOTSTRAP),   # DISCOVER 1: the modem
        _reply(lk, lk.OFFER, "100.64.4.7", **_REAL),            # DISCOVER 2: the ISP
        _reply(lk, lk.ACK, "100.64.4.7", **_REAL),              # REQUEST
    ], min_lease_time=60)
    assert c.dora("100.64.4.7") is True
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.server_id == "100.64.4.1"


def test_a_temporary_ack_to_a_renew_keeps_the_held_lease(lk, monkeypatch):
    c = _answering_client(lk, monkeypatch, [_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1",
                                                   lease=30)] * 3, min_lease_time=60)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1", lease=1800))
    assert c.renew() is False                          # treated as no answer...
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.lease_time == 1800   # ...the lease stands


# ---- The server identifier follows the server that last extended the lease ----
# RFC 2131 4.1: a client MUST use the address in the 'server identifier' option for
# any unicast request to the server, and dhclient takes it from every ACK, a renewal
# ACK included. A RELEASE, the nudge's fallback target and the follow policy's
# expected-server check all read binding.server_id.


@pytest.mark.parametrize("rebind", [False, True])
def test_renewal_ack_refreshes_the_server_identifier(lk, rebind):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, "100.64.4.2", rebind=rebind)
    assert c.binding.server_id == "100.64.4.2"


def test_renewal_ack_without_server_identifier_keeps_the_server(lk):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, None)
    assert c.binding.server_id == "100.64.4.1"


@pytest.mark.parametrize("bad", ["0.0.0.0", "255.255.255.255", "224.0.0.1", "127.0.0.1"])
def test_an_unusable_server_identifier_is_not_taken(lk, bad):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, bad)
    assert c.binding.server_id == "100.64.4.1"
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server=bad))
    assert c.binding.server_id == "100.64.4.1"


def test_release_goes_to_the_server_that_last_extended_the_lease(lk):
    c = _client(lk)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", server="100.64.4.1"))
    assert _renewed_by(lk, c, "100.64.4.2")

    sent = []
    c.exchange._capture = types.SimpleNamespace(send_dhcp=sent.append)
    c.release()
    assert sent[0].ip_dst == "100.64.4.2"
    assert (lk.DhcpOptName.SERVER_ID, "100.64.4.2") in sent[0].options


_BOOTP_AT = 14 + 20 + 8    # Ethernet + IPv4 + UDP headers ahead of the BOOTP header


def _secs(frames):
    return [struct.unpack("!H", f[_BOOTP_AT + 8:_BOOTP_AT + 10])[0] for f in frames]


# ---- The 'secs' field counts the seconds of the exchange ----
# RFC 1542 3.2 (matrix row FR-6): a client SHOULD NOT send a 'secs' that is the same
# in every BOOTREQUEST. RFC 2131 3.1 (SEL-3): the REQUEST in SELECTING MUST carry the
# 'secs' of the original DISCOVER. RFC 2131 table 5: 0 in a RELEASE. dhclient sends
# the seconds since the first message of the exchange, at most 65535, counts on from
# T1 through rebinding, and repeats the DISCOVER's value in the REQUEST. The tests
# read the field from the encoded frame (BOOTP header offset 8), as a server does.


def test_selecting_request_repeats_the_secs_of_the_discover(lk, monkeypatch):
    offer, ack = _reply(lk, lk.OFFER, "100.64.4.7"), _reply(lk, lk.ACK, "100.64.4.7")
    c, _clock = _wire_client(lk, monkeypatch, [None, offer, None, ack])
    assert c.dora("100.64.4.7")

    request, discover = lk.SendMsgType.REQUEST, lk.SendMsgType.DISCOVER
    assert c.kinds == [discover, discover, request, request]
    first, second, req1, req2 = _secs(c.frames)
    assert first == 0
    assert second == lk.ACQUIRE_REPLY_TIMEOUT + 2  # the unanswered wait, then the 2 s backoff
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
    assert c.init_reboot("100.64.4.7") is False  # two REQUESTs, none answered
    assert _secs(c.frames) == [0, lk.ACQUIRE_REPLY_TIMEOUT + 2]


def test_a_later_init_reboot_counts_secs_from_its_own_first_request(lk, monkeypatch):
    c, clock = _wire_client(lk, monkeypatch)
    assert c.init_reboot("100.64.4.7") is False
    clock["now"] += 100
    assert c.init_reboot("100.64.4.7") is False
    assert _secs(c.frames[2:]) == [0, lk.ACQUIRE_REPLY_TIMEOUT + 2]


def _xid(frame):
    return struct.unpack("!I", frame[_BOOTP_AT + 4:_BOOTP_AT + 8])[0]


def test_each_init_reboot_draws_a_new_xid_and_keeps_it_for_its_retransmission(lk, monkeypatch):
    # A late ACK to an earlier exchange must not match the next one (RFC 2131 4.1:
    # the xid ties a reply to its request).
    c, _clock = _wire_client(lk, monkeypatch)
    xids = iter([0x11111111, 0x22222222])
    monkeypatch.setattr("leasekeeper.dhcp.exchange.new_xid", lambda: next(xids))
    assert c.init_reboot("100.64.4.7") is False
    assert c.init_reboot("100.64.4.7") is False
    assert [_xid(f) for f in c.frames] == [0x11111111] * 2 + [0x22222222] * 2


def test_an_init_reboot_lease_counts_from_its_first_request(lk, monkeypatch):
    # RFC 2131 4.4.1: the lease and its T1/T2 run from when the request was sent,
    # here the first of two; the ACK answers the retransmission.
    c, clock = _wire_client(lk, monkeypatch, [None, _reply(lk, lk.ACK, "100.64.4.7")])
    start = clock["now"]
    assert c.init_reboot("100.64.4.7") is True
    assert c.binding.acquired_at == start


def test_an_init_reboot_does_not_take_a_reply_left_from_before(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.exchange._replies.append(_reply(lk, lk.ACK, "100.64.4.7"))     # the answer to an earlier exchange
    assert c.init_reboot("100.64.4.7") is False
    assert not c.binding.yiaddr


def test_release_carries_secs_zero(lk, monkeypatch):
    # guard: passes today. RFC 2131 table 5 (matrix row REL-5): 'secs' is 0 in a
    # RELEASE, also one sent in the middle of a renewal round.
    c, clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    assert c.renew() is False
    clock["now"] += 20
    c.release()
    assert len(c.frames) == 4 and _secs(c.frames[3:]) == [0]


# ---- A lease time of zero, and an ACK without a usable lease time ----
# RFC 2132 9.2 gives option 51 four octets. A shorter one is skipped by the decoder
# and the ACK is then treated like one without the option, as dhclient does (matrix
# rows RCV-24 and TMR-1): the lease gets the default time, and the log says so. A
# well-formed option with the value 0 is not a missing one: it is raised to the
# 60 s floor, as in dhclient, instead of becoming an hour.


def test_a_zero_lease_time_is_floored_not_replaced_by_the_default(lk):
    c = _client(lk, min_lease_time=0)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=0))
    assert c.binding.lease_time == lk.LEASE_TIME_FLOOR


def test_an_ack_without_a_usable_lease_time_says_so_once(lk, caplog):
    def told():
        return [r.getMessage() for r in caplog.records
                if r.levelno == logging.INFO and "without a usable lease time" in r.getMessage()]

    with caplog.at_level("INFO", logger="lease-keeper"):
        c = _client(lk)
        c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=1800))
        c.binding.renewal_times()
        assert not told()                      # an ACK with a lease time: nothing to say

        c.adopt(_reply(lk, lk.ACK, "100.64.4.7", lease=None))
        c.binding.renewal_times()
        c.binding.renewal_times()
    assert len(told()) == 1 and f"assuming {lk.FALLBACK_LEASE_TIME}s" in told()[0]


@pytest.mark.parametrize("length", [1, 2, 3])
def test_an_ack_with_a_malformed_lease_time_still_gets_an_expiry(lk, length):
    # guard: passes today. From the raw option bytes to the binding: the short option
    # 51 is read as absent, the rest of the ACK is used, and the lease gets the default
    # time with ordered timers, never a lease without an end.
    raw = (bytes([53, 1, lk.ACK, 54, 4, 100, 64, 4, 1, 51, length]) + b"\x00\x01\x51"[:length]
           + bytes([58, 4, 0, 0, 0, 0, 255]))
    rx = lk.parse_reply(_dhcp_frame(lk, 0x1234, lk._decode_dhcp_options(raw)))
    assert (rx.mtype, rx.server_id, rx.lease_time) == (lk.ACK, "100.64.4.1", None)

    c = _client(lk)
    c.adopt(rx)
    assert c.binding.lease_time == lk.FALLBACK_LEASE_TIME
    t1, t2, _src = c.binding.renewal_times()
    assert 0 < t1 < t2 < c.binding.lease_time


# ---- What happened to a renewal shows at INFO ----
# No RFC row. A routine renewal answered at the first REQUEST stays at DEBUG, so a
# short lease does not fill the log. What a log pasted into an issue has to show is
# the rest: a reply that came when no request was waiting for it, a reply that came
# only after an unanswered REQUEST, and, in the lines about a failed renewal and a
# lost lease, how many REQUESTs went out and what came back. A reply line can be
# provoked from the segment (the xid is in every broadcast frame), so it is throttled.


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
    c.exchange._reply_ready.on_wait = lambda: len(c.frames) == 2 and not c.exchange._replies and c.feed(ack)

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
        c.exchange._reply_ready.on_wait = lambda: len(c.frames) == 2 and not c.exchange._replies and c.feed(ack)
        assert c.renew() is True
    assert len(_messages(caplog, "no request waiting")) == 1
    after_retry = [m for m in _messages(caplog, "DHCP reply") if "no request waiting" not in m]
    assert len(after_retry) == 1 and "lease=900" in after_retry[0]


def test_a_renewal_cut_short_ends_its_round(lk, monkeypatch):
    # A renewal ended by a stop or a confirmed backup ends the round: the master's ACKs
    # on the shared MAC during the backup spell are not counted.
    c, _clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    c._is_backup = lambda: True

    assert c.renew() is False
    assert not c.renewal_round.active


def test_a_temporary_lease_is_counted_as_such_not_as_an_ack(lk):
    # A cable modem's stop-gap lease is dropped (see is_temporary); counted as an ACK, a
    # failed renewal would read as answered.
    c = _client(lk, min_lease_time=60)
    c.renewal_round = lk.RoundTally(active=True)
    for _ in range(2):
        c.feed(_reply(lk, lk.ACK, "192.168.100.10", lease=30))
    c.feed(_reply(lk, lk.ACK, "100.64.4.7", lease=900))
    assert c.renewal_round.summary() == "0 REQUESTs, 1 ACK, 2 temporary leases"


def test_round_summary_is_safe_while_the_capture_thread_counts(lk):
    # summary() runs on the main thread while feed() counts on the capture thread.
    c = _client(lk)
    c.renewal_round = lk.RoundTally(active=True)
    kinds = [lk.ACK, lk.NAK, lk.OFFER, 99, 98, 97]
    stop = threading.Event()

    def capture():
        while not stop.is_set():
            c.renewal_round = lk.RoundTally(active=True)
            for mtype in kinds:
                c.feed(_reply(lk, mtype, "100.64.4.7"))
    t = threading.Thread(target=capture, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            assert re.match(r"\d+ REQUESTs?, ", c.renewal_round.summary())
    finally:
        stop.set()
        t.join()


def test_a_request_that_was_not_sent_is_counted_as_a_send_failure(lk, monkeypatch):
    c, _clock = _wire_client(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))

    def broken(_frame):
        raise OSError("bpf write failed")
    c.exchange._capture._write = broken

    assert c.renew() is False
    assert c.renewal_round.requests == 0 and c.renewal_round.send_failures == 1
    assert c.renewal_round.summary() == "0 REQUESTs, no reply; 1 send failed"


def test_a_reply_after_a_failed_send_is_logged_at_info(lk, monkeypatch, caplog):
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7")
    c.exchange._reply_ready.on_wait = lambda: not c.exchange._replies and c.feed(ack)

    assert c.renew() is True                         # answered: nothing outstanding

    def broken(_frame):
        raise OSError("bpf write failed")
    c.exchange._capture._write = broken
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
    c.exchange._reply_ready.on_wait = lambda: not c.exchange._replies and c.feed(ack)
    c._late_log = c._retry_log = lk.RateLimit(0)   # every line the throttles would let through

    with caplog.at_level("INFO", logger="lease-keeper"):
        assert c.renew() is True
        c.feed(ack)
    assert not _messages(caplog, "DHCP reply")


def test_replies_after_a_round_that_needed_a_retry_stay_at_debug(lk, monkeypatch, caplog):
    # The round ends with its ACK: the retry it needed does not lift later replies to INFO.
    c, _clock = _wire_client(lk, monkeypatch, real_wait=True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7"))
    ack = _reply(lk, lk.ACK, "100.64.4.7")
    c.exchange._reply_ready.on_wait = lambda: len(c.frames) == 2 and not c.exchange._replies and c.feed(ack)
    assert c.renew() is True

    c.exchange._reply_ready.on_wait = lambda: not c.exchange._replies and c.feed(ack)
    c._late_log = c._retry_log = lk.RateLimit(0)   # every line the throttles would let through
    with caplog.at_level("INFO", logger="lease-keeper"):
        c.feed(ack)                                  # a duplicate of the round's ACK
        assert c.renew() is True                     # the next round, answered at once
    assert not _messages(caplog, "DHCP reply")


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
    c.exchange._reply_ready.on_wait = count

    started = clock["now"]
    assert c.renew() is False
    assert clock["now"] - started <= lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT + 1


@pytest.mark.parametrize("exchange", ["discover", "request", "reboot"])
@pytest.mark.parametrize("pause", ["after a failed send", "between attempts"])
def test_a_stop_during_a_pause_between_attempts_ends_the_exchange_within_a_second(lk, monkeypatch, exchange, pause):
    # SIGTERM does not cut time.sleep short (Python resumes it after the handler), so a
    # stop that comes while the exchange waits out its pause must be seen by the pause
    # itself: within a second, with nothing more sent.
    clock = _fake_clock(monkeypatch)
    monkeypatch.setattr("leasekeeper.dhcp.dhcpclient.SEND_RETRY_DELAY", 8)
    monkeypatch.setattr("leasekeeper.dhcp.dhcpclient.jittered", lambda _secs: 8)
    c = _client(lk)
    c.binding.server_id, c.binding.yiaddr = "192.0.2.1", "192.0.2.10"
    stop_at, sent = [float("inf")], []

    def send(mtype, *_a, **_kw):
        sent.append(mtype)
        stop_at[0] = min(stop_at[0], clock["now"] + 0.5)
        if pause == "after a failed send":
            raise OSError("no buffer space")
    monkeypatch.setattr(c.exchange, "send", send)
    monkeypatch.setattr(c.exchange, "wait_for_reply", lambda *_a, **_kw: None)
    monkeypatch.setattr(c, "_is_stopping", lambda: clock["now"] >= stop_at[0])

    offer = _reply(lk, lk.OFFER, "192.0.2.10")
    run = {"discover": lambda: c._discover("192.0.2.10"),
           "request": lambda: c._request_offer(offer, "192.0.2.10"),
           "reboot": lambda: c.init_reboot("192.0.2.10")}[exchange]
    assert not run()
    assert len(sent) == 1
    assert 0 <= clock["now"] - stop_at[0] <= 1.0   # the stop ended it, not an exchange that gave up early


def test_the_exchanges_pause_only_through_the_stoppable_pause():
    # A plain time.sleep in an exchange would wait out a stop (see the test above).
    import inspect  # pylint: disable=import-outside-toplevel

    from leasekeeper.dhcp import dhcpclient, exchange  # pylint: disable=import-outside-toplevel
    source = inspect.getsource(dhcpclient) + inspect.getsource(exchange)
    pause = inspect.getsource(dhcpclient.DhcpClient._pause)
    assert source.count("time.sleep(") == pause.count("time.sleep(") == 1
