"""RENEW to the leasing server itself: which way it goes, how the next hop's MAC is
found, when it falls back to broadcast, and what the frames on the wire look like."""
# pylint: disable=protected-access, missing-function-docstring
import struct
import threading

import pytest
from conftest import CHADDR, CHADDR_STR
from keeper_helpers import _keeper, _reply, _wire_client


ADDR = "100.64.4.7"
SERVER = "100.64.4.2"      # on the lease's subnet
FAR_SERVER = "192.0.2.53"  # behind the router
ROUTER = "100.64.4.1"
MAC = "02:00:00:00:00:aa"
MASK = "255.255.255.0"

ARP, IPV4 = 0x0806, 0x0800


def _ethertype(frame):
    return struct.unpack("!H", frame[12:14])[0]


def _requests(client):
    return [f for f in client.frames if _ethertype(f) == IPV4]


def _arp_targets(client):
    return [".".join(str(b) for b in f[14 + 24:14 + 28]) for f in client.frames if _ethertype(f) == ARP]


def _way(frame):
    """(Ethernet destination, IP destination, broadcast flag set) of a DHCP frame."""
    eth = frame[:6].hex(":")
    ip_dst = ".".join(str(b) for b in frame[14 + 16:14 + 20])
    flags = struct.unpack("!H", frame[14 + 20 + 8 + 10:14 + 20 + 8 + 12])[0]
    return eth, ip_dst, bool(flags & 0x8000)


BROADCAST = ("ff:ff:ff:ff:ff:ff", "255.255.255.255", True)


def _bound(lk, monkeypatch, *, server=SERVER, mask=MASK,  # pylint: disable=too-many-arguments
           router=ROUTER, mac: "str | None" = MAC, replies=()):
    """A bound client whose ARP requests are answered with `mac` (None: silence)."""
    monkeypatch.setattr("leasekeeper.dhcp.nexthop.NEXT_HOP_ARP_TIMEOUT", 0.01)
    c, clock = _wire_client(lk, monkeypatch, replies)
    c.adopt(_reply(lk, lk.ACK, ADDR, server=server, mask=mask, router=router))
    write = c.exchange._capture._write

    def answering_write(frame):
        write(frame)
        if mac and _ethertype(frame) == ARP:
            c.next_hop_query.on_arp_reply(lk.ArpFrame(lk.ArpOp.REPLY, _arp_targets(c)[-1], ADDR, mac))
    monkeypatch.setattr(c.exchange._capture, "_write", answering_write)
    return c, clock


def test_a_renew_goes_to_the_server_twice_and_then_by_broadcast(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch)
    assert c.renew() is False
    assert [_way(f) for f in _requests(c)] == [(MAC, SERVER, False), (MAC, SERVER, False), BROADCAST]
    assert _arp_targets(c) == [SERVER]   # asked once per renewal


def test_the_source_and_ciaddr_of_a_unicast_renew_are_the_leased_address(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch, replies=[_reply(lk, lk.ACK, ADDR, server=SERVER)])
    assert c.renew() is True
    frame = _requests(c)[0]
    assert frame[6:12] == CHADDR
    assert frame[14 + 12:14 + 16] == bytes([100, 64, 4, 7])                       # IP source
    assert frame[14 + 20 + 8 + 12:14 + 20 + 8 + 16] == bytes([100, 64, 4, 7])     # ciaddr


def test_the_rounds_after_a_failed_one_still_go_to_the_server_until_t2(lk, monkeypatch):
    """The keeper calls every round after the first REBIND, also long before T2. A server that
    was away at T1, and that answers only what is sent to it, must be reached when it is back."""
    c, clock = _bound(lk, monkeypatch)
    assert c.renew() is False
    c.frames.clear()
    assert c.renew(rebind=True) is False
    assert [_way(f) for f in _requests(c)] == [(MAC, SERVER, False)] * 2 + [BROADCAST]

    clock["now"] = c.binding.deadlines().t2_at
    c.frames.clear()
    assert c.renew(rebind=True) is False
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3
    assert not _arp_targets(c)


@pytest.mark.parametrize(("lease", "asked"), [   # lease: server, mask, router
    ((SERVER, MASK, ROUTER), SERVER),               # on-link: the server itself
    ((SERVER, MASK, None), SERVER),
    ((ROUTER, MASK, ROUTER), ROUTER),
    ((FAR_SERVER, MASK, ROUTER), ROUTER),           # off-link: through the router
    ((SERVER, None, ROUTER), ROUTER),               # no mask: nothing is known to be on-link
    ((SERVER, "0.0.0.0", ROUTER), ROUTER),          # no usable mask either
    ((SERVER, "255.255.255.255", ROUTER), ROUTER),  # a /32: the router is outside it, and still the way
])
def test_the_next_hop_is_the_server_on_link_and_otherwise_the_router(lk, monkeypatch, lease, asked):
    server, mask, router = lease
    c, _clock = _bound(lk, monkeypatch, server=server, mask=mask, router=router)
    c.renew()
    assert _arp_targets(c) == [asked]
    assert _way(_requests(c)[0]) == (MAC, server, False)   # the IP destination is the server either way


@pytest.mark.parametrize(("server", "mask", "router"), [
    (FAR_SERVER, MASK, None),           # off-link and no router
    (None, MASK, ROUTER),               # no server known
    ("255.255.255.255", MASK, ROUTER),  # no usable server address
    ("0.0.0.0", MASK, ROUTER),
    (ADDR, MASK, ROUTER),               # our own address
    (FAR_SERVER, MASK, ADDR),           # the router is our own address
])
def test_without_a_next_hop_every_attempt_is_broadcast(lk, monkeypatch, server, mask, router):
    c, _clock = _bound(lk, monkeypatch, mask=mask, router=router)
    c.binding.server_id = server
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3
    assert not _arp_targets(c)


def test_the_router_of_an_earlier_lease_is_not_a_next_hop(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch, server=FAR_SERVER, router=ROUTER)
    c.adopt(_reply(lk, lk.ACK, ADDR, server=FAR_SERVER, mask=MASK, router=None))
    assert c.binding.last_router == ROUTER
    c.renew()
    assert not _arp_targets(c)


def test_the_mask_of_an_earlier_lease_does_not_put_the_server_on_link(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch)
    c.adopt(_reply(lk, lk.ACK, ADDR, server=SERVER, mask=None, router=ROUTER))
    assert c.binding.last_mask_bits == 24
    c.renew()
    assert _arp_targets(c) == [ROUTER]


def test_a_renewal_ack_without_a_mask_keeps_the_mask_of_the_lease(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch, replies=[_reply(lk, lk.ACK, ADDR, server=SERVER)])   # no option 1 or 3
    assert c.renew() is True
    c.renew()
    assert _arp_targets(c) == [SERVER, SERVER]


def test_an_unanswered_arp_request_makes_every_attempt_broadcast(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch, mac=None)
    c.renew()
    assert _arp_targets(c) == [SERVER]
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3


@pytest.mark.parametrize("mac", ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:12",
                                 "00:00:5e:00:01:fe", ""])
def test_a_mac_that_cannot_be_the_next_hop_is_not_used(lk, monkeypatch, mac):
    # zero, broadcast, multicast, our own (an ISP's VRRP group with our VHID), none
    c, _clock = _bound(lk, monkeypatch)
    monkeypatch.setattr(c.exchange._capture, "_write", c.frames.append)
    monkeypatch.setattr(c.exchange._capture, "send_arp_request",
                        lambda *_a: c.next_hop_query.on_arp_reply(lk.ArpFrame(lk.ArpOp.REPLY, SERVER, ADDR, mac)))
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3


@pytest.mark.parametrize("change", [{"op": 1}, {"sender_ip": ROUTER}, {"target_ip": "100.64.4.8"}])
def test_only_the_reply_to_our_question_gives_the_mac(lk, monkeypatch, change):
    c, _clock = _bound(lk, monkeypatch)
    reply = lk.ArpFrame(lk.ArpOp.REPLY, SERVER, ADDR, MAC)._replace(**change)
    monkeypatch.setattr(c.exchange._capture, "send_arp_request", lambda *_a: c.next_hop_query.on_arp_reply(reply))
    c.renew()
    assert _way(_requests(c)[0]) == BROADCAST


def test_the_mac_is_asked_for_anew_at_every_renewal(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch)
    c.renew()
    c.frames.clear()
    monkeypatch.setattr(c.exchange._capture, "_write", c.frames.append)   # the next hop is silent now
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3


def test_a_late_arp_reply_outside_a_renewal_is_not_kept(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch, mac=None)
    c.renew()
    c.next_hop_query.on_arp_reply(lk.ArpFrame(lk.ArpOp.REPLY, SERVER, ADDR, MAC))
    assert c.next_hop_query._answer is None
    c.frames.clear()
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3


@pytest.mark.parametrize("ends", ["stop", "backup"])
def test_nothing_goes_out_on_a_stop_or_as_a_backup(lk, monkeypatch, ends):
    c, _clock = _bound(lk, monkeypatch)
    monkeypatch.setattr(c, "_is_stopping", lambda: ends == "stop")
    monkeypatch.setattr(c, "_is_backup", lambda: ends == "backup")
    assert c.renew() is False
    assert not c.frames


@pytest.mark.parametrize(("master_answers", "sent"), [
    ([True, False], 0),                # demoted while the ARP reply was awaited
    ([True, True, False], 1),          # demoted while the first answer was awaited
])
def test_a_demotion_ends_a_unicast_renew_before_its_next_send(lk, monkeypatch, master_answers, sent):
    c, _clock = _bound(lk, monkeypatch)
    answers = iter(master_answers)
    monkeypatch.setattr(c, "_is_backup", lambda: not next(answers))
    assert c.renew() is False
    assert len(_requests(c)) == sent
    assert c.binding.yiaddr == ADDR


def test_from_t2_a_renew_is_broadcast(lk, monkeypatch):
    # RFC 2131 4.4.5: the server itself until T2, any server after it. The lease is 1800 s, T2 1575 s.
    c, clock = _bound(lk, monkeypatch)
    clock["now"] += 1573                   # the second attempt comes 3 s later
    c.renew()
    assert [_way(f) for f in _requests(c)] == [(MAC, SERVER, False), BROADCAST, BROADCAST]

    c, clock = _bound(lk, monkeypatch)
    clock["now"] += 1580
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3
    assert not _arp_targets(c)             # and nothing asks for a way that is not used


def test_nothing_goes_out_for_a_lease_that_runs_out_during_the_role_check(lk, monkeypatch):
    c, clock = _bound(lk, monkeypatch)

    def slow_probe():
        clock["now"] += 2000               # the role check hangs past the expiry (1800 s)
        return False
    monkeypatch.setattr(c, "_is_backup", slow_probe)
    assert c.renew() is False
    assert not c.frames


def test_a_stop_during_the_role_check_sends_no_arp_request(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch)
    stopping = []
    monkeypatch.setattr(c, "_is_stopping", lambda: bool(stopping))
    monkeypatch.setattr(c, "_is_backup", lambda: stopping.append(1) or False)
    assert c.renew() is False
    assert not c.frames


def test_a_reply_to_an_earlier_question_does_not_answer_the_next(lk, monkeypatch):
    # The capture thread was held up between reading the question and storing the answer.
    c, _clock = _bound(lk, monkeypatch, mac=None)
    old_question = lk.ArpFrame(lk.ArpOp.REPLY, SERVER, ADDR, MAC)
    c.binding.server_id = "100.64.4.3"

    def late_answer(*_a):
        c.next_hop_query._answer = ((old_question.sender_ip, old_question.target_ip), MAC)
        c.next_hop_query._answered.set()
    monkeypatch.setattr(c.exchange._capture, "send_arp_request", late_answer)
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3


def test_an_arp_request_that_cannot_be_sent_leaves_the_renew_broadcast(lk, monkeypatch, caplog):
    c, _clock = _bound(lk, monkeypatch)

    def refuse(*_a):
        raise OSError("no buffer space")
    monkeypatch.setattr(c.exchange._capture, "send_arp_request", refuse)
    c.renew()
    assert [_way(f) for f in _requests(c)] == [BROADCAST] * 3
    assert "no buffer space" in caplog.text


def test_the_next_renewal_goes_to_the_server_the_last_ack_named(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch, replies=[_reply(lk, lk.ACK, ADDR, server="100.64.4.3", mask=MASK)])
    assert c.renew() is True
    c.frames.clear()
    c.renew()
    assert _way(_requests(c)[0]) == (MAC, "100.64.4.3", False)


def test_the_answer_ends_the_round_at_the_attempt_that_drew_it(lk, monkeypatch, caplog):
    caplog.set_level("DEBUG", logger="lease-keeper")
    ack = _reply(lk, lk.ACK, ADDR, server=SERVER, mask=MASK, router=ROUTER)
    c, _clock = _bound(lk, monkeypatch, replies=[ack, None, None, ack, None, None, ack])

    def said():
        lines = [(r.levelname, r.getMessage()) for r in caplog.records if "RENEW answered" in r.getMessage()]
        caplog.clear()
        return lines
    assert c.renew() is True
    assert said() == [("INFO", f"DHCP RENEW answered when sent to the server {SERVER} (via {MAC})")]
    assert c.renew() is True      # the third attempt
    assert said() == [("INFO", "DHCP RENEW answered after a broadcast (no reply yet to 2 sent to the server)")]
    assert c.renew() is True      # the same way again: not worth a line at INFO
    assert [level for level, _ in said()] == ["DEBUG"]


def test_a_rebind_after_an_unanswered_unicast_renew_says_what_was_answered(lk, monkeypatch, caplog):
    caplog.set_level("INFO", logger="lease-keeper")
    c, _clock = _bound(lk, monkeypatch, replies=[None] * 5 + [_reply(lk, lk.ACK, ADDR, server=SERVER)])
    assert c.renew() is False
    assert c.renew(rebind=True) is True
    assert "DHCP REBIND answered after a broadcast (no reply yet to 4 sent to the server)" in caplog.text


def test_the_round_summary_tells_how_many_went_to_the_server(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch)
    c.renew()
    assert c.renewal_round.summary() == "3 REQUESTs (2 to the server), no reply"
    c, _clock = _bound(lk, monkeypatch, mac=None)
    c.renew()
    assert c.renewal_round.summary() == "3 REQUESTs, no reply"


def test_a_reply_from_the_capture_thread_ends_the_arp_wait_at_once(lk, monkeypatch):
    c, _clock = _bound(lk, monkeypatch)
    c.renew()                # an earlier renewal's answer must not end the wait of this one
    c.frames.clear()
    monkeypatch.setattr("leasekeeper.dhcp.nexthop.NEXT_HOP_ARP_TIMEOUT", 60)   # past the test's own time limit
    threads = []

    def ask(*_a):
        reply = lk.ArpFrame(lk.ArpOp.REPLY, SERVER, ADDR, MAC)
        threads.append(threading.Timer(0.02, c.next_hop_query.on_arp_reply, [reply]))
        threads[0].start()
    monkeypatch.setattr(c.exchange._capture, "send_arp_request", ask)
    c.renew()
    threads[0].join()
    assert _way(_requests(c)[0]) == (MAC, SERVER, False)


def test_the_keeper_hands_arp_replies_to_the_client(lk):
    k = _keeper(lk)
    seen = []
    k._dhcp.next_hop_query.on_arp_reply = seen.append
    frame = lk.ArpFrame(lk.ArpOp.REPLY, SERVER, ADDR, MAC)
    k._on_arp_reply(frame)
    assert seen == [frame]


def test_promiscuous_capture_does_not_need_the_nudge(lk):
    # The answer to a RENEW is a unicast frame too, whether or not the nudge is on.
    assert _keeper(lk, arp_listen_promisc=True, arp_nudge_interval=0)._capture.promisc is True
    assert _keeper(lk, arp_listen_promisc=False, arp_nudge_interval=0)._capture.promisc is False


def test_the_arp_sender_mac_comes_from_the_payload(lk):
    # A VRRP router answers with its virtual MAC in the payload, from another Ethernet source.
    seen = []
    capture = lk.BpfCapture("eth0", False, lambda _f: None, seen.append)
    payload = lk.encode_arp_request(MAC, SERVER, ADDR)
    capture._dispatch(lk.encode_ether(CHADDR_STR, "02:00:00:00:00:bb", lk.ETHERTYPE_ARP, payload))
    assert [(f.sender_mac, f.sender_ip) for f in seen] == [(MAC, SERVER)]


@pytest.mark.parametrize("mtype", ["ACK", "NAK"])
def test_a_reply_frame_sent_to_the_leased_address_is_read(lk, monkeypatch, mtype):
    # From the frame on the wire through the capture and the keeper to the waiting renewal.
    k = _keeper(lk)
    c = k._dhcp
    monkeypatch.setattr(c, "_ensure_capture", lambda: None)
    monkeypatch.setattr(c, "_is_backup", lambda: False)
    c.adopt(_reply(lk, lk.ACK, ADDR, server=SERVER, mask=MASK, router=ROUTER))

    def server(frame):
        if _ethertype(frame) == ARP:
            answer = lk.encode_arp_request(MAC, SERVER, ADDR)
            answer = answer[:7] + b"\x02" + answer[8:]                       # is-at
            k._capture._dispatch(lk.encode_ether(CHADDR_STR, MAC, lk.ETHERTYPE_ARP, answer))
            return
        assert _way(frame) == (MAC, SERVER, False)
        bootp = bytearray(frame[14 + 20 + 8:])
        bootp[0] = 2                                                         # BOOTREPLY
        bootp[16:20] = bytes([100, 64, 4, 7]) if mtype == "ACK" else bytes(4)
        bootp[240:] = bytes([53, 1, getattr(lk, mtype), 51, 4, 0, 0, 7, 8, 255])
        k._capture._dispatch(lk.encode_ether(CHADDR_STR, MAC, lk.ETHERTYPE_IPV4,
                                             lk.encode_ipv4_udp(SERVER, ADDR, 67, 68, bytes(bootp))))
    monkeypatch.setattr(k._capture, "_write", server)
    assert c.renew() is (mtype == "ACK")
    assert c.binding.yiaddr == (ADDR if mtype == "ACK" else None)
