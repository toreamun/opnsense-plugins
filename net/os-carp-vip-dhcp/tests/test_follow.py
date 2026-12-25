"""Following an address change: the peer's observed ACK, a changed address or
gateway, the network check, the throttle and the watchdog."""
# pylint: disable=protected-access, missing-function-docstring
import os
import re
import time

import pytest
from keeper_helpers import (
    _REAL,
    _ack,
    _ack_gw,
    _answering_client,
    _dhcp_frame,
    _follow_keeper,
    _keeper,
    _peer_ack,
    _renewed_by,
    _reply,
    _temp_ack,
    _wall_clock,
    _woken,
)


def test_follow_accepts_same_class(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True
    assert keeper.fired == ["100.64.4.60"]
    assert keeper._follow_policy.target == "100.64.4.60"


def test_follow_rejects_wrong_server(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    reply = _ack(lk, "100.64.4.60", server="100.64.4.9")
    assert keeper._follow_policy.on_changed_address("100.64.4.60", reply, "DORA", True) is False
    assert keeper.fired == []


def test_follow_rejects_cross_class(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow_policy.on_changed_address("8.8.8.8", _ack(lk, "8.8.8.8"), "DORA", True) is False
    assert keeper.fired == []


def test_follow_rejects_an_implausible_address_of_the_same_class(lk, tmp_path):
    # Link-local is "private" to the routability check, so a CGNAT VIP and a
    # link-local ACK pass the class test; only the plausibility check stops it.
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow_policy.on_changed_address("169.254.1.1", _ack(lk, "169.254.1.1"), "DORA", True) is False
    assert keeper.fired == []
    assert keeper._follow_policy.target == "100.64.4.7"


def test_follow_at_rebind_accepts_another_server(lk, tmp_path):
    # At T2 any server may answer (RFC 2131 4.4.5), so the expected-server check
    # that refuses the same ACK outside REBIND (test_follow_rejects_wrong_server)
    # does not apply.
    keeper = _follow_keeper(lk, tmp_path)
    reply = _ack(lk, "100.64.4.60", server="100.64.4.9")
    assert keeper._follow_policy.on_changed_address("100.64.4.60", reply, "REBIND", True) is True
    assert keeper.fired == ["100.64.4.60"]


def test_a_dispatched_follow_is_redriven_from_the_old_address(lk, tmp_path, monkeypatch):
    # The follow records where it came from, so the watchdog can re-drive
    # old -> new through the real seam when the restart never replaced us.
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))

    assert keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True
    assert len(calls) == 1
    keeper._follow_policy._attempt.last_dispatch_attempt_at = time.monotonic() - lk.FOLLOW_RETRY_DEADLINE - 1
    keeper._follow_policy.redrive_stalled_follow()

    assert [cmd[4:6] for cmd in calls] == [["100.64.4.7", "100.64.4.60"]] * 2


def test_follow_throttled_within_interval(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    assert keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True

    # A second follow inside MIN_FOLLOW_INTERVAL is deferred.
    assert keeper._follow_policy.on_changed_address("100.64.4.61", _ack(lk, "100.64.4.61"), "DORA", True) is False


def _observe_keeper(lk, tmp_path):
    # Same fixture as _follow_keeper (server / yiaddr / _follow_time_file / fired +
    # _request_follow stubs), plus a known in-flight xid so a peer ACK (different
    # xid) takes the observed path.
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.xid = 0x11111111
    return keeper


# ---- observed peer ACK: converge follow from the peer's exchange (single-ip s.3) ----


def test_observed_peer_ack_records_change_and_wakes(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    assert not _woken(keeper)
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))
    assert keeper._follow_policy._observed_peer_ack is not None
    assert keeper._follow_policy._observed_peer_ack.yiaddr == "100.64.4.60"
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
    assert keeper._follow_policy._observed_peer_ack is None and not _woken(keeper)


def test_observed_ignored_when_not_follow(lk):
    keeper = _keeper(lk, follow_enabled=False)
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.xid = 0x11111111
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))
    assert keeper._follow_policy._observed_peer_ack is None


def test_own_xid_reply_uses_first_party_path(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(_dhcp_frame(lk, keeper._dhcp.xid,
                                      [("message-type", lk.ACK), ("server_id", "100.64.4.1"), "end"],
                                      yiaddr="100.64.4.60"))
    assert keeper._follow_policy._observed_peer_ack is None  # not the observed path
    assert keeper._dhcp._rx is not None and keeper._dhcp._rx.yiaddr == "100.64.4.60"


def test_observed_latest_wins(lk, tmp_path):
    # Two peer ACKs in quick succession (the capture thread overwrites _observed_peer_ack):
    # the handler acts on the LATEST address -- the older one is superseded (the
    # shared lease is now the newer address), so dropping it is correct.
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.61"))
    assert keeper._follow_policy._observed_peer_ack.yiaddr == "100.64.4.61"

    keeper._follow_policy.process_peer_ack()
    assert keeper.fired == ["100.64.4.61"]
    assert keeper._follow_policy._observed_peer_ack is None


def test_observed_same_address_after_follow_is_dropped(lk, tmp_path):
    # After we've followed to the new address, a lingering observation for that
    # same address is a no-op (the == binding.yiaddr guard), never a double-follow.
    keeper = _observe_keeper(lk, tmp_path)
    keeper._dhcp.binding.yiaddr = "100.64.4.61"   # we already hold the new address
    keeper._follow_policy._observed_peer_ack = _ack(lk, "100.64.4.61")
    keeper._follow_policy.process_peer_ack()
    assert keeper.fired == []   # no redundant follow
    assert keeper._follow_policy._observed_peer_ack is None


def test_process_observed_drives_hardened_follow(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._follow_policy._observed_peer_ack = _ack(lk, "100.64.4.60")
    keeper._follow_policy.process_peer_ack()
    assert keeper.fired == ["100.64.4.60"]
    assert keeper._follow_policy.target == "100.64.4.60"
    assert keeper._follow_policy._observed_peer_ack is None


def test_process_observed_rejects_wrong_server(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._follow_policy._observed_peer_ack = _ack(lk, "100.64.4.60", server="100.64.4.9")  # not our server
    keeper._follow_policy.process_peer_ack()
    assert keeper.fired == []          # same hardening as a first-party ACK


@pytest.mark.real_time   # waits for a real wake-up, within a second
@pytest.mark.parametrize("master, acquired_at, fired", [
    (False, None, ["100.64.4.60"]),     # backup since before its lease could be renewed
    (False, 1.0, ["100.64.4.60"]),      # demoted while it waited for T1: it still knows the lease's age
    (True, 1.0, []),
    (None, 1.0, []),
])
def test_only_a_backup_follows_the_masters_ack_from_a_new_server(lk, tmp_path, master, acquired_at, fired):
    # The ISP moved the line to another DHCP server and another address. A backup that has been
    # master remembers the old server; if it refuses, both nodes are master, each with its own address.
    keeper = _observe_keeper(lk, tmp_path)
    keeper._role.last_known_master = master
    keeper._dhcp.binding.acquired_at = acquired_at
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60", server="100.64.4.9"))
    keeper._wait_and_serve(1)
    assert keeper.fired == fired
    if fired:
        assert keeper._dhcp.binding.server_id == "100.64.4.9"


def test_a_backup_still_checks_the_address_in_the_masters_ack(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    for address in ("8.8.8.8", "169.254.1.1"):
        keeper._follow_policy._observed_peer_ack = _ack(lk, address, server="100.64.4.9")
        keeper._follow_policy.process_peer_ack(is_backup=True)
    assert keeper.fired == []


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_observed_serviced_by_maintain_loop(lk, tmp_path):
    keeper = _observe_keeper(lk, tmp_path)
    keeper._follow_policy._observed_peer_ack = _ack(lk, "100.64.4.60")
    keeper._wake_loop()   # as the capture thread would -> loop returns at once
    keeper._wait_and_serve(1)
    assert keeper.fired == ["100.64.4.60"]
    assert not _woken(keeper)   # the wake byte was drained -> the loop paces at 1s again


@pytest.mark.real_time   # waits for a real wake-up, within a second
def test_peer_ack_wakes_and_is_serviced_end_to_end(lk, tmp_path):
    """The whole self-pipe chain in one go: a peer ACK arriving on the capture
    thread records the observation AND wakes the loop, the next
    _wait_and_serve services the follow, and the wake byte is drained so
    the loop does not then busy-spin (a leftover byte would make every
    subsequent select return at once)."""
    keeper = _observe_keeper(lk, tmp_path)
    keeper._on_dhcp_reply(_peer_ack(lk, "100.64.4.60"))   # real observe + real _wake_loop
    assert _woken(keeper)                    # the capture thread woke the loop
    keeper._wait_and_serve(1)
    assert keeper.fired == ["100.64.4.60"]   # ...and the loop serviced the follow
    assert not _woken(keeper)                # ...and drained the wake byte


def test_keeper_hands_the_vip_network_to_the_follow_policy(lk):
    # An empty wangw reaches the policy as "no configured gateway".
    assert _keeper(lk, follow_enabled=True, vip_bits=24, wan_gateway="")._follow_policy._net == lk.NetConfig(24, None)
    assert _keeper(lk, follow_enabled=True)._follow_policy._net == lk.NetConfig()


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
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")  # REAL throttle, tmp-backed
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"

    launched = []

    def boom(cmd, *_a, **_k):
        launched.append(cmd)
        raise OSError("fork/exec failed")
    monkeypatch.setattr(lk.subprocess, "Popen", boom)

    assert keeper._follow_policy.on_changed_address(
        "100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is False   # deferred
    assert launched                                        # the real Popen seam was reached
    assert keeper._follow_policy.target == "100.64.4.7"           # target NOT advanced
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"     # binding NOT adopted
    assert keeper._follow_policy._attempt.new_ip is None        # not latched -> watchdog stays inert

    # The failed dispatch must NOT arm the follow throttle, or it would delay its
    # own retry by MIN_FOLLOW_INTERVAL. With the real throttle in place, the
    # immediate retry below only completes if the throttle was left disarmed.
    assert keeper._follow_policy._read_last_follow_time() == 0.0

    ok = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: ok.append(cmd))
    assert keeper._follow_policy.on_changed_address(
        "100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is True    # prompt retry completes it
    assert ok and ok[0][4:6] == ["100.64.4.7", "100.64.4.60"]   # dispatched old -> new
    assert keeper._follow_policy.target == "100.64.4.60"          # now advanced
    assert keeper._dhcp.binding.yiaddr == "100.64.4.60"
    assert keeper._follow_policy._read_last_follow_time() > 0.0   # a real follow DID arm the throttle


@pytest.mark.parametrize("damage", ["not a number", None])
def test_a_follow_time_that_cannot_be_read_counts_as_never_and_warns(lk, tmp_path, caplog, damage):
    keeper = _follow_keeper(lk, tmp_path)
    state = tmp_path / "follow_state"
    if damage is None:
        state.mkdir()            # open() fails with an OSError, also for root
    else:
        state.write_text(damage)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert keeper._follow_policy._read_last_follow_time() == 0.0
    assert "throttle disarmed" in caplog.text


def test_a_follow_goes_on_when_its_time_cannot_be_written(lk, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._follow_policy._follow_time_file = str(tmp_path)       # a directory
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._follow_policy._record_follow_time()
    assert "could not persist follow timestamp" in caplog.text


def test_watchdog_redrives_stalled_follow(lk, tmp_path, monkeypatch):
    # The second re-drive mechanism: a follow that WAS dispatched but whose service
    # restart never replaced us (still alive past FOLLOW_RETRY_DEADLINE) is
    # re-dispatched through the real seam. Guarded by new_ip + old_ip.
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))

    att = keeper._follow_policy._attempt
    att.old_ip = "100.64.4.7"
    att.new_ip = "100.64.4.60"
    att.last_dispatch_attempt_at = time.monotonic() - lk.FOLLOW_RETRY_DEADLINE - 1  # past the retry deadline

    keeper._follow_policy.redrive_stalled_follow()
    assert calls and calls[0][:4] == ["/usr/local/sbin/configctl", "-d", "carpvipdhcp", "follow_update"]
    assert calls[0][4:6] == ["100.64.4.7", "100.64.4.60"]   # re-driven old -> new


def test_watchdog_waits_within_deadline(lk, tmp_path, monkeypatch):
    # A dispatched follow that is still WITHIN FOLLOW_RETRY_DEADLINE must be left
    # alone: re-driving early would restart the daemon every maintain tick. This is
    # the negative of test_watchdog_redrives_stalled_follow.
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))

    att = keeper._follow_policy._attempt
    att.old_ip = "100.64.4.7"
    att.new_ip = "100.64.4.60"
    att.last_dispatch_attempt_at = time.monotonic()        # just fired -> inside the deadline

    keeper._follow_policy.redrive_stalled_follow()
    assert not calls                                       # no premature re-drive


def test_watchdog_inert_without_dispatched_follow(lk, tmp_path, monkeypatch):
    # The guard: with no dispatched follow in flight (fresh _attempt, new_ip
    # None -- e.g. after a launch failure), the watchdog must not fire anything.
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    keeper._follow_policy.redrive_stalled_follow()                # fresh _attempt
    assert not calls


def test_follow_update_idempotent_for_same_address(lk, tmp_path, monkeypatch):
    # _request_follow's guard: once we have asked configd for an address, asking
    # again returns True WITHOUT a second dispatch/restart (the watchdog owns retry
    # via _dispatch_and_arm_retry, which bypasses this guard).
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    keeper._follow_policy.target = "100.64.4.7"
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))

    assert keeper._follow_policy._request_follow("100.64.4.60") is True   # dispatched once
    assert len(calls) == 1
    assert keeper._follow_policy._request_follow("100.64.4.60") is True   # already asked -> no 2nd dispatch
    assert len(calls) == 1


# ---- follow across a changed gateway (cross-subnet renumber) ----


def test_follow_across_subnet_with_mask(lk, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.last_router = "100.64.4.1"
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert keeper._follow_policy.on_changed_address(
            "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1", mask="255.255.255.0"),
            "DORA", True) is True

    # gateway + prefix are handed to follow_update so outbound follows the new subnet
    assert keeper._follow_policy._attempt.net_args == ["100.64.4.1", "100.64.5.1", "24"]
    assert any("following across the subnet" in r.getMessage() for r in caplog.records)


def test_a_keeper_that_shares_its_interface_leaves_the_gateway_alone(lk, monkeypatch, tmp_path, caplog):
    # The other keeper's VIP uses the same gateway: keeper.conf names none then, and the
    # previous lease's router is no proof that this keeper owns it.
    keeper = _follow_keeper(lk, tmp_path)
    monkeypatch.setattr(keeper._follow_policy, "_net", lk.NetConfig(shared_iface=True))
    keeper._dhcp.binding.last_router = "100.64.4.1"
    with caplog.at_level("WARNING", logger="lease-keeper"):
        assert keeper._follow_policy.on_changed_address(
            "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1", mask="255.255.255.0"),
            "DORA", True) is True

    assert keeper._follow_policy.target == "100.64.5.60"      # the address still follows
    assert keeper._follow_policy._attempt.net_args == []
    warning = next(r.getMessage() for r in caplog.records if "another keeper" in r.getMessage())
    assert "100.64.4.1" in warning and "100.64.5.1" in warning


def test_a_shared_interface_overrules_a_configured_gateway(lk, monkeypatch, tmp_path):
    # keeper.conf names none then, but --wan-gateway may.
    keeper = _follow_keeper(lk, tmp_path)
    monkeypatch.setattr(keeper._follow_policy, "_net", lk.NetConfig(24, "100.64.4.1", shared_iface=True))
    keeper._follow_policy.on_changed_address(
        "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1", mask="255.255.255.0"), "DORA", True)
    assert keeper._follow_policy._attempt.net_args == []


@pytest.mark.parametrize("gateways", [   # configured, previous lease's, this ACK's
    ("100.64.4.1", None, "100.64.4.129"),
    (None, "100.64.4.1", "100.64.4.129"),
    ("100.64.4.129", None, "100.64.4.1"),
    ("100.64.4.129", None, "100.64.4.255"),   # inside the /25, but its broadcast address
])
def test_a_shared_interface_checks_a_new_prefix_against_both_gateways(lk, tmp_path, caplog, gateways):
    # 100.64.4.130/25 reaches 100.64.4.129 but not 100.64.4.1. The kept gateway serves the
    # interface, and enforce mode routes to the one the ISP names: both must be reachable.
    configured, previous, router = gateways
    keeper = _follow_keeper(lk, tmp_path)
    keeper._follow_policy._net = lk.NetConfig(24, configured, shared_iface=True)
    keeper._dhcp.binding.last_router = previous
    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._follow_policy.on_changed_address(
            "100.64.4.130", _ack_gw(lk, "100.64.4.130", router, mask="255.255.255.128"), "DORA", True)
    assert keeper._follow_policy._attempt.net_args == []
    assert any(("100.64.4.255 is not a usable router" if router.endswith("255") else "100.64.4.1 would be outside")
               in r.getMessage() for r in caplog.records)


def test_a_gateway_move_without_a_configured_prefix_refuses_an_implausibly_wide_one(lk, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._follow_policy._net = lk.NetConfig()
    keeper._dhcp.binding.last_router = "100.64.4.1"
    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._follow_policy.on_changed_address(
            "100.64.4.130", _ack_gw(lk, "100.64.4.130", "100.64.4.129", mask="254.0.0.0"), "DORA", True)
    assert keeper._follow_policy._attempt.net_args == []
    assert any("implausibly wide" in r.getMessage() for r in caplog.records)


def test_a_shared_interface_with_the_same_gateway_says_nothing(lk, monkeypatch, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    monkeypatch.setattr(keeper._follow_policy, "_net", lk.NetConfig(shared_iface=True))
    keeper._dhcp.binding.last_router = "100.64.4.1"
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._follow_policy.on_changed_address(
            "100.64.4.60", _ack_gw(lk, "100.64.4.60", "100.64.4.1"), "DORA", True)
    assert not any("another keeper" in r.getMessage() for r in caplog.records)


def test_follow_gateway_change_without_mask_warns(lk, tmp_path, caplog):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.last_router = "100.64.4.1"
    with caplog.at_level("ERROR", logger="lease-keeper"):   # no mask in the ACK
        keeper._follow_policy.on_changed_address(
            "100.64.5.60", _ack_gw(lk, "100.64.5.60", "100.64.5.1"), "DORA", True)

    # without a mask we can't set the prefix: address-only follow + a fix-by-hand warning
    assert keeper._follow_policy._attempt.net_args == []
    assert any("carried no subnet mask" in r.getMessage() for r in caplog.records)


def test_follow_no_gateway_change_no_extra_args(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    keeper._dhcp.binding.last_router = "100.64.4.1"
    keeper._follow_policy.on_changed_address(          # same gateway -> no cross-subnet extras
        "100.64.4.60", _ack_gw(lk, "100.64.4.60", "100.64.4.1"), "DORA", True)
    assert keeper._follow_policy._attempt.net_args == []


def _follow_update_code():
    php = os.path.join(
        os.path.dirname(__file__), "..", "src", "opnsense", "scripts",
        "OPNsense", "CarpVipDhcp", "follow_update.php")
    with open(php, encoding="utf-8") as fh:
        return re.sub(r"/\*.*?\*/|//[^\n]*", "", fh.read(), flags=re.DOTALL)


def test_follow_update_reapplies_routing_for_a_gateway_already_moved():
    # Which entry moves is WanGateway::repoint (tests/php/test_wan_gateway.php). A gateway
    # already on the new address (a retry, HA sync) still gets its routing reapplied.
    code = _follow_update_code()
    assert "WanGateway::repoint($config, $vip_interface, $old_gw, $new_gw)" in code
    assert re.search(r"if \(\$gw_entry_changed \|\| \$gw_already_moved\) \{[^}]*system_routing_configure\(\);", code)


def test_follow_update_finishes_the_follow_when_the_new_keeper_did_not_start():
    # The VIP has moved by then: the alias and the newwanip hooks must follow it, and
    # only then may the failed start end the script with an error.
    code = _follow_update_code()
    start = code.index("carpvipdhcp start ")
    alias, hooks = code.index("manage_alias.php 2>&1", start), code.index("plugins_configure('newwanip'", start)
    assert "exit(" not in code[start:hooks] and start < alias < hooks
    assert code[start:hooks].count("$start_rc") == 3   # set, tested and reported; guards nothing else
    assert "else" not in code[start:alias]
    assert re.search(r"if \(\$start_rc !== 0\) \{\s*exit\(1\);", code[hooks:])


def test_follow_update_leaves_an_address_no_keeper_has():
    # It moved every CARP VIP it was given, also one that is not the plugin's.
    code = _follow_update_code()
    check = code.index("if (!in_array($old_ip, $keeper_ips, true) && "
                       "(!in_array($new_ip, $keeper_ips, true) || $anothers)) {")
    assert check < code.index("exit(0);", check) < code.index("['subnet'] = $new_ip")


def test_follow_update_messages_reach_the_system_log():
    # configd's own stderr is /dev/null, and a plain script action inherits it.
    code = _follow_update_code()
    assert "STDERR" not in code
    assert re.search(r"if \(\$stop_rc !== 0\) \{\s*ScriptLog::report\(LOG_", code)


def test_unchanged_marker_agrees_between_daemon_and_follow_update(lk):
    """The daemon marks an unchanged part of the gateway/prefix tail with NO_CHANGE
    and follow_update.php must read it (and an empty string) as unchanged: the two
    sides have no common source, and a mismatch would turn "-" into a bad gateway."""
    php = os.path.join(
        os.path.dirname(__file__), "..", "src", "opnsense", "scripts",
        "OPNsense", "CarpVipDhcp", "follow_update.php")
    with open(php, encoding="utf-8") as fh:
        code = re.sub(r"/\*.*?\*/|//[^\n]*", "", fh.read(), flags=re.DOTALL)
    assert lk.NO_CHANGE == "-"
    assert "$argv[$i] !== '' && $argv[$i] !== '-'" in code


def test_acquire_with_a_changed_network_keeps_the_confirm_renew(lk, monkeypatch, tmp_path):
    # The DORA path clears a pending renew first and only then checks the network, so a
    # lease whose network differs leaves the confirming early renew armed (swapping the
    # two lines would silently drop the confirmation).
    k = _keeper(lk, vhid=254, follow_enabled=True, vip_bits=24, wan_gateway="100.64.4.1")
    k._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    k._role._early_renew_armed = True
    monkeypatch.setattr(k, "_ensure_capture", lambda: None)
    monkeypatch.setattr(k, "_iface_link_up", lambda: True)
    monkeypatch.setattr(k, "_maybe_arp_nudge", lambda *a, **kw: None)

    def _acquire(*_a, **_kw):
        k._dhcp.binding.yiaddr, k._dhcp.binding.last_mask_bits = "100.64.4.7", 21
        k._dhcp.binding.lease_router = "100.64.4.1"
        k._dhcp.binding.ack_mask_bits, k._dhcp.binding.ack_router = 21, "100.64.4.1"
        return True
    monkeypatch.setattr(k._dhcp, "acquire", _acquire)
    k._acquire_step()
    assert k._role._early_renew_armed is True
    assert k._follow_policy._net_candidate == ("100.64.4.7", 21, "100.64.4.1")


def test_confirm_renew_makes_the_hold_loop_renew_at_once(lk, monkeypatch, tmp_path):
    # End to end through the keeper: a renew that shows a new mask arms the early renew,
    # the hold loop returns at once (no wait for T1), and the next lease confirms.
    k = _keeper(lk, vhid=254, follow_enabled=True, vip_bits=24, wan_gateway="100.64.4.1")
    k._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    k._role.last_known_master = True
    k._dhcp.binding.yiaddr, k._dhcp.binding.last_mask_bits = "100.64.4.7", 21
    k._dhcp.binding.lease_router = "100.64.4.1"
    k._dhcp.binding.ack_mask_bits, k._dhcp.binding.ack_router = 21, "100.64.4.1"

    calls = []
    k._follow_policy._dispatch_follow_update = lambda old, new, args: calls.append((old, new, list(args)))
    monkeypatch.setattr(k, "_maybe_arp_nudge", lambda *a, **kw: None)
    slept = []
    monkeypatch.setattr(k, "_wait_and_serve", lambda secs: slept.append(secs) or True)

    k._on_lease_extended(lk.Phase.RENEW, k._lease_facts())   # first sighting: renew asked
    assert not calls and k._bound_lease_pass()._wait_for_t1(3600) is True and not slept
    k._on_lease_extended(lk.Phase.RENEW, k._lease_facts())   # the early renew's answer
    assert calls == [("100.64.4.7", "100.64.4.7", ["-", "-", "21"])]


def test_a_temporary_ack_to_the_request_is_never_followed(lk, monkeypatch):
    # A real OFFER, then the modem ACKs the REQUEST with its own lease: without the rule
    # that different address goes to on_changed_address (the #132 follow).
    changed = []
    c = _answering_client(lk, monkeypatch,
                          [_reply(lk, lk.OFFER, "100.64.4.7", **_REAL)] + [_temp_ack(lk)] * 20,
                          min_lease_time=60, on_changed=lambda *a, **_kw: changed.append(a) or True)
    assert c.dora("100.64.4.7") is False
    assert not changed
    assert c.binding.yiaddr is None and c.binding.server_id is None   # neither the offerer nor the modem


@pytest.mark.parametrize("rebind", [False, True])
def test_a_temporary_ack_for_another_address_at_renewal_is_never_followed(lk, monkeypatch, rebind):
    changed = []
    c = _answering_client(lk, monkeypatch, [_temp_ack(lk)] * 5, min_lease_time=60,
                          on_changed=lambda *a: changed.append(a) or True)
    c.adopt(_reply(lk, lk.ACK, "100.64.4.7", **_REAL))
    assert c.renew(rebind=rebind) is False
    assert not changed
    assert c.binding.yiaddr == "100.64.4.7" and c.binding.lease_time == 1800
    assert c.binding.server_id == "100.64.4.1"


@pytest.mark.parametrize("minimum, observed", [(60, False), (0, True)])
def test_a_temporary_peer_ack_is_no_observation(lk, tmp_path, minimum, observed):
    # The peer's exchange on our shared chaddr: the modem's lease is not recorded for a
    # follow (0 = rule off: it is, as before).
    keeper = _follow_keeper(lk, tmp_path, min_lease_time=minimum)
    keeper._dhcp.xid = 0x11111111
    keeper._on_dhcp_reply(_dhcp_frame(lk, 0x22222222, [
        ("message-type", lk.ACK), ("server_id", "192.168.100.1"), ("lease_time", 30), "end"],
        yiaddr="192.168.100.10"))
    assert (keeper._follow_policy._observed_peer_ack is not None) is observed
    assert _woken(keeper) is observed


def test_changed_address_from_the_server_that_last_renewed_is_followed(lk, tmp_path):
    keeper = _follow_keeper(lk, tmp_path)
    dhcp = keeper._dhcp
    dhcp._send_expecting_reply = lambda *a, **k: None
    dhcp._ensure_capture = lambda: None   # no real capture: its failed start waits in real time
    assert _renewed_by(lk, dhcp, "100.64.4.2")            # the ISP moved the lease to .2
    _renewed_by(lk, dhcp, "100.64.4.2", yiaddr="100.64.4.8")
    assert keeper.fired == ["100.64.4.8"]


def test_a_wall_clock_step_forward_does_not_redrive_a_follow_early(lk, tmp_path, monkeypatch):
    # The watchdog re-drives a follow whose restart has not come FOLLOW_RETRY_DEADLINE after
    # it was fired; a clock step is no time passing.
    wall = _wall_clock(monkeypatch)
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    calls = []
    monkeypatch.setattr(lk.subprocess, "Popen", lambda cmd, *a, **k: calls.append(cmd))
    keeper._follow_policy._attempt.net_args = []
    keeper._follow_policy._attempt.old_ip = "100.64.4.7"
    keeper._follow_policy._attempt.new_ip = "100.64.4.60"

    keeper._follow_policy._dispatch_and_arm_retry("100.64.4.7", "100.64.4.60")
    fired = len(calls)

    wall.now += 3600
    keeper._follow_policy.redrive_stalled_follow()
    assert len(calls) == fired                            # not re-driven


def test_a_wall_clock_set_back_does_not_hold_the_follow_throttle(lk, tmp_path, monkeypatch):
    # The throttle's stamp is wall-clock time in a file, so it survives the restart a
    # follow causes. Set back by a day, the clock would throttle every follow for that
    # day; a stamp in the future reads as the interval having passed (one follow, which
    # stamps the file again).
    wall = _wall_clock(monkeypatch)
    keeper = _follow_keeper(lk, tmp_path)
    keeper._follow_policy._record_follow_time()
    wall.now -= 86400
    assert keeper._follow_policy._throttled("RENEW", "follow") is False


def _failing_follow_keeper(lk, tmp_path, monkeypatch, error):
    """A follow keeper whose configctl launch raises `error`."""
    keeper = _keeper(lk, follow_enabled=True)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"

    def fail(*_a, **_k):
        raise error
    monkeypatch.setattr(lk.subprocess, "Popen", fail)
    return keeper


@pytest.mark.parametrize("failure", [(TypeError("a bug"), True), (OSError("fork/exec failed"), False)])
def test_a_failed_follow_request_shows_a_traceback_only_for_a_bug(lk, tmp_path, monkeypatch, caplog, failure):
    error, traceback = failure
    keeper = _failing_follow_keeper(lk, tmp_path, monkeypatch, error)

    with caplog.at_level("ERROR", logger="lease-keeper"):
        assert keeper._follow_policy.on_changed_address(
            "100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is False   # still deferred

    (line,) = [r for r in caplog.records if "follow_update request failed" in r.getMessage()]
    assert bool(line.exc_info) is traceback


@pytest.mark.parametrize("failure", [(TypeError("a bug"), True), (OSError("fork/exec failed"), False)])
def test_a_failed_follow_retry_shows_a_traceback_only_for_a_bug(lk, tmp_path, monkeypatch, caplog, failure):
    error, traceback = failure
    keeper = _failing_follow_keeper(lk, tmp_path, monkeypatch, error)
    att = keeper._follow_policy._attempt
    att.old_ip, att.new_ip = "100.64.4.7", "100.64.4.60"
    att.last_dispatch_attempt_at = time.monotonic() - lk.FOLLOW_RETRY_DEADLINE - 1

    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._follow_policy.redrive_stalled_follow()

    (line,) = [r for r in caplog.records if "follow_update retry failed" in r.getMessage()]
    assert bool(line.exc_info) is traceback


def _failing_retry_clock(lk, keeper, monkeypatch, new_ip="100.64.4.60"):
    """A stalled follow whose retry launch keeps failing, on a hand-driven clock.
    Returns the clock and the list each launch attempt appends to."""
    clock = {"now": 5000.0}
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])
    att = keeper._follow_policy._attempt
    att.old_ip, att.new_ip = "100.64.4.7", new_ip
    att.last_dispatch_attempt_at = clock["now"] - lk.FOLLOW_RETRY_DEADLINE - 1

    launches = []

    def fail(*_a, **_k):
        launches.append(1)
        raise OSError("fork/exec failed")
    monkeypatch.setattr(lk.subprocess, "Popen", fail)
    return clock, launches


def test_a_retry_whose_launch_fails_waits_out_the_retry_deadline(lk, tmp_path, monkeypatch):
    # A failed launch is a retry like any other: the next one comes a retry
    # deadline later, not on the next maintenance tick.
    keeper = _failing_follow_keeper(lk, tmp_path, monkeypatch, OSError("fork/exec failed"))
    clock, launches = _failing_retry_clock(lk, keeper, monkeypatch)

    keeper._follow_policy.redrive_stalled_follow()
    clock["now"] += lk.FOLLOW_RETRY_DEADLINE - 1
    keeper._follow_policy.redrive_stalled_follow()
    assert len(launches) == 1

    clock["now"] += 2
    keeper._follow_policy.redrive_stalled_follow()
    assert len(launches) == 2


def test_a_network_update_whose_launch_fails_gives_up_after_its_redrives(lk, tmp_path, monkeypatch, caplog):
    # A network-only update (from == to) gives up after NET_REDRIVE_LIMIT re-drives,
    # each a retry deadline apart -- a failing launch must not spend them tick by tick.
    keeper = _failing_follow_keeper(lk, tmp_path, monkeypatch, OSError("fork/exec failed"))
    clock, launches = _failing_retry_clock(lk, keeper, monkeypatch, new_ip="100.64.4.7")

    with caplog.at_level("ERROR", logger="lease-keeper"):
        for _ in range(lk.NET_REDRIVE_LIMIT + 1):
            keeper._follow_policy.redrive_stalled_follow()
            clock["now"] += 30                       # one maintenance tick
        assert len(launches) == 1
        assert not [r for r in caplog.records if "giving up" in r.getMessage()]

        for redrive in range(2, lk.NET_REDRIVE_LIMIT + 1):
            clock["now"] += lk.FOLLOW_RETRY_DEADLINE
            keeper._follow_policy.redrive_stalled_follow()
            assert len(launches) == redrive
        assert not [r for r in caplog.records if "giving up" in r.getMessage()]

        clock["now"] += lk.FOLLOW_RETRY_DEADLINE
        keeper._follow_policy.redrive_stalled_follow()      # the re-drives are spent: give up

    assert len(launches) == lk.NET_REDRIVE_LIMIT
    assert [r for r in caplog.records if "giving up" in r.getMessage()]


def test_a_follow_that_keeps_failing_is_logged_once_per_window(lk, tmp_path, monkeypatch, caplog):
    # The failure line of a retry that keeps failing comes once per window with a
    # count of what it hid.
    keeper = _failing_follow_keeper(lk, tmp_path, monkeypatch, OSError("fork/exec failed"))
    clock, launches = _failing_retry_clock(lk, keeper, monkeypatch)

    with caplog.at_level("WARNING", logger="lease-keeper"):
        for _ in range(3):
            keeper._follow_policy.redrive_stalled_follow()   # three retries, a deadline apart
            clock["now"] += lk.FOLLOW_RETRY_DEADLINE + 1
        keeper._follow_policy.redrive_stalled_follow()       # just past the failure line's window

    assert len(launches) == 4
    failed = [r.getMessage() for r in caplog.records if "follow_update retry failed" in r.getMessage()]
    assert len(failed) == 2 and "(+2 more suppressed)" in failed[1]

    # One re-driving line per retry: they come a retry deadline apart, as their throttle does.
    assert len([r for r in caplog.records if "not applied within" in r.getMessage()]) == 4


def test_a_failed_request_does_not_hide_a_failed_retry(lk, tmp_path, monkeypatch, caplog):
    keeper = _failing_follow_keeper(lk, tmp_path, monkeypatch, OSError("fork/exec failed"))

    with caplog.at_level("ERROR", logger="lease-keeper"):
        keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True)
        att = keeper._follow_policy._attempt
        att.old_ip, att.new_ip = "100.64.4.7", "100.64.4.60"
        att.last_dispatch_attempt_at = time.monotonic() - lk.FOLLOW_RETRY_DEADLINE - 1
        keeper._follow_policy.redrive_stalled_follow()

    messages = [r.getMessage() for r in caplog.records]
    assert any("request failed" in m for m in messages) and any("retry failed" in m for m in messages)
