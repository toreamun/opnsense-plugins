"""The heartbeat line: its tokens, the MISMATCH alarm, the demote grace and the
'lease healthy' pulse."""
# pylint: disable=protected-access, missing-function-docstring
import itertools
import os
import pathlib
import time

import pytest
from keeper_helpers import _ack, _fake_clock, _keeper, _nudge_keeper, _rebind_window_keeper, _RecordingVmac, _wall_clock
from leasekeeper.heartbeat import write_heartbeat


def test_a_heartbeat_is_never_seen_half_written(tmp_path, monkeypatch):
    # The banner and the Status page can read it at any moment, so the old line must stand until the new one is whole.
    path = tmp_path / "keeper.hb"
    path.write_text("the old line")
    seen = []

    def replace(source, target, _replace=os.replace):
        seen.append((path.read_text(), pathlib.Path(source).read_text(encoding="utf-8")))
        _replace(source, target)
    monkeypatch.setattr(os, "replace", replace)
    write_heartbeat(str(path), "the new line")

    assert seen == [("the old line", path.read_text())]
    assert "the new line" in path.read_text() and list(tmp_path.iterdir()) == [path]


def test_enforce_mismatch_refused(lk, caplog):
    keeper = _keeper(lk, follow_enabled=False)
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    released = []
    keeper._dhcp.release = lambda *a: released.append(a)

    with caplog.at_level("ERROR", logger="lease-keeper"):
        assert keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True) is False
    assert released == [("100.64.4.60", "100.64.4.1")]  # the refused grant is released...
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"   # ...and the lease held meanwhile is kept

    # Not only a reservation problem: a server keyed on option 61 also offers another
    # address while it holds the target for a different client identity.
    msg = " ".join(r.getMessage() for r in caplog.records)
    assert "IP mismatch" in msg and "another client identity" in msg


def _mismatched_keeper(lk, tmp_path, master=True):
    """An enforce keeper whose DORA was just handed another address (refused)."""
    hb = tmp_path / "hb"
    keeper = _keeper(lk, follow_enabled=False, heartbeat_path=str(hb))
    keeper._role.last_known_master = master
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.release = lambda *a: None
    keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "DORA", True)
    return keeper, hb


@pytest.mark.parametrize("master", [True, None])
def test_a_refused_address_stays_in_the_heartbeat_until_an_ack_replaces_it(lk, tmp_path, master):
    # The status page and the banner read MISMATCH from the heartbeat file. Every
    # later heartbeat (the next acquire step, the tick) must keep it there, not only the
    # one written at the refusal, on a master and while the role is not yet known.
    keeper, hb = _mismatched_keeper(lk, tmp_path, master)
    for _ in range(3):
        keeper._publish_heartbeat()
        assert hb.read_text().split()[1:] == ["MISMATCH", "got=100.64.4.60", "want=100.64.4.7"]


def test_a_mismatch_ends_when_the_node_is_a_confirmed_backup(lk, tmp_path):
    # An enforce backup sends no DHCP and does not act on the peer's ACKs, so it could
    # never replace the mark: kept, it would leave the node ineligible until the keeper
    # restarts, and a later real loss on the master would find no eligible peer. The
    # demotion the mismatch asked for has happened; the master's keeper reports the rest.
    keeper, hb = _mismatched_keeper(lk, tmp_path)
    keeper._role.last_known_master = False
    keeper._publish_heartbeat()
    assert "MISMATCH" not in hb.read_text()

    keeper._role.last_known_master = True           # promoted again: not marked until refused again
    keeper._publish_heartbeat()
    assert "MISMATCH" not in hb.read_text()


def test_an_ack_for_the_requested_address_clears_the_mismatch(lk, tmp_path):
    keeper, hb = _mismatched_keeper(lk, tmp_path)
    keeper._dhcp.adopt(_ack(lk, "100.64.4.7"))      # the reservation is right again
    keeper._publish_heartbeat()
    assert "MISMATCH" not in hb.read_text()
    assert "bound=100.64.4.7" in hb.read_text()


def test_a_renewal_handed_another_address_keeps_the_mismatch_while_the_lease_is_held(lk, tmp_path):
    # A RENEW answered with another address keeps the held lease (no release): holding
    # the requested address is no proof the server is right again; only a later ACK is.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, follow_enabled=False, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._dhcp.adopt(_ack(lk, "100.64.4.7"))
    keeper._follow_policy.on_changed_address("100.64.4.60", _ack(lk, "100.64.4.60"), "RENEW", False)
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"
    keeper._publish_heartbeat()
    assert "MISMATCH" in hb.read_text()


def test_hb_nudge_tokens_present(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, heartbeat_path=str(hb))
    keeper._dhcp.binding.last_router = "100.64.4.1"
    keeper._nudge.last_nudge_at = 1783350000.0
    keeper._nudge.last_reply_at = 1783350050.0

    keeper._publish_heartbeat()
    content = hb.read_text()
    assert " nudge=1783350000" in content
    assert " arpok=1783350050" in content
    assert " gw=100.64.4.1" in content


def test_hb_nudge_zeros_when_never_and_no_target(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, heartbeat_path=str(hb))
    keeper._dhcp.binding.server_id = None   # enabled, but no target and nothing sent yet
    keeper._publish_heartbeat()
    content = hb.read_text()
    assert " nudge=0" in content
    assert " arpok=0" in content
    assert "gw=" not in content


def test_hb_no_nudge_tokens_when_off(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, arp_nudge_interval=0, heartbeat_path=str(hb))
    keeper._publish_heartbeat()
    content = hb.read_text()
    assert "nudge=" not in content
    assert "arpok=" not in content


def test_hb_pcperr_token_only_when_the_vlan_priority_failed(lk, tmp_path):
    # The system status banner shows the cause (pcperr) before the lease symptom.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, heartbeat_path=str(hb))
    keeper._publish_heartbeat()
    assert "pcperr=" not in hb.read_text()

    keeper._capture.vlan_pcp_error = "EINVAL"
    keeper._publish_heartbeat()
    assert " pcperr=EINVAL" in hb.read_text()


def test_hb_master_token_reflects_carp_role(lk, tmp_path):
    # The status banner judges a stale arpok only on the master (master=1), so the
    # heartbeat must carry the current CARP role.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, vhid=199, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._publish_heartbeat()
    assert " master=1" in hb.read_text()

    keeper._role.last_known_master = False
    keeper._publish_heartbeat()
    assert " master=0" in hb.read_text()


def _hb_fields(hb):
    """The heartbeat's key=value tokens as a dict."""
    return dict(tok.split("=", 1) for tok in hb.read_text().split()[1:] if "=" in tok)


@pytest.mark.parametrize("last_known_master, bound", [(False, "-"), (True, "100.64.4.7"), (None, "100.64.4.7")])
def test_hb_bound_only_off_a_backup(lk, tmp_path, last_known_master, bound):
    # A backup keeps a binding from a spell as master as its takeover hint, but holds
    # no lease (no renew, no learning the master's renewals), so it reports bound=-
    # and the status page shows standby. A master, or a role not known yet, reports it.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, heartbeat_path=str(hb))
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._role.last_known_master = last_known_master
    keeper._publish_heartbeat()
    assert _hb_fields(hb)["bound"] == bound
    assert keeper._dhcp.binding.yiaddr == "100.64.4.7"       # the hint itself is kept


def test_a_lease_that_has_run_out_is_not_reported_as_held(lk, tmp_path, monkeypatch):
    # The main loop writes the heartbeat after an error too. One that comes back in every
    # pass keeps the renewal from running, so the lease runs out with its address still here.
    clock = _fake_clock(monkeypatch)
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.binding.lease_time = 600
    keeper._dhcp.binding.acquired_at = clock["now"]

    clock["now"] += 599
    keeper._publish_heartbeat()
    assert _hb_fields(hb)["bound"] == "100.64.4.7"
    clock["now"] += 1
    keeper._publish_heartbeat()
    assert _hb_fields(hb)["bound"] == "-"
    clock["now"] += lk.DEMOTE_GRACE + 1         # and the status page warns of a master without a lease
    keeper._publish_heartbeat()
    assert _hb_fields(hb)["demote_now"] == "1"


def test_hb_published_on_every_role_change(lk, monkeypatch, tmp_path):
    # The field case through the role tick: a demotion and a promotion each publish
    # the heartbeat at once (no waiting for the next refresh or renew), and the kept
    # binding is reported again as soon as the node is master.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, heartbeat_path=str(hb))
    monkeypatch.setattr(keeper, "_reconcile_routes", lambda *a, **kw: None)
    monkeypatch.setattr(keeper, "_maybe_arp_nudge", lambda *a, **kw: None)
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
    keeper = _nudge_keeper(lk, vhid=199, heartbeat_path=str(hb))
    assert keeper._role.last_known_master is None
    keeper._publish_heartbeat()
    assert "master=" not in hb.read_text()


def test_hb_master_token_true_without_vhid(lk, tmp_path):
    # A no-vhid keeper is the sole (non-CARP) master and still nudges, so its arpok
    # is a real signal the banner must judge: the role is seeded True and emitted.
    hb = tmp_path / "hb"
    keeper = _nudge_keeper(lk, heartbeat_path=str(hb))  # _keeper builds with no vhid
    assert keeper._role.last_known_master is True
    keeper._publish_heartbeat()
    assert " master=1" in hb.read_text()


def test_hb_demote_now_only_for_lease_less_master_past_grace(lk, tmp_path):
    # demote_now makes the banner warn at once: set only for a master that
    # has stayed lease-less past DEMOTE_GRACE, never for a backup or a bound master,
    # and a just-promoted master is spared during its acquire grace.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, heartbeat_path=str(hb))

    # A passive backup that holds no lease is never demote-worthy.
    keeper._role.last_known_master = False
    keeper._dhcp.binding.yiaddr = None
    keeper._publish_heartbeat()
    assert " demote_now=0" in hb.read_text()
    assert keeper._role._unbound_master_since is None

    # A just-promoted, still-acquiring master: lease-less but inside the grace.
    keeper._role.last_known_master = True
    keeper._publish_heartbeat()
    assert " demote_now=0" in hb.read_text()
    assert keeper._role._unbound_master_since is not None

    # Still a lease-less master, now past the grace -> demote-worthy.
    keeper._role._unbound_master_since -= lk.DEMOTE_GRACE + 5
    keeper._publish_heartbeat()
    assert " demote_now=1" in hb.read_text()

    # It finally binds -> the episode clears and it is no longer demote-worthy.
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._publish_heartbeat()
    assert " demote_now=0" in hb.read_text()
    assert keeper._role._unbound_master_since is None


def test_hb_demote_now_resets_when_master_lost_within_grace(lk, tmp_path):
    # A promote->demote flap must reset the clock: a node demoted back to backup is
    # not demote-worthy even though its unbound-master episode was already past grace.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._publish_heartbeat()

    keeper._role._unbound_master_since -= lk.DEMOTE_GRACE + 5   # would demote as master...
    keeper._role.last_known_master = False                     # ...but it lost master first
    keeper._publish_heartbeat()
    assert " demote_now=0" in hb.read_text()
    assert keeper._role._unbound_master_since is None


def test_hb_demote_now_zero_for_unknown_role(lk, tmp_path):
    # Before the first CARP probe the role is unknown (None); a lease-less node with
    # an unknown role must never be judged demote-worthy (fail-safe direction).
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, heartbeat_path=str(hb))
    assert keeper._role.last_known_master is None
    keeper._dhcp.binding.yiaddr = None
    keeper._publish_heartbeat()
    assert " demote_now=0" in hb.read_text()
    assert keeper._role._unbound_master_since is None


def test_should_demote_grace_boundary_is_exclusive(lk):
    # The grace is exclusive (> DEMOTE_GRACE): exactly at the grace is still not
    # demote-worthy, one instant past it is. Drives _update_demote_due directly so the clock
    # is controlled rather than racing real time across two _publish_heartbeat calls.
    keeper = _keeper(lk, vhid=199)
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = None
    t0 = 1000.0
    assert keeper._update_demote_due(t0) is False                      # episode opens, within grace
    assert keeper._update_demote_due(t0 + lk.DEMOTE_GRACE) is False    # exactly at the grace: excluded
    assert keeper._update_demote_due(t0 + lk.DEMOTE_GRACE + 0.001) is True  # just past: demote-worthy


def test_maintain_step_demotion_publishes_backup_role_not_stale_demote_now(lk, tmp_path, monkeypatch):
    # A lease-less master demoted to backup, first observed at _maintain_step's role
    # gate, must publish master=0/demote_now=0 in that step's heartbeat, not a stale
    # master=1/demote_now=1 carried over from the pre-demotion role (which would read as
    # a backup that should hold the lease). The gate commits the role first.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._role._unbound_master_since = time.monotonic() - (lk.DEMOTE_GRACE + 5)   # was demote-worthy as master
    monkeypatch.setattr(keeper, "_probe_carp_master", lambda: False)     # CARP just demoted us
    monkeypatch.setattr(keeper, "_wait_and_serve", lambda *a, **kw: True)

    keeper._maintain_step()
    content = hb.read_text()
    assert " master=0" in content
    assert " demote_now=0" in content
    assert keeper._role.last_known_master is False
    assert keeper._role._unbound_master_since is None


def test_rebind_loop_runs_the_follow_watchdog_but_no_healthy_pulse(lk, monkeypatch):
    # The same shared tick re-drives a stalled follow during REBIND, but does not log
    # "lease healthy": a lease that nobody renews is not healthy.
    k, _clock, _sends, _rebinds = _rebind_window_keeper(lk, monkeypatch, window=40)
    watchdog, pulses = [], []
    monkeypatch.setattr(k._follow_policy, "redrive_stalled_follow", lambda: watchdog.append(1))
    monkeypatch.setattr(k, "_maybe_log_pulse", lambda: pulses.append(1))
    k._maintain_step()
    assert watchdog                                         # ran inside the REBIND loop
    assert not pulses


def test_lease_healthy_pulse_is_throttled(lk, monkeypatch, caplog):
    k = _keeper(lk)
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._dhcp.binding.lease_time = 300
    now = {"t": 5000.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])

    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maybe_log_pulse()                          # first -> emits
        k._maybe_log_pulse()                          # within the hour -> suppressed
        now["t"] += lk.LEASE_PULSE_INTERVAL + 1
        k._maybe_log_pulse()                          # past the interval -> emits again
    assert len([r for r in caplog.records if "lease healthy" in r.getMessage()]) == 2


def test_lease_healthy_pulse_silent_when_unbound(lk, monkeypatch, caplog):
    k = _keeper(lk)
    k._dhcp.binding.yiaddr = None
    monkeypatch.setattr(lk.time, "monotonic", lambda: 5000.0)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maybe_log_pulse()
    assert not [r for r in caplog.records if "lease healthy" in r.getMessage()]


@pytest.mark.parametrize("last_known_master, logged", [(False, False), (True, True), (None, True)])
def test_lease_healthy_pulse_silent_on_a_backup(lk, monkeypatch, caplog, last_known_master, logged):
    # A backup's binding is only the takeover hint, so it logs no "lease healthy".
    k = _keeper(lk, vhid=254)
    k._dhcp.binding.yiaddr = "100.64.4.7"
    k._role.last_known_master = last_known_master
    monkeypatch.setattr(lk.time, "monotonic", lambda: 5000.0)
    with caplog.at_level("INFO", logger="lease-keeper"):
        k._maybe_log_pulse()
    assert bool([r for r in caplog.records if "lease healthy" in r.getMessage()]) is logged


def test_heartbeat_carries_the_vmac_token_only_while_the_option_is_on(lk, tmp_path):
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=254, heartbeat_path=str(hb))
    keeper._publish_heartbeat()
    assert "vmac=" not in hb.read_text()

    keeper._vmac_egress = _RecordingVmac()
    keeper._publish_heartbeat()
    assert hb.read_text().rstrip().endswith(" vmac=built")


def test_heartbeat_line_renders_the_vmac_token(lk):
    base = {"written_at": 1, "bound_ip": "100.64.4.7", "lease": 60, "t1": 30, "t2": 52, "src": "server",
            "master": True, "demote_now": False, "nudge": None, "vlan_pcp_error": None, "has_config_error": False}
    assert lk.heartbeat_line(lk.Heartbeat(**base)).rstrip().endswith("demote_now=0")
    line = lk.heartbeat_line(lk.Heartbeat(**base, vmac="refused:hooks-taken"))
    assert line.rstrip().endswith(" vmac=refused:hooks-taken")


# ---- a step of the wall clock (NTP, an RTC set at boot) moves no internal deadline ----


def test_a_wall_clock_step_forward_does_not_end_the_demote_grace(lk, tmp_path, monkeypatch):
    # A master that has just lost its lease (or was just promoted) is inside the acquire
    # grace. The wall clock stepping forward (NTP after boot) must not end that grace: the
    # banner would warn in the middle of a normal acquire.
    wall = _wall_clock(monkeypatch)
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._publish_heartbeat()

    wall.now += 3600
    keeper._publish_heartbeat()
    assert " demote_now=0" in hb.read_text()


def test_a_wall_clock_step_back_does_not_extend_the_demote_grace(lk, tmp_path, monkeypatch):
    wall = _wall_clock(monkeypatch)
    hb = tmp_path / "hb"
    keeper = _keeper(lk, vhid=199, heartbeat_path=str(hb))
    keeper._role.last_known_master = True
    keeper._dhcp.binding.yiaddr = None
    keeper._publish_heartbeat()

    keeper._role._unbound_master_since -= lk.DEMOTE_GRACE + 5   # the grace has passed...
    wall.now -= 3600                                      # ...and the clock was set back
    keeper._publish_heartbeat()
    assert " demote_now=1" in hb.read_text()


# ---- how old the heartbeat gets: one of 600 s counts as a hung keeper ----

def _hour_long_keeper(lk, monkeypatch, tmp_path, *, master=True, bound=True):
    """A keeper on a fake clock whose waits only move the clock, with a stop after one
    hour. k.beats has the time and the text of every heartbeat."""
    hb = tmp_path / "hb"
    k = _nudge_keeper(lk, arp_nudge_interval=0, vhid=254, default_route_mode="off", heartbeat_path=str(hb))
    clock = _fake_clock(monkeypatch)
    end = clock["now"] + 3600
    k._probe_carp_master = lambda: master
    k._iface_link_up = lambda: True
    k._ensure_capture = lambda: None
    k._dhcp.binding.lease_time, k._dhcp.binding.acquired_at = 86400, time.monotonic()

    if not bound:
        k._dhcp.binding.yiaddr = None

    k.beats = []
    publish = k._publish_heartbeat

    def recorded():
        publish()
        text = hb.read_text()

        if text.startswith(f"{int(clock['now'])} "):    # else the file was not rewritten
            k.beats.append((clock["now"], text))
    k._publish_heartbeat = recorded

    def wait(secs, **_kw):
        clock["now"] += secs

        if clock["now"] >= end:
            k._signals.request_stop()
        return not k._signals.stopping
    k._wait_and_serve = wait

    def unanswered_acquire(_ip):
        clock["now"] += 60
        return False
    k._dhcp.acquire = unanswered_acquire
    k.clock, k.start, k.end = clock, clock["now"], end
    return k


def _longest_gap(k):
    times = [k.start] + [t for t, _text in k.beats] + [k.end]
    return max(later - earlier for earlier, later in itertools.pairwise(times))


@pytest.mark.parametrize("state, limit", [("bound", 60), ("backup", 60), ("config error", 60), ("unbound", 120)])
def test_the_heartbeat_stays_fresh_for_as_long_as_a_state_lasts(lk, monkeypatch, tmp_path, state, limit):
    k = _hour_long_keeper(lk, monkeypatch, tmp_path, master=state != "backup", bound=state in ("bound", "backup"))
    if state == "config error":
        k._config_error = "bad option"
    while not k._signals.stopping:
        k._maintain_step()
    assert _longest_gap(k) <= limit


def test_a_master_that_cannot_get_a_lease_asks_for_demotion_at_the_end_of_its_grace(lk, monkeypatch, tmp_path):
    k = _hour_long_keeper(lk, monkeypatch, tmp_path, bound=False)
    while not k._signals.stopping:
        k._maintain_step()
    asked = [t - k.start for t, text in k.beats if " demote_now=1" in text]
    assert asked and asked[0] <= lk.DEMOTE_GRACE + 120


def test_a_new_or_renewed_lease_is_in_the_heartbeat_at_once(lk, monkeypatch, tmp_path):
    k = _hour_long_keeper(lk, monkeypatch, tmp_path, bound=False)

    def answered_acquire(_ip):
        k._dhcp.binding.yiaddr = "100.64.4.7"
        return True
    k._dhcp.acquire = answered_acquire
    k._acquire_step()
    assert " bound=100.64.4.7 " in k.beats[-1][1]

    prior = k._lease_facts()
    k._dhcp.binding.lease_time = 7200
    k._on_lease_extended(lk.Phase.RENEW, prior)
    assert " lease=7200 " in k.beats[-1][1]


def test_a_heartbeat_that_cannot_be_written_is_logged_and_does_not_stop_the_keeper(lk, tmp_path, caplog):
    keeper = _keeper(lk, heartbeat_path=str(tmp_path))         # a directory: an OSError other than "not found"
    with caplog.at_level("WARNING", logger="lease-keeper"):
        keeper._publish_heartbeat()
    assert "heartbeat write failed" in caplog.text


def test_the_heartbeat_starts_with_whole_seconds(lk, tmp_path, monkeypatch):
    # status.py and the banner read it as an integer.
    hb = tmp_path / "hb"
    keeper = _keeper(lk, heartbeat_path=str(hb))
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000.75)
    keeper._publish_heartbeat()
    assert hb.read_text().split()[0] == "1800000000"
