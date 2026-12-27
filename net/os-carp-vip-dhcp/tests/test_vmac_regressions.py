"""Regression tests for leasekeeper/host/vmac.py from the reviews of the source-MAC rewrite
(PR #135: Copilot's three rounds and our own adversarial review, and the findings of
2026-11-05). The tests by design topic are in test_vmac.py."""
# pylint: disable=protected-access, missing-function-docstring
import logging
import os
import re

import pytest
from fakes import FakeNgctl, NgKnobs
from leasekeeper.host import vmac as vm
from vmac_helpers import NODE, VHID, VMAC, WANTED, _built, _egress, _fake_clock, _use_fake_ngctl, _warnings


pytestmark = pytest.mark.usefixtures("alone_on_the_interface")   # no other CARP group unless a test says so


# ---- review findings (2026-11-05) ----

def test_a_bad_vhid_never_raises_even_when_off(ng):
    for vhid in ("soon", "-1", "0x95", "999"):
        e = _egress(enabled=False, vhid=vhid)
        e.teardown_unless_master(lambda: True, remove_leftover=True)  # main()'s startup call
        assert e.status() is None
    assert not ng.mutations()


def test_a_shared_interface_is_refused_and_its_node_left_alone_when_off(ng):
    ng.add_patch(NODE, "vtnet0", config=WANTED)             # another keeper's live rewrite
    off = vm.VmacEgress("vtnet0", VMAC, VHID, enabled=False, shared_iface=True)
    off.teardown_unless_master(lambda: True, remove_leftover=True)
    assert _built(ng) and not ng.calls                       # not even a kldstat

    on = vm.VmacEgress("vtnet0", VMAC, VHID, enabled=True, shared_iface=True)
    on.reconcile(True)
    assert on.status() == "refused:shared-iface"


def test_the_off_sweep_runs_no_ngctl_without_ng_patch(lk, monkeypatch):
    fake = FakeNgctl(knobs=NgKnobs(patch_unloaded=True))
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    _egress(enabled=False).teardown_unless_master(lambda: True, remove_leftover=True)
    assert [c[0] for c in fake.calls] == ["/sbin/kldstat"]   # ngctl could load ng_socket


def test_a_transient_ngctl_error_never_rebuilds_a_working_graph(ng, caplog):
    e = _egress()
    e.reconcile(True)
    ng.knobs.show = "fails"

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(True)
    assert len(ng.builds()) == 1 and not [c for c in ng.calls if c[1:2] == ["shutdown"]]
    assert e.status() == "unavailable:ngctl" and len(_warnings(caplog)) == 1

    ng.knobs.show = ""
    e.reconcile(True)
    assert _built(ng) and e.status() == "built" and len(ng.builds()) == 1


def test_a_failed_build_logs_one_error_and_nothing_else(lk, monkeypatch, caplog):
    fake = FakeNgctl(knobs=NgKnobs(script=f"fail:{2}"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(None)                                    # an UNKNOWN blip in between
        e.reconcile(True)
    assert [r.levelno for r in _warnings(caplog)] == [logging.ERROR]
    assert "send msg: File exists" in caplog.text            # ngctl's own text is in the line


def test_dhclient_running_survives_a_huge_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(vm, "_DHCLIENT_PIDFILE", str(tmp_path / "dhclient.{}.pid"))
    (tmp_path / "dhclient.vtnet0.pid").write_text("99999999999999999999999\n")
    assert vm._dhclient_running("vtnet0") is False


# ---- PR #135 review (Copilot) ----

def _unnamed_on_upper(ng):
    ng.nodes["<unnamed>"] = ng.nodes["vtnet0"].__class__("patch")
    ng.link("<unnamed>", "in", "vtnet0", "upper")


@pytest.mark.parametrize("enabled, role", [(False, None), (True, False), (True, None)],
                         ids=["off-sweep", "on-not-master", "on-unknown"])
def test_the_process_boundary_removes_an_unnamed_leftover(ng, enabled, role):
    # A keeper killed between mkpeer and name: `show vmac_<e>:` reads absent, but the
    # unnamed node on upper returns every frame. The boundary must still remove it.
    _unnamed_on_upper(ng)
    _egress(enabled=enabled).teardown_unless_master(lambda: role, remove_leftover=True)
    assert "<unnamed>" not in ng.nodes and ng.nodes["vtnet0"].hooks == {}


def test_the_unknown_role_strikes_remove_an_unnamed_leftover(ng):
    _unnamed_on_upper(ng)
    e = _egress()
    for _ in range(3):
        e.reconcile(None)
    assert "<unnamed>" not in ng.nodes and ng.nodes["vtnet0"].hooks == {}


def test_a_failed_teardown_on_a_master_refusal_is_not_native(lk, monkeypatch):
    fake = FakeNgctl(knobs=NgKnobs(shutdown_lies=True))
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: True)   # refused on a master
    fake.add_patch(NODE, "vtnet0", config=WANTED)
    e = _egress()

    e.reconcile(True)
    assert e.status() == "failed:teardown"


@pytest.mark.parametrize("hangs_after", [1, 2, 3])
def test_a_build_that_does_not_finish_is_scrubbed_at_once(lk, monkeypatch, caplog, hangs_after):
    clock = _fake_clock(lk, monkeypatch)
    fake = FakeNgctl(knobs=NgKnobs(script=f"hang:{hangs_after}"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    with caplog.at_level(logging.ERROR, logger="lease-keeper"):
        e.reconcile(True)
    assert set(fake.nodes) == {"vtnet0"} and fake.nodes["vtnet0"].hooks == {}
    assert e.status() == "failed:build" and "ngctl did not finish" in caplog.text

    e.reconcile(True)                                       # not every tick...
    assert not _built(fake)
    clock[0] += vm.BUILD_RETRY_INTERVAL + 1
    e.reconcile(True)                                       # ...but after the retry interval
    assert _built(fake) and e.status() == "built"


# ---- PR #135 review (Copilot, second round) ----

@pytest.mark.parametrize("chaddr, kldload_fails, state", [
    ("02:11:22:33:44:55", False, "refused:mac-override"),   # a static refusal
    (VMAC, True, "failed:kldload")])                          # modules do not load
def test_a_refusal_does_not_skip_an_unnamed_leftover(lk, monkeypatch, chaddr, kldload_fails, state):
    fake = FakeNgctl(knobs=NgKnobs(kldload_fails=kldload_fails))
    _use_fake_ngctl(lk, monkeypatch, fake)
    _unnamed_on_upper(fake)
    e = _egress(chaddr=chaddr)

    e.reconcile(True)
    assert "<unnamed>" not in fake.nodes and fake.nodes["vtnet0"].hooks == {}
    assert e.status() == state


@pytest.mark.parametrize("path", ["reconcile", "startup-sweep", "strikes"])
def test_a_foreign_node_under_our_name_survives_a_leftover_cleanup(ng, path):
    _unnamed_on_upper(ng)
    ng.nodes[NODE] = ng.nodes["vtnet0"].__class__("tee")       # another type under our name
    e = _egress(enabled=path != "startup-sweep")
    if path == "reconcile":
        e.reconcile(False)
    elif path == "startup-sweep":
        e.teardown_unless_master(lambda: True, remove_leftover=True)
    else:
        for _ in range(3):
            e.reconcile(None)

    assert "<unnamed>" not in ng.nodes and ng.nodes["vtnet0"].hooks == {}
    assert ng.nodes[NODE].type == "tee"                        # never shut down by name
    assert not [c for c in ng.calls if c[1:3] == ["shutdown", f"{NODE}:"]]


def test_unreadable_hooks_are_not_a_confirmed_removal(lk, monkeypatch):
    # The leftover is seen on the first read; every later read of the hooks fails. The
    # teardown cannot confirm, so the token must not say native.
    fake = FakeNgctl(knobs=NgKnobs(ether_reads=1))
    _use_fake_ngctl(lk, monkeypatch, fake)
    _unnamed_on_upper(fake)
    e = _egress()

    e.reconcile(False)
    assert "<unnamed>" in fake.nodes                           # not reachable without a read
    assert e.status() == "failed:teardown"


def test_a_teardown_needs_readable_hooks_to_succeed(lk, monkeypatch):
    fake = FakeNgctl(knobs=NgKnobs(ether_reads=0))
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    fake.add_patch(NODE, "vtnet0", config=WANTED)
    assert _egress()._teardown("test") is False                # node gone, hooks unreadable


# ---- own adversarial review on #135 ----

def test_a_failing_build_is_retried_once_per_interval_not_every_tick(lk, monkeypatch):
    # Each attempt puts a node on upper for a moment (frames return to the stack).
    clock = _fake_clock(lk, monkeypatch)
    fake = FakeNgctl(knobs=NgKnobs(script="fail:2"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    for _ in range(5):
        e.reconcile(True)
    assert len(fake.builds()) == 1 and e.status() == "failed:build"

    clock[0] += vm.BUILD_RETRY_INTERVAL + 1
    e.reconcile(True)
    e.reconcile(True)
    assert len(fake.builds()) == 2
    assert set(fake.nodes) == {"vtnet0"} and fake.nodes["vtnet0"].hooks == {}


def test_a_teardown_with_nothing_there_logs_nothing(ng, caplog):
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        assert _egress()._teardown("nothing there") is True
    assert "removed" not in caplog.text and not ng.mutations()


def test_unparseable_output_for_our_name_is_unreadable_not_absent(ng):
    # exit 0 with no header for our name: not "no node". A backup still reaches the wired
    # node by its hooks, and the token says unavailable, never native.
    e = _egress()
    e.reconcile(True)
    ng.knobs.show = "garbled"
    e.reconcile(False)
    ng.knobs.show = ""
    assert NODE not in ng.nodes and ng.nodes["vtnet0"].hooks == {}
    assert e.status() == "unavailable:ngctl"


def test_unparseable_output_for_the_hooks_is_unreadable_not_clean(ng):
    # An unnamed leftover on upper, and the hooks read exit 0 with no header: neither
    # "no ether node" nor clean hooks, so the backup must not report native.
    _unnamed_on_upper(ng)
    ng.knobs.show = "garbled-ether"
    e = _egress()
    e.reconcile(False)
    assert e.status() == "unavailable:ngctl"


@pytest.mark.parametrize("path", ["backup-tick", "keeper-stop", "strikes"])
def test_a_wired_node_whose_name_cannot_be_read_is_reached_by_its_hooks(ng, path):
    _egress().reconcile(True)
    ng.knobs.show = "fails"                                # show of our name fails, hooks read fine
    e = _egress()
    if path == "backup-tick":
        e.reconcile(False)
    elif path == "keeper-stop":
        e.teardown_unless_master(lambda: False)
    else:
        for _ in range(3):
            e.reconcile(None)

    ng.knobs.show = ""
    assert NODE not in ng.nodes and ng.nodes["vtnet0"].hooks == {}


def test_a_half_built_graph_that_cannot_be_removed_is_failed_teardown(lk, monkeypatch):
    fake = FakeNgctl(knobs=NgKnobs(shutdown_lies=True))
    _use_fake_ngctl(lk, monkeypatch, fake)
    fake.add_patch(NODE, "vtnet0", hooks=("in",), config=WANTED)
    e = _egress()

    e.reconcile(True)
    assert e.status() == "failed:teardown" and not fake.builds()


# ---- PR #135 review (Copilot, third round) ----

def test_an_unknown_blip_does_not_open_the_build_cooldown(lk, monkeypatch):
    clock = _fake_clock(lk, monkeypatch)
    fake = FakeNgctl(knobs=NgKnobs(script="fail:2"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    e.reconcile(True)                                       # build fails
    e.reconcile(None)                                       # a probe glitch: state unknown
    e.reconcile(True)
    assert len(fake.builds()) == 1                          # still cooling down

    clock[0] += vm.BUILD_RETRY_INTERVAL + 1
    e.reconcile(True)
    assert len(fake.builds()) == 2


def test_a_refused_config_never_keeps_a_graph_at_a_boundary(ng):
    # No vhid: probe_carp_master() reads True for "nothing to gate on", but a keeper the option
    # cannot serve must not keep a predecessor's graph as if it were a confirmed master.
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    _egress(vhid=None).teardown_unless_master(lambda: True)
    assert NODE not in ng.nodes and ng.nodes["vtnet0"].hooks == {}


@pytest.mark.parametrize("between", [None, False], ids=["unknown", "backup"])
def test_the_token_keeps_the_pending_failure_during_the_cooldown(lk, monkeypatch, between):
    clock = _fake_clock(lk, monkeypatch)
    fake = FakeNgctl(knobs=NgKnobs(script="fail:2"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    e.reconcile(True)
    e.reconcile(between)
    e.reconcile(True)
    assert e.status() == "failed:build" and len(fake.builds()) == 1

    clock[0] += vm.BUILD_RETRY_INTERVAL + 1
    fake.knobs.script = ""
    e.reconcile(True)
    assert _built(fake) and e.status() == "built"


def test_a_dhcp_wan_does_not_keep_a_graph_at_a_boundary(ng, monkeypatch):
    # The keeper may not reach its main loop soon (the capture keeps failing to start),
    # so the refusal on a DHCP-leased WAN address applies at the process boundary too.
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: True)
    _egress().teardown_unless_master(lambda: True)
    assert NODE not in ng.nodes and ng.nodes["vtnet0"].hooks == {}


def test_a_hook_patch_node_is_shut_down_by_its_id_never_by_hook_path(ng):
    # A hook path (vtnet0:upper) addresses whatever holds the hook at that moment; the
    # ID addresses exactly the node the read saw.
    ng.nodes["<unnamed>"] = ng.nodes["vtnet0"].__class__("patch")
    ng.link("<unnamed>", "in", "vtnet0", "upper")
    _egress().reconcile(False)
    shutdowns = [c[2] for c in ng.calls if c[1:2] == ["shutdown"]]
    assert shutdowns and all(t.startswith("[") and t.endswith("]:") for t in shutdowns)
    assert "<unnamed>" not in ng.nodes


def test_every_state_has_its_status_page_text_and_banner_category():
    # Every reason the keeper can report (VmacState) has a text in the Status page's
    # vmacReasons, and the system status banner's pattern covers every category; a
    # healthy state (built, native, unknown) has neither. A new state added only here
    # would otherwise show as its raw token, or never raise the banner on a master.
    app = os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "mvc", "app")
    with open(os.path.join(app, "views", "OPNsense", "CarpVipDhcp", "status.volt"), encoding="utf-8") as f:
        volt = f.read()
    with open(os.path.join(app, "library", "OPNsense", "System", "Status", "CarpVipDhcpStatus.php"),
              encoding="utf-8") as f:
        php = f.read()
    table = volt.split("const vmacReasons = {", 1)[1].split("};", 1)[0]
    reasons = set(re.findall(r"'([a-z-]+)':", table))
    banner = re.search(r"vmac=\(unknown\\b\|\(\?:([a-z|]+)\):", php)
    assert banner is not None
    categories = set(banner.group(1).split("|"))

    healthy = {vm.VmacState.BUILT, vm.VmacState.NATIVE, vm.VmacState.UNKNOWN}
    for state in vm.VmacState:
        if state in healthy:
            assert ":" not in state
            continue
        category, _, reason = state.partition(":")
        assert reason in reasons, f"{state}: no Status page text"
        assert category in categories, f"{state}: the banner never raises it"
    assert reasons == {s.partition(":")[2] for s in vm.VmacState if s not in healthy}

    # A stalled keeper's last state is never shown as active: the stale check comes first.
    line = volt.split("function vmacLine(k) {", 1)[1]
    assert 0 < line.index("k.stalled") < line.index("state === 'built'")

    # unknown on a confirmed master (the CARP groups could not be read) is raised too.
    assert f"vmac=({vm.VmacState.UNKNOWN}\\b" in php
