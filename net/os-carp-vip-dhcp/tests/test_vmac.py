"""Tests for leasekeeper/host/vmac.py: the source-MAC rewrite while CARP master (#131).

FakeNgctl stands in for ngctl and kldload and prints what FreeBSD 15 prints (captured on
the bench). The cases follow the design notes, section 11.7.9: inert when off, build in
one session with read-back, no-flap adoption, teardown, the unknown-role strikes, repair,
every refusal, and every failure path (ngctl missing, kldload, a build failing midway, a
lying build, a lying shutdown, Dropped rising).
"""
# pylint: disable=protected-access, missing-function-docstring
import logging
import os

import pytest
from fakes import FakeNgctl, NgKnobs
from leasekeeper.host import vmac as vm
from vmac_helpers import (
    GETCONFIG,
    GETSTATS,
    NODE,
    SHOW_BUILT,
    SHOW_ETHER,
    SHOW_HALF,
    VHID,
    VMAC,
    WANTED,
    _built,
    _egress,
    _fake_clock,
    _real_other_carp_vhid,
    _use_fake_ngctl,
    _warnings,
)


pytestmark = pytest.mark.usefixtures("alone_on_the_interface")   # no other CARP group unless a test says so


# ---- pure helpers, on the real text ----

def test_parsers_read_the_real_ngctl_text():
    built = vm._parse_show(SHOW_BUILT)
    assert built is not None
    assert (built.type, built.hooks) == ("patch", {"out": ("vtnet0", "ether", "lower"),
                                                   "in": ("vtnet0", "ether", "upper")})
    assert built.peer_ids == {"out": "00000001", "in": "00000001"}

    half = vm._parse_show(SHOW_HALF)
    assert half is not None
    assert (half.type, half.hooks) == ("patch", {"in": ("vtnet0", "ether", "upper")})

    ether = vm._parse_show(SHOW_ETHER)
    assert ether is not None and (ether.type, ether.hooks) == ("ether", {})
    assert vm._parse_show("ngctl: send msg: No such file or directory") is None

    # getconfig prints decimal values in its own field order and drops zero fields.
    assert vm._parse_getconfig(GETCONFIG) == WANTED
    assert vm._parse_getconfig("Args:\t{ count=0 }") is None
    assert vm._parse_dropped(GETSTATS) == 0
    assert vm._parse_dropped("Args:\t{}") == 0
    assert vm._parse_dropped("Args:\t{ Received=9 Patched=7 Dropped=2 }") == 2


@pytest.mark.parametrize("vhid, ops", [
    (1, ((6, 4, 1, 0x00005e00), (10, 2, 1, 0x0101))),
    (149, ((6, 4, 1, 0x00005e00), (10, 2, 1, 0x0195))),   # bench-verified byte order
    (255, ((6, 4, 1, 0x00005e00), (10, 2, 1, 0x01ff)))])
def test_patch_ops_put_the_lease_mac_in_the_source_field(vhid, ops):
    assert vm._patch_ops(vm.carp_vmac(vhid)) == ops


def test_patch_ops_of_any_mac_and_the_setconfig_text():
    assert vm._patch_ops("aa:bb:cc:dd:ee:ff") == ((6, 4, 1, 0xaabbccdd), (10, 2, 1, 0xeeff))
    assert vm._patch_ops("AA-BB-CC-DD-EE-FF") == ((6, 4, 1, 0xaabbccdd), (10, 2, 1, 0xeeff))

    # Exactly the command verified on the bench.
    assert vm._setconfig_arg(VMAC) == ("{ count=2 csum_flags=0 relative_offset=0 ops=[ { mode=1 "
                                       "value=0x00005e00 length=4 offset=6 } { mode=1 value=0x0195 "
                                       "length=2 offset=10 } ] }")
    assert vm._parse_getconfig(vm._setconfig_arg(VMAC)) == WANTED


def test_node_names():
    assert vm.ether_node("igb0.100") == "igb0_100"
    assert vm.vmac_node("igb0.100") == "vmac_igb0_100"
    assert vm.vmac_node("vtnet0") == NODE
    assert len(vm.vmac_node("x" * 40)) == 31          # NG_NODESIZ less the NUL


def test_build_script_is_order_b_in_one_session():
    assert vm._build_script("vtnet0", VMAC).splitlines() == [
        "mkpeer vtnet0: patch upper in",
        "name vtnet0:upper vmac_vtnet0",
        "connect vtnet0: vmac_vtnet0: lower out",
        f"msg vmac_vtnet0: setconfig {vm._setconfig_arg(VMAC)}"]


# ---- inert when off ----

def test_off_is_inert(ng):
    e = _egress(enabled=False)
    probed = []
    for role in (True, False, None):
        e.reconcile(role)
    e.teardown_unless_master(lambda: probed.append(1))
    assert ng.calls == [] and not probed
    assert e.status() is None


def test_off_at_startup_removes_only_a_leftover_without_probing(ng):
    probed = []
    _egress(enabled=False).teardown_unless_master(lambda: probed.append(1), remove_leftover=True)

    # kldstat, then our name and the interface's hooks (an unnamed leftover): no mutation.
    assert ng.verbs() == ["show", "show"] and not ng.mutations() and not probed
    assert ng.calls[0] == ["/sbin/kldstat", "-q", "-m", "ng_patch"]

    ng.add_patch(NODE, "vtnet0", config=WANTED)
    ng.calls.clear()
    _egress(enabled=False).teardown_unless_master(lambda: probed.append(1), remove_leftover=True)
    assert NODE not in ng.nodes and ng.nodes["vtnet0"].hooks == {} and not probed
    assert "shutdown" in ng.verbs()


# ---- the master path ----

def test_master_builds_in_one_session_and_reads_back(ng, caplog):
    e = _egress()
    with caplog.at_level(logging.DEBUG, logger="lease-keeper"):
        e.reconcile(True)
    assert _built(ng)
    builds = [c for c in ng.calls if c[1:3] == ["-f", "-"]]
    assert len(builds) == 1 and builds[0][3] == vm._build_script("vtnet0", VMAC)
    assert [c[2] for c in ng.calls if c[0].endswith("kldload")] == ["ng_ether", "ng_patch"]
    assert e.status() == "built"
    assert "built vmac_vtnet0 (in -> vtnet0.upper, out -> vtnet0.lower), source MAC " + VMAC in caplog.text
    assert [c[2] for c in ng.calls if c[3:] == ["getautosrc"]] == ["vtnet0:"]
    assert "vtnet0 getautosrc: 0 (want 0)" in caplog.text
    assert not _warnings(caplog)


def test_a_built_graph_is_only_confirmed(ng):
    e = _egress()
    e.reconcile(True)
    ng.calls.clear()
    e.reconcile(True)
    assert ng.mutations() == []
    assert set(ng.verbs()) <= {"show", "msg:getconfig", "msg:getstats"}


def test_a_restart_on_a_master_adopts_without_a_mutation(ng):
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    e = _egress()                                       # a fresh keeper, graph already built
    e.reconcile(True)
    assert [c for c in ng.mutations() if not c[0].endswith("kldload")] == []
    assert _built(ng) and e.status() == "built"


def test_backup_tears_down_and_stays_native(ng, caplog):
    e = _egress()
    e.reconcile(True)
    with caplog.at_level(logging.INFO, logger="lease-keeper"):
        e.reconcile(False)
    assert NODE not in ng.nodes and ng.nodes["vtnet0"].hooks == {}
    assert e.status() == "native"
    assert "removed vmac_vtnet0 (not master)" in caplog.text

    ng.calls.clear()
    e.reconcile(False)                                  # the quiet backup steady state
    assert ng.mutations() == []


# ---- the unknown role ----

def test_unknown_role_never_builds(ng):
    e = _egress()
    for _ in range(5):
        e.reconcile(None)
    assert ng.calls == [] or ng.mutations() == []
    assert NODE not in ng.nodes and e.status() == "unknown"


def test_unknown_role_tears_down_after_three_strikes_and_warns_once(ng, caplog):
    e = _egress()
    e.reconcile(True)
    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(None)
        e.reconcile(None)
        assert _built(ng)                               # two glitches: kept
        e.reconcile(None)
        assert NODE not in ng.nodes                     # third: torn down (fail closed)
        e.reconcile(None)
        e.reconcile(None)
    assert sum("CARP role unreadable" in r.getMessage() for r in _warnings(caplog)) == 1


def test_a_definite_role_ends_the_unknown_episode(ng, caplog):
    e = _egress()
    e.reconcile(True)
    e.reconcile(None)
    e.reconcile(None)
    e.reconcile(True)                                   # resets the strikes
    e.reconcile(None)
    e.reconcile(None)
    assert _built(ng)

    with caplog.at_level(logging.DEBUG, logger="lease-keeper"):
        e.reconcile(True)

    # Back to the same healthy state after a blip: no INFO re-announcing it.
    assert not [r for r in caplog.records if r.levelno == logging.INFO]


# ---- repair ----

@pytest.mark.parametrize("hooks", [("in",), ("out",)], ids=["in-only", "out-only"])
def test_a_half_built_graph_is_repaired(ng, caplog, hooks):
    ng.add_patch(NODE, "vtnet0", hooks=hooks, config=WANTED)
    e = _egress()
    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
    assert _built(ng)
    assert sum("not the wanted graph" in r.getMessage() for r in _warnings(caplog)) == 1


def test_a_stale_config_is_rebuilt(ng):
    stale = (2, 0, 0, ((6, 4, 1, 0x00005e00), (10, 2, 1, 0x0101)))   # an earlier vhid's MAC
    ng.add_patch(NODE, "vtnet0", config=stale)
    _egress().reconcile(True)
    assert _built(ng)


# ---- refusals ----

def test_netflow_on_the_hooks_is_refused_and_rearmed(ng, caplog):
    ng.nodes["netflow_vtnet0"] = ng.nodes["vtnet0"].__class__("netflow")
    ng.link("vtnet0", "upper", "netflow_vtnet0", "iface0")
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(True)
    assert NODE not in ng.nodes and not [c for c in ng.calls if c[1:2] == ["-f"]]
    assert e.status() == "refused:hooks-taken"
    warned = [r.getMessage() for r in _warnings(caplog)]
    assert len(warned) == 1 and "netflow_vtnet0 (netflow)" in warned[0] and "NetFlow" in warned[0]

    ng.nodes["vtnet0"].hooks.clear()                    # NetFlow capture disabled
    e.reconcile(True)
    assert _built(ng) and e.status() == "built"

    ng.nodes["netflow2"] = ng.nodes["vtnet0"].__class__("netflow")
    e.reconcile(False)
    ng.link("vtnet0", "upper", "netflow2", "iface0")
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
    assert len(_warnings(caplog)) == 1                  # a new episode warns again


def test_an_interface_without_an_ether_node_is_refused(ng):
    e = _egress(iface="lagg9")
    e.reconcile(True)
    assert e.status() == "refused:no-ether-node" and not [c for c in ng.calls if c[1:2] == ["-f"]]


@pytest.mark.parametrize("chaddr, vhid, state", [
    (VMAC, None, "refused:no-vhid"),
    (VMAC, "soon", "refused:bad-vhid"),        # a hand-edited keeper.conf: no crash, refused
    (VMAC, "300", "refused:bad-vhid"),
    ("02:11:22:33:44:55", VHID, "refused:mac-override"),
    ("not-a-mac", VHID, "refused:bad-mac")])
def test_a_config_the_option_cannot_serve_is_refused_and_torn_down(ng, chaddr, vhid, state):
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    e = _egress(chaddr=chaddr, vhid=vhid)
    e.reconcile(True)
    assert e.status() == state
    assert NODE not in ng.nodes and not [c for c in ng.calls if c[1:2] == ["-f"]]


def test_a_dhcp_wan_is_refused_on_both_roles_and_a_graph_removed(ng, monkeypatch, caplog):
    e = _egress()
    e.reconcile(True)
    assert _built(ng)

    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: True)
    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(False)
    assert NODE not in ng.nodes and e.status() == "refused:dhcp-wan"
    assert len(_warnings(caplog)) == 1


def test_dhclient_running_reads_a_live_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(vm, "_DHCLIENT_PIDFILE", str(tmp_path / "dhclient.{}.pid"))
    assert vm._dhclient_running("vtnet0") is False               # no pid file
    (tmp_path / "dhclient.vtnet0.pid").write_text(f"{os.getpid()}\n")
    assert vm._dhclient_running("vtnet0") is True                # a live process
    (tmp_path / "dhclient.vtnet0.pid").write_text("garbage\n")
    assert vm._dhclient_running("vtnet0") is False
    (tmp_path / "dhclient.vtnet0.pid").write_text("2147483646\n")  # no such process
    assert vm._dhclient_running("vtnet0") is False


def test_a_foreign_node_under_our_name_is_never_touched(ng, caplog):
    ng.nodes[NODE] = ng.nodes["vtnet0"].__class__("tee")
    e = _egress()
    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(False)
        e.teardown_unless_master(lambda: False)
    assert ng.nodes[NODE].type == "tee"
    assert not [c for c in ng.calls if c[1:2] in (["shutdown"], ["-f"])]
    assert e.status() == "refused:foreign-node" and len(_warnings(caplog)) == 1


# ---- failure paths ----

def test_ngctl_missing_means_no_action(lk, monkeypatch, caplog):
    fake = FakeNgctl(knobs=NgKnobs(missing=True))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(True)
        e.teardown_unless_master(lambda: False)
    assert e.status() == "unavailable:ngctl" and len(_warnings(caplog)) == 1
    assert not [c for c in fake.calls if c[1:2] in (["shutdown"], ["-f"])]


def test_kldload_failure_is_refused_and_retried(lk, monkeypatch, caplog):
    fake = FakeNgctl(knobs=NgKnobs(kldload_fails=True))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(True)
    assert e.status() == "failed:kldload" and NODE not in fake.nodes and len(_warnings(caplog)) == 1
    assert sum(c[0].endswith("kldload") for c in fake.calls) == 4    # retried every tick

    fake.knobs.kldload_fails = False
    e.reconcile(True)
    assert e.status() == "built"

    fake.calls.clear()
    e.reconcile(True)
    assert not [c for c in fake.calls if c[0].endswith("kldload")]   # loaded once, latched


@pytest.mark.parametrize("fail_after", [1, 2, 3])
def test_a_build_failing_midway_leaves_no_node(lk, monkeypatch, caplog, fail_after):
    fake = FakeNgctl(knobs=NgKnobs(script=f"fail:{fail_after}"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        e.reconcile(True)                               # retried: still failing

    # Never a one-hook node left on upper (the self-demoting state); nothing unnamed either.
    assert fake.nodes["vtnet0"].hooks == {} and set(fake.nodes) == {"vtnet0"}
    assert e.status() == "failed:build"
    assert sum(r.levelno == logging.ERROR for r in caplog.records) == 1   # once per episode


def test_a_lying_build_is_caught_by_the_readback(lk, monkeypatch, caplog):
    fake = FakeNgctl(knobs=NgKnobs(script="lying"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    e = _egress()

    with caplog.at_level(logging.ERROR, logger="lease-keeper"):
        e.reconcile(True)
    assert e.status() == "failed:readback"
    assert "did not read back" in caplog.text


def test_a_lying_shutdown_is_reported_and_retried(lk, monkeypatch, caplog):
    fake = FakeNgctl(knobs=NgKnobs(shutdown_lies=True))
    _use_fake_ngctl(lk, monkeypatch, fake)
    fake.add_patch(NODE, "vtnet0", config=WANTED)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(False)
        first = sum(c[1:2] == ["shutdown"] for c in fake.calls)
        e.reconcile(False)
    assert sum(c[1:2] == ["shutdown"] for c in fake.calls) > first >= 1   # retried
    assert "still present after shutdown" in caplog.text

    # The node is still there: the token must not say native (the backup may be rewriting).
    assert NODE in fake.nodes and e.status() == "failed:teardown"


def test_a_lying_shutdown_warns_once_per_episode(lk, monkeypatch, caplog):
    fake = FakeNgctl(knobs=NgKnobs(shutdown_lies=True))
    _use_fake_ngctl(lk, monkeypatch, fake)
    fake.add_patch(NODE, "vtnet0", config=WANTED)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        for _ in range(4):
            e.reconcile(False)
    assert sum("still present after shutdown" in r.getMessage() for r in _warnings(caplog)) == 1


def test_dropped_rising_warns_once_and_keeps_the_graph(ng, caplog):
    e = _egress()
    e.reconcile(True)
    ng.nodes[NODE].stats = (100, 90, 3)

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)
        ng.nodes[NODE].stats = (200, 180, 7)
        e.reconcile(True)
    assert _built(ng) and sum("dropped" in r.getMessage() for r in _warnings(caplog)) == 1
    assert len([c for c in ng.calls if c[1:2] == ["-f"]]) == 1       # not rebuilt


# ---- the process boundaries ----

@pytest.mark.parametrize("role, kept", [(True, True), (False, False), (None, False)])
def test_teardown_unless_master(ng, role, kept):
    _egress().reconcile(True)
    _egress().teardown_unless_master(lambda: role)
    assert _built(ng) is kept


def test_status_token_has_no_spaces():
    assert all(" " not in s.value for s in vm.VmacState)


@pytest.mark.parametrize("role", [True, False], ids=["master", "backup"])
def test_an_unnamed_leftover_on_the_hooks_is_scrubbed(ng, caplog, role):
    # A keeper killed between mkpeer and name (an earlier process) left an unnamed patch
    # node on upper. Not a reason to refuse; on a backup it must go too (it returns
    # every frame the stack sends).
    ng.nodes["<unnamed>"] = ng.nodes["vtnet0"].__class__("patch")
    ng.link("<unnamed>", "in", "vtnet0", "upper")
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(role)
    assert "<unnamed>" not in ng.nodes
    assert _built(ng) is role and e.status() == ("built" if role else "native")
    assert ng.verbs().count("shutdown") == 1
    assert sum("unnamed patch node" in r.getMessage() for r in _warnings(caplog)) == 1


def test_a_master_rebuilds_at_once_after_scrubbing_a_leftover_beside_its_half_graph(ng, caplog):
    # Our named node holds only upper and an unnamed leftover holds lower: the teardown
    # removes both, so the same pass must see nothing of ours left and build afresh.
    ng.add_patch(NODE, "vtnet0", hooks=("in",))
    ng.nodes["<unnamed>"] = vm_node("patch")
    ng.link("<unnamed>", "out", "vtnet0", "lower")
    e = _egress()

    e.reconcile(True)
    assert "<unnamed>" not in ng.nodes
    assert _built(ng) and e.status() == "built"
    assert ng.verbs().count("shutdown") == 2         # each of them once
    assert "not the wanted graph" not in caplog.text


def test_a_master_reads_the_hooks_again_after_scrubbing_a_leftover(ng):
    # One read finds the leftover and two are the teardown's own; the next one fails.
    ng.nodes["<unnamed>"] = vm_node("patch")
    ng.link("<unnamed>", "in", "vtnet0", "upper")
    ng.knobs.ether_reads = 3
    e = _egress()

    e.reconcile(True)
    assert "<unnamed>" not in ng.nodes
    assert e.status() == "unavailable:ngctl" and not ng.builds()


# ---- ownership by signature, removal by ID, another CARP group, markers ----

@pytest.mark.parametrize("hook, peer_hook, ours", [
    ("upper", "in", True), ("lower", "out", True), ("upper", "out", False), ("lower", "in", False)])
def test_an_unnamed_patch_node_is_ours_only_with_our_signature(ng, hook, peer_hook, ours):
    # Ours: removed even on a backup. Not ours: never shut down; on a master it holds
    # the hooks like any other node, so the option is refused rather than built over it.
    ng.nodes["<unnamed>"] = vm_node("patch")
    ng.link("<unnamed>", peer_hook, "vtnet0", hook)
    e = _egress()

    e.reconcile(False)
    assert ("<unnamed>" not in ng.nodes) is ours
    if not ours:
        assert not [c for c in ng.calls if c[1:2] == ["shutdown"]]
        e.reconcile(True)
        assert "<unnamed>" in ng.nodes and e.status() == vm.VmacState.HOOKS_TAKEN


def vm_node(ntype):
    return FakeNgctl(ifaces=("x",)).nodes["x"].__class__(ntype)


def test_our_named_node_is_shut_down_by_its_id(ng):
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    _egress().reconcile(False)
    shutdowns = [c[2] for c in ng.calls if c[1:2] == ["shutdown"]]
    assert NODE not in ng.nodes
    assert shutdowns and all(t.startswith("[") and t.endswith("]:") for t in shutdowns)


def test_our_named_node_goes_also_when_the_hooks_cannot_be_read(ng):
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    ng.knobs.ether_reads = 0
    e = _egress()
    e.reconcile(False)
    assert NODE not in ng.nodes
    assert e.status() != "native"                    # what is left on the hooks is not known


def test_our_node_off_the_hooks_is_not_taken_for_removed(ng):
    ng.add_patch(NODE, "vtnet0", hooks=())
    ng.knobs.shutdown_lies = True
    e = _egress()
    e.reconcile(False)
    assert e.status() == "failed:teardown"


def test_a_backup_with_nothing_on_the_hooks_reports_no_failed_removal(ng, caplog):
    ng.add_patch(NODE, "vtnet0", hooks=())
    ng.knobs.show = "fails"                          # our name cannot be read
    e = _egress()
    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(False)
    assert e.status() == "unavailable:ngctl"
    assert "still present after shutdown" not in caplog.text


def test_the_header_id_is_parsed():
    built, bare = vm._parse_show(SHOW_BUILT), vm._parse_show("  Name: x  Type: patch\n")
    assert built is not None and built.id == "0000000d"
    assert bare is not None and bare.id == ""


@pytest.mark.parametrize("role", [True, False], ids=["master", "backup"])
def test_another_carp_group_on_the_interface_is_refused_on_both_roles(ng, monkeypatch, role):
    # A backup reports it too: the Status page shows it before a failover finds out.
    monkeypatch.setattr(vm, "_other_carp_vhid", lambda _iface, _vhid: "150")
    ng.add_patch(NODE, "vtnet0", config=WANTED)
    e = _egress()

    e.reconcile(role)
    assert NODE not in ng.nodes and e.status() == vm.VmacState.OTHER_CARP

    e.teardown_unless_master(lambda: True)          # nor kept across a keeper stop
    assert NODE not in ng.nodes


def test_another_carp_group_is_not_kept_across_a_keeper_stop(ng, monkeypatch):
    # Built while alone on the interface; another CARP group appears before the keeper
    # stops on the master: the boundary does not keep the rewrite.
    e = _egress()
    e.reconcile(True)
    assert _built(ng)

    monkeypatch.setattr(vm, "_other_carp_vhid", lambda _iface, _vhid: "150")
    e.teardown_unless_master(lambda: True)
    assert NODE not in ng.nodes


def test_an_unreadable_carp_list_never_builds_on_a_master(ng, monkeypatch):
    # Unknown is never taken for "no other group": a master handles it as an unreadable
    # role (no build; an existing graph goes after the strikes), a backup stands down.
    monkeypatch.setattr(vm, "_other_carp_vhid", lambda _iface, _vhid: vm._CARP_UNREADABLE)
    e = _egress()
    e.reconcile(True)
    assert NODE not in ng.nodes and e.status() == vm.VmacState.UNKNOWN and not ng.mutations()

    ng.add_patch(NODE, "vtnet0", config=WANTED)
    e.reconcile(True)                    # one more unreadable tick: kept (transient)
    assert _built(ng)

    for _ in range(vm.UNREADABLE_ROLE_STRIKE_LIMIT):
        e.reconcile(True)
    assert NODE not in ng.nodes          # fail closed after the strikes

    ng.add_patch(NODE, "vtnet0", config=WANTED)
    e.reconcile(False)                   # a backup never waits for the strikes
    assert NODE not in ng.nodes and e.status() == vm.VmacState.NATIVE

    ng.add_patch(NODE, "vtnet0", config=WANTED)
    e.teardown_unless_master(lambda: True)   # nor is it kept across a keeper stop
    assert NODE not in ng.nodes


@pytest.mark.usefixtures("ng")
def test_nothing_of_ours_clears_a_stale_marker_in_a_refused_state_and_when_off(monkeypatch, tmp_path):
    # A guard that could not read left a marker; nothing is there. A refused state is not
    # a healthy one and the option may be off: the confirmed absence clears it.
    marker = tmp_path / f"carpvipdhcp-vmac.left.{NODE}"
    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: True)
    marker.write_text("")

    e = _egress()
    e.reconcile(True)
    assert e.status() == "refused:dhcp-wan" and not marker.exists()

    marker.write_text("")
    _egress(enabled=False).teardown_unless_master(lambda: True, remove_leftover=True)
    assert not marker.exists()

    marker.write_text("")
    e.teardown_unless_master(lambda: False)
    assert not marker.exists()


def test_an_unreadable_graph_keeps_the_marker(lk, monkeypatch, tmp_path):
    fake = FakeNgctl(knobs=NgKnobs(ether_reads=0))
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: True)
    monkeypatch.setattr(vm, "_UNREMOVED_MARKER", str(tmp_path / "carpvipdhcp-vmac.left.{}"))
    marker = tmp_path / f"carpvipdhcp-vmac.left.{NODE}"
    marker.write_text("")
    e = _egress()

    e.reconcile(True)                    # refused, and the hooks cannot be read
    _egress(enabled=False).teardown_unless_master(lambda: True, remove_leftover=True)
    e.teardown_unless_master(lambda: False)
    assert marker.exists()


def test_other_carp_vhid_reads_ifconfig(lk, monkeypatch):
    text = ("vtnet0: flags=8843\n\tcarp: MASTER vhid 149 advbase 1 advskew 0\n"
            "\tcarp: BACKUP vhid 150 advbase 1 advskew 100\n")
    replies = {"ok": (0, text), "own": (0, "\tcarp: MASTER vhid 149 advbase 1\n"), "fail": (1, "")}
    for case, (rc, out) in replies.items():
        monkeypatch.setattr(lk.subprocess, "run",
                            lambda cmd, rc=rc, out=out, **_k: lk.subprocess.CompletedProcess(cmd, rc, out, ""))
        want = {"ok": "150", "own": None, "fail": vm._CARP_UNREADABLE}[case]
        assert _real_other_carp_vhid("vtnet0", "149") == want


def test_a_healthy_state_clears_the_shell_sides_marker(ng, tmp_path):
    marker = tmp_path / f"carpvipdhcp-vmac.left.{NODE}"
    marker.write_text("")
    e = _egress()
    e.reconcile(True)                    # built: the rewrite is there on purpose
    assert _built(ng) and not marker.exists()

    marker.write_text("")
    e.reconcile(False)                   # torn down and confirmed: native
    assert NODE not in ng.nodes and not marker.exists()


def test_a_confirmed_teardown_clears_the_marker_without_a_healthy_state(ng, monkeypatch, tmp_path):
    marker = tmp_path / f"carpvipdhcp-vmac.left.{NODE}"
    e = _egress()
    e.reconcile(True)

    marker.write_text("")
    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: True)
    e.reconcile(True)                    # torn down, then refused: never healthy
    assert NODE not in ng.nodes and e.status() == "refused:dhcp-wan" and not marker.exists()

    ng.add_patch(NODE, "vtnet0", config=WANTED)
    marker.write_text("")
    _egress(enabled=False).teardown_unless_master(lambda: True, remove_leftover=True)  # off at startup
    assert NODE not in ng.nodes and not marker.exists()


def test_a_failed_teardown_leaves_the_marker(lk, monkeypatch, tmp_path):
    fake = FakeNgctl(knobs=NgKnobs(shutdown_lies=True))
    _use_fake_ngctl(lk, monkeypatch, fake)
    monkeypatch.setattr(vm, "_UNREMOVED_MARKER", str(tmp_path / "carpvipdhcp-vmac.left.{}"))
    fake.add_patch(NODE, "vtnet0", config=WANTED)
    marker = tmp_path / f"carpvipdhcp-vmac.left.{NODE}"
    e = _egress()

    e.reconcile(False)

    # The keeper leaves the marker itself: it outlives the keeper (a per-keeper restart
    # that removed it leaves no heartbeat), and the system status raises it.
    assert e.status() == vm.VmacState.TEARDOWN_FAILED and marker.exists()

    e.reconcile(False)                   # still failing: the marker stays
    assert marker.exists()

    fake.knobs.shutdown_lies = False
    e.reconcile(False)                   # confirmed at last: it goes
    assert NODE not in fake.nodes and not marker.exists()


def test_a_marker_that_cannot_be_written_is_a_warning_and_never_raises(monkeypatch, tmp_path, caplog):
    # Without the marker the status does not warn that the rewrite may still be active,
    # so a marker that cannot be left is a warning, not a debug line.
    monkeypatch.setattr(vm, "_UNREMOVED_MARKER", str(tmp_path / "missing" / "m.{}"))

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        vm._set_marker(NODE, vm.RateLimit(1))     # no such directory: no raise
        vm._clear_marker(NODE, vm.RateLimit(1))

    assert not (tmp_path / "missing").exists()
    (line,) = caplog.records
    assert "could not leave the marker" in line.getMessage()


def test_a_marker_already_gone_is_cleared_quietly(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(vm, "_UNREMOVED_MARKER", str(tmp_path / "m.{}"))

    with caplog.at_level(logging.DEBUG, logger="lease-keeper"):
        vm._clear_marker(NODE, vm.RateLimit(1))

    assert not caplog.records


@pytest.mark.usefixtures("ng")
def test_a_marker_that_cannot_be_cleared_is_logged_once_per_window(lk, monkeypatch, caplog):
    # The marker keeps the system status warning that the vMAC may still be active.
    # If it cannot be removed, the warning stays up and the log must say why; a healthy
    # state clears it on every tick, so a lasting refusal is throttled, not logged per tick.
    clock = _fake_clock(lk, monkeypatch)

    def refuse(_path):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(vm.os, "remove", refuse)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)                # built: a healthy state clears the marker
        e.reconcile(True)                # the next tick, inside the window
        clock[0] += vm.RECONCILE_LOG_INTERVAL + 1
        e.reconcile(True)                # the window has passed

    lines = [r.getMessage() for r in caplog.records if "could not clear the marker" in r.getMessage()]
    assert len(lines) == 2 and "Permission denied" in lines[0]
    assert "(+1 more suppressed)" in lines[1]


@pytest.mark.usefixtures("ng")
def test_a_failed_clear_does_not_hide_a_failed_set(lk, monkeypatch, caplog):
    # Clearing and leaving the marker are throttled apart: a clear that keeps failing
    # in a healthy state must not hide that a later teardown could not leave it.
    _fake_clock(lk, monkeypatch)

    def refuse(_path):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(vm.os, "remove", refuse)
    e = _egress()

    with caplog.at_level(logging.WARNING, logger="lease-keeper"):
        e.reconcile(True)                                  # healthy: the clear fails, logged
        monkeypatch.setattr(vm, "_UNREMOVED_MARKER", "/nonexistent-dir/m.{}")
        vm._set_marker(NODE, e._marker_logs.set_fail_log)  # the set fails too, logged on its own

    messages = [r.getMessage() for r in caplog.records]
    assert any("could not clear the marker" in m for m in messages)
    assert any("could not leave the marker" in m for m in messages)
