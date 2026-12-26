"""Unit tests for status.py heartbeat / keeper-id parsing (comments over docstrings)."""
# pylint: disable=missing-function-docstring
import json
import os
import pathlib
import time
import types

import pytest
import status  # sys.path via conftest
from keeperconf import keeper_id, run_file
from leasekeeper.host import syscmd  # status runs commands through it


def test_keeper_id():
    assert status.keeper_id("100.64.4.7") == "100_64_4_7"
    assert status.keeper_id("00:00:5e:00:01:fe") == "00_00_5e_00_01_fe"


def test_parse_heartbeat_bound():
    result = status.parse_heartbeat_text(
        "1783350773 bound=100.64.4.7 lease=1800 t1=900 t2=1575 src=derived\n")
    assert result["bound_ip"] == "100.64.4.7"
    assert result["lease_seconds"] == 1800
    assert result["t1"] == 900
    assert result["t2"] == 1575
    assert result["timing_source"] == "derived"
    assert not result["mismatch"]


def test_parse_heartbeat_unbound():
    text = "1783350773 bound=- lease=1800 t1=900 t2=1575 src=derived\n"
    assert status.parse_heartbeat_text(text)["bound_ip"] is None


def test_parse_heartbeat_config_error():
    text = "1783350773 bound=- lease=0 t1=0 t2=0 src=derived demote_now=0 cfgerr=1\n"
    assert status.parse_heartbeat_text(text)["config_error"] is True
    assert status.parse_heartbeat_text(text.replace(" cfgerr=1", ""))["config_error"] is False


@pytest.mark.parametrize("token, state, reason", [
    (" vmac=built", "built", None),
    (" vmac=native", "native", None),
    (" vmac=refused:hooks-taken", "refused", "hooks-taken"),
    (" vmac=unavailable:ngctl", "unavailable", "ngctl"),
    ("", None, None)])      # the option off: no token
def test_parse_heartbeat_vmac_token(token, state, reason):
    text = f"1783350773 bound=100.64.4.7 lease=1800 t1=900 t2=1575 src=server master=1 demote_now=0{token}\n"
    result = status.parse_heartbeat_text(text)
    assert (result["vmac_state"], result["vmac_reason"]) == (state, reason)
    assert result["bound_ip"] == "100.64.4.7"     # the other tokens still parse


@pytest.mark.parametrize("value, expected", [
    ("", ""),
    ("60:7361676d", "60 (4 bytes)"),
    ("60:7361676d,90:" + "00" * 70, "60 (4 bytes), 90 (70 bytes)"),
    ("60:zz", "invalid"),
    ("x:01", "invalid"),
    ("60", "invalid"),            # what the daemon refuses is shown as invalid too
    ("300:01", "invalid"),
    ("60:01,", "invalid"),
    ("53:01", "invalid"),         # reserved
    ("90:01,90:02", "invalid"),   # twice
    ("90:", "invalid"),           # no bytes
])
def test_send_options_label_shows_codes_and_lengths_only(value, expected):
    assert status.send_options_label({"sendopts": value, "chaddr": "00:00:5e:00:01:fe"}) == expected


def test_send_options_label_checks_against_the_identity_fields():
    # Client identifier Default sends 61 itself, so 61 in Send Options too is refused
    # by the daemon, and the status page says so; From Send Options takes it from there.
    rec = {"sendopts": "61:0100005e000108", "cidmode": "default", "chaddr": "00:00:5e:00:01:fe"}
    assert status.send_options_label(rec) == "invalid"
    assert status.send_options_label(dict(rec, cidmode="options")) == "61 (7 bytes)"
    assert status.send_options_label(dict(rec, cidmode="none")) == "invalid"   # the model refuses it too


@pytest.mark.parametrize("value, expected", [("", ""), ("119,6", "119, 6"), ("1,x", "invalid"), ("0", "invalid")])
def test_request_options_label(value, expected):
    assert status.request_options_label(value) == expected


def test_read_keepers_dhcp_options(tmp_path):
    conf = tmp_path / "keeper.conf"
    conf.write_text("request=100.64.4.7|iface=igb0|chaddr=aa|sendopts=60:7361676d|reqopts=119,6\n")
    entry = status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))[0]
    assert entry["send_options"] == "60 (4 bytes)"
    assert entry["request_options"] == "119, 6"
    assert "7361676d" not in str(entry)          # the value never reaches the status JSON


def test_parse_heartbeat_vlan_priority_error():
    text = "1783350773 bound=- lease=1800 t1=900 t2=1575 src=derived demote_now=0 pcperr=EINVAL\n"
    assert status.parse_heartbeat_text(text)["vlan_pcp_error"] == "EINVAL"
    assert status.parse_heartbeat_text(text.replace(" pcperr=EINVAL", ""))["vlan_pcp_error"] is None


def test_parse_heartbeat_mismatch():
    result = status.parse_heartbeat_text("1783350773 MISMATCH got=1.2.3.4 want=100.64.4.7\n")
    assert result["mismatch"] is True
    assert result["mismatch_got"] == "1.2.3.4"
    assert result["mismatch_want"] == "100.64.4.7"


def test_parse_heartbeat_missing(tmp_path):
    # the file-reading wrapper: an absent file parses to the empty result.
    assert status.parse_heartbeat_file(str(tmp_path / "absent"))["bound_ip"] is None


def test_parse_heartbeat_nudge_and_arpok():
    result = status.parse_heartbeat_text(
        "1783350773 bound=100.64.4.7 lease=1800 t1=900 t2=1575 src=derived"
        " nudge=1783350700 arpok=1783350710 gw=100.64.4.1\n")
    assert result["nudge_epoch"] == 1783350700
    assert isinstance(result["nudge_age"], int) and result["nudge_age"] > 0
    assert result["arp_reply_epoch"] == 1783350710
    assert isinstance(result["arp_reply_age"], int) and result["arp_reply_age"] > 0
    assert result["nudge_gateway"] == "100.64.4.1"


def test_parse_heartbeat_nudge_and_arpok_zero():
    result = status.parse_heartbeat_text(
        "1783350773 bound=100.64.4.7 lease=1800 t1=900 t2=1575 src=derived"
        " nudge=0 arpok=0\n")
    assert result["nudge_epoch"] == 0
    assert result["nudge_age"] is None
    assert result["arp_reply_epoch"] == 0
    assert result["arp_reply_age"] is None
    assert result["nudge_gateway"] is None


def test_parse_heartbeat_without_nudge_tokens():
    result = status.parse_heartbeat_text(
        "1783350773 bound=100.64.4.7 lease=1800 t1=900 t2=1575 src=derived\n")
    assert result["nudge_epoch"] is None
    assert result["nudge_age"] is None


def test_read_keepers_arp_nudge_interval_field(tmp_path):
    conf = tmp_path / "keeper.conf"
    conf.write_text(
        "request=100.64.4.7|iface=eth0|chaddr=00:00:5e:00:01:fe|demote=0|vhid=254|follow=1|arpnudge=240\n"
        "request=100.64.4.8|iface=eth0|chaddr=00:00:5e:00:01:fd|demote=0|vhid=253|follow=1\n")  # no arpnudge key
    keepers = status.read_keeper_statuses({}, {}, keeper_conf=str(conf), run_dir=str(tmp_path))
    assert keepers[0]["arp_nudge_interval"] == 240
    assert keepers[1]["arp_nudge_interval"] == 0


@pytest.mark.parametrize(("follow", "demote", "policy"), [
    ("1", "0", "follow"),
    ("1", "1", "follow"),        # follow wins, as LegacyKeeperFields::leasePolicy decides
    ("0", "1", "failover"),
    ("0", "0", "enforce"),
])
def test_read_keepers_reports_the_lease_policy_the_model_stores(tmp_path, follow, demote, policy):
    conf = tmp_path / "keeper.conf"
    conf.write_text(f"request=100.64.4.7|iface=eth0|chaddr=00:00:5e:00:01:fe|demote={demote}|vhid=254"
                    f"|follow={follow}\n")
    keepers = status.read_keeper_statuses({}, {}, keeper_conf=str(conf), run_dir=str(tmp_path))
    assert keepers[0]["lease_policy"] == policy
    assert "follow_ip" not in keepers[0] and "demote_on_lease_loss" not in keepers[0]


@pytest.mark.parametrize("rec, expected", [
    ({"cidmode": "default", "chaddr": "00:00:5e:00:01:fe"}, "type 1 + 00:00:5e:00:01:fe"),
    ({"chaddr": "00:00:5e:00:01:fe"}, "none"),                                  # no cidmode: the 1.17 form
    ({"clientid": "mac", "chaddr": "00:00:5e:00:01:fe"}, "type 1 + 00:00:5e:00:01:fe"),
    ({"clientid": "Keeper-1", "vendorclass": "x"}, "text, 8 bytes"),
    ({"cidmode": "none", "chaddr": "00:00:5e:00:01:fe"}, "none"),
    ({"cidmode": "options", "sendopts": "61:6b65657065722d31"}, "text, 8 bytes"),   # value never shown
    ({"cidmode": "options", "sendopts": "61:0100005e000108"}, "type 1 + 00:00:5e:00:01:08"),
    ({"cidmode": "options", "sendopts": ""}, "invalid"),                        # no 61 to send
    ({"cidmode": "none", "sendopts": "61:0100005e000108"}, "invalid"),          # the daemon refuses it
    ({"cidmode": "options", "sendopts": "61:zz"}, "invalid"),                   # unparsable Send Options
    ({"cidmode": "bogus"}, "invalid"),
    ({"cidmode": "default", "chaddr": "zz:zz"}, "invalid"),                     # unencodable chaddr
])
def test_client_id_label(rec, expected):
    # The daemon's own encoder/formatter, so the page shows exactly what goes on the wire.
    assert status.client_id_label(rec) == expected


def test_read_keepers_client_id_label_field(tmp_path):
    conf = tmp_path / "keeper.conf"
    conf.write_text(
        "request=100.64.4.7|iface=eth0|chaddr=00:00:5e:00:01:fe|vhid=254|cidmode=default\n"
        "request=100.64.4.8|iface=eth0|chaddr=00:00:5e:00:01:fd|vhid=253|cidmode=none\n")
    keepers = status.read_keeper_statuses({}, {}, keeper_conf=str(conf), run_dir=str(tmp_path))
    assert keepers[0]["client_id_label"] == "type 1 + 00:00:5e:00:01:fe"
    assert keepers[1]["client_id_label"] == "none"


def _write_hb(path, arpok_age, now):
    path.write_text(
        f"{now} bound=100.64.4.7 lease=1800 t1=900 t2=1575 src=derived"
        f" nudge={now - 5} arpok={now - arpok_age} gw=100.64.4.1\n")


def test_read_keepers_arp_confirmed_fresh_and_stale(tmp_path):
    now = int(time.time())
    conf = tmp_path / "keeper.conf"
    conf.write_text(
        "request=100.64.4.7|iface=eth0|chaddr=00:00:5e:00:01:fe|demote=0|vhid=254|follow=1|arpnudge=240\n"  # fresh
        "request=100.64.4.8|iface=eth0|chaddr=00:00:5e:00:01:fd|demote=0|vhid=253|follow=1|arpnudge=240\n"  # stale
        "request=100.64.4.9|iface=eth0|chaddr=00:00:5e:00:01:fc|demote=0|vhid=252|follow=1|arpnudge=240\n")  # no reply

    _write_hb(tmp_path / "carpvipdhcp-100_64_4_7.hb", 5, now)       # 5s ago -> fresh
    _write_hb(tmp_path / "carpvipdhcp-100_64_4_8.hb", 5000, now)    # 5000s ago -> stale
    (tmp_path / "carpvipdhcp-100_64_4_9.hb").write_text(
        f"{now} bound=100.64.4.9 lease=1800 t1=900 t2=1575 src=derived"
        f" nudge={now - 5} arpok=0 gw=100.64.4.1\n")   # arpok=0 -> never

    by_ip = {k["request"]: k
             for k in status.read_keeper_statuses({}, {}, keeper_conf=str(conf), run_dir=str(tmp_path))}
    assert by_ip["100.64.4.7"]["arp_confirmed"] is True
    assert by_ip["100.64.4.8"]["arp_confirmed"] is False
    assert by_ip["100.64.4.9"]["arp_confirmed"] is False


_HOLDS = {"running": True, "stalled": False, "config_error": False, "mismatch": False, "hb_age": 5,
          "request": "192.0.2.10", "bound_ip": "192.0.2.10", "carp_state": "MASTER"}


@pytest.mark.parametrize("changes, state", [
    ({}, "held"),
    ({"carp_state": "BACKUP"}, "held"),
    ({"running": False, "stalled": True, "config_error": True, "mismatch": True}, "stopped"),
    ({"stalled": True, "config_error": True, "mismatch": True}, "stalled"),     # its last word is not the state now
    ({"config_error": True, "mismatch": True, "carp_state": "BACKUP"}, "config_error"),
    ({"mismatch": True}, "mismatch"),
    ({"bound_ip": "192.0.2.77"}, "other_address"),
    ({"bound_ip": None, "carp_state": "BACKUP"}, "standby"),
    ({"bound_ip": None, "carp_state": "BACKUP", "hb_age": None}, "not_held"),   # it has said nothing yet
    ({"bound_ip": None}, "not_held"),
    ({"bound_ip": None, "carp_state": "INIT"}, "not_held"),
    ({"bound_ip": None, "carp_state": None}, "not_held"),
])
def test_the_lease_state_is_the_first_that_applies(changes, state):
    assert status.lease_state({**_HOLDS, **changes}) == state


@pytest.mark.parametrize("changes, reply", [
    ({}, "missing"),
    ({"arp_confirmed": True}, "confirmed"),
    ({"arp_confirmed": True, "carp_state": "BACKUP"}, "confirmed"),
    ({"carp_state": "BACKUP"}, None),                             # it sends no nudge now
    ({"bound_ip": None}, None),
    ({"nudge_age": None}, None),
    ({"arp_nudge_interval": 0, "arp_confirmed": True}, None),
    ({"stalled": True, "arp_confirmed": True}, None),             # a stalled keeper hears no replies
    ({"running": False, "arp_confirmed": True}, None),            # nor does a stopped one
])
def test_what_is_known_of_the_gateways_reply(changes, reply):
    record = {**_HOLDS, "arp_nudge_interval": 120, "nudge_age": 10, "arp_confirmed": False, **changes}
    assert status.gateway_reply(record) == reply


@pytest.mark.parametrize("pid, judged", [(4242, ("held", "confirmed")), (None, ("stopped", None))])
def test_a_keepers_entry_carries_both_judgements(tmp_path, monkeypatch, pid, judged):
    monkeypatch.setattr(status, "live_pid", lambda path: pid)
    now = int(time.time())
    conf = tmp_path / "keeper.conf"
    conf.write_text("request=100.64.4.7|iface=eth0|chaddr=00:00:5e:00:01:fe|vhid=254|arpnudge=240\n")
    _write_hb(tmp_path / "carpvipdhcp-100_64_4_7.hb", 5, now)

    entry = status.read_keeper_statuses({}, {}, keeper_conf=str(conf), run_dir=str(tmp_path))[0]

    assert (entry["lease_state"], entry["gateway_reply"]) == judged


def test_the_same_vhid_on_two_interfaces_keeps_each_interfaces_role(tmp_path, monkeypatch):
    # OPNsense asks for a unique vhid per interface only. With one lookup by vhid, both
    # keepers showed the role of whichever interface ifconfig listed last.
    text = ("em0: flags=8843\n\tcarp: MASTER vhid 1 advbase 1 advskew 0\n"
            "em1: flags=8843\n\tcarp: BACKUP vhid 1 advbase 1 advskew 100\n")
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=text))
    conf = tmp_path / "keeper.conf"
    conf.write_text("request=192.0.2.10|iface=em0|chaddr=00:00:5e:00:01:01|vhid=1\n"
                    "request=198.51.100.10|iface=em1|chaddr=00:00:5e:00:01:01|vhid=1\n"
                    "request=203.0.113.10|iface=em2|chaddr=00:00:5e:00:01:01|vhid=1\n")   # not there

    keepers = status.read_keeper_statuses(status.live_carp_roles(), {}, keeper_conf=str(conf), run_dir=str(tmp_path))
    assert [k["carp_state"] for k in keepers] == ["MASTER", "BACKUP", None]


# ---- live_carp_roles / carp_demotion: the two functions that shell out via syscmd.
# Stub subprocess.run (what syscmd calls) so the real syscmd layer is exercised.

def test_carp_states_maps_iface_and_vhid_to_role(monkeypatch):
    text = ("em0: flags=8843\n\tcarp: MASTER vhid 149 advbase 1 advskew 0\n"
            "em1: flags=8843\n\tcarp: BACKUP vhid 20 advbase 1 advskew 100\n")
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=text))
    assert status.live_carp_roles() == {("em0", "149"): "MASTER", ("em1", "20"): "BACKUP"}


def test_carp_states_empty_when_ifconfig_unavailable(monkeypatch):
    # ifconfig probe fails -> syscmd.ifconfig returns None -> no roles, not a crash.
    def boom(*_a, **_k):
        raise OSError("no ifconfig")
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    assert not status.live_carp_roles()


def test_carp_demotion_parses_counter(monkeypatch):
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="2\n"))
    assert status.carp_demotion() == 2


def test_carp_demotion_can_be_negative(monkeypatch):
    # A demotion that was undone twice leaves the counter below zero.
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="-240\n"))
    assert status.carp_demotion() == -240


def test_carp_demotion_none_on_nonzero_exit(monkeypatch):
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=1, stdout=""))
    assert status.carp_demotion() is None


def test_carp_demotion_none_on_garbled_value(monkeypatch):
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="not-an-int\n"))
    assert status.carp_demotion() is None


def test_carp_demotion_none_on_launch_failure(monkeypatch):
    # sysctl could not be launched -> syscmd.run returns None -> the `res is None`
    # guard arm (distinct from the non-zero-exit arm), no AttributeError.
    def boom(*_a, **_k):
        raise OSError("no sysctl")
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    assert status.carp_demotion() is None


def test_carp_states_includes_init_and_ignores_non_carp(monkeypatch):
    # INIT is a real role (docstring lists MASTER/BACKUP/INIT); non-CARP lines are skipped.
    text = ("em0: flags\n\tcarp: INIT vhid 30 advbase 1 advskew 0\n"
            "em1: flags\n\tstatus: active\n")
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=text))
    assert status.live_carp_roles() == {("em0", "30"): "INIT"}


def test_carp_states_empty_when_no_carp_interfaces(monkeypatch):
    # ifconfig succeeds but the box has no CARP configured -> {} (distinct from the
    # ifconfig-unavailable case), never a crash.
    monkeypatch.setattr(syscmd.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="em0: flags\n\tstatus: active\n"))
    assert not status.live_carp_roles()


# ---- iface_descriptions: device -> friendly OPNsense name, parsed from config.xml.

def test_iface_names_maps_device_to_descr(tmp_path, monkeypatch):
    xml = tmp_path / "config.xml"
    xml.write_text(
        "<opnsense><interfaces>"
        "<wan><if>igb0</if><descr>WAN</descr></wan>"
        "<lan><if>igb1</if><descr></descr></lan>"      # blank descr -> the tag, upper-cased
        "<opt1><descr>no if element</descr></opt1>"    # no <if> -> skipped
        "</interfaces></opnsense>")
    monkeypatch.setattr(status, "CONFIG_XML", str(xml))
    assert status.iface_descriptions() == {"igb0": "WAN", "igb1": "LAN"}


def test_iface_names_empty_on_malformed_xml(tmp_path, monkeypatch):
    bad = tmp_path / "config.xml"
    bad.write_text("<opnsense><interfaces>")           # unclosed -> ParseError
    monkeypatch.setattr(status, "CONFIG_XML", str(bad))
    assert not status.iface_descriptions()


def test_iface_names_empty_when_file_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(status, "CONFIG_XML", str(tmp_path / "nope.xml"))   # OSError
    assert not status.iface_descriptions()


def test_iface_names_empty_without_interfaces_section(tmp_path, monkeypatch):
    xml = tmp_path / "config.xml"
    xml.write_text("<opnsense></opnsense>")            # find('interfaces') -> None
    monkeypatch.setattr(status, "CONFIG_XML", str(xml))
    assert not status.iface_descriptions()


# ---- live_pid: the live pid in a pidfile, or None. os.kill(pid, 0) is stubbed
# where it must succeed (signal 0 checks liveness on FreeBSD but terminates the
# process on Windows, where the tests also run).

def test_live_pid_returns_the_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "kill", lambda pid, sig: None)   # pid is alive
    pidf = tmp_path / "live.pid"
    pidf.write_text("4242")
    assert status.live_pid(str(pidf)) == 4242


def test_live_pid_none_when_process_gone(tmp_path, monkeypatch):
    def boom(pid, sig):
        raise ProcessLookupError                       # OSError: stale/foreign pid
    monkeypatch.setattr(os, "kill", boom)
    pidf = tmp_path / "stale.pid"
    pidf.write_text("999999")
    assert status.live_pid(str(pidf)) is None


def test_live_pid_none_on_missing_file(tmp_path):
    assert status.live_pid(str(tmp_path / "absent.pid")) is None   # open -> OSError


def test_live_pid_none_on_garbled_pidfile(tmp_path):
    bad = tmp_path / "bad.pid"
    bad.write_text("not-a-pid")
    assert status.live_pid(str(bad)) is None                       # int() -> ValueError


# ---- main(): wire live_carp_roles()/iface_descriptions() into read_keeper_statuses, in that order.

def test_main_maps_carp_state_and_iface_name_onto_keeper(monkeypatch, capsys):
    # main() must pass live_carp_roles() and iface_descriptions() to read_keeper_statuses in THAT
    # order, and read_keeper_statuses must key them onto the keeper by iface (and vhid). A
    # swapped arg order or a broken .get would misassign the GUI feed.
    rec = {"request": "100.64.4.7", "iface": "igb0", "chaddr": "aa",
           "vhid": "149", "follow": "1", "arpnudge": "240", "vlanpcp": "6"}
    monkeypatch.setattr(status, "read_keeper_records", lambda conffile: [rec])
    monkeypatch.setattr(status, "live_carp_roles", lambda: {("igb0", "149"): "MASTER"})
    monkeypatch.setattr(status, "iface_descriptions", lambda: {"igb0": "WAN"})
    monkeypatch.setattr(status, "carp_demotion", lambda: 0)
    monkeypatch.setattr(status, "vlan_mtag_pcp", lambda: 0)

    status.main()
    doc = json.loads(capsys.readouterr().out)
    assert doc["carp_demotion"] == 0
    assert doc["vlan_mtag_pcp"] == 0

    keeper = doc["keepers"][0]
    assert keeper["request"] == "100.64.4.7" and keeper["vhid"] == "149"
    assert keeper["carp_state"] == "MASTER"    # from live_carp_roles(), keyed by iface and vhid
    assert keeper["iface_name"] == "WAN"       # from iface_descriptions(), keyed by iface
    assert keeper["vlan_pcp"] == 6


@pytest.mark.parametrize("value, expected", [("", None), ("0", 0), ("6", 6), ("9", None)])
def test_read_keepers_vlan_priority(tmp_path, value, expected):
    # Blank (Disabled) is None; the GUI shows nothing for None and 0. A value the
    # keeper drops (outside 0-7) is shown as it runs: none.
    conf = tmp_path / "keeper.conf"
    conf.write_text(f"request=100.64.4.7|iface=igb0|chaddr=aa|vlanpcp={value}\n")
    assert status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))[0]["vlan_pcp"] == expected


def test_vlan_mtag_pcp_reads_the_sysctl(monkeypatch):
    seen = []

    def fake_run(cmd, **_k):
        seen.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout="1\n")
    monkeypatch.setattr(syscmd.subprocess, "run", fake_run)
    assert status.vlan_mtag_pcp() == 1
    assert seen[0][-1] == "net.link.vlan.mtag_pcp"


@pytest.mark.parametrize("field, expected", [("", False), ("|vmacegress=0", False), ("|vmacegress=1", True),
                                             ("|vmacegress=yes", False)])
def test_read_keepers_vmac_egress(tmp_path, field, expected):
    # Only "1" turns it on, as lease_keeper.py reads the flag; a missing key (a
    # keeper.conf from before 1.19.0) is off.
    conf = tmp_path / "keeper.conf"
    conf.write_text(f"request=100.64.4.7|iface=igb0|chaddr=aa{field}\n")
    assert status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))[0]["vmac_egress"] is expected


# ---- a heartbeat says how it is now, or it says nothing ----

def _entry_with_heartbeat(tmp_path, *, started_ago, written_ago):
    """The status of a running keeper that started and last wrote its heartbeat so many
    seconds ago (None: it has written none; negative: in the future)."""
    now = int(time.time())
    conf = tmp_path / "keeper.conf"
    conf.write_text("request=192.0.2.10|iface=vtnet0|vhid=1\n")
    pidfile = pathlib.Path(run_file(keeper_id("192.0.2.10"), "pid", str(tmp_path)))
    pidfile.write_text(f"{os.getpid()}\n", encoding="utf-8")
    os.utime(pidfile, (now - started_ago, now - started_ago))

    if written_ago is not None:
        pathlib.Path(run_file(keeper_id("192.0.2.10"), "hb", str(tmp_path))).write_text(
            f"{now - written_ago} bound=192.0.2.10 lease=1800 t1=900 t2=1575 src=server\n", encoding="utf-8")
    return status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))[0]


@pytest.mark.parametrize("started_ago, written_ago, bound_ip, stalled", [
    (3600, 30, "192.0.2.10", False),
    (30, 30, "192.0.2.10", False),         # written in the second it started
    (3600, 700, "192.0.2.10", True),       # it has stopped writing
    (60, 120, None, False),                # the lease of the run before; this one has not written yet
    (700, 800, None, True),                # and never did
    (60, None, None, False),
    (700, None, None, True),               # a keeper that never got going
    (3600, -30, "192.0.2.10", False),      # the clock was set back a little
    (-86400, -86400, "192.0.2.10", True),  # by a day: the keeper writes again at once, if it runs
    (-86400, None, None, False),           # when it started is not known
])
def test_a_heartbeat_that_says_nothing_of_now_is_not_shown(tmp_path, started_ago, written_ago, bound_ip, stalled):
    entry = _entry_with_heartbeat(tmp_path, started_ago=started_ago, written_ago=written_ago)
    assert (entry["bound_ip"], entry["stalled"]) == (bound_ip, stalled)
    assert (entry["hb_age"] is None) == (bound_ip is None)   # the page's sign that nothing was said


@pytest.mark.parametrize("written_ago, stalled", [(30, False), (700, True)])
def test_the_old_heartbeat_of_a_stopped_keeper_is_marked(tmp_path, written_ago, stalled):
    # The page and the widget say "stopped", but would else report an ARP nudge without a reply.
    conf = tmp_path / "keeper.conf"
    conf.write_text("request=192.0.2.10|iface=vtnet0|vhid=1\n")
    pathlib.Path(run_file(keeper_id("192.0.2.10"), "hb", str(tmp_path))).write_text(
        f"{int(time.time()) - written_ago} bound=192.0.2.10\n", encoding="utf-8")
    entry = status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))[0]
    assert (entry["running"], entry["stalled"]) == (False, stalled)
