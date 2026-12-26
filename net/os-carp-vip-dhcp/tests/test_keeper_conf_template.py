"""The keeper.conf template rendered by OPNsense's own template engine from a config.xml, and
read back with the reader the keeper uses. Needs the core source (OPNSENSE_CORE) and jinja2."""
# pylint: disable=missing-function-docstring
import os
import shutil
import stat
import subprocess
import sys
from xml.sax.saxutils import escape

import pytest
from keeperconf import read_keeper_records  # sys.path via conftest


_CORE = os.environ.get("OPNSENSE_CORE", "")
_TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "service", "templates")

# A process of its own: the engine's package is called `modules`. It reads the templates that
# lie beside it, so the test puts the two together.
_RENDER = """
import sys
sys.path.insert(0, sys.argv[1])
from modules.config import Config
from modules.template import Template
template = Template(sys.argv[2])
template.set_config(Config(sys.argv[3]).get())
assert template.generate('OPNsense/CarpVipDhcp')
"""

pytestmark = [pytest.mark.skipif(not _CORE, reason="needs OPNSENSE_CORE"), pytest.mark.real_time]

VIP = "192.0.2.10"
OTHER_VIP = "192.0.2.11"


def _node(tag, fields):
    return f"<{tag}>" + "".join(f"<{k}>{escape(v)}</{k}>" for k, v in fields.items()) + f"</{tag}>"


def _keeper(**fields):
    return _node("keeper", {"enabled": "1", "carpVip": VIP, "leasePolicy": "enforce",
                            "clientIdentifier": "mac", **fields})


def _vip(**fields):
    return _node("vip", {"mode": "carp", "subnet": VIP, "subnet_bits": "24", "vhid": "149",
                         "interface": "wan", **fields})


def _gateway(**fields):
    return _node("gateway_item", {"interface": "wan", "ipprotocol": "inet", "gateway": "192.0.2.1", **fields})


@pytest.fixture(name="render")
def _render(tmp_path):
    service = tmp_path / "service"
    service.mkdir()
    shutil.copytree(os.path.join(_CORE, "src", "opnsense", "service", "modules"), service / "modules")
    (service / "templates").symlink_to(_TEMPLATES)

    def render(keepers, vips=None, gateways=(), legacy_gateways=()):
        config = tmp_path / "config.xml"
        config.write_text(
            "<opnsense><OPNsense><CarpVipDhcp><keepers>" + "".join(keepers) + "</keepers></CarpVipDhcp>"
            "<Gateways>" + "".join(gateways) + "</Gateways></OPNsense>"
            "<gateways>" + "".join(legacy_gateways) + "</gateways>"
            "<virtualip>" + "".join([_vip()] if vips is None else vips) + "</virtualip>"
            "<interfaces><wan><if>vtnet0</if></wan><opt1><if>vlan0.5</if></opt1></interfaces></opnsense>",
            encoding="utf-8")
        subprocess.run([sys.executable, "-c", _RENDER, str(service), str(tmp_path), str(config)],
                       check=True, timeout=30)
        return list(read_keeper_records(str(tmp_path / "usr/local/etc/carpvipdhcp/keeper.conf")))
    return render


@pytest.mark.parametrize("directory_mode", [0o750, 0o755])
def test_only_root_and_wheel_can_read_the_file(render, tmp_path, directory_mode):
    # It can hold a login (Send Options). OPNsense 26.7.11 and later take the mode from +TARGETS;
    # older ones derive it from the directory, which the package creates as 0750.
    directory = tmp_path / "usr/local/etc/carpvipdhcp"
    directory.mkdir(parents=True)
    directory.chmod(directory_mode)
    render([_keeper()])

    mode = stat.S_IMODE((directory / "keeper.conf").stat().st_mode)

    assert mode == (0o640 if _engine_reads_a_mode() else directory_mode & ~0o111)


def _engine_reads_a_mode():
    with open(os.path.join(_CORE, "src/opnsense/service/modules/template.py"), encoding="utf-8") as source:
        return "+CHMOD" in source.read()


def test_a_keeper_with_only_what_it_must_have(render):
    assert render([_keeper()]) == [{
        "request": VIP, "iface": "vtnet0", "chaddr": "00:00:5e:00:01:95", "demote": "0", "vhid": "149",
        "follow": "0", "cidmode": "mac", "hostname": "", "arpnudge": "0", "arplistenpromisc": "0",
        "defaultroutemode": "off", "backupegress": "0", "backupegressform": "split", "backupegressgateway": "",
        "backupegressinterface": "", "backupegressprefixes": "", "vlanpcp": "", "sendopts": "", "reqopts": "",
        "vipbits": "24", "wangw": "", "minlease": "", "vmacegress": "0"}]


def test_every_setting_reaches_its_field(render):
    settings = {"hostname": "a&b", "arpNudgeInterval": "120", "arpListenPromisc": "1", "defaultRouteMode": "own",
                "backupEgress": "1", "backupEgressForm": "prefixes", "backupEgressGateway": "198.51.100.1",
                "backupEgressInterface": "opt1", "backupEgressPrefixes": "198.51.100.0/24,203.0.113.0/24",
                "vlanPriority": "6", "sendOptionsEncoded": "3c:616263", "requestOptionsEncoded": "42,43",
                "minLeaseTime": "300", "vmacEgress": "1", "chaddrOverride": "02:00:00:00:00:01"}

    record, = render([_keeper(**settings)])

    assert record == {
        "request": VIP, "iface": "vtnet0", "chaddr": "02:00:00:00:00:01", "demote": "0", "vhid": "149",
        "follow": "0", "cidmode": "mac", "hostname": "a&b", "arpnudge": "120", "arplistenpromisc": "1",
        "defaultroutemode": "own", "backupegress": "1", "backupegressform": "prefixes",
        "backupegressgateway": "198.51.100.1", "backupegressinterface": "vlan0.5",
        "backupegressprefixes": "198.51.100.0/24,203.0.113.0/24", "vlanpcp": "6", "sendopts": "3c:616263",
        "reqopts": "42,43", "vipbits": "24", "wangw": "", "minlease": "300", "vmacegress": "1"}


@pytest.mark.parametrize("policy, follow, demote", [
    ("enforce", "0", "0"), ("follow", "1", "0"), ("failover", "0", "1")])
def test_the_lease_policy_becomes_two_flags(render, policy, follow, demote):
    record, = render([_keeper(leasePolicy=policy)])
    assert (record["follow"], record["demote"]) == (follow, demote)


def test_a_keeper_that_was_never_migrated_keeps_its_identity(render):
    old = _node("keeper", {"enabled": "1", "carpVip": VIP, "vendorClass": "abc", "clientId": "01:02",
                           "followIp": "1", "demoteOnLeaseLoss": "1"})
    record, = render([old])
    assert "cidmode" not in record
    assert {k: record[k] for k in ("vendorclass", "clientid", "follow", "demote")} == {
        "vendorclass": "abc", "clientid": "01:02", "follow": "1", "demote": "1"}


@pytest.mark.parametrize("keepers, vips", [
    ([], [_vip()]),
    ([_keeper(enabled="0")], [_vip()]),
    ([_keeper()], []),
    ([_keeper()], [_vip(subnet=OTHER_VIP)]),
    ([_keeper()], [_vip(mode="ipalias")]),
    ([_keeper()], [_vip(vhid="")]),
])
def test_a_keeper_that_cannot_run_has_no_record(render, keepers, vips):
    assert not render(keepers, vips)


def test_one_keeper_that_cannot_run_does_not_stop_the_others(render):
    records = render([_keeper(carpVip="192.0.2.99"), _keeper(enabled="0"), _keeper()])
    assert [r["request"] for r in records] == [VIP]


def test_an_interface_that_does_not_exist_is_rendered_as_its_key(render):
    # The engine answers the name it was asked for. VmacEgressRules.php relies on knowing this.
    record, = render([_keeper()], [_vip(interface="opt9")])
    assert record["iface"] == "opt9"


_PEER = _keeper(carpVip=OTHER_VIP)
_PEER_VIP = _vip(subnet=OTHER_VIP, vhid="150")


@pytest.mark.parametrize("why, wangw, config", [
    ("the only gateway", "192.0.2.1", ([_keeper()], [_vip()], [_gateway()], [])),
    ("one of each family", "192.0.2.1", ([_keeper()], [_vip()],
     [_gateway(), _gateway(ipprotocol="inet6", gateway="2001:db8::1")], [])),
    ("another interface's", "", ([_keeper()], [_vip()], [_gateway(interface="opt1")], [])),
    ("two gateways", "", ([_keeper()], [_vip()], [_gateway(), _gateway(gateway="192.0.2.2")], [])),
    ("the other is disabled", "192.0.2.1", ([_keeper()], [_vip()],
     [_gateway(), _gateway(gateway="192.0.2.2", disabled="1")], [])),
    ("a leftover in the old list", "192.0.2.1", ([_keeper()], [_vip()], [_gateway()], [_gateway(gateway="192.0.2.3")])),
    ("only the old list", "192.0.2.3", ([_keeper()], [_vip()], [], [_gateway(gateway="192.0.2.3")])),
    ("a second keeper on the interface", "", ([_keeper(), _PEER], [_vip(), _PEER_VIP], [_gateway()], [])),
    ("a disabled second keeper", "192.0.2.1", ([_keeper(), _keeper(carpVip=OTHER_VIP, enabled="0")],
     [_vip(), _PEER_VIP], [_gateway()], [])),
    ("a second keeper elsewhere", "192.0.2.1", ([_keeper(), _PEER],
     [_vip(), _vip(subnet=OTHER_VIP, interface="opt1")], [_gateway()], [])),
])
def test_the_gateway_a_following_keeper_may_move(render, why, wangw, config):
    record = render(*config)[0]
    assert (record["request"], record["wangw"]) == (VIP, wangw), why
