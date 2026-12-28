"""lease_keeper.main(): keeper.conf, the command line, the pidfile guard, and the
agreement between the model, the status page and the daemon."""
# pylint: disable=protected-access, missing-function-docstring
import logging
import os
import pathlib
import re
import subprocess
import sys
from logging.handlers import RotatingFileHandler
from xml.etree import ElementTree

import lease_keeper
import pytest
import status
from conftest import CHADDR_STR
from leasekeeper.constants import ARP_NUDGE_INTERVAL_MIN, MIN_LEASE_TIME_DEFAULT, ExitCode
from leasekeeper.dhcp.codec import outbound_option_problem
from leasekeeper.dhcp.identity import fmt_client_id, identity_options


def _stub_main(monkeypatch, keeper_cls, *argv_extra, iface_args=True):
    """Wire lease_keeper.main() for a spy test on a non-FreeBSD host: a fake Keeper,
    a runnable capture backend, no-op signal wiring (with the POSIX-only SIGUSR
    numbers faked in), and a synthetic argv (with --iface/--chaddr unless iface_args is
    False)."""
    monkeypatch.setattr(lease_keeper, "_setup_logging", lambda _logfile: None)
    monkeypatch.setattr(lease_keeper, "Keeper", keeper_cls)
    monkeypatch.setattr(lease_keeper.BpfCapture, "unavailable_reason", staticmethod(lambda: None))

    # No ng_patch in a non-FreeBSD kernel: what kldstat would answer, without running it.
    monkeypatch.setattr(sys.modules["leasekeeper.host.vmac"], "_patch_module_loaded", lambda: False)
    monkeypatch.setattr(lease_keeper.signal, "signal", lambda *_a: None)
    monkeypatch.setattr(lease_keeper.signal, "SIGUSR1", 30, raising=False)
    monkeypatch.setattr(lease_keeper.signal, "SIGUSR2", 31, raising=False)

    ident = ["--iface", "eth0", "--chaddr", CHADDR_STR] if iface_args else []
    monkeypatch.setattr("sys.argv", [
        "lease_keeper", *ident, "--pidfile", "", "--hbfile", "", "--logfile", "", *argv_extra])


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

    _stub_main(monkeypatch, _FakeKeeper)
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

    _stub_main(monkeypatch, _FakeKeeper, "--once")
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
    side effects; returns `built`, which receives the Keeper's args and
    kwargs (stays empty when it was never built)."""
    built = {}

    class _SpyKeeper:
        def __init__(self, *a, **k):
            built["args"], built["kwargs"] = a, k

        def wake_fileno(self):
            return 7

        def run(self):
            return 0

        def claim_once(self):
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

    _stub_main(monkeypatch, _SpyKeeper, *argv, iface_args=iface_args)
    monkeypatch.setattr(lease_keeper, "withdraw_unless_master", lambda *_a: None)   # no route(8)
    monkeypatch.setattr(lease_keeper, "VmacEgress", _SpyVmac)
    monkeypatch.setattr(lease_keeper.signal, "set_wakeup_fd", lambda _fd: None)
    return built


def _conf_main(monkeypatch, tmp_path, conf_text, *argv):
    """Run lease_keeper.main() the way rc.d starts it (--conf, no settings on the
    command line) with a spy Keeper; returns (exit code, built as in _spy_main)."""
    conf = tmp_path / "keeper.conf"
    conf.write_text(conf_text)
    built = _spy_main(monkeypatch, "--conf", str(conf), *argv)
    return lease_keeper.main(), built


def test_main_reads_its_settings_from_keeper_conf(monkeypatch, tmp_path):
    # rc.d passes only the id: every setting, the DHCP identity included, comes from the
    # keeper's own keeper.conf record, so none of it is on the command line (ps).
    rc, built = _conf_main(monkeypatch, tmp_path, "# header\n" + _CONF_LINE + "\n",
                           "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["args"][:3] == ("vtnet0", "00:00:5e:00:01:fe", "100.64.4.7")
    k = built["kwargs"]
    assert (k["vhid"], k["follow_enabled"], k["arp_nudge_interval"], k["arp_listen_promisc"]) == (
        "254", True, 120, False)
    assert (k["vendor_class"], k["client_id"], k["hostname"]) == (None, "mac", "fw1")
    assert k["default_route_mode"] == "enforce"
    assert k["backup_egress_config"].enabled and k["backup_egress_config"].gateway == "10.0.0.1"
    assert k["backup_egress_config"].peer_iface is None and k["backup_egress_config"].prefixes == ()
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


def test_main_command_line_wins_over_keeper_conf(monkeypatch, tmp_path):
    # A manual run can override one setting without editing keeper.conf.
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE, "--keeper-id", "100_64_4_7",
                           "--client-id=other", "--arp-nudge", "30", "--vlan-pcp", "3")
    assert rc == 0
    assert built["kwargs"]["client_id"] == "other" and built["kwargs"]["arp_nudge_interval"] == 30
    assert built["kwargs"]["vlan_pcp"] == 3
    assert built["kwargs"]["hostname"] == "fw1"   # the rest still from the record


@pytest.mark.parametrize("argv", [["--chaddr", "00:00:5e:00:01"], ["--chaddr", CHADDR_STR, "--eth-src", "nonsense"]])
def test_main_with_an_invalid_mac_is_a_config_error(monkeypatch, caplog, argv):
    built = _spy_main(monkeypatch, "--iface", "eth0", *argv)
    assert lease_keeper.main() == ExitCode.CONFIG_ERROR
    assert "args" not in built and "MAC address" in caplog.text


@pytest.fixture(name="file_handler")
def _file_handler(monkeypatch, tmp_path):
    """The file handler _setup_logging makes, with the root logger as it was afterwards."""
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    level = root.level
    lease_keeper._setup_logging(str(tmp_path / "keeper.log"))
    [handler] = [h for h in root.handlers if isinstance(h, RotatingFileHandler)]
    yield handler
    handler.close()
    root.setLevel(level)   # not by monkeypatch: the loggers cache the level they use


def test_the_log_file_rotates_and_keeps_old_files(file_handler):
    # A size or a count of 0 would let the file grow for ever, or lose the history at each turn.
    assert file_handler.maxBytes == lease_keeper.LOG_MAX_BYTES > 0
    assert file_handler.backupCount == lease_keeper.LOG_BACKUP_COUNT > 0


def test_the_log_file_gets_the_debug_lines(file_handler):
    # The Log page can show them without a restart of the keeper.
    lease_keeper.LOG.debug("a detail")
    assert "DEBUG a detail" in pathlib.Path(file_handler.baseFilename).read_text(encoding="utf-8")


@pytest.mark.real_time   # a real start of the program
def test_an_unexpected_fault_at_the_start_is_in_the_keepers_log(tmp_path):
    # daemon(8) sends stderr to /dev/null: without this the keeper restarts over and over, and nothing says why.
    conf, log = tmp_path / "keeper.conf", tmp_path / "keeper.log"
    conf.write_bytes(b"request=192.0.2.10|hostname=\xff\n")

    res = subprocess.run([sys.executable, lease_keeper.__file__, "--conf", str(conf), "--keeper-id", "192_0_2_10",
                          "--logfile", str(log)], capture_output=True, text=True, check=False, timeout=30)

    assert res.returncode == 1 and "UnicodeDecodeError" in res.stderr
    text = log.read_text(encoding="utf-8")
    assert "CRITICAL unexpected error" in text and "UnicodeDecodeError" in text


def test_main_empty_and_zero_fields_mean_not_set(monkeypatch, tmp_path):
    # An empty value means "not set" (the option keeps its default) and a flag is on
    # only for "1".
    line = "request=100.64.4.7|iface=vtnet0|chaddr=00:00:5e:00:01:fe|follow=0|cidmode=|arpnudge="
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    k = built["kwargs"]
    assert (k["follow_enabled"], k["client_id"], k["arp_nudge_interval"]) == (False, None, 0)
    assert k["default_route_mode"] == "off" and not k["backup_egress_config"].enabled


@pytest.mark.parametrize("flag_key, read", [
    ("follow", lambda k: k["follow_enabled"]),
    ("arplistenpromisc", lambda k: k["arp_listen_promisc"]),
    ("backupegress", lambda k: k["backup_egress_config"].enabled),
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
    template = os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "service",
                            "templates", "OPNsense", "CarpVipDhcp", "keeper.conf")
    with open(template, encoding="utf-8") as f:
        emitted = set(re.findall(r"(\w+)=\{\{", f.read()))
    assert {"request", "cidmode", "demote"} <= emitted      # the regex itself still matches
    assert set(lease_keeper._CONF_VALUE_DESTS) | set(lease_keeper._CONF_FLAG_DESTS) | {"demote"} == emitted


def test_the_exit_codes_keep_their_numbers():
    # The numbers show in daemon(8)'s log and to whoever starts a keeper by hand;
    # daemon(8) -r restarts the child whatever the status (etc/rc.d/carpvipdhcp).
    assert {code.name: int(code) for code in ExitCode} == {
        "OK": 0, "NOT_BOUND": 1, "CONFIG_ERROR": 2, "CAPTURE_UNAVAILABLE": 3,
        "ALREADY_RUNNING": 4, "PIDFILE_ERROR": 5, "NO_RECORD": 6}


@pytest.mark.parametrize("conf_text", ["", "# only a comment\n",
                                       _CONF_LINE.replace("100.64.4.7", "100.64.4.8"), None])
def test_main_missing_record_exits_for_a_retry(monkeypatch, tmp_path, conf_text):
    # configd rewrites keeper.conf by truncating it first, so a respawn can find the
    # file empty (or, None here, absent): exit with the dedicated code (daemon(8)
    # restarts the child) and build nothing.
    conf = tmp_path / "keeper.conf"
    if conf_text is not None:
        conf.write_text(conf_text)
    built = _spy_main(monkeypatch, "--conf", str(conf), "--keeper-id", "100_64_4_7")
    with pytest.raises(SystemExit) as exc:
        lease_keeper.main()
    assert exc.value.code == ExitCode.NO_RECORD
    assert not built


@pytest.mark.parametrize("argv", [("--conf", "keeper.conf"), ("--keeper-id", "100_64_4_7")])
def test_main_conf_and_keeper_id_go_together(monkeypatch, argv):
    built = _spy_main(monkeypatch, *argv)
    with pytest.raises(SystemExit) as exc:
        lease_keeper.main()
    assert exc.value.code == ExitCode.CONFIG_ERROR and not built


def test_main_invalid_mode_in_conf_falls_back_with_a_warning(monkeypatch, tmp_path, caplog):
    line = _CONF_LINE.replace("defaultroutemode=enforce", "defaultroutemode=bogus").replace(
        "backupegressform=split", "backupegressform=bogus")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0
    assert built["kwargs"]["default_route_mode"] == "off"
    assert built["kwargs"]["backup_egress_config"].form == "split"
    assert "unknown default-route mode 'bogus'" in caplog.text
    assert "unknown backup-egress form 'bogus'" in caplog.text


def test_main_runs_with_an_older_supervisors_full_command_line(monkeypatch):
    # A daemon(8) supervisor started by an older version respawns this script with
    # every setting on its command line (and --capture-backend); until the upgrade
    # restarts it, that must still run with the same settings.
    built = _spy_main(
        monkeypatch, "--request", "100.64.4.7", "--vhid", "254", "--follow",
        "--client-id=user@isp", "--arp-nudge", "120", "--default-route-mode=enforce",
        "--backup-egress", "--backup-egress-form=prefixes", "--backup-egress-prefixes", "1.0.0.0/8",
        "--capture-backend", "bpf", iface_args=True)
    assert lease_keeper.main() == 0
    k = built["kwargs"]
    assert (k["vhid"], k["follow_enabled"], k["client_id"], k["arp_nudge_interval"]) == ("254", True, "user@isp", 120)
    assert k["default_route_mode"] == "enforce"
    assert k["backup_egress_config"].form == "prefixes" and k["backup_egress_config"].prefixes == ("1.0.0.0/8",)


def test_main_invalid_arp_nudge_in_conf_turns_the_nudge_off(monkeypatch, tmp_path, caplog):
    # Only reachable via a hand-edited config.xml: fall back to off with a warning
    # rather than crash-loop the supervised daemon.
    line = _CONF_LINE.replace("arpnudge=120", "arpnudge=soon")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["kwargs"]["arp_nudge_interval"] == 0
    assert "invalid ARP nudge interval" in caplog.text


def test_main_without_conf_still_needs_iface_and_chaddr(monkeypatch):
    # Manual runs without --conf keep the old CLI; with no interface/chaddr at all the
    # daemon refuses to start.
    built = _spy_main(monkeypatch)
    with pytest.raises(SystemExit) as exc:
        lease_keeper.main()
    assert exc.value.code == 2 and not built


def _model_field(name):
    """The field `name` of the keeper model (CarpVipDhcp.xml)."""
    model = os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "mvc", "app",
                         "models", "OPNsense", "CarpVipDhcp", "CarpVipDhcp.xml")
    field = ElementTree.parse(model).getroot().find(f".//{name}")
    assert field is not None, name
    return field


def _model_text(field, tag):
    text = field.findtext(tag)
    assert text is not None, tag
    return text


def test_model_client_identifier_choices_match_the_daemon():
    # The model's Client identifier choices (and its default for new keepers) must be
    # exactly the cidmode values the daemon knows, or a keeper would start with a
    # configuration error instead of its identity.
    field = _model_field("clientIdentifier")
    assert field.get("type") == "OptionField"
    assert _model_text(field, "Default") == "default"
    assert tuple(choice.tag for choice in field.findall("OptionValues/*")) == lease_keeper.keeperconf.CLIENT_ID_MODES


def test_model_minimum_lease_time_matches_the_daemon():
    # The page refuses what the daemon would refuse, and a new keeper starts with the
    # daemon's own default.
    field = _model_field("minLeaseTime")
    allowed = range(int(_model_text(field, "MinimumValue")), int(_model_text(field, "MaximumValue")) + 1)
    assert allowed == lease_keeper._CONF_INT_RULES["min_lease_time"][1]
    assert int(_model_text(field, "Default")) == MIN_LEASE_TIME_DEFAULT


def test_model_arp_nudge_floor_is_the_daemons():
    # The page tells the operator what the daemon raises a short interval to.
    message = _model_text(_model_field("arpNudgeInterval"), "ValidationMessage")
    raised_to = re.search(r"raised to (\d+)", message)
    assert raised_to is not None and raised_to.group(1) == str(ARP_NUDGE_INTERVAL_MIN)


def test_model_vlan_priorities_are_the_daemons():
    options = _model_field("vlanPriority").find("OptionValues")
    assert options is not None
    assert sorted(int(o.get("value", "")) for o in options) == list(lease_keeper.VLAN_PCP_VALUES)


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
    (keeper.request_options_report), and the 61 it then sends."""
    id_opts = identity_options(kwargs["vendor_class"], kwargs["client_id"], kwargs["hostname"],
                               "00:00:5e:00:01:fe")
    problem = kwargs["config_error"] or outbound_option_problem(id_opts, kwargs["send_opts"])
    sent = [value for code, value in [*id_opts, *kwargs["send_opts"]] if code == 61]
    return problem, sent[0] if sent else None


@pytest.mark.parametrize("fields", _AGREEMENT_RECORDS)
def test_status_page_agrees_with_the_daemon(monkeypatch, tmp_path, fields):
    # The status page shows "invalid" for exactly what the daemon refuses, "none"
    # when it sends no option 61, and otherwise the option 61 it sends.
    base = "request=100.64.4.7|iface=vtnet0|chaddr=00:00:5e:00:01:fe|vhid=254|hostname=fw1"
    line = f"{base}|{fields}" if fields else base
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7")
    assert rc == 0

    rec = dict(field.split("=", 1) for field in line.split("|"))
    problem, sent = _daemon_identity(built["kwargs"])
    if problem is not None:
        assert status.client_id_label(rec) == "invalid" and status.send_options_label(rec) == "invalid"
    else:
        assert status.client_id_label(rec) == fmt_client_id(sent)
        assert status.send_options_label(rec) != "invalid"


def test_main_explicit_client_id_wins_over_the_choice(monkeypatch, tmp_path):
    # A manual run or an older supervisor's command line still sets the client-id.
    line = _CONF_LINE.replace("cidmode=default", "cidmode=none")
    rc, built = _conf_main(monkeypatch, tmp_path, line, "--keeper-id", "100_64_4_7", "--client-id=isp-login")
    assert rc == 0 and built["kwargs"]["client_id"] == "isp-login"


def test_enum_args_accept_unknown_value_without_argparse_rejection():
    # The two enum args deliberately carry NO argparse `choices`: a bad value must
    # PARSE (main() coerces it to a safe default), not exit 2 -- which daemon(8) -r
    # would turn into a crash loop. This pins the contract the coerce tests assume,
    # so a future re-add of choices= (which those tests would not catch) fails here.
    a = lease_keeper._build_arg_parser().parse_args(
        ["--iface", "eth0", "--chaddr", CHADDR_STR, "--request", "100.64.4.7",
         "--default-route-mode", "bogus", "--backup-egress-form", "bogus"])
    assert a.default_route_mode == "bogus"
    assert a.backup_egress_form == "bogus"


def test_split_prefixes_accepts_commas_and_whitespace():
    # the model mask and docs allow both separators; a space-separated list must not
    # collapse into one invalid token (which would install neither route).
    both = ("192.0.2.0/24", "198.51.100.0/24")
    assert lease_keeper._split_prefixes("192.0.2.0/24 198.51.100.0/24") == both   # spaces
    assert lease_keeper._split_prefixes("192.0.2.0/24,198.51.100.0/24") == both   # commas
    assert lease_keeper._split_prefixes("192.0.2.0/24, 198.51.100.0/24") == both  # mixed
    assert not lease_keeper._split_prefixes("") and not lease_keeper._split_prefixes(None)


@pytest.mark.parametrize("argv, withdraws, tears_down", [
    (("--vhid", "254"), True, True),              # a service with a vhid: both
    ((), False, True),                            # no vhid: no default to own, but a node may be left
    (("--vhid", "254", "--once"), False, False),  # --once is a wiring test: touches neither
])
def test_main_cleans_up_after_a_predecessor_only_as_a_service(monkeypatch, argv, withdraws, tears_down):
    built = _spy_main(monkeypatch, "--request", "100.64.4.7", *argv, iface_args=True)
    withdrawn = []
    monkeypatch.setattr(lease_keeper, "withdraw_unless_master", lambda *_a: withdrawn.append(True))

    assert lease_keeper.main() == 0
    assert bool(withdrawn) is withdraws
    assert ("teardown" in built["vmac"]) is tears_down


def test_duplicate_start_guards_before_any_withdraw(monkeypatch):
    # Regression: the startup fail-stop withdraw must run AFTER the single-instance
    # guard, so a duplicate start (pidfile held by the live owner) exits "already
    # running" WITHOUT deleting the owner's live default. Assert the guard fires and
    # no withdraw happens before it.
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


@pytest.mark.parametrize("fields, enabled", [("|vmacegress=1", True), ("|vmacegress=0", False), ("", False)])
def test_main_vmac_egress_from_keeper_conf_and_the_startup_sweep(monkeypatch, tmp_path, fields, enabled):
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE + fields, "--keeper-id", "100_64_4_7")
    assert rc == 0

    # One VmacEgress on the keeper's identity: the startup fail-stop runs its leftover
    # sweep (kept on a master; off removes only a leftover node), then the Keeper gets it.
    assert built["vmac"]["args"] == ("vtnet0", "00:00:5e:00:01:fe", "254")
    assert built["vmac"]["kwargs"] == {"enabled": enabled, "shared_iface": False}
    assert built["kwargs"]["vmac_egress"] is built["vmac"]["self"]
    _probe, kw = built["vmac"]["teardown"]
    assert kw == {"remove_leftover": True}


def test_main_sees_another_keeper_on_the_same_interface(monkeypatch, tmp_path):
    other = _CONF_LINE.replace("request=100.64.4.7", "request=100.64.9.9").replace("vhid=254", "vhid=7")
    elsewhere = other.replace("iface=vtnet0", "iface=vtnet1")
    for lines, shared in (([_CONF_LINE], False), ([_CONF_LINE, other], True), ([_CONF_LINE, elsewhere], False)):
        rc, built = _conf_main(monkeypatch, tmp_path, "\n".join(lines) + "\n", "--keeper-id", "100_64_4_7")
        assert rc == 0 and built["vmac"]["kwargs"]["shared_iface"] is shared
        assert built["kwargs"]["shared_iface"] is shared      # the follow policy's gateway rule


def test_main_runs_the_vmac_startup_sweep_without_a_vhid(monkeypatch, tmp_path):
    # The route fail-stop needs a vhid; the vmac sweep does not (a predecessor's node may
    # be there). Not for --once.
    rc, built = _conf_main(monkeypatch, tmp_path, _CONF_LINE.replace("vhid=254", "vhid="),
                           "--keeper-id", "100_64_4_7")
    assert rc == 0 and built["vmac"]["teardown"][1] == {"remove_leftover": True}
