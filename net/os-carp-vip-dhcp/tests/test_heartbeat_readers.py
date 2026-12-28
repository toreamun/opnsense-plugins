"""The heartbeat line has one writer (leasekeeper/heartbeat.py) and three readers:
status.py, the status banner (CarpVipDhcpStatus.php) and the CARP eligibility hook
(rc.carp_service_status.d). The readers' own tests feed them lines written by hand;
here they read what the writer writes, and every token a reader looks for must be one
the writer writes, so a token renamed on one side fails.
"""
# pylint: disable=missing-function-docstring
import os
import re
import shutil

import pytest
import status  # sys.path via conftest
from leasekeeper.heartbeat import Heartbeat, heartbeat_line, mismatch_line
from test_carp_status_hook import VIP, _record, _run


_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(_HERE, "..", "src")
_PHP = os.path.join(_SRC, "opnsense", "mvc", "app", "library", "OPNsense", "System", "Status",
                    "CarpVipDhcpStatus.php")
_HOOK = os.path.join(_SRC, "etc", "rc.carp_service_status.d", "carpvipdhcp")
NOW = 1_797_000_000


def _hb(**kw):
    fields = {"written_at": NOW, "bound_ip": VIP, "lease": 1800, "t1": 900, "t2": 1575, "src": "server",
              "master": True, "demote_now": False, "nudge": (NOW - 10, NOW - 20, "192.0.2.1"),
              "vlan_pcp_error": "EPERM", "has_config_error": True, "vip_missing": True, "vmac": "refused:hooks-taken"}
    return Heartbeat(**{**fields, **kw})


def _tokens(line):
    return {part.partition("=")[0] for part in line.split()[1:]}


WRITTEN = _tokens(heartbeat_line(_hb())) | _tokens(mismatch_line(NOW, "192.0.2.9", VIP))


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _php_tokens():
    # The literals the banner searches a heartbeat for: strpos($heartbeat, '...') and
    # preg_match('/.../', $heartbeat).
    text = _read(_PHP)
    literals = re.findall(r"strpos\(\$heartbeat, (?:'([^']*)'|\"([^\"]*)\")", text) + \
        re.findall(r"preg_match\((?:'|\")/([^/]*)/(?:'|\"), \$heartbeat", text)
    literals = [part for found in literals for part in (found if isinstance(found, tuple) else (found,)) if part]
    return _literal_tokens(literals)


def _hook_tokens():
    # The case patterns the hook matches a heartbeat with: *" token=..."* or *TOKEN*
    text = _read(_HOOK)
    return _literal_tokens(re.findall(r'\*"([^"]*)"\*', text) + re.findall(r"\*([A-Z]{3,})\*", text))


def _literal_tokens(literals):
    tokens = set()
    for literal in literals:
        literal = literal.replace("\\b", " ")     # a regex word boundary is not part of a token
        tokens.update(re.findall(r"([a-z][a-z0-9_]*)=", literal))
        tokens.update(re.findall(r"\b[A-Z]{3,}\b", literal))
    return tokens


# Tokens a reader still matches only for a daemon from an older release that may keep
# running through an upgrade until the keeper restarts. Each names its current token.
FORMER = {"demote_ok": "demote_now"}


def test_each_former_token_has_a_current_one_the_writer_writes():
    assert not set(FORMER) & WRITTEN
    assert set(FORMER.values()) <= WRITTEN


@pytest.mark.parametrize("reader, tokens", [
    ("status.py", lambda: set(status._HEARTBEAT_TOKEN_PARSERS) | {"MISMATCH"}),  # pylint: disable=protected-access
    ("CarpVipDhcpStatus.php", _php_tokens),
    ("rc.carp_service_status.d", _hook_tokens),
])
def test_every_token_a_reader_looks_for_is_one_the_writer_writes(reader, tokens):
    looked_for = tokens()
    assert looked_for, f"{reader}: no tokens found (the extraction drifted from the code)"
    unknown = looked_for - WRITTEN - set(FORMER)
    assert not unknown, f"{reader} looks for {sorted(unknown)}, never written"


def test_status_reads_every_token_but_the_role():
    # The role and the demotion request are the CARP hook's: status.py takes the live
    # role from ifconfig (heartbeat_line's docstring).
    read = set(status._HEARTBEAT_TOKEN_PARSERS) | {"MISMATCH"}  # pylint: disable=protected-access
    assert WRITTEN - read == {"master", "demote_now"}


def test_status_reads_the_line_the_writer_writes():
    got = status.parse_heartbeat_text(heartbeat_line(_hb()))
    assert got["hb_epoch"] == NOW
    assert (got["bound_ip"], got["lease_seconds"], got["t1"], got["t2"], got["timing_source"]) == \
        (VIP, 1800, 900, 1575, "server")
    assert (got["nudge_epoch"], got["arp_reply_epoch"], got["nudge_gateway"]) == (NOW - 10, NOW - 20, "192.0.2.1")
    assert (got["vlan_pcp_error"], got["config_error"], got["vip_missing"]) == ("EPERM", True, True)
    assert (got["vmac_state"], got["vmac_reason"]) == ("refused", "hooks-taken")
    assert got["mismatch"] is False

    bare = _hb(bound_ip=None, nudge=None, vlan_pcp_error=None, has_config_error=False, vip_missing=False, vmac=None)
    unbound = status.parse_heartbeat_text(heartbeat_line(bare))
    assert unbound["bound_ip"] is None and unbound["config_error"] is False
    assert unbound["vip_missing"] is False
    assert unbound["vmac_state"] is None and unbound["vlan_pcp_error"] is None

    mismatch = status.parse_heartbeat_text(mismatch_line(NOW, "192.0.2.9", VIP))
    assert (mismatch["mismatch"], mismatch["mismatch_got"], mismatch["mismatch_want"]) == (True, "192.0.2.9", VIP)


@pytest.mark.skipif(not shutil.which("sh") and os.environ.get("CI") != "true", reason="needs a POSIX sh")
@pytest.mark.parametrize("line, code", [
    (heartbeat_line(_hb(has_config_error=False)), 0),    # master holding its lease
    (heartbeat_line(_hb(has_config_error=False, demote_now=True)), 1),  # asks for the demotion
    (heartbeat_line(_hb(has_config_error=False, master=False, bound_ip=None)), 0),  # a backup
    (heartbeat_line(_hb()), 1),                          # a configuration error
    (mismatch_line(NOW, "192.0.2.9", VIP), 1),
], ids=["held", "demote", "backup", "cfgerr", "mismatch"])
def test_the_carp_hook_judges_the_lines_the_writer_writes(tmp_path, line, code):
    assert _run(tmp_path, conf=_record(), hb=line) == code


def _stale_limit(path, pattern):
    with open(path, encoding="utf-8") as f:
        (value,) = re.findall(pattern, f.read(), re.MULTILINE)
    return int(value)


def test_the_readers_agree_on_when_a_heartbeat_is_stale():
    # The banner, the CARP eligibility hook and status.py each hold the age past
    # which a heartbeat counts as stale; a node the hook demotes must not look healthy
    # on the page, or the reverse.
    limits = {
        "banner": _stale_limit(_PHP, r"const HEARTBEAT_STALE_SECS = (\d+);"),
        "hook": _stale_limit(_HOOK, r"^HEARTBEAT_STALE_SECS=(\d+)$"),
        "status.py": status.HEARTBEAT_STALE_SECS,
    }
    assert len(set(limits.values())) == 1, limits


def test_the_banner_and_the_status_page_count_the_same_missed_nudges():
    # Same number of nudge intervals before the gateway counts as silent; each has its
    # own floor. With a fixed limit the banner alerted while the page said confirmed.
    health = os.path.join(_SRC, "opnsense", "mvc", "app", "models", "OPNsense", "CarpVipDhcp", "KeeperHealth.php")
    intervals = _stale_limit(health, r"const ARP_REPLY_STALE_NUDGE_INTERVALS = (\d+);")
    assert intervals == status.ARP_CONFIRM_NUDGE_INTERVALS
    assert "KeeperHealth::arpReplyStaleSecs($nudgeInterval)" in _read(_PHP)
