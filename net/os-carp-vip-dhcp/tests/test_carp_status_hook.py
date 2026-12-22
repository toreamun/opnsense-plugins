"""The CARP service-status hook (src/etc/rc.carp_service_status.d/carpvipdhcp): the
shell script OPNsense runs to decide whether this node may hold the CARP master role.
Exit 0 = eligible, any other exit = demote this node.

Run under a real POSIX sh with the hook's system paths pointed at a temporary
directory, and a stand-in for FreeBSD's `stat -f %m` (GNU stat reads `-f` as "file
system"), so the heartbeat age is the file's mtime as on the node. Runs where a POSIX
sh is on PATH; under CI (Linux) it must run, as for test_reader_conformance.py.
"""
# pylint: disable=missing-function-docstring
import os
import shutil
import subprocess
import sys
import time

import pytest


_HERE = os.path.dirname(os.path.abspath(__file__))
_PLUGIN = os.path.join(_HERE, "..")
_HOOK = os.path.join(_PLUGIN, "src", "etc", "rc.carp_service_status.d", "carpvipdhcp")
_KEEPERCONF_SH = os.path.join(_PLUGIN, "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp",
                              "keeperconf.sh")
_HAS_SH = shutil.which("sh") is not None
_UNDER_CI = os.environ.get("CI") == "true"
pytestmark = pytest.mark.skipif(not _HAS_SH and not _UNDER_CI, reason="needs a POSIX sh")

VIP = "100.64.4.7"
HB_NAME = "carpvipdhcp-100_64_4_7.hb"
NOW = int(time.time())
BOUND_MASTER = f"{NOW} bound={VIP} lease=1800 t1=900 t2=1575 src=derived master=1 demote_now=0\n"
BACKUP = f"{NOW} bound=- lease=1800 t1=900 t2=1575 src=derived master=0 demote_now=0\n"


def _posix(path):
    return str(path).replace("\\", "/")


def _record(demote="1", request=VIP):
    return f"request={request}|iface=vtnet0|chaddr=00:00:5e:00:01:95|vhid=149|demote={demote}\n"


def _run(tmp_path, conf=None, hb=None, age=0, stat_works=True):
    """Run the hook against keeper.conf `conf` and heartbeat content `hb` (None = no
    file), the heartbeat's mtime `age` seconds old. Returns the exit code."""
    d = _posix(tmp_path)
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    if conf is not None:
        (tmp_path / "keeper.conf").write_text(conf, encoding="utf-8")
    if hb is not None:
        f = run / HB_NAME
        f.write_text(hb, encoding="utf-8")
        t = time.time() - age
        os.utime(f, (t, t))

    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stat = bindir / "stat"
    stat.write_text("#!/bin/sh\n"
                    "[ \"$1\" = -f ] && [ \"$2\" = %m ] || exit 1\n"
                    f"{'' if stat_works else 'exit 1'}\n"
                    f"exec '{_posix(sys.executable)}' -c "
                    "'import os, sys; print(int(os.stat(sys.argv[1]).st_mtime))' \"$3\"\n",
                    encoding="utf-8")
    stat.chmod(0o755)

    with open(_HOOK, encoding="utf-8") as f:
        text = f.read()
    for real, fake in (("/usr/local/etc/carpvipdhcp/keeper.conf", f"{d}/keeper.conf"),
                       ("/usr/local/opnsense/scripts/OPNsense/CarpVipDhcp/keeperconf.sh",
                        _posix(_KEEPERCONF_SH))):
        assert real in text
        text = text.replace(real, fake)
    assert "/usr/local/etc" not in text and "/var/" not in text      # nothing real is read

    # keeperconf.sh names the run directory and lets the caller point it elsewhere.
    env = dict(os.environ, PATH=f"{_posix(bindir)}{os.pathsep}{os.environ.get('PATH', '')}",
               CARPVIPDHCP_RUN_DIR=f"{d}/run")
    return subprocess.run(["sh", "-c", text], capture_output=True, text=True, check=False,
                          env=env).returncode


def test_no_keeper_conf_is_eligible(tmp_path):
    assert _run(tmp_path) == 0


def test_a_keeper_without_fail_over_on_loss_never_demotes(tmp_path):
    assert _run(tmp_path, _record(demote="0")) == 0                   # no heartbeat at all


def test_a_master_that_holds_its_lease_is_eligible(tmp_path):
    assert _run(tmp_path, _record(), BOUND_MASTER) == 0


def test_a_backup_is_eligible(tmp_path):
    assert _run(tmp_path, _record(), BACKUP) == 0


def test_a_missing_heartbeat_demotes(tmp_path):
    assert _run(tmp_path, _record()) == 1


@pytest.mark.parametrize("hb,code", [
    # The keeper's word decides, also where the role-and-lease fallback would answer
    # the opposite: a bound master told to demote, a lease-less one told it may stay.
    (f"{NOW} bound={VIP} lease=1800 t1=900 t2=1575 src=derived master=1 demote_now=1\n", 1),
    (f"{NOW} bound=- lease=1800 t1=900 t2=1575 src=derived master=1 demote_now=0\n", 0),
])
def test_the_keepers_demote_now_token_decides(tmp_path, hb, code):
    assert _run(tmp_path, _record(), hb) == code


@pytest.mark.parametrize("hb,code", [
    (f"{NOW} bound={VIP} lease=1800 t1=900 t2=1575 src=derived master=1 demote_ok=1\n", 1),
    (f"{NOW} bound=- lease=1800 t1=900 t2=1575 src=derived master=1 demote_ok=0\n", 0),
])
def test_a_daemon_that_still_writes_demote_ok_is_obeyed_the_same_way(tmp_path, hb, code):
    # During an upgrade the running daemon may be one that names the token demote_ok.
    assert _run(tmp_path, _record(), hb) == code


def test_a_mismatch_demotes_on_either_role(tmp_path):
    assert _run(tmp_path, _record(), f"{NOW} MISMATCH got=100.64.4.60 want={VIP}\n") == 1


def test_a_heartbeat_an_hour_old_demotes(tmp_path):
    assert _run(tmp_path, _record(), BOUND_MASTER, age=3601) == 1


def test_one_failed_keeper_among_several_demotes(tmp_path):
    conf = _record() + _record(request="100.64.4.8")
    assert _run(tmp_path, conf, BOUND_MASTER) == 1                    # the second has none


@pytest.mark.parametrize("hb,code", [
    (f"{NOW} bound={VIP} lease=1800 t1=900 t2=1575 src=derived master=1\n", 0),
    (f"{NOW} bound=- lease=1800 t1=900 t2=1575 src=derived master=1\n", 1),
    (f"{NOW} bound=- lease=1800 t1=900 t2=1575 src=derived master=0\n", 0),
])
def test_a_daemon_without_a_demote_token_is_judged_by_its_role_and_lease(tmp_path, hb, code):
    # During an upgrade a pre-1.14 daemon may still write the heartbeat.
    assert _run(tmp_path, _record(), hb) == code


@pytest.mark.parametrize("hb", ["", "\n", "   \n"])
def test_an_empty_heartbeat_demotes_as_a_missing_one_does(tmp_path, hb):
    # The keeper writes the file atomically, so an empty one is damage from outside (a
    # full disk, a truncation): it says nothing about the lease and must not read as fine.
    assert _run(tmp_path, _record(), hb) == 1


@pytest.mark.parametrize("age,code", [(540, 0), (660, 1)])
def test_a_stopped_or_hung_keeper_demotes_after_ten_minutes(tmp_path, age, code):
    # The longest gap a working keeper leaves between heartbeats is a failed acquire and
    # its backoff, a few minutes at worst. 600 s, the age the status banner calls stalled,
    # means the keeper is stopped or hung; an hour left a dead keeper's node eligible.
    assert _run(tmp_path, _record(), BOUND_MASTER, age=age) == code


@pytest.mark.parametrize("hb", [BACKUP, BACKUP.replace("master=0", "master=1")])
def test_a_configuration_error_demotes_on_either_role(tmp_path, hb):
    # A keeper with a configuration error sends no DHCP, so a backup in that state could
    # not take the lease if it were promoted: it must not be eligible for the master role.
    assert _run(tmp_path, _record(), hb.replace("\n", " cfgerr=1\n")) == 1


def test_a_heartbeat_whose_age_cannot_be_read_demotes(tmp_path):
    assert _run(tmp_path, _record(), BOUND_MASTER, stat_works=False) == 1


def test_a_record_does_not_take_a_field_from_the_one_before_it(tmp_path):
    # Only the first keeper asked for fail over on loss; the second has no heartbeat.
    second = "request=100.64.4.8|iface=vtnet0|chaddr=00:00:5e:00:01:96|vhid=150\n"
    assert _run(tmp_path, _record() + second, BOUND_MASTER) == 0
