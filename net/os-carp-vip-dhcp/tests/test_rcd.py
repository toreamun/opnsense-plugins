"""The rc.d service script run under sh with a fake daemon(8): what start and stop report
when a keeper did not start or did not stop."""
# pylint: disable=missing-function-docstring
import os
import subprocess

import pytest


_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
_SCRIPTS = os.path.join(_SRC, "opnsense", "scripts", "OPNsense", "CarpVipDhcp")
_RUN_RC_COMMAND = """load_rc_config() { :; }
run_rc_command() { eval "\\${$1_cmd}"; }
"""
_RECORDS = ("request=192.0.2.10|iface=vtnet0|chaddr=00:00:5e:00:01:01\n"
            "request=192.0.2.20|iface=vtnet1|chaddr=00:00:5e:00:01:02\n")


def _rcd(tmp_path, *args, daemon_exit=0, conf: str | None = _RECORDS, prelude=""):
    """Run rc.d with `args`. Every system path points into tmp_path; the fake daemon logs
    its command line and exits with daemon_exit."""
    with open(os.path.join(_SRC, "etc", "rc.d", "carpvipdhcp"), encoding="utf-8") as f:
        script = f.read()

    daemon = tmp_path / "daemon"
    daemon.write_text(f'#!/bin/sh\necho "$@" >> "{tmp_path}/daemon.log"\nexit {daemon_exit}\n')
    daemon.chmod(0o755)
    keeper_conf = tmp_path / "keeper.conf"
    if conf is not None:
        keeper_conf.write_text(conf)
    for path, replacement in ((". /etc/rc.subr", _RUN_RC_COMMAND + prelude),
                              ("/usr/local/opnsense/scripts/OPNsense/CarpVipDhcp", _SCRIPTS),
                              ("/usr/sbin/daemon", str(daemon)),
                              ("/usr/local/etc/carpvipdhcp/keeper.conf", str(keeper_conf))):
        assert path in script
        script = script.replace(path, replacement)

    # kldstat fails: no patch module, so a stop of all keepers has no rewrite to remove.
    env = {**os.environ, "CARPVIPDHCP_RUN_DIR": str(tmp_path), "CARPVIPDHCP_KLDSTAT": "false"}
    return subprocess.run(["sh", "-c", script, "carpvipdhcp", *args], env=env, capture_output=True,
                          text=True, check=False, timeout=30)


def _launches(tmp_path):
    log = tmp_path / "daemon.log"
    return log.read_text().splitlines() if log.exists() else []


def test_start_launches_every_keeper(tmp_path):
    res = _rcd(tmp_path, "start")
    assert (res.returncode, res.stdout) == (0, "Started 2 keeper(s).\n")
    assert len(_launches(tmp_path)) == 2


@pytest.mark.parametrize("args", [("start",), ("start", "192_0_2_10")])
def test_a_keeper_daemon_could_not_launch_is_not_counted_and_fails_the_start(tmp_path, args):
    # daemon(8) exits non-zero when it cannot open the pidfile; the start said "Started"
    # and exited 0, and follow_update took that for a running keeper.
    res = _rcd(tmp_path, *args, daemon_exit=3)
    assert res.returncode != 0
    assert "Started 0 keeper(s)." in res.stdout
    assert "192_0_2_10" in res.stderr


@pytest.mark.parametrize("conf", [_RECORDS, "", None])
def test_starting_a_keeper_that_has_no_record_fails(tmp_path, conf):
    # A follow starts the keeper of the new address. With no line for it nothing renews
    # the lease, so the start must not report success.
    res = _rcd(tmp_path, "start", "192_0_2_99", conf=conf)
    assert res.returncode != 0
    assert "192_0_2_99" in res.stderr
    assert not _launches(tmp_path)


def test_start_of_all_without_a_configuration_is_no_error(tmp_path):
    # Boot runs it before the first Apply has rendered keeper.conf.
    assert _rcd(tmp_path, "start", conf=None).returncode == 0
    assert _rcd(tmp_path, "start", conf="").returncode == 0


def test_starting_a_keeper_that_already_runs_succeeds(tmp_path):
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text(f"{os.getpid()}\n")
    res = _rcd(tmp_path, "start", "192_0_2_10")
    assert res.returncode == 0
    assert not _launches(tmp_path)


# kill as a function: TERM and KILL are swallowed, and -0 (is it alive?) says yes until
# a signal in $DIES_ON was sent.
_FAKE_KILL = """sleep() { :; }
kill() {
    case "$1" in
        "${DIES_ON}") dead=1 ;;
        -0) [ -z "${dead}" ] ;;
    esac
}
"""


@pytest.mark.parametrize("dies_on, stopped", [("-TERM", True), ("-KILL", True), ("never", False)])
def test_stopping_one_keeper_fails_when_it_survives_the_kill(tmp_path, dies_on, stopped):
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4242\n")
    res = _rcd(tmp_path, "stop", "192_0_2_10", prelude=f"DIES_ON={dies_on}\n{_FAKE_KILL}")
    assert (res.returncode == 0) is stopped
    assert ("Stopped keeper 192_0_2_10." in res.stdout) is stopped


def test_a_restart_does_not_start_beside_a_keeper_that_survived(tmp_path):
    # Two keepers on one lease. The pidfile stays, so a later start sees it too.
    pidfile = tmp_path / "carpvipdhcp-192_0_2_10.pid"
    pidfile.write_text("4242\n")
    res = _rcd(tmp_path, "restart", "192_0_2_10", prelude=f"DIES_ON=never\n{_FAKE_KILL}")
    assert res.returncode != 0
    assert not _launches(tmp_path)
    assert pidfile.exists()


def test_stopping_a_keeper_that_is_gone_succeeds(tmp_path):
    assert _rcd(tmp_path, "stop", "192_0_2_10").returncode == 0


def test_a_restart_reports_the_start_that_failed(tmp_path):
    assert _rcd(tmp_path, "restart", "192_0_2_10").returncode == 0
    assert _rcd(tmp_path, "restart", "192_0_2_10", daemon_exit=3).returncode != 0


# A process table of two files: one line per live pid with its command. A kill of the
# signal in DIES_ON removes the line.
_FAKE_PROCESSES = """
pgrep() { case "$2" in
    *daemon*) awk '$2 == "supervisor" { print $1 }' "$TABLE" ;;
    *) awk '$2 == "keeper" { print $1 }' "$TABLE" ;; esac; }
ps() { for pid; do :; done; awk -v pid="$pid" -v what="$2" \
    '$1 == pid { print (what == "ppid=" ? $3 : $2) }' "$TABLE"; }
kill() {
    grep -q "^$2 " "$TABLE" || return 1
    [ "$1" = "-0" ] && return 0
    echo "$1 $2" >> "$TABLE.log"
    [ "$1" = "$DIES_ON" ] && { grep -v "^$2 " "$TABLE" > "$TABLE.new"; mv "$TABLE.new" "$TABLE"; }
    return 0
}
sleep() { :; }
"""


def test_the_supervisor_pattern_matches_the_title_that_start_gives():
    # daemon(8) -t sets the title to "<title>[<child pid>]", shown as "daemon: <title>[...]".
    with open(os.path.join(_SRC, "etc", "rc.d", "carpvipdhcp"), encoding="utf-8") as f:
        script = f.read()
    assert '-t "${name}-${keeper_id}"' in script
    assert 'pgrep -f "^daemon: ${name}-"' in script


def _rcd_with_processes(tmp_path, command, dies_on, *processes):
    table = tmp_path / "processes"
    table.write_text("".join(f"{line}\n" for line in processes))
    return _rcd(tmp_path, command, prelude=f"TABLE={table}\nDIES_ON={dies_on}\n{_FAKE_PROCESSES}")


def test_stopping_all_stops_a_supervisor_that_waits_to_respawn_its_keeper(tmp_path):
    # daemon -R 5: for five seconds after a crash there is no child to find it by, and it
    # started the keeper again after the stop.
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4242\n")
    res = _rcd_with_processes(tmp_path, "stop", "-TERM", "4242 supervisor 1")
    assert res.returncode == 0
    assert (tmp_path / "processes").read_text() == ""


def test_stopping_all_finds_a_supervisor_without_its_pidfile(tmp_path):
    res = _rcd_with_processes(tmp_path, "stop", "-TERM", "4242 supervisor 1")
    assert res.returncode == 0
    assert (tmp_path / "processes").read_text() == ""


def test_stopping_all_kills_what_a_term_does_not_stop(tmp_path):
    res = _rcd_with_processes(tmp_path, "stop", "-KILL", "4242 supervisor 1", "4243 keeper 4242")
    assert res.returncode == 0
    assert (tmp_path / "processes").read_text() == ""


def test_stopping_one_keeps_only_the_pidfile_of_the_process_that_survived(tmp_path):
    survivor, gone = tmp_path / "carpvipdhcp-192_0_2_10.child.pid", tmp_path / "carpvipdhcp-192_0_2_10.pid"
    survivor.write_text("4243\n")
    gone.write_text("4242\n")
    prelude = f"TABLE={tmp_path}/processes\nDIES_ON=never\n{_FAKE_PROCESSES}"
    (tmp_path / "processes").write_text("4243 keeper 1\n")
    assert _rcd(tmp_path, "stop", "192_0_2_10", prelude=prelude).returncode != 0
    assert survivor.exists() and not gone.exists()


def test_stopping_all_leaves_a_process_that_took_over_an_old_pid(tmp_path):
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4242\n")
    res = _rcd_with_processes(tmp_path, "stop", "-TERM", "4242 daemon 1")
    assert res.returncode == 0
    assert not (tmp_path / "processes.log").exists()


def test_a_restart_of_all_does_not_start_beside_a_keeper_that_survived(tmp_path):
    survivor, gone = tmp_path / "carpvipdhcp-192_0_2_10.child.pid", tmp_path / "carpvipdhcp-192_0_2_10.pid"
    survivor.write_text("4243\n")
    gone.write_text("4242\n")
    res = _rcd_with_processes(tmp_path, "restart", "never", "4243 keeper 1")
    assert res.returncode != 0
    assert "still running" in res.stderr
    assert not _launches(tmp_path)
    assert survivor.exists() and not gone.exists()
