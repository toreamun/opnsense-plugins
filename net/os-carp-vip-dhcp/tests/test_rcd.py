"""The rc.d service script run under sh with a fake daemon(8): what start and stop report
when a keeper did not start or did not stop."""
# pylint: disable=missing-function-docstring
import os
import subprocess

import pytest


# The script runs for real under sh, its processes too: a busy machine may take seconds.
pytestmark = pytest.mark.real_time

_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
_SCRIPTS = os.path.join(_SRC, "opnsense", "scripts", "OPNsense", "CarpVipDhcp")
_RUN_RC_COMMAND = """load_rc_config() { :; }
run_rc_command() { eval "\\${$1_cmd}"; }
"""
_RECORDS = ("request=192.0.2.10|iface=vtnet0|chaddr=00:00:5e:00:01:01\n"
            "request=192.0.2.20|iface=vtnet1|chaddr=00:00:5e:00:01:02\n")


def _rcd(tmp_path, *args, daemon_exit=0, conf: str | None = _RECORDS, prelude: str | None = None):
    """Run rc.d with `args`. Every system path points into tmp_path; the fake daemon logs
    its command line and exits with daemon_exit. Without a prelude no process runs."""
    if prelude is None:
        prelude = f"TABLE=/dev/null\nDIES_ON=never\n{_FAKE_PROCESSES}"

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


def test_a_keeper_gets_the_files_that_belong_to_it(tmp_path):
    # With the supervisor's pidfile as its own the keeper would see itself as running already.
    _rcd(tmp_path, "start", "192_0_2_10")
    [launch] = _launches(tmp_path)
    run_file = f"{tmp_path}/carpvipdhcp-192_0_2_10"

    assert f" -P {run_file}.pid " in launch
    assert launch.endswith(f" --keeper-id 192_0_2_10 --pidfile {run_file}.child.pid --hbfile {run_file}.hb "
                           "--logfile /var/log/carpvipdhcp-192_0_2_10.log")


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


# A process table: "<pid> <parent> <command line>" per living process. pgrep and ps read it,
# and a kill with the signal in $DIES_ON removes the line. A process is root's unless its pid
# is in $OTHER_USERS.
_FAKE_PROCESSES = """
pgrep() {
    others=" $OTHER_USERS "
    [ "$1 $2" = "-U 0" ] && shift 2 || others=
    awk -v pat="$2" -v others="$others" 'index(others, " " $1 " ") { next }
                   { line = $0; sub(/^[0-9]+ [0-9]+ /, "", line) }
                     line ~ pat { print $1; found = 1 } END { exit !found }' "$TABLE"
}
ps() {
    for last; do :; done
    case "$*" in
        *ppid=*) awk -v pid="$last" '$1 == pid { print $2 }' "$TABLE" ;;
        *ruid=*) case " $OTHER_USERS " in *" $last "*) echo 1001 ;; *) echo "    0" ;; esac ;;
        *args=*) sed -n "s/^$last [0-9]* //p" "$TABLE" ;;
    esac
}
kill() {
    grep -q "^$2 " "$TABLE" || return 1
    echo "$1 $2" >> "$TABLE.log"
    [ "$1" = "$DIES_ON" ] && { grep -v "^$2 " "$TABLE" > "$TABLE.new"; mv "$TABLE.new" "$TABLE"; }
    return 0
}
sleep() { :; }
"""
_SUPERVISOR = "4242 1 daemon: carpvipdhcp-192_0_2_10[4243]"
_SUPERVISOR_BEFORE_ITS_FIRST_FORK = ("4242 1 /usr/sbin/daemon -f -r -R 5 -P /var/run/carpvipdhcp-192_0_2_10.pid "
                                     "-t carpvipdhcp-192_0_2_10 lease_keeper.py")
_KEEPER = ("4243 4242 python3 /usr/local/opnsense/scripts/OPNsense/CarpVipDhcp/lease_keeper.py "
           "--keeper-id 192_0_2_10 --pidfile /var/run/carpvipdhcp-192_0_2_10.child.pid")
_OTHER_DAEMON = "4242 1 daemon: /usr/local/sbin/unbound[77]"
_OTHER_KEEPER = "4242 1 daemon: carpvipdhcp-192_0_2_101[77]"
_LOG_READER = "4242 1 tail -F /var/log/carpvipdhcp-192_0_2_10.log"
_WORKER_WITH_OUR_NAME = "4242 1 /usr/sbin/daemon -f -r /usr/local/bin/worker -t carpvipdhcp-192_0_2_10"
_PIDFILE_READER = "4243 1 tail -F /var/run/carpvipdhcp-192_0_2_10.child.pid"
_WORKER_DAEMON = "4242 1 /usr/sbin/daemon -f -r /usr/local/bin/worker -t carpvipdhcp-audit"


def _write_processes(tmp_path, *processes, pid="4243"):
    """The process table and the two pidfiles of keeper 192_0_2_10, which has `pid`. Returns the
    table's path."""
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4242\n")
    (tmp_path / "carpvipdhcp-192_0_2_10.child.pid").write_text(f"{pid}\n")
    table = tmp_path / "processes"
    table.write_text("".join(f"{line}\n" for line in processes))
    return table


def _rcd_with_processes(tmp_path, args, dies_on, *processes):
    """Run rc.d with a fake process table and the two pidfiles of keeper 192_0_2_10."""
    table = _write_processes(tmp_path, *processes)
    return _rcd(tmp_path, *args, prelude=f"TABLE={table}\nDIES_ON={dies_on}\n{_FAKE_PROCESSES}")


def _pidfiles(tmp_path):
    return sorted(p.name for p in tmp_path.glob("*.pid"))


@pytest.mark.parametrize("args, message", [(("stop", "192_0_2_10"), "Stopped keeper 192_0_2_10."),
                                           (("stop",), "Stopped 1 keeper(s).")])
@pytest.mark.parametrize("dies_on, stopped", [("-TERM", True), ("-KILL", True), ("never", False)])
def test_a_stop_fails_when_the_keeper_survives_the_kill(tmp_path, args, message, dies_on, stopped):
    res = _rcd_with_processes(tmp_path, args, dies_on, _SUPERVISOR, _KEEPER)
    assert (res.returncode == 0) is stopped
    assert (message in res.stdout) is stopped
    assert ("still running" in res.stderr) is not stopped
    assert len(_pidfiles(tmp_path)) == (0 if stopped else 2)


def test_a_stop_of_one_ends_its_supervisor_before_the_first_launch(tmp_path):
    res = _rcd_with_processes(tmp_path, ("stop", "192_0_2_10"), "-TERM", _SUPERVISOR_BEFORE_ITS_FIRST_FORK)
    assert res.returncode == 0
    assert (tmp_path / "processes").read_text() == ""


def test_a_restart_waits_for_a_supervisor_that_survived_without_a_child(tmp_path):
    assert _rcd_with_processes(tmp_path, ("stop",), "never", _SUPERVISOR).returncode != 0


@pytest.mark.parametrize("args", [("restart", "192_0_2_10"), ("restart",)])
def test_a_restart_does_not_start_beside_a_keeper_that_survived(tmp_path, args):
    # Two keepers on one lease. The pidfile of the survivor stays, so a later start sees it.
    res = _rcd_with_processes(tmp_path, args, "never", _KEEPER.replace("4243 4242", "4243 1"))
    assert res.returncode != 0
    assert not [line for line in _launches(tmp_path) if "192_0_2_10" in line]
    assert _pidfiles(tmp_path) == ["carpvipdhcp-192_0_2_10.child.pid"]


@pytest.mark.parametrize("survivor", [_SUPERVISOR, _KEEPER.replace("4243 4242", "4243 1")])
@pytest.mark.parametrize("pidfile_lost", [False, True])
def test_a_restart_of_all_starts_the_keepers_that_did_stop(tmp_path, survivor, pidfile_lost):
    # One hung keeper left every other lease without a keeper, also after a package upgrade.
    lost = f"rm -f {tmp_path}/carpvipdhcp-192_0_2_10.*\n" if pidfile_lost else ""
    table = _write_processes(tmp_path, survivor)
    res = _rcd(tmp_path, "restart", prelude=f"{lost}TABLE={table}\nDIES_ON=never\n{_FAKE_PROCESSES}")
    assert res.returncode != 0
    assert ["192_0_2_20" in line for line in _launches(tmp_path)] == [True]


def _rcd_without_pidfiles(tmp_path, args, dies_on, *processes):
    table = tmp_path / "processes"
    table.write_text("".join(f"{line}\n" for line in processes))
    return _rcd(tmp_path, *args, prelude=f"TABLE={table}\nDIES_ON={dies_on}\n{_FAKE_PROCESSES}")


@pytest.mark.parametrize("survivor", [_SUPERVISOR, _SUPERVISOR_BEFORE_ITS_FIRST_FORK, _KEEPER])
@pytest.mark.parametrize("args, launched", [(("start",), ["192_0_2_20"]), (("start", "192_0_2_10"), [])])
def test_a_start_fails_beside_a_keeper_whose_pidfile_is_lost(tmp_path, survivor, args, launched):
    # Apply runs a stop and then a start of its own: two keepers on one lease, reported as success.
    res = _rcd_without_pidfiles(tmp_path, args, "never", survivor)
    assert res.returncode != 0
    assert "192_0_2_10" in res.stderr
    assert [line.split("--keeper-id ")[1].split()[0] for line in _launches(tmp_path)] == launched


@pytest.mark.parametrize("args", [("stop", "192_0_2_10"), ("restart", "192_0_2_10")])
@pytest.mark.parametrize("dies_on, stopped", [("-TERM", True), ("-KILL", True), ("never", False)])
def test_a_stop_of_one_finds_a_keeper_whose_pidfile_is_lost(tmp_path, args, dies_on, stopped):
    other = _OTHER_KEEPER.replace("4242", "4300")
    res = _rcd_without_pidfiles(tmp_path, args, dies_on, _SUPERVISOR, _KEEPER, other)
    assert (res.returncode == 0) is stopped
    assert ("4242 " in (tmp_path / "processes").read_text()) is not stopped
    assert "4300 " in (tmp_path / "processes").read_text()
    assert len(_launches(tmp_path)) == (stopped and args[0] == "restart")


@pytest.mark.parametrize("command", ["start", "stop", "restart"])
@pytest.mark.parametrize("keeper_id", [".*", "192.0.2.10", "192_0_2_1[0]", "x|carpvipdhcp"])
def test_an_id_that_is_none_is_refused(tmp_path, command, keeper_id):
    # The id becomes part of the pattern a stop finds its processes by.
    res = _rcd_with_processes(tmp_path, (command, keeper_id), "-TERM", _SUPERVISOR, _KEEPER)
    assert res.returncode != 0
    assert not (tmp_path / "processes.log").exists()
    assert not _launches(tmp_path)


def test_a_stop_of_one_fails_when_the_processes_cannot_be_listed(tmp_path):
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4242\n")
    prelude = f"TABLE={tmp_path}/processes\nDIES_ON=never\n{_FAKE_PROCESSES}\npgrep() {{ return 3; }}\n"
    (tmp_path / "processes").write_text(f"{_SUPERVISOR}\n")
    assert _rcd(tmp_path, "stop", "192_0_2_10", prelude=prelude).returncode != 0
    assert _pidfiles(tmp_path) == ["carpvipdhcp-192_0_2_10.pid"]


def test_a_supervisor_pidfile_with_the_pid_of_its_keeper_is_no_supervisor(tmp_path):
    # Nothing would restart that keeper: a start must not report it as started.
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4243\n")
    assert _rcd_without_pidfiles(tmp_path, ("start", "192_0_2_10"), "never", _KEEPER).returncode != 0


def test_a_reader_of_a_pidfile_is_no_keeper(tmp_path):
    assert _rcd_without_pidfiles(tmp_path, ("start",), "never", _PIDFILE_READER).returncode == 0
    assert len(_launches(tmp_path)) == 2


def test_a_stop_of_all_ends_the_parent_that_would_respawn_a_keeper(tmp_path):
    # A supervisor without the title start gives it (an older version's) is found by its child.
    res = _rcd_with_processes(tmp_path, ("stop",), "-TERM", "4242 1 daemon: lease_keeper.py[4243]", _KEEPER)
    assert res.returncode == 0
    assert (tmp_path / "processes").read_text() == ""


@pytest.mark.parametrize("supervisor", [_SUPERVISOR, _SUPERVISOR_BEFORE_ITS_FIRST_FORK])
@pytest.mark.parametrize("pidfile_lost", [False, True])
def test_stopping_all_stops_a_supervisor_without_a_child(tmp_path, supervisor, pidfile_lost):
    # daemon -R 5: for five seconds after a crash there is no child to find it by, and it
    # started the keeper again after the stop.
    prelude = f"rm -f {tmp_path}/carpvipdhcp-192_0_2_10.pid\n" if pidfile_lost else ""
    table = tmp_path / "processes"
    table.write_text(f"{supervisor}\n")
    (tmp_path / "carpvipdhcp-192_0_2_10.pid").write_text("4242\n")
    res = _rcd(tmp_path, "stop", prelude=f"{prelude}TABLE={table}\nDIES_ON=-TERM\n{_FAKE_PROCESSES}")
    assert res.returncode == 0
    assert table.read_text() == ""


@pytest.mark.parametrize("args, process", [(("stop",), _OTHER_DAEMON), (("stop", "192_0_2_10"), _OTHER_DAEMON),
                                           (("stop", "192_0_2_10"), _OTHER_KEEPER),
                                           (("stop", "192_0_2_10"), _LOG_READER), (("stop",), _LOG_READER),
                                           (("stop",), _WORKER_DAEMON),
                                           (("stop", "192_0_2_10"), _WORKER_WITH_OUR_NAME)])
def test_a_stop_leaves_a_process_that_got_an_old_pid(tmp_path, args, process):
    res = _rcd_with_processes(tmp_path, args, "-TERM", process)
    assert res.returncode == 0
    assert not (tmp_path / "processes.log").exists()


def test_an_old_pid_in_use_by_another_process_does_not_stop_a_start(tmp_path):
    assert _rcd_with_processes(tmp_path, ("start", "192_0_2_10"), "never", _OTHER_DAEMON).returncode == 0
    assert len(_launches(tmp_path)) == 1


@pytest.mark.parametrize("process", [_SUPERVISOR, _SUPERVISOR_BEFORE_ITS_FIRST_FORK, _KEEPER])
@pytest.mark.parametrize("pidfile", [False, True])
def test_a_process_of_another_user_is_no_keeper(tmp_path, process, pidfile):
    # Any local user can give a process a keeper's title or command line: it kept the keeper
    # from starting, and nothing renewed the lease.
    run = _rcd_with_processes if pidfile else _rcd_without_pidfiles
    others = f"OTHER_USERS='4242 4243'\n{_FAKE_PROCESSES}"
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(globals(), "_FAKE_PROCESSES", others)
        for command in ("start", "stop", "restart"):
            assert run(tmp_path, (command, "192_0_2_10"), "never", process).returncode == 0
        assert run(tmp_path, ("stop",), "never", process).returncode == 0
        assert run(tmp_path, ("status",), "never", process).returncode != 0
    assert len(_launches(tmp_path)) == 2   # the start and the restart
    assert not (tmp_path / "processes.log").exists()


def test_starting_a_keeper_that_already_runs_succeeds(tmp_path):
    res = _rcd_with_processes(tmp_path, ("start", "192_0_2_10"), "never", _SUPERVISOR, _KEEPER)
    assert res.returncode == 0
    assert not _launches(tmp_path)


@pytest.mark.parametrize("process, running", [(_SUPERVISOR, True), (_OTHER_DAEMON, False), (_LOG_READER, False)])
def test_status_counts_only_keepers(tmp_path, process, running):
    assert (_rcd_with_processes(tmp_path, ("status",), "never", process).returncode == 0) is running


def test_status_counts_a_keeper_once(tmp_path):
    assert "(1 keeper(s))" in _rcd_with_processes(tmp_path, ("status",), "never", _SUPERVISOR, _KEEPER).stdout


# ---- the scripts that wake a running keeper ----

def _signalling_script(tmp_path, path, args, *processes, pid="4243"):
    """Run a script that signals the keeper 192_0_2_10; its output and the signals sent."""
    with open(os.path.join(_SRC, *path), encoding="utf-8") as f:
        script = f.read()
    script = script.replace("/usr/local/opnsense/scripts/OPNsense/CarpVipDhcp", _SCRIPTS)
    script = script.replace("$(dirname \"$0\")", _SCRIPTS)
    table = _write_processes(tmp_path, *processes, pid=pid)
    env = {**os.environ, "CARPVIPDHCP_RUN_DIR": str(tmp_path), "CARPVIPDHCP_KLDSTAT": "false"}
    res = subprocess.run(["sh", "-c", f"TABLE={table}\nDIES_ON=never\n{_FAKE_PROCESSES}\n{script}", "script", *args],
                         env=env, capture_output=True, text=True, check=True, timeout=30)
    log = tmp_path / "processes.log"
    return res.stdout, log.read_text().splitlines() if log.exists() else []


_NUDGE = ("opnsense", "scripts", "OPNsense", "CarpVipDhcp", "nudge_now.sh")
_CARP_HOOK = ("etc", "rc.syshook.d", "carp", "50-carpvipdhcp")
_REUSED_PID = "4243 1 /usr/local/sbin/unbound"
_REUSED_BY_ITS_SUPERVISOR = "4243 1 daemon: carpvipdhcp-192_0_2_10[4250]"


def test_the_nudge_script_signals_the_keeper(tmp_path):
    out, signals = _signalling_script(tmp_path, _NUDGE, ["192.0.2.10"], _SUPERVISOR, _KEEPER)
    assert signals == ["-USR1 4243"]
    assert '"ok"' in out


@pytest.mark.parametrize("process, pid, status", [(_REUSED_PID, "4243", "not_running"),
                                                  (_REUSED_BY_ITS_SUPERVISOR, "4243", "not_running"),
                                                  (_REUSED_PID, "0", "bad_pidfile")])
def test_the_nudge_script_leaves_a_process_that_got_an_old_pid(tmp_path, process, pid, status):
    # SIGUSR1 ends a process that does not handle it, daemon(8) too.
    out, signals = _signalling_script(tmp_path, _NUDGE, ["192.0.2.10"], process, pid=pid)
    assert not signals
    assert f'"{status}"' in out


@pytest.mark.parametrize("process, signals", [(_KEEPER, ["-USR2 4243"]), (_REUSED_PID, []),
                                              (_REUSED_BY_ITS_SUPERVISOR, [])])
def test_the_carp_hook_wakes_only_a_keeper(tmp_path, process, signals):
    assert _signalling_script(tmp_path, _CARP_HOOK, ["1@vtnet0", "MASTER"], _SUPERVISOR, process)[1] == signals


def test_stopping_a_keeper_that_is_gone_succeeds(tmp_path):
    assert _rcd(tmp_path, "stop", "192_0_2_10").returncode == 0


def test_a_restart_reports_the_start_that_failed(tmp_path):
    assert _rcd(tmp_path, "restart", "192_0_2_10").returncode == 0
    assert _rcd(tmp_path, "restart", "192_0_2_10", daemon_exit=3).returncode != 0
