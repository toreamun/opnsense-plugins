"""Reading a pidfile and asking whether its process lives, alike in every reader:
lease_keeper's own pidfile guard, status.py's running column and vmac's DHCP-client
check. os.kill is stubbed with FreeBSD's semantics (signal 0 only checks; on Windows,
where the tests also run, it would terminate the process).

A pid of 0 or below is not a process: kill(0, 0) and kill(-1, 0) reach a process
group or every process and succeed, so an unchecked garbled pidfile reads as alive.
EPERM from kill(pid, 0) means the process exists but is not ours to signal: alive.
"""
# pylint: disable=missing-function-docstring
import os
import shutil
import subprocess

import lease_keeper  # sys.path via conftest
import pytest
import status
from leasekeeper import util
from leasekeeper.host import vmac as vm


def _kill_succeeds(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: calls.append((pid, sig)))
    return calls


def _kill_refused(monkeypatch):
    def refuse(_pid, _sig):
        raise PermissionError
    monkeypatch.setattr(os, "kill", refuse)


def _status_alive(path):
    return status.live_pid(path) is not None


def _dhclient_alive(path, monkeypatch):
    monkeypatch.setattr(vm, "_DHCLIENT_PIDFILE", path.replace("vtnet0", "{}"))
    return vm._dhclient_running("vtnet0")   # pylint: disable=protected-access


@pytest.mark.parametrize("content", ["0\n", "-1\n", "-4242"])
def test_a_pid_of_zero_or_below_is_not_a_live_process(tmp_path, monkeypatch, content):
    calls = _kill_succeeds(monkeypatch)
    pidfile = tmp_path / "x.vtnet0.pid"
    pidfile.write_text(content)
    assert status.live_pid(str(pidfile)) is None
    assert _dhclient_alive(str(pidfile), monkeypatch) is False
    assert not calls, "a group or every process was signalled"


@pytest.mark.parametrize("content", ["0\n", "-1\n"])
def test_the_keeper_replaces_a_pidfile_with_a_pid_of_zero_or_below(tmp_path, monkeypatch, content):
    _kill_succeeds(monkeypatch)
    pidfile = tmp_path / "keeper.pid"
    pidfile.write_text(content)
    assert lease_keeper.acquire_pidfile(str(pidfile)) == str(pidfile)
    assert pidfile.read_text() == str(os.getpid())


def test_a_process_we_may_not_signal_is_alive_for_every_reader(tmp_path, monkeypatch):
    _kill_refused(monkeypatch)
    pidfile = tmp_path / "x.vtnet0.pid"
    pidfile.write_text("4242\n")
    assert status.live_pid(str(pidfile)) == 4242
    assert _dhclient_alive(str(pidfile), monkeypatch) is True
    with pytest.raises(SystemExit) as exit_:
        lease_keeper.acquire_pidfile(str(pidfile))
    assert exit_.value.code == lease_keeper.ExitCode.ALREADY_RUNNING


_KEEPERCONF_SH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "scripts",
                              "OPNsense", "CarpVipDhcp", "keeperconf.sh")


@pytest.mark.parametrize("content, pid", [
    ("4242\n", 4242), ("4242", 4242), ("007\n", 7), ("0\n", None), ("-1\n", None), ("00\n", None),
    ("", None), ("abc\n", None), ("12 34\n", None), ("+4242\n", None), ("4_242\n", None),
    (" 4242\n", None), ("4242\r\n", None), (None, None),
    ("9" * 20, None), ("9" * 5000, None),   # past what the shell's test and Python's int() take
    ("4242".zfill(18), 4242), ("4242".zfill(19), None),
], ids=lambda value: repr(value)[:24])
def test_the_shell_reads_a_pidfile_as_python_does(tmp_path, content, pid):
    if not shutil.which("sh"):
        pytest.skip("needs a POSIX sh")
    pidfile = tmp_path / "x.pid"
    if content is not None:
        pidfile.write_text(content)
    res = subprocess.run(["sh", "-c", '. "$1"; carpvipdhcp_read_pid "$2"', "sh", _KEEPERCONF_SH, str(pidfile)],
                         capture_output=True, text=True, check=False)
    assert (int(res.stdout) if res.returncode == 0 else None) == pid
    assert util.read_pid(str(pidfile)) == pid


def test_an_unreadable_dhclient_pidfile_still_refuses_the_rewrite(tmp_path, monkeypatch):
    # A pidfile there that cannot be read is no proof the DHCP client is gone: refuse,
    # as before the shared reader (only a missing file or garbage reads as no client).
    pidfile = tmp_path / "x.vtnet0.pid"
    pidfile.write_text("4242\n")

    def denied(*_a, **_k):
        raise PermissionError
    monkeypatch.setattr(util, "open", denied, raising=False)
    assert _dhclient_alive(str(pidfile), monkeypatch) is True


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_the_shell_does_not_block_on_a_pidfile_that_is_no_file(tmp_path):
    if not shutil.which("sh"):
        pytest.skip("needs a POSIX sh")
    fifo = tmp_path / "x.pid"
    os.mkfifo(fifo)
    res = subprocess.run(["sh", "-c", '. "$1"; carpvipdhcp_read_pid "$2"', "sh", _KEEPERCONF_SH, str(fifo)],
                         capture_output=True, text=True, check=False, timeout=5)
    assert res.returncode != 0 and res.stdout == ""
