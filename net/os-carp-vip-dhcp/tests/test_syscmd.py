"""Unit tests for syscmd, the daemon's single system-command boundary.

run() (synchronous, None on launch failure) and spawn() (fire-and-forget, RAISES
on launch failure) have opposite failure contracts on purpose; the callers depend
on the difference (route/status branch on None; FollowPolicy re-drives on a raise),
so both are pinned here alongside the ifconfig() helper. Comments over docstrings.
"""
# pylint: disable=missing-function-docstring
import ast
import ipaddress
import re
import subprocess
import types
from pathlib import Path

import pytest
from leasekeeper.host import syscmd  # sys.path via conftest


def _cp(returncode=0, stdout=""):
    # Stand-in for subprocess.run's CompletedProcess (only the fields syscmd reads).
    return types.SimpleNamespace(returncode=returncode, stdout=stdout)


def test_run_returns_completedprocess_on_success(monkeypatch):
    monkeypatch.setattr(syscmd.subprocess, "run", lambda *a, **k: _cp(0, "ok"))
    res = syscmd.run(["/bin/true"])
    assert res is not None and res.returncode == 0 and res.stdout == "ok"


def test_run_passes_stdin_through(monkeypatch):
    # `stdin` reaches subprocess.run as `input`; without it nothing is written.
    seen = {}

    def capture(_cmd, **kw):
        seen.update(kw)
        return _cp(0, "")
    monkeypatch.setattr(syscmd.subprocess, "run", capture)
    syscmd.run(["/bin/cat"], stdin="line\n")
    assert seen["input"] == "line\n"
    syscmd.run(["/bin/true"])
    assert seen["input"] is None


def test_run_returns_completedprocess_on_nonzero(monkeypatch):
    # A non-zero exit is NOT a launch failure: the caller still gets the object
    # so it can read the code and output.
    monkeypatch.setattr(syscmd.subprocess, "run", lambda *a, **k: _cp(1, "boom"))
    res = syscmd.run(["/bin/false"])
    assert res is not None and res.returncode == 1


def test_run_returns_none_on_launch_failure_and_warns(monkeypatch, caplog):
    def boom(*_a, **_k):
        raise OSError("no such binary")
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    with caplog.at_level("WARNING", logger=syscmd.LOG.name):
        assert syscmd.run(["/nope"]) is None
    assert any("command failed to run" in r.getMessage() for r in caplog.records)


def test_run_none_on_timeout(monkeypatch):
    def boom(*_a, **_k):
        raise subprocess.TimeoutExpired(cmd="x", timeout=5)
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    assert syscmd.run(["/slow"]) is None


@pytest.mark.parametrize("ask, args, command", [
    (syscmd.route_get, (), "get"),
    (syscmd.route_command, (syscmd.RouteCommand.ADD,), "add"),
    (syscmd.route_command, (syscmd.RouteCommand.CHANGE,), "change"),
    (syscmd.route_command, (syscmd.RouteCommand.DELETE,), "delete"),
])
def test_a_route_command_that_times_out_is_logged_as_plain_text(monkeypatch, caplog, ask, args, command):
    def boom(cmd, **_k):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    with caplog.at_level("WARNING", logger=syscmd.LOG.name):
        assert ask(*args, "default") is None
    assert f"'-n', '{command}', '-inet'" in caplog.text and "RouteCommand" not in caplog.text


def test_run_quiet_suppresses_the_warning(monkeypatch, caplog):
    def boom(*_a, **_k):
        raise OSError("nope")
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    with caplog.at_level("WARNING", logger=syscmd.LOG.name):
        assert syscmd.run(["/nope"], quiet=True) is None
    assert not caplog.records


def test_run_arms_timeout_and_captures_text(monkeypatch):
    # The timeout bound is the anti-hang safety property (a stuck ifconfig/route/
    # sysctl must not wedge the maintain loop); capture_output + text give callers
    # str. A regression dropping any of these would otherwise pass every other test.
    seen = {}

    def capture(cmd, **kw):
        seen["cmd"] = cmd
        seen["kw"] = kw
        return _cp(0, "")
    monkeypatch.setattr(syscmd.subprocess, "run", capture)
    syscmd.run(["/sbin/route", "-n", "get", "default"])
    assert seen["cmd"] == ["/sbin/route", "-n", "get", "default"]
    assert seen["kw"]["timeout"] == syscmd.COMMAND_TIMEOUT == 5
    assert seen["kw"]["capture_output"] is True
    assert seen["kw"]["text"] is True
    assert seen["kw"]["check"] is False
    assert seen["kw"]["errors"] == "replace"   # non-UTF-8 output must not raise into the loop

    syscmd.run(["/x"], timeout=2)
    assert seen["kw"]["timeout"] == 2   # caller override is honoured


def test_spawn_launches_detached_with_devnull_stdio(monkeypatch):
    seen = {}

    def fake_popen(cmd, **kw):
        seen["cmd"] = cmd
        seen["kw"] = kw
    monkeypatch.setattr(syscmd.subprocess, "Popen", fake_popen)
    syscmd.spawn(["/usr/local/sbin/configctl", "x"])
    assert seen["cmd"] == ["/usr/local/sbin/configctl", "x"]

    # Detached into its own session, all stdio to /dev/null: the follow dispatch
    # must survive this daemon's own restart and leak nothing into the log.
    assert seen["kw"]["start_new_session"] is True
    assert seen["kw"]["stdin"] == subprocess.DEVNULL
    assert seen["kw"]["stdout"] == subprocess.DEVNULL
    assert seen["kw"]["stderr"] == subprocess.DEVNULL


def test_spawn_raises_on_launch_failure(monkeypatch):
    # Unlike run's None, a spawn launch failure RAISES so the caller owns the
    # retry policy (a follow that could not be dispatched must be re-driven).
    def boom(*_a, **_k):
        raise OSError("cannot exec")
    monkeypatch.setattr(syscmd.subprocess, "Popen", boom)
    with pytest.raises(OSError):
        syscmd.spawn(["/nope"])


def test_ifconfig_builds_argv(monkeypatch):
    # No arg -> all interfaces; an iface -> that iface only (the per-interface CARP
    # probe depends on the passthrough). Every other fake ignores argv, so pin it.
    seen = {}

    def capture(cmd, **_k):
        seen["cmd"] = cmd
        return _cp(0, "out")
    monkeypatch.setattr(syscmd.subprocess, "run", capture)
    syscmd.ifconfig()
    assert seen["cmd"] == ["/sbin/ifconfig"]
    syscmd.ifconfig("igb0")
    assert seen["cmd"] == ["/sbin/ifconfig", "igb0"]


def test_ifconfig_returns_stdout_on_success(monkeypatch):
    monkeypatch.setattr(syscmd.subprocess, "run", lambda *a, **k: _cp(0, "igb0: flags\n"))
    assert syscmd.ifconfig("igb0") == "igb0: flags\n"


def test_ifconfig_none_on_nonzero_exit(monkeypatch):
    monkeypatch.setattr(syscmd.subprocess, "run", lambda *a, **k: _cp(1, ""))
    assert syscmd.ifconfig("nope0") is None


def test_ifconfig_none_on_launch_failure(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("no ifconfig")
    monkeypatch.setattr(syscmd.subprocess, "run", boom)
    assert syscmd.ifconfig() is None


_PROGRAM = re.compile(r"/(?:s?bin|usr/s?bin|usr/local/s?bin)/[A-Za-z0-9_.-]+")
_SRC = Path(__file__).resolve().parent.parent / "src"


def program_paths(src):
    """(line, text) of every string constant in `src` that is or starts with the
    absolute path of a program."""
    return [(n.lineno, n.value) for n in ast.walk(ast.parse(src))
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and _PROGRAM.match(n.value)]


@pytest.mark.parametrize("call, argv, text, parsed", [
    (lambda: syscmd.route_get("default"), ["/sbin/route", "-n", "get", "-inet", "default"],
     "    gateway: 192.0.2.1\n  interface: vtnet0\n", {"gateway": "192.0.2.1", "interface": "vtnet0"}),
    (syscmd.inet_routes, ["/usr/bin/netstat", "-rn", "-f", "inet"],
     "Destination  Gateway  Flags  Netif\n0.0.0.0/1  192.0.2.1  UGS  vtnet0\n",
     {ipaddress.ip_network("0.0.0.0/1"): "192.0.2.1"}),
    (lambda: syscmd.iface_ipv4("vtnet0"), ["/sbin/ifconfig", "-f", "inet:cidr", "vtnet0", "inet"],
     "\tinet 192.0.2.88/24 broadcast 192.0.2.255\n", ("192.0.2.88", 24)),
], ids=["route_get", "inet_routes", "iface_ipv4"])
def test_a_reading_operation_parses_a_success_and_reads_any_failure_as_none(monkeypatch, call, argv, text, parsed):
    # A non-zero exit is unreadable even when it printed something: the callers tell
    # "unknown, defer" (None) from "read, nothing there" (an empty value).
    results = [_cp(0, text), _cp(1, text), None]
    seen = []

    def fake_run(cmd, **kw):
        seen.append((cmd, kw.get("quiet", False)))
        return results.pop(0)
    monkeypatch.setattr(syscmd, "run", fake_run)

    assert call() == parsed     # ran, exit 0: the parsed value
    assert call() is None       # ran, non-zero exit
    assert call() is None       # could not run
    assert seen == [(argv, False)] * 3   # not quiet: syscmd.run logs a launch failure


@pytest.mark.parametrize("call, argv, quiet, stdin", [
    (lambda: syscmd.ifconfig("vtnet0"), ["/sbin/ifconfig", "vtnet0"], True, None),
    (lambda: syscmd.sysctl("net.inet.carp.demotion"), ["/sbin/sysctl", "-n", "net.inet.carp.demotion"], True, None),
    (lambda: syscmd.kldstat_module("ng_patch"), ["/sbin/kldstat", "-q", "-m", "ng_patch"], True, None),
    (lambda: syscmd.kldload_module("ng_patch"), ["/sbin/kldload", "-n", "ng_patch"], True, None),
    (lambda: syscmd.ngctl("show", "vtnet0:"), ["/usr/sbin/ngctl", "show", "vtnet0:"], True, None),
    (lambda: syscmd.ngctl("-f", "-", stdin="mkpeer\n"), ["/usr/sbin/ngctl", "-f", "-"], True, "mkpeer\n"),
    (lambda: syscmd.route_command("add", "default", "192.0.2.1"),
     ["/sbin/route", "-n", "add", "-inet", "default", "192.0.2.1"], False, None),
    (lambda: syscmd.route_command("change", "default", "192.0.2.1"),
     ["/sbin/route", "-n", "change", "-inet", "default", "192.0.2.1"], False, None),
    (lambda: syscmd.route_command("delete", "0.0.0.0/1"),
     ["/sbin/route", "-n", "delete", "-inet", "0.0.0.0/1"], False, None),
])
def test_the_command_line_of_each_operation(monkeypatch, call, argv, quiet, stdin):
    # Quiet: the operations with their own words for a command that cannot run.
    seen = []
    monkeypatch.setattr(syscmd, "run", lambda cmd, quiet=False, stdin=None: seen.append((cmd, quiet, stdin)) or _cp())
    call()
    assert seen == [(argv, quiet, stdin)]


def test_the_command_line_of_a_follow(monkeypatch):
    seen = []
    monkeypatch.setattr(syscmd, "spawn", seen.append)
    syscmd.configctl_follow_update("192.0.2.7", "192.0.2.9", ["-", "192.0.2.1", "24"])
    assert seen == [["/usr/local/sbin/configctl", "-d", "carpvipdhcp", "follow_update",
                     "192.0.2.7", "192.0.2.9", "-", "192.0.2.1", "24"]]


def test_program_paths_are_written_only_in_syscmd():
    # The programs the plugin runs are named once, in syscmd (IFCONFIG, ROUTE, ...):
    # a path written anywhere else is a second copy that can drift.
    found = [f"{path.relative_to(_SRC)}:{line}: {text}" for path in sorted(_SRC.rglob("*.py"))
             if path.name != "syscmd.py" for line, text in program_paths(path.read_text(encoding="utf-8"))]
    assert not found, "program path outside syscmd.py:\n" + "\n".join(found)


def test_the_program_path_rule_sees_what_it_should():
    src = ('A = "/sbin/route"\n'
           'B = ["/usr/local/sbin/configctl", "-d"]\n'
           '# "/sbin/ifconfig" in a comment\n'
           'C = "/usr/local/etc/carpvipdhcp/keeper.conf"\n'
           'D = "see /sbin/route"\n')
    assert program_paths(src) == [(1, "/sbin/route"), (2, "/usr/local/sbin/configctl")]


_PROGRAMS = {name for name, value in vars(syscmd).items()
             if name.isupper() and isinstance(value, str) and value.startswith("/")}
_MODULES = {name for name, value in vars(syscmd).items() if isinstance(value, types.ModuleType)}
_CMD_ROOT = _SRC / "opnsense/scripts/OPNsense/CarpVipDhcp"


def _is_syscmd(module):
    return (module or "").split(".")[-1] == "syscmd"   # wherever in the package it is imported from


def command_building_imports(src):
    """The names `src` imports from syscmd that let it build a command line itself:
    run, spawn, the program paths and any module syscmd holds (subprocess); "*" for a
    star import, "syscmd" for the module."""
    names = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.ImportFrom) and _is_syscmd(node.module):
            names.update(a.name for a in node.names
                         if a.name in ("run", "spawn", "*") or a.name in _PROGRAMS or a.name in _MODULES)
        elif isinstance(node, ast.ImportFrom) and any(a.name == "syscmd" for a in node.names):
            names.add("syscmd")   # the whole module: everything in it is reachable
        elif isinstance(node, ast.Import) and any(_is_syscmd(a.name) for a in node.names):
            names.add("syscmd")
    return names


def test_only_syscmd_builds_command_lines():
    # Every module asks syscmd for a named operation (route_get, ngctl, ...); none
    # imports run/spawn or a program path to build a command line of its own.
    found = {}
    for path in sorted(_CMD_ROOT.rglob("*.py")):
        if path.name != "syscmd.py":
            names = command_building_imports(path.read_text(encoding="utf-8"))
            if names:
                found[path.relative_to(_CMD_ROOT).as_posix()] = names

    assert not found, f"command lines built outside syscmd.py: {found}"


def test_the_command_building_rule_sees_what_it_should():
    src = ("from .syscmd import ROUTE, run, ifconfig, COMMAND_TIMEOUT\n"
           "from .host.syscmd import NGCTL\n"
           "from leasekeeper.host.syscmd import spawn\n"
           "from .notsyscmd import run as other\n"
           "from .syscmd import RouteCommand\n")
    assert command_building_imports(src) == {"ROUTE", "NGCTL", "run", "spawn"}
    assert command_building_imports("from leasekeeper import syscmd\n") == {"syscmd"}
    assert command_building_imports("from . import syscmd\n") == {"syscmd"}
    assert command_building_imports("import leasekeeper.host.syscmd\n") == {"syscmd"}
    assert command_building_imports("from .syscmd import *\n") == {"*"}
    assert command_building_imports("from .syscmd import subprocess\n") == {"subprocess"}   # a module: raw access


_PROCESS_STARTERS = re.compile(
    r"\b(?:import (?:[\w.]+, *)*(?:subprocess|pty)\b|from (?:subprocess|pty) import"
    r"|from os import .*\b(?:system|popen|fork|exec\w*|spawn\w*|posix_spawn\w*)\b"
    r"|os\.(?:system|popen|fork|exec\w*|spawn\w*|posix_spawn\w*)\()")


def test_only_syscmd_starts_processes():
    # Every command goes through syscmd, where the tests' real-command guard sits: a
    # module that starts a process itself would bypass it.
    found = [f"{path.relative_to(_SRC)}:{n}: {line.strip()}" for path in sorted(_SRC.rglob("*.py"))
             if path.name != "syscmd.py"
             for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if _PROCESS_STARTERS.search(line) and not line.lstrip().startswith("#")]
    assert not found, "a process started outside syscmd.py:\n" + "\n".join(found)


def test_the_process_starter_rule_sees_what_it_should():
    starters = ["import subprocess", "import os, subprocess", "from subprocess import run", "import pty",
                "from os import path, popen", "os.system('x')", "os.fork()", "os.execv(p, a)",
                "os.posix_spawn(p, a, e)"]
    others = ["os.getpid()", "subprocess_like = 1", "from os import path", "import os, re"]
    assert [line for line in starters + others if _PROCESS_STARTERS.search(line)] == starters


def test_a_route_command_that_fails_is_noted_in_the_debug_log(monkeypatch, caplog):
    failed = subprocess.CompletedProcess([], 1, stdout="", stderr="route: not in table\n")
    monkeypatch.setattr(syscmd, "run", lambda cmd: failed)
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        assert syscmd.route_command("delete", "default") is failed
    assert caplog.messages == ["route delete default exit 1: route: not in table"]
