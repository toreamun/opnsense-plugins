"""Pytest bootstrap: make the plugin's configd scripts importable.

The daemon is pure Python stdlib over raw /dev/bpf with no third-party imports
at module load, so the suite runs without any dependency, root, or a live
interface. status.py / logparse.py are plain-stdlib and import directly once
their directory is on sys.path.
"""
import importlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import types

import pytest


# The vmac tests' fixtures (ng, alone_on_the_interface), shared by test_vmac and
# test_vmac_regressions; each is active only where a test asks for it.
pytest_plugins = ["vmac_helpers"]

SCRIPT_DIR = os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..",
    "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp"))
sys.path.insert(0, SCRIPT_DIR)

# The canonical test identity (CARP vMAC for vhid 0xfe), shared by the test
# modules so the fixture MAC lives in exactly one place.
CHADDR_STR = "00:00:5e:00:01:fe"
CHADDR = bytes.fromhex(CHADDR_STR.replace(":", ""))


# A test that waits in real time for longer than this fails: a unit test runs on a fake
# clock, and a real wait almost always means it went around that clock (a stub of a sleep
# that no longer matches, a reply wait that runs its whole timeout) and is not testing
# what it says. Tests that wait on purpose (the shell scripts, a wake-up within a second
# under a real thread) carry the real_time marker.
_REAL_TIME_LIMIT = 1.5
_real_clock = time.perf_counter   # taken at import: the tests replace time.monotonic and time.time


def pytest_configure(config):
    """Register the real_time marker, and make every warning an error: a ResourceWarning
    is a socket or file left open, a DeprecationWarning is a break on a later Python.
    Here and not in an ini file, so it holds whichever directory pytest starts from."""
    config.addinivalue_line("markers", "real_time: the test waits in real time on purpose")
    config.addinivalue_line("filterwarnings", "error")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """Fail a test that waited longer than _REAL_TIME_LIMIT in real time, unless marked.
    Only a test that would otherwise pass: a failing test re-raises at the yield, so its
    own failure is the one reported."""
    start = _real_clock()
    result = yield
    took = _real_clock() - start
    if took > _REAL_TIME_LIMIT and item.get_closest_marker("real_time") is None:
        pytest.fail(f"took {took:.1f} s of real time (limit {_REAL_TIME_LIMIT} s): a real wait "
                    "in a unit test; use the fake clock, or mark it real_time if it waits on purpose",
                    pytrace=False)
    return result


@pytest.fixture(autouse=True)
def _no_real_commands(monkeypatch):
    """A system command started by the plugin's own code, not stubbed by the test, fails
    the test: it would run ifconfig, route or configctl on the machine running the tests,
    and a forgotten stub silently tests the command-missing path instead. Fails with
    pytest.fail (a BaseException, so no `except Exception` in the daemon can swallow it)
    and again at teardown in case something swallowed even that. The tests' own
    subprocess calls (the shell scripts under sh) pass through."""
    caught = []
    for name in ("run", "Popen"):
        monkeypatch.setattr(subprocess, name, _guarded_command(getattr(subprocess, name), name, caught))
    yield caught   # a test of the guard itself may clear it
    if caught:
        pytest.fail(f"the plugin ran a real command the test did not stub: {caught[0]}", pytrace=False)


def _guarded_command(real, name, caught):
    def guarded(cmd, *args, **kwargs):
        frame = sys._getframe(1)  # pylint: disable=protected-access
        while frame.f_back and frame.f_code.co_filename == __file__:
            frame = frame.f_back   # past the command recorder below: the caller is beneath it
        if os.path.abspath(frame.f_code.co_filename).startswith(SCRIPT_DIR + os.sep):
            # Name the first plugin frame below syscmd: the caller that should have been stubbed.
            while frame.f_back and os.path.basename(frame.f_code.co_filename) == "syscmd.py":
                frame = frame.f_back
            where = f"{os.path.basename(frame.f_code.co_filename)}:{frame.f_lineno} {frame.f_code.co_name}"
            caught.append(f"subprocess.{name}({cmd!r}) from {where}")
            pytest.fail(f"the plugin ran a real command the test did not stub: {caught[-1]}", pytrace=False)
        return real(cmd, *args, **kwargs)
    return guarded


_TRACE_FILE = os.path.join(os.path.dirname(__file__), "command_trace.json")
_TRACE_RECORD = os.environ.get("TRACE_RECORD") == "1"
_TRACES = {}
_RECORDED = {}
_CALL_PASSED = {}


def _trace_key(item):
    """The test's file relative to this directory and its name, with the time-stamp
    parameters some tests use masked: the key must be the same on every run, from
    whichever directory pytest is started (the nodeid is relative to that)."""
    rel = os.path.relpath(str(item.path), os.path.dirname(os.path.abspath(__file__)))
    name = item.nodeid.split("::", 1)[1]
    return re.sub(r"(?<![0-9A-Za-z.])\d{9,}(?:\.\d+)?(?![0-9A-Za-z])", "N", f"{rel}::{name}")


def _trace_line(kind, cmd, kwargs):
    if isinstance(cmd, str):
        cmd = [cmd]
    rest = " ".join(f"{k}={kwargs[k]!r}" for k in sorted(kwargs))
    return f"{kind} {shlex.join(str(c) for c in cmd)} | {rest}"


class _Recording:  # pylint: disable=too-few-public-methods
    """One recorded entry point (run or Popen): notes the call, then hands it on to
    what the test put in its place, or to subprocess."""

    def __init__(self, kind, recorder):
        self.kind, self.recorder = kind, recorder

    def __call__(self, cmd, *args, **kwargs):
        seen = dict(kwargs)
        caller = sys._getframe(1)
        if caller.f_code.co_name == "run" and "quiet" in caller.f_locals:
            seen["quiet"] = caller.f_locals["quiet"]   # syscmd.run's own flag: it never reaches subprocess
        self.recorder.calls.append(_trace_line(self.kind, cmd, seen))
        target = self.recorder.to.get(self.kind) or getattr(subprocess, self.kind)
        return target(cmd, *args, **kwargs)


def _entry(kind):
    """run or Popen on the recorder: reading it gives the recording entry point;
    setting it (a test's monkeypatch) sets where the calls go on to; putting a
    recording entry point back, or deleting it, restores subprocess."""
    def get(self):
        return _Recording(kind, self)

    def put(self, value):
        if isinstance(value, _Recording):
            self.to.pop(kind, None)
        else:
            self.to[kind] = value

    def drop(self):
        self.to.pop(kind, None)

    return property(get, put, drop)


class _Recorder:  # pylint: disable=too-few-public-methods
    """Stands in for the subprocess module inside syscmd."""

    run = _entry("run")
    Popen = _entry("Popen")

    def __init__(self, calls):
        self.calls, self.to = calls, {}

    def __getattr__(self, name):
        return getattr(subprocess, name)


@pytest.fixture(autouse=True)
def _command_trace(request, monkeypatch):
    """Record every command the plugin hands to subprocess, in order: argv, standard
    input, timeout and the other arguments as syscmd passes them, and run's own `quiet`.
    The record of each test is pinned in command_trace.json (TRACE_RECORD=1 writes it),
    so a change in what is run -- a flag, its order, a path, a dropped or added call --
    fails the test that shows it. A test whose code runs commands must have a record.
    The recorder sits in syscmd, under every caller, and hands each call on to whatever
    the test put in place of subprocess. A test that stubs above syscmd (syscmd.run, a
    domain module's run) tests the domain logic, not the command line, and is not pinned.
    Recording keeps the records of tests that did not run or failed; a deleted test's
    record stays until removed by hand (harmless: nothing looks it up)."""
    syscmd = importlib.import_module("leasekeeper.host.syscmd")
    calls = []
    monkeypatch.setattr(syscmd, "subprocess", _Recorder(calls))
    yield
    key = _trace_key(request.node)
    if _TRACE_RECORD:
        if _CALL_PASSED.get(request.node.nodeid):
            _RECORDED[key] = calls   # empty: the test runs no command (any old record goes)
        return
    if not _TRACES and os.path.exists(_TRACE_FILE):
        with open(_TRACE_FILE, encoding="utf-8") as f:
            _TRACES.update(json.load(f))
    want = _TRACES.get(key, [])
    if calls != want:
        diff = "\n".join(f"  {'-' if i >= len(calls) or calls[i] != w else ' '} {w}" for i, w in enumerate(want))
        got = "\n".join(f"  + {c}" for c in calls)
        pytest.fail(f"the commands differ from command_trace.json (TRACE_RECORD=1 records them anew)"
                    f"\nrecorded:\n{diff}\nnow:\n{got}", pytrace=False)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):  # pylint: disable=unused-argument
    """Note whether the test itself passed: only a passing test's commands are recorded."""
    report = yield
    if report.when == "call":
        _CALL_PASSED[item.nodeid] = report.passed
    return report


def pytest_sessionfinish(session):  # pylint: disable=unused-argument
    """With TRACE_RECORD=1, write the command records of the tests that passed, keeping
    the records of the tests that did not run or failed (-x, -k, a red test)."""
    if _TRACE_RECORD:
        merged = {}
        if os.path.exists(_TRACE_FILE):
            with open(_TRACE_FILE, encoding="utf-8") as f:
                merged = json.load(f)
        merged.update(_RECORDED)
        merged = {k: v for k, v in merged.items() if v}

        with open(_TRACE_FILE, "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=1, ensure_ascii=False, sort_keys=True)
            f.write("\n")


@pytest.fixture(autouse=True)
def _close_keepers(monkeypatch):
    """Close every Keeper a test built: each opens a wake socketpair in __init__, which
    main() closes in production and a test usually does not. Left to the garbage
    collector they surface as ResourceWarnings in whichever later test it runs in."""
    keeper_cls = importlib.import_module("leasekeeper.keeper").Keeper
    built = []
    init = keeper_cls.__init__

    def recording(self, *args, **kwargs):
        built.append(self)
        init(self, *args, **kwargs)
    monkeypatch.setattr(keeper_cls, "__init__", recording)
    yield
    for keeper in built:
        if hasattr(keeper, "_wake_w"):     # an __init__ that raised early has nothing open
            keeper.close()


@pytest.fixture(autouse=True)
def _no_leaked_threads():
    """A thread a test started must be gone when it ends: a capture thread or timer left
    running keeps feeding, sleeping or logging into the tests that follow, which then fail
    or pass for a reason that is not theirs. A thread winding down gets a second."""
    before = set(threading.enumerate())
    yield
    left = [t for t in threading.enumerate() if t not in before]
    for thread in left:
        thread.join(timeout=1.0)
    alive = [t.name for t in left if t.is_alive()]
    if alive:
        pytest.fail(f"the test left threads running: {', '.join(alive)}", pytrace=False)


def no_jitter(monkeypatch):
    """Turn the retransmit/backoff jitter off for the test, wherever jittered is called,
    by making random.uniform return 1.0 for the test's duration. util.jittered is the
    plugin's only user of random.uniform (its xids use randint), so nothing else is made
    deterministic; patching the draw rather than each module's jittered name means a
    function that moves to another module stays without jitter."""
    monkeypatch.setattr(importlib.import_module("leasekeeper.util").random, "uniform",
                        lambda low, high: 1.0)


# The components whose private names the tests stub. After __init__, setting an
# underscore name the object does not already have is an error: a stub of a name that
# was renamed or moved would otherwise be a dead write and its test would pass without
# testing anything. The tests' own scratch attributes have no leading underscore.
_GUARDED = (("leasekeeper.keeper", "Keeper"), ("leasekeeper.dhcp.dhcpclient", "DhcpClient"),
            ("leasekeeper.policy", "FollowPolicy"), ("leasekeeper.policy", "ArpNudge"),
            ("leasekeeper.host.carp", "RoleWatcher"),
            ("leasekeeper.dhcp.nexthop", "NextHopQuery"),
            ("leasekeeper.dhcp.exchange", "Exchange"), ("leasekeeper.renewal", "BoundLeasePass"))
_ARMED = "_tripwire_armed"


@pytest.fixture(autouse=True)
def _stub_tripwire(monkeypatch):
    """Arm the private-name tripwire on every guarded class for the test's duration."""
    for modname, clsname in _GUARDED:
        cls = getattr(importlib.import_module(modname), clsname)
        monkeypatch.setattr(cls, "__init__", _armed_init(cls.__init__))
        monkeypatch.setattr(cls, "__setattr__", _guarded_setattr(cls.__setattr__, clsname))


def _armed_init(init):
    def wrapped(self, *args, **kwargs):
        init(self, *args, **kwargs)
        object.__setattr__(self, _ARMED, True)
    return wrapped


def _guarded_setattr(setattr_, clsname):
    def guarded(self, name, value):
        if name.startswith("_") and self.__dict__.get(_ARMED) and not hasattr(self, name):
            raise AttributeError(f"{clsname} has no attribute {name!r}: a stub of a name "
                                 "that does not exist would test nothing")
        setattr_(self, name, value)
    return guarded


def _load(filename, modname):
    path = os.path.join(SCRIPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(modname, path)
    assert spec and spec.loader, path
    module = importlib.util.module_from_spec(spec)

    # Register before exec: dataclasses (and anything else that resolves
    # annotations) looks the module up in sys.modules by __module__.
    sys.modules[modname] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def lk():
    """Facade over the leasekeeper package: every public name from the submodules
    under one namespace, so the tests reach them as lk.* without the daemon
    entry point (../lease_keeper.py) re-exporting its whole API. Also exposes the
    subprocess and time modules the tests monkeypatch."""
    ns = types.SimpleNamespace()

    # In flatten order (a later module's re-export of an earlier one's name is fine).
    _flatten(ns, [importlib.import_module(f"leasekeeper.{name}") for name in (
        "constants", "util", "dhcp.wire", "dhcp.codec", "dhcp.capture", "dhcp.capture_bpf", "host.carp",
        "dhcp.lease", "dhcp.identity", "dhcp.nexthop", "dhcp.exchange", "dhcp.dhcpclient", "heartbeat",
        "policy", "renewal", "host.route", "host.backup_egress", "host.vmac",
        "keeper")])
    ns.subprocess = subprocess
    ns.time = time
    return ns


def _flatten(ns, mods):
    """Copy every public name from each module in `mods` onto `ns`, in order.
    Guards the flatten: a name already bound to a DIFFERENT object means two
    submodules define distinct symbols under one name and the facade would
    silently expose only the last (re-exports -- the same object imported into
    several modules -- are expected and fine)."""
    for mod in mods:
        for name in dir(mod):
            if name.startswith("__"):
                continue
            val = getattr(mod, name)
            assert getattr(ns, name, val) is val, f"lk facade name collision: {name}"
            setattr(ns, name, val)
