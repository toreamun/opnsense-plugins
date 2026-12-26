"""The test guards in conftest.py: a stub of a private name the object does not have, and
a real system command from the plugin's own code, each fail the test."""
# pylint: disable=missing-function-docstring,protected-access
import sys

import pytest
from keeper_helpers import _keeper


def test_a_stub_of_a_missing_private_name_raises(lk):
    k = _keeper(lk)
    with pytest.raises(AttributeError, match="_no_such_method"):
        k._no_such_method = lambda: None


def test_a_stub_of_an_existing_private_name_and_a_scratch_attribute_are_allowed(lk):
    k = _keeper(lk)
    k._probe_carp_master = lambda: True       # an existing method: a real stub
    k.events = []                             # the test's own scratch attribute
    k._dhcp._ensure_capture = lambda: None    # a component of the keeper
    assert k._probe_carp_master() is True


@pytest.mark.parametrize("component", ["_dhcp", "_follow_policy", "_nudge", "_role"])
def test_every_guarded_component_is_armed(lk, component):
    obj = getattr(_keeper(lk), component)
    with pytest.raises(AttributeError):
        obj._no_such_name = 1


def test_a_real_command_from_the_plugin_fails_and_cannot_be_swallowed(_no_real_commands):
    syscmd = sys.modules["leasekeeper.host.syscmd"]
    with pytest.raises(pytest.fail.Exception, match="/bin/true"):
        syscmd.run(["/bin/true"])           # run() catches OSError: the guard is not one
    with pytest.raises(pytest.fail.Exception, match="/bin/true"):
        syscmd.spawn(["/bin/true"])
    assert len(_no_real_commands) == 2
    _no_real_commands.clear()               # seen: do not fail this test at teardown


def test_a_stubbed_command_and_the_tests_own_commands_pass(lk, monkeypatch):
    assert lk.subprocess.run(["true"], check=False).returncode == 0   # a test's own call, guard on
    syscmd = sys.modules["leasekeeper.host.syscmd"]
    monkeypatch.setattr(lk.subprocess, "run", lambda *a, **k: "stubbed")
    assert syscmd.run(["/sbin/ifconfig"]) == "stubbed"
