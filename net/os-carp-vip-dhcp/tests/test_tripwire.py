"""The private-name tripwire in conftest.py: a stub of a name the object does not have
fails the test instead of being a dead write."""
# pylint: disable=missing-function-docstring,protected-access
import pytest

from test_daemon import _keeper


def test_a_stub_of_a_missing_private_name_raises(lk):
    k = _keeper(lk)
    with pytest.raises(AttributeError, match="_no_such_method"):
        k._no_such_method = lambda: None


def test_a_stub_of_an_existing_private_name_and_a_scratch_attribute_are_allowed(lk):
    k = _keeper(lk)
    k._probe_carp_master = lambda: True       # an existing method: a real stub
    k.events = []                             # the test's own scratch attribute
    k._dhcp._ensure_sniffer = lambda: None    # a component of the keeper
    assert k._probe_carp_master() is True


@pytest.mark.parametrize("component", ["_dhcp", "_follow", "_nudge", "_role"])
def test_every_guarded_component_is_armed(lk, component):
    obj = getattr(_keeper(lk), component)
    with pytest.raises(AttributeError):
        setattr(obj, "_no_such_name", 1)
