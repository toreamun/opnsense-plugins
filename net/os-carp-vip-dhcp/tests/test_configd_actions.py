"""Who may start the plugin's configd actions: configd runs them as root for every local user
unless the action names the groups."""
import configparser
import os

import pytest


_ACTIONS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "service",
                        "conf", "actions.d", "actions_carpvipdhcp.conf")
_ONLY_READS = {"status", "diag", "log", "version"}
_DAEMON_ONLY = {"follow_update"}


def _actions():
    actions = configparser.ConfigParser(interpolation=None)
    assert actions.read(_ACTIONS)
    return actions


def test_the_actions_that_only_read_exist():
    """A renamed action must not fall out of the lists above."""
    assert _ONLY_READS | _DAEMON_ONLY <= set(_actions().sections())


@pytest.mark.parametrize("name", sorted(set(_actions().sections()) - _ONLY_READS))
def test_an_action_that_changes_something_is_not_for_every_local_user(name):
    """wwwonly is the web GUI. Only a keeper, which runs as root, asks for a follow."""
    groups = set(_actions()[name].get("allowed_groups", "").split(","))
    assert groups == ({"wheel"} if name in _DAEMON_ONLY else {"wheel", "wwwonly"})
