"""Who may start the plugin's configd actions: configd runs them as root for every local user
unless the action names the groups. And a failed firewall-alias sync must reach the system log: the
action, the controller that calls it and the script that does the work."""
# pylint: disable=missing-function-docstring
import configparser
import os
import re

import pytest


_OPNSENSE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense")
_ACTIONS = os.path.join(_OPNSENSE, "service", "conf", "actions.d", "actions_carpvipdhcp.conf")
_ONLY_READS = {"status", "diag", "log"}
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


@pytest.mark.parametrize("verb", ["start", "stop", "restart"])
@pytest.mark.parametrize("suffix, parameters", [("", ""), ("_keeper", "%s")])
def test_a_service_action_does_what_its_name_says(verb, suffix, parameters):
    # Without the parameter the action for one keeper would act on all of them.
    action = _actions()[verb + suffix]
    assert action["command"] == f"/usr/local/etc/rc.d/carpvipdhcp one{verb}"
    assert action["parameters"] == parameters


# ---- a failed alias sync ----

def _code(*parts):
    """A PHP file without its comments."""
    with open(os.path.join(_OPNSENSE, *parts), encoding="utf-8") as f:
        return re.sub(r"/\*.*?\*/|//[^\n]*", "", f.read(), flags=re.DOTALL)


@pytest.mark.parametrize("action", ["sync_aliases", "clear_log"])
def test_configd_reports_a_failed_script(action):
    # With errors:no configd answers OK and logs nothing, whatever the script's status.
    # A plain script action answers OK or "Error (n)" and logs the status.
    actions = _actions()
    assert actions.get(action, "type") == "script"
    assert not actions.has_option(action, "errors")


def test_apply_logs_a_sync_that_did_not_answer_ok():
    code = _code("mvc", "app", "controllers", "OPNsense", "CarpVipDhcp", "Api", "ServiceController.php")
    assert re.search(r"\$(\w+) = trim\(\(string\)\(new Backend\(\)\)->configdRun\('carpvipdhcp sync_aliases'\)\);\s*"
                     r"if \(\$\1 !== 'OK'\) \{\s*openlog\('carpvipdhcp', LOG_ODELAY, LOG_USER\);\s*"
                     r"syslog\(LOG_ERR,", code)


def test_the_script_checks_that_the_filter_was_reloaded():
    code = _code("scripts", "OPNsense", "CarpVipDhcp", "manage_alias.php")
    reload = code[code.index("configdRun('filter reload')"):]
    assert re.search(r"!== 'OK'\) \{\s*ScriptLog::report\(LOG_ERR,.*?exit\(1\);", reload[:500], re.DOTALL)
    assert reload.index("exit(1)") < reload.index("reloaded\\n")


def test_every_message_of_the_script_goes_to_the_system_log():
    # configd keeps neither output of a plain script action.
    assert "STDERR" not in _code("scripts", "OPNsense", "CarpVipDhcp", "manage_alias.php")
    log = _code("mvc", "app", "models", "OPNsense", "CarpVipDhcp", "ScriptLog.php")

    # Saving the configuration changes the process's syslog identity: set it every time.
    assert re.search(r"openlog\('carpvipdhcp',.*?syslog\(\$level, \$message\)", log, re.DOTALL)
