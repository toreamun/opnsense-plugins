"""A failed firewall-alias sync must reach the system log: the configd action, the
controller that calls it and the script that does the work."""
# pylint: disable=missing-function-docstring
import configparser
import os
import re


_OPNSENSE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense")


def _code(*parts):
    """A PHP file without its comments."""
    with open(os.path.join(_OPNSENSE, *parts), encoding="utf-8") as f:
        return re.sub(r"/\*.*?\*/|//[^\n]*", "", f.read(), flags=re.DOTALL)


def test_configd_reports_a_failed_sync():
    # With errors:no configd answers OK and logs nothing, whatever the script's status.
    # A plain script action answers OK or "Error (n)" and logs the status.
    actions = configparser.RawConfigParser()
    actions.read(os.path.join(_OPNSENSE, "service", "conf", "actions.d", "actions_carpvipdhcp.conf"))
    assert actions.get("sync_aliases", "type") == "script"
    assert not actions.has_option("sync_aliases", "errors")


def test_apply_logs_a_sync_that_did_not_answer_ok():
    code = _code("mvc", "app", "controllers", "OPNsense", "CarpVipDhcp", "Api", "ServiceController.php")
    assert re.search(r"\$(\w+) = trim\(\(string\)\(new Backend\(\)\)->configdRun\('carpvipdhcp sync_aliases'\)\);\s*"
                     r"if \(\$\1 !== 'OK'\) \{\s*openlog\('carpvipdhcp', LOG_ODELAY, LOG_USER\);\s*"
                     r"syslog\(LOG_ERR,", code)


def test_apply_syncs_also_when_a_keeper_did_not_start():
    # One keeper that fails to start makes the reconfigure answer "failed"; the others run.
    code = _code("mvc", "app", "controllers", "OPNsense", "CarpVipDhcp", "Api", "ServiceController.php")
    sync = code[code.index("function reconfigureAction"):code.index("sync_aliases")]
    assert re.findall(r"if \(.*", sync) == ["if ($this->request->isPost()) {"]
    assert "return" not in sync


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
