"""The JavaScript of the Settings page (index.volt) and the Log page (log.volt), run as a whole
under node with a stand-in for jQuery that records what the page asks of it."""
# pylint: disable=missing-function-docstring
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest


_APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "mvc", "app")
_VIEWS = os.path.join(_APP, "views", "OPNsense", "CarpVipDhcp")
_CONTROLLERS = os.path.join(_APP, "controllers", "OPNsense", "CarpVipDhcp")
_NODE = shutil.which("node") or shutil.which("nodejs")

# real_time: node is a real program, and its first start on a busy machine takes seconds.
pytestmark = [pytest.mark.skipif(not _NODE and os.environ.get("CI") != "true", reason="needs node"),
              pytest.mark.real_time]

# One element per selector, made at the first use. A form field's row is the element
# "<selector> row". `calls` lists what the page asked of the grid and of the server.
_PAGE = r"""
const calls = [];
const elements = {};
const document = {};
function $(selector) {
    if (selector === document) {
        return {ready: (start) => start()};
    }
    if (!elements[selector]) {
        const e = {handlers: {}, attrs: {}, classes: [], value: '', checked: false, visible: true};
        e.on = (event, target, handler) => {
            e.handlers[handler ? event + ' ' + target : event] = handler || target;
            return e;
        };
        e.click = (handler) => e.on('click', handler);
        e.change = (handler) => e.on('change', handler);
        e.val = () => e.value;
        e.is = (state) => state === ':checked' && e.checked;
        e.attr = (name) => e.attrs[name];
        e.hasClass = (name) => e.classes.includes(name);
        e.closest = (tag) => $(selector + ' row');
        e.toggle = (show) => { e.visible = show; };
        e.detach = () => e;
        e.prependTo = (parent) => { parent.first = selector; };
        e.appendTo = (parent) => { parent.last = selector; };
        e.UIBootgrid = (setup) => { e.grid = setup; };
        e.bootgrid = (command) => { calls.push('grid ' + command); };
        e.SimpleActionButton = () => { e.actionButton = true; };
        elements[selector] = e;
    }
    return elements[selector];
}
const updateServiceControlUI = (service) => calls.push('service ' + service);
const setTimeout = (handler) => handler();
let answer = null;      // the server answers when the test calls it
const ajaxCall = (url, data, done) => { calls.push(url); answer = () => done({}); };
let confirmed = null;
const stdDialogConfirm = (title, text, yes, no, done) => { confirmed = done; };
"""


def _run_page(page, then):
    """What `then` returns, run after the page's own script."""
    assert _NODE, "node is required in CI"
    with open(os.path.join(_VIEWS, page), encoding="utf-8") as f:
        script = f.read().split("<script>")[1].split("</script>")[0]
    program = f"{_PAGE}\n{script}\nprocess.stdout.write(JSON.stringify((() => {{ {then} }})()));"
    res = subprocess.run([_NODE, "-e", program], capture_output=True, text=True, check=False, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _actions(controller):
    with open(os.path.join(_CONTROLLERS, "Api", controller), encoding="utf-8") as f:
        return set(re.findall(r"public function (\w+)Action\(", f.read()))


def _form_fields():
    form = ET.parse(os.path.join(_CONTROLLERS, "forms", "dialogKeeper.xml"))
    return {field.findtext("id") for field in form.iter("field")}


# ---- the Settings page ----

_ROWS = ["backupEgress", "backupEgressForm", "backupEgressGateway", "backupEgressInterface", "backupEgressPrefixes"]


def _visible_rows(mode, *, egress, form="default", advanced_mode=True, advanced_rows=()):
    setup = {"mode": mode, "egress": egress, "form": form,
             "advanced": advanced_mode, "advancedRows": list(advanced_rows)}
    return _run_page("index.volt", f"""
        const s = {json.dumps(setup)};
        const field = (id) => $('#keeper\\\\.' + id);
        field('defaultRouteMode').value = s.mode;
        field('backupEgress').checked = s.egress;
        field('backupEgressForm').value = s.form;
        s.advancedRows.forEach((id) => {{ field(id).closest('tr').attrs['data-advanced'] = 'true'; }});
        $("#DialogKeeper [id^='show_advanced_']").classes = s.advanced ? ['fa-toggle-on'] : [];
        $('#DialogKeeper').handlers['shown.bs.modal']();
        return {json.dumps(_ROWS)}.filter((id) => field(id).closest('tr').visible);
    """)


@pytest.mark.parametrize("mode, egress, form, visible", [
    ("off", False, "default", []),
    ("off", True, "prefixes", []),           # the value is kept, but does nothing with the mode off
    ("observe", False, "prefixes", ["backupEgress"]),
    ("enforce", True, "default", _ROWS[:4]),
    ("enforce", True, "prefixes", _ROWS),
])
def test_the_dialog_shows_only_the_fields_that_do_something(mode, egress, form, visible):
    assert _visible_rows(mode, egress=egress, form=form) == visible


def test_an_advanced_field_also_needs_the_advanced_mode():
    rows = {"egress": True, "form": "prefixes", "advanced_rows": ["backupEgressForm", "backupEgressPrefixes"]}
    assert _visible_rows("enforce", advanced_mode=False, **rows) == [
        "backupEgress", "backupEgressGateway", "backupEgressInterface"]
    assert _visible_rows("enforce", advanced_mode=True, **rows) == _ROWS


def test_the_dialog_listens_to_the_fields_it_reads_and_to_the_advanced_toggle():
    listened = _run_page("index.volt", """
        return [Object.keys(elements).filter((s) => elements[s].handlers.change),
                Object.keys($('#DialogKeeper').handlers)];
    """)
    with open(os.path.join(_VIEWS, "index.volt"), encoding="utf-8") as f:
        read = set(re.findall(r'\$\("#keeper\\\\\.(\w+)"\)\.(?:val|is)\(', f.read()))

    assert len(listened[0]) == 1
    assert set(re.findall(r"#keeper\\\.(\w+)", listened[0][0])) == read
    assert set(listened[1]) == {"shown.bs.modal", "click [id^='show_advanced_']"}


def test_the_fields_the_dialog_script_names_are_in_the_form():
    with open(os.path.join(_VIEWS, "index.volt"), encoding="utf-8") as f:
        page = f.read()
    named = set(re.findall(r'toggleRow\("(\w+)"', page)) | set(re.findall(r"#keeper\\\\\.(\w+)", page))
    assert set(_ROWS) <= named
    assert {f"keeper.{name}" for name in named} <= _form_fields()


def test_the_settings_grid_calls_actions_that_exist():
    grid = _run_page("index.volt", "return $('#grid-keepers').grid;")
    assert set(grid) == {"search", "get", "set", "add", "del", "toggle"}
    called = {url.removeprefix("/api/carpvipdhcp/settings/").rstrip("/") for url in grid.values()}
    assert called <= _actions("SettingsController.php")


# ---- the Log page ----

def test_the_log_page_calls_actions_that_exist_and_sends_the_level():
    grid = _run_page("log.volt", """
        $('#level_filter').value = 'WARNING';
        const grid = $('#grid-log').grid;
        return {url: grid.search, request: grid.options.requestHandler({current: 1})};
    """)
    assert grid["url"].removeprefix("/api/carpvipdhcp/diagnostics/") in _actions("DiagnosticsController.php")
    assert grid["request"] == {"current": 1, "level": "WARNING"}


def test_the_log_is_cleared_only_after_a_yes_and_read_again_when_that_is_done():
    asked, sent, done = _run_page("log.volt", """
        $('#clear_log').handlers.click();
        const asked = [...calls];
        confirmed();
        const sent = [...calls];
        answer();
        return [asked, sent, calls];
    """)
    assert asked == []
    assert sent == ["/api/carpvipdhcp/diagnostics/clearLog"]
    assert done == [*sent, "grid reload"]
    assert "clearLog" in _actions("DiagnosticsController.php")


def test_another_level_reads_the_log_again():
    assert _run_page("log.volt", "$('#level_filter').handlers.change(); return calls;") == ["grid reload"]


def test_the_filter_and_the_clear_button_are_moved_into_the_grid():
    assert _run_page("log.volt", """
        const bar = $('#grid-log-header .actionBar');
        return [bar.first, bar.last];
    """) == ["#level-wrapper", "#command-wrapper"]


@pytest.mark.parametrize("row, keeper, level", [
    ({"keeper": "192.0.2.10", "vhid": "7", "level": "ERROR"}, "192.0.2.10 vhid 7", "label-danger"),
    ({"keeper": "192.0.2.10", "level": "INFO"}, "192.0.2.10", "label-info"),
    ({"level": "DEBUG"}, "", "label-default"),
    ({}, "", None),          # the rest of a traceback has no level
])
def test_a_log_line_shows_its_keeper_and_level(row, keeper, level):
    keeper_cell, level_cell = _run_page("log.volt", f"""
        const f = $('#grid-log').grid.options.formatters;
        return [f.keeper(null, {json.dumps(row)}), f.level(null, {json.dumps(row)})];
    """)
    assert re.sub(r"<[^>]*>", "", keeper_cell) == keeper
    assert re.findall(r"label-\w+", level_cell) == ([level] if level else [])
