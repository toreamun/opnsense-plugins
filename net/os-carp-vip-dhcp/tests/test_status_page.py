"""The Status page's JavaScript (status.volt) run under node on what status.py reads from
the heartbeat the keeper writes: writer, reader and page in one chain."""
# pylint: disable=missing-function-docstring
import json
import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET

import pytest
import status  # sys.path via conftest
from leasekeeper.heartbeat import mismatch_line


_OPNSENSE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense")
_APP = os.path.join(_OPNSENSE, "mvc", "app")
_VOLT = os.path.join(_APP, "views", "OPNsense", "CarpVipDhcp", "status.volt")
_WIDGETS = os.path.join(_OPNSENSE, "www", "js", "widgets")
_NUDGE_SCRIPT = os.path.join(_OPNSENSE, "scripts", "OPNsense", "CarpVipDhcp", "nudge_now.sh")
_DIAGNOSTICS = os.path.join(_APP, "controllers", "OPNsense", "CarpVipDhcp", "Api", "DiagnosticsController.php")
_NODE = shutil.which("node") or shutil.which("nodejs")

# real_time: node is a real program, and its first start on a busy machine takes seconds.
pytestmark = [pytest.mark.skipif(not _NODE and os.environ.get("CI") != "true", reason="needs node"),
              pytest.mark.real_time]


def _function(volt, name):
    """The source of `function name(...) { ... }` in the page, braces balanced."""
    start = volt.index(f"function {name}(")
    depth, i = 0, volt.index("{", start)
    while True:
        depth += {"{": 1, "}": -1}.get(volt[i], 0)
        i += 1
        if depth == 0:
            return volt[start:i]


def _page():
    """The page's text with its translation calls rendered to the text itself."""
    with open(_VOLT, encoding="utf-8") as f:
        volt = f.read()
    return re.sub(r"\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}", lambda m: m.group(1).replace('"', '\\"'), volt)


def _run_node(script):
    assert _NODE, "node is required in CI"
    res = subprocess.run([_NODE, "-e", script], capture_output=True, text=True, check=True, timeout=30)
    return res.stdout


def _run_page_function(name, record, *, constants=(), each=False):
    """What the page's function answers for the record; each: a JSON list, one answer per
    record in the list, from one start of node."""
    page = _page()
    call = f"JSON.stringify({json.dumps(record)}.map((r) => {name}(r)))" if each else f"{name}({json.dumps(record)})"
    parts = [page[(start := page.index(f"const {c} = {{")):page.index("};", start) + 2] for c in constants]
    parts += [_function(page, f) for f in ("orDash", "fmtAge", name)]
    return _run_node("\n".join(parts) + f"\nprocess.stdout.write({call});")


def test_a_mismatch_shows_the_address_the_keeper_got():
    record = status.parse_heartbeat_text(mismatch_line(time.time(), "192.0.2.77", "192.0.2.10"))
    record.update(running=True, request="192.0.2.10", stalled=False)

    cell = _run_page_function("leaseCell", {**record, "lease_state": status.lease_state(record)},
                              constants=["leaseLabels"])

    assert "mismatch" in cell and "192.0.2.77" in cell


# ---- the ARP nudge button ----

def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _nudge_statuses():
    """Every status the nudge call can answer: nudge_now.sh's and the controller's own."""
    controller = _read(_DIAGNOSTICS)
    action = controller[controller.index("function nudgeAction("):]
    return set(re.findall(r'"status": "(\w+)"', _read(_NUDGE_SCRIPT))) | \
        set(re.findall(r"'status' => '(\w+)'", action[:action.index("\n    }")]))


def test_every_nudge_status_but_ok_has_a_message_of_its_own():
    statuses = _nudge_statuses()
    assert {"ok", "not_running", "failed"} <= statuses
    texts = json.loads(_run_page_function("nudgeFailureText", [{"status": s} for s in sorted(statuses)],
                                          constants=["nudgeFailures"], each=True))
    texts = dict(zip(sorted(statuses), texts, strict=True))

    assert texts.pop("ok") == ""
    assert all(texts.values()) and len(set(texts.values())) == len(texts), texts


@pytest.mark.parametrize("answer", [None, {}, {"status": "a status from a newer script"}])
def test_an_answer_the_page_cannot_read_is_shown_as_a_failed_nudge(answer):
    failed = _run_page_function("nudgeFailureText", {"status": "failed"}, constants=["nudgeFailures"])
    assert failed
    assert _run_page_function("nudgeFailureText", answer, constants=["nudgeFailures"]) == failed


def test_the_nudge_button_shows_the_message():
    page = _page()
    click = page[page.index("'.nudge_now', function"):]
    click = click[:click.index("\n    });")]
    assert "nudgeFailureText(data)" in click and "BootstrapDialog" in click


# ---- no rows to show ----

def test_missing_status_data_is_an_error_and_not_an_empty_configuration():
    empty = _run_page_function("noKeepersRow", {"keepers": []})
    assert "No keepers configured." in empty
    assert "tick Enabled" in empty and "CARP virtual IP with its address" in empty
    for data in ({"error": "no data"}, {"keepers": None}, {"keepers": {}}):
        row = _run_page_function("noKeepersRow", data)
        assert "Could not read the keeper status" in row and "No keepers configured" not in row
    assert "no data" in _run_page_function("noKeepersRow", {"error": "no data"})
    assert _run_page_function("noKeepersRow", {"keepers": [{}]}) == ""


# ---- the whole page ----

def _shown_by_the_page(data):
    """{element: content} after the page has loaded and got data as its status."""
    page = _page()
    script = page[page.index("<script>") + len("<script>"):page.index("</script>")]
    return json.loads(_run_node("""
const shown = {};
const document = {};
const $ = (what) => ({
    ready(f) { f(); },
    on() {},
    text(t) { shown[what] = String(t); },
    html(h) { shown[what] = h; },
});
const updateServiceControlUI = () => {};
const setInterval = () => {};
const ajaxGet = (_url, _data, done) => done(""" + json.dumps(data) + """);
""" + script + "\nprocess.stdout.write(JSON.stringify(shown));"))


def test_the_page_has_a_row_of_ten_cells_for_every_keeper(tmp_path):
    conf = tmp_path / "keeper.conf"
    conf.write_text("".join(f"request=192.0.2.{n}|iface=vtnet0|chaddr=00:00:5e:00:01:0{n}|vhid={n}\n" for n in (1, 2)))
    keepers = status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))

    shown = _shown_by_the_page({"carp_demotion": 0, "vlan_mtag_pcp": 1, "keepers": keepers})

    assert shown["#carp_demotion"] == "0"
    rows = shown["#keeper_rows"].split("</tr>")[:-1]
    assert [row.count("<td>") for row in rows] == [10, 10]
    assert "192.0.2.1" in rows[0] and "192.0.2.2" in rows[1]
    assert "undefined" not in shown["#keeper_rows"]


@pytest.mark.parametrize("demotion, warns", [(0, False), (240, False), (-240, True), (None, False)])
def test_a_demotion_below_zero_is_a_warning(demotion, warns):
    cell = _shown_by_the_page({"carp_demotion": demotion, "keepers": []})["#carp_demotion"]
    assert re.sub(r"<[^>]*>", "", cell).startswith("-" if demotion is None else str(demotion))
    assert ("text-warning" in cell) is warns


def test_the_page_shows_failed_diagnostics_instead_of_rows():
    shown = _shown_by_the_page({"error": "no data"})
    assert "Could not read the keeper status" in shown["#keeper_rows"]
    assert shown["#carp_demotion"] == "-"


# ---- the dashboard widget says the same as the page ----

# Just enough jQuery for the widget's cell builders: an element with text, class and attributes.
_JQUERY = """
class BaseTableWidget {}
function $(html) {
    const e = {body: '', attrs: {}};
    e.text = (t) => { e.body = t; return e; };
    e.addClass = (c) => { e.attrs.class = c; return e; };
    e.attr = (k, v) => { e.attrs[k] = v; return e; };
    e.prop = () => '<span ' + JSON.stringify(e.attrs) + '>' + e.body + '</span>';
    return e;
}
"""


def _widget_cell(function, record):
    metadata = ET.parse(os.path.join(_WIDGETS, "Metadata", "CarpVipDhcp.xml"))
    translations = {t.tag: t.text for t in metadata.iterfind("carpvipdhcp/translations/*")}
    widget = _read(os.path.join(_WIDGETS, "CarpVipDhcp.js")).replace("export default class", "class")
    return _run_node(f"{_JQUERY}\n{widget}\nconst w = new CarpVipDhcp();\nw.translations = {json.dumps(translations)};"
                     f"\nprocess.stdout.write(w.{function}({json.dumps(record)}));")


def _judged(record):
    """The record with what status.py makes of it, as in the JSON."""
    return {**record, "lease_state": status.lease_state(record), "gateway_reply": status.gateway_reply(record)}


# (text, class) of each state on the page and in the widget. The page has a Service column that says
# "stopped", and shows the address of a lease that is not the VIP's.
_LEASE_LOOKS = {
    "stopped": (("not held", "label-default"), ("stopped", "text-danger")),
    "stalled": (("stalled", "label-danger"), ("stalled", "text-danger")),
    "config_error": (("configuration error", "label-danger"), ("configuration error", "text-danger")),
    "vip_missing": (("VIP missing", "label-danger"), ("VIP missing", "text-danger")),
    "mismatch": (("mismatch: 192.0.2.77", "label-warning"), ("mismatch", "text-danger")),
    "held": (("held", "label-success"), ("held", "text-success")),
    "other_address": (("192.0.2.88", "label-warning"), ("not held", "text-warning")),
    "standby": (("standby", "label-default"), ("standby", "text-muted")),
    "not_held": (("not held", "label-warning"), ("not held", "text-warning")),
}


def _look(cell):
    """(text, first class that gives a colour)"""
    return re.sub(r"<[^>]*>", "", cell), re.findall(r"\b(?:label|text)-\w+", cell)[0]


def _lease_looks(state):
    record = {"lease_state": state, "mismatch_got": "192.0.2.77", "bound_ip": "192.0.2.88"}
    return (_look(_run_page_function("leaseCell", record, constants=["leaseLabels"])),
            _look(_widget_cell("_leaseSpan", record)))


def test_every_lease_state_has_its_text_and_colour_on_the_page_and_in_the_widget():
    assert set(_LEASE_LOOKS) == set(status.LeaseState)
    assert {state: _lease_looks(state) for state in _LEASE_LOOKS} == _LEASE_LOOKS


def test_a_state_from_a_newer_status_py_looks_like_not_held():
    # A page kept open over an upgrade.
    assert _lease_looks("a newer state") == _LEASE_LOOKS["not_held"]


def test_the_page_and_the_widget_leave_the_judgement_to_status_py():
    # The same rule in two languages comes apart: the pages look up the state, and only status.py makes it.
    widget = _read(os.path.join(_WIDGETS, "CarpVipDhcp.js"))
    for source in (_function(_page(), "leaseCell"), widget):
        assert not re.search(r"\bk\.(?:stalled|config_error|mismatch|running|hb_age|arp_confirmed)\b", source)


@pytest.mark.parametrize("stalled, answered, mark", [
    (False, True, "fa-check"),
    (False, False, "fa-exclamation"),
    (True, True, None),       # its silence is the keeper's, not the gateway's
    (True, False, None),
])
def test_a_stalled_keeper_says_nothing_of_the_gateway(stalled, answered, mark):
    record = _judged({"running": True, "request": "192.0.2.10", "bound_ip": "192.0.2.10", "carp_state": "MASTER",
                      "config_error": False, "vip_missing": False, "mismatch": False, "hb_age": 5,
                      "arp_nudge_interval": 900, "nudge_age": 700, "arp_reply_age": 700,
                      "arp_confirmed": answered, "stalled": stalled})
    for cell in (_run_page_function("nudgeCell", record), _widget_cell("_gatewayReplyGlyph", record)):
        assert re.findall(r"fa-(?:check|exclamation)", cell) == ([mark] if mark else [])


@pytest.mark.parametrize("path", [_VOLT, os.path.join(_WIDGETS, "CarpVipDhcp.js")])
def test_the_page_and_the_widget_read_only_fields_status_py_writes(tmp_path, path):
    # A field with another name reads as undefined in JavaScript: an empty cell, no error.
    conf = tmp_path / "keeper.conf"
    conf.write_text("request=192.0.2.10|iface=vtnet0|chaddr=00:00:5e:00:01:01|vhid=1\n")
    written = status.read_keeper_statuses({}, {}, str(conf), str(tmp_path))[0]
    read = set(re.findall(r"\bk\.(\w+)", _read(path)))
    assert len(read) > 5
    assert not read - set(written)


def test_the_widget_error_is_gone_after_the_next_good_answer():
    # The error stands in the table's place; core's updateTable() removes only its own rows.
    widget = _read(os.path.join(_WIDGETS, "CarpVipDhcp.js")).replace("export default class", "class")
    script = """
let shown = [];
class BaseTableWidget { updateTable() { shown.push('rows'); } }
function $(what) {
    if (what === '<div></div>') { return {text(t) { this.body = t; return this; }}; }
    return {empty() { shown = []; return this; }, append(e) { shown.push(e.body); return this; }};
}
""" + widget + """
const w = new CarpVipDhcp();
w.translations = {error: 'ERROR', none: ''};
w._span = () => ''; w._vipKey = () => ''; w._statusValue = () => '';
(async () => {
    for (const answer of [{error: 'no data'}, {keepers: [{}]}, {error: 'no data'}, {keepers: []}]) {
        w.ajaxCall = async () => answer;
        await w.onWidgetTick();
        console.log(shown.join());
    }
})();
"""
    assert _run_node(script).split() == ["ERROR", "rows", "ERROR", "rows"]


def test_debug_all_on_the_log_page_asks_for_every_line():
    # A line without a level (the rest of a traceback) ranks below DEBUG: only no level at all shows it.
    log_page = _read(os.path.join(os.path.dirname(_VOLT), "log.volt"))
    assert re.search(r"""<option value="">\{\{ lang\._\('Debug \(all\)'\)""", log_page)
