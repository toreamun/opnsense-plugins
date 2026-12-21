"""The Status page's JavaScript (status.volt) run under node on what status.py reads from
the heartbeat the keeper writes: writer, reader and page in one chain."""
# pylint: disable=missing-function-docstring
import json
import os
import re
import shutil
import subprocess

import pytest

import status  # sys.path via conftest  # type: ignore
from leasekeeper.heartbeat import mismatch_line  # type: ignore

_VOLT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "mvc", "app", "views",
                     "OPNsense", "CarpVipDhcp", "status.volt")
_NODE = shutil.which("node") or shutil.which("nodejs")

pytestmark = pytest.mark.skipif(not _NODE and os.environ.get("CI") != "true", reason="needs node")


def _function(volt, name):
    """The source of `function name(...) { ... }` in the page, braces balanced."""
    start = volt.index(f"function {name}(")
    depth, i = 0, volt.index("{", start)
    while True:
        depth += {"{": 1, "}": -1}.get(volt[i], 0)
        i += 1
        if depth == 0:
            return volt[start:i]


def _run_page_function(name, record):
    with open(_VOLT, encoding="utf-8") as f:
        volt = f.read()

    # The page's translation calls render to the text itself.
    source = re.sub(r"\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}", lambda m: m.group(1).replace('"', '\\"'),
                    _function(volt, "dash") + "\n" + _function(volt, name))
    script = f"{source}\nprocess.stdout.write({name}({json.dumps(record)}));"
    assert _NODE, "node is required in CI"
    res = subprocess.run([_NODE, "-e", script], capture_output=True, text=True, check=True, timeout=30)
    return res.stdout


def test_a_mismatch_shows_the_address_the_keeper_got():
    record = status.parse_heartbeat_text(mismatch_line(1_700_000_000, "192.0.2.77", "192.0.2.10"))
    record.update(running=True, request="192.0.2.10", config_error=False)

    cell = _run_page_function("leaseCell", record)

    assert "mismatch" in cell and "192.0.2.77" in cell
