"""A keeper's id and run file names agree in Python and the shell (and in PHP:
tests/php/test_keeper_files.php), all three read from tests/keeper_files_cases.json.
tests/test_seams.py keeps each language to its one copy.
"""
# pylint: disable=missing-function-docstring
import json
import os
import re
import shutil
import subprocess

import pytest

import keeperconf  # sys.path via conftest  # type: ignore

_HERE = os.path.dirname(os.path.abspath(__file__))
_KEEPERCONF_SH = os.path.join(_HERE, "..", "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp",
                              "keeperconf.sh")
with open(os.path.join(_HERE, "keeper_files_cases.json"), encoding="utf-8") as _f:
    SPEC = json.load(_f)
_FILES = [(case, kind, SPEC["run_dir"] + "/" + name.format(id=case["id"]))
          for case in SPEC["cases"] for kind, name in SPEC["kinds"].items()]


def _sh(*lines):
    """What the shell prints after sourcing keeperconf.sh and running `lines`."""
    if not shutil.which("sh"):
        if os.environ.get("CI") == "true":
            pytest.fail("no POSIX sh under CI")
        pytest.skip("needs a POSIX sh")
    script = ". \"$1\"\n" + "\n".join(lines)
    return subprocess.run(["sh", "-c", script, "sh", _KEEPERCONF_SH], capture_output=True, text=True,
                          check=True).stdout


@pytest.mark.parametrize("case", SPEC["cases"], ids=lambda c: c["request"] or "empty")
def test_python_and_the_shell_give_a_request_the_same_id(case):
    assert keeperconf.keeper_id(case["request"]) == case["id"]
    assert _sh(f"carpvipdhcp_keeper_id '{case['request']}'") == case["id"]


@pytest.mark.parametrize("case, kind, path", _FILES, ids=lambda v: v if isinstance(v, str) else "")
def test_python_and_the_shell_name_a_run_file_alike(case, kind, path):
    assert keeperconf.run_file(case["id"], kind) == path
    assert _sh(f"carpvipdhcp_run_file '{case['id']}' '{kind}'") == path


def test_the_cases_cover_every_kind():
    assert len(SPEC["cases"]) >= 5
    assert set(SPEC["kinds"]) == {"pid", "child.pid", "hb"}


def test_the_run_directory_is_the_same():
    assert keeperconf.RUN_DIR == SPEC["run_dir"]
    assert _sh('printf %s "${CARPVIPDHCP_RUN_DIR}"') == SPEC["run_dir"]

    # The shell expands run_file '*' unquoted as a glob: the directory must hold no
    # whitespace or glob character (keeperconf.sh).
    assert re.fullmatch(r"[A-Za-z0-9/._-]+", SPEC["run_dir"])
