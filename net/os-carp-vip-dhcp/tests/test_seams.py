"""Facts the plugin keeps in more than one language live in one place per language.

A table, not a review habit: each seam names a pattern that marks a copy of the fact
and the files that may hold it. A copy anywhere else fails here, so a new caller has
to go through the one place (and the conformance tests that hold the languages to
each other). Comment lines are not code and are not counted.
"""
# pylint: disable=missing-function-docstring
import os
import re

import pytest

_PLUGIN = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SCRIPTS = "src/opnsense/scripts/OPNsense/CarpVipDhcp"

# name: (pattern, files that may hold it, why)
SEAMS = {
    "keeper id mapping": (
        re.compile(r"\[\^A-Za-z0-9\]|tr -c 'A-Za-z0-9'"),
        {f"{_SCRIPTS}/leasekeeper/util.py", f"{_SCRIPTS}/keeperconf.sh",
         "src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php"},
        "keeperconf.keeper_id, carpvipdhcp_id, KeeperFiles::id"),
    "keeper run file names": (
        re.compile(r"carpvipdhcp-\S*\.(?:child\.pid|pid|hb)\b"          # a name with its kind
                   r"|carpvipdhcp-(?:%s|\{\$?\w+\}|\$\{\w+\})\.(?:%s|\{\$?\w+\}|\$\{\w+\})"  # id.kind
                   r"|carpvipdhcp-'\s*\..*'\.(?:child\.pid|pid|hb)'"),          # PHP '...' . $id . '.hb'
        {f"{_SCRIPTS}/keeperconf.py", f"{_SCRIPTS}/keeperconf.sh",
         "src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php",
         # Runs after the package's files are gone, so it cannot source keeperconf.sh.
         "+POST_DEINSTALL.post"},
        "keeperconf.run_file, carpvipdhcp_run_file, KeeperFiles::runFile"),
    "process liveness probe": (
        # kill(pid, 0) in Python; in the shell, the digit check of a pid read from a
        # pidfile (rc.d's check of a parent pid from ps has its own form, ''|0|1|...).
        re.compile(r"os\.kill\([^)]*,\s*0\)|''\s*\|\s*\*\[!0-9\]\*"),
        {f"{_SCRIPTS}/leasekeeper/util.py", f"{_SCRIPTS}/keeperconf.sh"},
        "util.read_pid + util.process_exists, carpvipdhcp_read_pid"),
}

_COMMENT = ("#", "//", "*", "/*")


def _sources():
    for top in ("src", "."):
        root = os.path.join(_PLUGIN, top)
        names = (os.path.join(d, n) for d, _, ns in os.walk(root) for n in ns) if top == "src" \
            else (os.path.join(root, n) for n in os.listdir(root) if n.startswith("+"))
        for path in names:
            try:
                with open(path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
            except (UnicodeDecodeError, IsADirectoryError):
                continue
            yield os.path.relpath(path, _PLUGIN), lines


def copies(pattern):
    """(file, line number) of every code line in the plugin that matches `pattern`."""
    return [(rel, n) for rel, lines in _sources() for n, line in enumerate(lines, 1)
            if not line.strip().startswith(_COMMENT) and pattern.search(line)]


@pytest.mark.parametrize("name", sorted(SEAMS))
def test_a_seam_has_one_place_per_language(name):
    pattern, allowed, places = SEAMS[name]
    stray = [f"{rel}:{n}" for rel, n in copies(pattern) if rel not in allowed]
    assert not stray, f"{name} outside its one place per language ({places}): {stray}"


@pytest.mark.parametrize("name", sorted(SEAMS))
def test_every_allowed_place_still_holds_its_seam(name):
    # An allowed file that no longer matches means the pattern drifted from the code
    # and would no longer see a copy.
    pattern, allowed, _places = SEAMS[name]
    assert {rel for rel, _n in copies(pattern)} == allowed
