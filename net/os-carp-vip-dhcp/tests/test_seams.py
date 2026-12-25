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

# name: (pattern, {file that may hold it: how many lines there}, the one place per language)
SEAMS = {
    "keeper id mapping": (
        re.compile(r"\[\^(?:A-Za-z0-9|a-zA-Z0-9|A-Za-z\\d|a-zA-Z\\d)\]|tr -c ['\"]?(?:A-Za-z0-9|a-zA-Z0-9)"),
        {f"{_SCRIPTS}/leasekeeper/util.py": 1, f"{_SCRIPTS}/keeperconf.sh": 1,
         "src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php": 1},
        "keeperconf.keeper_id, carpvipdhcp_keeper_id, KeeperFiles::keeperId"),
    "keeper run file names": (
        re.compile(r"carpvipdhcp-\S*\.(?:child\.pid|pid|hb)\b"          # a name with its kind
                   r"|carpvipdhcp-(?:%s|\{\$?\w+\}|\$\{\w+\})\.(?:%s|\{\$?\w+\}|\$\{\w+\})"  # id.kind
                   r"|carpvipdhcp-[\"']\s*[.+]"),                      # a name joined by concatenation
        {f"{_SCRIPTS}/keeperconf.py": 1, f"{_SCRIPTS}/keeperconf.sh": 1,
         "src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php": 1,
         # Runs after the package's files are gone, so it cannot source keeperconf.sh.
         "+POST_DEINSTALL.post": 1},
        "keeperconf.run_file, carpvipdhcp_run_file, KeeperFiles::runFile"),
    "keeper log file name": (
        # carpvipdhcp-<id>.log: rc.d names it, the Log page reads it, clear_log.sh
        # empties it (test_logparse holds the three to each other).
        re.compile(r"carpvipdhcp-\S*\.log\b"),
        {"src/etc/rc.d/carpvipdhcp": 1, f"{_SCRIPTS}/logparse.py": 2, f"{_SCRIPTS}/clear_log.sh": 2},
        "rc.d --logfile, logparse.LOG_GLOB + _LOG_NAME_RE, clear_log.sh"),
    "keeper.conf path": (
        # Rendered where +TARGETS puts it; every reader names that same path.
        re.compile(r"/usr/local/etc/carpvipdhcp/keeper\.conf"),
        {"src/opnsense/service/templates/OPNsense/CarpVipDhcp/+TARGETS": 1,
         f"{_SCRIPTS}/keeperconf.py": 1,
         "src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/FollowUpdate.php": 1,
         "src/opnsense/mvc/app/library/OPNsense/System/Status/CarpVipDhcpStatus.php": 1,
         "src/etc/rc.d/carpvipdhcp": 1, "src/etc/rc.carp_service_status.d/carpvipdhcp": 1},
        ("+TARGETS, keeperconf.KEEPER_CONF, FollowUpdate::KEEPER_CONF, CarpVipDhcpStatus::KEEPER_CONF, "
         "rc.d, CARP status hook")),
    "process liveness probe": (
        # kill(pid, 0) in Python; in the shell, the digit check of a pid read from a
        # pidfile, or kill -0 straight on a command substitution (rc.d's check of a
        # parent pid from ps has its own form, ''|0|1|...).
        re.compile(r"os\.kill\(.*,\s*0\s*\)|''\s*\|\s*\*\[!0-9\]\*|kill -0 \"?\$\("),
        {f"{_SCRIPTS}/leasekeeper/util.py": 1, f"{_SCRIPTS}/keeperconf.sh": 1},
        "util.read_pid + util.process_exists, carpvipdhcp_read_pid"),
}

# A comment line is not code. PHP's doc comments continue with "*"; in the shell a
# line starting with "*" is a case arm, and code.
_COMMENT = {".php": ("//", "#", "/*", "*"), ".inc": ("//", "#", "/*", "*")}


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
            yield os.path.relpath(path, _PLUGIN).replace(os.sep, "/"), lines


def copies(pattern):
    """{file: lines} of every code line in the plugin that matches `pattern`."""
    found = {}
    for rel, lines in _sources():
        comment = _COMMENT.get(os.path.splitext(rel)[1], ("#",))
        n = sum(1 for line in lines if not line.strip().startswith(comment) and pattern.search(line))
        if n:
            found[rel] = n
    return found


@pytest.mark.parametrize("name", sorted(SEAMS))
def test_a_seam_has_one_place_per_language(name):
    pattern, allowed, places = SEAMS[name]
    stray = {rel: n for rel, n in copies(pattern).items() if rel not in allowed}
    assert not stray, f"{name} outside its one place per language ({places}): {stray}"


@pytest.mark.parametrize("name", sorted(SEAMS))
def test_each_place_holds_its_seam_once(name):
    # A second copy inside an allowed file fails, and so does an allowed file that no
    # longer matches: the pattern would have drifted from the code.
    pattern, allowed, _places = SEAMS[name]
    found = copies(pattern)
    assert {rel: found.get(rel, 0) for rel in allowed} == allowed
