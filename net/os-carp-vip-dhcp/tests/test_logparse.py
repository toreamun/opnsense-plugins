"""Unit tests for logparse.py log-line parsing (comments over docstrings)."""
# pylint: disable=missing-function-docstring
import fnmatch
import json
import os
import re
import shutil
import subprocess

import logparse  # sys.path via conftest
import pytest
from keeperconf import keeper_id


_PLUGIN = os.path.join(os.path.dirname(__file__), "..")
_SCRIPTS = os.path.join(_PLUGIN, "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp")
_CLEAR_LOG_SH = os.path.join(_SCRIPTS, "clear_log.sh")
_RC_D = os.path.join(_PLUGIN, "src", "etc", "rc.d", "carpvipdhcp")


def test_line_re_matches_standard_line():
    match = logparse.LINE_RE.match("2026-07-06 12:34:56,789 INFO some message")
    assert match is not None
    assert match.group(1) == "2026-07-06 12:34:56"
    assert match.group(2) == "INFO"
    assert match.group(3) == "some message"


def test_line_re_without_millis():
    match = logparse.LINE_RE.match("2026-07-06 12:34:56 WARNING no millis here")
    assert match is not None
    assert match.group(2) == "WARNING"
    assert match.group(3) == "no millis here"


def test_line_re_rejects_garbage():
    assert logparse.LINE_RE.match("not a log line") is None


def test_keeper_meta_reads_name_keyed_conf(tmp_path, monkeypatch):
    # keeper_info_by_id was converted from positional (parts[0]/parts[4]) to name-keyed
    # dict access; confirm it maps keeper id -> {request, vhid} from the new format.
    conf = tmp_path / "keeper.conf"
    conf.write_text(
        "request=100.64.4.7|iface=eth0|chaddr=aa|vhid=254\n"
        "request=100.64.4.8|iface=eth0|chaddr=bb|vhid=253\n")
    monkeypatch.setattr(logparse, "KEEPER_CONF", str(conf))

    meta = logparse.keeper_info_by_id()
    assert meta["100_64_4_7"] == {"request": "100.64.4.7", "vhid": "254"}
    assert meta["100_64_4_8"] == {"request": "100.64.4.8", "vhid": "253"}


def test_main_parses_tags_and_orders(tmp_path, monkeypatch, capsys):
    # main() globs the per-keeper logs, parses each line, tags it with the keeper's
    # request/vhid, and emits newest-first JSON (the Diagnostics log-viewer feed).
    (tmp_path / "carpvipdhcp-100_64_4_7.log").write_text(
        "2026-07-06 12:00:00,100 INFO older line\n"
        "2026-07-06 12:34:56,789 WARNING newer line\n"
        "a bare continuation line with no timestamp\n")
    monkeypatch.setattr(logparse, "LOG_GLOB", str(tmp_path / "carpvipdhcp-*.log"))
    monkeypatch.setattr(logparse, "keeper_info_by_id",
                        lambda: {"100_64_4_7": {"request": "100.64.4.7", "vhid": "254"}})

    logparse.main()
    records = json.loads(capsys.readouterr().out)

    # newest-first: 12:34 WARNING with the line that continues it, then 12:00 INFO.
    assert [r["timestamp"] for r in records] == ["2026-07-06 12:34:56"] * 2 + ["2026-07-06 12:00:00"]
    assert records[0]["level"] == "WARNING" and records[0]["message"] == "newer line"
    assert records[0]["keeper"] == "100.64.4.7" and records[0]["vhid"] == "254"
    assert records[1]["level"] == "WARNING" and "bare continuation" in records[1]["message"]


def _parsed(tmp_path, monkeypatch, capsys, text):
    (tmp_path / "carpvipdhcp-100_64_4_7.log").write_text(text)
    monkeypatch.setattr(logparse, "LOG_GLOB", str(tmp_path / "carpvipdhcp-*.log"))
    monkeypatch.setattr(logparse, "keeper_info_by_id", dict)
    logparse.main()
    return [(r["timestamp"][-8:], r["level"], r["message"]) for r in json.loads(capsys.readouterr().out)]


def test_a_traceback_stays_with_its_line_under_a_level_filter_and_the_sort(tmp_path, monkeypatch, capsys):
    # The lines of a traceback carry no timestamp or level of their own: they take
    # those of the line they continue, so a level filter keeps them and the
    # newest-first sort leaves them under it, in their order.
    records = _parsed(tmp_path, monkeypatch, capsys,
                      "2026-07-06 12:00:00,100 INFO before\n"
                      "2026-07-06 12:34:56,789 ERROR follow_update retry failed: boom\n"
                      "Traceback (most recent call last):\n"
                      '  File "policy.py", line 1, in watchdog\n'
                      "TypeError: boom\n"
                      "2026-07-06 12:40:00,000 INFO after\n")
    assert records == [
        ("12:40:00", "INFO", "after"),
        ("12:34:56", "ERROR", "follow_update retry failed: boom"),
        ("12:34:56", "ERROR", "Traceback (most recent call last):"),
        ("12:34:56", "ERROR", '  File "policy.py", line 1, in watchdog'),
        ("12:34:56", "ERROR", "TypeError: boom"),
        ("12:00:00", "INFO", "before"),
    ]


def test_a_line_with_no_line_before_it_to_continue_stays_bare(tmp_path, monkeypatch, capsys):
    # The first line of the oldest file kept can be the tail of a cut-off traceback.
    records = _parsed(tmp_path, monkeypatch, capsys,
                      "TypeError: boom\n"
                      "2026-07-06 12:00:00,100 INFO first\n")
    assert records == [("12:00:00", "INFO", "first"), ("", "", "TypeError: boom")]


def test_main_unknown_keeper_falls_back_to_id(tmp_path, monkeypatch, capsys):
    # A log with no keeper.conf entry: keeper falls back to the filename id, vhid
    # empty -- the viewer still shows the lines.
    (tmp_path / "carpvipdhcp-1_2_3_4.log").write_text("2026-07-06 12:00:00 INFO x\n")
    monkeypatch.setattr(logparse, "LOG_GLOB", str(tmp_path / "carpvipdhcp-*.log"))
    monkeypatch.setattr(logparse, "keeper_info_by_id", dict)
    logparse.main()
    records = json.loads(capsys.readouterr().out)
    assert records[0]["keeper"] == "1_2_3_4" and records[0]["vhid"] == ""


def test_main_skips_unreadable_file(tmp_path, monkeypatch, capsys):
    # An unreadable path matching the glob (here a directory) is skipped, not fatal.
    (tmp_path / "carpvipdhcp-dir.log").mkdir()
    monkeypatch.setattr(logparse, "LOG_GLOB", str(tmp_path / "carpvipdhcp-*.log"))
    monkeypatch.setattr(logparse, "keeper_info_by_id", dict)
    logparse.main()
    assert not json.loads(capsys.readouterr().out)


def test_many_debug_lines_do_not_push_out_the_others(tmp_path, monkeypatch, capsys):
    # A keeper writes mostly DEBUG: the cap is for each level, or a warning would be gone from
    # the page within hours while it is still in the log.
    monkeypatch.setattr(logparse, "MAX_LINES_PER_LEVEL", 2)
    records = _parsed(tmp_path, monkeypatch, capsys,
                      "2026-07-06 10:00:00,100 WARNING old warning\n"
                      + "".join(f"2026-07-06 12:00:0{n},100 DEBUG {n}\n" for n in range(4)))
    assert [(level, message) for _, level, message in records] == [
        ("DEBUG", "3"), ("DEBUG", "2"), ("WARNING", "old warning")]


def test_keeper_lines_spans_rotated_files_oldest_first(tmp_path):
    # A log that has just rotated still shows its history: every file its rotation kept.
    log = tmp_path / "carpvipdhcp-1_2_3_4.log"
    log.write_text("c1\nc2\n")
    (tmp_path / "carpvipdhcp-1_2_3_4.log.1").write_text("r1a\nr1b\n")
    (tmp_path / "carpvipdhcp-1_2_3_4.log.2").write_text("r2a\nr2b\n")
    assert logparse.keeper_lines(str(log)) == ["r2a", "r2b", "r1a", "r1b", "c1", "c2"]


def test_keeper_lines_skips_an_unreadable_rotated_file(tmp_path):
    log = tmp_path / "carpvipdhcp-1_2_3_4.log"
    log.write_text("now\n")
    (tmp_path / "carpvipdhcp-1_2_3_4.log.1").mkdir()
    (tmp_path / "carpvipdhcp-1_2_3_4.log.2").write_text("older\n")
    assert logparse.keeper_lines(str(log)) == ["older", "now"]


def test_main_shows_rotated_lines_once_per_keeper(tmp_path, monkeypatch, capsys):
    # The rotated files belong to their keeper (not listed as keepers of their own)
    # and their lines come out in the same newest-first feed.
    (tmp_path / "carpvipdhcp-100_64_4_7.log").write_text("2026-07-06 12:00:00,100 INFO current\n")
    (tmp_path / "carpvipdhcp-100_64_4_7.log.1").write_text("2026-07-06 11:00:00,100 INFO rotated\n")
    monkeypatch.setattr(logparse, "LOG_GLOB", str(tmp_path / "carpvipdhcp-*.log"))
    monkeypatch.setattr(logparse, "keeper_info_by_id",
                        lambda: {"100_64_4_7": {"request": "100.64.4.7", "vhid": "254"}})

    logparse.main()
    records = json.loads(capsys.readouterr().out)
    assert [r["message"] for r in records] == ["current", "rotated"]
    assert {r["keeper"] for r in records} == {"100.64.4.7"}


@pytest.mark.skipif(shutil.which("sh") is None and os.environ.get("CI") != "true",
                    reason="no POSIX sh (dev box); clear_log.sh is checked under CI")
def test_clear_log_truncates_the_current_file_and_removes_rotations(tmp_path):
    # The running daemon keeps the current file open, so it must be truncated, never
    # removed; its rotations go; anything else (an operator's copy) is left alone.
    (tmp_path / "carpvipdhcp-1_2_3_4.log").write_text("current\n")
    (tmp_path / "carpvipdhcp-1_2_3_4.log.1").write_text("rotated\n")
    (tmp_path / "carpvipdhcp-1_2_3_4.log.2").write_text("rotated\n")
    (tmp_path / "carpvipdhcp-1_2_3_4.log.1.bak").write_text("kept by hand\n")

    subprocess.run(["sh", _CLEAR_LOG_SH], env={**os.environ, "CARPVIPDHCP_LOG_DIR": str(tmp_path)},
                   check=True)
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "carpvipdhcp-1_2_3_4.log", "carpvipdhcp-1_2_3_4.log.1.bak"]
    assert (tmp_path / "carpvipdhcp-1_2_3_4.log").read_text() == ""


@pytest.mark.skipif(shutil.which("sh") is None and os.environ.get("CI") != "true",
                    reason="no POSIX sh (dev box); clear_log.sh is checked under CI")
@pytest.mark.skipif(os.geteuid() == 0, reason="root can write every file")
def test_a_log_that_cannot_be_cleared_does_not_stop_the_others(tmp_path):
    locked, other = tmp_path / "carpvipdhcp-1_2_3_4.log", tmp_path / "carpvipdhcp-5_6_7_8.log"
    for log in (locked, other):
        log.write_text("current\n")
    locked.chmod(0o444)
    (tmp_path / "carpvipdhcp-5_6_7_8.log.1").write_text("rotated\n")

    cleared = subprocess.run(["sh", _CLEAR_LOG_SH], env={**os.environ, "CARPVIPDHCP_LOG_DIR": str(tmp_path)},
                             check=False)

    assert cleared.returncode == 1   # so that the page can say it
    assert other.read_text() == ""
    assert sorted(p.name for p in tmp_path.iterdir()) == [locked.name, other.name]


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _captured(pattern, text, flags=0):
    """What `pattern`'s group captures in `text`; a pattern that finds nothing fails."""
    found = re.search(pattern, text, flags)
    assert found is not None, pattern
    return found.group(1)


def _rc_d_log_file(keeper):
    """The log file rc.d hands the keeper `keeper` (its --logfile), from rc.d's own text."""
    text = _read(_RC_D)
    log_dir = _captured(r'^log_dir="([^"]+)"', text, re.MULTILINE)
    name = _captured(r'--logfile "\$\{log_dir\}/([^"]+)"', text)
    return os.path.join(log_dir, name.replace("${keeper_id}", keeper))


def _log_backups():
    source = _read(os.path.join(_SCRIPTS, "lease_keeper.py"))
    return int(_captured(r"^LOG_BACKUP_COUNT = (\d+)", source, re.MULTILINE))


def test_the_log_page_finds_the_file_rc_d_names_and_reads_its_keeper_from_it():
    # rc.d names the file, logparse globs for it and takes the keeper id back out of
    # the name: three spellings of one name that must agree.
    keeper = keeper_id("100.64.4.7")
    path = _rc_d_log_file(keeper)
    assert fnmatch.fnmatchcase(path, logparse.LOG_GLOB)
    assert _captured(logparse._LOG_NAME_RE, path) == keeper   # pylint: disable=protected-access


@pytest.mark.skipif(shutil.which("sh") is None and os.environ.get("CI") != "true",
                    reason="no POSIX sh (dev box); clear_log.sh is checked under CI")
def test_clear_log_clears_the_file_rc_d_names_and_every_rotation_the_daemon_keeps(tmp_path):
    # The name comes from rc.d and the rotation count from the daemon, so a change on
    # either side that clear_log.sh does not follow fails here.
    name = os.path.basename(_rc_d_log_file(keeper_id("100.64.4.7")))
    (tmp_path / name).write_text("current\n")
    for n in range(1, _log_backups() + 1):
        (tmp_path / f"{name}.{n}").write_text("rotated\n")

    subprocess.run(["sh", _CLEAR_LOG_SH], env={**os.environ, "CARPVIPDHCP_LOG_DIR": str(tmp_path)},
                   check=True)
    assert [p.name for p in tmp_path.iterdir()] == [name]
    assert (tmp_path / name).read_text() == ""


def test_a_traceback_continues_across_a_rotation_but_not_into_another_keeper(tmp_path, monkeypatch, capsys):
    # The ERROR line can be the last of the rotated file and its traceback the start of
    # the current one; the next keeper's log starts afresh.
    (tmp_path / "carpvipdhcp-a.log.1").write_text("2026-07-06 12:00:00,100 ERROR boom\n")
    (tmp_path / "carpvipdhcp-a.log").write_text("TypeError: boom\n")
    (tmp_path / "carpvipdhcp-b.log").write_text("ValueError: cut off\n2026-07-06 11:00:00,000 INFO b\n")
    monkeypatch.setattr(logparse, "LOG_GLOB", str(tmp_path / "carpvipdhcp-*.log"))
    monkeypatch.setattr(logparse, "keeper_info_by_id", dict)
    logparse.main()

    records = [(r["keeper"], r["level"], r["message"]) for r in json.loads(capsys.readouterr().out)]
    assert records == [("a", "ERROR", "boom"), ("a", "ERROR", "TypeError: boom"),
                       ("b", "INFO", "b"), ("b", "", "ValueError: cut off")]
