#!/usr/local/bin/python3
"""Parse the per-keeper daemon logs into structured JSON records (root, via configd).

Each lease_keeper.py log line looks like:
    2026-07-06 12:34:56,789 INFO some message
Output: a JSON array of {timestamp, keeper, vhid, level, message}, newest first,
which the Diagnostics API feeds to a searchable/sortable bootgrid. A keeper's log
includes the files its rotation moved out (see keeper_lines). A line without a
timestamp (a traceback, say) continues the line before it and takes its timestamp
and level, so a level filter keeps it and the sort leaves it in place.
"""
import collections
import glob
import json
import os
import re

from keeperconf import KEEPER_CONF, keeper_id, read_keeper_records


LOG_GLOB = "/var/log/carpvipdhcp-*.log"
MAX_LINES_PER_LEVEL = 500   # of each keeper; its log is mostly DEBUG, which must not push out a warning
_LOG_NAME_RE = re.compile(r"carpvipdhcp-(.+)\.log$")   # the keeper id in a log file name
LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d+)?\s+(\w+)\s+(.*)$")


def keeper_info_by_id():
    """Map the filesystem-safe keeper id to {request, vhid} via keeper.conf."""
    meta = {}
    for rec in read_keeper_records(KEEPER_CONF):
        request = rec.get("request", "")
        vhid = rec.get("vhid", "")
        meta[keeper_id(request)] = {"request": request, "vhid": vhid}
    return meta


def keeper_lines(path):
    """The lines of one keeper's log, oldest first: the current file, and before it the files
    the daemon's RotatingFileHandler moved out (path.1 newest, path.2, ... numbered without
    gaps). The daemon bounds their size and number. An unreadable file is skipped."""
    lines = []
    name, number = path, 0
    while os.path.exists(name):
        try:
            with open(name, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines() + lines
        except OSError:
            pass
        number += 1
        name = f"{path}.{number}"
    return lines


def newest_of_each_level(records):
    """The newest MAX_LINES_PER_LEVEL records of each level, in the order given (oldest first)."""
    seen = collections.Counter()
    kept = []
    for record in reversed(records):
        seen[record["level"]] += 1
        if seen[record["level"]] <= MAX_LINES_PER_LEVEL:
            kept.append(record)
    return kept[::-1]


def main():
    """Emit the merged, newest-first JSON array of parsed log records."""
    meta = keeper_info_by_id()
    records = []
    for path in sorted(glob.glob(LOG_GLOB)):
        match = _LOG_NAME_RE.match(os.path.basename(path))
        kid = match.group(1) if match else os.path.basename(path)
        info = meta.get(kid, {})
        label = info.get("request", kid)
        vhid = info.get("vhid", "")

        of_keeper = []
        timestamp, level = "", ""   # of the line a bare line continues; none before the first
        for line in keeper_lines(path):
            parsed = LINE_RE.match(line)
            if parsed:
                timestamp, level, message = parsed.groups()
            elif line.strip():
                message = line
            else:
                continue

            of_keeper.append({
                "timestamp": timestamp, "keeper": label, "vhid": vhid, "level": level, "message": message,
            })
        records += newest_of_each_level(of_keeper)

    # Newest first: the grid shows this order by default (the user can still
    # re-sort any column). The sort is stable, so the lines of one second, and a
    # traceback under its line, keep the order they were written in.
    records.sort(key=lambda record: record["timestamp"], reverse=True)
    print(json.dumps(records))


if __name__ == "__main__":
    main()
