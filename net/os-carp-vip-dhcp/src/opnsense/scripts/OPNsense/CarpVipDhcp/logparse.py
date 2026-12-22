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
import glob
import json
import os
import re

from keeperconf import KEEPER_CONF, keeper_id, read_keeper_records


LOG_GLOB = "/var/log/carpvipdhcp-*.log"
MAX_LINES_PER_KEEPER = 500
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
    """The newest MAX_LINES_PER_KEEPER lines of one keeper's log, oldest first: the current
    file, then the files the daemon's RotatingFileHandler moved out (path.1 newest,
    path.2, ... numbered without gaps), until the cap is reached or a number is
    missing, so a log that has just rotated still shows its recent history. An
    unreadable file is skipped."""
    lines = []
    name, number = path, 0
    while len(lines) < MAX_LINES_PER_KEEPER and os.path.exists(name):
        try:
            with open(name, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines() + lines
        except OSError:
            pass
        number += 1
        name = f"{path}.{number}"
    return lines[-MAX_LINES_PER_KEEPER:]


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

        timestamp, level = "", ""   # of the line a bare line continues; none before the first
        for line in keeper_lines(path):
            parsed = LINE_RE.match(line)
            if parsed:
                timestamp, level, message = parsed.groups()
            elif line.strip():
                message = line
            else:
                continue

            records.append({
                "timestamp": timestamp, "keeper": label, "vhid": vhid, "level": level, "message": message,
            })

    # Newest first: the grid shows this order by default (the user can still
    # re-sort any column). The sort is stable, so the lines of one second, and a
    # traceback under its line, keep the order they were written in.
    records.sort(key=lambda record: record["timestamp"], reverse=True)
    print(json.dumps(records))


if __name__ == "__main__":
    main()
