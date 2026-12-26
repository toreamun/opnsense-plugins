#!/bin/sh
# Ask a running keeper (by request address) to send an ARP nudge right now.
# Sends SIGUSR1 to the daemon, which nudges when it next waits: at once, or after the DHCP
# exchange it is in. Emits a one-line JSON status for the Diagnostics API.
#
# The argument is mapped to the keeper's filesystem-safe id by the one shell
# mapping (keeperconf.sh, as rc.d does), so whatever we receive can only ever form
# a pidfile name from [A-Za-z0-9_].

. "$(dirname "$0")/keeperconf.sh"
child_pidfile=$(carpvipdhcp_run_file "$(carpvipdhcp_keeper_id "$1")" child.pid)

if [ ! -f "${child_pidfile}" ]; then
    echo '{"status": "not_running"}'
    exit 0
fi

if ! carpvipdhcp_read_pid "${child_pidfile}" >/dev/null; then
    echo '{"status": "bad_pidfile"}'
    exit 0
fi

if ! pid=$(carpvipdhcp_keeper_pid "${child_pidfile}"); then
    echo '{"status": "not_running"}'    # the keeper died without removing the file
    exit 0
fi

if kill -USR1 "${pid}" 2>/dev/null; then
    echo '{"status": "ok"}'
else
    echo '{"status": "signal_failed"}'
fi
