#!/bin/sh

# Clear every per-keeper daemon log. Invoked by the configd action
# `carpvipdhcp clear_log` from the Log page's clear button. The current file is
# truncated (the running daemon keeps it open); the files its log rotation
# moved out (.log.1, .log.2, ...) are removed, since the Log page shows them too.
# A file that cannot be cleared does not stop the others; the exit status says that one was
# left. The truncation is in a subshell: ':' is a special builtin, and a redirection that
# fails on one ends a POSIX sh.
# CARPVIPDHCP_LOG_DIR is for the tests only.

log_dir="${CARPVIPDHCP_LOG_DIR:-/var/log}"
failed=0
for log in "${log_dir}"/carpvipdhcp-*.log; do
    [ -f "${log}" ] || continue
    ( : > "${log}" ) 2>/dev/null || failed=1
done
rm -f "${log_dir}"/carpvipdhcp-*.log.[0-9] "${log_dir}"/carpvipdhcp-*.log.[0-9][0-9] || failed=1
exit "${failed}"
