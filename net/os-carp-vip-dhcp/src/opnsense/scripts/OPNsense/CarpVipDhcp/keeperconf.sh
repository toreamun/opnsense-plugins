#!/bin/sh
# Shared keeper.conf line parser for the CARP-VIP DHCP lease keepers.
#
# Sourced by the rc.d service (etc/rc.d/carpvipdhcp) and the CARP status hook
# (etc/rc.carp_service_status.d/carpvipdhcp) so both read keeper.conf through ONE
# implementation and cannot drift from each other. It is the shell counterpart of
# keeperconf.py (the Python reader); tests/test_reader_conformance.py asserts the
# two agree. POSIX sh, no rc.subr dependency, so it is also testable in isolation.
#
# keeper.conf is one keeper per line: pipe-separated KEY=VALUE fields in no fixed
# order (rendered by the configd template).

# A keeper's id and the names of its run files, for every shell caller (the rc.d
# service, the CARP hooks, nudge_now.sh). keeperconf.py and KeeperFiles.php are the
# Python and PHP counterparts; tests/test_keeper_files.py holds all three to the same
# names, and tests/test_seams.py keeps the shell to this one copy.

# The run directory, shared with vmac.sh (same variable, same default); a test may
# point it elsewhere. It must hold no whitespace or glob character: callers expand
# carpvipdhcp_run_file '*' unquoted, as a glob.
: "${CARPVIPDHCP_RUN_DIR:=/var/run}"

# carpvipdhcp_keeper_id <request>: the keeper's filesystem-safe id, every character but
# [A-Za-z0-9] made '_'. printf, not echo, so no trailing newline becomes a '_'.
carpvipdhcp_keeper_id()
{
    printf '%s' "$1" | tr -c 'A-Za-z0-9' '_'
}

# carpvipdhcp_run_file <id> <kind>: the path of one of a keeper's run files: pid (the
# supervisor's), child.pid (the keeper's own) or hb (its heartbeat). An id of '*' gives
# the glob over every keeper, for an unquoted expansion.
carpvipdhcp_run_file()
{
    printf '%s/carpvipdhcp-%s.%s' "${CARPVIPDHCP_RUN_DIR}" "$1" "$2"
}

# carpvipdhcp_read_pid <pidfile>: print the process id the file records; fail, printing
# nothing, when there is no regular file or it does not hold a positive decimal number. 0 and
# below are no process: a signal to 0 reaches our own process group, and one to -1 every
# process. The Python counterpart is util.read_pid (tests/test_pidfiles.py). A
# subshell body, so its variable does not leak into the caller.
carpvipdhcp_read_pid()
(
    [ -f "$1" ] || return 1          # absent, or no regular file (a FIFO would block cat)
    pid=$(cat "$1" 2>/dev/null) || return 1
    case "${pid}" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#pid}" -le 18 ] && [ "${pid}" -gt 0 ] || return 1    # longer is no pid, as in util.py
    printf '%s' "${pid}"
)

# carpvipdhcp_keeper_pid <pidfile>: print the pid it holds when that process lives and
# is what the file is named after: the keeper for a child.pid, else its supervisor. An old
# file may hold the pid of another process, also the keeper's own supervisor, or one another
# user has given a keeper's title.
carpvipdhcp_keeper_pid()
(
    pid=$(carpvipdhcp_read_pid "$1") || return 1
    owner=${1##*/}
    owner=${owner%.pid}
    [ "$(ps -o ruid= -p "${pid}" 2>/dev/null | tr -d ' ')" = 0 ] || return 1
    args=$(ps -ww -o args= -p "${pid}" 2>/dev/null)
    case "${owner}" in
        # The keeper has it in its --pidfile.
        *.child) case "${args}" in *python3*keeper.py\ *"/${owner}.pid"*) ;; *) return 1 ;; esac ;;
        # The supervisor has it in its title, or in -t before its first launch.
        *) case "${args}" in "daemon: ${owner}["*|*/daemon\ -f\ *" -t ${owner} "*) ;; *) return 1 ;; esac ;;
    esac
    printf '%s' "${pid}"
)

# carpvipdhcp_parse_line <line>: parse one record into the shell field variables
# (request, iface, chaddr, demote): the ones the shell scripts read. The daemon reads the rest
# of its record itself (lease_keeper.py --conf), so settings such as the DHCP client-id are not
# handled here. All of them are reset first, then each field is dispatched by key:
# any other key is ignored and a missing key keeps the empty reset. Peels one field
# at a time with parameter expansion, so there are no IFS/glob side effects. Values
# may contain '=' (split on the first only). The caller reads the variables above
# after the call.
carpvipdhcp_parse_line()
{
    request='' iface='' chaddr='' demote=''
    # Namespaced scratch temporaries (POSIX sh has no `local`), unset at the end so
    # sourcing this parser does not leak them into the caller's environment.
    _kc_rest="$1"
    while [ -n "${_kc_rest}" ]; do
        _kc_field="${_kc_rest%%|*}"
        case "${_kc_rest}" in *"|"*) _kc_rest="${_kc_rest#*|}" ;; *) _kc_rest='' ;; esac
        case "${_kc_field}" in
            request=*) request="${_kc_field#*=}" ;;
            iface=*) iface="${_kc_field#*=}" ;;
            chaddr=*) chaddr="${_kc_field#*=}" ;;
            demote=*) demote="${_kc_field#*=}" ;;
        esac
    done
    unset _kc_rest _kc_field
}
