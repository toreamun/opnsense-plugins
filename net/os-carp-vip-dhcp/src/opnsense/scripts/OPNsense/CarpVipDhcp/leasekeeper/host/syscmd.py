"""One place the lease keeper runs system commands.

The rest of the plugin asks for named operations (route_get, iface_ipv4, ngctl, ...) and never
builds a command line: the program paths, their flags and, for the reads, the parsing of their
output (via ifparse and routeparse) live here. The tests' guard against real commands
sits at this seam, and a test keeps every other module from importing run, spawn or a program path.

Every shell-out is argv only, never a shell (so no injection surface), in one of two shapes:

  * run() -- synchronous: wait, capture output, bounded by a timeout; a failure to LAUNCH returns
    None rather than raising. A non-zero exit still returns the CompletedProcess.
  * spawn() -- fire-and-forget (the configctl dispatch that restarts this very daemon): detached,
    no wait; a launch failure RAISES so the caller keeps its retry policy.

The raw /dev/bpf capture/inject (capture_bpf) is the one system boundary not funnelled here: it is
packet IO, not a command.
"""
import logging
import subprocess
from enum import StrEnum

from ..constants import LOGGER_NAME
from . import ifparse, routeparse


LOG = logging.getLogger(LOGGER_NAME)
COMMAND_TIMEOUT = 5

# The one list of the programs the plugin runs, by absolute path (FreeBSD base and OPNsense).
IFCONFIG = "/sbin/ifconfig"
ROUTE = "/sbin/route"
NETSTAT = "/usr/bin/netstat"
SYSCTL = "/sbin/sysctl"
KLDLOAD = "/sbin/kldload"
KLDSTAT = "/sbin/kldstat"
NGCTL = "/usr/sbin/ngctl"
CONFIGCTL = "/usr/local/sbin/configctl"

# route(8) flags on every route command line.
_ROUTE_NUMERIC = "-n"   # numeric output, no name resolution
_ROUTE_INET = "-inet"   # IPv4 address family modifier; the v6 twin: -inet6


class RouteCommand(StrEnum):
    """The `/sbin/route` commands we issue. StrEnum so a member logs as its bare value; the argv takes
    str(member), since the text of a TimeoutExpired shows the repr of what it holds."""
    ADD = "add"
    CHANGE = "change"
    DELETE = "delete"
    GET = "get"


def run(cmd, *, timeout=COMMAND_TIMEOUT, quiet=False, stdin=None):
    """Run argv `cmd`, capturing output, bounded by `timeout`; return the CompletedProcess, or None
    if it could not be executed at all. A launch failure is logged at WARNING unless `quiet` (the
    per-tick ifconfig probes keep their own warn-once policy). `stdin` (str or None) is written to
    the command's standard input."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, check=False, input=stdin)
    except (OSError, subprocess.SubprocessError) as e:
        if not quiet:
            LOG.warning("command failed to run (%s): %s", " ".join(cmd), e)
        return None


def spawn(cmd):
    """Launch argv `cmd` fire-and-forget, for a command that REPLACES this process (the configctl
    follow_update restarts the daemon), where run() would block until we are killed. Detached into
    its own session so our own restart/termination cannot race-kill the in-flight child, with all
    stdio to /dev/null so nothing leaks into the daemon's log as it is torn down. A launch failure
    PROPAGATES (OSError on fork/exec failure, ValueError on invalid argv), unlike run's None: a
    follow that could not be dispatched must be re-driven by the caller, not silently marked done."""
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL,  # pylint: disable=consider-using-with
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def ifconfig(iface=None, *, quiet=True):
    """`ifconfig [iface]` stdout, or None if it could not run or exited non-zero. Quiet by default:
    the callers (CARP-role probe, CARP-state map, carrier check) each apply their own error policy."""
    res = run([IFCONFIG, iface] if iface else [IFCONFIG], quiet=quiet)
    return res.stdout if res is not None and res.returncode == 0 else None


def iface_ipv4(iface):
    """(address, bits) of the first IPv4 address on `iface`, or None if ifconfig could not run,
    exited non-zero or shows no such address. `-f inet:cidr` prints the address as A.B.C.D/NN (a
    direct prefix length) instead of the default hex netmask."""
    res = run([IFCONFIG, "-f", "inet:cidr", iface, "inet"])
    return ifparse.iface_ipv4_cidr(res.stdout) if res is not None and res.returncode == 0 else None


def inet_routes():
    """The IPv4 routing table as {network: gateway} (`netstat -rn -f inet`), or None if netstat
    could not run or exited non-zero."""
    res = run([NETSTAT, "-rn", "-f", "inet"])
    return routeparse.inet_routes_from_text(res.stdout) if res is not None and res.returncode == 0 else None


def ngctl(*args, stdin=None):
    """`ngctl <args>` with `stdin` (a netgraph script, or None): the CompletedProcess, or
    None if it could not run. Quiet: the vMAC reconciler runs it every tick and keeps
    its own warn-once policy for an ngctl that cannot run."""
    return run([NGCTL, *args], quiet=True, stdin=stdin)


def route_command(command, dest, gateway=None):
    """`route -n <command> -inet <dest> [<gateway>]` (add, change or delete): the CompletedProcess,
    or None if it could not run. A non-zero exit (an idempotent no-op or a real failure alike) is
    only debug-logged: the callers confirm the resulting FIB state instead of guessing from
    route(8)'s wording. Only _resync_default, whose read-back cannot tell success, checks the
    exit status."""
    cmd = [ROUTE, _ROUTE_NUMERIC, str(command), _ROUTE_INET, dest]
    if gateway is not None:
        cmd.append(gateway)
    res = run(cmd)
    if res is not None and res.returncode != 0:
        LOG.debug("route %s %s exit %d: %s", command, dest, res.returncode, (res.stderr or "").strip())
    return res


def route_get(dest):
    """The route to `dest` as {field: value} (`route -n get -inet <dest>`), or None if route could
    not run or exited non-zero (no route: an empty table exits non-zero)."""
    res = run([ROUTE, _ROUTE_NUMERIC, str(RouteCommand.GET), _ROUTE_INET, dest])
    return routeparse.route_fields(res.stdout) if res is not None and res.returncode == 0 else None


def sysctl(name):
    """`sysctl -n <name>`: the CompletedProcess, or None if it could not run. Quiet:
    the status page reads an unreadable value as unknown and says so itself."""
    return run([SYSCTL, "-n", name], quiet=True)


def configctl_follow_update(old_ip, new_ip, net_args):
    """Start the configd action that moves the CARP VIP to the lease's address: `configctl -d
    carpvipdhcp follow_update <old> <new> [gw args]`, detached (spawn). A launch failure RAISES,
    for the follow policy to retry."""
    spawn([CONFIGCTL, "-d", "carpvipdhcp", "follow_update", old_ip, new_ip, *net_args])


def kldstat_module(name):
    """`kldstat -q -m <name>`: the CompletedProcess (exit 0 when the kernel module is
    loaded), or None if it could not run. Quiet: the caller reads a failure as not loaded."""
    return run([KLDSTAT, "-q", "-m", name], quiet=True)


def kldload_module(name):
    """`kldload -n <name>` (no error when already loaded): the CompletedProcess, or None
    if it could not run. Quiet: the caller reports a module that will not load itself."""
    return run([KLDLOAD, "-n", name], quiet=True)
