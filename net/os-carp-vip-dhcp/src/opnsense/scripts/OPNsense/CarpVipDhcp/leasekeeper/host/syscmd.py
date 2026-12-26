"""One place the lease keeper runs system commands.

The rest of the plugin asks for named operations (route_get, inet_routes,
iface_ipv4, route_command, ngctl, sysctl, kldload_module, configctl_follow_update, ...)
and never builds a command line: the program paths, their flags and, for the reads,
the parsing of their output (via ifparse and routeparse) live here. The tests'
command recorder and real-command guard sit at this seam, and a test keeps every
other module from importing run, spawn or a program path.

Every shell-out goes through here, argv only -- never a shell, so there is no
injection surface -- in one of two named shapes:

  * run() -- synchronous (route / netstat / ifconfig / sysctl): wait, capture
    output, bounded by a timeout; a failure to LAUNCH returns None rather than
    raising, so callers branch on None. A non-zero exit is not a launch failure:
    run() still returns the CompletedProcess so the caller reads the code/output.
  * spawn() -- fire-and-forget (the configctl dispatch that restarts this very
    daemon): return at once, no wait, detached; a launch failure RAISES so the
    caller keeps its retry policy.

The raw /dev/bpf capture/inject (capture_bpf: ioctl + os.read/write) is the one
system boundary not funnelled here: it is packet IO, not a command, and lives in
BpfCapture.
"""
import logging
import subprocess

from ..constants import LOGGER_NAME
from . import ifparse, routeparse


LOG = logging.getLogger(LOGGER_NAME)
COMMAND_TIMEOUT = 5

# The programs the plugin runs, by absolute path (FreeBSD base and OPNsense): the one
# list of them, so a path is written once and a reader sees every external command here.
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


def run(cmd, *, timeout=COMMAND_TIMEOUT, quiet=False, stdin=None):
    """Run argv `cmd`, capturing output, bounded by `timeout`; return the
    CompletedProcess, or None if it could not be executed at all. A launch
    failure is logged at WARNING unless `quiet` -- the per-tick ifconfig probes
    keep their own throttled, warn-once error policy and want silence here.
    `stdin` (str or None) is written to the command's standard input. text=True
    (implied by errors= but stated) so stdout/stderr are str."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, check=False, input=stdin)
    except (OSError, subprocess.SubprocessError) as e:
        if not quiet:
            LOG.warning("command failed to run (%s): %s", " ".join(cmd), e)
        return None


def spawn(cmd):
    """Launch argv `cmd` fire-and-forget: return immediately, do not wait, capture
    nothing. For a command that will outlive or REPLACE this process -- the
    configctl follow_update restarts the daemon -- where run() (which waits) would
    block until we are killed. Detached into its own session (start_new_session)
    so our own restart/termination cannot race-kill the in-flight child, with all
    stdio to /dev/null so nothing leaks into the daemon's log as it is torn down.
    A launch failure PROPAGATES (Popen raises -- OSError on fork/exec failure,
    ValueError on invalid argv -- and spawn does not catch it), unlike run's None:
    the caller owns the retry policy, because a follow that could not be dispatched
    must be re-driven, not silently marked done."""
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL,  # pylint: disable=consider-using-with
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def ifconfig(iface=None, *, quiet=True):
    """`ifconfig [iface]` stdout, or None if it could not run or exited non-zero.
    Quiet by default: the callers (CARP-role probe, CARP-state map, carrier check)
    each apply their own error policy and parse what they need -- a CARP line, the
    carrier status -- from the text (ifparse)."""
    res = run([IFCONFIG, iface] if iface else [IFCONFIG], quiet=quiet)
    return res.stdout if res is not None and res.returncode == 0 else None


def iface_ipv4(iface):
    """(address, bits) of the first IPv4 address on `iface`, or None if ifconfig
    could not run, exited non-zero or shows no such address. Runs `ifconfig -f
    inet:cidr <iface> inet`, so the address prints as A.B.C.D/NN (a direct prefix
    length) instead of the default hex netmask, and ifparse.iface_ipv4_cidr reads it. Not
    quiet: a launch failure is logged here."""
    res = run([IFCONFIG, "-f", "inet:cidr", iface, "inet"])
    return ifparse.iface_ipv4_cidr(res.stdout) if res is not None and res.returncode == 0 else None


def inet_routes():
    """The IPv4 routing table as {network: gateway} (`netstat -rn -f inet`, read by
    routeparse.inet_routes_from_text), or None if netstat could not run or exited non-zero. Not
    quiet: a launch failure is logged here."""
    res = run([NETSTAT, "-rn", "-f", "inet"])
    return routeparse.inet_routes_from_text(res.stdout) if res is not None and res.returncode == 0 else None


def ngctl(*args, stdin=None):
    """`ngctl <args>` with `stdin` (a netgraph script, or None): the CompletedProcess, or
    None if it could not run. Quiet: the vMAC reconciler runs it every tick and keeps
    its own warn-once policy for an ngctl that cannot run."""
    return run([NGCTL, *args], quiet=True, stdin=stdin)


def route_command(command, dest, gateway=None):
    """`route -n <command> -inet <dest> [<gateway>]` (add, change or delete): the
    CompletedProcess, or None if it could not run. Not quiet: a launch failure is
    logged here; a non-zero exit is the caller's to judge."""
    cmd = [ROUTE, _ROUTE_NUMERIC, command, _ROUTE_INET, dest]
    if gateway is not None:
        cmd.append(gateway)
    return run(cmd)


def route_get(dest):
    """The route to `dest` as {field: value} (`route -n get -inet <dest>`, read by
    routeparse.route_fields), or None if route could not run or exited non-zero (no
    route: an empty table exits non-zero). Not quiet: a launch failure is logged here."""
    res = run([ROUTE, _ROUTE_NUMERIC, "get", _ROUTE_INET, dest])
    return routeparse.route_fields(res.stdout) if res is not None and res.returncode == 0 else None


def sysctl(name):
    """`sysctl -n <name>`: the CompletedProcess, or None if it could not run. Quiet:
    the status page reads an unreadable value as unknown and says so itself."""
    return run([SYSCTL, "-n", name], quiet=True)


def configctl_follow_update(old_ip, new_ip, net_args):
    """Start the configd action that moves the CARP VIP to the lease's address:
    `configctl -d carpvipdhcp follow_update <old> <new> [gw args]`, detached (spawn).
    The action restarts the service, replacing this daemon, so nothing waits for it;
    a launch failure RAISES (spawn's contract), for the follow policy to retry."""
    spawn([CONFIGCTL, "-d", "carpvipdhcp", "follow_update", old_ip, new_ip, *net_args])


def kldstat_module(name):
    """`kldstat -q -m <name>`: the CompletedProcess (exit 0 when the kernel module is
    loaded), or None if it could not run. Quiet: the caller reads a failure as not loaded."""
    return run([KLDSTAT, "-q", "-m", name], quiet=True)


def kldload_module(name):
    """`kldload -n <name>` (no error when already loaded): the CompletedProcess, or None
    if it could not run. Quiet: the caller reports a module that will not load itself."""
    return run([KLDLOAD, "-n", name], quiet=True)
