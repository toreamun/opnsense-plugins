#!/usr/local/bin/python3
"""Robust DHCP lease-keeper: keep a lease alive for a chosen chaddr.

Keeps a DHCP lease alive for a given ``chaddr`` WITHOUT binding it to the
interface's hardware MAC, so the leased address (typically a CARP virtual IP)
stays routed by the ISP. Lease maintenance ONLY -- ARP for the address and data
traffic are handled by CARP. The BOOTP broadcast flag is set so OFFER/ACK are
broadcast. Optionally (--arp-nudge) it refreshes the upstream gateway's ARP
entry for the leased address, for gateways that never re-ARP an expired entry
(traffic then silently blackholes until they get an ARP *request*). Runs on both
HA nodes for redundancy. Packet capture and send go through a dependency-free
raw /dev/bpf backend (pure Python stdlib, no packet library).

Robustness:
  * Full DHCP lifecycle: DORA (Discover/Offer/Request/Ack) -> BOUND, RENEW at
    T1, REBIND at T2, re-DORA at expiry.
  * Single instance via pidfile; heartbeat file (fresh = the lease is renewing).
  * Resilient capture: restarted if its thread dies (e.g. the interface flaps).
  * All I/O wrapped in try/except so the main loop never crashes; a non-zero
    exit lets the supervisor restart it.
  * RELEASE is NOT sent on a normal stop (SIGTERM) -- only with
    --once/--release-on-exit -- so the address is not given up needlessly.

Security posture (this daemon parses untrusted WAN traffic as root):
  * The capture is NOT promiscuous by default: the BOOTP broadcast flag makes
    the server broadcast its replies to a non-promiscuous socket, and the
    gateway's unicast ARP reply to a nudge reaches us because the CARP master
    already accepts the VIP's virtual MAC. --arp-listen-promisc is an opt-in
    fallback (warned when enabled) for NICs that drop non-primary unicast.
  * The BPF filter is the next boundary: only DHCP (udp 67/68) and ARP replies
    reach Python -- untagged or 802.1Q priority-tagged (VID 0, treated as
    untagged); everything else -- including the who-has flood and frames of
    any real VLAN -- is dropped in the kernel. The few frame kinds the filter
    admits but the decoder does not route (IPv6, 802.1ad/QinQ tags) are
    dropped unparsed in Python.
  * A reply must carry BOOTREPLY; our own xid gates the first-party path, and in
    follow mode a reply on our shared chaddr (the peer's ACK) is read only to
    RECORD an observed address change (see _on_dhcp_reply). Only the DHCP options
    the keeper needs are extracted -- no dissection of the rest (untrusted input).
  * Follow mode never rewrites the CARP VIP from a single ACK: the new address
    is validated (plausibility, routability class, expected server) and
    rate-throttled against flap/spoof storms (see FollowPolicy.on_changed_address).
  * On the capture thread a malformed frame is dropped silently (a malformed DHCP
    option is skipped, the rest kept); a decoder exception drops the frame with a
    throttled WARNING and its traceback, a handler exception with a WARNING and its
    traceback (not throttled).

Cooperating with ISP access-network policing (DHCP snooping, Dynamic ARP
Inspection, IP source guard, per-subscriber MAC limits): the lease stays on the
CARP virtual MAC and the ARP nudge is shaped to match the snooped binding, so
the carrier's guards see consistent state. The README's "Playing nicely with
ISP access-network security" section is the full map.

Usage:
  lease_keeper.py --conf <keeper.conf> --keeper-id <id> ...  # as rc.d starts it
  lease_keeper.py --iface <if> --chaddr <mac> --request <ip>
  lease_keeper.py ... --once            # one-shot claim+verify+release (test)

rc.d passes only the keeper id and the file paths; the daemon reads its settings
from its own keeper.conf record, so values such as the DHCP client-id never
appear on the command line (visible to every local user in ps). A value option
given on the command line wins over the record; a flag is on if either sets it.
The full option set stays for manual runs, --once, and a daemon(8) supervisor
started by an older version, which respawns this script with every setting on
its command line.
"""

import argparse
import contextlib
import logging
import os
import signal
import sys
from logging.handlers import RotatingFileHandler

import keeperconf
from leasekeeper.backup_egress import BackupEgressConfig, BackupEgressForm, BackupEgressReconciler
from leasekeeper.capture_bpf import BpfCapture
from leasekeeper.carp import probe_carp_master
from leasekeeper.constants import LOGGER_NAME, MIN_LEASE_TIME_DEFAULT, MIN_LEASE_TIME_MAX, ExitCode
from leasekeeper.keeper import Keeper
from leasekeeper.route import DefaultRouteMode, DefaultRouteReconciler, withdraw_unless_master
from leasekeeper.util import MAC_RE, process_exists, read_pid
from leasekeeper.vmac import VmacEgress


LOG = logging.getLogger(LOGGER_NAME)

# Rotating log-file sizing for _setup_logging. Logging infrastructure for the
# entry point, not DHCP protocol or a daemon tunable, so it lives here with its
# only consumer rather than in the shared constants module.
LOG_MAX_BYTES = 512 * 1024
LOG_BACKUP_COUNT = 3

# keeper.conf keys and the argparse destinations they fill (template keys; see
# keeperconf.py). "demote" is read only by the CARP status hook and status.py.
_CONF_VALUE_DESTS = {
    "request": "request_ip",
    "iface": "iface",
    "chaddr": "chaddr",
    "vhid": "vhid",
    "cidmode": "client_id_mode",
    "vendorclass": "vendor_class",   # pre-1.18 form (unmigrated config); see keeperconf
    "clientid": "client_id",
    "hostname": "hostname",
    "arpnudge": "arp_nudge",
    "defaultroutemode": "default_route_mode",
    "backupegressform": "backup_egress_form",
    "backupegressgateway": "backup_egress_gateway",
    "backupegressinterface": "backup_egress_interface",
    "backupegressprefixes": "backup_egress_prefixes",
    "vlanpcp": "vlan_pcp",
    "sendopts": "send_options",
    "reqopts": "request_options",
    "vipbits": "vip_bits",
    "wangw": "wan_gateway",
    "minlease": "min_lease_time",
}
_CONF_FLAG_DESTS = {
    "follow": "follow",
    "arplistenpromisc": "arp_listen_promisc",
    "backupegress": "backup_egress",
    "vmacegress": "vmac_egress",
}

# The 802.1p priorities (PCP); 0 sets none of its own.
VLAN_PCP_VALUES = range(8)

# The integer record fields: destination -> (what it is, its valid values or None for
# any integer, what an invalid value leaves).
_CONF_INT_RULES = {
    "arp_nudge": ("ARP nudge interval", None, "the nudge stays off"),
    "vlan_pcp": ("VLAN priority", VLAN_PCP_VALUES, "no VLAN priority is set"),
    "vip_bits": ("VIP prefix length", range(1, 33), "the prefix is not followed"),
    "min_lease_time": ("minimum lease time", range(0, MIN_LEASE_TIME_MAX + 1),
                       f"the default of {MIN_LEASE_TIME_DEFAULT}s applies"),
}


def acquire_pidfile(path):
    """Single-instance guard: atomically claim the pidfile, replacing a stale
    one; exits the process if another live instance holds it."""
    if not path:
        return None

    # Atomic create (O_EXCL) so two near-simultaneous starts can't both win.
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            return path
        except FileExistsError:
            # Unreadable or garbage content (None) is stale. A live process -- also one
            # another user owns, which we may not signal -- holds the file: removing it
            # would let a second instance start, so exit instead.
            try:
                old = read_pid(path)
            except OSError:
                old = None
            if old is not None and process_exists(old):
                LOG.error("already running (pid %d, %s) -- exiting", old, path)
                sys.exit(ExitCode.ALREADY_RUNNING)

            # Stale (dead pid or unreadable content): remove it and retry the create.
            try:
                os.unlink(path)
                LOG.info("replaced stale pidfile %s (dead pid %s)",
                         path, old if old is not None else "unreadable")
            except OSError as e:
                # If the stale file cannot be removed (e.g. a permission problem
                # that will not self-heal), exit instead of spinning the
                # create/unlink loop forever with no log.
                LOG.error("cannot remove stale pidfile %s: %s -- exiting", path, e)
                sys.exit(ExitCode.PIDFILE_ERROR)
        except OSError as e:
            LOG.critical("cannot write pidfile %s: %s -- exiting", path, e)
            sys.exit(ExitCode.PIDFILE_ERROR)


def _split_prefixes(raw):
    """Split a backup-egress prefix list on commas and/or whitespace (both are documented
    and allowed by the model mask), dropping empty tokens. Returns a tuple, empty for a
    blank/None field."""
    return tuple((raw or "").replace(",", " ").split())


def _dhcp_option_settings(args):
    """(send options, request codes, vendor class, client-id setting,
    configuration error or None) from the raw --send-options/--request-options
    values (keeperconf parses them) and the identity options; keeperconf resolves
    the identity, as the status page does. An unusable field, an unknown Client
    identifier choice, or a choice that does not go with Send Options is a
    configuration error (the keeper runs but sends no DHCP and never sends a wrong
    identity), never a crash loop."""
    try:
        send_opts = keeperconf.parse_send_options(args.send_options)
        request_codes = keeperconf.parse_request_codes(args.request_options)
    except ValueError as e:
        return [], [], None, None, f"keeper.conf DHCP options unusable ({e})"
    vendor_class, client_id, problem = keeperconf.identity_settings(
        args.client_id_mode, args.vendor_class, args.client_id, send_opts)
    return send_opts, request_codes, vendor_class, client_id, problem


def _find_record(conf, keeper_id):
    """This keeper's keeper.conf record, or None when the file has no line for it."""
    for record in keeperconf.read_keeper_records(conf):
        if keeperconf.keeper_id(record["request"]) == keeper_id:
            return record
    return None


def _macs_valid(args):
    """True when the chaddr and eth-src (when given) are MAC addresses; logs the first
    invalid one (the keeper cannot start)."""
    for label, mac in (("chaddr", args.chaddr), ("eth-src", args.eth_src)):
        if mac and not MAC_RE.match(mac):
            LOG.critical("invalid %s MAC address %r -- the lease keeper cannot start", label, mac)
            return False
    return True


def _iface_has_other_keeper(args):
    """True when another keeper.conf record names this keeper's interface: its CARP VIP
    would send from this keeper's lease MAC too, and the interface has room for one
    source-MAC rewrite (vmac.py); and the gateway is that keeper's too (policy.py).
    Without --conf there is no other record to see."""
    if not args.conf:
        return False
    return any(r.get("iface") == args.iface and keeperconf.keeper_id(r["request"]) != args.keeper_id
               for r in keeperconf.read_keeper_records(args.conf))


def _record_defaults(record):
    """Parser defaults from a keeper.conf record, so an option given on the command
    line still wins. An empty field means "not set" in keeper.conf and leaves the
    parser default; a flag field turns the flag on only when it is "1". An integer
    field (_CONF_INT_RULES) that is not a number or is out of range (only reachable via a
    hand-edited config.xml) is dropped with a warning, so its option keeps its
    default instead of argparse exiting 2 into a daemon(8) -r crash loop."""
    defaults = {dest: record[key] for key, dest in _CONF_VALUE_DESTS.items() if record.get(key)}
    defaults.update({dest: True for key, dest in _CONF_FLAG_DESTS.items() if record.get(key) == "1"})

    for dest, (what, allowed, consequence) in _CONF_INT_RULES.items():
        if dest not in defaults:
            continue
        try:
            value = int(defaults[dest])
        except ValueError:
            valid = False
        else:
            valid = allowed is None or value in allowed
        if not valid:
            LOG.warning("invalid %s %r -- %s", what, defaults.pop(dest), consequence)
    return defaults


def _build_arg_parser():
    """The daemon's CLI."""
    ap = argparse.ArgumentParser(description="Robust DHCP lease-keeper (chaddr decoupled from the iface MAC)")
    ap.add_argument("--conf", default=None,
                    help="keeper.conf to read this keeper's settings from (with --keeper-id)")
    ap.add_argument("--keeper-id", default=None,
                    help="filesystem-safe id of the keeper.conf record to use (the request IP)")

    # --iface and --chaddr are required, but may come from the keeper.conf record;
    # _load_settings() checks them once the record is applied.
    ap.add_argument("--iface", default=None)
    ap.add_argument("--chaddr", default=None)
    ap.add_argument("--request", dest="request_ip", default=None)
    ap.add_argument("--eth-src", default=None)
    ap.add_argument("--pidfile", default="/var/run/lease-keeper.pid")
    ap.add_argument("--hbfile", default="/var/run/lease-keeper.hb")
    ap.add_argument("--logfile", default="/var/log/lease-keeper.log")
    ap.add_argument("--vhid", default=None)
    ap.add_argument("--follow", action="store_true")
    ap.add_argument("--vendor-class", default=None)
    ap.add_argument("--client-id", default=None)
    ap.add_argument("--client-id-mode", default=None, metavar="default|none|options",
                    help="the Client identifier choice (option 61): type 1 + chaddr, none, or "
                         "the client-id in --send-options; --client-id wins")
    ap.add_argument("--hostname", default=None)
    ap.add_argument("--arp-nudge", type=int, default=0, metavar="SECS",
                    help="periodically broadcast an ARP request from the leased IP "
                         "for the gateway, so upstream gear that never re-ARPs keeps "
                         "a fresh entry (0 = off, suggested 120)")
    ap.add_argument("--arp-listen-promisc", action="store_true",
                    help="put the capture socket in promiscuous mode so the gateway's "
                         "unicast ARP reply is seen on NICs that filter non-primary "
                         "unicast MACs (default off; only needed if replies aren't seen)")
    ap.add_argument("--vlan-pcp", type=int, choices=VLAN_PCP_VALUES, default=0, metavar="0-7",
                    help="802.1p priority on every frame the keeper sends (DHCP and ARP); "
                         "0 (default) sets none, so the VLAN device's own priority applies")
    ap.add_argument("--send-options", default="", metavar="CODE:HEX,...",
                    help="extra DHCP options to send, as keeper.conf holds them (the model "
                         "turns the dialog's Send Options into this form)")
    ap.add_argument("--request-options", default="", metavar="CODE,...",
                    help="DHCP option codes to request before the keeper's own")
    ap.add_argument("--min-lease-time", type=int, default=MIN_LEASE_TIME_DEFAULT,
                    metavar=f"0-{MIN_LEASE_TIME_MAX}",
                    help="ignore a lease shorter than this many seconds (a stop-gap lease, "
                         "such as a cable modem's own while it starts); 0 = off")
    ap.add_argument("--vip-bits", type=int, default=None, metavar="1-32",
                    help="the CARP VIP's configured prefix length; a following keeper "
                         "corrects it when the lease's subnet mask differs")
    ap.add_argument("--wan-gateway", default=None, metavar="IP",
                    help="the one IPv4 gateway configured on the VIP's interface; a "
                         "following keeper moves it when the lease's router differs")

    # Accepted and ignored (bpf is the only backend): a daemon(8) supervisor started by
    # an older version may still carry --capture-backend on its command line, and its
    # next restart must run this script instead of exiting 2 and crash-looping.
    ap.add_argument("--capture-backend", help=argparse.SUPPRESS)

    # No argparse `choices` on the two enum args below: an unrecognised value is
    # coerced to a safe default with a warning in _load_settings() (see DefaultRouteMode /
    # BackupEgressForm .coerce), not rejected with exit 2 -- which daemon(8) -r
    # would turn into a crash loop. The keeper.conf record carries any string.
    ap.add_argument("--default-route-mode", default=DefaultRouteMode.OFF.value,
                    help="own the IPv4 default route by CARP role: off (default), observe "
                         "(log what it would do, no FIB write), or enforce (install/withdraw "
                         "0/0 via the lease gateway while CARP master holding a lease)")
    ap.add_argument("--backup-egress", action="store_true",
                    help="while CARP backup, route this node's own internet traffic to the "
                         "master (needs default-route-mode observe/enforce); see backup-egress docs")
    ap.add_argument("--vmac-egress", action="store_true",
                    help="experimental: while CARP master, rewrite the source MAC of every frame "
                         "the WAN interface sends to the keeper's lease MAC (netgraph ng_ether "
                         "and ng_patch); see docs/isp-mac-binding.md")
    ap.add_argument("--backup-egress-form", default=BackupEgressForm.SPLIT.value,
                    help="split (0.0.0.0/1+128.0.0.0/1, the default) or prefixes")
    ap.add_argument("--backup-egress-gateway", default=None,
                    help="stable next hop for backup egress (a CARP VIP or fallback-WAN gateway); "
                         "blank derives the point-to-point peer of --backup-egress-interface")
    ap.add_argument("--backup-egress-interface", default=None,
                    help="interface to derive the backup-egress peer from when no gateway is set")
    ap.add_argument("--backup-egress-prefixes", default=None,
                    help="comma-separated prefixes for --backup-egress-form prefixes")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--release-on-exit", action="store_true")
    return ap


def _setup_logging(logfile):
    """stderr plus a rotating file. DEBUG is always written (routine detail
    like the renew/rebind plan): the volume is low, the log page hides DEBUG
    by default, and its filter reveals it -- so "turning up the log level"
    needs no daemon restart."""
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    logfile_error = None
    if logfile:
        try:
            handlers.append(RotatingFileHandler(logfile, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT))
        except OSError as e:
            # No log sink is configured yet, so stash the reason and emit it
            # once logging is up -- otherwise a bad --logfile (unwritable dir,
            # bad path) leaves an empty log with no explanation.
            logfile_error = e

    logging.basicConfig(level=logging.DEBUG, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")
    if logfile_error is not None:
        LOG.warning("could not open log file %s: %s -- logging to stderr only",
                    logfile, logfile_error)


def _load_settings():
    """Parse the command line and set up logging. With --conf/--keeper-id, this
    keeper's keeper.conf record becomes the parser defaults and the command line is
    parsed again; the free-string enum values are then coerced now that logging is
    up. Returns the settings; exits the process (ExitCode.CONFIG_ERROR, or NO_RECORD when the record
    is missing) when the daemon cannot start."""
    parser = _build_arg_parser()
    args = parser.parse_args()
    _setup_logging(args.logfile)

    if bool(args.conf) != bool(args.keeper_id):
        LOG.critical("--conf and --keeper-id must be given together -- the lease keeper cannot start")
        sys.exit(ExitCode.CONFIG_ERROR)
    if args.conf:
        record = _find_record(args.conf, args.keeper_id)
        if record is None:
            LOG.error("no keeper %s in %s (being rewritten, or the keeper was removed) -- "
                      "exiting; the supervisor retries", args.keeper_id, args.conf)
            sys.exit(ExitCode.NO_RECORD)
        parser.set_defaults(**_record_defaults(record))
        args = parser.parse_args()

    args.default_route_mode = DefaultRouteMode.coerce(args.default_route_mode)
    args.backup_egress_form = BackupEgressForm.coerce(args.backup_egress_form)

    if not args.iface or not args.chaddr:
        LOG.critical("no interface or client MAC (chaddr) given -- the lease keeper cannot start")
        sys.exit(ExitCode.CONFIG_ERROR)
    return args


def _clean_up_predecessor_leftovers(args, vmac_egress, backup_egress_config):
    """Fail-stop: a crashed predecessor (backend now missing, or a bad arg) may have
    left a default in the FIB, still redistributed by FRR, and its source-MAC graph.
    Drop them here -- pure route(8) and ngctl, no capture backend. Not for --once."""
    # The gate (a master keeps its default, a backup withdraws; probe only when the
    # mode acts) lives in withdraw_unless_master. Skipped without a vhid.
    if args.vhid:
        # args.default_route_mode is already coerced (in _load_settings), so both reconcilers
        # take it verbatim; the backup set is cleaned before the 0/0 withdraw inside
        # withdraw_unless_master, the one sequence that spans the two reconcilers.
        withdraw_unless_master(
            DefaultRouteReconciler(args.default_route_mode),
            BackupEgressReconciler(args.default_route_mode, config=backup_egress_config),
            lambda: probe_carp_master(args.iface, args.vhid))

    # Same rule for the source-MAC rewrite, and without a vhid too (that keeper never
    # builds, but a predecessor's node may be there): a crashed predecessor's graph is
    # kept only on a confirmed master of a config the option can serve; off, only a
    # leftover node of ours is removed.
    vmac_egress.teardown_unless_master(lambda: probe_carp_master(args.iface, args.vhid), remove_leftover=True)


def _install_signal_handlers(keeper):
    """Stop on SIGINT/SIGTERM, nudge on SIGUSR1, recheck the CARP role on SIGUSR2. The
    handlers only set a flag on the keeper -- no logging or other non-async-signal-safe
    work; set_wakeup_fd (armed by main) wakes the loop at once."""
    def _sig_stop(*_):
        keeper.request_stop()   # run() logs "stopped" when it exits
    signal.signal(signal.SIGINT, _sig_stop)
    signal.signal(signal.SIGTERM, _sig_stop)

    # SIGUSR1/SIGUSR2 are POSIX-only (the daemon runs on FreeBSD); access them
    # dynamically so a non-POSIX static-analysis host neither errors nor needs a
    # suppression that is then flagged as useless where the attributes do exist
    # (ruff's B009 asks for the direct access this avoids, hence its noqa).
    def _sig_nudge(*_):
        # Operator-requested immediate ARP nudge (configd action / kill -USR1).
        keeper.request_nudge()
    signal.signal(getattr(signal, "SIGUSR1"), _sig_nudge)      # noqa: B009

    def _sig_role_recheck(*_):
        # CARP transition (rc.syshook.d/carp/50-carpvipdhcp sends SIGUSR2).
        keeper.request_role_recheck()
    signal.signal(getattr(signal, "SIGUSR2"), _sig_role_recheck)  # noqa: B009


def main():
    """CLI entry point: parse args, wire up the Keeper and signals, run."""
    args = _load_settings()

    # Single-instance guard BEFORE any FIB mutation: the startup fail-stop withdraw
    # below deletes a default, so a duplicate start (pidfile held by the live owner)
    # must exit HERE -- already running -- rather than clobber the owner's default
    # and only then discover it is the duplicate. Held across the withdraw and the
    # backend/arg checks; the finally releases it on every exit. --once is a wiring
    # test: no guard and no FIB mutation, so it takes neither (pidfile_path stays None).
    pidfile_path = None if args.once else acquire_pidfile(args.pidfile)
    try:
        # Built before the fail-stop so the startup reconciler can clean the backup-egress
        # routes this feature manages when it is enabled (else a node coming up as master
        # with a stale /1 a crashed predecessor left would loop its egress).
        # The source-MAC rewrite (vmac.py), shared by the fail-stop below and the Keeper.
        shared_iface = _iface_has_other_keeper(args)
        vmac_egress = VmacEgress(args.iface, args.chaddr, args.vhid, enabled=args.vmac_egress,
                                 shared_iface=shared_iface)
        backup_egress_config = BackupEgressConfig(
            enabled=args.backup_egress,
            form=args.backup_egress_form,
            gateway=args.backup_egress_gateway or None,
            peer_iface=args.backup_egress_interface or None,
            prefixes=_split_prefixes(args.backup_egress_prefixes))

        # Before the backend preflight and the arg checks, each of which can return
        # before Keeper.run() would.
        if not args.once:
            _clean_up_predecessor_leftovers(args, vmac_egress, backup_egress_config)

        # Fail fast (with a logged reason) if the raw /dev/bpf backend cannot run
        # on this host (e.g. fcntl missing off FreeBSD).
        reason = BpfCapture.unavailable_reason()
        if reason is not None:
            LOG.critical("capture backend cannot run: %s -- the lease keeper cannot start", reason)
            return ExitCode.CAPTURE_UNAVAILABLE

        if not _macs_valid(args):
            return ExitCode.CONFIG_ERROR

        send_opts, request_codes, vendor_class, client_id, config_error = _dhcp_option_settings(args)
        keeper = Keeper(args.iface, args.chaddr, args.request_ip, args.eth_src,
                        heartbeat_path=args.hbfile, release_on_exit=args.release_on_exit or args.once,
                        vhid=args.vhid, follow_enabled=args.follow,
                        vendor_class=vendor_class, client_id=client_id, hostname=args.hostname,
                        arp_nudge_interval=args.arp_nudge, arp_listen_promisc=args.arp_listen_promisc,
                        vlan_pcp=args.vlan_pcp,
                        send_opts=send_opts, request_codes=request_codes, config_error=config_error,
                        default_route_mode=args.default_route_mode,
                        backup_egress_config=backup_egress_config,
                        vip_bits=args.vip_bits, wan_gateway=args.wan_gateway, shared_iface=shared_iface,
                        min_lease_time=args.min_lease_time, vmac_egress=vmac_egress)

        # The Keeper is constructed, so its wake socketpair is now open: guarantee
        # keeper.close() on EVERY path from here -- the --once return, a normal run,
        # or an exception during signal setup -- via one outer finally, not a
        # per-path close. Otherwise a path that skips it leaks the socketpair (a
        # repeated in-process main() would leak two fds per call).
        try:
            # Warn only when promiscuous capture is ACTUALLY in effect: it is gated on the ARP
            # nudge (see Keeper.__init__), so a stale flag with the nudge disabled is ignored,
            # not promiscuous -- warning off the raw flag would contradict that and misstate the
            # node's security posture.
            if args.arp_listen_promisc and args.arp_nudge > 0:
                LOG.warning("ARP listen: PROMISCUOUS capture enabled on %s -- the daemon now "
                            "sees all traffic on the segment (opt-in fallback for NICs that "
                            "drop the gateway's unicast ARP reply otherwise)", args.iface)

            _install_signal_handlers(keeper)

            if args.once:
                return keeper.claim_once()   # --once never arms set_wakeup_fd; outer finally closes

            # Wake the maintain-loop sleep the instant a signal is delivered: Python's
            # C-level signal machinery writes the signal number to this fd, which is
            # async-signal-safe and needs no work in the handler (the _sig_stop* handlers
            # above only set a flag). The loop selects on the read end and drains it.
            signal.set_wakeup_fd(keeper.wake_fileno())
            try:
                return keeper.run()
            finally:
                # Order matters: unregister the C-level signal wakeup fd BEFORE the
                # outer finally closes the wake socket it points at. Otherwise a signal
                # in the shutdown window makes the C machinery write to a closed (or, in
                # the worst case, a reused) fd. This inner finally runs first.
                signal.set_wakeup_fd(-1)
        finally:
            keeper.close()
    finally:
        if pidfile_path and os.path.exists(pidfile_path):
            with contextlib.suppress(OSError):
                os.unlink(pidfile_path)


if __name__ == "__main__":
    sys.exit(main())
