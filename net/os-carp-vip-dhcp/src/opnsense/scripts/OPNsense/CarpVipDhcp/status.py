#!/usr/local/bin/python3
"""Emit CARP-VIP DHCP keeper status as JSON (run as root via configd).

Reads the rendered keeper table (keeper.conf) and, per keeper, its supervisor
pidfile and heartbeat file. Output:

    {"carp_demotion": <int|null>, "vlan_mtag_pcp": <int|null>,
     "keepers": [ {per-keeper status}, ... ]}

The heartbeat file is written by the keeper; its format is owned and documented
by leasekeeper/heartbeat.py. _HEARTBEAT_TOKEN_PARSERS below lists the key=value tokens read
here; a MISMATCH line is handled apart.
"""
import enum
import json
import os
import time
import xml.etree.ElementTree as ET

from keeperconf import (
    KEEPER_CONF,
    RUN_DIR,
    identity_settings,
    keeper_id,
    parse_request_codes,
    parse_send_options,
    read_keeper_records,
    run_file,
)
from leasekeeper.constants import DhcpOptCode, DhcpOptName
from leasekeeper.dhcp.codec import outbound_option_problem
from leasekeeper.dhcp.identity import fmt_client_id, fmt_send_option, identity_options
from leasekeeper.host.ifparse import CarpRole, carp_roles_by_iface
from leasekeeper.host.syscmd import ifconfig, sysctl
from leasekeeper.util import process_exists, read_pid


CONFIG_XML = "/conf/config.xml"

# A gateway ARP reply counts as reachability confirmation only while fresh: within
# this many nudge intervals, but never less than the floor (guards very short
# intervals). Older = stale -> the GUI shows it as unconfirmed.
ARP_CONFIRM_NUDGE_INTERVALS = 3
ARP_CONFIRM_FLOOR = 90

# A keeper rewrites its heartbeat about every 30 s, so an older one means a stalled keeper.
# The health banner and the CARP hook use the same limit.
HEARTBEAT_STALE_SECS = 600


class LeaseState(enum.StrEnum):
    """What the Status page and the dashboard widget say of a keeper's lease. Both have a text
    for each; only lease_state() decides which."""
    STOPPED = "stopped"
    STALLED = "stalled"
    CONFIG_ERROR = "config_error"
    MISMATCH = "mismatch"
    HELD = "held"
    OTHER_ADDRESS = "other_address"
    STANDBY = "standby"
    NOT_HELD = "not_held"


class GatewayReply(enum.StrEnum):
    """Whether the gateway answers the ARP nudge."""
    CONFIRMED = "confirmed"
    MISSING = "missing"


def live_pid(path):
    """The live pid recorded in the pidfile, or None (absent, unreadable or stale)."""
    try:
        pid = read_pid(path)
    except OSError:
        return None
    return pid if pid is not None and process_exists(pid) else None


def _epoch_and_age(value):
    """Parse a heartbeat epoch token into (epoch, age): age = now - epoch, or None
    when the epoch is 0 ('never'). Raises ValueError on a non-integer value."""
    epoch = int(value)
    return epoch, (int(time.time()) - epoch if epoch else None)


def _int_or_none(value):
    try:
        return int(value)
    except ValueError:
        return None


def _epoch_and_age_or_nones(value):
    """(epoch, age) for the nudge=/arpok= tokens; a 0 epoch means 'never yet'
    and a garbled value parses to nothing -- age stays None either way."""
    try:
        return _epoch_and_age(value)
    except ValueError:
        return None, None


# Heartbeat token dispatch: token -> (result fields, value parser). The parser
# returns one value per field. Tokens are data, not logic -- adding one is a
# table row, in lockstep with what leasekeeper/heartbeat.py writes.
_HEARTBEAT_TOKEN_PARSERS = {
    "bound": (("bound_ip",), lambda v: (None if v == "-" else v,)),
    "lease": (("lease_seconds",), lambda v: (_int_or_none(v),)),
    "t1": (("t1",), lambda v: (_int_or_none(v),)),
    "t2": (("t2",), lambda v: (_int_or_none(v),)),
    "src": (("timing_source",), lambda v: (v,)),
    "nudge": (("nudge_epoch", "nudge_age"), _epoch_and_age_or_nones),
    "arpok": (("arp_reply_epoch", "arp_reply_age"), _epoch_and_age_or_nones),
    "gw": (("nudge_gateway",), lambda v: (v,)),
    "pcperr": (("vlan_pcp_error",), lambda v: (v,)),
    "cfgerr": (("config_error",), lambda v: (v == "1",)),
    # vmac=<state[:reason]>: the source-MAC rewrite, e.g. built, native, refused:hooks-taken.
    "vmac": (("vmac_state", "vmac_reason"), lambda v: (v.partition(":")[0], v.partition(":")[2] or None)),
    "got": (("mismatch_got",), lambda v: (v,)),
    "want": (("mismatch_want",), lambda v: (v,)),
}


def parse_heartbeat_text(raw):
    """Parse heartbeat text into the per-keeper status fields (all None / False
    when the text is empty or malformed) -- the pure parser, no file IO
    (parse_heartbeat_file reads the file)."""
    result = {"bound_ip": None, "lease_seconds": None, "t1": None, "t2": None, "timing_source": None,
              "mismatch": False, "mismatch_got": None, "mismatch_want": None,
              "hb_epoch": None, "hb_age": None, "nudge_epoch": None, "nudge_age": None, "nudge_gateway": None,
              "arp_reply_epoch": None, "arp_reply_age": None, "vlan_pcp_error": None,
              "config_error": False, "vmac_state": None, "vmac_reason": None}
    parts = raw.split()
    if not parts:
        return result
    try:
        result["hb_epoch"] = int(parts[0])
        result["hb_age"] = int(time.time()) - result["hb_epoch"]
    except ValueError:
        return result

    for part in parts[1:]:
        if part == "MISMATCH":
            result["mismatch"] = True
            continue
        token, sep, value = part.partition("=")
        spec = _HEARTBEAT_TOKEN_PARSERS.get(token) if sep else None
        if spec:
            fields, parse = spec
            result.update(zip(fields, parse(value), strict=True))   # each parser returns one value per field
    return result


def parse_heartbeat_file(path):
    """Parse one heartbeat file into the per-keeper status fields (all None /
    False when the file is absent or unreadable); parsing lives in
    parse_heartbeat_text."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    except OSError:
        raw = ""
    return parse_heartbeat_text(raw)


def modified_at(path):
    """When the file was last written, in whole seconds; 0 when it cannot be read."""
    try:
        return int(os.stat(path).st_mtime)
    except OSError:
        return 0


def heartbeat_fields(kid, running, run_dir):
    """The status fields of a keeper's heartbeat file, and `stalled`: True when the last one is
    old, or a running keeper has written none for as long since it started. The file outlives
    a stop, so a heartbeat from before the start is another run's and is not shown. A
    heartbeat far in the future (the clock was set back) is as good as an old one: a keeper
    that runs soon writes again. The health banner judges alike, but waits to see if it lasts."""
    fields = parse_heartbeat_file(run_file(kid, "hb", run_dir))
    now = int(time.time())
    started_at = modified_at(run_file(kid, "pid", run_dir)) if running else 0
    if started_at > now:
        started_at = 0   # the clock was set back after the start: it cannot be compared

    if fields["hb_epoch"] is not None and fields["hb_epoch"] < started_at:
        fields = parse_heartbeat_text("")

    if fields["hb_epoch"] is None:
        stalled = 0 < started_at < now - HEARTBEAT_STALE_SECS
    else:
        stalled = abs(fields["hb_age"]) > HEARTBEAT_STALE_SECS
    return {**fields, "stalled": stalled}


def lease_state(entry):
    """The LeaseState of a keeper's status entry: the first that applies. A stopped or stalled
    keeper's heartbeat is what it said last, not the state now, so those come first."""
    if not entry["running"]:
        return LeaseState.STOPPED
    if entry["stalled"]:
        return LeaseState.STALLED

    # A configuration error stops all DHCP, on a backup too: never standby.
    if entry["config_error"]:
        return LeaseState.CONFIG_ERROR
    if entry["mismatch"]:
        return LeaseState.MISMATCH
    if entry["bound_ip"]:
        return LeaseState.HELD if entry["bound_ip"] == entry["request"] else LeaseState.OTHER_ADDRESS

    # A CARP backup sends no DHCP and holds no lease until it is promoted, so that is its normal
    # state, once it has said that it runs. Not holding is a fault anywhere else (master, INIT, a
    # keeper without CARP, an unknown role).
    waits_as_backup = entry["carp_state"] == CarpRole.BACKUP and entry["hb_age"] is not None
    return LeaseState.STANDBY if waits_as_backup else LeaseState.NOT_HELD


def gateway_reply(entry):
    """The GatewayReply of a keeper's status entry, or None when there is nothing to say: no
    nudge was sent, or the keeper is stopped or stalled and hears no replies. Only a master
    that holds a lease nudges, so only there is silence a warning."""
    if not entry["running"] or entry["stalled"]:
        return None
    if not entry["arp_nudge_interval"] or entry["nudge_age"] is None:
        return None

    if entry["arp_confirmed"]:
        return GatewayReply.CONFIRMED
    if entry["carp_state"] == CarpRole.MASTER and entry["bound_ip"]:
        return GatewayReply.MISSING
    return None


def live_carp_roles():
    """Map (interface, vhid) -> live CARP role token (MASTER/BACKUP/INIT) from ifconfig,
    for the status JSON. Shares the CARP-line parser with the keeper (ifparse); the
    token is passed through verbatim (any unrecognised state stays visible)."""
    return carp_roles_by_iface(ifconfig())


def iface_descriptions():
    """Map a device (e.g. igb0_vlan100) to its friendly OPNsense interface name (e.g. WAN)."""
    names = {}
    try:
        interfaces = ET.parse(CONFIG_XML).getroot().find("interfaces")
    except (OSError, ET.ParseError):
        return names
    if interfaces is None:
        return names
    for iface in interfaces:
        device = iface.findtext("if")
        if not device:
            continue
        descr = iface.findtext("descr")
        names[device] = descr or iface.tag.upper()
    return names


def _client_id_and_send_options(rec):
    """(client-id bytes or None, send options) for a keeper.conf record, built as
    the daemon builds them (keeperconf resolves the identity for both). Raises
    ValueError for exactly what the daemon refuses as a configuration error: an
    unusable field, a Client identifier choice that does not go with Send
    Options, or an option the identity fields send too."""
    send_opts = parse_send_options(rec.get("sendopts", ""))
    vendor_class, client_id, problem = identity_settings(
        rec.get("cidmode", ""), rec.get("vendorclass", ""), rec.get("clientid", ""), send_opts)
    if problem is not None:
        raise ValueError(problem)
    id_opts = identity_options(vendor_class, client_id, rec.get("hostname", ""), rec.get("chaddr", ""))
    if outbound_option_problem(id_opts, send_opts) is not None:
        raise ValueError("unusable DHCP options")

    sources = [v for n, v in id_opts if n == DhcpOptName.CLIENT_ID]
    sources += [v for code, v in send_opts if code == DhcpOptCode.CLIENT_ID]
    return next(iter(sources), None), send_opts


def lease_policy(rec):
    """The IPv4 lease policy the model stores for this keeper.conf record: follow,
    failover or enforce. Follow wins over demote, as in LegacyKeeperFields::leasePolicy
    (a record written before the policy field may carry both flags)."""
    if rec.get("follow", "0") == "1":
        return "follow"
    return "failover" if rec.get("demote", "0") == "1" else "enforce"


def client_id_label(rec):
    """The DHCP client-id (option 61) a keeper started from this keeper.conf record
    sends, formatted as the daemon logs it. A running keeper keeps the value it was
    started with until it restarts; its startup log line shows that one. "none"
    when it sends none; "invalid" when the daemon refuses the record (it then
    sends no DHCP at all). Never the value itself, which may hold a credential."""
    try:
        return fmt_client_id(_client_id_and_send_options(rec)[0])
    except ValueError:
        return "invalid"


def send_options_label(rec):
    """A keeper.conf record's Send Options as option codes and byte counts, e.g.
    "60 (5 bytes), 77 (44 bytes)": never the values, which may hold a credential.
    "" when there are none; "invalid" for exactly what the daemon refuses."""
    try:
        send_opts = _client_id_and_send_options(rec)[1]
    except ValueError:
        return "invalid"
    return ", ".join(fmt_send_option(code, len(value)) for code, value in send_opts)


def request_options_label(setting):
    """The keeper.conf reqopts field as "119, 6"; "" when empty, "invalid" for
    what the daemon refuses too (same parser)."""
    try:
        return ", ".join(str(code) for code in parse_request_codes(setting))
    except ValueError:
        return "invalid"


def vlan_pcp_value(setting):
    """The configured 802.1p priority as the keeper uses it: None for Disabled (blank)
    and for a value outside 0-7, which the keeper drops. 0 sets none of its own
    either; the GUI shows nothing for None or 0."""
    pcp = _int_or_none(setting)
    return pcp if pcp in range(8) else None


def read_keeper_statuses(carp_roles, descriptions_by_device, keeper_conf=KEEPER_CONF, run_dir=RUN_DIR):
    """One status entry per keeper.conf line: config, process, CARP role and
    heartbeat fields, plus what the pages show of them (lease_state, gateway_reply). keeper_conf /
    run_dir default to the production paths and are parameters so a caller (a
    test) can point them at a fixture directory without mutating module state."""
    keepers = []
    for rec in read_keeper_records(keeper_conf):
        # Fields are keyed by name (see keeperconf.read_keeper_records); a missing key
        # falls back to its default here.
        request = rec.get("request", "")
        iface = rec.get("iface", "")
        chaddr = rec.get("chaddr", "")
        vhid = rec.get("vhid", "")
        arp_nudge_interval = _int_or_none(rec.get("arpnudge", "")) or 0
        kid = keeper_id(request)
        pid = live_pid(run_file(kid, "pid", run_dir))
        entry = {
            "request": request,
            "iface": iface,
            "iface_name": descriptions_by_device.get(iface, iface),
            "chaddr": chaddr,
            "client_id_label": client_id_label(rec),
            "vhid": vhid,
            "carp_state": carp_roles.get((iface, vhid)),
            "lease_policy": lease_policy(rec),
            "arp_nudge_interval": arp_nudge_interval,
            "vlan_pcp": vlan_pcp_value(rec.get("vlanpcp", "")),
            "send_options": send_options_label(rec),
            "request_options": request_options_label(rec.get("reqopts", "")),
            # Send from the lease MAC while master (experimental): whether it is on; its
            # state is the heartbeat's vmac token (vmac_state, vmac_reason).
            "vmac_egress": rec.get("vmacegress", "0") == "1",
            "running": pid is not None,
            "pid": pid,
        }

        entry.update(heartbeat_fields(kid, pid is not None, run_dir))
        age = entry.get("arp_reply_age")
        entry["arp_confirmed"] = (
            age is not None and age <= max(ARP_CONFIRM_FLOOR, arp_nudge_interval * ARP_CONFIRM_NUDGE_INTERVALS))
        entry["lease_state"] = lease_state(entry)
        entry["gateway_reply"] = gateway_reply(entry)
        keepers.append(entry)
    return keepers


def sysctl_int(name):
    """An integer sysctl, or None when unreadable."""
    res = sysctl(name)
    if res is None or res.returncode != 0:
        return None
    return _int_or_none(res.stdout.strip())


def carp_demotion():
    """The kernel CARP demotion counter, or None when unreadable."""
    return sysctl_int("net.inet.carp.demotion")


def vlan_mtag_pcp():
    """net.link.vlan.mtag_pcp, or None when unreadable. At 0 the kernel drops the
    VLAN priority the keeper sets, with no error, so it is read on every call."""
    return sysctl_int("net.link.vlan.mtag_pcp")


def main():
    """Emit the status JSON document on stdout."""
    print(json.dumps({
        "carp_demotion": carp_demotion(),
        "vlan_mtag_pcp": vlan_mtag_pcp(),
        "keepers": read_keeper_statuses(live_carp_roles(), iface_descriptions()),
    }))


if __name__ == "__main__":
    main()
