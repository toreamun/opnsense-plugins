"""Parse route(8) and netstat(1) output text.

The counterpart to syscmd, which *runs* route and netstat: this module *reads* their
text, as ifparse does for ifconfig, so the reconcilers get values and never see the
text. Pure text in, values out; no IO.
"""
import ipaddress


def route_fields(text):
    """The `field: value` lines of a `route -n get` reply as {field: value}, the first
    of each field kept. A field route(8) leaves out is simply absent: a route to one of
    this node's own addresses has an `interface: lo0` line and no `gateway:` line. The
    metrics table at the end has no `field:` lines and is skipped."""
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep:
            fields.setdefault(key, value.strip())
    return fields


def inet_routes_from_text(text):
    """{network: gateway} from the IPv4 table of `netstat -rn -f inet`, the first row of
    each network kept. A bare host address reads as /32; header rows and the `default`
    row, which are not a network, are skipped.

    Reads the plain-text table on purpose: the destination/gateway column layout of
    `netstat -rn` has been stable for decades, whereas netstat's libxo(3) JSON key
    names are explicitly NOT a stable API across FreeBSD releases -- so the text is
    the more robust substrate for this one parse, not the less."""
    routes = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            net = ipaddress.ip_network(parts[0], strict=False)
        except ValueError:
            continue
        routes.setdefault(net, parts[1])
    return routes
