"""Parse route(8) and netstat(1) output text.

The counterpart to syscmd, which *runs* route and netstat: this module *reads* their
text, as ifprobe does for ifconfig, so the reconcilers get values and never see the
text. Pure text in, values out; no IO.
"""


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
