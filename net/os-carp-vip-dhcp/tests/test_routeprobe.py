"""Unit tests for leasekeeper.routeprobe: route(8) and netstat(1) text in, values out.

The texts keep the layout of the real output on the bench (clone 903, FreeBSD
15.1-RELEASE-p4, 2026-12-21); the addresses are documentation ranges."""
# pylint: disable=missing-function-docstring
from leasekeeper import routeprobe  # sys.path via conftest  # type: ignore

# `route -n get -inet <own address>`: the route goes via lo0 and has no gateway line.
ROUTE_GET_OWN = """   route to: 192.0.2.88
destination: 192.0.2.88
        fib: 0
  interface: lo0
      flags: <UP,HOST,DONE,STATIC,PINNED>
 recvpipe  sendpipe  ssthresh  rtt,msec    mtu        weight    expire
       0         0         0         0     16384         1         0
"""

# `route -n get -inet default` with a default route: the same layout with a gateway line.
ROUTE_GET_DEFAULT = """   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
        fib: 0
  interface: vtnet0
      flags: <UP,GATEWAY,DONE,STATIC>
 recvpipe  sendpipe  ssthresh  rtt,msec    mtu        weight    expire
       0         0         0         0      1500         1         0
"""


def test_route_fields_of_a_default_route():
    fields = routeprobe.route_fields(ROUTE_GET_DEFAULT)
    assert fields["gateway"] == "192.0.2.1"
    assert fields["interface"] == "vtnet0"
    assert fields["route to"] == "default"


def test_route_fields_of_an_own_address_has_no_gateway():
    fields = routeprobe.route_fields(ROUTE_GET_OWN)
    assert fields["interface"] == "lo0"
    assert "gateway" not in fields


def test_route_fields_skips_the_metrics_table_and_keeps_the_first_of_a_field():
    fields = routeprobe.route_fields("    gateway: 192.0.2.1\n    gateway: 192.0.2.9\n 0 0 0\n")
    assert fields == {"gateway": "192.0.2.1"}


def test_route_fields_of_empty_text():
    assert not routeprobe.route_fields("")
