"""Unit tests for leasekeeper.host.routeparse: route(8) and netstat(1) text in, values out.

The texts keep the layout of the real output on the bench (clone 903, FreeBSD
15.1-RELEASE-p4, 2026-12-21); the addresses are documentation ranges."""
# pylint: disable=missing-function-docstring
import ipaddress

from leasekeeper.host import routeparse  # sys.path via conftest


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
    fields = routeparse.route_fields(ROUTE_GET_DEFAULT)
    assert fields["gateway"] == "192.0.2.1"
    assert fields["interface"] == "vtnet0"
    assert fields["route to"] == "default"


def test_route_fields_of_an_own_address_has_no_gateway():
    fields = routeparse.route_fields(ROUTE_GET_OWN)
    assert fields["interface"] == "lo0"
    assert "gateway" not in fields


def test_route_fields_skips_the_metrics_table_and_keeps_the_first_of_a_field():
    fields = routeparse.route_fields("    gateway: 192.0.2.1\n    gateway: 192.0.2.9\n 0 0 0\n")
    assert fields == {"gateway": "192.0.2.1"}


def test_route_fields_of_empty_text():
    assert not routeparse.route_fields("")


# `netstat -rn -f inet`: headers, connected routes via link#N, host routes printed bare.
NETSTAT_INET = """Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            192.0.2.1          UGS          vtnet0
0.0.0.0/1          198.51.100.1       UGS     vlan04.0.09
192.0.2.0/24       link#1             U            vtnet0
192.0.2.88         link#4             UHS             lo0
198.51.100.0/30    link#11            U       vlan04.0.09
198.51.100.2       link#4             UHS             lo0
127.0.0.1          link#4             UH              lo0
"""


def test_inet_routes_from_text_reads_networks_and_their_gateways():
    routes = routeparse.inet_routes_from_text(NETSTAT_INET)
    assert routes[ipaddress.ip_network("0.0.0.0/1")] == "198.51.100.1"
    assert routes[ipaddress.ip_network("192.0.2.0/24")] == "link#1"


def test_inet_routes_from_text_reads_a_bare_host_as_32():
    routes = routeparse.inet_routes_from_text(NETSTAT_INET)
    assert routes[ipaddress.ip_network("192.0.2.88/32")] == "link#4"


def test_inet_routes_from_text_skips_headers_and_the_default_row():
    # "default" is not a network: the 0/0 default is read by route get, not here.
    routes = routeparse.inet_routes_from_text(NETSTAT_INET)
    assert len(routes) == 6
    assert ipaddress.ip_network("0.0.0.0/0") not in routes


def test_inet_routes_from_text_keeps_the_first_row_of_a_network():
    text = "0.0.0.0/1  198.51.100.1  UGS  a\n0.0.0.0/1  198.51.100.9  UGS  b\n"
    assert routeparse.inet_routes_from_text(text) == {ipaddress.ip_network("0.0.0.0/1"): "198.51.100.1"}


def test_inet_routes_from_text_of_empty_text():
    assert not routeparse.inet_routes_from_text("")
