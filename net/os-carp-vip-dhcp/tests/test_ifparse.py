"""Unit tests for ifparse: parsing ifconfig(8) CARP-role and carrier text.

The one parser both keeper.py (is a vhid master?) and status.py (map every vhid
to its role for the GUI) now share, so their two former parsers cannot drift.
Comments over docstrings.
"""
# pylint: disable=missing-function-docstring
from leasekeeper.host import ifparse  # sys.path via conftest
from leasekeeper.host.ifparse import CarpRole


def test_carp_roles_maps_every_vhid():
    # The role token is passed through verbatim (plain str), keyed by vhid.
    text = ("em0: flags\n\tcarp: MASTER vhid 149 advbase 1 advskew 0\n"
            "em1: flags\n\tcarp: BACKUP vhid 20 advbase 1 advskew 100\n"
            "em2: flags\n\tcarp: INIT vhid 30 advbase 1\n")
    assert ifparse.carp_roles(text) == {"149": "MASTER", "20": "BACKUP", "30": "INIT"}


def test_carp_roles_empty_on_none_blank_or_no_carp():
    assert not ifparse.carp_roles(None)
    assert not ifparse.carp_roles("")
    assert not ifparse.carp_roles("em0: flags\n\tstatus: active\n")   # no carp lines


def test_carp_roles_keeps_a_non_word_role_token_whole():
    # The lossless contract holds for a token with non-word characters too: \S+ keeps
    # it whole rather than truncating (\w+ would stop at the '-' and drop the line).
    assert ifparse.carp_roles("\tcarp: PRE-INIT vhid 9 advbase 1\n") == {"9": "PRE-INIT"}


def test_carp_roles_keeps_unrecognised_role():
    # An unknown role token is kept verbatim, not dropped, so a VIP never vanishes
    # from the status view (carp(4) only emits INIT/BACKUP/MASTER, but be lossless).
    text = "\tcarp: WOBBLE vhid 7 advbase 1\n\tcarp: MASTER vhid 8 advbase 1\n"
    assert ifparse.carp_roles(text) == {"7": "WOBBLE", "8": "MASTER"}


def test_carp_roles_tolerates_extra_whitespace():
    assert ifparse.carp_roles("carp:   MASTER   vhid   5 ") == {"5": "MASTER"}


def test_is_carp_master():
    m = "\tcarp: MASTER vhid 149 advbase 1\n"
    assert ifparse.is_carp_master(m, "149") is True
    assert ifparse.is_carp_master(m, 149) is True                 # int vhid coerced
    assert ifparse.is_carp_master("\tcarp: BACKUP vhid 149\n", "149") is False

    # Populated text, but the requested vhid is not in it -> False (the .get miss
    # path, distinct from the empty-text short-circuit below).
    assert ifparse.is_carp_master("\tcarp: MASTER vhid 5 advbase 1\n", "149") is False
    assert ifparse.is_carp_master("", "149") is False             # empty text present
    assert ifparse.is_carp_master(None, "149") is None            # probe failed


def test_is_carp_master_matches_vhid_exactly():
    # 149 must never read as 14 or 1490 (the whole number is captured, not a prefix),
    # and a trailing non-whitespace char must not let "149x" or "149-foo" read as vhid
    # 149 (the number must be a complete whitespace-delimited token).
    assert ifparse.is_carp_master("carp: MASTER vhid 14 advbase 1\n", "149") is False
    assert ifparse.is_carp_master("carp: MASTER vhid 1490 advbase 1\n", "149") is False
    assert ifparse.is_carp_master("carp: MASTER vhid 149x advbase 1\n", "149") is False
    assert ifparse.is_carp_master("carp: MASTER vhid 149-foo advbase 1\n", "149") is False


def test_carrier_up():
    assert ifparse.carrier_up("igc0: flags\n\tstatus: active\n") is True
    assert ifparse.carrier_up("igc0: flags\n\tstatus: no carrier\n") is False
    assert ifparse.carrier_up("igc0: flags\n\t(no status line)\n") is None   # no status line
    assert ifparse.carrier_up(None) is None                                  # probe failed


def test_iface_ipv4():
    # `ifconfig -f inet:cidr` prints the prefix inline; /24 plus /30 and /31 (the
    # backup-egress peer-derivation cases) all parse.
    assert ifparse.iface_ipv4_cidr(
        "\tinet 100.64.4.7/24 broadcast 100.64.4.255\n") == ("100.64.4.7", 24)
    assert ifparse.iface_ipv4_cidr("\tinet 10.0.0.2/30\n") == ("10.0.0.2", 30)
    assert ifparse.iface_ipv4_cidr("\tinet 10.0.0.2/31\n") == ("10.0.0.2", 31)


def test_iface_ipv4_takes_the_node_address_before_a_carp_address():
    # The layout of the bench (clone 903, FreeBSD 15.1; documentation addresses): the
    # node's own address comes first, the CARP address with its vhid after it.
    text = ("vlan04.0.09: flags=1008943<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n"
            "\tdescription: SYNC (opt8)\n"
            "\toptions=80000<LINKSTATE>\n"
            "\tinet 198.51.100.3/24 broadcast 198.51.100.255\n"
            "\tinet 198.51.100.1/24 broadcast 198.51.100.255 vhid 144\n")
    assert ifparse.iface_ipv4_cidr(text) == ("198.51.100.3", 24)


def test_iface_ipv4_none_cases():
    assert ifparse.iface_ipv4_cidr(None) is None
    assert ifparse.iface_ipv4_cidr("") is None
    assert ifparse.iface_ipv4_cidr("igc0: flags\n\tstatus: active\n") is None  # no inet
    assert ifparse.iface_ipv4_cidr("\tinet 100.64.4.7\n") is None              # no /NN (not -f cidr)
    assert ifparse.iface_ipv4_cidr("\tinet nope/24\n") is None                 # bad address
    assert ifparse.iface_ipv4_cidr("\tinet 100.64.4.7/33\n") is None           # prefix out of range
    assert ifparse.iface_ipv4_cidr("\tinet 100.64.4.7/xx\n") is None           # bad prefix
    assert ifparse.iface_ipv4_cidr("\tinet 2001:db8::1/32\n") is None          # IPv6 rejected


def test_carp_role_values_are_the_ifconfig_tokens():
    # .value is what status.py puts on the wire (JSON); keep it the exact token.
    assert CarpRole.MASTER.value == "MASTER"
    assert CarpRole.BACKUP.value == "BACKUP"
    assert CarpRole.INIT.value == "INIT"
