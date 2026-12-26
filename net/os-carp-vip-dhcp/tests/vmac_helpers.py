"""Shared constants, ngctl texts, fixtures and helpers of the vmac tests (test_vmac and
test_vmac_regressions). The `ng` fixture is registered for the whole suite from
conftest.py (pytest_plugins) and is active only where a test asks for it; each vmac
test module turns `alone_on_the_interface` on for all its tests (pytestmark)."""
# pylint: disable=protected-access
import logging

import pytest
from fakes import FakeNgctl
from leasekeeper.host import vmac as vm


VHID = "149"
VMAC = "00:00:5e:00:01:95"
WANTED = (2, 0, 0, ((6, 4, 1, 0x00005e00), (10, 2, 1, 0x0195)))
NODE = "vmac_vtnet0"

# Real ngctl text from the bench (clone 903, FreeBSD 15.1, 2026-11-04).
SHOW_BUILT = """  Name: vmac_vtnet0     Type: patch           ID: 0000000d   Num hooks: 2
  Local hook      Peer name       Peer type    Peer ID         Peer hook
  ----------      ---------       ---------    -------         ---------
  out             vtnet0          ether        00000001        lower
  in              vtnet0          ether        00000001        upper
"""
SHOW_HALF = """  Name: vmac_vtnet0     Type: patch           ID: 0000000d   Num hooks: 1
  Local hook      Peer name       Peer type    Peer ID         Peer hook
  ----------      ---------       ---------    -------         ---------
  in              vtnet0          ether        00000001        upper
"""
SHOW_ETHER = "  Name: vtnet0          Type: ether           ID: 00000001   Num hooks: 0\n"
GETCONFIG = ('Rec\'d response "getconfig" (2) from "[d]:":\n'
             "Args:\t{ count=2 ops=[ { offset=6 length=4 mode=1 value=24064 } "
             "{ offset=10 length=2 mode=1 value=405 } ] }\n")
GETSTATS = 'Rec\'d response "getstats" (3) from "[d]:":\nArgs:\t{ Received=5 Patched=5 }\n'


_real_other_carp_vhid = vm._other_carp_vhid


@pytest.fixture(name="alone_on_the_interface")
def _alone_on_the_interface(monkeypatch):
    """No other CARP group unless a test says so: the fakes answer no ifconfig, and an
    unreadable one is (rightly) never taken for 'none'."""
    monkeypatch.setattr(vm, "_other_carp_vhid", lambda _iface, _vhid: None)


@pytest.fixture(name="ng")
def _ng(lk, monkeypatch, tmp_path):
    fake = FakeNgctl(ifaces=("vtnet0", "igb0.100"))
    _use_fake_ngctl(lk, monkeypatch, fake)
    monkeypatch.setattr(vm, "_UNREMOVED_MARKER", str(tmp_path / "carpvipdhcp-vmac.left.{}"))
    return fake


def _egress(enabled=True, iface="vtnet0", chaddr=VMAC, vhid: "str | None" = VHID):
    return vm.VmacEgress(iface, chaddr, vhid, enabled=enabled)


def _fake_clock(lk, monkeypatch):
    """A monotonic clock the test moves by hand (clock[0] seconds); RateLimit reads it."""
    clock = [1000.0]
    monkeypatch.setattr(lk.time, "monotonic", lambda: clock[0])
    return clock


def _warnings(caplog):
    return [r for r in caplog.records if r.levelno >= logging.WARNING]


def _built(ng, name=NODE, ether="vtnet0"):
    node = ng.nodes.get(name)
    return (node is not None and node.type == "patch" and node.config == WANTED
            and node.hooks == {"in": (ether, "ether", "upper"), "out": (ether, "ether", "lower")}
            and ng.nodes[ether].hooks == {"upper": (name, "patch", "in"), "lower": (name, "patch", "out")})


def _use_fake_ngctl(lk, monkeypatch, fake):
    """Run every command through `fake` (a FakeNgctl), with OPNsense's own DHCP client
    not running on the interface."""
    monkeypatch.setattr(lk.subprocess, "run", fake.run)
    monkeypatch.setattr(vm, "_dhclient_running", lambda _iface: False)
