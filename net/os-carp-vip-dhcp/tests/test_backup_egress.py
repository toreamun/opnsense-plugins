"""Unit tests for leasekeeper.host.backup_egress (BackupEgressReconciler) and the
module-level withdraw_unless_master, which settles both the 0/0 default and the
backup egress at shutdown.

A FakeRoute stands in for /sbin/route, /usr/bin/netstat and /sbin/ifconfig
(monkeypatched onto subprocess.run), so tests assert both the resulting FIB and
that idempotent / observe / off paths issue no mutation.

Tests reach into private state by design; comments over per-test docstrings."""
# pylint: disable=protected-access, missing-function-docstring
import pytest
from fakes import GW, fake_route
from leasekeeper.host import backup_egress as backup_egress_module
from leasekeeper.host.backup_egress import BackupEgressConfig, BackupEgressForm
from leasekeeper.host.route import RouteCommand


def _backup(lk, monkeypatch, mode, initial=None, *,  # pylint: disable=too-many-arguments
            broken=(), lying=(), ifaces=None, netstat_fails=False, local_ips=(),
            backup_egress=None):
    # A BackupEgressReconciler over a FakeRoute (the backup-egress tests). A bare call
    # (no backup_egress) yields the disabled reconciler for the inert-path tests.
    fake = fake_route(lk, monkeypatch, initial, broken=broken, lying=lying, ifaces=ifaces,
                      netstat_fails=netstat_fails, local_ips=local_ips)
    return lk.BackupEgressReconciler(mode, config=backup_egress or BackupEgressConfig()), fake


def _pair(lk, monkeypatch, mode, initial=None, *,  # pylint: disable=too-many-arguments
          broken=(), lying=(), ifaces=None, netstat_fails=False, local_ips=(),
          backup_egress=None):
    # Both reconcilers over one shared FakeRoute, for the cross-cutting paths
    # (withdraw_unless_master and the 0/0-vs-backup independence check).
    fake = fake_route(lk, monkeypatch, initial, broken=broken, lying=lying, ifaces=ifaces,
                      netstat_fails=netstat_fails, local_ips=local_ips)
    default = lk.DefaultRouteReconciler(mode)
    backup = lk.BackupEgressReconciler(mode, config=backup_egress or BackupEgressConfig())
    return default, backup, fake


# ---- backup egress (optional feature; docs/backup-egress.md) ----

BE_GW = "10.0.9.1"


def _becfg(**kw):
    kw.setdefault("enabled", True)
    return BackupEgressConfig(**kw)


@pytest.mark.parametrize("mode, backup_egress, role", [
    ("enforce", None, False),                  # feature not configured -> disabled
    ("off", _becfg(gateway=BE_GW), False),     # off mode: even when configured, inert
    ("enforce", _becfg(gateway=BE_GW), None),  # unreadable role (None) -> touch nothing
])
def test_backup_egress_inert(lk, monkeypatch, mode, backup_egress, role):
    # No FIB calls at all when the reconcile must do nothing (disabled / off / unknown role).
    rec, fake = _backup(lk, monkeypatch, mode, backup_egress=backup_egress)
    rec.reconcile_backup_egress(role)
    assert not fake.calls


def test_backup_egress_installs_split_on_backup(lk, monkeypatch):
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("0.0.0.0/1") == BE_GW
    assert fake.routes.get("128.0.0.0/1") == BE_GW


def test_backup_egress_removed_on_master(lk, monkeypatch):
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = BE_GW
    rec.reconcile_backup_egress(True)
    assert "0.0.0.0/1" not in fake.routes and "128.0.0.0/1" not in fake.routes


def test_backup_egress_role_swap(lk, monkeypatch):
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    rec.reconcile_backup_egress(False)                 # backup -> installed
    assert fake.routes.get("0.0.0.0/1") == BE_GW
    rec.reconcile_backup_egress(True)                  # master -> removed
    assert "0.0.0.0/1" not in fake.routes
    rec.reconcile_backup_egress(False)                 # backup again -> reinstalled
    assert fake.routes.get("0.0.0.0/1") == BE_GW


def test_backup_egress_idempotent_no_churn(lk, monkeypatch):
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    rec.reconcile_backup_egress(False)
    n = len(fake.calls)
    rec.reconcile_backup_egress(False)                 # already correct

    # the second pass reads (own-check route get + netstat) but issues no route mutation.
    mutations = [c for c in fake.calls[n:] if c[0].endswith("route")
                 and c[2] in (RouteCommand.ADD, RouteCommand.CHANGE, RouteCommand.DELETE)]
    assert fake.calls[n:] and not mutations


def test_backup_egress_derive_peer_on_ptp(lk, monkeypatch):
    # gateway blank + a /30 interface -> derive the other host as the peer/master.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 30)})
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.1"


def test_backup_egress_derive_non_ptp_inactive(lk, monkeypatch, caplog):
    # a /24 interface has no unique peer -> warn and install nothing.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="lan0"),
                        ifaces={"lan0": ("10.0.1.3", 24)})
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert "0.0.0.0/1" not in fake.routes
    assert any("not a point-to-point" in r.getMessage() for r in caplog.records)


def test_backup_egress_derive_form_master_removes_own_route(lk, monkeypatch):
    # Derive form (no configured gateway): ownership rests only on the gateway confirmed
    # this session. A backup that inherits (or installs) its own /1 via the derived peer
    # must still remove it on promotion -- else an empty ownership set on the derived-peer
    # master would treat its own leftover as foreign and loop egress. Regression for the
    # ownership-lost-on-restart bug: ownership is recorded on the confirmed-present path.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 30)})
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = "10.0.9.1"   # inherited via the peer
    rec.reconcile_backup_egress(False)             # backup tick confirms the set is ours
    rec.reconcile_backup_egress(True)              # promote -> must remove our own /1
    assert "0.0.0.0/1" not in fake.routes and "128.0.0.0/1" not in fake.routes


def test_backup_egress_derive_peer_change_uses_change(lk, monkeypatch):
    # Derive form: when the interface is re-addressed so the derived peer changes, the /1
    # is updated IN PLACE (CHANGE) to the new peer -- the only path that issues CHANGE
    # (its ownership of the old next hop comes from the session-installed gateway).
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 30)})
    rec.reconcile_backup_egress(False)             # install via peer .1
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.1"

    fake.ifaces["sync0"] = ("10.0.9.5", 30)      # re-addressed -> peer becomes .6
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.6"
    assert RouteCommand.CHANGE in fake.verbs


def test_backup_egress_failed_change_keeps_old_ownership(lk, monkeypatch):
    # Derive form: if the peer changes A->B but `route change` FAILS, the /1 stays at A and
    # ownership of A must be preserved (not overwritten by the unconfirmed B) -- else
    # promotion would treat the still-present /1 at A as foreign and loop egress. (Ownership
    # is recorded only for gateways CONFIRMED to host our prefixes.)
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 30)})
    rec.reconcile_backup_egress(False)             # install via peer .1
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.1"

    fake.ifaces["sync0"] = ("10.0.9.5", 30)      # peer becomes .6
    fake.broken.add(RouteCommand.CHANGE)           # the change to .6 fails
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.1"   # still at .1 (change did not take)

    fake.broken.discard(RouteCommand.CHANGE)
    rec.reconcile_backup_egress(True)              # promote -> must remove the /1 still at .1
    assert "0.0.0.0/1" not in fake.routes and "128.0.0.0/1" not in fake.routes


def test_backup_egress_ownership_pruned_after_removal(lk, monkeypatch):
    # After removing our /1 on promotion, the old peer must NOT stay owned: if the peer then
    # changes and a route reappears via the OLD peer (e.g. a VPN takes that address), it must
    # be treated as foreign, not CHANGEd/overwritten (ownership is pruned on removal too).
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 30)})
    rec.reconcile_backup_egress(False)             # backup: install via peer .1 (own .1)
    rec.reconcile_backup_egress(True)              # master: remove -> ownership of .1 pruned

    fake.ifaces["sync0"] = ("10.0.9.5", 30)      # peer changes to .6
    fake.routes["0.0.0.0/1"] = "10.0.9.1"        # a foreign route reappears at the OLD peer .1
    rec.reconcile_backup_egress(False)             # back to backup, peer now .6
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.1"   # old-peer route left untouched (foreign)
    assert RouteCommand.CHANGE not in fake.verbs          # never overwrote it


def test_backup_egress_ownership_pruned_when_our_routes_are_already_gone(lk, monkeypatch):
    # The master finds none of our routes (something else removed them): the old peer is
    # no longer ours either, so a route that later appears via it is foreign and kept.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 30)})
    rec.reconcile_backup_egress(False)             # backup: install via peer .1 (own .1)
    fake.routes.pop("0.0.0.0/1")
    fake.routes.pop("128.0.0.0/1")                 # removed behind our back
    rec.reconcile_backup_egress(True)              # master: nothing of ours -> .1 retired

    fake.routes["0.0.0.0/1"] = "10.0.9.1"        # a foreign route appears at the old peer
    rec.reconcile_backup_egress(True)
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.1"


def test_backup_egress_collision_warns_once_and_rearms(lk, monkeypatch, caplog):
    # A persistent foreign /1 warns once (not per tick); once it clears and re-collides a
    # second warning fires -- rising-edge parity with the unresolved-gateway gate.
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = "10.9.9.9"   # both foreign
    with caplog.at_level("WARNING", logger="lease-keeper"):
        for _ in range(3):
            rec.reconcile_backup_egress(False)
    assert len([r for r in caplog.records if "another next hop" in r.getMessage()]) == 1

    caplog.clear()
    fake.routes.pop("0.0.0.0/1")
    fake.routes.pop("128.0.0.0/1")                                  # foreign routes gone
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)                          # collision-free -> re-arm
        fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = "10.9.9.9"
        rec.reconcile_backup_egress(False)                          # re-collide
    assert any("another next hop" in r.getMessage() for r in caplog.records)


def test_backup_egress_observe_dry_run(lk, monkeypatch, caplog):
    rec, fake = _backup(lk, monkeypatch, "observe", backup_egress=_becfg(gateway=BE_GW))
    with caplog.at_level("INFO", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert "0.0.0.0/1" not in fake.routes              # observe never writes
    assert any("would route backup egress" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("bad_prefix, warn_needle", [
    ("0.0.0.0/0", "0.0.0.0/0 is owned by enforce"),   # enforce owns the default
    ("not-an-ip", "ignoring invalid prefix"),          # not a network at all
    ("2001:db8::/32", "non-IPv4 prefix"),              # FIB ops are IPv4-only (netstat/route -inet)
])
def test_backup_egress_prefix_dropped(lk, monkeypatch, caplog, bad_prefix, warn_needle):
    # An unusable prefix in a PREFIXES list is dropped at validation (not retried every
    # tick); the good prefix still installs and the drop is warned.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway=BE_GW, form=BackupEgressForm.PREFIXES,
                                             prefixes=(bad_prefix, "192.0.2.0/24")))
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert fake.routes.get("192.0.2.0/24") == BE_GW
    assert bad_prefix not in fake.routes
    assert any(warn_needle in r.getMessage() for r in caplog.records)


def test_backup_egress_specific_prefixes(lk, monkeypatch):
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway=BE_GW, form=BackupEgressForm.PREFIXES,
                                             prefixes=("192.0.2.0/24",)))
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("192.0.2.0/24") == BE_GW
    assert "0.0.0.0/1" not in fake.routes


def test_backup_egress_specific_prefixes_removed_on_master(lk, monkeypatch):
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway=BE_GW, form=BackupEgressForm.PREFIXES,
                                             prefixes=("192.0.2.0/24",)))
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("192.0.2.0/24") == BE_GW

    rec.reconcile_backup_egress(True)
    assert "192.0.2.0/24" not in fake.routes


def test_backup_egress_host_prefix_round_trips(lk, monkeypatch):
    # a /32 host prefix prints without a CIDR suffix in netstat; it must still round-
    # trip so we do not re-add + false-ERROR every tick.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway=BE_GW, form=BackupEgressForm.PREFIXES,
                                             prefixes=("192.0.2.5/32",)))
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("192.0.2.5/32") == BE_GW

    n = len(fake.calls)
    rec.reconcile_backup_egress(False)                 # already correct -> no re-add
    assert not any(c[2] in (RouteCommand.ADD, RouteCommand.CHANGE) for c in fake.calls[n:]
                   if c[0].endswith("route"))


def test_backup_egress_partial_install_adds_missing_only(lk, monkeypatch):
    # one /1 already ours, the other absent -> only the absent one is added (ADD); the
    # correct one is left untouched (no CHANGE).
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = BE_GW                   # already ours
    rec.reconcile_backup_egress(False)
    assert fake.routes["0.0.0.0/1"] == BE_GW and fake.routes["128.0.0.0/1"] == BE_GW
    assert RouteCommand.ADD in fake.verbs and RouteCommand.CHANGE not in fake.verbs


def test_backup_egress_install_leaves_foreign_route(lk, monkeypatch, caplog):
    # 0.0.0.0/1 is also the full-tunnel-VPN pair: a /1 already via a FOREIGN next hop is
    # not overwritten (managed by ownership, not by prefix), and the collision is warned.
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = "10.9.9.9"              # foreign next hop
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert fake.routes["0.0.0.0/1"] == "10.9.9.9"      # left untouched
    assert fake.routes.get("128.0.0.0/1") == BE_GW     # the absent one is still ours to add
    assert RouteCommand.CHANGE not in fake.verbs
    assert any("already routed via another next hop" in r.getMessage() for r in caplog.records)


def test_backup_egress_remove_on_unreadable_fib_skips(lk, monkeypatch, caplog):
    # unreadable table -> ownership cannot be verified, and the /1-split is also a VPN
    # full-tunnel pair, so skip rather than blind-delete an unrelated route (retry next tick).
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW),
                        netstat_fails=True)
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = BE_GW
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(True)              # master, table unreadable
    assert fake.routes.get("0.0.0.0/1") == BE_GW       # NOT deleted (cannot verify ownership)
    assert any("cannot read the routing table" in r.getMessage() for r in caplog.records)


def test_backup_egress_remove_leaves_foreign_route(lk, monkeypatch, caplog):
    # on the master, a /1 present via a FOREIGN next hop (a VPN's) is left untouched; only
    # our own next hop is removed.
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = "10.9.9.9"              # foreign
    fake.routes["128.0.0.0/1"] = BE_GW                 # ours
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(True)              # master -> remove ours only
    assert fake.routes.get("0.0.0.0/1") == "10.9.9.9"  # foreign left
    assert "128.0.0.0/1" not in fake.routes            # ours removed
    assert any("does not own" in r.getMessage() for r in caplog.records)


def test_backup_egress_install_defers_on_unreadable_fib(lk, monkeypatch, caplog):
    # unreadable table on the backup: do not blind-add (would miss a needed CHANGE);
    # defer to the next tick.
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW),
                        netstat_fails=True)
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert "0.0.0.0/1" not in fake.routes
    assert any("cannot read the routing table" in r.getMessage() for r in caplog.records)


def test_backup_egress_readback_failure_is_error(lk, monkeypatch, caplog):
    # a lying add (exits 0, FIB unchanged) must be caught by the read-back and reported
    # as failed, not success -- the mirror of the 0/0 lying-add test.
    rec, _ = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW),
                     lying=(RouteCommand.ADD,))
    with caplog.at_level("INFO", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert any(r.levelname == "ERROR" and "failed to route" in r.getMessage()
               for r in caplog.records)
    assert not any("backup egress routed via" in r.getMessage() for r in caplog.records)


def test_backup_egress_broken_removal_is_error(lk, monkeypatch, caplog):
    # a delete that does not take leaves a looping /1 on the master -> must surface ERROR.
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW),
                        broken=(RouteCommand.DELETE,))
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = BE_GW
    with caplog.at_level("ERROR", logger="lease-keeper"):
        rec.reconcile_backup_egress(True)
    assert any("would loop its egress" in r.getMessage() for r in caplog.records)
    assert "0.0.0.0/1" in fake.routes                  # the failed delete left the route (the hazard)


def test_backup_egress_orphan_from_form_change_cleaned_on_master(lk, monkeypatch):
    # a prefixes-form daemon still removes an orphaned /1-split (left by a prior split
    # form) when it becomes master, via the prefixes of both forms it removes.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway=BE_GW, form=BackupEgressForm.PREFIXES,
                                             prefixes=("192.0.2.0/24",)))
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = BE_GW   # orphan from the old form
    rec.reconcile_backup_egress(True)                  # master -> clean the union
    assert "0.0.0.0/1" not in fake.routes and "128.0.0.0/1" not in fake.routes


def test_backup_egress_rejects_own_ip_gateway(lk, monkeypatch, caplog):
    # the config-sync trap: an explicit gateway equal to this node's own IP would route
    # via self -> reject (route get resolves it to lo0) and install nothing.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway="10.0.9.2"), local_ips=("10.0.9.2",))
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert "0.0.0.0/1" not in fake.routes
    assert any("own address, or a CARP VIP it is master of" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("fields, own", [
    ({"interface": "lo0"}, True),           # this node's own address
    ({"interface": "vtnet0"}, False),       # a real next hop on any other interface
    ({"gateway": "192.0.2.1"}, False),      # no interface line: not shown to be own
    (None, None),                           # route get failed: unknown, the caller defers
])
def test_only_a_route_via_lo0_marks_the_gateway_as_own(lk, monkeypatch, fields, own):
    # Faked at the operation (syscmd.route_get), not at the argv: the reconciler reads
    # fields, whatever text route(8) printed.
    rec, _ = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway="192.0.2.1"))
    monkeypatch.setattr(backup_egress_module, "route_get", lambda _dest: fields)

    assert rec._gateway_is_own("192.0.2.1") is own


def test_backup_egress_derive_peer_on_31(lk, monkeypatch):
    # RFC 3021 /31: both addresses are usable; the peer is the other one.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"),
                        ifaces={"sync0": ("10.0.9.2", 31)})
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("0.0.0.0/1") == "10.0.9.3"


def test_backup_egress_resolve_warns_once_not_per_tick(lk, monkeypatch, caplog):
    # an unresolvable gateway (no gateway, no interface) must warn once, not every tick.
    rec, _ = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg())
    with caplog.at_level("WARNING", logger="lease-keeper"):
        for _ in range(3):
            rec.reconcile_backup_egress(False)
    warns = [r for r in caplog.records if "no gateway set and no interface" in r.getMessage()]
    assert len(warns) == 1


def test_backup_egress_observe_would_remove(lk, monkeypatch, caplog):
    rec, fake = _backup(lk, monkeypatch, "observe", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = BE_GW
    with caplog.at_level("INFO", logger="lease-keeper"):
        rec.reconcile_backup_egress(True)
    assert fake.routes.get("0.0.0.0/1") == BE_GW        # observe never writes
    assert any("would remove backup egress" in r.getMessage() for r in caplog.records)


def test_backup_egress_independent_of_default_reconcile(lk, monkeypatch):
    # the backup /1-split does not touch the 0/0 decision and vice versa.
    default, backup, fake = _pair(lk, monkeypatch, "enforce", initial=GW,
                                  backup_egress=_becfg(gateway=BE_GW))
    default.reconcile(True, True, GW)                   # master: keeps 0/0 via WAN
    backup.reconcile_backup_egress(True)               # master: no /1-split
    assert fake.routes.get("default") == GW and "0.0.0.0/1" not in fake.routes


def test_backup_egress_derive_unreadable_interface_inactive(lk, monkeypatch, caplog):
    # an interface with no readable IPv4 -> no peer, no install (warned).
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"), ifaces={})
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert "0.0.0.0/1" not in fake.routes
    assert any("cannot read an IPv4 address" in r.getMessage() for r in caplog.records)


def test_backup_egress_resolve_rearms_warning(lk, monkeypatch, caplog):
    # unresolved -> warn; a successful resolve re-arms; unresolved again -> a 2nd warning.
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(peer_iface="sync0"), ifaces={})
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)                 # warn #1 (no inet)
        fake.ifaces["sync0"] = ("10.0.9.2", 30)          # now resolvable
        rec.reconcile_backup_egress(False)                 # resolves -> re-arms
        del fake.ifaces["sync0"]                           # unresolvable again
        rec.reconcile_backup_egress(False)                 # warn #2
    warns = [r for r in caplog.records if "cannot read an IPv4 address" in r.getMessage()]
    assert len(warns) == 2


def test_backup_egress_boundary_leaves_unowned_split_when_disabled(lk, monkeypatch):
    # 0.0.0.0/1 + 128.0.0.0/1 is also the classic full-tunnel-VPN split; a keeper that
    # never managed backup egress must NOT delete a pre-existing /1 it does not own.
    default, backup, fake = _pair(lk, monkeypatch, "enforce")   # mode enabled, feature OFF
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = BE_GW
    lk.withdraw_unless_master(default, backup, lambda: False)
    assert fake.routes.get("0.0.0.0/1") == BE_GW and fake.routes.get("128.0.0.0/1") == BE_GW


def test_backup_egress_empty_prefixes_warns_and_installs_nothing(lk, monkeypatch, caplog):
    rec, fake = _backup(lk, monkeypatch, "enforce",
                        backup_egress=_becfg(gateway=BE_GW, form=BackupEgressForm.PREFIXES,
                                             prefixes=()))
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)
    assert not fake.routes                               # nothing routed
    assert any("no valid prefixes" in r.getMessage() for r in caplog.records)


def test_backup_egress_own_check_transient_defers_then_recovers(lk, monkeypatch, caplog):
    # a transient own-check (route get) failure must defer (not route via a maybe-own
    # gateway) AND not cache the indeterminate result -- it recovers once route get works.
    rec, fake = _backup(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW),
                        broken=(RouteCommand.GET,))
    with caplog.at_level("WARNING", logger="lease-keeper"):
        rec.reconcile_backup_egress(False)               # own-check fails -> defer
    assert "0.0.0.0/1" not in fake.routes
    assert any("could not verify gateway" in r.getMessage() for r in caplog.records)

    fake.broken.discard(RouteCommand.GET)                # own-check now works
    rec.reconcile_backup_egress(False)
    assert fake.routes.get("0.0.0.0/1") == BE_GW         # not permanently disabled


def test_backup_egress_removed_at_shutdown(lk, monkeypatch, caplog):
    # the shutdown boundary (withdraw_unless_master) cleans the backup-egress set so no
    # orphan /1 loops if this node later becomes master with no reconciler running.
    default, backup, fake = _pair(lk, monkeypatch, "enforce", backup_egress=_becfg(gateway=BE_GW))
    fake.routes["0.0.0.0/1"] = fake.routes["128.0.0.0/1"] = BE_GW
    lk.withdraw_unless_master(default, backup, lambda: False)   # shutdown as backup
    assert "0.0.0.0/1" not in fake.routes and "128.0.0.0/1" not in fake.routes
    assert "could not clean up" not in caplog.text


@pytest.mark.parametrize("mode, warned", [("enforce", True), ("observe", False)])   # observe installed nothing
def test_backup_egress_shutdown_unconfirmed_removal_warns(lk, monkeypatch, caplog, mode, warned):
    # at shutdown there is no next tick to retry; an unconfirmable removal (unreadable
    # table) must warn loudly rather than silently leave a possible orphan /1 that loops.
    default, backup, fake = _pair(lk, monkeypatch, mode, backup_egress=_becfg(gateway=BE_GW),
                                  netstat_fails=True)
    fake.routes["0.0.0.0/1"] = BE_GW
    with caplog.at_level("WARNING", logger="lease-keeper"):
        lk.withdraw_unless_master(default, backup, lambda: False)
    assert any("could not clean up at shutdown" in r.getMessage() for r in caplog.records) is warned
