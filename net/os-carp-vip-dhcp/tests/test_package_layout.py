"""The leasekeeper package has two sides that do not know each other: dhcp/ (the conversation with the
server) and host/ (this firewall's own state). Only the keeper, above them, brings them together."""
# pylint: disable=missing-function-docstring
import ast
from pathlib import Path

import pytest


_PACKAGE = Path(__file__).resolve().parents[1] / "src/opnsense/scripts/OPNsense/CarpVipDhcp/leasekeeper"
_SHARED = {"constants", "util"}

# What the modules in each directory may import from the package, besides their own directory.
_MAY_USE = {"dhcp": _SHARED, "host": _SHARED}


def package_imports(source, package):
    """The first name below leasekeeper of everything `source`, a module in `package` ("" or a
    subdirectory), imports from leasekeeper: "util", "dhcp", ...; "leasekeeper" for the whole package."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            paths = [a.name.split(".") for a in node.names]
            found |= {(path[1:] or path)[0] for path in paths if path[0] == "leasekeeper"}
        elif isinstance(node, ast.ImportFrom):
            path = (node.module or "").split(".") if node.module else []
            if node.level == 0:
                if path[0] != "leasekeeper":
                    continue
                path = path[1:]
            elif node.level == 1 and package:
                path = [package, *path]
            found |= {path[0]} if path else {a.name for a in node.names}
    return found


def _modules(package):
    return sorted((_PACKAGE / package).glob("*.py"))


@pytest.mark.parametrize("package", sorted(_MAY_USE))
def test_the_two_sides_use_only_themselves_and_what_is_shared(package):
    modules = _modules(package)
    assert len(modules) > 5
    crossing = {m.name: sorted(names) for m in modules
                if (names := package_imports(m.read_text(encoding="utf-8"), package) - {package} - _MAY_USE[package])}
    assert not crossing, f"{package}/ imports from outside its side: {crossing}"


def test_what_is_shared_uses_nothing_of_the_package():
    for name in ("__init__", *_SHARED):   # every import of either side runs __init__.py
        used = package_imports((_PACKAGE / f"{name}.py").read_text(encoding="utf-8"), "")
        assert used <= _SHARED, f"{name}.py imports {sorted(used)}"


def test_every_subdirectory_has_a_rule_and_is_a_package():
    # Without an __init__.py, pylint passes over the directory.
    found = {d.name for d in _PACKAGE.iterdir() if d.is_dir() and any(d.glob("*.py"))}
    assert found == set(_MAY_USE)
    assert all((_PACKAGE / name / "__init__.py").is_file() for name in found)


@pytest.mark.parametrize("source, package, names", [
    ("from .wire import DhcpReply", "dhcp", {"dhcp"}),
    ("from ..util import new_xid", "dhcp", {"util"}),
    ("from ..host.carp import RoleWatcher", "dhcp", {"host"}),
    ("from .. import host", "dhcp", {"host"}),
    ("from ..keeper import Keeper", "host", {"keeper"}),
    ("from leasekeeper.host import vmac", "dhcp", {"host"}),
    ("from leasekeeper import policy", "dhcp", {"policy"}),
    ("import leasekeeper.host.vmac", "dhcp", {"host"}),
    ("import leasekeeper", "dhcp", {"leasekeeper"}),   # reaches everything
    ("from .dhcp.lease import Lease", "", {"dhcp"}),
    ("import os\nfrom time import sleep", "dhcp", set()),
])
def test_the_rule_sees_every_way_to_import(source, package, names):
    assert package_imports(source, package) == names
