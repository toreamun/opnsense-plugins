"""The code that reads and writes bytes on the wire, and the heartbeat format the
other languages read, is fully annotated and type-checked in pyright's strict mode.

There, a type says something the tests only catch if someone thought of the case:
bytes or str, None for malformed or absent, the shape of a tuple. Elsewhere the
keeper follows OPNsense practice, which annotates little; pyright's standard mode
still checks every annotation that is there. These tests keep the strict list in
pyrightconfig.json from shrinking, and check in pytest as well (pyright runs only in
the lint job) that every function in those modules has its types.
"""
# pylint: disable=missing-function-docstring
import ast
import json
import os

import pytest


_PLUGIN = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_LEASEKEEPER = "src/opnsense/scripts/OPNsense/CarpVipDhcp/leasekeeper"

# The modules on the wire and the cross-language heartbeat format.
STRICT = [f"{_LEASEKEEPER}/{name}" for name in (
    "dhcp/capture.py", "dhcp/capture_bpf.py", "dhcp/codec.py", "heartbeat.py", "dhcp/wire.py")]


def _config():
    with open(os.path.join(_PLUGIN, "pyrightconfig.json"), encoding="utf-8") as f:
        return json.load(f)


def test_the_wire_modules_are_checked_in_strict_mode():
    config = _config()
    assert set(STRICT) <= set(config.get("strict", []))

    # A file pyright ignores or excludes is not checked at all, strict or not.
    assert not set(STRICT) & set(config.get("ignore", []) + config.get("exclude", []))


def _methods(tree):
    """The functions defined directly in a class body: their first parameter is the
    receiver (self, or cls), which takes no annotation, unless it is a staticmethod."""
    return {id(f) for c in ast.walk(tree) if isinstance(c, ast.ClassDef)
            for f in c.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
            and not any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in f.decorator_list)}


def _unannotated(path):
    """'name:line' of every function in `path` that lacks a return type or the type of
    a parameter (a method's receiver aside)."""
    with open(os.path.join(_PLUGIN, path), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    methods = _methods(tree)
    missing = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            params = args.posonlyargs + args.args
            if id(node) in methods:
                params = params[1:]
            params += args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a is not None]
            if node.returns is None or any(a.annotation is None for a in params):
                missing.append(f"{node.name}:{node.lineno}")
    return missing


@pytest.mark.parametrize("path", STRICT)
def test_every_function_in_a_strict_module_has_its_types(path):
    assert not _unannotated(path), f"{path}: {_unannotated(path)}"
