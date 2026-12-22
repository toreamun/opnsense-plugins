"""The names the source-MAC rewrite leaves behind agree across languages.

Each language keeps its own copy of the patch node's name prefix and of the marker
file a removal that could not be confirmed leaves: vmac.py, vmac.sh, the status
page's PHP and the package's deinstall script. They are read here from each file's
own text (or, for the shell, by running it), so a copy that drifts fails here.
"""
# pylint: disable=missing-function-docstring
import fnmatch
import os
import re
import shutil
import subprocess

import pytest

import keeperconf  # sys.path via conftest  # type: ignore
from leasekeeper import vmac as vm  # type: ignore

_PLUGIN = os.path.join(os.path.dirname(__file__), "..")
_SCRIPTS = os.path.join(_PLUGIN, "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp")
_MODELS = os.path.join(_PLUGIN, "src", "opnsense", "mvc", "app", "models", "OPNsense", "CarpVipDhcp")
_VMAC_SH = os.path.join(_SCRIPTS, "vmac.sh")
_DEINSTALL = os.path.join(_PLUGIN, "+POST_DEINSTALL.post")


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _one(pattern, text):
    """The single value `pattern` captures in `text` (all its matches must agree)."""
    found = set(re.findall(pattern, text))
    assert len(found) == 1, f"{pattern}: {found}"
    return found.pop()


def _marker_prefix():
    return os.path.basename(vm._UNREMOVED_MARKER).removesuffix("{}")   # pylint: disable=protected-access


def test_the_marker_file_has_one_name_in_every_language():
    prefix = _marker_prefix()
    assert prefix == "carpvipdhcp-vmac.left."

    # vmac.sh writes, checks and sweeps it: every spelling of it there must be this one.
    assert _one(r"(carpvipdhcp-vmac[A-Za-z0-9._-]*)", _read(_VMAC_SH)) == prefix

    # The status page globs it and reads the node name back out of it.
    php = _read(os.path.join(_MODELS, "VmacEgressRules.php"))
    assert _one(r"UNREMOVED_PREFIX = '([^']+)'", php) == prefix

    # Deinstall removes what is left of it.
    swept = _one(r"(/var/run/carpvipdhcp-vmac\.[^ \\\n]*)", _read(_DEINSTALL))
    assert fnmatch.fnmatchcase(f"{keeperconf.RUN_DIR}/{prefix}vmac_igb0", swept)


def test_the_marker_file_lives_in_the_run_directory_of_every_language():
    run_dir = keeperconf.RUN_DIR
    assert os.path.dirname(vm._UNREMOVED_MARKER) == run_dir   # pylint: disable=protected-access
    assert _one(r'"\$\{CARPVIPDHCP_RUN_DIR:=([^}]+)\}"', _read(_VMAC_SH)) == run_dir
    assert _one(r"RUN_DIR = '([^']+)'", _read(os.path.join(_MODELS, "KeeperFiles.php"))) == run_dir


@pytest.mark.skipif(shutil.which("sh") is None and os.environ.get("CI") != "true",
                    reason="no POSIX sh (dev box); vmac.sh is checked under CI")
@pytest.mark.parametrize("iface", ["igb0", "igb0.100", "vtnet1"])
def test_the_shell_and_the_keeper_name_the_patch_node_alike(iface):
    out = subprocess.run(["sh", "-c", '. "$1"; carpvipdhcp_vmac_node "$2"', "sh", _VMAC_SH, iface],
                         capture_output=True, text=True, check=True).stdout
    assert out == vm.vmac_node(iface)


def test_every_reader_of_a_patch_node_name_takes_the_keepers_prefix():
    prefix = vm._NODE_PREFIX   # pylint: disable=protected-access
    node = vm.vmac_node("igb0.100")
    assert node.startswith(prefix)

    # The status page accepts a marker's node name only in this form.
    php = _read(os.path.join(_MODELS, "VmacEgressRules.php"))
    assert re.fullmatch(_one(r"preg_match\('/(\^vmac_[^/]+)/'", php), node)

    # vmac.sh and deinstall pick our nodes out of `ngctl list` by the prefix.
    assert _one(r'\$2 ~ /\^([A-Za-z_]+)/', _read(_VMAC_SH)) == prefix
    assert _one(r'\$2 ~ /\^([A-Za-z_]+)/', _read(_DEINSTALL)) == prefix
    assert _one(r'"(vmac_)\$\{e\}"', _read(_DEINSTALL)) == prefix
