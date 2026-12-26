"""What the package scripts remove when the plugin is uninstalled, run under sh on a copy of the
file tree. Removing the source-MAC rewrite is in test_vmac_shell.py."""
# pylint: disable=missing-function-docstring
import os
import re
import shutil
import subprocess

import pytest


_PLUGIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_SCRIPTS = "usr/local/opnsense/scripts/OPNsense/CarpVipDhcp"

pytestmark = pytest.mark.skipif(not shutil.which("sh") and os.environ.get("CI") != "true", reason="needs a POSIX sh")


def _run(script, root):
    """The package script, run in root with every absolute path of the firewall made relative."""
    with open(os.path.join(_PLUGIN, script), encoding="utf-8") as f:
        text = f.read()
    text = re.sub(r"(?<![\w.])/(?=(?:usr|var|sbin)/)", "./", text)
    subprocess.run(["sh", "-c", text], cwd=root, check=True, timeout=30)


def test_no_bytecode_is_left_in_any_script_directory(tmp_path):
    # pkg removes only the files it installed, and then only empty directories.
    source = os.path.join(_PLUGIN, "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp")
    packages = [os.path.relpath(d, source) for d, _, files in os.walk(source) if any(f.endswith(".py") for f in files)]
    assert {".", "leasekeeper", "leasekeeper/dhcp", "leasekeeper/host"} <= set(packages)
    for package in packages:
        cache = tmp_path / _SCRIPTS / package / "__pycache__"
        cache.mkdir(parents=True)
        (cache / "x.cpython-313.pyc").write_text("")
    (tmp_path / _SCRIPTS / "status.py").write_text("")

    _run("+PRE_DEINSTALL.post", tmp_path)

    left = sorted(p.name for p in (tmp_path / _SCRIPTS).rglob("*"))
    assert left == ["dhcp", "host", "leasekeeper", "status.py"]


def test_every_run_file_is_removed_and_nothing_else(tmp_path):
    run = tmp_path / "var" / "run"
    run.mkdir(parents=True)
    for name in ("carpvipdhcp-192_0_2_10.hb",
                 "carpvipdhcp-192_0_2_10.hb.tmp",      # a keeper killed while it wrote its heartbeat
                 "carpvipdhcp-follow-192_0_2_10", "carpvipdhcp-notice.state",
                 "carpvipdhcp-follow_update.lock", "carpvipdhcp-vmac.lock", "carpvipdhcp-vmac.left.vmac_vtnet0",
                 "another.hb", "carpvipdhcp-192_0_2_10.hb.saved"):     # not ours, and a copy made by hand
        (run / name).write_text("")

    _run("+POST_DEINSTALL.post", tmp_path)

    assert sorted(p.name for p in run.iterdir()) == ["another.hb", "carpvipdhcp-192_0_2_10.hb.saved"]
