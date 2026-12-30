"""What the package scripts start, stop and remove, run under sh on a copy of the file tree.
Removing the source-MAC rewrite is in test_vmac_shell.py."""
# pylint: disable=missing-function-docstring
import os
import re
import shutil
import subprocess

import pytest


_PLUGIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_SCRIPTS = "usr/local/opnsense/scripts/OPNsense/CarpVipDhcp"

pytestmark = pytest.mark.skipif(not shutil.which("sh") and os.environ.get("CI") != "true", reason="needs a POSIX sh")


def _run(script, root, prelude=""):
    """The package script, run in root with every absolute path of the firewall made relative.
    `prelude`: shell functions that stand in for commands."""
    with open(os.path.join(_PLUGIN, script), encoding="utf-8") as f:
        text = f.read()
    text = re.sub(r"(?<![\w.])/(?=(?:usr|var|sbin)/)", "./", text)
    subprocess.run(["sh", "-c", prelude + text], cwd=root, check=True, timeout=30)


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


def test_an_install_removes_the_files_that_only_earlier_versions_had(tmp_path):
    # pkg add -f leaves them on the disk, owned by no package. pkg on OPNsense 26.1 crashes when
    # an older version, which has them, is put back over such a file.
    source = os.path.join(_PLUGIN, "src", "opnsense", "scripts", "OPNsense", "CarpVipDhcp")
    shutil.copytree(source, tmp_path / _SCRIPTS, ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "usr/local/etc").mkdir(parents=True)
    package = tmp_path / _SCRIPTS / "leasekeeper"
    before = sorted(package.rglob("*"))
    moved = [f.name for side in ("dhcp", "host") for f in (package / side).glob("*.py")
             if f.name not in ("__init__.py", "identity.py", "nexthop.py", "exchange.py")]    # these are new
    for name in (*moved, "ifprobe.py", "capture_scapy.py"):
        (package / name).write_text("")
    version_script = tmp_path / _SCRIPTS / "plugin_version.sh"
    version_script.write_text("")

    _run("+POST_INSTALL.post", tmp_path)

    assert sorted(package.rglob("*")) == before
    assert not version_script.exists()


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


def _fake_command(root, path, exit_status=0):
    """A command at `path` that adds its name and arguments to root/calls."""
    command = root / path
    command.parent.mkdir(parents=True, exist_ok=True)
    command.write_text(f'#!/bin/sh\necho "{command.name} $*" >> "{root}/calls"\nexit {exit_status}\n')
    command.chmod(0o755)


def _calls(root):
    calls = root / "calls"
    return calls.read_text().splitlines() if calls.exists() else []


@pytest.mark.parametrize("render_status, restarts", [(0, ["carpvipdhcp restart"]), (1, [])])
def test_an_install_restarts_the_keepers_only_when_keeper_conf_was_rendered(tmp_path, render_status, restarts):
    # This version may not read the file the previous one wrote: a restart would then stop
    # every keeper and start none.
    _fake_command(tmp_path, "usr/local/etc/rc.d/carpvipdhcp")
    _fake_command(tmp_path, "usr/local/sbin/configctl", render_status)

    _run("+POST_INSTALL.post", tmp_path)

    assert _calls(tmp_path) == ["configctl template reload OPNsense/CarpVipDhcp", *restarts]


@pytest.mark.parametrize("has_old_hook, demotion, restart_status, asks", [
    (True, 1048576, 0, True),
    (True, 1048576 + 240, 0, True),  # and something else demotes it too
    (False, 1048576, 0, True),       # pkg upgrade has removed the hook already
    (True, 1048576, 1, False),       # no keeper runs: the node must not take the role from its peer
    (True, 240, 0, False),           # not by a status hook: OPNsense's other hooks are not run for nothing
    (True, 0, 0, False),
    (True, -240, 0, False),          # OPNsense would take it for a demotion, and take off a million more
])
def test_an_upgrade_removes_the_old_carp_hook_and_the_demotion_it_left(
        tmp_path, has_old_hook, demotion, restart_status, asks):
    # The hook ran at boot before the keeper had started, and demoted the node. Nobody asked again.
    _fake_command(tmp_path, "usr/local/etc/rc.d/carpvipdhcp", restart_status)
    _fake_command(tmp_path, "usr/local/sbin/configctl")
    hooks = tmp_path / "usr/local/etc/rc.carp_service_status.d"
    hooks.mkdir()
    (hooks / "another").write_text("")

    if has_old_hook:
        (hooks / "carpvipdhcp").write_text("")

    _run("+POST_INSTALL.post", tmp_path, prelude=f"sysctl() {{ echo {demotion}; }}\n")

    assert [f.name for f in hooks.iterdir()] == ["another"]

    # Last, when the keeper runs again: the node may become master at once.
    assert _calls(tmp_path)[1:] == ["carpvipdhcp restart", *["configctl interface update carp service_status"] * asks]


def test_an_install_closes_the_directory_of_keeper_conf_to_other_users(tmp_path):
    # keeper.conf can hold what a provider uses as a login, and gets its mode from the directory.
    _run("+POST_INSTALL.post", tmp_path, prelude='install() { echo "install $*" >> calls; }\n')
    assert _calls(tmp_path) == ["install -d -o root -g wheel -m 0750 ./usr/local/etc/carpvipdhcp"]


def test_an_uninstall_stops_the_keepers(tmp_path):
    _fake_command(tmp_path, "usr/local/etc/rc.d/carpvipdhcp")
    _run("+PRE_DEINSTALL.post", tmp_path)
    assert _calls(tmp_path) == ["carpvipdhcp stop"]
