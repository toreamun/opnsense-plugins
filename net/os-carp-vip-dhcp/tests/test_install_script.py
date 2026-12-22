"""install.sh, the one-line installer at the repository root, run for real under sh with
stand-ins for the commands of the firewall: on an OPNsense whose Python is too old for the
latest release it stops before it fetches or changes anything."""
# pylint: disable=missing-function-docstring
import os
import re
import shlex
import shutil
import subprocess
import sys

import pytest


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

_PYTHON = "/usr/local/bin/python3"   # the keepers' interpreter, by path: PATH may name another

# The script and its commands run for real: a busy machine may take seconds.
pytestmark = [pytest.mark.skipif(not shutil.which("sh") and os.environ.get("CI") != "true", reason="needs a POSIX sh"),
              pytest.mark.real_time]


def _target():
    with open(os.path.join(_ROOT, ".python-version"), encoding="utf-8") as f:
        major, minor = f.read().strip().split(".")
    return int(major), int(minor)


def _install(tmp_path, python, *args):
    """(result, whether it fetched) of install.sh on a firewall with that Python."""
    fetched = tmp_path / "fetched"
    stand_ins = {
        "id": "echo 0",
        "fetch": f"touch {shlex.quote(str(fetched))}; exit 1",
        # The script's own expression, on an interpreter that says it is `python`.
        "python3": f"""exec {shlex.quote(sys.executable)} -c 'import sys
sys.version_info = {python!r}
exec(sys.argv[1])' "$2" """,
    }
    for name, body in stand_ins.items():
        command = tmp_path / name
        command.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        command.chmod(0o755)
    with open(os.path.join(_ROOT, "install.sh"), encoding="utf-8") as f:
        script = f.read()
    assert _PYTHON in script
    script = script.replace(_PYTHON, shlex.quote(str(tmp_path / "python3")))
    res = subprocess.run(["sh", "-s", "--", *args], input=script, capture_output=True, text=True,
                         check=False, timeout=30, env={"PATH": f"{tmp_path}:/usr/bin:/bin"})
    return res, fetched.exists()


def test_a_python_older_than_the_target_stops_before_anything_is_fetched(tmp_path):
    major, minor = _target()

    res, fetched = _install(tmp_path, (major, minor - 1, 9))

    assert res.returncode == 1
    assert "requires OPNsense 26.1.3 or newer" in res.stderr
    assert not fetched


@pytest.mark.parametrize("newer", [0, 1])
def test_the_target_and_newer_go_on_to_fetch(tmp_path, newer):
    major, minor = _target()

    res, fetched = _install(tmp_path, (major, minor + newer, 0))

    assert "requires OPNsense" not in res.stderr
    assert fetched


def test_an_older_release_can_be_pinned_on_an_older_python(tmp_path):
    major, minor = _target()

    res, fetched = _install(tmp_path, (major, minor - 1, 9), "os-carp-vip-dhcp", "v1.19.3")

    assert "requires OPNsense" not in res.stderr
    assert fetched


def test_the_package_is_marked_for_any_freebsd_version():
    # OPNsense 26.1 is FreeBSD 14 and 26.7 is FreeBSD 15. Without this line the package carries
    # the version of the machine that built it, and `pkg add` refuses it on the other one.
    with open(os.path.join(_ROOT, "net", "os-carp-vip-dhcp", "Makefile"), encoding="utf-8") as f:
        assert re.search(r"^PLUGIN_NO_ABI=\s*yes$", f.read(), re.MULTILINE)


def test_nothing_in_the_package_is_compiled():
    source = os.path.join(_ROOT, "net", "os-carp-vip-dhcp", "src")
    files = [os.path.join(folder, name) for folder, _, names in os.walk(source) for name in names
             if not name.endswith(".pyc")]
    assert files
    for path in files:
        with open(path, "rb") as f:
            assert not f.read(4).startswith(b"\x7fELF"), path
