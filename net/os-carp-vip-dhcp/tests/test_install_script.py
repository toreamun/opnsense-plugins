"""install.sh, the one-line installer at the repository root, run for real under sh with
stand-ins for the commands of the firewall: on an OPNsense whose Python is too old for the
latest release it stops before it fetches or changes anything, and it removes the plugin's files
that no package owns."""
# pylint: disable=missing-function-docstring
import os
import re
import shlex
import shutil
import signal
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


def _stand_in(folder, name, body):
    path = folder / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def _run_installer(commands, *args):
    """install.sh, with the stand-ins in the folder `commands` first in PATH."""
    with open(os.path.join(_ROOT, "install.sh"), encoding="utf-8") as f:
        script = f.read()
    assert _PYTHON in script
    script = script.replace(_PYTHON, shlex.quote(str(commands / "python3")))
    return subprocess.run(["sh", "-s", "--", *args], input=script, capture_output=True, text=True,
                          check=False, timeout=30, env={"PATH": f"{commands}:/usr/bin:/bin"})


def _install(tmp_path, python, *args):
    """(result, whether it fetched) of install.sh on a firewall with that Python."""
    fetched = tmp_path / "fetched"
    stand_ins = {
        "id": "echo 0",
        "fetch": f'echo "$@" >> {shlex.quote(str(fetched))}; case "$*" in *SHA256SUMS*) exit 1 ;; *) : > "$2" ;; esac',
        # The script's own expression, on an interpreter that says it is `python`.
        "python3": f"""exec {shlex.quote(sys.executable)} -c 'import sys
sys.version_info = {python!r}
exec(sys.argv[1])' "$2" """,
    }
    for name, body in stand_ins.items():
        _stand_in(tmp_path, name, body)
    return _run_installer(tmp_path, *args), fetched.exists()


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


@pytest.mark.parametrize("tag", ["v1.21.0/../../x", "v1 2", "v1;id", "v1?x"])
def test_a_tag_that_is_not_one_stops_before_anything_is_fetched(tmp_path, tag):
    res, fetched = _install(tmp_path, _target(), "os-carp-vip-dhcp", tag)
    assert res.returncode == 1
    assert "invalid release tag" in res.stderr
    assert not fetched


@pytest.mark.parametrize("args, where", [
    ((), "releases/latest/download/"),
    (("os-carp-vip-dhcp", "v1.19.3"), "releases/download/v1.19.3/"),
])
def test_the_release_is_fetched_from_its_own_address(tmp_path, args, where):
    _install(tmp_path, (*_target(), 0), *args)
    assert f"/{where}SHA256SUMS" in (tmp_path / "fetched").read_text(encoding="utf-8")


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


# ---- the files that no package owns ----
# pkg add -f leaves the files a new version no longer has, and pkg 2.3.1 (OPNsense 26.1) crashes on such
# a file when a version that has it is installed. pkg is a stand-in here, with its database in a folder.

_PACKAGE = "os-carp-vip-dhcp-2.0.pkg"

# db/installed: the plugin's files, db/other: another package's, db/new: the ones in the package.
# As pkg 2.3.1, it dies on a file of the package that is on the disk and has no owner. A locked
# database (db/locked) answers nothing, and the lock can come after some answers (db/lock-after).
# A damaged one (db/damaged) fails too, but `pkg which` says that it does not know the file.
_PKG = """
db={db}
if [ "$1 $2" = "query -F" ]; then
    cat "$db/new"
    [ ! -e "$db/unreadable" ]; exit
fi
if [ -e "$db/lock-after" ]; then
    left=$(cat "$db/lock-after"); echo $((left - 1)) > "$db/lock-after"
    [ "$left" -gt 0 ] || touch "$db/locked"
fi
[ ! -e "$db/locked" ] || exit 1
if [ -e "$db/damaged" ]; then
    [ "$1" != which ] || echo "$2 was not found in the database"
    exit 1
fi
case "$1" in
    query)
        [ -e "$db/installed" ] || exit 1
        if [ "$2" = %v ]; then echo 1.0; else cat "$db/installed"; fi ;;
    which)
        if cat "$db/installed" "$db/other" 2>/dev/null | grep -qxF "$2"; then echo "$2 was installed"; exit; fi
        echo "$2 was not found in the database"; exit 1 ;;
    add)
        while read -r f; do
            if [ -e "$f" ] && ! cat "$db/installed" "$db/other" 2>/dev/null | grep -qxF "$f"; then
                echo "Segmentation fault" >&2; exit 139
            fi
        done < "$db/new"
        while read -r f; do echo new > "$f" || exit 1; done < "$db/new"
        cp "$db/new" "$db/installed"
        [ ! -e "$db/damaged-by-add" ] || touch "$db/damaged"
        [ ! -e "$db/signal" ] || kill -s "$(cat "$db/signal")" $PPID ;;
esac
"""


class _Firewall:
    """A folder with the files on the disk, and the package database."""

    def __init__(self, root):
        self.bin, self.db, self.disk = root / "bin", root / "db", root / "disk"
        for folder in (self.bin, self.db, self.disk):
            folder.mkdir()
        self.command("id", "echo 0")
        self.command("python3", f'exec {shlex.quote(sys.executable)} "$@"')
        self.command("fetch", f'case "$2" in *SHA256SUMS) echo "abc  ./{_PACKAGE}" > "$2" ;; *) echo x > "$2" ;; esac')
        self.command("openssl", "exit 0")
        self.command("sha256", "echo abc")
        self.command("pkg", _PKG.format(db=shlex.quote(str(self.db))))

    def command(self, name, body):
        _stand_in(self.bin, name, body)

    def lists(self, name, *files):
        (self.db / name).write_text("".join(f"{self.disk / f}\n" for f in files), encoding="utf-8")

    def has(self, *files):
        for name in files:
            (self.disk / name).write_text("old", encoding="utf-8")

    def files(self):
        return {p.name: p.read_text(encoding="utf-8").strip() for p in self.disk.iterdir() if p.is_file()}

    def install(self):
        return _run_installer(self.bin)


@pytest.fixture(name="firewall")
def _firewall(tmp_path):
    return _Firewall(tmp_path)


def test_a_file_of_the_package_without_an_owner_goes_before_the_installation(firewall):
    # Back to a version that has a file the installed one does not: it was left on the disk.
    firewall.has("a.py", "back.py")
    firewall.lists("installed", "a.py")
    firewall.lists("new", "a.py", "back.py")

    res = firewall.install()

    assert res.returncode == 0, res.stderr
    assert firewall.files() == {"a.py": "new", "back.py": "new"}


def test_a_file_the_new_version_no_longer_has_goes_after_the_installation(firewall):
    firewall.has("a.py", "gone with space.py")
    firewall.lists("installed", "a.py", "gone with space.py")
    firewall.lists("new", "a.py")

    res = firewall.install()

    assert res.returncode == 0, res.stderr
    assert "removing " + str(firewall.disk / "gone with space.py") in res.stdout
    assert firewall.files() == {"a.py": "new"}


def test_the_files_of_a_plugin_that_pkg_does_not_know_are_replaced(firewall):
    # A crash of pkg can leave the files without the package.
    firewall.has("a.py")
    firewall.lists("new", "a.py")

    assert firewall.install().returncode == 0
    assert firewall.files() == {"a.py": "new"}


def test_nothing_else_is_touched(firewall):
    firewall.has("a.py", "gone.py", "shared.py", "mine.txt")
    firewall.lists("installed", "a.py", "gone.py", "shared.py")
    firewall.lists("other", "shared.py")    # another package has it now
    firewall.lists("new", "a.py")

    assert firewall.install().returncode == 0
    assert firewall.files() == {"a.py": "new", "shared.py": "old", "mine.txt": "old"}


def test_what_a_crash_of_pkg_left_beside_the_files_goes(firewall):
    # OPNsense runs every file in the CARP hook's folder, hidden ones too.
    firewall.has("a.py", ".pkgtemp.a.py.x7Yz", ".pkgtemp.theirs.py.x7Yz", ".pkgtemp.a.py.owned")
    firewall.lists("installed", "a.py")
    firewall.lists("other", ".pkgtemp.a.py.owned")
    firewall.lists("new", "a.py")

    assert "Done" in firewall.install().stdout
    assert firewall.files() == {"a.py": "new", ".pkgtemp.theirs.py.x7Yz": "old", ".pkgtemp.a.py.owned": "old"}


@pytest.mark.parametrize("listed", [[], ["b.py"]], ids=["nothing", "a part of it"])
def test_no_old_file_is_removed_without_the_whole_list_of_the_new_ones(firewall, listed):
    firewall.has("a.py")
    firewall.lists("installed", "a.py")
    firewall.lists("new", *listed)
    (firewall.db / "unreadable").write_text("")
    (firewall.db / "damaged-by-add").write_text("")

    firewall.install()

    assert firewall.files()["a.py"] == "old"


def test_a_package_that_does_not_give_its_list_is_still_installed(firewall):
    firewall.has("a.py")
    firewall.lists("installed", "a.py")
    firewall.lists("new", "a.py")
    (firewall.db / "unreadable").write_text("")

    assert firewall.install().returncode == 0
    assert firewall.files() == {"a.py": "new"}


def test_the_files_are_put_back_when_the_database_is_damaged(firewall):
    firewall.has("a.py", "b with space.py")
    firewall.lists("installed", "a.py", "b with space.py")
    firewall.lists("new", "a.py", "b with space.py")
    (firewall.db / "damaged").write_text("")

    assert firewall.install().returncode != 0
    assert firewall.files() == {"a.py": "old", "b with space.py": "old"}


def test_the_files_are_put_back_when_the_installation_fails(firewall):
    # pkg does not know the plugin, but its files are there and may be in use.
    firewall.has("a.py", "b.py")
    firewall.lists("new", "no-such-folder/x.py", "a.py", "b.py")

    res = firewall.install()

    assert res.returncode != 0
    assert "Done" not in res.stdout
    assert firewall.files() == {"a.py": "old", "b.py": "old"}


def test_a_database_damaged_by_the_installation_costs_no_new_file(firewall):
    firewall.has("a.py", "b.py", "gone.py")
    firewall.lists("installed", "a.py", "b.py", "gone.py")
    firewall.lists("new", "a.py", "b.py")
    (firewall.db / "damaged-by-add").write_text("")

    firewall.install()

    assert firewall.files() == {"a.py": "new", "b.py": "new"}


@pytest.fixture(name="_interruptible")
def _interruptible_fixture():
    # A test run in the background has SIGINT ignored, and a shell cannot trap a signal it was born to ignore.
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)


@pytest.mark.parametrize("name", ["HUP", "INT", "TERM"])
def test_the_files_are_put_back_when_the_installer_is_stopped_before_the_installation(firewall, _interruptible, name):
    # HUP is what a lost ssh connection gives.
    firewall.has("a.py", "b.py")
    firewall.lists("new", "a.py", "b.py")
    firewall.command("rm", f'/bin/rm "$@"; case "$*" in *a.py) kill -s {name} $PPID ;; esac')

    res = firewall.install()

    assert res.returncode != 0
    assert "Done" not in res.stdout
    assert firewall.files() == {"a.py": "old", "b.py": "old"}


def test_the_new_files_stay_when_the_installer_is_stopped_during_the_installation(firewall):
    firewall.has("a.py")
    firewall.lists("new", "a.py")
    (firewall.db / "signal").write_text("TERM")

    assert firewall.install().returncode != 0
    assert firewall.files() == {"a.py": "new"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root may remove it")
def test_a_leftover_that_cannot_be_removed_does_not_stop_the_installer(firewall):
    fast = firewall.disk / "fast"
    fast.mkdir()
    firewall.has("a.py", "fast/gone.py")
    firewall.lists("installed", "a.py", "fast/gone.py")
    firewall.lists("new", "a.py")
    fast.chmod(0o555)

    res = firewall.install()
    fast.chmod(0o755)

    assert res.returncode == 0
    assert "Done" in res.stdout


@pytest.mark.parametrize("answers", range(6))
def test_nothing_the_plugin_uses_is_removed_when_the_database_is_locked(firewall, answers):
    # Without an answer from the database, the plugin looks absent and every file without an owner.
    firewall.has("a.py", "b.py", "gone.py")
    firewall.lists("installed", "a.py", "b.py", "gone.py")
    firewall.lists("new", "a.py", "b.py")
    (firewall.db / "lock-after").write_text(str(answers))

    firewall.install()

    assert {"a.py", "b.py"} <= set(firewall.files())


def test_nothing_the_plugin_uses_is_removed_when_the_installation_fails(firewall):
    firewall.has("a.py", "gone.py", "theirs.py")
    firewall.lists("installed", "a.py", "gone.py")
    firewall.lists("new", "a.py", "no-such-folder/x.py")

    res = firewall.install()

    assert res.returncode != 0
    assert "removing" not in res.stdout
    assert set(firewall.files()) == {"a.py", "gone.py", "theirs.py"}


# ---- build.sh ----

def test_a_build_without_the_plugins_tree_stops_and_installs_nothing(tmp_path):
    # It used to fetch the tree by itself, which installed git on a firewall.
    for tool in ("opnsense-code", "git", "make"):
        _stand_in(tmp_path, tool, f"echo {tool} >> {shlex.quote(str(tmp_path / 'called'))}")
    _stand_in(tmp_path, "id", "echo 0")

    # A copy that looks for the tree in the test's folder: a build machine has a real one.
    with open(os.path.join(_ROOT, "build.sh"), encoding="utf-8") as f:
        script = f.read()
    assert script.count('"/usr/plugins"') == 1
    repo = tmp_path / "repo"
    (repo / "net" / "os-carp-vip-dhcp").mkdir(parents=True)
    (repo / "build.sh").write_text(script.replace('"/usr/plugins"', shlex.quote(str(tmp_path / "tree"))),
                                   encoding="utf-8")

    res = subprocess.run(["sh", str(repo / "build.sh")], env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
                         capture_output=True, text=True, check=False, timeout=30)

    assert res.returncode == 1
    assert "opnsense-code plugins" in res.stderr
    assert not (tmp_path / "called").exists()
