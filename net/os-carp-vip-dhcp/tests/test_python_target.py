"""Python 3.13 is the one target: the Python of the OPNsense releases the plugin
supports (26.1.3 and newer). `.python-version` at the repository root names it, and CI installs
the version that file names. This keeps every other place that names a Python
version to the same one, so the checkers, CI and the interpreter cannot drift apart.
"""
# pylint: disable=missing-function-docstring
import configparser
import json
import os
import re
import sys

import pytest


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_PLUGIN = os.path.join(_ROOT, "net", "os-carp-vip-dhcp")
_WORKFLOW = os.path.join(_ROOT, ".github", "workflows", "lint.yml")


def _target():
    with open(os.path.join(_ROOT, ".python-version"), encoding="utf-8") as f:
        return f.read().strip()


def test_the_target_is_one_minor_version():
    assert re.fullmatch(r"3\.\d+", _target())


def test_pyright_checks_against_the_target():
    with open(os.path.join(_PLUGIN, "pyrightconfig.json"), encoding="utf-8") as f:
        assert json.load(f)["pythonVersion"] == _target()


def test_pylint_checks_against_the_target():
    rc = configparser.ConfigParser()
    rc.read(os.path.join(_ROOT, ".pylintrc"), encoding="utf-8")
    assert rc["MAIN"]["py-version"] == _target()


def _jobs():
    """{job name: its lines, comments dropped} of the CI workflow."""
    with open(_WORKFLOW, encoding="utf-8") as f:
        lines = [line for line in f.read().splitlines() if not line.lstrip().startswith("#")]
    jobs, name = {}, None
    for line in lines[lines.index("jobs:") + 1:]:
        if m := re.fullmatch(r"  ([\w-]+):\s*", line):
            name = m.group(1)
            jobs[name] = []
        elif name:
            jobs[name].append(line)
    return jobs


def test_every_ci_job_that_runs_python_installs_the_version_the_file_names():
    python_jobs = {name: "\n".join(lines) for name, lines in _jobs().items()
                   if re.search(r"\b(?:pip|pytest|pylint|pyright|flake8|python)\b", "\n".join(lines))}
    assert {"python", "python-strict", "pytest"} <= set(python_jobs)
    for name, job in python_jobs.items():
        assert "uses: actions/setup-python@" in job, f"{name}: no setup-python, the runner's Python runs it"
        assert "python-version-file: '.python-version'" in job, f"{name}: not the version the file names"
        assert not re.search(r"^\s*python-version:", job, re.MULTILINE), f"{name}: a version written into the job"


def test_ci_runs_the_suite_on_the_target():
    if not os.environ.get("CI"):
        pytest.skip("checked where CI installs the target; a dev box may run another Python")
    assert f"{sys.version_info.major}.{sys.version_info.minor}" == _target()
