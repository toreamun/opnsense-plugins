"""Ruff runs beside flake8, not instead of it: ruff's stable rules lack most of
flake8's spacing checks, its blank-line counts and its continuation-line indentation. These
tests keep the two in place and ruff in step: its target is the Python that
`.python-version` names, and CI and pre-commit run the same pinned version.
"""
# pylint: disable=missing-function-docstring
import os
import re
import tomllib


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _uncommented(text):
    """The text without comments: whole-line ones, and a ` #` comment after code."""
    lines = (line.split(" #", 1)[0].rstrip() for line in text.splitlines())
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def _ci_pin():
    workflow = _uncommented(_read(".github", "workflows", "lint.yml"))
    pins = re.findall(r"^\s*- run: pip install\b.*\bruff==(\d+\.\d+\.\d+)\b", workflow, re.MULTILINE)
    assert len(pins) == 1, f"CI must pip install one pinned ruff, found {pins}"
    return pins[0]


def test_ruff_checks_against_the_target():
    target = _read(".python-version").strip()
    config = tomllib.loads(_read("ruff.toml"))
    assert config["target-version"] == "py" + target.replace(".", "")


def test_ci_runs_both_ruff_and_flake8():
    workflow = _uncommented(_read(".github", "workflows", "lint.yml"))
    assert re.search(r"^\s*- run: ruff check \.\s*$", workflow, re.MULTILINE)
    assert re.search(r"^\s*- run: flake8 \.\s*$", workflow, re.MULTILINE)


def test_pre_commit_runs_the_ruff_ci_runs():
    config = _uncommented(_read(".pre-commit-config.yaml"))
    m = re.search(r"repo: https://github\.com/astral-sh/ruff-pre-commit\s*\n\s*rev: v(\S+)\s*\n\s*hooks:\s*\n"
                  r"\s*- id: ruff-check\b", config)
    assert m, "pre-commit must run ruff-check from astral-sh/ruff-pre-commit"
    assert m.group(1) == _ci_pin()
    assert re.search(r"repo: https://github\.com/pycqa/flake8\s*\n\s*rev: \S+\s*\n\s*hooks:\s*\n"
                     r"\s*- id: flake8$", config, re.MULTILINE), "pre-commit must still run flake8"
