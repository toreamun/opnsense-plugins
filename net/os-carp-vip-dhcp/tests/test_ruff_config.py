"""Ruff runs beside flake8, not instead of it: ruff's stable rules lack most of
flake8's spacing checks, its blank-line counts and its continuation-line indentation. These
tests keep the two in place and ruff in step: its target is the Python that
`.python-version` names. CI installs its Python tools from `.github/requirements.txt`, each at
one version, and pre-commit runs the same ruff and flake8.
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


def _pins():
    """The tools CI installs, name to version; every line must name one exact version."""
    lines = _uncommented(_read(".github", "requirements.txt")).split()
    pins: dict[str, str] = {}
    for line in lines:
        name, version = line.split("==")
        pins[name] = version

    assert len(pins) == len(lines), f"a tool is named twice: {lines}"
    assert all(re.fullmatch(r"\d+(\.\d+)+", version) for version in pins.values()), pins
    return pins


def _pre_commit_rev(repo, hook):
    """The tag pre-commit fetches the hook at, as written: ruff's have a leading v, flake8's not."""
    config = _uncommented(_read(".pre-commit-config.yaml"))
    m = re.search(rf"repo: https://github\.com/{repo}\s*\n\s*rev: (\S+)\s*\n\s*hooks:\s*\n"
                  rf"\s*- id: {hook}$", config, re.MULTILINE)
    assert m, f"pre-commit must run {hook} from {repo}"
    return m.group(1)


def test_ci_installs_its_python_tools_at_pinned_versions():
    assert set(_pins()) == {"flake8", "jinja2", "pylint", "pyright", "pytest", "ruff"}
    workflow = _uncommented(_read(".github", "workflows", "lint.yml"))
    jobs = [job for job in re.split(r"^  (?=\w)", workflow, flags=re.MULTILINE) if "setup-python@" in job]
    assert len(jobs) == 4
    for job in jobs:
        assert re.findall(r"\bpip install\b.*", job) == ["pip install -r .github/requirements.txt"], job


def test_ruff_checks_against_the_target():
    target = _read(".python-version").strip()
    config = tomllib.loads(_read("ruff.toml"))
    assert config["target-version"] == "py" + target.replace(".", "")


def test_ci_runs_both_ruff_and_flake8():
    workflow = _uncommented(_read(".github", "workflows", "lint.yml"))
    assert re.search(r"^\s*- run: ruff check \.\s*$", workflow, re.MULTILINE)
    assert re.search(r"^\s*- run: flake8 \.\s*$", workflow, re.MULTILINE)


def test_pre_commit_runs_the_ruff_and_flake8_ci_runs():
    pins = _pins()
    assert _pre_commit_rev("astral-sh/ruff-pre-commit", "ruff-check") == "v" + pins["ruff"]
    assert _pre_commit_rev("pycqa/flake8", "flake8") == pins["flake8"]
