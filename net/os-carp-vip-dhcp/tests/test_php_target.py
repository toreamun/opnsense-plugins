"""CI checks the PHP code on exactly the versions `.php-versions` names, one job per
version. The file is where the versions are kept: today 8.3 (OPNsense 26.1) and 8.5
(OPNsense 26.7), the oldest and the newest PHP the plugin meets. Which versions those
are is kept by hand from the release notes; this test keeps CI to the file.

CI installs only pytest, so the workflow is read as text, strictly: one matrix axis,
no include/exclude, one setup-php step taking the matrix version.
"""
# pylint: disable=missing-function-docstring
import os
import re


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_WORKFLOW = os.path.join(_ROOT, ".github", "workflows", "lint.yml")


def _targets():
    with open(os.path.join(_ROOT, ".php-versions"), encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def _php_job():
    """The php job's lines, full-line comments dropped."""
    with open(_WORKFLOW, encoding="utf-8") as f:
        lines = [line for line in f.read().splitlines() if not line.lstrip().startswith("#")]
    start = lines.index("  php:")
    end = next((i for i in range(start + 1, len(lines)) if re.fullmatch(r"  [\w-]+:\s*", lines[i])), len(lines))
    return lines[start + 1:end]


def _matrix(job):
    """The lines under `matrix:`, up to the next key at the matrix's own depth or less."""
    start = next(i for i, line in enumerate(job) if line.strip() == "matrix:")
    depth = len(job[start]) - len(job[start].lstrip())
    rest = job[start + 1:]
    end = next((i for i, line in enumerate(rest)
                if line.strip() and len(line) - len(line.lstrip()) <= depth), len(rest))
    return [line.strip() for line in rest[:end] if line.strip()]


def test_each_target_is_one_minor_version_listed_once():
    targets = _targets()
    assert targets and all(re.fullmatch(r"8\.\d+", v) for v in targets)
    assert len(set(targets)) == len(targets)


def test_the_php_job_runs_once_per_target_and_nothing_else():
    matrix = _matrix(_php_job())
    assert len(matrix) == 1, f"one matrix axis, no include/exclude: {matrix}"
    m = re.fullmatch(r"php: \[(.*)\]", matrix[0])
    assert m, f"the matrix axis is not php: [...]: {matrix[0]}"
    assert [v.strip().strip("'\"") for v in m.group(1).split(",")] == _targets()


def test_every_version_runs_even_when_another_fails():
    assert "fail-fast: false" in [line.strip() for line in _php_job()]


def test_one_setup_php_step_installs_the_matrix_version():
    job = "\n".join(_php_job())
    assert len(re.findall(r"uses:\s*shivammathur/setup-php@", job)) == 1

    # A value is an expression (its braces are part of it) or plain text up to , } or the line end.
    versions = re.findall(r"php-version\s*:\s*(\$\{\{[^}]*\}\}|[^,}\n]+?)\s*(?:[,}]|$)", job, re.MULTILINE)
    assert versions == ["${{ matrix.php }}"], f"setup-php must take the matrix version, not {versions}"
