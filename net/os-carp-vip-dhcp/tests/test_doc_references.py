"""The two review matrices and the findings name code by function, field and quoted comment. A
rename that forgets them leaves a reviewer without the code a row or a finding rests on."""
# pylint: disable=missing-function-docstring
import ast
import functools
import pathlib
import re

import pytest


PLUGIN = pathlib.Path(__file__).resolve().parent.parent
SRC = PLUGIN / "src"
RFC_MATRIX = (PLUGIN / "docs" / "rfc-matrix.md").read_text(encoding="utf-8")
FINDINGS = (PLUGIN / "docs" / "findings.md").read_text(encoding="utf-8")
DUTY_MATRIX = (PLUGIN.parent.parent / "REVIEW-MATRIX.md").read_text(encoding="utf-8")
README = PLUGIN.parent.parent / "README.md"
STATUS_PAGE = SRC / "opnsense/mvc/app/views/OPNsense/CarpVipDhcp/status.volt"

# `file:name`. The .c files are dhclient's, cited by line at a fixed tag.
_REFERENCE = re.compile(r"`([A-Za-z_]+\.(?:py|php|xml)|keeper\.conf):([\w-]+)`")
_QUOTE = re.compile(r'`([a-z_]+\.py):\w+`: "([^"]*)"')


_METHOD = re.compile(r"`([A-Z][A-Za-z]+)\.(\w+)(?:\([^`]*\))?`")
_FILE_SUFFIXES = {"php", "md"}


@functools.cache
def _class_members():
    """{class: its methods, fields and what it assigns on self} for every class in the source."""
    members = {}
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ClassDef):
                members[node.name] = {n.name for n in ast.walk(node) if isinstance(n, ast.FunctionDef)} | {
                    n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)
                    and isinstance(n.value, ast.Name) and n.value.id == "self"} | {
                    n.id for stmt in node.body if isinstance(stmt, (ast.Assign, ast.AnnAssign))
                    for n in ast.walk(stmt) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    return members


def _source(name):
    paths = [p for p in SRC.rglob(name) if p.is_file() and "widgets" not in p.parts]
    assert len(paths) == 1, f"{name}: {paths}"
    return paths[0].read_text(encoding="utf-8")


def _python_names(source):
    tree = ast.parse(source)
    names = {node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    names |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    return names | {"docstring"}


def _as_prose(source):
    return re.sub(r"\s+", " ", re.sub(r"\n\s*#\s?", " ", source))


@pytest.mark.parametrize("name", sorted({m[0] for m in _REFERENCE.findall(RFC_MATRIX)}))
def test_the_rfc_matrix_names_code_that_exists(name):
    source = _source(name)
    known = _python_names(source) if name.endswith(".py") else set(re.findall(r"\w+", source))
    wanted = {symbol for file, symbol in _REFERENCE.findall(RFC_MATRIX) if file == name}
    assert not wanted - known


def test_the_rfc_matrix_quotes_comments_that_exist():
    quotes = _QUOTE.findall(RFC_MATRIX)
    assert len(quotes) > 20
    missing = [(name, part) for name, quote in quotes for part in quote.split(" ... ")
               if part.strip(". ") not in _as_prose(_source(name))]
    assert not missing


def test_the_duty_matrix_names_code_that_exists():
    rows = "\n".join(line for line in DUTY_MATRIX.splitlines() if line.startswith("|"))
    names = {part for m in re.findall(r"`([A-Za-z_][\w.]*)(?:\([^`]*\))?`", rows)
             if not m.endswith((".py", ".md", ".conf")) for part in m.split(".")}
    code = "\n".join(p.read_text(encoding="utf-8") for p in (*SRC.rglob("*.py"), *SRC.rglob("*carpvipdhcp")))
    assert "_wait_and_serve" in names
    assert not {name for name in names if not re.search(rf"\b{name}\b", code)}


@pytest.mark.parametrize("matrix", [RFC_MATRIX, DUTY_MATRIX], ids=["rfc", "duty"])
def test_a_matrix_names_methods_of_the_right_class(matrix):
    members = _class_members()
    named = {(owner, name) for owner, name in _METHOD.findall(matrix) if name not in _FILE_SUFFIXES}
    assert named
    assert not {(owner, name) for owner, name in named if name not in members.get(owner, ())}


_FINDING = re.compile(r"^### ([^\n]+)\n(.*?)(?=^##|^---$|\Z)", re.MULTILINE | re.DOTALL)
_OVERVIEW_ROW = re.compile(r"^\| \[(.+?)\]\(#([\w-]+)\) \| .+? \| (.+?) \|$", re.MULTILINE)
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_MAC = re.compile(r"\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b|\b[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}\b", re.IGNORECASE)
_IPV6 = re.compile(r"\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){3,7}\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*::", re.IGNORECASE)
_STATUSES = {"open", "settled", "experimental", "not tested"}

# The start-up lease every such cable modem hands out, and the two half routes.
_PUBLIC_KNOWLEDGE = {"192.168.100.1", "192.168.100.10", "0.0.0.0", "128.0.0.0"}


def _findings():
    """{title: text} for every finding, which are the headings below the overview."""
    found = _FINDING.findall(FINDINGS.split("\n---\n", 1)[1])
    assert len(dict(found)) == len(found), "two findings with the same title"
    return dict(found)


def _anchor(title):
    return re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")


def test_the_overview_lists_every_finding_in_order():
    rows = _OVERVIEW_ROW.findall(FINDINGS)
    assert [title for title, _, _ in rows] == list(_findings())
    assert not [title for title, anchor, _ in rows if anchor != _anchor(title)]


def test_every_link_inside_the_findings_leads_somewhere():
    anchors = {_anchor(title) for title in re.findall(r"^#+ (.+)$", FINDINGS, re.MULTILINE)}
    assert not set(re.findall(r"\]\(#([\w-]+)\)", FINDINGS)) - anchors


@pytest.mark.parametrize("title", _findings())
def test_a_finding_has_its_fields(title):
    fields = re.findall(r"^- \*\*(\w+)\*\*", _findings()[title], re.MULTILINE)
    allowed = ["Seen", "Shows", "Did", "Where", "Certainty", "Open"]
    assert fields == [field for field in allowed if field in fields]
    assert not {"Seen", "Shows", "Did", "Certainty"} - set(fields)
    assert not re.findall(r"^- \*\*\w+\*\*:?\s*(?=- \*\*|\Z)", _findings()[title], re.MULTILINE), "an empty field"


def test_an_open_finding_says_what_is_open():
    status = {title: state for title, _, state in _OVERVIEW_ROW.findall(FINDINGS)}
    assert not set(status.values()) - _STATUSES
    assert not [title for title, text in _findings().items() if status[title] == "open" and "- **Open**:" not in text]


@pytest.mark.parametrize("name", sorted({m[0] for m in _REFERENCE.findall(FINDINGS)}))
def test_the_findings_name_code_that_exists(name):
    source = _source(name)
    known = _python_names(source) if name.endswith(".py") else set(re.findall(r"\w+", source))
    wanted = {symbol for file, symbol in _REFERENCE.findall(FINDINGS) if file == name}
    assert not wanted - known


def test_the_findings_name_files_and_tests_that_exist():
    files = {path.name for root in (PLUGIN, PLUGIN.parent.parent) for path in
             (root.rglob("*") if root == PLUGIN else root.glob("*")) if path.is_file()}
    named = set(re.findall(r"`([\w.-]+\.(?:py|php|inc|sh|conf))[`:]", FINDINGS))
    assert named
    missing = named - files
    assert not missing
    assert not [path for path in re.findall(r"`(src/[\w./-]+)`", FINDINGS) if not (PLUGIN / path).is_file()]
    for name, test in re.findall(r"`(test_\w+\.py)::(\w+)`", FINDINGS):
        assert f"def {test}(" in (PLUGIN / "tests" / name).read_text(encoding="utf-8")


def test_the_findings_name_matrix_rows_that_exist():
    rows = set(re.findall(r"^\| ([A-Z]+-\d+) \|", RFC_MATRIX, re.MULTILINE))
    lines = re.findall(r"\brows?\s+((?:[A-Z]+-\d+(?:,| to| and)?\s+)*[A-Z]+-\d+)", FINDINGS)
    named = {row for line in lines for row in re.findall(r"[A-Z]+-\d+", line)}
    assert named
    assert not named - rows


def test_the_findings_hold_no_address_of_a_user():
    assert not set(_IPV4.findall(FINDINGS)) - _PUBLIC_KNOWLEDGE
    assert not _MAC.findall(FINDINGS)
    assert not _IPV6.findall(FINDINGS)


def _anchors(path):
    text = path.read_text(encoding="utf-8")
    headings = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    return {_anchor(heading) for heading in headings} | set(re.findall(r'<a id="([\w-]+)"', text))


def test_the_status_page_links_to_a_part_of_the_readme_that_exists():
    linked = re.findall(r'href="https://github\.com/toreamun/opnsense-plugins#([\w-]+)"',
                        STATUS_PAGE.read_text(encoding="utf-8"))
    assert linked == ["if-it-does-not-work"]
    assert set(linked) <= _anchors(README)


def test_every_link_from_the_readme_into_the_repository_leads_somewhere():
    links = re.findall(r"\]\((?!https?:)([^)#\s]*)(?:#([\w-]+))?\)", README.read_text(encoding="utf-8"))
    assert links
    dead = []
    for name, anchor in links:
        path = README.parent / name if name else README
        if not path.exists() or (anchor and anchor not in _anchors(path)):
            dead.append(f"{name}#{anchor}")

    assert not dead


# ---- links between the documents ----

_DOCUMENTS = (README, *sorted((PLUGIN / "docs").glob("*.md")))
_CODE_BLOCK = re.compile(r"^ *```.*?^ *```", re.MULTILINE | re.DOTALL)


def _anchors_of(document):
    text = _CODE_BLOCK.sub("", document.read_text(encoding="utf-8"))
    headings = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    return {_anchor(re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", heading)) for heading in headings} \
        | set(re.findall(r'<a id="([^"]+)"', text))


@pytest.mark.parametrize("document", _DOCUMENTS, ids=lambda path: path.name)
def test_every_link_to_our_own_documents_leads_somewhere(document):
    dead = []
    for target in re.findall(r"\]\((?!https?:)([^)\s]+)\)", document.read_text(encoding="utf-8")):
        path, _, anchor = target.partition("#")
        linked = (document.parent / path).resolve() if path else document
        if not linked.exists() or (anchor and anchor not in _anchors_of(linked)):
            dead.append(target)
    assert not dead
