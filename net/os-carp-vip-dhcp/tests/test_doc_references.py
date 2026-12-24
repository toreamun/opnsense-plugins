"""The two review matrices name code by function, field and quoted comment. A rename that
forgets them leaves a reviewer without the code a row rests on."""
# pylint: disable=missing-function-docstring
import ast
import pathlib
import re

import pytest


PLUGIN = pathlib.Path(__file__).resolve().parent.parent
SRC = PLUGIN / "src"
RFC_MATRIX = (PLUGIN / "docs" / "rfc-matrix.md").read_text(encoding="utf-8")
DUTY_MATRIX = (PLUGIN.parent.parent / "REVIEW-MATRIX.md").read_text(encoding="utf-8")

# `file:name`. The .c files are dhclient's, cited by line at a fixed tag.
_REFERENCE = re.compile(r"`([A-Za-z_]+\.(?:py|php|xml)|keeper\.conf):([\w-]+)`")
_QUOTE = re.compile(r'`([a-z_]+\.py):\w+`: "([^"]*)"')


_METHOD = re.compile(r"`([A-Z][A-Za-z]+)\.(\w+)(?:\([^`]*\))?`")
_FILE_SUFFIXES = {"php", "md"}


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
