"""Layout rules no linter in use checks (ruff, pycodestyle and pylint only count blank
lines around def and class): a comment block that starts a new step under a code
line has a blank line above it, in the plugin's own Python and in these tests."""
# pylint: disable=missing-function-docstring
import io
import tokenize
from pathlib import Path


PLUGIN = Path(__file__).resolve().parent.parent
FILES = sorted([*PLUGIN.joinpath("src").rglob("*.py"), *PLUGIN.joinpath("tests").glob("*.py")])
_SKIP = (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)


def tight_comments(src):
    """1-based numbers of the lines that start a comment block right under a code line.
    Not counted: a comment inside brackets, under a line that opens a block (its last
    token is ':', a trailing comment aside), or under a docstring (a bare string)."""
    lines = src.split("\n")
    depth, starts, last, first = 0, set(), {}, None
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type == tokenize.OP and tok.string in "([{":
            depth += 1
        elif tok.type == tokenize.OP and tok.string in ")]}":
            depth -= 1
        if tok.type == tokenize.COMMENT and depth == 0 and lines[tok.start[0] - 1].lstrip().startswith("#"):
            starts.add(tok.start[0])
        if tok.type == tokenize.NEWLINE:
            first = None
        if tok.type in _SKIP:
            continue
        if first is None:
            first = tok
        last[tok.end[0]] = (tok.type, tok.string, first is tok)

    found = []
    for n in sorted(starts):
        above = lines[n - 2].strip() if n > 1 else ""
        if n - 1 in starts or not above or above.startswith("#"):
            continue
        kind, text, alone = last.get(n - 1, (None, "", False))
        if (kind == tokenize.OP and text == ":") or (kind == tokenize.STRING and alone):
            continue
        found.append(n)
    return found


def test_a_comment_block_under_code_has_a_blank_line_above():
    tight = [f"{path.relative_to(PLUGIN)}:{n}" for path in FILES
             for n in tight_comments(path.read_text(encoding="utf-8"))]
    assert not tight, "comment block right under a code line (add a blank line above):\n" + "\n".join(tight)


def test_the_rule_sees_what_it_should():
    src = (
        "def f(x):\n"
        "    # heads the body: fine\n"
        "    y = x\n"
        "    # a new step, tight: counted\n"
        "    z = (y,\n"
        "         # inside brackets: fine\n"
        "         1)\n"
        "    if z:  # trailing comment\n"
        "        # heads the body after a trailing comment: fine\n"
        "        return z\n"
        "\n"
        "    # after a blank line: fine\n"
        "    s = '# not a comment'\n"
        "    return s\n"
        "\n"
        "\n"
        "def g():\n"
        '    """Doc."""\n'
        "    # under a docstring: fine\n"
        "    return 1\n")
    assert tight_comments(src) == [4]
