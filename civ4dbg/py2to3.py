"""Faithfulness-preserving Python 2 to Python 3 source translator: ``civ4dbg py2to3``.

Civ4 mods embed Python 2.4. This module turns a tree of such source files into a Python 3
parsable copy whose *runtime behaviour* matches the Python 2 original as closely as can be
established, and says so loudly where it cannot. It is not ``2to3``: ``2to3`` makes idiomatic
Python 3, this keeps Python 2 semantics (classic ``/``, ``round``, list-returning builtins).

Pipeline, all on text offsets so layout and line numbers survive:

1. Pass A (lexical). A small Python 2 lexer finds ``<>``, ``1L``, ``0755`` and backticks.
2. Pass B (statements). The same lexer finds statement starts and rewrites ``print``, ``exec``,
   ``raise E, x`` and ``except E, e``. These cannot be parsed by Python 3 at all.
3. Pass C (semantic). The now Python 3 parsable text is parsed with ``ast`` and rewritten by
   insertions and token replacements at ``ast`` positions: classic division, ``round``, dict view
   and ``map``/``zip``/``filter``/``range`` list results, ``sort(cmp)``, removed builtins and modules.
4. A one-line prelude defining the helpers is attached to an existing line (no line shift in the
   common case; the report says when one line was added).

Anything not translatable with certainty gets a ``warning`` entry (category, line, message);
documented approximations get a ``note``. ``--strict`` fails on warnings. Standard library only.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import io
import json
import os
import pathlib
import re
import sys
import tokenize
from collections.abc import Iterable

from .errors import EXIT_INPUT, EXIT_NOT_FOUND, EXIT_OK

EXIT_UNCERTAIN = 6  # --strict: every file was translated but at least one construct is uncertain
TRANSLATOR_VERSION = 1
REPORT_NAME = "py2to3-report.json"

# --------------------------------------------------------------------------------------------
# Runtime helpers. Their source is exec'd from the one-line prelude of a translated file, so a
# translated file is self-contained. The tests exec these same strings.
# --------------------------------------------------------------------------------------------

HELPER_SOURCES: dict[str, str] = {
    "_py2div": (
        "def _py2div(a, b, _int=int, _isinstance=isinstance):\n"
        "    if _isinstance(a, _int) and _isinstance(b, _int):\n"
        "        return a // b\n"
        "    return a / b\n"
    ),
    "_py2round": (
        "def _py2round(x, n=0, _float=float, _abs=abs, _floor=__import__('math').floor):\n"
        "    x = _float(x)\n"
        "    f = 1.0\n"
        "    i = _abs(n)\n"
        "    while i > 0:\n"
        "        f = f * 10.0\n"
        "        i = i - 1\n"
        "    y = x / f if n < 0 else x * f\n"
        "    if y - y != 0.0:\n"
        "        pass\n"
        "    elif y >= 0.0:\n"
        "        y = _float(_floor(y + 0.5))\n"
        "    else:\n"
        "        y = -_float(_floor(0.5 - y))\n"
        "    return y * f if n < 0 else y / f\n"
    ),
    "_py2raiseargs": (
        "def _py2raiseargs(x, _tuple=tuple, _isinstance=isinstance):\n"
        "    if x is None:\n"
        "        return ()\n"
        "    if _isinstance(x, _tuple):\n"
        "        return x\n"
        "    return (x,)\n"
    ),
    "cmp": "def cmp(a, b):\n    return (a > b) - (a < b)\n",
    "apply": ("def apply(f, args=(), kwargs=None):\n    return f(*args, **(kwargs or {}))\n"),
}

# Names whose definition is one simple statement. Used only when the file uses the name and never binds it.
SIMPLE_SHIMS: dict[str, str] = {
    "basestring": "basestring = str",
    "unicode": "unicode = str",
    "unichr": "unichr = chr",
    "long": "long = int",
    "raw_input": "raw_input = input",
    "file": "file = open",
    "StandardError": "StandardError = Exception",
    "reduce": "from functools import reduce",
    "reload": "from importlib import reload",
    "intern": "from sys import intern",
    "_py2list": "_py2list = list",
    "_py2next": "_py2next = next",
    "_py2cmpkey": "from functools import cmp_to_key as _py2cmpkey",
}
EXEC_SHIMS = ("cmp", "apply")  # entries of HELPER_SOURCES that define a Python 2 builtin by its own name
# Python 2 builtins with no Python 3 counterpart worth shimming.
UNSUPPORTED_BUILTINS = {
    "execfile": "removed; read the file and exec it (scoping differs)",
    "coerce": "removed",
    "buffer": "removed (use memoryview/bytes)",
}

MODULE_RENAMES = {
    "cPickle": "pickle",
    "Queue": "queue",
    "ConfigParser": "configparser",
    "__builtin__": "builtins",
    "copy_reg": "copyreg",
    "repr": "reprlib",
    "Tkinter": "tkinter",
    "thread": "_thread",
}
MODULES_REMOVED = {
    "StringIO": "use io.StringIO (the module layout differs: StringIO.StringIO becomes io.StringIO)",
    "cStringIO": "use io.StringIO or io.BytesIO",
    "urllib": "split into urllib.request/parse/error",
    "urllib2": "use urllib.request/error",
    "sets": "use the set builtin",
    "md5": "use hashlib",
    "sha": "use hashlib",
    "commands": "use subprocess",
    "popen2": "use subprocess",
    "exceptions": "the exceptions are builtins",
    "new": "use types",
    "UserDict": "use collections",
    "htmlentitydefs": "use html.entities",
    "anydbm": "use dbm",
    "dummy_thread": "removed",
}
ITERTOOLS_BUILTINS = {"izip": "zip", "imap": "map", "ifilter": "filter"}
TYPES_ATTRS = {
    "StringType": "str",
    "UnicodeType": "str",
    "IntType": "int",
    "LongType": "int",
    "FloatType": "float",
    "BooleanType": "bool",
    "ListType": "list",
    "TupleType": "tuple",
    "DictType": "dict",
    "DictionaryType": "dict",
    "StringTypes": "(str,)",
}
STRING_REMOVED = {
    "letters", "lowercase", "uppercase", "maketrans", "join", "joinfields", "split", "splitfields",
    "lower", "upper", "strip", "lstrip", "rstrip", "atoi", "atol", "atof", "replace", "find", "rfind",
    "index", "count", "ljust", "rjust", "center", "zfill", "translate", "capitalize", "swapcase",
    "expandtabs",
}  # fmt: skip
PY2_MAXINT = "2147483647"  # sys.maxint of the 32-bit Python 2.4 the game embeds
DUNDER_WARN = {
    "next": "iterator method `next` is `__next__` in Python 3",
    "__nonzero__": "truthiness hook is `__bool__` in Python 3; truth tests silently change",
    "__cmp__": "ignored by Python 3; ordering and equality silently change",
    "__div__": "classic division hook; Python 3 uses `__truediv__`/`__floordiv__`",
    "__rdiv__": "classic division hook; Python 3 uses `__rtruediv__`",
    "__idiv__": "classic division hook; Python 3 uses `__itruediv__`",
    "__getslice__": "ignored by Python 3 (slices go through `__getitem__`)",
    "__setslice__": "ignored by Python 3 (slices go through `__setitem__`)",
    "__delslice__": "ignored by Python 3 (slices go through `__delitem__`)",
    "__unicode__": "ignored by Python 3 (`__str__` is used)",
    "__coerce__": "ignored by Python 3",
    "__long__": "ignored by Python 3",
    "__oct__": "ignored by Python 3",
    "__hex__": "ignored by Python 3",
}
# Callers that consume an iterable completely, in order, before anything else runs.
EAGER_CONSUMERS = {"list", "tuple", "set", "frozenset", "sorted", "sum", "min", "max", "dict"}
VIEW_CONSUMERS = EAGER_CONSUMERS | {"len", "any", "all"}
COMPOUND_KEYWORDS = {"if", "elif", "else", "while", "for", "try", "except", "finally", "with", "def", "class"}


# --------------------------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass
class Finding:
    """One report entry. ``warning`` makes ``--strict`` fail; ``note`` is a documented approximation."""

    line: int
    category: str
    message: str
    severity: str = "warning"

    def as_json(self) -> dict[str, object]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Translation:
    """Result of translating one source text."""

    text: str
    status: str  # "translated", "unchanged" or "failed"
    findings: list[Finding]
    prelude_line_shift: int = 0
    helpers: list[str] = dataclasses.field(default_factory=list)

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "warning"]

    @property
    def notes(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "note"]


class _InternalError(Exception):
    """A bug in the translator (overlapping edits and the like); reported as a failed file."""


# --------------------------------------------------------------------------------------------
# Lexer (Python 2 tokens; enough to find statement starts and literals)
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass
class Tok:
    kind: str  # NAME NUMBER STRING OP NEWLINE ERROR
    text: str
    start: int
    end: int
    line: int
    depth: int  # bracket depth before this token
    stmt_start: bool
    first_kw: str  # first token text of the logical line


_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUM_RE = re.compile(
    r"0[xX][0-9a-fA-F]+[lL]?|(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?[jJ]?|\d+[eE][+-]?\d+[jJ]?|\d+[jJ]|\d+[lL]?"
)
_OP_RE = re.compile(
    r"\*\*=|//=|>>=|<<=|\*\*|//|>>|<<|<=|>=|==|!=|<>|\+=|-=|\*=|/=|%=|&=|\|=|\^=|[-+*/%&|^~<>=()\[\]{},:.;@`]"
)
_NL_RE = re.compile(r"\r\n|\r|\n")
_STR_PREFIXES = {"u", "b", "r", "ur", "br"}


def _scan_string(text: str, i: int) -> int:
    n = len(text)
    q = text[i]
    if text.startswith(q * 3, i):
        j = i + 3
        while j < n:
            if text[j] == "\\":
                j += 2
            elif text.startswith(q * 3, j):
                return j + 3
            else:
                j += 1
        return n
    j = i + 1
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
        elif c == q:
            return j + 1
        elif c in "\r\n":
            return j
        else:
            j += 1
    return n


def lex(text: str) -> list[Tok]:
    """Tokenise Python 2 (or 3) source. Comments and blank lines are dropped; NEWLINE ends a logical line."""
    toks: list[Tok] = []
    n = len(text)
    i = 0
    line = 1
    depth = 0
    at_start = True
    first_kw = ""

    def emit(kind: str, s: int, e: int) -> None:
        nonlocal at_start, first_kw, depth
        t = text[s:e]
        if not first_kw:
            first_kw = t
        toks.append(Tok(kind, t, s, e, line, depth, at_start, first_kw))
        at_start = False
        if kind == "OP":
            if t in "([{":
                depth += 1
            elif t in ")]}":
                depth = max(0, depth - 1)
            elif depth == 0 and (t == ";" or (t == ":" and first_kw in COMPOUND_KEYWORDS)):
                at_start = True

    while i < n:
        c = text[i]
        if c in " \t\f":
            i += 1
        elif c == "\\" and _NL_RE.match(text, i + 1):
            m = _NL_RE.match(text, i + 1)
            assert m is not None
            i = m.end()
            line += 1
        elif c in "\r\n":
            m = _NL_RE.match(text, i)
            assert m is not None
            if depth == 0 and toks and toks[-1].kind != "NEWLINE":
                toks.append(Tok("NEWLINE", "\n", i, m.end(), line, 0, False, first_kw))
                at_start = True
                first_kw = ""
            i = m.end()
            line += 1
        elif c == "#":
            while i < n and text[i] not in "\r\n":
                i += 1
        elif c in "'\"":
            j = _scan_string(text, i)
            emit("STRING", i, j)
            line += len(_NL_RE.findall(text, i, j))
            i = j
        elif c.isalpha() or c == "_":
            m = _NAME_RE.match(text, i)
            if m is None:
                emit("ERROR", i, i + 1)
                i += 1
                continue
            j = m.end()
            if text[i:j].lower() in _STR_PREFIXES and j < n and text[j] in "'\"":
                k = _scan_string(text, j)
                emit("STRING", i, k)
                line += len(_NL_RE.findall(text, i, k))
                i = k
            else:
                emit("NAME", i, j)
                i = j
        elif c.isdigit() or (c == "." and text[i + 1 : i + 2].isdigit()):
            m = _NUM_RE.match(text, i)
            assert m is not None
            emit("NUMBER", i, m.end())
            i = m.end()
        else:
            m = _OP_RE.match(text, i)
            if m:
                emit("OP", i, m.end())
                i = m.end()
            else:
                emit("ERROR", i, i + 1)
                i += 1
    return toks


# --------------------------------------------------------------------------------------------
# Edits
# --------------------------------------------------------------------------------------------


class Edits:
    """Insertions and replacements at text offsets, applied together so that nested rewrites compose.

    At one offset, closers come first (innermost first), then openers (outermost first), then a
    replacement that starts there.
    """

    def __init__(self) -> None:
        self.ops: list[tuple[int, int, int, int, str]] = []

    def opener(self, pos: int, text: str, span: int) -> None:
        self.ops.append((pos, 1, -span, pos, text))

    def closer(self, pos: int, text: str, span: int) -> None:
        self.ops.append((pos, 0, span, pos, text))

    def replace(self, start: int, end: int, text: str) -> None:
        self.ops.append((start, 2, 0, end, text))

    def apply(self, src: str) -> str:
        out: list[str] = []
        cursor = 0
        for start, _rank, _tie, end, text in sorted(self.ops):
            if start < cursor:
                raise _InternalError(f"overlapping edits at offset {start}")
            out.append(src[cursor:start])
            out.append(text)
            cursor = max(end, start)
        out.append(src[cursor:])
        return "".join(out)


def _matching_close(toks: list[Tok], i: int) -> int:
    """Index of the bracket closing the opener at ``i`` (or the last token if unbalanced)."""
    d = toks[i].depth
    for j in range(i + 1, len(toks)):
        if toks[j].kind == "OP" and toks[j].text in ")]}" and toks[j].depth == d + 1:
            return j
    return len(toks) - 1


# --------------------------------------------------------------------------------------------
# Passes A and B (lexical and statement level; the input does not parse as Python 3)
# --------------------------------------------------------------------------------------------


def _pass_a(text: str, findings: list[Finding]) -> str:
    """Literals and operators: ``<>``, ``1L``, ``0755``, backticks, ``ur`` strings."""
    toks = lex(text)
    ed = Edits()
    ticks: list[Tok] = []
    for t in [*toks, Tok("NEWLINE", "", len(text), len(text), 0, 0, False, "")]:
        if t.kind == "NEWLINE":
            if len(ticks) % 2:
                findings.append(Finding(ticks[-1].line, "backtick", "unpaired backtick left unchanged"))
            for k in range(0, len(ticks) - 1, 2):
                ed.replace(ticks[k].start, ticks[k].end, "repr(")
                ed.replace(ticks[k + 1].start, ticks[k + 1].end, ")")
            ticks = []
            continue
        if t.kind == "OP" and t.text == "`":
            ticks.append(t)
        elif t.kind == "OP" and t.text == "<>":
            ed.replace(t.start, t.end, "!=")
        elif t.kind == "NUMBER":
            body = t.text
            if body[-1] in "lL":
                ed.replace(t.end - 1, t.end, "")
                body = body[:-1]
            if re.fullmatch(r"0[0-7]*[1-7][0-7]*", body):
                ed.replace(t.start, t.start + 1, "0o")
        elif t.kind == "STRING" and re.match(r"[uU][rR]['\"]", t.text):
            findings.append(
                Finding(
                    t.line,
                    "ur-string",
                    "`ur` string prefix does not exist in Python 3 (and `\\u` escapes are still processed in Python 2 "
                    "raw unicode strings); left unchanged so the file fails to parse until reviewed",
                )
            )
    return ed.apply(text)


def _is_passthrough_group(body: list[Tok], all_toks: list[Tok], first: int) -> bool:
    """True if ``body`` is exactly one non-empty parenthesised expression that is not a tuple."""
    if not body or body[0].text != "(" or body[0].kind != "OP":
        return False
    close = _matching_close(all_toks, first)
    if all_toks[close] is not body[-1] or close == first + 1:
        return False
    d = body[0].depth + 1
    return not any(t.kind == "OP" and t.text == "," and t.depth == d for t in body[1:-1])


def _pass_b(text: str, findings: list[Finding], needs: set[str]) -> str:
    """Statements Python 3 cannot parse: ``print``, ``exec``, ``raise E, x``, ``except E, e``."""
    toks = lex(text)
    future_print = _has_future(toks, "print_function")
    ed = Edits()
    for idx, t in enumerate(toks):
        if not t.stmt_start or t.kind != "NAME":
            continue
        if t.text == "print" and not future_print:
            _rewrite_print(text, toks, idx, ed, findings)
        elif t.text == "exec":
            _rewrite_exec(toks, idx, ed, findings)
        elif t.text == "raise":
            _rewrite_raise(toks, idx, ed, findings, needs)
        elif t.text == "except":
            _rewrite_except(toks, idx, ed, findings)
    return ed.apply(text)


def _has_future(toks: list[Tok], name: str) -> bool:
    for i, t in enumerate(toks):
        if t.stmt_start and t.text == "from" and i + 3 < len(toks) and toks[i + 1].text == "__future__":
            j = i + 3
            while j < len(toks) and toks[j].kind != "NEWLINE":
                if toks[j].text == name:
                    return True
                j += 1
    return False


def _statement_end(toks: list[Tok], idx: int) -> int:
    """Index one past the last token of the simple statement starting at ``idx``."""
    j = idx + 1
    while j < len(toks) and toks[j].kind != "NEWLINE" and not (toks[j].text == ";" and toks[j].depth == 0):
        j += 1
    return j


def _split_depth0(body: list[Tok], sep: str) -> list[list[Tok]]:
    base = body[0].depth if body else 0
    parts: list[list[Tok]] = [[]]
    for t in body:
        if t.kind == "OP" and t.text == sep and t.depth == base:
            parts.append([])
        else:
            parts[-1].append(t)
    return parts


def _rewrite_print(text: str, toks: list[Tok], idx: int, ed: Edits, findings: list[Finding]) -> None:
    t = toks[idx]
    nxt = toks[idx + 1] if idx + 1 < len(toks) else None
    if nxt is not None and nxt.kind == "OP" and nxt.text in {"=", ".", ",", ")", "]", "}", ":"}:
        return  # not a statement (cannot be, in Python 2); leave it
    end = _statement_end(toks, idx)
    body = toks[idx + 1 : end]
    if not body:
        ed.replace(t.start, t.end, "print()")
        return
    trailing = body[-1].kind == "OP" and body[-1].text == "," and body[-1].depth == 0
    chevron = body[0].kind == "OP" and body[0].text == ">>"
    if trailing:
        findings.append(
            Finding(
                t.line,
                "print-trailing-comma",
                "`print x,` becomes `print(x, end=' ')`; Python 2 softspace handling differs only in the "
                "spacing of a later write (documented approximation)",
                "note",
            )
        )
    core = body[:-1] if trailing else body
    if chevron:
        parts = _split_depth0(core[1:], ",")
        target = parts[0]
        rest = core[1 + len(target) + 1 :] if len(parts) > 1 else []
        if not target:
            findings.append(Finding(t.line, "print", "print >> with no target left unchanged"))
            return
        tgt = text[target[0].start : target[-1].end]
        args = text[rest[0].start : rest[-1].end] if rest else ""
        out = "print(" + args + (", " if args else "") + "file=" + tgt + (', end=" "' if trailing else "") + ")"
        ed.replace(t.start, body[-1].end, out)
        return
    if not trailing and _is_passthrough_group(body, toks, idx + 1):
        return  # `print (x)` is already the call form and prints the same
    gap_has_newline = bool(_NL_RE.search(text, t.end, body[0].start))
    ed.replace(t.start, t.end if gap_has_newline else body[0].start, "print(")
    if trailing:
        ed.replace(body[-1].start, body[-1].end, ', end=" ")')
    else:
        ed.closer(body[-1].end, ")", body[-1].end - t.start)


def _rewrite_exec(toks: list[Tok], idx: int, ed: Edits, findings: list[Finding]) -> None:
    t = toks[idx]
    end = _statement_end(toks, idx)
    body = toks[idx + 1 : end]
    if not body:
        return
    findings.append(
        Finding(
            t.line,
            "exec",
            "`exec` statement became a call; in Python 3 `exec` inside a function cannot create or change "
            "that function's local variables",
        )
    )
    in_tok = next((x for x in body if x.kind == "NAME" and x.text == "in" and x.depth == body[0].depth), None)
    if in_tok is None and _is_passthrough_group(body, toks, idx + 1):
        return
    ed.replace(t.start, t.end, "exec(")
    if in_tok is not None:
        ed.replace(in_tok.start, in_tok.end, ",")
    ed.closer(body[-1].end, ")", body[-1].end - t.start)


def _rewrite_raise(toks: list[Tok], idx: int, ed: Edits, findings: list[Finding], needs: set[str]) -> None:
    t = toks[idx]
    end = _statement_end(toks, idx)
    body = toks[idx + 1 : end]
    if not body:
        return
    if body[0].kind == "STRING" and len(_split_depth0(body, ",")) == 1:
        findings.append(
            Finding(t.line, "string-exception", "`raise` of a string (legal in Python 2.4) is a TypeError in Python 3")
        )
        return
    parts = _split_depth0(body, ",")
    if len(parts) == 1:
        return
    if len(parts) > 3 or not parts[0] or not parts[1]:
        findings.append(Finding(t.line, "raise", "unrecognised `raise` form left unchanged"))
        return
    exc, args = parts[0], parts[1]
    comma1 = body[len(exc)]
    close1 = ")"
    if args[0].kind == "STRING":
        ed.replace(comma1.start, comma1.end, "(")
    elif _is_tuple_group(args, toks, body):
        ed.replace(comma1.start, comma1.end, "")
        close1 = ""
    else:
        needs.add("_py2raiseargs")
        ed.replace(comma1.start, comma1.end, "(*_py2raiseargs(")
        close1 = "))"
    if len(parts) == 3:
        comma2 = body[len(exc) + 1 + len(args)]
        ed.replace(comma2.start, comma2.end, close1 + ".with_traceback(")
        ed.closer(body[-1].end, ")", body[-1].end - t.start)
    elif close1:
        ed.closer(body[-1].end, close1, body[-1].end - t.start)


def _is_tuple_group(args: list[Tok], all_toks: list[Tok], body: list[Tok]) -> bool:
    if args[0].text != "(" or args[0].kind != "OP":
        return False
    first = all_toks.index(args[0])
    if all_toks[_matching_close(all_toks, first)] is not args[-1]:
        return False
    d = args[0].depth + 1
    return any(x.kind == "OP" and x.text == "," and x.depth == d for x in args[1:-1])


def _rewrite_except(toks: list[Tok], idx: int, ed: Edits, findings: list[Finding]) -> None:
    t = toks[idx]
    j = idx + 1
    while j < len(toks) and not (toks[j].kind == "OP" and toks[j].text == ":" and toks[j].depth == 0):
        if toks[j].kind == "NEWLINE":
            return
        j += 1
    header = toks[idx + 1 : j]
    parts = _split_depth0(header, ",")
    if len(parts) == 1:
        if header and header[0].kind == "STRING":
            findings.append(
                Finding(t.line, "string-exception", "`except` on a string exception does not exist in Python 3")
            )
        return
    if len(parts) != 2 or len(parts[1]) != 1 or parts[1][0].kind != "NAME":
        findings.append(
            Finding(t.line, "except-target", "`except E, <target>` with a non-name target cannot be translated")
        )
        return
    comma = header[len(parts[0])]
    ed.replace(comma.start, comma.end, " as")


# --------------------------------------------------------------------------------------------
# Pass C (AST level)
# --------------------------------------------------------------------------------------------


class _Source:
    """Offset arithmetic over a text, converting ``ast`` (line, utf-8 byte column) to string offsets."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0] + [m.end() for m in _NL_RE.finditer(text)]

    def off(self, line: int, col: int) -> int:
        start = self.starts[line - 1]
        stop = self.starts[line] if line < len(self.starts) else len(self.text)
        seg = self.text[start:stop]
        if seg.isascii():
            return start + col
        return start + len(seg.encode("utf-8")[:col].decode("utf-8", errors="ignore"))

    def span(self, node: ast.AST) -> tuple[int, int]:
        return (
            self.off(node.lineno, node.col_offset),  # type: ignore[attr-defined]
            self.off(node.end_lineno, node.end_col_offset),  # type: ignore[attr-defined]
        )


class _Rewriter:
    def __init__(self, text: str, tree: ast.Module, findings: list[Finding], needs: set[str], ctx: dict) -> None:
        self.src = _Source(text)
        self.tree = tree
        self.findings = findings
        self.needs = needs
        self.ctx = ctx
        self.toks = lex(text)
        self.by_start = {t.start: i for i, t in enumerate(self.toks)}
        self.by_end = {t.end: i for i, t in enumerate(self.toks)}
        self.ed = Edits()
        self.parent: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
        self.bound = _bound_names(tree)
        self.future_division = _has_future(self.toks, "division")
        self.defines_next = any(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "next" for n in ast.walk(tree)
        )
        self.order_lines: list[int] = []

    # -- helpers ------------------------------------------------------------------------------

    def warn(self, node: ast.AST | int, category: str, message: str, severity: str = "warning") -> None:
        line = node if isinstance(node, int) else node.lineno  # type: ignore[attr-defined]
        self.findings.append(Finding(line, category, message, severity))

    def unbound(self, name: str) -> bool:
        return name not in self.bound

    def rename_attr(self, attr_node: ast.Attribute, new: str) -> None:
        _s, e = self.src.span(attr_node)
        self.ed.replace(e - len(attr_node.attr), e, new)

    def call_args(self, call: ast.Call) -> tuple[list[tuple[int, int]], int, int] | None:
        """Token index ranges (first, last) of each argument, plus the open and close paren indices."""
        _fs, fe = self.src.span(call.func)
        i = next((k for k, t in enumerate(self.toks) if t.start >= fe and t.kind == "OP" and t.text == "("), None)
        if i is None:
            return None
        close = _matching_close(self.toks, i)
        d = self.toks[i].depth + 1
        ranges: list[tuple[int, int]] = []
        first = i + 1
        in_lambda = False  # commas in a lambda's parameter list do not separate arguments
        for k in range(i + 1, close + 1):
            t = self.toks[k]
            if t.depth == d and t.kind == "NAME" and t.text == "lambda":
                in_lambda = True
            elif t.depth == d and t.kind == "OP" and t.text == ":":
                in_lambda = False
            if k == close or (t.kind == "OP" and t.text == "," and t.depth == d and not in_lambda):
                if k > first:
                    ranges.append((first, k - 1))
                first = k + 1
        return ranges, i, close

    def safe_consumer(self, node: ast.AST, names: set[str]) -> bool:
        p = self.parent.get(node)
        if isinstance(p, ast.Call) and node in p.args:
            if isinstance(p.func, ast.Name) and p.func.id in names and self.unbound(p.func.id):
                return True
            if isinstance(p.func, ast.Attribute) and p.func.attr == "join":
                return True
        return False

    def wrap(self, node: ast.AST, opener: str, closer: str = ")") -> None:
        s, e = self.src.span(node)
        self.ed.opener(s, opener, e - s)
        self.ed.closer(e, closer, e - s)

    # -- driver -------------------------------------------------------------------------------

    def run(self) -> None:
        for node in ast.walk(self.tree):
            fn = getattr(self, "v_" + type(node).__name__, None)
            if fn is not None:
                fn(node)
        if self.order_lines:
            shown = ", ".join(str(n) for n in sorted(set(self.order_lines))[:25])
            more = "" if len(set(self.order_lines)) <= 25 else ", ..."
            self.warn(
                min(self.order_lines),
                "dict-order",
                f"{len(self.order_lines)} dict view / popitem call site(s) (lines {shown}{more}): Python 2 "
                "iterates a dict in hash order, Python 3 in insertion order. Code whose output depends on "
                "that order (for example RNG draws per key) cannot be made identical",
                "note",
            )

    # -- node handlers ------------------------------------------------------------------------

    def v_BinOp(self, n: ast.BinOp) -> None:
        if not isinstance(n.op, ast.Div) or self.future_division:
            return
        s, e = self.src.span(n)
        i0 = self.by_start.get(s)
        i1 = self.by_end.get(e)
        if i0 is None or i1 is None:
            self.warn(n, "division", "could not locate the `/` operator; division left as true division")
            return
        base = self.toks[i0].depth
        op = None
        for k in range(i1, i0 - 1, -1):
            t = self.toks[k]
            if t.kind == "OP" and t.text == "/" and t.depth == base:
                op = t
                break
        if op is None:
            self.warn(n, "division", "could not locate the `/` operator; division left as true division")
            return
        self.needs.add("_py2div")
        self.ed.opener(s, "_py2div(", e - s)
        self.ed.replace(op.start, op.end, ",")
        self.ed.closer(e, ")", e - s)

    def v_AugAssign(self, n: ast.AugAssign) -> None:
        if not isinstance(n.op, ast.Div) or self.future_division:
            return
        if not _simple_target(n.target):
            self.warn(
                n,
                "division",
                "`/=` on a target that is not a plain name, attribute or constant subscript was left as true "
                "division (the target would be evaluated twice)",
            )
            return
        ts, te = self.src.span(n.target)
        _s, e = self.src.span(n)
        i = next((k for k, t in enumerate(self.toks) if t.start >= te and t.text == "/=" and t.kind == "OP"), None)
        if i is None:
            self.warn(n, "division", "could not locate `/=`; left as true division")
            return
        op = self.toks[i]
        self.needs.add("_py2div")
        self.ed.replace(op.start, op.end, "= _py2div(" + self.src.text[ts:te] + ", ")
        self.ed.closer(e, ")", e - ts)

    def v_Name(self, n: ast.Name) -> None:
        if not isinstance(n.ctx, ast.Load) or n.id in self.bound:
            return
        s, e = self.src.span(n)
        if n.id == "xrange":
            self.ed.replace(s, e, "range")
        elif n.id == "round":
            self.needs.add("_py2round")
            self.ed.replace(s, e, "_py2round")
        elif n.id in SIMPLE_SHIMS and not n.id.startswith("_py2"):
            self.needs.add(n.id)
        elif n.id in EXEC_SHIMS:
            self.needs.add(n.id)
        elif n.id in UNSUPPORTED_BUILTINS:
            self.warn(n, "removed-api", f"`{n.id}`: {UNSUPPORTED_BUILTINS[n.id]}")
        elif n.id == "input" and isinstance(self.parent.get(n), ast.Call):
            self.warn(n, "input", "Python 2 `input()` evaluates what it reads; Python 3 `input()` returns a string")

    def v_Attribute(self, n: ast.Attribute) -> None:
        if not isinstance(n.value, ast.Name) or not isinstance(n.ctx, ast.Load):
            return
        mod, attr = n.value.id, n.attr
        s, e = self.src.span(n)
        if mod == "sys" and attr == "maxint" and "sys" not in self.ctx.get("locally_bound", ()):
            self.ed.replace(s, e, PY2_MAXINT)
            self.warn(
                n,
                "maxint",
                f"`sys.maxint` replaced by {PY2_MAXINT}, the value on the 32-bit Python 2.4 the game embeds",
                "note",
            )
        elif mod == "types" and attr in TYPES_ATTRS:
            self.ed.replace(s, e, TYPES_ATTRS[attr])
        elif mod == "types" and attr in {"ClassType", "InstanceType", "FileType", "UnboundMethodType", "ObjectType"}:
            self.warn(n, "removed-api", f"`types.{attr}` does not exist in Python 3")
        elif mod == "string" and attr in STRING_REMOVED:
            self.warn(n, "removed-api", f"`string.{attr}` was removed in Python 3 (use the str method)")
        elif mod == "itertools" and attr in ITERTOOLS_BUILTINS:
            self.ed.replace(s, e, ITERTOOLS_BUILTINS[attr])
        elif mod == "os" and attr == "getcwdu":
            self.ed.replace(s, e, "os.getcwd")

    def v_Import(self, n: ast.Import) -> None:
        for a in n.names:
            top = a.name.split(".")[0]
            s, e = self.src.span(a)
            if a.name in MODULE_RENAMES:
                if a.asname:
                    self.ed.replace(s, s + len(a.name), MODULE_RENAMES[a.name])
                else:
                    self.ed.replace(s, e, f"{MODULE_RENAMES[a.name]} as {a.name}")
            elif top in MODULES_REMOVED:
                self.warn(n, "removed-api", f"module `{top}` does not exist in Python 3: {MODULES_REMOVED[top]}")
            elif top in self.ctx.get("siblings", ()) and self.ctx.get("in_package"):
                self.warn(n, "implicit-relative-import", f"`import {top}` was an implicit relative import in Python 2")

    def v_ImportFrom(self, n: ast.ImportFrom) -> None:
        if n.level or not n.module:
            return
        top = n.module.split(".")[0]
        if n.module in MODULE_RENAMES:
            i0 = self.by_start.get(self.src.span(n)[0])
            if i0 is not None:
                for k in range(i0 + 1, len(self.toks)):
                    if self.toks[k].text == n.module.split(".")[0]:
                        self.ed.replace(self.toks[k].start, self.toks[k].end, MODULE_RENAMES[n.module])
                        break
        elif top in MODULES_REMOVED:
            self.warn(n, "removed-api", f"module `{top}` does not exist in Python 3: {MODULES_REMOVED[top]}")
        elif top in self.ctx.get("siblings", ()) and self.ctx.get("in_package"):
            self.warn(n, "implicit-relative-import", f"`from {top} import ...` was an implicit relative import")
        elif n.module == "itertools":
            for a in n.names:
                if a.name in ITERTOOLS_BUILTINS and not a.asname:
                    s, e = self.src.span(a)
                    self.ed.replace(s, e, f"{ITERTOOLS_BUILTINS[a.name]} as {a.name}")
        elif n.module == "string" and any(a.name in STRING_REMOVED for a in n.names):
            self.warn(n, "removed-api", "removed `string` module functions imported by name")
        elif n.module in {"sys", "os"} and any(a.name in {"maxint", "getcwdu"} for a in n.names):
            self.warn(n, "removed-api", f"`{n.module}` names removed in Python 3 imported by name")

    def v_ClassDef(self, n: ast.ClassDef) -> None:
        methods = {m.name for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for m in n.body:
            if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in DUNDER_WARN:
                self.warn(m, "py2-protocol", f"method `{m.name}`: {DUNDER_WARN[m.name]}")
        if ("__eq__" in methods or "__cmp__" in methods) and "__hash__" not in methods:
            self.warn(
                n,
                "unhashable",
                f"class `{n.name}` defines __eq__/__cmp__ without __hash__: instances are unhashable in Python 3",
            )

    def v_ExceptHandler(self, n: ast.ExceptHandler) -> None:
        if not n.name:
            return
        scope: ast.AST = self.tree
        p = self.parent.get(n)
        while p is not None:
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scope = p
                break
            p = self.parent.get(p)
        end = (n.end_lineno or n.lineno, n.end_col_offset or 0)
        for x in ast.walk(scope):
            if (
                isinstance(x, ast.Name)
                and x.id == n.name
                and isinstance(x.ctx, ast.Load)
                and (x.lineno, x.col_offset) > end
            ):
                self.warn(
                    n,
                    "except-name-scope",
                    f"`{n.name}` is used after its `except` block; Python 3 deletes it when the block ends "
                    "(in Python 2 it stays bound)",
                )
                return

    def v_Call(self, n: ast.Call) -> None:
        f = n.func
        if isinstance(f, ast.Attribute):
            self._call_attr(n, f)
        elif isinstance(f, ast.Name) and self.unbound(f.id):
            self._call_name(n, f)

    def _call_attr(self, n: ast.Call, f: ast.Attribute) -> None:
        a = f.attr
        no_args = not n.args and not n.keywords
        if a == "has_key" and len(n.args) == 1 and not n.keywords:
            self.rename_attr(f, "__contains__")
        elif a in {"iterkeys", "iteritems", "itervalues"} and no_args:
            self.rename_attr(f, a[4:])
            self.order_lines.append(n.lineno)
        elif a in {"keys", "values", "items"} and no_args:
            self.order_lines.append(n.lineno)
            if not self.safe_consumer(n, VIEW_CONSUMERS):
                self.needs.add("_py2list")
                self.wrap(n, "_py2list(")
        elif a == "popitem" and no_args:
            self.order_lines.append(n.lineno)
        elif a == "next" and no_args:
            if self.defines_next:
                self.warn(n, "next", "`.next()` left unchanged because this file defines a `next` method")
            else:
                self._rewrite_next(n, f)
        elif a == "sort" and (n.args or any(k.arg == "cmp" for k in n.keywords)):
            self._rewrite_cmp(n, positional_index=0)

    def _rewrite_next(self, n: ast.Call, f: ast.Attribute) -> None:
        s, e = self.src.span(n)
        _vs, ve = self.src.span(f)
        dot = None
        k = self.by_end.get(ve)
        if k is not None:
            for j in range(k, -1, -1):
                if self.toks[j].text == "." and self.toks[j].kind == "OP":
                    dot = self.toks[j]
                    break
        if dot is None:
            self.warn(n, "next", "could not rewrite `.next()`")
            return
        self.needs.add("_py2next")
        self.ed.opener(s, "_py2next(", e - s)
        self.ed.replace(dot.start, e, ")")

    def _call_name(self, n: ast.Call, f: ast.Name) -> None:
        name = f.id
        if name == "sorted" and (len(n.args) >= 2 or any(k.arg == "cmp" for k in n.keywords)):
            self._rewrite_cmp(n, positional_index=1)
        elif name in {"map", "filter", "zip"}:
            if name == "map" and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value is None:
                self.warn(n, "map-none", "`map(None, ...)` pads short sequences in Python 2; left unchanged")
                return
            if name == "filter":
                self.warn(
                    n,
                    "filter-type",
                    "Python 2 `filter` returns a str or tuple when given one; the translation always returns a list",
                    "note",
                )
            if not self.safe_consumer(n, EAGER_CONSUMERS):
                self.needs.add("_py2list")
                self.wrap(n, "_py2list(")
        elif name == "range":
            p = self.parent.get(n)
            lazy_ok = (isinstance(p, (ast.For, ast.AsyncFor, ast.comprehension)) and p.iter is n) or self.safe_consumer(
                n, VIEW_CONSUMERS
            )
            if not lazy_ok:
                self.needs.add("_py2list")
                self.wrap(n, "_py2list(")

    def _rewrite_cmp(self, n: ast.Call, positional_index: int) -> None:
        got = self.call_args(n)
        if got is None:
            self.warn(n, "sort-cmp", "could not locate the call arguments; `cmp` argument left unchanged")
            return
        ranges, _open, close = got
        starred = any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords)
        target: tuple[int, int] | None = None
        kw = next((k for k in n.keywords if k.arg == "cmp"), None)
        if starred or len(ranges) != len(n.args) + len(n.keywords):
            self.warn(n, "sort-cmp", "sort/sorted call with star arguments or a trailing comma; `cmp` left unchanged")
            return
        if kw is not None:
            if any(k.arg == "key" for k in n.keywords):
                self.warn(n, "sort-cmp", "sort/sorted given both cmp and key; left unchanged")
                return
            ks, _ke = self.src.span(kw)
            self.ed.replace(ks, ks + 3, "key")
            target = ranges[len(n.args) + n.keywords.index(kw)]
            first = self.toks[target[0] + 2]  # after `cmp` and `=`
            last = self.toks[target[1]]
            opener_at = first.start
        else:
            if len(n.args) <= positional_index or len(n.args) != positional_index + 1:
                self.warn(n, "sort-cmp", "unrecognised sort/sorted positional arguments; left unchanged")
                return
            target = ranges[positional_index]
            first, last = self.toks[target[0]], self.toks[target[1]]
            opener_at = first.start
        self.needs.add("_py2cmpkey")
        self.ed.opener(opener_at, "_py2cmpkey(" if kw is not None else "key=_py2cmpkey(", last.end - opener_at)
        self.ed.closer(last.end, ")", last.end - opener_at)
        _ = close


def _simple_target(t: ast.AST) -> bool:
    if isinstance(t, ast.Name):
        return True
    if isinstance(t, ast.Attribute):
        return _simple_target(t.value)
    if isinstance(t, ast.Subscript):
        return _simple_target(t.value) and _simple_index(t.slice)
    return False


def _simple_index(s: ast.AST) -> bool:
    if isinstance(s, ast.Constant):
        return True
    if isinstance(s, ast.Name):
        return True
    if isinstance(s, ast.Attribute):
        return _simple_target(s)
    if isinstance(s, ast.UnaryOp):
        return _simple_index(s.operand)
    return False


def _bound_names(tree: ast.Module) -> set[str]:
    bound: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            bound.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(n.name)
        elif isinstance(n, ast.arg):
            bound.add(n.arg)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                bound.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            bound.add(n.name)
        elif isinstance(n, ast.Global):
            bound.update(n.names)
    return bound


# --------------------------------------------------------------------------------------------
# Prelude
# --------------------------------------------------------------------------------------------


def _prelude_line(needs: set[str]) -> tuple[str, list[str]]:
    parts: list[str] = []
    helpers: list[str] = []
    for name in sorted(needs):
        if name in HELPER_SOURCES:
            parts.append(f"exec({HELPER_SOURCES[name]!r})")
        elif name in SIMPLE_SHIMS:
            parts.append(SIMPLE_SHIMS[name])
        else:
            continue
        helpers.append(name)
    return "; ".join(parts), helpers


_SIMPLE_STMTS = (
    ast.Expr, ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Import, ast.ImportFrom, ast.Assert, ast.Pass,
    ast.Global, ast.Nonlocal, ast.Delete,
)  # fmt: skip


def _place_prelude(text: str, tree: ast.Module, prelude: str, ed: Edits, src: _Source) -> int:
    """Attach ``prelude`` to the file; returns the number of lines added (0 or 1)."""
    if not tree.body:
        return 0
    last = None
    for i, st in enumerate(tree.body):
        is_doc = (
            i == 0
            and isinstance(st, ast.Expr)
            and isinstance(st.value, ast.Constant)
            and isinstance(st.value.value, str)
        )
        is_future = isinstance(st, ast.ImportFrom) and st.module == "__future__"
        if is_doc or is_future:
            last = st
        else:
            break
    if last is not None:
        _s, e = src.span(last)
        ed.closer(e, "; " + prelude, 0)
        return 0
    first = tree.body[0]
    first_line = min([first.lineno] + [d.lineno for d in getattr(first, "decorator_list", [])])
    for ln in range(1, first_line):
        raw = text[src.starts[ln - 1] : src.starts[ln]] if ln < len(src.starts) else ""
        body = raw.strip()
        if body.startswith("#!") and ln == 1:
            continue
        if re.match(r"^[ \t\f]*#.*?coding[:=]", raw) and ln <= 2:
            continue
        if body == "" or body.startswith("#"):
            ed.opener(src.starts[ln - 1], prelude + ("  " if body else ""), 0)
            return 0
    if isinstance(first, _SIMPLE_STMTS) and first.col_offset == 0:
        ed.opener(src.starts[first_line - 1], prelude + "; ", 0)
        return 0
    nl = "\r\n" if "\r\n" in text else "\n"
    ed.opener(src.starts[first_line - 1], prelude + nl, 0)
    return 1


# --------------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------------


def _expand_leading_tabs(text: str) -> str:
    """Expand tabs in the indentation of logical-line starts to 8-column stops, as Python 2 reads them."""
    ed = Edits()
    seen: set[int] = set()
    for t in lex(text):
        if t.stmt_start and t.line not in seen:
            seen.add(t.line)
            ls = text.rfind("\n", 0, t.start) + 1
            lead = text[ls : t.start]
            if "\t" in lead and not lead.strip(" \t\f"):
                ed.replace(ls, t.start, lead.expandtabs(8))
    return ed.apply(text)


def translate_source(text: str, *, siblings: Iterable[str] = (), in_package: bool = False) -> Translation:
    """Translate one Python 2 source text. Never raises on bad Python; a failed parse is a ``failed`` result."""
    findings: list[Finding] = []
    needs: set[str] = set()
    try:
        stage = _pass_b(_pass_a(text, findings), findings, needs)
    except _InternalError as exc:
        findings.append(Finding(1, "internal", f"translator error in the lexical passes: {exc}"))
        return Translation(text, "failed", findings)
    tree = None
    err: SyntaxError | None = None
    for attempt in (stage, None):
        if attempt is None:
            expanded = _expand_leading_tabs(stage)
            if expanded == stage:
                break
            attempt = expanded
        try:
            tree = ast.parse(attempt)
            if attempt is not stage:
                findings.append(
                    Finding(1, "tabs", "leading tabs were expanded to 8-column stops (Python 2 rule)", "note")
                )
                stage = attempt
            break
        except SyntaxError as exc:
            err = err or exc
        except (ValueError, RecursionError, MemoryError) as exc:  # null bytes, absurd nesting
            err = err or SyntaxError(str(exc))
    if tree is None:
        assert err is not None
        findings.append(Finding(err.lineno or 1, "syntax", f"does not parse after translation: {err.msg}"))
        return Translation(stage, "failed", findings)
    rw = _Rewriter(stage, tree, findings, needs, {"siblings": set(siblings), "in_package": in_package})
    try:
        rw.run()
        prelude, helpers = _prelude_line(needs)
        shift = _place_prelude(stage, tree, prelude, rw.ed, rw.src) if prelude else 0
        out = rw.ed.apply(stage)
        ast.parse(out)
    except _InternalError as exc:
        findings.append(Finding(1, "internal", f"translator error: {exc}"))
        return Translation(stage, "failed", findings)
    except SyntaxError as exc:
        findings.append(Finding(exc.lineno or 1, "internal", f"translator produced unparsable output: {exc.msg}"))
        return Translation(stage, "failed", findings)
    findings.sort(key=lambda f: (f.line, f.category))
    status = "translated" if out != text else "unchanged"
    return Translation(out, status, findings, shift, helpers)


def _decode(raw: bytes, findings: list[Finding]) -> tuple[str, str]:
    try:
        enc, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    except SyntaxError:
        enc = "utf-8"
    try:
        return raw.decode(enc), enc
    except (UnicodeDecodeError, LookupError):
        findings.append(
            Finding(
                1,
                "encoding",
                f"source is not valid {enc}; decoded as latin-1 and written as UTF-8 (string byte values change)",
            )
        )
        return raw.decode("latin-1"), "utf-8"


# --------------------------------------------------------------------------------------------
# Tree translation and CLI
# --------------------------------------------------------------------------------------------


def _inside_git_work_tree(path: pathlib.Path) -> bool:
    p = path.resolve()
    for cand in [p, *p.parents]:
        if (cand / ".git").exists():
            return True
    return False


def _is_within(a: pathlib.Path, b: pathlib.Path) -> bool:
    try:
        a.resolve().relative_to(b.resolve())
    except ValueError:
        return False
    return True


def _collect(inp: pathlib.Path, only: list[str]) -> list[tuple[pathlib.Path, str]]:
    if inp.is_file():
        return [(inp, inp.name)]
    found: list[tuple[pathlib.Path, str]] = []
    for root, dirs, files in os.walk(inp):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__"})
        for name in sorted(files):
            if name.endswith(".py"):
                full = pathlib.Path(root) / name
                found.append((full, full.relative_to(inp).as_posix()))
    if only:
        wanted = {o.replace("\\", "/") for o in only}
        found = [f for f in found if f[1] in wanted]
        missing = wanted - {rel for _p, rel in found}
        if missing:
            raise FileNotFoundError(f"--file not found under the input directory: {', '.join(sorted(missing))}")
    return found


def translate_tree(inp: pathlib.Path, out: pathlib.Path | None, *, only: list[str] | None = None) -> dict[str, object]:
    """Translate every ``.py`` under ``inp`` (or the single file) into ``out`` (``None``: dry run)."""
    files = _collect(inp, only or [])
    base = inp.parent if inp.is_file() else inp
    reports: list[dict[str, object]] = []
    for path, rel in files:
        raw = path.read_bytes()
        findings: list[Finding] = []
        text, enc = _decode(raw, findings)
        d = path.parent
        siblings = {p.stem for p in d.glob("*.py")} | {p.name for p in d.iterdir() if (p / "__init__.py").exists()}
        siblings.discard(path.stem)
        res = translate_source(text, siblings=siblings, in_package=(d / "__init__.py").exists())
        all_findings = findings + res.findings
        if out is not None:
            dest = out / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(res.text.encode(enc))
        reports.append(
            {
                "path": rel,
                "status": res.status,
                "prelude_line_shift": res.prelude_line_shift,
                "helpers": res.helpers,
                "warnings": [f.as_json() for f in all_findings if f.severity == "warning"],
                "notes": [f.as_json() for f in all_findings if f.severity == "note"],
            }
        )
    summary = {
        "files": len(reports),
        "translated": sum(r["status"] == "translated" for r in reports),
        "unchanged": sum(r["status"] == "unchanged" for r in reports),
        "failed": sum(r["status"] == "failed" for r in reports),
        "files_with_warnings": sum(bool(r["warnings"]) for r in reports),
        "warnings": sum(len(r["warnings"]) for r in reports),  # type: ignore[arg-type]
        "notes": sum(len(r["notes"]) for r in reports),  # type: ignore[arg-type]
    }
    return {
        "tool": "civ4dbg py2to3",
        "translator_version": TRANSLATOR_VERSION,
        "input": str(inp.resolve()),
        "output": None if out is None else str(out.resolve()),
        "base": str(base.resolve()),
        "summary": summary,
        "files": reports,
    }


def _cmd_py2to3(args: argparse.Namespace) -> int:
    inp = pathlib.Path(args.input)
    if not inp.exists():
        print(f"error: input does not exist: {inp}", file=sys.stderr)
        return EXIT_INPUT
    out = pathlib.Path(args.output)
    if not args.dry_run:
        if _inside_git_work_tree(out):
            print(
                f"error: refusing to write into {out}: it is inside a git work tree. The translated copy is "
                "derived from a mod's source and must stay outside every repository.",
                file=sys.stderr,
            )
            return EXIT_NOT_FOUND
        if _is_within(out, inp if inp.is_dir() else inp.parent) or _is_within(inp, out):
            print("error: the output directory must not contain or sit inside the input", file=sys.stderr)
            return EXIT_NOT_FOUND
    try:
        report = translate_tree(inp, None if args.dry_run else out, only=args.only)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_NOT_FOUND
    report["strict"] = bool(args.strict)
    report["dry_run"] = bool(args.dry_run)
    report_path = pathlib.Path(args.report) if args.report else (None if args.dry_run else out / REPORT_NAME)
    if report_path is not None:
        if _inside_git_work_tree(report_path.parent) and not args.dry_run:
            print("error: refusing to write the report inside a git work tree", file=sys.stderr)
            return EXIT_NOT_FOUND
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    s = report["summary"]
    for fr in report["files"]:  # type: ignore[attr-defined]
        for w in fr["warnings"]:
            print(f"{fr['path']}:{w['line']}: warning [{w['category']}] {w['message']}")
        if args.verbose:
            for w in fr["notes"]:
                print(f"{fr['path']}:{w['line']}: note [{w['category']}] {w['message']}")
        if fr["status"] == "failed":
            print(f"{fr['path']}: FAILED (see warnings above)", file=sys.stderr)
    where = "dry run, nothing written" if args.dry_run else f"written to {out}"
    print(
        f"py2to3: {s['files']} file(s): {s['translated']} translated, {s['unchanged']} unchanged, "
        f"{s['failed']} failed; {s['warnings']} warning(s) in {s['files_with_warnings']} file(s), "
        f"{s['notes']} note(s); {where}" + (f"; report {report_path}" if report_path else "")
    )
    if s["failed"]:
        return EXIT_INPUT
    if args.strict and s["warnings"]:
        return EXIT_UNCERTAIN
    return EXIT_OK


def add_py2to3_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "py2to3",
        help="translate Python 2 (Civ4 mod) source to Python 3 while preserving Python 2 behaviour",
        description="Translate a directory (or one file) of Python 2.4 source into a Python 3 copy that keeps "
        "Python 2 runtime semantics (classic division, round, list-returning builtins), with a JSON report of "
        "every construct that could not be translated with certainty. OUTPUT must be outside every git work "
        "tree. Exit codes: 0 ok, 1 a file failed to translate or input unreadable, 2 usage or refused "
        "location, 6 --strict and at least one uncertain construct.",
    )
    p.add_argument("input", help="a directory of .py files (searched recursively) or a single .py file")
    p.add_argument("output", help="output directory, outside any git work tree (created if absent)")
    p.add_argument(
        "--file",
        dest="only",
        action="append",
        default=[],
        metavar="REL",
        help="only this file, relative to the input directory (repeatable)",
    )
    p.add_argument("--dry-run", action="store_true", help="translate and report, write nothing (unless --report)")
    p.add_argument("--strict", action="store_true", help="exit 6 if any file has an uncertain construct (a warning)")
    p.add_argument("--report", metavar="PATH", help=f"JSON report path (default OUTPUT/{REPORT_NAME})")
    p.add_argument("-v", "--verbose", action="store_true", help="also print notes (documented approximations)")
    p.set_defaults(func=_cmd_py2to3)
