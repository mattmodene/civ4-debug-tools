"""The Python 2 to 3 translator: synthetic Python 2 samples with known Python 2 results.

Every expected value below is what Python 2.4 produces (written down by hand, not computed by
running Python 3), so a translation that only "looks right" cannot pass.
"""

import contextlib
import importlib
import io
import json
import pathlib
import subprocess
import sys

import pytest

from civ4dbg import py2to3
from civ4dbg.py2to3 import HELPER_SOURCES, translate_source

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run_py2(src: str, **extra):
    """Translate ``src`` and exec it; return its globals. The translation must parse and succeed."""
    res = translate_source(src)
    assert res.status != "failed", [f.message for f in res.findings]
    ns: dict = {"__name__": "t", **extra}
    exec(compile(res.text, "<translated>", "exec"), ns)
    return ns


def helper(name):
    ns: dict = {}
    exec(HELPER_SOURCES[name], ns)
    return ns[name]


def cats(res, severity="warning"):
    return [f.category for f in res.findings if f.severity == severity]


# ---- division -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("a", "b", "want"),
    [(5, 2, 2), (-7, 2, -4), (7, -2, -4), (-7, -2, 3), (0, 5, 0), (1, 2, 0), (-1, 2, -1), (True, 2, 0)],
)
def test_int_division_is_floor(a, b, want):
    got = helper("_py2div")(a, b)
    assert got == want and type(got) is int


@pytest.mark.parametrize(("a", "b", "want"), [(5.0, 2, 2.5), (5, 2.0, 2.5), (-7.0, 2, -3.5), (1, 4.0, 0.25)])
def test_float_division_is_true_division(a, b, want):
    got = helper("_py2div")(a, b)
    assert got == want and isinstance(got, float)


def test_division_by_zero_still_raises():
    for a, b in ((1, 0), (1.0, 0), (1, 0.0)):
        with pytest.raises(ZeroDivisionError):
            helper("_py2div")(a, b)


def test_division_operators_are_rewritten():
    ns = run_py2(
        "a = 5/2\nb = -7/2\nc = 5.0/2\nd = 7/2/2\ne = (1+2)/(1+1)\nf = 10/4*2\ng = 2**3/3\n"
        "h = 1\nh /= 2\ni = 5.0\ni /= 2\nj = [9]\nj[0] /= 2\n"
        "def k(x, y):\n    return x/y\nm = k(-9, 2)\nn = k(9.0, 2)\no = 7//2\n"
    )
    assert (ns["a"], ns["b"], ns["c"], ns["d"], ns["e"], ns["f"], ns["g"]) == (2, -4, 2.5, 1, 1, 4, 2)
    assert (ns["h"], ns["i"], ns["j"], ns["m"], ns["n"], ns["o"]) == (0, 2.5, [4], -5, 4.5, 3)


def test_floor_division_operator_is_untouched():
    res = translate_source("x = 7 // 2\n")
    assert res.status == "unchanged" and "_py2div" not in res.text


def test_future_division_files_keep_true_division():
    res = translate_source("from __future__ import division\nx = 5/2\n")
    assert "_py2div" not in res.text
    assert run_py2("from __future__ import division\nx = 5/2\n")["x"] == 2.5


def test_division_inside_other_rewrites_nests():
    ns = run_py2("d = {1: 8}\nx = d.keys()[0]/2\ny = [i/2 for i in xrange(5)]\n")
    assert ns["x"] == 0 and ns["y"] == [0, 0, 1, 1, 2]


def test_complex_target_division_is_warned_not_guessed():
    res = translate_source("a = [4]\ndef f():\n    return 1\na[f()] /= 2\n")
    assert "division" in cats(res)


# ---- round ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("x", "n", "want"),
    [
        (2.5, 0, 3.0),
        (3.5, 0, 4.0),
        (-2.5, 0, -3.0),
        (0.5, 0, 1.0),
        (1.4, 0, 1.0),
        (1234.0, -2, 1200.0),
        (2.675, 2, 2.68),
    ],
)
def test_round_is_half_away_from_zero_and_float(x, n, want):
    got = helper("_py2round")(x, n)
    assert got == want and isinstance(got, float)


def test_round_negative_zero_and_nonfinite():
    r = helper("_py2round")
    assert str(r(-0.4)) == "-0.0"
    assert r(float("inf")) == float("inf")
    assert r(float("nan")) != r(float("nan"))


def test_round_call_is_rewritten():
    assert run_py2("x = round(2.5)\ny = round(7/2)\n")["x"] == 3.0


# ---- print --------------------------------------------------------------------------------------


def test_print_forms(capsys):
    src = (
        "import sys\n"
        "print 'a', 1\n"
        "print\n"
        "print 'x' % (), 'y'\n"
        "print ('p', 'q')\n"
        "print ('single')\n"
        "print >>sys.stderr, 'to err'\n"
        "print >>sys.stderr\n"
        "print 'nonl',\n"
        "print 'next'\n"
        "if 1: print 'one-liner'; print 'two'\n"
    )
    run_py2(src)
    cap = capsys.readouterr()
    assert cap.out == "a 1\n\nx y\n('p', 'q')\nsingle\nnonl next\none-liner\ntwo\n"
    assert cap.err == "to err\n\n"


def test_print_function_future_is_left_alone():
    res = translate_source("from __future__ import print_function\nprint('a', 'b')\n")
    assert res.status == "unchanged"


# ---- the other syntax traps ---------------------------------------------------------------------


def test_syntax_traps_and_results():
    src = (
        "a = 0755\nb = 10L\nc = 0xFFL\nd = `12`\ne = 1 <> 2\nf = 0\ng = 00\n"
        "h = {1: 'x'}.has_key(1)\ni = {}.has_key(3)\n"
        "try:\n    raise ValueError, 'boom %d' % 3\nexcept ValueError, err:\n    j = str(err)\n"
        "try:\n    raise KeyError, (1, 2)\nexcept KeyError, err2:\n    k = err2.args\n"
        "msg = ('m',)\n"
        "try:\n    raise IndexError, msg\nexcept (IndexError, TypeError), err3:\n    l = err3.args\n"
        "m = [x for x in xrange(3)]\n"
    )
    ns = run_py2(src)
    assert (ns["a"], ns["b"], ns["c"], ns["d"], ns["e"], ns["f"], ns["g"]) == (493, 10, 255, "12", True, 0, 0)
    assert (ns["h"], ns["i"], ns["j"], ns["k"], ns["l"], ns["m"]) == (True, False, "boom 3", (1, 2), ("m",), [0, 1, 2])


def test_raise_with_traceback_argument():
    ns = run_py2(
        "import sys\ndef f():\n    try:\n        1/0\n    except ZeroDivisionError:\n"
        "        tb = sys.exc_info()[2]\n    raise ValueError, 'again', tb\n"
        "try:\n    f()\nexcept ValueError, e:\n    r = str(e)\n"
    )
    assert ns["r"] == "again"


def test_iterator_and_dict_methods():
    ns = run_py2(
        "d = {1: 'a'}\n"
        "a = [k for k, v in d.iteritems()]\nb = list(d.iterkeys())\nc = list(d.itervalues())\n"
        "ks = d.keys()\nks.append(2)\nn = len(d)\n"
        "it = iter([1, 2])\nfirst = it.next()\nsecond = it.next()\n"
    )
    assert ns["a"] == [1] and ns["b"] == [1] and ns["c"] == ["a"]
    assert (ns["ks"], ns["n"], ns["first"], ns["second"]) == ([1, 2], 1, 1, 2)


def test_keys_is_a_snapshot_like_python_2():
    ns = run_py2("d = {1: 1, 2: 2}\nfor k in d.keys():\n    del d[k]\nn = len(d)\n")
    assert ns["n"] == 0


def test_list_returning_builtins():
    ns = run_py2(
        "z = zip([1, 2], 'ab')\nm = map(str, [1, 2])\nf = filter(None, [0, 1])\nr = range(3)\n"
        "r.append(9)\nzz = zip([1], [2])\nl1 = len(zz)\ns = sum(map(int, '12'))\nxs = list(xrange(2))\n"
    )
    assert ns["z"] == [(1, "a"), (2, "b")] and ns["m"] == ["1", "2"] and ns["f"] == [1]
    assert (ns["r"], ns["l1"], ns["s"], ns["xs"]) == ([0, 1, 2, 9], 1, 3, [0, 1])


def test_map_side_effects_run_eagerly_like_python_2():
    ns = run_py2(
        "log = []\ndef f(x):\n    log.append(x)\n    return x\n"
        "for v in map(f, [1, 2, 3]):\n    snapshot = len(log)\n    break\n"
    )
    assert ns["snapshot"] == 3


def test_sort_cmp_arguments():
    ns = run_py2(
        "a = [3, 1, 2]\na.sort(lambda x, y: cmp(y, x))\n"
        "b = sorted([3, 1, 2], lambda x, y: y - x)\n"
        "c = [3, 1, 2]\nc.sort(cmp=lambda x, y: cmp(x, y), reverse=True)\n"
        "d = sorted(['b', 'a'], cmp=cmp)\ne = [2, 1]\ne.sort()\n"
    )
    assert (ns["a"], ns["b"], ns["c"], ns["d"], ns["e"]) == ([3, 2, 1], [3, 2, 1], [3, 2, 1], ["a", "b"], [1, 2])


def test_builtin_shims_and_module_renames():
    ns = run_py2(
        "import cPickle, sys, types\nimport Queue\n"
        "a = isinstance('x', basestring)\nb = unicode(5)\nc = unichr(65)\nd = long(3)\n"
        "e = reduce(lambda p, q: p + q, [1, 2, 3])\nf = cmp(1, 2)\ng = cmp(2, 2)\n"
        "h = cPickle.loads(cPickle.dumps([1]))\ni = sys.maxint\nj = isinstance(1, types.IntType)\n"
        "k = Queue.Queue\n"
    )
    assert (ns["a"], ns["b"], ns["c"], ns["d"], ns["e"]) == (True, "5", "A", 3, 6)
    assert (ns["f"], ns["g"], ns["h"], ns["i"], ns["j"]) == (-1, 0, [1], 2147483647, True)


def test_a_name_the_file_binds_is_not_shimmed():
    src = "def cmp(a, b):\n    return 7\nx = cmp(1, 2)\n"
    assert "(a > b) - (a < b)" not in translate_source(src).text
    assert run_py2(src)["x"] == 7


# ---- structure: lines, prelude, tabs ----------------------------------------------------------


def test_line_numbers_are_kept_when_a_docstring_hosts_the_prelude():
    src = '"""Doc."""\nimport sys\nx = 5/2\n\nprint "a",\nprint x\ny = `x`\n'
    res = translate_source(src)
    assert res.prelude_line_shift == 0
    assert res.text.count("\n") == src.count("\n")
    assert res.text.splitlines()[2].startswith("x = _py2div(5")


def test_prelude_uses_a_comment_line_before_the_first_statement():
    src = "# a comment\ndef f(a):\n    return a/2\n"
    res = translate_source(src)
    assert res.prelude_line_shift == 0 and res.text.count("\n") == src.count("\n")
    assert res.text.splitlines()[0].endswith("# a comment") and "_py2div" in res.text.splitlines()[0]


def test_prelude_after_future_imports_and_coding_cookie():
    src = "# -*- coding: latin-1 -*-\n\nfrom __future__ import nested_scopes\nx = 3/2\n"
    res = translate_source(src)
    lines = res.text.splitlines()
    assert lines[0] == "# -*- coding: latin-1 -*-" and "__future__" in lines[2] and "_py2div" in lines[2]
    assert res.prelude_line_shift == 0


def test_prelude_adds_one_reported_line_only_when_unavoidable():
    src = "def f(a):\n    return a/2\n"
    res = translate_source(src)
    assert res.prelude_line_shift == 1 and res.text.count("\n") == src.count("\n") + 1


def test_a_file_that_needs_nothing_is_unchanged():
    src = "import os\nx = os.sep\n"
    res = translate_source(src)
    assert res.status == "unchanged" and res.text == src and not res.findings


def test_mixed_tab_indentation_is_normalised_like_python_2():
    ns = run_py2("def f(x):\n        if x:\n\t\treturn 1\n        return 2\nr = f(1)\n")
    assert ns["r"] == 1


def test_crlf_line_endings_survive():
    res = translate_source("x = 5/2\r\nprint x\r\n")
    assert "\r\n" in res.text and "\n" not in res.text.replace("\r\n", "")


def test_unicode_before_an_edit_keeps_offsets_right():
    ns = run_py2("# -*- coding: utf-8 -*-\ns = 'h\u00e9llo'; x = 7/2\n")
    assert ns["x"] == 3


# ---- warnings: uncertain constructs are reported, never silent -----------------------------------


def test_uncertain_constructs_are_warned():
    cases = {
        "exec": "def f():\n    exec 'x = 1'\n",
        "string-exception": "raise 'oops'\n",
        "map-none": "x = map(None, [1], [2, 3])\n",
        "py2-protocol": "class A:\n    def __nonzero__(self):\n        return 0\n",
        "unhashable": "class A:\n    def __eq__(self, o):\n        return 1\n",
        "except-name-scope": "try:\n    pass\nexcept ValueError, e:\n    pass\nprint e\n",
        "removed-api": "import string\nx = string.join(['a'], '')\n",
        "input": "x = input()\n",
        "next": "class A:\n    def next(self):\n        return 1\ny = A().next()\n",
    }
    for cat, src in cases.items():
        assert cat in cats(translate_source(src)), cat


def test_notes_do_not_count_as_warnings():
    res = translate_source("d = {}\nfor k in d.keys():\n    pass\nprint 'a',\n")
    assert not res.warnings
    assert {"dict-order", "print-trailing-comma"} <= set(cats(res, "note"))


def test_unparsable_python_2_construct_is_a_failed_file():
    res = translate_source("def f(a, (b, c)):\n    return a\n")
    assert res.status == "failed" and "syntax" in cats(res)


def test_except_name_not_used_after_is_not_warned():
    assert not cats(translate_source("try:\n    pass\nexcept ValueError, e:\n    print e\n"))


# ---- a larger synthetic generator-like module, imported -----------------------------------------


GEN = """# synthetic generator-shaped module (written for these tests)
import sys

class Grid:
    def __init__(self, w, h):
        self.w = w
        self.h = h
        self.cells = {}

    def fill(self):
        for y in xrange(self.h):
            for x in xrange(self.w):
                self.cells[(x, y)] = (x + y * self.w) / 3

    def total(self):
        t = 0
        for k, v in self.cells.iteritems():
            t = t + v
        return t

    def mean(self):
        return self.total() / len(self.cells)

    def has(self, x, y):
        return self.cells.has_key((x, y))

def run():
    g = Grid(4, 3)
    g.fill()
    out = [g.total(), g.mean(), g.has(1, 1), g.has(9, 9), round(g.total() / 7.0)]
    print "result", out
    return out
"""


def test_generator_shaped_module_imports_and_matches_python_2(tmp_path, capsys):
    src_dir, out_dir = tmp_path / "in", tmp_path / "out"
    src_dir.mkdir()
    (src_dir / "gen_mod.py").write_text(GEN)
    report = py2to3.translate_tree(src_dir, out_dir)
    assert report["summary"]["failed"] == 0 and report["summary"]["warnings"] == 0
    sys.path.insert(0, str(out_dir))
    try:
        mod = importlib.import_module("gen_mod")
        got = mod.run()
    finally:
        sys.path.remove(str(out_dir))
        sys.modules.pop("gen_mod", None)
    # cells = (x + 4y)/3 floored, x in 0..3, y in 0..2: 0,0,0,1 / 1,1,2,2 / 2,3,3,3 sum to 18; 18/12 is 1 (ints)
    assert got == [18, 1, True, False, 3.0]
    assert capsys.readouterr().out == "result [18, 1, True, False, 3.0]\n"


# ---- CLI --------------------------------------------------------------------------------------------


def cli(*argv):
    return subprocess.run(
        [sys.executable, "-I", str(ROOT / "civ4dbg.py"), "py2to3", *map(str, argv)],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=120,
    )


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "in"
    (src / "sub").mkdir(parents=True)
    (src / "good.py").write_text("x = 5/2\nprint x\n")
    (src / "sub" / "warn.py").write_text("def f():\n    exec 'a = 1'\n")
    (src / "notes.txt").write_text("not python")
    return src


def test_cli_writes_tree_and_report(tree, tmp_path):
    out = tmp_path / "out"
    r = cli(tree, out)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (out / "good.py").exists() and (out / "sub" / "warn.py").exists() and not (out / "notes.txt").exists()
    rep = json.loads((out / py2to3.REPORT_NAME).read_text())
    assert rep["summary"]["files"] == 2 and rep["summary"]["warnings"] == 1
    warn = next(f for f in rep["files"] if f["path"] == "sub/warn.py")["warnings"][0]
    assert warn["category"] == "exec" and warn["line"] == 2
    assert "warn.py:2: warning [exec]" in r.stdout


def test_cli_strict_exits_6_on_warnings(tree, tmp_path):
    assert cli(tree, tmp_path / "o1", "--strict").returncode == 6
    assert cli(tree, tmp_path / "o2", "--strict", "--file", "good.py").returncode == 0


def test_cli_dry_run_writes_nothing(tree, tmp_path):
    out = tmp_path / "out"
    r = cli(tree, out, "--dry-run")
    assert r.returncode == 0 and not out.exists() and "nothing written" in r.stdout


def test_cli_single_file_input(tree, tmp_path):
    out = tmp_path / "out"
    assert cli(tree / "good.py", out).returncode == 0
    assert (out / "good.py").exists() and not (out / "sub").exists()


def test_cli_failed_file_exits_1(tmp_path):
    src = tmp_path / "in"
    src.mkdir()
    (src / "bad.py").write_text("def f(a, (b, c)):\n    pass\n")
    r = cli(src, tmp_path / "out")
    assert r.returncode == 1 and "FAILED" in r.stderr


def test_cli_refuses_output_inside_a_git_work_tree(tree):
    target = ROOT / "work" / "py2to3-out"
    r = cli(tree, target)
    assert r.returncode == 2 and "git work tree" in r.stderr
    assert not target.exists()


def test_cli_refuses_output_inside_input(tree):
    assert cli(tree, tree / "out").returncode == 2


def test_cli_missing_input_and_missing_file(tmp_path):
    assert cli(tmp_path / "nope", tmp_path / "o").returncode == 1
    (tmp_path / "in").mkdir()
    assert cli(tmp_path / "in", tmp_path / "o", "--file", "x.py").returncode == 2


def test_in_process_main(tree, tmp_path):
    from civ4dbg.__main__ import main

    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["py2to3", str(tree), str(tmp_path / "o"), "--file", "good.py"]) == 0
