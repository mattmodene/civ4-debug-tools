# Python 2 to 3 translation (`civ4dbg py2to3`)

**Purpose**: What the `py2to3` command does, what it guarantees and does not, the constructs it reports as uncertain, and the workflow for running a Civ4 mod's Python 2.4 map generators under Python 3.
**Last Updated**: 2026-11-28
**Authors**: Matt Modene ([@mattmodene](https://github.com/mattmodene))

---

Civ4 embeds Python 2.4, so a mod's map scripts (for example Caveman2Cosmos's `PrivateMaps`) do not parse under Python 3. `py2to3` writes a Python 3 copy of such a source tree, to a directory you choose, that keeps Python 2 runtime behaviour where that can be established and reports where it cannot. It is not `2to3`: `2to3` produces idiomatic Python 3 and accepts behaviour changes (classic division becomes true division). This tool does the opposite. `lib2to3` is also gone from Python 3.13, and the tool must run on 3.11 and later with the standard library only, so it uses its own Python 2 lexer plus `ast`.

This repository never contains a mod's source. The command reads paths you give it and writes outside any git work tree (it refuses otherwise). The tests use synthetic Python 2 samples written for them.

## Usage

    python3 -I civ4dbg.py py2to3 INPUT_DIR OUTPUT_DIR [--file REL ...] [--dry-run] [--strict] [--report PATH] [-v]

- `INPUT_DIR`: a directory (searched recursively for `*.py`) or one `.py` file. Other files are not copied.
- `OUTPUT_DIR`: created if absent. Refused when it is inside a git work tree or inside the input, or the input inside it (exit 2). A `py2to3-report.json` is written there unless `--report` says otherwise.
- `--file REL` (repeatable): translate only that path, relative to `INPUT_DIR`.
- `--dry-run`: translate and report, write nothing (a report only if `--report` is given).
- `--strict`: exit 6 if any file has a warning.
- `-v`: also print notes.

Exit codes: 0 done; 1 a file could not be translated into parsable Python 3, or the input is missing; 2 usage error, refused location or unknown `--file`; 6 `--strict` and at least one warning. Warnings print as `path:line: warning [category] message`; the JSON report holds, per file, `status` (`translated`, `unchanged`, `failed`), `warnings`, `notes`, the helpers injected and `prelude_line_shift`.

## How it works

1. Pass A, lexical: `<>` to `!=`, `10L` to `10`, `0755` to `0o755`, backticks to `repr(...)`.
2. Pass B, statements Python 3 cannot parse: `print` (all forms below), `exec`, `raise E, x[, tb]`, `except E, e`.
3. Pass C, on the `ast` of the result: edits are made as insertions and token replacements at `ast` positions, so formatting, comments and line numbers are kept and nested rewrites compose.
4. The helpers a file needs are attached as a single line of `;`-separated statements, so a translated file is self-contained (no import path needed). The line is appended to the docstring or `__future__` import line, else placed on the first blank or comment line before the first statement, else put in front of the first statement when that is a simple statement. Only when none of those is possible is one line inserted; `prelude_line_shift` is then 1 and every line number below it moves by one. The common case is shift 0.

## What is translated, and how it is tested

All of this is in `tests/test_py2to3.py`, with expected values written by hand as Python 2.4 gives them.

| Python 2 | Translation | Notes |
|---|---|---|
| `a / b` and `a /= b` | `_py2div(a, b)` | `a // b` when both are `int` (including `bool`), else `a / b`. `5/2` is 2, `-7/2` is -4, `7/-2` is -4, `5.0/2` is 2.5. `//` is untouched. Files with `from __future__ import division` are left alone. `/=` is rewritten only for a name, attribute chain or constant-index subscript target (the target is evaluated twice otherwise); any other target is warned and left as true division |
| `round(x[, n])` | `_py2round` | Half away from zero, returns a float, by the pre-2.7 scale/floor/unscale method. This reproduces Python 2.4 as recalled from its published algorithm; it has not been checked against the game's interpreter |
| `print ...` | `print(...)` | `print`, `print a, b`, `print >>f, a`, `print >>f`, `print a,` (becomes `end=" "`), `print (a, b)` (prints the tuple, as Python 2 did), one-line `if x: print a; print b` |
| `xrange` | `range` | |
| `d.has_key(k)` | `d.__contains__(k)` | Same result for dicts, no operator-precedence risk; a class that defines its own `has_key` is not handled |
| `d.iteritems()` etc. | `d.items()` etc. | A view, iterated once |
| `d.keys()`, `.values()`, `.items()` | `list(...)` copy | Python 2 returned a list: snapshot while the loop mutates the dict, indexing, `.sort()`. Skipped when the result is passed straight to `list`, `sorted`, `sum`, `len` and similar |
| `map`, `filter`, `zip`, `range` | wrapped in `list(...)` | Lists in Python 2; a `map` with side effects ran to completion first. Not wrapped for `for` loops over `range`, or when passed to `list`, `sorted`, `sum`, `min`, `max`, `tuple`, `set`, `dict`, `.join` |
| `x.sort(f)`, `sorted(x, f)`, `cmp=f` | `key=cmp_to_key(f)` | |
| `it.next()` | `next(it)` | Not done (warned) in a file that defines its own `next` method |
| `except E, e:` | `except E as e:` | |
| `raise E, "text"` | `raise E("text")` | A non-literal argument goes through a helper so a tuple is spread like Python 2 (`raise E, (a, b)` is `E(a, b)`). `raise E, x, tb` gets `.with_traceback(tb)` |
| `<>`, `10L`, `0755`, `` `x` `` | `!=`, `10`, `0o755`, `repr(x)` | |
| `basestring`, `unicode`, `unichr`, `long`, `cmp`, `reduce`, `reload`, `raw_input`, `file`, `apply`, `intern`, `StandardError` | prelude definitions | Only when the file uses the name and never binds it |
| `sys.maxint` | `2147483647` | The 32-bit Python 2.4 value (note) |
| `types.StringType` etc., `itertools.izip/imap/ifilter`, `os.getcwdu` | builtin equivalents | |
| `import cPickle`, `Queue`, `ConfigParser`, `__builtin__`, `copy_reg`, `repr`, `Tkinter`, `thread` | `import pickle as cPickle` etc. | Aliased so every use keeps working |
| mixed tab and space indentation | tabs expanded to 8-column stops | Python 2's rule (note) |

The tests also import a synthetic generator-shaped module from a translated directory and check its numbers against hand-computed Python 2 results, and drive the command line (exit codes, `--strict`, `--dry-run`, git refusal).

## Reported as uncertain (warnings)

These are translated or left in place, and named in the report with category and line. `--strict` fails on them.

- `division`: a `/=` target that is not simple, or an operator the tool could not locate.
- `exec`: the statement becomes a call, but in Python 3 `exec` in a function cannot create or change that function's locals.
- `string-exception`: `raise "text"` and `except "text"` (legal in 2.4) fail in Python 3.
- `except-name-scope`: the `except` variable is used after the block; Python 3 deletes it.
- `py2-protocol`: a class defines `next`, `__nonzero__`, `__cmp__`, `__div__`/`__rdiv__`/`__idiv__`, `__getslice__` and friends, `__unicode__`; Python 3 ignores or renames them, and some changes (truthiness, ordering) are silent.
- `unhashable`: `__eq__` or `__cmp__` without `__hash__` makes instances unhashable in Python 3.
- `map-none`: `map(None, a, b)` pads in Python 2.
- `removed-api`: removed modules (`StringIO`, `urllib`, `sets`, `md5`, ...), `string.join`-style functions, `execfile`, `coerce`, `buffer`, `types.ClassType`.
- `input`: Python 2 `input()` evaluates.
- `implicit-relative-import`: inside a package, `import sibling` found a sibling in Python 2.
- `sort-cmp`, `print`, `raise`, `except-target`, `backtick`, `ur-string`, `encoding`: forms the tool did not recognise, left unchanged or re-encoded.
- `syntax`, `internal`: the result does not parse; the file is `failed` and the output holds the partial translation.

## Not guaranteed, and mostly not detectable

Notes (`-v`) mark the first two; the rest are never reported per site.

- **Dict and set iteration order.** Python 2 iterates in hash order, Python 3 in insertion order. If a generator's output depends on the order (an RNG drawn once per key, "first match wins" over a dict), the translated run can differ and no translation can fix it. The tool lists the dict-view call sites in one note per file.
- `print x,` spacing: only a later write that is not another print can differ.
- `filter` over a `str` or tuple returned that type in Python 2; the translation returns a list.
- **Floats as text**: Python 2.4 `str(1.0/3)` is `0.333333333333` (12 digits); Python 3 prints the shortest round-trip form. Output that formats floats as text, or uses it as a key, differs.
- **`str` is bytes in Python 2**: non-ASCII bytes, `chr`/`ord` above 127, `.decode`/`.encode`, binary-mode files and `%` formatting of bytes are not modelled.
- Old-style classes, `__slots__`, `type()` results, `hash()` values and `id()` ordering.
- Comparing values of different types (`None < 1`) works in Python 2 and raises `TypeError` in Python 3. That fails loudly, not silently.
- Extension modules and game API objects (`CyMap`, `CyGlobalContext`, ...) do not exist outside the game; a harness must supply them.
- The prelude is one line. A traceback through a helper shows `<string>` for its frame.

## Workflow: running a real generator under the c2c-map-scripts harness

1. Translate the installed generators, to a directory outside every repository:

        python3 -I civ4dbg.py py2to3 "/path/to/mod/PrivateMaps" /path/to/py3-generators --strict

   Read the printed warnings and `/path/to/py3-generators/py2to3-report.json`. Without `--strict`, exit 0 means every file parsed; with it, exit 6 means at least one construct is uncertain and the report says where. Translate the directory holding any helper module the generator imports (for example `CvMapGeneratorUtil.py`) the same way, to the same or a second output directory.

2. Point the harness at the output (the mod's translated directory first, helper directories after it):

        python3 -I tools/harness --profile Tectonics --generators-dir /path/to/py3-generators --out census.json

   Run that from the `c2c-map-scripts` checkout (the harness and its flags are documented there). It imports the module from that directory for the run only.

Treat a run as faithful only to the degree the report shows no warning in the code paths that executed, and keep the dict-order caveat above in mind when comparing against what the game produced.

Compatibility: the command is additive. It does not change the other commands, their exit codes (code 6 is new and used only by `py2to3 --strict`) or the console protocol.
