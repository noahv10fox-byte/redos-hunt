# redos-hunt

`redos-hunt` reads regular expressions from source code and finds the ones that
can blow up a program with catastrophic backtracking (ReDoS). It looks at the
shape of each pattern first, then tries to slow the pattern down with input
strings it builds on purpose.

One command, no configuration, no runtime dependencies:

```bash
redos-hunt scan src/
```

## Install

```bash
pip install git+https://github.com/noahv10fox-byte/redos-hunt.git
# or, for development:
git clone https://github.com/noahv10fox-byte/redos-hunt.git
cd redos-hunt
pip install -e ".[dev]"
```

Python 3.10 or newer. The package uses only the standard library.

## What it scans

| Input | How a pattern is found |
| --- | --- |
| `.py` | The first string argument of `re.compile`, `re.match`, `re.search`, `re.fullmatch`, `re.split`, `re.findall`, `re.finditer`, `re.sub` and `re.subn` (raw, single or double quoted). |
| `.js`, `.ts` | Regex literals such as `/^[a-z]+$/`, `new RegExp("...")` and `RegExp("...")`. |
| `.txt` | One pattern per line. Blank lines and lines that start with `#` are skipped. |

Binary files, files of 5 MiB or more, and the usual tool folders (`.git`,
`node_modules`, `__pycache__`, `.venv`, ...) are skipped and listed in the
report.

Patterns that use a construction this tool does not model are not analysed.
They are listed in the `skipped` part of the report, with the line and the
reason. See [Skipped constructs](#skipped-constructs).

## Usage

```
redos-hunt scan <path> [--format text|json|sarif] [--only-static] [--budget SECONDS] [--timeout SECONDS]
```

| Flag | Meaning |
| --- | --- |
| `--format text` | Readable report. This is the default. |
| `--format json` | Stable JSON object for scripts and CI. |
| `--format sarif` | SARIF 2.1.0 log for GitHub Code Scanning. |
| `--only-static` | Do not run any regex. Report static findings only. |
| `--budget` | Seconds one match may take before the pattern counts as confirmed. Default `1.0`. |
| `--timeout` | Seconds before the probe process is killed. Default `10.0`. |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | No confirmed findings. Static-only findings and skipped patterns also give `0`. |
| `1` | At least one finding was confirmed by timing. |
| `2` | The path does not exist, a file cannot be read, or the arguments are wrong. |

Errors are printed as one line. A Python traceback is never shown.

## Example

The corpus in `tests/samples/` has eight dangerous patterns and eight safe ones.
Static only:

```
$ redos-hunt scan tests/samples --only-static
vuln_alternation.py:5: suspicious [high] overlapping_alternation
    pattern: ^(a|aa)+$
    why: A repeated group has alternatives that can match the same text, so every alternative is retried at the same position.

vuln_backref.js:1: suspicious [high] backreference_in_loop
    pattern: ^(\w+)\1+$
    why: A backreference is quantified or sits inside a repeat, so the engine searches for every way to split the captured text.

vuln_bounded_nest.txt:1: suspicious [medium] nested_bounded_quantifier
    pattern: ^(?:a{0,5}){0,5}$
    why: A bounded quantifier sits inside another repeated group, so its range is multiplied by the outer count at every position.

vuln_nested.txt:1: suspicious [high] nested_quantifier
    pattern: ^(a+)+$
    why: An unbounded quantifier sits directly inside a group that is repeated without a bound, so the engine can split the same text many ways.

18 files scanned, 11 findings, 0 confirmed, 11 suspicious, 0 skipped
$ echo $?
0
```

With the timing step (numbers depend on the machine), the summary becomes
`18 files scanned, 11 findings, 7 confirmed, 4 suspicious, 0 skipped` and the
exit code is `1`. Two samples stay `suspicious`: the bounded pattern
`(?:a{0,5}){0,5}` does a small fixed amount of work, and `(foo|foobar)+` grows
linearly here, so the timing step does not confirm either one.

JSON:

```json
{
  "schema_version": 1,
  "tool": "redos-hunt",
  "version": "0.7.0",
  "root": "tests/samples/vuln_backref.js",
  "only_static": true,
  "files_scanned": 1,
  "summary": {
    "total": 1,
    "suspicious": 1,
    "confirmed": 0,
    "skipped": 0
  },
  "skipped": [],
  "findings": [
    {
      "file": "vuln_backref.js",
      "line": 1,
      "pattern": "^(\\w+)\\1+$",
      "reason": "backreference_in_loop",
      "severity": "high",
      "status": "suspicious",
      "message": "A backreference is quantified or sits inside a repeat, so the engine searches for every way to split the captured text.",
      "timing": null
    }
  ]
}
```

The key order never changes. `status` is `suspicious` or `confirmed`. `timing`
is `null` with `--only-static`; otherwise it holds `status`, `message` and the
measured `{"length": ..., "seconds": ...}` samples.

A path that does not exist:

```
$ redos-hunt scan nope/missing
redos-hunt: path not found: nope/missing
$ echo $?
2
```

`--format sarif` writes a SARIF 2.1.0 log with one rule per reason and one
result per finding, ready for GitHub Code Scanning. `--fix-hint` adds a
concrete rewrite suggestion to each finding without editing the file.

## Patterns it finds

| Reason | Severity | Vulnerable example | Safe example |
| --- | --- | --- | --- |
| `nested_quantifier` | high | `(a+)+`, `(a+)+b`, `(\w+)+` | `(a+)(b+)` |
| `overlapping_quantifier` | high | `([a-zA-Z]+)+`, `(\d+|\w+)+` | `([a-zA-Z]+)` |
| `repeated_sequence_quantifier` | high | `^(\w+\s?)*$`, `(a+b+)+` | `^(?:ab)+$` |
| `nested_bounded_quantifier` | medium | `(?:a{0,5}){0,5}`, `(a{1,5})+` | `^a{0,5}b{0,5}$` |
| `overlapping_alternation` | high | `(a\|aa)+`, `(a\|a)+` | `^(?:cat\|dog)+$` |
| `common_prefix_alternation` | high | `(foo\|foobar)+` | `^(?:foobar\|foo)$` |
| `backreference_in_loop` | high | `^(\w+)\1+$`, `(a\1)+` | `^(\w+)\1$` |
| `dot_star_backtracking` | medium | `^.*.*=.*$`, `^.*\.py$` | `^.*$` |

Each finding carries `severity` and a one-sentence `message` that says why, in
words, the pattern is risky.

The static pass only reads the shape of the pattern. It never runs it, so it is
safe on untrusted input and `--only-static` is fully deterministic.

## Skipped constructs

Some constructions are not modelled well enough to judge. The scanner does not
ignore them: it lists them in `skipped` with the file, the line and the reason,
and it never sends them to the timing step. With `--format text` the lines start
with `skip:`, and the final summary counts them.

```
$ redos-hunt scan demo --only-static
skip: demo.py:2 (unsupported construct: lookbehind)
1 files scanned, no findings, 1 skipped
$ echo $?
0
```

| Construct | Example | Reason text |
| --- | --- | --- |
| Lookbehind | `(?<=a)b`, `(?<!a)b` | `unsupported construct: lookbehind` |
| Unicode property | `\p{L}+`, `\P{N}+` | `unsupported construct: unicode property` |
| Invalid regex | `(a` | `invalid regex` |

Atomic groups (`(?>...)`) are not skipped: they are analysed as a non-backtracking
boundary. `(?>a+)+` and `(?>a|aa)+` are clean, while a risky shape inside the
group, such as `(?>(a+)+)`, is still reported.

In JSON, every skipped entry has `file`, `line`, `reason` and `pattern`.

## How the timing test works

For each static finding, `redos-hunt` builds inputs from the pattern itself and
measures the match time in a separate Python process. Each input runs three
times and the median is kept; lengths grow adaptively until a match takes at
least 10 ms. The tool compares relative growth with
`log(t2/t1) / log(n2/n1)`:

- below 1.1: the time grows linearly, the pattern stays `suspicious`;
- from 1.1 to 1.4: uncertain, the result is `inconclusive`;
- 1.4 or more: the pattern is `confirmed`.

`--budget` caps one match. `--timeout` caps the whole child process.

## Limits

- **It does not find every ReDoS.** The static pass looks for a fixed set of
  shapes. It does not reason about how the code around the pattern uses it.
- **Static findings are guesses.** The first-character check is conservative:
  `\W` and `\d`-style shorthands, negated classes and empty alternatives are
  treated as possibly overlapping. That is why the timing step exists.
- **Bounded nesting is a warning, not a proof.** `(?:a{0,5}){0,5}` does a bounded
  amount of work, so it stays `suspicious` even when reported.
- **Skipped patterns are not judged.** Lookbehind and Unicode properties
  (`\p{...}`, `\P{...}`) are listed with a reason instead of analysed. Inline
  flags (`(?i)`, `(?i:...)`) and atomic groups (`(?>...)`) are analysed like any
  other pattern. Patterns that do not compile as Python regular expressions are
  listed as `invalid regex` and are not analysed either.
- **The timing step uses Python `re`.** It measures the semantics of the Python
  engine. `.js` and `.ts` patterns are matched with Python rules, so results can
  differ. On Python 3.10, `re` cannot compile atomic groups: they are still
  analysed statically, but the timing step cannot measure them and leaves them
  `suspicious`.
- **Nested repeats can hang longer than the budget.** The child cannot stop a
  running match, because Python `re` holds the interpreter. The parent kill after
  `--timeout` is the hard limit.
- **Only literal patterns are seen.** Patterns built at runtime, loaded from a
  config file, or written as multi-line strings are not extracted.
- **Exit code 1 means confirmed only.** With `--only-static` the tool always exits
  `0`, even when it prints findings.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest
```

CI runs those four commands on Python 3.10, 3.11 and 3.12, on fixed
`ubuntu-22.04` and `ubuntu-24.04` images. Tests must stay above 85 % coverage.

## License

MIT. See `LICENSE`.
