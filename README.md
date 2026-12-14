# redos-hunt

`redos-hunt` reads regular expressions from source code and finds the ones that can
blow up a program with catastrophic backtracking (ReDoS). It looks at the shape of
each pattern first, then tries to slow the pattern down with input strings it builds
on purpose.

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
`node_modules`, `__pycache__`, `.venv`, ...) are skipped and listed in the report.

Patterns that use a construction this tool does not model are not analysed. They
are listed in the `skipped` part of the report, with the line and the reason. See
[Skipped constructs](#skipped-constructs).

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

vuln_dotstar.js:1: suspicious [medium] dot_star_backtracking
    pattern: ^.*.*=.*$
    why: `.*` is followed by a part that can fail, so the engine retries every split of the input before it gives up.

vuln_nested.txt:1: suspicious [high] nested_quantifier
    pattern: ^(a+)+$
    why: An unbounded quantifier sits directly inside a group that is repeated without a bound, so the engine can split the same text many ways.

vuln_prefix.ts:3: suspicious [high] common_prefix_alternation
    pattern: ^(foo|foobar)+$
    why: A repeated group has alternatives that share a literal prefix, so the engine tries the short branch again at every position of the long one.

vuln_repeat_group.py:5: suspicious [high] nested_quantifier
    pattern: ^(a+)+b
    why: An unbounded quantifier sits directly inside a group that is repeated without a bound, so the engine can split the same text many ways.

vuln_sequence.ts:3: suspicious [high] repeated_sequence_quantifier
    pattern: ^(\w+\s?)*$
    why: A repeated group contains a sequence with another unbounded quantifier, so the same text can be divided in many ways.

18 files scanned, 11 findings, 0 confirmed, 11 suspicious, 0 skipped
$ echo $?
0
```

With the timing step (numbers depend on the machine):

```
$ redos-hunt scan tests/samples
vuln_alternation.py:5: confirmed [high] overlapping_alternation
    pattern: ^(a|aa)+$
    why: A repeated group has alternatives that can match the same text, so every alternative is retried at the same position.
    timing: time grew about 478.8x while the input grew 1.72x (lengths 18..31, slope 13.16)

vuln_backref.js:1: confirmed [high] backreference_in_loop
    pattern: ^(\w+)\1+$
    why: A backreference is quantified or sits inside a repeat, so the engine searches for every way to split the captured text.
    timing: time grew about 18.5x while the input grew 5.20x (lengths 1600..8320, slope 1.88)
...
18 files scanned, 11 findings, 7 confirmed, 4 suspicious, 0 skipped
$ echo $?
1
```

Two samples stay `suspicious`: the bounded pattern `(?:a{0,5}){0,5}` does a small
fixed amount of work, and `(foo|foobar)+` grows linearly here, so the timing step
does not confirm either one.

JSON:

```json
{
  "schema_version": 1,
  "tool": "redos-hunt",
  "version": "0.4.0",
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

The key order never changes. `status` is `suspicious` or `confirmed`. `timing` is
`null` with `--only-static`; otherwise it holds `status`, `message` and the measured
`{"length": ..., "seconds": ...}` samples.

A path that does not exist:

```
$ redos-hunt scan nope/missing
redos-hunt: path not found: nope/missing
$ echo $?
2
```

## SARIF and GitHub Code Scanning

`--format sarif` writes a SARIF 2.1.0 log. It has one rule per reason and one
result per finding, with the file, the line and the rule id. `high` maps to
`error`, `medium` to `warning` and `low` to `note`.

```bash
redos-hunt scan . --format sarif > redos-hunt.sarif
```

One result looks like this:

```json
[
  {
    "ruleId": "backreference_in_loop",
    "ruleIndex": 5,
    "level": "error",
    "message": {
      "text": "A backreference is quantified or sits inside a repeat, so the engine searches for every way to split the captured text. Pattern: ^(\\w+)\\1+$. Status: suspicious."
    },
    "locations": [
      {
        "physicalLocation": {
          "artifactLocation": {
            "uri": "vuln_backref.js",
            "uriBaseId": "%SRCROOT%"
          },
          "region": {
            "startLine": 1
          }
        }
      }
    ],
    "properties": {
      "pattern": "^(\\w+)\\1+$",
      "severity": "high",
      "status": "suspicious"
    }
  }
]
```

The `uriBaseId` is `%SRCROOT%`, which GitHub Code Scanning resolves against the
repository root.

A workflow that uploads the log:

```yaml
name: redos
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/noahv10fox-byte/redos-hunt.git
      - run: redos-hunt scan . --format sarif > redos-hunt.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: redos-hunt.sarif
```

`continue-on-error` keeps the upload step in the run when exit code 1 appears.
`if: always()` uploads the log even when the scan step failed. Alerts then show
under **Security → Code scanning**. Code Scanning needs a public repository or
GitHub Advanced Security on a private one.

## Fix hints

`--fix-hint` adds a concrete rewrite suggestion to each finding. It never edits
the file; it only prints the suggestion.

```
$ redos-hunt scan tests/samples/vuln_nested.txt --only-static --fix-hint
vuln_nested.txt:1: suspicious [high] nested_quantifier
    pattern: ^(a+)+$
    why: An unbounded quantifier sits directly inside a group that is repeated without a bound, so the engine can split the same text many ways.
    fix: Collapse the nested repeat into one: (a+)+ -> a+.

1 files scanned, 1 findings, 0 confirmed, 1 suspicious, 0 skipped
```

## Patterns it finds


| Reason | Severity | Vulnerable example | Safe example | Why it is dangerous |
| --- | --- | --- | --- | --- |
| `nested_quantifier` | high | `(a+)+`, `(a+)+b`, `(\w+)+` | `(a+)(b+)` | A repeat sits inside another repeat over the same text. Every way to split the run is tried. |
| `overlapping_quantifier` | high | `([a-zA-Z]+)+`, `(\d+|\w+)+` | `([a-zA-Z]+)` | A quantifier repeats a group that overlaps with another part of the same group, so the same text can be split in more than one way. |
| `repeated_sequence_quantifier` | high | `^(\w+\s?)*$`, `(a+b+)+` | `^(?:ab)+$` | A repeated group holds a sequence that has another unbounded repeat, so the text can be divided in many ways. |
| `nested_bounded_quantifier` | medium | `(?:a{0,5}){0,5}`, `(a{1,5})+` | `^a{0,5}b{0,5}$` | A bounded repeat sits inside a repeated group. The range is multiplied at every position. |
| `overlapping_alternation` | high | `(a\|aa)+`, `(a\|a)+` | `^(?:cat\|dog)+$` | The branches of a repeated group start with the same text, so each branch is retried at the same position. |
| `common_prefix_alternation` | high | `(foo\|foobar)+` | `^(?:foobar\|foo)$` | The branches share a literal prefix, so the engine tries the short branch again at every position of the long one. |
| `backreference_in_loop` | high | `^(\w+)\1+$`, `(a\1)+` | `^(\w+)\1$` | A backreference is quantified or sits inside a repeat, so every split of the captured text is searched. |
| `dot_star_backtracking` | medium | `^.*.*=.*$`, `^.*\.py$` | `^.*$` | `.*` is followed by a part that can fail, so the engine moves the split point back one character at a time. |

Each finding carries `severity` and a one-sentence `message` that says why, in
words, the pattern is risky.

The static pass only reads the shape of the pattern. It never runs it, so it is
safe on untrusted input and `--only-static` is fully deterministic.

## Skipped constructs

Some constructions are not modelled well enough to judge. The scanner does not
ignore them: it lists them in `skipped` with the file, the line and the reason, and
it never sends them to the timing step. With `--format text` the lines start with
`skip:`, and the final summary counts them.

```
$ redos-hunt scan demo --only-static
skip: demo.py:2 (unsupported construct: inline flags)
skip: demo.py:3 (unsupported construct: lookbehind)
1 files scanned, no findings, 2 skipped
$ echo $?
0
```

The constructs are:

| Construct | Example | Reason text |
| --- | --- | --- |
| Lookbehind | `(?<=a)b`, `(?<!a)b` | `unsupported construct: lookbehind` |
| Unicode property | `\p{L}+`, `\P{N}` | `unsupported construct: unicode property` |
| Inline flags | `(?i)abc`, `(?i:abc)` | `unsupported construct: inline flags` |
| Atomic group | `(?>a+)` | `unsupported construct: atomic group` |
| Invalid regex | `(a` | `invalid regex` |

In JSON, every entry has `file`, `line`, `reason` and `pattern`:

```json
{
  "summary": {"total": 0, "suspicious": 0, "confirmed": 0, "skipped": 2},
  "skipped": [
    {"file": "demo.py", "line": 2, "reason": "unsupported construct: inline flags", "pattern": "(?i)^(a+)+$"},
    {"file": "demo.py", "line": 3, "reason": "unsupported construct: lookbehind", "pattern": "(?<=a)(a+)+b"}
  ]
}
```

## How the timing test works

For each static finding, `redos-hunt` builds attack strings from the pattern
itself and measures the match time. A pattern is only confirmed when the time grows
faster than the input.

1. **Attack strings.** The tool reads the literal characters and character classes
   of the pattern and builds inputs such as `aaaa...!`: a long run of a character
   the pattern can match, then one character it cannot match, so the whole match
   fails at the end. A run of a multi-character literal is repeated too
   (`foobarfoobar...!`), and a character that the pattern cannot match at all is
   used as a second family, which is what makes `.*`-style patterns retry every
   split.
2. **Separate process.** Each pattern is measured in a child process
   (`python -m redos_hunt._probe`). The parent uses
   `subprocess.run(..., timeout=...)`. If the child does not finish in time, it is
   killed and the pattern counts as confirmed.
3. **Three runs, median.** Every attack string is matched three times and the
   median is kept. The slowest median across the attack strings is the sample for
   that length, so a short stall of the machine does not move the result.
4. **Adaptive lengths.** The child starts at a few lengths and grows them by 30 %
   until a match takes at least 10 ms. Exponential shapes start at 18/21/24
   characters; `.*` shapes and backreference shapes start at 1600/3200/6400 and stay
   on that profile. A slow laptop and a fast CI machine take the same decision; only
   the sample lengths differ.
5. **Relative growth.** Samples below 4 ms are treated as timer noise. For the other
   pairs the tool computes `log(t2/t1) / log(n2/n1)` and keeps the steepest value:
   - below 1.1: the time grows linearly, the pattern stays `suspicious`;
   - from 1.1 to 1.4: the result is uncertain, so it stays `inconclusive` and the
     message says so instead of calling the pattern safe;
   - 1.4 or more: the time grows faster than the input and the pattern is
     confirmed.

`--budget` caps one match. `--timeout` caps the whole child process. Both are
generous by design: the tool compares growth, not absolute seconds.

## How to add a new rule

Every rule is a reason code with metadata and one check. The steps, with the real
symbols:

1. **Name it.** In `src/redos_hunt/static.py`, add a constant such as
   `MY_RULE: Final = "my_rule"`, then add it to `REASON_ORDER`, `SEVERITY` and `WHY`.
   `WHY` holds the one-sentence reason that users see, so write it in words.
2. **Write the check.** Add a helper next to the others (for example
   `_has_my_shape(node)`) and call `_add(found, MY_RULE)` from `_visit` in the
   branch that owns the node: `REPEAT` for anything about a repeat, `SEQ` for
   anything about neighbours.
3. **Test the rule alone.** Add two rows to `CASES` in `tests/test_static.py`: one
   vulnerable pattern with your reason, and a similar safe pattern with `[]`. Add a
   severity assert if the rule is not `high`.
4. **Add the corpus pair.** Write `tests/samples/vuln_<name>.{txt,py,js,ts}` and
   `tests/samples/safe_<name>.{txt,py,js,ts}` by hand. Put one pattern per line in a
   `.txt` file, or a real `re.compile(...)` / `/.../ ` inside a small source file.
   Add the vulnerable file, its line and the reason to `VULNERABLE` in
   `tests/test_corpus.py`, the safe file to `SAFE_FILES`, and the vulnerable file to
   `CONFIRMED` if the timing step proves it.
5. **Pick a length profile only if needed.** If the shape needs long inputs to show
   growth (like `.*` or backreferences), add its reason to `POLYNOMIAL_REASONS` in
   `src/redos_hunt/timing.py`. Otherwise the exponential profile is used.
6. **Document it.** Add a row to the table in this README: reason, severity,
   vulnerable example, safe example, why.
7. **Check it.** Run `ruff check .`, `ruff format --check .`, `mypy src` and
   `pytest`. All four must pass, and coverage must stay above 85 %.

## Limits

- **It does not find every ReDoS.** The static pass looks for a fixed set of shapes.
  It does not reason about how the code around the pattern uses it, so a pattern
  that is only dangerous with a specific prefix is missed.
- **Static findings are guesses.** The first-character check is conservative: `\W`
  and `\d`-style shorthands, negated classes and alternatives that can match an
  empty string are all treated as possibly overlapping. `.*` before a literal is
  flagged even when it sits in a fully anchored pattern that cannot fail. Common
  prefixes are flagged even when the branches cannot be composed ambiguously:
  `(foo|foobar)+` is reported as high, but it grows linearly here, so the timing step
  leaves it `suspicious`. That is why the timing step exists.
- **Bounded nesting is a warning, not a proof.** `(?:a{0,5}){0,5}` does a bounded
  amount of work, so it stays `suspicious` even when reported.
- **Skipped patterns are not judged.** Lookbehind, `\p{...}`, inline
  flags and atomic groups are listed with a reason instead of analysed. A dangerous
  pattern that uses `(?i)` is not reported as a finding. Patterns that do not
  compile as Python regular expressions are listed as `invalid regex` and are
  not analysed either.
- **The timing step uses Python `re`.** It measures the semantics of the Python
  engine. `.js` and `.ts` patterns are matched with Python rules, so results can
  differ: JavaScript `\w` is ASCII-only, Java and .NET have other classes, and
  PCRE has atomic groups and possessive quantifiers that remove the risk. Treat a
  result for another engine as a hint, not a proof.
- **Nested repeats can hang longer than the budget.** The child cannot stop a
  running match, because Python `re` holds the interpreter. The parent kill after
  `--timeout` is the hard limit. Do not scan code you do not trust with a very high
  `--timeout`.
- **Only literal patterns are seen.** Patterns built at runtime, loaded from a
  config file, or written as multi-line strings are not extracted. `.py` coverage
  is limited to the `re.*` calls listed above.
- **Exit code 1 means confirmed only.** With `--only-static` the tool always exits
  `0`, even when it prints findings. CI that wants to fail on suspicious patterns
  must read `--format json` and look at `summary.suspicious`.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest
```

CI runs those four commands on Python 3.10, 3.11 and 3.12, on fixed `ubuntu-22.04`
and `ubuntu-24.04` images. Tests must stay above 85 % coverage.

## Publicar una versión

1. Update the version in `pyproject.toml` and `src/redos_hunt/__init__.py`.
2. Add a section to `CHANGELOG.md`.
3. Commit and push to `main`.
4. Create and push a tag: `git tag v0.2.0 && git push origin v0.2.0`.
5. The `release.yml` workflow checks that the tag matches `pyproject.toml`,
   builds wheel and sdist, and uploads them to the GitHub release.

## License


MIT. See `LICENSE`.
