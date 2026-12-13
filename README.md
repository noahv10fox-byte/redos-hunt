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

## Usage

```
redos-hunt scan <path> [--format text|json] [--only-static] [--budget SECONDS] [--timeout SECONDS]
```

| Flag | Meaning |
| --- | --- |
| `--format text` | Readable report. This is the default. |
| `--format json` | Stable JSON object for scripts and CI. |
| `--only-static` | Do not run any regex. Report static findings only. |
| `--budget` | Seconds one match may take before the pattern counts as confirmed. Default `1.0`. |
| `--timeout` | Seconds before the probe process is killed. Default `10.0`. |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | No confirmed findings. Static-only findings also give `0`. |
| `1` | At least one finding was confirmed by timing. |
| `2` | The path does not exist, a file cannot be read, or the arguments are wrong. |

Errors are printed as one line. A Python traceback is never shown.

## Example

The corpus in `tests/samples/` has four dangerous patterns and four safe ones.
Static only:

```
$ redos-hunt scan tests/samples --only-static
vuln_alternation.py:5: suspicious [high] overlapping_alternation
    pattern: ^(a|aa)+$
    why: A repeated group has alternatives that can match the same text, so every alternative is retried at the same position.

vuln_dotstar.js:1: suspicious [medium] dot_star_backtracking
    pattern: ^.*.*=.*$
    why: `.*` is followed by a part that can fail, so the engine retries every split of the input before it gives up.

vuln_nested.txt:1: suspicious [high] nested_quantifier
    pattern: ^(a+)+$
    why: An unbounded quantifier sits directly inside a group that is repeated without a bound, so the engine can split the same text many ways.

vuln_sequence.ts:3: suspicious [high] repeated_sequence_quantifier
    pattern: ^(\w+\s?)*$
    why: A repeated group contains a sequence with another unbounded quantifier, so the same text can be divided in many ways.

8 files scanned, 4 findings, 0 confirmed, 4 suspicious
$ echo $?
0
```

With the timing step (numbers depend on the machine):

```
$ redos-hunt scan tests/samples
vuln_alternation.py:5: confirmed [high] overlapping_alternation
    pattern: ^(a|aa)+$
    why: A repeated group has alternatives that can match the same text, so every alternative is retried at the same position.
    timing: time grew about 491.3x while the input grew 1.72x (lengths 18..31)

vuln_dotstar.js:1: confirmed [medium] dot_star_backtracking
    pattern: ^.*.*=.*$
    why: `.*` is followed by a part that can fail, so the engine retries every split of the input before it gives up.
    timing: time grew about 15.6x while the input grew 4.00x (lengths 1600..6400)
...
8 files scanned, 4 findings, 4 confirmed, 0 suspicious
$ echo $?
1
```

JSON:

```json
{
  "schema_version": 1,
  "tool": "redos-hunt",
  "version": "0.1.0",
  "root": "tests/samples",
  "only_static": true,
  "files_scanned": 8,
  "summary": {
    "total": 4,
    "suspicious": 4,
    "confirmed": 0
  },
  "skipped": [],
  "findings": [
    {
      "file": "vuln_alternation.py",
      "line": 5,
      "pattern": "^(a|aa)+$",
      "reason": "overlapping_alternation",
      "severity": "high",
      "status": "suspicious",
      "message": "A repeated group has alternatives that can match the same text, so every alternative is retried at the same position.",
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

## Patterns it finds

| Reason | Severity | Example | Why it is dangerous |
| --- | --- | --- | --- |
| `nested_quantifier` | high | `(a+)+`, `(\w+)+`, `(a*)*` | A repeat sits inside another repeat over the same text. Every way to split the run of `a`s is tried, so the work grows exponentially. |
| `repeated_sequence_quantifier` | high | `^(\w+\s?)*$` | A repeated group holds a sequence that has another unbounded repeat. The engine can divide the same text between the parts in many ways. |
| `overlapping_alternation` | high | `(a|aa)+` | The branches of a repeated group start with the same text, so each branch is retried at the same position. |
| `dot_star_backtracking` | medium | `^.*.*=.*$` | `.*` is followed by a part that can fail. If the tail does not match, the engine moves the split point of `.*` back one character at a time. |

Each finding carries `severity` and a one-sentence `message` that says why, in
words, the pattern is risky.

The static pass only reads the shape of the pattern. It never runs it, so it is
safe on untrusted input and `--only-static` is fully deterministic.

## How the timing test works

For each static finding, `redos-hunt` builds attack strings from the pattern
itself and measures the match time. A pattern is only confirmed when the time grows
faster than the input.

1. **Attack strings.** The tool reads the literal characters and character classes
   of the pattern and builds inputs such as `aaaa...!`: a long run of a character
   the pattern can match, then one character it cannot match, so the whole match
   fails at the end. A second family of inputs repeats a character that is *not* in
   the pattern, which is what makes `.*`-style patterns retry every split.
2. **Separate process.** Each pattern is measured in a child process
   (`python -m redos_hunt._probe`). The parent uses
   `subprocess.run(..., timeout=...)`. If the child does not finish in time, it is
   killed and the pattern counts as confirmed.
3. **Adaptive lengths.** The child starts at a few lengths (18/21/24 characters for
   exponential shapes, 1600/3200/6400 for `.*` shapes) and grows them by 30 % until
   a match takes at least 10 ms. A slow laptop and a fast CI machine therefore take
   the same decision; only the sample lengths differ.
4. **Relative growth.** Samples below 4 ms are treated as timer noise. For the other
   pairs the tool computes `log(t2/t1) / log(n2/n1)`. Linear work gives about 1.0;
   a value of 1.4 or more means the time grows non-linearly and the pattern is
   confirmed.

`--budget` caps one match. `--timeout` caps the whole child process. Both are
generous by design: the tool compares growth, not absolute seconds.

## Limits

- **It does not find every ReDoS.** The static pass looks for a fixed set of shapes.
  It does not reason about backreferences, lookbehind, anchors inside branches, or
  patterns that are only dangerous with a specific prefix. A pattern that is
  vulnerable only because of the surrounding code is missed.
- **Static findings are guesses.** The first-character check is conservative: `\W`
  and `\d`-style shorthands, negated classes and alternatives that can match an
  empty string are all treated as possibly overlapping. `.*` before a literal is
  flagged even when it sits in a fully anchored pattern that cannot fail. That is
  why `dot_star_backtracking` has medium severity: it needs the timing step to
  become a real finding.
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

## License

MIT. See `LICENSE`.
