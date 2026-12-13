# AGENTS.md

Short notes for agents that work in this repo.

- Python 3.10+. Runtime code uses the standard library only. Do not add `regex` or any other runtime dependency.
- `src/` layout. The entry point is `redos_hunt.cli:main`.
- Checks before a commit: `ruff check .`, `ruff format --check .`, `mypy src`, `pytest`.
- Tests live in `tests/`. The corpus is `tests/samples/`. To add a case, add a file and a row in `tests/test_corpus.py`.
- Timing tests use relative growth and a noise floor. Do not add asserts on absolute seconds.
- Each length is measured three times and the median is kept. The slope bands are documented in the README; do not change them without updating it.
- A pattern with a lookbehind, `\p{...}`, inline flags or an atomic group is reported in `skipped`, never analysed. Named groups are analysed like ordinary groups.
- Keep the exit codes: 0 clean, 1 confirmed finding, 2 bad path or unreadable file. Never print a Python traceback.
