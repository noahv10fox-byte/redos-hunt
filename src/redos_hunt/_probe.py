"""Child process that measures one pattern and prints one JSON line per length.

This module is internal.  It is started by :mod:`redos_hunt.timing` as
``python -m redos_hunt._probe``.

The child starts from a small set of lengths and grows them until a match takes
long enough to be measured above timer noise.  That keeps the decision relative
to the machine speed instead of depending on absolute seconds.
"""

from __future__ import annotations

import argparse
import json
import re
import time

from .attacks import attack_strings

DEFAULT_BUDGET = 1.0
TARGET_SECONDS = 0.01
STRONG_SECONDS = 0.05
MAX_SAMPLES = 6
GROWTH = 1.3
MAX_LENGTH = 200_000
REPEATS = 3


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def _time_attacks(compiled: re.Pattern[str], pattern: str, length: int) -> float:
    """Slowest median over the attack inputs; each input runs ``REPEATS`` times."""
    slowest = 0.0
    for attack in attack_strings(pattern, length):
        runs: list[float] = []
        for _ in range(REPEATS):
            start = time.perf_counter()
            compiled.search(attack)
            runs.append(time.perf_counter() - start)
        slowest = max(slowest, _median(runs))
    return slowest


def measure(
    pattern: str,
    start_lengths: list[int],
    budget: float = DEFAULT_BUDGET,
) -> list[tuple[int, float]]:
    """Match the attack inputs and return ``(length, seconds)`` samples.

    Stops when a match passes ``budget`` (the caller then reports a timeout), when
    the samples are long enough to judge, or when ``MAX_SAMPLES`` is reached.
    """
    compiled = re.compile(pattern)
    samples: list[tuple[int, float]] = []
    index = 0
    while True:
        if index < len(start_lengths):
            length = start_lengths[index]
        else:
            length = int(samples[-1][0] * GROWTH)
        index += 1
        if length > MAX_LENGTH:
            break
        elapsed = _time_attacks(compiled, pattern, length)
        samples.append((length, elapsed))
        print(json.dumps({"n": length, "t": elapsed}), flush=True)
        if elapsed > budget:
            print(json.dumps({"timed_out_at": length}), flush=True)
            break
        if len(samples) >= MAX_SAMPLES:
            break
        if len(samples) >= 2 and (elapsed >= TARGET_SECONDS or elapsed >= STRONG_SECONDS):
            break
    return samples


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redos_hunt._probe")
    parser.add_argument("--pattern", required=True)
    parser.add_argument("--lengths", required=True)
    parser.add_argument("--budget", type=float, default=DEFAULT_BUDGET)
    args = parser.parse_args(argv)
    lengths = [int(part) for part in args.lengths.split(",") if part.strip()]
    try:
        measure(args.pattern, lengths, args.budget)
    except re.error as exc:
        print(json.dumps({"error": f"bad pattern: {exc}"}), flush=True)
        return 0
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
