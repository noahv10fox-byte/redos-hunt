"""Measure how the match time grows with the input length.

Each measurement runs in its own Python process so that a slow or hanging match
can be killed.  ``subprocess.run(..., timeout=...)`` is the hard limit; inside
the child, a match that passes the budget stops the series early.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

DEFAULT_BUDGET: Final = 1.0
DEFAULT_TIMEOUT: Final = 10.0
# A pair of samples below this many seconds is treated as timer noise.
MIN_SECONDS: Final = 0.004
# log(time ratio) / log(length ratio).  Linear growth gives 1.0.
MIN_SLOPE: Final = 1.4
# Slopes between this value and MIN_SLOPE are reported as uncertain, not safe.
LINEAR_SLOPE: Final = 1.1

LENGTH_PROFILES: Final[dict[str, tuple[int, ...]]] = {
    "exponential": (18, 21, 24),
    "polynomial": (1600, 3200, 6400),
}

Samples = tuple[tuple[int, float], ...]


@dataclass(frozen=True)
class TimingResult:
    """Outcome of one timing probe."""

    status: str  # "confirmed", "inconclusive" or "error"
    message: str
    samples: Samples = ()
    timed_out_at: int | None = None


POLYNOMIAL_REASONS: Final = frozenset({"dot_star_backtracking", "backreference_in_loop"})


def profile_for(reason: str) -> str:
    """Pick a length profile for a static reason."""
    return "polynomial" if reason in POLYNOMIAL_REASONS else "exponential"


def growth_slope(samples: Samples) -> float | None:
    """Return the steepest slope between two samples above the noise floor."""
    best: float | None = None
    for (length_one, time_one), (length_two, time_two) in zip(samples, samples[1:], strict=False):
        if time_one <= 0.0 or time_two < MIN_SECONDS:
            continue
        if length_two <= length_one:
            continue
        slope = math.log(time_two / time_one) / math.log(length_two / length_one)
        if best is None or slope > best:
            best = slope
    return best


def is_superlinear(samples: Samples) -> bool:
    """True when the measured time grows faster than the input length."""
    slope = growth_slope(samples)
    return slope is not None and slope >= MIN_SLOPE


def judge(samples: Samples, timed_out_at: int | None = None) -> TimingResult:
    """Turn a set of measurements into a result."""
    if timed_out_at is not None:
        return TimingResult(
            status="confirmed",
            message=f"the match did not finish inside the time budget at length {timed_out_at}",
            samples=samples,
            timed_out_at=timed_out_at,
        )
    if len(samples) < 2:
        return TimingResult(
            status="inconclusive",
            message="not enough measurements to compare",
            samples=samples,
        )
    slope = growth_slope(samples)
    if slope is None:
        return TimingResult(
            status="inconclusive",
            message="no pair of samples is above the timer noise floor",
            samples=samples,
        )
    if slope >= MIN_SLOPE:
        first_length, first_time = samples[0]
        last_length, last_time = samples[-1]
        growth = last_time / first_time if first_time > 0 else 0.0
        length_growth = last_length / first_length if first_length > 0 else 1.0
        return TimingResult(
            status="confirmed",
            message=(
                f"time grew about {growth:.1f}x while the input grew "
                f"{length_growth:.2f}x (lengths {first_length}..{last_length}, "
                f"slope {slope:.2f})"
            ),
            samples=samples,
        )
    if slope >= LINEAR_SLOPE:
        return TimingResult(
            status="inconclusive",
            message=(
                "time grew faster than linear but not enough to confirm "
                f"(slope {slope:.2f}, needs {MIN_SLOPE:.1f})"
            ),
            samples=samples,
        )
    return TimingResult(
        status="inconclusive",
        message=f"time grew about linearly with the input (slope {slope:.2f})",
        samples=samples,
    )


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parent.parent)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_dir + (os.pathsep + existing if existing else "")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


def parse_output(raw: object) -> tuple[Samples, int | None]:
    """Read the JSON lines that the child process printed."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", "replace")
    elif isinstance(raw, str):
        text = raw
    else:
        return ((), None)
    samples: list[tuple[int, float]] = []
    timed_out_at: int | None = None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        length = payload.get("n")
        seconds = payload.get("t")
        if isinstance(length, int) and isinstance(seconds, (int, float)):
            samples.append((length, float(seconds)))
        timeout_length = payload.get("timed_out_at")
        if isinstance(timeout_length, int):
            timed_out_at = timeout_length
    return (tuple(samples), timed_out_at)


def run_probe(
    pattern: str,
    profile: str = "exponential",
    budget: float = DEFAULT_BUDGET,
    timeout: float = DEFAULT_TIMEOUT,
) -> TimingResult:
    """Measure ``pattern`` in a child process and judge the growth."""
    lengths = LENGTH_PROFILES.get(profile, LENGTH_PROFILES["exponential"])
    command = [
        sys.executable,
        "-m",
        "redos_hunt._probe",
        "--pattern",
        pattern,
        "--lengths",
        ",".join(str(length) for length in lengths),
        "--budget",
        str(budget),
    ]
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_child_env(),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        samples, _ = parse_output(exc.stdout)
        return TimingResult(
            status="confirmed",
            message=f"the probe did not finish within {timeout:g}s and was killed",
            samples=samples,
        )
    except OSError as exc:
        return TimingResult(status="error", message=f"the probe could not start: {exc}")
    samples, timed_out_at = parse_output(completed.stdout)
    if not samples and completed.returncode != 0:
        detail = (completed.stderr or "").strip().splitlines()
        hint = detail[-1] if detail else f"exit code {completed.returncode}"
        return TimingResult(status="error", message=f"the probe failed: {hint}")
    return judge(samples, timed_out_at)
