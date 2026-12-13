"""Tests for the timing probe.

The growth decision is tested with synthetic samples so the suite stays fast and
independent of the machine speed.  Two real probes check the subprocess path.
"""

from __future__ import annotations

import subprocess
from subprocess import CompletedProcess

import pytest

from redos_hunt import _probe, timing


def test_profile_for_reason() -> None:
    assert timing.profile_for("dot_star_backtracking") == "polynomial"
    assert timing.profile_for("backreference_in_loop") == "polynomial"
    assert timing.profile_for("nested_quantifier") == "exponential"


def test_growth_slope_uses_only_usable_pairs() -> None:
    assert timing.growth_slope(((100, 0.0), (200, 0.0))) is None
    assert timing.growth_slope(((200, 0.01), (200, 0.02))) is None
    assert timing.growth_slope(((400, 0.001), (800, 0.004))) == pytest.approx(2.0)


def test_uncertain_band_is_inconclusive() -> None:
    # Two times the input, 2.4 times the time: slope 1.26, between 1.1 and 1.4.
    result = timing.judge(((1000, 0.006), (2000, 0.0144)))
    assert result.status == "inconclusive"
    assert "not enough to confirm" in result.message
    assert "1.26" in result.message


def test_linear_slope_is_reported() -> None:
    result = timing.judge(((100, 0.002), (200, 0.004)))
    assert result.status == "inconclusive"
    assert "linearly" in result.message
    assert "slope 1.00" in result.message


def test_linear_samples_are_not_superlinear() -> None:
    assert not timing.is_superlinear(((100, 0.001), (200, 0.002), (400, 0.004)))


def test_quadratic_samples_are_superlinear() -> None:
    assert timing.is_superlinear(((400, 0.001), (800, 0.004), (1600, 0.016)))


def test_noise_below_floor_is_ignored() -> None:
    assert not timing.is_superlinear(((100, 0.000001), (200, 0.000002)))


def test_short_sample_series_is_inconclusive() -> None:
    result = timing.judge(((10, 0.001),))
    assert result.status == "inconclusive"
    assert "not enough" in result.message


def test_timeout_is_confirmed() -> None:
    result = timing.judge(((18, 0.5),), timed_out_at=21)
    assert result.status == "confirmed"
    assert result.timed_out_at == 21
    assert "budget" in result.message


def test_linear_series_is_inconclusive() -> None:
    result = timing.judge(((100, 0.002), (200, 0.004), (400, 0.008)))
    assert result.status == "inconclusive"
    assert "linearly" in result.message


def test_growing_series_is_confirmed() -> None:
    result = timing.judge(((18, 0.006), (21, 0.047)))
    assert result.status == "confirmed"
    assert "grew" in result.message


def test_parse_output_handles_bytes_and_garbage() -> None:
    samples, timed_out = timing.parse_output(b'{"n": 8, "t": 0.5}\nnot json\n{"x": 1}\n')
    assert samples == ((8, 0.5),)
    assert timed_out is None


def test_parse_output_handles_none() -> None:
    assert timing.parse_output(None) == ((), None)


def test_parse_output_reads_timeout_marker() -> None:
    samples, timed_out = timing.parse_output('{"n": 8, "t": 2.0}\n{"timed_out_at": 8}\n')
    assert samples == ((8, 2.0),)
    assert timed_out == 8


def test_parse_output_ignores_json_lists() -> None:
    assert timing.parse_output("[1, 2]\n") == ((), None)


def test_probe_timeout_is_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="probe", timeout=1, output='{"n": 18, "t": 0.01}\n')

    monkeypatch.setattr(timing.subprocess, "run", fake_run)
    result = timing.run_probe("(a+)+", timeout=1.0)
    assert result.status == "confirmed"
    assert result.samples == ((18, 0.01),)
    assert "killed" in result.message


def test_probe_failure_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> CompletedProcess[str]:
        return CompletedProcess(args=[], returncode=3, stdout="", stderr="boom\n")

    monkeypatch.setattr(timing.subprocess, "run", fake_run)
    result = timing.run_probe("(a+)+")
    assert result.status == "error"
    assert "boom" in result.message


def test_probe_failure_without_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> CompletedProcess[str]:
        return CompletedProcess(args=[], returncode=3, stdout="", stderr="")

    monkeypatch.setattr(timing.subprocess, "run", fake_run)
    result = timing.run_probe("(a+)+")
    assert result.status == "error"
    assert "exit code 3" in result.message


def test_probe_cannot_start(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> CompletedProcess[str]:
        raise OSError("no python")

    monkeypatch.setattr(timing.subprocess, "run", fake_run)
    result = timing.run_probe("(a+)+")
    assert result.status == "error"
    assert "no python" in result.message


def test_probe_judges_child_output(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> CompletedProcess[str]:
        output = '{"n": 18, "t": 0.006}\n{"n": 21, "t": 0.05}\n'
        return CompletedProcess(args=[], returncode=0, stdout=output, stderr="")

    monkeypatch.setattr(timing.subprocess, "run", fake_run)
    result = timing.run_probe("(a+)+")
    assert result.status == "confirmed"


def test_probe_uses_child_env() -> None:
    env = timing._child_env()
    assert env["PYTHONPATH"]
    assert env["PYTHONIOENCODING"] == "utf-8"


def test_real_probe_confirms_exponential_pattern() -> None:
    result = timing.run_probe(r"^(a+)+$")
    assert result.status == "confirmed"
    assert len(result.samples) >= 2


def test_real_probe_keeps_safe_pattern_inconclusive() -> None:
    result = timing.run_probe(r"^[a-z]+$")
    assert result.status == "inconclusive"


def test_child_median_of_three() -> None:
    assert _probe._median([0.3, 0.1, 0.2]) == 0.2
    assert _probe.REPEATS == 3


def test_child_measure_reports_samples(capsys: pytest.CaptureFixture[str]) -> None:
    samples = _probe.measure(r"^[a-z]+$", [50, 60])
    assert len(samples) >= 2
    assert samples[0][0] == 50
    assert samples[1][0] == 60
    assert "n" in capsys.readouterr().out


def test_child_measure_stops_over_budget() -> None:
    samples = _probe.measure(r"^(a+)+$", [20], budget=0.0)
    assert len(samples) == 1


def test_child_measure_stops_at_max_length() -> None:
    assert _probe.measure(r"^[a-z]+$", [_probe.MAX_LENGTH + 1]) == []


def test_child_measure_escalates_lengths() -> None:
    samples = _probe.measure(r"^[a-z]+$", [10])
    assert len(samples) > 1
    assert samples[-1][0] > samples[0][0]


def test_child_main_handles_bad_pattern(capsys: pytest.CaptureFixture[str]) -> None:
    assert _probe.main(["--pattern", "(", "--lengths", "10"]) == 0
    assert "error" in capsys.readouterr().out


def test_child_main_measures(capsys: pytest.CaptureFixture[str]) -> None:
    assert _probe.main(["--pattern", "^[a-z]+$", "--lengths", "10,12"]) == 0
    assert '"n": 10' in capsys.readouterr().out


def test_safe_pattern_with_30000_characters_is_not_confirmed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    samples = _probe.measure(r"^[a-z]+$", [30_000], budget=1.0)
    capsys.readouterr()
    assert samples[0][0] == 30_000
    result = timing.judge(tuple(samples))
    assert result.status == "inconclusive"
    assert result.status != "confirmed"


def test_long_linear_pattern_stays_below_the_noise_floor(
    capsys: pytest.CaptureFixture[str],
) -> None:
    samples = _probe.measure(r"^.*$", [30_000], budget=1.0)
    capsys.readouterr()
    result = timing.judge(tuple(samples))
    assert result.status == "inconclusive"
    assert all(seconds < timing.MIN_SECONDS for _, seconds in samples)
