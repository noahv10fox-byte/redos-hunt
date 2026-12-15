"""Tests for atomic group support."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from redos_hunt import cli, discover, static


def test_atomic_group_is_not_skipped() -> None:
    assert static.unsupported_construct(r"(?>a+)") is None
    assert static.analyze(r"(?>a+)") == []


@pytest.mark.parametrize("pattern", [r"(?>a+)+", r"(?>a+)+b", r"(?>a|aa)+", r"(?>a{1,5}){1,5}"])
def test_repeated_atomic_group_is_not_flagged(pattern: str) -> None:
    assert static.analyze(pattern) == []


def test_risky_shape_inside_atomic_group_is_still_flagged() -> None:
    reasons = [finding.reason for finding in static.analyze(r"(?>(a+)+)")]
    assert reasons == [static.NESTED_QUANTIFIER]


def test_risky_repeated_pattern_containing_atomic_group_is_still_flagged() -> None:
    reasons = [finding.reason for finding in static.analyze(r"(?>(a+)+)+")]
    assert reasons == [static.NESTED_QUANTIFIER]


def test_non_atomic_nested_quantifier_still_flagged() -> None:
    reasons = [finding.reason for finding in static.analyze(r"(a+)+")]
    assert reasons == [static.NESTED_QUANTIFIER]


def test_atomic_group_scan_reports_no_skipped(tmp_path: Path, capsys) -> None:
    target = tmp_path / "patterns.txt"
    target.write_text("(?>a+)+\n", encoding="utf-8")
    assert cli.main(["scan", str(target), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"] == {"total": 0, "suspicious": 0, "confirmed": 0, "skipped": 0}
    assert payload["skipped"] == []
    assert payload["findings"] == []


def test_atomic_group_interior_reported_in_scan(tmp_path: Path, capsys) -> None:
    target = tmp_path / "patterns.txt"
    target.write_text("(?>(a+)+)\n", encoding="utf-8")
    assert cli.main(["scan", str(target), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["skipped"] == 0
    assert payload["findings"][0]["reason"] == static.NESTED_QUANTIFIER


def test_atomic_group_is_analysed_when_engine_lacks_support(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    real_compile = re.compile

    def old_engine(pattern: str, *args: object, **kwargs: object) -> re.Pattern[str]:
        if "(?>" in pattern:
            raise re.error("unknown extension ?>")
        return real_compile(pattern, *args, **kwargs)

    monkeypatch.setattr(discover.re, "compile", old_engine)
    target = tmp_path / "patterns.txt"
    target.write_text("(?>a+)+\n", encoding="utf-8")
    assert cli.main(["scan", str(target), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"] == {"total": 0, "suspicious": 0, "confirmed": 0, "skipped": 0}
    assert payload["skipped"] == []


def test_lookbehind_is_still_skipped(tmp_path: Path, capsys) -> None:
    target = tmp_path / "patterns.txt"
    target.write_text("(?<=a)(a+)+b\n", encoding="utf-8")
    assert cli.main(["scan", str(target), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"] == {"total": 0, "suspicious": 0, "confirmed": 0, "skipped": 1}
    assert payload["skipped"][0]["reason"] == "unsupported construct: lookbehind"
