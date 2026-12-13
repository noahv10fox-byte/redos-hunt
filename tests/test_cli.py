"""CLI behaviour: formats, exit codes and files that must be skipped."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from redos_hunt import cli
from redos_hunt.discover import Hit, ScanError, ScanReport, Skipped

SAMPLES = Path(__file__).resolve().parent / "samples"
JSON_KEYS = [
    "schema_version",
    "tool",
    "version",
    "root",
    "only_static",
    "files_scanned",
    "summary",
    "skipped",
    "findings",
]


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--version"]) == 0
    assert "redos-hunt 0.3.0" in capsys.readouterr().out


def test_no_subcommand_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 2
    captured = capsys.readouterr()
    assert "usage" in captured.err
    assert "Traceback" not in captured.err


def test_invalid_arguments_exit_with_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan"]) == 2
    assert cli.main(["scan", str(SAMPLES), "--format", "yaml"]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_missing_path_exits_with_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", "does/not/exist"]) == 2
    captured = capsys.readouterr()
    assert "path not found" in captured.err
    assert "Traceback" not in captured.err


def test_clean_directory_exits_with_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "safe.txt").write_text("^[a-z]+$\n", encoding="utf-8")
    assert cli.main(["scan", str(tmp_path), "--only-static"]) == 0
    assert "no findings" in capsys.readouterr().out


def test_text_output_lists_findings(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(SAMPLES / "vuln_nested.txt")]) == 1
    output = capsys.readouterr().out
    assert "vuln_nested.txt:1: confirmed [high] nested_quantifier" in output
    assert "pattern: ^(a+)+$" in output
    assert "timing:" in output


def test_json_output_is_stable(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(SAMPLES), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert list(payload) == JSON_KEYS
    assert payload["tool"] == "redos-hunt"
    assert payload["version"] == "0.3.0"
    assert payload["only_static"] is True
    assert payload["files_scanned"] == 18
    assert payload["summary"] == {
        "total": 11,
        "suspicious": 11,
        "confirmed": 0,
        "skipped": 0,
    }
    assert payload["skipped"] == []
    finding = payload["findings"][0]
    assert list(finding) == [
        "file",
        "line",
        "pattern",
        "reason",
        "severity",
        "status",
        "message",
        "timing",
        "fix_hint",
    ]
    assert finding["file"] == "vuln_alternation.py"
    assert finding["line"] == 5
    assert finding["pattern"] == "^(a|aa)+$"
    assert finding["timing"] is None


def test_json_output_has_timing_details(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(SAMPLES / "vuln_nested.txt"), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    timing = payload["findings"][0]["timing"]
    assert timing["status"] == "confirmed"
    assert timing["samples"]
    assert {"length", "seconds"} == set(timing["samples"][0])


def test_binary_file_is_skipped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "blob.txt").write_bytes(b"\x00\x01\x02(a+)+\n")
    assert cli.main(["scan", str(tmp_path), "--only-static"]) == 0
    output = capsys.readouterr().out
    assert "skip: blob.txt (binary file)" in output


def test_large_file_is_skipped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "huge.txt").write_bytes(b"a" * (5 * 1024 * 1024))
    assert cli.main(["scan", str(tmp_path), "--only-static"]) == 0
    output = capsys.readouterr().out
    assert "skip: huge.txt (file is 5 MiB or larger)" in output


def test_unreadable_file_exits_with_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "locked.txt"
    target.write_text("^(a+)+$\n", encoding="utf-8")

    def deny(self: Path) -> bytes:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_bytes", deny)
    assert cli.main(["scan", str(target), "--only-static"]) == 2
    captured = capsys.readouterr()
    assert "cannot read" in captured.err
    assert "Traceback" not in captured.err


def test_skipped_directories_are_not_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "hook.py").write_text('re.compile(r"(a+)+")\n', encoding="utf-8")
    (tmp_path / "safe.txt").write_text("^[a-z]+$\n", encoding="utf-8")
    assert cli.main(["scan", str(tmp_path), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["files_scanned"] == 1


def test_path_that_is_not_a_file_or_directory(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(Path, "is_file", lambda self: False)
    monkeypatch.setattr(Path, "is_dir", lambda self: False)
    assert cli.main(["scan", "some/device"]) == 2
    assert "not a file or a directory" in capsys.readouterr().err


def test_internal_error_has_no_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*args: object, **kwargs: object) -> ScanReport:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(cli, "scan_target", boom)
    assert cli.main(["scan", str(SAMPLES)]) == 2
    captured = capsys.readouterr()
    assert "internal error: kaboom" in captured.err
    assert "Traceback" not in captured.err


def test_interrupt_is_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupt(*args: object, **kwargs: object) -> ScanReport:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan_target", interrupt)
    assert cli.main(["scan", str(SAMPLES)]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_scan_error_is_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object, **kwargs: object) -> ScanReport:
        raise ScanError("cannot read file")

    monkeypatch.setattr(cli, "scan_target", fail)
    assert cli.main(["scan", str(SAMPLES)]) == 2
    assert "cannot read file" in capsys.readouterr().err


def test_text_output_with_skips_and_no_files(capsys: pytest.CaptureFixture[str]) -> None:
    from redos_hunt.render import render_text

    empty = render_text(ScanReport(root="x", only_static=True))
    assert empty == "no files scanned, 0 skipped\n"

    report = ScanReport(root="x", only_static=True, files_scanned=1)
    report.skipped.append(Skipped(file="b.txt", reason="binary file"))
    assert "skip: b.txt (binary file)" in render_text(report)


def test_render_lists_suspicious_without_confirmed(capsys: pytest.CaptureFixture[str]) -> None:
    from redos_hunt.render import render_text

    report = ScanReport(root="x", only_static=True, files_scanned=1)
    report.findings.append(
        Hit(
            file="a.txt",
            line=3,
            pattern="(a+)+",
            reason="nested_quantifier",
            severity="high",
            message="why",
        )
    )
    output = render_text(report)
    assert "a.txt:3: suspicious [high] nested_quantifier" in output
    assert "1 findings, 0 confirmed, 1 suspicious, 0 skipped" in output


def test_sarif_output_is_valid(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(SAMPLES), "--only-static", "--format", "sarif"]) == 0
    log = json.loads(capsys.readouterr().out)
    assert log["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert log["version"] == "2.1.0"
    (run,) = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "redos-hunt"
    assert driver["version"] == "0.3.0"
    assert driver["informationUri"].endswith("redos-hunt")
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert "backreference_in_loop" in rule_ids
    assert "common_prefix_alternation" in rule_ids
    assert len(run["results"]) == 11
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["ruleIndex"] == rule_ids.index(result["ruleId"])
        assert result["level"] in {"error", "warning", "note"}
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"].endswith(".py") or (
            location["artifactLocation"]["uri"].endswith(".txt")
            or location["artifactLocation"]["uri"].endswith(".js")
            or location["artifactLocation"]["uri"].endswith(".ts")
        )
        assert location["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert location["region"]["startLine"] >= 1
        assert result["message"]["text"]
    first = run["results"][0]
    assert first["ruleId"] == "overlapping_alternation"
    assert first["level"] == "error"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 5
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "vuln_alternation.py"
    )


def test_sarif_marks_medium_rules_as_warnings(capsys: pytest.CaptureFixture[str]) -> None:
    target = str(SAMPLES / "vuln_dotstar.js")
    assert cli.main(["scan", target, "--only-static", "--format", "sarif"]) == 0
    log = json.loads(capsys.readouterr().out)
    (result,) = log["runs"][0]["results"]
    assert result["level"] == "warning"
    assert result["properties"]["severity"] == "medium"


def test_sarif_without_findings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "safe.txt").write_text("^[a-z]+$\n", encoding="utf-8")
    assert cli.main(["scan", str(tmp_path), "--format", "sarif"]) == 0
    log = json.loads(capsys.readouterr().out)
    assert log["runs"][0]["results"] == []


def test_unsupported_constructs_are_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "flags.py").write_text(
        'import re\nP = re.compile(r"(?i)^(a+)+$")\n', encoding="utf-8"
    )
    (tmp_path / "lookbehind.py").write_text(
        'import re\nQ = re.compile(r"(?<=a)(a+)+b")\n', encoding="utf-8"
    )
    (tmp_path / "props.txt").write_text("\\p{L}+\n", encoding="utf-8")
    assert cli.main(["scan", str(tmp_path), "--only-static", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
    assert payload["summary"] == {"total": 0, "suspicious": 0, "confirmed": 0, "skipped": 3}
    assert [(item["file"], item["line"], item["reason"]) for item in payload["skipped"]] == [
        ("flags.py", 2, "unsupported construct: inline flags"),
        ("lookbehind.py", 2, "unsupported construct: lookbehind"),
        ("props.txt", 1, "unsupported construct: unicode property"),
    ]


def test_skipped_patterns_appear_in_text_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "flags.py").write_text(
        'import re\nP = re.compile(r"(?i)^(a+)+$")\n', encoding="utf-8"
    )
    assert cli.main(["scan", str(tmp_path), "--only-static"]) == 0
    output = capsys.readouterr().out
    assert "skip: flags.py:2 (unsupported construct: inline flags)" in output
    assert "1 files scanned, no findings, 1 skipped" in output


def test_skipped_patterns_are_not_probed(tmp_path: Path) -> None:
    from redos_hunt.discover import scan_target

    (tmp_path / "flags.txt").write_text("(?i)^(a+)+$\n", encoding="utf-8")
    report = scan_target(str(tmp_path))
    assert report.findings == []
    assert report.skipped[0].line == 1
    assert report.skipped[0].pattern == "(?i)^(a+)+$"


def test_module_entry_point() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "redos_hunt", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "redos-hunt 0.3.0" in completed.stdout
    assert completed.stderr == ""


def test_named_group_pattern_is_scanned(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code = 'import re\nP = re.compile(r"(?P<x>a+)+b")\n'
    (tmp_path / "named.py").write_text(code, encoding="utf-8")
    assert cli.main(["scan", str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "named.py:2: confirmed [high] nested_quantifier" in output
    assert "timing:" in output
