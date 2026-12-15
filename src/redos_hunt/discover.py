"""Walk a target, analyse each pattern and probe the suspicious ones."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from . import static
from .extract import SOURCE_SUFFIXES, TEXT_SUFFIXES, extract_text
from .timing import DEFAULT_BUDGET, DEFAULT_TIMEOUT, TimingResult, profile_for, run_probe

MAX_BYTES: Final = 5 * 1024 * 1024
BINARY_SNIFF_BYTES: Final = 8192
SKIP_DIRS: Final = frozenset(
    {".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules", ".tox", ".mypy_cache"}
)
SCAN_SUFFIXES: Final = SOURCE_SUFFIXES | TEXT_SUFFIXES


class ScanError(Exception):
    """The target cannot be read."""


@dataclass(frozen=True)
class Hit:
    """A suspicious or confirmed pattern."""

    file: str
    line: int
    pattern: str
    reason: str
    severity: str
    message: str
    status: str = "suspicious"
    timing: TimingResult | None = None
    fix_hint: str = ""


@dataclass(frozen=True)
class Skipped:
    """A file or a pattern that was not checked, and why."""

    file: str
    reason: str
    line: int | None = None
    pattern: str | None = None


@dataclass
class ScanReport:
    """Everything one scan produced."""

    root: str
    only_static: bool
    files_scanned: int = 0
    findings: list[Hit] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)

    @property
    def confirmed(self) -> list[Hit]:
        return [hit for hit in self.findings if hit.status == "confirmed"]


def _valid_regex(pattern: str) -> bool:
    """Whether the local engine accepts the pattern's syntax.

    Python 3.10 cannot compile atomic groups (``(?>...)``), but the scanner can
    still analyse their shape.  For the check only, the opener is replaced by a
    non-capturing group so the rest of the syntax is validated as usual.
    """
    try:
        re.compile(pattern)
        return True
    except re.error:
        if "(?>" not in pattern:
            return False
        try:
            re.compile(pattern.replace("(?>", "(?:"))
        except re.error:
            return False
        return True


def _walk(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in SCAN_SUFFIXES:
            files.append(path)
    return files


def _display(path: Path, base: Path) -> str:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ScanError(f"cannot read {path}: {exc.strerror or exc}") from exc


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError as exc:
        raise ScanError(f"cannot read {path}: {exc.strerror or exc}") from exc


def scan_target(
    target: str,
    only_static: bool = False,
    budget: float = DEFAULT_BUDGET,
    timeout: float = DEFAULT_TIMEOUT,
) -> ScanReport:
    """Scan a file or a directory and return the report."""
    path = Path(target)
    if not path.exists():
        raise ScanError(f"path not found: {target}")
    if path.is_file():
        base = path.parent
        candidates = [path]
    elif path.is_dir():
        base = path
        candidates = _walk(path)
    else:
        raise ScanError(f"not a file or a directory: {target}")

    report = ScanReport(root=target, only_static=only_static)
    cache: dict[tuple[str, str], TimingResult] = {}
    seen: set[tuple[str, int, str, str]] = set()
    seen_skips: set[tuple[str, int, str]] = set()

    for candidate in candidates:
        name = _display(candidate, base)
        if _size(candidate) >= MAX_BYTES:
            report.skipped.append(Skipped(file=name, reason="file is 5 MiB or larger"))
            continue
        raw = _read(candidate)
        if b"\x00" in raw[:BINARY_SNIFF_BYTES]:
            report.skipped.append(Skipped(file=name, reason="binary file"))
            continue
        text = raw.decode("utf-8", errors="replace")
        report.files_scanned += 1
        for extracted in extract_text(text, candidate.suffix):
            construct = static.unsupported_construct(extracted.pattern)
            if construct is not None:
                skip_key = (name, extracted.line, extracted.pattern)
                if skip_key not in seen_skips:
                    seen_skips.add(skip_key)
                    report.skipped.append(
                        Skipped(
                            file=name,
                            reason=f"unsupported construct: {construct}",
                            line=extracted.line,
                            pattern=extracted.pattern,
                        )
                    )
                continue
            if not _valid_regex(extracted.pattern):
                skip_key = (name, extracted.line, extracted.pattern)
                if skip_key not in seen_skips:
                    seen_skips.add(skip_key)
                    report.skipped.append(
                        Skipped(
                            file=name,
                            reason="invalid regex",
                            line=extracted.line,
                            pattern=extracted.pattern,
                        )
                    )
                continue
            for finding in static.analyze(extracted.pattern):
                key = (name, extracted.line, extracted.pattern, finding.reason)
                if key in seen:
                    continue
                seen.add(key)
                timing: TimingResult | None = None
                status = "suspicious"
                if not only_static:
                    cache_key = (extracted.pattern, profile_for(finding.reason))
                    if cache_key not in cache:
                        cache[cache_key] = run_probe(
                            extracted.pattern,
                            profile=cache_key[1],
                            budget=budget,
                            timeout=timeout,
                        )
                    timing = cache[cache_key]
                    if timing.status == "confirmed":
                        status = "confirmed"
                report.findings.append(
                    Hit(
                        file=name,
                        line=extracted.line,
                        pattern=extracted.pattern,
                        reason=finding.reason,
                        severity=finding.severity,
                        message=finding.message,
                        status=status,
                        timing=timing,
                        fix_hint=finding.hint,
                    )
                )

    report.findings.sort(key=lambda hit: (hit.file, hit.line, hit.reason))
    report.skipped.sort(key=lambda item: (item.file, item.line or 0, item.reason))
    return report
