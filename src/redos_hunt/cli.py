"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .discover import ScanError, scan_target
from .render import render_json, render_sarif, render_text
from .timing import DEFAULT_BUDGET, DEFAULT_TIMEOUT

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="redos-hunt",
        description="Find regular expressions exposed to catastrophic backtracking (ReDoS).",
    )
    parser.add_argument("--version", action="version", version=f"redos-hunt {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    scan = subparsers.add_parser("scan", help="scan a file or a directory")
    scan.add_argument("path", help="file or directory to scan")
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--only-static",
        action="store_true",
        help="do not run the timing probe; report static findings only",
    )
    scan.add_argument(
        "--budget",
        type=float,
        default=DEFAULT_BUDGET,
        help=(
            f"seconds one match may take before it counts as confirmed (default: {DEFAULT_BUDGET})"
        ),
    )
    scan.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"seconds before a probe process is killed (default: {DEFAULT_TIMEOUT})",
    )
    scan.add_argument(
        "--fix-hint",
        action="store_true",
        help="print a concrete rewrite suggestion for each finding",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse already printed a message
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR

    if args.command != "scan":
        parser.print_help(sys.stderr)
        return EXIT_ERROR

    try:
        report = scan_target(
            str(args.path),
            only_static=bool(args.only_static),
            budget=float(args.budget),
            timeout=float(args.timeout),
        )
    except ScanError as exc:
        print(f"redos-hunt: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("redos-hunt: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - never show a Python traceback
        print(f"redos-hunt: internal error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.format == "json":
        output = render_json(report)
    elif args.format == "sarif":
        output = render_sarif(report)
    else:
        output = render_text(report, show_fix_hint=bool(getattr(args, "fix_hint", False)))
    sys.stdout.write(output)
    return EXIT_FINDINGS if report.confirmed else EXIT_CLEAN
