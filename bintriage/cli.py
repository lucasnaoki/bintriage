"""Command-line interface for bintriage."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .analyzer import analyze_binary
from .reporter import print_console_summary, report_to_json, write_html_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bintriage",
        description="Static Binary Triage CLI for Windows PE and Linux ELF files (read-only, zero execution).",
    )
    parser.add_argument(
        "target",
        help="Path to a binary file (PE or ELF) to inspect statically.",
    )
    parser.add_argument(
        "-r",
        "--rules",
        action="append",
        default=[],
        metavar="PATH",
        help="Path to a custom YARA rule file (.yar/.yara) or directory of rule files (repeatable).",
    )
    parser.add_argument(
        "--no-default-rules",
        action="store_true",
        help="Disable the bundled default YARA triage ruleset.",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        metavar="FILE",
        help="Write full triage report as JSON to FILE (use '-' for stdout).",
    )
    parser.add_argument(
        "--html",
        dest="html_out",
        metavar="FILE",
        help="Write self-contained HTML triage report to FILE.",
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=7.0,
        help="Shannon entropy threshold (0.0-8.0) to flag packed/encrypted sections (default: 7.0).",
    )
    parser.add_argument(
        "--min-string-len",
        type=int,
        default=5,
        help="Minimum printable string length for IOC extraction (default: 5).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress console summary output.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.is_file():
        print(f"Error: target file not found: {target}", file=sys.stderr)
        return 2

    report = analyze_binary(
        filepath=str(target),
        rule_paths=args.rules,
        use_default_rules=not args.no_default_rules,
        entropy_threshold=args.entropy_threshold,
        min_string_len=args.min_string_len,
    )

    if args.json_out:
        if args.json_out == "-":
            print(report_to_json(report))
        else:
            out = write_json_report(report, args.json_out)
            if not args.quiet:
                print(f"[+] JSON report written to: {out}")

    if args.html_out:
        out = write_html_report(report, args.html_out)
        if not args.quiet:
            print(f"[+] HTML report written to: {out}")

    if not args.quiet and args.json_out != "-":
        print_console_summary(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
