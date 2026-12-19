"""Command-line interface for the phishing triage tool."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .cache import Store
from .config import (
    DEFAULT_AUDIT_LOG_FILENAME,
    DEFAULT_DATA_DIR,
    DEFAULT_DB_FILENAME,
    Settings,
    load_settings,
)
from .pipeline import triage_file
from .report import render_summary


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser."""
    parser = argparse.ArgumentParser(
        prog="phishing-triage",
        description="Triage a suspicious .eml file using heuristics and threat intelligence.",
    )
    parser.add_argument("email", nargs="?", help="Path to the .eml file to triage")
    parser.add_argument("--json", action="store_true", help="Print the JSON report instead of the summary")
    parser.add_argument("--no-enrich", action="store_true", help="Skip VirusTotal/URLhaus lookups")
    parser.add_argument("--no-llm", action="store_true", help="Skip Gemini reasoning (heuristic fallback)")
    parser.add_argument(
        "--output-dir",
        type=Path,
        help=(
            "Directory for cache, reports, and audit log "
            f"(default: ./{DEFAULT_DATA_DIR}, or PHISHING_TRIAGE_DATA_DIR)"
        ),
    )
    parser.add_argument("--db", type=Path, help="SQLite database path")
    parser.add_argument("--audit-log", type=Path, help="Audit log JSONL path")
    parser.add_argument("--history", action="store_true", help="List recent triaged cases and exit")
    parser.add_argument("--history-limit", type=int, default=20, help="Number of history rows to show")
    parser.add_argument("--show-case", type=int, metavar="ID", help="Print the stored JSON report for a case")
    return parser


def _apply_overrides(settings: Settings, args: argparse.Namespace) -> Settings:
    changes: dict[str, object] = {}
    if args.output_dir is not None:
        data_dir = args.output_dir.expanduser()
        changes["data_dir"] = data_dir
        changes["db_path"] = data_dir / DEFAULT_DB_FILENAME
        changes["audit_log_path"] = data_dir / DEFAULT_AUDIT_LOG_FILENAME
        changes["reports_dir"] = data_dir
    if args.db is not None:
        changes["db_path"] = args.db.expanduser()
    if args.audit_log is not None:
        changes["audit_log_path"] = args.audit_log.expanduser()
    return replace(settings, **changes) if changes else settings


def _print_history(store: Store, limit: int) -> None:
    cases = store.list_cases(limit)
    if not cases:
        print("No cases recorded yet.")
        return
    print(f"{'ID':>4}  {'CREATED (UTC)':<27}  {'VERDICT':<12}  {'CONF':>5}  FILE")
    for case in cases:
        print(
            f"{case['id']:>4}  {case['created_at']:<27}  {case['verdict']:<12}  "
            f"{case['confidence']:>5.2f}  {case['input_file']}"
        )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = _apply_overrides(load_settings(), args)

    if args.history:
        _print_history(Store(settings.db_path), args.history_limit)
        return 0
    if args.show_case is not None:
        case = Store(settings.db_path).get_case(args.show_case)
        if case is None:
            print(f"Case {args.show_case} not found.", file=sys.stderr)
            return 1
        print(json.dumps(case["report"], indent=2, ensure_ascii=False))
        return 0
    if not args.email:
        parser.error("an email file path is required (or use --history / --show-case)")

    email_path = Path(args.email)
    if not email_path.is_file():
        print(f"Error: file not found: {email_path}", file=sys.stderr)
        return 1
    try:
        report, report_path = triage_file(
            email_path,
            settings,
            do_enrich=not args.no_enrich,
            do_llm=not args.no_llm,
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary must report failures without tracebacks
        print(f"Error: triage failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_summary(report))
        if report_path is not None:
            print(f"JSON report: {report_path}")
        print(f"Audit log: {settings.audit_log_path}")
    return 0
