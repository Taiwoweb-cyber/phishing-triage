"""Command-line interface for the phishing triage tool."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .batch import export_records, run_batch
from .cache import Store
from .config import (
    DEFAULT_AUDIT_LOG_FILENAME,
    DEFAULT_DATA_DIR,
    DEFAULT_DB_FILENAME,
    Settings,
    load_settings,
)
from .detection_config import ConfigError, load_detection_config
from .pipeline import triage_file
from .report import render_explanation, render_summary
from .service import (
    DEFAULT_SERVICE_HOST,
    DEFAULT_SERVICE_MAX_UPLOAD_BYTES,
    DEFAULT_SERVICE_PORT,
    DEFAULT_SERVICE_REQUEST_TIMEOUT,
    SERVICE_MAX_UPLOAD_BYTES_ENV_VAR,
    SERVICE_PORT_ENV_VAR,
    SERVICE_REQUEST_TIMEOUT_ENV_VAR,
    ServiceConfig,
    ServiceConfigError,
    create_server,
    load_service_token,
    resolve_service_host,
    resolve_service_max_upload_bytes,
    resolve_service_port,
    resolve_service_request_timeout,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser."""
    parser = argparse.ArgumentParser(
        prog="phishing-triage",
        description="Triage a suspicious .eml file using heuristics and threat intelligence.",
        epilog=(
            "Use 'phishing-triage serve' to start the optional local HTTP service "
            "(requires SERVICE_TOKEN)."
        ),
    )
    parser.add_argument("email", nargs="?", help="Path to the .eml file to triage")
    parser.add_argument(
        "--batch",
        type=Path,
        metavar="FOLDER",
        help="Recursively triage every .eml file under FOLDER",
    )
    parser.add_argument(
        "--export",
        choices=("csv", "json", "jsonl"),
        help="Write batch results to --output-file in the given format",
    )
    parser.add_argument("--output-file", type=Path, help="Output path for --export")
    parser.add_argument("--json", action="store_true", help="Print the JSON report instead of the summary")
    parser.add_argument(
        "--explain",
        action="store_true",
        help="Print each heuristic finding with its points and the threshold crossed",
    )
    parser.add_argument("--no-enrich", action="store_true", help="Skip VirusTotal/URLhaus lookups")
    parser.add_argument(
        "--llm-provider",
        choices=("gemini", "ollama", "none"),
        help="LLM provider to use (default: LLM_PROVIDER env var or gemini)",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable LLM reasoning (equivalent to --llm-provider none)",
    )
    parser.add_argument(
        "--redact-body",
        action="store_true",
        help="Send the LLM only headers, extracted indicators, and heuristic findings",
    )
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
    parser.add_argument(
        "--config-dir",
        type=Path,
        metavar="DIR",
        help="Directory of YAML detection config overrides (or PHISHING_TRIAGE_CONFIG)",
    )
    parser.add_argument("--history", action="store_true", help="List recent triaged cases and exit")
    parser.add_argument("--history-limit", type=int, default=20, help="Number of history rows to show")
    parser.add_argument("--show-case", type=int, metavar="ID", help="Print the stored JSON report for a case")
    parser.add_argument(
        "--host",
        default=None,
        metavar="HOST",
        help=(
            "Bind host for `serve` "
            f"(default: {DEFAULT_SERVICE_HOST}; non-loopback hosts print a warning)"
        ),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        metavar="PORT",
        help=(
            "Bind port for `serve` "
            f"(default: {DEFAULT_SERVICE_PORT}, or {SERVICE_PORT_ENV_VAR})"
        ),
    )
    parser.add_argument(
        "--max-upload-bytes",
        type=int,
        default=None,
        metavar="BYTES",
        help=(
            "Maximum uploaded .eml size for `serve` "
            f"(default: {DEFAULT_SERVICE_MAX_UPLOAD_BYTES}, or {SERVICE_MAX_UPLOAD_BYTES_ENV_VAR})"
        ),
    )
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "Per-request timeout for `serve` "
            f"(default: {DEFAULT_SERVICE_REQUEST_TIMEOUT:g}, or {SERVICE_REQUEST_TIMEOUT_ENV_VAR})"
        ),
    )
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
    if getattr(args, "config_dir", None) is not None:
        changes["config_dir"] = args.config_dir.expanduser()
    if args.no_llm:
        changes["llm_provider"] = "none"
    elif getattr(args, "llm_provider", None):
        changes["llm_provider"] = args.llm_provider
    if getattr(args, "redact_body", False):
        changes["redact_body"] = True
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


def _run_batch_command(args: argparse.Namespace, settings: Settings) -> int:
    if args.export and args.output_file is None:
        print("Error: --export requires --output-file", file=sys.stderr)
        return 1
    if args.output_file is not None and not args.export:
        print("Error: --output-file requires --export", file=sys.stderr)
        return 1
    folder = args.batch.expanduser()
    if not folder.is_dir():
        print(f"Error: batch folder not found: {folder}", file=sys.stderr)
        return 1
    try:
        detection_config = load_detection_config(settings.config_dir)
    except ConfigError as exc:
        print(f"Error: invalid configuration: {exc}", file=sys.stderr)
        return 1
    try:
        result = run_batch(
            folder,
            settings,
            do_enrich=not args.no_enrich,
            do_llm=not args.no_llm,
            detection_config=detection_config,
            show_progress=not args.json,
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports failures without tracebacks
        print(f"Error: batch failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    export_path: Path | None = None
    if args.export:
        try:
            export_path = export_records(result.records, args.output_file, args.export)
        except Exception as exc:  # noqa: BLE001 - CLI boundary reports failures without tracebacks
            print(f"Error: export failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1

    for error in result.errors:
        print(f"Error: {error}", file=sys.stderr)
    if args.json:
        print(
            json.dumps(
                {
                    "folder": str(result.folder),
                    "total": result.total,
                    "processed": len(result.records),
                    "stopped_reason": result.stopped_reason,
                    "errors": result.errors,
                    "results": result.records,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        if export_path is not None:
            print(f"Exported {len(result.records)} result(s) to {export_path}", file=sys.stderr)
        return result.exit_code

    counts = {"MALICIOUS": 0, "SUSPICIOUS": 0, "LIKELY_SAFE": 0}
    for record in result.records:
        verdict = str(record.get("verdict", ""))
        if verdict in counts:
            counts[verdict] += 1
    if result.stopped_reason:
        print(f"Batch paused: {result.stopped_reason}")
        print(
            f"Processed {len(result.records)} of {result.total} email(s); "
            "re-run the same command to resume."
        )
    else:
        print(f"Batch complete: {len(result.records)} of {result.total} email(s) processed.")
    print(
        f"Verdicts: MALICIOUS={counts['MALICIOUS']}, "
        f"SUSPICIOUS={counts['SUSPICIOUS']}, LIKELY_SAFE={counts['LIKELY_SAFE']}"
    )
    if export_path is not None:
        print(f"Exported {len(result.records)} result(s) to {export_path}")
    return result.exit_code


def _run_serve_command(args: argparse.Namespace, settings: Settings) -> int:
    if args.batch is not None:
        print("Error: use either serve or --batch, not both", file=sys.stderr)
        return 1
    if args.export is not None or args.output_file is not None:
        print("Error: --export and --output-file require --batch", file=sys.stderr)
        return 1
    try:
        service_config = ServiceConfig(
            settings=settings,
            token=load_service_token(),
            host=resolve_service_host(args.host),
            port=resolve_service_port(args.port),
            max_upload_bytes=resolve_service_max_upload_bytes(args.max_upload_bytes),
            request_timeout=resolve_service_request_timeout(args.request_timeout),
            do_enrich=not args.no_enrich,
            do_llm=not args.no_llm,
            redact_body=True if args.redact_body else None,
            detection_config=load_detection_config(settings.config_dir),
        )
        server = create_server(service_config)
    except ConfigError as exc:
        print(f"Error: invalid configuration: {exc}", file=sys.stderr)
        return 1
    except ServiceConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: failed to start service: {exc}", file=sys.stderr)
        return 1

    if service_config.host != DEFAULT_SERVICE_HOST:
        print(
            f"Warning: binding to {service_config.host} instead of {DEFAULT_SERVICE_HOST} "
            "may expose the service beyond this machine. Keep it on loopback or place it "
            "behind a TLS-terminating reverse proxy with access controls.",
            file=sys.stderr,
        )

    address = server.server_address
    bound_host = str(address[0]) if isinstance(address, tuple) else service_config.host
    bound_port = int(address[1]) if isinstance(address, tuple) else service_config.port
    print(f"Phishing Triage service listening on http://{bound_host}:{bound_port}")
    print("POST /triage with Authorization: Bearer <SERVICE_TOKEN>")
    print(
        f"Max upload: {service_config.max_upload_bytes} bytes; "
        f"request timeout: {service_config.request_timeout:g}s"
    )
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = _apply_overrides(load_settings(), args)

    if args.email == "serve":
        if args.history or args.show_case is not None:
            print("Error: use serve without --history or --show-case", file=sys.stderr)
            return 1
        return _run_serve_command(args, settings)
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
    if args.batch is not None:
        if args.email:
            print("Error: use either an email file or --batch, not both", file=sys.stderr)
            return 1
        return _run_batch_command(args, settings)
    if args.export is not None or args.output_file is not None:
        print("Error: --export and --output-file require --batch", file=sys.stderr)
        return 1
    if not args.email:
        parser.error("an email file path is required (or use --batch / --history / --show-case)")

    email_path = Path(args.email)
    if not email_path.is_file():
        print(f"Error: file not found: {email_path}", file=sys.stderr)
        return 1
    try:
        detection_config = load_detection_config(settings.config_dir)
    except ConfigError as exc:
        print(f"Error: invalid configuration: {exc}", file=sys.stderr)
        return 1
    try:
        report, report_path = triage_file(
            email_path,
            settings,
            do_enrich=not args.no_enrich,
            detection_config=detection_config,
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary must report failures without tracebacks
        print(f"Error: triage failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if args.explain:
            print(render_explanation(report, detection_config).rstrip(), file=sys.stderr)
    else:
        print(render_summary(report))
        if args.explain:
            print()
            print(render_explanation(report, detection_config).rstrip())
        if report_path is not None:
            print(f"JSON report: {report_path}")
        print(f"Audit log: {settings.audit_log_path}")
    return 0
