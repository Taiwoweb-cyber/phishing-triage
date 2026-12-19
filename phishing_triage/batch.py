"""Recursive batch triage with progress, resumable state, rate limiting, and exports."""

from __future__ import annotations

import csv
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from .audit import AuditLogger
from .cache import Store
from .config import Settings
from .defang import defang_domain, defang_ip, defang_text
from .detection_config import DetectionConfig, load_detection_config
from .enrichment.urlhaus import UrlhausClient
from .enrichment.virustotal import VirusTotalClient
from .ioc import registered_domain
from .models import EnrichmentResult
from .pipeline import triage_file

VT_FREE_TIER_PER_MINUTE = 4
VT_FREE_TIER_PER_DAY = 500
DEFAULT_BATCH_STATE_FILENAME = "batch_state.json"
EXPORT_FORMATS = ("csv", "json", "jsonl")
CSV_COLUMNS = (
    "file",
    "verdict",
    "confidence",
    "heuristic_score",
    "guardrail_override",
    "injection_detected",
    "top_findings",
    "defanged_iocs",
)
_MAX_EXPORT_PATH_CHARS = 20
_MAX_TOP_FINDINGS = 3


class QuotaExceeded(Exception):
    """Raised when VirusTotal's rate limit or daily quota stops a batch."""


class BatchCheckpoint:
    """JSON batch state: completed file records and the persisted VT daily count."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.data: dict[str, Any] = {
            "version": 1,
            "batches": {},
            "vt_quota": {"date": "", "count": 0},
        }
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(loaded, dict):
            return
        batches = loaded.get("batches")
        if isinstance(batches, dict):
            self.data["batches"] = batches
        quota = loaded.get("vt_quota")
        if isinstance(quota, dict):
            self.data["vt_quota"] = {
                "date": str(quota.get("date", "")),
                "count": int(quota.get("count") or 0),
            }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(self.path.name + ".tmp")
        tmp_path.write_text(
            json.dumps(self.data, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp_path, self.path)

    def _completed_map(self, folder_key: str, *, create: bool = False) -> dict[str, Any]:
        batches = self.data.get("batches")
        if not isinstance(batches, dict):
            batches = {}
            if create:
                self.data["batches"] = batches
        if create:
            entry = batches.setdefault(folder_key, {"completed": {}})
            if not isinstance(entry, dict):
                entry = {"completed": {}}
                batches[folder_key] = entry
            completed = entry.setdefault("completed", {})
            if not isinstance(completed, dict):
                completed = {}
                entry["completed"] = completed
            return completed
        entry = batches.get(folder_key)
        if not isinstance(entry, dict):
            return {}
        completed = entry.get("completed")
        return completed if isinstance(completed, dict) else {}

    def get_completed(self, folder_key: str, relative_path: str) -> dict[str, Any] | None:
        value = self._completed_map(folder_key).get(relative_path)
        return value if isinstance(value, dict) else None

    def put_completed(self, folder_key: str, relative_path: str, record: dict[str, Any]) -> None:
        self._completed_map(folder_key, create=True)[relative_path] = record
        self.save()

    def quota_count(self, day: str) -> int:
        quota = self.data.get("vt_quota") or {}
        if quota.get("date") != day:
            return 0
        return int(quota.get("count") or 0)

    def set_quota_count(self, day: str, count: int) -> None:
        self.data["vt_quota"] = {"date": day, "count": int(count)}
        self.save()


class BatchRateLimiter:
    """Enforce VirusTotal free-tier limits (4/min, 500/day) with persisted day count."""

    def __init__(
        self,
        checkpoint: BatchCheckpoint,
        *,
        per_minute: int = VT_FREE_TIER_PER_MINUTE,
        per_day: int = VT_FREE_TIER_PER_DAY,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.checkpoint = checkpoint
        self.per_minute = per_minute
        self.per_day = per_day
        self._clock = clock
        self._sleep = sleep
        self._recent: list[float] = []

    def acquire(self) -> None:
        now = self._clock()
        day = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%d")
        used_today = self.checkpoint.quota_count(day)
        if used_today >= self.per_day:
            raise QuotaExceeded(
                f"VirusTotal daily limit reached ({self.per_day} requests/day); "
                "progress saved, re-run to resume"
            )
        if len(self._recent) >= self.per_minute:
            oldest = min(self._recent)
            wait = 60.0 - (now - oldest)
            if wait > 0:
                self._sleep(wait)
                now = max(self._clock(), oldest + 60.0)
        self._recent = [ts for ts in self._recent if now - ts < 60.0]
        self._recent.append(now)
        self.checkpoint.set_quota_count(day, used_today + 1)


class RateLimitedVtClient:
    """Wrap a VirusTotal client to enforce free-tier limits and surface quota stops."""

    def __init__(self, inner: Any, limiter: BatchRateLimiter) -> None:
        self._inner = inner
        self._limiter = limiter

    def _call(self, method: str, value: str) -> EnrichmentResult:
        self._limiter.acquire()
        result = getattr(self._inner, method)(value)
        if result.status == "error":
            summary = result.summary.lower()
            if "429" in summary or "rate limit" in summary or "quota" in summary:
                raise QuotaExceeded(
                    f"VirusTotal rate limit/quota response: {result.summary}; "
                    "progress saved, re-run to resume"
                )
        return result

    def lookup_url(self, url: str) -> EnrichmentResult:
        return self._call("lookup_url", url)

    def lookup_domain(self, domain: str) -> EnrichmentResult:
        return self._call("lookup_domain", domain)

    def lookup_ip(self, ip: str) -> EnrichmentResult:
        return self._call("lookup_ip", ip)

    def lookup_file_hash(self, sha256: str) -> EnrichmentResult:
        return self._call("lookup_file_hash", sha256)


def discover_eml_files(folder: str | Path) -> list[Path]:
    """Recursively find .eml files under folder, sorted by relative path."""
    root = Path(folder)
    if not root.is_dir():
        raise ValueError(f"batch folder not found: {root}")
    return sorted(
        (path for path in root.rglob("*") if path.is_file() and path.suffix.lower() == ".eml"),
        key=lambda path: path.relative_to(root).as_posix(),
    )


def _defang_dots(text: str) -> str:
    return re.sub(r"(?<!\[)\.(?!\])", "[.]", text)


def truncate_url_for_export(url: str, *, max_path_chars: int = _MAX_EXPORT_PATH_CHARS) -> str:
    """Reduce a URL to its defanged registered domain plus a short path."""
    raw = str(url).strip().replace("[.]", ".")
    scheme_match = re.match(r"^(https?|hxxps?)://", raw, re.IGNORECASE)
    scheme = ""
    rest = raw
    if scheme_match:
        raw_scheme = scheme_match.group(1).lower()
        scheme = "hxxps://" if raw_scheme in {"https", "hxxps"} else "hxxp://"
        rest = raw[scheme_match.end() :]
    rest = re.split(r"[?#]", rest, maxsplit=1)[0]
    if "/" in rest:
        host_part, path_part = rest.split("/", 1)
        path = "/" + path_part
    else:
        host_part, path = rest, ""
    if "@" in host_part:
        host_part = host_part.rsplit("@", 1)[1]
    host_plain = host_part.strip(".").lower()
    if host_plain.count(":") == 1:
        host_plain = host_plain.split(":", 1)[0]
    registrable = registered_domain(host_plain)
    display_host = defang_domain(registrable or host_plain)
    segments = [segment for segment in path.split("/") if segment]
    display_path = ""
    if segments:
        safe_segment = defang_text(segments[0])[:max_path_chars]
        display_path = "/" + safe_segment
    return f"{scheme}{display_host}{display_path}"


def _safe_export_file(file_label: str) -> str:
    if not re.search(r"(?:https?|hxxps?)://|[?#]|@", file_label, re.IGNORECASE):
        return file_label
    cleaned = re.split(r"[?#]", file_label, maxsplit=1)[0]
    cleaned = re.sub(
        r"(?:https?|hxxps?)://[^\s]+",
        lambda match: truncate_url_for_export(match.group(0)),
        cleaned,
        flags=re.IGNORECASE,
    )
    return defang_text(cleaned)


def _export_ioc_value(ioc_type: str, value: str) -> str | None:
    # Email-address IOCs can include recipients; exports never include addresses.
    if ioc_type == "email":
        return None
    raw = str(value).strip()
    if not raw:
        return None
    if ioc_type == "url":
        return truncate_url_for_export(raw)
    if ioc_type == "domain":
        return defang_domain(raw.replace("[.]", ".").strip(".").lower())
    if ioc_type == "ip":
        return defang_ip(raw.replace("[.]", ".").strip("[]"))
    return defang_text(raw)


def _top_findings(report: dict[str, Any], limit: int = _MAX_TOP_FINDINGS) -> list[str]:
    findings = [item for item in (report.get("heuristic_findings") or []) if isinstance(item, dict)]
    ranked = sorted(
        findings,
        key=lambda item: (
            int(item.get("points") or 0),
            str(item.get("name") or ""),
        ),
        reverse=True,
    )
    return [
        f"{item.get('name', '')} (+{int(item.get('points') or 0)})"
        for item in ranked[:limit]
        if item.get("name")
    ]


def _defanged_iocs(report: dict[str, Any]) -> list[str]:
    exports: list[str] = []
    seen: set[str] = set()
    for item in report.get("iocs") or []:
        if not isinstance(item, dict):
            continue
        sanitized = _export_ioc_value(str(item.get("type", "")), str(item.get("value", "")))
        if not sanitized or sanitized in seen:
            continue
        seen.add(sanitized)
        exports.append(sanitized)
    return exports


def build_export_record(file_label: str, report: dict[str, Any]) -> dict[str, Any]:
    """Create a sanitized batch export record from one triage report."""
    return {
        "file": _safe_export_file(file_label),
        "verdict": str(report.get("verdict", "")),
        "confidence": report.get("confidence", 0.0),
        "heuristic_score": int(report.get("heuristic_score") or 0),
        "guardrail_override": bool(report.get("guardrail_override", False)),
        "injection_detected": bool(report.get("injection_detected", False)),
        "top_findings": _top_findings(report),
        "defanged_iocs": _defanged_iocs(report),
    }


def export_records(
    records: list[dict[str, Any]],
    output_file: str | Path,
    export_format: str,
) -> Path:
    """Write sanitized batch records as CSV, JSON, or JSONL."""
    fmt = export_format.lower()
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"unsupported export format: {export_format}")
    path = Path(output_file).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(CSV_COLUMNS))
            writer.writeheader()
            for record in records:
                row = dict(record)
                row["top_findings"] = "; ".join(record.get("top_findings") or [])
                row["defanged_iocs"] = "; ".join(record.get("defanged_iocs") or [])
                writer.writerow({column: row.get(column, "") for column in CSV_COLUMNS})
        return path
    if fmt == "json":
        path.write_text(
            json.dumps(records, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return path
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return path


@dataclass
class BatchResult:
    """Outcome of a batch run, including processed records and any quota stop."""

    folder: Path
    total: int
    records: list[dict[str, Any]] = field(default_factory=list)
    stopped_reason: str | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        ranks = {"LIKELY_SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
        worst = max(
            (ranks.get(str(record.get("verdict", "")), 0) for record in self.records),
            default=0,
        )
        if worst:
            return worst
        if self.stopped_reason or self.errors:
            return 1
        return 0


def run_batch(
    folder: str | Path,
    settings: Settings,
    *,
    do_enrich: bool = True,
    do_llm: bool = True,
    redact_body: bool | None = None,
    audit: AuditLogger | None = None,
    store: Store | None = None,
    checkpoint: BatchCheckpoint | None = None,
    vt_client: Any = None,
    urlhaus_client: Any = None,
    llm_client: Any = None,
    detection_config: DetectionConfig | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    show_progress: bool = True,
    save_reports: bool = True,
) -> BatchResult:
    """Process every .eml recursively with resumable progress and VT rate limiting."""
    root = Path(folder).expanduser()
    files = discover_eml_files(root)
    folder_key = str(root.resolve())
    audit = audit or AuditLogger(settings.audit_log_path, redact_values=settings.secrets())
    store = store if store is not None else Store(settings.db_path, ttl_seconds=settings.cache_ttl_seconds)
    checkpoint = checkpoint or BatchCheckpoint(settings.data_dir / DEFAULT_BATCH_STATE_FILENAME)
    config = detection_config or load_detection_config(settings.config_dir)

    urlhaus = urlhaus_client
    vt_for_triage: Any = None
    if do_enrich:
        limiter = BatchRateLimiter(checkpoint, clock=clock, sleep=sleep)
        if vt_client is None and settings.vt_api_key:
            vt_client = VirusTotalClient(
                settings.vt_api_key,
                audit=audit,
                timeout=settings.request_timeout,
                max_retries=settings.max_retries,
                backoff=settings.backoff_seconds,
                sleep=sleep,
            )
        if vt_client is not None:
            vt_for_triage = RateLimitedVtClient(vt_client, limiter)
        if urlhaus is None and settings.urlhaus_auth_key:
            urlhaus = UrlhausClient(
                settings.urlhaus_auth_key,
                audit=audit,
                timeout=settings.request_timeout,
                max_retries=settings.max_retries,
                backoff=settings.backoff_seconds,
            )

    records_by_relative: dict[str, dict[str, Any]] = {}
    stopped_reason: str | None = None
    errors: list[str] = []
    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        transient=False,
    ) if show_progress else None
    task_id: Any = None
    try:
        if progress is not None:
            progress.start()
            task_id = progress.add_task(f"Triaging {root.name or root}", total=len(files))
        for path in files:
            relative = path.relative_to(root).as_posix()
            completed = checkpoint.get_completed(folder_key, relative)
            if completed is not None:
                records_by_relative[relative] = completed
                if progress is not None:
                    progress.advance(task_id)
                continue
            try:
                report, _ = triage_file(
                    path,
                    settings,
                    do_enrich=do_enrich,
                    do_llm=do_llm,
                    redact_body=redact_body,
                    audit=audit,
                    store=store,
                    vt_client=vt_for_triage,
                    urlhaus_client=urlhaus,
                    llm_client=llm_client,
                    detection_config=config,
                    save_report=save_reports,
                    sleep=sleep,
                )
            except QuotaExceeded as exc:
                stopped_reason = str(exc)
                break
            except Exception as exc:  # noqa: BLE001 - batch continues after per-file failures
                errors.append(f"{relative}: {type(exc).__name__}: {exc}")
                if progress is not None:
                    progress.advance(task_id)
                continue
            record = build_export_record(relative, report)
            checkpoint.put_completed(folder_key, relative, record)
            records_by_relative[relative] = record
            if progress is not None:
                progress.advance(task_id)
    finally:
        if progress is not None:
            progress.stop()

    records = [records_by_relative[relative] for relative in sorted(records_by_relative)]
    return BatchResult(
        folder=root,
        total=len(files),
        records=records,
        stopped_reason=stopped_reason,
        errors=errors,
    )
