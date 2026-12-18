"""Pipeline orchestration: parse -> IOCs -> heuristics -> enrichment -> verdict -> report."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLogger
from .cache import Store
from .config import Settings
from .enrichment import enrich
from .heuristics import heuristic_verdict, run_heuristics, score_findings
from .ioc import extract_iocs
from .llm import fallback_verdict, reason_verdict
from .models import EnrichmentResult, HeuristicFinding, VerdictResult
from .parser import parse_eml
from .report import build_report, write_report


def build_evidence_bundle(
    email: Any,
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
) -> dict[str, Any]:
    """Build the JSON-serializable evidence bundle passed to the LLM.

    Only structured pipeline evidence is sent; raw message bodies are never included.
    """
    skipped = sum(1 for e in enrichments if e.status == "skipped")
    return {
        "untrusted_email_metadata": {
            "subject": email.subject[:200],
            "from": f"{email.from_display} <{email.from_address}>".strip(),
            "reply_to": email.reply_to,
            "return_path": email.return_path,
            "attachment_names": [a.filename for a in email.attachments],
            "has_password_form": email.has_password_form,
            "auth_headers_present": bool(email.auth_headers),
        },
        "heuristic_score": score,
        "heuristic_verdict": heuristic_verdict(score).value,
        "heuristic_findings": [
            {
                "id": f.id,
                "name": f.name,
                "severity": f.severity,
                "points": f.points,
                "description": f.description,
                "evidence": f.evidence,
            }
            for f in findings
        ],
        "enrichments": [
            {
                "id": e.id,
                "provider": e.provider,
                "indicator_type": e.indicator_type,
                "indicator": e.indicator,
                "status": e.status,
                "malicious": e.malicious,
                "summary": e.summary,
            }
            for e in enrichments
            if e.status != "skipped"
        ],
        "skipped_enrichments": skipped,
    }


def triage_file(
    path: str | Path,
    settings: Settings,
    *,
    do_enrich: bool = True,
    do_llm: bool = True,
    audit: AuditLogger | None = None,
    store: Store | None = None,
    vt_client: Any = None,
    urlhaus_client: Any = None,
    llm_client: Any = None,
    save_report: bool = True,
    output_dir: str | Path | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, Any], Path | None]:
    """Run the full triage pipeline for one .eml file and return (report, report_path)."""
    audit = audit or AuditLogger(settings.audit_log_path, redact_values=settings.secrets())
    store = store if store is not None else Store(settings.db_path, ttl_seconds=settings.cache_ttl_seconds)

    parsed = parse_eml(path)
    iocs = extract_iocs(parsed)
    findings = run_heuristics(parsed, iocs)
    score = score_findings(findings)
    for index, finding in enumerate(findings, start=1):
        finding.id = f"H{index}"

    if do_enrich:
        enrichments = enrich(
            iocs,
            parsed.attachments,
            settings,
            audit,
            store=store,
            vt_client=vt_client,
            urlhaus_client=urlhaus_client,
        )
    else:
        enrichments = []
    for index, result in enumerate(enrichments, start=1):
        result.id = f"E{index}"

    evidence = build_evidence_bundle(parsed, findings, enrichments, score)
    if do_llm:
        verdict_result: VerdictResult = reason_verdict(
            evidence, settings, audit, client=llm_client, sleep=sleep
        )
    else:
        audit.log("gemini.verdict", "disabled", "skipped: reasoning disabled by option")
        verdict_result = fallback_verdict(evidence, "LLM reasoning disabled by option.")

    report = build_report(
        input_file=str(path),
        email=parsed,
        iocs=iocs,
        findings=findings,
        enrichments=enrichments,
        score=score,
        verdict_result=verdict_result,
    )
    case_id = store.save_case(
        input_file=Path(path).name,
        verdict=verdict_result.verdict.value,
        confidence=report["confidence"],
        report=report,
    )
    report["case_id"] = case_id
    store.update_case_report(case_id, report)

    report_path: Path | None = None
    if save_report:
        report_path = write_report(report, output_dir if output_dir is not None else settings.reports_dir)
    return report, report_path
