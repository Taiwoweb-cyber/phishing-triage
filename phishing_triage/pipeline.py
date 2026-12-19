"""Pipeline orchestration: parse -> IOCs -> heuristics -> enrichment -> verdict -> report."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from .audit import AuditLogger
from .cache import Store
from .config import Settings
from .detection_config import DetectionConfig, load_detection_config
from .enrichment import enrich
from .heuristics import (
    INJECTION_FINDING_NAME,
    heuristic_verdict,
    run_heuristics,
    score_findings,
)
from .ioc import extract_iocs
from .llm import fallback_verdict, reason_verdict
from .models import IOC, EnrichmentResult, HeuristicFinding, Verdict, VerdictResult
from .parser import parse_eml
from .report import build_report, write_report

_VERDICT_RANK = {Verdict.LIKELY_SAFE: 0, Verdict.SUSPICIOUS: 1, Verdict.MALICIOUS: 2}
_GUARDRAIL_PROVIDERS = {"virustotal", "urlhaus"}


def compute_guardrail_floor(
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
    detection_config: DetectionConfig | None = None,
) -> tuple[Verdict, str | None]:
    """Return the minimum verdict hard evidence supports, plus a reason if above LIKELY_SAFE."""
    floor = Verdict.LIKELY_SAFE
    reasons: list[str] = []

    heuristic = heuristic_verdict(score, detection_config)
    if heuristic is not Verdict.LIKELY_SAFE:
        reasons.append(f"heuristic risk score {score} maps to {heuristic.value}")
        if _VERDICT_RANK[heuristic] > _VERDICT_RANK[floor]:
            floor = heuristic

    malicious_hits = [
        f"{e.provider} flagged {e.indicator_type} {e.indicator}"
        for e in enrichments
        if e.malicious and e.provider in _GUARDRAIL_PROVIDERS
    ]
    if malicious_hits:
        reasons.append("threat intelligence reported malicious indicator(s): " + "; ".join(malicious_hits[:5]))
        if _VERDICT_RANK[Verdict.MALICIOUS] > _VERDICT_RANK[floor]:
            floor = Verdict.MALICIOUS

    return floor, ("; ".join(reasons) if reasons else None)


def apply_guardrail(
    verdict_result: VerdictResult,
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
    detection_config: DetectionConfig | None = None,
) -> VerdictResult:
    """Never let the LLM lower the verdict below what hard evidence supports."""
    floor, floor_reason = compute_guardrail_floor(
        findings, enrichments, score, detection_config
    )
    if floor is Verdict.LIKELY_SAFE or _VERDICT_RANK[verdict_result.verdict] >= _VERDICT_RANK[floor]:
        return replace(verdict_result, guardrail_override=False, guardrail_reason=None)

    reason = f"LLM verdict {verdict_result.verdict.value} raised to {floor.value}: {floor_reason}"
    return replace(
        verdict_result,
        verdict=floor,
        rationale=f"{verdict_result.rationale} [Guardrail override: {reason}]",
        guardrail_override=True,
        guardrail_reason=reason,
    )


def build_evidence_bundle(
    email: Any,
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
    *,
    iocs: list[IOC] | None = None,
    redact_body: bool = False,
    detection_config: DetectionConfig | None = None,
) -> dict[str, Any]:
    """Build the JSON-serializable evidence bundle passed to the LLM.

    Raw message bodies are never included. With redact_body enabled, heuristic finding
    evidence snippets are omitted too, leaving headers, extracted indicators, and finding
    metadata only.
    """
    skipped = sum(1 for e in enrichments if e.status == "skipped")
    finding_items = []
    for f in findings:
        item = {
            "id": f.id,
            "name": f.name,
            "severity": f.severity,
            "points": f.points,
            "description": f.description,
            "evidence": [] if redact_body else f.evidence,
        }
        finding_items.append(item)
    bundle: dict[str, Any] = {
        "untrusted_email_metadata": {
            "subject": email.subject[:200],
            "from": f"{email.from_display} <{email.from_address}>".strip(),
            "reply_to": email.reply_to,
            "return_path": email.return_path,
            "attachment_names": [a.filename for a in email.attachments],
            "has_password_form": email.has_password_form,
            "auth_headers_present": bool(email.auth_headers),
        },
        "iocs": [
            {
                "type": ioc.type.value,
                "value": ioc.value,
                "sources": list(ioc.sources),
            }
            for ioc in (iocs or [])
        ],
        "heuristic_score": score,
        "heuristic_verdict": heuristic_verdict(score, detection_config).value,
        "injection_detected": any(f.name == INJECTION_FINDING_NAME for f in findings),
        "heuristic_findings": finding_items,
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
    if redact_body:
        bundle["body_redacted"] = True
    return bundle


def triage_file(
    path: str | Path,
    settings: Settings,
    *,
    do_enrich: bool = True,
    do_llm: bool = True,
    redact_body: bool | None = None,
    audit: AuditLogger | None = None,
    store: Store | None = None,
    vt_client: Any = None,
    urlhaus_client: Any = None,
    llm_client: Any = None,
    save_report: bool = True,
    output_dir: str | Path | None = None,
    detection_config: DetectionConfig | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, Any], Path | None]:
    """Run the full triage pipeline for one .eml file and return (report, report_path)."""
    audit = audit or AuditLogger(settings.audit_log_path, redact_values=settings.secrets())
    store = store if store is not None else Store(settings.db_path, ttl_seconds=settings.cache_ttl_seconds)
    config = detection_config or load_detection_config(settings.config_dir)

    parsed = parse_eml(path)
    iocs = extract_iocs(parsed)
    findings = run_heuristics(parsed, iocs, detection_config=config)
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

    use_redaction = settings.redact_body if redact_body is None else bool(redact_body)
    evidence = build_evidence_bundle(
        parsed,
        findings,
        enrichments,
        score,
        iocs=iocs,
        redact_body=use_redaction,
        detection_config=config,
    )
    injection_detected = bool(evidence["injection_detected"])
    if do_llm:
        verdict_result: VerdictResult = reason_verdict(
            evidence,
            settings,
            audit,
            client=llm_client,
            sleep=sleep,
            redact_body=use_redaction,
        )
    else:
        audit.log(
            f"{settings.llm_provider}.verdict",
            "disabled",
            "skipped: reasoning disabled by option",
        )
        verdict_result = fallback_verdict(
            evidence,
            "LLM reasoning disabled by option.",
            provider=settings.llm_provider,
        )
    verdict_result = apply_guardrail(verdict_result, findings, enrichments, score, config)

    report = build_report(
        input_file=str(path),
        email=parsed,
        iocs=iocs,
        findings=findings,
        enrichments=enrichments,
        score=score,
        verdict_result=verdict_result,
        injection_detected=injection_detected,
        redact_body=use_redaction,
        detection_config=config,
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
