"""Pipeline orchestration: parse -> IOCs -> heuristics -> enrichment -> verdict -> report."""

from __future__ import annotations

import re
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
    deterministic_verdict,
    is_allowlisted_domain,
    is_email_delivery_domain,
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


def _vt_count(result: EnrichmentResult, key: str, label: str) -> int:
    if key in result.details:
        raw = result.details.get(key)
        if isinstance(raw, bool):
            return int(raw)
        if isinstance(raw, (int, float)):
            return max(0, int(raw))
    match = re.search(rf"(\d+)\s+{label}", result.summary, re.IGNORECASE)
    return int(match.group(1)) if match else 0


def _vt_counts(result: EnrichmentResult) -> tuple[int, int]:
    return (
        _vt_count(result, "malicious", "malicious"),
        _vt_count(result, "suspicious", "suspicious"),
    )


def _vt_malicious_count(result: EnrichmentResult) -> int:
    return _vt_counts(result)[0]


def _vt_is_low_confidence(result: EnrichmentResult, config: DetectionConfig) -> bool:
    malicious_count, suspicious_count = _vt_counts(result)
    if malicious_count >= config.min_malicious_engines:
        return False
    combined = malicious_count + suspicious_count
    if combined < config.min_suspicious_engines:
        return combined > 0
    return malicious_count == 0 and suspicious_count == 0


def assess_enrichment(
    result: EnrichmentResult,
    detection_config: DetectionConfig | None = None,
) -> EnrichmentResult:
    """Attach score weight, hard-evidence status, and allowlist handling to one result."""
    config = detection_config or load_detection_config()
    weights = config.weights
    points = 0
    hard_evidence = False
    allowlisted = False
    email_delivery = False
    low_confidence = False
    malicious = result.malicious
    summary = result.summary
    host = result.indicator.strip().strip(".").lower()

    host_level = result.indicator_type in {"host", "domain"}
    if (
        host_level
        and result.provider in _GUARDRAIL_PROVIDERS
        and is_allowlisted_domain(host, config)
    ):
        allowlisted = True
        low_confidence = (
            result.provider == "virustotal"
            and result.status == "ok"
            and _vt_is_low_confidence(result, config)
        )
        if result.status in {"ok", "not_found"} and "allowlisted domain" not in summary.lower():
            notes = ["allowlisted domain"]
            if result.status == "ok" and result.malicious:
                notes.append("host-level escalation skipped")
            if low_confidence:
                notes.append("low-confidence detection, ignored")
            summary = f"{summary} ({'; '.join(notes)})"
        if result.status == "ok" and result.malicious:
            malicious = False
        return replace(
            result,
            malicious=malicious,
            summary=summary,
            points=0,
            hard_evidence=False,
            allowlisted=True,
            email_delivery=False,
            low_confidence=low_confidence,
        )

    if (
        host_level
        and result.provider in _GUARDRAIL_PROVIDERS
        and is_email_delivery_domain(host, config)
    ):
        email_delivery = True
        low_confidence = (
            result.provider == "virustotal"
            and result.status == "ok"
            and _vt_is_low_confidence(result, config)
        )
        if result.status in {"ok", "not_found"} and "email delivery infrastructure" not in summary.lower():
            notes = ["email delivery infrastructure"]
            if result.status == "ok" and result.malicious:
                notes.append("host-level escalation skipped")
            if low_confidence:
                notes.append("low-confidence detection, ignored")
            summary = f"{summary} ({'; '.join(notes)})"
        if result.status == "ok" and result.malicious:
            malicious = False
        return replace(
            result,
            malicious=malicious,
            summary=summary,
            points=0,
            hard_evidence=False,
            allowlisted=False,
            email_delivery=True,
            low_confidence=low_confidence,
        )

    if result.provider == "urlhaus" and result.status == "ok" and result.malicious:
        if result.indicator_type in {"url", "sha256"}:
            points = int(weights.get("urlhaus_exact_match", 60))
            hard_evidence = True
        elif result.indicator_type == "host":
            points = int(weights.get("urlhaus_host_match", 10))
            hard_evidence = False
    elif result.provider == "virustotal" and result.status == "ok":
        malicious_count, suspicious_count = _vt_counts(result)
        combined_suspicious = malicious_count + suspicious_count
        if malicious_count >= config.min_malicious_engines:
            points = int(weights.get("virustotal_malicious_engines", 60))
            hard_evidence = True
            malicious = True
        elif (
            malicious_count > 0 or suspicious_count > 0
        ) and combined_suspicious >= config.min_suspicious_engines:
            points = int(weights.get("virustotal_low_detections", 5))
            hard_evidence = False
            malicious = False
        else:
            points = 0
            hard_evidence = False
            malicious = False
            if malicious_count > 0 or suspicious_count > 0:
                low_confidence = True
                note = "low-confidence detection, ignored"
                if note not in summary.lower():
                    summary = f"{summary} ({note})"

    return replace(
        result,
        malicious=malicious,
        summary=summary,
        points=points,
        hard_evidence=hard_evidence,
        allowlisted=allowlisted,
        email_delivery=email_delivery,
        low_confidence=low_confidence,
    )


def assess_enrichments(
    enrichments: list[EnrichmentResult],
    detection_config: DetectionConfig | None = None,
) -> list[EnrichmentResult]:
    """Classify every enrichment result using the resolved detection config."""
    config = detection_config or load_detection_config()
    return [assess_enrichment(result, config) for result in enrichments]


def compute_guardrail_floor(
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
    detection_config: DetectionConfig | None = None,
) -> tuple[Verdict, str | None]:
    """Return the minimum verdict hard evidence supports, plus a reason if above LIKELY_SAFE."""
    config = detection_config or load_detection_config()
    floor = Verdict.LIKELY_SAFE
    reasons: list[str] = []
    assessed = assess_enrichments(enrichments, config)
    enrichment_score = sum(int(e.points) for e in assessed)
    total_score = score + enrichment_score

    heuristic = deterministic_verdict(
        findings, assessed, score=score, config=config
    )
    if heuristic is not Verdict.LIKELY_SAFE:
        if enrichment_score:
            reasons.append(
                f"heuristic + enrichment risk score {total_score} "
                f"(heuristics {score} + enrichment {enrichment_score}) maps to {heuristic.value}"
            )
        else:
            reasons.append(f"heuristic risk score {total_score} maps to {heuristic.value}")
        if _VERDICT_RANK[heuristic] > _VERDICT_RANK[floor]:
            floor = heuristic

    malicious_hits = [
        f"{e.provider} flagged {e.indicator_type} {e.indicator} "
        f"(hard evidence, weight +{e.points})"
        for e in assessed
        if e.hard_evidence and e.provider in _GUARDRAIL_PROVIDERS
    ]
    if malicious_hits:
        reasons.append(
            "threat intelligence reported hard malicious indicator(s): "
            + "; ".join(malicious_hits[:5])
        )
        if _VERDICT_RANK[Verdict.MALICIOUS] > _VERDICT_RANK[floor]:
            floor = Verdict.MALICIOUS

    return floor, ("; ".join(reasons) if reasons else None)


def _llm_escalation_supported(
    verdict_result: VerdictResult,
    findings: list[HeuristicFinding],
) -> bool:
    """LLM may raise the deterministic verdict only when it cites strong evidence."""
    finding_map = {f.id: f for f in findings if f.id}
    cited_findings = [
        finding_map[cited] for cited in verdict_result.cited_evidence if cited in finding_map
    ]
    if any(f.severity == "high" for f in cited_findings):
        return True
    if any(f.name == INJECTION_FINDING_NAME for f in cited_findings):
        return True
    medium_ids = {f.id for f in cited_findings if f.severity == "medium"}
    return len(medium_ids) >= 2


def apply_guardrail(
    verdict_result: VerdictResult,
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
    detection_config: DetectionConfig | None = None,
) -> VerdictResult:
    """Keep the deterministic verdict as floor and gate unsupported LLM escalation."""
    floor, floor_reason = compute_guardrail_floor(
        findings, enrichments, score, detection_config
    )
    floor_rank = _VERDICT_RANK[floor]
    llm_rank = _VERDICT_RANK[verdict_result.verdict]

    if floor is not Verdict.LIKELY_SAFE and llm_rank < floor_rank:
        reason = (
            f"LLM verdict {verdict_result.verdict.value} raised to {floor.value}: "
            f"{floor_reason}"
        )
        return replace(
            verdict_result,
            verdict=floor,
            rationale=f"{verdict_result.rationale} [Guardrail override: {reason}]",
            guardrail_override=True,
            guardrail_reason=reason,
            llm_escalated=False,
            llm_note=None,
        )

    if llm_rank > floor_rank:
        if _llm_escalation_supported(verdict_result, findings):
            return replace(
                verdict_result,
                guardrail_override=False,
                guardrail_reason=None,
                llm_escalated=True,
                llm_note=None,
            )
        return replace(
            verdict_result,
            verdict=floor,
            guardrail_override=False,
            guardrail_reason=None,
            llm_escalated=False,
            llm_note=verdict_result.rationale,
        )

    return replace(
        verdict_result,
        guardrail_override=False,
        guardrail_reason=None,
        llm_escalated=False,
        llm_note=None,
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
    enrichment_score = sum(int(e.points) for e in enrichments)
    total_score = score + enrichment_score
    config = detection_config or load_detection_config()
    heuristic_value = deterministic_verdict(
        findings, [], score=score, config=config
    ).value
    total_value = deterministic_verdict(
        findings, enrichments, score=score, config=config
    ).value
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
        "enrichment_score": enrichment_score,
        "total_score": total_score,
        "heuristic_verdict": heuristic_value,
        "total_verdict": total_value,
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
                "points": e.points,
                "weight": e.points,
                "hard_evidence": bool(e.hard_evidence),
                "allowlisted": bool(e.allowlisted),
                "email_delivery": bool(e.email_delivery),
                "low_confidence": bool(e.low_confidence),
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
    enrichments = assess_enrichments(enrichments, config)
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
