"""Report construction (defanged JSON) and readable rich summary rendering."""

from __future__ import annotations

import io
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .defang import defang_indicator, defang_text
from .detection_config import DetectionConfig, load_detection_config
from .heuristics import heuristic_verdict
from .models import (
    IOC,
    EnrichmentResult,
    HeuristicFinding,
    ParsedEmail,
    VerdictResult,
)


def _defang_obj(value: Any) -> Any:
    if isinstance(value, str):
        return defang_text(value)
    if isinstance(value, dict):
        return {k: _defang_obj(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_defang_obj(v) for v in value]
    return value


def _indicator_report_value(indicator_type: str, value: str) -> str:
    if indicator_type in {"url", "domain", "ip", "email"}:
        return defang_indicator(indicator_type, value)
    return defang_text(value)


def resolve_citations(
    cited_ids: list[str],
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
) -> list[dict[str, str]]:
    """Map cited evidence IDs to defanged human-readable descriptions."""
    finding_map = {f.id: f for f in findings if f.id}
    enrichment_map = {e.id: e for e in enrichments if e.id}
    resolved: list[dict[str, str]] = []
    for cited in cited_ids:
        if cited in finding_map:
            f = finding_map[cited]
            text = f"{f.severity} {f.name} (+{f.points}): {f.description}"
        elif cited in enrichment_map:
            e = enrichment_map[cited]
            text = f"{e.provider} {e.indicator_type} {e.indicator}: {e.status} - {e.summary}"
        else:
            continue
        resolved.append({"id": cited, "text": defang_text(text)})
    return resolved


def build_report(
    *,
    input_file: str,
    email: ParsedEmail,
    iocs: list[IOC],
    findings: list[HeuristicFinding],
    enrichments: list[EnrichmentResult],
    score: int,
    verdict_result: VerdictResult,
    injection_detected: bool = False,
    redact_body: bool = False,
    detection_config: DetectionConfig | None = None,
) -> dict[str, Any]:
    """Build the machine-readable report with every string defanged."""
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "input_file": Path(input_file).name,
        "verdict": verdict_result.verdict.value,
        "confidence": round(float(verdict_result.confidence), 3),
        "guardrail_override": bool(verdict_result.guardrail_override),
        "guardrail_reason": (
            defang_text(verdict_result.guardrail_reason) if verdict_result.guardrail_reason else None
        ),
        "injection_detected": bool(injection_detected),
        "rationale": defang_text(verdict_result.rationale),
        "cited_evidence": resolve_citations(verdict_result.cited_evidence, findings, enrichments),
        "heuristic_score": score,
        "heuristic_verdict": heuristic_verdict(score, detection_config).value,
        "llm_used": verdict_result.llm_used,
        "llm_provider": verdict_result.provider,
        "model": verdict_result.model,
        "redact_body": bool(redact_body),
        "data_left_machine": bool(
            verdict_result.llm_used and verdict_result.provider not in {"ollama", "none"}
        ),
        "heuristic_findings": [
            {
                "id": f.id,
                "name": f.name,
                "severity": f.severity,
                "points": f.points,
                "description": defang_text(f.description),
                "evidence": [defang_text(item) for item in f.evidence],
            }
            for f in findings
        ],
        "iocs": [
            {
                "type": ioc.type.value,
                "value": defang_indicator(ioc.type.value, ioc.value),
                "sources": ioc.sources,
            }
            for ioc in iocs
        ],
        "attachments": [
            {
                "filename": defang_text(a.filename),
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "sha256": a.sha256,
            }
            for a in email.attachments
        ],
        "enrichments": [
            {
                "id": e.id,
                "provider": e.provider,
                "indicator_type": e.indicator_type,
                "indicator": _indicator_report_value(e.indicator_type, e.indicator),
                "status": e.status,
                "malicious": e.malicious,
                "summary": defang_text(e.summary),
                "details": _defang_obj(e.details),
            }
            for e in enrichments
        ],
    }


def write_report(report: dict[str, Any], reports_dir: str | Path) -> Path:
    """Write the report JSON to reports_dir and return the written path."""
    directory = Path(reports_dir)
    directory.mkdir(parents=True, exist_ok=True)
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(str(report.get("input_file", "email"))).stem)[:50]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    case_part = f"_{report['case_id']}" if report.get("case_id") is not None else ""
    path = directory / f"report_{stamp}{case_part}_{stem or 'email'}.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _text(value: Any) -> Text:
    return Text(str(value))


def render_explanation(
    report: dict[str, Any],
    detection_config: DetectionConfig | None = None,
) -> str:
    """Explain each heuristic finding, its points, and the threshold that was crossed."""
    config = detection_config or load_detection_config()
    suspicious = config.suspicious_threshold
    malicious = config.malicious_threshold
    score = int(report.get("heuristic_score") or 0)
    final_verdict = str(report.get("verdict", ""))
    heuristic_value = str(
        report.get("heuristic_verdict") or heuristic_verdict(score, config).value
    )

    if score >= malicious:
        threshold_name = f"MALICIOUS threshold ({malicious})"
        threshold_line = (
            f"Threshold crossed: MALICIOUS (heuristic score {score} >= {malicious})"
        )
    elif score >= suspicious:
        threshold_name = f"SUSPICIOUS threshold ({suspicious})"
        threshold_line = (
            f"Threshold crossed: SUSPICIOUS (heuristic score {score} >= {suspicious}; "
            f"MALICIOUS threshold is {malicious})"
        )
    else:
        threshold_name = "none"
        threshold_line = (
            f"Threshold crossed: none (heuristic score {score} < SUSPICIOUS threshold "
            f"{suspicious}; MALICIOUS threshold is {malicious})"
        )

    lines = [
        f"Final verdict: {final_verdict}",
        f"Heuristic verdict: {heuristic_value}",
        f"Heuristic score: {score}",
        f"Thresholds: SUSPICIOUS >= {suspicious}, MALICIOUS >= {malicious}",
        threshold_line,
    ]
    if report.get("guardrail_override"):
        lines.append(f"Guardrail override: {report.get('guardrail_reason', '')}")
    if final_verdict and heuristic_value and final_verdict != heuristic_value:
        lines.append(
            f"Final verdict {final_verdict} differs from heuristic verdict {heuristic_value} "
            "because of LLM reasoning, guardrail, or threat-intelligence evidence."
        )
    findings = report.get("heuristic_findings") or []
    if not findings:
        lines.append("Findings: none")
        lines.append(f"  Threshold crossed: {threshold_name}")
        return "\n".join(lines) + "\n"
    lines.append("Findings:")
    for finding in findings:
        points = int(finding.get("points") or 0)
        lines.append(
            f"  {finding.get('id', '')} {finding.get('name', '')}: +{points} points "
            f"({finding.get('severity', '')}) - {finding.get('description', '')} "
            f"[threshold crossed: {threshold_name}]"
        )
    return "\n".join(lines) + "\n"


def render_summary(report: dict[str, Any]) -> str:
    """Render a readable, fully defanged summary using rich."""
    buffer = io.StringIO()
    console = Console(file=buffer, width=100, force_terminal=False, color_system=None, highlight=False)

    verdict = str(report.get("verdict", ""))
    color = {"MALICIOUS": "bold red", "SUSPICIOUS": "bold yellow"}.get(verdict, "bold green")
    confidence = float(report.get("confidence", 0.0))
    console.print(
        Panel.fit(
            Text(f"{verdict}  (confidence {confidence:.0%})", style=color),
            title="Phishing Triage Verdict",
        )
    )
    if report.get("guardrail_override"):
        console.print(
            Panel(
                Text(
                    f"GUARDRAIL OVERRIDE: {report.get('guardrail_reason', '')}",
                    style="bold red",
                ),
                title="Guardrail",
            )
        )
    if report.get("injection_detected"):
        console.print(
            Text(
                "PROMPT INJECTION DETECTED: email text addressed to an AI/analyzer "
                "was ignored and treated as a phishing indicator.",
                style="bold red",
            )
        )
    console.print(_text(f"File: {report.get('input_file', '')}"))
    console.print(
        _text(
            f"Heuristic score: {report.get('heuristic_score', 0)} "
            f"({report.get('heuristic_verdict', '')})"
        )
    )
    if report.get("case_id") is not None:
        console.print(_text(f"Case ID: {report['case_id']}"))
    model_note = report.get("model") if report.get("llm_used") else "heuristic fallback"
    provider_note = report.get("llm_provider")
    if provider_note:
        model_note = f"{model_note} (provider: {provider_note})"
    console.print(_text(f"Reasoning: {model_note}"))
    if report.get("llm_provider") == "none":
        console.print(
            Text(
                "Privacy: No email content left the machine (LLM provider is none).",
                style="bold green",
            )
        )
    elif report.get("redact_body"):
        console.print(_text("Privacy: LLM received headers, indicators, and findings only (body redacted)."))
    console.print()
    console.print(_text(f"Rationale: {report.get('rationale', '')}"))
    console.print()

    cited = report.get("cited_evidence") or []
    if cited:
        console.print(_text("Cited evidence:"))
        for item in cited:
            console.print(_text(f"  [{item['id']}] {item['text']}"))
        console.print()

    findings = report.get("heuristic_findings") or []
    if findings:
        table = Table(title="Heuristic findings")
        for col in ("ID", "Severity", "Pts", "Finding", "Evidence"):
            table.add_column(col)
        for f in findings:
            table.add_row(
                _text(f.get("id", "")),
                _text(f.get("severity", "")),
                _text(f.get("points", "")),
                _text(f.get("name", "")),
                _text("; ".join(f.get("evidence") or []) or "-"),
            )
        console.print(table)
        console.print()

    iocs = report.get("iocs") or []
    if iocs:
        table = Table(title="Indicators (defanged)")
        table.add_column("Type")
        table.add_column("Value")
        table.add_column("Sources")
        for ioc in iocs:
            table.add_row(
                _text(ioc.get("type", "")),
                _text(ioc.get("value", "")),
                _text(", ".join(ioc.get("sources") or [])),
            )
        console.print(table)
        console.print()

    enrichments = report.get("enrichments") or []
    if enrichments:
        table = Table(title="Threat intelligence")
        for col in ("ID", "Provider", "Indicator", "Status", "Summary"):
            table.add_column(col)
        for e in enrichments:
            table.add_row(
                _text(e.get("id", "")),
                _text(e.get("provider", "")),
                _text(e.get("indicator", "")),
                _text(e.get("status", "")),
                _text(e.get("summary", "")),
            )
        console.print(table)
        console.print()

    attachments = report.get("attachments") or []
    if attachments:
        table = Table(title="Attachments (hashed only, never opened)")
        for col in ("Filename", "Content-Type", "Bytes", "SHA-256"):
            table.add_column(col)
        for a in attachments:
            table.add_row(
                _text(a.get("filename", "")),
                _text(a.get("content_type", "")),
                _text(a.get("size_bytes", "")),
                _text(a.get("sha256", "")),
            )
        console.print(table)

    return buffer.getvalue()
