"""Optional local Streamlit UI for triaging uploaded .eml files."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

from phishing_triage.config import Settings, load_settings
from phishing_triage.defang import defang_text
from phishing_triage.detection_config import (
    ConfigError,
    DetectionConfig,
    load_detection_config,
)
from phishing_triage.pipeline import triage_file

LOOPBACK_ADDRESSES = frozenset({"127.0.0.1", "localhost", "::1"})


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _safe_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _text(value: Any) -> str:
    return defang_text("" if value is None else str(value))


def defang_report(value: Any) -> Any:
    """Recursively defang every string in a report while preserving its structure."""
    if isinstance(value, str):
        return defang_text(value)
    if isinstance(value, dict):
        return {key: defang_report(item) for key, item in value.items()}
    if isinstance(value, list):
        return [defang_report(item) for item in value]
    return value


def llm_privacy_warning(settings: Settings) -> str | None:
    """Return a warning when a non-local LLM provider is enabled, otherwise None."""
    provider = str(getattr(settings, "llm_provider", "none") or "none").strip().lower()
    if provider == "none":
        return None
    return (
        f"LLM provider '{provider}' is enabled. Email content is sent to that provider "
        "for reasoning. Set LLM_PROVIDER=none to keep email content local."
    )


def triage_email_bytes(
    email_bytes: bytes,
    settings: Settings,
    *,
    detection_config: DetectionConfig | None = None,
    do_enrich: bool = True,
    do_llm: bool = True,
) -> dict[str, Any]:
    """Triage uploaded .eml bytes through the existing pipeline and return its report."""
    if not email_bytes:
        raise ValueError("email content is empty")
    with tempfile.TemporaryDirectory(prefix="phishing-triage-ui-") as tmpdir:
        path = Path(tmpdir) / "upload.eml"
        path.write_bytes(email_bytes)
        report, _ = triage_file(
            path,
            settings,
            do_enrich=do_enrich,
            do_llm=do_llm,
            save_report=False,
            detection_config=detection_config,
        )
    return report


def report_json_bytes(report: dict[str, Any]) -> bytes:
    """Serialize a defanged report as pretty UTF-8 JSON for download."""
    return json.dumps(defang_report(report), indent=2, ensure_ascii=False).encode("utf-8")


def evidence_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Build defanged heuristic evidence table rows."""
    rows: list[dict[str, Any]] = []
    for finding in report.get("heuristic_findings") or []:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
        rows.append(
            {
                "ID": _text(finding.get("id", "")),
                "Severity": _text(finding.get("severity", "")),
                "Points": _safe_int(finding.get("points", 0)),
                "Finding": _text(finding.get("name", "")),
                "Description": _text(finding.get("description", "")),
                "Evidence": "; ".join(_text(item) for item in evidence),
            }
        )
    return rows


def ioc_rows(report: dict[str, Any]) -> list[dict[str, str]]:
    """Build defanged IOC table rows."""
    rows: list[dict[str, str]] = []
    for ioc in report.get("iocs") or []:
        if not isinstance(ioc, dict):
            continue
        sources = ioc.get("sources") or []
        if isinstance(sources, str):
            sources = [sources]
        rows.append(
            {
                "Type": _text(ioc.get("type", "")),
                "Value": _text(ioc.get("value", "")),
                "Sources": ", ".join(_text(source) for source in sources),
            }
        )
    return rows


def enrichment_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Build defanged threat-intelligence table rows."""
    rows: list[dict[str, Any]] = []
    for enrichment in report.get("enrichments") or []:
        if not isinstance(enrichment, dict):
            continue
        rows.append(
            {
                "ID": _text(enrichment.get("id", "")),
                "Provider": _text(enrichment.get("provider", "")),
                "Type": _text(enrichment.get("indicator_type", "")),
                "Indicator": _text(enrichment.get("indicator", "")),
                "Status": _text(enrichment.get("status", "")),
                "Malicious": "yes" if enrichment.get("malicious") else "no",
                "Weight": _safe_int(enrichment.get("points", enrichment.get("weight", 0))),
                "Hard evidence": "yes" if enrichment.get("hard_evidence") else "no",
                "Allowlisted": "yes" if enrichment.get("allowlisted") else "no",
                "Email delivery": "yes" if enrichment.get("email_delivery") else "no",
                "Summary": _text(enrichment.get("summary", "")),
            }
        )
    return rows


def is_loopback_address(address: str | None) -> bool:
    """Return True when a bind address is unset or localhost-only."""
    if not address or not str(address).strip():
        return True
    return str(address).strip().lower() in LOOPBACK_ADDRESSES


def render_report(st: Any, report: dict[str, Any]) -> None:
    """Render the verdict banner, evidence, IOCs, threat intel, and JSON download."""
    report = defang_report(report)
    verdict = str(report.get("verdict") or "UNKNOWN").upper()
    confidence = _safe_float(report.get("confidence"))
    score = _safe_int(report.get("heuristic_score"))
    heuristic_verdict = _text(report.get("heuristic_verdict", ""))
    banner = (
        f"Verdict: {verdict} - confidence {confidence:.0%} - heuristic score {score} "
        f"({heuristic_verdict})"
    )
    if verdict == "MALICIOUS":
        st.error(banner)
    elif verdict == "SUSPICIOUS":
        st.warning(banner)
    else:
        st.success(banner)
    if report.get("guardrail_override"):
        st.warning(f"Guardrail override: {_text(report.get('guardrail_reason', ''))}")
    if report.get("llm_escalated"):
        st.info("LLM escalation accepted based on cited strong evidence.")
    if report.get("llm_note"):
        st.warning(f"LLM note (not applied): {_text(report.get('llm_note', ''))}")
    if report.get("injection_detected"):
        st.error(
            "Prompt injection detected: text addressed to an AI/analyzer was ignored and "
            "treated as a phishing indicator."
        )
    rationale = report.get("rationale")
    if rationale:
        st.markdown(f"**Rationale:** {_text(rationale)}")

    st.subheader("Evidence")
    findings = evidence_rows(report)
    if findings:
        st.dataframe(findings, hide_index=True)
    else:
        st.info("No heuristic findings were raised.")

    st.subheader("Indicators of Compromise (defanged)")
    indicators = ioc_rows(report)
    if indicators:
        st.dataframe(indicators, hide_index=True)
    else:
        st.info("No indicators extracted.")

    st.subheader("Threat Intelligence")
    enrichments = enrichment_rows(report)
    if enrichments:
        st.dataframe(enrichments, hide_index=True)
    else:
        st.info("No threat-intelligence results.")

    st.download_button(
        label="Download JSON report",
        data=report_json_bytes(report),
        file_name="triage-report.json",
        mime="application/json",
        key="download-json-report",
    )


def run_app() -> None:
    """Run the local-only Streamlit application."""
    try:
        import streamlit as st
        from streamlit import config as st_config
    except ImportError as exc:
        raise SystemExit(
            'Streamlit is not installed. Install the UI extra: pip install "phishing-triage[ui]"'
        ) from exc

    st.set_page_config(page_title="Phishing Email Triage", layout="wide")
    try:
        server_address = st_config.get_option("server.address")
    except Exception:  # noqa: BLE001 - config lookup is best effort
        server_address = None
    if not is_loopback_address(server_address):
        st.error(
            "This UI is restricted to localhost. Restart Streamlit with "
            "--server.address 127.0.0.1."
        )
        st.stop()
        return

    settings = load_settings()
    try:
        detection_config = load_detection_config(settings.config_dir)
    except ConfigError as exc:
        st.error(f"Invalid detection configuration: {_text(exc)}")
        st.stop()
        return

    st.title("Phishing Email Triage")
    st.caption(
        "Local-only static triage. Email URLs are never fetched, attachments are never "
        "opened, and indicators are displayed defanged."
    )
    warning = llm_privacy_warning(settings)
    if warning:
        st.warning(warning)

    uploaded = st.file_uploader("Upload a suspicious email (.eml)", type=["eml"])
    if uploaded is None:
        st.session_state["triage_digest"] = None
        st.session_state["triage_report"] = None
        st.info("Choose an .eml file to triage.")
        return
    try:
        email_bytes = uploaded.getvalue()
    except Exception:  # noqa: BLE001 - UI boundary must not expose upload details
        st.error("Could not read the uploaded file.")
        return
    if not email_bytes:
        st.error("The uploaded .eml file is empty.")
        return

    digest = hashlib.sha256(email_bytes).hexdigest()
    if st.session_state.get("triage_digest") != digest:
        with st.spinner("Triaging email..."):
            try:
                report = triage_email_bytes(
                    email_bytes,
                    settings,
                    detection_config=detection_config,
                )
            except Exception as exc:  # noqa: BLE001 - never expose email content or secrets
                st.error(
                    f"Triage failed ({type(exc).__name__}). Check the configuration and try again."
                )
                return
        st.session_state["triage_digest"] = digest
        st.session_state["triage_report"] = report
    report = st.session_state.get("triage_report")
    if not isinstance(report, dict):
        st.error("Triage did not return a report.")
        return
    render_report(st, report)


def main() -> None:
    run_app()


if __name__ == "__main__":
    main()
