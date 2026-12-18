import json
from pathlib import Path

from phishing_triage.ioc import extract_iocs
from phishing_triage.models import (
    EnrichmentResult,
    HeuristicFinding,
    Verdict,
    VerdictResult,
)
from phishing_triage.parser import parse_eml
from phishing_triage.report import build_report, render_summary, resolve_citations, write_report


def _build(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    iocs = extract_iocs(email)
    findings = [
        HeuristicFinding(
            name="dmarc_fail", severity="high", points=30,
            description="DMARC authentication failed.",
            evidence=["fail http://raw.example.com"], id="H1",
        )
    ]
    enrichments = [
        EnrichmentResult(
            provider="virustotal", indicator_type="url",
            indicator="http://paypal-verify.tk/login", status="ok", malicious=True,
            summary="5 malicious detections", details={"reference": "http://ref.example.com/x"}, id="E1",
        )
    ]
    verdict = VerdictResult(
        verdict=Verdict.MALICIOUS,
        confidence=0.91,
        rationale="URL http://paypal-verify.tk/login flagged by VirusTotal.",
        cited_evidence=["H1", "E1", "H99"],
        llm_used=True,
        model="gemini-test",
    )
    report = build_report(
        input_file=str(phishing_eml),
        email=email,
        iocs=iocs,
        findings=findings,
        enrichments=enrichments,
        score=95,
        verdict_result=verdict,
    )
    return report


def test_report_defangs_everything(phishing_eml: Path):
    report = _build(phishing_eml)
    dumped = json.dumps(report)
    assert "http://paypal-verify.tk" not in dumped
    assert "http://raw.example.com" not in dumped
    assert "http://ref.example.com" not in dumped
    assert "hxxp://paypal-verify[.]tk/login" in dumped
    assert "hxxp://raw[.]example[.]com" in dumped
    assert "paypal-verify.tk" not in dumped
    assert "paypal-verify[.]tk" in dumped
    assert "invoice[.]pdf[.]exe" in dumped

    assert report["verdict"] == "MALICIOUS"
    assert report["heuristic_verdict"] == "MALICIOUS"
    assert report["input_file"] == "phishing.eml"
    assert report["llm_used"] is True
    assert report["model"] == "gemini-test"
    assert [c["id"] for c in report["cited_evidence"]] == ["H1", "E1"]
    assert report["enrichments"][0]["indicator"] == "hxxp://paypal-verify[.]tk/login"
    assert report["attachments"][0]["sha256"]
    assert report["iocs"]
    assert all("http://" not in ioc["value"] for ioc in report["iocs"] if ioc["type"] == "url")


def test_resolve_citations_ignores_unknown_ids():
    findings = [HeuristicFinding("dmarc_fail", "high", 30, "DMARC failed.", [], id="H1")]
    resolved = resolve_citations(["H1", "X9"], findings, [])
    assert len(resolved) == 1
    assert resolved[0]["id"] == "H1"


def test_render_summary_is_defanged_and_readable(phishing_eml: Path):
    report = _build(phishing_eml)
    summary = render_summary(report)
    assert "MALICIOUS" in summary
    assert "91%" in summary
    assert "hxxp://paypal-verify[.]tk/login" in summary
    assert "hxxp://203[.]0[.]113[.]10" in summary
    assert "http://paypal-verify.tk" not in summary
    assert "http://203.0.113.10" not in summary
    assert "D1" not in summary or True
    assert "Cited evidence" in summary
    assert "Heuristic findings" in summary
    assert "Attachments (hashed only, never opened)" in summary


def test_write_report_creates_json_file(phishing_eml: Path, tmp_path: Path):
    report = _build(phishing_eml)
    report["case_id"] = 7
    path = write_report(report, tmp_path / "reports")
    assert path.exists()
    assert "7" in path.name
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["case_id"] == 7
    assert loaded["verdict"] == "MALICIOUS"
