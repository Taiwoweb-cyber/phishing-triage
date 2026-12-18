import json
from pathlib import Path
from types import SimpleNamespace

from phishing_triage.audit import AuditLogger
from phishing_triage.cache import Store
from phishing_triage.models import EnrichmentResult
from phishing_triage.pipeline import triage_file


class FakeVt:
    def lookup_url(self, url):
        return EnrichmentResult(
            provider="virustotal", indicator_type="url", indicator=url,
            status="ok", malicious=True, summary="8 malicious detections",
        )

    def lookup_domain(self, domain):
        return EnrichmentResult(
            provider="virustotal", indicator_type="domain", indicator=domain,
            status="ok", malicious=False, summary="0 malicious detections",
        )

    def lookup_ip(self, ip):
        return EnrichmentResult(
            provider="virustotal", indicator_type="ip", indicator=ip,
            status="ok", malicious=False, summary="0 malicious detections",
        )

    def lookup_file_hash(self, sha256):
        return EnrichmentResult(
            provider="virustotal", indicator_type="sha256", indicator=sha256,
            status="ok", malicious=True, summary="10 malicious detections",
        )


class FakeUrlhaus:
    def lookup_url(self, url):
        return EnrichmentResult(
            provider="urlhaus", indicator_type="url", indicator=url,
            status="not_found", malicious=False, summary="Not listed on URLhaus",
        )

    def lookup_host(self, host):
        return EnrichmentResult(
            provider="urlhaus", indicator_type="host", indicator=host,
            status="not_found", malicious=False, summary="Not listed on URLhaus",
        )

    def lookup_payload(self, sha256):
        return EnrichmentResult(
            provider="urlhaus", indicator_type="sha256", indicator=sha256,
            status="ok", malicious=True, summary="Payload listed on URLhaus",
        )


class FakeGemini:
    def __init__(self, verdict="MALICIOUS", confidence=0.94, citations=None):
        self.response = json.dumps({
            "verdict": verdict,
            "confidence": confidence,
            "rationale": "Heuristics and VirusTotal both indicate phishing.",
            "cited_evidence": citations if citations is not None else ["E1", "H1"],
        })
        self.models = self

    def generate_content(self, *, model, contents, config):
        return SimpleNamespace(text=self.response)


def test_pipeline_offline_phishing(phishing_eml: Path, settings):
    report, report_path = triage_file(phishing_eml, settings)
    assert report["verdict"] == "MALICIOUS"
    assert report["llm_used"] is False
    assert report["heuristic_score"] >= 60
    assert report["case_id"] == 1
    assert report_path is not None and report_path.exists()
    loaded = json.loads(report_path.read_text(encoding="utf-8"))
    assert loaded["case_id"] == 1
    assert "http://paypal-verify.tk" not in json.dumps(loaded)
    assert all(e["status"] == "skipped" for e in report["enrichments"])
    assert report["enrichments"][0]["id"] == "E1"
    assert report["heuristic_findings"][0]["id"] == "H1"

    store = Store(settings.db_path)
    case = store.get_case(1)
    assert case is not None
    assert case["verdict"] == "MALICIOUS"
    assert case["report"]["case_id"] == 1
    audit = AuditLogger(settings.audit_log_path)
    assert settings.audit_log_path.exists()
    lines = [json.loads(line) for line in settings.audit_log_path.read_text(encoding="utf-8").splitlines()]
    assert any(line["tool"] == "gemini.verdict" and "skipped" in line["result_summary"] for line in lines)
    assert audit is not None


def test_pipeline_offline_benign(benign_eml: Path, settings):
    report, _ = triage_file(benign_eml, settings)
    assert report["verdict"] == "LIKELY_SAFE"
    assert report["heuristic_score"] == 0
    assert report["llm_used"] is False


def test_pipeline_with_fake_enrichment_and_llm(phishing_eml: Path, settings):
    store = Store(settings.db_path)
    gemini = FakeGemini(citations=["H1", "E1", "E2", "NOPE"])
    report, _ = triage_file(
        phishing_eml,
        settings,
        store=store,
        vt_client=FakeVt(),
        urlhaus_client=FakeUrlhaus(),
        llm_client=gemini,
    )
    assert report["llm_used"] is True
    assert report["model"] == settings.gemini_model
    assert report["verdict"] == "MALICIOUS"
    assert report["confidence"] == 0.94
    assert [c["id"] for c in report["cited_evidence"]] == ["H1", "E1", "E2"]
    assert len(report["enrichments"]) > 0
    assert any(e["malicious"] for e in report["enrichments"])
    assert all(e["indicator"] != "http://paypal-verify.tk/login" for e in report["enrichments"])
    raw = json.dumps(report)
    assert "hxxp://paypal-verify[.]tk/login" in raw


def test_pipeline_no_llm_no_enrich(phishing_eml: Path, settings):
    report, _ = triage_file(phishing_eml, settings, do_enrich=False, do_llm=False)
    assert report["enrichments"] == []
    assert report["llm_used"] is False
    assert "disabled" in report["rationale"]
    assert report["verdict"] == "MALICIOUS"


def test_pipeline_second_run_uses_cache_without_calling_providers(phishing_eml: Path, settings):
    store = Store(settings.db_path)
    audit = AuditLogger(settings.audit_log_path)
    triage_file(
        phishing_eml, settings, store=store, audit=audit, do_llm=False,
        vt_client=FakeVt(), urlhaus_client=FakeUrlhaus(),
    )

    class Exploding:
        def __getattr__(self, name):
            raise AssertionError(f"provider should be served from cache: {name}")

    report, _ = triage_file(
        phishing_eml, settings, store=store, audit=audit, do_llm=False,
        vt_client=Exploding(), urlhaus_client=Exploding(),
    )
    assert any(e["status"] == "ok" and e["malicious"] for e in report["enrichments"])
    assert any(e["status"] == "not_found" for e in report["enrichments"])
    assert "cache" in settings.audit_log_path.read_text(encoding="utf-8")
