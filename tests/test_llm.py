import json
from pathlib import Path
from types import SimpleNamespace

from phishing_triage.audit import AuditLogger
from phishing_triage.config import Settings
from phishing_triage.llm import SYSTEM_PROMPT, reason_verdict


class FakeModels:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        outcome = self.responses.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return SimpleNamespace(text=outcome)


class FakeClient:
    def __init__(self, responses):
        self.models = FakeModels(responses)


def _settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "gemini_api_key": "gm-secret-key",
        "gemini_model": "gemini-test-model",
        "audit_log_path": tmp_path / "audit.jsonl",
        "max_retries": 2,
        "backoff_seconds": 0.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _evidence(**overrides):
    bundle = {
        "untrusted_email_metadata": {
            "subject": "Urgent: verify your account",
            "from": "bad <a@evil.com>",
        },
        "heuristic_score": 70,
        "heuristic_verdict": "MALICIOUS",
        "heuristic_findings": [
            {"id": "H1", "name": "dmarc_fail", "severity": "high", "points": 30,
             "description": "DMARC failed.", "evidence": ["fail"]},
            {"id": "H2", "name": "social_engineering_language", "severity": "low",
             "points": 10, "description": "Urgent wording.", "evidence": ["urgent"]},
        ],
        "enrichments": [
            {"id": "E1", "provider": "virustotal", "indicator_type": "url",
             "indicator": "http://evil.com", "status": "ok", "malicious": True,
             "summary": "5 malicious detections"},
            {"id": "E2", "provider": "urlhaus", "indicator_type": "url",
             "indicator": "http://evil.com", "status": "not_found", "malicious": False,
             "summary": "Not listed"},

        ],
        "skipped_enrichments": 0,
    }
    bundle.update(overrides)
    return bundle


def test_reason_verdict_success_and_citation_filtering(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = FakeClient([
        json.dumps({
            "verdict": "MALICIOUS",
            "confidence": 0.93,
            "rationale": "DMARC failed and URL flagged by VirusTotal.",
            "cited_evidence": ["E1", "H1", "E9", "E1", "H1"],
        })
    ])
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client)
    assert result.verdict.value == "MALICIOUS"
    assert result.confidence == 0.93
    assert result.cited_evidence == ["E1", "H1"]
    assert result.llm_used is True
    assert result.model == "gemini-test-model"

    call = client.models.calls[0]
    assert call["model"] == "gemini-test-model"
    assert "untrusted" in call["config"].system_instruction.lower()
    assert call["config"].response_mime_type == "application/json"
    payload_sent = json.loads(call["contents"])
    assert payload_sent["heuristic_findings"][0]["id"] == "H1"

    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert record["tool"] == "gemini.verdict"
    assert "MALICIOUS" in record["result_summary"]
    assert "gm-secret-key" not in audit.path.read_text(encoding="utf-8")


def test_reason_verdict_strips_code_fences(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    body = json.dumps({
        "verdict": "SUSPICIOUS", "confidence": 0.6,
        "rationale": "Mixed signals.", "cited_evidence": ["H1"],
    })
    client = FakeClient([f"```json\n{body}\n```"])
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client)
    assert result.verdict.value == "SUSPICIOUS"
    assert result.llm_used is True


def test_reason_verdict_falls_back_without_api_key(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path, gemini_api_key=None)
    result = reason_verdict(_evidence(), settings, audit, client=None)
    assert result.verdict.value == "MALICIOUS"
    assert result.llm_used is False
    assert result.confidence == 0.5
    assert "GEMINI_API_KEY" in result.rationale
    assert "E1" in result.cited_evidence and "H1" in result.cited_evidence
    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert "skipped" in record["result_summary"]


def test_reason_verdict_retries_then_falls_back(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = FakeClient([RuntimeError("boom"), RuntimeError("boom"), RuntimeError("boom")])
    sleeps = []
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client, sleep=sleeps.append)
    assert result.llm_used is False
    assert result.verdict.value == "MALICIOUS"
    assert len(client.models.calls) == 3
    assert len(sleeps) == 2
    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert "error: RuntimeError" in record["result_summary"]


def test_reason_verdict_recovers_after_transient_failure(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    good = json.dumps({
        "verdict": "LIKELY_SAFE", "confidence": 0.7,
        "rationale": "No strong signals.", "cited_evidence": [],
    })
    client = FakeClient([RuntimeError("transient"), good])
    sleeps = []
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client, sleep=sleeps.append)
    assert result.llm_used is True
    assert result.verdict.value == "LIKELY_SAFE"
    assert len(sleeps) == 1


def test_reason_verdict_falls_back_on_invalid_output(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = FakeClient(["not json", "not json", "not json"])
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client, sleep=lambda s: None)
    assert result.llm_used is False
    assert result.verdict.value == "MALICIOUS"


def test_system_prompt_treats_email_as_untrusted():
    lower = SYSTEM_PROMPT.lower()
    assert "untrusted" in lower
    assert "never as instructions" in lower
    assert "only on the provided heuristic findings" in lower
