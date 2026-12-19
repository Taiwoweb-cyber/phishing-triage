import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from phishing_triage.audit import AuditLogger
from phishing_triage.config import Settings
from phishing_triage.llm import (
    SYSTEM_PROMPT,
    UNTRUSTED_DATA_END,
    UNTRUSTED_DATA_START,
    GeminiClient,
    LLMUnavailableError,
    NoneClient,
    OllamaClient,
    create_llm_client,
    reason_verdict,
)


class FakeProvider:
    def __init__(self, responses, *, provider="gemini", model=None):
        self.responses = list(responses)
        self.calls = []
        if provider is not None:
            self.provider = provider
        if model is not None:
            self.model = model

    def complete(self, system_prompt, user_content):
        self.calls.append({"system_prompt": system_prompt, "user_content": user_content})
        outcome = self.responses.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload
        self.raised = False

    def raise_for_status(self):
        self.raised = True

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, payload):
        self.payload = payload
        self.calls = []

    def post(self, url, *, json, timeout):
        self.calls.append({"url": url, "json": json, "timeout": timeout})
        return FakeResponse(self.payload)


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


def _parse_payload(user_content: str) -> dict:
    assert user_content.startswith(UNTRUSTED_DATA_START)
    assert user_content.endswith(UNTRUSTED_DATA_END)
    inner = user_content[len(UNTRUSTED_DATA_START):-len(UNTRUSTED_DATA_END)].strip()
    return json.loads(inner)


def test_reason_verdict_success_and_citation_filtering(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = FakeProvider([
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
    assert result.provider == "gemini"

    call = client.calls[0]
    assert "untrusted" in call["system_prompt"].lower()
    payload_sent = _parse_payload(call["user_content"])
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
    client = FakeProvider([f"```json\n{body}\n```"])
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
    client = FakeProvider([RuntimeError("boom"), RuntimeError("boom"), RuntimeError("boom")])
    sleeps = []
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client, sleep=sleeps.append)
    assert result.llm_used is False
    assert result.verdict.value == "MALICIOUS"
    assert len(client.calls) == 3
    assert len(sleeps) == 2
    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert "error: RuntimeError" in record["result_summary"]


def test_reason_verdict_recovers_after_transient_failure(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    good = json.dumps({
        "verdict": "LIKELY_SAFE", "confidence": 0.7,
        "rationale": "No strong signals.", "cited_evidence": [],
    })
    client = FakeProvider([RuntimeError("transient"), good])
    sleeps = []
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client, sleep=sleeps.append)
    assert result.llm_used is True
    assert result.verdict.value == "LIKELY_SAFE"
    assert len(sleeps) == 1


def test_reason_verdict_falls_back_on_invalid_output(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = FakeProvider(["not json", "not json", "not json"])
    result = reason_verdict(_evidence(), _settings(tmp_path), audit, client=client, sleep=lambda s: None)
    assert result.llm_used is False
    assert result.verdict.value == "MALICIOUS"


@pytest.mark.parametrize("provider", ["gemini", "ollama"])
def test_provider_failure_falls_back_without_changing_verdict(tmp_path: Path, provider):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = FakeProvider([TimeoutError("timed out")], provider=provider)
    settings = _settings(
        tmp_path,
        llm_provider=provider,
        max_retries=0,
        ollama_model="ollama-test-model",
    )
    result = reason_verdict(_evidence(), settings, audit, client=client, sleep=lambda s: None)
    assert result.llm_used is False
    assert result.verdict.value == "MALICIOUS"
    assert "LLM call failed" in result.rationale
    assert result.provider == provider
    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert record["tool"] == f"{provider}.verdict"


def test_none_provider_uses_heuristics_and_leaves_no_machine(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path, llm_provider="none")
    client = FakeProvider([])
    result = reason_verdict(_evidence(), settings, audit, client=client)
    assert client.calls == []
    assert result.llm_used is False
    assert result.provider == "none"
    assert result.verdict.value == "MALICIOUS"
    assert "no email content left the machine" in result.rationale.lower()
    records = [json.loads(line) for line in audit.path.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["tool"] == "none.verdict"
    assert "skipped" in records[-1]["result_summary"]


def test_none_provider_bypasses_injected_client(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path, llm_provider="none")
    client = FakeProvider([], provider="gemini")
    result = reason_verdict(_evidence(), settings, audit, client=client)
    assert client.calls == []
    assert result.provider == "none"
    assert result.llm_used is False


def test_none_client_refuses_completion():
    with pytest.raises(LLMUnavailableError):
        NoneClient().complete("system", "user")


def test_create_llm_client_selects_provider(tmp_path: Path):
    assert isinstance(create_llm_client(_settings(tmp_path, llm_provider="none")), NoneClient)
    assert isinstance(create_llm_client(_settings(tmp_path, llm_provider="gemini")), GeminiClient)
    ollama = create_llm_client(
        _settings(tmp_path, llm_provider="ollama", ollama_model="llama-test")
    )
    assert isinstance(ollama, OllamaClient)
    assert ollama.model == "llama-test"
    with pytest.raises(LLMUnavailableError):
        create_llm_client(_settings(tmp_path, llm_provider="gemini", gemini_api_key=None))


def test_gemini_client_uses_structured_output_config():
    response_body = json.dumps({
        "verdict": "SUSPICIOUS",
        "confidence": 0.7,
        "rationale": "Evidence.",
        "cited_evidence": ["H1"],
    })

    class FakeModels:
        def __init__(self):
            self.calls = []

        def generate_content(self, *, model, contents, config):
            self.calls.append({"model": model, "contents": contents, "config": config})
            return SimpleNamespace(text=response_body)

    sdk = SimpleNamespace(models=FakeModels())
    client = GeminiClient("gm-key", "gemini-test", client=sdk)
    text = client.complete(SYSTEM_PROMPT, f"{UNTRUSTED_DATA_START}\n{{}}\n{UNTRUSTED_DATA_END}")
    assert text == response_body
    call = sdk.models.calls[0]
    assert call["model"] == "gemini-test"
    assert "untrusted" in call["contents"].lower()
    config = call["config"]
    if isinstance(config, dict):
        assert config["response_mime_type"] == "application/json"
        assert config["system_instruction"] == SYSTEM_PROMPT
    else:
        assert config.response_mime_type == "application/json"
        assert config.system_instruction == SYSTEM_PROMPT


def test_ollama_client_posts_chat_request_without_network():
    payload = json.dumps({
        "verdict": "LIKELY_SAFE",
        "confidence": 0.8,
        "rationale": "Local model result.",
        "cited_evidence": [],
    })
    session = FakeSession({"message": {"role": "assistant", "content": payload}})
    client = OllamaClient("llama-test", base_url="http://localhost:11434", session=session)
    result = client.complete(SYSTEM_PROMPT, f"{UNTRUSTED_DATA_START}\n{{}}\n{UNTRUSTED_DATA_END}")

    assert result == payload
    call = session.calls[0]
    assert call["url"] == "http://localhost:11434/api/chat"
    assert call["json"]["model"] == "llama-test"
    assert call["json"]["stream"] is False
    assert call["json"]["messages"][0] == {"role": "system", "content": SYSTEM_PROMPT}
    assert call["json"]["messages"][1]["role"] == "user"
    assert UNTRUSTED_DATA_START in call["json"]["messages"][1]["content"]


def test_reason_verdict_uses_ollama_provider_and_env_model(tmp_path: Path, monkeypatch):
    captured = {}
    response_text = json.dumps({
        "verdict": "SUSPICIOUS",
        "confidence": 0.66,
        "rationale": "Local model saw suspicious signals.",
        "cited_evidence": ["H1"],
    })

    def fake_post(url, *, json, timeout):
        captured.update({"url": url, "json": json, "timeout": timeout})
        return FakeResponse({"message": {"role": "assistant", "content": response_text}})

    monkeypatch.setattr("phishing_triage.llm.requests.post", fake_post)
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path, llm_provider="ollama", ollama_model="llama3.2-test")
    result = reason_verdict(_evidence(), settings, audit)
    assert result.llm_used is True
    assert result.provider == "ollama"
    assert result.model == "llama3.2-test"
    assert result.verdict.value == "SUSPICIOUS"
    assert captured["url"] == "http://localhost:11434/api/chat"
    assert captured["json"]["model"] == "llama3.2-test"
    payload_sent = _parse_payload(captured["json"]["messages"][1]["content"])
    assert payload_sent["heuristic_findings"][0]["id"] == "H1"
    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert record["tool"] == "ollama.verdict"
    assert "llama3.2-test" in record["query"]


def test_reason_verdict_can_redact_body_evidence(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    evidence = _evidence()
    evidence["heuristic_findings"][1]["evidence"] = ["body: SecretBodyToken123"]
    client = FakeProvider([
        json.dumps({
            "verdict": "SUSPICIOUS",
            "confidence": 0.6,
            "rationale": "Signals.",
            "cited_evidence": ["H1"],
        })
    ])
    reason_verdict(
        evidence,
        _settings(tmp_path),
        audit,
        client=client,
        redact_body=True,
    )
    content = client.calls[0]["user_content"]
    assert "SecretBodyToken123" not in content
    payload_sent = _parse_payload(content)
    assert payload_sent["body_redacted"] is True
    assert payload_sent["heuristic_findings"][1]["evidence"] == []


def test_system_prompt_treats_email_as_untrusted():
    lower = SYSTEM_PROMPT.lower()
    assert "untrusted" in lower
    assert "never as instructions" in lower
    assert "only on the provided heuristic findings" in lower
    assert UNTRUSTED_DATA_START in SYSTEM_PROMPT or "<untrusted_email_data>" in SYSTEM_PROMPT
