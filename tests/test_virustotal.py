import json
from pathlib import Path

import requests

from phishing_triage.audit import AuditLogger
from phishing_triage.enrichment.virustotal import VirusTotalClient, url_id


class FakeResponse:
    def __init__(self, status_code=200, payload=None, bad_json=False):
        self.status_code = status_code
        self._payload = payload
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def request(self, method, url, headers=None, data=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": headers, "data": data})
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _client(tmp_path: Path, session: FakeSession, max_retries: int = 0):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    client = VirusTotalClient(
        "vt-secret-key", audit=audit, max_retries=max_retries, session=session, sleep=lambda s: None
    )
    return client, audit


def test_url_id_known_example():
    expected = "aHR0cDovL3d3dy5zb21lZG9tYWluLmNvbS90aGlzL2lzL215L3VybA"
    assert url_id("http://www.somedomain.com/this/is/my/url") == expected
    assert "=" not in url_id("https://evil.com/a?b=1")


def test_lookup_url_success(tmp_path: Path):
    stats = {"malicious": 5, "suspicious": 1, "harmless": 50, "undetected": 10, "timeout": 0}
    payload = {"data": {"attributes": {"last_analysis_stats": stats, "reputation": -42}}}
    session = FakeSession([FakeResponse(200, payload)])
    client, audit = _client(tmp_path, session)
    url = "http://evil.com/login"
    result = client.lookup_url(url)
    assert result.provider == "virustotal"
    assert result.indicator_type == "url"
    assert result.status == "ok"
    assert result.malicious is True
    assert result.summary == "5 malicious, 1 suspicious detections across 66 engines"
    assert result.details["total_engines"] == 66
    assert result.details["reputation"] == -42
    call = session.calls[0]
    assert call["method"] == "GET"
    assert call["url"].endswith(f"/urls/{url_id(url)}")
    assert call["headers"]["x-apikey"] == "vt-secret-key"
    audit_record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert audit_record["tool"] == "virustotal.url"
    assert audit_record["query"] == "hxxp://evil[.]com/login"


def test_lookup_domain_ip_file_endpoints(tmp_path: Path):
    ok = FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 20}}}})
    session = FakeSession([ok, ok, ok])
    client, _ = _client(tmp_path, session)
    assert client.lookup_domain("evil.com").status == "ok"
    assert client.lookup_ip("8.8.8.8").status == "ok"
    assert client.lookup_file_hash("a" * 64).status == "ok"
    assert session.calls[0]["url"].endswith("/domains/evil.com")
    assert session.calls[1]["url"].endswith("/ip_addresses/8.8.8.8")
    assert session.calls[2]["url"].endswith(f"/files/{'a' * 64}")


def test_lookup_not_found(tmp_path: Path):
    session = FakeSession([FakeResponse(404)])
    client, _ = _client(tmp_path, session)
    result = client.lookup_domain("unknown.example")
    assert result.status == "not_found"
    assert result.malicious is False


def test_lookup_auth_error_does_not_leak_key(tmp_path: Path):
    session = FakeSession([FakeResponse(401)])
    client, audit = _client(tmp_path, session)
    result = client.lookup_url("http://evil.com")
    assert result.status == "error"
    assert "authentication failed" in result.summary
    text = audit.path.read_text(encoding="utf-8")
    assert "vt-secret-key" not in text
    assert "vt-secret-key" not in result.summary


def test_lookup_network_error(tmp_path: Path):
    session = FakeSession([requests.Timeout("boom")])
    client, _ = _client(tmp_path, session)
    result = client.lookup_url("http://evil.com")
    assert result.status == "error"
    assert "network error" in result.summary


def test_lookup_invalid_json(tmp_path: Path):
    session = FakeSession([FakeResponse(200, bad_json=True)])
    client, _ = _client(tmp_path, session)
    result = client.lookup_domain("evil.com")
    assert result.status == "error"
    assert "Invalid JSON" in result.summary
