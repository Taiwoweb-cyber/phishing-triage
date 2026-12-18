import json
from pathlib import Path

from phishing_triage.audit import AuditLogger
from phishing_triage.enrichment.urlhaus import UrlhausClient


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


def _client(tmp_path: Path, session: FakeSession):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    return UrlhausClient("uh-secret-key", audit=audit, max_retries=0, session=session, sleep=lambda s: None), audit


def test_lookup_url_listed(tmp_path: Path):
    payload = {
        "query_status": "ok",
        "url_status": "online",
        "threat": "malware_download",
        "tags": ["emotet", "heodo"],
        "date_added": "2026-12-01 00:00:00 UTC",
        "blacklists": {"surbl": "listed", "spamhaus_dbl": "abused_legit_malware"},
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
        "payloads": [{}, {}],
    }
    session = FakeSession([FakeResponse(200, payload)])
    client, audit = _client(tmp_path, session)
    result = client.lookup_url("http://evil.com/payload.exe")
    assert result.provider == "urlhaus"
    assert result.status == "ok"
    assert result.malicious is True
    assert "online" in result.summary
    assert "emotet" in result.summary
    assert result.details["payload_count"] == 2
    call = session.calls[0]
    assert call["method"] == "POST"
    assert call["url"].endswith("/v1/url/")
    assert call["headers"]["Auth-Key"] == "uh-secret-key"
    assert call["data"] == {"url": "http://evil.com/payload.exe"}
    record = json.loads(audit.path.read_text(encoding="utf-8").strip())
    assert record["tool"] == "urlhaus.url"
    assert record["query"] == "hxxp://evil[.]com/payload[.]exe"


def test_lookup_host_listed(tmp_path: Path):
    payload = {
        "query_status": "ok",
        "host": "evil.com",
        "url_count": "120",
        "firstseen": "2026-01-01",
        "blacklists": {"spamhaus_dbl": "abused_legit_malware"},
        "urlhaus_reference": "https://urlhaus.abuse.ch/host/evil.com/",
    }
    session = FakeSession([FakeResponse(200, payload)])
    client, _ = _client(tmp_path, session)
    result = client.lookup_host("evil.com")
    assert result.status == "ok"
    assert result.malicious is True
    assert result.indicator_type == "host"
    assert "120" in result.summary
    assert session.calls[0]["data"] == {"host": "evil.com"}


def test_lookup_payload_listed(tmp_path: Path):
    payload = {
        "query_status": "ok",
        "signature": "Heodo",
        "file_type": "exe",
        "file_size": "12345",
        "url_count": "4",
    }
    session = FakeSession([FakeResponse(200, payload)])
    client, _ = _client(tmp_path, session)
    result = client.lookup_payload("b" * 64)
    assert result.status == "ok"
    assert result.malicious is True
    assert result.indicator_type == "sha256"
    assert "Heodo" in result.summary
    assert session.calls[0]["data"] == {"sha256_hash": "b" * 64}


def test_lookup_no_results(tmp_path: Path):
    session = FakeSession([FakeResponse(200, {"query_status": "no_results"})])
    client, _ = _client(tmp_path, session)
    result = client.lookup_url("http://clean.example")
    assert result.status == "not_found"
    assert result.malicious is False


def test_lookup_auth_failure_does_not_leak_key(tmp_path: Path):
    session = FakeSession([FakeResponse(401)])
    client, audit = _client(tmp_path, session)
    result = client.lookup_host("evil.com")
    assert result.status == "error"
    assert "authentication failed" in result.summary
    content = audit.path.read_text(encoding="utf-8")
    assert "uh-secret-key" not in content
    assert "uh-secret-key" not in result.summary


def test_lookup_unexpected_status_and_server_error(tmp_path: Path):
    session = FakeSession(
        [FakeResponse(200, {"query_status": "invalid_url"}), FakeResponse(502), FakeResponse(200, bad_json=True)]
    )
    client, _ = _client(tmp_path, session)
    assert client.lookup_url("bad").status == "error"
    assert "HTTP 502" in client.lookup_url("bad").summary
    assert "Invalid JSON" in client.lookup_url("bad").summary
