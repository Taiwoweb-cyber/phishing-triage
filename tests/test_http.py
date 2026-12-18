import pytest
import requests

from phishing_triage.enrichment.http import EnrichmentError, request_with_retry


class FakeResponse:
    def __init__(self, status_code=200, headers=None, payload=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def request(self, method, url, headers=None, data=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": headers, "data": data, "timeout": timeout})
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def test_success_first_attempt():
    session = FakeSession([FakeResponse(200, payload={"ok": True})])
    sleeps = []
    response = request_with_retry(session, "GET", "https://x", sleep=sleeps.append)
    assert response.status_code == 200
    assert len(session.calls) == 1
    assert sleeps == []


def test_429_honors_retry_after():
    session = FakeSession([FakeResponse(429, headers={"Retry-After": "2"}), FakeResponse(200)])
    sleeps = []
    response = request_with_retry(session, "GET", "https://x", sleep=sleeps.append)
    assert response.status_code == 200
    assert sleeps == [2.0]
    assert len(session.calls) == 2


def test_429_invalid_retry_after_uses_backoff():
    session = FakeSession([FakeResponse(429, headers={"Retry-After": "soon"}), FakeResponse(200)])
    sleeps = []
    request_with_retry(session, "GET", "https://x", backoff=0.5, sleep=sleeps.append)
    assert sleeps == [0.5]


def test_429_exhausted_raises():
    session = FakeSession([FakeResponse(429), FakeResponse(429)])
    sleeps = []
    with pytest.raises(EnrichmentError, match="rate limited"):
        request_with_retry(session, "GET", "https://x", max_retries=1, sleep=sleeps.append)
    assert len(sleeps) == 1


def test_5xx_retried_then_success_with_exponential_backoff():
    session = FakeSession([FakeResponse(503), FakeResponse(500), FakeResponse(200)])
    sleeps = []
    response = request_with_retry(
        session, "GET", "https://x", max_retries=2, backoff=1.5, sleep=sleeps.append
    )
    assert response.status_code == 200
    assert sleeps == [1.5, 3.0]


def test_5xx_exhausted_raises_without_headers():
    session = FakeSession([FakeResponse(500), FakeResponse(502)])
    sleeps = []
    with pytest.raises(EnrichmentError) as exc_info:
        request_with_retry(
            session,
            "GET",
            "https://x",
            headers={"x-apikey": "secret-key"},
            max_retries=1,
            sleep=sleeps.append,
        )
    assert "server error" in str(exc_info.value)
    assert "secret-key" not in str(exc_info.value)


def test_network_error_retried_then_raises():
    session = FakeSession([requests.Timeout("timed out"), requests.ConnectionError("down")])
    sleeps = []
    with pytest.raises(EnrichmentError, match="network error"):
        request_with_retry(session, "GET", "https://x", max_retries=1, sleep=sleeps.append)
    assert len(session.calls) == 2
    assert len(sleeps) == 1


def test_client_error_returned_without_retry():
    session = FakeSession([FakeResponse(401)])
    sleeps = []
    response = request_with_retry(session, "POST", "https://x", data={"a": "b"}, sleep=sleeps.append)
    assert response.status_code == 401
    assert len(session.calls) == 1
    assert sleeps == []
    assert session.calls[0]["method"] == "POST"
    assert session.calls[0]["data"] == {"a": "b"}
