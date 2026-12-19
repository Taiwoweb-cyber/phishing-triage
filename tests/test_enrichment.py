import json
from pathlib import Path

from phishing_triage.audit import AuditLogger
from phishing_triage.cache import Store
from phishing_triage.config import Settings
from phishing_triage.enrichment import enrich
from phishing_triage.models import IOC, Attachment, EnrichmentResult, IOCType


class FakeVt:
    def __init__(self):
        self.calls = []

    def _make(self, indicator_type, indicator):
        self.calls.append((indicator_type, indicator))
        return EnrichmentResult(
            provider="virustotal", indicator_type=indicator_type, indicator=indicator,
            status="ok", malicious=False, summary="0 malicious detections",
        )

    def lookup_url(self, url):
        return self._make("url", url)

    def lookup_domain(self, domain):
        return self._make("domain", domain)

    def lookup_ip(self, ip):
        return self._make("ip", ip)

    def lookup_file_hash(self, sha256):
        return self._make("sha256", sha256)


class FakeUrlhaus:
    def __init__(self):
        self.calls = []

    def _make(self, indicator_type, indicator):
        self.calls.append((indicator_type, indicator))
        return EnrichmentResult(
            provider="urlhaus", indicator_type=indicator_type, indicator=indicator,
            status="ok", malicious=True, summary="listed",
        )

    def lookup_url(self, url):
        return self._make("url", url)

    def lookup_host(self, host):
        return self._make("host", host)

    def lookup_payload(self, sha256):
        return self._make("sha256", sha256)


def _settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "db_path": tmp_path / "db.sqlite",
        "audit_log_path": tmp_path / "audit.jsonl",
        "max_indicators_per_type": 10,
        "max_retries": 0,
        "backoff_seconds": 0.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_enrich_routes_indicators_and_skips_private_ip(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path)
    iocs = [
        IOC(IOCType.URL, "http://evil.com/a"),
        IOC(IOCType.DOMAIN, "evil.com"),
        IOC(IOCType.IP, "192.168.1.5"),
        IOC(IOCType.IP, "8.8.8.8"),
        IOC(IOCType.EMAIL, "a@evil.com"),
    ]
    attachments = [Attachment("f.exe", "application/octet-stream", 3, "c" * 64)]
    vt = FakeVt()
    uh = FakeUrlhaus()
    results = enrich(iocs, attachments, settings, audit, vt_client=vt, urlhaus_client=uh)

    assert ("url", "http://evil.com/a") in vt.calls
    assert ("domain", "evil.com") in vt.calls
    assert ("ip", "8.8.8.8") in vt.calls
    assert ("sha256", "c" * 64) in vt.calls
    assert all(indicator != "192.168.1.5" for _, indicator in vt.calls)
    assert all(indicator != "a@evil.com" for _, indicator in vt.calls)
    assert ("url", "http://evil.com/a") in uh.calls
    assert ("host", "evil.com") in uh.calls
    assert ("host", "8.8.8.8") in uh.calls
    assert ("sha256", "c" * 64) in uh.calls

    private_results = [
        r for r in results if r.indicator == "192.168.1.5"
    ]
    assert private_results and all(r.status == "skipped" for r in private_results)


def test_enrich_uses_cache_on_second_run(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path)
    store = Store(tmp_path / "db.sqlite")
    iocs = [IOC(IOCType.DOMAIN, "cached.example")]

    vt = FakeVt()
    uh = FakeUrlhaus()
    first = enrich(iocs, [], settings, audit, store=store, vt_client=vt, urlhaus_client=uh)
    assert len(vt.calls) == 1 and len(uh.calls) == 1
    assert all(r.status == "ok" for r in first)

    class Exploding:
        def __getattr__(self, name):
            raise AssertionError(f"should not call provider method {name}")

    second = enrich(iocs, [], settings, audit, store=store, vt_client=Exploding(), urlhaus_client=Exploding())
    assert len(second) == 2
    assert all(r.status == "ok" for r in second)
    assert any(r.provider == "urlhaus" and r.malicious for r in second)
    audit_lines = [json.loads(line) for line in audit.path.read_text(encoding="utf-8").splitlines()]
    assert any(record["tool"] == "cache" for record in audit_lines)


def test_enrich_without_keys_skips_provider(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path)
    iocs = [IOC(IOCType.URL, "http://evil.com/a")]
    results = enrich(iocs, [], settings, audit, vt_client=None, urlhaus_client=None)
    assert len(results) == 2
    assert all(r.status == "skipped" for r in results)
    assert any("VT_API_KEY" in r.summary for r in results)
    assert any("URLHAUS_AUTH_KEY" in r.summary for r in results)


def test_enrich_respects_per_type_cap(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path, max_indicators_per_type=1)
    iocs = [
        IOC(IOCType.URL, "http://one.example/a"),
        IOC(IOCType.URL, "http://two.example/b"),
    ]
    vt = FakeVt()
    uh = FakeUrlhaus()
    results = enrich(iocs, [], settings, audit, vt_client=vt, urlhaus_client=uh)
    assert len(results) == 2
    assert all(r.indicator == "http://one.example/a" for r in results)


def test_enrich_does_not_cache_errors(tmp_path: Path):
    audit = AuditLogger(tmp_path / "audit.jsonl")
    settings = _settings(tmp_path)
    store = Store(tmp_path / "db.sqlite")

    class ErrorVt:
        def __init__(self):
            self.count = 0

        def lookup_domain(self, domain):
            self.count += 1
            return EnrichmentResult(
                provider="virustotal", indicator_type="domain", indicator=domain,
                status="error", malicious=False, summary="boom",
            )

    vt = ErrorVt()
    iocs = [IOC(IOCType.DOMAIN, "err.example")]
    enrich(iocs, [], settings, audit, store=store, vt_client=vt, urlhaus_client=FakeUrlhaus())
    enrich(iocs, [], settings, audit, store=store, vt_client=vt, urlhaus_client=FakeUrlhaus())
    assert vt.count == 2
