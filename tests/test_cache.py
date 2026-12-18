import sqlite3
from pathlib import Path

from phishing_triage.cache import Store


def test_enrichment_cache_roundtrip(tmp_path: Path):
    store = Store(tmp_path / "db.sqlite", ttl_seconds=3600)
    assert store.get_enrichment("virustotal", "url", "http://evil.com") is None
    payload = {"status": "ok", "malicious": True, "summary": "bad", "details": {"x": 1}}
    store.set_enrichment("virustotal", "url", "http://evil.com", payload)
    assert store.get_enrichment("virustotal", "url", "http://evil.com") == payload
    assert store.get_enrichment("urlhaus", "url", "http://evil.com") is None


def test_enrichment_cache_expires(tmp_path: Path):
    db = tmp_path / "db.sqlite"
    store = Store(db, ttl_seconds=0)
    store.set_enrichment("virustotal", "domain", "evil.com", {"status": "ok"})
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE enrichment_cache SET fetched_at = fetched_at - 10")
    assert store.get_enrichment("virustotal", "domain", "evil.com") is None


def test_case_history_roundtrip(tmp_path: Path):
    store = Store(tmp_path / "db.sqlite")
    report = {"verdict": "MALICIOUS", "confidence": 0.9}
    case_id = store.save_case("phish.eml", "MALICIOUS", 0.9, report)
    assert case_id == 1
    report["case_id"] = case_id
    store.update_case_report(case_id, report)
    cases = store.list_cases()
    assert len(cases) == 1
    assert cases[0]["verdict"] == "MALICIOUS"
    assert cases[0]["input_file"] == "phish.eml"
    case = store.get_case(case_id)
    assert case is not None
    assert case["report"]["case_id"] == case_id
    assert store.get_case(999) is None
