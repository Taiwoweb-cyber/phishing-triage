import json
from pathlib import Path

from phishing_triage.audit import AuditLogger


def test_audit_log_writes_jsonl_and_defangs(tmp_path: Path):
    path = tmp_path / "nested" / "audit.jsonl"
    audit = AuditLogger(path)
    audit.log("virustotal.url", "http://evil.com/path", "ok: 3 malicious")
    audit.log("urlhaus.host", "evil.com", "not_found")
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["tool"] == "virustotal.url"
    assert first["query"] == "hxxp://evil[.]com/path"
    assert first["result_summary"] == "ok: 3 malicious"
    assert first["timestamp"].endswith("+00:00")
    second = json.loads(lines[1])
    assert second["query"] == "evil[.]com"


def test_audit_log_redacts_secrets(tmp_path: Path):
    path = tmp_path / "audit.jsonl"
    secret = "super-secret-api-key-123"
    audit = AuditLogger(path, redact_values=[secret, "", "x"])
    audit.log("test", f"query containing {secret}", f"result {secret}")
    content = path.read_text(encoding="utf-8")
    assert secret not in content
    record = json.loads(content.strip())
    assert record["query"] == "query containing ***"
    assert record["result_summary"] == "result ***"
