from pathlib import Path

from phishing_triage.heuristics import (
    heuristic_verdict,
    run_heuristics,
    score_findings,
)
from phishing_triage.ioc import extract_iocs
from phishing_triage.models import IOC, Attachment, IOCType, Link, ParsedEmail, Verdict
from phishing_triage.parser import parse_eml


def _email(**overrides) -> ParsedEmail:
    defaults = {
        "subject": "",
        "from_display": "",
        "from_address": "sender@example.com",
        "reply_to": "",
        "return_path": "",
        "to": ["victim@example.org"],
        "date": "",
        "message_id": "",
        "auth_headers": ["Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass"],
        "received_headers": [],
        "body_text": "",
        "body_html_text": "",
        "links": [],
        "has_password_form": False,
        "attachments": [],
    }
    defaults.update(overrides)
    return ParsedEmail(**defaults)


def test_phishing_email_findings(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    findings = run_heuristics(email, extract_iocs(email))
    names = {f.name for f in findings}
    expected = {
        "dmarc_fail",
        "spf_fail",
        "dkim_fail",
        "reply_to_mismatch",
        "return_path_mismatch",
        "display_name_spoofing",
        "dangerous_attachment_type",
        "double_extension_attachment",
        "credential_form_in_body",
        "link_text_mismatch",
        "ip_literal_url",
        "suspicious_tld",
        "credential_keywords_in_url",
        "insecure_http_url",
        "social_engineering_language",
    }
    assert expected <= names
    score = score_findings(findings)
    assert score >= 60
    assert heuristic_verdict(score) is Verdict.MALICIOUS


def test_benign_email_has_no_findings(benign_eml: Path):
    email = parse_eml(benign_eml)
    findings = run_heuristics(email, extract_iocs(email))
    assert findings == []
    assert heuristic_verdict(0) is Verdict.LIKELY_SAFE


def test_missing_auth_headers():
    findings = run_heuristics(_email(auth_headers=[]), [])
    assert [f.name for f in findings] == ["missing_authentication_results"]


def test_thresholds():
    assert heuristic_verdict(60) is Verdict.MALICIOUS
    assert heuristic_verdict(59) is Verdict.SUSPICIOUS
    assert heuristic_verdict(20) is Verdict.SUSPICIOUS
    assert heuristic_verdict(19) is Verdict.LIKELY_SAFE


def test_archive_punycode_shortener_subdomains():
    email = _email(attachments=[Attachment("files.zip", "application/zip", 10, "a" * 64)])
    iocs = [
        IOC(IOCType.URL, "https://xn--pypal-4ve.com/login"),
        IOC(IOCType.URL, "https://bit.ly/abc"),
        IOC(IOCType.URL, "https://a.b.c.d.example.com/x"),
    ]
    findings = run_heuristics(email, iocs)
    names = {f.name for f in findings}
    assert {"archive_attachment", "punycode_url", "url_shortener", "excessive_subdomains"} <= names
    assert "double_extension_attachment" not in names


def test_display_name_domain_spoofing():
    email = _email(from_display="PayPal Support (paypal.com)", from_address="x@evil-mail.com")
    findings = run_heuristics(email, [])
    spoof = next(f for f in findings if f.name == "display_name_spoofing")
    assert spoof.severity == "medium"


def test_display_name_same_domain_not_flagged():
    email = _email(from_display="Billing (example.com)", from_address="billing@example.com")
    findings = run_heuristics(email, [])
    assert not any(f.name == "display_name_spoofing" for f in findings)


def test_double_extension_detection():
    email = _email(attachments=[Attachment("report.pdf.exe", "application/octet-stream", 5, "b" * 64)])
    names = {f.name for f in run_heuristics(email, [])}
    assert {"dangerous_attachment_type", "double_extension_attachment"} <= names


def test_displayed_link_domain_mismatch():
    email = _email(
        links=[Link("https://evil.com/login", "https://bank.example.com/login")]
    )
    names = {f.name for f in run_heuristics(email, [])}
    assert "link_text_mismatch" in names


def test_link_without_domain_in_text_not_flagged_as_mismatch():
    email = _email(links=[Link("https://example.com/login", "Click here")])
    names = {f.name for f in run_heuristics(email, [])}
    assert "link_text_mismatch" not in names


def test_received_spf_fail_header_detected():
    email = _email(
        auth_headers=["Received-SPF: fail (domain of example.com does not designate permitted sender)"]
    )
    names = {f.name for f in run_heuristics(email, [])}
    assert "spf_fail" in names


def test_credential_keywords_in_url_inspects_path_only():
    email = _email(from_address="alice@example.com")
    iocs = [
        IOC(IOCType.URL, "https://external.net/article?next=/login", ["body_text"]),
        IOC(IOCType.URL, "https://external.net/page#verify", ["body_text"]),
    ]
    names = {f.name for f in run_heuristics(email, iocs)}
    assert "credential_keywords_in_url" not in names

    iocs = [IOC(IOCType.URL, "https://external.net/account/verify?x=1#login", ["body_text"])]
    findings = run_heuristics(email, iocs)
    finding = next(f for f in findings if f.name == "credential_keywords_in_url")
    assert any("external.net/account/verify" in item for item in finding.evidence)


def test_credential_keywords_ignores_sender_registered_domain():
    email = _email(from_address="user@mail.example.com")
    iocs = [
        IOC(IOCType.URL, "https://www.example.com/account/login", ["body_text"]),
        IOC(IOCType.URL, "https://secure.example.com/verify?next=login", ["body_text"]),
    ]
    names = {f.name for f in run_heuristics(email, iocs)}
    assert "credential_keywords_in_url" not in names

    other_domain = _email(from_address="alice@example.com")
    iocs = [IOC(IOCType.URL, "https://evil.net/login", ["body_text"])]
    names = {f.name for f in run_heuristics(other_domain, iocs)}
    assert "credential_keywords_in_url" in names
